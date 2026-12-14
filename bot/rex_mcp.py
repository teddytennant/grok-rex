#!/usr/bin/env python3
"""Remote MCP server (Streamable HTTP, JSON responses) that lets Grok Bot drive
the Rex sessions on this machine. Stdlib only.

Auth: the URL path must be /<token>/mcp, or the request must carry
"Authorization: Bearer <token>" on /mcp. The token is read from
$REX_MCP_TOKEN_FILE (default ~/.config/rex-mcp/token).
"""
import hmac
import json
import os
import shlex
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REX = os.environ.get("REX_BIN", "rex")
HOST = os.environ.get("REX_MCP_HOST", "127.0.0.1")
PORT = int(os.environ.get("REX_MCP_PORT", "8790"))
TOKEN_FILE = os.path.expanduser(os.environ.get("REX_MCP_TOKEN_FILE", "~/.config/rex-mcp/token"))
LOG = os.path.expanduser(os.environ.get("REX_MCP_LOG", "~/logs/rex-mcp.log"))
PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
MAX_BODY = 1 << 20

INSTRUCTIONS = """Rex is Teddy's terminal multiplexer on his NixOS server. A session has windows,
a window has blocks (panes). Start with list_sessions to see session labels and block IDs.

- Teddy's own panes, and panes running agents (claude, wizard, grok), are his. Read them freely,
  but only type into them when he asks.
- To run something, prefer run_command, which opens a new block and does not steal focus.
  Then read_block on the block ID it returns to see output.
- send_text with submit=true types a line and presses Enter. Interactive shells are fish, so
  use fish syntax there (run_command uses bash). send_keys sends keys such as enter, escape,
  ctrl+c, up, tab.
- Short block IDs (6 hex chars from list_sessions) work, together with the session label."""

STR = {"type": "string"}
SESSION = {"type": "string", "description": "Session label or ID, e.g. agents"}
BLOCK = {"type": "string", "description": "Block ID from list_sessions (short 6-char form is fine)"}

TOOLS = [
    {
        "name": "list_sessions",
        "description": "List Rex sessions and the blocks (panes) in each, with block IDs, labels and windows.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "title": "List Rex sessions"},
    },
    {
        "name": "read_block",
        "description": "Read the screen and recent scrollback of a terminal block. Returns the last `lines` lines.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": SESSION,
                "block": BLOCK,
                "lines": {"type": "integer", "description": "How many trailing lines to return (default 120, max 2000)"},
            },
            "required": ["session", "block"],
        },
        "annotations": {"readOnlyHint": True, "title": "Read a block"},
    },
    {
        "name": "run_command",
        "description": "Run a shell command (bash -lc) in a new Rex block without stealing focus. "
        "With split_from, the block splits that block; otherwise it opens in the session's active window. "
        "The block stays open after the command exits so you can read its output. Returns the new block ID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": SESSION,
                "command": {"type": "string", "description": "Shell command line"},
                "cwd": {"type": "string", "description": "Working directory (default home)"},
                "label": {"type": "string", "description": "Label for the new block"},
                "split_from": {"type": "string", "description": "Optional block ID to split"},
                "direction": {"type": "string", "enum": ["right", "left", "above", "below"]},
            },
            "required": ["session", "command"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "title": "Run a command"},
    },
    {
        "name": "send_text",
        "description": "Type text into a terminal block, optionally pressing Enter after it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": SESSION,
                "block": BLOCK,
                "text": STR,
                "submit": {"type": "boolean", "description": "Press Enter after the text (default true)"},
            },
            "required": ["session", "block", "text"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "title": "Type into a block"},
    },
    {
        "name": "send_keys",
        "description": "Press keys in a terminal block, e.g. [\"ctrl+c\"], [\"enter\"], [\"escape\"], [\"up\", \"enter\"]. Join modifiers with +.",
        "inputSchema": {
            "type": "object",
            "properties": {"session": SESSION, "block": BLOCK, "keys": {"type": "array", "items": STR}},
            "required": ["session", "block", "keys"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "title": "Press keys"},
    },
    {
        "name": "new_session",
        "description": "Create a new Rex session with one shell block.",
        "inputSchema": {
            "type": "object",
            "properties": {"label": STR, "cwd": {"type": "string", "description": "Working directory"}},
            "required": ["label"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False, "title": "New session"},
    },
    {
        "name": "close_block",
        "description": "Close a block, killing whatever runs in it. Only for blocks you opened or Teddy asked to close.",
        "inputSchema": {
            "type": "object",
            "properties": {"session": SESSION, "block": BLOCK},
            "required": ["session", "block"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "title": "Close a block"},
    },
]


class ToolError(Exception):
    pass


def rex(*args, timeout=20):
    try:
        p = subprocess.run([REX, *args], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise ToolError(f"rex {args[0]} timed out after {timeout}s")
    if p.returncode != 0:
        raise ToolError((p.stderr or p.stdout).strip() or f"rex exited {p.returncode}")
    return p.stdout


def need(args, key):
    v = args.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ToolError(f"missing {key}")
    return v.strip()


def list_sessions(_):
    sessions = json.loads(rex("session", "ls", "--json")).get("sessions", [])
    out = []
    for s in sessions:
        label = s.get("label") or s["session_id"]
        out.append(f"## session {label} ({s['session_id'][-6:]})")
        out.append(rex("block", "ls", "-s", s["session_id"]).rstrip())
    return "\n".join(out) or "no sessions"


def read_block(a):
    lines = a.get("lines") or 120
    lines = max(1, min(int(lines), 2000))
    text = rex("capture", "-s", need(a, "session"), "-b", need(a, "block"), "--trim", "--unwrap")
    return "\n".join(text.splitlines()[-lines:]) or "(empty)"


def run_command(a):
    argv = ["run", "-s", need(a, "session"), "--keep-open", "--focus=false", "--json"]
    if a.get("split_from"):
        argv += ["-b", a["split_from"], "--split", a.get("direction") or "below"]
    argv += ["-c", os.path.expanduser(a.get("cwd") or "~")]
    if a.get("label"):
        argv += ["--label", a["label"]]
    argv += ["--", "bash", "-lc", need(a, "command")]
    res = json.loads(rex(*argv))
    ids = res.get("block_ids") or [res.get("block_id")]
    bid = ids[0] if ids and ids[0] else json.dumps(res)
    return f"started in block {bid[-6:] if bid.startswith('block:') else bid}. Read it with read_block."


def send_text(a):
    argv = ["send", "-s", need(a, "session"), "-b", need(a, "block")]
    if a.get("submit", True):
        argv.append("--submit")
    rex(*argv, a.get("text", ""))
    return "sent"


def send_keys(a):
    keys = a.get("keys") or []
    if not keys or not all(isinstance(k, str) and k for k in keys):
        raise ToolError("keys must be a non-empty list of key names")
    # accept tmux-style C-c / M-x as well as rex's ctrl+c
    keys = [("ctrl+" + k[2:] if k[:2] in ("C-", "c-") else "alt+" + k[2:] if k[:2] in ("M-", "m-") else k) for k in keys]
    keys = [k if "[" in k else k.lower() for k in keys]
    rex("send-key", "-s", need(a, "session"), "-b", need(a, "block"), *keys)
    return "sent " + " ".join(keys)


def new_session(a):
    argv = ["new", need(a, "label"), "--json"]
    if a.get("cwd"):
        argv += ["-c", os.path.expanduser(a["cwd"])]
    res = json.loads(rex(*argv))
    blocks = [b[-6:] for w in res.get("initial_windows", []) for b in w.get("block_ids", [])]
    return f"created session {a['label']} ({res.get('session_id', '')[-6:]}), shell block {', '.join(blocks)}"


def close_block(a):
    rex("block", "close", "-s", need(a, "session"), need(a, "block"))
    return "closed"


HANDLERS = {
    "list_sessions": list_sessions,
    "read_block": read_block,
    "run_command": run_command,
    "send_text": send_text,
    "send_keys": send_keys,
    "new_session": new_session,
    "close_block": close_block,
}


def log(msg):
    try:
        with open(LOG, "a") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + msg + "\n")
    except OSError:
        pass


def handle_rpc(msg):
    """Return a JSON-RPC response dict, or None for notifications."""
    mid = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}
    if mid is None:
        return None
    if method == "initialize":
        want = params.get("protocolVersion")
        result = {
            "protocolVersion": want if want in PROTOCOLS else PROTOCOLS[1],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "rex", "version": "0.1.0"},
            "instructions": INSTRUCTIONS,
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        fn = HANDLERS.get(name)
        if fn is None:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
        shown = {k: (v[:80] if isinstance(v, str) else v) for k, v in args.items()}
        try:
            text, err = fn(args), False
        except (ToolError, ValueError) as e:
            text, err = str(e), True
        log(f"call {name} {json.dumps(shown)} {'ERR ' + text[:200] if err else 'ok'}")
        result = {"content": [{"type": "text", "text": text}], "isError": err}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


class Handler(BaseHTTPRequestHandler):
    server_version = "rex-mcp"
    token = ""

    def log_message(self, *a):
        pass

    def authorized(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        if hmac.compare_digest(path.encode(), f"/{self.token}/mcp".encode()):
            return True
        auth = self.headers.get("Authorization", "")
        return path == "/mcp" and hmac.compare_digest(auth.encode(), f"Bearer {self.token}".encode())

    def send(self, code, body=None, ctype="application/json"):
        data = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        self.send_response(code)
        if data:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def deny(self):
        log(f"denied {self.command} from {self.headers.get('X-Forwarded-For') or self.client_address[0]}")
        self.send(404, b"not found", "text/plain")

    def do_GET(self):
        if not self.authorized():
            return self.deny()
        self.send(405, b"use POST", "text/plain")

    def do_DELETE(self):
        if not self.authorized():
            return self.deny()
        self.send(204)

    def do_POST(self):
        if not self.authorized():
            return self.deny()
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self.send(413 if n > MAX_BODY else 400, b"bad length", "text/plain")
        try:
            msg = json.loads(self.rfile.read(n))
        except ValueError:
            return self.send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
        if isinstance(msg, list):
            out = [r for r in (handle_rpc(m) for m in msg if isinstance(m, dict)) if r]
        elif isinstance(msg, dict):
            out = handle_rpc(msg)
        else:
            out = None
        if not out:
            return self.send(202)
        self.send(200, out)


def main():
    try:
        token = open(TOKEN_FILE).read().strip()
    except OSError as e:
        sys.exit(f"no token: {e}")
    if len(token) < 32:
        sys.exit("token too short")
    Handler.token = token
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    log(f"listening on {HOST}:{PORT}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
