# grok-rex

A Grok Build plugin that lets Grok drive [Rex](https://www.superlogical.com/rex): open tabs and splits, run commands in them, read other panes. It's the Grok version of what `rex skill setup` does for Claude and Codex, and it reads its guide from your installed `rex`, so it doesn't go stale.

```sh
grok plugin marketplace add teddytennant/grok-rex
grok plugin install rex --trust
```

Needs `rex` on PATH. Then ask Grok to "split a pane below and tail the log", or run `/rex`.

`bot/` has a small MCP server that gives Grok Bot the same control over a machine's Rex sessions. Run `bot/rex-mcp.service`, put a token in `~/.config/rex-mcp/token`, expose port 8790 over HTTPS (e.g. `tailscale funnel`), and add it in Grok Bot as a custom connector with `Authorization: Bearer <token>`.
