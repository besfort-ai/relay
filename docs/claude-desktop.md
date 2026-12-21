# Connect an AI client

The relay speaks MCP over stdin and stdout. Any MCP client that starts local
servers can use it.

## Claude Desktop

Settings > Developer > Edit Config opens `claude_desktop_config.json`. Add:

```json
{
  "mcpServers": {
    "besfort": {
      "command": "/Users/you/go/bin/besfort",
      "args": ["mcp"]
    }
  }
}
```

Use the absolute path to the binary. Claude Desktop does not read your shell
profile, so a bare `besfort` is not found. `go install ./cmd/besfort`
puts it in `$(go env GOPATH)/bin`, commonly `~/go/bin`.

Add `"--config", "/path/to/config.json"` before `"mcp"` if the config is not in
the default place. The config file is at `~/Library/Application Support/Claude/claude_desktop_config.json`
on macOS.

Claude Desktop reads the config only when the app starts. Quit it completely
(Cmd+Q, not just close the window) and open it again. The tools appear under
the plug icon.

Claude Desktop starts the relay with a minimal environment: `PATH` is
`/usr/bin:/bin:/usr/sbin:/sbin`, there is no shell profile and the working
directory is `/`. The relay works with that, including a token stored in the
macOS Keychain. Keep the config, pin and token references as absolute or
Keychain-based, and do not rely on environment variables from your shell.

### Check it works

Ask:

- "Show the system status."
- "Review my firewall."
- "Which policies have no hits?"
- "Which VPN tunnels are down?"

Then run `besfort audit verify`. Each call is in the audit file, and
calls from Claude Desktop show the client as `claude-ai` with its version.

## Claude Code

```sh
claude mcp add besfort -- /Users/you/go/bin/besfort mcp
```

## Local models

Goose, LM Studio and Cline start local MCP servers the same way: command
`besfort`, argument `mcp`. The review is computed by the relay, so a 27B to
32B model is enough to explain it.

## Where things are

| What | macOS | Linux (root) | Windows |
|---|---|---|---|
| Config | `~/Library/Application Support/besfort/relay/config.json` | `/etc/besfort/relay/config.json` | `%ProgramData%\Besfort\relay\config.json` |
| Audit file | `audit.jsonl` next to the config | same | same |
| Relay log | Claude Desktop's MCP log (stderr) | journal | Claude Desktop's MCP log (stderr) |

Check the audit file at any time: `besfort audit verify`.
