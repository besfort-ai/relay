# Connect an AI client

The relay speaks MCP over stdin and stdout. Any MCP client that starts local
servers can use it.

This page is for the relay alone: it runs on the same computer as your AI client, and the client starts it. With a
Besfort server, the client [connects to the server](https://github.com/besfort-ai/besfort/blob/main/docs/ai-clients.md)
instead.

The computer has to reach your firewall, in the office or over your VPN. The firewall only answers the
address you entered under [Trusted Hosts](fortigate-setup.md#2-rest-api-admin). When your computer comes
with another address, for example over the VPN, enter that one too.

## Claude Desktop

Settings > Developer > Edit Config opens `claude_desktop_config.json`. Add:

```json
{
  "mcpServers": {
    "besfort": {
      "command": "/usr/local/bin/besfort",
      "args": ["mcp"]
    }
  }
}
```

Use the absolute path to the binary. Claude Desktop does not read your shell
profile, so a bare `besfort` is not found. With the [start guide](start.md) it is in `/usr/local/bin`, and
on Windows it is `"C:\\Program Files\\Besfort\\besfort.exe"`. Built with Go, it is in `$(go env GOPATH)/bin`,
commonly `~/go/bin`.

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

No tools? [What to look at](problems.md#the-ai-client-shows-no-tools)

## Claude Code

```sh
claude mcp add besfort -- /usr/local/bin/besfort mcp
```

`claude mcp list` should say "Connected". On Linux, with the token in `FGT_KEY`, start `claude` in the
terminal where you entered it. In another one the relay has no token and does not start.

## Local models

Goose, LM Studio and Cline start local MCP servers the same way: command
`besfort`, argument `mcp`. The review is computed by the relay, so a 27B to
32B model is enough to explain it.

## Where things are

| What | macOS | Linux | Windows |
|---|---|---|---|
| Config | `~/Library/Application Support/besfort/relay/config.json` | `~/.config/besfort/relay/config.json`, for root `/etc/besfort/relay/config.json` | `%LocalAppData%\Besfort\relay\config.json` |
| Audit file | `audit.jsonl` next to the config | same | same |
| Relay log | Claude Desktop's MCP log (stderr) | the log of your AI client, for the service the journal | Claude Desktop's MCP log (stderr), for the service `relay.log` next to its config |

On Windows this is the config of the person who starts Claude Desktop. The service that connects to a
Besfort server has its own in `%ProgramData%\Besfort\relay`, which only Administrators can open. Older
versions used that one for everybody. If yours is still there, `besfort check` says how to copy it.

See the last calls at any time: `besfort audit`. [More about it](problems.md#the-record-of-calls)
