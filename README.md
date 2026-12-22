# mcp-client-link

A small Windows service for WinServers VPS customers who want to manage their own server with their own AI
assistant (Claude, ChatGPT) over MCP.

**You don't need to download anything from here.** You connect from the Claude app or ChatGPT. When you enable AI access,
WinServers installs this service on your server, or your order page gives you one PowerShell line that installs it. The
code is published here so you can see exactly what runs on your server and check that the file there is this code (compare
its sha256 with a release, see "Build and verify").

You add the WinServers connector (`https://mcp.winservers.net`) to your assistant and sign in with your WinServers
account. Your assistant's requests go through the WinServers relay to this service on your server. The service runs a
command **only** if it comes with a grant signed by the WinServers access server for **your** order and **this**
machine. The relay cannot make one, and neither can anyone who takes over the relay.

This repository is the full source code of the service. Releases are built from it by GitHub Actions, carry a
SLSA build provenance attestation, and the build is reproducible byte for byte, so you can check that the program on
your server is exactly this code.

## What runs on your server

| File (next to `client-link.exe`) | What |
|---|---|
| `config.json` | `{"relay_url": "wss://mcp.winservers.net/link", "node_id": 123, "billing_system": "billing-winservers", "customer": "1000", "order_id": "2000"}`, optional `"read_only": true` and `"read_paths": ["C:\\Jonny5", ...]`. All other fields are required. A grant is accepted only if its `node_id`, `billing_system`, `customer` and `order_id` are exactly these. |
| `device.key` | This machine's Ed25519 key (32-byte seed). Created on first run; readable only by SYSTEM and Administrators. |
| `client-link.log` | Log of connections and commands (id, tool, grant id, customer). Command output is not logged. |

The service makes one outgoing WSS connection to `relay_url`. It opens no ports.

Stop it any time: `client-link.exe stop` (or `sc stop ClientLink`).

Remove it, in PowerShell as administrator in the service's folder:

```
.\client-link.exe stop
.\client-link.exe uninstall
```

Run `stop` first: up to version 2.2.0 `uninstall` does not stop a running service, it stays connected until a stop or a
reboot. Later versions stop it themselves. The folder is not deleted; delete it yourself afterwards.

## Tools (run as LocalSystem)

| tool | args | result |
|---|---|---|
| `run_powershell` | `script` (up to 256 KB), `timeout_s` (default 120, max 600) | `exit_code`, `stdout`, `stderr` (up to 1 MB each, `*_truncated` flags), `timed_out`, `duration_ms` |
| `read_file` | `path` (absolute), `offset`, `length` (up to 5 MB) | `data_b64`, `size`, `eof` |
| `read_log` | `path` (optional), `lines` (1..2000, default 200), `contains` (optional, case ignored) | with a path: the last lines as plain `text` (UTF-8, UTF-16 and the system ANSI code page are recognised), `encoding`, `older_lines_not_shown`; only the last 8 MB of a bigger file are searched. Without a path: `folders` and `files` (.log and .txt, newest first, up to 100) |
| `write_file` | `path`, `data_b64` (up to 5 MB), `offset` or `append` | `written`, `size`; `offset` 0 without `append` replaces the file |
| `list_dir` | `path` | `entries` (up to 5000: name, dir, size, modified) |
| `server_info` | none | OS, build, uptime, CPU, RAM, disks, sessions (`quser`), `time_zone`, `now_utc`, `cpu_load_pct`, `mem_used_pct`, `top_cpu` and `top_mem` (5 processes each; CPU measured over 1 s, % of the whole machine) |
| `read_event_log` | `log` (System, Application, Setup, TerminalServices-LocalSessionManager/Operational, WindowsUpdateClient/Operational, TaskScheduler/Operational; default System), `hours` (1..720, default 24), `level` (critical, error, warning, info: that level and more severe), `ids` (up to 20), `max_events` (1..500, default 100) | newest events up to the limit, oldest first: `time_utc`, `id`, `level`, `source`, `message` (up to 600 characters) |
| `list_processes` | `name` (optional, `*` wildcards; letters, digits, space, `._-`) | `name`, `pid`, `parent_pid`, `session`, `started_utc`, `cpu_s`, `mem_mb`, `path`, `command_line` (up to 400 characters) |

`read_event_log` and `list_processes` run fixed scripts compiled into the binary; their arguments enter the script
only as integers or allow-listed names, so they cannot run other code.

### Read-only

A command runs read-only if **either** `config.json` has `"read_only": true` **or** its grant has `"scope":"read"` (you
opened a Read-only session). The stricter one wins: a Full access session cannot lift `"read_only": true`. Then the service:

- refuses `run_powershell` and `write_file` (error `read_only` because of `config.json`, `session_read_only` because of the
  session);
- lets `read_file`, `read_log` and `list_dir` open only files and folders inside `read_paths` (error `not_allowed`
  otherwise). With no `read_paths` in `config.json` only MetaTrader 4/5 log folders are open: `logs`, `MQL5\Logs` and
  `MQL4\Logs` of each terminal in the user profiles (`AppData\Roaming\MetaQuotes\Terminal`) and of terminals installed one
  level below `C:\`, `C:\Program Files` and `C:\Program Files (x86)`. A log folder that is a junction or symlink is left
  out. Terminal settings, saved accounts and expert advisor files stay closed. `"read_paths": []` opens nothing. Logs can
  contain account numbers and orders. The check uses the path Windows reports for the already opened handle
  (`GetFinalPathNameByHandle`), so junctions, symlinks, 8.3 names and `..` cannot lead outside, and network paths are
  refused. `read_paths` also limits file reading in full mode if set, but there `run_powershell` can read anything;
- leaves command lines out of `list_processes`, since they often carry passwords or API keys;
- with `"read_only": true`, tells the relay `"mode":"read"` and `read_paths` in its hello, so the relay can answer early and show the model which
  folders it may read.

Only an administrator of this machine can change `config.json`; restart the service after editing it. Every tool still
needs a valid grant.

The script is passed with `-EncodedCommand`, never pasted into a command line. On timeout or when the relay
connection drops, the whole process tree is killed (`taskkill /T`). At most 2 commands run at once; more get `busy`.
Unknown argument fields are rejected.

## Grants

Every command carries a grant: `grant` is base64url of a JSON object, `sig` is base64url of an Ed25519 signature over
`"infra-link-grant-v1\n" + <grant bytes>`.

```json
{"billing_system":"billing-winservers","customer":"1000","exp":1766070300,"grant_id":"g-…","iat":1766070000,
 "link_key_fp":"<sha256 hex of this machine's public key>","node_id":123,"order_id":"2000","scope":"shell","v":1}
```

The service refuses the command unless all of these hold:

- the signature verifies with a key compiled into the binary from [grant_keys.txt](grant_keys.txt) (`go:embed`;
  nothing at run time can add a key);
- `v` is 1, `scope` is `shell` (full access) or `read` (read-only, see above), no unknown fields;
- `link_key_fp` is this machine's key;
- `node_id`, `billing_system`, `customer`, `order_id` equal the values in `config.json`;
- the grant lives at most 300 s and has not expired (60 s clock skew allowed).

Being rolled out: the WinServers access server will issue a grant only while you have an open session approved in
your billing account (passkey sign-in, 30 minutes by default, up to 4 hours), which you can close early.

## Protocol

```
client-link -> {"type":"hello","device_pub":<base64url>,"version":"2","os":..,"hostname":..}
relay       -> {"type":"challenge","nonce":<base64url, 32 bytes>}
client-link -> {"type":"auth","sig":<Ed25519 over "infra-link-device-v1\n" + nonce>}
relay       -> {"type":"ready"}
relay       -> {"type":"exec","id":..,"grant":..,"sig":..,"tool":..,"args":{..}}
client-link -> {"type":"result","id":..,"data":{..}} | {"type":"error","id":..,"code":..,"message":..}
```

Error codes: `bad_grant`, `busy`, `bad_args`, `unknown_tool`, `io`, `start_failed`, `run_failed`, `not_allowed`,
`read_only`, `session_read_only`. WebSocket ping every
20 s, reconnect after 1-30 s.

## Commands

```
client-link.exe pubkey     # prints this machine's public key and its fingerprint
client-link.exe install | start | stop | restart | uninstall
client-link.exe run        # in the console, for debugging
client-link.exe version
```

## Build and verify

```bash
go test -race ./...
GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -o client-link.exe .   # Go 1.22.2
sha256sum client-link.exe
```

Use the official Go 1.22.2 from https://go.dev/dl/ (Linux distribution packages of Go, for example Ubuntu's, are
patched and give different bytes). The same Go and the same commit give the same bytes: v2.0.0 rebuilt this way gives
`59481dba287b25d02239f333ac9d9e1a7f5bee14e872b9693d2954f8d83f1fbf`. Compare the sha256 with the one in the release notes
and with `Get-FileHash C:\InfraLink\client-link.exe` on your server. Check that a release binary was built here:

```bash
gh attestation verify client-link.exe --repo winserversnet/mcp-client-link
```

Tests on Linux run scripts with `sh` instead of PowerShell.

## License

Apache License 2.0, see [LICENSE](LICENSE). Security issues: [SECURITY.md](SECURITY.md).
