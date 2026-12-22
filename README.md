# SSH-Connect

**English** | [Русский](README.ru.md)

MCP server for SSH, Telnet, and serial. One binary. Passwords stay out of the chat.
The process speaks MCP on stdin/stdout; clients start it for you.
`ssh-connect mcp-http` is a separate command that serves the same MCP server
over the network. `ssh-connect ui` is only the saved-hosts page.

## Install and run

Pick an OS. Each block is: download the latest release, put the binary on `PATH`,
paste a stdio config. Asset names match `.github/workflows/release.yml`.

### Linux

```sh
curl -fsSL -o /tmp/ssh-connect.tar.gz \
  https://github.com/Stokerdenver/ssh-connect/releases/latest/download/ssh-connect-x86_64-unknown-linux-gnu.tar.gz
tar -xzf /tmp/ssh-connect.tar.gz -C /tmp
sudo install -m 755 /tmp/ssh-connect /usr/local/bin/ssh-connect
```

```json
{
  "mcpServers": {
    "ssh-connect": { "command": "ssh-connect" }
  }
}
```

### macOS (Apple silicon)

```sh
curl -fsSL -o /tmp/ssh-connect.tar.gz \
  https://github.com/Stokerdenver/ssh-connect/releases/latest/download/ssh-connect-aarch64-apple-darwin.tar.gz
tar -xzf /tmp/ssh-connect.tar.gz -C /tmp
sudo install -m 755 /tmp/ssh-connect /usr/local/bin/ssh-connect
xattr -d com.apple.quarantine /usr/local/bin/ssh-connect 2>/dev/null || true
```

Same JSON as Linux. Intel Macs are not in the release assets — build from source
(`cargo build --release`) or run the Linux notes' "Build" section on that machine.

### Windows

PowerShell:

```powershell
$zip = "$env:TEMP\ssh-connect.zip"
$dir = "$env:LOCALAPPDATA\ssh-connect"
Invoke-WebRequest -Uri "https://github.com/Stokerdenver/ssh-connect/releases/latest/download/ssh-connect-x86_64-pc-windows-msvc.zip" -OutFile $zip
Expand-Archive $zip -DestinationPath $dir -Force
```

```json
{
  "mcpServers": {
    "ssh-connect": {
      "command": "C:\\Users\\YOU\\AppData\\Local\\ssh-connect\\ssh-connect.exe"
    }
  }
}
```

Replace `YOU` with your profile name (the expanded path is `%LOCALAPPDATA%\\ssh-connect\\ssh-connect.exe`). Forward slashes work too.

### Start

No arguments: an MCP client speaking on stdin gets the server; a terminal (or a
double-click) opens the saved-hosts page. Logs go to stderr (`RUST_LOG=info`).

```sh
ssh-connect ui
ssh-connect ui --port 8787
ssh-connect ui --bind 0.0.0.0 --port 8787 --no-browser
```

`--bind` defaults to `127.0.0.1`. `0.0.0.0` (or `::`) listens on every interface.
The page still requires the one-time token printed in the console, and it checks
`Host` / `Origin`. Treat the token as a password — do not publish the port.
Open it by IP (`http://192.168.x.x:8787/#token=…`); a DNS name is rejected so a
rebinding site cannot impersonate the UI. `ui --bind` is still only that page.
It does not speak MCP.

To expose the MCP protocol on a TCP port, use the separate `mcp-http` command.
Loopback may be plain HTTP. Any other address needs TLS:

```sh
ssh-connect mcp-http
export SSHCONNECT_MCP_TOKEN="$(openssl rand -hex 32)"
ssh-connect mcp-http --bind 0.0.0.0 --port 8080 \
  --tls-cert cert.pem --tls-key key.pem
```

The default endpoint is `http://127.0.0.1:8080/mcp`. Token, TLS, and the client
config (URL plus `Authorization: Bearer`) are in
[MCP over the network](#mcp-over-the-network-streamable-http).

Per-client setup (Claude Code, Codex, Zed, VS Code, OpenCode, Cline, …) is under
[MCP clients](#mcp-clients).

## If the client says the server disconnected

A tool error, a dropped SSH session, or a panic inside a tool does not exit the
process: the tool result is an error and the stdio session stays up. Release
builds unwind panics instead of aborting.

By default each stdio process is standalone: its own connection pool and session
registry, and a fast MCP `initialize`. Two chats in the same app (Zed, Codex,
and similar) can each start `ssh-connect` on the same computer. They do not
share sessions, and they do not wait on a cross-process broker.

Pass `--broker` (or set `SSHCONNECT_BROKER=1`) only when you want the legacy
shared broker, for example to share a serial/COM port. `--standalone` and
`--no-broker` force the default. If that optional broker's owner exits, the
other `--broker` processes elect a new owner and keep their stdio sessions.
Sessions that lived in the old owner are closed.

This process itself still exits when *its* client closes stdin, or when the OS
kills it. Nothing inside the binary can survive `SIGKILL`; that client has to
start it again.

> Fork of [mixelpixx/SSH-Connect](https://github.com/mixelpixx/SSH-Connect) (MIT).
> This fork adds a local web UI for saved hosts, an authenticated Streamable HTTP
> listener (`ssh-connect mcp-http`), keeps passwords out of the chat, and
> fixes the security problems listed below. The original speaks MCP only on
> stdio and has no hosts page. Everything else — all 38 tools, the skills
> and the agents — works as in the original.

## What this fork changes

### Web UI for saved hosts

Run `ssh-connect ui` or double-click `ssh-connect.exe`. A page opens in your browser
where you add, edit and delete hosts — name, address, port, user, password **or** private
key (+ passphrase), enable password for network gear, a description for the agent — and
check each one with **Test connection**.

- The agent sees only host names. It calls `list_hosts`, then `ssh_connect {host: "qa1"}`
  or `connect {name: "switch"}`; `login` / `enable` use the stored passwords on their own.
- Passwords are stored in the **Windows Credential Manager** (on other systems in
  `~/.ssh-connect/secrets.json`, mode 0600) and are read by the server itself. They never
  pass through the model, the chat or the LLM provider.
- Changes apply immediately, without restarting the MCP client: the server re-reads the
  host list on every call.
- The page listens on `127.0.0.1` by default (see `--bind`), on a chosen or random
  port, and requires the per-run token from the link printed in the console. It checks
  `Host` / `Origin`, sends a strict Content-Security-Policy, and can set or delete
  secrets but never display them.

Details: [Saved hosts and the web UI](#saved-hosts-and-the-web-ui).

### Network MCP (Streamable HTTP)

The original server speaks MCP only on stdio: the client launches the binary.
This fork adds `ssh-connect mcp-http`, a separate command that serves the same
MCP server over Streamable HTTP so a client on another machine can connect.
The listener requires a bearer token. Plain HTTP is accepted only on a loopback
address; any other bind address refuses to start unless you pass a TLS
certificate and key.

`ssh-connect ui --bind` is unchanged. It is still only the saved-hosts page and
its JSON API (`/api/state`, save, delete, test, settings). It does not speak
MCP, even when `--bind 0.0.0.0` listens on every interface. Use `mcp-http` for
the protocol.

Details: [MCP over the network](#mcp-over-the-network-streamable-http).

### Security fixes

| Problem in the original | Fix in this fork |
|---|---|
| File-transfer tools (`ssh_upload_file`, `ssh_download_file`, `ubuntu_website_deployment`, `upload_config`, `download_config`, `switch_backup_config.save_to`) read and wrote **any** local path. A prompt-injected agent could upload `~/.ssh` to an arbitrary host or drop a file into the Windows Startup folder. | Local paths are confined to one transfer folder (`~/ssh-connect-files` by default). `..` and symlinks/junctions leading outside it are refused. |
| Host keys: `ssh_connect` accepted any key by default and the interactive `connect` never checked them, so passwords could be intercepted by a man in the middle. | Trust-on-first-use is on by default for both paths. A changed key is refused and can be reset in the UI. |
| `connect {name, host}` took the stored password of `name` and sent it to an address chosen by the agent. | Saved hosts are pinned: address, port and protocol cannot be overridden, and stored secrets are used only for the saved user. |
| `hosts.toml` was read from the current directory, so a cloned repository could redirect saved host names to other addresses. | The host list lives only in `~/.ssh-connect/` (or wherever `SSHCONNECT_HOSTS` points). |
| Passwords could only be passed as tool arguments, i.e. through the model and the chat history. | Passwords are kept in the OS credential store; `list_hosts` reports only whether one is saved. |
| Shell injection through tool parameters: `chmod` mode, crontab user, `journalctl` unit, kill signal, nginx site name (path traversal under `sudo cp`), MySQL database name, health-check domains. | All of them are quoted or validated; the nginx temp file is created with `mktemp`. |
| The broker named pipe / socket accepted any local account, and whoever created it first received every forwarded tool call. | The peer must run as the same OS user; remote pipe clients are rejected; the Unix socket is `0600`. |

**Known limitations.** The `rsa` crate advisory RUSTSEC-2023-0071 has no upstream fix —
prefer ed25519 keys. ssh-agent identities are offered to whatever host you connect to.
Your MCP client's per-call approval is still the main safeguard: do not set this server
to "always allow".

## About the server

A Rust [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server for
remote server administration and interactive network-device / console management over
**SSH, Telnet, and Serial**, with a set of bundled skills and agents. One binary covers
two kinds of work:

- **Server operations** — Linux/Ubuntu administration (nginx, SSL/certbot, UFW,
  packages, deployment, systemd, MySQL/MariaDB, Redis, Docker, logs, processes, files,
  cron). Each command runs on its own SSH channel and reports an exit code; file
  transfer uses SFTP; trust-on-first-use host-key checking is on by default.
- **Interactive console** — prompt-aware management of switches, routers, and consoles
  over SSH (PTY), Telnet, and Serial, with pagination handling, enable/login flows, and
  fleet commands. By default each MCP client gets its own process and sessions.
  `--broker` is optional sharing of live sessions and serial ports.

Built on the `rmcp` MCP SDK. SSH is pure Rust via `russh` (no OpenSSL/C dependency).

**Download:** prebuilt binaries for Linux, macOS, and Windows are on the
[Releases page](https://github.com/Stokerdenver/ssh-connect/releases/latest) — no Rust
toolchain required to run them.

## Two interaction models, one server

| Goal | Tool family | Connect with | Run with |
|------|-------------|--------------|----------|
| Linux/VPS administration with exit codes | server-ops | `ssh_connect` | `ssh_exec`, `vps_*`, `ubuntu_*` |
| Switches, routers, consoles, serial | interactive console | `connect` | `run_command`, `enable`, `login`, etc. |

Both families run in one process. By default that process belongs to one MCP
client.

## Tools

- **Session / discovery (interactive):** `connect`, `disconnect`, `list_sessions`,
  `list_com_ports`, `list_hosts`
- **Interactive command:** `run_command`, `run_commands`, `enable`, `login`,
  `expect_send`, `run_on_fleet`, `upload_config`, `download_config`
- **Switch convenience:** `switch_backup_config`, `switch_network_diagnostics`
- **SSH server-ops:** `ssh_connect`, `ssh_exec`, `ssh_upload_file`, `ssh_download_file`,
  `ssh_list_files`, `ssh_disconnect`
- **VPS / Ubuntu:** `vps_system_stats`, `vps_logs`, `vps_process`, `vps_file_read`,
  `vps_file_ops`, `vps_cron`, `ubuntu_service_control`, `vps_nginx_config`,
  `ubuntu_nginx_control`, `ubuntu_update_packages`, `ubuntu_ssl_certificate`,
  `ubuntu_website_deployment`, `ubuntu_ufw_firewall`, `ubuntu_mysql`, `vps_redis`,
  `vps_docker`, `vps_health_check`

On timeout, `ssh_exec` (and the `vps_*`/`ubuntu_*` tools) return an error and make a
best-effort attempt to terminate the remote command. The attempt is not guaranteed —
OpenSSH may ignore a signal on a non-PTY exec channel. `ubuntu_update_packages`,
`ubuntu_ssl_certificate`, and `vps_docker` accept an optional `timeoutMs`. For
operations that can run for minutes, run them detached and poll a log file rather than
relying on a long timeout (see the `vps-management` skill).

## Skills (`skills/`)

- **switch-management** — operational guidance for switches/routers: vendor idioms,
  pagination, enable/config, saving, fleet operations, firmware upgrades, console-to-SSH
  setup.
- **vps-management** — safe-change discipline and standard workflows (patch + reboot,
  SSL/certbot troubleshooting, service recovery, long-running-operation polling).
- **vps-health-report** — a standardized HTML server health report (plus JSON sidecar
  and delta), driven by `vps_health_check`.
- **health-report** — a standardized HTML network-device health report (plus JSON
  sidecar).

## Agents (`.claude/agents/`)

`vps-troubleshooter`, `switch-config-auditor`, `deployment-runner`,
`fleet-health-reporter`, `vps-health-reporter`.

## Build

Requires a recent stable Rust toolchain. Rust dependencies (including `rmcp = "1.8"`
from crates.io) are fetched by Cargo.

```sh
cargo build --release
# Binary: target/release/ssh-connect  (ssh-connect.exe on Windows)
```

Windows and macOS need no system packages. On **Linux**, the `serialport` crate
(used for `list_com_ports` and serial console access) needs `libudev` at build time:

```sh
sudo apt-get install -y libudev-dev pkg-config   # Debian/Ubuntu
```

Prefer not to build from source? Prebuilt binaries for Linux, macOS, and Windows are
attached to every tagged release on the
[Releases page](https://github.com/Stokerdenver/ssh-connect/releases/latest) (produced by
the `release` GitHub Actions workflow).

## MCP over the network (Streamable HTTP)

`ssh-connect mcp-http` serves MCP on a TCP port using the current Streamable HTTP
transport: one URL, and `POST` / `GET` / `DELETE` on `/mcp`. It is a separate
command from `ssh-connect ui`. The hosts page and its `/api` JSON stay on `ui`.
They do not speak MCP, including when `ui --bind 0.0.0.0` listens on every
interface.

You start this process yourself and leave it running. An MCP client does not
launch the binary. That is the difference from stdio, where the client starts
`ssh-connect` and speaks JSON-RPC on stdin/stdout, with no port and no token.

By default `mcp-http` does not join the stdio broker. Each HTTP MCP session
gets its own connection pool and session registry, so two HTTP clients can
`connect` the same session name and disconnect independently. Pass `--broker`
only if you want those HTTP sessions to share state and join the optional
stdio broker.

### Start

Loopback may use plain HTTP. The default listen address is `127.0.0.1` and the
default port is `8080`. `ui` picks a free port instead, because an HTTP client
is configured once and needs a stable URL:

```sh
ssh-connect mcp-http
ssh-connect mcp-http --bind 127.0.0.1 --port 8080
```

If you omit the token, a random one is printed once on stderr. Set it yourself
so the client config does not change on every start. Put it in the environment:
a `--token` argument is visible in the process list.

```sh
export SSHCONNECT_MCP_TOKEN="$(openssl rand -hex 32)"
ssh-connect mcp-http --bind 127.0.0.1 --port 8080
```

`--token` is the same secret when you cannot set the variable. `--host` is an
alias of `--bind`.

Any bind address that is not loopback (`127.0.0.1`, `::1`, and the rest of
`127.0.0.0/8`) refuses to start unless you pass a certificate and an unencrypted
PEM private key. The binary does not create a certificate. Point the flags at
files you already have:

```sh
ssh-connect mcp-http \
  --bind 0.0.0.0 --port 8080 \
  --tls-cert /etc/ssh-connect/cert.pem \
  --tls-key /etc/ssh-connect/key.pem
```

A certificate you issue yourself, for a LAN address, is enough. The key stays
unencrypted. Example with OpenSSL:

```sh
umask 077
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -keyout mcp-key.pem -out mcp-cert.pem \
  -subj "/CN=ssh-connect" \
  -addext "subjectAltName=IP:192.168.1.10,IP:127.0.0.1"
export SSHCONNECT_MCP_TOKEN="$(openssl rand -hex 32)"
ssh-connect mcp-http --bind 0.0.0.0 --port 8080 \
  --tls-cert mcp-cert.pem --tls-key mcp-key.pem
```

The path is always `/mcp`:

- loopback, no TLS: `http://127.0.0.1:8080/mcp`
- TLS: `https://<ip>:8080/mcp`

Use an IP address in the URL, or `localhost` on loopback. A DNS name is
rejected. The server checks `Host` (and `Origin`, when a browser sends one) the
same way the hosts page does, so a rebinding site cannot satisfy the check.

### Client configuration

The client needs the URL and a bearer token. It does not get a `command` to
launch.

```json
{
  "mcpServers": {
    "ssh-connect": {
      "type": "http",
      "url": "https://192.168.1.10:8080/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```

On loopback without TLS the URL is `http://127.0.0.1:8080/mcp`. The header name
is `Authorization` and the value is `Bearer`, one space, then the token. The
token is not accepted in the query string.

VS Code uses the same shape under `servers` with `"type": "http"`. The stdio
entries later in this README use `"command"` instead of `"url"` and `"headers"`.

### Security

The token is a password. Whoever has it can open SSH sessions and run commands
as the user who started `ssh-connect`, including hosts whose passwords are
already saved. Do not publish the port, and do not put the listener on a
network you do not trust.

- Prefer `SSHCONNECT_MCP_TOKEN`. `--token` is copied into the process list.
- Plain HTTP exists only for loopback. `0.0.0.0`, `::`, and any other address
  exit at startup when `--tls-cert` and `--tls-key` are missing. The two flags
  are required together. The key is an unencrypted PEM (PKCS#8 or PKCS#1).
- TLS uses the certificate and key you pass. There is no built-in self-signed
  certificate.
- The listener speaks HTTP/1.1. TLS ALPN advertises only `http/1.1`, so
  clients fall back from HTTP/2.

## MCP clients

Claude Code:

```sh
claude mcp add ssh-connect --scope user -- /path/to/ssh-connect/target/release/ssh-connect
```

Or in an MCP settings file:

```json
{
  "mcpServers": {
    "ssh-connect": {
      "command": "/path/to/ssh-connect/target/release/ssh-connect"
    }
  }
}
```

The server speaks MCP over stdio; all logging goes to stderr (set `RUST_LOG=info`).
For a client on another machine, start `ssh-connect mcp-http`
and use a URL plus `Authorization` instead of `command`. See
[MCP over the network](#mcp-over-the-network-streamable-http).

In the examples below, replace the path with the location of your binary. On Windows
point at `ssh-connect.exe` and escape backslashes in JSON
(`"C:\\Tools\\ssh-connect\\ssh-connect.exe"`) or use forward slashes. Several
clients (say, VS Code and OpenCode, or two chats in Zed / Codex) can run at
once: each default `ssh-connect` process is independent. Use `"args": ["--broker"]`
only when those clients must share one serial port or the same live sessions.

### Zed

Zed (Zed Code) reads MCP servers from `context_servers` in `settings.json`
(`~/.config/zed/settings.json` on Linux, `~/Library/Application Support/Zed/settings.json`
on macOS, `%APPDATA%\\Zed\\settings.json` on Windows):

```json
{
  "context_servers": {
    "ssh-connect": {
      "source": "custom",
      "command": "ssh-connect",
      "args": [],
      "env": {}
    }
  }
}
```

On Windows set `command` to the full path of `ssh-connect.exe`.

### Codex

The Codex CLI reads `~/.codex/config.toml`:

```toml
[mcp_servers.ssh-connect]
command = "ssh-connect"
```

### VS Code

**GitHub Copilot (agent mode).** Add the server for the current workspace in
`.vscode/mcp.json` (note the top-level key is `servers`, not `mcpServers`):

```json
{
  "servers": {
    "ssh-connect": {
      "type": "stdio",
      "command": "/path/to/ssh-connect",
      "env": { "RUST_LOG": "info" }
    }
  }
}
```

For all workspaces, run **MCP: Open User Configuration** from the Command Palette and add
the same entry, or register it from a terminal:

```sh
code --add-mcp "{\"name\":\"ssh-connect\",\"command\":\"/path/to/ssh-connect\"}"
```

Then open Copilot Chat, switch to **Agent** mode and enable the `ssh-connect` tools in the
tools picker. **MCP: List Servers** shows status and output logs.

**Claude Code extension.** The extension uses the same configuration as the CLI, so the
`claude mcp add ...` command above is enough. For a project-scoped server, commit a
`.mcp.json` at the repository root with the `mcpServers` block shown above.

**Cline.** Click the **MCP Servers** icon in the Cline panel → **Configure** →
**Configure MCP Servers**; this opens `cline_mcp_settings.json`:

```json
{
  "mcpServers": {
    "ssh-connect": {
      "command": "/path/to/ssh-connect",
      "args": [],
      "env": {},
      "disabled": false,
      "alwaysAllow": []
    }
  }
}
```

Keep `alwaysAllow` empty (or list read-only tools such as `list_hosts`,
`list_sessions`, `vps_system_stats` only) so that every state-changing command needs your
approval.

**Roo Code.** Same `mcpServers` format — globally via the MCP settings in the Roo panel
(**Edit Global MCP**), or per project in `.roo/mcp.json`.

**Continue.** Create `.continue/mcpServers/ssh-connect.yaml` in the workspace (MCP tools
are available in Agent mode):

```yaml
name: SSH-Connect
version: 0.0.1
schema: v1
mcpServers:
  - name: ssh-connect
    command: /path/to/ssh-connect
    args: []
```

### OpenCode

Add a `local` server under the `mcp` key in `opencode.json` — project-level at the
repository root, or global in `~/.config/opencode/opencode.json`. `command` is an
**array** (binary plus arguments):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "ssh-connect": {
      "type": "local",
      "command": ["/path/to/ssh-connect"],
      "enabled": true,
      "timeout": 10000,
      "environment": { "RUST_LOG": "info" }
    }
  }
}
```

Run `opencode mcp list` to check that the server is connected. The tools appear as
`ssh-connect_<tool>`; you can restrict them per agent with the `tools` / `permission`
sections of the config (for example, set destructive tools to `"ask"`).

### OpenClaw

OpenClaw reads MCP servers from the `mcp.servers` block of `~/.openclaw/openclaw.json`
(JSON5):

```json5
{
  mcp: {
    servers: {
      "ssh-connect": {
        command: "/path/to/ssh-connect",
        args: [],
        env: { RUST_LOG: "info" },
      },
    },
  },
}
```

Restart the gateway after editing, then check with `openclaw mcp list` /
`openclaw mcp show ssh-connect`. The same block can be edited from the Control UI
(`/settings/mcp`). OpenClaw is often reachable from messengers, so think about who can
talk to the agent: SSH-Connect can change remote systems, and saved hosts give it
credentials without asking. Restrict the agent with `toolFilter` (include/exclude
lists), or register a separate read-only set of hosts.

### Using it

Once connected, ask the agent in plain language, e.g. *"List saved hosts and show disk
and memory usage on web-01"* or *"Back up the running config of core-sw-01"*. Add
servers in `ssh-connect ui` first (see below) so the agent never needs passwords in chat.
The bundled `skills/` are plain Markdown — clients without native skill support can
still use them as context or as custom instructions/rules.

## Saved hosts and the web UI

Run `ssh-connect ui` (or just double-click `ssh-connect.exe`) to open a local page for
managing saved hosts: name, address, port, user, password **or** private key (+ passphrase),
enable password for network gear, description for the agent, and a "test connection"
button. By default the page listens on `127.0.0.1` (pass `--bind 0.0.0.0 --port 8787`
to listen on every interface) and every request needs the per-run token in the link
printed to the console. On a non-loopback bind the token is a network password: do not
publish the port, and open the page by IP — DNS names fail the `Host` check.
That listener is still only this page. Network MCP is `ssh-connect mcp-http`.

- Hosts live in `~/.ssh-connect/hosts.toml` (`%USERPROFILE%\.ssh-connect\hosts.toml`),
  never in the current directory. The server re-reads it on every call, so a host added
  in the UI is usable immediately — no MCP client restart.
- Passwords, passphrases and enable passwords go to the **Windows Credential Manager**
  (`ssh-connect:<kind>:<host>` generic credentials) — elsewhere to
  `~/.ssh-connect/secrets.json` (0600). The page can set or delete them, never read them.
- The agent calls `list_hosts`, then `ssh_connect {host: "<name>"}` or
  `connect {name: "<name>"}`; `login`/`enable` take the stored secrets when `password` is
  omitted. Secrets never pass through the model, the chat or the broker pipe.
- A saved host is **pinned**: its address, port and protocol cannot be overridden by tool
  arguments, and its stored secrets are only used for its own user — so a prompt-injected
  agent cannot send them elsewhere.

### Quick launch on Windows

The page gets a new port and access token on every start, so it cannot be bookmarked —
launch it from a shortcut instead and the browser opens with the right link.

**Start-menu shortcut with a hotkey.** Run once in PowerShell (adjust `$exe`):

```powershell
$exe = "C:\Tools\ssh-connect\ssh-connect.exe"
$lnk = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\SSH-Connect.lnk"
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$s.TargetPath       = $exe
$s.Arguments        = "ui"
$s.WorkingDirectory = Split-Path $exe
$s.Description      = "SSH-Connect — saved hosts"
$s.Hotkey           = "CTRL+ALT+S"
$s.WindowStyle      = 7          # start the console minimized; only the browser shows
$s.Save()
```

Then open the UI with **Ctrl+Alt+S**, from Start (type `SSH-Connect`), or pin the
shortcut to the taskbar (right-click it in Start → Pin to taskbar). Keep the minimized
console running while you use the page; stop it with the "Остановить интерфейс" link at
the bottom of the page or by closing the console. If the hotkey is taken, pick another
(e.g. `"CTRL+ALT+H"`) and run the script again.

**PowerShell command.** Add to your profile (`notepad $PROFILE`):

```powershell
function sshui { & "C:\Tools\ssh-connect\ssh-connect.exe" ui }
```

Every new PowerShell window then opens the UI with `sshui`.

## Configuration

- **Inventory:** managed by `ssh-connect ui`, or edit `~/.ssh-connect/hosts.toml` by hand
  (see `hosts.example.toml`). Override the path with `SSHCONNECT_HOSTS`.
- **Secrets via env (optional):** for host `core-sw-01`, `SSHCONNECT_CORE_SW_01_PASSWORD`
  (name upper-cased, non-alphanumerics collapsed to `_`) overrides the stored password;
  `_PASSPHRASE`, `_ENABLE_PASSWORD`, `_USERNAME`, `_HOST`, `_PORT`, `_KEY_PATH` work the same.
- **Host-key checking (both SSH paths):** trust-on-first-use against
  `~/.ssh-connect/known_hosts` **by default** — the first key seen is recorded, a later
  mismatch is refused. Reset a reinstalled device's key in the UI ("Забыть ключ хоста").
  Turn off in the UI settings or with `SSHCONNECT_HOST_KEY_CHECK=off`.
- **Transfer folder:** tools that read or write local files (`ssh_upload_file`,
  `ssh_download_file`, `ubuntu_website_deployment`, `upload_config`, `download_config`,
  `switch_backup_config.save_to`) only work inside one folder — `~/ssh-connect-files` by
  default, changeable in the UI or with `SSHCONNECT_TRANSFER_DIR`. Relative paths resolve
  inside it; `..` and links leading outside are refused.
- **SSH client config:** resolution is delegated to the local OpenSSH client — both
  connect tools run `ssh -G <host>` and use the HostName, User, Port and IdentityFile it
  reports, so `Host`/`Match` blocks, `Include`s, wildcards, percent tokens,
  canonicalization and OpenSSH's own defaults (User = the local account, Port 22) all
  behave exactly as they do for `ssh` itself. Explicit arguments and `hosts.toml` entries
  still win. With no `ssh` on PATH, only the local account name is inferred.
- **ssh-agent:** identities held by the agent are offered after any password and key file.
  On Unix the socket comes from `SSH_AUTH_SOCK`; on Windows the OpenSSH named pipe
  (`\\.\pipe\openssh-ssh-agent`) is used when that variable is unset. Pass
  `useAgent: false` (`use_agent` on `connect`) to force a specific credential instead.
  RSA identities are signed with the strongest hash the server advertises, so agent auth
  also works against OpenSSH 8.8+, which rejects SHA-1 `ssh-rsa`.

## Multi-session stdio and the optional broker

Default `ssh-connect` is standalone. Each MCP client starts its own process with
its own `ConnectionPool` and `SessionManager`. Parallel chats on one computer
do not contend for a named pipe or Unix socket, and `initialize` does not wait
on another process.

`--broker` (or `SSHCONNECT_BROKER=1`) restores the shared broker. The first
`--broker` instance becomes the owner of a per-machine rendezvous endpoint — a
named pipe (`\\.\pipe\ssh-connect-broker-v1`) on Windows, or a Unix domain
socket under `$XDG_RUNTIME_DIR` (falling back to the temp dir) on Linux/macOS —
and holds the live connections and COM ports. Later `--broker` instances act as
proxies that forward `tools/call` to the owner, so a session opened in one
client is usable from another and two clients cannot collide on the same serial
port. Tool schemas are served locally by every instance. Handshake and election
time out instead of hanging. On a platform with neither transport, each
instance is a standalone owner.

Before attaching as a proxy, an instance checks that the endpoint is served by the same
OS user (Windows: the pipe server's token SID; Unix: `SO_PEERCRED`), so another account
cannot squat the well-known name and receive forwarded tool calls.

If the owner process exits, each proxy notices the dropped link and elects again
without leaving its stdio session, so those MCP clients stay connected. One of them
becomes the new owner (or attaches to one that already did). Live SSH/serial sessions
were in the old process and are gone — open them again.

## Tests

```sh
cargo test --bin ssh-connect
```

Unit tests cover the telnet IAC parser, prompt/ANSI output handling, the host inventory,
`ssh -G` alias resolution, serial-port probing, the legacy SSH algorithm set, UI bind
checks, and OS-specific UI copy. Standalone instances are checked in parallel
(isolated sessions, fast `initialize`). Streamable HTTP is checked end to end
with two concurrent sessions. Optional broker election is still checked
in-process: a proxy becomes the owner when the previous owner exits.

## License

MIT — see [LICENSE](LICENSE).
