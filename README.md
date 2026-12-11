![banner](docs/banner.jpg)

# wireguard — a Hermes plugin for a local WireGuard server

Read-only status and peer list for a WireGuard server running on the
same Windows machine as Hermes. The plugin asks `wg.exe` what the
tunnel is doing and reports it. It never changes anything.

## What it does

Two tools, both read-only:

- **`vpn_status`** — the full picture: the tunnel service state
  (Running / Stopped / NotFound), the tunnel name, its IPv4
  address/prefix, its listen port, the server public key, and one
  entry per peer with allowed IPs, latest handshake (or `never`), and
  transfer totals in bytes.
- **`vpn_peers`** — just the peer list, for a quick "who is on the
  VPN / who has keys" answer.

A peer whose handshake reads `never` has not connected since the
tunnel started (or ever), and its transfer totals come back null.

## Requirements

- Windows (`platforms: [windows]`), with **WireGuard for Windows** installed
  (the plugin runs `wg.exe`, `sc.exe`, and one non-interactive PowerShell
  adapter lookup with `CREATE_NO_WINDOW`, so no console flashes in Hermes
  Desktop).
- Hermes Agent 0.21.3 or later (including Hermes Agent 1.0+).
- The tunnel's Windows service is the one WireGuard creates for a
  tunnel, named `WireGuardTunnel$<tunnel>`.

## Install (Hermes Agent 1.0+)

Install from the Hermes Plugin Catalog / Hermes Market:

```powershell
hermes plugins install wireguard --enable
```

Or open the Hermes Market install link in Hermes Desktop:
`hermes://plugin/install?name=wireguard`

For manual / local installs:

1. Copy this plugin folder into `%LOCALAPPDATA%\hermes\plugins\wireguard`
   (or `<HERMES_HOME>\plugins\wireguard`).
2. Run `hermes plugins enable wireguard` (or add `wireguard` to
   `plugins.enabled` in `config.yaml`).

With no further configuration, the plugin automatically locates `wg.exe` (via
`PATH`, `%ProgramFiles%\WireGuard\wg.exe`, `%ProgramFiles(x86)%\WireGuard\wg.exe`,
and `%LOCALAPPDATA%\Programs\WireGuard\wg.exe`) and discovers the tunnel on its
own when the machine has exactly one WireGuard interface (`wg show interfaces`).
If the machine has zero interfaces, or more than one, the tools return a
structured error saying so instead of guessing.

## Configuration (optional)

On Hermes 1.0+, configure the plugin with the terminal editor or Hermes Desktop
**Settings → Plugins**:

```powershell
hermes plugins config wireguard
```

Available `config_schema` settings (`plugins.entries.wireguard.settings`):

- `tunnel` — WireGuard tunnel/interface name (auto-discovered when blank and
  exactly one tunnel exists).
- `wg_path` — explicit path to `wg.exe` (auto-discovered when blank).
- `service_name` — Windows service override (default: `WireGuardTunnel$<tunnel>`).
- `timeout_seconds` — per-command timeout in seconds (`1–120`, default: `15`).

A legacy top-level `wireguard:` block in `config.yaml` also continues to work:

```yaml
wireguard:
  tunnel: "example-tunnel"
  wg_path: "C:\\Program Files\\WireGuard\\wg.exe"
  service_name: "WireGuardTunnel$example-tunnel"
  timeout_seconds: 15
```

## Security

- The plugin never opens the tunnel configuration file and never asks
  `wg` for private key material. Plain `wg show` prints the interface
  private key as `(hidden)`, and that is the only form the plugin
  calls.
- Tool output carries public keys and IP addresses only. Both are
  identifiers the VPN itself exchanges in the clear during handshakes.
- There is no mutating surface at all: no service start or stop, no
  config writes, no peer changes. The worst a bug can do is produce a
  wrong status answer.
- Handlers return structured JSON results (including coded failures
  such as `wg_exe_missing`, `no_tunnel`, and `tunnel_ambiguous`) and
  never raise into the agent loop.

## Scope of v1

Reporting only. Adding or removing peers, generating client
configurations, and starting or stopping the tunnel are deliberately
out of scope: changing who can reach a network is a perimeter change
and belongs behind an explicit human decision, not a chat tool.
