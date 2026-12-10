"""Handlers for the wireguard plugin.

v1 is read-only by construction: the only external commands are
`wg.exe show ...`, `sc.exe query <service>`, and one PowerShell adapter
lookup. The plugin never opens the tunnel configuration file and never
asks wg for private key material (`wg show` prints the interface
private key as "(hidden)" on its own).

Handlers return JSON strings and never raise, per the fail-soft pattern
used by Hermes tool plugins.
"""

import json
import os
import re
import shutil
import subprocess
import sys

PLUGIN_ID = "wireguard"
DEFAULT_WG_PATH = r"C:\Program Files\WireGuard\wg.exe"

DEFAULTS = {
    # "" means auto-discover via PATH and standard WireGuard Windows install paths.
    "wg_path": "",
    # "" means: no tunnel configured. The tunnel is then auto-discovered
    # with `wg show interfaces` when exactly one interface exists.
    "tunnel": "",
    # "" means: derive from the tunnel as "WireGuardTunnel$<tunnel>",
    # which is the service name WireGuard for Windows creates.
    "service_name": "",
    "timeout_seconds": 15,
}

_UNITS = {"B": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4}
_TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_$.-]{0,255}$")


def _cfg():
    cfg = dict(DEFAULTS)
    try:
        from hermes_cli.config import load_config_readonly

        raw = load_config_readonly() or {}
        # Legacy top-level `wireguard:` section first (lowest precedence).
        legacy = raw.get("wireguard")
        if isinstance(legacy, dict):
            _merge_section(cfg, legacy)
        # Hermes 1.0 `hermes plugins config wireguard` settings take precedence.
        entries = ((raw.get("plugins") or {}).get("entries") or {})
        entry = entries.get(PLUGIN_ID) or {}
        for subkey in ("config", "settings"):
            section = entry.get(subkey)
            if isinstance(section, dict):
                _merge_section(cfg, section)
    except Exception:  # noqa: BLE001 - config is optional; defaults apply
        pass
    try:
        timeout = int(cfg["timeout_seconds"])
    except (TypeError, ValueError):
        timeout = DEFAULTS["timeout_seconds"]
    cfg["timeout_seconds"] = max(1, min(120, timeout))
    for key in ("wg_path", "tunnel", "service_name"):
        cfg[key] = str(cfg.get(key) or "").strip()
    return cfg


def _merge_section(cfg, section):
    for key in DEFAULTS:
        if key in section and section[key] is not None:
            cfg[key] = section[key]
    if not cfg.get("wg_path") and section.get("wg_exe"):
        cfg["wg_path"] = section["wg_exe"]


def _wg_candidates():
    """Return candidate paths for WireGuard's wg.exe on Windows."""
    candidates = []
    for name in ("wg.exe", "wg"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for env_key, sub in (
        ("ProgramFiles", ("WireGuard", "wg.exe")),
        ("ProgramW6432", ("WireGuard", "wg.exe")),
        ("ProgramFiles(x86)", ("WireGuard", "wg.exe")),
        ("LOCALAPPDATA", ("Programs", "WireGuard", "wg.exe")),
    ):
        base = os.environ.get(env_key, "").strip()
        if base:
            candidates.append(os.path.join(base, *sub))
    candidates.append(DEFAULT_WG_PATH)
    seen = set()
    unique = []
    for path in candidates:
        norm = os.path.normcase(os.path.normpath(path))
        if norm not in seen:
            seen.add(norm)
            unique.append(path)
    return unique


def _resolve_wg_exe(cfg):
    """Resolve wg.exe path; returns (resolved_path, searched_paths)."""
    explicit = (cfg.get("wg_path") or "").strip()
    if explicit:
        expanded = os.path.expanduser(os.path.expandvars(explicit))
        if os.path.exists(expanded):
            return expanded, [expanded]
        return None, [expanded]
    searched = _wg_candidates()
    for candidate in searched:
        if os.path.exists(candidate):
            return candidate, searched
    return None, searched


def _resolve_sc_exe():
    """Resolve sc.exe safely under packaged Windows environments."""
    found = shutil.which("sc.exe")
    if found:
        return found
    for env_key in ("SystemRoot", "WINDIR"):
        root = os.environ.get(env_key, "").strip()
        if root:
            candidate = os.path.join(root, "System32", "sc.exe")
            if os.path.exists(candidate):
                return candidate
    return "sc.exe"


def _resolve_powershell_exe():
    """Resolve powershell.exe safely under packaged Windows environments."""
    for name in ("powershell.exe", "powershell"):
        found = shutil.which(name)
        if found:
            return found
    for env_key in ("SystemRoot", "WINDIR"):
        root = os.environ.get(env_key, "").strip()
        if root:
            candidate = os.path.join(
                root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
            )
            if os.path.exists(candidate):
                return candidate
    return "powershell.exe"


def _subprocess_creationflags():
    """Suppress console window flashes when spawned from Hermes Desktop on Windows."""
    if sys.platform == "win32":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


def _run(cmd, timeout):
    """Run a local command; return (rc, stdout, stderr)."""
    try:
        kwargs = {}
        flags = _subprocess_creationflags()
        if flags:
            kwargs["creationflags"] = flags
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ss" % timeout
    except FileNotFoundError:
        return 127, "", "NOT FOUND: %s" % cmd[0]
    except Exception as e:  # noqa: BLE001
        return 127, "", "EXEC ERROR: %s" % e


def _ok(payload):
    return json.dumps({"success": True, "ok": True, **payload})


def _fail(code, **extra):
    return json.dumps({"success": False, "ok": False, "error": code, **extra})


def _resolve_tunnel(cfg):
    """Pick the tunnel to report on.

    Returns (tunnel_name, None) on success, or (None, fail_json) when no
    tunnel is configured and auto-discovery cannot pick exactly one.
    Mutates cfg to fill in the resolved wg_path and derived service name.
    """
    wg_exe, searched = _resolve_wg_exe(cfg)
    if not wg_exe:
        return None, _fail(
            "wg_exe_missing",
            path=cfg.get("wg_path") or DEFAULT_WG_PATH,
            searched=searched,
            hint=(
                "Install WireGuard for Windows or set wg_path via "
                "'hermes plugins config wireguard'."
            ),
        )
    cfg["wg_path"] = wg_exe

    tunnel = (cfg.get("tunnel") or "").strip()
    if not tunnel:
        rc, out, err = _run(
            [wg_exe, "show", "interfaces"], cfg["timeout_seconds"]
        )
        if rc == 124:
            return None, _fail("wg_timeout")
        if rc != 0:
            return None, _fail(
                "wg_error", detail=((out + err).strip()[:300] or "wg show failed")
            )
        names = out.split()
        if len(names) == 1:
            tunnel = names[0]
        elif not names:
            return None, _fail(
                "no_tunnel",
                interfaces=[],
                hint=(
                    "No WireGuard interfaces found. Create a tunnel in "
                    "WireGuard for Windows, or set tunnel via "
                    "'hermes plugins config wireguard'."
                ),
            )
        else:
            return None, _fail(
                "tunnel_ambiguous",
                interfaces=names,
                hint=(
                    "More than one WireGuard interface exists. Set tunnel via "
                    "'hermes plugins config wireguard' to pick one."
                ),
            )
    if not _TUNNEL_NAME_RE.fullmatch(tunnel):
        return None, _fail("invalid_tunnel_name", tunnel=tunnel)
    cfg["tunnel"] = tunnel
    service_name = (cfg.get("service_name") or "").strip()
    if not service_name:
        service_name = "WireGuardTunnel$" + tunnel
    if not _SERVICE_NAME_RE.fullmatch(service_name):
        return None, _fail("invalid_service_name", service_name=service_name)
    cfg["service_name"] = service_name
    return tunnel, None


def _service_state(cfg):
    """Running / Stopped / NotFound for the tunnel's Windows service."""
    rc, out, err = _run(
        [_resolve_sc_exe(), "query", cfg["service_name"]], cfg["timeout_seconds"]
    )
    text = out + err
    if "1060" in text or "FAILED" in text:
        return "NotFound"
    m = re.search(r"STATE\s*:\s*\d+\s+(\w+)", text)
    if m:
        state = m.group(1).upper()
        if state == "RUNNING":
            return "Running"
        return "Stopped"
    return "Unknown"


def _tunnel_address(cfg):
    """IPv4 address/prefix of the tunnel adapter (for example
    '192.0.2.1/24'), or None when it cannot be read."""
    escaped_tunnel = cfg["tunnel"].replace("'", "''")
    ps = (
        "(Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv4 "
        "| Select-Object -First 1 "
        "| ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength })"
        % escaped_tunnel
    )
    rc, out, _ = _run(
        [_resolve_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", ps],
        cfg["timeout_seconds"],
    )
    if rc == 0:
        value = out.strip().splitlines()
        if value and re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", value[0].strip()):
            return value[0].strip()
    return None


def _to_bytes(amount, unit):
    try:
        return int(round(float(amount) * _UNITS[unit]))
    except (ValueError, KeyError):
        return None


def _parse_wg(text):
    """Parse `wg show` text into (interface_dict, peers_list)."""
    interface = {}
    peers = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("interface:"):
            current = interface
            interface["name"] = line.split(":", 1)[1].strip()
        elif line.startswith("peer:"):
            current = {}
            peers.append(current)
            current["public_key"] = line.split(":", 1)[1].strip()
        elif current is not None and ":" in line:
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip()
            if key == "public key":
                current["public_key"] = value
            elif key == "listening port":
                try:
                    current["listen_port"] = int(value)
                except ValueError:
                    current["listen_port"] = value
            elif key == "endpoint":
                current["endpoint"] = value
            elif key == "allowed ips":
                current["allowed_ips"] = [v.strip() for v in value.split(",")]
            elif key == "latest handshake":
                current["latest_handshake"] = value
            elif key == "transfer":
                m = re.match(
                    r"([\d.]+)\s*(\w+)\s+received,\s*([\d.]+)\s*(\w+)\s+sent", value
                )
                if m:
                    current["transfer_rx_bytes"] = _to_bytes(m.group(1), m.group(2))
                    current["transfer_tx_bytes"] = _to_bytes(m.group(3), m.group(4))
    for peer in peers:
        peer.setdefault("latest_handshake", "never")
        peer.setdefault("transfer_rx_bytes", None)
        peer.setdefault("transfer_tx_bytes", None)
    return interface, peers


def _collect(cfg):
    """Run wg show for cfg's tunnel and parse it.

    Returns ((interface, peers), None) on success, (None, (out, err))
    when wg ran but failed (tunnel down), or a _fail JSON string for
    errors that are reported as-is.
    """
    wg_exe, searched = _resolve_wg_exe(cfg)
    if not wg_exe:
        return _fail(
            "wg_exe_missing",
            path=cfg.get("wg_path") or DEFAULT_WG_PATH,
            searched=searched,
        )
    rc, out, err = _run(
        [wg_exe, "show", cfg["tunnel"]], cfg["timeout_seconds"]
    )
    if rc == 124:
        return _fail("wg_timeout")
    if rc != 0:
        return None, (out, err)
    try:
        return _parse_wg(out), None
    except Exception:  # noqa: BLE001
        return _fail("parse_error", raw=out[:500])


def vpn_status_handler(params=None, **kwargs):
    cfg = _cfg()
    tunnel, fail = _resolve_tunnel(cfg)
    if fail is not None:
        return fail
    service_state = _service_state(cfg)
    if service_state == "NotFound":
        return _ok(
            {
                "service_state": "NotFound",
                "tunnel": {"name": cfg["tunnel"]},
                "peers": [],
                "note": "The WireGuard tunnel service is not installed on this machine.",
            }
        )
    collected = _collect(cfg)
    if isinstance(collected, str):
        return collected
    parsed, failure = collected
    if failure is not None:
        out, err = failure
        return _ok(
            {
                "service_state": service_state,
                "tunnel_down": True,
                "tunnel": {"name": cfg["tunnel"]},
                "peers": [],
                "detail": ((out + err).strip()[:300] or "wg show failed"),
            }
        )
    interface, peers = parsed
    return _ok(
        {
            "service_state": service_state,
            "tunnel": {
                "name": interface.get("name", cfg["tunnel"]),
                "address": _tunnel_address(cfg),
                "listen_port": interface.get("listen_port"),
            },
            "server_public_key": interface.get("public_key"),
            "peers": peers,
        }
    )


def vpn_peers_handler(params=None, **kwargs):
    cfg = _cfg()
    tunnel, fail = _resolve_tunnel(cfg)
    if fail is not None:
        return fail
    collected = _collect(cfg)
    if isinstance(collected, str):
        return collected
    parsed, failure = collected
    if failure is not None:
        out, err = failure
        return _fail(
            "tunnel_down",
            detail=((out + err).strip()[:300] or "wg show failed"),
        )
    _interface, peers = parsed
    return _ok({"tunnel": cfg["tunnel"], "peer_count": len(peers), "peers": peers})
