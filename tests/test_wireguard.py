"""Parser, binary-discovery, and handler tests for the wireguard plugin.

Loads tools.py by path, replaces its subprocess runner with fakes that
feed captured `wg show` output, and asserts the parsed values, Windows
binary discovery, CREATE_NO_WINDOW behavior, and handler JSON contract.
No WireGuard install needed.

Run: pytest  (or python test_parse.py)
"""

import importlib.util
import json
import os
import sys
import types
from unittest.mock import Mock, patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_PATH = os.path.join(ROOT, "tools.py")

spec = importlib.util.spec_from_file_location("wireguard_tools", TOOLS_PATH)
tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tools)

# --- Captured `wg show` output: one active peer ---------------------

SAMPLE_ACTIVE_NAME = "example-tunnel"
SAMPLE_ACTIVE = """interface: example-tunnel
  public key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  private key: (hidden)
  listening port: 51820

peer: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  endpoint: 192.0.2.10:51820
  allowed ips: 10.99.99.2/32
  latest handshake: 1 minute, 25 seconds ago
  transfer: 852.70 MiB received, 3.76 GiB sent
"""

# --- Captured `wg show` output: one peer that has never connected ---

SAMPLE_NEVER = """interface: example-tunnel
  public key: CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
  private key: (hidden)
  listening port: 51820

peer: DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
  allowed ips: 10.99.99.12/32
"""


def make_fake_run(interfaces, show_map):
    """A _run replacement dispatching on the command line."""

    def fake_run(cmd, timeout):
        exe = os.path.basename(cmd[0]).lower()
        if exe == "sc.exe":
            return 0, "        STATE              : 4  RUNNING\n", ""
        if exe in ("powershell", "powershell.exe"):
            assert "-NonInteractive" in cmd, cmd
            return 0, "192.0.2.1/24\n", ""
        if len(cmd) >= 3 and cmd[1] == "show" and cmd[2] == "interfaces":
            return 0, (" ".join(interfaces) + "\n") if interfaces else "", ""
        if len(cmd) >= 3 and cmd[1] == "show":
            out = show_map.get(cmd[2])
            if out is None:
                return 1, "", "Unable to access interface: %s" % cmd[2]
            return 0, out, ""
        return 1, "", "unexpected command: %r" % (cmd,)

    return fake_run


def test_parse_active():
    interface, peers = tools._parse_wg(SAMPLE_ACTIVE)
    assert interface["name"] == SAMPLE_ACTIVE_NAME, interface
    assert interface["listen_port"] == 51820, interface
    assert interface["public_key"] == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    assert len(peers) == 1, peers
    peer = peers[0]
    assert peer["public_key"] == "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
    assert peer["endpoint"] == "192.0.2.10:51820", peer
    assert peer["allowed_ips"] == ["10.99.99.2/32"], peer
    assert peer["latest_handshake"] == "1 minute, 25 seconds ago", peer
    # 852.70 MiB and 3.76 GiB, converted to bytes by the parser.
    assert peer["transfer_rx_bytes"] == 894120755, peer
    assert peer["transfer_tx_bytes"] == 4037269258, peer


def test_parse_never_connected():
    interface, peers = tools._parse_wg(SAMPLE_NEVER)
    assert interface["listen_port"] == 51820, interface
    assert len(peers) == 1, peers
    peer = peers[0]
    assert peer["allowed_ips"] == ["10.99.99.12/32"], peer
    assert "endpoint" not in peer, peer
    assert peer["latest_handshake"] == "never", peer
    assert peer["transfer_rx_bytes"] is None, peer
    assert peer["transfer_tx_bytes"] is None, peer


def test_handlers_auto_discovery():
    fake_wg = r"C:\Program Files\WireGuard\wg.exe"
    with patch.object(tools, "_cfg", side_effect=lambda: dict(tools.DEFAULTS)), \
         patch.object(tools, "_resolve_wg_exe", return_value=(fake_wg, [fake_wg])), \
         patch.object(tools, "_run", side_effect=make_fake_run(
             [SAMPLE_ACTIVE_NAME], {SAMPLE_ACTIVE_NAME: SAMPLE_ACTIVE}
         )):
        status = json.loads(tools.vpn_status_handler({}))
        assert status["ok"] is True, status
        assert status["service_state"] == "Running", status
        assert status["tunnel"]["name"] == SAMPLE_ACTIVE_NAME, status
        assert status["tunnel"]["listen_port"] == 51820, status
        assert status["tunnel"]["address"] == "192.0.2.1/24", status
        assert status["server_public_key"] == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        assert status["peers"][0]["transfer_rx_bytes"] == 894120755, status
        peers = json.loads(tools.vpn_peers_handler({}))
        assert peers["ok"] is True, peers
        assert peers["tunnel"] == SAMPLE_ACTIVE_NAME, peers
        assert peers["peer_count"] == 1, peers
        assert peers["peers"][0]["latest_handshake"] == "1 minute, 25 seconds ago"


def test_handlers_ambiguous_and_missing():
    fake_wg = r"C:\Program Files\WireGuard\wg.exe"
    with patch.object(tools, "_cfg", side_effect=lambda: dict(tools.DEFAULTS)), \
         patch.object(tools, "_resolve_wg_exe", return_value=(fake_wg, [fake_wg])):
        with patch.object(tools, "_run", side_effect=make_fake_run(["wg-a", "wg-b"], {})):
            result = json.loads(tools.vpn_peers_handler({}))
            assert result["ok"] is False, result
            assert result["error"] == "tunnel_ambiguous", result
            assert result["interfaces"] == ["wg-a", "wg-b"], result

        with patch.object(tools, "_run", side_effect=make_fake_run([], {})):
            result = json.loads(tools.vpn_status_handler({}))
            assert result["ok"] is False, result
            assert result["error"] == "no_tunnel", result
            assert result["interfaces"] == [], result


def test_handlers_tunnel_down_does_not_raise():
    fake_wg = r"C:\Program Files\WireGuard\wg.exe"
    cfg_with_tunnel = {**tools.DEFAULTS, "tunnel": "wg-down"}
    with patch.object(tools, "_cfg", side_effect=lambda: dict(cfg_with_tunnel)), \
         patch.object(tools, "_resolve_wg_exe", return_value=(fake_wg, [fake_wg])), \
         patch.object(tools, "_run", side_effect=make_fake_run([], {})):
        status = json.loads(tools.vpn_status_handler({}))
        assert status["ok"] is True, status
        assert status["tunnel_down"] is True, status
        assert status["peers"] == [], status

        peers = json.loads(tools.vpn_peers_handler({}))
        assert peers["ok"] is False, peers
        assert peers["error"] == "tunnel_down", peers


def test_wg_binary_discovery_checks_which_and_program_files():
    pf86 = r"D:\Apps86"
    expected = os.path.join(pf86, "WireGuard", "wg.exe")
    with patch.object(tools.shutil, "which", return_value=None), \
         patch.dict(os.environ, {
             "ProgramFiles": r"D:\MissingPF",
             "ProgramW6432": "",
             "ProgramFiles(x86)": pf86,
             "LOCALAPPDATA": "",
         }, clear=False), \
         patch.object(tools.os.path, "exists", side_effect=lambda p: p == expected):
        resolved, searched = tools._resolve_wg_exe({"wg_path": ""})
    assert resolved == expected
    assert expected in searched

    with patch.object(tools.shutil, "which", return_value=r"C:\Custom\wg.exe"), \
         patch.object(tools.os.path, "exists", side_effect=lambda p: p == r"C:\Custom\wg.exe"):
        resolved_which, _ = tools._resolve_wg_exe({"wg_path": ""})
    assert resolved_which == r"C:\Custom\wg.exe"


def test_sc_and_powershell_binary_discovery_falls_back_to_system32():
    sc_expected = os.path.join(r"C:\Windows", "System32", "sc.exe")
    ps_expected = os.path.join(
        r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    with patch.object(tools.shutil, "which", return_value=None), \
         patch.dict(os.environ, {"SystemRoot": r"C:\Windows", "WINDIR": r"C:\Windows"}, clear=False), \
         patch.object(tools.os.path, "exists", side_effect=lambda p: p in (sc_expected, ps_expected)):
        assert tools._resolve_sc_exe() == sc_expected
        assert tools._resolve_powershell_exe() == ps_expected


def test_run_uses_create_no_window_on_windows():
    completed = Mock(returncode=0, stdout="ok", stderr="")
    with patch.object(tools.sys, "platform", "win32"), \
         patch.object(tools.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
         patch.object(tools.subprocess, "run", return_value=completed) as run_mock:
        rc, out, err = tools._run(["sc.exe", "query", "WireGuardTunnel$wg0"], 15)
    assert (rc, out, err) == (0, "ok", "")
    assert run_mock.call_args.kwargs["creationflags"] == 0x08000000


def test_cfg_reads_hermes_plugin_settings_and_legacy_section():
    fake_cfg = {
        "wireguard": {"tunnel": "legacy-wg", "timeout_seconds": 25},
        "plugins": {
            "entries": {
                "wireguard": {
                    "settings": {
                        "tunnel": "hermes10-wg",
                        "wg_path": r"D:\WireGuard\wg.exe",
                    }
                }
            }
        },
    }
    config_mod = types.ModuleType("hermes_cli.config")
    config_mod.load_config_readonly = lambda: fake_cfg
    cli_pkg = types.ModuleType("hermes_cli")
    cli_pkg.config = config_mod
    with patch.dict(sys.modules, {"hermes_cli": cli_pkg, "hermes_cli.config": config_mod}):
        cfg = tools._cfg()
    assert cfg["tunnel"] == "hermes10-wg"
    assert cfg["wg_path"] == r"D:\WireGuard\wg.exe"
    assert cfg["timeout_seconds"] == 25


def test_rejects_unsafe_tunnel_name_before_shell_or_powershell():
    fake_wg = r"C:\Program Files\WireGuard\wg.exe"
    with patch.object(tools, "_cfg", return_value={
        "wg_path": fake_wg,
        "tunnel": "wg0'; calc.exe; '",
        "service_name": "",
        "timeout_seconds": 15,
    }), patch.object(tools, "_resolve_wg_exe", return_value=(fake_wg, [fake_wg])), \
         patch.object(tools, "_run") as run_mock:
        res = json.loads(tools.vpn_status_handler({}))
    assert res["ok"] is False
    assert res["error"] == "invalid_tunnel_name"
    run_mock.assert_not_called()


def test_register_exposes_vpn_status_and_vpn_peers():
    init_path = os.path.join(ROOT, "__init__.py")
    pkg_name = "wireguard_plugin_test_pkg"
    pkg_spec = importlib.util.spec_from_file_location(
        pkg_name, init_path, submodule_search_locations=[ROOT]
    )
    pkg = importlib.util.module_from_spec(pkg_spec)
    sys.modules[pkg_name] = pkg
    try:
        pkg_spec.loader.exec_module(pkg)
        ctx = Mock()
        pkg.register(ctx)
    finally:
        for key in list(sys.modules):
            if key == pkg_name or key.startswith(pkg_name + "."):
                sys.modules.pop(key, None)
    names = [call.kwargs["name"] for call in ctx.register_tool.call_args_list]
    assert names == ["vpn_status", "vpn_peers"]


def run_all():
    test_parse_active()
    test_parse_never_connected()
    test_handlers_auto_discovery()
    test_handlers_ambiguous_and_missing()
    test_handlers_tunnel_down_does_not_raise()
    test_wg_binary_discovery_checks_which_and_program_files()
    test_sc_and_powershell_binary_discovery_falls_back_to_system32()
    test_run_uses_create_no_window_on_windows()
    test_cfg_reads_hermes_plugin_settings_and_legacy_section()
    test_rejects_unsafe_tunnel_name_before_shell_or_powershell()
    test_register_exposes_vpn_status_and_vpn_peers()


if __name__ == "__main__":
    run_all()
    print("ALL TESTS PASSED")
