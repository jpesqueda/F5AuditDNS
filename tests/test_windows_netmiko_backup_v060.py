"""Windows-friendly Netmiko read-only TMSH capture: simulated devices only."""
from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest

from f5auditdns.cli import main, parser
from f5auditdns.tmsh_backup import capture_tmsh_ssh


class FakeNetmiko:
    def __init__(self, prompt="auditor@f5:~$", failure=None):
        self.prompt = prompt
        self.connection = None
        self.commands = []
        self.disconnected = False
        self.failure = failure

    def find_prompt(self):
        return self.prompt

    def send_command(self, command, **kwargs):
        self.commands.append((command, kwargs))
        assert kwargs.get("read_timeout") == 120
        if self.failure:
            raise RuntimeError("dummy SSH error")
        if command == "cd /":
            return ""
        assert "list gtm " in command
        for mutation in ("modify cli preference", "delete gtm", "create gtm", "save sys"):
            assert mutation not in command
        kindstr = command.split("list gtm ", 1)[1].split(" recursive all-properties", 1)[0]
        kind, *rest = kindstr.split()
        rr = rest[0] if rest else ""
        return f"gtm {kind} {rr} /Common/demo {{ enabled }}\n"

    def disconnect(self):
        self.disconnected = True


@pytest.fixture
def fake_netmiko(monkeypatch):
    device = FakeNetmiko()
    def connect(**kwargs):
        device.connection = kwargs
        return device
    monkeypatch.setitem(sys.modules, "netmiko", SimpleNamespace(ConnectHandler=connect))
    monkeypatch.setattr("f5auditdns.tmsh_backup.subprocess.run", lambda *a, **k: pytest.fail("OpenSSH must not run"))
    return device


def test_windows_netmiko_default_strict_one_ssh_session(tmp_path, fake_netmiko):
    dest = capture_tmsh_ssh("192.0.2.10", "auditor", tmp_path / "capture",
                            password="demo-secret", include_optional=False)
    assert fake_netmiko.connection["device_type"] == "terminal_server"
    assert fake_netmiko.connection["ssh_strict"] is True
    assert fake_netmiko.connection["system_host_keys"] is True
    assert fake_netmiko.connection["fast_cli"] is False
    assert fake_netmiko.connection["use_keys"] is False
    assert len(fake_netmiko.commands) == 14
    assert fake_netmiko.disconnected
    assert all(cmd.startswith("tmsh -q -c 'cd /; list gtm ") for cmd, _ in fake_netmiko.commands)
    data = json.loads((dest / "_tmsh_manifest.json").read_text(encoding="utf-8"))
    assert data["ssh_backend"] == "netmiko"
    assert data["ssh_shell"] == "bash"
    assert data["host_key_verification"] == "STRICT"
    assert len([entry for entry in data["files"].values() if entry["status"] == "OK"]) == 14
    assert "demo-secret" not in (dest / "_tmsh_manifest.json").read_text(encoding="utf-8")


def test_netmiko_insecure_tmsh_prompt_no_persistent_cli_changes(tmp_path, fake_netmiko):
    fake_netmiko.prompt = "auditor@(lab-f5)(tmos)#"
    dest = capture_tmsh_ssh("192.0.2.10", "auditor", tmp_path / "capture",
                            password="demo-secret", insecure_ssh=True,
                            port=2222, include_optional=False)
    assert fake_netmiko.connection["ssh_strict"] is False
    assert fake_netmiko.connection["system_host_keys"] is False
    assert fake_netmiko.connection["port"] == 2222
    assert fake_netmiko.commands[0][0] == "cd /"
    assert len(fake_netmiko.commands) == 15
    assert all(x[0].startswith("list gtm ") for x in fake_netmiko.commands[1:])
    assert fake_netmiko.disconnected
    data = json.loads((dest / "_tmsh_manifest.json").read_text(encoding="utf-8"))
    assert data["host_key_verification"] == "DISABLED"
    assert data["ssh_shell"] == "tmsh"


def test_force_tmsh_when_prompt_detection_unavailable(tmp_path, fake_netmiko):
    fake_netmiko.prompt = "unknown#"
    dest = capture_tmsh_ssh("192.0.2.10", "auditor", tmp_path / "capture",
                            password="demo-secret", ssh_shell="tmsh", include_optional=False)
    assert fake_netmiko.commands[0][0] == "cd /"
    assert len(fake_netmiko.commands) == 15
    assert dest.is_dir()


def test_netmiko_connection_failure_no_output_folder(tmp_path, monkeypatch):
    def fail_connect(**kwargs):
        raise RuntimeError("dummy sensitive auth error")
    monkeypatch.setitem(sys.modules, "netmiko", SimpleNamespace(ConnectHandler=fail_connect))
    path = tmp_path / "capture"
    with pytest.raises(ValueError, match="SSH connection failed") as err:
        capture_tmsh_ssh("192.0.2.10", "auditor", path, password="demo-secret")
    assert "demo-secret" not in str(err.value)
    assert not path.exists()


def test_netmiko_commands_fail_closed_and_disconnect(tmp_path, fake_netmiko):
    fake_netmiko.failure = True
    with pytest.raises(ValueError, match="No valid TMSH definitions collected"):
        capture_tmsh_ssh("192.0.2.10", "auditor", tmp_path / "capture",
                         password="demo-secret", include_optional=False)
    assert fake_netmiko.disconnected
    assert json.loads((tmp_path / "capture" / "_tmsh_manifest.json").read_text())["ssh_backend"] == "netmiko"


def test_cli_password_prompt_netmiko_default(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("F5AUDITDNS_SSH_PASSWORD", raising=False)
    monkeypatch.setattr("f5auditdns.cli.getpass.getpass", lambda prompt: "demo-secret")
    call = {}
    def fake_capture(*a, **kw):
        call.update(kw)
        return tmp_path
    monkeypatch.setattr("f5auditdns.tmsh_backup.capture_tmsh_ssh", fake_capture)
    a = parser().parse_args(["backup-tmsh", "-ho", "192.0.2.10", "-u", "auditor", "-o", str(tmp_path/"new")])
    assert a.ssh_backend == "netmiko" and a.ssh_shell == "auto"
    assert main(["backup-tmsh", "-ho", "192.0.2.10", "-u", "auditor", "-o", str(tmp_path/"new"), "--insecure-ssh"]) == 0
    assert call["password"] == "demo-secret" and call["backend"] == "netmiko"
    assert call["ssh_shell"] == "auto" and call["insecure_ssh"] is True
    out = capsys.readouterr()
    assert "VERIFICATION DISABLED" in out.err
    assert "demo-secret" not in out.out + out.err
