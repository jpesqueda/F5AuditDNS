"""Paramiko backup smoke tests: no host, password, or RAW belongs to production."""
from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from f5auditdns.cli import main, parser
from f5auditdns.tmsh_backup import capture_tmsh_ssh


class RejectPolicy:
    pass


class AutoAddPolicy:
    pass


class FakeClient:
    def __init__(self):
        self.calls = []
        self.policy = None
        self.loaded_hostkeys = False
        self.password = None
        self.closed = False

    def load_system_host_keys(self):
        self.loaded_hostkeys = True

    def set_missing_host_key_policy(self, policy):
        self.policy = policy

    def connect(self, **kwargs):
        self.calls.append(('connect', kwargs['hostname'], kwargs['port'], kwargs['username']))
        self.password = kwargs['password']
        assert not kwargs['allow_agent'] and not kwargs['look_for_keys']

    def exec_command(self, command, timeout, get_pty):
        self.calls.append(('exec', command))
        assert not get_pty
        assert timeout == 120
        assert command.startswith("tmsh -q -c 'cd /; list gtm ")
        for unsafe in ('delete ', 'modify ', 'create ', 'save '):
            assert unsafe not in command
        obj = command.split('list gtm ', 1)[1].split(' recursive')[0]
        parts = obj.split()
        kind = parts[0]
        rr = parts[1] if len(parts) > 1 else ''
        data = f'gtm {kind} {rr} /Common/DEMO {{ enabled }}\n'.encode()
        stdout = Mock()
        stdout.read.return_value = data
        stdout.channel.recv_exit_status.return_value = 0
        stderr = Mock()
        stderr.read.return_value = b''
        return Mock(), stdout, stderr

    def close(self):
        self.closed = True


@pytest.fixture
def fake_paramiko(monkeypatch):
    client = FakeClient()
    module = SimpleNamespace(SSHClient=lambda: client, AutoAddPolicy=AutoAddPolicy, RejectPolicy=RejectPolicy)
    monkeypatch.setitem(sys.modules, 'paramiko', module)
    return client


def test_strict_paramiko_default_checks_host_and_reuses_one_connection(tmp_path, fake_paramiko, monkeypatch):
    monkeypatch.setattr('f5auditdns.tmsh_backup.subprocess.run', lambda *a, **k: pytest.fail('ssh.exe must not run'))
    dest = capture_tmsh_ssh('dns01.example.test', 'auditor', tmp_path/'strict',
                            backend='paramiko', password='example-password', include_optional=False)
    assert fake_paramiko.loaded_hostkeys
    assert isinstance(fake_paramiko.policy, RejectPolicy)
    assert len([x for x in fake_paramiko.calls if x[0] == 'connect']) == 1
    assert len([x for x in fake_paramiko.calls if x[0] == 'exec']) == 14
    assert fake_paramiko.closed
    manifest = json.loads((dest/'_tmsh_manifest.json').read_text())
    assert manifest['ssh_backend'] == 'paramiko'
    assert manifest['host_key_verification'] == 'STRICT'
    assert len([x for x in manifest['files'].values() if x['status'] == 'OK']) == 14
    assert 'example-password' not in (dest/'_tmsh_manifest.json').read_text()


def test_insecure_paramiko_skips_host_verification_only_on_explicit_opt_in(tmp_path, fake_paramiko):
    dest = capture_tmsh_ssh('192.0.2.20', 'auditor', tmp_path/'insecure',
                            backend='paramiko', password='example-password', insecure_ssh=True,
                            port=2222, include_optional=False)
    assert not fake_paramiko.loaded_hostkeys
    assert isinstance(fake_paramiko.policy, AutoAddPolicy)
    assert ('connect','192.0.2.20',2222,'auditor') in fake_paramiko.calls
    manifest = json.loads((dest/'_tmsh_manifest.json').read_text())
    assert manifest['ssh_port'] == 2222
    assert manifest['host_key_verification'] == 'DISABLED'


def test_no_password_disclosed_on_authentication_failure(tmp_path, fake_paramiko):
    def fail_connect(**kwargs):
        raise RuntimeError('test dummy: invalid credentials')
    fake_paramiko.connect = fail_connect
    with pytest.raises(ValueError,match='SSH connection failed') as err:
        capture_tmsh_ssh('192.0.2.20', 'auditor', tmp_path/'fail',
                         backend='paramiko', password='example-password', insecure_ssh=True)
    assert 'example-password' not in str(err.value)
    assert fake_paramiko.closed
    assert not (tmp_path/'fail').exists()


def test_reject_invalid_backend_and_unsafe_openssh_hostkey_bypass(tmp_path):
    with pytest.raises(ValueError,match='requires --ssh-backend netmiko or paramiko'):
        capture_tmsh_ssh('192.0.2.20','auditor',tmp_path/'fail', backend='openssh', insecure_ssh=True)
    with pytest.raises(ValueError,match='Unsupported SSH backend'):
        capture_tmsh_ssh('192.0.2.20','auditor',tmp_path/'fail', backend='bad')


def test_cli_defaults_to_netmiko_without_openssh():
    a=parser().parse_args(['backup-tmsh','-ho','192.0.2.20','-u','auditor','-o','test'])
    assert a.ssh_backend == 'netmiko'
    assert a.ssh_port == 22
    assert a.insecure_ssh is False


def test_cli_hidden_password_prompt_and_insecure_flag(monkeypatch, tmp_path, capsys):
    called={}
    monkeypatch.delenv('F5AUDITDNS_SSH_PASSWORD', raising=False)
    monkeypatch.setattr('f5auditdns.cli.getpass.getpass', lambda prompt: 'hidden-demo-password')
    def fake_capture(host, user, output, **kwargs):
        called.update(host=host,user=user,output=output,**kwargs)
        return tmp_path
    monkeypatch.setattr('f5auditdns.tmsh_backup.capture_tmsh_ssh',fake_capture)
    rc=main(['backup-tmsh','-ho','192.0.2.20','-u','auditor','--insecure-ssh',
             '-o',str(tmp_path/'new'), '--ssh-port','2200'])
    assert rc==0
    assert called['password']=='hidden-demo-password'
    assert called['backend']=='netmiko' and called['insecure_ssh']
    assert called['port']==2200
    output=capsys.readouterr()
    assert 'hidden-demo-password' not in (output.out + output.err)
    assert 'VERIFICATION DISABLED' in output.err


def test_cli_environment_password_avoids_prompt(monkeypatch, tmp_path):
    called={}
    monkeypatch.setenv('F5AUDITDNS_SSH_PASSWORD','env-demo-password')
    monkeypatch.setattr('f5auditdns.cli.getpass.getpass', lambda prompt: pytest.fail('prompt should not be called'))
    def fake_capture(*args, **kwargs):
        called.update(kwargs)
        return tmp_path
    monkeypatch.setattr('f5auditdns.tmsh_backup.capture_tmsh_ssh',fake_capture)
    rc=main(['backup-tmsh','-ho','192.0.2.20','-u','auditor','-o',str(tmp_path/'new')])
    assert rc==0 and called['password']=='env-demo-password'
