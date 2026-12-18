import io
import json
import os
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from windows_expert import cli
from windows_expert.execution import MAX_SCRIPT_BYTES, result


@pytest.fixture
def setup(tmp_path, monkeypatch):
    hosts = tmp_path / "hosts.toml"
    hosts.write_text('[hosts.lab]\nhostname = "windows.example.test"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    audit = tmp_path / "windows-infrastructure-expert" / "audit.jsonl"

    def remote(alias, host, script, timeout, *, request_id):
        response = result("success", alias, request_id)
        response["output"] = ["remote sensitive value"]
        return response

    execute = Mock(side_effect=remote)
    monkeypatch.setattr(cli, "execute", execute)
    return ["--inventory", str(hosts)], execute, audit


def test_list_hosts_uses_no_network(setup, capsys) -> None:
    args, execute, audit = setup
    assert cli.main([*args, "hosts"]) == 0
    stdout, stderr = capsys.readouterr()
    response = json.loads(stdout)
    assert response["output"] == [{"alias": "lab", "hostname": "windows.example.test"}]
    assert stderr == ""
    assert json.loads(audit.read_text())["operation"] == "hosts"
    execute.assert_not_called()


@pytest.mark.parametrize("source", ["argv", "file", "stdin"])
def test_passes_literal_script_and_audits_only_hash(setup, capsys, tmp_path, monkeypatch, source) -> None:
    args, execute, audit = setup
    sentinel = tmp_path / "local-execution-marker"
    script = f'$foo = "Hello — 😀 $(touch {sentinel})"\r\n$foo'
    if source == "file":
        path = tmp_path / "script.ps1"
        path.write_bytes(script.encode("utf-8-sig"))
        command = ["--file", str(path)]
    elif source == "stdin":
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(script.encode("utf-8"))))
        command = ["--stdin"]
    else:
        command = [script]
    assert cli.main([*args, "exec", "lab", "--timeout", "15", *command]) == 0
    assert not sentinel.exists()
    assert execute.call_args.args[2:] == (script, 15)
    response = json.loads(capsys.readouterr().out)
    text = audit.read_text(encoding="ascii")
    started, done = [json.loads(line) for line in text.splitlines()]
    assert "local-execution-marker" not in text
    assert "remote sensitive value" not in text
    assert started["status"] == "started"
    assert done["status"] == "success"
    assert done["request_id"] == response["request_id"] == started["request_id"]
    assert done["identity"]["uid"] == os.geteuid()
    assert done["command_sha256"] == sha256(script.encode("utf-8")).hexdigest()
    assert done["timestamp"].endswith("+00:00")
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600
    assert stat.S_IMODE(audit.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize("command", [
    ["exec", "unknown", "Get-Date"],
    ["exec", "lab"],
    ["exec", "lab", "script-secret", "--stdin"],
    ["exec", "lab", "--timeout", "script-secret", "Get-Date"],
    ["exec", "lab", "--timeout", "601", "Get-Date"],
    ["exec", "lab", "--timeout", "15", "--unrecognized"],
    ["exec", "lab", "--timeout", "15", "Get-Date", "Get-Service"],
    ["exec", "lab", "--file", "/nonexistent/script-secret"],
    ["invalid"],
])
def test_bad_arguments_are_json_and_no_remote_calls(setup, capsys, command) -> None:
    args, execute, _ = setup
    assert cli.main([*args, *command]) == 2
    stdout, stderr = capsys.readouterr()
    assert json.loads(stdout)["status"] == "configuration_error"
    assert "script-secret" not in stdout + stderr
    execute.assert_not_called()


def test_rejects_oversized_stdin(setup, capsys, monkeypatch) -> None:
    args, execute, _ = setup
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"x" * (MAX_SCRIPT_BYTES + 1))))
    assert cli.main([*args, "exec", "lab", "--stdin"]) == 2
    assert "256 KiB" in capsys.readouterr().err
    execute.assert_not_called()


@pytest.mark.parametrize(("arguments", "script"), [
    (["--timeout", "15", "--", "-literal"], "-literal"),
    (["--timeout", "15", "-42"], "-42"),
    (["Get-Date", "--timeout", "15"], "Get-Date"),
])
def test_accepts_literal_argument_around_timeout(setup, arguments, script) -> None:
    args, execute, _ = setup
    assert cli.main([*args, "exec", "lab", *arguments]) == 0
    assert execute.call_args.args[2:] == (script, 15)


@pytest.mark.parametrize("unsafe", ["symlink", "hardlink", "public"])
def test_unsafe_audit_blocks_execution(setup, capsys, tmp_path, unsafe) -> None:
    args, execute, audit = setup
    audit.parent.mkdir(mode=0o700)
    if unsafe == "public":
        audit.touch(mode=0o644)
        audit.chmod(0o644)
    else:
        other = tmp_path / "other"
        other.touch(mode=0o600)
        if unsafe == "symlink":
            audit.symlink_to(other)
        else:
            audit.hardlink_to(other)
    assert cli.main([*args, "exec", "lab", "Get-Date"]) == 6
    assert json.loads(capsys.readouterr().out)["status"] == "audit_error"
    execute.assert_not_called()


def test_test_requires_probe_output(setup, capsys) -> None:
    args, execute, _ = setup
    assert cli.main([*args, "test", "lab"]) == 4
    assert execute.call_args.args[2] == "'winrm-connect:ok'"
    assert json.loads(capsys.readouterr().out)["metadata"]["cause"] == "probe_mismatch"


def test_installed_cli_help() -> None:
    path = Path(sys.executable).parent / "winrm-connect"
    completed = subprocess.run([path, "--help"], check=True, capture_output=True, text=True)
    assert completed.stderr == ""
    assert "{hosts,test,exec,audit}" in completed.stdout
