import json
import os
import signal
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from windows_expert.execution import PROBE, execute
from windows_expert.inventory import get_host, load_inventory

pytestmark = pytest.mark.integration


@pytest.fixture
def lab_target(pytestconfig: pytest.Config):
    inventory = pytestconfig.getoption("--winrm-inventory")
    alias = pytestconfig.getoption("--winrm-host")
    if inventory.name == "hosts.example.toml":
        pytest.fail("Use a private lab inventory.")
    hosts = load_inventory(inventory)
    get_host(hosts, alias)
    return inventory, alias, hosts


@pytest.fixture
def lab(lab_target, tmp_path: Path):
    inventory, alias, _ = lab_target
    cli = Path(sys.executable).parent / "winrm-connect"

    def invoke(
        operation: str, *arguments: str, expected_code: int = 0, timeout: int = 45,
        interrupt: signal.Signals | None = None, ccache: str | None = None,
    ) -> dict[str, Any]:
        env = {**os.environ, "XDG_STATE_HOME": str(tmp_path)}
        if ccache is not None:
            env["KRB5CCNAME"] = ccache
        with subprocess.Popen(
            [cli, "--inventory", str(inventory), operation, alias, "--timeout", str(timeout), *arguments],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as process:
            try:
                if interrupt is None:
                    stdout, _ = process.communicate(timeout=timeout + 10)
                else:
                    try:
                        process.communicate(timeout=12)
                    except subprocess.TimeoutExpired:
                        process.send_signal(interrupt)
                        stdout, _ = process.communicate(timeout=10)
                    else:
                        pytest.fail("The CLI exited before the test could send the signal.")
            finally:
                if process.poll() is None:
                    process.kill()
        if not stdout:
            pytest.fail(f"The CLI did not return JSON (exit code {process.returncode}).")
        response = json.loads(stdout)
        # Keep potentially sensitive stream content out of the failure report.
        assert process.returncode == expected_code, (response["status"], response["metadata"].get("cause"))
        return response

    return invoke


def test_real_probe(lab) -> None:
    response = lab("test")
    assert response["status"] == "success"
    assert response["output"] == ["winrm-connect:ok"]
    assert response["metadata"]["cleanup_confirmed"]


def test_real_script_and_native_output(lab, tmp_path: Path) -> None:
    script = tmp_path / "smoke.ps1"
    script.write_text("""
Write-Warning 'test warning'
cmd.exe /d /c exit 7
[pscustomobject]@{
    Text = 'Unicode test — 東京'
    NativeExitCode = $LASTEXITCODE
    Version = $PSVersionTable.PSVersion.ToString()
}
""", encoding="utf-8")
    response = lab("exec", "--file", str(script))
    assert response["metadata"]["cleanup_confirmed"]
    assert "test warning" in response["warnings"]
    properties = response["output"][0]["extended"]
    assert properties["Text"] == "Unicode test — 東京"
    assert properties["NativeExitCode"] == 7
    assert properties["Version"].startswith("5.1.")


@pytest.mark.parametrize(("command", "remote_state"), [
    ("Write-Error 'non-terminating error' -ErrorAction Continue; 'still running'", "completed"),
    ("throw 'terminating error'", "failed"),
])
def test_real_powershell_errors(lab, command: str, remote_state: str) -> None:
    response = lab("exec", command, expected_code=4)
    assert len(response["errors"]) > 0
    assert response["metadata"]["remote_state"] == remote_state


def test_real_multistream(lab) -> None:
    response = lab("exec", """
'out-marker'
Write-Error 'error-marker' -ErrorAction Continue
Write-Warning 'warning-marker'
Write-Verbose 'verbose-marker' -Verbose
Write-Information -MessageData ([pscustomobject]@{ Key = 'information-marker' }) -Tags 'Lab' -InformationAction Continue
""", expected_code=4)
    assert response["output"] == ["out-marker"]
    assert "error-marker" in response["errors"][0]["message"]
    assert response["warnings"] == ["warning-marker"]
    assert response["verbose"] == ["verbose-marker"]
    info, = response["information"]
    assert "Lab" in info["tags"]
    assert info["message_data"]["extended"]["Key"] == "information-marker"
    assert response["metadata"]["remote_state"] == "completed"
    assert response["metadata"]["receive_finished"]
    assert not response["metadata"]["truncated"]


def test_real_identity_and_system(lab, pytestconfig: pytest.Config) -> None:
    user = pytestconfig.getoption("--winrm-expected-identity")
    computer = pytestconfig.getoption("--winrm-expected-computer")
    if not user or not computer:
        pytest.skip("Specify the expected identity and computer name.")
    response = lab("exec", """
[pscustomobject]@{
    Identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    Computer = $env:COMPUTERNAME
    Platform = [Environment]::OSVersion.Platform.ToString()
    Version = $PSVersionTable.PSVersion.ToString()
    Edition = $PSVersionTable.PSEdition
}
""")
    identity = response["output"][0]["extended"]
    if identity["Identity"].casefold() != user.casefold() or identity["Computer"].casefold() != computer.casefold():
        pytest.fail("The effective identity or computer name did not match.")
    assert identity["Platform"] == "Win32NT"
    assert identity["Version"].startswith("5.1.")
    assert identity["Edition"] == "Desktop"


WAIT_SCRIPT = "'entered-pipeline'; Start-Sleep -Seconds 60; 'finished-wait'"


@pytest.mark.parametrize(("interrupt", "cause"), [
    (None, "execution_timeout"), (signal.SIGINT, "cancelled"), (signal.SIGTERM, "cancelled"),
])
def test_real_interruption_during_execution(lab, interrupt, cause) -> None:
    response = lab("exec", WAIT_SCRIPT, expected_code=5, timeout=15, interrupt=interrupt)
    assert response["output"] == ["entered-pipeline"]
    assert response["status"] == "remote_state_unknown"
    assert response["metadata"]["phase"] == "receive"
    assert response["metadata"]["cause"] == cause
    assert response["metadata"]["cleanup_confirmed"]
    assert lab("test")["metadata"]["cleanup_confirmed"]


def test_real_untrusted_certificate(lab_target, pytestconfig: pytest.Config) -> None:
    ca = pytestconfig.getoption("--winrm-untrusted-ca")
    if ca is None:
        pytest.skip("Supply a PEM file containing a CA unrelated to the lab listener.")
    _, alias, hosts = lab_target
    host = get_host(hosts, alias)
    invalid_trust = replace(host, ca_bundle=str(ca.resolve()))
    response = execute(alias, invalid_trust, PROBE)
    assert (response["status"], response["metadata"]["remote_state"]) == ("certificate_error", "not_started")


def test_real_certificate_name_mismatch(lab_target, pytestconfig: pytest.Config) -> None:
    wrong_name_alias = pytestconfig.getoption("--winrm-wrong-name-host")
    if not wrong_name_alias:
        pytest.skip("Specify an authorized inventory alias for the same listener with a name outside the SAN.")
    _, alias, hosts = lab_target
    host = get_host(hosts, alias)
    wrong_name = get_host(hosts, wrong_name_alias)
    if wrong_name.hostname.casefold() == host.hostname.casefold() or wrong_name.port != host.port:
        pytest.fail("Use a different FQDN for the same lab listener.")
    target = replace(host, hostname=wrong_name.hostname)
    response = execute(wrong_name_alias, target, PROBE)
    assert (response["status"], response["metadata"]["remote_state"]) == ("certificate_error", "not_started")


def test_real_unauthorized_identity(lab, pytestconfig: pytest.Config) -> None:
    ccache = pytestconfig.getoption("--winrm-denied-ccache")
    if not ccache:
        pytest.skip("Specify a Kerberos cache with a valid TGT for an identity denied access to the endpoint.")
    ticket = subprocess.run(["klist", "-s", "-c", ccache], capture_output=True, check=False, timeout=5)
    if ticket.returncode:
        pytest.fail("The denied identity's cache does not contain a valid ticket.")
    response = lab("test", ccache=ccache, expected_code=3)
    assert response["status"] == "authorization_error"
    assert response["metadata"]["remote_state"] == "not_started"
