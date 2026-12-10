import json
import signal
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pypsrp.complex_objects import GenericComplexObject, PSInvocationState as State, RunspacePoolState
from pypsrp.powershell import PSDataStreams
from requests.exceptions import ReadTimeout

from windows_expert import connection, execution
from windows_expert.models import Host
from windows_expert.results import STREAM_NAMES, json_text


@pytest.fixture
def backend(monkeypatch):
    import pypsrp.powershell as psrp

    client = Mock()
    pool = Mock(shell=SimpleNamespace(opened=True, close=Mock()))
    pool.state = RunspacePoolState.OPENED
    pool.close.side_effect = lambda: setattr(pool.shell, "opened", False)
    pipeline = Mock(state=State.NOT_STARTED, had_errors=False, output=[])
    pipeline.streams = PSDataStreams()
    pipeline.begin_invoke.side_effect = lambda **kwargs: setattr(pipeline, "state", State.RUNNING)
    pipeline.poll_invoke.side_effect = lambda: setattr(pipeline, "state", State.COMPLETED)
    monkeypatch.setattr(connection, "connect", Mock(return_value=client))
    monkeypatch.setattr(psrp, "RunspacePool", Mock(return_value=pool))
    monkeypatch.setattr(psrp, "PowerShell", Mock(return_value=pipeline))
    return client, pool, pipeline


def run(text="'hello'"):
    return execution._run(Host("windows.example.test", configuration_name="Lab.Endpoint"), text)


def test_script_sent_verbatim_and_structured_unicode(backend) -> None:
    client, pool, ps = backend
    script = '$value = "á 😀 $(Get-Date)"\r\n$value; [pscustomobject]@{Number=1}'
    obj = GenericComplexObject()
    obj.extended_properties["Title — 東京"] = ["á 😀", 1, None]
    ps.output = [obj]
    ps.streams.warning = [SimpleNamespace(message="warning")]
    response = json.loads(json_text(run(script)))
    ps.add_script.assert_called_once_with(script)
    ps.begin_invoke.assert_called_once_with(remote_stream_options=0)
    assert response["status"] == "success"
    assert response["output"][0]["extended"] == {"Title — 東京": ["á 😀", 1, None]}
    assert response["warnings"] == ["warning"]
    assert response["metadata"]["remote_state"] == "completed"
    assert response["metadata"]["cleanup_confirmed"]
    pool.close.assert_called_once()
    client.close.assert_called_once()


@pytest.mark.parametrize("terminal", [State.COMPLETED, State.FAILED])
def test_terminating_and_nonterminating_errors(backend, terminal) -> None:
    ps = backend[2]
    ps.poll_invoke.side_effect = lambda: setattr(ps, "state", terminal)
    ps.streams.error = [SimpleNamespace(details_message="message", fq_error="Test", category=1)]
    response = run()
    assert response["status"] == "powershell_error"
    assert response["errors"] == [{"message": "message", "id": "Test", "category": 1}]


@pytest.mark.parametrize("stream", [[1] * 251, ["😀" * 4096]])
def test_output_budget_preserves_terminal_state(backend, stream) -> None:
    ps = backend[2]
    ps.output = stream
    ps.streams.error = [SimpleNamespace(details_message="message", fq_error="Test", category=1)]
    response = run()
    assert len(response["output"]) <= 250
    assert sum(len(json_text(response[name])) for name in STREAM_NAMES) <= 32 * 1024
    assert response["metadata"]["truncated"]
    assert response["status"] == "powershell_error"
    ps.clear_streams.assert_called_once()


def test_execution_applies_host_output_limits(backend) -> None:
    ps = backend[2]
    ps.output = [1, 2]
    response = execution._run(Host("windows.example.test", max_stream_records=1), "'probe'")
    assert response["output"] == [1]
    assert response["metadata"]["serialization_loss"] == {"output": ["record_limit"]}


def test_timeout_before_dispatch_is_known(backend) -> None:
    client, pool, ps = backend
    pool.open.side_effect = execution.Interrupted("execution_timeout")
    response = run()
    assert response["status"] == "timeout"
    assert response["metadata"]["remote_state"] == "not_started"
    ps.begin_invoke.assert_not_called()
    client.close.assert_called_once()


@pytest.mark.parametrize(("error", "cause"), [
    (execution.Interrupted("cancelled"), "cancelled"),
    (execution.Interrupted("execution_timeout"), "execution_timeout"),
    (ReadTimeout("sensitive"), "read_timeout"),
])
def test_unknown_after_dispatch_even_if_delete_acknowledged(backend, error, cause) -> None:
    client, pool, ps = backend
    ps.poll_invoke.side_effect = error
    response = run()
    assert response["status"] == "remote_state_unknown"
    assert response["metadata"]["cause"] == cause
    assert "sensitive" not in json_text(response)
    ps.begin_invoke.assert_called_once()
    assert response["metadata"]["cleanup_confirmed"]
    ps.stop.assert_not_called()
    pool.close.assert_called_once()
    client.close.assert_called_once()


def test_lost_dispatch_response_never_retries(backend) -> None:
    client, pool, ps = backend
    ps.begin_invoke.side_effect = ReadTimeout("sensitive")
    response = run()
    assert response["metadata"]["phase"] == "dispatch"
    assert response["status"] == "remote_state_unknown"
    ps.begin_invoke.assert_called_once()
    pool.close.assert_called_once()
    client.close.assert_called_once()


def test_server_reported_stop(backend) -> None:
    ps = backend[2]
    ps.poll_invoke.side_effect = lambda: setattr(ps, "state", State.STOPPED)
    assert run()["status"] == "cancelled"
    ps.stop.assert_not_called()


def test_cleanup_failure_reports_known_completion(backend) -> None:
    client, pool, _ = backend
    pool.close.side_effect = OSError
    response = run()
    assert response["status"] == "cleanup_error"
    assert response["metadata"]["remote_state"] == "completed"
    assert not response["metadata"]["cleanup_confirmed"]
    assert response["metadata"]["cleanup_errors"] == ["runspace_close_failed"]
    pool.shell.close.assert_not_called()
    client.close.assert_called_once()


def test_client_close_failure_preserves_runspace_ack_and_primary_error(backend) -> None:
    client, _, ps = backend
    client.close.side_effect = OSError("sensitive")
    ps.poll_invoke.side_effect = ReadTimeout("sensitive")
    response = run()
    assert response["status"] == "remote_state_unknown"
    assert response["metadata"]["cause"] == "read_timeout"
    assert response["metadata"]["cleanup_confirmed"]
    assert response["metadata"]["cleanup_errors"] == ["client_close_failed"]
    assert "sensitive" not in json_text(response)


def test_broken_pool_falls_back_to_shell_close(backend) -> None:
    _, pool, ps = backend
    pool.close.side_effect = None  # BROKEN pool is a no-op in pypsrp.
    pool.shell.close = Mock(side_effect=lambda: setattr(pool.shell, "opened", False))
    response = run()
    assert response["metadata"]["cleanup_confirmed"]
    assert response["metadata"]["remote_state"] == "completed"
    ps.begin_invoke.assert_called_once()
    pool.shell.close.assert_called_once()


def test_lost_supervisor_does_not_skip_cleanup(backend) -> None:
    client, pool, ps = backend
    publish = Mock(side_effect=[None, BrokenPipeError, BrokenPipeError])
    with pytest.raises(BrokenPipeError):
        execution._run(Host("windows.example.test"), "'probe'", publish=publish)
    ps.begin_invoke.assert_called_once()
    pool.close.assert_called_once()
    client.close.assert_called_once()


def test_partial_receive_preserves_terminal_state_and_buffered_records(backend) -> None:
    _, _, ps = backend

    def receive():
        ps.state = State.COMPLETED
        ps.output.append("received")
        raise ReadTimeout("sensitive")

    ps.poll_invoke.side_effect = receive
    response = run()
    assert response["output"] == ["received"]
    assert response["status"] == "timeout"
    assert response["metadata"]["remote_state"] == "completed"
    assert not response["metadata"]["receive_finished"]
    ps.clear_streams.assert_called_once()


def test_deadline_kills_unresponsive_local_process(monkeypatch) -> None:
    monkeypatch.setattr(execution, "CLEANUP_SECONDS", 0.15)
    code = "import signal,time; signal.signal(signal.SIGUSR1,signal.SIG_IGN); print('ready',flush=True); time.sleep(10)"
    with subprocess.Popen(
        [sys.executable, "-I", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as process:
        assert process.stdout.readline() == b"ready\n"
        start = monotonic()
        assert execution._wait(process, b"{}", start + 0.15, lambda: False) == (None, False, "execution_timeout")
        assert process.returncode == -signal.SIGKILL
        assert monotonic() - start < 3


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_parent_signals_cancel_once_and_restore_handlers(sig) -> None:
    process = Mock(returncode=0)
    process.communicate.return_value = (b'{"report":{"status":"cancelled"},"final":true}\n', None)
    previous = signal.getsignal(sig)
    with execution._cancellation_requested() as cancelled:
        signal.raise_signal(sig)
        signal.raise_signal(sig)
        report, final, cause = execution._wait(process, b"{}", monotonic() + 5, cancelled)
    assert signal.getsignal(sig) == previous
    assert report == {"status": "cancelled"}
    assert final
    assert cause == "cancelled"
    process.send_signal.assert_called_once_with(signal.SIGTERM)
    process.communicate.assert_called_once_with(timeout=execution.CLEANUP_SECONDS)


@pytest.mark.parametrize("stage", ["remote", "client"])
def test_forced_kill_preserves_last_remote_report(monkeypatch, stage) -> None:
    monkeypatch.setattr(execution, "CLEANUP_SECONDS", 0.15)
    actual_popen = subprocess.Popen
    # Simulate the last frame the worker publishes before blocking, without a network connection.
    checkpoint = {
        "status": "success", "output": ["received"],
        "metadata": {"remote_state": "completed", "cleanup_confirmed": stage == "client"},
    }
    frame = json_text({"final": False, "report": checkpoint})
    code = (
        "import signal,sys,time; signal.signal(signal.SIGUSR1, signal.SIG_IGN); "
        f"sys.stdin.read(); print({frame!r}, flush=True); print('{{', end='', flush=True); time.sleep(10)"
    )
    children = []

    def spawn(_args, **kwargs):
        process = actual_popen([sys.executable, "-I", "-c", code], **kwargs)
        children.append(process)
        return process

    monkeypatch.setattr(execution.subprocess, "Popen", spawn)
    response = execution.execute("lab", Host("windows.example.test"), "'probe'", timeout=1)
    assert children[0].returncode == -signal.SIGKILL
    assert response["status"] == "timeout"
    assert response["metadata"]["remote_state"] == "completed"
    assert response["metadata"]["cleanup_confirmed"] == (stage == "client")
    assert response["output"] == ["received"]


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGUSR1])
def test_signals_during_worker_receive_do_not_interrupt_cleanup(backend, sig) -> None:
    client, pool, ps = backend
    cancellation = execution._WorkerCancellation()
    ps.poll_invoke.side_effect = lambda: cancellation.signal(sig, None)
    pool.close.side_effect = lambda: (cancellation.signal(sig, None), setattr(pool.shell, "opened", False))
    response = execution._run(Host("windows.example.test"), "'probe'", cancellation=cancellation)
    assert response["status"] == "remote_state_unknown"
    assert response["metadata"]["cause"] == ("execution_timeout" if sig == signal.SIGUSR1 else "cancelled")
    assert response["metadata"]["cleanup_confirmed"]
    client.close.assert_called_once()
    ps.begin_invoke.assert_called_once()
