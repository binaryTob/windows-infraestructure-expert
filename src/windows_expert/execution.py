"""Run one PSRP operation in a Linux worker with a deadline."""

import json
import logging
import os
import signal
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from threading import current_thread, main_thread
from time import monotonic
from types import FrameType
from typing import Any
from uuid import uuid4

from .models import MAX_TIMEOUT, ConfigurationError, Host, bounded_int
from .results import STREAM_NAMES, Streams, json_text

CLEANUP_SECONDS = 3
SIGNAL_POLL_SECONDS = 0.1
MAX_SCRIPT_BYTES = 256 * 1024
PROBE = "'winrm-connect:ok'"


class Interrupted(BaseException):
    def __init__(self, cause: str) -> None:
        self.cause = cause


def validate_script(script: str) -> bytes:
    if not script.strip() or "\x00" in script:
        raise ConfigurationError("Supply a non-empty PowerShell script without NUL bytes.")
    try:
        encoded = script.encode("utf-8")
    except UnicodeError:
        raise ConfigurationError("The script must be UTF-8 text.") from None
    if len(encoded) > MAX_SCRIPT_BYTES:
        raise ConfigurationError("The script exceeds 256 KiB.")
    return encoded


def result(status: str, host: str | None = None, request_id: str | None = None) -> dict[str, Any]:
    return {
        "request_id": request_id or str(uuid4()),
        "host": host,
        "status": status,
        "duration_ms": 0,
        **{name: [] for name in STREAM_NAMES},
        "metadata": {"truncated": False, "serialization_loss": {}, "remote_state": "not_started"},
    }


def execute(
    alias: str, host: Host, script: str, timeout: int | None = None, *, request_id: str | None = None,
) -> dict[str, Any]:
    """Enforce the overall deadline even if DNS or GSSAPI blocks in native code."""
    timeout = host.execution_timeout if timeout is None else timeout
    bounded_int(timeout, "timeout", MAX_TIMEOUT)
    validate_script(script)
    payload = json_text({"host": asdict(host), "script": script}).encode("ascii")
    start = monotonic()
    metadata = {
        "transport": host.transport,
        "authentication": host.auth,
        "configuration_name": host.configuration_name,
        "execution_timeout": timeout,
    }
    response = result("internal_error", alias, request_id)
    env = os.environ.copy()
    for key in ("PYPSRP_LOG_CFG", "PYSPNEGO_LOG_CFG", "SSLKEYLOGFILE", "KRB5_TRACE"):
        env.pop(key, None)
    with _cancellation_requested() as cancelled:
        try:
            process = subprocess.Popen(
                [sys.executable, "-I", "-m", "windows_expert.execution"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True, env=env,
            )
        except OSError:
            response["metadata"].update(metadata, cause="worker_start_failed")
            return response
        with process:
            report, final, interruption = _wait(process, payload, start + timeout, cancelled)
        if report:
            response.update(report)
        if not final:
            details = response["metadata"]
            cause = details.get("cause") or interruption or "worker_failed"
            details.update(cause=cause, cleanup_confirmed=details.get("cleanup_confirmed", False))
            response["status"] = _status(details["remote_state"], response["status"] == "powershell_error", cause)
        response["metadata"].update(metadata)
        response["duration_ms"] = round((monotonic() - start) * 1000)
        return response


@contextmanager
def _cancellation_requested() -> Iterator[Callable[[], bool]]:
    # Record cancellation without raising asynchronous exceptions while
    # starting, communicating with, or reaping the child.
    requested = False

    def request(_signum: int, _frame: FrameType | None) -> None:
        nonlocal requested
        requested = True

    signals = (signal.SIGINT, signal.SIGTERM) if current_thread() is main_thread() else ()
    previous = {sig: signal.signal(sig, request) for sig in signals}
    try:
        yield lambda: requested
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _wait(
    process: subprocess.Popen[bytes], payload: bytes, deadline: float, cancelled: Callable[[], bool],
) -> tuple[dict[str, Any] | None, bool, str | None]:
    pending: bytes | None = payload
    while not cancelled() and monotonic() < deadline:
        try:
            raw, _ = process.communicate(pending, timeout=min(SIGNAL_POLL_SECONDS, max(0, deadline - monotonic())))
        except subprocess.TimeoutExpired:
            pending = None  # communicate() retains partial input and output.
        else:
            report, final = _last_report(raw)
            return report, final and process.returncode == 0, None

    requested = cancelled()
    interruption = "cancelled" if requested else "execution_timeout"
    process.send_signal(signal.SIGTERM if requested else signal.SIGUSR1)
    try:
        # If communicate() never started, do not send the script after cancellation.
        raw, _ = process.communicate(timeout=CLEANUP_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            # Drain any frame written to the pipe just as the deadline expired.
            raw, _ = process.communicate(timeout=SIGNAL_POLL_SECONDS)
        except subprocess.TimeoutExpired as error:
            process.wait()
            raw = error.output or b""
    report, final = _last_report(raw)
    return report, final and process.returncode == 0, interruption


def _last_report(raw: bytes) -> tuple[dict[str, Any] | None, bool]:
    # Killing the worker may cut off the last frame. Use only complete frames,
    # which are published in order before each phase transition.
    for line in reversed(raw.split(b"\n")[:-1]):
        try:
            frame = json.loads(line)
        except ValueError:
            continue
        return frame["report"], frame["final"]
    return None, False


class _WorkerCancellation:
    def __init__(self) -> None:
        self.cause: str | None = None
        self._interruptible = False

    def signal(self, signum: int, _frame: FrameType | None) -> None:
        if self.cause is None:
            self.cause = "execution_timeout" if signum == signal.SIGUSR1 else "cancelled"
            if self._interruptible:
                self.check()

    def check(self) -> None:
        if self.cause is not None:
            raise Interrupted(self.cause)

    def call(self, operation: Callable[..., Any], **kwargs: Any) -> None:
        try:
            self._interruptible = True
            self.check()
            operation(**kwargs)
        finally:
            self._interruptible = False


def _run(
    host: Host, script: str, *,
    cancellation: _WorkerCancellation | None = None,
    publish: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    from pypsrp.complex_objects import PSInvocationState as State
    from pypsrp.complex_objects import RunspacePoolState
    from pypsrp.powershell import PowerShell, RunspacePool

    from .connection import classify, connect

    cancellation = cancellation or _WorkerCancellation()
    streams = Streams(host.max_stream_bytes, host.max_stream_records)
    client = pool = pipeline = None
    phase = "connect"
    remote_state = "not_started"
    cause = None
    receive_finished = False
    states = {State.COMPLETED: "completed", State.FAILED: "failed", State.STOPPED: "stopped"}
    try:
        cancellation.check()
        client = connect(host)
        phase = "open"
        pool = RunspacePool(client, configuration_name=host.configuration_name)
        cancellation.call(pool.open)
        if pool.state != RunspacePoolState.OPENED:
            raise ConnectionError
        pipeline = PowerShell(pool)
        pipeline.add_script(script)
        cancellation.check()
        phase = "dispatch"
        remote_state = "unknown"
        if publish is not None:
            publish({
                "status": "remote_state_unknown",
                "metadata": {
                    **streams.metadata(), "phase": phase, "remote_state": remote_state,
                    "receive_finished": False,
                },
            })
        cancellation.call(pipeline.begin_invoke, remote_stream_options=0)
        phase = "receive"
        while pipeline.state == State.RUNNING:
            try:
                cancellation.call(pipeline.poll_invoke)
            finally:
                # Receive can update the state and streams before it fails.
                streams.capture(pipeline)
        receive_finished = pipeline.state in states
    except Interrupted as error:
        cause = error.cause
    except Exception as error:
        cause = classify(error)
    finally:
        if pipeline is not None and remote_state == "unknown":
            remote_state = states.get(pipeline.state, "unknown")
        details = {
            **streams.metadata(), "cause": cause, "phase": phase, "remote_state": remote_state,
            "receive_finished": receive_finished,
            "cleanup_confirmed": False, "cleanup_errors": [],
        }
        response = {"status": _status(remote_state, streams.had_errors, cause), **streams.records, "metadata": details}
        try:
            if publish is not None:
                publish(response)
        finally:
            try:
                _close_runspace(pool, details)
                if publish is not None and (details["cleanup_confirmed"] or details["cleanup_errors"]):
                    publish(response)
            finally:
                if client is not None:
                    try:
                        client.close()
                    except Exception:
                        details["cleanup_errors"].append("client_close_failed")

    cause = cause or cancellation.cause
    if details["cleanup_errors"] or (remote_state == "completed" and not details["cleanup_confirmed"]):
        cause = cause or "cleanup_error"
    details["cause"] = cause
    response["status"] = _status(remote_state, streams.had_errors, cause)
    return response


def _close_runspace(pool: Any, details: dict[str, Any]) -> None:
    if pool is None or not pool.shell.opened:
        return
    try:
        # With one shell per operation, prioritize Delete even if the
        # Command/Send acknowledgment was lost. Stop does not prove a final state.
        pool.close()
        if pool.shell.opened:
            # RunspacePool.close() skips Delete in BROKEN/CLOSING/CLOSED.
            pool.shell.close()
        details["cleanup_confirmed"] = not pool.shell.opened
    except Exception:
        details["cleanup_errors"].append("runspace_close_failed")


def _status(remote_state: str, had_errors: bool, cause: str | None) -> str:
    if remote_state == "unknown":
        return "remote_state_unknown"
    if remote_state == "stopped":
        return "cancelled"
    if remote_state == "failed" or had_errors:
        return "powershell_error"
    if cause in ("execution_timeout", "connect_timeout", "read_timeout", "operation_timeout"):
        return "timeout"
    return "internal_error" if cause == "worker_failed" else cause or "success"


def _write_frame(report: dict[str, Any], *, final: bool = False) -> None:
    print(json_text({"report": report, "final": final}), flush=True)


def _worker() -> None:
    logging.disable(logging.CRITICAL)
    cancellation = _WorkerCancellation()
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGUSR1):
        signal.signal(sig, cancellation.signal)
    request = json.load(sys.stdin)
    validate_script(request["script"])
    report = _run(Host(**request["host"]), request["script"], cancellation=cancellation, publish=_write_frame)
    _write_frame(report, final=True)


if __name__ == "__main__":
    _worker()
