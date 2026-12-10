"""Local JSONL audit log with the Linux identity and script hash."""

import os
import pwd
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .results import json_text


@contextmanager
def open_audit() -> Iterator[int]:
    state = Path(os.environ.get("XDG_STATE_HOME", ""))
    if not state.is_absolute():
        state = Path.home() / ".local" / "state"
    directory = state / "windows-infrastructure-expert"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _check_private(os.fstat(directory_fd))
        fd = os.open(
            "audit.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600, dir_fd=directory_fd,
        )
        try:
            info = os.fstat(fd)
            _check_private(info)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PermissionError
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)


def _check_private(info: os.stat_result) -> None:
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError


def record(
    fd: int, operation: str, response: dict[str, Any], command_hash: str | None, *, start: bool = False,
) -> None:
    uid = os.geteuid()
    try:
        username = pwd.getpwuid(uid).pw_name
    except KeyError:
        username = None
    line = json_text({
        "timestamp": datetime.now(UTC).isoformat(),
        "request_id": response["request_id"],
        "host": response["host"],
        "identity": {"uid": uid, "local_user": username},
        "operation": operation,
        "status": "started" if start else response["status"],
        "duration_ms": None if start else response["duration_ms"],
        "command_sha256": command_hash,
    }).encode("ascii") + b"\n"
    if os.write(fd, line) != len(line):
        raise OSError("Incomplete audit record")
