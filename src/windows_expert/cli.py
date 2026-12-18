"""Operator CLI for Linux. Each operation returns one JSON object."""

import argparse
import hashlib
import sys
from pathlib import Path
from time import monotonic
from typing import Any, NoReturn

from .ad_audit import run as run_audit
from .audit import open_audit, record
from .execution import MAX_SCRIPT_BYTES, PROBE, execute, result, validate_script
from .inventory import get_host, load_inventory
from .models import ALIAS, MAX_TIMEOUT, ConfigurationError, bounded_int
from .results import json_text


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse messages may include an arbitrary argument, such as a script.
        raise ConfigurationError("Invalid arguments. See winrm-connect --help.")


def _parser() -> Parser:
    parser = Parser(prog="winrm-connect", description="Run PowerShell on authorized Windows servers over WinRM HTTPS with Kerberos.")
    parser.add_argument("--inventory", type=Path, default=Path("config/hosts.toml"), help="TOML inventory file")
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("hosts", help="list inventory hosts without connecting")
    test = commands.add_parser("test", help="check a remote PowerShell endpoint with a non-destructive probe")
    run = commands.add_parser("exec", help="run a PowerShell command or script on a remote host")
    audit = commands.add_parser(
        "audit",
        help="run the bundled read-only Active Directory audit and write Markdown and HTML reports",
    )
    for command in (test, run, audit):
        command.add_argument("alias")
        command.add_argument("--timeout", type=int, help=f"total execution timeout in seconds (1–{MAX_TIMEOUT})")
    run.add_argument("command", nargs="?", help="literal PowerShell command")
    sources = run.add_mutually_exclusive_group()
    sources.add_argument("--file", type=Path, help="local UTF-8 script file")
    sources.add_argument("--stdin", action="store_true", help="read a UTF-8 script from standard input until EOF")
    audit.add_argument("--output", type=Path, help="directory for report.md, report.html, and raw.json")
    return parser


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = _parser()
    args, remaining = parser.parse_known_args(argv)
    if remaining:
        if args.operation != "exec" or args.command is not None:
            parser.error("Unexpected arguments")
        # On Python 3.11, argparse may leave the optional command unparsed when
        # --timeout separates it from the alias. Accept one literal using the
        # same parser rules so unknown options are still rejected.
        literal = Parser(add_help=False)
        literal.add_argument("command")
        args.command = literal.parse_args(remaining).command
    return args


def _script(args: argparse.Namespace) -> str:
    if args.operation == "test":
        return PROBE
    if sum((args.command is not None, args.file is not None, args.stdin)) != 1:
        raise ConfigurationError("Specify exactly one script source: a command, --file, or --stdin.")
    if args.command is not None:
        return args.command
    try:
        if args.stdin:
            raw = sys.stdin.buffer.read(MAX_SCRIPT_BYTES + 1)
        else:
            if not args.file.is_file():
                raise OSError
            with args.file.open("rb") as handle:
                raw = handle.read(MAX_SCRIPT_BYTES + 1)
        if len(raw) > MAX_SCRIPT_BYTES:
            raise ConfigurationError("The script exceeds 256 KiB.")
        return raw.decode("utf-8-sig")
    except (OSError, UnicodeError):
        raise ConfigurationError("Could not read the script as UTF-8.") from None


def _operation(args: argparse.Namespace, response: dict[str, Any], started: float) -> dict[str, Any]:
    command_hash = None
    try:
        with open_audit() as audit:
            try:
                inventory = load_inventory(args.inventory)
                if args.operation == "hosts":
                    response["output"] = [{"alias": name, "hostname": inventory[name].hostname} for name in sorted(inventory)]
                    response["status"] = "success"
                else:
                    host = get_host(inventory, args.alias)
                    if args.timeout is not None:
                        bounded_int(args.timeout, "timeout", MAX_TIMEOUT)
                    if args.operation == "audit":
                        response = run_audit(args.alias, host, args.timeout, args.output, response, audit, execute)
                    else:
                        script = _script(args)
                        command_hash = hashlib.sha256(validate_script(script)).hexdigest()
                        record(audit, args.operation, response, command_hash, start=True)
                        response = execute(args.alias, host, script, args.timeout, request_id=response["request_id"])
                        if args.operation == "test" and response["status"] == "success":
                            if response["output"] != ["winrm-connect:ok"]:
                                response["status"] = "powershell_error"
                                response["metadata"]["cause"] = "probe_mismatch"
            except ConfigurationError as error:
                response["status"] = "configuration_error"
                response["metadata"]["message"] = str(error)
            except KeyboardInterrupt:
                response["status"] = "cancelled"
                response["metadata"]["cause"] = "cancelled"
            response["duration_ms"] = round((monotonic() - started) * 1000)
            record(audit, args.operation, response, command_hash)
    except OSError:
        response["metadata"]["status_before_audit_error"] = response["status"]
        response["status"] = "audit_error"
        response["duration_ms"] = round((monotonic() - started) * 1000)
    return response


def main(argv: list[str] | None = None) -> int:
    started = monotonic()
    try:
        args = _parse(argv)
    except ConfigurationError as error:
        response = result("configuration_error")
        response["metadata"]["message"] = str(error)
    else:
        alias = getattr(args, "alias", None)
        response = _operation(args, result("not_started", alias if alias and ALIAS.fullmatch(alias) else None), started)
    print(json_text(response))
    status = response["status"]
    if status != "success":
        message = response["metadata"].get("message", status)
        print(f"winrm-connect: {message}", file=sys.stderr)
    return {
        "success": 0, "configuration_error": 2, "powershell_error": 4,
        "timeout": 124, "cancelled": 130, "remote_state_unknown": 5,
        "audit_error": 6, "cleanup_error": 6, "internal_error": 6,
    }.get(status, 3)
