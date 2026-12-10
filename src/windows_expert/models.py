"""Configuration shared by the CLI and execution worker."""

import re
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path

ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
DNS_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
ENDPOINT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
MAX_TIMEOUT = 600
DEFAULT_STREAM_BYTES = 32 * 1024
MAX_STREAM_BYTES = 256 * 1024
DEFAULT_STREAM_RECORDS = 250
MAX_STREAM_RECORDS = 1000


class ConfigurationError(ValueError):
    """Invalid local configuration, with messages that omit untrusted values."""


def bounded_int(value: object, name: str, maximum: int) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ConfigurationError(f"{name} must be an integer between 1 and {maximum}.")


@dataclass(frozen=True, slots=True)
class Host:
    hostname: str
    port: int = 5986
    transport: str = "https"
    auth: str = "kerberos"
    configuration_name: str = "Microsoft.PowerShell"
    ca_bundle: str | None = None
    connection_timeout: int = 5
    read_timeout: int = 15
    operation_timeout: int = 10
    execution_timeout: int = 60
    max_stream_bytes: int = DEFAULT_STREAM_BYTES
    max_stream_records: int = DEFAULT_STREAM_RECORDS

    def __post_init__(self) -> None:
        labels = self.hostname.split(".") if isinstance(self.hostname, str) else []
        if (
            len(labels) < 2
            or len(self.hostname) > 253
            or not all(DNS_LABEL.fullmatch(label) for label in labels)
            or labels[-1].isdigit()
        ):
            raise ConfigurationError("hostname must be a fully qualified DNS name, without a URL, IP address, or trailing dot.")
        try:
            socket.inet_aton(self.hostname)
        except OSError:
            pass
        else:
            raise ConfigurationError("hostname must be a fully qualified DNS name, without a URL, IP address, or trailing dot.")
        if self.transport != "https":
            raise ConfigurationError("The only supported transport is https.")
        if self.auth != "kerberos":
            raise ConfigurationError("The only supported authentication method is kerberos.")
        if not isinstance(self.configuration_name, str) or not ENDPOINT.fullmatch(self.configuration_name):
            raise ConfigurationError("configuration_name must be a valid PowerShell endpoint name.")
        bounded_int(self.port, "port", 65535)
        bounded_int(self.connection_timeout, "connection_timeout", 60)
        bounded_int(self.read_timeout, "read_timeout", 120)
        bounded_int(self.operation_timeout, "operation_timeout", 60)
        bounded_int(self.execution_timeout, "execution_timeout", MAX_TIMEOUT)
        bounded_int(self.max_stream_bytes, "max_stream_bytes", MAX_STREAM_BYTES)
        if self.max_stream_bytes < 1024:
            raise ConfigurationError("max_stream_bytes must be at least 1024 bytes.")
        bounded_int(self.max_stream_records, "max_stream_records", MAX_STREAM_RECORDS)
        if self.operation_timeout >= self.read_timeout:
            raise ConfigurationError("operation_timeout must be less than read_timeout.")
        if self.ca_bundle is not None:
            self._validate_ca()

    def _validate_ca(self) -> None:
        if not isinstance(self.ca_bundle, str) or not self.ca_bundle:
            raise ConfigurationError("ca_bundle must be the path to a PEM file containing CA certificates.")
        try:
            path = Path(self.ca_bundle)
            if not path.is_file():
                raise ValueError
            with path.open("rb") as handle:
                data = handle.read(1024 * 1024 + 1).decode("ascii")
            if len(data) > 1024 * 1024 or "PRIVATE KEY" in data:
                raise ValueError
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=data)
            if not context.cert_store_stats()["x509_ca"]:
                raise ValueError
        except (OSError, ValueError):
            raise ConfigurationError("ca_bundle must contain PEM CA certificates without private keys.") from None
