"""WSMan client configuration and sanitized error classification."""

import socket
from typing import Iterator

from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError
from pypsrp.wsman import WSMan
from requests.exceptions import ConnectTimeout, ReadTimeout, SSLError, TooManyRedirects
from spnego.exceptions import SpnegoError
from urllib3.exceptions import NameResolutionError, ReadTimeoutError

from .models import Host


def connect(host: Host) -> WSMan:
    verify = host.ca_bundle if host.ca_bundle is not None else True
    client = WSMan(
        host.hostname,
        port=host.port,
        ssl=True,
        auth="kerberos",
        cert_validation=verify,
        no_proxy=True,
        negotiate_service="HTTP",
        negotiate_delegate=False,
        negotiate_send_cbt=True,
        connection_timeout=host.connection_timeout,
        read_timeout=host.read_timeout,
        operation_timeout=host.operation_timeout,
        reconnection_retries=0,
    )
    # pypsrp 0.9.1 has no public options to disable redirects or trust_env.
    # Keep its session and adapters, and disable both before the first request.
    session = client.transport._build_session()
    session.trust_env = False
    session.proxies.clear()
    session.verify = verify
    session.max_redirects = 0
    client.transport.session = session
    return client


def _causes(error: Exception) -> Iterator[Exception]:
    pending = [error]
    seen: set[int] = set()
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        yield item
        pending.extend(
            part
            for part in (item.__cause__, item.__context__, getattr(item, "reason", None), *item.args)
            if isinstance(part, Exception)
        )


def classify(error: Exception) -> str:
    """Never expose tracebacks, HTTP messages, paths, or negotiation tokens."""
    causes = tuple(_causes(error))
    if isinstance(error, (AuthenticationError, SpnegoError)):
        return "authentication_error"
    # pypsrp 0.9.1 raises ValueError on an incompatible HTTP auth challenge.
    # The server challenge is not included in the error result.
    if isinstance(error, ValueError) and str(error).startswith("Server responded with the auth protocol '"):
        return "authentication_error"
    if isinstance(error, WSManFaultError) and error.code in (5, 0x80070005, -2147024891):
        return "authorization_error"
    if isinstance(error, WSManFaultError) and error.code == 2150858793:
        return "operation_timeout"
    if isinstance(error, WinRMTransportError) and error.code == 403:
        return "authorization_error"
    if isinstance(error, TooManyRedirects):
        return "redirect_rejected"
    if any(isinstance(item, SSLError) for item in causes):
        return "certificate_error"
    if any(isinstance(item, (socket.gaierror, NameResolutionError)) for item in causes):
        return "dns_error"
    if isinstance(error, ConnectTimeout):
        return "connect_timeout"
    if any(isinstance(item, (ReadTimeout, ReadTimeoutError)) for item in causes):
        return "read_timeout"
    return "connection_error"
