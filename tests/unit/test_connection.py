import socket
from xml.etree.ElementTree import Element

import pytest
import requests
from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError
from requests.exceptions import ConnectTimeout, ConnectionError, ReadTimeout, SSLError, TooManyRedirects
from spnego.exceptions import NoCredentialError
from urllib3.exceptions import ReadTimeoutError

from windows_expert.connection import classify, connect
from windows_expert.models import Host


@pytest.mark.parametrize(("error", "code"), [
    (socket.gaierror(socket.EAI_NONAME, "secret"), "dns_error"),
    (ConnectionError("secret"), "connection_error"),
    (ConnectionError(ReadTimeoutError(None, None, "secret")), "read_timeout"),
    (SSLError("secret"), "certificate_error"),
    (AuthenticationError("secret"), "authentication_error"),
    (NoCredentialError(), "authentication_error"),
    (WinRMTransportError("http", 403, "secret"), "authorization_error"),
    (WSManFaultError(5, None, "secret", None, None, None), "authorization_error"),
    (WSManFaultError(2150858793, None, "secret", None, None, None), "operation_timeout"),
    (ConnectTimeout("secret"), "connect_timeout"),
])
def test_classifies_without_reflecting_error(error: Exception, code: str) -> None:
    assert classify(error) == code


@pytest.mark.parametrize(("status", "header", "exception"), [
    (302, {"Location": "https://other.example.test/wsman"}, TooManyRedirects),
    (307, {"Location": "http://other.example.test/wsman"}, TooManyRedirects),
    (401, {"WWW-Authenticate": "NTLM"}, ValueError),
])
def test_no_redirect_or_auth_fallback(monkeypatch, status, header, exception) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/not/trusted.pem")
    with connect(Host("windows.example.test")) as client:
        session = client.transport.session
        assert session.auth.auth_provider == "kerberos"
        assert session.auth.delegate is False
        assert session.auth.send_cbt is True
        requests_sent = []

        def send(request, **kwargs):
            requests_sent.append(request)
            assert kwargs["verify"] is True
            assert not kwargs["proxies"]
            response = requests.Response()
            response.status_code = status
            response.headers.update(header)
            response._content = b""
            response._content_consumed = True
            response.request = request
            response.url = request.url
            return response

        monkeypatch.setattr(session.get_adapter(client.transport.endpoint), "send", send)
        with pytest.raises(exception) as error:
            client.transport.send(b"not a real request")
        assert classify(error.value) == ("authentication_error" if status == 401 else "redirect_rejected")
        assert len(requests_sent) == 1
        assert requests_sent[0].url == "https://windows.example.test:5986/wsman"
        assert "Authorization" not in requests_sent[0].headers


@pytest.mark.parametrize("operation", ["create", "command", "send", "delete"])
def test_pinned_wsman_does_not_replay_operations_on_read_timeout(monkeypatch, operation) -> None:
    with connect(Host("windows.example.test")) as client:
        adapter = client.transport.session.get_adapter(client.transport.endpoint)
        assert (adapter.max_retries.total, adapter.max_retries.connect, adapter.max_retries.read) == (0, 0, 0)
        dispatched = []

        def send(request, **kwargs):
            dispatched.append(request)
            raise ReadTimeout("no response")

        monkeypatch.setattr(adapter, "send", send)
        with pytest.raises(ReadTimeout):
            getattr(client, operation)("urn:lab:test", Element("Body"))
        assert len(dispatched) == 1


def test_pinned_wsman_retries_receive_only_with_same_message(monkeypatch) -> None:
    from pypsrp import wsman

    monkeypatch.setattr(wsman.time, "sleep", lambda _: None)
    with connect(Host("windows.example.test")) as client:
        adapter = client.transport.session.get_adapter(client.transport.endpoint)
        sent = []

        def send(request, **kwargs):
            sent.append(request.body)
            if len(sent) == 1:
                raise ReadTimeout
            raise SSLError("rejected CA")

        monkeypatch.setattr(adapter, "send", send)
        with pytest.raises(SSLError):
            client.receive("urn:lab:test", Element("Body"))
        assert len(sent) == 2
        assert sent[0] == sent[1]
