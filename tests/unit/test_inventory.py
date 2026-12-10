from pathlib import Path

import certifi
import pytest

from windows_expert.inventory import get_host, load_inventory
from windows_expert.models import ConfigurationError


def inventory(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "hosts.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_and_custom_ca(tmp_path: Path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_bytes(Path(certifi.where()).read_bytes())
    path = inventory(tmp_path, """
[hosts.lab]
hostname = "windows.example.test"
ca_bundle = "ca.pem"
configuration_name = "Lab.Endpoint"
port = 15986
[hosts.other]
hostname = "other.example.test"
""")
    hosts = load_inventory(path)
    assert hosts["lab"].ca_bundle == str(ca)
    assert hosts["lab"].configuration_name == "Lab.Endpoint"
    assert hosts["lab"].port == 15986
    assert hosts["other"].port == 5986
    assert hosts["other"].auth == "kerberos"
    assert hosts["other"].transport == "https"
    with pytest.raises(ConfigurationError, match="not in the inventory"):
        get_host(hosts, "unlisted")


@pytest.mark.parametrize("extra", [
    'password = "sensitive"', 'token = "sensitive"', 'cert_validation = false', 'auth = "basic"',
    'auth = "credssp"', 'auth = "ntlm"', 'auth = "negotiate"', 'auth = "anonymous"',
    'transport = "http"', "port = false", "port = 65536", "execution_timeout = 601",
    "connection_timeout = 0", "read_timeout = 10", 'configuration_name = "http://evil.test"',
    "ca_bundle = false", 'ca_bundle = "missing.pem"', "hostname = 1",
])
def test_rejects_invalid_settings(tmp_path: Path, extra: str) -> None:
    hostname = "" if extra.startswith("hostname") else 'hostname = "windows.example.test"\n'
    path = inventory(tmp_path, f"[hosts.lab]\n{hostname}{extra}\n")
    with pytest.raises(ConfigurationError) as error:
        load_inventory(path)
    assert "sensitive" not in str(error.value)


@pytest.mark.parametrize("hostname", [
    "localhost", "127.0.0.1", "0x7f.0x1", "::1", "user@lab.test", "lab.test/evil", "-lab.test",
])
def test_requires_fqdn(tmp_path: Path, hostname: str) -> None:
    path = inventory(tmp_path, f'[hosts.lab]\nhostname = "{hostname}"\n')
    with pytest.raises(ConfigurationError, match="fully qualified DNS name"):
        load_inventory(path)


@pytest.mark.parametrize("text", ["[hosts]\n", "[broken", '[hosts."bad alias"]\nhostname = "windows.test"\n', "hosts = []"])
def test_invalid_inventory_shape(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigurationError):
        load_inventory(inventory(tmp_path, text))


def test_rejects_pem_containing_key(tmp_path: Path) -> None:
    path = inventory(tmp_path, '[hosts.lab]\nhostname = "windows.test"\nca_bundle = "ca.pem"\n')
    (tmp_path / "ca.pem").write_bytes(Path(certifi.where()).read_bytes() + b"\n-----BEGIN PRIVATE KEY-----\n")
    with pytest.raises(ConfigurationError, match="without private keys"):
        load_inventory(path)
