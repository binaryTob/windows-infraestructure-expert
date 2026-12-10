from pathlib import Path

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("winrm")
    group.addoption("--winrm-lab", action="store_true", help="allow live connections to the configured lab")
    group.addoption("--winrm-inventory", type=Path, help="path to the private lab inventory")
    group.addoption("--winrm-host", help="lab server alias")
    group.addoption("--winrm-expected-identity", help=r"expected effective identity (DOMAIN\operator)")
    group.addoption("--winrm-expected-computer", help="expected Windows computer name")
    group.addoption("--winrm-untrusted-ca", type=Path, help="PEM file containing an unrelated CA")
    group.addoption("--winrm-wrong-name-host", help="inventory alias for the same lab listener with an FQDN outside the SAN")
    group.addoption("--winrm-denied-ccache", help="valid Kerberos cache for the denied lab identity")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if config.getoption("--winrm-lab"):
        if not config.getoption("--winrm-inventory") or not config.getoption("--winrm-host"):
            raise pytest.UsageError("--winrm-lab requires --winrm-inventory and --winrm-host.")
        return
    for item in items:
        if item.get_closest_marker("integration"):
            item.add_marker(pytest.mark.skip(reason="requires explicit opt-in with --winrm-lab"))
