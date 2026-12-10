"""Load a strictly validated TOML inventory for connection settings."""

import tomllib
from dataclasses import fields
from pathlib import Path

from .models import ALIAS, ConfigurationError, Host

_HOST_FIELDS = {item.name for item in fields(Host)}
_MAX_INVENTORY_BYTES = 1024 * 1024


def load_inventory(path: Path) -> dict[str, Host]:
    try:
        if not path.is_file():
            raise OSError
        with path.open("rb") as handle:
            raw = handle.read(_MAX_INVENTORY_BYTES + 1)
        if len(raw) > _MAX_INVENTORY_BYTES:
            raise ConfigurationError("The inventory exceeds 1 MiB.")
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigurationError("Could not read a valid UTF-8 TOML inventory.") from None
    if data.keys() != {"hosts"} or not isinstance(data["hosts"], dict) or not data["hosts"]:
        raise ConfigurationError("The inventory must contain only a non-empty [hosts] table.")
    hosts = {}
    for alias, settings in data["hosts"].items():
        if not ALIAS.fullmatch(alias) or not isinstance(settings, dict):
            raise ConfigurationError("Invalid inventory alias or host table.")
        if settings.keys() - _HOST_FIELDS or "hostname" not in settings:
            raise ConfigurationError(f"{alias}: unknown fields or missing hostname.")
        if isinstance(settings.get("ca_bundle"), str) and settings["ca_bundle"]:
            settings["ca_bundle"] = str(path.absolute().parent / settings["ca_bundle"])
        try:
            hosts[alias] = Host(**settings)
        except ConfigurationError as error:
            raise ConfigurationError(f"{alias}: {error}") from None
    return hosts


def get_host(inventory: dict[str, Host], alias: str) -> Host:
    try:
        return inventory[alias]
    except KeyError:
        raise ConfigurationError("The requested alias is not in the inventory.") from None
