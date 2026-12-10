"""Bounded JSON representation of PSRP pipeline streams."""

import json
import math
from base64 import b64encode
from collections.abc import Iterable
from datetime import date, time
from itertools import islice
from typing import Any
from uuid import UUID

from .models import DEFAULT_STREAM_BYTES, DEFAULT_STREAM_RECORDS

STREAM_NAMES = ("output", "errors", "warnings", "verbose", "information")
MAX_STRING = 4096
MAX_ITEMS = 48
MAX_DEPTH = 8
MAX_NODES = 256
TRUNCATION_REASONS = {
    "byte_limit", "record_limit", "string_limit", "collection_limit", "depth_limit", "node_limit",
}


def json_text(value: Any) -> str:
    # ASCII escapes preserve Unicode and let us count the exact bytes written.
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


class Streams:
    def __init__(self, max_bytes: int = DEFAULT_STREAM_BYTES, max_records: int = DEFAULT_STREAM_RECORDS) -> None:
        self.records: dict[str, list[Any]] = {name: [] for name in STREAM_NAMES}
        self.loss: dict[str, set[str]] = {}
        self.discarded = {"debug": 0, "progress": 0}
        self.had_errors = False
        self._remaining_bytes = max_bytes - 2 * len(STREAM_NAMES)  # Array brackets
        self._remaining_records = max_records

    def capture(self, pipeline: Any) -> None:
        streams = pipeline.streams
        self.had_errors |= bool(streams.error) or pipeline.had_errors
        self.discarded["debug"] += len(streams.debug)
        self.discarded["progress"] += len(streams.progress)
        try:
            self._append("errors", (
                {"message": record.details_message or str(record), "id": record.fq_error, "category": record.category}
                for record in streams.error
            ))
            self._append("warnings", (record.message for record in streams.warning))
            self._append("output", pipeline.output)
            self._append("verbose", (record.message for record in streams.verbose))
            self._append("information", ({
                "message_data": record.message_data,
                "source": record.source,
                "time_generated": record.time_generated,
                "tags": record.tags,
                "user": record.user,
                "computer": record.computer,
                "pid": record.pid,
                "native_thread_id": record.native_thread_id,
                "managed_thread_id": record.managed_thread_id,
                "write_information_stream": record.write_information_stream,
            } for record in streams.information))
        finally:
            pipeline.clear_streams()

    def metadata(self) -> dict[str, Any]:
        return {
            "truncated": any(reasons & TRUNCATION_REASONS for reasons in self.loss.values()),
            "serialization_loss": {name: sorted(reasons) for name, reasons in self.loss.items()},
            "discarded_stream_records": dict(self.discarded),
        }

    def _append(self, name: str, items: Iterable[Any]) -> None:
        target = self.records[name]
        losses = self.loss.get(name, set())
        for item in items:
            if not self._remaining_records:
                losses.add("record_limit")
                break
            comma = int(bool(target))
            if self._remaining_bytes <= comma:
                losses.add("byte_limit")
                break
            value = _Record(losses).convert(item)
            size = len(json_text(value)) + comma
            if size > self._remaining_bytes:
                losses.add("byte_limit")
                continue
            target.append(value)
            self._remaining_bytes -= size
            self._remaining_records -= 1
        if losses:
            self.loss[name] = losses


class _Record:
    def __init__(self, losses: set[str]) -> None:
        from pypsrp.complex_objects import GenericComplexObject

        self.ps_object_type = GenericComplexObject
        self.losses = losses
        self.remaining = MAX_NODES
        self.ancestors: set[int] = set()

    def omitted(self, reason: str) -> dict[str, str]:
        self.losses.add(reason)
        return {"omitted": reason}

    def convert(self, value: Any, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            return self.omitted("depth_limit")
        if not self.remaining:
            return self.omitted("node_limit")
        self.remaining -= 1
        if isinstance(value, str):
            if len(value) > MAX_STRING:
                self.losses.add("string_limit")
            return value[:MAX_STRING]
        if value is None or isinstance(value, (bool, int)):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else {"type": "float", "value": str(value)}
        if isinstance(value, (date, time)):
            return value.isoformat()
        if isinstance(value, UUID):
            return str(value)
        if isinstance(value, bytes):
            raw_limit = MAX_STRING // 4 * 3
            if len(value) > raw_limit:
                self.losses.add("string_limit")
            return {"encoding": "base64", "data": b64encode(value[:raw_limit]).decode("ascii")}
        if not isinstance(value, (self.ps_object_type, dict, list, tuple)):
            self.losses.add("unsupported_type")
            return {"unsupported_type": type(value).__name__}
        identity = id(value)
        if identity in self.ancestors:
            return self.omitted("cyclic_reference")
        self.ancestors.add(identity)
        try:
            return self._collection(value, depth + 1)
        finally:
            self.ancestors.remove(identity)

    def _collection(self, value: Any, depth: int) -> Any:
        if isinstance(value, self.ps_object_type):
            return {
                "types": self.convert(value.types, depth),
                "adapted": self.convert(value.adapted_properties, depth),
                "extended": self.convert(value.extended_properties, depth),
                "property_sets": self.convert(value.property_sets, depth),
                "text": self.convert(value.to_string, depth),
            }
        if len(value) > MAX_ITEMS:
            self.losses.add("collection_limit")
        if not isinstance(value, dict):
            return [self.convert(item, depth) for item in value[:MAX_ITEMS]]
        items = list(islice(value.items(), MAX_ITEMS))
        if all(isinstance(key, str) and len(key) <= MAX_STRING for key, _ in items):
            return {key: self.convert(item, depth) for key, item in items}
        # Keep key types and avoid collisions between long, truncated keys.
        return {"entries": [[self.convert(key, depth), self.convert(item, depth)] for key, item in items]}
