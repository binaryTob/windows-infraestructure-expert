from datetime import datetime, timezone
from struct import pack
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

import pytest
from pypsrp.complex_objects import GenericComplexObject, PSInvocationState as State
from pypsrp.messages import Destination, MessageType
from pypsrp.powershell import Fragment, PowerShell, RunspacePool
from pypsrp.serializer import Serializer

from windows_expert.connection import connect
from windows_expert.models import ConfigurationError, Host
from windows_expert.results import STREAM_NAMES, Streams, json_text


def test_pinned_pypsrp_routes_wire_records_to_distinct_streams(monkeypatch) -> None:
    # Handwritten CLIXML exercises the pinned decoder without relying on the
    # same library's encoder or opening a socket.
    with connect(Host("windows.example.test")) as client:
        pool = RunspacePool(client)
        ps = PowerShell(pool)
        ps.state = State.RUNNING
        pool.pipelines[ps.id] = ps
        messages = [
            (MessageType.PIPELINE_OUTPUT, "<DT>2026-02-10T13:14:15.1234567+01:00</DT>"),
            (MessageType.VERBOSE_RECORD, """
                <Obj RefId="0"><MS><S N="InformationalRecord_Message">detail</S>
                <B N="InformationalRecord_SerializeInvocationInfo">false</B></MS></Obj>"""),
            (MessageType.INFORMATION_RECORD, """
                <Obj RefId="0"><MS>
                  <Obj N="MessageData" RefId="1">
                    <TN RefId="0"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN>
                    <MS><I32 N="Count">7</I32></MS>
                  </Obj>
                  <S N="Source">Lab</S><DT N="TimeGenerated">2026-02-10T12:14:15.1234567Z</DT>
                  <Obj N="Tags" RefId="2"><LST><S>tag</S></LST></Obj>
                  <S N="User">demo</S><S N="Computer">LAB</S>
                  <U32 N="ProcessId">7</U32><U32 N="NativeThreadId">8</U32>
                  <U32 N="ManagedThreadId">9</U32><B N="WriteInformationStream">true</B>
                </MS></Obj>"""),
            (MessageType.PIPELINE_STATE, '<Obj RefId="0"><MS><I32 N="PipelineState">4</I32></MS></Obj>'),
        ]
        wire = bytearray()
        for index, (kind, xml) in enumerate(messages, start=1):
            data = pack("<II", Destination.CLIENT, kind) + UUID(pool.id).bytes_le + UUID(ps.id).bytes_le
            wire.extend(Fragment(index, 0, data + xml.strip().encode(), start=True, end=True).pack())
        monkeypatch.setattr(pool.shell, "receive", Mock(return_value=("", None, {"stdout": bytes(wire)})))
        ps.poll_invoke()
        streams = Streams()
        streams.capture(ps)
        streams.capture(ps)  # clear_streams resets every list, including output.
        assert ps.state == State.COMPLETED
        assert streams.records["output"] == ["2026-02-10T13:14:15.1234567+01:00"]
        assert streams.records["verbose"] == ["detail"]
        info, = streams.records["information"]
        assert info["message_data"]["extended"] == {"Count": 7}
        assert info["tags"] == ["tag"]
        assert info["time_generated"] == "2026-02-10T12:14:15.1234567Z"
        assert info["source"] == "Lab"
        assert info["pid"] == 7
        assert info["write_information_stream"] is True
        assert streams.metadata()["serialization_loss"] == {}


def pipeline():
    client = Mock(had_errors=False)
    client.output = ["payload"]
    client.streams = SimpleNamespace(
        error=[SimpleNamespace(details_message="oops", fq_error="id", category=1)],
        warning=[SimpleNamespace(message="watch out")],
        verbose=[SimpleNamespace(message="trace")],
        information=[SimpleNamespace(
            message_data="info", source="lab", time_generated=None, tags=[],
            user=None, computer=None, pid=None, native_thread_id=None, managed_thread_id=None,
            write_information_stream=None,
        )],
        debug=[object(), object()],
        progress=[object()],
    )
    return client


@pytest.mark.parametrize("name", STREAM_NAMES)
def test_all_streams_have_record_and_byte_limits(name) -> None:
    ps = pipeline()
    attributes = {"errors": "error", "warnings": "warning", "verbose": "verbose", "information": "information"}
    if name == "output":
        ps.output = ["x" * 2000, "small", "also small"]
    else:
        attr = attributes[name]
        record, = getattr(ps.streams, attr)
        field = {"errors": "details_message", "information": "message_data"}.get(name, "message")
        big = SimpleNamespace(**{**vars(record), field: "x" * 2000})
        setattr(ps.streams, attr, [big, record, record])

    streams = Streams(max_bytes=1024)
    streams.capture(ps)
    assert streams.metadata()["serialization_loss"] == {name: ["byte_limit"]}
    assert streams.metadata()["truncated"]
    assert streams.metadata()["discarded_stream_records"] == {"debug": 2, "progress": 1}
    assert sum(len(json_text(items)) for items in streams.records.values()) <= 1024
    assert len(streams.records[name]) == 2  # An oversized record does not consume the remaining budget.
    ps.clear_streams.assert_called_once()

    streams = Streams(max_records=1)
    streams.capture(ps)
    assert streams.had_errors
    assert sum(len(items) for items in streams.records.values()) == 1
    assert streams.metadata()["serialization_loss"][name] == ["record_limit"]


def test_serialization_preserves_shapes_and_marks_unsupported_values() -> None:
    serializer = Serializer()
    obj = GenericComplexObject()
    obj.types = ["Example.Class", "System.Object"]
    obj.adapted_properties = {"Name": "á 😀"}
    obj.extended_properties = {"Map": {1: ["value", None], "1": [False, 2]}}
    obj.property_sets = [serializer.deserialize("<BA>AAEC</BA>"), serializer.deserialize("<D>1.23456789</D>")]
    obj.to_string = "display"
    obj.extended_properties["Cycle"] = obj
    ps = pipeline()
    ps.output = [
        obj, serializer.deserialize("<SS>opaque</SS>"), datetime(2026, 2, 10, tzinfo=timezone.utc),
        serializer.deserialize("<G>99cee890-9441-4f30-b22e-68e632eb323f</G>"), float("inf"),
    ]
    streams = Streams()
    streams.capture(ps)
    record, opaque, time, guid, nonfinite = streams.records["output"]
    assert record == {
        "types": ["Example.Class", "System.Object"],
        "adapted": {"Name": "á 😀"},
        "extended": {"Map": {"entries": [[1, ["value", None]], ["1", [False, 2]]]},
                     "Cycle": {"omitted": "cyclic_reference"}},
        "property_sets": [{"encoding": "base64", "data": "AAEC"}, "1.23456789"],
        "text": "display",
    }
    assert opaque == {"unsupported_type": "Element"}
    assert "opaque" not in json_text(record)
    assert time == "2026-02-10T00:00:00+00:00"
    assert guid == "99cee890-9441-4f30-b22e-68e632eb323f"
    assert nonfinite == {"type": "float", "value": "inf"}
    assert streams.metadata()["serialization_loss"] == {"output": ["cyclic_reference", "unsupported_type"]}
    assert not streams.metadata()["truncated"]


def test_nested_limits_are_reported_without_creating_colliding_json_keys() -> None:
    nested = None
    for _ in range(12):
        nested = [nested]
    ps = pipeline()
    ps.output = [
        {"x" * 4096: 1, "x" * 4096 + "y": 2},
        [[0] * 48] * 50,
        nested,
    ]
    streams = Streams()
    streams.capture(ps)
    assert [entry[1] for entry in streams.records["output"][0]["entries"]] == [1, 2]
    assert streams.metadata()["serialization_loss"]["output"] == [
        "collection_limit", "depth_limit", "node_limit", "string_limit",
    ]
    assert streams.metadata()["truncated"]


@pytest.mark.parametrize("settings", [
    {"max_stream_bytes": 1023}, {"max_stream_bytes": 262145},
    {"max_stream_records": 0}, {"max_stream_records": 1001}, {"max_stream_records": True},
])
def test_output_limits_reject_unsafe_inventory_values(settings) -> None:
    with pytest.raises(ConfigurationError):
        Host("windows.example.test", **settings)
