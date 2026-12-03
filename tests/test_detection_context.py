"""EDR process context on v3.5 detection events.

On v3.5 `process_context_data` is on the events endpoint at size=regular or
larger, not on the detection resource. These tests pin that the tool asks for
the larger size, and that the output collapses repeated processes into the
distinct binaries, because one binary that starts every two minutes would
otherwise fill the response with identical rows.
"""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from mcp.server.fastmcp import FastMCP

from vectra_mcp_server.detection_context import shape_detection_context
from vectra_mcp_server.tool.investigation_tools import InvestigationMCPTools

HASH = "5c49d8ac392ab05848106255c8e6e8f59d5c3b6e68281323c5f753e41a3c9bcf"
PATH = r"\Device\HarddiskVolume2\Program Files\Windows Defender Advanced Threat Protection\SenseCncProxy.exe"


def proc(pid, ts, name="SenseCncProxy.exe", sha=HASH, path=PATH, ppid=10678692, cmd=None):
    return {
        "name": name, "process_id": pid, "creation_time": ts, "sha256_hash": sha,
        "file_path": path, "account": "JUMP-STATION5$", "parent_process_id": ppid,
        "command": cmd or f"{pid} 10",
    }


def event(eid, ts, procs, change_type="new", summary=None, status="done", edr="crowdstrike"):
    ev = {
        "id": eid, "event_timestamp": ts, "change_type": change_type,
        "process_context_data": {
            edr: {
                "query_status": status, "date_created": ts, "error_message": None,
                "urls": {"investigate_entity_link": "https://falcon.example/investigate/"},
                "processes": procs,
            }
        },
    }
    if summary is not None:
        ev["summary"] = summary
    return ev


def test_repeated_instances_of_one_binary_collapse_into_one_group():
    procs = [proc(1000 + i, f"2026-11-29T14:{44 + i:02d}:14Z") for i in range(5)]
    out = shape_detection_context([event(1, "2026-11-29T14:50:00Z", procs)], 21338)
    block = out["process_context"]["crowdstrike"]
    assert block["process_count"] == 5
    assert block["distinct_binaries"] == 1
    g = block["groups"][0]
    assert g["count"] == 5
    assert g["sha256_hash"] == HASH
    assert g["parent_process_ids"] == [10678692]
    assert g["first_seen"] == "2026-11-29T14:44:14Z"
    assert g["last_seen"] == "2026-11-29T14:48:14Z"


def test_same_name_with_a_different_hash_is_a_different_binary():
    """The point of the tool: a name proves nothing, the hash does."""
    procs = [proc(1, "2026-11-29T14:00:00Z"), proc(2, "2026-11-29T14:02:00Z", sha="a" * 64)]
    out = shape_detection_context([event(1, "2026-11-29T14:10:00Z", procs)], 1)
    block = out["process_context"]["crowdstrike"]
    assert block["distinct_binaries"] == 2
    assert {g["sha256_hash"] for g in block["groups"]} == {HASH, "a" * 64}


def test_a_process_repeated_across_events_is_counted_once():
    p = [proc(1, "2026-11-29T14:00:00Z")]
    events = [event(1, "2026-11-29T14:10:00Z", p), event(2, "2026-11-29T15:10:00Z", p, "append")]
    out = shape_detection_context(events, 1)
    assert out["process_context"]["crowdstrike"]["process_count"] == 1


def test_new_processes_in_a_later_event_are_added():
    e1 = event(1, "2026-11-29T14:10:00Z", [proc(1, "2026-11-29T14:00:00Z")])
    e2 = event(2, "2026-11-29T15:10:00Z", [proc(1, "2026-11-29T14:00:00Z"), proc(2, "2026-11-29T15:00:00Z")], "append")
    out = shape_detection_context([e1, e2], 1)
    assert out["process_context"]["crowdstrike"]["process_count"] == 2


def test_raw_processes_are_capped_but_groups_cover_everything():
    procs = [proc(i, f"2026-11-29T14:{i % 60:02d}:00Z") for i in range(1, 31)]
    out = shape_detection_context([event(1, "2026-11-29T16:00:00Z", procs)], 1, process_limit=5)
    block = out["process_context"]["crowdstrike"]
    assert len(block["processes"]) == 5
    assert block["processes_truncated"] is True
    assert block["groups"][0]["count"] == 30


def test_the_most_active_binary_is_listed_first():
    procs = [proc(1, "2026-11-29T14:00:00Z", name="rare.exe", sha="b" * 64)] + [
        proc(10 + i, f"2026-11-29T14:{i:02d}:00Z") for i in range(4)
    ]
    out = shape_detection_context([event(1, "2026-11-29T15:00:00Z", procs)], 1)
    assert out["process_context"]["crowdstrike"]["groups"][0]["name"] == "SenseCncProxy.exe"


def test_the_newest_summary_snapshot_is_kept():
    e1 = event(1, "2026-11-29T14:00:00Z", [], "new", summary={"dst_ips": ["1.1.1.1"]})
    e2 = event(2, "2026-11-29T15:00:00Z", [], "append", summary={"dst_ips": ["2.2.2.2"]})
    e3 = event(3, "2026-11-29T16:00:00Z", [], "adjust", summary={"dst_ips": ["9.9.9.9"]})
    out = shape_detection_context([e1, e2, e3], 1)
    assert out["summary"] == {"dst_ips": ["2.2.2.2"]}   # adjust events carry no snapshot


def test_an_inflight_query_status_is_reported_not_hidden():
    out = shape_detection_context([event(1, "2026-11-29T14:00:00Z", [], status="inflight")], 1)
    assert out["process_context"]["crowdstrike"]["query_status"] == "inflight"


def test_no_process_context_gives_an_explanatory_note():
    out = shape_detection_context([{"id": 1, "event_timestamp": "2026-11-29T14:00:00Z"}], 7)
    assert out["process_context"] == {}
    assert "EDR" in out["note"]
    assert out["detection_id"] == 7


def test_the_note_warns_against_judging_by_name_or_path():
    out = shape_detection_context([event(1, "2026-11-29T14:00:00Z", [proc(1, "2026-11-29T14:00:00Z")])], 1)
    assert "name or path" in out["note"]
    assert "sha256_hash" in out["note"]


def test_a_second_edr_source_is_kept_separately():
    e1 = event(1, "2026-11-29T14:00:00Z", [proc(1, "2026-11-29T14:00:00Z")], edr="crowdstrike")
    e2 = event(2, "2026-11-29T14:00:00Z", [proc(2, "2026-11-29T14:00:00Z", name="x.exe")], edr="sentinelone")
    out = shape_detection_context([e1, e2], 1)
    assert set(out["process_context"]) == {"crowdstrike", "sentinelone"}


def test_a_flat_block_with_processes_directly_is_tolerated():
    ev = {"id": 1, "event_timestamp": "2026-11-29T14:00:00Z",
          "process_context_data": {"query_status": "done", "processes": [proc(1, "2026-11-29T14:00:00Z")]}}
    out = shape_detection_context([ev], 1)
    assert out["process_context"]["unknown"]["process_count"] == 1


# ---------------------------------------------------------------------------
# The tool
# ---------------------------------------------------------------------------

@pytest.fixture
def client():
    c = MagicMock()
    c.get_detection_events = AsyncMock(return_value={"events": [
        event(1, "2026-11-29T14:00:00Z", [proc(1, "2026-11-29T14:00:00Z")])
    ]})
    return c


@pytest.fixture
def tools(client):
    return InvestigationMCPTools(vectra_mcp=None, client=client)


async def test_the_tool_asks_the_events_endpoint_for_the_regular_size(tools, client):
    """size=small, the default, does not carry process_context_data."""
    await tools.get_detection_context(detection_id=21338)
    assert client.get_detection_events.await_args.kwargs["size"] == "regular"
    assert client.get_detection_events.await_args.kwargs["detection_id"] == 21338


async def test_the_tool_returns_json_with_the_shaped_context(tools):
    out = json.loads(await tools.get_detection_context(detection_id=21338))
    assert out["detection_id"] == 21338
    assert out["process_context"]["crowdstrike"]["groups"][0]["sha256_hash"] == HASH


async def test_the_process_limit_reaches_the_shaper(tools, client):
    client.get_detection_events.return_value = {"events": [
        event(1, "2026-11-29T16:00:00Z", [proc(i, f"2026-11-29T14:{i:02d}:00Z") for i in range(1, 11)])
    ]}
    out = json.loads(await tools.get_detection_context(detection_id=1, process_limit=3))
    assert len(out["process_context"]["crowdstrike"]["processes"]) == 3


async def test_a_failure_names_the_detection(tools, client):
    client.get_detection_events.side_effect = RuntimeError("boom")
    with pytest.raises(Exception) as exc:
        await tools.get_detection_context(detection_id=21338)
    assert "21338" in str(exc.value)


def registered():
    server = FastMCP(name="test")
    InvestigationMCPTools(server, MagicMock()).register_tools()
    return {t.name: t for t in server._tool_manager.list_tools()}


def test_the_tool_is_registered_and_read_only():
    assert registered()["get_detection_context"].annotations.readOnlyHint is True


def test_the_description_warns_against_trusting_names():
    d = registered()["get_detection_context"].description
    assert "sha256_hash" in d
    assert "never by its name or file path alone" in d
