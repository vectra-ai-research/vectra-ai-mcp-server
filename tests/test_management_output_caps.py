"""list_groups and list_platform_users must not flood the caller.

Against a real tenant they returned 325k and 203k characters: every group
carried its full member list, and users defaulted to 1000.
"""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from vectra_mcp_server.tool.management_tools import ManagementMCPTools


def tools(client):
    return ManagementMCPTools(None, client)


def group(i, members=3):
    return {"id": i, "name": f"g{i}", "type": "host", "members": list(range(members)), "rules": []}


@pytest.fixture
def client():
    c = MagicMock()
    c.get_groups = AsyncMock(return_value={"count": 2, "results": [group(1), group(2)]})
    c.get_users = AsyncMock(return_value={"count": 2, "results": [{"id": 1}, {"id": 2}]})
    return c


async def test_groups_leave_members_out_by_default(client):
    out = json.loads(await tools(client).list_groups())
    for g in out["groups"]:
        assert "members" not in g
        assert g["member_count"] == 3


async def test_members_come_back_when_asked(client):
    out = json.loads(await tools(client).list_groups(include_members=True))
    assert out["groups"][0]["members"] == [0, 1, 2]


async def test_a_huge_member_list_is_cut_and_flagged(client):
    client.get_groups.return_value = {"count": 1, "results": [group(1, members=5000)]}
    g = json.loads(await tools(client).list_groups(include_members=True))["groups"][0]
    assert len(g["members"]) == 100
    assert g["members_truncated"] is True
    assert g["member_count"] == 5000


async def test_groups_are_limited_and_the_total_is_reported(client):
    client.get_groups.return_value = {"count": 400, "results": [group(i) for i in range(50)]}
    out = json.loads(await tools(client).list_groups())
    assert client.get_groups.await_args.kwargs["page_size"] == 50
    assert out["group_count"] == 50
    assert out["total_matching"] == 400
    assert "Showing 50 of 400" in out["note"]


async def test_no_note_when_everything_fit(client):
    out = json.loads(await tools(client).list_groups())
    assert "note" not in out


async def test_users_default_to_fifty_and_report_the_total(client):
    client.get_users.return_value = {"count": 900, "results": [{"id": i} for i in range(50)]}
    out = json.loads(await tools(client).list_platform_users())
    assert client.get_users.await_args.kwargs["page_size"] == 50
    assert out["user_count"] == 50
    assert out["total_matching"] == 900
    assert "Showing 50 of 900" in out["note"]


async def test_users_are_fetched_once(client):
    await tools(client).list_platform_users()
    assert client.get_users.await_count == 1


async def test_user_limit_can_be_raised(client):
    await tools(client).list_platform_users(limit=500)
    assert client.get_users.await_args.kwargs["page_size"] == 500
