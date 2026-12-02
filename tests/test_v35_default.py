"""The server targets v3.5 only."""

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from vectra_mcp_server.config import API_VERSION, VectraConfig
from vectra_mcp_server.vectra_client import VectraClient, VectraNotFoundError


def make_client(responses):
    client = VectraClient.__new__(VectraClient)
    client._endpoint_limiters = {}
    client.rate_limiter = SimpleNamespace(acquire=AsyncMock())
    client.token_manager = SimpleNamespace(get_access_token=AsyncMock(return_value="t"))
    client.config = SimpleNamespace(
        api_base_url="https://t.example/api/v3.5", base_url="https://t.example", api_version="v3.5"
    )
    client.logger = logging.getLogger("test-v35")
    client.client = SimpleNamespace(request=AsyncMock(side_effect=responses))
    return client


def test_the_tool_owns_the_api_version():
    assert API_VERSION == "v3.5"
    assert VectraConfig.model_fields["api_version"].default == API_VERSION


async def test_calls_go_to_v35():
    c = make_client([httpx.Response(200, json={"results": []})])
    await c._make_request("GET", "groups")
    assert c.client.request.await_args.kwargs["url"] == "https://t.example/api/v3.5/groups"


async def test_a_404_is_raised_without_a_retry():
    c = make_client([httpx.Response(404), httpx.Response(200, json={})])
    with pytest.raises(VectraNotFoundError):
        await c._make_request("GET", "groups")
    assert c.client.request.await_count == 1


def test_any_configured_version_is_ignored():
    from vectra_mcp_server.config import _validate_api_version
    for configured in ("v3.4", "v3", "v9", "", None, "v3.5"):
        assert _validate_api_version(configured) == API_VERSION
