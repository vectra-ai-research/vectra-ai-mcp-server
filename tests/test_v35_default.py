"""The server targets v3.5 only."""

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from vectra_mcp_server.config import _SUPPORTED_API_VERSIONS, VectraConfig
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


def test_only_v35_is_supported_and_default():
    assert VectraConfig.model_fields["api_version"].default == "v3.5"
    assert _SUPPORTED_API_VERSIONS == ["v3.5"]


async def test_calls_go_to_v35():
    c = make_client([httpx.Response(200, json={"results": []})])
    await c._make_request("GET", "groups")
    assert c.client.request.await_args.kwargs["url"] == "https://t.example/api/v3.5/groups"


async def test_a_404_is_raised_without_a_retry():
    c = make_client([httpx.Response(404), httpx.Response(200, json={})])
    with pytest.raises(VectraNotFoundError):
        await c._make_request("GET", "groups")
    assert c.client.request.await_count == 1


def test_a_saved_v34_setting_is_moved_to_v35():
    from vectra_mcp_server.config import _validate_api_version
    assert _validate_api_version("v3.4") == "v3.5"
    with pytest.raises(ValueError):
        _validate_api_version("v9")
