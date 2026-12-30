import json

import httpx
import pytest

from ikuai_auth_billing.config import Settings
from ikuai_auth_billing.ikuai_client import IKuaiClient, WRITE_ACTIONS
from ikuai_auth_billing.tools_readonly import ReadOnlyTools
from mock_transport import authenticated_transport


BASE_URL = "https://192.0.2.1"


def make_settings(*, allow_production_writes: bool = True):
    return Settings(
        base_url=BASE_URL, username="operator", password="placeholder",
        allow_production_writes=allow_production_writes,
    )


@pytest.mark.asyncio
async def test_disable_allowlist_and_exact_down_payload():
    seen = []

    async def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"Result": 30000})

    client = IKuaiClient(make_settings(), transport=authenticated_transport(handler))
    try:
        result = await client.call_write("pppuser_down", payload={"param": {"id": "1"}})
        rejected = await client.call_write("pppuser_down", payload={"param": {"id": "1", "username": "bad"}})
    finally:
        await client.aclose()
    assert result["Result"] == 30000
    assert seen == [{"func_name": "pppuser", "action": "down", "param": {"id": "1"}}]
    assert rejected["status"] == "validation_error"
    assert set(WRITE_ACTIONS) == {"pppuser_add", "pppuser_paylog_add", "pppuser_down", "pppuser_edit"}


@pytest.mark.asyncio
async def test_prepare_disable_name_ambiguous_and_not_found():
    async def handler(request):
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 2, "data": [
            {"id": 1, "username": "a", "name": "同名"},
            {"id": 2, "username": "b", "name": "同名"},
        ]}})

    tools = ReadOnlyTools(make_settings(), IKuaiClient(make_settings(), transport=authenticated_transport(handler)))
    try:
        ambiguous = await tools.prepare_disable_account(name="同名")
        missing = await tools.prepare_disable_account(username="missing")
    finally:
        await tools.close()
    assert ambiguous["status"] == "ambiguous"
    assert missing["status"] == "not_found"


@pytest.mark.asyncio
async def test_disable_confirm_rechecks_identity_readback_and_duplicate_no_down():
    accounts = [{"id": 1, "username": "test-user", "name": "测试", "enabled": "yes"}]
    calls = []

    async def handler(request):
        payload = json.loads(request.content)
        calls.append(payload)
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": accounts}})
        assert payload == {"func_name": "pppuser", "action": "down", "param": {"id": "1"}}
        accounts[0]["enabled"] = "no"
        return httpx.Response(200, json={"Result": 30000})

    tools = ReadOnlyTools(make_settings(), IKuaiClient(make_settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_disable_account(username="test-user")
        confirmed = await tools.confirm_disable_account(preview["plan"]["preview_id"])
        preview_again = await tools.prepare_disable_account(username="test-user")
        repeated = await tools.confirm_disable_account(preview_again["plan"]["preview_id"])
    finally:
        await tools.close()
    assert confirmed["status"] == "ok"
    assert confirmed["verification"] == {"username": "test-user", "name": "测试", "id": "1", "status": "no"}
    assert repeated["status"] == "already_disabled"
    assert [call["action"] for call in calls] == ["show", "show", "down", "show", "show", "show"]
    assert "password" not in str(confirmed)


@pytest.mark.asyncio
async def test_disable_write_exception_is_redacted():
    count = 0

    async def handler(request):
        nonlocal count
        count += 1
        if count == 1:
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [{"id": 1, "username": "safe", "name": "安全", "enabled": "yes"}]}})
        raise RuntimeError("request had password=secret")

    tools = ReadOnlyTools(make_settings(), IKuaiClient(make_settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_disable_account(username="safe")
        result = await tools.confirm_disable_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "conflict_check_failed"
    assert "password=secret" not in str(result)


@pytest.mark.asyncio
async def test_disable_confirm_identity_change_blocks_write():
    calls = []

    async def handler(request):
        payload = json.loads(request.content)
        calls.append(payload)
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [{"id": 2, "username": "safe", "name": "换人", "enabled": "yes"}]}})

    tools = ReadOnlyTools(make_settings(), IKuaiClient(make_settings(), transport=authenticated_transport(handler)))
    try:
        # First response is the prepare lookup; second is the confirm re-check.
        async def changing_handler(request):
            payload = json.loads(request.content)
            calls.append(payload)
            if len(calls) == 1:
                data = [{"id": 1, "username": "safe", "name": "安全", "enabled": "yes"}]
            else:
                data = [{"id": 2, "username": "safe", "name": "换人", "enabled": "yes"}]
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": data}})
        await tools.close()
        tools = ReadOnlyTools(make_settings(), IKuaiClient(make_settings(), transport=authenticated_transport(changing_handler)))
        preview = await tools.prepare_disable_account(username="safe")
        result = await tools.confirm_disable_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "conflict"
    assert len(calls) == 2
    assert all(call["action"] == "show" for call in calls)
