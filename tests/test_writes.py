import json

import httpx
import pytest

from ikuai_auth_billing.config import Settings
from ikuai_auth_billing.ikuai_client import IKuaiClient, WRITE_ACTIONS
from ikuai_auth_billing.tools_readonly import ReadOnlyTools
from mock_transport import authenticated_transport


BASE_URL = "https://192.0.2.1"
PLACEHOLDER_PASSWORD = "<password-placeholder>"


def settings(*, allow_production_writes: bool = True):
    return Settings(
        base_url=BASE_URL,
        username="operator",
        password="placeholder",
        allow_production_writes=allow_production_writes,
    )


@pytest.mark.asyncio
async def test_write_allowlist_and_exact_payload_without_password_echo():
    seen = []

    async def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    client = IKuaiClient(settings(), transport=authenticated_transport(handler))
    try:
        result = await client.call_write("pppuser_add", payload={"func_name": "evil", "action": "delete"})
        assert result["status"] == "validation_error"
        assert not seen
        params = {
            "username": "new-user", "passwd": PLACEHOLDER_PASSWORD, "enabled": "yes", "ppptype": "any",
            "bind_ifname": "any", "share": 1, "auto_mac": 0, "upload": 0, "download": 0,
            "bind_vlanid": 0, "packages": 0, "comment": "remark", "auto_vlanid": 1,
            "ip_addr": "192.168.220.30", "mac": "", "address": "", "name": "Test", "phone": "",
            "cardid": "", "ip_type": 0, "pppoev6_wan": "", "start_time": 1, "create_time": "", "expires": 0,
        }
        await client.call_write("pppuser_add", payload={"param": params})
    finally:
        await client.aclose()
    assert seen[0] == {"func_name": "pppuser", "action": "add", "param": params}
    assert PLACEHOLDER_PASSWORD not in str(result)
    assert set(WRITE_ACTIONS) == {"pppuser_add", "pppuser_paylog_add", "pppuser_down", "pppuser_edit"}


@pytest.mark.asyncio
async def test_edit_allowlist_requires_complete_captured_account_object_and_redacts_password():
    seen = []

    async def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"Result": 30000})

    params = {
        "id": 1667, "username": "mcp-test-20261229-01", "passwd": PLACEHOLDER_PASSWORD,
        "enabled": "yes", "ppptype": "any", "bind_ifname": "any", "share": 1,
        "auto_mac": 0, "upload": 0, "download": 0, "bind_vlanid": 0, "packages": 0,
        "comment": "test", "auto_vlanid": 1, "ip_addr": "192.168.220.6", "mac": "",
        "address": "", "name": "MCP Test", "phone": "", "cardid": "", "ip_type": 0,
        "pppoev6_wan": "", "start_time": 1700000000, "create_time": "",
        "expires": 1893456000, "feemoney": 0,
    }
    client = IKuaiClient(settings(), transport=authenticated_transport(handler))
    try:
        result = await client.call_write("pppuser_edit", payload={"param": params})
        rejected = await client.call_write("pppuser_edit", payload={"param": {**params, "unexpected": 1}})
    finally:
        await client.aclose()
    assert result["Result"] == 30000
    assert rejected["status"] == "validation_error"
    assert seen[0]["func_name"] == "pppuser"
    assert seen[0]["action"] == "edit"
    assert seen[0]["param"]["id"] == "1667"
    assert PLACEHOLDER_PASSWORD not in str(result)


@pytest.mark.asyncio
async def test_confirm_create_paylog_and_readback_exactly():
    calls = []
    accounts = []

    async def handler(request):
        payload = json.loads(request.content)
        calls.append(payload)
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": len(accounts), "data": accounts}})
        if payload["action"] == "add":
            accounts.append({"username": "new-user", "name": "Test", "ip_addr": "192.168.220.30", "enabled": "yes"})
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_open_account("Test", "new-user", PLACEHOLDER_PASSWORD, "fixed", "192.168.220.30", remark="remark")
        result = await tools.confirm_open_account(preview["plan"]["preview_id"])
        duplicate = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "ok"
    assert result["verification"] == {"username": "new-user", "name": "Test", "ip_addr": "192.168.220.30", "enabled": "yes"}
    assert duplicate["status"] == "conflict"
    assert [call["action"] for call in calls] == ["show", "show", "add", "paylog_add", "show"]
    assert PLACEHOLDER_PASSWORD not in str(result)


@pytest.mark.asyncio
async def test_paylog_failure_is_partial_and_does_not_retry_add():
    actions = []

    async def handler(request):
        payload = json.loads(request.content)
        actions.append(payload["action"])
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})
        if payload["action"] == "paylog_add":
            return httpx.Response(200, json={"Result": 50001, "ErrMsg": "secret failure"})
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_open_account("Test", "new-user", PLACEHOLDER_PASSWORD, "fixed", "192.168.220.30")
        result = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "partial_failure"
    assert result["next_step"]
    assert actions == ["show", "show", "add", "paylog_add"]
    assert PLACEHOLDER_PASSWORD not in str(result)


@pytest.mark.asyncio
async def test_dynamic_mode_pending_and_fixed_range_validation():
    async def handler(request):
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        dynamic = await tools.prepare_open_account("Test", "dynamic-user")
        pending = await tools.confirm_open_account(dynamic["plan"]["preview_id"])
        invalid = await tools.prepare_open_account("Test", "bad-ip", PLACEHOLDER_PASSWORD, "fixed", "192.168.220.63")
    finally:
        await tools.close()
    assert pending["status"] == "pending"
    assert invalid["status"] == "validation_error"


@pytest.mark.asyncio
async def test_write_exception_is_redacted():
    calls = 0

    async def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})
        raise RuntimeError("request contained " + PLACEHOLDER_PASSWORD)

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_open_account("Test", "new-user", PLACEHOLDER_PASSWORD, "fixed", "192.168.220.30")
        result = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "conflict_check_failed"
    assert PLACEHOLDER_PASSWORD not in str(result)
    assert "request contained" not in str(result)
