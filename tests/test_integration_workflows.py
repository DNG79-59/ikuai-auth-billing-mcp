import json

import httpx
import pytest

from ikuai_auth_billing.config import Settings
from ikuai_auth_billing.ikuai_client import IKuaiClient
from ikuai_auth_billing.storage import SQLiteStore
from ikuai_auth_billing.tools_readonly import ReadOnlyTools
from mock_transport import authenticated_transport


def settings(db_path=None, *, allow_production_writes: bool = True):
    return Settings(
        base_url="https://192.0.2.1", username="operator", password="placeholder",
        database_path=db_path, allow_production_writes=allow_production_writes,
    )


@pytest.mark.asyncio
async def test_mock_normal_pagination_and_duplicate_conflict():
    calls = []

    async def handler(request):
        payload = json.loads(request.content)
        calls.append(payload)
        offset = int(payload["param"]["limit"].split(",")[0])
        if offset == 0:
            rows = [{"id": 1, "username": "alice", "name": "Alice"}]
        else:
            rows = [{"id": 2, "username": "bob", "name": "Bob"}]
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 2, "data": rows}})

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        page = await tools.search_accounts()
        duplicate = await tools.prepare_open_account("Alice", "new-user")
    finally:
        await tools.close()
    assert page["status"] == "ok"
    assert len(page["accounts"]) == 2
    assert duplicate["status"] == "duplicate_confirmation_required"
    assert len(calls) == 4


@pytest.mark.asyncio
async def test_mock_partial_failure_and_writeback_verification_failure():
    actions = []

    async def handler(request):
        payload = json.loads(request.content)
        actions.append(payload["action"])
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})
        if payload["action"] == "paylog_add":
            return httpx.Response(200, json={"Result": 50001, "ErrMsg": "billing failed"})
        return httpx.Response(200, json={"Result": 30000})

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(handler)))
    try:
        preview = await tools.prepare_open_account("New Person", "new-user", "secret-placeholder", "fixed", "192.168.220.2")
        result = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "partial_failure"
    assert actions == ["show", "show", "add", "paylog_add"]
    assert "secret-placeholder" not in str(result)


@pytest.mark.asyncio
async def test_timeout_is_safe_and_repeat_confirmation_is_conflict():
    async def timeout(request):
        raise httpx.ReadTimeout("secret timeout detail", request=request)

    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(timeout)))
    try:
        result = await tools.list_accounts()
    finally:
        await tools.close()
    assert result["status"] == "transport_error"
    assert "secret timeout detail" not in str(result)

    account_state = {
        "id": 1, "username": "alice", "passwd": "existing-placeholder", "enabled": "yes",
        "ppptype": "any", "bind_ifname": "any", "share": 1, "auto_mac": 0,
        "upload": 0, "download": 0, "bind_vlanid": 0, "packages": 0, "comment": "",
        "auto_vlanid": 1, "ip_addr": "", "mac": "", "address": "", "name": "Alice",
        "phone": "", "cardid": "", "ip_type": 0, "pppoev6_wan": "", "start_time": 1700000000,
        "create_time": "", "expires": 1893456000, "feemoney": 0,
    }

    async def account(request):
        payload = json.loads(request.content)
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [account_state]}})
        if payload["action"] == "edit":
            account_state.update(payload["param"])
        return httpx.Response(200, json={"Result": 30000})


    tools = ReadOnlyTools(settings(), IKuaiClient(settings(), transport=authenticated_transport(account)))
    try:
        preview = await tools.prepare_renew_account(username="alice", days=30, renewal_rule="from_now")
        first = await tools.confirm_renew_account(preview["plan"]["preview_id"])
        second = await tools.confirm_renew_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert first["status"] == "ok"
    assert second["status"] == "conflict"


@pytest.mark.asyncio
async def test_sqlite_ip_pool_is_sequential_persistent_and_locked_by_transaction(tmp_path):
    db_path = tmp_path / "state.sqlite3"
    first = SQLiteStore(db_path)
    one = first.reserve_ip(reservation_id="one")
    second = first.reserve_ip(reservation_id="two")
    assert one["ip_address"] == "192.168.220.2"
    assert second["ip_address"] == "192.168.220.3"
    first.close()

    reopened = SQLiteStore(db_path)
    try:
        assert reopened.ip_state("192.168.220.2")["status"] == "reserved"
        assert reopened.ip_state("192.168.220.3")["status"] == "reserved"
        assert reopened.count("ip_pool") == 61
    finally:
        reopened.close()


@pytest.mark.asyncio
async def test_fixed_ip_and_dynamic_conversion_remain_pending_without_unknown_http_actions(tmp_path):
    calls = []

    account_state = {
        "id": 1, "username": "dynamic", "passwd": "existing-placeholder", "enabled": "yes",
        "ppptype": "any", "bind_ifname": "any", "share": 1, "auto_mac": 0,
        "upload": 0, "download": 0, "bind_vlanid": 0, "packages": 0, "comment": "",
        "auto_vlanid": 1, "ip_addr": "", "mac": "", "address": "", "name": "Dynamic",
        "phone": "", "cardid": "", "ip_type": 0, "pppoev6_wan": "", "start_time": 1700000000,
        "create_time": "", "expires": 0, "feemoney": 0,
    }

    async def handler(request):
        calls.append(json.loads(request.content))
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [account_state]}})

    store = SQLiteStore(tmp_path / "state.sqlite3")
    client = IKuaiClient(settings(), transport=authenticated_transport(handler))
    tools = ReadOnlyTools(settings(), client, store=store)
    try:
        fixed = await tools.prepare_allocate_fixed_ip(username="dynamic")
        fixed_result = await tools.confirm_allocate_fixed_ip(fixed["plan"]["preview_id"])
        converted = await tools.prepare_convert_dynamic_to_fixed(username="dynamic")
        converted_result = await tools.confirm_convert_dynamic_to_fixed(converted["plan"]["preview_id"])
    finally:
        await tools.close()
        store.close()
    assert fixed_result["status"] == "interface_action_pending"
    assert converted_result["status"] == "interface_action_pending"
    assert fixed["plan"]["ip_address"] == "192.168.220.2"
    assert converted["status"] == "preview"
    assert converted["plan"]["ip_address"] == "192.168.220.3"
    assert all(call["action"] == "show" for call in calls)
