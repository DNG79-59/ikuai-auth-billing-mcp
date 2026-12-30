import json

import httpx
import pytest

from ikuai_auth_billing.config import ConfigurationError, Settings, load_settings
from ikuai_auth_billing.server import build_server
from ikuai_auth_billing.ikuai_client import IKuaiClient
from ikuai_auth_billing.tools_readonly import ReadOnlyTools
from mock_transport import authenticated_transport


BASE_URL = "https://192.0.2.1"


def settings(*, allow_production_writes: bool = True, write_username_prefix: str | None = "mcp-test-20261229-"):
    return Settings(
        base_url=BASE_URL,
        username="operator",
        password="placeholder",
        allow_production_writes=allow_production_writes,
        write_username_prefix=write_username_prefix,
    )


def test_only_configured_test_prefix_is_allowed_for_real_write_workflows():
    scoped = Settings(
        base_url=BASE_URL, username="operator", password="placeholder",
        write_username_prefix="mcp-test-20261229-",
    )
    assert scoped.write_username_prefix == "mcp-test-20261229-"
    assert scoped.allow_production_writes is False


def client_for(handler):
    return IKuaiClient(settings(), transport=authenticated_transport(handler))


def test_production_write_gate_is_explicit_and_prefix_remains_allowed():
    default_tools = ReadOnlyTools(settings(allow_production_writes=False))
    try:
        assert default_tools._write_scope_error("alice") is not None
        assert default_tools._write_scope_error("mcp-test-20261229-01") is None
    finally:
        default_tools.store.close()

    enabled_tools = ReadOnlyTools(settings(allow_production_writes=True))
    try:
        assert enabled_tools._write_scope_error("alice") is None
    finally:
        enabled_tools.store.close()

    empty_prefix_tools = ReadOnlyTools(
        settings(allow_production_writes=False, write_username_prefix="")
    )
    try:
        assert empty_prefix_tools._write_scope_error("alice") is not None
    finally:
        empty_prefix_tools.store.close()


def test_load_settings_parses_production_write_switch_strictly(monkeypatch):
    monkeypatch.setenv("IKUAI_BASE_URL", "https://192.168.216.1")
    monkeypatch.delenv("IKUAI_ALLOW_PRODUCTION_WRITES", raising=False)
    assert load_settings().allow_production_writes is False
    monkeypatch.setenv("IKUAI_ALLOW_PRODUCTION_WRITES", "true")
    assert load_settings().allow_production_writes is True
    monkeypatch.setenv("IKUAI_ALLOW_PRODUCTION_WRITES", "false")
    assert load_settings().allow_production_writes is False
    monkeypatch.setenv("IKUAI_ALLOW_PRODUCTION_WRITES", "yes")
    with pytest.raises(ConfigurationError, match="true 或 false"):
        load_settings()


@pytest.mark.asyncio
async def test_write_scope_applies_to_real_prepare_paths_without_writes():
    calls = []

    async def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    default_tools = ReadOnlyTools(settings(allow_production_writes=False), client_for(handler))
    try:
        rejected = await default_tools.prepare_open_account("Alice", "alice")
        test_preview = await default_tools.prepare_open_account(
            "Test", "mcp-test-20261229-01", password="placeholder", ip_mode="fixed",
            fixed_ip="192.168.220.2",
        )
    finally:
        await default_tools.close()
    assert rejected["status"] == "rejected"
    assert test_preview["status"] == "preview"

    enabled_tools = ReadOnlyTools(settings(allow_production_writes=True), client_for(handler))
    try:
        production_preview = await enabled_tools.prepare_open_account("Alice", "alice")
    finally:
        await enabled_tools.close()
    assert production_preview["status"] == "preview"

    empty_prefix_tools = ReadOnlyTools(
        settings(allow_production_writes=False, write_username_prefix=""), client_for(handler)
    )
    try:
        empty_prefix_rejected = await empty_prefix_tools.prepare_open_account("Alice", "alice")
    finally:
        await empty_prefix_tools.close()
    assert empty_prefix_rejected["status"] == "rejected"


def full_editable_account():
    return {
        "id": 1, "username": "alice", "passwd": "existing-placeholder", "enabled": "yes",
        "ppptype": "any", "bind_ifname": "any", "share": 1, "auto_mac": 0,
        "upload": 0, "download": 0, "bind_vlanid": 0, "packages": 0, "comment": "",
        "auto_vlanid": 1, "ip_addr": "", "mac": "", "address": "", "name": "Alice",
        "phone": "", "cardid": "", "ip_type": 0, "pppoev6_wan": "", "start_time": 1700000000,
        "create_time": "", "expires": 1893456000, "feemoney": 0,
    }


@pytest.mark.asyncio
async def test_list_accounts_is_safe_page_with_total_and_boundary_validation():
    async def handler(request):
        payload = json.loads(request.content)
        assert payload["param"]["limit"] == "10,100"
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"total": 101, "data": [{
                "id": 1, "username": "disabled", "name": "停用",
                "enabled": "no", "passwd": "never-return",
            }]},
        })

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        result = await tools.list_accounts(limit=100, offset=10)
        assert result["total"] == 101
        assert result["accounts"] == [{
            "id": 1, "username": "disabled", "name": "停用", "enabled": "no",
        }]
        with pytest.raises(ValueError):
            await tools.list_accounts(limit=0)
        with pytest.raises(ValueError):
            await tools.list_accounts(limit=101)
        with pytest.raises(ValueError):
            await tools.list_accounts(offset=-1)
    finally:
        await tools.close()


@pytest.mark.asyncio
async def test_list_accounts_empty_page_and_inconsistent_total_are_safe():
    async def empty(request):
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": []}})

    tools = ReadOnlyTools(settings(), client_for(empty))
    try:
        result = await tools.list_accounts(offset=0)
        assert result["status"] == "invalid_response"
        assert result["partial"] is True
    finally:
        await tools.close()

    calls = 0

    async def changing_total(request):
        nonlocal calls
        calls += 1
        total = 2 if calls == 1 else 3
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"total": total, "data": [{"username": f"u{calls}"}]},
        })

    tools = ReadOnlyTools(settings(), client_for(changing_total))
    try:
        result = await tools.search_accounts()
        assert result["status"] == "partial"
        assert "total 不一致" in result["message"]
    finally:
        await tools.close()


@pytest.mark.asyncio
async def test_network_timeout_is_safe_error():
    async def timeout(request):
        raise httpx.ReadTimeout("timeout", request=request)

    tools = ReadOnlyTools(settings(), client_for(timeout))
    try:
        result = await tools.list_accounts()
        assert result["status"] == "transport_error"
        assert "timeout" not in str(result).lower()
    finally:
        await tools.close()


@pytest.mark.asyncio
async def test_renew_and_change_password_use_confirmed_edit_sequence_without_secret_echo():
    calls = []
    account = full_editable_account()

    async def handler(request):
        payload = json.loads(request.content)
        calls.append(payload)
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [account]}})
        if payload["action"] == "edit":
            account.update(payload["param"])
        return httpx.Response(200, json={"Result": 30000})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        renew = await tools.prepare_renew_account(username="alice", days=30)
        renewed = await tools.confirm_renew_account(renew["plan"]["preview_id"])
        password = "not-to-be-returned"
        change = await tools.prepare_change_password("alice", password)
        changed = await tools.confirm_change_password(change["plan"]["preview_id"])
    finally:
        await tools.close()
    assert renewed["status"] == "ok"
    assert changed["status"] == "ok"
    assert password not in str(change)
    assert password not in str(changed)
    actions = [call["action"] for call in calls]
    assert actions[:6] == ["show", "show", "show", "edit", "paylog_add", "show"]
    assert actions.count("edit") == 2
    assert actions.count("paylog_add") == 1
    paylog = next(call["param"] for call in calls if call["action"] == "paylog_add")
    assert paylog["name"] == "Alice"
    assert paylog["username"] == "alice"
    assert paylog["packname"] == "\u81ea\u5b9a\u4e49"
    assert paylog["feemoney"] == 0
    assert paylog["action"] == "\u5957\u9910\u7eed\u8d39"
    assert set(next(call["param"] for call in calls if call["action"] == "edit")) == {
        "id", "username", "passwd", "enabled", "ppptype", "bind_ifname", "share",
        "auto_mac", "upload", "download", "bind_vlanid", "packages", "comment",
        "auto_vlanid", "ip_addr", "mac", "address", "name", "phone", "cardid",
        "ip_type", "pppoev6_wan", "start_time", "create_time", "expires", "feemoney",
    }


@pytest.mark.asyncio
async def test_fixed_ip_preview_validates_pool_without_binding():
    async def fail_if_called(request):
        raise AssertionError("fixed IP preview must not call HTTP")

    tools = ReadOnlyTools(settings(), client_for(fail_if_called))
    try:
        valid = await tools.prepare_allocate_fixed_ip("192.168.220.62")
        invalid = await tools.prepare_allocate_fixed_ip("192.168.220.63")
    finally:
        await tools.close()
    assert valid["status"] == "preview"
    assert invalid["status"] == "validation_error"
    assert valid["plan"]["pool_start"] == "192.168.220.2"
    assert valid["plan"]["pool_end"] == "192.168.220.62"


@pytest.mark.parametrize(
    "base_url",
    [
        "http://192.168.216.2",
        "https:///missing-host",
        "https://192.168.216.2/path",
        "https://192.168.216.2/?mode=debug",
        "https://192.168.216.2/#fragment",
    ],
)
def test_base_url_rejects_insecure_or_ambiguous_targets(monkeypatch, base_url):
    monkeypatch.setenv("IKUAI_BASE_URL", base_url)
    with pytest.raises(ConfigurationError):
        load_settings()


def test_base_url_accepts_default_and_custom_https_hosts(monkeypatch):
    monkeypatch.setenv("IKUAI_BASE_URL", "https://192.168.216.1")
    assert load_settings().base_url == "https://192.168.216.1"
    monkeypatch.setenv("IKUAI_BASE_URL", "https://ikuai.example.test/")
    assert load_settings().base_url == "https://ikuai.example.test"


def test_allowed_hosts_rejects_and_accepts_custom_host(monkeypatch):
    monkeypatch.setenv("IKUAI_BASE_URL", "https://ikuai.example.test")
    monkeypatch.setenv("IKUAI_ALLOWED_HOSTS", "192.168.216.1, trusted.example.test")
    with pytest.raises(ConfigurationError, match="白名单"):
        load_settings()
    monkeypatch.setenv("IKUAI_BASE_URL", "https://trusted.example.test")
    assert load_settings().base_url == "https://trusted.example.test"


def test_mcp_registers_new_tools_without_needing_runtime_credentials(monkeypatch):
    monkeypatch.setenv("IKUAI_BASE_URL", "https://192.168.216.1")
    monkeypatch.setenv("IKUAI_USERNAME", "operator")
    monkeypatch.setenv("IKUAI_PASSWORD", "placeholder")
    server = build_server()
    # FastMCP exposes list_tools asynchronously; this checks registration
    # rather than making any network request.
    import asyncio
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert {"list_accounts", "get_account_by_name", "prepare_renew_account",
            "confirm_renew_account", "prepare_change_password",
            "confirm_change_password", "prepare_allocate_fixed_ip",
            "sync_inventory", "report_ip_conflicts"} <= names


@pytest.mark.asyncio
async def test_name_lookup_remains_ambiguous():
    async def handler(request):
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"total": 2, "data": [
                {"username": "a", "name": "同名"},
                {"username": "b", "name": "同名"},
            ]},
        })

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        result = await tools.get_account_by_name("同名")
    finally:
        await tools.close()
    assert result["status"] == "ambiguous"
    assert {item["username"] for item in result["candidates"]} == {"a", "b"}
    assert "passwd" not in str(result)
    assert "password" not in str(result)
    assert "token" not in str(result)
    assert "cookie" not in str(result)


@pytest.mark.asyncio
async def test_confirm_preview_is_one_time_for_confirmed_renewal():
    account = full_editable_account()

    async def handler(request):
        payload = json.loads(request.content)
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": [account]}})
        if payload["action"] == "edit":
            account.update(payload["param"])
        return httpx.Response(200, json={"Result": 30000})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        preview = await tools.prepare_renew_account(username="alice")
        first = await tools.confirm_renew_account(preview["plan"]["preview_id"])
        second = await tools.confirm_renew_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert first["status"] == "ok"
    assert second["status"] == "conflict"


@pytest.mark.asyncio
async def test_result_error_is_not_presented_as_account_data():
    async def handler(request):
        return httpx.Response(200, json={"Result": 10001, "ErrMsg": "denied", "Data": {"data": []}})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        result = await tools.list_accounts()
    finally:
        await tools.close()
    assert result["status"] == "ikuai_error"
    assert "accounts" not in result


@pytest.mark.asyncio
async def test_change_password_requires_existing_account():
    async def handler(request):
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        result = await tools.prepare_change_password("missing", "secret-not-returned")
    finally:
        await tools.close()
    assert result["status"] == "not_found"
    assert "secret-not-returned" not in str(result)


@pytest.mark.asyncio
async def test_write_after_verification_failure_is_partial():
    actions = []
    async def handler(request):
        payload = json.loads(request.content)
        actions.append(payload["action"])
        if payload["action"] == "show":
            return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        preview = await tools.prepare_open_account(
            "Alice", "alice-new", "secret-not-returned", "fixed", "192.168.220.2"
        )
        result = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert result["status"] == "partial_failure"
    assert "secret-not-returned" not in str(result)
    assert actions == ["show", "show", "add", "paylog_add", "show"]


@pytest.mark.asyncio
async def test_idempotent_disable_preview_confirmation():
    accounts = [{"id": 1, "username": "alice", "name": "Alice", "enabled": "no"}]
    async def handler(request):
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": accounts}})

    tools = ReadOnlyTools(settings(), client_for(handler))
    try:
        preview = await tools.prepare_disable_account(username="alice")
        first = await tools.confirm_disable_account(preview["plan"]["preview_id"])
        second = await tools.confirm_disable_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert first["status"] == "already_disabled"
    assert second["status"] == "conflict"


@pytest.mark.asyncio
async def test_expiry_string_zero_and_timezone_are_supported():
    from datetime import datetime, timezone
    from ikuai_auth_billing.tools_readonly import filter_expiring_accounts
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    rows = [
        {"username": "zero", "expires": "0"},
        {"username": "naive", "expires_at": "2026-01-02T00:00:00"},
        {"username": "offset", "expire_time": "2026-01-02T08:00:00+08:00"},
    ]
    result = filter_expiring_accounts(rows, within_days=2, now=now)
    assert [row["username"] for row in result] == ["naive", "offset"]
