from datetime import datetime, timezone
import asyncio
import json

import httpx
import pytest

from ikuai_auth_billing.config import ConfigurationError, Settings, load_settings
from ikuai_auth_billing.ikuai_client import IKuaiClient, READ_ACTIONS, redact_sensitive
from ikuai_auth_billing.ip_pool import generate_ip_pool
from ikuai_auth_billing.tools_readonly import ReadOnlyTools, filter_expiring_accounts
from mock_transport import authenticated_transport


BASE_URL = "https://192.0.2.1"


def make_settings(*, allow_production_writes: bool = True, write_username_prefix: str | None = "mcp-test-20261229-") -> Settings:
    return Settings(
        base_url=BASE_URL,
        username="operator",
        password="secret",
        allow_production_writes=allow_production_writes,
        write_username_prefix=write_username_prefix,
    )


def make_client(handler):
    return IKuaiClient(make_settings(), transport=authenticated_transport(handler))


def test_default_ip_pool():
    pool = generate_ip_pool()
    assert len(pool) == 61
    assert pool[0].ip_address == "192.168.220.2"
    assert pool[-1].ip_address == "192.168.220.62"
    assert all(entry.occupied is False for entry in pool)


def test_sensitive_fields_are_redacted_recursively():
    value = {
        "passwd": "secret",
        "nested": {"token": "abc", "ok": 1},
        "cookie": ["x"],
        "Authorization": "Bearer secret",
        "safe": [{"admin_password": "also-secret"}],
    }
    assert redact_sensitive(value) == {
        "passwd": "[REDACTED]",
        "nested": {"token": "[REDACTED]", "ok": 1},
        "cookie": "[REDACTED]",
        "Authorization": "[REDACTED]",
        "safe": [{"admin_password": "[REDACTED]"}],
    }


def test_expiring_accounts_support_all_confirmed_date_fields_and_zero():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    accounts = [
        {"username": "expires", "expires": "2026-01-02T00:00:00Z"},
        {"username": "expires_at", "expires_at": "2026-01-05T00:00:00Z"},
        {"username": "expire_time", "expire_time": "2026-01-07T00:00:00Z"},
        {"username": "never", "expires": 0},
        {"username": "later", "expires_at": "2026-01-20T00:00:00Z"},
        {"username": "bad", "expire_time": "not-a-date"},
    ]
    assert [
        a["username"] for a in filter_expiring_accounts(accounts, within_days=7, now=now)
    ] == ["expires", "expires_at", "expire_time"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "expected"),
    [
        (
            "list_accounts",
            {
                "func_name": "pppuser",
                "action": "show",
                "param": {
                    "TYPE": "total,data",
                    "limit": "0,20",
                    "ORDER_BY": "",
                    "ORDER": "",
                },
            },
        ),
        (
            "list_online_users",
            {
                "func_name": "ppp_online",
                "action": "show",
                "param": {
                    "TYPE": "data,total",
                    "FINDS": "username,name,ip_addr,mac,phone,comment",
                    "KEYWORDS": "",
                    "limit": "0,20",
                    "ORDER_BY": "",
                    "ORDER": "",
                    "FILTER2": "",
                    "FILTER1": "",
                },
            },
        ),
        (
            "list_packages",
            {
                "func_name": "ppp_package",
                "action": "show",
                "param": {"TYPE": "data"},
            },
        ),
    ],
)
async def test_confirmed_payloads_match_network_request(operation, expected):
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"Result": 30000, "ErrMsg": "Success", "Data": {"data": []}})

    client = make_client(handler)
    try:
        result = await client.call_read(operation)
    finally:
        await client.aclose()
    assert result["Result"] == 30000
    assert len(seen) == 1
    assert seen[0].method == "POST"
    assert seen[0].url.path == "/Action/call"
    assert json.loads(seen[0].content) == expected


@pytest.mark.asyncio
async def test_pagination_is_generic_bounded_and_does_not_add_filters():
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    client = make_client(handler)
    try:
        await client.call_read("list_accounts", limit=100, offset=40)
    finally:
        await client.aclose()
    assert seen[0]["param"]["limit"] == "40,100"
    assert set(seen[0]["param"]) == {"TYPE", "limit", "ORDER_BY", "ORDER"}

    with pytest.raises(ValueError, match="分页参数"):
        await client.call_read("list_accounts", params={"KEYWORDS": "must-not-be-remote"})
    await client.aclose()


@pytest.mark.asyncio
async def test_response_parsing_for_accounts_online_and_packages():
    responses = {
        "pppuser": {"Result": 30000, "Data": {"total": 1, "data": [{"username": "alice"}]}},
        "ppp_online": {"Result": 30000, "Data": {"total": 2, "data": [{"username": "alice"}]}},
        "ppp_package": {"Result": 30000, "Data": {"data": [{"name": "basic"}]}},
    }

    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=responses[json.loads(request.content)["func_name"]])

    client = make_client(handler)
    tools = ReadOnlyTools(make_settings(), client)
    assert (await tools._account_page())["accounts"] == [{"username": "alice"}]
    assert (await tools.list_online_users()) == {
        "status": "ok",
        "operation": "list_online_users",
        "total": 2,
        "users": [{"username": "alice"}],
    }
    assert (await tools.list_packages())["packages"] == [{"name": "basic"}]
    await tools.close()


@pytest.mark.asyncio
async def test_non_success_result_is_safe_error_and_redacted():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "Result": 10001,
                "ErrMsg": "denied",
                "Data": {"password": "do-not-return", "token": "do-not-return"},
            },
        )

    client = make_client(handler)
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()
    assert result == {
        "status": "ikuai_error",
        "operation": "list_accounts",
        "result": 10001,
        "message": "denied",
    }
    assert "password" not in str(result)
    assert "token" not in str(result)


@pytest.mark.asyncio
async def test_search_and_get_are_local_and_not_found_is_page_specific():
    async def handler(request: httpx.Request) -> httpx.Response:
        assert json.loads(request.content)["func_name"] == "pppuser"
        assert "KEYWORDS" not in json.loads(request.content)["param"]
        return httpx.Response(
            200,
            json={
                "Result": 30000,
                "Data": {
                    "total": 2,
                    "data": [
                        {"username": "alice", "name": "Alice", "comment": "vip"},
                        {"username": "bob", "ip_addr": "10.0.0.2"},
                    ],
                },
            },
        )

    client = make_client(handler)
    tools = ReadOnlyTools(make_settings(), client)
    assert [a["username"] for a in (await tools.search_accounts("VIP"))["accounts"]] == ["alice"]
    found = await tools.get_account("bob")
    assert found["account"]["username"] == "bob"
    missing = await tools.get_account("carol")
    assert missing["status"] == "not_found"
    await tools.close()


def sysstat_response():
    return {
        "Result": 30000,
        "Data": {
            "verinfo": {"verstring": "safe-fw", "version": "1.0", "build_date": "2026-01-01", "arch": "x86", "sysbit": 64, "is_enterprise": 1},
            "cpu": [{"usage": 1}],
            "memory": {"total": 100, "available": 80, "free": 70, "cached": 5, "buffers": 5, "used": 20},
            "stream": {"connect_num": 2, "upload": 3, "download": 4, "total_up": 5, "total_down": 6},
            "cputemp": [{"temp": 40}],
        },
        "gwid": "must-not-return",
        "cookie": "must-not-return",
    }


@pytest.mark.asyncio
async def test_health_sysstat_payload_and_structured_safe_summary():
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=sysstat_response())

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.check_ikuai_health()
    finally:
        await tools.close()
    assert seen == [{"func_name": "sysstat", "action": "show", "param": {"TYPE": "verinfo,cpu,memory,stream,cputemp"}}]
    assert result["status"] == "ok"
    assert result["target"] == "192.0.2.1"
    assert result["firmware"] == "safe-fw"
    assert result["version"] == "1.0"
    assert result["memory_used"] == 20
    assert result["cpu_temperature"] == [{"temp": 40}]
    assert result["connection_count"] == 2
    assert result["upload"] == 3
    assert result["download"] == 4
    assert result["result"] == 30000
    assert "gwid" not in str(result)
    assert "cookie" not in str(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("response", [
    {"Result": 10001, "ErrMsg": "denied", "Data": {"password": "secret"}},
    {"Result": 30000, "Data": {"verinfo": {}}},
])
async def test_health_errors_and_missing_fields_are_not_healthy(response):
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=response)

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.check_ikuai_health()
    finally:
        await tools.close()
    assert result["status"] in {"ikuai_error", "invalid_response"}
    assert result["status"] != "ok"
    assert "password" not in str(result)
    assert "secret" not in str(result)


@pytest.mark.asyncio
async def test_health_timeout_is_safe_and_not_healthy():
    async def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("secret timeout detail", request=request)

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.check_ikuai_health()
    finally:
        await tools.close()
    assert result["status"] == "timeout"
    assert "secret timeout detail" not in str(result)


def test_only_confirmed_actions_are_registered():
    assert set(READ_ACTIONS) == {
        "list_accounts", "list_online_users", "list_packages", "list_packages_page",
        "health_sysstat",
    }


def test_missing_credentials_is_safe(monkeypatch):
    monkeypatch.setenv("IKUAI_BASE_URL", "https://192.168.216.1")
    monkeypatch.delenv("IKUAI_USERNAME", raising=False)
    monkeypatch.delenv("IKUAI_PASSWORD", raising=False)
    with pytest.raises(ConfigurationError, match="未配置 iKuai 凭据"):
        load_settings(require_credentials=True)


@pytest.mark.asyncio
async def test_search_people_exact_and_fuzzy_are_local_and_secret_safe():
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"total": 3, "data": [
                {"username": "alice", "name": "张三", "ip_addr": "192.168.220.2", "enabled": 1,
                 "expires": 0, "passwd": "never-return"},
                {"username": "bob", "name": "张三丰", "status": "disabled", "passwd": "never-return"},
                {"username": "carol", "name": "李四", "ip_addr": "192.168.220.3"},
            ]},
        })

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        exact = await tools.search_people("张三", fuzzy=False)
        fuzzy = await tools.search_people("张", fuzzy=True)
    finally:
        await tools.close()
    assert [account["username"] for account in exact["accounts"]] == ["alice"]
    assert [account["username"] for account in fuzzy["accounts"]] == ["alice", "bob"]
    assert "passwd" not in str(exact)
    assert "KEYWORDS" not in str(seen[0])


@pytest.mark.asyncio
async def test_get_account_by_name_returns_ambiguous_candidates():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"data": [
                {"username": "alice", "name": "张三", "ip_addr": "192.168.220.2"},
                {"username": "bob", "name": "张三", "status": "disabled"},
            ]},
        })

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.get_account(name="张三")
    finally:
        await tools.close()
    assert result["status"] == "ambiguous"
    assert [candidate["username"] for candidate in result["candidates"]] == ["alice", "bob"]


@pytest.mark.asyncio
async def test_prepare_open_account_validates_duplicate_ip_and_never_echoes_password():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"data": [{"username": "existing", "name": "已有人员"}]},
        })

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        duplicate_name = await tools.prepare_open_account(
            "已有人员", "new-user", password="<password-placeholder>"
        )
        invalid_ip = await tools.prepare_open_account(
            "新人员", "new-user", password="<password-placeholder>", ip_mode="fixed", fixed_ip="192.168.220.63"
        )
        invalid_syntax = await tools.prepare_open_account(
            "新人员", "new-user", password="<password-placeholder>", ip_mode="fixed", fixed_ip="not-an-ip"
        )
    finally:
        await tools.close()
    assert duplicate_name["status"] == "duplicate_confirmation_required"
    assert "<password-placeholder>" not in str(duplicate_name)
    assert invalid_ip["status"] == "validation_error"
    assert invalid_syntax["status"] == "validation_error"


@pytest.mark.asyncio
async def test_prepare_preview_and_confirm_are_safe_without_write_request():
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"Result": 30000, "Data": {"data": []}})

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        preview = await tools.prepare_open_account(
            "新人员", "new-user", password="<password-placeholder>", ip_mode="fixed",
            fixed_ip="192.168.220.62", remark="new account"
        )
        confirmed = await tools.confirm_open_account(preview["plan"]["preview_id"])
    finally:
        await tools.close()
    assert preview["status"] == "preview"
    assert preview["password_provided"] is True
    assert preview["plan"]["password_provided"] is True
    assert "password" not in preview["plan"]
    assert "<password-placeholder>" not in str(preview)
    assert confirmed["status"] == "partial_failure"
    assert confirmed["username"] == "new-user"
    assert "<password-placeholder>" not in str(confirmed)
    # prepare reads once; confirmation performs the write flow and a read-back.
    assert [json.loads(request.content)["action"] for request in seen] == ["show", "show", "add", "paylog_add", "show"]


@pytest.mark.asyncio
async def test_prepare_rejects_existing_username_before_preview():
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"data": [{"username": "taken", "name": "其他人员"}]},
        })

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.prepare_open_account("新人员", "taken")
    finally:
        await tools.close()
    assert result["status"] == "rejected"
    assert result["reason"] == "username_exists"


@pytest.mark.asyncio
async def test_account_search_walks_pages_and_finds_disabled_account_without_password():
    requests = []

    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        requests.append(payload["param"]["limit"])
        offset = int(payload["param"]["limit"].split(",")[0])
        if offset == 0:
            data = [{"username": f"user-{i}", "name": f"普通{i}", "passwd": "secret"} for i in range(100)]
        else:
            data = [{
                "id": 30, "username": "yandf-test01", "name": "测试账号",
                "enabled": "no", "ip_addr": "192.168.220.30", "passwd": "secret",
            }]
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 101, "data": data}})

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        by_username = await tools.search_accounts("yandf-test01")
        by_name = await tools.search_people("测试账号", fuzzy=False)
        by_get = await tools.get_account(name="测试账号")
    finally:
        await tools.close()
    assert requests == ["0,100", "100,100", "0,100", "100,100", "0,100", "100,100"]
    assert by_username["accounts"] == [{
        "id": 30, "username": "yandf-test01", "name": "测试账号",
        "ip_addr": "192.168.220.30", "enabled": "no",
    }]
    assert by_name["accounts"][0]["enabled"] == "no"
    assert by_get["account"]["username"] == "yandf-test01"
    assert "passwd" not in str(by_username)
    assert "secret" not in str(by_username)


@pytest.mark.asyncio
async def test_all_accounts_respects_total_boundary_and_detects_total_empty_page():
    calls = []

    async def bounded_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        calls.append(payload["param"]["limit"])
        offset = int(payload["param"]["limit"].split(",")[0])
        rows = [{"username": f"u-{i}"} for i in range(offset, min(offset + 100, 205))]
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 205, "data": rows}})

    tools = ReadOnlyTools(make_settings(), make_client(bounded_handler))
    try:
        result = await tools.search_accounts()
    finally:
        await tools.close()
    assert result["status"] == "ok"
    assert result["total"] == 205
    assert len(result["accounts"]) == 205
    assert calls == ["0,100", "100,100", "200,100"]

    async def empty_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 1, "data": []}})

    tools = ReadOnlyTools(make_settings(), make_client(empty_handler))
    try:
        result = await tools.get_account(username="missing")
    finally:
        await tools.close()
    assert result["status"] == "invalid_response"
    assert result.get("partial") is True
    assert "not_found" not in result["status"]


@pytest.mark.asyncio
async def test_disabled_name_matches_across_pages_and_duplicate_names_are_ambiguous():
    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        offset = int(payload["param"]["limit"].split(",")[0])
        if offset == 0:
            rows = [{"id": 1, "username": "active", "name": "其他"}]
        else:
            rows = [
                {"id": 2, "username": "disabled", "name": "同名", "enabled": "no"},
                {"id": 3, "username": "other", "name": "同名", "enabled": "yes"},
            ]
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 3, "data": rows}})

    tools = ReadOnlyTools(make_settings(), make_client(handler))
    try:
        result = await tools.prepare_disable_account(name="同名")
    finally:
        await tools.close()
    assert result["status"] == "ambiguous"
    assert {item["username"] for item in result["candidates"]} == {"disabled", "other"}
    assert result["candidates"][0]["enabled"] in {"no", "yes"}
    assert "passwd" not in str(result)
