import base64
import hashlib
import json

import httpx
import pytest

from ikuai_auth_billing.config import Settings
from ikuai_auth_billing.ikuai_client import IKuaiClient


TARGET = "https://192.168.216.1"


def auth_settings(*, username: str | None = "operator", password: str | None = "unit-secret") -> Settings:
    return Settings(
        base_url=TARGET,
        username=username,
        password=password,
        verify_tls=False,
    )


def login_cookie(number: int = 1) -> str:
    return f"ikuai_sid=mock-session-{number}; Path=/"


@pytest.mark.asyncio
async def test_login_success_uses_captured_protocol_and_reuses_cookie():
    seen: list[tuple[str, dict, str | None]] = []
    username = "operator"
    password = "unit-secret"

    async def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        seen.append((request.url.path, payload, request.headers.get("cookie")))
        if request.url.path == "/Action/login":
            assert request.method == "POST"
            assert payload == {
                "username": username,
                "passwd": hashlib.md5(password.encode()).hexdigest(),
                "pass": base64.b64encode(f"salt_11{password}".encode()).decode(),
                "remember_password": "true",
            }
            return httpx.Response(200, json={"Result": 10000}, headers={"set-cookie": login_cookie()})
        assert request.url.path == "/Action/call"
        assert request.headers.get("cookie") == "ikuai_sid=mock-session-1"
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    client = IKuaiClient(auth_settings(), transport=httpx.MockTransport(handler))
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert result["Result"] == 30000
    assert [path for path, _, _ in seen] == ["/Action/login", "/Action/call"]


@pytest.mark.asyncio
async def test_login_failure_returns_authentication_error_without_calling_action():
    paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={"Result": 10001, "ErrMsg": "denied"})

    client = IKuaiClient(auth_settings(), transport=httpx.MockTransport(handler))
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert result["status"] == "authentication_error"
    assert paths == ["/Action/login"]


@pytest.mark.asyncio
async def test_login_success_without_cookie_returns_authentication_error():
    paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={"Result": 10000})

    client = IKuaiClient(auth_settings(), transport=httpx.MockTransport(handler))
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert result["status"] == "authentication_error"
    assert paths == ["/Action/login"]


@pytest.mark.asyncio
async def test_two_read_calls_share_one_authenticated_session():
    login_count = 0
    action_count = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_count, action_count
        if request.url.path == "/Action/login":
            login_count += 1
            return httpx.Response(200, json={"Result": 10000}, headers={"set-cookie": login_cookie()})
        action_count += 1
        assert request.headers.get("cookie") == "ikuai_sid=mock-session-1"
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    client = IKuaiClient(auth_settings(), transport=httpx.MockTransport(handler))
    try:
        first = await client.call_read("list_accounts")
        second = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert first["Result"] == second["Result"] == 30000
    assert login_count == 1
    assert action_count == 2


@pytest.mark.asyncio
async def test_expired_session_relogs_once_and_retries_the_action_once():
    login_count = 0
    action_count = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal login_count, action_count
        if request.url.path == "/Action/login":
            login_count += 1
            return httpx.Response(
                200,
                json={"Result": 10000},
                headers={"set-cookie": login_cookie(login_count)},
            )
        action_count += 1
        if action_count == 1:
            assert request.headers.get("cookie") == "ikuai_sid=mock-session-1"
            return httpx.Response(401, json={"ErrMsg": "session expired"})
        assert request.headers.get("cookie") == "ikuai_sid=mock-session-2"
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    client = IKuaiClient(auth_settings(), transport=httpx.MockTransport(handler))
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert result["Result"] == 30000
    assert login_count == 2
    assert action_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [TARGET, "https://router.example.test"])
async def test_all_valid_targets_enable_authenticated_session(target):
    paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        if request.url.path == "/Action/login":
            return httpx.Response(200, json={"Result": 10000}, headers={"set-cookie": login_cookie()})
        return httpx.Response(200, json={"Result": 30000, "Data": {"total": 0, "data": []}})

    settings = Settings(
        base_url=target,
        username="operator",
        password="unit-secret",
        verify_tls=False,
    )
    client = IKuaiClient(settings, transport=httpx.MockTransport(handler))
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()
    assert result["Result"] == 30000
    assert paths == ["/Action/login", "/Action/call"]


@pytest.mark.asyncio
async def test_missing_credentials_do_not_send_login_or_action():
    paths: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        raise AssertionError("no request is allowed without credentials")

    client = IKuaiClient(
        auth_settings(username=None, password=None),
        transport=httpx.MockTransport(handler),
    )
    try:
        result = await client.call_read("list_accounts")
    finally:
        await client.aclose()

    assert result["status"] == "authentication_error"
    assert paths == []
