"""iKuai HTTP client with authenticated session and strict action boundaries."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import logging
from collections.abc import Mapping
from typing import Any

import httpx

from .config import Settings

logger = logging.getLogger(__name__)

READ_ACTIONS: dict[str, dict[str, Any]] = {
    "list_accounts": {"payload": {"func_name": "pppuser", "action": "show", "param": {
        "TYPE": "total,data", "limit": "0,20", "ORDER_BY": "", "ORDER": "",
    }}},
    "list_online_users": {"payload": {"func_name": "ppp_online", "action": "show", "param": {
        "TYPE": "data,total", "FINDS": "username,name,ip_addr,mac,phone,comment", "KEYWORDS": "",
        "limit": "0,20", "ORDER_BY": "", "ORDER": "", "FILTER2": "", "FILTER1": "",
    }}},
    "list_packages": {"payload": {"func_name": "ppp_package", "action": "show", "param": {"TYPE": "data"}}},
    # Kept separate from list_packages so the established unpaged tool keeps
    # its exact wire request while inventory sync can walk bounded pages.
    "list_packages_page": {"payload": {"func_name": "ppp_package", "action": "show", "param": {
        "TYPE": "data,total", "limit": "0,20", "ORDER_BY": "", "ORDER": "",
    }}},
    "health_sysstat": {"payload": {"func_name": "sysstat", "action": "show", "param": {
        "TYPE": "verinfo,cpu,memory,stream,cputemp",
    }}},
}

WRITE_ACTIONS: dict[str, tuple[str, str]] = {
    "pppuser_add": ("pppuser", "add"),
    "pppuser_paylog_add": ("pppuser", "paylog_add"),
    "pppuser_down": ("pppuser", "down"),
    "pppuser_edit": ("pppuser", "edit"),
}

_DISABLE_PARAM_KEYS = frozenset({"id"})
_CREATE_PARAM_KEYS = frozenset({
    "username", "passwd", "enabled", "ppptype", "bind_ifname", "share", "auto_mac", "upload", "download",
    "bind_vlanid", "packages", "comment", "auto_vlanid", "ip_addr", "mac", "address", "name", "phone",
    "cardid", "ip_type", "pppoev6_wan", "start_time", "create_time", "expires",
})
_PAYLOG_PARAM_KEYS = frozenset({"name", "username", "packname", "feemoney", "action", "comment"})
_EDIT_PARAM_KEYS = frozenset({
    "id", "username", "passwd", "enabled", "ppptype", "bind_ifname", "share", "auto_mac", "upload", "download",
    "bind_vlanid", "packages", "comment", "auto_vlanid", "ip_addr", "mac", "address", "name", "phone", "cardid",
    "ip_type", "pppoev6_wan", "start_time", "create_time", "expires", "feemoney",
})
SENSITIVE_KEY_PARTS = ("passwd", "password", "token", "cookie", "authorization")
_SENSITIVE_EXACT_KEYS = frozenset({"pass"})
_LOGIN_SUCCESS_RESULT = "10000"
_ACTION_SUCCESS_RESULT = "30000"


def _is_sensitive_key(key: Any) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    if normalized == "password_provided":
        return False
    return normalized in _SENSITIVE_EXACT_KEYS or any(part in normalized for part in SENSITIVE_KEY_PARTS)


def redact_sensitive(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): "[REDACTED]" if _is_sensitive_key(key) else redact_sensitive(item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_sensitive(item) for item in value)
    return value


def _redact_secret_occurrences(value: Any, secret: str) -> Any:
    if not secret:
        return value
    if isinstance(value, Mapping):
        return {key: _redact_secret_occurrences(item, secret) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_secret_occurrences(item, secret) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_secret_occurrences(item, secret) for item in value)
    if isinstance(value, str):
        return value.replace(secret, "[REDACTED]")
    return value


class IKuaiClient:
    """Authenticated httpx client; cookies live only for this client instance."""

    def __init__(self, settings: Settings, *, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._client = httpx.AsyncClient(
            base_url=settings.base_url,
            timeout=settings.timeout_seconds,
            verify=settings.verify_tls,
            transport=transport,
        )
        self._authenticated = False
        self._login_lock = asyncio.Lock()
        # Every validated iKuai target requires an authenticated session.
        # Settings guarantees the URL is HTTPS and has a valid hostname.
        self._requires_login = True

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _login(self) -> dict[str, Any] | None:
        if not self.settings.credentials_configured:
            logger.error("iKuai login skipped: credentials are not configured")
            return {"status": "authentication_error", "message": "iKuai 凭据未配置"}
        username = self.settings.username or ""
        password = self.settings.password or ""
        payload = {
            "username": username,
            "passwd": hashlib.md5(password.encode("utf-8")).hexdigest(),
            "pass": base64.b64encode(f"salt_11{password}".encode("utf-8")).decode("ascii"),
            "remember_password": "true",
        }
        try:
            # Never let a stale session satisfy a re-login. The new response
            # must provide a fresh Set-Cookie header.
            self._client.cookies.clear()
            response = await self._client.post("/Action/login", json=payload)
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException:
            logger.error("iKuai login timed out")
            return {"status": "authentication_error", "message": "iKuai 登录超时"}
        except httpx.HTTPError:
            logger.error("iKuai login request failed")
            return {"status": "authentication_error", "message": "iKuai 登录请求失败"}
        except (TypeError, ValueError):
            logger.error("iKuai login returned an invalid response")
            return {"status": "authentication_error", "message": "iKuai 登录响应无效"}
        except Exception:
            logger.error("Unexpected iKuai login failure")
            return {"status": "authentication_error", "message": "iKuai 登录失败"}
        # iKuai uses a different success code for /Action/login than for
        # /Action/call. The login response must also carry a session Cookie.
        if not isinstance(data, Mapping) or str(data.get("Result")) != _LOGIN_SUCCESS_RESULT:
            logger.error("iKuai login was rejected")
            return {"status": "authentication_error", "message": "iKuai 登录被拒绝"}
        if not response.cookies or not self._client.cookies:
            logger.error("iKuai login returned no session cookie")
            return {"status": "authentication_error", "message": "iKuai 登录未返回会话 Cookie"}
        self._authenticated = True
        logger.info("iKuai login succeeded; session cookie retained in client memory")
        return None

    async def _ensure_authenticated(self) -> dict[str, Any] | None:
        if not self._requires_login:
            return None
        if self._authenticated:
            return None
        async with self._login_lock:
            if self._authenticated:
                return None
            return await self._login()

    @staticmethod
    def _session_invalid(response: httpx.Response, data: Any = None) -> bool:
        if response.status_code in {401, 403, 302, 303, 307, 308}:
            return True
        if isinstance(data, Mapping):
            message = str(
                data.get("ErrMsg", data.get("message", data.get("Message", "")))
            ).casefold()
            return any(marker in message for marker in (
                "login", "session", "cookie", "登录", "会话", "未登录",
            ))
        return False

    async def _post_action(self, request_payload: Mapping[str, Any]) -> tuple[Any, dict[str, Any] | None]:
        auth_error = await self._ensure_authenticated()
        if auth_error is not None:
            return None, auth_error
        for attempt in range(2):
            try:
                response = await self._client.post("/Action/call", json=request_payload)
                response.raise_for_status()
                data = response.json()
            except httpx.TimeoutException:
                return None, {"status": "timeout", "message": "iKuai 请求超时"}
            except httpx.HTTPStatusError as exc:
                if attempt == 0 and self._session_invalid(exc.response):
                    self._authenticated = False
                    auth_error = await self._ensure_authenticated()
                    if auth_error is None:
                        continue
                    return None, auth_error
                return None, {"status": "transport_error", "message": "iKuai HTTP 请求失败"}
            except httpx.HTTPError:
                return None, {"status": "transport_error", "message": "iKuai HTTP 请求失败"}
            except (TypeError, ValueError):
                return None, {"status": "invalid_response", "message": "iKuai 响应不是有效 JSON"}
            except Exception:
                return None, {"status": "transport_error", "message": "iKuai 请求失败"}
            if attempt == 0 and self._session_invalid(response, data):
                self._authenticated = False
                auth_error = await self._ensure_authenticated()
                if auth_error is None:
                    continue
                return None, auth_error
            if attempt == 1 and self._session_invalid(response, data):
                self._authenticated = False
                return None, {"status": "authentication_error", "message": "iKuai 会话重登录后仍无效"}
            return data, None
        return None, {"status": "authentication_error", "message": "iKuai 会话认证失败"}

    @staticmethod
    def _pagination(template: Mapping[str, Any], *, params: Mapping[str, Any] | None,
                    limit: int | str | None, offset: int | None) -> tuple[int | None, int | None]:
        supplied = dict(params or {})
        unknown = set(supplied) - {"limit", "offset"}
        if unknown:
            raise ValueError("分页参数只允许 limit/offset")
        raw_limit = limit if limit is not None else supplied.get("limit")
        raw_offset = offset if offset is not None else supplied.get("offset")
        if raw_limit is None and raw_offset is None:
            return None, None
        base_limit = template.get("limit")
        if base_limit is None:
                raise ValueError("该 iKuai 读取动作不支持分页")
        base_offset, base_count = 0, 20
        if isinstance(base_limit, str):
            try:
                base_offset_text, base_count_text = base_limit.split(",", 1)
                base_offset, base_count = int(base_offset_text), int(base_count_text)
            except (TypeError, ValueError):
                raise ValueError("分页模板必须是 offset,count") from None
        if isinstance(raw_limit, str) and "," in raw_limit:
            try:
                parsed_offset, parsed_count = raw_limit.split(",", 1)
                parsed_offset, parsed_count = int(parsed_offset), int(parsed_count)
            except ValueError:
                raise ValueError("limit 必须是整数或 offset,count") from None
            if raw_offset is not None and int(raw_offset) != parsed_offset:
                raise ValueError("limit 与 offset 不一致")
            raw_offset, raw_limit = parsed_offset, parsed_count
        try:
            page_offset = base_offset if raw_offset is None else int(raw_offset)
            page_limit = base_count if raw_limit is None else int(raw_limit)
        except (TypeError, ValueError):
            raise ValueError("limit/offset 必须是整数") from None
        if page_offset < 0 or page_limit < 1 or page_limit > 100:
            raise ValueError("limit/offset 超出范围")
        return page_limit, page_offset

    async def call_write(self, operation: str, *, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
        action = WRITE_ACTIONS.get(operation)
        if action is None:
            logger.warning("Blocked unallowlisted iKuai write action: %s", operation)
            return {"status": "interface_action_pending", "message": "???? iKuai ??????? HTTP ??", "operation": operation}
        if not isinstance(payload, Mapping) or set(payload) != {"param"} or not isinstance(payload["param"], Mapping):
            return {"status": "validation_error", "message": "??? payload ???????? HTTP ??", "operation": operation}
        if operation == "pppuser_add":
            allowed_keys = _CREATE_PARAM_KEYS
        elif operation == "pppuser_paylog_add":
            allowed_keys = _PAYLOG_PARAM_KEYS
        elif operation == "pppuser_edit":
            allowed_keys = _EDIT_PARAM_KEYS
        else:
            allowed_keys = _DISABLE_PARAM_KEYS
        params = dict(payload["param"])
        if set(params) != allowed_keys:
            return {"status": "validation_error", "message": "?????????? allowlist???? HTTP ??", "operation": operation}
        if operation in {"pppuser_down", "pppuser_edit"}:
            account_id = params["id"]
            if isinstance(account_id, bool) or not isinstance(account_id, (str, int)) or not str(account_id).strip():
                return {"status": "validation_error", "message": "??? id ?????? HTTP ??", "operation": operation}
            params["id"] = str(account_id)
        if operation == "pppuser_edit" and (not isinstance(params["username"], str) or not params["username"].strip()):
            return {"status": "validation_error", "message": "???? username ?????? HTTP ??", "operation": operation}
        request_payload = {"func_name": action[0], "action": action[1], "param": copy.deepcopy(params)}
        logger.info("Calling confirmed iKuai write action %s with payload=%s", operation, redact_sensitive(request_payload))
        data, request_error = await self._post_action(request_payload)
        if request_error is not None:
            request_error["operation"] = operation
            if request_error.get("status") == "timeout":
                request_error["status"] = "transport_error"
            return request_error
        safe_data = redact_sensitive(data)
        if isinstance(safe_data, Mapping) and str(safe_data.get("Result")) != _ACTION_SUCCESS_RESULT:
            return {"status": "ikuai_error", "operation": operation, "result": safe_data.get("Result"),
                    "message": safe_data.get("ErrMsg", "iKuai ????")}
        return safe_data

    async def call_read(self, operation: str, *, params: Mapping[str, Any] | None = None,
                        limit: int | str | None = None, offset: int | None = None,
                        _raw: bool = False) -> dict[str, Any]:
        action = READ_ACTIONS.get(operation)
        if action is None:
            logger.info("iKuai read action pending confirmation: %s", operation)
            return {"status": "interface_action_pending", "message": "???????", "operation": operation}
        payload = copy.deepcopy(action["payload"])
        page_limit, page_offset = self._pagination(payload.get("param", {}), params=params, limit=limit, offset=offset)
        if page_limit is not None and page_offset is not None:
            payload["param"]["limit"] = f"{page_offset},{page_limit}"
        safe_payload = redact_sensitive(payload)
        logger.info("Calling confirmed iKuai read action %s with payload=%s", operation, safe_payload)
        data, request_error = await self._post_action(safe_payload)
        if request_error is not None:
            request_error["operation"] = operation
            if request_error.get("status") == "timeout" and operation != "health_sysstat":
                request_error["status"] = "transport_error"
            return request_error
        safe_data = data if _raw else redact_sensitive(data)
        if isinstance(safe_data, Mapping) and str(safe_data.get("Result")) != _ACTION_SUCCESS_RESULT:
            return redact_sensitive({"status": "ikuai_error", "operation": operation,
                                     "result": safe_data.get("Result"),
                                     "message": safe_data.get("ErrMsg", "iKuai ????")})
        return safe_data


__all__ = ["IKuaiClient", "READ_ACTIONS", "WRITE_ACTIONS", "redact_sensitive"]
