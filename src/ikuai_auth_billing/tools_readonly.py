"""MCP-facing iKuai read and confirmed-write tools."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import ValidationError

from .config import Settings
from .ikuai_client import IKuaiClient, _redact_secret_occurrences, redact_sensitive
from .ip_pool import generate_ip_pool
from .models import AccountCreateRequest, OpenAccountPreview, interface_result
from .storage import SQLiteStore


SAFE_ACCOUNT_FIELDS = (
    "id",
    "username",
    "name",
    "ip_addr",
    "enabled",
    "status",
    "expires",
    "expires_at",
    "expire_time",
    "phone",
    "comment",
    "package",
    "package_id",
    "packages",
    "packname",
    "feemoney",
    "cycle_days",
    "ip_type",
    "ip_mode",
    "vpn_dynamic_group",
)


def safe_account_summary(account: dict[str, Any]) -> dict[str, Any]:
    """Return a non-secret account summary, including disabled-state evidence."""
    summary = {
        field: account[field]
        for field in SAFE_ACCOUNT_FIELDS
        if field in account
    }
    enabled = str(summary.get("enabled", "")).strip().casefold()
    status = str(summary.get("status", "")).strip().casefold()
    disabled_values = {"no", "0", "false", "disabled", "停用", "down", "offline"}
    if "enabled" not in summary and status in disabled_values:
        summary["enabled"] = "no"
    return summary


def safe_account_summaries(accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [safe_account_summary(account) for account in accounts]


_HEALTH_BLOCKED_KEYS = frozenset({
    "gwid", "passwd", "password", "token", "cookie", "authorization",
})


def _safe_health_value(value: Any) -> Any:
    """Keep health metrics while dropping unrelated credential/device fields."""
    if isinstance(value, dict):
        return {
            str(key): _safe_health_value(item)
            for key, item in value.items()
            if str(key).strip().lower().replace("-", "_") not in _HEALTH_BLOCKED_KEYS
            and not any(part in str(key).strip().lower().replace("-", "_")
                        for part in ("passwd", "password", "token", "cookie", "authorization"))
        }
    if isinstance(value, list):
        return [_safe_health_value(item) for item in value]
    if isinstance(value, tuple):
        return [_safe_health_value(item) for item in value]
    return value


class ReadOnlyTools:
    # A defensive ceiling for a malformed or changing iKuai total.  Normal
    # deployments are far below this, but a bound keeps a read from looping.
    _ACCOUNT_PAGE_SIZE = 100
    _MAX_ACCOUNT_RECORDS = 10_000
    _MAX_ACCOUNT_PAGES = 100

    def __init__(self, settings: Settings, client: IKuaiClient | None = None,
                 store: SQLiteStore | None = None, db_path: str | None = None):
        self.settings = settings
        self.client = client or IKuaiClient(settings)
        self.store = store or SQLiteStore(
            db_path if db_path is not None else settings.database_path,
            pool_start=settings.ip_pool_start,
            pool_end=settings.ip_pool_end,
        )
        self._owns_store = store is None
        # Preview state is process-local by design: it retains the password only
        # until confirmation and is never serialized or logged.
        self._pending_previews: dict[str, AccountCreateRequest] = {}
        self._completed_usernames: set[str] = set()
        self._in_flight_usernames: set[str] = set()
        self._pending_disable_previews: dict[str, dict[str, Any]] = {}
        self._in_flight_disable_ids: set[str] = set()
        self._pending_renew_previews: dict[str, dict[str, Any]] = {}
        self._pending_password_previews: dict[str, dict[str, Any]] = {}
        # Passwords exist only in this process between prepare and confirm.
        # They are never placed in a plan, audit record, SQLite row, log, or
        # MCP response.
        self._pending_password_secrets: dict[str, str] = {}
        self._pending_ip_previews: dict[str, dict[str, Any]] = {}
        self._pending_convert_previews: dict[str, dict[str, Any]] = {}

    async def close(self) -> None:
        await self.client.aclose()
        if self._owns_store:
            self.store.close()

    def _audit(self, *, execution_id: str, operation: str, status: str,
               account: dict[str, Any] | None = None, before: Any = None,
               after: Any = None, ikuai_result: Any = None) -> None:
        account = account or {}
        self.store.record_operation(
            execution_id=execution_id,
            operation=operation,
            status=status,
            account_id=self._account_id(account),
            username=str(account.get("username")) if account.get("username") is not None else None,
            person_name=str(account.get("name")) if account.get("name") is not None else None,
            before=before,
            after=after,
            ikuai_result=ikuai_result,
        )

    def _remember_account(self, account: dict[str, Any] | None) -> None:
        if account:
            self.store.record_account(account)

    def _write_scope_error(self, username: str | None) -> dict[str, Any] | None:
        """Apply the explicit production-write gate and test-prefix allowlist.

        A configured prefix is always allowed.  Formal accounts require the
        explicit production switch; an empty prefix never disables that gate.
        """
        prefix = self.settings.write_username_prefix
        if username and prefix and username.startswith(prefix):
            return None
        if self.settings.allow_production_writes and username:
            return None
        return {
            "status": "rejected", "reason": "test_account_scope",
            "message": (
                "当前仅允许测试账号前缀；正式账号写入需要显式开启 "
                "IKUAI_ALLOW_PRODUCTION_WRITES=true"
            ),
        }

    async def _find_full_account_by_username(
        self, username: str,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Fetch one exact account object for a confirmed edit.

        The private raw response is used only to construct the allowlisted
        edit request. It never leaves this method and is never persisted.
        """
        offset = 0
        expected_total: int | None = None
        for _ in range(self._MAX_ACCOUNT_PAGES):
            result = await self.client.call_read("list_accounts", limit=self._ACCOUNT_PAGE_SIZE,
                                                 offset=offset, _raw=True)
            if result.get("status") in {"ikuai_error", "transport_error", "invalid_response", "authentication_error", "interface_action_pending"}:
                return None, redact_sensitive(result)
            data = result.get("Data")
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                return None, {"status": "invalid_response", "message": "iKuai 账号编辑前回读缺少 Data.data"}
            rows = [row for row in data["data"] if isinstance(row, dict)]
            total = data.get("total", len(rows))
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                return None, {"status": "invalid_response", "message": "iKuai 账号编辑前回读 total 无效"}
            if expected_total is None:
                expected_total = total
            elif expected_total != total:
                return None, {"status": "partial", "message": "账号编辑前回读 total 不一致"}
            for row in rows:
                if row.get("username") == username:
                    return row, None
            next_offset = offset + len(rows)
            if expected_total is not None and next_offset >= expected_total:
                return None, None
            if next_offset <= offset:
                return None, {"status": "partial", "message": "账号编辑前回读未前进"}
            offset = next_offset
        return None, {"status": "partial", "message": "账号编辑前回读超过安全页数上限"}

    @staticmethod
    def _edit_params_from_account(account: dict[str, Any]) -> dict[str, Any] | None:
        """Keep only the exact UI-captured pppuser/edit fields."""
        fields = (
            "id", "username", "passwd", "enabled", "ppptype", "bind_ifname", "share",
            "auto_mac", "upload", "download", "bind_vlanid", "packages", "comment",
            "auto_vlanid", "ip_addr", "mac", "address", "name", "phone", "cardid",
            "ip_type", "pppoev6_wan", "start_time", "create_time", "expires", "feemoney",
        )
        if any(field not in account for field in fields):
            return None
        return {field: account[field] for field in fields}

    async def check_ikuai_health(self) -> dict[str, Any]:
        """Run the fixed, read-only sysstat health request and summarize it."""
        result = await self.client.call_read("health_sysstat")
        if not isinstance(result, dict):
            return {
                "status": "invalid_response",
                "operation": "health",
                "message": "iKuai 健康响应格式无效",
            }
        if result.get("status") in {"ikuai_error", "transport_error", "timeout", "invalid_response", "authentication_error"}:
            return redact_sensitive({
                "status": result.get("status"),
                "operation": "health",
                "message": result.get("message", "iKuai 健康检查失败"),
                **({"result": result["result"]} if "result" in result else {}),
            })
        if result.get("Result") != 30000:
            return {"status": "ikuai_error", "operation": "health", "message": "iKuai 健康请求未成功"}

        data = result.get("Data")
        if not isinstance(data, dict):
            return {"status": "invalid_response", "operation": "health", "message": "iKuai 健康响应缺少 Data"}
        required = ("verinfo", "cpu", "memory", "stream", "cputemp")
        if any(field not in data for field in required):
            return {"status": "invalid_response", "operation": "health", "message": "iKuai 健康响应缺少关键字段"}
        verinfo, cpu, memory, stream, cputemp = (data[field] for field in required)
        if not isinstance(verinfo, dict) or not isinstance(cpu, list) or not isinstance(memory, dict) \
                or not isinstance(stream, dict) or not isinstance(cputemp, list):
            return {"status": "invalid_response", "operation": "health", "message": "iKuai 健康响应关键字段类型无效"}
        verinfo_fields = ("verstring", "version", "build_date", "arch", "sysbit", "is_enterprise")
        memory_fields = ("total", "available", "free", "cached", "buffers", "used")
        stream_fields = ("connect_num", "upload", "download", "total_up", "total_down")
        missing = [
            field for group in (verinfo_fields, memory_fields, stream_fields)
            for field in group
            if field not in (verinfo if group is verinfo_fields else memory if group is memory_fields else stream)
        ]
        if missing:
            return {"status": "invalid_response", "operation": "health", "message": "iKuai 健康响应缺少字段"}
        memory_used = memory["used"]
        connection_count = stream["connect_num"]
        upload = stream["upload"]
        download = stream["download"]
        version = verinfo["version"]
        target = urlsplit(self.settings.base_url).hostname or "configured iKuai"
        return redact_sensitive({
            "status": "ok",
            "operation": "health",
            "target": target,
            "firmware": verinfo.get("verstring"),
            "version": version,
            "cpu": _safe_health_value(cpu),
            "memory_used": memory_used,
            "cpu_temperature": _safe_health_value(cputemp),
            "connection_count": connection_count,
            "upload": upload,
            "download": download,
            "result": result["Result"],
        })

    @staticmethod
    def _page_args(limit: int | None, offset: int) -> tuple[int | None, int]:
        if offset < 0:
            raise ValueError("offset 不能为负数")
        if limit is not None and not 1 <= limit <= 100:
            raise ValueError("limit 必须在 1 到 100 之间")
        return limit, offset

    async def list_accounts(
        self, *, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        """List one safe, read-only account page with the appliance total."""
        return await self._account_page(limit=limit, offset=offset)

    async def _account_page(self, *, limit: int | None = None, offset: int = 0) -> dict[str, Any]:
        limit, offset = self._page_args(limit, offset)
        result = await self.client.call_read("list_accounts", limit=limit, offset=offset)
        if result.get("status") in {
            "interface_action_pending",
            "ikuai_error",
            "transport_error",
            "invalid_response",
            "authentication_error",
        }:
            return redact_sensitive(result)
        data = result.get("Data")
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            return {
                "status": "invalid_response",
                "message": "iKuai 账号响应缺少 Data.data",
                "operation": "list_accounts",
            }
        total = data.get("total", len(data["data"]))
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            return {
                "status": "invalid_response",
                "message": "iKuai 账号响应的 total 无效",
                "operation": "list_accounts",
            }
        accounts = [account for account in data["data"] if isinstance(account, dict)]
        for account in accounts:
            self._remember_account(account)
        # An empty page while total says records exist is not a valid not-found
        # result.  Preserve this distinction for callers and operators.
        if not accounts and total > offset:
            return {
                "status": "invalid_response",
                "partial": True,
                "message": "iKuai 账号响应 total 表示有记录，但当前页为空",
                "operation": "list_accounts",
                "total": total,
                "offset": offset,
            }
        return redact_sensitive(
            {
                "status": "ok",
                "operation": "list_accounts",
                "total": total,
                "accounts": safe_account_summaries(accounts),
                "offset": offset,
                "limit": limit,
            }
        )

    async def _all_accounts(self) -> dict[str, Any]:
        """Read every account page with bounded progress and no remote filters."""
        accounts: list[dict[str, Any]] = []
        offset = 0
        expected_total: int | None = None
        for page_number in range(self._MAX_ACCOUNT_PAGES):
            page = await self._account_page(
                limit=self._ACCOUNT_PAGE_SIZE, offset=offset
            )
            if page.get("status") != "ok":
                if accounts:
                    return redact_sensitive({
                        "status": "partial",
                        "message": "账号分页读取未完成",
                        "operation": "list_accounts",
                        "accounts": accounts,
                        "total": expected_total,
                        "pages": page_number,
                        "detail": page,
                    })
                return page
            page_accounts = page["accounts"]
            page_total = page.get("total")
            if expected_total is None:
                expected_total = page_total
            elif page_total != expected_total:
                return redact_sensitive({
                    "status": "partial",
                    "message": "账号分页的 total 不一致，结果可能不完整",
                    "operation": "list_accounts",
                    "accounts": accounts,
                    "total": expected_total,
                    "pages": page_number,
                })
            accounts.extend(
                safe_account_summary(account)
                for account in page_accounts
                if isinstance(account, dict)
            )
            next_offset = offset + len(page_accounts)
            if len(accounts) > self._MAX_ACCOUNT_RECORDS:
                return redact_sensitive({
                    "status": "partial",
                    "message": "账号数量超过安全读取上限，结果可能不完整",
                    "operation": "list_accounts",
                    "accounts": accounts[: self._MAX_ACCOUNT_RECORDS],
                    "total": expected_total,
                    "pages": page_number + 1,
                })
            if expected_total is not None and next_offset >= expected_total:
                return redact_sensitive({
                    "status": "ok", "operation": "list_accounts",
                    "total": expected_total, "accounts": accounts,
                    "pages": page_number + 1,
                })
            # With a valid total, continue until offset reaches total even if
            # the appliance returns a short page.  This handles real devices
            # whose page size is smaller than the requested limit.
            if next_offset <= offset:
                return redact_sensitive({
                    "status": "partial", "message": "账号分页未前进，已停止读取",
                    "operation": "list_accounts", "total": expected_total,
                    "accounts": accounts, "pages": page_number + 1,
                })
            offset = next_offset
        return redact_sensitive({
            "status": "partial", "message": "账号分页超过安全页数上限，结果可能不完整",
            "operation": "list_accounts", "total": expected_total,
            "accounts": accounts, "pages": self._MAX_ACCOUNT_PAGES,
        })

    async def _all_inventory_accounts(self) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
        """Read the complete raw account inventory without persisting it."""
        accounts: list[dict[str, Any]] = []
        offset = 0
        expected_total: int | None = None
        for page_number in range(self._MAX_ACCOUNT_PAGES):
            result = await self.client.call_read(
                "list_accounts", limit=self._ACCOUNT_PAGE_SIZE, offset=offset, _raw=True
            )
            if result.get("status") in {
                "interface_action_pending", "ikuai_error", "transport_error",
                "invalid_response", "authentication_error", "timeout",
            }:
                return None, redact_sensitive(result)
            data = result.get("Data")
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                return None, {"status": "invalid_response", "operation": "sync_inventory",
                               "message": "iKuai inventory account response is missing Data.data"}
            total = data.get("total")
            if total is not None and (isinstance(total, bool) or not isinstance(total, int) or total < 0):
                return None, {"status": "invalid_response", "operation": "sync_inventory",
                               "message": "iKuai inventory account total is invalid"}
            if total is not None and expected_total is None:
                expected_total = total
            elif total is not None and expected_total != total:
                return None, {"status": "partial", "operation": "sync_inventory",
                               "message": "iKuai inventory account total changed during pagination"}
            rows = [dict(row) for row in data["data"] if isinstance(row, dict)]
            if not rows and expected_total is not None and expected_total > offset:
                return None, {"status": "partial", "operation": "sync_inventory",
                               "message": "iKuai inventory account page was empty before total"}
            accounts.extend(rows)
            next_offset = offset + len(rows)
            if len(accounts) > self._MAX_ACCOUNT_RECORDS:
                return None, {"status": "partial", "operation": "sync_inventory",
                               "message": "iKuai inventory account count exceeded the safe limit"}
            if expected_total is not None and next_offset >= expected_total:
                return accounts, None
            if expected_total is None and len(rows) < self._ACCOUNT_PAGE_SIZE:
                return accounts, None
            if next_offset <= offset:
                return None, {"status": "partial", "operation": "sync_inventory",
                               "message": "iKuai inventory account pagination did not advance"}
            offset = next_offset
        return None, {"status": "partial", "operation": "sync_inventory",
                      "message": "iKuai inventory account pagination exceeded the safe limit"}

    async def _all_inventory_packages(self) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
        """Read every package page without writing a partial result."""
        packages: list[dict[str, Any]] = []
        offset = 0
        expected_total: int | None = None
        for _ in range(self._MAX_ACCOUNT_PAGES):
            result = await self.client.call_read(
                "list_packages_page", limit=self._ACCOUNT_PAGE_SIZE, offset=offset, _raw=True
            )
            if result.get("status") in {
                "interface_action_pending", "ikuai_error", "transport_error",
                "invalid_response", "authentication_error", "timeout",
            }:
                return None, redact_sensitive(result)
            data = result.get("Data")
            if not isinstance(data, dict) or not isinstance(data.get("data"), list):
                return None, {"status": "invalid_response", "operation": "sync_inventory",
                               "message": "iKuai inventory package response is missing Data.data"}
            total = data.get("total")
            if total is not None:
                if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                    return None, {"status": "invalid_response", "operation": "sync_inventory",
                                   "message": "iKuai inventory package total is invalid"}
                if expected_total is None:
                    expected_total = total
                elif expected_total != total:
                    return None, {"status": "partial", "operation": "sync_inventory",
                                   "message": "iKuai inventory package total changed during pagination"}
            rows = [dict(row) for row in data["data"] if isinstance(row, dict)]
            packages.extend(rows)
            if len(packages) > self._MAX_ACCOUNT_RECORDS:
                return None, {"status": "partial", "operation": "sync_inventory",
                               "message": "iKuai inventory package count exceeded the safe limit"}
            next_offset = offset + len(rows)
            if expected_total is not None and next_offset >= expected_total:
                return packages, None
            if not rows or next_offset <= offset:
                return packages, None
            offset = next_offset
        return None, {"status": "partial", "operation": "sync_inventory",
                      "message": "iKuai inventory package pagination exceeded the safe limit"}

    @staticmethod
    def _inventory_account_summary(account: dict[str, Any]) -> dict[str, Any]:
        disabled = ReadOnlyTools._is_disabled(account)
        status = account.get("status", account.get("enabled"))
        return {
            "id": account.get("id"),
            "username": account.get("username"),
            "name": account.get("name"),
            "ip_addr": account.get("ip_addr"),
            "status": status,
            "enabled": not disabled,
            "state": "disabled" if disabled else "enabled",
        }

    @staticmethod
    def _vpn_dynamic_group_fields(account: dict[str, Any]) -> list[dict[str, Any]]:
        fields: list[dict[str, Any]] = []
        for key, value in account.items():
            if not isinstance(value, str) or not value.strip():
                continue
            normalized_key = str(key).casefold().replace("-", "_")
            normalized_value = value.strip().casefold()
            is_group = (
                ("vpn" in normalized_value and ("dynamic" in normalized_value or "动态" in value))
                or ("vpn" in normalized_key and ("group" in normalized_key or "dynamic" in normalized_key))
                or value.strip() == "vpn动态组"
            )
            if is_group:
                fields.append({"field": str(key), "value": value.strip()})
        return fields

    def _inventory_conflicts(self, accounts: list[dict[str, Any]]) -> dict[str, Any]:
        pool = {entry.ip_address for entry in generate_ip_pool(
            self.settings.ip_pool_start, self.settings.ip_pool_end
        )}
        by_ip: dict[str, list[dict[str, Any]]] = {}
        out_of_pool: dict[str, list[dict[str, Any]]] = {}
        vpn_dynamic_groups: list[dict[str, Any]] = []
        for account in accounts:
            ip_value = str(account.get("ip_addr") or "").strip()
            try:
                ip = str(ipaddress.ip_address(ip_value))
            except ValueError:
                ip = ""
            summary = self._inventory_account_summary(account)
            if ip:
                if ip in pool:
                    by_ip.setdefault(ip, []).append(summary)
                else:
                    out_of_pool.setdefault(ip, []).append(summary)
            for field in self._vpn_dynamic_group_fields(account):
                vpn_dynamic_groups.append({**summary, **field})

        duplicate_ips = [
            {"ip_address": ip, "accounts": rows,
             "enabled_accounts": sum(1 for row in rows if row["enabled"]),
             "disabled_accounts": sum(1 for row in rows if not row["enabled"])}
            for ip, rows in sorted(by_ip.items()) if len(rows) > 1
        ]
        out_of_pool_ips = [
            {"ip_address": ip, "accounts": rows,
             "enabled_accounts": sum(1 for row in rows if row["enabled"]),
             "disabled_accounts": sum(1 for row in rows if not row["enabled"])}
            for ip, rows in sorted(out_of_pool.items())
        ]
        return {
            "duplicate_ips": duplicate_ips,
            "out_of_pool_ips": out_of_pool_ips,
            "vpn_dynamic_groups": vpn_dynamic_groups,
            "summary": {
                "duplicate_ip_count": len(duplicate_ips),
                "duplicate_account_count": sum(len(row["accounts"]) for row in duplicate_ips),
                "out_of_pool_ip_count": len(out_of_pool_ips),
                "out_of_pool_account_count": sum(len(row["accounts"]) for row in out_of_pool_ips),
                "vpn_dynamic_group_field_count": len(vpn_dynamic_groups),
                "enabled_conflict_accounts": sum(
                    row["enabled_accounts"] for row in duplicate_ips + out_of_pool_ips
                ),
                "disabled_conflict_accounts": sum(
                    row["disabled_accounts"] for row in duplicate_ips + out_of_pool_ips
                ),
            },
        }

    async def sync_inventory(self) -> dict[str, Any]:
        """Synchronize safe inventory fields into SQLite in one local transaction."""
        accounts, account_error = await self._all_inventory_accounts()
        if account_error is not None or accounts is None:
            return {
                "status": "failed", "operation": "sync_inventory",
                "reason": "inventory_read_failed",
                "detail": {"status": account_error.get("status")} if account_error else {},
            }
        packages, package_error = await self._all_inventory_packages()
        if package_error is not None or packages is None:
            return {
                "status": "failed", "operation": "sync_inventory",
                "reason": "inventory_read_failed",
                "detail": {"status": package_error.get("status")} if package_error else {},
            }
        conflicts = self._inventory_conflicts(accounts)
        try:
            counts = self.store.sync_inventory(
                accounts=accounts,
                packages=packages,
                pool_addresses=[entry.ip_address for entry in generate_ip_pool(
                    self.settings.ip_pool_start, self.settings.ip_pool_end
                )],
            )
        except Exception:
            return {
                "status": "failed", "operation": "sync_inventory",
                "reason": "local_transaction_failed",
                "message": "inventory synchronization was rolled back",
            }
        return redact_sensitive({
            "status": "ok", "operation": "sync_inventory",
            "accounts": len(accounts), "packages": len(packages),
            "persons": counts.get("persons", 0), "ip_pool": {
                "allocated": counts.get("allocated", 0),
                "available": counts.get("available", 0),
            },
            "conflicts": conflicts,
        })

    async def report_ip_conflicts(self) -> dict[str, Any]:
        """Report current remote IP anomalies without changing remote or local state."""
        accounts, error = await self._all_inventory_accounts()
        if error is not None or accounts is None:
            return {
                "status": "failed", "operation": "report_ip_conflicts",
                "reason": "inventory_read_failed",
                "detail": {"status": error.get("status")} if error else {},
            }
        conflicts = self._inventory_conflicts(accounts)
        return redact_sensitive({
            "status": "ok", "operation": "report_ip_conflicts",
            "accounts": len(accounts), "conflicts": conflicts,
        })

    async def get_account(
        self, username: str | None = None, *, name: str | None = None,
        limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        if not username and not name:
            raise ValueError("username 或 name 至少提供一个")
        if username is not None and not username.strip():
            raise ValueError("username 不能为空")
        if name is not None and not name.strip():
            raise ValueError("name 不能为空")
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return page
        if name is not None:
            matches = [
                account for account in page["accounts"]
                if isinstance(account, dict)
                and str(account.get("name", "")).casefold() == name.strip().casefold()
            ]
            if len(matches) > 1:
                return redact_sensitive({
                    "status": "ambiguous",
                    "message": "姓名对应多个账号，请使用候选摘要确认 username",
                    "operation": "get_account",
                    "name": name,
                    "candidates": safe_account_summaries(matches),
                })
            if not matches:
                return {
                    "status": "partial" if page.get("status") == "partial" else "not_found",
                    "message": "全量账号列表中未找到精确匹配的 name",
                    "operation": "get_account",
                    "name": name,
                    "offset": offset,
                    "limit": limit,
                }
        else:
            matches = [
                account for account in page["accounts"]
                if isinstance(account, dict) and account.get("username") == username
            ]
            if not matches:
                return {
                    "status": "partial" if page.get("status") == "partial" else "not_found",
                    "message": "全量账号列表中未找到精确匹配的 username",
                    "operation": "get_account",
                    "username": username,
                    "offset": offset,
                    "limit": limit,
                }
        return redact_sensitive({"status": "ok", "account": safe_account_summary(matches[0])})

    async def search_people(
        self, name: str, *, fuzzy: bool = True, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        if not name.strip():
            raise ValueError("name 不能为空")
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return page
        needle = name.strip().casefold()
        accounts = [
            account for account in page["accounts"]
            if isinstance(account, dict)
            and ((needle in str(account.get("name", "")).casefold()) if fuzzy
                 else str(account.get("name", "")).casefold() == needle)
        ]
        return redact_sensitive({
            "status": page.get("status", "ok"), "operation": "search_people", "name": name,
            "fuzzy": fuzzy, "total": len(accounts),
            "message": page.get("message") if page.get("status") == "partial" else None,
            "accounts": safe_account_summaries(accounts),
            "page_total": page.get("total"), "pages": page.get("pages"),
            "partial": page.get("status") == "partial",
        })

    async def prepare_open_account(
        self, name: str, username: str, password: str | None = None,
        ip_mode: str = "dynamic", fixed_ip: str | None = None,
        package: str | None = None, package_id: str | int | None = None,
        remark: str | None = None,
    ) -> dict[str, Any]:
        try:
            request = AccountCreateRequest(
                name=name, username=username, password=password, ip_mode=ip_mode,
                fixed_ip=fixed_ip, package=package, package_id=package_id, remark=remark,
            )
        except ValidationError as exc:
            return {"status": "validation_error", "message": "开户参数校验失败", "errors": exc.errors(include_url=False)}
        scope_error = self._write_scope_error(request.username)
        if scope_error is not None:
            scope_error.update({"operation": "prepare_open_account"})
            return scope_error
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return page
        same_name = [
            account for account in page["accounts"]
            if isinstance(account, dict)
            and str(account.get("name", "")).casefold() == request.name.casefold()
        ]
        same_username = [
            account for account in page["accounts"]
            if isinstance(account, dict) and account.get("username") == request.username
        ]
        if same_username:
            return {"status": "rejected", "reason": "username_exists", "message": "username 已存在，拒绝开户预览"}
        if same_name:
            return redact_sensitive({
                "status": "duplicate_confirmation_required",
                "message": "姓名已有账号，需要确认后才能继续开户预览",
                "name": request.name, "candidates": safe_account_summaries(same_name),
            })
        preview_id = uuid4().hex
        self._pending_previews[preview_id] = request
        preview = OpenAccountPreview(
            preview_id=preview_id, name=request.name, username=request.username,
            ip_mode=request.ip_mode, fixed_ip=request.fixed_ip, package=request.package,
            package_id=request.package_id, remark=request.remark,
            password_provided=bool(request.password),
        )
        return redact_sensitive({
            "status": "preview", "message": "仅安全预览，未调用 iKuai 写接口",
            "operation": "prepare_open_account", "password_provided": preview.password_provided,
            "plan": preview.model_dump(),
        })

    async def _find_account_by_username(self, username: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Read all bounded pages and compare username exactly."""
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return None, page
        matches = [
            account for account in page["accounts"]
            if isinstance(account, dict) and account.get("username") == username
        ]
        return (matches[0] if matches else None), (page if page.get("status") == "partial" else None)

    @staticmethod
    def _account_id(account: dict[str, Any]) -> str | None:
        value = account.get("id")
        if value is None or isinstance(value, bool) or not str(value).strip():
            return None
        return str(value)

    @staticmethod
    def _is_disabled(account: dict[str, Any]) -> bool:
        enabled = str(account.get("enabled", "")).strip().casefold()
        status = str(account.get("status", "")).strip().casefold()
        return enabled in {"no", "0", "false", "disabled", "停用", "down"} or status in {
            "no", "0", "false", "disabled", "停用", "down", "offline"
        }

    async def _find_disable_candidates(
        self, *, username: str | None = None, name: str | None = None
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        """Read all bounded account pages and match only the requested identity."""
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return [], page
        matches = [
            account for account in page["accounts"]
            if isinstance(account, dict)
            and (
                (username is not None and account.get("username") == username)
                or (name is not None and str(account.get("name", "")).casefold() == name.casefold())
            )
        ]
        return matches, (page if page.get("status") == "partial" else None)

    async def prepare_disable_account(
        self, username: str | None = None, name: str | None = None
    ) -> dict[str, Any]:
        """Resolve an account and create a secret-free disable preview only."""
        if bool(username) == bool(name):
            raise ValueError("username 或 name 必须且只能提供一个")
        lookup = username.strip() if username is not None else name.strip()  # type: ignore[union-attr]
        if not lookup:
            raise ValueError("username/name 不能为空")
        matches, error = await self._find_disable_candidates(
            username=username.strip() if username is not None else None,
            name=name.strip() if name is not None else None,
        )
        if error is not None:
            return redact_sensitive(error)
        if not matches:
            return {
                "status": "not_found",
                "message": "未找到匹配账号",
                "operation": "prepare_disable_account",
                "username": username,
                "name": name,
            }
        if name is not None and len(matches) > 1:
            return redact_sensitive({
                "status": "ambiguous",
                "message": "姓名对应多个账号，拒绝生成停用预览",
                "operation": "prepare_disable_account",
                "name": name,
                "candidates": safe_account_summaries(matches),
            })
        if len(matches) > 1:
            return redact_sensitive({
                "status": "ambiguous",
                "message": "匹配到多个账号，拒绝生成停用预览",
                "operation": "prepare_disable_account",
                "candidates": safe_account_summaries(matches),
            })
        account = matches[0]
        scope_error = self._write_scope_error(str(account.get("username")) if account.get("username") else None)
        if scope_error is not None:
            scope_error.update({"operation": "prepare_disable_account"})
            return scope_error
        account_id = self._account_id(account)
        if account_id is None or account.get("username") is None or account.get("name") is None:
            return {
                "status": "invalid_response",
                "message": "账号缺少停用所需的 id、username 或 name；未生成预览",
                "operation": "prepare_disable_account",
            }
        preview_id = uuid4().hex
        identity = {
            "id": account_id,
            "username": str(account["username"]),
            "name": str(account["name"]),
        }
        self._pending_disable_previews[preview_id] = identity
        return redact_sensitive({
            "status": "preview",
            "message": "仅安全预览，未调用 iKuai 写接口；confirm_disable_account 才会执行",
            "operation": "prepare_disable_account",
            "plan": {"preview_id": preview_id, **identity},
        })

    async def confirm_disable_account(self, preview_id: str) -> dict[str, Any]:
        """Re-check identity, then perform one exact pppuser/down write."""
        if not preview_id.strip():
            raise ValueError("preview_id 不能为空")
        identity = self._pending_disable_previews.pop(preview_id, None)
        if identity is None:
            return {"status": "conflict", "message": "preview_id 无效、已使用或已过期", "operation": "confirm_disable_account"}
        account_id = identity["id"]
        execution_id = uuid4().hex
        scope_error = self._write_scope_error(str(identity.get("username")))
        if scope_error is not None:
            scope_error.update({"operation": "confirm_disable_account", "execution_id": execution_id})
            return scope_error
        if account_id in self._in_flight_disable_ids:
            return {"status": "conflict", "message": "该账号正在执行停用", "operation": "confirm_disable_account", "execution_id": execution_id}
        self._in_flight_disable_ids.add(account_id)
        try:
            matches, error = await self._find_disable_candidates(username=identity["username"])
            if error is not None:
                return {"status": "conflict_check_failed", "message": "写入前账号核对失败，未执行停用", "operation": "confirm_disable_account", "execution_id": execution_id}
            verified = [
                account for account in matches
                if self._account_id(account) == account_id
                and str(account.get("username")) == identity["username"]
                and str(account.get("name")) == identity["name"]
            ]
            if len(verified) != 1:
                return {"status": "conflict", "message": "写入前账号 id、username、name 核对不一致，未执行停用", "operation": "confirm_disable_account", "execution_id": execution_id}
            if self._is_disabled(verified[0]):
                account_status = verified[0].get("status", verified[0].get("enabled"))
                return {"status": "already_disabled", "message": "账号已经停用，未重复发送 down", "username": identity["username"], "name": identity["name"], "id": account_id, "verification": {"username": identity["username"], "name": identity["name"], "id": account_id, "status": account_status}}
            written = await self.client.call_write("pppuser_down", payload={"param": {"id": account_id}})
            self._audit(execution_id=execution_id, operation="confirm_disable_account", status="write_succeeded" if written.get("Result") == 30000 else "write_failed", account=verified[0], before=verified[0], ikuai_result=written)
            if written.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
                return redact_sensitive({"status": "write_failed", "message": "停用写入失败", "operation": "confirm_disable_account", "execution_id": execution_id, "username": identity["username"], "name": identity["name"], "id": account_id, "detail": written.get("message")})
            readback, readback_error = await self._find_disable_candidates(username=identity["username"])
            if readback_error is not None:
                return {"status": "partial_failure", "message": "停用已写入，但成功回读验证失败", "operation": "confirm_disable_account", "execution_id": execution_id, "username": identity["username"], "name": identity["name"], "id": account_id}
            verified_after = [
                account for account in readback
                if self._account_id(account) == account_id
                and str(account.get("username")) == identity["username"]
                and str(account.get("name")) == identity["name"]
            ]
            if len(verified_after) != 1 or not self._is_disabled(verified_after[0]):
                return {"status": "partial_failure", "message": "停用已写入，但回读未验证为停用状态", "operation": "confirm_disable_account", "execution_id": execution_id, "username": identity["username"], "name": identity["name"], "id": account_id}
            account = verified_after[0]
            account_status = account.get("status", account.get("enabled"))
            return redact_sensitive({"status": "ok", "message": "账号已停用并完成只读验证", "operation": "confirm_disable_account", "execution_id": execution_id, "username": identity["username"], "name": identity["name"], "id": account_id, "verification": {"username": identity["username"], "name": identity["name"], "id": account_id, "status": account_status}})
        except Exception:
            return {"status": "write_failed", "message": "停用执行失败；详细异常已脱敏", "operation": "confirm_disable_account", "execution_id": execution_id, "username": identity["username"], "name": identity["name"], "id": account_id}
        finally:
            self._in_flight_disable_ids.discard(account_id)

    async def confirm_open_account(self, preview_id: str) -> dict[str, Any]:
        """Execute the confirmed plan; invoking this tool is the confirmation."""
        if not preview_id.strip():
            raise ValueError("preview_id 不能为空")
        request = self._pending_previews.pop(preview_id, None)
        if request is None:
            return {"status": "conflict", "message": "preview_id 无效、已使用或已过期", "operation": "confirm_open_account"}
        execution_id = uuid4().hex
        username = request.username
        scope_error = self._write_scope_error(username)
        if scope_error is not None:
            scope_error.update({"operation": "confirm_open_account", "execution_id": execution_id})
            return scope_error
        if username in self._completed_usernames or username in self._in_flight_usernames:
            return {"status": "conflict", "reason": "username_already_confirmed", "message": "该 username 已确认或正在执行，拒绝重复开户", "username": username, "execution_id": execution_id}
        self._in_flight_usernames.add(username)
        try:
            # Dynamic form semantics were not confirmed, so never guess its wire values.
            if request.ip_mode != "fixed":
                return {"status": "pending", "reason": "dynamic_ip_semantics_unconfirmed", "message": "动态 IP 表单语义尚未确认，未执行写入", "username": username, "execution_id": execution_id}
            if request.package is not None and request.package_id is None:
                return {"status": "pending", "reason": "package_wire_semantics_unconfirmed", "message": "套餐名称到 iKuai packages 字段的映射尚未确认，未执行写入", "username": username, "execution_id": execution_id}
            existing, conflict_error = await self._find_account_by_username(username)
            if conflict_error is not None:
                return redact_sensitive({"status": "conflict_check_failed", "message": "写入前账号冲突检查失败，未执行写入", "username": username, "execution_id": execution_id, "detail": conflict_error})
            if existing:
                return {"status": "conflict", "reason": "username_exists", "message": "username 已存在，未执行写入", "username": username, "execution_id": execution_id}
            add_params = {
                "username": username, "passwd": request.password or "", "enabled": "yes", "ppptype": "any",
                "bind_ifname": "any", "share": 1, "auto_mac": 0, "upload": 0, "download": 0,
                "bind_vlanid": 0, "packages": request.package_id if request.package_id is not None else 0,
                "comment": request.remark or "", "auto_vlanid": 1, "ip_addr": request.fixed_ip,
                "mac": "", "address": "", "name": request.name, "phone": "", "cardid": "",
                "ip_type": 0, "pppoev6_wan": "", "start_time": int(time.time()), "create_time": "", "expires": 0,
            }
            created = await self.client.call_write("pppuser_add", payload={"param": add_params})
            self._audit(execution_id=execution_id, operation="confirm_open_account", status="write_succeeded" if created.get("Result") == 30000 else "write_failed", account={"username": username, "name": request.name}, after={"username": username, "name": request.name, "ip_addr": request.fixed_ip}, ikuai_result=created)
            if created.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
                return _redact_secret_occurrences(redact_sensitive({"status": "write_failed", "message": "开户写入失败", "username": username, "execution_id": execution_id, "detail": created.get("message")}), request.password or "")
            paylog_params = {
                "name": request.name, "username": username, "packname": "自定义", "feemoney": 0,
                "action": "开户", "comment": f"自定义,账号到期时间:不限,{request.remark or ''}",
            }
            paid = await self.client.call_write("pppuser_paylog_add", payload={"param": paylog_params})
            self._audit(execution_id=execution_id, operation="confirm_open_account", status="billing_succeeded" if paid.get("Result") == 30000 else "partial_failure", account={"username": username, "name": request.name}, ikuai_result=paid)
            self.store.record_billing(
                execution_id=execution_id, username=username, account_id=None,
                package_id=request.package_id, package_name=request.package or "自定义",
                amount=0, cycle_days=None, billing_type="account_open",
                status="ok" if paid.get("Result") == 30000 else "partial_failure",
                summary={},
            )
            if paid.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
                self._completed_usernames.add(username)
                return _redact_secret_occurrences(redact_sensitive({"status": "partial_failure", "message": "账号已开户，但开户缴费日志写入失败", "username": username, "execution_id": execution_id, "next_step": "不要重试开户；人工确认并补写 paylog_add", "detail": paid.get("message")}), request.password or "")
            verified_account, verify_error = await self._find_account_by_username(username)
            self._completed_usernames.add(username)
            if verify_error is not None:
                return redact_sensitive({"status": "partial_failure", "message": "账号和缴费日志已写入，但开户后只读验证失败", "username": username, "execution_id": execution_id, "next_step": "只读检查 pppuser/show，不要重复开户", "detail": verify_error})
            if not verified_account:
                return {"status": "partial_failure", "message": "写入后未找到账号，无法完成验证", "username": username, "execution_id": execution_id, "next_step": "人工只读核查，不要重复开户"}
            return redact_sensitive({"status": "ok", "message": "开户及缴费日志已完成", "username": username, "execution_id": execution_id, "verification": {key: verified_account.get(key) for key in ("username", "name", "ip_addr", "enabled")}})
        except Exception:
            # Never expose transport/library exception text: it may contain a
            # serialized request body or credentials supplied by a caller.
            return {
                "status": "write_failed",
                "message": "开户执行失败；详细异常已脱敏",
                "username": username,
                "execution_id": execution_id,
                "next_step": "人工只读核查，不要重复开户",
            }
        finally:
            self._in_flight_usernames.discard(username)

    async def search_accounts(
        self, query: str = "", *, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        page = await self._all_accounts()
        if page.get("status") not in {"ok", "partial"}:
            return page
        needle = query.casefold().strip()
        fields = ("username", "name", "ip_addr", "phone", "comment")
        accounts = [
            account
            for account in page["accounts"]
            if isinstance(account, dict)
            and (
                not needle
                or any(needle in str(account.get(field, "")).casefold() for field in fields)
            )
        ]
        return redact_sensitive(
            {
                "status": page.get("status", "ok"),
                "operation": "search_accounts",
                "query": query,
                "total": len(accounts),
                "accounts": safe_account_summaries(accounts),
                "page_total": page.get("total"),
                "pages": page.get("pages"),
                "partial": page.get("status") == "partial",
                "message": page.get("message") if page.get("status") == "partial" else None,
            }
        )

    async def get_account_by_name(
        self, name: str, *, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        """Explicit name lookup; duplicate names remain ambiguous."""
        return await self.get_account(name=name, limit=limit, offset=offset)

    async def prepare_renew_account(
        self, username: str | None = None, name: str | None = None,
        days: int = 30, renewal_rule: str = "from_expiry",
        package_id: str | int | None = None, package_name: str | None = None,
        amount: float | None = None, rule: str | None = None,
    ) -> dict[str, Any]:
        """Create a renewal preview after identity and date-rule validation."""
        if bool(username) == bool(name):
            raise ValueError("username or name, exactly one is required")
        if days < 1:
            raise ValueError("days must be greater than zero")
        renewal_rule = rule or renewal_rule
        if renewal_rule not in {"from_expiry", "from_now"}:
            raise ValueError("renewal_rule must be from_expiry or from_now")
        lookup = username.strip() if username is not None else name.strip()  # type: ignore[union-attr]
        found = await self.get_account(username=username, name=name)
        if found.get("status") != "ok":
            return found
        account = found["account"]
        scope_error = self._write_scope_error(str(account.get("username")) if account.get("username") else None)
        if scope_error is not None:
            scope_error.update({"operation": "prepare_renew_account"})
            return scope_error
        now = datetime.now(timezone.utc)
        old_expiry = None
        for field in ("expires", "expires_at", "expire_time"):
            if field in account:
                old_expiry = parse_expiry(account[field])
                break
        base = now
        if renewal_rule == "from_expiry" and old_expiry is not None and old_expiry > base:
            base = old_expiry
        new_expiry = base + timedelta(days=days)
        preview_id = uuid4().hex
        plan = {
            "id": self._account_id(account), "username": account.get("username"),
            "name": account.get("name"), "days": days, "renewal_rule": renewal_rule,
            "old_expires_at": old_expiry.isoformat() if old_expiry else None,
            "new_expires_at": new_expiry.isoformat(), "package_id": package_id,
            "package_name": package_name or account.get("package") or account.get("packname"),
            "amount": amount,
        }
        self._pending_renew_previews[preview_id] = plan
        return redact_sensitive({
            "status": "preview", "operation": "prepare_renew_account",
            "message": "???????????????????iKuai ????????",
            "plan": {"preview_id": preview_id, "lookup": lookup, **plan, "account": account},
        })

    async def confirm_renew_account(self, preview_id: str) -> dict[str, Any]:
        if not preview_id.strip():
            raise ValueError("preview_id cannot be empty")
        plan = self._pending_renew_previews.pop(preview_id, None)
        if plan is None:
            return {"status": "conflict", "message": "preview_id ??????????", "operation": "confirm_renew_account"}
        execution_id = uuid4().hex
        scope_error = self._write_scope_error(str(plan.get("username")))
        if scope_error is not None:
            scope_error.update({"operation": "confirm_renew_account", "execution_id": execution_id})
            return scope_error
        account, error = await self._find_account_by_username(str(plan["username"]))
        if error is not None or account is None:
            self._audit(execution_id=execution_id, operation="confirm_renew_account", status="conflict_check_failed",
                        account=plan, before=plan)
            return {"status": "conflict_check_failed", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "???????????????"}
        if (self._account_id(account) != plan.get("id") or str(account.get("username")) != str(plan.get("username"))
                or str(account.get("name")) != str(plan.get("name"))):
            self._audit(execution_id=execution_id, operation="confirm_renew_account", status="conflict",
                        account=account, before=plan)
            return {"status": "conflict", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "?????????????????"}
        full, full_error = await self._find_full_account_by_username(str(plan["username"]))
        if full_error is not None or full is None:
            self._audit(execution_id=execution_id, operation="confirm_renew_account", status="conflict_check_failed",
                        account=account, before=plan, ikuai_result=full_error)
            return {"status": "conflict_check_failed", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "???????????????????"}
        if str(full.get("id")) != str(plan.get("id")) or str(full.get("name")) != str(plan.get("name")):
            self._audit(execution_id=execution_id, operation="confirm_renew_account", status="conflict",
                        account=account, before=plan)
            return {"status": "conflict", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "??????????????????"}
        edit_params = self._edit_params_from_account(full)
        if edit_params is None:
            self._audit(execution_id=execution_id, operation="confirm_renew_account", status="invalid_response",
                        account=account, before=plan)
            return {"status": "invalid_response", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "???????????????????????"}
        old_expiry_value = edit_params["expires"]
        target_expiry = parse_expiry(plan.get("new_expires_at"))
        if target_expiry is None:
            return {"status": "invalid_response", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "message": "????????????????"}
        if isinstance(old_expiry_value, (int, float)) and not isinstance(old_expiry_value, bool):
            edit_params["expires"] = int(target_expiry.timestamp())
        elif isinstance(old_expiry_value, str) and old_expiry_value.isdigit():
            edit_params["expires"] = str(int(target_expiry.timestamp()))
        else:
            edit_params["expires"] = target_expiry.isoformat()
        edit_params["feemoney"] = plan.get("amount") if plan.get("amount") is not None else 0
        if plan.get("package_id") is not None:
            edit_params["packages"] = plan["package_id"]
        edited = await self.client.call_write("pppuser_edit", payload={"param": edit_params})
        self._audit(execution_id=execution_id, operation="confirm_renew_account",
                    status="write_succeeded" if edited.get("Result") == 30000 else "write_failed",
                    account=account, before={"expires": plan.get("old_expires_at")},
                    after={"expires": plan.get("new_expires_at")}, ikuai_result=edited)
        if edited.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
            return redact_sensitive({"status": "write_failed", "operation": "confirm_renew_account", "execution_id": execution_id,
                                     "username": plan.get("username"), "name": plan.get("name"),
                                     "message": "??????????", "detail": edited.get("message")})
        paylog = {
            "name": str(plan.get("name")), "username": str(plan.get("username")),
            "packname": plan.get("package_name") or "\u81ea\u5b9a\u4e49",
            "feemoney": plan.get("amount") if plan.get("amount") is not None else 0,
            "action": "\u5957\u9910\u7eed\u8d39",
            "comment": f"\u7eed\u8d39{plan.get('days')}\u5929\uff1b\u89c4\u5219={plan.get('renewal_rule')}",
        }
        paid = await self.client.call_write("pppuser_paylog_add", payload={"param": paylog})
        self._audit(execution_id=execution_id, operation="confirm_renew_account",
                    status="billing_succeeded" if paid.get("Result") == 30000 else "partial_failure",
                    account=account, ikuai_result=paid)
        if paid.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
            self.store.record_billing(execution_id=execution_id, username=plan.get("username"), account_id=plan.get("id"),
                                      package_id=plan.get("package_id"), package_name=plan.get("package_name") or "\u81ea\u5b9a\u4e49",
                                      amount=plan.get("amount") if plan.get("amount") is not None else 0,
                                      cycle_days=plan.get("days"), billing_type="renewal", status="partial_failure",
                                      summary={"renewal_rule": plan.get("renewal_rule")})
            return redact_sensitive({"status": "partial_failure", "operation": "confirm_renew_account", "execution_id": execution_id,
                                     "username": plan.get("username"), "name": plan.get("name"),
                                     "message": "??????????? paylog_add ?????????", "next_step": "???? paylog_add"})
        verified, verify_error = await self._find_account_by_username(str(plan["username"]))
        if verify_error is not None or verified is None:
            return {"status": "partial_failure", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "??????????????????"}
        actual_expiry = None
        for field in ("expires", "expires_at", "expire_time"):
            if field in verified:
                actual_expiry = parse_expiry(verified[field])
                break
        if actual_expiry is None or abs((actual_expiry - target_expiry).total_seconds()) > 2:
            return {"status": "partial_failure", "operation": "confirm_renew_account", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "??????????????????"}
        self.store.record_billing(execution_id=execution_id, username=plan.get("username"), account_id=plan.get("id"),
                                  package_id=plan.get("package_id"), package_name=plan.get("package_name") or "\u81ea\u5b9a\u4e49",
                                  amount=plan.get("amount") if plan.get("amount") is not None else 0,
                                  cycle_days=plan.get("days"), billing_type="renewal", status="ok",
                                  summary={"renewal_rule": plan.get("renewal_rule"), "new_expires_at": plan.get("new_expires_at")})
        self._audit(execution_id=execution_id, operation="confirm_renew_account", status="ok",
                    account=verified, before=plan, after={"expires_at": plan.get("new_expires_at")},
                    ikuai_result={"edit": edited, "paylog": paid, "readback": {"expires": verified.get("expires")}})
        return {"status": "ok", "operation": "confirm_renew_account", "execution_id": execution_id,
                "username": plan.get("username"), "name": plan.get("name"),
                "verification": {"username": verified.get("username"), "name": verified.get("name"),
                                 "expires_at": plan.get("new_expires_at")}}

    async def prepare_change_password(
        self, username: str | None = None, new_password: str = "", name: str | None = None,
    ) -> dict[str, Any]:
        """Resolve one account by username or name without retaining the password."""
        if bool(username) == bool(name):
            raise ValueError("username or name, exactly one is required")
        if not new_password:
            raise ValueError("new_password cannot be empty")
        found = await self.get_account(username=username.strip() if username else None,
                                       name=name.strip() if name else None)
        if found.get("status") != "ok":
            return found
        preview_id = uuid4().hex
        account = found["account"]
        scope_error = self._write_scope_error(str(account.get("username")) if account.get("username") else None)
        if scope_error is not None:
            scope_error.update({"operation": "prepare_change_password"})
            return scope_error
        self._pending_password_previews[preview_id] = {
            "id": self._account_id(account), "username": account.get("username"), "name": account.get("name")
        }
        self._pending_password_secrets[preview_id] = new_password
        return {
            "status": "preview", "operation": "prepare_change_password",
            "message": "??????????????????",
            "plan": {"preview_id": preview_id, "username": account.get("username"),
                     "name": account.get("name"), "password_provided": True},
        }

    async def confirm_change_password(self, preview_id: str) -> dict[str, Any]:
        if not preview_id.strip():
            raise ValueError("preview_id cannot be empty")
        plan = self._pending_password_previews.pop(preview_id, None)
        secret = self._pending_password_secrets.pop(preview_id, None)
        if plan is None or secret is None:
            return {"status": "conflict", "message": "preview_id ??????????", "operation": "confirm_change_password"}
        execution_id = uuid4().hex
        try:
            scope_error = self._write_scope_error(str(plan.get("username")))
            if scope_error is not None:
                scope_error.update({"operation": "confirm_change_password", "execution_id": execution_id})
                return scope_error
            account, error = await self._find_account_by_username(str(plan["username"]))
            if error is not None or account is None:
                self._audit(execution_id=execution_id, operation="confirm_change_password", status="conflict_check_failed",
                            account=plan, before={"username": plan.get("username"), "name": plan.get("name")})
                return {"status": "conflict_check_failed", "operation": "confirm_change_password", "execution_id": execution_id,
                        "message": "????????????????"}
            if (self._account_id(account) != plan.get("id") or str(account.get("username")) != str(plan.get("username"))
                    or str(account.get("name")) != str(plan.get("name"))):
                self._audit(execution_id=execution_id, operation="confirm_change_password", status="conflict",
                            account=account, before={"username": plan.get("username"), "name": plan.get("name")})
                return {"status": "conflict", "operation": "confirm_change_password", "execution_id": execution_id,
                        "message": "??????????????????"}
            full, full_error = await self._find_full_account_by_username(str(plan["username"]))
            if full_error is not None or full is None:
                return {"status": "conflict_check_failed", "operation": "confirm_change_password", "execution_id": execution_id,
                        "message": "?????????????????????"}
            edit_params = self._edit_params_from_account(full)
            if edit_params is None:
                return {"status": "invalid_response", "operation": "confirm_change_password", "execution_id": execution_id,
                        "message": "?????????????????????????"}
            edit_params["passwd"] = secret
            edited = await self.client.call_write("pppuser_edit", payload={"param": edit_params})
            self._audit(execution_id=execution_id, operation="confirm_change_password",
                        status="write_succeeded" if edited.get("Result") == 30000 else "write_failed",
                        account=account, before={"username": plan.get("username"), "name": plan.get("name")},
                        after={"username": plan.get("username"), "name": plan.get("name")}, ikuai_result=edited)
            if edited.get("status") in {"transport_error", "invalid_response", "authentication_error", "ikuai_error", "validation_error", "interface_action_pending"}:
                return {"status": "write_failed", "operation": "confirm_change_password", "execution_id": execution_id,
                        "username": plan.get("username"), "name": plan.get("name"), "message": "???????"}
            verified, verify_error = await self._find_account_by_username(str(plan["username"]))
            if verify_error is not None or verified is None:
                return {"status": "partial_failure", "operation": "confirm_change_password", "execution_id": execution_id,
                        "username": plan.get("username"), "message": "????????????????"}
            if (self._account_id(verified) != plan.get("id") or str(verified.get("name")) != str(plan.get("name"))):
                return {"status": "partial_failure", "operation": "confirm_change_password", "execution_id": execution_id,
                        "username": plan.get("username"), "message": "????????????????"}
            self._audit(execution_id=execution_id, operation="confirm_change_password", status="ok",
                        account=verified, before={"username": plan.get("username"), "name": plan.get("name")},
                        after={"username": plan.get("username"), "name": plan.get("name")}, ikuai_result={"edit": edited, "readback": verified})
            return {"status": "ok", "operation": "confirm_change_password", "execution_id": execution_id,
                    "username": plan.get("username"), "name": plan.get("name"),
                    "verification": {"username": verified.get("username"), "name": verified.get("name"),
                                     "id": verified.get("id")}}
        except Exception:
            return {"status": "write_failed", "operation": "confirm_change_password", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "???????????????"}
        finally:
            # Drop the local reference as soon as the request and verification finish.
            secret = None

    async def prepare_allocate_fixed_ip(
        self, ip_address: str | None = None, username: str | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        """Reserve a pool address in SQLite without sending an iKuai write."""
        if username is not None and name is not None:
            raise ValueError("username and name are mutually exclusive")
        account = None
        if username is not None or name is not None:
            found = await self.get_account(username=username, name=name)
            if found.get("status") != "ok":
                return found
            account = found["account"]
            scope_error = self._write_scope_error(str(account.get("username")) if account.get("username") else None)
            if scope_error is not None:
                scope_error.update({"operation": "prepare_allocate_fixed_ip"})
                return scope_error
        pool = {entry.ip_address for entry in generate_ip_pool(
            self.settings.ip_pool_start, self.settings.ip_pool_end
        )}
        if ip_address is not None:
            ip_address = ip_address.strip()
            if ip_address not in pool:
                return {"status": "validation_error", "operation": "prepare_allocate_fixed_ip",
                        "message": "?????? IP ? 192.168.220.2-192.168.220.62 ?"}
        preview_id = uuid4().hex
        reserved = self.store.reserve_ip(
            reservation_id=preview_id,
            username=account.get("username") if account else username,
            ip_address=ip_address,
        )
        if reserved.get("status") != "reserved":
            reserved.update({"operation": "prepare_allocate_fixed_ip"})
            return reserved
        chosen = reserved["ip_address"]
        plan = {"preview_id": preview_id, "ip_address": chosen, "pool_start": self.settings.ip_pool_start,
                "pool_end": self.settings.ip_pool_end, "reservation_status": "reserved"}
        if account:
            plan.update({"id": self._account_id(account), "username": account.get("username"), "name": account.get("name")})
        self._pending_ip_previews[preview_id] = {**plan, "account": account}
        self._audit(execution_id=preview_id, operation="prepare_allocate_fixed_ip", status="reserved_pending",
                    account=account or plan, after={"ip_address": chosen, "reservation_status": "reserved"})
        return redact_sensitive({
            "status": "preview", "operation": "prepare_allocate_fixed_ip",
            "message": "?? SQLite ????????????iKuai ???????????? HTTP ??",
            "plan": plan,
        })

    async def confirm_allocate_fixed_ip(self, preview_id: str) -> dict[str, Any]:
        if not preview_id.strip():
            raise ValueError("preview_id cannot be empty")
        plan = self._pending_ip_previews.pop(preview_id, None)
        if plan is None:
            return {"status": "conflict", "operation": "confirm_allocate_fixed_ip",
                    "message": "preview_id ??????????"}
        execution_id = uuid4().hex
        if not plan.get("username"):
            self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip", status="interface_action_pending",
                        account=plan, before=plan)
            result = interface_result(operation="allocate_fixed_ip",
                detail="?? IP ??????????????????????????? HTTP ??")
            result.update({"execution_id": execution_id, "ip_address": plan.get("ip_address"), "reservation_status": "reserved"})
            return result
        scope_error = self._write_scope_error(str(plan["username"]))
        if scope_error is not None:
            self.store.release_ip(reservation_id=preview_id)
            scope_error.update({"operation": "confirm_allocate_fixed_ip", "execution_id": execution_id})
            return scope_error
        account, error = await self._find_account_by_username(str(plan["username"]))
        if error is not None or account is None:
            self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip", status="conflict_check_failed",
                        account=plan, before=plan)
            return {"status": "conflict_check_failed", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "message": "??????????????? IP ??"}
        if (self._account_id(account) != plan.get("id") or str(account.get("name")) != str(plan.get("name"))):
            self.store.release_ip(reservation_id=preview_id)
            self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip", status="conflict",
                        account=account, before=plan)
            return {"status": "conflict", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "message": "????????????????? IP ??"}
        full, full_error = await self._find_full_account_by_username(str(plan["username"]))
        if full_error is not None or full is None:
            return {"status": "conflict_check_failed", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "message": "??????????????????? IP ??"}
        edit_params = self._edit_params_from_account(full)
        if edit_params is None:
            return {"status": "invalid_response", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "message": "??????????????????????? IP ??"}
        target_type = self.settings.fixed_ip_type
        if target_type is None and str(full.get("ip_addr") or "") in {
            entry.ip_address for entry in generate_ip_pool(self.settings.ip_pool_start, self.settings.ip_pool_end)
        }:
            target_type = full.get("ip_type")
        if target_type is None:
            self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip", status="interface_action_pending",
                        account=account, before=plan)
            result = interface_result(operation="allocate_fixed_ip",
                detail="??? pppuser/edit ?????? IP ? ip_type ???? UI/Network ???????? HTTP ??")
            result.update({"execution_id": execution_id, "ip_address": plan.get("ip_address"), "reservation_status": "reserved"})
            return result
        edit_params["ip_addr"] = plan["ip_address"]
        edit_params["ip_type"] = target_type
        edited = await self.client.call_write("pppuser_edit", payload={"param": edit_params})
        self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip",
                    status="write_succeeded" if edited.get("Result") == 30000 else "write_failed",
                    account=account, before={"ip_addr": full.get("ip_addr"), "ip_type": full.get("ip_type")},
                    after={"ip_addr": plan.get("ip_address"), "ip_type": target_type}, ikuai_result=edited)
        if edited.get("status") in {"transport_error", "invalid_response", "authentication_error"}:
            return {"status": "partial_failure", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?? IP ????????????????????"}
        if edited.get("status") in {"ikuai_error", "validation_error", "authentication_error", "interface_action_pending"}:
            self.store.release_ip(reservation_id=preview_id)
            return {"status": "write_failed", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?? IP ????????????"}
        verified, verify_error = await self._find_account_by_username(str(plan["username"]))
        if verify_error is not None or verified is None:
            return {"status": "partial_failure", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?? IP ???????????"}
        if (self._account_id(verified) != plan.get("id") or str(verified.get("name")) != str(plan.get("name"))
                or str(verified.get("ip_addr")) != str(plan.get("ip_address"))):
            return {"status": "partial_failure", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?? IP ????????????????"}
        allocated = self.store.finalize_ip(reservation_id=preview_id, username=str(plan["username"]),
                                           account_id=str(plan.get("id")))
        self._audit(execution_id=execution_id, operation="confirm_allocate_fixed_ip", status="ok",
                    account=verified, before=full, after={"ip_addr": plan.get("ip_address"), "ip_type": target_type},
                    ikuai_result={"edit": edited, "readback": verified, "pool": allocated})
        return {"status": "ok", "operation": "confirm_allocate_fixed_ip", "execution_id": execution_id,
                "username": plan.get("username"), "name": plan.get("name"), "ip_address": plan.get("ip_address"),
                "verification": {"username": verified.get("username"), "name": verified.get("name"),
                                 "ip_addr": verified.get("ip_addr"), "ip_type": target_type},
                "pool": {"status": allocated.get("status"), "ip_address": allocated.get("ip_address")}}

    async def prepare_convert_dynamic_to_fixed(
        self, username: str | None = None, name: str | None = None,
    ) -> dict[str, Any]:
        if bool(username) == bool(name):
            raise ValueError("username or name, exactly one is required")
        found = await self.get_account(username=username, name=name)
        if found.get("status") != "ok":
            return found
        account = found["account"]
        scope_error = self._write_scope_error(str(account.get("username")) if account.get("username") else None)
        if scope_error is not None:
            scope_error.update({"operation": "prepare_convert_dynamic_to_fixed"})
            return scope_error
        current_ip = str(account.get("ip_addr") or "").strip()
        current_mode = str(account.get("ip_mode") or "").strip().casefold()
        pool = {entry.ip_address for entry in generate_ip_pool(self.settings.ip_pool_start, self.settings.ip_pool_end)}
        if current_mode == "fixed" or current_ip in pool:
            return {"status": "conflict", "operation": "prepare_convert_dynamic_to_fixed",
                    "message": "??????? IP????????", "username": account.get("username")}
        preview_id = uuid4().hex
        reserved = self.store.reserve_ip(reservation_id=preview_id, username=account.get("username"))
        if reserved.get("status") != "reserved":
            reserved.update({"operation": "prepare_convert_dynamic_to_fixed"})
            return reserved
        plan = {"preview_id": preview_id, "id": self._account_id(account), "username": account.get("username"),
                "name": account.get("name"), "ip_address": reserved["ip_address"],
                "reservation_status": "reserved", "from_ip_mode": "dynamic"}
        self._pending_convert_previews[preview_id] = plan
        self._audit(execution_id=preview_id, operation="prepare_convert_dynamic_to_fixed", status="reserved_pending",
                    account=account, before={"ip_addr": current_ip, "ip_mode": current_mode or "dynamic"},
                    after={"ip_address": reserved["ip_address"], "reservation_status": "reserved"})
        return redact_sensitive({
            "status": "preview", "operation": "prepare_convert_dynamic_to_fixed",
            "message": "?????????? IP?iKuai ???????????? HTTP ??",
            "plan": plan,
        })

    async def confirm_convert_dynamic_to_fixed(self, preview_id: str) -> dict[str, Any]:
        if not preview_id.strip():
            raise ValueError("preview_id cannot be empty")
        plan = self._pending_convert_previews.pop(preview_id, None)
        if plan is None:
            return {"status": "conflict", "operation": "confirm_convert_dynamic_to_fixed",
                    "message": "preview_id ??????????"}
        execution_id = uuid4().hex
        scope_error = self._write_scope_error(str(plan.get("username")))
        if scope_error is not None:
            self.store.release_ip(reservation_id=preview_id)
            scope_error.update({"operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id})
            return scope_error
        account, error = await self._find_account_by_username(str(plan["username"]))
        if error is not None or account is None:
            self._audit(execution_id=execution_id, operation="confirm_convert_dynamic_to_fixed", status="conflict_check_failed",
                        account=plan, before=plan)
            return {"status": "conflict_check_failed", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "message": "??????????????????"}
        if (self._account_id(account) != plan.get("id") or str(account.get("name")) != str(plan.get("name"))
                or str(account.get("username")) != str(plan.get("username"))):
            self.store.release_ip(reservation_id=preview_id)
            self._audit(execution_id=execution_id, operation="confirm_convert_dynamic_to_fixed", status="conflict",
                        account=account, before=plan)
            return {"status": "conflict", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "message": "????????????????????"}
        full, full_error = await self._find_full_account_by_username(str(plan["username"]))
        if full_error is not None or full is None:
            return {"status": "conflict_check_failed", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "message": "??????????????????????"}
        edit_params = self._edit_params_from_account(full)
        if edit_params is None:
            return {"status": "invalid_response", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "message": "??????????????????????????"}
        target_type = self.settings.fixed_ip_type
        if target_type is None:
            self._audit(execution_id=execution_id, operation="confirm_convert_dynamic_to_fixed", status="interface_action_pending",
                        account=account, before=plan)
            result = interface_result(operation="convert_dynamic_to_fixed",
                detail="??? pppuser/edit ?????? IP ? ip_type ???? UI/Network ???????? HTTP ??")
            result.update({"execution_id": execution_id, "username": plan.get("username"),
                           "ip_address": plan.get("ip_address"), "reservation_status": "reserved"})
            return result
        edit_params["ip_addr"] = plan["ip_address"]
        edit_params["ip_type"] = target_type
        edited = await self.client.call_write("pppuser_edit", payload={"param": edit_params})
        self._audit(execution_id=execution_id, operation="confirm_convert_dynamic_to_fixed",
                    status="write_succeeded" if edited.get("Result") == 30000 else "write_failed",
                    account=account, before={"ip_addr": full.get("ip_addr"), "ip_type": full.get("ip_type")},
                    after={"ip_addr": plan.get("ip_address"), "ip_type": target_type}, ikuai_result=edited)
        if edited.get("status") in {"transport_error", "invalid_response", "authentication_error"}:
            return {"status": "partial_failure", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?????????????????????????"}
        if edited.get("status") in {"ikuai_error", "validation_error", "authentication_error", "interface_action_pending"}:
            self.store.release_ip(reservation_id=preview_id)
            return {"status": "write_failed", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?????????????????"}
        verified, verify_error = await self._find_account_by_username(str(plan["username"]))
        if verify_error is not None or verified is None:
            return {"status": "partial_failure", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "????????????????"}
        if (self._account_id(verified) != plan.get("id") or str(verified.get("name")) != str(plan.get("name"))
                or str(verified.get("ip_addr")) != str(plan.get("ip_address"))):
            return {"status": "partial_failure", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                    "username": plan.get("username"), "message": "?????????????????????"}
        allocated = self.store.finalize_ip(reservation_id=preview_id, username=str(plan["username"]),
                                           account_id=str(plan.get("id")))
        self._audit(execution_id=execution_id, operation="confirm_convert_dynamic_to_fixed", status="ok",
                    account=verified, before=full, after={"ip_addr": plan.get("ip_address"), "ip_type": target_type},
                    ikuai_result={"edit": edited, "readback": verified, "pool": allocated})
        return {"status": "ok", "operation": "confirm_convert_dynamic_to_fixed", "execution_id": execution_id,
                "username": plan.get("username"), "name": plan.get("name"), "ip_address": plan.get("ip_address"),
                "verification": {"username": verified.get("username"), "name": verified.get("name"),
                                 "ip_addr": verified.get("ip_addr"), "ip_type": target_type},
                "pool": {"status": allocated.get("status"), "ip_address": allocated.get("ip_address")}}

    async def list_expiring_accounts(
        self, within_days: int = 7, *, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        if within_days < 0:
            raise ValueError("within_days 不能为负数")
        page = await self._account_page(limit=limit, offset=offset)
        if page.get("status") != "ok":
            return page
        return redact_sensitive(
            {
                "status": "ok",
                "operation": "list_expiring_accounts",
                "within_days": within_days,
                "accounts": filter_expiring_accounts(
                    page["accounts"], within_days=within_days
                ),
                "page_total": page.get("total"),
                "offset": offset,
                "limit": limit,
            }
        )

    async def list_online_users(
        self, *, limit: int | None = None, offset: int = 0
    ) -> dict[str, Any]:
        limit, offset = self._page_args(limit, offset)
        result = await self.client.call_read("list_online_users", limit=limit, offset=offset)
        if result.get("status") in {
            "interface_action_pending",
            "ikuai_error",
            "transport_error",
            "invalid_response",
            "authentication_error",
        }:
            return redact_sensitive(result)
        data = result.get("Data")
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            return {
                "status": "invalid_response",
                "message": "iKuai 在线用户响应缺少 Data.data",
                "operation": "list_online_users",
            }
        return redact_sensitive(
            {
                "status": "ok",
                "operation": "list_online_users",
                "total": data.get("total", len(data["data"])),
                "users": data["data"],
            }
        )

    async def list_packages(self) -> dict[str, Any]:
        result = await self.client.call_read("list_packages")
        if result.get("status") in {
            "interface_action_pending",
            "ikuai_error",
            "transport_error",
            "invalid_response",
            "authentication_error",
        }:
            return redact_sensitive(result)
        data = result.get("Data")
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            return {
                "status": "invalid_response",
                "message": "iKuai 套餐响应缺少 Data.data",
                "operation": "list_packages",
            }
        for package in data["data"]:
            if isinstance(package, dict):
                self.store.record_package(package)
        return redact_sensitive(
            {"status": "ok", "operation": "list_packages", "packages": data["data"]}
        )

    async def list_ip_pool(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "addresses": [
                {
                    "ip_address": row["ip_address"],
                    "status": row["status"],
                    "occupied": row["status"] in {"reserved", "allocated"},
                    "username": row.get("username"),
                    "reservation_id": row.get("reservation_id"),
                }
                for row in self.store.list_ip_pool()
            ],
            "note": "SQLite ????????????? CSV",
        }



def parse_expiry(value: Any) -> datetime | None:
    """Parse the date forms seen in account records; zero means no expiry."""
    if value is None or value == 0 or value == "0":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        # iKuai timestamps are commonly seconds; accept milliseconds too.
        timestamp = float(value)
        if timestamp > 10_000_000_000:
            timestamp /= 1000
        try:
            parsed = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def filter_expiring_accounts(
    accounts: list[dict[str, Any]], *, within_days: int = 7, now: datetime | None = None
) -> list[dict[str, Any]]:
    """Keep accounts expiring from now through within_days; ignore zero/unparseable dates."""
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    cutoff = current + timedelta(days=within_days)
    filtered = []
    for account in accounts:
        expiry = None
        for field in ("expires", "expires_at", "expire_time"):
            if field in account:
                expiry = parse_expiry(account[field])
                break
        if expiry and current <= expiry <= cutoff:
            filtered.append(redact_sensitive(account))
    return filtered


__all__ = ["ReadOnlyTools", "filter_expiring_accounts", "parse_expiry"]
