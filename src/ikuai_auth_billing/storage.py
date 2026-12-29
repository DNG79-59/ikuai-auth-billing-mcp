"""SQLite persistence for safe operational state and fixed IP allocation."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, Mapping

from .ip_pool import generate_ip_pool


SENSITIVE_PARTS = ("passwd", "password", "token", "cookie", "authorization")


def _safe_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): "[REDACTED]" if any(part in str(key).lower() for part in SENSITIVE_PARTS)
            else _safe_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_safe_value(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _json(value: Any) -> str:
    return json.dumps(_safe_value(value), ensure_ascii=False, sort_keys=True, default=str)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SQLiteStore:
    """SQLite models and transactions used by MCP write workflows."""

    def __init__(self, path: str | Path | None = None, *, pool_start: str = "192.168.220.2", pool_end: str = "192.168.220.62"):
        self.path = str(path or ":memory:")
        if self.path != ":memory:":
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._initialize(pool_start, pool_end)

    def _initialize(self, pool_start: str, pool_end: str) -> None:
        with self._lock:
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS persons (
                    person_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    phone TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(name, phone)
                );
                CREATE TABLE IF NOT EXISTS accounts (
                    account_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    person_id INTEGER,
                    name TEXT,
                    ip_address TEXT,
                    ip_mode TEXT,
                    status TEXT,
                    expires_at TEXT,
                    package_id TEXT,
                    package_name TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(person_id) REFERENCES persons(person_id)
                );
                CREATE TABLE IF NOT EXISTS ip_pool (
                    ip_address TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK(status IN ('available','reserved','allocated','released','disabled')),
                    account_id TEXT,
                    username TEXT,
                    reservation_id TEXT,
                    reserved_at TEXT,
                    allocated_at TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS packages (
                    package_id TEXT PRIMARY KEY,
                    name TEXT,
                    fee REAL,
                    cycle_days INTEGER,
                    raw_summary TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS billing_records (
                    billing_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    execution_id TEXT NOT NULL,
                    account_id TEXT,
                    username TEXT,
                    package_id TEXT,
                    package_name TEXT,
                    amount REAL,
                    cycle_days INTEGER,
                    billing_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    summary TEXT
                );
                CREATE TABLE IF NOT EXISTS operation_logs (
                    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    execution_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    source TEXT,
                    account_id TEXT,
                    username TEXT,
                    person_name TEXT,
                    before_summary TEXT,
                    after_summary TEXT,
                    ikuai_result TEXT,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_operation_logs_execution ON operation_logs(execution_id);
                CREATE INDEX IF NOT EXISTS idx_billing_records_username ON billing_records(username);
                """
            )
            for entry in generate_ip_pool(pool_start, pool_end):
                self._connection.execute(
                    "INSERT OR IGNORE INTO ip_pool(ip_address,status,updated_at) VALUES(?,?,?)",
                    (entry.ip_address, "available", _now()),
                )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def reserve_ip(self, *, reservation_id: str, username: str | None = None, ip_address: str | None = None) -> dict[str, Any]:
        """Reserve an explicit IP or the first available address atomically."""
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                if ip_address is None:
                    row = self._connection.execute(
                        "SELECT * FROM ip_pool WHERE status='available' ORDER BY CAST(substr(ip_address, 13) AS INTEGER)"
                    ).fetchone()
                else:
                    row = self._connection.execute("SELECT * FROM ip_pool WHERE ip_address=?", (ip_address,)).fetchone()
                if row is None:
                    self._connection.execute("ROLLBACK")
                    return {"status": "validation_error", "message": "IP 不在地址池内"}
                if row["status"] != "available":
                    self._connection.execute("ROLLBACK")
                    return {"status": "conflict", "message": "IP 已被占用或保留", "ip_address": row["ip_address"], "ip_status": row["status"]}
                now = _now()
                self._connection.execute(
                    "UPDATE ip_pool SET status='reserved', username=?, reservation_id=?, reserved_at=?, updated_at=? WHERE ip_address=? AND status='available'",
                    (username, username and reservation_id or reservation_id, now, now, row["ip_address"]),
                )
                self._connection.execute("COMMIT")
                return {"status": "reserved", "ip_address": row["ip_address"], "reservation_id": reservation_id}
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

    def ip_state(self, ip_address: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute("SELECT * FROM ip_pool WHERE ip_address=?", (ip_address,)).fetchone()
            return dict(row) if row else None

    def list_ip_pool(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM ip_pool ORDER BY CAST(substr(ip_address, 13) AS INTEGER)"
            ).fetchall()
            return [dict(row) for row in rows]

    def finalize_ip(self, *, reservation_id: str, username: str, account_id: str | None = None, status: str = "allocated") -> dict[str, Any]:
        with self._lock:
            now = _now()
            row = self._connection.execute("SELECT * FROM ip_pool WHERE reservation_id=?", (reservation_id,)).fetchone()
            if row is None:
                return {"status": "conflict", "message": "IP 预留不存在"}
            if row["status"] not in {"reserved", "allocated"}:
                return {"status": "conflict", "message": "IP 状态不允许完成分配"}
            self._connection.execute(
                "UPDATE ip_pool SET status=?, username=?, account_id=?, allocated_at=?, updated_at=? WHERE reservation_id=?",
                (status, username, account_id, now, now, reservation_id),
            )
            return {"status": status, "ip_address": row["ip_address"], "reservation_id": reservation_id}

    def release_ip(self, *, reservation_id: str) -> dict[str, Any]:
        """Release a reservation only before an uncertain remote write."""
        with self._lock:
            row = self._connection.execute("SELECT * FROM ip_pool WHERE reservation_id=?", (reservation_id,)).fetchone()
            if row is None:
                return {"status": "not_found"}
            if row["status"] != "reserved":
                return {"status": "conflict", "ip_address": row["ip_address"], "ip_status": row["status"]}
            self._connection.execute(
                "UPDATE ip_pool SET status='available',username=NULL,account_id=NULL,reservation_id=NULL,reserved_at=NULL,updated_at=? WHERE reservation_id=?",
                (_now(), reservation_id),
            )
            return {"status": "released", "ip_address": row["ip_address"], "reservation_id": reservation_id}

    def record_account(self, account: Mapping[str, Any]) -> None:
        username = str(account.get("username", "")).strip()
        if not username:
            return
        account_id = str(account.get("id") or username)
        now = _now()
        with self._lock:
            person_id = None
            person_name = account.get("name")
            if person_name:
                self._connection.execute(
                    "INSERT OR IGNORE INTO persons(name,phone,created_at,updated_at) VALUES(?,?,?,?)",
                    (person_name, account.get("phone"), now, now),
                )
                person = self._connection.execute(
                    "SELECT person_id FROM persons WHERE name=? AND (phone=? OR (phone IS NULL AND ? IS NULL))",
                    (person_name, account.get("phone"), account.get("phone")),
                ).fetchone()
                person_id = person["person_id"] if person else None
            existing = self._connection.execute(
                "SELECT account_id FROM accounts WHERE username=?", (username,)
            ).fetchone()
            if existing is not None:
                account_id = str(existing["account_id"])
            self._connection.execute(
                """INSERT INTO accounts(account_id,username,person_id,name,ip_address,ip_mode,status,expires_at,package_id,package_name,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(account_id) DO UPDATE SET username=excluded.username,person_id=excluded.person_id,name=excluded.name,ip_address=excluded.ip_address,
                   ip_mode=excluded.ip_mode,status=excluded.status,expires_at=excluded.expires_at,package_id=excluded.package_id,
                   package_name=excluded.package_name,updated_at=excluded.updated_at""",
                (account_id, username, person_id, account.get("name"), account.get("ip_addr"), account.get("ip_mode"),
                 account.get("status", account.get("enabled")), str(account.get("expires_at") or account.get("expires") or "") or None,
                 str(account.get("package_id")) if account.get("package_id") is not None else None,
                 account.get("package") or account.get("packname"), now, now),
            )

    def record_package(self, package: Mapping[str, Any]) -> None:
        package_id = package.get("id", package.get("package_id", package.get("value")))
        name = package.get("name", package.get("packname"))
        if package_id is None:
            package_id = name or _json(package)
        with self._lock:
            self._connection.execute(
                "INSERT INTO packages(package_id,name,fee,cycle_days,raw_summary,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(package_id) DO UPDATE SET name=excluded.name,fee=excluded.fee,cycle_days=excluded.cycle_days,raw_summary=excluded.raw_summary,updated_at=excluded.updated_at",
                (str(package_id), name, package.get("fee", package.get("feemoney")),
                 package.get("cycle_days", package.get("days")), _json(package), _now()),
            )

    def record_billing(self, *, execution_id: str, username: str | None, account_id: str | None, package_id: Any,
                       package_name: Any, amount: Any, cycle_days: int | None, billing_type: str,
                       status: str, summary: Any = None) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO billing_records(execution_id,account_id,username,package_id,package_name,amount,cycle_days,billing_type,status,created_at,summary) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (execution_id, account_id, username, str(package_id) if package_id is not None else None,
                 package_name, amount if isinstance(amount, (int, float)) else None, cycle_days, billing_type,
                 status, _now(), _json(summary or {})),
            )

    def record_operation(self, *, execution_id: str, operation: str, status: str, source: str = "mcp",
                         account_id: str | None = None, username: str | None = None, person_name: str | None = None,
                         before: Any = None, after: Any = None, ikuai_result: Any = None) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO operation_logs(execution_id,operation,source,account_id,username,person_name,before_summary,after_summary,ikuai_result,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (execution_id, operation, source, account_id, username, person_name, _json(before or {}),
                 _json(after or {}), _json(ikuai_result or {}), status, _now()),
            )

    def count(self, table: str) -> int:
        if table not in {"persons", "accounts", "ip_pool", "packages", "billing_records", "operation_logs"}:
            raise ValueError("unknown table")
        with self._lock:
            return int(self._connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


__all__ = ["SQLiteStore"]
