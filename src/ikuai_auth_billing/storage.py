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

# Inventory persistence intentionally uses explicit allowlists.  The iKuai
# account object contains fields that must never reach SQLite, even when a
# caller supplies a mock response containing those fields.
_ACCOUNT_STORAGE_FIELDS = frozenset({
    "id", "username", "name", "phone", "ip_addr", "ip_type", "ip_mode",
    "enabled", "status", "expires", "expires_at", "expire_time",
    "package", "package_id", "package_name", "packname", "packages",
    "feemoney", "fee", "cycle_days", "days",
})
_PACKAGE_STORAGE_FIELDS = frozenset({
    "id", "package_id", "value", "name", "packname", "package_name",
    "fee", "feemoney", "cycle_days", "days",
})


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


def _safe_account(account: Mapping[str, Any]) -> dict[str, Any]:
    return {key: account[key] for key in _ACCOUNT_STORAGE_FIELDS if key in account}


def _safe_package(package: Mapping[str, Any]) -> dict[str, Any]:
    return {key: package[key] for key in _PACKAGE_STORAGE_FIELDS if key in package}


def _package_id(package: Mapping[str, Any]) -> str:
    value = package.get("id", package.get("package_id", package.get("value")))
    if value is None or str(value).strip() in {"", "0"}:
        value = package.get("name", package.get("packname", package.get("package_name")))
    if value is None or not str(value).strip():
        value = "unnamed-" + _json(_safe_package(package))
    return str(value)


def _account_package_id(account: Mapping[str, Any]) -> str | None:
    value = account.get("package_id", account.get("packages"))
    if value is None or str(value).strip() in {"", "0"}:
        return None
    return str(value)


def _account_ip_mode(account: Mapping[str, Any]) -> str | None:
    value = account.get("ip_mode")
    if value is not None and str(value).strip():
        return str(value)
    ip_type = account.get("ip_type")
    if str(ip_type).strip() == "1":
        return "dynamic"
    if str(ip_type).strip() == "0":
        return "fixed"
    ip = str(account.get("ip_addr") or "").strip()
    if not ip:
        return "dynamic"
    if "vpn" in ip.casefold() and ("dynamic" in ip.casefold() or "动态" in ip):
        return "vpn_dynamic_group"
    return None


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
        account = _safe_account(account)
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
                (account_id, username, person_id, account.get("name"), account.get("ip_addr"), _account_ip_mode(account),
                 account.get("status", account.get("enabled")), str(account.get("expires_at") or account.get("expires") or "") or None,
                 _account_package_id(account),
                 account.get("package_name") or account.get("package") or account.get("packname"), now, now),
            )

    def record_package(self, package: Mapping[str, Any]) -> None:
        package = _safe_package(package)
        package_id = _package_id(package)
        name = package.get("name", package.get("packname", package.get("package_name")))
        with self._lock:
            self._connection.execute(
                "INSERT INTO packages(package_id,name,fee,cycle_days,raw_summary,updated_at) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(package_id) DO UPDATE SET name=excluded.name,fee=excluded.fee,cycle_days=excluded.cycle_days,raw_summary=excluded.raw_summary,updated_at=excluded.updated_at",
                (package_id, name, package.get("fee", package.get("feemoney")),
                 package.get("cycle_days", package.get("days")), _json(package), _now()),
            )

    def sync_inventory(
        self, *, accounts: list[Mapping[str, Any]], packages: list[Mapping[str, Any]],
        pool_addresses: list[str],
    ) -> dict[str, Any]:
        """Atomically replace the safe inventory projection.

        The transaction is deliberately local.  This method never talks to
        iKuai and never receives a password or session credential.
        """
        now = _now()
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                for account_value in accounts:
                    account = _safe_account(account_value)
                    username = str(account.get("username", "")).strip()
                    if not username:
                        raise ValueError("inventory account is missing username")
                    account_id = str(account.get("id") or username)
                    person_id = None
                    person_name = account.get("name")
                    phone = account.get("phone")
                    if person_name:
                        self._connection.execute(
                            "INSERT OR IGNORE INTO persons(name,phone,created_at,updated_at) VALUES(?,?,?,?)",
                            (person_name, phone, now, now),
                        )
                        person = self._connection.execute(
                            "SELECT person_id FROM persons WHERE name=? AND (phone=? OR (phone IS NULL AND ? IS NULL))",
                            (person_name, phone, phone),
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
                        (
                            account_id, username, person_id, account.get("name"),
                            account.get("ip_addr"), _account_ip_mode(account),
                            account.get("status", account.get("enabled")),
                            str(account.get("expires_at") or account.get("expires") or account.get("expire_time") or "") or None,
                            _account_package_id(account),
                            account.get("package_name") or account.get("package") or account.get("packname"),
                            now, now,
                        ),
                    )

                for package_value in packages:
                    package = _safe_package(package_value)
                    package_id = _package_id(package)
                    name = package.get("name", package.get("packname", package.get("package_name")))
                    self._connection.execute(
                        "INSERT INTO packages(package_id,name,fee,cycle_days,raw_summary,updated_at) VALUES(?,?,?,?,?,?) "
                        "ON CONFLICT(package_id) DO UPDATE SET name=excluded.name,fee=excluded.fee,cycle_days=excluded.cycle_days,raw_summary=excluded.raw_summary,updated_at=excluded.updated_at",
                        (
                            package_id, name, package.get("fee", package.get("feemoney")),
                            package.get("cycle_days", package.get("days")), _json(package), now,
                        ),
                    )

                # Only actual IP literals participate in pool reconciliation.
                # Values such as “vpn动态组” are reported by the caller and do
                # not get mistaken for a pool address.
                import ipaddress
                assignments: dict[str, list[tuple[str, str]]] = {}
                current_ips: dict[str, str] = {}
                for account_value in accounts:
                    account = _safe_account(account_value)
                    username = str(account.get("username") or "")
                    raw_ip = str(account.get("ip_addr") or "").strip()
                    if username:
                        current_ips[username] = raw_ip
                    try:
                        ip = str(ipaddress.ip_address(raw_ip))
                    except ValueError:
                        continue
                    if ip in pool_addresses:
                        assignments.setdefault(ip, []).append(
                            (str(account.get("username") or ""), str(account.get("id") or account.get("username") or ""))
                        )

                for ip_address in pool_addresses:
                    row = self._connection.execute(
                        "SELECT * FROM ip_pool WHERE ip_address=?", (ip_address,)
                    ).fetchone()
                    if row is None:
                        self._connection.execute(
                            "INSERT INTO ip_pool(ip_address,status,updated_at) VALUES(?,?,?)",
                            (ip_address, "available", now),
                        )
                        row = self._connection.execute(
                            "SELECT * FROM ip_pool WHERE ip_address=?", (ip_address,)
                        ).fetchone()
                    owners = assignments.get(ip_address, [])
                    if owners:
                        owner_username, owner_id = owners[0]
                        # On a duplicate, keep the existing owner when it is
                        # one of the current records.  This avoids silently
                        # transferring a conflicted address.
                        if len(owners) > 1 and row["username"] in {item[0] for item in owners}:
                            owner_username = row["username"]
                            owner_id = next(item[1] for item in owners if item[0] == owner_username)
                        self._connection.execute(
                            "UPDATE ip_pool SET status='allocated',account_id=?,username=?,reservation_id=NULL,reserved_at=NULL,allocated_at=COALESCE(allocated_at,?),updated_at=? WHERE ip_address=?",
                            (owner_id or None, owner_username or None, now, now, ip_address),
                        )
                        continue

                    # A stale normal allocation is released when its recorded
                    # owner no longer has that IP.  Reservations and disabled
                    # rows are left alone; conflict and out-of-pool values are
                    # never released because they do not enter this branch.
                    should_release = row["status"] == "allocated"
                    owner_username = str(row["username"] or "")
                    if should_release and owner_username in current_ips:
                        # An account that moved to an out-of-pool literal or a
                        # VPN dynamic group needs human review.  Preserve the
                        # old pool row until that anomaly is resolved.
                        current_ip = current_ips[owner_username]
                        try:
                            current_ip_is_pool = str(ipaddress.ip_address(current_ip)) in pool_addresses
                        except ValueError:
                            current_ip_is_pool = False
                        if not current_ip_is_pool:
                            should_release = False
                    if should_release:
                        self._connection.execute(
                            "UPDATE ip_pool SET status='available',account_id=NULL,username=NULL,reservation_id=NULL,reserved_at=NULL,allocated_at=NULL,updated_at=? WHERE ip_address=?",
                            (now, ip_address),
                        )

                self._connection.execute("COMMIT")
                pool_rows = self._connection.execute(
                    "SELECT status, COUNT(*) AS count FROM ip_pool WHERE ip_address IN ({}) GROUP BY status".format(",".join("?" for _ in pool_addresses)),
                    tuple(pool_addresses),
                ).fetchall() if pool_addresses else []
                counts = {str(row["status"]): int(row["count"]) for row in pool_rows}
                persons = int(self._connection.execute("SELECT COUNT(*) FROM persons").fetchone()[0])
                return {"accounts": len(accounts), "packages": len(packages), "persons": persons,
                        "allocated": counts.get("allocated", 0), "available": counts.get("available", 0)}
            except Exception:
                self._connection.execute("ROLLBACK")
                raise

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
