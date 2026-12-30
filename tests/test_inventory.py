import json
import sqlite3

import httpx
import pytest

from ikuai_auth_billing.ikuai_client import IKuaiClient
from ikuai_auth_billing.storage import SQLiteStore
from ikuai_auth_billing.tools_readonly import ReadOnlyTools
from mock_transport import authenticated_transport


BASE_URL = "https://192.0.2.1"
SECRET = "inventory-password-must-not-be-stored"


def make_settings():
    from ikuai_auth_billing.config import Settings

    return Settings(
        base_url=BASE_URL,
        username="operator",
        password="operator-secret",
        allow_production_writes=False,
        write_username_prefix="mcp-test-20261229-",
    )


def page_rows(rows, offset, size=100):
    return rows[offset:offset + size]


def inventory_handler(accounts, packages, seen):
    async def handler(request):
        payload = json.loads(request.content)
        seen.append(payload)
        assert payload["action"] == "show"
        assert payload["func_name"] in {"pppuser", "ppp_package"}
        param = payload["param"]
        if payload["func_name"] == "pppuser":
            offset, size = map(int, param["limit"].split(","))
            rows = page_rows(accounts, offset, size)
            return httpx.Response(200, json={
                "Result": 30000,
                "Data": {"total": len(accounts), "data": rows},
            })
        offset, size = map(int, param["limit"].split(","))
        rows = page_rows(packages, offset, size)
        return httpx.Response(200, json={
            "Result": 30000,
            "Data": {"total": len(packages), "data": rows},
        })

    return handler


def make_tools(tmp_path, handler):
    settings = make_settings()
    store = SQLiteStore(tmp_path / "inventory.sqlite3")
    client = IKuaiClient(settings, transport=authenticated_transport(handler))
    return ReadOnlyTools(settings, client, store), store


@pytest.mark.asyncio
async def test_sync_inventory_paginates_accounts_and_packages_and_filters_secrets(tmp_path):
    accounts = [
        {
            "id": i, "username": f"user-{i}", "name": f"Person {i}",
            "phone": f"1380000{i:04d}", "ip_addr": f"192.168.220.{(i % 61) + 2}",
            "enabled": "yes", "packages": 7, "passwd": SECRET,
            "token": "token-must-not-be-stored", "cookie": "cookie-must-not-be-stored",
        }
        for i in range(101)
    ]
    packages = [{"id": i, "name": f"Package {i}", "fee": i, "days": 30,
                 "password": SECRET} for i in range(101)]
    seen = []
    tools, store = make_tools(tmp_path, inventory_handler(accounts, packages, seen))
    try:
        result = await tools.sync_inventory()
    finally:
        await tools.close()

    assert result["status"] == "ok"
    assert result["accounts"] == 101
    assert result["packages"] == 101
    assert [call["func_name"] for call in seen] == [
        "pppuser", "pppuser", "ppp_package", "ppp_package",
    ]
    assert [call["param"]["limit"] for call in seen] == [
        "0,100", "100,100", "0,100", "100,100",
    ]
    assert store.count("accounts") == 101
    assert store.count("packages") == 101
    with open(tmp_path / "inventory.sqlite3", "rb") as database_file:
        database_bytes = database_file.read()
    assert SECRET.encode() not in database_bytes
    assert b"token-must-not-be-stored" not in database_bytes
    assert b"cookie-must-not-be-stored" not in database_bytes


@pytest.mark.asyncio
async def test_sync_is_idempotent_and_updates_changed_ip(tmp_path):
    state = {
        "accounts": [{"id": 1, "username": "zhanyf", "name": "Zhanyf",
                      "phone": "13800000000", "ip_addr": "192.168.220.2", "enabled": "yes"}],
        "packages": [{"id": 1, "name": "basic", "days": 30}],
    }
    seen = []
    tools, store = make_tools(tmp_path, inventory_handler(state["accounts"], state["packages"], seen))
    try:
        first = await tools.sync_inventory()
        first_counts = (store.count("persons"), store.count("accounts"), store.count("packages"))
        state["accounts"][0]["ip_addr"] = "192.168.220.3"
        second = await tools.sync_inventory()
        old_ip = store.ip_state("192.168.220.2")
        new_ip = store.ip_state("192.168.220.3")
        row = store._connection.execute(
            "SELECT ip_address FROM accounts WHERE username=?", ("zhanyf",)
        ).fetchone()
    finally:
        await tools.close()

    assert first["status"] == second["status"] == "ok"
    assert first_counts == (1, 1, 1)
    assert store.count("persons") == 1
    assert store.count("accounts") == 1
    assert store.count("packages") == 1
    assert old_ip["status"] == "available"
    assert new_ip["status"] == "allocated"
    assert new_ip["username"] == "zhanyf"
    assert row["ip_address"] == "192.168.220.3"


@pytest.mark.asyncio
async def test_report_ip_conflicts_groups_duplicate_out_of_pool_and_vpn_with_state(tmp_path):
    accounts = [
        {"id": 1, "username": "active-dup", "name": "Active", "ip_addr": "192.168.220.10", "enabled": "yes"},
        {"id": 2, "username": "disabled-dup", "name": "Disabled", "ip_addr": "192.168.220.10", "enabled": "no"},
        {"id": 3, "username": "active-out", "name": "Out", "ip_addr": "10.0.0.8", "status": "up"},
        {"id": 4, "username": "disabled-out", "name": "Out Disabled", "ip_addr": "10.0.0.8", "status": "disabled"},
        {"id": 5, "username": "vpn-user", "name": "VPN", "ip_addr": "vpn动态组", "enabled": "yes"},
    ]
    seen = []
    tools, store = make_tools(tmp_path, inventory_handler(accounts, [], seen))
    try:
        result = await tools.report_ip_conflicts()
    finally:
        await tools.close()

    assert result["status"] == "ok"
    conflicts = result["conflicts"]
    assert conflicts["duplicate_ips"][0]["ip_address"] == "192.168.220.10"
    duplicate_users = conflicts["duplicate_ips"][0]["accounts"]
    assert {row["state"] for row in duplicate_users} == {"enabled", "disabled"}
    assert conflicts["duplicate_ips"][0]["enabled_accounts"] == 1
    assert conflicts["duplicate_ips"][0]["disabled_accounts"] == 1
    assert conflicts["out_of_pool_ips"][0]["ip_address"] == "10.0.0.8"
    assert conflicts["out_of_pool_ips"][0]["disabled_accounts"] == 1
    assert conflicts["vpn_dynamic_groups"][0]["field"] == "ip_addr"
    assert conflicts["vpn_dynamic_groups"][0]["state"] == "enabled"
    assert store.count("accounts") == 0
    assert all(call["action"] == "show" for call in seen)


@pytest.mark.asyncio
async def test_sync_failure_rolls_back_partial_local_changes(tmp_path):
    accounts = [
        {"id": 1, "username": "valid", "name": "Valid", "ip_addr": "192.168.220.2"},
        {"id": 2, "name": "Missing username", "ip_addr": "192.168.220.3"},
    ]
    packages = [{"id": 1, "name": "basic", "days": 30}]
    seen = []
    tools, store = make_tools(tmp_path, inventory_handler(accounts, packages, seen))
    try:
        result = await tools.sync_inventory()
        counts = {
            table: store.count(table)
            for table in ("persons", "accounts", "packages")
        }
    finally:
        await tools.close()

    assert result["status"] == "failed"
    assert result["reason"] == "local_transaction_failed"
    assert counts == {"persons": 0, "accounts": 0, "packages": 0}
    assert all(call["action"] == "show" for call in seen)


@pytest.mark.asyncio
async def test_sync_keeps_pool_allocation_for_owner_with_out_of_pool_ip(tmp_path):
    accounts = [{
        "id": 9, "username": "moved-out", "name": "Moved", "ip_addr": "10.0.0.8",
        "enabled": "yes",
    }]
    seen = []
    tools, store = make_tools(tmp_path, inventory_handler(accounts, [], seen))
    reservation = store.reserve_ip(
        reservation_id="legacy-reservation", username="moved-out", ip_address="192.168.220.10"
    )
    assert reservation["status"] == "reserved"
    assert store.finalize_ip(
        reservation_id="legacy-reservation", username="moved-out", account_id="9"
    )["status"] == "allocated"
    try:
        result = await tools.sync_inventory()
        row = store.ip_state("192.168.220.10")
    finally:
        await tools.close()

    assert result["status"] == "ok"
    assert row["status"] == "allocated"
    assert row["username"] == "moved-out"
