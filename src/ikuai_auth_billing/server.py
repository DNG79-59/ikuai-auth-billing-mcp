"""FastMCP entrypoint for the iKuai auth and billing MCP."""

from __future__ import annotations

import logging

from .config import ConfigurationError, load_settings
from .tools_readonly import ReadOnlyTools

logger = logging.getLogger(__name__)

try:
    from fastmcp import FastMCP
except ImportError:  # pragma: no cover - exercised only when dependencies are absent
    FastMCP = None  # type: ignore[assignment,misc]


def build_server():
    if FastMCP is None:
        raise RuntimeError("未安装 FastMCP，请先执行 pip install -r requirements.txt")
    settings = load_settings()
    tools = ReadOnlyTools(settings)
    mcp = FastMCP("ikuai-auth-billing")

    @mcp.tool()
    async def check_ikuai_health() -> dict:
        """使用固定 sysstat 只读动作检查 iKuai 健康摘要。"""
        return await tools.check_ikuai_health()

    @mcp.tool()
    async def get_account(
        username: str | None = None, name: str | None = None,
        limit: int | None = None, offset: int = 0
    ) -> dict:
        """按 username 或姓名跨全部账号分页精确查询；姓名多账号时返回 ambiguous。"""
        return await tools.get_account(username, name=name, limit=limit, offset=offset)

    @mcp.tool()
    async def list_accounts(limit: int | None = None, offset: int = 0) -> dict:
        """列出一页安全账号摘要并返回 iKuai total；只读。"""
        return await tools.list_accounts(limit=limit, offset=offset)

    @mcp.tool()
    async def get_account_by_name(name: str, limit: int | None = None, offset: int = 0) -> dict:
        """按姓名查询；同名账号返回 ambiguous，不擅自选择。"""
        return await tools.get_account_by_name(name, limit=limit, offset=offset)

    @mcp.tool()
    async def search_people(
        name: str, fuzzy: bool = True, limit: int | None = None, offset: int = 0
    ) -> dict:
        """跨全部账号分页按姓名本地精确/模糊搜索安全账号摘要，包含停用账号。"""
        return await tools.search_people(name, fuzzy=fuzzy, limit=limit, offset=offset)

    @mcp.tool()
    async def search_accounts(
        query: str = "", limit: int | None = None, offset: int = 0
    ) -> dict:
        """跨全部账号分页在 username/name/ip_addr/phone/comment 中本地搜索。"""
        return await tools.search_accounts(query, limit=limit, offset=offset)

    @mcp.tool()
    async def prepare_open_account(
        name: str, username: str, password: str | None = None,
        ip_mode: str = "dynamic", fixed_ip: str | None = None,
        package: str | None = None, package_id: str | int | None = None,
        remark: str | None = None,
    ) -> dict:
        """校验并生成开户安全预览；不回显密码且不执行写请求。"""
        return await tools.prepare_open_account(
            name, username, password, ip_mode, fixed_ip, package, package_id, remark
        )

    @mcp.tool()
    async def confirm_open_account(preview_id: str) -> dict:
        """执行开户；调用本工具即表示用户二次确认，密码不回显。"""
        return await tools.confirm_open_account(preview_id)

    @mcp.tool()
    async def prepare_disable_account(
        username: str | None = None, name: str | None = None
    ) -> dict:
        """按 username 或 name 生成停用预览；不执行写入。"""
        return await tools.prepare_disable_account(username=username, name=name)

    @mcp.tool()
    async def confirm_disable_account(preview_id: str) -> dict:
        """二次确认并停用账号；执行前复核 id、username、name。"""
        return await tools.confirm_disable_account(preview_id)

    @mcp.tool()
    async def prepare_renew_account(
        username: str | None = None, name: str | None = None, days: int = 30,
        renewal_rule: str = "from_expiry", package_id: str | int | None = None,
        package_name: str | None = None, amount: float | None = None,
    ) -> dict:
        """生成续费安全预览；未确认动作时 confirm 返回 pending。"""
        return await tools.prepare_renew_account(username=username, name=name, days=days,
            renewal_rule=renewal_rule, package_id=package_id, package_name=package_name, amount=amount)

    @mcp.tool()
    async def confirm_renew_account(preview_id: str) -> dict:
        """确认续费；接口动作未确认时不发送 HTTP。"""
        return await tools.confirm_renew_account(preview_id)

    @mcp.tool()
    async def prepare_change_password(
        username: str | None = None, new_password: str = "", name: str | None = None
    ) -> dict:
        """生成改密码安全预览；密码不回显、不落入预览状态。"""
        return await tools.prepare_change_password(username, new_password, name=name)

    @mcp.tool()
    async def confirm_change_password(preview_id: str) -> dict:
        """确认改密码；接口动作未确认时返回 pending，不发送 HTTP。"""
        return await tools.confirm_change_password(preview_id)

    @mcp.tool()
    async def prepare_allocate_fixed_ip(
        ip_address: str | None = None, username: str | None = None, name: str | None = None
    ) -> dict:
        """校验固定 IP 池并预览，不执行真实绑定。"""
        return await tools.prepare_allocate_fixed_ip(ip_address, username=username, name=name)

    @mcp.tool()
    async def confirm_allocate_fixed_ip(preview_id: str) -> dict:
        """确认固定 IP 预览；未确认 iKuai 绑定动作时返回 pending。"""
        return await tools.confirm_allocate_fixed_ip(preview_id)

    @mcp.tool()
    async def prepare_convert_dynamic_to_fixed(
        username: str | None = None, name: str | None = None
    ) -> dict:
        """核对动态账号并按顺序保留固定 IP，未发送 iKuai 写请求。"""
        return await tools.prepare_convert_dynamic_to_fixed(username=username, name=name)

    @mcp.tool()
    async def confirm_convert_dynamic_to_fixed(preview_id: str) -> dict:
        """确认动态转固定预览；未确认 iKuai 动作时返回 pending。"""
        return await tools.confirm_convert_dynamic_to_fixed(preview_id)

    @mcp.tool()
    async def list_expiring_accounts(
        within_days: int = 7, limit: int | None = None, offset: int = 0
    ) -> dict:
        """从账号列表本地筛选即将到期账号；默认分页最多 100 条。"""
        return await tools.list_expiring_accounts(within_days, limit=limit, offset=offset)

    @mcp.tool()
    async def list_online_users(limit: int | None = None, offset: int = 0) -> dict:
        """列出在线用户（只读，解析 Data.data/Data.total）。"""
        return await tools.list_online_users(limit=limit, offset=offset)

    @mcp.tool()
    async def list_packages() -> dict:
        """列出 iKuai 套餐（只读）。"""
        return await tools.list_packages()

    @mcp.tool()
    async def list_ip_pool() -> dict:
        """返回计算出的固定地址池；不读取历史 CSV。"""
        return await tools.list_ip_pool()

    @mcp.tool()
    async def sync_inventory() -> dict:
        """Read all account and package pages and persist only safe fields to SQLite."""
        return await tools.sync_inventory()

    @mcp.tool()
    async def report_ip_conflicts() -> dict:
        """Report duplicate, out of pool, and VPN dynamic group values."""
        return await tools.report_ip_conflicts()

    return mcp


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        build_server().run()
    except ConfigurationError as exc:
        raise SystemExit(f"配置错误：{exc}") from exc


if __name__ == "__main__":
    main()
