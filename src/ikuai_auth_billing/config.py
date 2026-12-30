"""Environment-only configuration for the read-only MCP."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv


DEFAULT_BASE_URL = "https://192.168.216.1"


class ConfigurationError(RuntimeError):
    """Raised when required runtime configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    base_url: str
    username: str | None
    password: str | None
    allowed_hosts: tuple[str, ...] = ()
    ip_pool_start: str = "192.168.220.2"
    ip_pool_end: str = "192.168.220.62"
    timeout_seconds: float = 10.0
    database_path: str | None = None
    write_username_prefix: str | None = "mcp-test-20261229-"
    allow_production_writes: bool = False
    fixed_ip_type: str | int | None = None
    verify_tls: bool = True

    def __post_init__(self) -> None:
        _validate_base_url(self.base_url, self.allowed_hosts)
        if self.ip_pool_start != "192.168.220.2" or self.ip_pool_end != "192.168.220.62":
            raise ConfigurationError("固定 IP 地址池必须是 192.168.220.2-192.168.220.62")

    @property
    def credentials_configured(self) -> bool:
        return bool(self.username and self.password)


def _parse_allowed_hosts(value: str | None) -> tuple[str, ...]:
    """Parse the optional comma-separated host allowlist."""
    if value is None or not value.strip():
        return ()
    hosts = tuple(item.strip().casefold() for item in value.split(","))
    if any(not host for host in hosts):
        raise ConfigurationError("IKUAI_ALLOWED_HOSTS 必须是逗号分隔的非空主机名/IP 列表")
    return hosts


def _validate_base_url(base_url: str, allowed_hosts: tuple[str, ...] = ()) -> None:
    """Validate an iKuai base URL before it can be used by httpx."""
    try:
        parsed_url = urlparse(base_url)
        # Force validation of malformed ports such as ``:not-a-port``.
        parsed_url.port
    except ValueError:
        raise ConfigurationError(
            "IKUAI_BASE_URL 必须是有效的 HTTPS 地址，并包含 hostname/IP"
        ) from None
    hostname = parsed_url.hostname
    if (
        parsed_url.scheme.casefold() != "https"
        or not hostname
        or parsed_url.path not in {"", "/"}
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ConfigurationError(
            "IKUAI_BASE_URL 必须是 HTTPS 地址，包含 hostname/IP，且不能带路径、query 或 fragment"
        )
    if allowed_hosts and hostname.casefold() not in {
        host.casefold() for host in allowed_hosts
    }:
        raise ConfigurationError("IKUAI_BASE_URL 的 hostname 不在 IKUAI_ALLOWED_HOSTS 白名单内")


def _parse_strict_bool(name: str, value: str | None, *, default: bool = False) -> bool:
    """Parse a boolean environment variable without accepting ambiguous values."""
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ConfigurationError(f"{name} 必须严格配置为 true 或 false")


def load_settings(*, require_credentials: bool = False) -> Settings:
    """Load settings only from environment; never reads credential files."""
    load_dotenv(override=False)
    base_url = os.getenv("IKUAI_BASE_URL", DEFAULT_BASE_URL).strip()
    username = os.getenv("IKUAI_USERNAME")
    password = os.getenv("IKUAI_PASSWORD")
    allowed_hosts = _parse_allowed_hosts(os.getenv("IKUAI_ALLOWED_HOSTS"))
    _validate_base_url(base_url, allowed_hosts)
    settings = Settings(
        # Keep the historical canonical form for the root path while rejecting
        # any other path before normalization.
        base_url=base_url.rstrip("/"),
        username=username,
        password=password,
        allowed_hosts=allowed_hosts,
        ip_pool_start="192.168.220.2",
        ip_pool_end="192.168.220.62",
        database_path=os.getenv("IKUAI_DATABASE_PATH") or "ikuai_auth_billing.sqlite3",
        write_username_prefix=(
            os.getenv("IKUAI_WRITE_USERNAME_PREFIX")
            if os.getenv("IKUAI_WRITE_USERNAME_PREFIX") is not None
            else "mcp-test-20261229-"
        ),
        allow_production_writes=_parse_strict_bool(
            "IKUAI_ALLOW_PRODUCTION_WRITES", os.getenv("IKUAI_ALLOW_PRODUCTION_WRITES")
        ),
        fixed_ip_type=os.getenv("IKUAI_FIXED_IP_TYPE") or None,
        verify_tls=os.getenv("IKUAI_TLS_VERIFY", "true").strip().lower() not in {"0", "false", "no"},
    )
    if require_credentials and not settings.credentials_configured:
        raise ConfigurationError("未配置 iKuai 凭据；请设置 IKUAI_USERNAME 和 IKUAI_PASSWORD")
    return settings


__all__ = ["DEFAULT_BASE_URL", "ConfigurationError", "Settings", "load_settings"]
