"""Environment-only configuration for the read-only MCP."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv


class ConfigurationError(RuntimeError):
    """Raised when required runtime configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    base_url: str
    username: str | None
    password: str | None
    ip_pool_start: str = "192.168.220.2"
    ip_pool_end: str = "192.168.220.62"
    timeout_seconds: float = 10.0
    database_path: str | None = None
    write_username_prefix: str | None = "mcp-test-20261229-"
    allow_production_writes: bool = False
    fixed_ip_type: str | int | None = None
    verify_tls: bool = True

    def __post_init__(self) -> None:
        if self.ip_pool_start != "192.168.220.2" or self.ip_pool_end != "192.168.220.62":
            raise ConfigurationError("固定 IP 地址池必须是 192.168.220.2-192.168.220.62")

    @property
    def credentials_configured(self) -> bool:
        return bool(self.username and self.password)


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
    base_url = os.getenv("IKUAI_BASE_URL", "").strip().rstrip("/")
    username = os.getenv("IKUAI_USERNAME")
    password = os.getenv("IKUAI_PASSWORD")
    parsed_url = urlparse(base_url)
    # The production appliance is fixed by the deployment requirement.  Do
    # not silently accept any other target or an insecure URL.
    if (
        parsed_url.scheme != "https"
        or parsed_url.hostname != "192.168.216.1"
        or parsed_url.path not in {"", "/"}
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ConfigurationError(
            "IKUAI_BASE_URL 必须配置为 https://192.168.216.1"
        )
    settings = Settings(
        base_url=base_url,
        username=username,
        password=password,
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
