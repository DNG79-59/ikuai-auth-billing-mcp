"""Typed, secret-safe response models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$"


class SafeModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class AccountCreateRequest(BaseModel):
    """Validated input for a future account-create operation.

    This model deliberately represents a request only; it is never sent to
    iKuai until the write action and exact payload have been confirmed.
    """

    name: str
    username: str
    password: str | None = None
    ip_mode: Literal["dynamic", "fixed"] = "dynamic"
    fixed_ip: str | None = None
    package: str | None = None
    package_id: str | int | None = None
    remark: str | None = None

    @field_validator("name", "username", "package", "remark", mode="before")
    @classmethod
    def strip_text(cls, value: Any) -> Any:
        if value is None:
            return value
        if not isinstance(value, str):
            raise ValueError("文本字段必须是字符串")
        return value.strip()

    @field_validator("name")
    @classmethod
    def require_name(cls, value: str) -> str:
        if not value:
            raise ValueError("name 不能为空")
        return value

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        import re

        if not value or not re.fullmatch(USERNAME_PATTERN, value):
            raise ValueError("username 格式无效：仅允许字母、数字、_、-、.、@，长度 1-64")
        return value

    @field_validator("fixed_ip")
    @classmethod
    def validate_fixed_ip_syntax(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        import ipaddress

        candidate = value.strip()
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            raise ValueError("fixed_ip 不是合法 IP 地址") from None
        if parsed.version != 4:
            raise ValueError("fixed_ip 必须是 IPv4 地址")
        first = ipaddress.ip_address("192.168.220.2")
        last = ipaddress.ip_address("192.168.220.62")
        if not first <= parsed <= last:
            raise ValueError("fixed_ip 必须在 192.168.220.2~192.168.220.62 范围内")
        return str(parsed)

    @model_validator(mode="after")
    def validate_ip_mode(self) -> "AccountCreateRequest":
        if self.ip_mode == "fixed" and not self.fixed_ip:
            raise ValueError("ip_mode=fixed 时必须提供 fixed_ip")
        if self.ip_mode == "dynamic" and self.fixed_ip:
            raise ValueError("ip_mode=dynamic 时不能提供 fixed_ip")
        if self.package and self.package_id is not None:
            raise ValueError("package 和 package_id 只能指定一个")
        return self


class OpenAccountPreview(SafeModel):
    """Secret-free plan returned by prepare_open_account."""

    preview_id: str
    name: str
    username: str
    ip_mode: Literal["dynamic", "fixed"]
    fixed_ip: str | None = None
    package: str | None = None
    package_id: str | int | None = None
    remark: str | None = None
    password_provided: bool = False


class HealthResult(SafeModel):
    status: str
    message: str
    configured: bool


class Account(SafeModel):
    username: str | None = None
    status: str | None = None
    expires_at: datetime | None = None
    note: str | None = None


class OnlineUser(SafeModel):
    username: str | None = None
    ip_address: str | None = None
    online: bool = True
    note: str | None = None


class IPPoolEntry(SafeModel):
    ip_address: str
    status: str = "unknown"
    occupied: bool = False
    note: str = "未从历史 CSV 推断占用状态"


def interface_result(*, operation: str, detail: str = "接口动作待确认") -> dict[str, Any]:
    """Standard result until exact iKuai action/payload is confirmed."""
    return {
        "status": "interface_action_pending",
        "message": "接口动作待确认",
        "operation": operation,
        "detail": detail,
    }
