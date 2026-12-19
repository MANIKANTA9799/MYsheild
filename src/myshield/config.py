"""Trusted local configuration. Never load this from an agent request."""

import hashlib
import json
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from myshield.policy.contracts import Risk, validate_aware_timestamp
from myshield.protocol.definitions import document_resource, valid_identifier


class StrictConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ServerConfig(StrictConfig):
    id: str
    command: str = Field(min_length=1, max_length=2048)
    args: list[str] = Field(default_factory=list, max_length=64)
    executable_sha256: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")

    @field_validator("id")
    @classmethod
    def check_id(cls, value: str) -> str:
        if not valid_identifier(value) or "__" in value:
            raise ValueError("Invalid server identifier")
        return value


class GrantConfig(StrictConfig):
    tool: str
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    risk: Risk
    documents: list[str] = Field(min_length=1, max_length=100)
    expires_at: datetime

    @field_validator("tool")
    @classmethod
    def check_tool(cls, value: str) -> str:
        if not valid_identifier(value) or "__" in value:
            raise ValueError("Invalid tool identifier")
        return value

    @field_validator("documents")
    @classmethod
    def check_documents(cls, values: list[str]) -> list[str]:
        if any(document_resource({"document": value}) is None for value in values):
            raise ValueError("Invalid document ID")
        return values

    @field_validator("expires_at")
    @classmethod
    def check_expiry(cls, value: datetime) -> datetime:
        validate_aware_timestamp(value)
        return value


class LocalStoreConfig(StrictConfig):
    database: str = Field(min_length=1, max_length=2048)
    key_file: str = Field(min_length=1, max_length=2048)


class GatewayConfig(StrictConfig):
    principal: str = Field(min_length=1, max_length=128)
    server: ServerConfig
    grants: list[GrantConfig] = Field(default=[], max_length=256)
    denied_tools: list[str] = Field(default=[], max_length=256)
    approvals: LocalStoreConfig | None = None
    tasks: LocalStoreConfig | None = None
    audit_path: str = Field(min_length=1, max_length=2048)
    startup_timeout_seconds: float = Field(default=30.0, gt=0, le=120)
    timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    max_response_bytes: int = Field(default=262144, ge=1024, le=1048576)

    @field_validator("denied_tools")
    @classmethod
    def check_denied_tools(cls, values: list[str]) -> list[str]:
        if any(not valid_identifier(value) or "__" in value for value in values):
            raise ValueError("Invalid denied tool identifier")
        return values


def load_config(path: Path) -> GatewayConfig:
    # JSON validation parses enum values and ISO timestamps while rejecting extra fields.
    return GatewayConfig.model_validate_json(path.read_bytes())


def config_revision(config: GatewayConfig, base: Path) -> str:
    payload = json.dumps(
        {"config": config.model_dump(mode="json"), "base": str(base.resolve())},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
