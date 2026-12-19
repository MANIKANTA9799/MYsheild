"""Conservative permission suggestions for the supported document contract."""

from datetime import datetime, timedelta

from mcp import types

from myshield.config import GrantConfig
from myshield.policy.contracts import Risk
from myshield.protocol.definitions import document_resource, fingerprint, supported_schema


def propose_read_grants(
    tools: list[types.Tool], document: str, ttl_seconds: int, *, now: datetime
) -> list[GrantConfig]:
    if document_resource({"document": document}) is None:
        raise ValueError("Invalid document ID")
    if not 60 <= ttl_seconds <= 86400:
        raise ValueError("Invalid proposal lifetime")
    matches = [tool for tool in tools if tool.name == "read_document" and supported_schema(tool)]
    if len(matches) != 1:
        return []
    return [
        GrantConfig(
            tool=matches[0].name,
            fingerprint=fingerprint(matches[0]),
            risk=Risk.READ,
            documents=[document],
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
    ]
