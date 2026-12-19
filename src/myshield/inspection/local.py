"""Bounded deterministic inspection for sensitive markers and credential formats."""

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, Protocol, cast

from mcp import types

_RULES = (
    ("synthetic_secret", re.compile(r"MS_TEST_SECRET_[A-Za-z0-9]{8,64}")),
    ("github_token", re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{36,}")),
    ("aws_access_key_id", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    (
        "private_key_header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
)


def credential_rule(text: str) -> str | None:
    """Return a credential format name without exposing the matching value."""
    for rule, pattern in _RULES:
        if rule != "synthetic_secret" and pattern.search(text):
            return rule
    return None


class InspectionStatus(StrEnum):
    CLEAN = "clean"
    BLOCKED = "blocked"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class InspectionResult:
    status: InspectionStatus
    rule: str


def inspection_reason(
    boundary: Literal["request", "response"], result: InspectionResult | None
) -> str:
    """Expose only known rule names in audit metadata."""
    status = "blocked" if result and result.status is InspectionStatus.BLOCKED else "error"
    public_rules = {
        "synthetic_secret",
        "github_token",
        "aws_access_key_id",
        "private_key_header",
        "inspection_limit",
        "unsupported_value",
        "unsupported_content",
    }
    suffix = f".{result.rule}" if result and result.rule in public_rules else ""
    return f"inspection_{boundary}_{status}{suffix}"


class Inspector(Protocol):
    def inspect(self, value: object) -> InspectionResult: ...


class LocalInspector:
    """Scan JSON values. Results never include the matched text."""

    def inspect(self, value: object) -> InspectionResult:
        nodes = 0
        characters = 0

        def visit(item: object, depth: int) -> InspectionResult | None:
            nonlocal nodes, characters
            nodes += 1
            if depth > 16 or nodes > 8192:
                return InspectionResult(InspectionStatus.ERROR, "inspection_limit")
            if isinstance(item, str):
                characters += len(item)
                if characters > 1_048_576:
                    return InspectionResult(InspectionStatus.ERROR, "inspection_limit")
                for rule, pattern in _RULES:
                    if pattern.search(item):
                        return InspectionResult(InspectionStatus.BLOCKED, rule)
            elif item is None or isinstance(item, (bool, int)):
                return None
            elif isinstance(item, float):
                if not math.isfinite(item):
                    return InspectionResult(InspectionStatus.ERROR, "unsupported_value")
            elif isinstance(item, list):
                for child in cast(list[object], item):
                    result = visit(child, depth + 1)
                    if result is not None:
                        return result
            elif isinstance(item, dict):
                for key, child in cast(dict[object, object], item).items():
                    if not isinstance(key, str):
                        return InspectionResult(InspectionStatus.ERROR, "unsupported_value")
                    result = visit(key, depth + 1) or visit(child, depth + 1)
                    if result is not None:
                        return result
            else:
                return InspectionResult(InspectionStatus.ERROR, "unsupported_value")
            return None

        return visit(value, 0) or InspectionResult(InspectionStatus.CLEAN, "none")


def inspect_response(inspector: Inspector, result: types.CallToolResult) -> InspectionResult:
    if any(not isinstance(item, types.TextContent) for item in result.content):
        return InspectionResult(InspectionStatus.ERROR, "unsupported_content")
    # Include metadata and structured content, and detect markers split across text blocks.
    data = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    inspected = inspector.inspect(data)
    if inspected.status is not InspectionStatus.CLEAN:
        return inspected
    text = "".join(item.text for item in result.content if isinstance(item, types.TextContent))
    return inspector.inspect(text)
