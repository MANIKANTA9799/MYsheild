"""Bounded deterministic inspection for synthetic sensitive markers."""

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

from mcp import types

_MARKER = re.compile(r"MS_TEST_SECRET_[A-Za-z0-9]{8,64}")


class InspectionStatus(StrEnum):
    CLEAN = "clean"
    BLOCKED = "blocked"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class InspectionResult:
    status: InspectionStatus
    rule: str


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
                if _MARKER.search(item):
                    return InspectionResult(InspectionStatus.BLOCKED, "synthetic_secret")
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
