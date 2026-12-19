"""Stable fingerprints and the first supported resource contract."""

import hashlib
import json
import re

from mcp import types

DOCUMENT_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {"document": {"type": "string"}},
    "required": ["document"],
    "additionalProperties": False,
}

_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_DOCUMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def valid_identifier(value: str) -> bool:
    return _IDENTIFIER.fullmatch(value) is not None


def fingerprint(tool: types.Tool) -> str:
    data = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def document_resource(arguments: dict[str, object] | None) -> str | None:
    if arguments is None or set(arguments) != {"document"}:
        return None
    document = arguments["document"]
    if not isinstance(document, str) or not _DOCUMENT.fullmatch(document):
        return None
    return document


def supported_schema(tool: types.Tool) -> bool:
    return tool.input_schema == DOCUMENT_SCHEMA
