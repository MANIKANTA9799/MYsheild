"""Conservative inspection of a single Codex TOML configuration file."""

import os
import tomllib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import cast


class CoverageState(StrEnum):
    MEDIATED = "mediated"
    CONFIGURED_UNVERIFIED = "configured_unverified"
    KNOWN_UNMEDIATED = "known_unmediated"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Route:
    name: str
    state: CoverageState
    reason: str


def same_absolute_path(value: object, expected: Path) -> bool:
    if not isinstance(value, str) or not Path(value).is_absolute():
        return False
    return os.path.normcase(value) == os.path.normcase(str(expected))


def inventory(data: dict[str, object], executable: Path, gateway_config: Path) -> list[Route]:
    if not executable.is_absolute() or not gateway_config.is_absolute():
        raise ValueError("Gateway paths must be absolute")
    servers = data.get("mcp_servers", {})
    if not isinstance(servers, dict):
        raise ValueError("Invalid MCP server table")
    servers = cast(dict[str, object], servers)
    routes: list[Route] = []
    for name, entry in sorted(servers.items()):
        if not name.isascii() or not name.replace("-", "_").isidentifier():
            routes.append(Route("unknown", CoverageState.UNKNOWN, "invalid_server_name"))
            continue
        if not isinstance(entry, dict):
            routes.append(Route(name, CoverageState.UNKNOWN, "invalid_server_entry"))
            continue
        entry = cast(dict[str, object], entry)
        if entry.get("enabled") is False:
            routes.append(Route(name, CoverageState.UNKNOWN, "disabled_in_file"))
            continue
        if "enabled" in entry and entry["enabled"] is not True:
            routes.append(Route(name, CoverageState.UNKNOWN, "invalid_enabled_flag"))
            continue
        command = entry.get("command")
        raw_args = entry.get("args", [])
        url = entry.get("url")
        if isinstance(command, str) and command and url is None:
            if not isinstance(raw_args, list) or not all(
                isinstance(arg, str) for arg in cast(list[object], raw_args)
            ):
                routes.append(Route(name, CoverageState.UNKNOWN, "invalid_arguments"))
            elif same_absolute_path(command, executable):
                if (
                    len(cast(list[object], raw_args)) == 3
                    and cast(list[object], raw_args)[0:2] == ["serve", "--config"]
                    and same_absolute_path(cast(list[object], raw_args)[2], gateway_config)
                    and set(entry) <= {"command", "args", "enabled"}
                ):
                    routes.append(
                        Route(name, CoverageState.CONFIGURED_UNVERIFIED, "gateway_entry_matches")
                    )
                else:
                    routes.append(Route(name, CoverageState.UNKNOWN, "gateway_options_differ"))
            else:
                routes.append(Route(name, CoverageState.KNOWN_UNMEDIATED, "direct_command"))
        elif isinstance(url, str) and url and command is None:
            routes.append(Route(name, CoverageState.KNOWN_UNMEDIATED, "direct_url"))
        else:
            routes.append(Route(name, CoverageState.UNKNOWN, "unsupported_entry"))
    return routes


def read_inventory(path: Path, executable: Path, gateway_config: Path) -> list[Route]:
    with path.open("rb") as source:
        content = source.read(1_048_577)
    if len(content) > 1_048_576:
        raise ValueError("Configuration exceeds size limit")
    data = tomllib.loads(content.decode("utf-8"))
    return inventory(data, executable, gateway_config)
