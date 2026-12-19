"""Read-only coverage report CLI."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from myshield.coverage.dashboard import render_dashboard
from myshield.coverage.inventory import read_inventory


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Inspect one Codex MCP configuration file")
    parser.add_argument("--client-config", required=True, type=Path)
    parser.add_argument("--gateway-executable", required=True, type=Path)
    parser.add_argument("--gateway-config", required=True, type=Path)
    parser.add_argument("--html", type=Path, help="Create a new local HTML report file")
    args = parser.parse_args(argv)
    try:
        routes = read_inventory(args.client_config, args.gateway_executable, args.gateway_config)
        if args.html is not None:
            with args.html.open("x", encoding="utf-8") as output:
                output.write(render_dashboard(routes))
    except (OSError, ValueError, UnicodeError):
        print(
            "Coverage report unavailable. Check the supplied paths and TOML file.", file=sys.stderr
        )
        raise SystemExit(1) from None
    print(json.dumps({"routes": [asdict(route) for route in routes]}, indent=2))
