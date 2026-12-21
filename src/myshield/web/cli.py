"""Start the authenticated local dashboard."""

import argparse
import sys
import webbrowser
from pathlib import Path

from myshield.config import load_config
from myshield.web.server import DashboardContext, DashboardServer


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Start the local read-only dashboard")
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--client-config", type=Path)
    parser.add_argument("--gateway-executable", type=Path)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("Port must be between 0 and 65535")
    if bool(args.client_config) != bool(args.gateway_executable):
        parser.error("Coverage requires both --client-config and --gateway-executable")
    try:
        path = args.config.resolve(strict=True)
        context = DashboardContext(
            load_config(path),
            path,
            args.client_config.resolve() if args.client_config else None,
            args.gateway_executable.resolve() if args.gateway_executable else None,
        )
        server = DashboardServer(args.port, context)
    except (OSError, ValueError):
        print("Dashboard could not start. Check configuration and port.", file=sys.stderr)
        raise SystemExit(1) from None
    url = f"{server.origin}/#token={server.token}"
    print("Local dashboard URL contains a temporary access token. Keep it private.", flush=True)
    print(url, flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
