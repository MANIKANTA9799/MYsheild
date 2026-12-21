"""Local administrator CLI. Stdout is reserved for MCP when serving."""

import argparse
import asyncio
import json
import logging
import os
import sys
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

from myshield.approvals.cli import main as approvals_main
from myshield.approvals.runtime import ApprovalRuntime
from myshield.audit import AuditSink
from myshield.config import GatewayConfig, load_config
from myshield.coverage.cli import main as coverage_main
from myshield.flow.cli import main as flow_main
from myshield.gateway import Gateway, discover
from myshield.lab.cli import main as lab_main
from myshield.launch import LaunchIntegrityError, prepare_executable
from myshield.policy.recommendations import propose_read_grants
from myshield.protocol.definitions import fingerprint
from myshield.tasks.cli import main as tasks_main
from myshield.tasks.runtime import TaskRuntime
from myshield.web.cli import main as ui_main


async def run(
    command: str,
    config: GatewayConfig,
    config_dir: Path,
    document: str | None = None,
    ttl_seconds: int = 3600,
) -> None:
    executable = prepare_executable(config.server)
    params = StdioServerParameters(command=executable, args=config.server.args, cwd=config_dir)
    with open(os.devnull, "w", encoding="utf-8") as stderr:
        async with AsyncExitStack() as stack:
            async with asyncio.timeout(config.startup_timeout_seconds):
                client = await stack.enter_async_context(
                    Client(stdio_client(params, errlog=stderr), validate_tool_results=False)
                )
            if command == "propose":
                if document is None:
                    raise ValueError("A document ID is required")
                async with asyncio.timeout(config.timeout_seconds):
                    tools = await discover(client)
                grants = propose_read_grants(tools, document, ttl_seconds, now=datetime.now(UTC))
                print(
                    json.dumps(
                        {
                            "status": "review_required",
                            "grants": [grant.model_dump(mode="json") for grant in grants],
                        },
                        indent=2,
                    )
                )
                return
            if command == "inspect":
                async with asyncio.timeout(config.timeout_seconds):
                    tools = await discover(client)
                print(
                    json.dumps(
                        [
                            {
                                "name": tool.name,
                                "fingerprint": fingerprint(tool),
                                "definition": tool.model_dump(
                                    mode="json", by_alias=True, exclude_none=True
                                ),
                            }
                            for tool in tools
                        ],
                        indent=2,
                    )
                )
                return
            path = Path(config.audit_path)
            if not path.is_absolute():
                path = config_dir / path
            approvals = ApprovalRuntime(config, config_dir) if config.approvals else None
            tasks = TaskRuntime(config, config_dir) if config.tasks else None
            await Gateway(config, AuditSink(path), approvals, tasks).serve(client)


def main() -> None:
    if sys.argv[1:2] == ["ui"]:
        ui_main(sys.argv[2:])
        return
    if sys.argv[1:2] == ["flow"]:
        flow_main(sys.argv[2:])
        return
    if sys.argv[1:2] == ["lab"]:
        lab_main(sys.argv[2:])
        return
    if sys.argv[1:2] == ["coverage"]:
        coverage_main(sys.argv[2:])
        return
    if sys.argv[1:2] == ["tasks"]:
        tasks_main(sys.argv[2:])
        return
    if sys.argv[1:2] == ["approvals"]:
        approvals_main(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(
        description="MyShield local MCP gateway",
        epilog="Additional commands: ui, coverage, flow, lab, tasks, approvals.",
    )
    parser.add_argument("command", choices=["inspect", "serve", "propose"])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--document")
    parser.add_argument("--ttl-seconds", type=int, default=3600)
    args = parser.parse_args()
    if args.command == "propose" and (not args.document or not 60 <= args.ttl_seconds <= 86400):
        parser.error("propose requires --document and a TTL between 60 and 86400 seconds")
    if args.command != "propose" and args.document is not None:
        parser.error("--document is only available for propose")
    logging.disable(logging.CRITICAL)
    try:
        path = args.config.resolve()
        config = load_config(path)
        asyncio.run(run(args.command, config, path.parent, args.document, args.ttl_seconds))
    except LaunchIntegrityError:
        print("MyShield executable integrity check failed.", file=sys.stderr)
        raise SystemExit(1) from None
    except Exception:
        print(
            "MyShield could not start. Check trusted configuration and server availability.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
