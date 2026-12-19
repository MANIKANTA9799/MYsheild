"""Local administrator CLI. Stdout is reserved for MCP when serving."""

import argparse
import asyncio
import json
import logging
import os
import sys
from contextlib import AsyncExitStack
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
from myshield.protocol.definitions import fingerprint
from myshield.tasks.cli import main as tasks_main
from myshield.tasks.runtime import TaskRuntime


async def run(command: str, config: GatewayConfig, config_dir: Path) -> None:
    executable = prepare_executable(config.server)
    params = StdioServerParameters(command=executable, args=config.server.args, cwd=config_dir)
    with open(os.devnull, "w", encoding="utf-8") as stderr:
        async with AsyncExitStack() as stack:
            async with asyncio.timeout(config.startup_timeout_seconds):
                client = await stack.enter_async_context(
                    Client(stdio_client(params, errlog=stderr), validate_tool_results=False)
                )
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
    parser = argparse.ArgumentParser(description="MyShield local MCP gateway")
    parser.add_argument("command", choices=["inspect", "serve"])
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    try:
        path = args.config.resolve()
        config = load_config(path)
        asyncio.run(run(args.command, config, path.parent))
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
