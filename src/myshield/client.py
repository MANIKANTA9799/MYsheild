"""Client helpers for custom agents using the local MyShield stdio gateway."""

import sys
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import Client, StdioServerParameters


@asynccontextmanager
async def gateway_client(config: Path) -> AsyncGenerator[Client]:
    """Connect to a gateway using a trusted local configuration file."""
    path = config.resolve(strict=True)
    if not path.is_file():
        raise ValueError("Gateway configuration must be a file")
    parameters = StdioServerParameters(
        command=sys.executable, args=["-m", "myshield.cli", "serve", "--config", str(path)]
    )
    async with Client(parameters, validate_tool_results=False) as client:
        yield client
