# Custom agent client

The local client helper launches the configured MyShield gateway using the current Python interpreter. The caller supplies a trusted configuration file. It uses the official MCP client and closes the gateway when the context exits.

~~~python
import asyncio
from pathlib import Path

from myshield.client import gateway_client


async def main() -> None:
    async with gateway_client(Path("examples/gateway.json")) as client:
        tools = await client.list_tools()
        print([tool.name for tool in tools.tools])


asyncio.run(main())
~~~

Calls use the same MCP tool names and authorization path as other clients. A new context starts a new gateway session. Task mode requires registration for that session before calls can proceed. Configuration and the downstream command must be trusted.
