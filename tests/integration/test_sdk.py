import sys
from importlib.metadata import version

from mcp import Client
from mcp.server import MCPServer


def test_sdk_imports_on_supported_runtime() -> None:
    assert sys.version_info[:2] == (3, 13)
    assert version("mcp").split(".")[0] == "2"
    assert Client is not None
    assert MCPServer is not None
