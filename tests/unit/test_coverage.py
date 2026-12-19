import json
from pathlib import Path

import pytest

from myshield.coverage.cli import main
from myshield.coverage.inventory import CoverageState, inventory, read_inventory


def test_inventory_distinguishes_routes_without_disclosing_values(tmp_path: Path) -> None:
    exe = tmp_path / "myshield.exe"
    config = tmp_path / "gateway.json"
    data: dict[str, object] = {
        "mcp_servers": {
            "shield": {"command": str(exe), "args": ["serve", "--config", str(config)]},
            "direct": {"command": "other-server", "args": ["secret-value"]},
            "remote": {"url": "https://example.invalid/?token=secret-value"},
            "off": {"command": "other-server", "enabled": False},
            "changed": {"command": str(exe), "args": ["serve", "--config", "relative.json"]},
            "env": {
                "command": str(exe),
                "args": ["serve", "--config", str(config)],
                "env": {"TOKEN": "secret-value"},
            },
            "bad": {"command": 42},
        }
    }
    routes = {route.name: route for route in inventory(data, exe, config)}
    assert routes["shield"].state is CoverageState.CONFIGURED_UNVERIFIED
    assert routes["direct"].state is CoverageState.KNOWN_UNMEDIATED
    assert routes["remote"].state is CoverageState.KNOWN_UNMEDIATED
    assert all(
        routes[name].state is CoverageState.UNKNOWN for name in ("off", "changed", "env", "bad")
    )
    assert all(route.state is not CoverageState.MEDIATED for route in routes.values())
    assert "secret-value" not in repr(routes)


def test_cli_reads_without_modifying_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    client = tmp_path / "config.toml"
    content = '[mcp_servers.direct]\ncommand = "other-server"\nargs = ["secret-value"]\n'
    client.write_text(content, encoding="utf-8")
    main(
        [
            "--client-config",
            str(client),
            "--gateway-executable",
            str(tmp_path / "myshield.exe"),
            "--gateway-config",
            str(tmp_path / "gateway.json"),
        ]
    )
    output = capsys.readouterr().out
    assert json.loads(output)["routes"][0]["state"] == "known_unmediated"
    assert "secret-value" not in output
    assert client.read_text(encoding="utf-8") == content


def test_invalid_and_oversized_configs_fail_closed(tmp_path: Path) -> None:
    client = tmp_path / "config.toml"
    exe, config = tmp_path / "shield", tmp_path / "gateway.json"
    client.write_text("x" * 1_048_577, encoding="utf-8")
    with pytest.raises(ValueError):
        read_inventory(client, exe, config)
    with pytest.raises(ValueError):
        inventory({"mcp_servers": []}, exe, config)
    with pytest.raises(ValueError):
        inventory({}, Path("relative"), config)
    assert inventory({}, exe, config) == []


def test_invalid_names_and_entries_are_unknown(tmp_path: Path) -> None:
    routes = inventory(
        {"mcp_servers": {"bad.name": {}, "broken": 3, "flag": {"enabled": "false"}}},
        tmp_path / "shield",
        tmp_path / "config",
    )
    assert all(route.state is CoverageState.UNKNOWN for route in routes)
    assert "bad.name" not in repr(routes)
