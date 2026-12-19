import json
from pathlib import Path

import pytest

from myshield.coverage.cli import main
from myshield.coverage.dashboard import render_dashboard
from myshield.coverage.inventory import CoverageState, Route


def test_dashboard_escapes_route_fields_and_shows_all_states() -> None:
    html = render_dashboard([Route("<script>alert('x')</script>", CoverageState.UNKNOWN, "<img>")])
    assert "<script>" not in html
    assert "<img>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img&gt;" in html
    assert all(state.value.replace("_", " ") in html for state in CoverageState)
    assert "Content-Security-Policy" in html


def test_empty_dashboard_explains_empty_inventory() -> None:
    assert "No MCP servers declared" in render_dashboard([])


def test_cli_creates_dashboard_without_overwriting_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    client = tmp_path / "client.toml"
    client.write_text('[mcp_servers.direct]\ncommand = "other"\n', encoding="utf-8")
    report = tmp_path / "report.html"
    args = [
        "--client-config",
        str(client),
        "--gateway-executable",
        str(tmp_path / "shield"),
        "--gateway-config",
        str(tmp_path / "gateway.json"),
        "--html",
        str(report),
    ]
    main(args)
    assert json.loads(capsys.readouterr().out)["routes"][0]["name"] == "direct"
    original = report.read_text(encoding="utf-8")
    assert "known_unmediated" in original
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 1
    assert report.read_text(encoding="utf-8") == original
