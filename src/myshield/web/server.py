"""Loopback-only HTTP server for the read-only dashboard."""

import hmac
import json
import re
import secrets
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import cast

from myshield.config import GatewayConfig
from myshield.web.views import snapshot

_STATIC = Path(__file__).parent / "static"
_ASSET = re.compile(r"/assets/[A-Za-z0-9_.-]+\.(?:js|css)")
_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
)


@dataclass(frozen=True, slots=True)
class DashboardContext:
    config: GatewayConfig
    config_path: Path
    client_config: Path | None = None
    executable: Path | None = None


class DashboardServer(HTTPServer):
    def __init__(self, port: int, context: DashboardContext) -> None:
        self.context = context
        self.token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), DashboardHandler)

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.server_port}"


class DashboardHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, format: str, *args: object) -> None:
        pass

    @property
    def dashboard(self) -> DashboardServer:
        return cast(DashboardServer, self.server)

    def reply(self, status: int, content: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(content)

    def json_reply(self, status: int, data: object) -> None:
        self.reply(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")

    def permitted_host(self) -> bool:
        expected = f"127.0.0.1:{self.dashboard.server_port}"
        origin = self.headers.get("Origin")
        return (
            self.headers.get("Host") == expected
            and (origin is None or origin == self.dashboard.origin)
            and self.headers.get("Sec-Fetch-Site") in (None, "same-origin", "none")
        )

    def authenticated(self) -> bool:
        supplied = self.headers.get("Authorization", "").encode("utf-8")
        expected = f"Bearer {self.dashboard.token}".encode("ascii")
        return hmac.compare_digest(supplied, expected)

    def do_GET(self) -> None:
        if not self.permitted_host():
            self.json_reply(403, {"error": "Forbidden"})
            return
        if self.path == "/api/snapshot":
            if not self.authenticated():
                self.json_reply(401, {"error": "Authentication required"})
                return
            context = self.dashboard.context
            try:
                data = snapshot(
                    context.config,
                    context.config_path.parent,
                    context.client_config,
                    context.executable,
                    context.config_path,
                )
                self.json_reply(200, data)
            except (OSError, ValueError, TypeError):
                self.json_reply(503, {"error": "Dashboard data unavailable"})
            return
        if self.path == "/":
            path, mime = _STATIC / "index.html", "text/html; charset=utf-8"
        elif _ASSET.fullmatch(self.path):
            path = _STATIC / self.path.lstrip("/")
            mime = (
                "text/javascript; charset=utf-8"
                if path.suffix == ".js"
                else "text/css; charset=utf-8"
            )
        else:
            self.json_reply(404, {"error": "Not found"})
            return
        try:
            self.reply(200, path.read_bytes(), mime)
        except OSError:
            self.json_reply(404, {"error": "Dashboard assets unavailable"})

    def do_POST(self) -> None:
        if not self.permitted_host() or self.headers.get("Origin") != self.dashboard.origin:
            self.json_reply(403, {"error": "Forbidden"})
            return
        if not self.authenticated():
            self.json_reply(401, {"error": "Authentication required"})
            return
        if self.path != "/api/lab":
            self.json_reply(404, {"error": "Not found"})
            return
        if self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0":
            self.json_reply(400, {"error": "Request body not accepted"})
            return
        import asyncio
        from dataclasses import asdict

        from myshield.lab.runner import run_lab

        try:
            results = asyncio.run(run_lab())
            self.json_reply(
                200,
                {
                    "passed": all(item.passed for item in results),
                    "scenarios": [asdict(item) for item in results],
                },
            )
        except Exception:
            self.json_reply(503, {"error": "Lab unavailable"})
