# test_http_transport.py
"""Streamable HTTP transport served by uvicorn: bearer token, DNS-rebinding protection, MCP session."""
import socket
import threading
import time

import anyio
import httpx2
import pytest
import requests
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from spiderfoot.mcp import DirectBackend, build_server
from spiderfoot.mcp.http import build_http_app
from test.unit.mcp.fixtures import SCAN_ID, fixture_db

TOKEN = "unit-test-token-123"  # nosec B105 - test fixture


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestHttpTransport:

    @pytest.fixture(autouse=True)
    def _serve(self, tmp_path):
        path, _ = fixture_db(tmp_path)
        app = build_http_app(build_server(DirectBackend(path)), "127.0.0.1", token=TOKEN)
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.time() + 15
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        assert server.started, "uvicorn did not start"
        yield
        server.should_exit = True
        thread.join(timeout=10)

    def _post(self, headers):
        body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        base = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        return requests.post(self.url, json=body, headers={**base, **headers}, timeout=10)

    def test_requires_bearer_token(self):
        r = self._post({})
        assert r.status_code == 401 and r.headers["WWW-Authenticate"].startswith("Bearer")
        assert self._post({"Authorization": "Bearer nope"}).status_code == 401

    def test_dns_rebinding_protection(self):
        auth = {"Authorization": f"Bearer {TOKEN}"}
        assert self._post({**auth, "Host": "evil.example:80"}).status_code == 421
        assert self._post({**auth, "Origin": "http://evil.example"}).status_code == 403

    def test_mcp_session_over_http(self):
        async def main():
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}, timeout=30) as http:
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    tools = {t.name for t in (await client.list_tools()).tools}
                    scan = await client.call_tool("get_scan", {"scan_id": SCAN_ID})
                    return tools, scan

        tools, scan = anyio.run(main)
        assert "get_scan" in tools and "start_scan" not in tools
        assert not scan.is_error and scan.structured_content["id"] == SCAN_ID
