# test_sfmcp.py
"""End-to-end: real web UI on 127.0.0.1, sfmcp.py over stdio through the MCP SDK client.

Starts ``sf.py -l 127.0.0.1:<port>`` with a private data directory (whose saved
settings hold a fake API key), launches ``sfmcp.py`` as a stdio MCP server,
starts a small scan, waits for it, reads results, provenance, correlations
and logs (checking that the saved key is masked), reads the same scan again
through the direct (read-only SQLite) backend, then deletes the scan.
Another scans "Conan O'Brien" as typed and stops a scan while it starts. A
further test runs a scan through the direct backend's runner, and a last
serves the streamable HTTP transport on 127.0.0.1 with a generated bearer
token. Each test listens on a free port of its own: with fixed ports, two
tests of this file on different pytest-xdist workers (or two test runs at the
same time) started servers on the same port, and one test then talked to the
other's web UI. The web UI is also checked to be this test's own (its saved
key). Nothing here leaves the machine: the scans run sfp_countryname (or are
stopped before their modules start), targets are IP addresses or are scanned
with --allow-internal-targets, so the MCP server's target policy looks no
name up in DNS, and every child process is guarded under SF_OFFLINE=1.
"""
import json
import os
import shutil
import socket
import subprocess  # nosec B404
import sys
import tempfile
import time
import uuid

import anyio
import pytest
import requests
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

from test.conftest import offline_guard_env, seed_offline_cache

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = "127.0.0.1"
DONE = ("FINISHED", "ABORTED", "ERROR-FAILED")
FAKE_KEY = "SFMCPINTEGRATIONKEY-0123456789abcdef"
# A public address (example.com's): the target policy accepts it without a DNS
# lookup, which a host name target would need. sfp_countryname never contacts it.
PUBLIC_IP = "93.184.215.14"


def _port_in_use(host, port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _free_port(host=HOST):
    """A port nothing listens on now, chosen by the kernel."""
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def _data(result):
    assert not result.is_error, result.content[0].text
    return result.structured_content


class TestSfMcpEndToEnd:

    @pytest.fixture(autouse=True)
    def _web_ui(self):
        self.port = _free_port()
        self.url = f"http://{HOST}:{self.port}"
        # this test's own key: the web UI that answers must show it (see below)
        self.fake_key = f"{FAKE_KEY}-{uuid.uuid4().hex[:12]}"
        self.tmp = tempfile.mkdtemp(prefix="sfmcp-it-")
        self.env = dict(os.environ)
        for name in ("data", "cache", "logs"):
            os.makedirs(os.path.join(self.tmp, name))
        self.env.update({
            "SPIDERFOOT_DATA": os.path.join(self.tmp, "data"),
            # the bundled public suffix list: no scan downloads it from publicsuffix.org
            "SPIDERFOOT_CACHE": seed_offline_cache(os.path.join(self.tmp, "cache")),
            "SPIDERFOOT_LOGS": os.path.join(self.tmp, "logs"),
        })
        # Saved settings with a (fake) API key, loaded by the web UI at startup.
        from spiderfoot import SpiderFootDb
        dbh = SpiderFootDb({"__database": os.path.join(self.tmp, "data", "spiderfoot.db")}, init=True)
        dbh.configSet({"sfp_ipqualityscore:api_key": self.fake_key})
        dbh.close()
        self.web_log = open(os.path.join(self.tmp, "webui.log"), "w")
        self.web = subprocess.Popen(  # nosec B603
            [sys.executable, os.path.join(REPO, "sf.py"), "-l", f"{HOST}:{self.port}"],
            cwd=REPO, env=self.env, stdout=self.web_log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        try:
            deadline = time.time() + 90
            while True:
                if self.web.poll() is not None:
                    pytest.fail(f"web UI exited early with {self.web.returncode}: {self._web_output()}")
                try:
                    if requests.get(f"{self.url}/ping", headers={"Accept": "application/json"}, timeout=2).ok:
                        break
                except requests.RequestException:
                    pass
                if time.time() > deadline:
                    pytest.fail(f"web UI did not start: {self._web_output()}")
                time.sleep(0.5)
            # the web UI that answered is this test's own, not one another test
            # (or test run) started on the same port meanwhile
            saved = requests.get(f"{self.url}/optsraw", timeout=10).json()[1]["data"]
            assert saved.get("module.sfp_ipqualityscore.api_key") == self.fake_key and self.web.poll() is None, \
                f"another web UI answers on port {self.port}: {self._web_output()}"
            yield
        finally:
            self.web.terminate()
            try:
                self.web.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.web.kill()
                self.web.wait(timeout=10)
            self.web_log.close()
            shutil.rmtree(self.tmp, ignore_errors=True)

    def _web_output(self):
        self.web_log.flush()
        with open(os.path.join(self.tmp, "webui.log")) as f:
            return f.read()[-3000:]

    def _client(self, *args):
        params = StdioServerParameters(
            command=sys.executable, args=[os.path.join(REPO, "sfmcp.py"), *args], cwd=REPO,
            # guarded under SF_OFFLINE=1 like the web UI (which inherits this process's environment)
            env={**offline_guard_env(), **{k: v for k, v in self.env.items() if k.startswith("SPIDERFOOT_")}})
        errlog = open(os.path.join(self.tmp, "sfmcp.stderr.log"), "a")
        self._errlogs = getattr(self, "_errlogs", []) + [errlog]
        return Client(stdio_client(params, errlog=errlog), read_timeout_seconds=120)

    def test_scan_lifecycle_over_stdio(self):
        anyio.run(self._scenario)

    async def _scenario(self):
        async with self._client("--url", self.url, "--allow-delete") as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert {"start_scan", "stop_scan", "set_false_positive", "delete_scan", "get_result_graph"} <= tools

            info = _data(await client.call_tool("get_server_info", {}))
            assert info["backend"] == "web" and info["reachable"] is True and info["reads_via"] == "/query"
            assert info["target_policy"].startswith("public targets only")

            internal = await client.call_tool("start_scan", {"target": "127.0.0.1", "modules": ["sfp_dnsresolve"]})
            assert internal.is_error and "Refusing to scan" in internal.content[0].text

            mods = _data(await client.call_tool("list_modules", {"keyword": "dnsresolve"}))
            assert "sfp_dnsresolve" in [m["name"] for m in mods["modules"]]

            bad = await client.call_tool("start_scan", {"target": "example.com"})
            assert bad.is_error and "exactly one of" in bad.content[0].text

            # sfp_countryname needs no network: under SF_OFFLINE=1 the web UI's scanner process is guarded too
            started = _data(await client.call_tool("start_scan", {
                "target": PUBLIC_IP, "modules": ["sfp_countryname"], "name": "mcp e2e"}))
            scan_id = started["scan_id"]
            assert len(scan_id) == 8

            deadline = time.time() + 300
            while True:
                scan = _data(await client.call_tool("get_scan", {"scan_id": scan_id}))
                if scan["status"] in DONE:
                    break
                assert time.time() < deadline, f"scan still {scan['status']} after 300s"
                await anyio.sleep(2)

            if scan["status"] != "FINISHED":
                errors = _data(await client.call_tool("get_scan_log", {"scan_id": scan_id, "errors_only": True}))
                pytest.fail(f"scan ended {scan['status']}: {json.dumps(errors['lines'])[:2000]}")
            assert scan["name"] == "mcp e2e" and scan["result_count"] >= 1

            names = _data(await client.call_tool("get_scan_results", {
                "scan_id": scan_id, "event_type": "IP_ADDRESS"}))
            seed = [r for r in names["results"] if r["value"] == PUBLIC_IP]
            assert seed, names

            uniq = _data(await client.call_tool("get_scan_results", {"scan_id": scan_id, "unique": True}))
            assert uniq["total"] >= 1

            prov = _data(await client.call_tool("get_result_provenance", {"scan_id": scan_id, "result_id": seed[0]["id"]}))
            assert prov["parents"][-1]["type"] == "ROOT" and prov["parent_chain_complete"] is True

            graph = _data(await client.call_tool("get_result_graph", {"scan_id": scan_id, "result_id": seed[0]["id"]}))
            assert graph["node_count"] >= 2

            corr = _data(await client.call_tool("get_correlations", {"scan_id": scan_id}))
            assert set(corr["by_risk"]) == {"HIGH", "MEDIUM", "LOW", "INFO"}

            log = _data(await client.call_tool("get_scan_log", {"scan_id": scan_id, "limit": 20}))
            assert log["returned"] >= 1

            # A log line carrying the saved key, as sflib writes for modules that put keys in URLs.
            from spiderfoot import SpiderFootDb
            dbh = SpiderFootDb({"__database": os.path.join(self.env["SPIDERFOOT_DATA"], "spiderfoot.db")})
            dbh.scanLogEvent(scan_id, "ERROR", f"Failed to connect to https://api.example/v1/{self.fake_key}/x: timeout",
                             "sflib")
            dbh.close()
            errors = await client.call_tool("get_scan_log", {"scan_id": scan_id, "errors_only": True})
            assert self.fake_key not in errors.content[0].text
            assert any("https://api.example/v1/[REDACTED]/x" in line["message"] for line in _data(errors)["lines"]), \
                json.dumps(_data(errors))[:3000]

            hits = _data(await client.call_tool("search_results", {"value": PUBLIC_IP, "scan_id": scan_id}))
            assert hits["total"] >= 1 and hits["results"][0]["scan_id"] == scan_id

            summary = await client.read_resource(f"spiderfoot://scan/{scan_id}/summary")
            assert json.loads(summary.contents[0].text)["id"] == scan_id

        db_path = os.path.join(self.env["SPIDERFOOT_DATA"], "spiderfoot.db")
        async with self._client("--db", db_path) as direct:
            tools = {t.name for t in (await direct.list_tools()).tools}
            assert "start_scan" not in tools and "delete_scan" not in tools
            scan = _data(await direct.call_tool("get_scan", {"scan_id": scan_id}))
            assert scan["status"] == "FINISHED"
            rows = _data(await direct.call_tool("get_scan_results", {"scan_id": scan_id, "event_type": "IP_ADDRESS"}))
            assert rows["total"] == names["total"]
            assert rows["results"] == names["results"]  # both backends return identical records
            direct_errors = await direct.call_tool("get_scan_log", {"scan_id": scan_id, "errors_only": True})
            assert self.fake_key not in direct_errors.content[0].text

        async with self._client("--url", self.url, "--allow-delete") as client:
            wrong = await client.call_tool("delete_scan", {"scan_id": scan_id, "confirm": "nope"})
            assert wrong.is_error
            assert _data(await client.call_tool("delete_scan", {"scan_id": scan_id, "confirm": scan_id}))["deleted"]
            listed = _data(await client.call_tool("list_scans", {}))
            assert scan_id not in [s["id"] for s in listed["scans"]]
        for f in getattr(self, "_errlogs", []):
            f.close()

    def test_typed_targets_and_stop_while_starting_over_stdio(self):
        anyio.run(self._typed_and_stop)

    async def _wait_done(self, client, scan_id, timeout=300):
        deadline = time.time() + timeout
        while True:
            scan = _data(await client.call_tool("get_scan", {"scan_id": scan_id}))
            if scan["status"] in DONE:
                return scan
            assert time.time() < deadline, f"scan still {scan['status']} after {timeout}s"
            await anyio.sleep(1)

    async def _typed_and_stop(self):
        async with self._client("--url", self.url) as client:
            # The web UI scans a target as typed: no HTML escaping of the apostrophe.
            started = _data(await client.call_tool("start_scan", {
                "target": "Conan O'Brien", "target_type": "HUMAN_NAME", "modules": ["sfp_names"], "name": "O'Brien <e2e>"}))
            scan = await self._wait_done(client, started["scan_id"])
            assert scan["status"] == "FINISHED"
            assert scan["target"] == "Conan O'Brien" and "target_html_escaped" not in scan
            assert scan["name"] == "O'Brien <e2e>"
            seeds = _data(await client.call_tool("get_scan_results", {"scan_id": started["scan_id"], "event_type": "HUMAN_NAME"}))
            assert [r["value"] for r in seeds["results"]] == ["Conan O'Brien"]

            # A scan stopped while it starts never starts its modules: no results at all.
            many = _data(await client.call_tool("start_scan", {"target": PUBLIC_IP, "use_case": "passive",
                                                               "name": "stopped while starting"}))
            first = _data(await client.call_tool("stop_scan", {"scan_id": many["scan_id"]}))
            assert first["status"] == "ABORT-REQUESTED" and first["stop_requested"] is True
            again = await client.call_tool("stop_scan", {"scan_id": many["scan_id"]})
            assert ("already stopping" in again.content[0].text) or ("nothing to stop" in again.content[0].text)
            stopped = await self._wait_done(client, many["scan_id"], timeout=120)
            assert stopped["status"] == "ABORTED" and stopped["result_count"] == 0
        for f in getattr(self, "_errlogs", []):
            f.close()


class TestSfMcpDirectScanner:
    """Direct backend with --allow-scans: sfmcp.py launches the real scan runner on a fresh database."""

    def test_direct_scan_over_stdio(self, tmp_path):
        from spiderfoot import SpiderFootDb

        dirs = {"SPIDERFOOT_DATA": str(tmp_path / "data"), "SPIDERFOOT_CACHE": str(tmp_path / "cache"),
                "SPIDERFOOT_LOGS": str(tmp_path / "logs")}
        for path in dirs.values():
            os.makedirs(path)
        seed_offline_cache(dirs["SPIDERFOOT_CACHE"])  # no download from publicsuffix.org
        # guarded under SF_OFFLINE=1 like the test process: sfmcp.py and the scan runner it starts
        env = {**offline_guard_env(), **dirs}
        db_path = os.path.join(dirs["SPIDERFOOT_DATA"], "spiderfoot.db")
        SpiderFootDb({"__database": db_path}, init=True).close()
        # --allow-internal-targets: the target policy would look example.com up in DNS
        params = StdioServerParameters(command=sys.executable,
                                       args=[os.path.join(REPO, "sfmcp.py"), "--db", db_path, "--allow-scans",
                                             "--allow-internal-targets"],
                                       cwd=REPO, env=env)

        async def scenario():
            with open(tmp_path / "sfmcp.stderr.log", "w") as errlog:
                async with Client(stdio_client(params, errlog=errlog), read_timeout_seconds=120) as client:
                    tools = {t.name for t in (await client.list_tools()).tools}
                    assert {"start_scan", "stop_scan"} <= tools and "set_false_positive" not in tools
                    started = _data(await client.call_tool("start_scan", {
                        "target": "example.com", "modules": ["sfp_countryname"], "name": "direct runner"}))
                    scan_id = started["scan_id"]
                    deadline = time.time() + 240
                    while True:
                        scan = _data(await client.call_tool("get_scan", {"scan_id": scan_id}))
                        if scan["status"] in DONE:
                            break
                        assert time.time() < deadline, f"scan still {scan['status']}"
                        await anyio.sleep(1)
                    assert scan["status"] == "FINISHED", open(started["log_file"]).read()[-2000:]
                    rows = _data(await client.call_tool("get_scan_results", {"scan_id": scan_id, "event_type": "INTERNET_NAME"}))
                    assert "example.com" in [r["value"] for r in rows["results"]]
                    log = _data(await client.call_tool("get_scan_log", {"scan_id": scan_id}))
                    assert log["total"] >= 1
                    again = await client.call_tool("stop_scan", {"scan_id": scan_id})
                    assert again.is_error and "already FINISHED" in again.content[0].text

        anyio.run(scenario)


class TestSfMcpHttpTransport:
    """Streamable HTTP without SPIDERFOOT_MCP_TOKEN: sfmcp.py generates a token and requires it."""

    def test_generated_token_over_http(self, tmp_path):
        port = _free_port()
        from spiderfoot import SpiderFootDb
        import httpx2
        from mcp.client.streamable_http import streamable_http_client

        db_path = str(tmp_path / "spiderfoot.db")
        SpiderFootDb({"__database": db_path}, init=True).close()
        env = {**offline_guard_env(), "SPIDERFOOT_DATA": str(tmp_path), "SPIDERFOOT_CACHE": seed_offline_cache(str(tmp_path)),
               "SPIDERFOOT_LOGS": str(tmp_path), "PATH": os.environ.get("PATH", "")}
        errlog = open(tmp_path / "http.stderr.log", "w")
        proc = subprocess.Popen(  # nosec B603
            [sys.executable, os.path.join(REPO, "sfmcp.py"), "--db", db_path, "--allow-scans",
             "--http", f"{HOST}:{port}"], cwd=REPO, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=errlog)
        url = f"http://{HOST}:{port}/mcp"
        try:
            token = None
            deadline = time.time() + 60
            while time.time() < deadline and proc.poll() is None:
                text = open(tmp_path / "http.stderr.log").read()
                if "Bearer <token>): " in text and _port_in_use(HOST, port):
                    token = text.split("Bearer <token>): ")[1].split()[0]
                    break
                time.sleep(0.25)
            assert token and len(token) >= 24, open(tmp_path / "http.stderr.log").read()
            ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
            headers = {"Accept": "application/json, text/event-stream"}
            assert requests.post(url, json=ping, headers=headers, timeout=10).status_code == 401

            async def session():
                async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30) as http:
                    async with Client(streamable_http_client(url, http_client=http)) as client:
                        tools = {t.name for t in (await client.list_tools()).tools}
                        info = _data(await client.call_tool("get_server_info", {}))
                        return tools, info

            tools, info = anyio.run(session)
            assert "start_scan" in tools and info["backend"] == "direct"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
            errlog.close()
