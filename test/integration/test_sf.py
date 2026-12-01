# test_sf.py
import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from test.conftest import seed_offline_cache


# sf.py keeps its database (and the scanner lock files beside it), its cache
# and its logs in SPIDERFOOT_DATA, SPIDERFOOT_CACHE and SPIDERFOOT_LOGS, by
# default ~/.spiderfoot: without these the -s tests would add their scans to
# the operator's own database. The cache is seeded with the bundled public
# suffix list, so no scan downloads it from publicsuffix.org.
_DATA_DIR = tempfile.mkdtemp(prefix="sf-it-")
atexit.register(shutil.rmtree, _DATA_DIR, True)
_ENV = dict(os.environ, SPIDERFOOT_DATA=os.path.join(_DATA_DIR, "data"), SPIDERFOOT_LOGS=os.path.join(_DATA_DIR, "logs"),
            SPIDERFOOT_CACHE=seed_offline_cache(os.path.join(_DATA_DIR, "cache")))
# a developer's own allowed names must not open the Host check the tests rely on
_ENV.pop("SPIDERFOOT_ALLOWED_HOSTS", None)


class TestSf(unittest.TestCase):
    """
    Test TestSf
    """

    default_types = [
        ""
    ]

    default_modules = [
        "sfp_base64",
        "sfp_bitcoin",
        "sfp_company",
        "sfp_cookie",
        "sfp_countryname",
        "sfp_creditcard",
        "sfp_email",
        "sfp_errors",
        "sfp_ethereum",
        "sfp_filemeta",
        "sfp_hashes",
        "sfp_iban",
        "sfp_names",
        "sfp_pageinfo",
        "sfp_phone",
        "sfp_strangeheaders",
        "sfp_webframework",
        "sfp_webserver",
        "sfp_webanalytics",
    ]

    def execute(self, command):
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_ENV,
        )
        out, err = proc.communicate()
        return out, err, proc.returncode

    def test_no_args_should_print_arg_l_required(self):
        out, err, code = self.execute([sys.executable, "sf.py"])
        self.assertIn(b"SpiderFoot requires -l <ip>:<port> to start the web server. Try --help for guidance.", out)
        self.assertEqual(b"", err)
        self.assertEqual(255, code)

    def test_help_arg_should_print_help_and_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-h"])
        self.assertIn(b"show this help message and exit", out)
        self.assertEqual(b"", err)
        self.assertEqual(0, code)

    def test_modules_arg_should_print_modules_and_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-M"])
        self.assertIn(b"Modules available:", err)
        self.assertEqual(0, code)

    def test_types_arg_should_print_types_and_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-T"])
        self.assertIn(b"Types available:", err)
        self.assertEqual(0, code)

    def _start_web_server(self, *extra_args, env=None):
        """sf.py -l on a free loopback port; returns (process, listen, get, output file)."""
        import socket
        import time
        import urllib.error
        import urllib.request
        # a free port on loopback, never 5001 (where a developer's own SpiderFoot listens)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        listen = f"127.0.0.1:{port}"
        output = tempfile.TemporaryFile()
        self.addCleanup(output.close)
        # unbuffered: the banner sf.py prints must reach the file even if it ends with os._exit (below)
        proc = subprocess.Popen([sys.executable, "sf.py", "-l", listen, *extra_args], stdout=output, stderr=subprocess.STDOUT,
                                env=dict(_ENV, PYTHONUNBUFFERED="1", **(env or {})))
        self.addCleanup(lambda: proc.poll() is None and (proc.kill(), proc.wait(10)))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def get(path, host=None):
            request = urllib.request.Request(f"http://{listen}{path}", headers={"Host": host} if host else {})
            try:
                with opener.open(request, timeout=10) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as e:
                return e.code, e.read()

        answer = None
        deadline = time.monotonic() + 60
        while answer is None and time.monotonic() < deadline and proc.poll() is None:
            try:
                answer = get("/ping")
            except OSError:
                time.sleep(0.25)
        self.assertIsNotNone(answer, "the web server did not answer within 60 seconds")
        self.assertEqual(answer[0], 200)
        return proc, listen, get, output

    def test_allowed_hosts_lets_a_reverse_proxy_name_through(self):
        # A proxy sends its public name as Host; --allowed-hosts or SPIDERFOOT_ALLOWED_HOSTS allows it
        for args, env in ((["--allowed-hosts", "sf.example.com"], None), ([], {"SPIDERFOOT_ALLOWED_HOSTS": "sf.example.com"})):
            with self.subTest(args=args, env=env):
                proc, listen, get, output = self._start_web_server(*args, env=env)
                self.assertEqual(get("/", "sf.example.com")[0], 200)
                self.assertEqual(get("/static/css/spiderfoot.css", "sf.example.com")[0], 200)
                status, body = get("/", "other.example")
                self.assertEqual(status, 403)
                self.assertIn(b"--allowed-hosts other.example", body)
                proc.terminate()
                proc.wait(30)
                output.seek(0)
                self.assertIn(b"Also answering requests sent to: sf.example.com", output.read())

    def test_l_arg_should_start_web_server(self):
        import json
        proc, listen, get, output = self._start_web_server()
        port = int(listen.rsplit(":", 1)[1])
        answer = get("/ping")
        self.assertEqual(json.loads(answer[1])[0], "SUCCESS")
        # bound to loopback, it answers this machine's names at any port (an SSH tunnel), not other names
        self.assertEqual(get("/", "localhost:9000")[0], 200)
        self.assertEqual(get("/", f"evil.example:{port}")[0], 403)

        # SIGTERM stops it. CherryPy's bus ends with os._exit(70) (EX_SOFTWARE) instead of 0 when the
        # signal arrives while it is still finishing its start, which an answer to /ping does not rule out.
        proc.terminate()
        self.assertIn(proc.wait(30), (0, 70))
        output.seek(0)
        out = output.read()
        self.assertIn(bytes(f"Starting web server at {listen}", 'utf-8'), out)
        self.assertIn(bytes(f"browse to http://{listen}/", 'utf-8'), out)

    def test_debug_arg_should_enable_and_print_debug_output(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-d", "-m", "example module", "-s", "spiderfoot.net"])
        self.assertIn(b"[DEBUG]", err)
        self.assertIn(b"sfp__stor_db : Storing an event: ROOT", err)
        self.assertEqual(0, code)

    def test_quiet_arg_should_hide_debug_output(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-q", "-m", "example module", "-s", "spiderfoot.net"])
        self.assertNotIn(b"[INFO]", err)
        self.assertEqual(0, code)

    def test_run_scan_invalid_target_should_exit(self):
        invalid_target = '.'
        out, err, code = self.execute([sys.executable, "sf.py", "-s", invalid_target])
        self.assertIn(bytes(f"Could not determine target type. Invalid target: {invalid_target}", 'utf-8'), err)
        self.assertEqual(255, code)

    def test_run_scan_with_unusable_csv_delimiter_should_exit(self):
        # csv.writer takes one character, and a quote or line break would break every row
        for delimiter in ("ab", '"', "\n"):
            with self.subTest(delimiter=delimiter):
                out, err, code = self.execute([sys.executable, "sf.py", "-s", "192.0.2.1", "-m", "sfp_countryname",
                                               "-o", "csv", "-D", delimiter])
                self.assertIn(b"-D must be a single character other than a quote or a line break.", err)
                self.assertEqual(b"", out)
                self.assertEqual(255, code)

    def test_run_scan_with_modules_no_target_should_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-m", ",".join(self.default_modules)])
        self.assertIn(b"You must specify a target when running in scan mode", err)
        self.assertEqual(255, code)

    def test_run_scan_with_types_no_target_should_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-t", ",".join(self.default_types)])
        self.assertIn(b"You must specify a target when running in scan mode", err)
        self.assertEqual(255, code)

    def test_run_scan_with_invalid_module_should_run_scan_and_exit(self):
        module = "invalid module"
        out, err, code = self.execute([sys.executable, "sf.py", "-m", module, "-s", "spiderfoot.net"])
        self.assertIn(bytes(f"Failed to load module: {module}", 'utf-8'), err)
        self.assertEqual(0, code)

    def test_run_scan_with_invalid_type_should_exit(self):
        out, err, code = self.execute([sys.executable, "sf.py", "-t", "invalid type", "-s", "spiderfoot.net"])
        self.assertIn(b"Based on your criteria, no modules were enabled", err)
        self.assertEqual(255, code)

    def test_run_scan_should_run_scan_and_exit(self):
        target = "spiderfoot.net"
        out, err, code = self.execute([sys.executable, "sf.py", "-m", ",".join(self.default_modules), "-s", target])
        self.assertIn(b"Scan completed with status FINISHED", err)
        self.assertEqual(0, code)

        for module in self.default_modules:
            with self.subTest(module=module):
                self.assertIn(module.encode(), err)

        # the scan went into this test's own database, not ~/.spiderfoot's
        import sqlite3
        database = os.path.join(_ENV["SPIDERFOOT_DATA"], "spiderfoot.db")
        with sqlite3.connect(database) as conn:
            rows = conn.execute("SELECT status FROM tbl_scan_instance WHERE seed_target = ?", (target,)).fetchall()
        self.assertIn(("FINISHED",), rows)

    def test_run_scan_of_a_cryptocurrency_address_seeds_it_as_typed(self):
        # without quotes, and not taken for a username
        target = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
        out, err, code = self.execute([sys.executable, "sf.py", "-m", "sfp_cryptoaddress", "-s", target])
        self.assertIn(b"Scan completed with status FINISHED", err)
        self.assertEqual(0, code)

        import sqlite3
        database = os.path.join(_ENV["SPIDERFOOT_DATA"], "spiderfoot.db")
        with sqlite3.connect(database) as conn:
            rows = conn.execute(
                "SELECT r.type, r.data FROM tbl_scan_results r JOIN tbl_scan_instance i ON r.scan_instance_id = i.guid "
                "WHERE i.seed_target = ? AND r.module = 'SpiderFoot UI' AND r.source_event_hash = 'ROOT'",
                (target,)).fetchall()
        self.assertIn(("TRON_ADDRESS", target), rows)

    @unittest.skip("output buffering sometimes causes this test to fail")
    def test_run_scan_should_print_scan_result_and_exit(self):
        target = "spiderfoot.net"
        out, err, code = self.execute([sys.executable, "sf.py", "-m", ",".join(self.default_modules), "-s", target, "-o", "csv"])
        self.assertIn(b"Scan completed with status FINISHED", err)
        self.assertEqual(0, code)

        for module in self.default_modules:
            with self.subTest(module=module):
                self.assertIn(module.encode(), err)

        expected_output = [
            "Source,Type,Data",
            "SpiderFoot UI,Internet Name,spiderfoot.net,spiderfoot.net\n",
            "SpiderFoot UI,Domain Name,spiderfoot.net,spiderfoot.net\n",
            "sfp_countryname,Country Name,spiderfoot.net,United States\n",
        ]
        for output in expected_output:
            self.assertIn(bytes(output, 'utf-8'), out)
