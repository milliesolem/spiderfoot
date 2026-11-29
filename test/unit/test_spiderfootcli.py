# test_spiderfootcli.py
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import requests

import sfcli as sfcli_module
from sfcli import SpiderFootCli, unescape_columns


class TestSpiderFootCli(unittest.TestCase):
    """
    Test TestSpiderFootCli
    """

    def test_default(self):
        """
        Test default(self, line)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.default("")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("Unknown command", output)

    def test_default_should_ignore_comments(self):
        """
        Test default(self, line)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stdout = io_output
        result = sfcli.default("# test comment")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertEqual(None, result)
        self.assertEqual("", output)

    def test_complete_start_should_return_a_list(self):
        """
        Test complete_start(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        start = sfcli.complete_start(None, None, None, None)
        self.assertIsInstance(start, list)
        self.assertEqual([], start)

    def test_complete_find_should_return_a_list(self):
        """
        Test complete_find(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        find = sfcli.complete_find(None, None, None, None)
        self.assertIsInstance(find, list)
        self.assertEqual([], find)

    def test_complete_data_should_return_a_list(self):
        """
        Test complete_data(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        data = sfcli.complete_data(None, None, None, None)
        self.assertIsInstance(data, list)
        self.assertEqual([], data)

    def test_complete_default(self):
        """
        Test complete_default(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        # the lists do_ping caches for tab completion (instance copies: the class ones are shared)
        sfcli.modules = ["sfp_dnsresolve", "sfp_dnsbrute", "sfp_crt"]
        sfcli.types = ["INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"]

        # the option given last decides what is completed: -m modules, -t types
        default = sfcli.complete_default("", "-t -m", None, None)
        self.assertEqual(default, ["sfp_dnsresolve", "sfp_dnsbrute", "sfp_crt"])
        default = sfcli.complete_default("", "-m -t", None, None)
        self.assertEqual(default, ["INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"])

        self.assertEqual(sfcli.complete_default("sfp_dns", "start x -t INTERNET_NAME -m sfp_dns", None, None),
                         ["sfp_dnsresolve", "sfp_dnsbrute"])
        self.assertEqual(sfcli.complete_default("IP", "start x -m sfp_crt -t IP", None, None), ["IP_ADDRESS", "IPV6_ADDRESS"])
        self.assertEqual(sfcli.complete_default("IP_", "start x -m sfp_crt -t IP_", None, None), ["IP_ADDRESS"])
        self.assertEqual(sfcli.complete_default("sfp_none", "-m sfp_none", None, None), [])
        self.assertEqual(sfcli.complete_default("", "start x", None, None), [])

    def test_complete_default_invalid_text_should_return_a_string(self):
        """
        Test complete_default(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        default = sfcli.complete_default(None, "example line", None, None)
        self.assertIsInstance(default, list)
        self.assertEqual([], default)

    def test_complete_default_invalid_line_should_return_a_string(self):
        """
        Test complete_default(self, text, line, startidx, endidx)
        """
        sfcli = SpiderFootCli()
        default = sfcli.complete_default("example text", None, None, None)
        self.assertIsInstance(default, list)
        self.assertEqual([], default)

    def test_do_debug_should_toggle_debug(self):
        """
        Test do_debug(self, line)
        """
        sfcli = SpiderFootCli(self.cli_default_options)

        sfcli.do_debug(None)
        initial_debug_state = sfcli.ownopts['cli.debug']
        sfcli.do_debug(None)
        new_debug_state = sfcli.ownopts['cli.debug']

        self.assertNotEqual(initial_debug_state, new_debug_state)

    def test_do_spool_should_toggle_spool(self):
        """
        Test do_spool(self, line)
        """
        sfcli = SpiderFootCli()

        sfcli.ownopts['cli.spool_file'] = '/dev/null'

        sfcli.do_spool(None)
        initial_spool_state = sfcli.ownopts['cli.spool']
        sfcli.do_spool(None)
        new_spool_state = sfcli.ownopts['cli.spool']

        self.assertNotEqual(initial_spool_state, new_spool_state)

    def test_do_history_should_toggle_history_option(self):
        """
        Test do_history(self, line)
        """
        sfcli = SpiderFootCli(self.cli_default_options)

        sfcli.do_history("0")
        initial_history_state = sfcli.ownopts['cli.history']
        sfcli.do_history("1")
        new_history_state = sfcli.ownopts['cli.history']

        self.assertNotEqual(initial_history_state, new_history_state)

    def test_precmd_should_return_line(self):
        """
        Test precmd(self, line)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.history'] = False
        sfcli.ownopts['cli.spool'] = False

        line = "example line"

        precmd = sfcli.precmd(line)

        self.assertEqual(line, precmd)

    def _file_cli(self, **opts):
        """A CLI whose history and spool files live in a temporary directory: (cli, history file, spool file)."""
        folder = tempfile.mkdtemp(prefix="sfcli-")
        self.addCleanup(__import__('shutil').rmtree, folder, True)
        history, spool = os.path.join(folder, "history"), os.path.join(folder, "spool")
        sfcli = SpiderFootCli()
        # an instance copy: ownopts is a class attribute, shared by every instance
        sfcli.ownopts = dict(copy.deepcopy(SpiderFootCli.ownopts), **{
            "cli.history_file": history, "cli.spool_file": spool, "cli.color": False}, **opts)
        return sfcli, history, spool

    @staticmethod
    def _read(path):
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_precmd_should_print_line_to_history_file(self):
        """
        Test precmd(self, line)
        """
        sfcli, history, spool = self._file_cli(**{"cli.history": True, "cli.spool": False})

        line = "example line"

        precmd = sfcli.precmd(line)

        self.assertEqual(line, precmd)
        self.assertEqual(sfcli.precmd("scans -x"), "scans -x")
        # end of input (Ctrl-D) is no command to remember
        self.assertEqual(sfcli.precmd("EOF"), "EOF")
        self.assertEqual(self._read(history), "example line\nscans -x\n")
        self.assertIsNone(self._read(spool))

        sfcli.ownopts['cli.history'] = False
        sfcli.precmd("not remembered")
        self.assertEqual(self._read(history), "example line\nscans -x\n")

    def test_precmd_should_print_line_to_spool_file(self):
        """
        Test precmd(self, line)
        """
        sfcli, history, spool = self._file_cli(**{"cli.history": False, "cli.spool": True})

        line = "example line"

        precmd = sfcli.precmd(line)

        self.assertEqual(line, precmd)
        sfcli.precmd("EOF")
        # the spool records the session as it looked: prompt and command, EOF included
        self.assertEqual(self._read(spool), "sf> example line\nsf> EOF\n")
        self.assertIsNone(self._read(history))

    def test_dprint_should_print_if_debug_option_is_set(self):
        """
        Test dprint(self, msg, err=False, deb=False, plain=False, color=None)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.debug'] = True
        sfcli.ownopts['cli.spool'] = False

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.dprint("example output")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("example output", output)

    def test_dprint_should_not_print_unless_debug_option_is_set(self):
        """
        Test dprint(self, msg, err=False, deb=False, plain=False, color=None)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.debug'] = False
        sfcli.ownopts['cli.spool'] = False

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.dprint("example output")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("", output)

    def test_ddprint_should_print_if_debug_option_is_set(self):
        """
        Test ddprint(self, msg)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.debug'] = True
        sfcli.ownopts['cli.spool'] = False

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.ddprint("example debug output")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("example debug output", output)

    def test_ddprint_should_not_print_unless_debug_option_is_set(self):
        """
        Test ddprint(self, msg)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.debug'] = False
        sfcli.ownopts['cli.spool'] = False

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.ddprint("example debug output")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertEqual("", output)

    def test_edprint_should_print_error_regardless_of_debug_option(self):
        """
        Test edprint(self, msg)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.debug'] = False
        sfcli.ownopts['cli.spool'] = False

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.edprint("example debug output")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("example debug output", output)

    def test_pretty_should_return_a_string(self):
        """
        Test pretty(self, data, titlemap=None)
        """
        sfcli = SpiderFootCli()

        invalid_types = [None, "", list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                pretty = sfcli.pretty(invalid_type)
                self.assertEqual("", pretty)

    def test_request_invalid_url_should_return_none(self):
        """
        Test request(self, url, post=None)
        """
        sfcli = SpiderFootCli()

        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                result = sfcli.request(invalid_type)
                self.assertEqual(None, result)

    def test_emptyline_should_return_none(self):
        """
        Test emptyline(self)
        """
        sfcli = SpiderFootCli()
        emptyline = sfcli.emptyline()
        self.assertEqual(None, emptyline)

    def test_completedefault_should_return_empty_list(self):
        """
        Test completedefault(self, text, line, begidx, endidx)
        """
        sfcli = SpiderFootCli()
        completedefault = sfcli.completedefault(None, None, None, None)
        self.assertIsInstance(completedefault, list)
        self.assertEqual([], completedefault)

    def test_myparseline_should_return_a_list_of_two_lists(self):
        """
        Test myparseline(self, cmdline, replace=True)
        """
        sfcli = SpiderFootCli()
        parsed_line = sfcli.myparseline(None)

        self.assertEqual(len(parsed_line), 2)
        self.assertIsInstance(parsed_line, list)
        self.assertIsInstance(parsed_line[0], list)
        self.assertIsInstance(parsed_line[1], list)

        parsed_line = sfcli.myparseline("")

        self.assertEqual(len(parsed_line), 2)
        self.assertIsInstance(parsed_line, list)
        self.assertIsInstance(parsed_line[0], list)
        self.assertIsInstance(parsed_line[1], list)

    def test_send_output(self):
        """
        Test send_output(self, data, cmd, titles=None, total=True, raw=False)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.send_output("{}", "", raw=True)
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("Total records: 0", output)

        sfcli, _, _ = self._file_cli()
        rows = json.dumps([["alpha.example.com", "INTERNET_NAME"], ["192.0.2.1", "IP_ADDRESS"], ["beta.example.com", "INTERNET_NAME"]])
        titles = {"0": "Data", "1": "Type"}

        def shown(data, cmd, **kwargs):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sfcli.send_output(data, cmd, **kwargs)
            return out.getvalue()

        # a table with the titles asked for, then the count
        table = shown(rows, "data x", titles=titles)
        lines = table.splitlines()
        self.assertEqual(lines[0].split(), ["Data", "Type"])
        self.assertEqual([[cell.strip() for cell in line.split("|")] for line in lines[2:5]],
                         [["alpha.example.com", "INTERNET_NAME"], ["192.0.2.1", "IP_ADDRESS"], ["beta.example.com", "INTERNET_NAME"]])
        self.assertIn("Total records: 3", table)
        self.assertNotIn("Total records", shown(rows, "data x", titles=titles, total=False))
        # the json output format, raw data as it came
        sfcli.ownopts["cli.output"] = "json"
        self.assertEqual(json.loads(shown(rows, "data x", total=False)), json.loads(rows))
        sfcli.ownopts["cli.output"] = "pretty"
        self.assertEqual(shown("<raw text>", "data x", raw=True, total=False), "<raw text>\n")
        # pipes: grep keeps matching lines, top the first n
        grepped = shown(rows, "data x | grep beta", titles=titles)
        self.assertIn("beta.example.com", grepped)
        self.assertNotIn("alpha.example.com", grepped)
        self.assertEqual(shown(rows, "data x | top 1", titles=titles).split(), ["Data", "Type"])
        self.assertIn("Unrecognised pipe command.", shown(rows, "data x | nope", titles=titles))
        self.assertIn("Unable to parse data from server", shown("not json", "data x"))

    # ------------------------------------------------------------------
    # Commands against a server mocked with responses: no test connects to
    # a real SpiderFoot (cli.server_baseurl's default, 127.0.0.1:5001, is
    # where a developer's own server listens). self.cli_default_options
    # (test/conftest.py) points at the mocked host too.

    BASE = "http://sfcli.test:5001"

    def test_the_test_cli_options_point_at_the_mocked_host(self):
        """A CLI test built from cli_default_options that forgets to mock must not reach a developer's own SpiderFoot."""
        import responses
        self.assertEqual(self.cli_default_options["cli.server_baseurl"], self.BASE)
        sfcli = SpiderFootCli()
        sfcli.ownopts = dict(copy.deepcopy(self.cli_default_options), **{"cli.color": False, "cli.history": False})
        sfcli.modules, sfcli.types = [], []
        out, calls, _ = self._against_server("ping", "", [
            (responses.GET, "/ping", ["SUCCESS", sfcli.version], 200),
            (responses.GET, "/modules", [], 200),
            (responses.GET, "/eventtypes", [], 200),
        ], sfcli)
        self.assertIn(f"Server {self.BASE} responding.", out)
        self.assertEqual([c.url for c in calls], [self.BASE + "/ping", self.BASE + "/modules", self.BASE + "/eventtypes"])

    def _mocked_cli(self):
        sfcli = SpiderFootCli()
        # an instance copy: ownopts is a class attribute, shared by every instance
        sfcli.ownopts = dict(copy.deepcopy(SpiderFootCli.ownopts), **{
            "cli.server_baseurl": self.BASE, "cli.color": False, "cli.history": False, "cli.spool": False})
        sfcli.modules, sfcli.types = [], []
        return sfcli

    def _against_server(self, command, line, routes=(), sfcli=None):
        """Run do_<command>(line) against the mocked server: (stdout, requests made, cli)."""
        import responses
        sfcli = sfcli or self._mocked_cli()
        out = io.StringIO()
        with responses.RequestsMock(assert_all_requests_are_fired=True) as rsps, contextlib.redirect_stdout(out):
            for method, path, body, status in routes:
                rsps.add(method, self.BASE + path, json=body, status=status)
            getattr(sfcli, f"do_{command}")(line)
            calls = [call.request for call in rsps.calls]
        return out.getvalue(), calls, sfcli

    @staticmethod
    def _form(request):
        from urllib.parse import parse_qs
        return {k: v[0] for k, v in parse_qs(request.body or "").items()}

    @staticmethod
    def _query(request):
        from urllib.parse import parse_qs, urlsplit
        return {k: v[0] for k, v in parse_qs(urlsplit(request.url).query).items()}

    def test_do_query(self):
        """
        Test do_query(self, line)
        """
        import responses
        rows = [{"name": "scan one"}, {"name": "scan two"}]
        out, calls, _ = self._against_server("query", "SELECT name FROM tbl_scan_instance",
                                             [(responses.POST, "/query", rows, 200)])
        self.assertEqual(self._form(calls[0]), {"query": "SELECT name FROM tbl_scan_instance"})
        self.assertIn("scan one", out)
        self.assertIn("scan two", out)
        self.assertIn("Total records: 2", out)
        # nothing is sent without a query
        out, calls, _ = self._against_server("query", "")
        self.assertEqual(calls, [])
        self.assertIn("Invalid syntax.", out)

    def test_do_ping(self):
        """
        Test do_ping(self, line)
        """
        import responses
        sfcli = self._mocked_cli()
        out, calls, sfcli = self._against_server("ping", "", [
            (responses.GET, "/ping", ["SUCCESS", sfcli.version], 200),
            (responses.GET, "/modules", [{"name": "sfp_dnsresolve", "descr": "DNS"}], 200),
            (responses.GET, "/eventtypes", [["INTERNET_NAME", "Internet Name"]], 200),
        ], sfcli)
        self.assertIn(f"Server {self.BASE} responding.", out)
        self.assertNotIn("not the same", out)
        # the modules and types are cached for tab completion
        self.assertEqual(sfcli.modules, ["sfp_dnsresolve"])
        self.assertEqual(sfcli.types, ["INTERNET_NAME"])
        self.assertEqual(calls[0].headers["Accept"], "application/json")

        out, _, _ = self._against_server("ping", "", [
            (responses.GET, "/ping", ["SUCCESS", "0.0.1"], 200),
            (responses.GET, "/modules", [], 200),
            (responses.GET, "/eventtypes", [], 200),
        ])
        self.assertIn("Server and CLI version are not the same (0.0.1", out)

    def test_do_modules(self):
        """
        Test do_modules(self, line, cacheonly=False)
        """
        import responses
        out, _, _ = self._against_server("modules", "", [(responses.GET, "/modules", [
            {"name": "sfp_dnsresolve", "descr": "Resolves hosts and IP addresses."},
            {"name": "sfp_crt", "descr": "Certificate transparency."}], 200)])
        self.assertIn("Module name", out)
        self.assertIn("sfp_dnsresolve", out)
        self.assertIn("Certificate transparency.", out)
        self.assertIn("Total records: 2", out)

    def test_do_types(self):
        """
        Test do_types(self, line, cacheonly=False)
        """
        import responses
        out, _, _ = self._against_server("types", "", [(responses.GET, "/eventtypes", [
            ["Internet Name", "INTERNET_NAME"], ["IP Address", "IP_ADDRESS"]], 200)])
        self.assertIn("Element name", out)
        self.assertIn("INTERNET_NAME", out)
        self.assertIn("IP Address", out)

    @unittest.skip("todo: do_load is not implemented in sfcli (it is a stub)")
    def test_do_load(self):
        """
        Test do_load(self, line)
        """
        sfcli = self._mocked_cli()
        sfcli.do_load(None)

    def _scanopts(self):
        return {"meta": ["my scan", "example.com", "2026-11-29 10:00:00", "2026-11-29 10:00:01",
                         "2026-11-29 10:05:00", "FINISHED"],
                "config": {"_modulesenabled": "sfp__stor_db,sfp_shodan", "sfp_shodan:api_key": "(set)",
                           "sfp_searxng:url": "https://•••@searx.example.org"},
                "masked": {"sfp_shodan:api_key": "set", "sfp_searxng:url": "url"},
                "configdesc": {}}

    def test_do_scaninfo(self):
        """
        Test do_scaninfo(self, line)
        """
        import responses
        out, calls, _ = self._against_server("scaninfo", "ABCD1234", [(responses.GET, "/scanopts", self._scanopts(), 200)])
        self.assertEqual(self._query(calls[0]), {"id": "ABCD1234"})
        for line in ("Name: my scan", "ID: ABCD1234", "Target: example.com", "Status: FINISHED"):
            self.assertIn(line, out)
        self.assertNotIn("Configuration:", out)

        # -c shows the configuration as the server sends it: secrets masked
        out, _, _ = self._against_server("scaninfo", "ABCD1234 -c", [(responses.GET, "/scanopts", self._scanopts(), 200)])
        self.assertIn("Configuration:", out)
        self.assertIn("  sfp_shodan:api_key = (set)", out)
        self.assertIn("  sfp_searxng:url = https://•••@searx.example.org", out)

        out, _, _ = self._against_server("scaninfo", "NOSUCH", [(responses.GET, "/scanopts", {}, 200)])
        self.assertIn("No such scan exists.", out)
        out, calls, _ = self._against_server("scaninfo", "")
        self.assertEqual(calls, [])
        self.assertIn("Invalid syntax.", out)

    def test_do_scans(self):
        """
        Test do_scans(self, line)
        """
        import responses
        rows = [["ABCD1234", "my scan", "example.com", "2026-11-29 10:00:00", "2026-11-29 10:00:01",
                 "2026-11-29 10:05:00", "FINISHED", 42, {}, "dead"]]
        out, _, _ = self._against_server("scans", "", [(responses.GET, "/scanlist", rows, 200)])
        for text in ("ABCD1234", "example.com", "FINISHED", "42", "Total Elements"):
            self.assertIn(text, out)
        self.assertNotIn("my scan", out)  # the name only in the extended view
        out, _, _ = self._against_server("scans", "-x", [(responses.GET, "/scanlist", rows, 200)])
        self.assertIn("my scan", out)
        out, _, _ = self._against_server("scans", "", [(responses.GET, "/scanlist", [], 200)])
        self.assertIn("No scans exist.", out)

    def _result_rows(self):
        # lastseen, data, source data, module, confidence, visibility, risk, hash, fp, parent fp, type
        return [["2026-11-29 10:01:00", "www.example.com", "example.com", "sfp_dnsresolve", 100, 100, 0,
                 "hash1", 0, 0, "INTERNET_NAME"],
                ["2026-11-29 10:01:01", "Conan O&#x27;Brien", "example.com", "sfp_names", 100, 100, 0,
                 "hash2", 0, 0, "HUMAN_NAME"]]

    def test_do_data(self):
        """
        Test do_data(self, line)
        """
        import responses
        out, calls, _ = self._against_server("data", "ABCD1234", [(responses.POST, "/scaneventresults", self._result_rows(), 200)])
        self.assertEqual(self._form(calls[0]), {"id": "ABCD1234", "eventType": "ALL"})
        self.assertIn("www.example.com", out)
        self.assertIn("Conan O'Brien", out)  # the server HTML-escapes; the CLI shows the value
        self.assertNotIn("&#x27;", out)

        out, calls, _ = self._against_server("data", "ABCD1234 -t INTERNET_NAME -u", [
            (responses.POST, "/scaneventresultsunique", [["www.example.com", "INTERNET_NAME", 1]], 200)])
        self.assertEqual(self._form(calls[0]), {"id": "ABCD1234", "eventType": "INTERNET_NAME"})
        self.assertIn("www.example.com", out)
        out, _, _ = self._against_server("data", "ABCD1234", [(responses.POST, "/scaneventresults", [], 200)])
        self.assertIn("No results.", out)

    def test_do_export(self):
        """
        Test do_export(self, line)
        """
        import responses
        csv_text = 'Scan Name,Updated,Type,Module,Source,F/P,Data\r\nmy scan,2026-11-29,INTERNET_NAME,sfp_dnsresolve,example.com,0,"\'=1+1"\r\n'
        folder = tempfile.mkdtemp(prefix="sfcli-export-")
        self.addCleanup(__import__("shutil").rmtree, folder, True)
        path = os.path.join(folder, "export.csv")
        with responses.RequestsMock() as rsps, contextlib.redirect_stdout(io.StringIO()) as out:
            rsps.add(responses.POST, self.BASE + "/scaneventresultexportmulti", body=csv_text, status=200)
            self._mocked_cli().do_export(f"ABCD1234 -t csv -f {path}")
            self.assertEqual(self._form(rsps.calls[0].request), {"ids": "ABCD1234"})
        self.assertIn(f"Wrote scan ABCD1234 data to {path}", out.getvalue())
        with open(path, encoding="utf-8", newline="") as fp:
            self.assertEqual(fp.read(), csv_text)

        rows = [{"data": "www.example.com"}]
        out, calls, _ = self._against_server("export", "ABCD1234 -t json",
                                             [(responses.POST, "/scanexportjsonmulti", rows, 200)])
        self.assertIn("www.example.com", out)
        out, calls, _ = self._against_server("export", "ABCD1234 -t pdf")
        self.assertEqual(calls, [])
        self.assertIn("Invalid export format: pdf", out)

    def test_do_logs(self):
        """
        Test do_logs(self, line)
        """
        import responses
        rows = [[1764410400000, "INFO", "SpiderFoot", "Scan [ABCD1234] for &#x27;example.com&#x27; initiated.", 1]]
        out, calls, _ = self._against_server("logs", "ABCD1234 -l 5", [(responses.POST, "/scanlog", rows, 200)])
        self.assertEqual(self._form(calls[0]), {"id": "ABCD1234", "limit": "5"})
        self.assertIn("Scan [ABCD1234] for 'example.com' initiated.", out)
        out, calls, _ = self._against_server("logs", "ABCD1234 -l many")
        self.assertEqual(calls, [])
        self.assertIn("Invalid result count: many", out)

    def test_do_start(self):
        """
        Test do_start(self, line)
        """
        import responses
        started = [(responses.POST, "/startscan", ["SUCCESS", "ABCD1234"], 200)]
        out, calls, _ = self._against_server("start", 'example.com -m sfp_dnsresolve,sfp_crt -n "my scan"', started)
        self.assertEqual(self._form(calls[0]), {"scanname": "my scan", "scantarget": "example.com",
                                                "modulelist": "sfp_dnsresolve,sfp_crt"})
        self.assertEqual(calls[0].headers["Accept"], "application/json")
        self.assertIn("Successfully initiated scan.", out)
        self.assertIn("Scan ID: ABCD1234", out)

        refused = [(responses.POST, "/startscan", ["ERROR", "Incorrect usage: no modules specified for scan."], 200)]
        out, _, _ = self._against_server("start", "example.com -u passive", refused)
        self.assertIn("Unable to start scan: Incorrect usage", out)
        out, calls, _ = self._against_server("start", "example.com -x y")
        self.assertEqual(calls, [])
        self.assertIn("Invalid syntax.", out)

    def test_do_stop(self):
        """
        Test do_stop(self, line)
        """
        import responses
        out, calls, _ = self._against_server("stop", "ABCD1234", [(responses.GET, "/stopscan", "", 200)])
        self.assertEqual(self._query(calls[0]), {"id": "ABCD1234"})
        self.assertIn("Successfully requested scan ABCD1234 to stop.", out)

        refused = {"error": {"http_status": "400", "message": "Scan ABCD1234 has already finished."}}
        out, _, _ = self._against_server("stop", "ABCD1234", [(responses.GET, "/stopscan", refused, 400)])
        self.assertIn("Server refused the request (HTTP 400): Scan ABCD1234 has already finished.", out)
        self.assertNotIn("Successfully", out)
        out, calls, _ = self._against_server("stop", "")
        self.assertEqual(calls, [])
        self.assertIn("Invalid syntax.", out)

    def test_do_search(self):
        """
        Test do_search(self, line)
        """
        import responses
        rows = [["2026-11-29 10:01:00", "&lt;b&gt;www&lt;/b&gt;.example.com", "example.com", "sfp_dnsresolve"]]
        out, calls, _ = self._against_server("search", "www -s ABCD1234", [(responses.POST, "/search", rows, 200)])
        self.assertEqual(self._form(calls[0]), {"value": "www", "id": "ABCD1234"})
        self.assertIn("<b>www</b>.example.com", out)

    def test_do_find(self):
        """
        Test do_find(self, line)
        """
        import responses
        rows = [["2026-11-29 10:01:00", "<SFURL>https://www.example.com/</SFURL>", "example.com", "sfp_spider"]]
        out, calls, _ = self._against_server("find", "/example/ -t LINKED_URL_INTERNAL -x", [(responses.POST, "/search", rows, 200)])
        self.assertEqual(self._form(calls[0]), {"value": "/example/", "eventType": "LINKED_URL_INTERNAL"})
        self.assertIn("https://www.example.com/", out)
        self.assertNotIn("SFURL", out)
        self.assertIn("Source Data", out)
        out, _, _ = self._against_server("find", "nothing", [(responses.POST, "/search", [], 200)])
        self.assertIn("No results found.", out)

    def test_do_summary(self):
        """
        Test do_summary(self, line)
        """
        import responses
        rows = [["INTERNET_NAME", "Internet Name", "2026-11-29 10:01:00", 12, 7, "FINISHED"]]
        out, calls, _ = self._against_server("summary", "ABCD1234", [(responses.GET, "/scansummary", rows, 200)])
        self.assertEqual(self._query(calls[0]), {"id": "ABCD1234", "by": "type"})
        for text in ("INTERNET_NAME", "Internet Name", "12", "7", "Unique"):
            self.assertIn(text, out)
        out, _, _ = self._against_server("summary", "ABCD1234 -t", [(responses.GET, "/scansummary", rows, 200)])
        self.assertIn("INTERNET_NAME", out)
        self.assertNotIn("Internet Name", out)

    def test_do_delete(self):
        """
        Test do_delete(self, line)
        """
        import responses
        out, calls, _ = self._against_server("delete", "ABCD1234", [(responses.GET, "/scandelete", "", 200)])
        self.assertEqual(self._query(calls[0]), {"id": "ABCD1234"})
        self.assertIn("Successfully deleted scan ABCD1234.", out)
        out, calls, _ = self._against_server("delete", "ABCD1234 --force", [(responses.GET, "/scandelete", "", 200)])
        self.assertEqual(self._query(calls[0]), {"id": "ABCD1234", "force": "1"})
        self.assertIn("Successfully deleted scan ABCD1234 (forced).", out)
        refused = {"error": {"http_status": "400", "message": "Scan ABCD1234 is RUNNING. You cannot delete a scan that has not ended: stop it first."}}
        out, _, _ = self._against_server("delete", "ABCD1234", [(responses.GET, "/scandelete", refused, 400)])
        self.assertIn("Server refused the request (HTTP 400): Scan ABCD1234 is RUNNING.", out)
        out, calls, _ = self._against_server("delete", "A B")
        self.assertEqual(calls, [])
        self.assertIn("Invalid syntax.", out)

    def test_print_topic(self):
        """
        Test print_topics(self, header, cmds, cmdlen, maxcol)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.print_topics(None, "help", None, None)
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("Command", output)
        self.assertIn("Description", output)

        # one row per command, with its description, and no record count
        rows = dict(tuple(cell.strip() for cell in line.split("|", 1)) for line in output.splitlines()[2:] if "|" in line)
        self.assertEqual(rows["help [command]"], "This help output.")
        self.assertEqual(rows["find"], "Search for data within scan results.")
        self.assertEqual(rows["delete"], "Delete a scan (--force: one SpiderFoot cannot tell is still running).")
        self.assertNotIn("Total records", output)

        # cmd.Cmd also calls it for the "undocumented" and "miscellaneous" lists, empty here
        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.print_topics(None, [], None, None)
        sys.stdout = sys.__stdout__
        self.assertEqual(io_output.getvalue(), "")

    def test_do_set_should_set_option(self):
        """
        Test do_set(self, line)
        """
        sfcli = SpiderFootCli()
        sfcli.ownopts['cli.test_opt'] = None

        sfcli.do_set('cli.test_opt = "test value"')
        new_test_opt = sfcli.ownopts['cli.test_opt']

        self.assertEqual(new_test_opt, 'test value')

    def test_do_shell(self):
        """
        Test do_shell(self, line)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stdout = io_output
        sfcli.do_shell("")
        sys.stdout = sys.__stdout__
        output = io_output.getvalue()

        self.assertIn("Running shell command:", output)

    def test_do_clear(self):
        """
        Test do_clear(self, line)
        """
        sfcli = SpiderFootCli()

        io_output = io.StringIO()
        sys.stderr = io_output
        sfcli.do_clear(None)
        sys.stderr = sys.__stderr__
        output = io_output.getvalue()

        self.assertEqual("\x1b[2J\x1b[H", output)

    def test_do_exit(self):
        """
        Test do_exit(self, line)
        """
        sfcli = SpiderFootCli()
        do_exit = sfcli.do_exit(None)
        self.assertTrue(do_exit)

    def test_do_eof(self):
        """
        Test do_EOF(self, line)
        """
        sfcli = SpiderFootCli()
        do_eof = sfcli.do_EOF(None)
        self.assertTrue(do_eof)

    # ------------------------------------------------------------------
    # Server answers: error messages, stop, delete; commands from a file

    @staticmethod
    def _response(status, payload):
        r = requests.models.Response()
        r.status_code = status
        r._content = json.dumps(payload).encode()
        r.headers['Content-Type'] = 'application/json'
        r.url = 'http://127.0.0.1:5001/x'
        return r

    def _run(self, call):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = call()
        return result, out.getvalue()

    def test_request_shows_the_servers_error_message(self):
        sfcli = SpiderFootCli()
        answer = self._response(400, {"error": {"http_status": "400", "message": "Scan ABC has already finished."}})
        with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
            result, out = self._run(lambda: sfcli.request("http://127.0.0.1:5001/stopscan?id=ABC"))
        self.assertIsNone(result)
        self.assertIn("Scan ABC has already finished.", out)
        self.assertIn("HTTP 400", out)

    def test_request_without_an_error_message_reports_the_status(self):
        sfcli = SpiderFootCli()
        answer = self._response(500, ["not", "an", "error object"])
        with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
            result, out = self._run(lambda: sfcli.request("http://127.0.0.1:5001/x"))
        self.assertIsNone(result)
        self.assertIn("Failed communicating with server: 500", out)

    def test_do_stop_reports_success_with_the_scan_id(self):
        sfcli = SpiderFootCli()
        with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")) as get:
            _, out = self._run(lambda: sfcli.do_stop("ABC123"))
        self.assertTrue(get.call_args[0][0].endswith("/stopscan?id=ABC123"))
        self.assertIn("Successfully requested scan ABC123 to stop.", out)
        self.assertNotIn("built-in", out)

    def test_do_stop_shows_why_a_scan_cannot_be_stopped(self):
        sfcli = SpiderFootCli()
        answer = self._response(400, {"error": {"http_status": "400", "message": "Scan ABC123 has already finished."}})
        with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
            _, out = self._run(lambda: sfcli.do_stop("ABC123"))
        self.assertIn("Scan ABC123 has already finished.", out)
        self.assertNotIn("Successfully", out)

    def test_do_delete_only_reports_success_when_the_server_agrees(self):
        sfcli = SpiderFootCli()
        answer = self._response(400, {"error": {"http_status": "400", "message": "Scan ABC123 is RUNNING. You cannot delete running scans."}})
        with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
            _, out = self._run(lambda: sfcli.do_delete("ABC123"))
        self.assertIn("You cannot delete running scans.", out)
        self.assertNotIn("Successfully", out)
        with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")):
            _, out = self._run(lambda: sfcli.do_delete("ABC123"))
        self.assertIn("Successfully deleted scan ABC123.", out)

    def test_do_start_sends_the_target_as_typed(self):
        sfcli = SpiderFootCli()
        with mock.patch.object(sfcli_module.requests, 'post', return_value=self._response(200, ["SUCCESS", "NEWSCAN"])) as post:
            _, out = self._run(lambda: sfcli.do_start('"\\"Conan O\'Brien\\"" -m sfp_names -n "O\'Brien <scan>"'))
        self.assertEqual(post.call_args.kwargs['data']['scantarget'], '"Conan O\'Brien"')
        self.assertEqual(post.call_args.kwargs['data']['scanname'], "O'Brien <scan>")
        self.assertIn("Scan ID: NEWSCAN", out)

    def test_main_runs_the_commands_from_a_file(self):
        """Regression: -e FILE passed the file's text to cmd.Cmd as stdin, which has no readline()."""
        saved = copy.deepcopy(SpiderFootCli.ownopts)
        self.addCleanup(lambda: (SpiderFootCli.ownopts.clear(), SpiderFootCli.ownopts.update(saved)))
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False, encoding='utf-8') as f:
            f.write("set cli.color = 0\nhelp stop\nstop ABC123\n")
        self.addCleanup(os.unlink, f.name)
        opened = []
        real_open = open

        def tracking_open(*args, **kwargs):
            handle = real_open(*args, **kwargs)
            if args and args[0] == f.name:
                opened.append(handle)
            return handle

        with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")), \
                mock.patch('builtins.open', tracking_open), \
                self.assertRaises(SystemExit) as exited:
            _, out = self._run(lambda: sfcli_module.main(["-n", "-e", f.name]))
        self.assertEqual(exited.exception.code, 0)
        self.assertEqual(len(opened), 1)
        self.assertTrue(opened[0].closed)

    def test_main_runs_commands_from_a_file_and_prints_their_output(self):
        saved = copy.deepcopy(SpiderFootCli.ownopts)
        self.addCleanup(lambda: (SpiderFootCli.ownopts.clear(), SpiderFootCli.ownopts.update(saved)))
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False, encoding='utf-8') as f:
            f.write("help stop\nstop ABC123\n")
        self.addCleanup(os.unlink, f.name)
        out = io.StringIO()
        with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            sfcli_module.main(["-n", "-k", "-e", f.name])
        self.assertIn("Abort the running scan with scan ID", out.getvalue())
        self.assertIn("Successfully requested scan ABC123 to stop.", out.getvalue())

    def test_main_reports_a_missing_command_file(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as exited:
            sfcli_module.main(["-n", "-e", "/nonexistent/sfcli-commands.txt"])
        self.assertEqual(exited.exception.code, -1)
        self.assertIn("Unable to open /nonexistent/sfcli-commands.txt", out.getvalue())

    def test_unescape_columns_decodes_what_the_server_escaped(self):
        rows = [["2026-11-29", "Conan O&#x27;Brien &lt;b&gt; &amp;amp; &copy;", "src &quot;x&quot;", "sfp_x"], "odd", [1]]
        self.assertEqual(json.loads(unescape_columns(json.dumps(rows), (1, 2))),
                         [["2026-11-29", "Conan O'Brien <b> &amp; &copy;", 'src "x"', "sfp_x"], "odd", [1]])
        self.assertEqual(unescape_columns("not json", (0,)), "not json")
        self.assertEqual(unescape_columns('{"a": 1}', (0,)), '{"a": 1}')

    def test_do_data_shows_values_as_text(self):
        sfcli = SpiderFootCli()
        sfcli.ownopts = dict(sfcli.ownopts, **{"cli.color": False})
        rows = [["Conan O&#x27;Brien", "HUMAN_NAME", 1], ["&lt;SFURL&gt;https://x.example/a&lt;/SFURL&gt;", "LINKED_URL", 1]]
        with mock.patch.object(sfcli_module.requests, 'post', return_value=self._response(200, rows)):
            _, out = self._run(lambda: sfcli.do_data("ABC123 -u"))
        self.assertIn("Conan O'Brien", out)
        self.assertIn("https://x.example/a", out)
        self.assertNotIn("&#x27;", out)
        self.assertNotIn("SFURL", out)

    # ------------------------------------------------------------------
    # -k: no ANSI escape codes at all

    def _cli(self, color):
        sfcli = SpiderFootCli()
        sfcli.ownopts = dict(sfcli.ownopts, **{"cli.color": color, "cli.debug": True, "cli.silent": False, "cli.spool": False})
        return sfcli

    def test_dprint_without_color_prints_no_escape_codes(self):
        sfcli = self._cli(False)
        for call in (lambda: sfcli.dprint("plain message"), lambda: sfcli.edprint("an error"),
                     lambda: sfcli.ddprint("debug line"), lambda: sfcli.dprint("logo", plain=True, color=sfcli_module.bcolors.GREYBLUE),
                     lambda: sfcli.dprint("raw", plain=True)):
            _, out = self._run(call)
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\033", out)
        self.assertEqual(self._run(lambda: sfcli.dprint("plain message"))[1], "[*] plain message\n")
        self.assertEqual(self._run(lambda: sfcli.edprint("an error"))[1], "[!] an error\n")
        self.assertEqual(self._run(lambda: sfcli.ddprint("debug line"))[1], "[+] debug line\n")

    def test_dprint_with_color_still_colors(self):
        sfcli = self._cli(True)
        _, out = self._run(lambda: sfcli.edprint("an error"))
        self.assertIn(sfcli_module.bcolors.BOLD, out)
        self.assertIn(sfcli_module.bcolors.DARKRED, out)

    def test_main_with_k_prints_the_banner_without_escape_codes(self):
        saved = copy.deepcopy(SpiderFootCli.ownopts)
        self.addCleanup(lambda: (SpiderFootCli.ownopts.clear(), SpiderFootCli.ownopts.update(saved)))
        out = io.StringIO()
        with mock.patch.object(sfcli_module.os, 'isatty', return_value=True), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as exited:
            sfcli_module.main(["-k", "-b", "-n"])
        self.assertEqual(exited.exception.code, 0)
        self.assertIn("Version", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())

    def test_do_delete_force_asks_the_server_to_force_the_deletion(self):
        sfcli = self._cli(False)
        for line in ("ABC123 --force", "--force ABC123", "ABC123 -f"):
            with self.subTest(line=line):
                with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")) as get:
                    _, out = self._run(lambda line=line: sfcli.do_delete(line))
                self.assertTrue(get.call_args[0][0].endswith("/scandelete?id=ABC123&force=1"))
                self.assertIn("Successfully deleted scan ABC123 (forced).", out)
        with mock.patch.object(sfcli_module.requests, 'get', return_value=self._response(200, "")) as get:
            _, out = self._run(lambda: sfcli.do_delete("ABC123"))
        self.assertTrue(get.call_args[0][0].endswith("/scandelete?id=ABC123"))
        self.assertNotIn("forced", out)
        for line in ("--force", "ABC123 DEF456", ""):
            with self.subTest(line=line):
                with mock.patch.object(sfcli_module.requests, 'get') as get:
                    _, out = self._run(lambda line=line: sfcli.do_delete(line))
                get.assert_not_called()
                self.assertIn("Invalid syntax.", out)

    def test_do_delete_force_passes_the_refusal_of_a_live_scan_on(self):
        sfcli = self._cli(False)
        message = ("Scan ABC123 is RUNNING and its scanner process is running, so it cannot be deleted, "
                   "not even with force: stop it first.")
        answer = self._response(400, {"error": {"http_status": "400", "message": message}})
        with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
            _, out = self._run(lambda: sfcli.do_delete("ABC123 --force"))
        self.assertIn(message, out)
        self.assertNotIn("Successfully", out)

    def test_do_delete_passes_the_refusal_of_a_scan_that_has_not_ended_on(self):
        sfcli = self._cli(False)
        for message in ("Scan ABC123 is RUNNING. You cannot delete a scan that has not ended: stop it first.",
                        "Scan ABC123 is stopping. You can delete it once it has stopped."):
            answer = self._response(400, {"error": {"http_status": "400", "message": message}})
            with mock.patch.object(sfcli_module.requests, 'get', return_value=answer):
                _, out = self._run(lambda: sfcli.do_delete("ABC123"))
            self.assertIn(message, out)
            self.assertNotIn("Successfully", out)
