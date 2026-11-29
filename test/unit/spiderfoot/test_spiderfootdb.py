# test_spiderfootdb.py
import os
import re
import shutil
import tempfile
import time
import unittest

from spiderfoot import SpiderFootDb, SpiderFootEvent


class TestSpiderFootDb(unittest.TestCase):
    """
    Test SpiderFootDb
    """

    def test_init_argument_opts_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, opts, init=False)
        """
        invalid_types = [None, "", list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootDb(invalid_type)

    def test_init_argument_opts_with_empty_value_should_raise_ValueError(self):
        """
        Test __init__(self, opts, init=False)
        """
        with self.assertRaises(ValueError):
            SpiderFootDb(dict())

    def test_init_argument_opts_with_empty_key___database_value_should_raise_ValueError(self):
        """
        Test __init__(self, opts, init=False)
        """
        with self.assertRaises(ValueError):
            opts = dict()
            opts['__database'] = None
            SpiderFootDb(opts)

    def test_init_should_create_SpiderFootDb_object(self):
        """
        Test __init__(self, opts, init=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        self.assertIsInstance(sfdb, SpiderFootDb)

    def test_create_should_create_database_schema(self):
        """
        Test create(self)
        """
        folder = tempfile.mkdtemp(prefix="sfdb-create-")
        self.addCleanup(shutil.rmtree, folder, True)
        sfdb = SpiderFootDb({'__database': os.path.join(folder, "fresh.db")})
        self.addCleanup(sfdb.close)

        def schema():
            return set(sfdb.dbh.execute("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall())

        def event_types():
            return sorted(row[0] for row in sfdb.dbh.execute("SELECT event FROM tbl_event_types").fetchall())

        # every table and index of createSchemaQueries, and every event type, in WAL mode
        expected = {(kind.lower(), name) for query in SpiderFootDb.createSchemaQueries
                    for kind, name in re.findall(r"CREATE (TABLE|INDEX) (\w+)", query)}
        self.assertEqual(len(expected), len([q for q in SpiderFootDb.createSchemaQueries if q.startswith("CREATE")]))
        self.assertEqual(schema(), expected)
        self.assertEqual(sfdb.dbh.execute("PRAGMA journal_mode").fetchone()[0], "wal")
        self.assertEqual(event_types(), sorted(row[0] for row in SpiderFootDb.eventDetails))

        # a schema that is there already is not created twice
        with self.assertRaises(IOError):
            sfdb.create()

        # on an empty database it creates all of it
        for kind, name in schema():
            if kind == "table":
                sfdb.dbh.execute(f"DROP TABLE {name}")
        sfdb.conn.commit()
        self.assertEqual(schema(), set())
        sfdb.create()
        self.assertEqual(schema(), expected)
        self.assertEqual(event_types(), sorted(row[0] for row in SpiderFootDb.eventDetails))

    def test_close_should_close_database_connection(self):
        """
        Test close(self)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        sfdb.close()

    def test_search_should_return_a_list(self):
        """
        Test search(self, criteria, filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        criteria = {
            'scan_id': "example scan id",
            'type': "example type",
            'value': "example value",
            'regex': "example regex"
        }

        search_results = sfdb.search(criteria, False)
        self.assertIsInstance(search_results, list)
        self.assertFalse(search_results)

    def test_search_by_regex_works_on_the_connection_that_creates_the_database(self):
        """Regression: REGEXP was only registered on connections that found an
        existing schema, so the first SpiderFootDb on a brand-new database file
        failed every regex search with 'no such function: REGEXP'."""
        folder = tempfile.mkdtemp(prefix="sfdb-regexp-")
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "fresh.db")
        self.assertFalse(os.path.exists(path))

        sfdb = SpiderFootDb({'__database': path}, init=True)
        self.addCleanup(sfdb.close)
        sfdb.scanInstanceCreate("fresh scan", "fresh", "spiderfoot.net")
        root = SpiderFootEvent("ROOT", "spiderfoot.net", "", None)
        sfdb.scanEventStore("fresh scan", root)
        sfdb.scanEventStore("fresh scan", SpiderFootEvent("INTERNET_NAME", "www.spiderfoot.net", "sfp_test", root))

        rows = sfdb.search({'scan_id': "fresh scan", 'regex': r"^www\.spider"})
        self.assertEqual([row[1] for row in rows], ["www.spiderfoot.net"])
        self.assertEqual(sfdb.search({'scan_id': "fresh scan", 'regex': r"^nomatch"}), [])

    def test_search_argument_criteria_of_invalid_type_should_raise_TypeError(self):
        """
        Test search(self, criteria, filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, "", list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.search(invalid_type, False)

    def test_search_argument_criteria_key_of_invalid_type_should_raise_TypeError(self):
        """
        Test search(self, criteria, filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        criteria = {
            'type': "example type",
            'value': "example value",
            'regex': []
        }

        with self.assertRaises(TypeError):
            sfdb.search(criteria, False)

    def test_search_argument_criteria_no_valid_criteria_should_raise_ValueError(self):
        """
        Test search(self, criteria, filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        criteria = {
            'invalid_criteria': "example invalid criteria"
        }

        with self.assertRaises(ValueError):
            sfdb.search(criteria, False)

    def test_search_argument_criteria_one_criteria_should_raise_ValueError(self):
        """
        Test search(self, criteria, filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        criteria = {
            'type': "example type"
        }

        with self.assertRaises(ValueError):
            sfdb.search(criteria, False)

    def test_eventTypes_should_return_a_list(self):
        """
        Test eventTypes(self)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        event_types = sfdb.eventTypes()
        self.assertIsInstance(event_types, list)

    def test_scanLogEvent_should_create_a_scan_log_event(self):
        """
        Test scanLogEvent(self, instanceId, classification, message, component=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        instance_id = "scanLogEvent test instance"
        sfdb.scanInstanceCreate(instance_id, "log test", "spiderfoot.net")
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)

        sfdb.scanLogEvent(instance_id, "INFO", "example log message", None)
        sfdb.scanLogEvent(instance_id, "ERROR", "example error message", "sfp_example")

        logs = sfdb.scanLogs(instance_id)
        # generated, component, type, message, rowid (newest first); a missing component is "SpiderFoot"
        self.assertCountEqual([(row[1], row[2], row[3]) for row in logs],
                              [("SpiderFoot", "INFO", "example log message"), ("sfp_example", "ERROR", "example error message")])

    def test_scanLogEvent_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanLogEvent(self, instanceId, classification, message, component=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanLogEvent(invalid_type, "", "")

    def test_scanLogEvent_argument_classification_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanLogEvent(self, instanceId, classification, message, component=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanLogEvent(instance_id, invalid_type, "")

    def test_scanLogEvent_argument_message_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanLogEvent(self, instanceId, classification, message, component=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanLogEvent(instance_id, "", invalid_type)

    def test_scanInstanceCreate_should_create_a_scan_instance(self):
        """
        Test scanInstanceCreate(self, instanceId, scanName, scanTarget)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "scanInstanceCreate test instance"
        scan_name = "example scan name <b> & 'quote'"
        scan_target = "example scan target"

        self.assertIsNone(sfdb.scanInstanceGet(instance_id))
        sfdb.scanInstanceCreate(instance_id, scan_name, scan_target)
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)

        # name, target, created, started, ended (in seconds), status: created now, not started yet
        name, target, created, started, ended, status = sfdb.scanInstanceGet(instance_id)
        self.assertEqual((name, target, started, ended, status), (scan_name, scan_target, 0, 0, "CREATED"))
        self.assertAlmostEqual(created, time.time(), delta=120)
        self.assertIn(instance_id, [row[0] for row in sfdb.scanInstanceList()])

    def test_scanInstanceCreate_argument_instanceId_already_exists_should_halt_and_catch_fire(self):
        """
        Test scanInstanceCreate(self, instanceId, scanName, scanTarget)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "scanInstanceCreate duplicate instance"
        sfdb.scanInstanceCreate(instance_id, "first scan", "spiderfoot.net")
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)

        with self.assertRaises(IOError):
            sfdb.scanInstanceCreate(instance_id, "second scan", "example.com")

        # the scan that was there is left as it was
        self.assertEqual(sfdb.scanInstanceGet(instance_id)[:2], ("first scan", "spiderfoot.net"))
        self.assertEqual([row[0] for row in sfdb.scanInstanceList()].count(instance_id), 1)

    def test_scanInstanceCreate_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceCreate(self, instanceId, scanName, scanTarget)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        scan_name = ""
        scan_target = "spiderfoot.net"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceCreate(invalid_type, scan_name, scan_target)

    def test_scanInstanceCreate_argument_scanName_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceCreate(self, instanceId, scanName, scanTarget)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_target = "spiderfoot.net"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceCreate(instance_id, invalid_type, scan_target)

    def test_scanInstanceCreate_argument_scanTarget_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceCreate(self, instanceId, scanName, scanTarget)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_name = ""
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceCreate(instance_id, scan_name, invalid_type)

    def test_scanInstanceSet(self):
        """
        Test scanInstanceSet(self, instanceId, started=None, ended=None, status=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        scan_instance = 'example scan instance'
        # no such scan: nothing to update
        self.assertFalse(sfdb.scanInstanceSet(scan_instance, None, None, None))

        sfdb.scanInstanceCreate(scan_instance, "set test", "spiderfoot.net")
        self.addCleanup(sfdb.scanInstanceDelete, scan_instance)
        self.assertTrue(sfdb.scanInstanceSet(scan_instance, started="2000000", status="RUNNING"))
        self.assertTrue(sfdb.scanInstanceSet(scan_instance, ended="5000000", status="FINISHED"))
        # name, target, created, started, ended (stored in ms, read in s), status
        row = sfdb.scanInstanceGet(scan_instance)
        self.assertEqual((row[0], row[1], row[3], row[4], row[5]), ("set test", "spiderfoot.net", 2000, 5000, "FINISHED"))

    def test_scanInstanceSet_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceSet(self, instanceId, started=None, ended=None, status=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        started = None
        ended = None
        status = None

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceSet(invalid_type, started, ended, status)

    def test_scanInstanceGet_should_return_scan_info(self):
        """
        Test scanInstanceGet(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_name = "example scan name"
        scan_target = "example scan target"

        sfdb.scanInstanceCreate(instance_id, scan_name, scan_target)

        scan_instance_get = sfdb.scanInstanceGet(instance_id)

        self.assertEqual(len(scan_instance_get), 6)

        self.assertIsInstance(scan_instance_get[0], str)
        self.assertEqual(scan_instance_get[0], scan_name)

        self.assertIsInstance(scan_instance_get[1], str)
        self.assertEqual(scan_instance_get[1], scan_target)

        self.assertIsInstance(scan_instance_get[2], float)

        self.assertIsInstance(scan_instance_get[3], float)

        self.assertIsInstance(scan_instance_get[4], float)

        self.assertIsInstance(scan_instance_get[5], str)
        self.assertEqual(scan_instance_get[5], 'CREATED')

    def test_scanInstanceGet_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceGet(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceGet(invalid_type)

    def test_scanResultSummary_should_return_a_list(self):
        """
        Test scanResultSummary(self, instanceId, by="type")
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_results_summary = sfdb.scanResultSummary(instance_id, "type")
        self.assertIsInstance(scan_results_summary, list)

    def test_scanResultSummary_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultSummary(self, instanceId, by="type")
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultSummary(invalid_type)

    def test_scanResultSummary_argument_by_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultSummary(self, instanceId, by="type")
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultSummary(instance_id, invalid_type)

        with self.assertRaises(ValueError):
            sfdb.scanResultSummary(instance_id, "invalid filter type")

    def test_scanResultSummary_argument_by_invalid_value_should_raise_ValueError(self):
        """
        Test scanResultSummary(self, instanceId, by="type")
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        with self.assertRaises(ValueError):
            sfdb.scanResultSummary(instance_id, "invalid filter type")

    def test_scanResultEvent_should_return_a_list(self):
        """
        Test scanResultEvent(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_result_event = sfdb.scanResultEvent(instance_id, "", False)
        self.assertIsInstance(scan_result_event, list)

    def test_scanResultEvent_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultEvent(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ALL'
        filter_fp = None

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultEvent(invalid_type, event_type, filter_fp)

    def test_scanResultEvent_argument_eventType_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultEvent(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultEvent(instance_id, invalid_type, None)

    def test_scanResultEventUnique_should_return_a_list(self):
        """
        Test scanResultEventUnique(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_result_event = sfdb.scanResultEventUnique(instance_id, "", False)
        self.assertIsInstance(scan_result_event, list)

    def test_scanResultEventUnique_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultEventUnique(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ALL'
        filter_fp = None

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultEventUnique(invalid_type, event_type, filter_fp)

    def test_scanResultEventUnique_argument_eventType_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultEventUnique(self, instanceId, eventType='ALL', filterFp=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultEventUnique(instance_id, invalid_type, None)

    def test_scanLogs_should_return_a_list(self):
        """
        Test scanLogs(self, instanceId, limit=None, fromRowId=None, reverse=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_logs = sfdb.scanLogs(instance_id, None, None, None)
        self.assertIsInstance(scan_logs, list)

        instance_id = "scanLogs test instance"
        sfdb.scanInstanceCreate(instance_id, "logs", "spiderfoot.net")
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)
        sfdb.scanLogEvents([(instance_id, "INFO", "first", "sfp_one", 1000.0),
                            (instance_id, "ERROR", "second", None, 1001.0),
                            (instance_id, "DEBUG", "third", "sfp_two", 1002.0)])

        # generated (ms), component, type, message, rowid; newest first unless reversed
        logs = sfdb.scanLogs(instance_id)
        self.assertEqual([row[1:4] for row in logs],
                         [("sfp_two", "DEBUG", "third"), ("SpiderFoot", "ERROR", "second"), ("sfp_one", "INFO", "first")])
        self.assertEqual([row[0] for row in logs], [1002000.0, 1001000.0, 1000000.0])
        self.assertEqual([row[3] for row in sfdb.scanLogs(instance_id, reverse=True)], ["first", "second", "third"])
        self.assertEqual([row[3] for row in sfdb.scanLogs(instance_id, limit=2)], ["third", "second"])
        # the lines after a row ID, as the log view polls for new ones
        first_rowid = sfdb.scanLogs(instance_id, reverse=True)[0][4]
        self.assertEqual([row[3] for row in sfdb.scanLogs(instance_id, None, first_rowid, True)], ["second", "third"])
        self.assertEqual(sfdb.scanLogs("scanLogs no such instance"), [])

    def test_scanLogs_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanLogs(self, instanceId, limit=None, fromRowId=None, reverse=False)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        limit = None
        from_row_id = None
        reverse = None

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanLogs(invalid_type, limit, from_row_id, reverse)

    def test_scanErrors_should_return_a_list(self):
        """
        Test scanErrors(self, instanceId, limit=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        instance_id = "example instance id"
        scan_instance = sfdb.scanErrors(instance_id)
        self.assertIsInstance(scan_instance, list)

    def test_scanErrors_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanErrors(self, instanceId, limit=None)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanErrors(invalid_type)

    def test_scanInstanceDelete(self):
        """
        Test scanInstanceDelete(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        instance_id = "example instance id"
        # deleting a scan that does not exist is not an error
        self.assertTrue(sfdb.scanInstanceDelete(instance_id))

        sfdb.scanInstanceCreate(instance_id, "delete test", "spiderfoot.net")
        sfdb.scanConfigSet(instance_id, {"_modulesenabled": "sfp__stor_db"})
        sfdb.scanLogEvent(instance_id, "INFO", "about to be deleted", None)
        self.assertIsNotNone(sfdb.scanInstanceGet(instance_id))

        self.assertTrue(sfdb.scanInstanceDelete(instance_id))
        self.assertIsNone(sfdb.scanInstanceGet(instance_id))
        self.assertEqual(sfdb.scanConfigGet(instance_id), {})
        self.assertEqual(sfdb.scanLogs(instance_id), [])

    def test_scanInstanceDelete_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanInstanceDelete(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanInstanceDelete(invalid_type)

    def test_scanResultsUpdateFP(self):
        """
        Test scanResultsUpdateFP(self, instanceId, resultHashes, fpFlag)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        root = SpiderFootEvent("ROOT", "spiderfoot.net", "", None)
        host = SpiderFootEvent("INTERNET_NAME", "www.spiderfoot.net", "sfp_dnsresolve", root)
        other = SpiderFootEvent("INTERNET_NAME", "mail.spiderfoot.net", "sfp_dnsresolve", root)
        # the same results in two scans: only the scan named is changed
        for instance_id in ("scanResultsUpdateFP test instance", "scanResultsUpdateFP other instance"):
            sfdb.scanInstanceCreate(instance_id, "fp", "spiderfoot.net")
            self.addCleanup(sfdb.scanInstanceDelete, instance_id)
            for event in (root, host, other):
                sfdb.scanEventStore(instance_id, event)

        def flags(instance_id):
            return {row[1]: row[13] for row in sfdb.scanResultEvent(instance_id, "INTERNET_NAME")}

        instance_id = "scanResultsUpdateFP test instance"
        self.assertTrue(sfdb.scanResultsUpdateFP(instance_id, [host.hash, "no such hash"], 1))
        self.assertEqual(flags(instance_id), {"www.spiderfoot.net": 1, "mail.spiderfoot.net": 0})
        self.assertEqual(flags("scanResultsUpdateFP other instance"), {"www.spiderfoot.net": 0, "mail.spiderfoot.net": 0})

        self.assertTrue(sfdb.scanResultsUpdateFP(instance_id, [host.hash], 0))
        self.assertEqual(flags(instance_id), {"www.spiderfoot.net": 0, "mail.spiderfoot.net": 0})
        self.assertTrue(sfdb.scanResultsUpdateFP(instance_id, [], 1))
        self.assertEqual(flags(instance_id), {"www.spiderfoot.net": 0, "mail.spiderfoot.net": 0})

    def test_scanResultsUpdateFP_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultsUpdateFP(self, instanceId, resultHashes, fpFlag)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        result_hashes = []
        fp_flag = None
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultsUpdateFP(invalid_type, result_hashes, fp_flag)

    def test_scanResultsUpdateFP_argument_resultHashes_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultsUpdateFP(self, instanceId, resultHashes, fpFlag)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        fp_flag = None
        invalid_types = [None, "", dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultsUpdateFP(instance_id, invalid_type, fp_flag)

    def test_configSet_should_set_config_opts(self):
        """
        Test configSet(self, optMap=dict())
        """
        sfdb = SpiderFootDb(self.default_options, False)
        opts = dict()
        opts['example'] = 'example non-default config opt'
        sfdb.configSet(opts)

        config = sfdb.configGet()
        self.assertIsInstance(config, dict)
        self.assertIn('example', config)
        self.addCleanup(sfdb.configClear)
        self.assertEqual(config['example'], 'example non-default config opt')

        # a module's option is stored under the module's scope; saving again replaces a value
        self.assertTrue(sfdb.configSet({'sfp_example:api_key': 'KEY-123', 'example': 'changed'}))
        config = sfdb.configGet()
        self.assertEqual((config['example'], config['sfp_example:api_key']), ('changed', 'KEY-123'))
        rows = sfdb.dbh.execute("SELECT scope, opt, val FROM tbl_config WHERE opt IN ('example', 'api_key') "
                                "ORDER BY scope").fetchall()
        self.assertEqual(rows, [('GLOBAL', 'example', 'changed'), ('sfp_example', 'api_key', 'KEY-123')])

    def test_configSet_argument_optmap_of_invalid_type_should_raise_TypeError(self):
        """
        Test configSet(self, optMap=dict())
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, "", list()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.configSet(invalid_type)

    def test_configGet_should_return_a_dict(self):
        """
        Test configGet(self)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        config = sfdb.configGet()
        self.assertIsInstance(config, dict)

    def test_configClear_should_clear_config(self):
        """
        Test configClear(self)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        opts = dict()
        opts['example'] = 'example non-default config opt'
        sfdb.configSet(opts)

        config = sfdb.configGet()
        self.assertIsInstance(config, dict)
        self.assertIn('example', config)

        sfdb.configClear()

        config = sfdb.configGet()
        self.assertIsInstance(config, dict)
        self.assertNotIn('example', config)

    def test_scanConfigSet_argument_optMap_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanConfigSet(self, id, optMap=dict())
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, ""]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanConfigSet(instance_id, invalid_type)

    def test_scanConfigSet_argument_instanceId_with_empty_value_should_raise_ValueError(self):
        """
        Test scanConfigSet(self, id, optMap=dict())
        """
        sfdb = SpiderFootDb(self.default_options, False)

        with self.assertRaises(ValueError):
            sfdb.scanConfigSet("", dict())

    def test_scanConfigGet_should_return_a_dict(self):
        """
        Test scanConfigGet(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_config = sfdb.scanConfigGet(instance_id)
        self.assertIsInstance(scan_config, dict)

    def test_scanConfigGet_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanConfigGet(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanConfigGet(invalid_type)

    def test_scanEventStore_should_store_a_scan_event(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        event = SpiderFootEvent(event_type, event_data, module, source_event)
        instance_id = "example instance id"
        sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event = ""
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanEventStore(invalid_type, event)

    def test_scanEventStore_argument_instanceId_with_empty_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event = ""
        with self.assertRaises(ValueError):
            sfdb.scanEventStore("", event)

    def test_scanEventStore_argument_sfEvent_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, "", list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanEventStore(instance_id, invalid_type)

    def test_scanEventStore_argument_sfEvent_with_invalid_eventType_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.eventType = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_eventType_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"

        with self.assertRaises(ValueError):
            event.eventType = ''
            sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_data_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.data = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_data_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"

        with self.assertRaises(ValueError):
            event.data = ''
            sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_module_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.module = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_module_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        with self.assertRaises(ValueError):
            event.module = ''
            sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_confidence_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.confidence = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_confidence_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_values = [-1, 101]
        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValueError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.confidence = invalid_value
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_visibility_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.visibility = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_visibility_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_values = [-1, 101]
        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValueError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.visibility = invalid_value
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_risk_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.risk = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_empty_risk_property_value_should_raise_ValueError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_values = [-1, 101]
        for invalid_value in invalid_values:
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValueError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.risk = invalid_value
                    sfdb.scanEventStore(instance_id, event)

    def test_scanEventStore_argument_sfEvent_with_invalid_sourceEvent_property_type_should_raise_TypeError(self):
        """
        Test scanEventStore(self, instanceId, sfEvent, truncateSize=0)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        event_type = 'ROOT'
        event_data = 'example data'
        module = ''
        source_event = ''
        source_event = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'example event type'
        event_data = 'example event data'
        module = 'example module'
        event = SpiderFootEvent(event_type, event_data, module, source_event)

        instance_id = "example instance id"
        invalid_types = [None, "", list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    event = SpiderFootEvent(event_type, event_data, module, source_event)
                    event.sourceEvent = invalid_type
                    sfdb.scanEventStore(instance_id, event)

    def test_scanInstanceList_should_return_a_list(self):
        """
        Test scanInstanceList(self)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        scan_instances = sfdb.scanInstanceList()
        self.assertIsInstance(scan_instances, list)

    def test_scanResultHistory_should_return_a_list(self):
        """
        Test scanResultHistory(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_result_history = sfdb.scanResultHistory(instance_id)
        self.assertIsInstance(scan_result_history, list)

    def test_scanResultHistory_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanResultHistory(self, instanceId)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanResultHistory(invalid_type)

    def _element_tree(self, sfdb, instance_id):
        """A scan whose results form a tree: ROOT > www > (.1 > /25, .2 > /25 #2), ROOT > mail."""
        sfdb.scanInstanceCreate(instance_id, "tree", "example.com")
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        host = SpiderFootEvent("INTERNET_NAME", "www.example.com", "sfp_dnsresolve", root)
        first = SpiderFootEvent("IP_ADDRESS", "192.0.2.1", "sfp_dnsresolve", host)
        second = SpiderFootEvent("IP_ADDRESS", "192.0.2.2", "sfp_dnsresolve", host)
        block = SpiderFootEvent("NETBLOCK_MEMBER", "192.0.2.0/25", "sfp_whois", first)
        block2 = SpiderFootEvent("NETBLOCK_MEMBER", "192.0.2.128/25", "sfp_whois", second)
        mail = SpiderFootEvent("INTERNET_NAME", "mail.example.com", "sfp_dnsresolve", root)
        events = (root, host, first, second, block, block2, mail)
        for event in events:
            sfdb.scanEventStore(instance_id, event)
        tree = {event.data: event for event in events}
        names = {event.hash: event.data for event in events}
        return tree, names

    def test_scanElementSourcesDirect_should_return_a_list(self):
        """
        Test scanElementSourcesDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        element_id_list = []
        scan_element_sources_direct = sfdb.scanElementSourcesDirect(instance_id, element_id_list)
        self.assertIsInstance(scan_element_sources_direct, list)

        instance_id = "scanElementSourcesDirect test instance"
        tree, names = self._element_tree(sfdb, instance_id)
        rows = sfdb.scanElementSourcesDirect(instance_id, [tree["192.0.2.1"].hash, tree["192.0.2.0/25"].hash])
        # the elements asked for, each with its source: data, source data, module, type, hash, source hash,
        # then the source's type, module and entity type
        self.assertCountEqual([(row[1], row[2], row[3], row[4], names[row[8]], names[row[9]], row[15], row[16], row[17])
                               for row in rows],
                              [("192.0.2.1", "www.example.com", "sfp_dnsresolve", "IP_ADDRESS", "192.0.2.1",
                                "www.example.com", "INTERNET_NAME", "sfp_dnsresolve", "ENTITY"),
                               ("192.0.2.0/25", "192.0.2.1", "sfp_whois", "NETBLOCK_MEMBER", "192.0.2.0/25",
                                "192.0.2.1", "IP_ADDRESS", "sfp_dnsresolve", "ENTITY")])
        # IDs that are no hashes are left out of the query, which they would
        # otherwise close: "x') OR ('1'='1" makes it match every element
        self.assertEqual(sfdb.scanElementSourcesDirect(instance_id, ["x') OR ('1'='1", "x' OR '1'='1", "", None]), [])
        self.assertEqual(len(sfdb.scanElementSourcesDirect(instance_id, ["x') OR ('1'='1", tree["192.0.2.1"].hash])), 1)

    def test_scanElementSourcesDirect_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementSourcesDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        element_id_list = []
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementSourcesDirect(invalid_type, element_id_list)

    def test_scanElementSourcesDirect_argument_elementIdList_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementSourcesDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, "", dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementSourcesDirect(instance_id, invalid_type)

    def test_scanElementChildrenDirect_should_return_a_list(self):
        """
        Test scanElementChildrenDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_element_children_direct = sfdb.scanElementChildrenDirect(instance_id, list())
        self.assertIsInstance(scan_element_children_direct, list)

        instance_id = "scanElementChildrenDirect test instance"
        tree, names = self._element_tree(sfdb, instance_id)
        # only the direct children, with the parent as their source
        rows = sfdb.scanElementChildrenDirect(instance_id, [tree["www.example.com"].hash])
        self.assertCountEqual([(row[1], row[2], names[row[9]]) for row in rows],
                              [("192.0.2.1", "www.example.com", "www.example.com"),
                               ("192.0.2.2", "www.example.com", "www.example.com")])
        rows = sfdb.scanElementChildrenDirect(instance_id, [tree["192.0.2.1"].hash, tree["mail.example.com"].hash])
        self.assertEqual([row[1] for row in rows], ["192.0.2.0/25"])
        self.assertEqual(sfdb.scanElementChildrenDirect(instance_id, ["x') OR ('1'='1", "x' OR '1'='1", "", None]), [])

    def test_scanElementChildrenDirect_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementChildrenDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        element_id_list = []
        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementChildrenDirect(invalid_type, element_id_list)

    def test_scanElementChildrenDirect_argument_elementIdList_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementChildrenDirect(self, instanceId, elementIdList)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, "", dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementChildrenDirect(instance_id, invalid_type)

    def test_scanElementSourcesAll_should_return_a_list(self):
        """
        Test scanElementSourcesAll(self, instanceId, childData)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        child_data = ["example child", "example child"]
        scan_element_sources_all = sfdb.scanElementSourcesAll(instance_id, child_data)
        self.assertIsInstance(scan_element_sources_all, list)

        instance_id = "scanElementSourcesAll test instance"
        tree, names = self._element_tree(sfdb, instance_id)
        # from the leaves (rows as scanResultEvent returns them) up to ROOT: [hash -> row, parent hash -> child hashes]
        leaves = sfdb.scanResultEvent(instance_id, "NETBLOCK_MEMBER")
        datamap, pc = sfdb.scanElementSourcesAll(instance_id, leaves)
        self.assertEqual(sorted(names[h] for h in datamap),
                         sorted(["192.0.2.0/25", "192.0.2.128/25", "192.0.2.1", "192.0.2.2", "www.example.com", "example.com"]))
        self.assertEqual(datamap[tree["192.0.2.1"].hash][1], "192.0.2.1")
        self.assertEqual({names[parent]: sorted(names[c] for c in children) for parent, children in pc.items()},
                         {"192.0.2.1": ["192.0.2.0/25"], "192.0.2.2": ["192.0.2.128/25"],
                          "www.example.com": ["192.0.2.1", "192.0.2.2"], "example.com": ["www.example.com"]})
        self.assertNotIn(tree["mail.example.com"].hash, datamap)

    def test_scanElementSourcesAll_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementSourcesAll(self, instanceId, childData)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        child_data = []
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementSourcesAll(invalid_type, child_data)

    def test_scanElementSourcesAll_argument_childData_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementSourcesAll(self, instanceId, childData)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, "", dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementSourcesAll(instance_id, invalid_type)

    def test_scanElementSourcesAll_argument_childData_with_empty_value_should_raise_ValueError(self):
        """
        Test scanElementSourcesAll(self, instanceId, childData)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        child_data = []

        with self.assertRaises(ValueError):
            sfdb.scanElementSourcesAll(instance_id, child_data)

    def test_scanElementChildrenAll_should_return_a_list(self):
        """
        Test scanElementChildrenAll(self, instanceId, parentIds)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        scan_element_children_all = sfdb.scanElementChildrenAll(instance_id, list())
        self.assertIsInstance(scan_element_children_all, list)

        instance_id = "scanElementChildrenAll test instance"
        tree, names = self._element_tree(sfdb, instance_id)
        # the IDs of every element below, children and their children
        self.assertCountEqual([names[h] for h in sfdb.scanElementChildrenAll(instance_id, [tree["www.example.com"].hash])],
                              ["192.0.2.1", "192.0.2.2", "192.0.2.0/25", "192.0.2.128/25"])
        self.assertEqual([names[h] for h in sfdb.scanElementChildrenAll(instance_id, [tree["192.0.2.1"].hash])],
                         ["192.0.2.0/25"])
        self.assertEqual(sfdb.scanElementChildrenAll(instance_id, [tree["mail.example.com"].hash]), [])

    def test_scanElementChildrenAll_descends_from_every_branch(self):
        # Two branches four levels deep: each level must be followed from all of its
        # elements, not only from the last one returned (resultsetfp relies on it).
        sfdb = SpiderFootDb(self.default_options, False)
        instance_id = "scanElementChildrenAll deep instance"
        sfdb.scanInstanceCreate(instance_id, "deep tree", "example.com")
        self.addCleanup(sfdb.scanInstanceDelete, instance_id)
        root = SpiderFootEvent("ROOT", "example.com", "", None)
        host = SpiderFootEvent("INTERNET_NAME", "www.example.com", "sfp_dnsresolve", root)
        events = [root, host]
        for n in (1, 2):
            ip = SpiderFootEvent("IP_ADDRESS", f"192.0.2.{n}", "sfp_dnsresolve", host)
            block = SpiderFootEvent("NETBLOCK_MEMBER", f"192.0.2.{n}/32", "sfp_whois", ip)
            asn = SpiderFootEvent("BGP_AS_MEMBER", f"6450{n}", "sfp_whois", block)
            events += [ip, block, asn]
        for event in events:
            sfdb.scanEventStore(instance_id, event)
        names = {event.hash: event.data for event in events}

        self.assertCountEqual([names[h] for h in sfdb.scanElementChildrenAll(instance_id, [host.hash])],
                              ["192.0.2.1", "192.0.2.2", "192.0.2.1/32", "192.0.2.2/32", "64501", "64502"])

    def test_scanElementChildrenAll_argument_instanceId_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementChildrenAll(self, instanceId, parentIds)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        parent_ids = []
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementChildrenAll(invalid_type, parent_ids)

    def test_scanElementChildrenAll_argument_parentIds_of_invalid_type_should_raise_TypeError(self):
        """
        Test scanElementChildrenAll(self, instanceId, parentIds)
        """
        sfdb = SpiderFootDb(self.default_options, False)

        instance_id = "example instance id"
        invalid_types = [None, "", dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.scanElementChildrenAll(instance_id, invalid_type)

    def test_correlationResultCreate_arguments_of_invalid_type_should_raise_TypeError(self):
        sfdb = SpiderFootDb(self.default_options, False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate(invalid_type, "", "", "", "", "", "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", invalid_type, "", "", "", "", "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", "", invalid_type, "", "", "", "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", "", "", invalid_type, "", "", "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", "", "", "", invalid_type, "", "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", "", "", "", "", invalid_type, "", [])

            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfdb.correlationResultCreate("", "", "", "", "", "", invalid_type, [])
