# test_spiderfootscanner.py
import os
import threading
import unittest
import uuid
from unittest import mock

import modules.sfp__stor_db
import modules.sfp__stor_stdout
from sfscan import STOPPABLE, SpiderFootScanner, requestScanStop, sweepOrphanedScans
from spiderfoot import SpiderFootDb, SpiderFootPlugin
from spiderfoot.db import SpiderFootScannerLock


class TestSpiderFootScanner(unittest.TestCase):
    """
    Test SpiderFootScanStatus
    """

    def test_init_argument_start_false_should_create_a_scan_without_starting_the_scan(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "INTERNET_NAME", module_list, opts, start=False)
        self.assertIsInstance(sfscan, SpiderFootScanner)
        self.assertEqual(sfscan.status, "INITIALIZING")

    def test_init_argument_start_true_with_no_valid_modules_should_set_scanstatus_to_failed(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['invalid module']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "INTERNET_NAME", module_list, opts, start=True)
        self.assertIsInstance(sfscan, SpiderFootScanner)
        self.assertEqual(sfscan.status, "ERROR-FAILED")

    def test_init_argument_scanName_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner(invalid_type, scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_scanName_as_empty_string_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_scanId_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        module_list = ['sfp__stor_db']

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner("example scan name", invalid_type, "spiderfoot.net", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_scanId_as_empty_string_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        scan_id = ""
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_targetValue_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner("example scan name", scan_id, invalid_type, "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_targetValue_as_empty_string_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts, start=True)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_targetType_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", invalid_type, module_list, self.default_options, start=False)

    def test_init_argument_targetType_invalid_value_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        target_type = ""
        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", target_type, module_list, self.default_options, start=False)

        target_type = "INVALID_TARGET_TYPE"
        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", target_type, module_list, self.default_options, start=False)

    def test_init_argument_moduleList_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())

        invalid_types = [None, "", dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", invalid_type, self.default_options, start=False)

    def test_init_argument_moduleList_as_empty_list_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())
        module_list = list()

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, self.default_options, start=False)

    def test_init_argument_globalOpts_of_invalid_type_should_raise_TypeError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        invalid_types = [None, "", list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, invalid_type, start=False)

    def test_init_argument_globalOpts_as_empty_dict_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, dict(), start=False)

    def test_init_argument_globalOpts_proxy_invalid_proxy_type_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        opts = self.default_options
        opts['_socks1type'] = 'invalid proxy type'
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)

    def test_init_argument_globalOpts_proxy_type_without_host_should_raise_ValueError(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        opts = self.default_options
        opts['_socks1type'] = 'HTTP'
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        with self.assertRaises(ValueError):
            SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)

    def test_init_argument_globalOpts_proxy_should_set_proxy(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        opts = self.default_options
        opts['_socks1type'] = 'HTTP'
        opts['_socks2addr'] = '127.0.0.1'
        opts['_socks3port'] = '8080'
        opts['_socks4user'] = 'user'
        opts['_socks5pwd'] = 'password'
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)
        self.addCleanup(SpiderFootDb(opts).scanInstanceDelete, scan_id)

        self.assertEqual(sfscan._SpiderFootScanner__sf.socksProxy, "http://user:password@127.0.0.1:8080")
        self.assertEqual(sfscan.status, "INITIALIZING")

    def test_init_argument_globalOpts_proxy_without_port_should_set_proxy(self):
        """
        Test __init__(self, scanName, scanId, scanTarget, targetType, moduleList, globalOpts)
        """
        opts = self.default_options
        opts['_socks1type'] = 'HTTP'
        opts['_socks2addr'] = '127.0.0.1'
        opts['_socks3port'] = ''
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)
        self.addCleanup(SpiderFootDb(opts).scanInstanceDelete, scan_id)

        # an HTTP proxy without a port gets 8080, and no credentials
        self.assertEqual(sfscan._SpiderFootScanner__sf.socksProxy, "http://127.0.0.1:8080")
        self.assertEqual(sfscan.status, "INITIALIZING")

    def test_attribute_scanId_should_return_scan_id_as_a_string(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)
        self.assertIsInstance(sfscan, SpiderFootScanner)

        get_id = sfscan.scanId
        self.assertIsInstance(get_id, str)
        self.assertEqual(scan_id, get_id)

    def test_attribute_status_should_return_status_as_a_string(self):
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)
        self.assertIsInstance(sfscan, SpiderFootScanner)

        status = sfscan.status
        self.assertIsInstance(status, str)

    def test__setStatus_argument_status_of_invalid_type_should_raise_TypeError(self):
        """
        Test __setStatus(self, status, started=None, ended=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfscan._SpiderFootScanner__setStatus(invalid_type)

    def test__setStatus_argument_status_with_blank_value_should_raise_ValueError(self):
        """
        Test __setStatus(self, status, started=None, ended=None)
        """
        opts = self.default_options
        opts['__modules__'] = dict()
        scan_id = str(uuid.uuid4())
        module_list = ['sfp__stor_db']

        sfscan = SpiderFootScanner("example scan name", scan_id, "spiderfoot.net", "IP_ADDRESS", module_list, opts, start=False)
        with self.assertRaises(ValueError):
            sfscan._SpiderFootScanner__setStatus("example invalid scan status")

    # ------------------------------------------------------------------
    # A scan stopped while it starts up never starts its modules.

    def _stop_opts(self):
        opts = self.default_options
        opts['__modules__'] = {'sfp__stor_db': {'opts': {}}, 'sfp__stor_stdout': {'opts': {}}}
        opts['__correlationrules__'] = []
        return opts

    def _scan_status(self, opts, scan_id):
        return SpiderFootDb(opts).scanInstanceGet(scan_id)

    def _cleanup(self, opts, scan_id):
        self.addCleanup(lambda: SpiderFootDb(opts).scanInstanceDelete(scan_id))

    def _request_stop(self, opts, scan_id):
        # what sfwebui.stopscan writes, from another process
        SpiderFootDb(opts).scanInstanceSet(scan_id, status="ABORT-REQUESTED")

    @staticmethod
    def _pool_workers():
        return [t for t in threading.enumerate() if t.name.startswith('sharedThreadPool_worker') and t.is_alive()]

    def _assert_no_pool_workers(self):
        for t in self._pool_workers():
            t.join(2)
        self.assertEqual(self._pool_workers(), [])

    def test_stop_requested_before_starting_aborts_without_loading_modules(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("stopped early", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        self.assertEqual(sfscan.status, "INITIALIZING")
        self._request_stop(opts, scan_id)

        with mock.patch.object(modules.sfp__stor_db.sfp__stor_db, 'setup') as setup, \
                mock.patch.object(SpiderFootPlugin, 'start') as start, \
                mock.patch.object(SpiderFootScanner, 'waitForThreads') as wait:
            sfscan._SpiderFootScanner__startScan()

        setup.assert_not_called()
        start.assert_not_called()
        wait.assert_not_called()
        row = self._scan_status(opts, scan_id)
        self.assertEqual(row[5], "ABORTED")
        self.assertGreater(row[4], 0)  # ended
        self.assertEqual(sfscan.status, "ABORTED")
        self._assert_no_pool_workers()

    def test_stop_requested_while_the_scan_is_created_is_kept(self):
        """A stop written right after the scan row exists (status CREATED) survives INITIALIZING."""
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        real = SpiderFootDb.scanConfigSet

        def config_set_then_stop(dbh, instance_id, optMap=dict()):
            real(dbh, instance_id, optMap)
            self._request_stop(opts, instance_id)

        with mock.patch.object(SpiderFootDb, 'scanConfigSet', config_set_then_stop), \
                mock.patch.object(modules.sfp__stor_db.sfp__stor_db, 'setup') as setup, \
                mock.patch.object(SpiderFootPlugin, 'start') as start, \
                mock.patch.object(SpiderFootScanner, 'waitForThreads') as wait:
            sfscan = SpiderFootScanner("stopped at once", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=True)

        setup.assert_not_called()
        start.assert_not_called()
        wait.assert_not_called()
        self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORTED")
        self.assertEqual(sfscan.status, "ABORTED")

    def test_stop_requested_while_modules_load_loads_no_more(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("stopped loading", scan_id, "spiderfoot.net", "INTERNET_NAME",
                                   ['sfp__stor_db', 'sfp__stor_stdout'], opts, start=False)

        with mock.patch.object(modules.sfp__stor_db.sfp__stor_db, 'setup',
                               side_effect=lambda *a, **k: self._request_stop(opts, scan_id)) as first, \
                mock.patch.object(modules.sfp__stor_stdout.sfp__stor_stdout, 'setup') as second, \
                mock.patch.object(SpiderFootPlugin, 'start') as start, \
                mock.patch.object(SpiderFootScanner, 'waitForThreads') as wait:
            sfscan._SpiderFootScanner__startScan()

        first.assert_called_once()
        second.assert_not_called()
        start.assert_not_called()
        wait.assert_not_called()
        self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORTED")
        self._assert_no_pool_workers()

    def test_stop_requested_just_before_running_is_never_overwritten(self):
        """The move to RUNNING is conditional: a stop landing after the last re-read still wins."""
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("stopped late", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)

        with mock.patch.object(SpiderFootScanner, '_SpiderFootScanner__stopRequested', return_value=False), \
                mock.patch.object(modules.sfp__stor_db.sfp__stor_db, 'setup',
                                  side_effect=lambda *a, **k: self._request_stop(opts, scan_id)), \
                mock.patch.object(SpiderFootPlugin, 'start') as start, \
                mock.patch.object(SpiderFootScanner, 'waitForThreads') as wait:
            sfscan._SpiderFootScanner__startScan()

        start.assert_not_called()
        wait.assert_not_called()
        self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORTED")

    def test_cryptocurrency_address_target_reaches_modules_watching_its_type(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        address = 'Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq'
        received = []

        # sfp__stor_stdout stands in for a module that looks TON addresses up
        with mock.patch.object(modules.sfp__stor_stdout.sfp__stor_stdout, 'watchedEvents', return_value=['TON_ADDRESS']), \
                mock.patch.object(modules.sfp__stor_stdout.sfp__stor_stdout, 'handleEvent',
                                  side_effect=lambda event: received.append((event.eventType, event.data))):
            sfscan = SpiderFootScanner("ton target", scan_id, address, "TON_ADDRESS",
                                       ['sfp__stor_db', 'sfp__stor_stdout'], opts, start=True)

        self.assertEqual(sfscan.status, "FINISHED")
        self.assertEqual([('TON_ADDRESS', address)], received)
        dbh = SpiderFootDb(opts)
        self.assertEqual('TON_ADDRESS', dbh.scanSeedType(scan_id))
        self.assertEqual(address, dbh.scanInstanceGet(scan_id)[1])

    def test_advance_status_moves_on_only_without_a_stop_request(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("advance", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        advance = sfscan._SpiderFootScanner__advanceStatus

        self.assertTrue(advance("STARTING", 1234.0))
        row = self._scan_status(opts, scan_id)
        self.assertEqual((row[5], row[3]), ("STARTING", 1))  # started is stored in ms, read back in s
        for stopping in ("ABORT-REQUESTED", "ABORTING"):
            with self.subTest(status=stopping):
                SpiderFootDb(opts).scanInstanceSet(scan_id, status=stopping)
                self.assertFalse(advance("RUNNING"))
                self.assertEqual(self._scan_status(opts, scan_id)[5], stopping)
                self.assertEqual(sfscan.status, stopping)
        SpiderFootDb(opts).scanInstanceDelete(scan_id)
        self.assertFalse(advance("RUNNING"))

    def test_request_scan_stop_only_stops_a_scan_that_has_not_ended(self):
        """sfwebui.stopscan and the MCP runner write the stop through this one conditional UPDATE."""
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        dbh = SpiderFootDb(opts)
        dbh.scanInstanceCreate(scan_id, "stop me", "spiderfoot.net")
        self.assertEqual(STOPPABLE, ("CREATED", "INITIALIZING", "STARTING", "STARTED", "RUNNING"))
        for status in STOPPABLE:
            with self.subTest(status=status):
                dbh.scanInstanceSet(scan_id, status=status)
                self.assertTrue(requestScanStop(dbh, scan_id))
                self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORT-REQUESTED")
        for status in ("ABORT-REQUESTED", "ABORTING", "ABORTED", "FINISHED", "ERROR-FAILED"):
            with self.subTest(status=status):
                dbh.scanInstanceSet(scan_id, status=status)
                self.assertFalse(requestScanStop(dbh, scan_id))
                self.assertEqual(self._scan_status(opts, scan_id)[5], status)
        self.assertFalse(requestScanStop(dbh, "no such scan"))

    def test_scan_without_a_stop_runs_its_modules_and_finishes(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        with mock.patch.object(SpiderFootPlugin, 'start', autospec=True, side_effect=SpiderFootPlugin.start) as start:
            sfscan = SpiderFootScanner("runs", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=True)
        self.assertEqual(start.call_count, 1)
        self.assertEqual(sfscan.status, "FINISHED")
        self.assertEqual(self._scan_status(opts, scan_id)[5], "FINISHED")
        self._assert_no_pool_workers()

    def test_stop_requested_after_the_last_check_ends_aborted_not_finished(self):
        """Regression: a stop accepted while RUNNING was overwritten by FINISHED.

        The stop lands after waitForThreads() last looked (it returns
        normally); the final status write is conditional, so the scan ends
        ABORTED, with its end time, and no correlations run."""
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("stopped at the end", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)

        with mock.patch.object(SpiderFootScanner, 'waitForThreads', side_effect=lambda: self._request_stop(opts, scan_id)), \
                mock.patch.object(SpiderFootScanner, 'runCorrelations') as correlations:
            sfscan._SpiderFootScanner__startScan()

        row = self._scan_status(opts, scan_id)
        self.assertEqual(row[5], "ABORTED")
        self.assertGreater(row[4], 0)  # ended
        self.assertEqual(sfscan.status, "ABORTED")
        correlations.assert_not_called()
        self._assert_no_pool_workers()

    def test_stop_requested_while_running_is_seen_before_waitForThreads_returns(self):
        """waitForThreads() reads the status only every tenth pass; it reads it
        once more before it returns, so a stop that landed in between aborts
        the scan instead of letting it finish."""
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("stopped while running", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        statuses = []

        def idle_and_stop(scanner, log_status=False):
            # the first time the scanner finds its modules idle, the operator presses Stop
            if not statuses:
                statuses.append(self._scan_status(opts, scan_id)[5])
                self._request_stop(opts, scan_id)
            return True

        raised = []
        real_wait = SpiderFootScanner.waitForThreads

        def recording_wait(scanner):
            try:
                return real_wait(scanner)
            except AssertionError as e:
                raised.append(str(e))
                raise

        with mock.patch.object(SpiderFootScanner, 'threadsFinished', autospec=True, side_effect=idle_and_stop), \
                mock.patch.object(SpiderFootScanner, 'waitForThreads', autospec=True, side_effect=recording_wait), \
                mock.patch.object(SpiderFootScanner, 'runCorrelations') as correlations:
            sfscan._SpiderFootScanner__startScan()

        self.assertEqual(statuses, ["RUNNING"])
        self.assertEqual(raised, ["ABORT-REQUESTED"])
        self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORTED")
        self.assertEqual(sfscan.status, "ABORTED")
        correlations.assert_not_called()
        self._assert_no_pool_workers()

    def test_a_scan_that_finishes_without_a_stop_runs_its_correlations(self):
        opts = self._stop_opts()
        scan_id = str(uuid.uuid4())
        self._cleanup(opts, scan_id)
        sfscan = SpiderFootScanner("finishes", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)

        with mock.patch.object(SpiderFootScanner, 'runCorrelations') as correlations:
            sfscan._SpiderFootScanner__startScan()

        row = self._scan_status(opts, scan_id)
        self.assertEqual(row[5], "FINISHED")
        self.assertGreater(row[4], 0)
        self.assertEqual(sfscan.status, "FINISHED")
        correlations.assert_called_once_with()

    # ------------------------------------------------------------------
    # Proof of life (SpiderFootScannerLock) and the orphan sweep

    def _temp_opts(self):
        """Options writing to a database of this test's own."""
        import shutil
        import tempfile
        folder = tempfile.mkdtemp(prefix="sfscan-")
        self.addCleanup(shutil.rmtree, folder, True)
        opts = self._stop_opts()
        opts['__database'] = os.path.join(folder, "spiderfoot.db")
        SpiderFootDb(opts, init=True).close()
        return opts

    def test_scanner_holds_its_lock_from_creation_until_its_final_status(self):
        opts = self._temp_opts()
        scan_id = "LOCKED01"
        sfscan = SpiderFootScanner("locked", scan_id, "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        verdict, record = SpiderFootScannerLock.probe(opts['__database'], scan_id)
        self.assertEqual(verdict, SpiderFootScannerLock.ALIVE)
        self.assertEqual(record['pid'], os.getpid())
        self._request_stop(opts, scan_id)
        sfscan._SpiderFootScanner__startScan()
        self.assertEqual(self._scan_status(opts, scan_id)[5], "ABORTED")
        self.assertEqual(SpiderFootScannerLock.probe(opts['__database'], scan_id), (SpiderFootScannerLock.UNKNOWN, None))
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_a_finished_scan_leaves_no_lock_file(self):
        opts = self._temp_opts()
        sfscan = SpiderFootScanner("runs", "RUNS0001", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=True)
        self.assertEqual(sfscan.status, "FINISHED")
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])
        self._assert_no_pool_workers()

    def test_a_scan_that_fails_to_set_up_gives_its_lock_up(self):
        opts = self._temp_opts()
        opts['_socks1type'] = 'NOPE'
        with self.assertRaises(ValueError):
            SpiderFootScanner("bad proxy", "BADPROXY", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        self.assertEqual(self._scan_status(opts, "BADPROXY")[5], "ERROR-FAILED")
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_a_scan_with_an_invalid_proxy_port_fails_and_gives_its_lock_up(self):
        for port in ('abc', '70000', '-1'):
            with self.subTest(port=port):
                opts = self._temp_opts()
                opts.update({'_socks1type': '5', '_socks2addr': '127.0.0.1', '_socks3port': port})
                with self.assertRaises(ValueError):
                    SpiderFootScanner("bad port", "BADPORT1", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
                self.assertEqual(self._scan_status(opts, "BADPORT1")[5], "ERROR-FAILED")
                self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_an_unexpected_set_up_error_never_leaves_the_scan_created(self):
        opts = self._temp_opts()
        with mock.patch('sfscan.SpiderFootThreadPool', side_effect=RuntimeError("no threads")):
            with self.assertRaises(RuntimeError):
                SpiderFootScanner("no pool", "NOPOOL01", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        row = self._scan_status(opts, "NOPOOL01")
        self.assertEqual(row[5], "ERROR-FAILED")
        self.assertGreater(row[4], 0)  # ended
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_a_set_up_error_never_touches_another_scan_with_the_same_id(self):
        opts = self._temp_opts()
        dbh = SpiderFootDb(opts)
        dbh.scanInstanceCreate("TWICE001", "first", "spiderfoot.net")
        dbh.scanInstanceSet("TWICE001", status="RUNNING")
        with self.assertRaises(IOError):
            SpiderFootScanner("second", "TWICE001", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        self.assertEqual(self._scan_status(opts, "TWICE001")[0], "first")
        self.assertEqual(self._scan_status(opts, "TWICE001")[5], "RUNNING")
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_a_scanner_that_cannot_write_its_final_status_leaves_proof_it_is_gone(self):
        opts = self._temp_opts()
        real = SpiderFootDb.scanInstanceSet

        def no_final_status(dbh, instanceId, started=None, ended=None, status=None, **conditions):
            # the final status is written conditionally (FINISHED unless a stop is pending)
            if status in ("FINISHED", "ABORTED", "ERROR-FAILED"):
                raise IOError("Unable to set information for the scan instance.")
            return real(dbh, instanceId, started, ended, status, **conditions)

        with mock.patch.object(SpiderFootDb, 'scanInstanceSet', no_final_status):
            with self.assertRaises(IOError):
                SpiderFootScanner("stuck", "NOFINAL1", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=True)
        self.assertEqual(self._scan_status(opts, "NOFINAL1")[5], "RUNNING")
        self.assertEqual(SpiderFootScannerLock.probe(opts['__database'], "NOFINAL1")[0], SpiderFootScannerLock.DEAD)
        dbh = SpiderFootDb(opts)
        self.assertEqual(sweepOrphanedScans(dbh, log=mock.Mock()), [("NOFINAL1", "RUNNING", "ERROR-FAILED")])
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])
        self._assert_no_pool_workers()

    def test_proxy_debug_line_masks_the_proxy_credentials(self):
        opts = self._temp_opts()
        opts.update({'_socks1type': '5', '_socks2addr': '127.0.0.1', '_socks3port': '1080',
                     '_socks4user': 'proxyuser', '_socks5pwd': 'S3cr:et@pw'})
        with mock.patch('sflib.SpiderFoot.debug') as debug:
            SpiderFootScanner("proxied", "PROXY001", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        lines = [str(c.args[0]) for c in debug.call_args_list]
        self.assertIn("Using proxy: socks5://XXX@127.0.0.1:1080", lines)
        for line in lines:
            self.assertNotIn("S3cr", line)
            self.assertNotIn("proxyuser", line)

    def _dead_lock(self, opts, scan_id, record=None):
        """A lock file whose scanner is gone, as a killed scanner leaves it."""
        lock = SpiderFootScannerLock.claim(opts['__database'], scan_id)
        os.close(lock._fd)
        lock._fd = None
        if record is not None:
            with open(lock.path, 'w', encoding='utf-8') as f:
                f.write(record)
        return lock

    def test_sweep_ends_scans_whose_scanner_is_proven_dead(self):
        opts = self._temp_opts()
        dbh = SpiderFootDb(opts)
        for scan_id, status in [("DEADRUN1", "RUNNING"), ("DEADCRE1", "CREATED"), ("DEADSTP1", "ABORT-REQUESTED"),
                                ("DEADSTP2", "ABORTING")]:
            dbh.scanInstanceCreate(scan_id, "orphan", "spiderfoot.net")
            dbh.scanInstanceSet(scan_id, status=status)
            self._dead_lock(opts, scan_id)
        log = mock.Mock()
        ended = sweepOrphanedScans(dbh, log=log)
        self.assertEqual(sorted(ended), [("DEADCRE1", "CREATED", "ERROR-FAILED"), ("DEADRUN1", "RUNNING", "ERROR-FAILED"),
                                         ("DEADSTP1", "ABORT-REQUESTED", "ABORTED"), ("DEADSTP2", "ABORTING", "ABORTED")])
        for scan_id, _, status in ended:
            row = dbh.scanInstanceGet(scan_id)
            self.assertEqual(row[5], status)
            self.assertGreater(row[4], 0)  # ended
        self.assertEqual(log.warning.call_count, 4)  # one line each
        line = next(c.args[0] for c in log.warning.call_args_list if "DEADRUN1" in c.args[0])
        self.assertIn("was RUNNING, but its scanner process (pid", line)
        self.assertIn("marked ERROR-FAILED", line)
        scanlog = [r[3] for r in dbh.scanLogs("DEADRUN1")]
        self.assertEqual(len(scanlog), 1)
        self.assertIn("is gone: marked ERROR-FAILED", scanlog[0])
        self.assertEqual([r[1] for r in dbh.scanErrors("DEADRUN1")], ["SpiderFoot"])
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])
        self.assertEqual(sweepOrphanedScans(dbh, log=log), [])  # once

    def test_sweep_never_touches_a_live_or_unknown_scanner(self):
        opts = self._temp_opts()
        dbh = SpiderFootDb(opts)
        live = SpiderFootScanner("live", "LIVESCAN", "spiderfoot.net", "INTERNET_NAME", ['sfp__stor_db'], opts, start=False)
        for scan_id in ("NOLOCK01", "REMOTE01"):
            dbh.scanInstanceCreate(scan_id, "unknown", "spiderfoot.net")
            dbh.scanInstanceSet(scan_id, status="RUNNING")
        self._dead_lock(opts, "REMOTE01", '{"scan": "REMOTE01", "pid": 7, "host": "elsewhere.invalid", "boot": "x"}')
        log = mock.Mock()
        self.assertEqual(sweepOrphanedScans(dbh, log=log), [])
        self.assertEqual(sweepOrphanedScans(dbh, ["LIVESCAN", "NOLOCK01", "REMOTE01"], log=log), [])
        log.warning.assert_not_called()
        self.assertEqual(self._scan_status(opts, "LIVESCAN")[5], "INITIALIZING")
        self.assertEqual(self._scan_status(opts, "NOLOCK01")[5], "RUNNING")
        self.assertEqual(self._scan_status(opts, "REMOTE01")[5], "RUNNING")
        self.assertEqual(live.status, "INITIALIZING")

    def test_sweep_of_some_scans_leaves_the_others(self):
        opts = self._temp_opts()
        dbh = SpiderFootDb(opts)
        for scan_id, status in [("ONE00001", "RUNNING"), ("TWO00002", "RUNNING"), ("DONE0003", "FINISHED")]:
            dbh.scanInstanceCreate(scan_id, "orphan", "spiderfoot.net")
            dbh.scanInstanceSet(scan_id, status=status)
            self._dead_lock(opts, scan_id)
        self.assertEqual(sweepOrphanedScans(dbh, ["ONE00001", "DONE0003", "NOSUCHID", None], log=mock.Mock()),
                         [("ONE00001", "RUNNING", "ERROR-FAILED")])
        self.assertEqual(self._scan_status(opts, "TWO00002")[5], "RUNNING")
        self.assertEqual(self._scan_status(opts, "DONE0003")[5], "FINISHED")
        # a full sweep also clears the lock file an ended scan left behind
        self.assertEqual(sweepOrphanedScans(dbh, log=mock.Mock()), [("TWO00002", "RUNNING", "ERROR-FAILED")])
        self.assertEqual(SpiderFootScannerLock.lockedScanIds(opts['__database']), [])

    def test_sweep_never_overwrites_a_status_written_meanwhile(self):
        opts = self._temp_opts()
        dbh = SpiderFootDb(opts)
        dbh.scanInstanceCreate("RACE0001", "orphan", "spiderfoot.net")
        dbh.scanInstanceSet("RACE0001", status="RUNNING")
        self._dead_lock(opts, "RACE0001")
        real = SpiderFootScannerLock.probe

        def finished_meanwhile(database, scan_id):
            try:
                return real(database, scan_id)
            finally:
                SpiderFootDb(opts).scanInstanceSet(scan_id, status="FINISHED")

        with mock.patch.object(SpiderFootScannerLock, 'probe', side_effect=finished_meanwhile):
            self.assertEqual(sweepOrphanedScans(dbh, log=mock.Mock()), [])
        self.assertEqual(self._scan_status(opts, "RACE0001")[5], "FINISHED")

    def test_sweep_ends_the_scan_of_a_scanner_killed_with_sigkill(self):
        import json
        import signal
        import subprocess
        import sys
        import textwrap
        opts = self._temp_opts()
        repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        code = textwrap.dedent(f"""
            import json, sys, time
            sys.path.insert(0, {repo!r})
            from sfscan import SpiderFootScanner
            opts = json.loads(sys.stdin.readline())
            scan = SpiderFootScanner("killed", "KILLED01", "spiderfoot.net", "INTERNET_NAME", ["sfp__stor_db"], opts, start=False)
            print(scan.status, flush=True)
            time.sleep(60)
        """)
        proc = subprocess.Popen([sys.executable, "-c", code], cwd=repo, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        try:
            proc.stdin.write(json.dumps(opts) + "\n")
            proc.stdin.flush()
            self.assertEqual(proc.stdout.readline().strip(), "INITIALIZING")
            dbh = SpiderFootDb(opts)
            self.assertEqual(sweepOrphanedScans(dbh, log=mock.Mock()), [])  # alive
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(10)
            self.assertEqual(sweepOrphanedScans(dbh, log=mock.Mock()), [("KILLED01", "INITIALIZING", "ERROR-FAILED")])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(10)
            proc.stdin.close()
            proc.stdout.close()
