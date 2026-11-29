# test_spiderfootplugin.py
import queue

import unittest

from sflib import SpiderFoot
from spiderfoot import SpiderFootDb, SpiderFootEvent, SpiderFootPlugin, SpiderFootTarget


class PaginatedLookup(SpiderFootPlugin):
    """A paginated API lookup written like sfp_viewdns, sfp_whoxy and sfp_builtwith.

    Page 1 returns results; page 2 fails fatally (402 out of credits / 429),
    so the module sets errorState and then emits what page 1 gave it.
    """

    meta = {'name': "Paginated lookup", 'summary': "", 'flags': [], 'useCases': [], 'categories': []}
    opts = {}
    optdescs = {}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        self.pages = {1: ['a.example.com', 'b.example.com'], 2: None}
        self.queried = list()

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['AFFILIATE_INTERNET_NAME']

    def queryPage(self, page):
        self.queried.append(page)
        items = self.pages.get(page)
        if items is None:
            # HTTP 402: no point querying again for any other event
            self.errorState = True
        return items

    def handleEvent(self, event):
        if self.errorState:
            return

        found = list()
        for page in (1, 2):
            items = self.queryPage(page)
            if items is None:
                break
            found.extend(items)

        for name in found:
            self.notifyListeners(SpiderFootEvent('AFFILIATE_INTERNET_NAME', name, self.__name__, event))


class Collector(SpiderFootPlugin):
    """A listener that records the events dispatched to it."""

    meta = {'name': "Collector", 'summary': "", 'flags': [], 'useCases': [], 'categories': []}
    opts = {}
    optdescs = {}

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.errorState = False
        self.received = list()

    def watchedEvents(self):
        return ['*']

    def handleEvent(self, event):
        self.received.append(event.data)


class StoreCollector(Collector):
    """A storage listener: notifyListeners still gives it 'store only' events."""

    __module__ = 'test_sfp__stor_collector'


class Failing(Collector):
    """A listener whose handleEvent raises."""

    def handleEvent(self, event):
        self.received.append(event.data)
        raise ValueError("broken listener")


class TestSpiderFootPlugin(unittest.TestCase):
    """
    Test SpiderFoot
    """

    def test_init(self):
        """
        Test __init__(self)
        """
        sfp = SpiderFootPlugin()
        self.assertIsInstance(sfp, SpiderFootPlugin)

    def test_updateSocket(self):
        """
        Test _updateSocket(self, sock)
        """
        sfp = SpiderFootPlugin()

        sfp._updateSocket('socks5://127.0.0.1:9050')
        self.assertEqual('socks5://127.0.0.1:9050', sfp.socksProxy)
        # set on the instance, not on every module
        self.assertIsNone(SpiderFootPlugin.socksProxy)

        sfp._updateSocket(None)
        self.assertIsNone(sfp.socksProxy)

    def test_clearListeners(self):
        """
        Test clearListeners(self)
        """
        sfp = SpiderFootPlugin()
        classListeners = list(SpiderFootPlugin._listenerModules)

        sfp.clearListeners()
        sfp.registerListener(Collector())
        sfp._stopScanning = True
        sfp.clearListeners()

        self.assertEqual([], sfp._listenerModules)
        self.assertFalse(sfp._stopScanning)
        # the instance has its own list: the class-level one is untouched
        self.assertIsNot(SpiderFootPlugin._listenerModules, sfp._listenerModules)
        self.assertEqual(classListeners, SpiderFootPlugin._listenerModules)

    def test_setup(self):
        """
        Test setup(self, sf, userOpts=dict())
        """
        sfp = SpiderFootPlugin()
        before = dict(vars(sfp))

        # the base setup() is a no-op that modules override
        self.assertIsNone(sfp.setup(None))
        self.assertIsNone(sfp.setup(None, None))
        self.assertEqual(before, vars(sfp))

    def test_enrichTargetargument_target_should_enrih_target(self):
        """
        Test enrichTarget(self, target)
        """
        sfp = SpiderFootPlugin()
        sfp.setTarget(SpiderFootTarget("spiderfoot.net", "INTERNET_NAME"))
        before = dict(vars(sfp))

        # the base enrichTarget() finds no aliases and changes nothing
        self.assertIsNone(sfp.enrichTarget(None))
        self.assertEqual(before, vars(sfp))
        self.assertEqual([], sfp.getTarget().targetAliases)

    def test_setTarget_should_set_a_target(self):
        """
        Test setTarget(self, target)
        """
        sfp = SpiderFootPlugin()

        target = SpiderFootTarget("spiderfoot.net", "INTERNET_NAME")
        sfp.setTarget(target)

        get_target = sfp.getTarget().targetValue
        self.assertIsInstance(get_target, str)
        self.assertEqual("spiderfoot.net", get_target)

    def test_setTarget_argument_target_invalid_type_should_raise_TypeError(self):
        """
        Test setTarget(self, target)
        """
        sfp = SpiderFootPlugin()

        invalid_types = [None, "", list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfp.setTarget(invalid_type)

    def test_set_dbhargument_dbh_should_set_database_handle(self):
        """
        Test setDbh(self, dbh)
        """
        sfdb = SpiderFootDb(self.default_options, False)
        sfp = SpiderFootPlugin()

        sfp.setDbh(sfdb)
        self.assertIsInstance(sfp.__sfdb__, SpiderFootDb)

    def test_setScanId_argument_id_should_set_a_scan_id(self):
        """
        Test setScanId(self, id)
        """
        sfp = SpiderFootPlugin()

        scan_id = '1234'
        sfp.setScanId(scan_id)

        get_scan_id = sfp.getScanId()
        self.assertIsInstance(get_scan_id, str)
        self.assertEqual(scan_id, get_scan_id)

    def test_setScanId_argument_id_invalid_type_should_raise_TypeError(self):
        """
        Test setScanId(self, id)
        """
        sfp = SpiderFootPlugin()

        invalid_types = [None, list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfp.setScanId(invalid_type)

    def test_getScanId_should_return_a_string(self):
        """
        Test getScanId(self)
        """
        sfp = SpiderFootPlugin()

        scan_id = 'example scan id'
        sfp.setScanId(scan_id)

        get_scan_id = sfp.getScanId()
        self.assertIsInstance(get_scan_id, str)
        self.assertEqual(scan_id, get_scan_id)

    def test_getScanId_unitialised_scanid_should_raise_TypeError(self):
        """
        Test getScanId(self)
        """
        sfp = SpiderFootPlugin()

        with self.assertRaises(TypeError):
            sfp.getScanId()

    def test_getTarget_should_return_a_string(self):
        """
        Test getTarget(self)
        """
        sfp = SpiderFootPlugin()

        target = SpiderFootTarget("spiderfoot.net", "INTERNET_NAME")
        sfp.setTarget(target)

        get_target = sfp.getTarget().targetValue
        self.assertIsInstance(get_target, str)
        self.assertEqual("spiderfoot.net", get_target)

    def test_getTarget_unitialised_target_should_raise(self):
        """
        Test getTarget(self)
        """
        sfp = SpiderFootPlugin()

        with self.assertRaises(TypeError):
            sfp.getTarget()

    def test_register_listener(self):
        """
        Test registerListener(self, listener)
        """
        sfp = SpiderFootPlugin()
        # _listenerModules is a class attribute until clearListeners() gives
        # the instance its own; registering on the class list would leak the
        # listener into every later SpiderFootPlugin
        sfp.clearListeners()
        classListeners = list(SpiderFootPlugin._listenerModules)
        first, second = Collector(), Collector()

        sfp.registerListener(first)
        sfp.registerListener(second)

        self.assertEqual([first, second], sfp._listenerModules)
        self.assertEqual(classListeners, SpiderFootPlugin._listenerModules)

    def test_setOutputFilter_should_set_output_filter(self):
        """
        Test setOutputFilter(self, types)
        """
        sfp = SpiderFootPlugin()

        output_filter = "test filter"
        sfp.setOutputFilter("test filter")
        self.assertEqual(output_filter, sfp.__outputFilter__)

    def test_tempStorage_should_return_a_dict(self):
        """
        Test tempStorage(self)
        """
        sfp = SpiderFootPlugin()

        temp_storage = sfp.tempStorage()
        self.assertIsInstance(temp_storage, dict)

    def test_notifyListeners_should_notify_listener_modules(self):
        """
        Test notifyListeners(self, sfEvent)
        """
        sfp, listener, _ = self._pluginWithListeners()

        event_type = 'ROOT'
        event_data = 'test data'
        module = 'test module'
        source_event = None
        evt = SpiderFootEvent(event_type, event_data, module, source_event)
        sfp.notifyListeners(evt)

        self.assertEqual(['test data'], listener.received)

    def test_notifyListeners_output_filter_matched_should_notify_listener_modules(self):
        """
        Test notifyListeners(self, sfEvent)
        """
        sfp, listener, _ = self._pluginWithListeners()

        target = SpiderFootTarget("spiderfoot.net", "INTERNET_NAME")
        sfp.setTarget(target)

        event_type = 'ROOT'
        event_data = 'test data'
        module = 'test module'
        source_event = None
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'test event type'
        event_data = 'test data'
        module = 'test module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        sfp.__outputFilter__ = event_type

        sfp.notifyListeners(evt)

        self.assertEqual(['test data'], listener.received)

    def test_notifyListeners_output_filter_unmatched_should_not_notify_listener_modules(self):
        """
        Test notifyListeners(self, sfEvent)
        """
        sfp, listener, _ = self._pluginWithListeners()

        target = SpiderFootTarget("spiderfoot.net", "INTERNET_NAME")
        sfp.setTarget(target)

        event_type = 'ROOT'
        event_data = 'test data'
        module = 'test module'
        source_event = None
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'test event type'
        event_data = 'test data'
        module = 'test module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        sfp.__outputFilter__ = "example unmatched event type"

        sfp.notifyListeners(evt)

        self.assertEqual([], listener.received)

        # the ROOT event and events of the target's type pass any filter
        sfp.notifyListeners(SpiderFootEvent('INTERNET_NAME', 'www.spiderfoot.net', module, evt))
        self.assertEqual(['www.spiderfoot.net'], listener.received)

    def test_notifyListeners_event_type_and_data_same_as_source_event_source_event_should_story_only(self):
        """
        Test notifyListeners(self, sfEvent)
        """
        sfp, listener, storage = self._pluginWithListeners()

        event_type = 'ROOT'
        event_data = 'test data'
        module = 'test module'
        source_event = None
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        event_type = 'test event type'
        event_data = 'test data'
        module = 'test module'
        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        source_event = evt
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        sfp.notifyListeners(evt)

        # the same type and data two levels up: only storage modules get it
        self.assertEqual([], listener.received)
        self.assertEqual(['test data'], storage.received)

    def _pluginWithListeners(self):
        """A plugin with an ordinary listener and a storage listener, both watching '*'."""
        sfp = SpiderFootPlugin()
        sfp.clearListeners()
        sfdb = SpiderFootDb(self.default_options, False)
        sfp.setDbh(sfdb)
        sf = SpiderFoot(self.default_options)
        sfp.sf = sf
        listener = Collector()
        listener.setup(sf)
        storage = StoreCollector()
        storage.setup(sf)
        sfp.registerListener(listener)
        sfp.registerListener(storage)
        return sfp, listener, storage

    def test_notifyListeners_argument_sfEvent_invalid_event_should_raise_TypeError(self):
        """
        Test notifyListeners(self, sfEvent)
        """
        sfp = SpiderFootPlugin()

        invalid_types = [None, "", list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    sfp.notifyListeners(invalid_type)

    def test_checkForStop(self):
        """
        Test checkForStop(self)
        """
        sfp = SpiderFootPlugin()

        class DatabaseStub:
            def scanInstanceGet(self, scanId):
                return [None, None, None, None, None, status]

        sfp.__sfdb__ = DatabaseStub()
        sfp.__scanId__ = 'example scan id'

        # pseudo-parameterized test
        scan_statuses = [
            (None, False),
            ("anything", False),
            ("RUNNING", False),
            ("ABORT-REQUESTED", True)
        ]
        for status, expectedReturnValue in scan_statuses:
            returnValue = sfp.checkForStop()
            self.assertEqual(returnValue, expectedReturnValue, status)

    def test_checkForStop_errorState_should_stop_the_module(self):
        sfp = SpiderFootPlugin()
        sfp.outgoingEventQueue = queue.Queue()
        sfp.incomingEventQueue = queue.Queue()
        self.assertFalse(sfp.checkForStop())

        # threadWorker() stops taking events from incomingEventQueue
        sfp.errorState = True
        self.assertTrue(sfp.checkForStop())

    def _paginatedLookup(self):
        module = PaginatedLookup()
        # _listenerModules is a class attribute until clearListeners() gives the instance its own
        module.clearListeners()
        module.setup(SpiderFoot(self.default_options))
        module.setTarget(SpiderFootTarget("example.com", "INTERNET_NAME"))
        root = SpiderFootEvent('ROOT', 'example.com', '', None)
        return module, SpiderFootEvent('DOMAIN_NAME', 'example.com', 'sfp_test', root)

    def test_notifyListeners_errorState_set_by_failing_page_2_still_delivers_page_1_threaded(self):
        """Page 1 results were silently dropped once page 2 set errorState (threaded scans)."""
        module, event = self._paginatedLookup()
        module.outgoingEventQueue = queue.Queue()
        module.incomingEventQueue = queue.Queue()

        module.handleEvent(event)

        self.assertEqual([1, 2], module.queried)
        self.assertTrue(module.errorState)
        delivered = list()
        while not module.outgoingEventQueue.empty():
            delivered.append(module.outgoingEventQueue.get_nowait().data)
        self.assertEqual(['a.example.com', 'b.example.com'], delivered)

        # The module handles no further events
        module.handleEvent(event)
        self.assertEqual([1, 2], module.queried)

    def test_notifyListeners_errorState_set_by_failing_page_2_still_delivers_page_1_direct(self):
        """The same bug when listeners are called directly (no event queues)."""
        module, event = self._paginatedLookup()
        listener = Collector()
        listener.setup(module.sf)
        module.registerListener(listener)

        module.handleEvent(event)

        self.assertTrue(module.errorState)
        self.assertEqual(['a.example.com', 'b.example.com'], listener.received)

    def test_notifyListeners_does_not_dispatch_to_listener_in_errorState(self):
        module, event = self._paginatedLookup()
        healthy = Collector()
        healthy.setup(module.sf)
        errored = Collector()
        errored.setup(module.sf)
        errored.errorState = True
        module.registerListener(healthy)
        module.registerListener(errored)

        module.handleEvent(event)

        self.assertEqual(['a.example.com', 'b.example.com'], healthy.received)
        self.assertEqual([], errored.received)

    def test_notifyListeners_listener_exception_sets_errorState_of_that_listener(self):
        module, event = self._paginatedLookup()
        failing = Failing()
        failing.setup(module.sf)
        healthy = Collector()
        healthy.setup(module.sf)
        module.registerListener(failing)
        module.registerListener(healthy)

        module.handleEvent(event)

        # The failing listener saw the first event only; the other listener got both
        self.assertTrue(failing.errorState)
        self.assertEqual(['a.example.com'], failing.received)
        self.assertEqual(['a.example.com', 'b.example.com'], healthy.received)

    def test_notifyListeners_scan_stop_drops_events(self):
        module, event = self._paginatedLookup()
        module.pages[2] = ['c.example.com']

        # Threaded scans: the scanner sets _stopScanning when the scan stops
        module.outgoingEventQueue = queue.Queue()
        module.incomingEventQueue = queue.Queue()
        module._stopScanning = True
        module.handleEvent(event)
        self.assertTrue(module.outgoingEventQueue.empty())

    def test_notifyListeners_scan_abort_requested_drops_events(self):
        module, event = self._paginatedLookup()
        module.pages[2] = ['c.example.com']
        listener = Collector()
        listener.setup(module.sf)
        module.registerListener(listener)

        class DatabaseStub:
            def scanInstanceGet(self, scanId):
                return [None, None, None, None, None, "ABORT-REQUESTED"]

        module.setDbh(DatabaseStub())
        module.setScanId('example scan id')
        module.handleEvent(event)
        self.assertEqual([], listener.received)
        self.assertTrue(module._stopScanning)

    def test_watchedEvents_should_return_a_list(self):
        """
        Test watchedEvents(self)
        """
        sfp = SpiderFootPlugin()

        watched_events = sfp.watchedEvents()
        self.assertIsInstance(watched_events, list)

    def test_producedEvents_should_return_a_list(self):
        """
        Test producedEvents(self)
        """
        sfp = SpiderFootPlugin()

        produced_events = sfp.producedEvents()
        self.assertIsInstance(produced_events, list)

    def test_handleEvent(self):
        """
        Test handleEvent(self, sfEvent)
        """
        event_type = 'ROOT'
        event_data = 'example event data'
        module = ''
        source_event = ''
        evt = SpiderFootEvent(event_type, event_data, module, source_event)

        sfp = SpiderFootPlugin()
        sfp.handleEvent(evt)

    def test_start(self):
        """
        Test start(self)
        """
        sf = SpiderFoot(self.default_options)
        sfp = SpiderFootPlugin()
        sfp.sf = sf
        sfp.opts = self.default_options

        with self.assertLogs('spiderfoot.sflib', level='ERROR') as logs:
            sfp.start()
            sfp.thread.join(10)

        # threadWorker runs in its own thread with its own database handle,
        # and returns at once when the scanner has not set up its queues
        self.assertFalse(sfp.thread.is_alive())
        self.assertIsInstance(sfp.__sfdb__, SpiderFootDb)
        self.assertIs(sfp.__sfdb__, sf.dbh)
        self.assertIn('Please set up queues before starting module as thread', '\n'.join(logs.output))
        self.assertFalse(sfp.errorState)
