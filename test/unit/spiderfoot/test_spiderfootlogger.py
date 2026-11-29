# test_spiderfootlogger.py
import atexit
import io
import logging
import os
import queue
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from spiderfoot import SpiderFootDb
from spiderfoot.logger import (
    SECRET_MASK,
    SpiderFootLogRedactor,
    SpiderFootSqliteLogHandler,
    isSecretOption,
    logListenerSetup,
    secretValuesFromOpts,
    stop_listener,
)

IPQS_KEY = "IPQSkey0123456789abcdef"
ABUSECH_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef"


def record(msg, *args, scanId=None, level=logging.INFO, exc_info=None):
    rec = logging.LogRecord("spiderfoot.sfp_test", level, "sfp_test.py", 10, msg, args, exc_info)
    if scanId is not None:
        rec.scanId = scanId
    return rec


def modules(**mods):
    """Build an opts['__modules__'] dict: modules(sfp_x={'api_key': 'v'})."""
    return {name: {'opts': opts} for name, opts in mods.items()}


class TestSecretOptions(unittest.TestCase):

    def test_isSecretOption(self):
        for name in ['api_key', 'API_KEY', 'apikey', 'censys_api_key', 'api_key_password', 'api_key_auth_token',
                     'api_key_client_secret', 'token', 'access_token', 'password', 'session_cookie', 'cookie',
                     '_socks5pwd', 'passwd', 'sfp_ipqualityscore:api_key', 'sfp_github:token']:
            with self.subTest(name=name):
                self.assertTrue(isSecretOption(name))
        for name in ['cse_id', 'usernamesize', 'checkaffiliates', '_useragent', 'sfp_x:cse_id', 'max_pages',
                     'sfp_apikey:netblocklookup', '', None, 5,
                     # these hold a path to the secret, not the secret
                     'cookie_file', 'sfp_forumaccounts:cookie_file', 'token_path', 'secrets_dir']:
            with self.subTest(name=name):
                self.assertFalse(isSecretOption(name))

    def test_secretValuesFromOpts(self):
        opts = {
            '_socks5pwd': 'proxyPass99',
            '_useragent': 'Mozilla/5.0 something long',
            '_debug': True,
            '__modules__': modules(
                sfp_ipqualityscore={'api_key': IPQS_KEY, 'abuse_score_threshold': 85},
                sfp_spider={'usecookies': True, 'passwordpages': False},
                sfp_short={'api_key': 'abc12'},
                sfp_list={'api_key': ['notastringkey']},
                sfp_multi={'api_key': 'firstKey123, secondKey456'},
                sfp_odd={'api_key': 'a b/c+d=e&f'},
            ),
            'sfp_serialised:api_key': 'serialisedKey789',
        }
        secrets = secretValuesFromOpts(opts)
        for value in ['proxyPass99', IPQS_KEY, 'firstKey123, secondKey456', 'firstKey123', 'secondKey456',
                      'serialisedKey789', 'a b/c+d=e&f', 'a%20b%2Fc%2Bd%3De%26f', 'a+b%2Fc%2Bd%3De%26f']:
            self.assertIn(value, secrets)
        for value in ['abc12', 'True', 'False', '85', 'Mozilla/5.0 something long', 'notastringkey']:
            self.assertNotIn(value, secrets)

        self.assertEqual(set(), secretValuesFromOpts(None))
        self.assertEqual(set(), secretValuesFromOpts({'__modules__': None}))


class TestSpiderFootLogRedactor(unittest.TestCase):

    def test_masks_configured_values_in_message_and_args(self):
        redactor = SpiderFootLogRedactor({'__modules__': modules(sfp_ipqualityscore={'api_key': IPQS_KEY})})
        rec = record("Fetching (GET): https://www.ipqualityscore.com/api/json/ip/%s/%s", IPQS_KEY, "192.0.2.1")
        self.assertTrue(redactor.filter(rec))
        self.assertEqual(f"Fetching (GET): https://www.ipqualityscore.com/api/json/ip/{SECRET_MASK}/192.0.2.1", rec.getMessage())
        self.assertIsNone(rec.args)

        # A record with no secret is unchanged; '%' in the text survives
        rec = record("50%% done for %s", "spiderfoot.net")
        redactor.filter(rec)
        self.assertEqual("50% done for spiderfoot.net", rec.getMessage())
        self.assertEqual("50% done for spiderfoot.net", logging.Formatter("%(message)s").format(rec))

    def test_masks_tracebacks(self):
        redactor = SpiderFootLogRedactor({'api_key': IPQS_KEY})
        try:
            raise ValueError(f"bad url /api/json/ip/{IPQS_KEY}/192.0.2.1")
        except ValueError:
            rec = record("fetch failed", exc_info=sys.exc_info())
        rec.stack_info = f"Stack (most recent call last):\n  key={IPQS_KEY}"
        redactor.filter(rec)
        formatted = logging.Formatter("%(message)s").format(rec)
        self.assertIn("ValueError: bad url /api/json/ip/XXX/192.0.2.1", formatted)
        self.assertNotIn(IPQS_KEY, formatted)

    def test_filters_each_record_once(self):
        redactor = SpiderFootLogRedactor({'api_key': IPQS_KEY})
        rec = record(f"key {IPQS_KEY}")
        with mock.patch.object(redactor, 'redact', wraps=redactor.redact) as redact:
            redactor.filter(rec)
            redactor.filter(rec)
        self.assertEqual(1, redact.call_count)
        self.assertEqual("key XXX", rec.getMessage())

        # A different redactor still applies its own secrets
        other = SpiderFootLogRedactor({'token': 'otherToken987'})
        rec = record("key %s and otherToken987", IPQS_KEY)
        redactor.filter(rec)
        other.filter(rec)
        self.assertEqual("key XXX and XXX", rec.getMessage())

    def test_longest_secret_is_masked_first(self):
        redactor = SpiderFootLogRedactor({'api_key': 'abcdef', 'token': 'abcdef123456'})
        self.assertEqual("t=XXX k=XXX", redactor.redact("t=abcdef123456 k=abcdef"))

    def test_rereads_listener_config(self):
        opts = {'__modules__': modules(sfp_abusech={'api_key': ''})}
        redactor = SpiderFootLogRedactor(opts)
        self.assertEqual(f"exports/{ABUSECH_KEY}/", redactor.redact(f"exports/{ABUSECH_KEY}/"))

        # sf.py fills in saved keys after the listener has started
        opts['__modules__']['sfp_abusech']['opts']['api_key'] = ABUSECH_KEY
        redactor._optsRead -= redactor.OPTS_REFRESH
        self.assertEqual("exports/XXX/", redactor.redact(f"exports/{ABUSECH_KEY}/"))

    def test_scan_config_secrets_are_looked_up_once_per_scan(self):
        stored = {
            'scan-1': {'_debug': '0', 'sfp_ipqualityscore:api_key': IPQS_KEY, 'sfp_ipqualityscore:abuse_score_threshold': '85',
                       'sfp_x:max_tokens': '1000000', 'sfp_abusech:api_key': ''},
        }
        calls = []

        def lookup(scanId):
            calls.append(scanId)
            return stored.get(scanId, {})

        opts = {'__modules__': modules(sfp_x={'max_tokens': 2000}, sfp_ipqualityscore={'api_key': ''})}
        redactor = SpiderFootLogRedactor(opts, scanConfigLookup=lookup)

        self.assertEqual("ip/XXX/1", redactor.redact(f"ip/{IPQS_KEY}/1", 'scan-1'))
        self.assertEqual("ip/XXX/2", redactor.redact(f"ip/{IPQS_KEY}/2", 'scan-1'))
        self.assertEqual(['scan-1'], calls)
        # an int option whose name says token is not masked
        self.assertEqual("used 1000000 tokens", redactor.redact("used 1000000 tokens", 'scan-1'))
        # other scans and records without a scan id only see the listener's secrets
        self.assertEqual(f"ip/{IPQS_KEY}/1", redactor.redact(f"ip/{IPQS_KEY}/1"))

        # A scan whose config is not stored yet is asked again on its next record
        self.assertEqual(f"ip/{IPQS_KEY}", redactor.redact(f"ip/{IPQS_KEY}", 'scan-2'))
        stored['scan-2'] = {'sfp_ipqualityscore:api_key': IPQS_KEY}
        self.assertEqual("ip/XXX", redactor.redact(f"ip/{IPQS_KEY}", 'scan-2'))
        self.assertEqual(['scan-1', 'scan-2', 'scan-2'], calls)

    def test_lookup_failures_are_tolerated(self):
        def lookup(scanId):
            raise IOError("database is locked")

        redactor = SpiderFootLogRedactor({'api_key': IPQS_KEY}, scanConfigLookup=lookup)
        rec = record(f"key {IPQS_KEY}", scanId='scan-1')
        self.assertTrue(redactor.filter(rec))
        self.assertEqual("key XXX", rec.getMessage())

        # No database configured: lookups are given up on, not retried per record
        redactor = SpiderFootLogRedactor({})
        self.assertEqual("x", redactor.redact("x", 'scan-1'))
        self.assertTrue(redactor._dbDisabled)

    def test_filter_never_raises(self):
        # An exception escaping a filter would stop the QueueListener thread
        redactor = SpiderFootLogRedactor({'api_key': IPQS_KEY})
        with mock.patch.object(redactor, 'secrets', side_effect=RuntimeError("boom")):
            rec = record("still logged")
            self.assertTrue(redactor.filter(rec))
        self.assertEqual("still logged", rec.getMessage())


class TestSpiderFootSqliteLogHandler(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.opts = {'__database': os.path.join(self.tmp, 'spiderfoot.test.db'), '_debug': False,
                     '__modules__': modules(sfp_ipqualityscore={'api_key': ''}, sfp_abusech={'api_key': ''})}
        self.dbh = SpiderFootDb(self.opts, init=True)

    def handler(self):
        h = SpiderFootSqliteLogHandler(self.opts)
        h.batch_size = 1000
        # flush explicitly; no exit hook pointing at the temporary database
        h.shutdown_hook = True
        self.addCleanup(lambda: atexit.unregister(h.logBatch))
        return h

    def test_scan_keys_never_reach_tbl_scan_log(self):
        # A scan started from the web UI: the keys are only in its stored config
        scanId = 'scan-ipqs'
        self.dbh.scanInstanceCreate(scanId, 'test', 'spiderfoot.net')
        self.dbh.scanConfigSet(scanId, {'_debug': 0, 'sfp_ipqualityscore:api_key': IPQS_KEY,
                                        'sfp_abusech:api_key': ABUSECH_KEY})

        h = self.handler()
        h.emit(record("Fetching (GET): https://www.ipqualityscore.com/api/json/ip/%s/192.0.2.1", IPQS_KEY, scanId=scanId))
        h.emit(record(f"Failed: url: /v2/files/exports/{ABUSECH_KEY}/recent.csv", scanId=scanId, level=logging.ERROR))
        h.emit(record("Scan completed", scanId=scanId))
        h.emit(record(f"no scan id, so not stored: {IPQS_KEY}"))
        self.assertEqual(1, len(h.batch))
        h.logBatch()

        logs = self.dbh.scanLogs(scanId)
        messages = [row[3] for row in logs]
        self.assertEqual(sorted([
            "Fetching (GET): https://www.ipqualityscore.com/api/json/ip/XXX/192.0.2.1",
            "Failed: url: /v2/files/exports/XXX/recent.csv",
            "Scan completed",
        ]), sorted(messages))
        self.assertEqual({'STATUS', 'ERROR'}, {row[2] for row in logs})
        self.assertNotIn(IPQS_KEY, repr(logs))
        self.assertNotIn(ABUSECH_KEY, repr(logs))

    def test_listener_config_keys_are_masked(self):
        # sf.py CLI scan: the keys are in the listener's own config
        self.opts['__modules__']['sfp_ipqualityscore']['opts']['api_key'] = IPQS_KEY
        h = self.handler()
        h.emit(record(f"key {IPQS_KEY}", scanId='scan-cli'))
        self.assertEqual("key XXX", h.batch[0][2])

    def test_empty_batch_does_not_open_the_database(self):
        h = self.handler()
        h.logBatch()
        self.assertIsNone(h.dbh)

    def stored(self, scanId):
        return [row[3] for row in self.dbh.scanLogs(scanId)]

    def test_batch_is_written_on_errors_and_at_the_end_of_a_scan(self):
        # A long-running web UI must not keep a scan's last lines in memory
        scanId = 'scan-end'
        self.dbh.scanInstanceCreate(scanId, 'test', 'spiderfoot.net')
        h = self.handler()

        h.emit(record("Fetching (GET): https://spiderfoot.net/", scanId=scanId))
        self.assertEqual(1, len(h.batch))
        self.assertEqual([], self.stored(scanId))

        h.emit(record("Module sfp_x failed", scanId=scanId, level=logging.ERROR))
        self.assertEqual([], h.batch)
        self.assertEqual(2, len(self.stored(scanId)))

        for end in (f"Scan [{scanId}] completed.", f"Scan [{scanId}] aborted.", f"Scan [{scanId}] failed: boom"):
            with self.subTest(end=end):
                h.emit(record(end, scanId=scanId))
                self.assertEqual([], h.batch)
                self.assertIn(end, self.stored(scanId))

        # 'initiated' is not the end of a scan
        h.emit(record(f"Scan [{scanId}] for 'spiderfoot.net' initiated.", scanId=scanId))
        self.assertEqual(1, len(h.batch))

    def test_batch_is_written_once_a_record_waits_too_long(self):
        scanId = 'scan-slow'
        self.dbh.scanInstanceCreate(scanId, 'test', 'spiderfoot.net')
        h = self.handler()
        with mock.patch('spiderfoot.logger.time.time', return_value=1000.0):
            h.emit(record("first", scanId=scanId))
        with mock.patch('spiderfoot.logger.time.time', return_value=1000.0 + h.FLUSH_INTERVAL - 0.5):
            h.emit(record("second", scanId=scanId))
        self.assertEqual(2, len(h.batch))
        with mock.patch('spiderfoot.logger.time.time', return_value=1000.0 + h.FLUSH_INTERVAL):
            h.emit(record("third", scanId=scanId))
        self.assertEqual([], h.batch)
        self.assertEqual(['first', 'second', 'third'], sorted(self.stored(scanId)))

    def test_flush_and_close_write_the_batch(self):
        scanId = 'scan-close'
        self.dbh.scanInstanceCreate(scanId, 'test', 'spiderfoot.net')
        h = self.handler()
        h.emit(record("one", scanId=scanId))
        h.flush()
        self.assertEqual(['one'], self.stored(scanId))
        h.emit(record("two", scanId=scanId))
        h.close()
        self.assertEqual(['one', 'two'], sorted(self.stored(scanId)))

    def test_emit_failures_do_not_escape(self):
        # An exception out of emit() would end the QueueListener thread
        h = self.handler()
        h.batch_size = 1
        with mock.patch.object(h, 'logBatch', side_effect=IOError("Unable to log scan event in database")), \
                mock.patch.object(h, 'handleError') as handleError:
            h.emit(record("x", scanId='scan-1'))
        handleError.assert_called_once()


class TestLogListenerSetup(unittest.TestCase):

    def test_console_file_and_database_handlers_mask_secrets(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        opts = {'__database': os.path.join(tmp, 'spiderfoot.test.db'), '_debug': True, '__logging': True,
                '__modules__': modules(sfp_telegram={'api_key': '123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw'})}
        SpiderFootDb(opts, init=True)

        stderr = io.StringIO()
        q = queue.Queue()
        with mock.patch('spiderfoot.logger.SpiderFootHelpers.logPath', return_value=tmp), mock.patch.object(sys, 'stderr', stderr):
            listener = logListenerSetup(q, opts)
        sqlite = [h for h in listener.handlers if isinstance(h, SpiderFootSqliteLogHandler)][0]
        self.addCleanup(lambda: atexit.unregister(sqlite.logBatch))
        self.addCleanup(lambda: atexit.unregister(stop_listener))

        q.put(record("Fetching https://api.telegram.org/bot%s/getMe", '123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw',
                     scanId='scan-1', level=logging.ERROR))
        listener.stop()
        sqlite.logBatch()
        for h in listener.handlers:
            h.close()

        with open(os.path.join(tmp, 'spiderfoot.debug.log')) as f:
            debugLog = f.read()
        with open(os.path.join(tmp, 'spiderfoot.error.log')) as f:
            errorLog = f.read()
        stored = SpiderFootDb(opts).scanLogs('scan-1')

        for where, text in [('console', stderr.getvalue()), ('debug log', debugLog), ('error log', errorLog), ('tbl_scan_log', repr(stored))]:
            with self.subTest(handler=where):
                self.assertIn('https://api.telegram.org/botXXX/getMe', text)
                self.assertNotIn('AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw', text)

    def test_stop_listener_stops_a_listener_once(self):
        """atexit and SpiderFootWebUi.close() may both stop the same listener: the second call does nothing."""
        from logging.handlers import QueueListener
        records = queue.Queue()
        listener = QueueListener(records)
        listener.start()
        stop_listener(listener)
        self.assertIsNone(listener._thread)
        self.assertTrue(records.empty())
        stop_listener(listener)
        self.assertTrue(records.empty())  # no second stop sentinel left on the queue
