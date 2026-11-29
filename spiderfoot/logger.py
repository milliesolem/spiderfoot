import atexit
import logging
import re
import sys
import time
import urllib.parse
from collections import OrderedDict
from contextlib import suppress
from logging.handlers import QueueHandler, QueueListener

from spiderfoot import SpiderFootDb, SpiderFootHelpers


# Option names that hold credentials. Their values are masked in every log
# line, because some modules carry them where URL scrubbing cannot see them
# (in a URL path, a DNSBL query name or an exception text).
SECRET_OPTION_NAME = re.compile(r'api_?key|token|password|passwd|pwd|secret|cookie', re.IGNORECASE)

# Options that name a file or directory, such as 'cookie_file', hold a path,
# not the secret itself; masking the path would only hide which file was read.
PATH_OPTION_NAME = re.compile(r'(?:file|path|dir)$', re.IGNORECASE)

# Shorter values are too likely to occur in ordinary log text.
SECRET_MIN_LENGTH = 6

SECRET_MASK = "XXX"


def isSecretOption(name: str) -> bool:
    """Tell whether a config option name holds a credential.

    Args:
        name (str): option name, bare ('api_key') or module-scoped ('sfp_x:api_key')

    Returns:
        bool: the option's value should never be logged
    """
    if not isinstance(name, str):
        return False
    bare = name.rsplit(':', 1)[-1]
    if PATH_OPTION_NAME.search(bare):
        return False
    return SECRET_OPTION_NAME.search(bare) is not None


def _secretForms(value) -> set:
    """Return the strings to mask for one secret option value.

    Besides the value itself this covers its URL-encoded forms and, for a
    value holding several keys, each comma- or space-separated part.

    Args:
        value: option value

    Returns:
        set: strings of at least SECRET_MIN_LENGTH characters
    """
    if not isinstance(value, str):
        return set()

    value = value.strip()
    if len(value) < SECRET_MIN_LENGTH:
        return set()

    forms = {value}
    for part in re.split(r'[,\s]+', value):
        if len(part) >= SECRET_MIN_LENGTH:
            forms.add(part)
    for form in list(forms):
        forms.add(urllib.parse.quote(form, safe=''))
        forms.add(urllib.parse.quote_plus(form, safe=''))

    return {f for f in forms if len(f) >= SECRET_MIN_LENGTH}


def secretValuesFromOpts(opts: dict) -> set:
    """Collect the secret option values from a SpiderFoot config.

    Both the in-memory form (global options plus
    opts['__modules__'][module]['opts']) and the serialised form
    ('sfp_x:api_key' keys, as stored in tbl_config) are read. Only str
    values count; a bool such as 'usecookies' never does.

    Args:
        opts (dict): SpiderFoot config

    Returns:
        set: values to mask
    """
    secrets = set()
    if not isinstance(opts, dict):
        return secrets

    for name, value in list(opts.items()):
        if isSecretOption(name):
            secrets |= _secretForms(value)

    modules = opts.get('__modules__')
    if isinstance(modules, dict):
        for info in list(modules.values()):
            modOpts = info.get('opts') if isinstance(info, dict) else None
            if not isinstance(modOpts, dict):
                continue
            for name, value in list(modOpts.items()):
                if isSecretOption(name):
                    secrets |= _secretForms(value)

    return secrets


class SpiderFootLogRedactor(logging.Filter):
    """Mask configured secret option values in log records.

    Attach one instance to every handler (logListenerSetup does). The record
    is changed in place, once, so every handler that sees it afterwards
    writes the masked text, and the filter never drops a record.

    Secrets come from two places:

    - the config the log listener was given. It is re-read every few
      seconds, because sf.py fills in saved API keys after the listener
      starts.
    - the scan's own config in tbl_scan_config, for records that carry a
      scanId. A scan started from the web UI carries keys the listener's
      config never saw. The scanner stores this config before any module
      runs, and it is looked up once per scan.
    """

    # Seconds between re-reads of the listener's config
    OPTS_REFRESH = 2.0

    # Scans whose secrets are kept in memory
    SCAN_CACHE_SIZE = 32

    def __init__(self, opts: dict = None, scanConfigLookup=None) -> None:
        """Initialise the redactor.

        Args:
            opts (dict): SpiderFoot config (kept by reference, not copied)
            scanConfigLookup (callable): scanId -> dict of the scan's stored
                config (SpiderFootDb.scanConfigGet form). The default opens
                the database named by opts['__database'].
        """
        super().__init__()
        self.opts = opts if isinstance(opts, dict) else dict()
        self._lookup = scanConfigLookup if scanConfigLookup is not None else self._dbScanConfig
        self._dbh = None
        self._dbDisabled = False
        self._optsSecrets = set()
        self._optsRead = 0.0
        self._scanSecrets = OrderedDict()

    def _dbScanConfig(self, scanId: str) -> dict:
        """Read a scan's stored config from the SpiderFoot database.

        Args:
            scanId (str): scan instance ID

        Returns:
            dict: config, empty if the scan or the database is not there
        """
        if self._dbDisabled:
            return dict()

        if not self.opts.get('__database'):
            self._dbDisabled = True
            return dict()

        try:
            if self._dbh is None:
                self._dbh = SpiderFootDb(self.opts)
            return self._dbh.scanConfigGet(scanId) or dict()
        except Exception:
            # e.g. a handle made in another thread; retry with a new one next time
            self._dbh = None
            return dict()

    def _declaredType(self, name: str):
        """Return the type of an option's value in the listener config, if known.

        Args:
            name (str): 'opt' (global) or 'sfp_x:opt'

        Returns:
            type: the type, or None if the option is not known
        """
        if ':' in name:
            mod, opt = name.split(':', 1)
            modules = self.opts.get('__modules__')
            if not isinstance(modules, dict):
                return None
            info = modules.get(mod)
            if not isinstance(info, dict) or not isinstance(info.get('opts'), dict):
                return None
            if opt not in info['opts']:
                return None
            return type(info['opts'][opt])

        if name not in self.opts:
            return None
        return type(self.opts[name])

    def optsSecrets(self) -> set:
        """Return the secrets from the listener's config, re-reading it now and then.

        Returns:
            set: values to mask
        """
        now = time.monotonic()
        if not self._optsRead or now - self._optsRead >= self.OPTS_REFRESH:
            self._optsSecrets = secretValuesFromOpts(self.opts)
            self._optsRead = now
        return self._optsSecrets

    def scanSecrets(self, scanId: str) -> set:
        """Return the secrets in a scan's stored config.

        A scan whose config is not stored yet is asked for again on its next
        record, so the secrets are picked up as soon as they exist.

        Args:
            scanId (str): scan instance ID

        Returns:
            set: values to mask
        """
        if not scanId:
            return set()

        if scanId in self._scanSecrets:
            self._scanSecrets.move_to_end(scanId)
            return self._scanSecrets[scanId]

        try:
            config = self._lookup(scanId) or dict()
        except Exception:
            config = dict()

        if not config:
            return set()

        secrets = set()
        for name, value in config.items():
            if not isSecretOption(name):
                continue
            # tbl_scan_config stores every value as text; skip the ones the
            # config declares as numbers or flags (e.g. a count option).
            declared = self._declaredType(name)
            if declared is not None and declared is not str:
                continue
            secrets |= _secretForms(value)

        self._scanSecrets[scanId] = secrets
        while len(self._scanSecrets) > self.SCAN_CACHE_SIZE:
            self._scanSecrets.popitem(last=False)

        return secrets

    def secrets(self, scanId: str = None) -> list:
        """Return every value to mask for a record, longest first.

        Args:
            scanId (str): scan instance ID of the record, if any

        Returns:
            list: values to mask
        """
        found = self.optsSecrets() | self.scanSecrets(scanId)
        return sorted(found, key=len, reverse=True)

    def redact(self, text: str, scanId: str = None) -> str:
        """Mask secret option values in a string.

        Args:
            text (str): text to mask
            scanId (str): scan instance ID the text belongs to, if any

        Returns:
            str: masked text
        """
        if not text or not isinstance(text, str):
            return text

        for secret in self.secrets(scanId):
            if secret in text:
                text = text.replace(secret, SECRET_MASK)

        return text

    def filter(self, record: 'logging.LogRecord') -> bool:
        """Mask the record's message, traceback and stack text in place.

        Args:
            record (logging.LogRecord): Log event record

        Returns:
            bool: always True; the record is never dropped
        """
        if getattr(record, '_sfRedacted', None) == id(self):
            return True

        # An exception escaping a filter would end the QueueListener thread
        # and with it all logging, so a failure here must not propagate.
        try:
            self._redactRecord(record)
        except Exception:  # noqa: S110
            pass

        record._sfRedacted = id(self)
        return True

    def _redactRecord(self, record: 'logging.LogRecord') -> None:
        """Mask one record in place (see filter).

        Args:
            record (logging.LogRecord): Log event record
        """
        scanId = getattr(record, "scanId", None)

        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)

        record.msg = self.redact(message, scanId)
        record.args = None
        if hasattr(record, 'message'):
            record.message = record.msg

        # Format the traceback now, so that the masked text is what the
        # handlers' formatters use (they reuse record.exc_text).
        if record.exc_info and not record.exc_text:
            with suppress(Exception):
                record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self.redact(record.exc_text, scanId)
        if record.stack_info:
            record.stack_info = self.redact(record.stack_info, scanId)


class SpiderFootSqliteLogHandler(logging.Handler):
    """Handler for logging to SQLite database.

    This ensure all sqlite logging is done from a single
    process and a single database handle.

    Configured secret option values are masked before a record is queued
    for tbl_scan_log (see SpiderFootLogRedactor).

    Records are written in batches, but a batch is written at once when it
    holds an error, a scan's last status line ('Scan [..] completed.',
    'aborted.', 'failed: ...') or a record older than FLUSH_INTERVAL
    seconds. Without that, a long-running web UI kept a scan's final
    lines in memory until some later scan logged enough to fill the batch.
    """

    # A scan's final status lines; nothing may follow them to fill the batch
    SCAN_END_MESSAGE = re.compile(r'Scan \[[^\]]*\] (?:completed|aborted|failed)')

    # Seconds a batched record may wait for the batch to fill
    FLUSH_INTERVAL = 2.0

    def __init__(self, opts: dict, redactor: SpiderFootLogRedactor = None) -> None:
        """Initialise the handler.

        Args:
            opts (dict): SpiderFoot config; '__database' names the database
            redactor (SpiderFootLogRedactor): shared redactor; one is made from opts if not given
        """
        self.opts = opts
        self.dbh = None
        self.batch = []
        if self.opts.get('_debug', False):
            self.batch_size = 100
        else:
            self.batch_size = 5
        self.shutdown_hook = False
        super().__init__()
        self.redactor = redactor if redactor is not None else SpiderFootLogRedactor(opts)

    def emit(self, record: 'logging.LogRecord') -> None:
        """Queue a scan's log record for tbl_scan_log, with secrets masked.

        Args:
            record (logging.LogRecord): Log event record
        """
        if not self.shutdown_hook:
            atexit.register(self.logBatch)
            self.shutdown_hook = True
        scanId = getattr(record, "scanId", None)
        component = getattr(record, "module", None)
        if not scanId:
            return

        # An exception escaping emit() would end the QueueListener thread,
        # and all logging with it; report it the way logging handlers do.
        try:
            self.redactor.filter(record)
            level = ("STATUS" if record.levelname == "INFO" else record.levelname)
            message = record.getMessage()
            now = time.time()
            self.batch.append((scanId, level, message, component, now))
            if (len(self.batch) >= self.batch_size
                    or record.levelno >= logging.ERROR
                    or now - self.batch[0][4] >= self.FLUSH_INTERVAL
                    or self.SCAN_END_MESSAGE.match(message)):
                self.logBatch()
        except Exception:
            self.handleError(record)

    def flush(self) -> None:
        """Write any batched records (logging.shutdown() calls this at exit)."""
        with suppress(Exception):
            self.logBatch()

    def close(self) -> None:
        """Write any batched records, then close the handler."""
        with suppress(Exception):
            self.logBatch()
        super().close()

    def logBatch(self):
        """Write the batched records to tbl_scan_log."""
        batch = self.batch
        self.batch = []
        if not batch:
            return
        if self.dbh is None:
            # Create a new database handle when the first log batch is processed
            self.makeDbh()
        logResult = self.dbh.scanLogEvents(batch)
        if logResult is False:
            # Try to recreate database handle if insert failed
            self.makeDbh()
            self.dbh.scanLogEvents(batch)

    def makeDbh(self) -> None:
        """Open the database handle used for writing log batches."""
        self.dbh = SpiderFootDb(self.opts)


def logListenerSetup(loggingQueue, opts: dict = None) -> 'logging.handlers.QueueListener':
    """Create and start a SpiderFoot log listener in its own thread.

    This function should be called as soon as possible in the main
    process, or whichever process is attached to stdin/stdout.

    Every handler (console, debug and error files, and the database) masks
    configured secret option values with one shared SpiderFootLogRedactor.

    Args:
        loggingQueue (Queue): Queue (accepts both normal and multiprocessing queue types)
                              Must be instantiated in the main process.
        opts (dict): SpiderFoot config

    Returns:
        spiderFootLogListener (logging.handlers.QueueListener): Log listener
    """
    if opts is None:
        opts = dict()
    doLogging = opts.get("__logging", True)
    debug = opts.get("_debug", False)
    logLevel = (logging.DEBUG if debug else logging.INFO)

    redactor = SpiderFootLogRedactor(opts)

    # Log to terminal
    console_handler = logging.StreamHandler(sys.stderr)

    # Log debug messages to file
    log_dir = SpiderFootHelpers.logPath()
    debug_handler = logging.handlers.TimedRotatingFileHandler(
        f"{log_dir}/spiderfoot.debug.log",
        when="d",
        interval=1,
        backupCount=30
    )

    # Log error messages to file
    error_handler = logging.handlers.TimedRotatingFileHandler(
        f"{log_dir}/spiderfoot.error.log",
        when="d",
        interval=1,
        backupCount=30
    )

    # Filter by log level
    console_handler.addFilter(lambda x: x.levelno >= logLevel)
    debug_handler.addFilter(lambda x: x.levelno >= logging.DEBUG)
    error_handler.addFilter(lambda x: x.levelno >= logging.WARN)

    # Mask secrets; after the level filters, so dropped records cost nothing
    for handler in (console_handler, debug_handler, error_handler):
        handler.addFilter(redactor)

    # Set log format
    log_format = logging.Formatter("%(asctime)s [%(levelname)s] %(module)s : %(message)s")
    debug_format = logging.Formatter("%(asctime)s [%(levelname)s] %(filename)s:%(lineno)s : %(message)s")
    console_handler.setFormatter(log_format)
    debug_handler.setFormatter(debug_format)
    error_handler.setFormatter(debug_format)

    if doLogging:
        handlers = [console_handler, debug_handler, error_handler]
    else:
        handlers = []

    if doLogging and opts is not None:
        sqlite_handler = SpiderFootSqliteLogHandler(opts, redactor=redactor)
        sqlite_handler.setLevel(logLevel)
        sqlite_handler.setFormatter(log_format)
        handlers.append(sqlite_handler)
    spiderFootLogListener = QueueListener(loggingQueue, *handlers)
    spiderFootLogListener.start()
    atexit.register(stop_listener, spiderFootLogListener)
    return spiderFootLogListener


def logWorkerSetup(loggingQueue) -> 'logging.Logger':
    """Root SpiderFoot logger.

    Args:
        loggingQueue (Queue): TBD

    Returns:
        logging.Logger: Logger
    """
    log = logging.getLogger("spiderfoot")
    # Don't do this more than once
    if len(log.handlers) == 0:
        log.setLevel(logging.DEBUG)
        queue_handler = QueueHandler(loggingQueue)
        log.addHandler(queue_handler)
    return log


def stop_listener(listener: 'logging.handlers.QueueListener') -> None:
    """Stop a log listener, once: a listener stopped already is left alone.

    logListenerSetup() registers this with atexit, and SpiderFootWebUi.close()
    may have stopped the listener before.

    Args:
        listener: (logging.handlers.QueueListener): the listener
    """
    if getattr(listener, '_thread', None) is None:
        return
    with suppress(Exception):
        listener.stop()
