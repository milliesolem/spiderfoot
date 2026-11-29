# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         config
# Purpose:      SpiderFoot's default global options, shared by sf.py (web UI and
#               command-line scans) and the MCP scan runner.
#
# Licence:      MIT
# -------------------------------------------------------------------------------
"""Default global configuration.

Every entry point builds its configuration from ``default_config()``, then
lets the settings saved in the database override it
(``SpiderFoot.configUnserialize``). Each call returns a new dict, so callers
can change theirs freely.
"""

import typing

from spiderfoot.helpers import SpiderFootHelpers

# Sent with every HTTP request unless an operator sets another in Settings
# (global option _useragent, which also takes "@file" or a URL of a list).
# Keep it a current mainstream browser release: sites refuse outdated ones
# (in 2026 isc.sans.edu, dev.to, public-api.wordpress.com and others refused the
# Firefox 62 string used until then). Firefox sends no client hints, so a
# Firefox string is consistent with requests' headers; some sites refuse a
# Chrome string that arrives without them.
DEFAULT_USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0"

# Defaults of earlier versions. Saving Settings stores every option, untouched
# defaults included, so many databases hold an old default as if an operator
# had chosen it. Such values are dropped when saved settings are read, and the
# current default applies; any other saved value is kept.
FORMER_DEFAULTS = {
    '_useragent': frozenset({
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:62.0) Gecko/20100101 Firefox/62.0",
    }),
}

GLOBAL_OPTION_DESCRIPTIONS = {
    '_debug': "Enable debugging?",
    '_maxthreads': "Max number of modules to run concurrently",
    '_useragent': "User-Agent string to use for HTTP requests. The default is a current Firefox release; replace it "
                  "if sites refuse it. Prefix with an '@' to randomly select the User Agent from a file containing user "
                  "agent strings for each request, e.g. @C:\\useragents.txt or @/home/bob/useragents.txt. Or supply a URL "
                  "to load the list from there.",
    '_dnsserver': "Override the default resolver with another DNS server. For example, 8.8.8.8 is Google's open DNS server.",
    '_fetchtimeout': "Number of seconds before giving up on a HTTP request.",
    '_internettlds': "List of Internet TLDs.",
    '_internettlds_cache': "Hours to cache the Internet TLD list. This can safely be quite a long time given that the list doesn't change too often.",
    '_genericusers': "List of usernames that if found as usernames or as part of e-mail addresses, should be treated differently to non-generics.",
    '_socks1type': "SOCKS Server Type. Can be '4', '5', 'HTTP' or 'TOR'",
    '_socks2addr': 'SOCKS Server IP Address.',
    '_socks3port': 'SOCKS Server TCP Port. Usually 1080 for 4/5, 8080 for HTTP and 9050 for TOR.',
    '_socks4user': 'SOCKS Username. Valid only for SOCKS4 and SOCKS5 servers.',
    '_socks5pwd': "SOCKS Password. Valid only for SOCKS5 servers.",
    '_modulesenabled': "Modules enabled for the scan."  # This is a hack to get a description for an option not actually available.
}


def default_config(database: typing.Optional[str] = None) -> dict:
    """SpiderFoot's 'global' configuration options, with their defaults.

    These can be overridden on a per-module basis, and some will be overridden
    from saved configuration settings stored in the database.

    Args:
        database (str): path of the SQLite database; default spiderfoot.db in
            SpiderFootHelpers.dataPath() ($SPIDERFOOT_DATA or ~/.spiderfoot)

    Returns:
        dict: a new dict on every call
    """
    return {
        '_debug': False,  # Debug
        '_maxthreads': 3,  # Number of modules to run concurrently
        '__logging': True,  # Logging in general
        '__outputfilter': None,  # Event types to filter from modules' output
        '_useragent': DEFAULT_USER_AGENT,  # User-Agent to use for HTTP requests
        '_dnsserver': '',  # Override the default resolver
        '_fetchtimeout': 5,  # number of seconds before giving up on a fetch
        '_internettlds': 'https://publicsuffix.org/list/effective_tld_names.dat',
        '_internettlds_cache': 72,
        '_genericusers': ",".join(SpiderFootHelpers.usernamesFromWordlists(['generic-usernames'])),
        '__database': database or f"{SpiderFootHelpers.dataPath()}/spiderfoot.db",
        '__modules__': None,  # List of modules. Will be set after start-up.
        '__correlationrules__': None,  # List of correlation rules. Will be set after start-up.
        '_socks1type': '',
        '_socks2addr': '',
        '_socks3port': '',
        '_socks4user': '',
        '_socks5pwd': '',
    }


def saved_settings(saved: dict) -> dict:
    """Settings read from the database (SpiderFootDb.configGet), minus former defaults.

    Args:
        saved (dict): option name (or "sfp_x:option") to saved value

    Returns:
        dict: the settings to apply over default_config()
    """
    return {opt: val for opt, val in saved.items() if val not in FORMER_DEFAULTS.get(opt, ())}


def global_option_descriptions() -> dict:
    """Descriptions of the global options, shown in Settings.

    Returns:
        dict: a new dict on every call
    """
    return dict(GLOBAL_OPTION_DESCRIPTIONS)
