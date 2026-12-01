# -*- coding: utf-8 -*-
"""Input validation shared by the tool layer and both backends."""

import difflib
import ipaddress
import re
import socket
import threading
import typing

from spiderfoot.cryptocurrency import COINS
from spiderfoot.helpers import SpiderFootHelpers

from .errors import InvalidInputError

SCAN_ID_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
EVENT_ID_RE = re.compile(r"^(ROOT|[A-Fa-f0-9]{16,128})$")
CORRELATION_ID_RE = re.compile(r"^[A-Za-z0-9]{1,128}$")
MODULE_NAME_RE = re.compile(r"^sfp_[a-z0-9_]{1,60}$")
EVENT_TYPE_RE = re.compile(r"^[A-Z0-9_]{1,80}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Target types SpiderFoot can scan, as returned by SpiderFootHelpers.targetTypeFromString().
TARGET_TYPES = (
    "INTERNET_NAME",
    "IP_ADDRESS",
    "IPV6_ADDRESS",
    "NETBLOCK_OWNER",
    "NETBLOCKV6_OWNER",
    "BGP_AS_OWNER",
    "EMAILADDR",
    "PHONE_NUMBER",
    "HUMAN_NAME",
    "USERNAME",
) + tuple(COINS)  # BITCOIN_ADDRESS, ETHEREUM_ADDRESS, TRON_ADDRESS, ...
_QUOTED_TYPES = ("HUMAN_NAME", "USERNAME")
INTERNAL_MODULES = ("sfp__stor_db", "sfp__stor_stdout")


def scan_id(value: str) -> str:
    """Validate a scan ID (SpiderFoot uses 8 upper-case hex characters)."""
    if not isinstance(value, str) or not SCAN_ID_RE.match(value.strip()):
        raise InvalidInputError(f"Invalid scan_id {value!r}: expected the alphanumeric ID shown by list_scans.")
    return value.strip()


def event_id(value: str) -> str:
    """Validate a result (event) ID: a SHA256 hex hash, or ROOT."""
    if not isinstance(value, str) or not EVENT_ID_RE.match(value.strip()):
        raise InvalidInputError(f"Invalid result id {value!r}: expected the hex 'id' of a result, or ROOT.")
    return value.strip()


def correlation_id(value: str) -> str:
    """Validate a correlation result ID."""
    if not isinstance(value, str) or not CORRELATION_ID_RE.match(value.strip()):
        raise InvalidInputError(f"Invalid correlation id {value!r}.")
    return value.strip()


def plain_text(value: typing.Optional[str], field: str, max_len: int, required: bool = False) -> typing.Optional[str]:
    """Validate free text: bounded length, no control characters."""
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise InvalidInputError(f"{field} must not be empty.")
        return None
    if not isinstance(value, str):
        raise InvalidInputError(f"{field} must be a string.")
    value = value.strip()
    if len(value) > max_len:
        raise InvalidInputError(f"{field} is too long ({len(value)} characters, maximum {max_len}).")
    if _CONTROL_RE.search(value):
        raise InvalidInputError(f"{field} must not contain control characters or newlines.")
    return value


def suggest(value: str, choices: typing.Iterable[str], n: int = 3) -> str:
    """Return a ' Did you mean: ...?' hint, or an empty string."""
    matches = difflib.get_close_matches(value, list(choices), n=n, cutoff=0.6)
    if not matches:
        return ""
    return f" Did you mean: {', '.join(matches)}?"


def event_type(value: typing.Optional[str], known: typing.Iterable[str]) -> typing.Optional[str]:
    """Normalise an event type (upper-case) and check that it exists."""
    if value is None or not str(value).strip():
        return None
    candidate = str(value).strip().upper()
    if candidate in ("ALL", "*"):
        return None
    known = set(known)
    if candidate.endswith("*") and EVENT_TYPE_RE.match(candidate[:-1] or "-"):
        prefix = candidate[:-1]
        matches = sorted(k for k in known if k.startswith(prefix))
        listed = ", ".join(matches[:25]) + (f" (and {len(matches) - 25} more)" if len(matches) > 25 else "")
        raise InvalidInputError(
            f"event_type takes one exact type name, not a pattern. Types matching {value!r}: "
            f"{listed or 'none'}. Call the tool once per type, or use get_scan to see which types the scan has."
        )
    if not EVENT_TYPE_RE.match(candidate) or (known and candidate not in known):
        raise InvalidInputError(
            f"Unknown event type {value!r}.{suggest(candidate, known)} Use list_event_types to see valid types."
        )
    return candidate


def event_types(values: typing.Optional[typing.List[str]], known: typing.Iterable[str]) -> typing.List[str]:
    """Validate a list of event types; ignores duplicates."""
    out: typing.List[str] = []
    known = list(known)
    for v in values or []:
        t = event_type(v, known)
        if t and t not in out:
            out.append(t)
    return out


def module_names(values: typing.Optional[typing.List[str]], known: typing.Iterable[str]) -> typing.List[str]:
    """Validate a list of module names against the modules that exist."""
    known = set(known)
    out: typing.List[str] = []
    for raw in values or []:
        if not isinstance(raw, str):
            raise InvalidInputError("Module names must be strings such as 'sfp_dnsresolve'.")
        name = raw.strip().lower()
        if name and not name.startswith("sfp_"):
            name = f"sfp_{name}"
        if not MODULE_NAME_RE.match(name):
            raise InvalidInputError(f"Invalid module name {raw!r}: expected a name such as 'sfp_dnsresolve'.")
        if name in INTERNAL_MODULES:
            raise InvalidInputError(f"{name} is an internal storage module and is added automatically.")
        if known and name not in known:
            raise InvalidInputError(f"Unknown module {raw!r}.{suggest(name, known)} Use list_modules to see valid modules.")
        if name not in out:
            out.append(name)
    return out


_ADDRESS_TYPES = {"IP_ADDRESS": "IPv4 address", "IPV6_ADDRESS": "IPv6 address", "NETBLOCK_OWNER": "IPv4 netblock",
                  "NETBLOCKV6_OWNER": "IPv6 netblock"}


def _valid_address(value: str, target_type: str) -> bool:
    try:
        if target_type in ("IP_ADDRESS", "IPV6_ADDRESS"):
            ipaddress.ip_address(value)
        else:
            ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def scan_target(target: str, target_type: typing.Optional[str] = None) -> typing.Tuple[str, str, str]:
    """Validate a scan target and work out its SpiderFoot target type.

    SpiderFoot recognises usernames and human names only when they are wrapped
    in double quotes. Callers may either quote them or pass ``target_type``.

    Args:
        target: target as supplied by the caller.
        target_type: optional explicit target type (one of TARGET_TYPES).

    Returns:
        tuple: (target as the web UI expects it, i.e. quoted for names;
        normalised target as SpiderFoot stores it; target type)

    Raises:
        InvalidInputError: target missing, malformed or of an unsupported type.
    """
    value = plain_text(target, "target", 255, required=True)
    if target_type is not None and target_type not in TARGET_TYPES:
        raise InvalidInputError(f"Unsupported target_type {target_type!r}; expected one of {', '.join(TARGET_TYPES)}.")

    quoted = value
    if target_type in _QUOTED_TYPES and not (value.startswith('"') and value.endswith('"')):
        quoted = f'"{value.strip(chr(34))}"'
    elif target_type is None and " " in value and not value.startswith('"'):
        # A bare phrase with spaces can only be a human name.
        quoted = f'"{value}"'

    detected = SpiderFootHelpers.targetTypeFromString(quoted)
    if detected in _ADDRESS_TYPES and not _valid_address(value, detected):
        if detected == "IPV6_ADDRESS" and ":" not in value:
            detected = None  # SpiderFoot takes any word of the letters a-f ("cafe") for an IPv6 address
        else:
            raise InvalidInputError(f"{value!r} is not a valid {_ADDRESS_TYPES[detected]}.")
    if detected is None:
        raise InvalidInputError(
            f"Could not recognise {value!r} as a SpiderFoot target. Supported: domain or host name, IPv4/IPv6 "
            "address, CIDR netblock, ASN (digits), e-mail address, phone number (+ and digits), cryptocurrency "
            f"address ({', '.join(c.name for c in COINS.values())}), "
            "or a username / human name (set target_type to USERNAME or HUMAN_NAME, or wrap it in double quotes)."
        )
    if target_type is not None and detected != target_type:
        raise InvalidInputError(f"Target {value!r} looks like {detected}, not {target_type}.")

    if detected in _QUOTED_TYPES:
        normalised = quoted.replace('"', "")
    elif detected in COINS:
        # the case of an address is part of it
        normalised = quoted
    else:
        normalised = quoted.lower()
    return quoted, normalised, detected


def sql_like_escape(value: str) -> str:
    """Escape LIKE wildcards so a substring search matches literally (ESCAPE '\\')."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# Letters treated as one letter by searches: Turkish dotted/dotless i in both cases.
_I_GROUP = frozenset("iIİı")


def _case_variants(ch: str) -> typing.List[str]:
    """Single-character case variants of ``ch`` (closure over lower/upper/casefold)."""
    if ch in _I_GROUP:
        return sorted(_I_GROUP)
    variants = {ch}
    for _ in range(2):
        for v in list(variants):
            for w in (v.lower(), v.upper(), v.casefold()):
                if len(w) == 1:
                    variants.add(w)
    return sorted(variants)


def casefold_glob(value: str) -> str:
    """SQLite GLOB pattern matching ``value`` as a case-insensitive substring.

    SQLite's LIKE only folds ASCII letters, so a search for "ŞÜKRÜ" would miss
    "şükrü". GLOB is case-sensitive but supports character sets, so every letter
    becomes the set of its case variants ("[Şş][Üü][Kk][Rr][Üü]"), with Turkish
    i, I, İ and ı treated as one letter. GLOB metacharacters are matched
    literally. The same pattern works through the web UI's /query endpoint.
    """
    parts = ["*"]
    for ch in value:
        if ch in "*?[":
            parts.append(f"[{ch}]")
            continue
        variants = _case_variants(ch)
        parts.append(ch if len(variants) == 1 else "[" + "".join(variants) + "]")
    parts.append("*")
    return "".join(parts)


def casefold_match(needle: str, text: typing.Optional[str]) -> bool:
    """Python twin of casefold_glob(), for rows filtered client-side."""
    if not isinstance(text, str):
        return False

    def fold(s: str) -> str:
        return "".join("i" if c in _I_GROUP else c for c in s.casefold().replace("i̇", "i"))

    return fold(needle) in fold(text)


# ------------------------------------------------------------ target policy

# Non-public address space (IANA special-purpose registries, plus CGNAT and
# multicast). Targets inside it reach the MCP host's own networks.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001:db8::/32",
    "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
))
# Names that only resolve inside private networks.
_INTERNAL_SUFFIXES = ("localhost", "local", "internal", "intranet", "lan", "home", "corp", "private",
                      "localdomain", "home.arpa", "in-addr.arpa", "ip6.arpa", "test", "invalid", "example")
MAX_NETBLOCK_PREFIX = {4: 16, 6: 48}
RESOLVE_TIMEOUT = 3.0


def is_public_address(addr: typing.Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """True for globally routable unicast addresses (embedded IPv4 addresses are checked too)."""
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = addr.ipv4_mapped or addr.sixtofour or (addr.teredo[1] if addr.teredo else None)
        if embedded is not None and not is_public_address(embedded):
            return False
    if any(addr in net for net in _INTERNAL_NETWORKS if net.version == addr.version):
        return False
    return bool(addr.is_global) and not addr.is_multicast


def _resolve(name: str) -> typing.Optional[typing.List[str]]:
    """Addresses ``name`` resolves to, or None if resolution failed or timed out."""
    result: typing.Dict[str, typing.Any] = {}

    def lookup() -> None:
        try:
            result["addrs"] = sorted({info[4][0] for info in socket.getaddrinfo(name, None)})
        except (OSError, UnicodeError):
            result["addrs"] = None

    worker = threading.Thread(target=lookup, name="sfmcp-resolve", daemon=True)
    worker.start()
    worker.join(RESOLVE_TIMEOUT)
    return result.get("addrs")


def check_target_policy(target: str, target_type: str,
                        resolver: typing.Optional[typing.Callable[[str], typing.Optional[typing.List[str]]]] = None) -> None:
    """Refuse targets that point into internal networks (agent-started scans only).

    Rejects loopback, private, link-local, CGNAT, reserved, documentation and
    multicast addresses and netblocks overlapping them, netblocks larger than
    /16 (IPv4) or /48 (IPv6), host names under internal suffixes such as
    .local or .internal, and host names that resolve only to internal
    addresses. The operator can lift this with --allow-internal-targets.

    Raises:
        InvalidInputError: the target is internal or too large.
    """
    hint = " Internal targets need an operator to restart sfmcp with --allow-internal-targets."
    if target_type in ("IP_ADDRESS", "IPV6_ADDRESS"):
        addr = ipaddress.ip_address(target)
        if not is_public_address(addr):
            raise InvalidInputError(f"Refusing to scan {target}: it is not a public internet address.{hint}")
        return
    if target_type in ("NETBLOCK_OWNER", "NETBLOCKV6_OWNER"):
        net = ipaddress.ip_network(target, strict=False)
        limit = MAX_NETBLOCK_PREFIX[net.version]
        if net.prefixlen < limit:
            raise InvalidInputError(f"Refusing to scan {target}: netblocks larger than /{limit} are not accepted "
                                    f"from an agent.{hint}")
        if any(net.overlaps(n) for n in _INTERNAL_NETWORKS if n.version == net.version):
            raise InvalidInputError(f"Refusing to scan {target}: it overlaps non-public address space.{hint}")
        return
    if target_type in ("INTERNET_NAME", "EMAILADDR"):
        host = target.rsplit("@", 1)[-1].strip(".").lower()
        if any(host == s or host.endswith("." + s) for s in _INTERNAL_SUFFIXES):
            raise InvalidInputError(f"Refusing to scan {target}: {host} is an internal or reserved name.{hint}")
        if target_type == "INTERNET_NAME":
            addrs = (resolver or _resolve)(host)
            parsed = []
            for a in addrs or []:
                try:
                    parsed.append(ipaddress.ip_address(a.split("%", 1)[0]))
                except ValueError:
                    continue
            if parsed and not any(is_public_address(a) for a in parsed):
                raise InvalidInputError(f"Refusing to scan {target}: it resolves only to non-public addresses "
                                        f"({', '.join(str(a) for a in parsed[:4])}).{hint}")
