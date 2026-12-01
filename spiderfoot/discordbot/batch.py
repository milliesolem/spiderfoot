# -*- coding: utf-8 -*-
"""/sf-batch: one list of targets, typed in one go, made into one scan per target.

Targets are separated by commas, semicolons, spaces or line breaks; a name
with spaces goes in double quotes, as in SpiderFoot. Unless a type is given,
each target's type is detected, and a word SpiderFoot does not recognise is
taken as a username, so ``alice, bob, @carol`` is three usernames. So is a
number: an AS number is written ``AS13335``. A phone number may be written in
groups (``+44 20 7946 0958``). Something shaped like a cryptocurrency address
whose checksum is wrong is refused, not searched as a username.
"""

import concurrent.futures
import re
import typing

from spiderfoot import cryptocurrency
from spiderfoot.mcp import shaping, validate
from spiderfoot.mcp.errors import InvalidInputError

from .service import friendly

# A batch makes one scan per target; they start as --max-active-scans allows.
BATCH_LIMIT = 50
# Targets one /sf-batch reads at most, duplicates and refused ones included.
TOKEN_LIMIT = 500

_TOKEN = re.compile(r'"([^"]*)"|([^\s,;"]+)')
_NAME_SEPARATORS = re.compile(r"[\n,;]+")
_HANDLE = re.compile(r"^@[^@\s]+$")
# @name@instance (the Fediverse): the name part is the username
_FEDIVERSE = re.compile(r"^@([^@\s]+)@[^@\s]+\.[^@\s]+$")
_ASN = re.compile(r"^AS(\d{1,10})$", re.IGNORECASE)
_MENTION = re.compile(r"^<(?:@[!&]?|#)\d+>$")
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
# "+" and digit groups, as phone numbers are often written; joined into one target
_PHONE = re.compile(r"\+\d+(?:[ .()-]{1,2}\d+)*")
PHONE_DIGITS = 15  # E.164
# Phone keyboards type curly quotes.
_QUOTES = str.maketrans({"\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"', "\u00ab": '"', "\u00bb": '"'})
# Copy-paste leftovers that never belong in a target: zero-width spaces and joiners, the word joiner,
# the byte order mark and the soft hyphen. Other invisible or text-direction characters refuse the target.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200d\u2060\ufeff]")


def _phone(match: re.Match) -> str:
    """A phone number in groups as one target; groups beyond 15 digits are left as targets of their own."""
    groups = re.findall(r"\d+", match[0])
    kept, digits = [], 0
    for group in groups:
        if kept and digits + len(group) > PHONE_DIGITS:
            break
        kept.append(group)
        digits += len(group)
    return " ".join(["+" + "".join(kept)] + groups[len(kept):])


def split_targets(text: str, target_type: typing.Optional[str] = None) -> typing.List[str]:
    """The targets in what was typed, in order, quoted ones kept in their quotes."""
    text = _INVISIBLE.sub("", text.translate(_QUOTES))
    if target_type == "HUMAN_NAME":
        return [t.strip().strip('"').strip() for t in _NAME_SEPARATORS.split(text) if t.strip().strip('"').strip()]
    if target_type is None:
        text = _PHONE.sub(_phone, text)
    tokens = []
    for quoted, bare in _TOKEN.findall(text):
        if quoted.strip():
            tokens.append(f'"{quoted.strip()}"')
        elif bare:
            tokens.append(bare)
    return tokens


def _username(token: str) -> typing.Tuple[str, str]:
    token = token.strip('"')
    fediverse = _FEDIVERSE.match(token)
    if fediverse:
        token = fediverse[1]
    elif _HANDLE.match(token):
        token = token[1:]
    return validate.scan_target(token, "USERNAME")[1:]


def classify(token: str, target_type: typing.Optional[str] = None) -> typing.Tuple[str, str]:
    """(target as SpiderFoot stores it, its type) for one token; InvalidInputError when it is no target.

    With no ``target_type``, ``@name``, numbers and words that are nothing else are usernames.
    """
    if _MENTION.match(token):
        raise InvalidInputError("a Discord mention; type the username instead")
    if _URL.match(token):
        raise InvalidInputError("a link; give the username, or the site's domain")
    if shaping.sanitize(token)[1]:
        raise InvalidInputError("it contains invisible or text-direction characters")
    if target_type == "USERNAME":
        return _username(token)
    if target_type is not None:
        return validate.scan_target(token, target_type)[1:]
    asn = _ASN.match(token)
    if asn:
        return validate.scan_target(asn[1])[1:]
    if _HANDLE.match(token) or _FEDIVERSE.match(token) or token.isdigit():
        return _username(token)
    try:
        return validate.scan_target(token)[1:]
    except InvalidInputError as e:
        if "Could not recognise" not in str(e) or " " in token or '"' in token:
            raise
        if cryptocurrency.looks_like(token):
            raise InvalidInputError("looks like a cryptocurrency address, but its checksum is wrong; check it for "
                                    "typos") from None
        return _username(token)


def parse(text: str, target_type: typing.Optional[str] = None) -> typing.List[dict]:
    """Batch items for what was typed: each a waiting target, or a skipped one with the reason.

    Duplicates (the same target and type, in any case) are dropped.
    """
    items: typing.List[dict] = []
    seen: typing.Set[typing.Tuple[str, str]] = set()
    for token in split_targets(text, target_type):
        try:
            target, detected = classify(token, target_type)
        except InvalidInputError as e:
            reason = "not a target SpiderFoot recognises" if "Could not recognise" in str(e) else friendly(str(e))
            # shown in the reply as typed, with hidden characters as visible escapes
            items.append(item(shaping.sanitize(token.strip('"')[:255])[0], None, "skipped", reason))
            continue
        key = (detected, target.casefold())
        if key in seen:
            continue
        seen.add(key)
        items.append(item(target, detected))
    return items


def item(target: str, target_type: typing.Optional[str], state: str = "waiting",
         error: typing.Optional[str] = None) -> dict:
    """A batch target as the watchlist keeps it (see Watchlist)."""
    return {"target": target, "type": target_type, "state": state, "scan_id": None, "error": error,
            "ended": False, "status": None, "name": None, "since": 0, "attempts": 0}


def _refusal(item: dict) -> typing.Optional[str]:
    try:
        validate.check_target_policy(item["target"], item["type"])
    except (InvalidInputError, ValueError) as e:
        return friendly(str(e))
    return None


def apply_policy(items: typing.List[dict]) -> None:
    """Skip the targets the target policy refuses (internal addresses and names, huge netblocks).

    Host names are resolved, a few at a time, so call this off the event loop.
    """
    waiting = [i for i in items if i["state"] == "waiting"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="sfdiscord-policy") as pool:
        refusals = list(pool.map(_refusal, waiting))
    for item, refusal in zip(waiting, refusals, strict=True):
        if refusal:
            item.update(state="skipped", error=refusal)
