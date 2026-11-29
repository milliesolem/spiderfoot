# -*- coding: utf-8 -*-
"""Redaction of credentials from everything the MCP server returns.

SpiderFoot writes request URLs into the scan log, and many modules put their
API key in the URL path or query string. SpiderFoot's own masking
(``SpiderFoot.removeUrlCreds``) only covers a few parameter names, so the
server masks credentials itself before any text leaves it:

- every configured value of a module's credential options (API keys,
  passwords, tokens, user names, account ids), from the saved settings and
  from every scan's stored configuration, plus its URL-encoded form; of an
  auth header option ("Authorization: Bearer x") also the header's value and
  token; of a URL option (url, searxng_url) only the user information of a
  URL written https://user:password@host, and its password and user name;
- the start of such a value left at the end of a clipped string;
- in log messages, the value of URL parameters with credential-like names
  (``key=``, ``token=``, ``apiKey=``, ``access_token=``, ``auth=`` ...).
"""

import re
import typing
import urllib.parse

from . import shaping
from .catalog import is_credential_name, is_url_option_name

MASK = "[REDACTED]"
MIN_SECRET_LENGTH = 6
MIN_IDENTIFIER_LENGTH = 8
_MIN_PARTIAL = 6

# Credential-like URL parameters, masked in log messages whatever their value.
_PARAM_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])((?:api[_-]?key|apikey|app[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|key|"
    r"access[_-]?token|auth[_-]?token|api[_-]?token|token|auth|secret|client[_-]?secret|password|passwd|pass|pwd|"
    r"signature|sig|session|sessionid)=)([A-Za-z0-9._~%+/=-]+)")
# Strings under these keys are log messages: the parameter pass applies to them.
MESSAGE_KEYS = frozenset({"message"})
_STRONG_OPT_RE = re.compile(r"(api_?key|apikey|password|passwd|secret|token|pwd)", re.IGNORECASE)


def is_strong_option(name: str) -> bool:
    """Whether an option name denotes a secret (key, password, token) rather than an account identifier."""
    return bool(_STRONG_OPT_RE.search(name))


def candidate(value: typing.Any, option: str) -> typing.Optional[str]:
    """The secret to mask for one option value, or None if it is too short to mask safely."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    minimum = MIN_SECRET_LENGTH if is_strong_option(option) else MIN_IDENTIFIER_LENGTH
    if len(value) < minimum or value.lower() in ("true", "false", "none", "null"):
        return None
    return value


# scheme://authority, the user information being everything before the last @ of the authority
_URL_AUTHORITY_RE = re.compile(r"^\s*(?:[A-Za-z][A-Za-z0-9+.-]*:)?//([^/?#\s]*)")


def _url_userinfo(value: str) -> typing.List[str]:
    """Secrets in a URL's user information: user:password, the password and the user name."""
    match = _URL_AUTHORITY_RE.match(value)
    if not match or "@" not in match.group(1):
        return []
    userinfo = match.group(1).rsplit("@", 1)[0]
    user, has_password, password = userinfo.partition(":")
    out = []
    for text, minimum in ((userinfo, MIN_SECRET_LENGTH), (password, MIN_SECRET_LENGTH),
                          # a lone user name is often a token (https://TOKEN@host)
                          (user, MIN_IDENTIFIER_LENGTH if has_password else MIN_SECRET_LENGTH)):
        for form in (text, urllib.parse.unquote(text)):
            if len(form) >= minimum:
                out.append(form)
    return out


def _auth_header_parts(value: str) -> typing.List[str]:
    """Secrets in an auth header option written "Name: value": the value, and the token after its scheme."""
    _, colon, header = value.partition(":")
    if not colon:
        return []
    header = header.strip()
    out = [header]
    scheme, _, token = header.partition(" ")
    if token.strip() and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", scheme):
        out.append(token.strip())
    return [s for s in out if len(s) >= MIN_SECRET_LENGTH]


def candidates(value: typing.Any, option: str) -> typing.List[str]:
    """Every secret to mask for one credential option's value (see the module docstring).

    Args:
        value: the option's value
        option (str): the option's name

    Returns:
        list: secrets, possibly none (a URL without user information, a value too short to mask safely)
    """
    if not isinstance(value, str):
        return []
    name = str(option or "")
    if is_url_option_name(name) and not is_credential_name(name):
        return sorted(set(_url_userinfo(value)))
    out = []
    whole = candidate(value, name)
    if whole:
        out.append(whole)
        if "auth_header" in name.lower():
            out.extend(_auth_header_parts(whole))
    return sorted(set(out))


class Redactor:
    """Masks a fixed set of secret strings."""

    def __init__(self, secrets: typing.Iterable[str] = ()) -> None:
        values = set()
        for s in secrets:
            if not isinstance(s, str) or len(s) < MIN_SECRET_LENGTH:
                continue
            values.add(s)
            for encoded in (urllib.parse.quote(s, safe=""), urllib.parse.quote_plus(s, safe="")):
                if encoded != s:
                    values.add(encoded)
        self._secrets = sorted(values, key=len, reverse=True)
        self._longest = max((len(s) for s in self._secrets), default=0)

    def __len__(self) -> int:
        return len(self._secrets)

    def redact(self, text: str, message: bool = False) -> str:
        """Mask the secrets (and, for log messages, credential URL parameters) in ``text``."""
        for s in self._secrets:
            if s in text:
                text = text.replace(s, MASK)
        if self._secrets:
            text = self._mask_partial_tail(text)
        if message:
            text = _PARAM_RE.sub(lambda m: m.group(1) + MASK, text)
        return text

    def _mask_partial_tail(self, text: str) -> str:
        """Mask a secret cut off by clipping: the text ends with the start of a secret."""
        suffix = ""
        body = text
        if body.endswith("..."):
            body, suffix = body[:-3], "..."
        tail = body[-self._longest:]
        for s in self._secrets:
            if s[:_MIN_PARTIAL] not in tail:
                continue
            for k in range(min(len(s) - 1, len(body)), _MIN_PARTIAL - 1, -1):
                if body.endswith(s[:k]):
                    return body[:-k] + MASK + suffix
        return text

    def scrub(self, obj: typing.Any, key: typing.Any = None) -> typing.Any:
        """Copy of a JSON-like structure with every string sanitised and redacted."""
        if isinstance(obj, str):
            text, _ = shaping.sanitize(obj)
            return self.redact(text, message=key in MESSAGE_KEYS)
        if isinstance(obj, dict):
            return {k: self.scrub(v, k) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.scrub(v, key) for v in obj]
        return obj
