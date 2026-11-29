# -*- coding: utf-8 -*-
"""Module catalog: metadata about the SpiderFoot modules in the local checkout.

The web UI's ``/modules`` endpoint only returns names and descriptions, so the
MCP server reads use cases, categories, flags, produced and consumed event
types, and which options hold API credentials, from the module classes in the
``modules/`` directory next to this package. Loading is tolerant: a module that
fails to import (for example while it is being edited) is skipped and reported
instead of breaking the whole catalog.
"""

import importlib
import logging
import os
import re
import sys
import threading
import typing

log = logging.getLogger("sfmcp.catalog")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_MODULES_DIR = os.path.join(REPO_ROOT, "modules")
DEFAULT_CORRELATIONS_DIR = os.path.join(REPO_ROOT, "correlations")
IGNORED_FILES = ("sfp_template.py",)

# Option names that hold credentials or account identifiers needed by an API
# (a user name for a service, such as searxng_username, is one too).
_CREDENTIAL_OPT_RE = re.compile(r"(api_?key|apikey|password|passwd|secret|token)", re.IGNORECASE)
_CREDENTIAL_OPT_NAMES = frozenset({"username", "user_id", "cse_id", "google_cse_id", "client_id"})
# Options holding a URL (url, searxng_url, blocklist_url ...). A URL is not a
# credential, but one written https://user:password@host carries one: the
# redactor masks its user information (redact.candidates).
_URL_OPT_RE = re.compile(r"(^|_)url$", re.IGNORECASE)


# Global options holding proxy credentials.
GLOBAL_CREDENTIAL_OPTIONS = ("_socks4user", "_socks5pwd")


def is_credential_name(name: str) -> bool:
    """Whether an option name looks like an API key, password, token, user name or account id."""
    return (bool(_CREDENTIAL_OPT_RE.search(name)) or name in _CREDENTIAL_OPT_NAMES
            or name.lower().endswith("_username"))


def is_url_option_name(name: str) -> bool:
    """Whether an option name denotes a URL, which may carry user:password@."""
    return bool(_URL_OPT_RE.search(name or ""))


def credential_options(opts: typing.Dict[str, typing.Any]) -> typing.List[str]:
    """Names of the module options that hold API keys or account credentials."""
    names = []
    for name, default in (opts or {}).items():
        if name.startswith("_") or not isinstance(default, str):
            continue
        if is_credential_name(name):
            names.append(name)
    return sorted(names)


def url_options(opts: typing.Dict[str, typing.Any]) -> typing.List[str]:
    """Names of the module options that hold a URL (whose user information, if any, is a credential)."""
    return sorted(name for name, default in (opts or {}).items()
                  if not name.startswith("_") and isinstance(default, str) and is_url_option_name(name)
                  and not is_credential_name(name))


class ModuleCatalog:
    """Lazily loaded metadata for the modules in a SpiderFoot ``modules/`` directory."""

    def __init__(self, modules_dir: str = DEFAULT_MODULES_DIR) -> None:
        self.modules_dir = os.path.abspath(modules_dir)
        self._lock = threading.Lock()
        self._raw: typing.Optional[typing.Dict[str, dict]] = None
        self._info: typing.Dict[str, dict] = {}
        self.load_errors: typing.Dict[str, str] = {}

    def _ensure_importable(self) -> None:
        parent = os.path.dirname(self.modules_dir)
        if parent not in sys.path:
            sys.path.insert(0, parent)

    def _load(self) -> None:
        if not os.path.isdir(self.modules_dir):
            log.warning("Modules directory %s does not exist; module metadata unavailable", self.modules_dir)
            self._raw = {}
            return
        self._ensure_importable()
        raw: typing.Dict[str, dict] = {}
        errors: typing.Dict[str, str] = {}
        for filename in sorted(os.listdir(self.modules_dir)):
            if not filename.startswith("sfp_") or not filename.endswith(".py") or filename in IGNORED_FILES:
                continue
            name = filename[:-3]
            try:
                mod = importlib.import_module(f"modules.{name}")
                obj = getattr(mod, name)()
                entry = obj.asdict()
                entry["object"] = obj
            except Exception as e:  # noqa: BLE001 - a broken module must not break the catalog
                errors[name] = f"{type(e).__name__}: {str(e)[:200]}"
                continue
            raw[name] = entry
        if errors:
            log.warning("Skipped %d module(s) that failed to load: %s", len(errors), ", ".join(sorted(errors)))
        self._raw = raw
        self.load_errors = errors
        self._info = {name: self._describe(name, entry) for name, entry in raw.items()}

    @staticmethod
    def _describe(name: str, entry: dict) -> dict:
        meta = entry.get("meta") or {}
        source = meta.get("dataSource") or {}
        opts = entry.get("opts") or {}
        labels = list(entry.get("labels") or [])
        return {
            "name": name,
            "title": meta.get("name") or name,
            "description": entry.get("descr") or "",
            "use_cases": list(entry.get("group") or []),
            "categories": list(entry.get("cats") or []),
            "flags": labels,
            "provides": list(entry.get("provides") or []),
            "consumes": list(entry.get("consumes") or []),
            "website": source.get("website") if isinstance(source, dict) else None,
            # "apikey": no results without a key; "apikey-optional": works
            # without one, and a key raises its limits or adds lookups
            "needs_api_key": "apikey" in labels,
            "api_key_optional": "apikey-optional" in labels,
            "key_options": credential_options(opts),
            # never listed by the tools: only used to mask user:password@ in their values
            "url_options": url_options(opts),
            "internal": name.startswith("sfp__"),
        }

    def ensure_loaded(self) -> None:
        with self._lock:
            if self._raw is None:
                self._load()

    def raw_modules(self) -> typing.Dict[str, dict]:
        """Module dicts shaped like SpiderFootHelpers.loadModulesAsDict() output."""
        self.ensure_loaded()
        return dict(self._raw or {})

    def modules(self) -> typing.Dict[str, dict]:
        """Public metadata per module name (no option values)."""
        self.ensure_loaded()
        return dict(self._info)

    def get(self, name: str) -> typing.Optional[dict]:
        self.ensure_loaded()
        return self._info.get(name)

    def names(self, include_internal: bool = False) -> typing.List[str]:
        self.ensure_loaded()
        return sorted(n for n in self._info if include_internal or not n.startswith("sfp__"))

    def is_credential_option(self, module: str, opt: str) -> bool:
        """Whether ``module``'s option ``opt`` may hold a credential (by catalog, else by name).

        True for the credential options (key_options) and for URL options,
        whose values are credentials only in part: redact.candidates() picks
        the user:password@ out of a URL and leaves a URL without one alone.
        """
        if module == "GLOBAL":
            return opt in GLOBAL_CREDENTIAL_OPTIONS
        info = self.get(module)
        if info is not None:
            return opt in info["key_options"] or opt in info.get("url_options", ())
        return not opt.startswith("_") and (is_credential_name(opt) or is_url_option_name(opt))

    def default_options(self, name: str) -> typing.Dict[str, typing.Any]:
        self.ensure_loaded()
        entry = (self._raw or {}).get(name) or {}
        return dict(entry.get("opts") or {})

    def producers(self, event_types: typing.Iterable[str]) -> typing.List[str]:
        """Modules producing any of ``event_types`` (mirrors SpiderFoot.modulesProducing)."""
        wanted = set(event_types)
        out = []
        for name, info in self.modules().items():
            provides = info["provides"]
            if not provides:
                continue
            if "*" in wanted or wanted.intersection(provides):
                out.append(name)
        return out

    def select_modules(
        self,
        modules: typing.Optional[typing.List[str]] = None,
        event_types: typing.Optional[typing.List[str]] = None,
        use_case: typing.Optional[str] = None,
    ) -> typing.List[str]:
        """Select scan modules the way the web UI's /startscan does.

        Exactly one selector is used, in priority order: an explicit module
        list; modules producing the requested event types plus, recursively,
        modules producing what those consume; or every module in a use case.
        The database storage module is always added.
        """
        info = self.modules()
        modlist: typing.List[str] = []
        if modules:
            modlist = list(modules)
        elif event_types:
            modlist = self.producers(event_types)
            frontier = list(modlist)
            while frontier:
                consumed: typing.List[str] = []
                for mod in frontier:
                    consumed.extend((info.get(mod) or {}).get("consumes") or [])
                frontier = []
                for etype in consumed:
                    for mod in self.producers([etype]):
                        if mod not in modlist:
                            modlist.append(mod)
                            frontier.append(mod)
        elif use_case:
            group = use_case[0].upper() + use_case[1:].lower()
            for name, meta in info.items():
                if use_case.lower() == "all" or group in meta["use_cases"]:
                    modlist.append(name)

        selected = sorted({m for m in modlist if m != "sfp__stor_stdout"})
        if selected and "sfp__stor_db" not in selected:
            selected.append("sfp__stor_db")
            selected.sort()
        return selected
