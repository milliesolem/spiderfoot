"""Build SearXNG /search?format=json replies the way SearXNG itself serialises them.

Source: github.com/searxng/searxng at commit 254cb81591b13db0814f1dd2f38e20143839681a (2026-11-29):
  searx/result_types/_base.py   Result / MainResult msgspec structs (fields copied below, in order),
                                _normalize_url_fields, _normalize_text_fields
  searx/results.py              calculate_score(), ResultContainer.get_ordered_results()
  searx/webutils.py             get_json_response(), JSONEncoder, get_translated_errors()
msgspec==0.22.0 as pinned in requirements.txt at that commit.

Writes test/unit/modules/fixtures/sfp_searxng/search_*.json,
sfp_socialprofiles/searxng_*.json and sfp_pastebin/searxng_results.json.
msgspec is not a SpiderFoot dependency, so run it in a throwaway environment:

    uv run --no-project --with msgspec==0.22.0 python test/unit/modules/fixtures/sfp_searxng/make_fixtures.py

The engines lists come out of Python sets, so their order may differ
between runs.
"""
import datetime
import json
import re
import sys
import typing as t
import urllib.parse
from pathlib import Path

import msgspec

WHITESPACE_REGEX = re.compile('( |\t|\n)+', re.M | re.U)


class Result(msgspec.Struct, kw_only=True):
    url: str | None = None
    engine: str | None = ""
    parsed_url: urllib.parse.ParseResult | None = None

    def as_dict(self):
        return {f: getattr(self, f) for f in self.__struct_fields__}


class MainResult(Result):
    template: str = "default.html"
    title: str = ""
    content: str = ""
    img_src: str = ""
    iframe_src: str = ""
    audio_src: str = ""
    thumbnail: str = ""
    publishedDate: datetime.datetime | None = None
    pubdate: str = ""
    length: datetime.timedelta | None = None
    views: str = ""
    author: str = ""
    metadata: str = ""
    PriorityType = t.Literal["", "high", "low"]
    priority: "MainResult.PriorityType" = ""
    engines: set[str] = set()
    open_group: bool = False
    close_group: bool = False
    positions: list[int] = []
    score: float = 0
    category: str = ""

    def normalize(self):
        # _normalize_url_fields
        if self.url and not self.parsed_url:
            self.parsed_url = urllib.parse.urlparse(self.url)
        if self.parsed_url:
            self.parsed_url = self.parsed_url._replace(scheme=self.parsed_url.scheme or "http")
            self.url = self.parsed_url.geturl()
        # _normalize_text_fields
        self.title = WHITESPACE_REGEX.sub(" ", self.title).strip()
        self.content = WHITESPACE_REGEX.sub(" ", self.content).strip()
        if self.content == self.title:
            self.content = ""
        if self.engine:
            self.engines.add(self.engine)


class JSONEncoder(json.JSONEncoder):  # searx/webutils.py
    def default(self, o):
        if isinstance(o, msgspec.Struct):
            return msgspec.to_builtins(o)
        if isinstance(o, datetime.datetime):
            return o.isoformat()
        if isinstance(o, datetime.timedelta):
            return o.total_seconds()
        if isinstance(o, set):
            return list(o)
        return super().default(o)


def calculate_score(result, priority):  # searx/results.py, engine weights all 1.0
    weight = 1.0
    weight *= len(result.positions)
    score = 0
    for position in result.positions:
        if priority == 'low':
            continue
        if priority == 'high':
            score += weight
        else:
            score += weight / position
    return score


def ordered(results):  # ResultContainer.get_ordered_results()
    for r in results:
        r.score = calculate_score(r, r.priority)
    results = sorted(results, key=lambda x: x.score, reverse=True)
    gresults = []
    categoryPositions = {}
    max_count = 8
    max_distance = 20
    for res in results:
        res.category = "general"
        category = f"{res.category}:{res.template}:{'img_src' if (res.thumbnail or res.img_src) else ''}"
        grp = categoryPositions.get(category)
        if (grp is not None) and (grp["count"] > 0) and (len(gresults) - grp["index"] < max_distance):
            index = grp["index"]
            gresults.insert(index, res)
            for item in categoryPositions.values():
                v = item["index"]
                if v >= index:
                    item["index"] = v + 1
            grp["count"] -= 1
        else:
            gresults.append(res)
            categoryPositions[category] = {"index": len(gresults), "count": max_count}
    return gresults


def merged(url, title, content, found):
    """One result as found by several engines: found = [(engine, position), ...]."""
    r = MainResult(url=url, title=title, content=content, engine=found[0][0])
    r.normalize()
    r.engines = {e for e, _ in found}
    r.positions = [p for _, p in found]
    return r


def reply(query, results, unresponsive=()):
    data = {
        'query': query,
        'results': [_.as_dict() for _ in ordered(results)],
        'answers': [],
        'corrections': [],
        'infoboxes': [],
        'suggestions': [],
        'unresponsive_engines': sorted(unresponsive, key=lambda e: e[0]),
    }
    return json.dumps(data, cls=JSONEncoder, indent=1, sort_keys=False)


def main(root):
    root = Path(root)
    out = root / "sfp_searxng"

    site = [
        merged("https://www.spiderfoot.net/", "SpiderFoot", "SpiderFoot automates OSINT\n  so you can focus on what is important.",
               [("duckduckgo", 1), ("mojeek", 1)]),
        merged("https://www.spiderfoot.net/documentation/", "Documentation - SpiderFoot", "Install SpiderFoot and run your first scan.",
               [("duckduckgo", 2)]),
        merged("https://notspiderfoot.net/page", "Look-alike", "Not the target.", [("mojeek", 2)]),
        # content equal to the title is blanked by _normalize_text_fields
        merged("https://github.com/smicallef/spiderfoot", "smicallef/spiderfoot", "smicallef/spiderfoot", [("duckduckgo", 3)]),
    ]
    (out / "search_site_spiderfoot.net.json").write_text(reply("site:spiderfoot.net", site) + "\n")

    page1 = [merged(f"https://www.spiderfoot.net/page-{i}/", f"SpiderFoot page {i}", f"Page {i} of the SpiderFoot site.",
                    [("duckduckgo", i)]) for i in range(1, 13)]
    page2 = [merged("https://www.spiderfoot.net/page-12/", "SpiderFoot page 12", "Page 12 of the SpiderFoot site.", [("mojeek", 1)])]
    page2 += [merged(f"https://www.spiderfoot.net/page-{i}/", f"SpiderFoot page {i}", f"Page {i} of the SpiderFoot site.",
                     [("duckduckgo", i - 11)]) for i in range(13, 21)]
    (out / "search_page1.json").write_text(reply("site:spiderfoot.net", page1) + "\n")
    (out / "search_page2.json").write_text(reply("site:spiderfoot.net", page2) + "\n")

    # get_translated_errors(): (engine, text), "Suspended: " prefix when the engine is suspended
    unresponsive = [("google", "CAPTCHA"), ("brave", "Suspended: too many requests")]
    (out / "search_unresponsive.json").write_text(reply("site:spiderfoot.net", site[:2], unresponsive) + "\n")
    (out / "search_empty_unresponsive.json").write_text(
        reply("site:spiderfoot.net", [], unresponsive + [("duckduckgo", "timeout")]) + "\n")
    (out / "search_empty.json").write_text(reply('"Jane Example" site:linkedin.com', []) + "\n")

    # Social profile searches (sfp_socialprofiles), one per site.
    social = {
        "facebook": [("https://www.facebook.com/jane.example.123", "Jane Example | Facebook", "Jane Example is on Facebook."),
                     ("https://www.facebook.com/public/Jane-Example", "Jane Example profiles | Facebook", "View the profiles of people named Jane Example.")],
        "linkedin": [("https://www.linkedin.com/in/jane-example-0a1b2c", "Jane Example - SpiderFoot | LinkedIn", "Engineer at SpiderFoot.")],
        "x": [("https://x.com/janeexample", "Jane Example (@janeexample) / X", "Posts by Jane Example."),
              ("https://x.com/search?q=Jane%20Example", "Search / X", "")],
        "instagram": [("https://www.instagram.com/jane.example/", "Jane Example (@jane.example) • Instagram photos and videos", "Photos and videos."),
                      ("https://www.instagram.com/p/Cxyz123abc/", "Jane Example on Instagram", "A post.")],
    }
    for name, rows in social.items():
        domain = f"{name}.com"
        results = [merged(u, ti, c, [("duckduckgo", i + 1)]) for i, (u, ti, c) in enumerate(rows)]
        (root / "sfp_socialprofiles" / f"searxng_{name}.json").write_text(reply(f'"Jane Example" site:{domain}', results) + "\n")

    paste = [
        merged("https://pastebin.com/Ab3dE6gH", "spiderfoot.net config - Pastebin.com", "db host spiderfoot.net", [("duckduckgo", 1)]),
        merged("https://pastebin.com/raw/Zz9yX8wV", "", "", [("mojeek", 1)]),
        merged("https://pastebin.com/u/someuser", "someuser's Pastebin", "", [("duckduckgo", 2)]),
        merged("https://pastebin.com.evil.example/Ab3dE6gH", "look-alike", "", [("duckduckgo", 3)]),
    ]
    (root / "sfp_pastebin" / "searxng_results.json").write_text(reply('site:pastebin.com "spiderfoot.net"', paste) + "\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent)
