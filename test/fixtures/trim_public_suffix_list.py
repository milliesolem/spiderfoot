#!/usr/bin/env python3
"""Rebuild test/fixtures/public_suffix_list.dat from a full public suffix list.

The tests must not download https://publicsuffix.org/list/effective_tld_names.dat
(SpiderFoot's '_internettlds' default), so test/conftest.py points
'_internettlds' at this trimmed copy and seed_offline_cache() writes it into
subprocess caches. The trim keeps:

- every single-label ICANN rule (com, net, uk, tr, io, ... and the IDN TLDs),
  so any real host name a test uses still has a known TLD;
- the multi-label ICANN rules in MULTI_LABEL_ICANN, which the tests' host
  names sit under (co.uk, com.tr, gov.tr, in-addr.arpa, ...);
- a few PRIVATE rules (github.io, s3.amazonaws.com, ...). SpiderFoot reads
  only the ICANN section (sflib parses with only_icann=True), so these are
  kept for completeness, not because a lookup needs them.

Usage, with a freshly downloaded list (never edit the .dat by hand):

    curl -sSo /tmp/psl.dat https://publicsuffix.org/list/public_suffix_list.dat
    python3 test/fixtures/trim_public_suffix_list.py /tmp/psl.dat 2026-11-29 \
        > test/fixtures/public_suffix_list.dat
"""

import sys

MULTI_LABEL_ICANN = [
    "ac.uk", "co.uk", "gov.uk", "nhs.uk", "org.uk",
    "com.tr", "gov.tr", "org.tr",
    "com.au", "net.au", "org.au",
    "com.br", "gov.br", "df.gov.br",
    "co.jp", "co.nz", "co.za", "com.cn",
    "go.id", "gos.pk", "gov.lb",
    "in-addr.arpa", "ip6.arpa", "home.arpa",
]

PRIVATE = [
    "appspot.com", "blogspot.com", "githubusercontent.com", "googleapis.com",
    "herokuapp.com", "s3.amazonaws.com", "azurewebsites.net",
    "blob.core.windows.net", "github.io", "readthedocs.io", "vercel.app",
    "workers.dev",
]


def trim(lines: list, fetched: str) -> list:
    header = []
    for line in lines:
        if "===BEGIN ICANN DOMAINS===" in line:
            break
        header.append(line)
    version = next((h for h in header if h.startswith("// VERSION:")), "// VERSION: unknown")

    icann, private, section = [], [], None
    for line in lines:
        rule = line.strip()
        if "===BEGIN ICANN DOMAINS===" in rule:
            section = icann
            continue
        if "===BEGIN PRIVATE DOMAINS===" in rule:
            section = private
            continue
        if "===END" in rule:
            section = None
            continue
        if section is None or not rule or rule.startswith("//"):
            continue
        section.append(rule)

    keepIcann = [r for r in icann if "." not in r and r[0] not in "*!"] + \
        [r for r in icann if r in MULTI_LABEL_ICANN]
    keepPrivate = [r for r in private if r in PRIVATE]
    missing = sorted(set(MULTI_LABEL_ICANN) - set(icann)) + sorted(set(PRIVATE) - set(private))
    if missing:
        raise SystemExit(f"not in the source list: {', '.join(missing)}")

    out = list(header)
    out += [
        "// Trimmed copy for SpiderFoot's tests, made by test/fixtures/trim_public_suffix_list.py",
        "// Source: https://publicsuffix.org/list/public_suffix_list.dat (the same list",
        "// SpiderFoot's '_internettlds' default, effective_tld_names.dat, serves)",
        f"// Fetched: {fetched} ({version[3:]})",
        "// Kept: every single-label ICANN rule, the multi-label ICANN rules and",
        "// PRIVATE rules listed in that script. Regenerate it; never edit by hand.",
        "",
        "// ===BEGIN ICANN DOMAINS===",
        *keepIcann,
        "// ===END ICANN DOMAINS===",
        "",
        "// ===BEGIN PRIVATE DOMAINS===",
        *keepPrivate,
        "// ===END PRIVATE DOMAINS===",
    ]
    return out


def main(argv: list) -> int:
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    with open(argv[1], encoding="utf-8") as fp:
        lines = fp.read().splitlines()
    sys.stdout.write("\n".join(trim(lines, argv[2])) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
