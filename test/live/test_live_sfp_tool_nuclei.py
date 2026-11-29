"""Live check for sfp_tool_nuclei.

The module runs `nuclei -silent -jsonl -omit-raw -omit-template -concurrency
100 -retries 1 -t <templates> -no-interactsh -etags dos,fuzz,misc` with the
targets on stdin and reads, per JSON line: template-id, info.name,
info.severity, info.reference, info.classification.cve-id, matcher-name,
matcher-status, host and matched-at. These checks read nuclei's current
source on GitHub to catch changes to those flags and fields.
"""

import unittest

from test.live.conftest import live_fetch

RAW = 'https://raw.githubusercontent.com/projectdiscovery/nuclei/dev/'


class TestLiveToolNuclei(unittest.TestCase):

    def source(self, path):
        res = live_fetch(RAW + path, timeout=30)
        self.assertEqual('200', res['code'], path)
        return res['content']

    def test_flags_exist(self):
        src = self.source('cmd/nuclei/main.go')
        for name in ['"silent"', '"jsonl", "j"', '"omit-raw", "or"', '"omit-template", "ot"', '"concurrency", "c"',
                     '"retries"', '"templates", "t"', '"no-interactsh", "ni"', '"exclude-tags", "etags"']:
            self.assertIn(name, src)
        # -json was renamed to -jsonl in v2.9.1
        self.assertNotIn('"json", ', src)

    def test_result_event_fields(self):
        src = self.source('pkg/output/output.go')
        for tag in ['json:"template-id"', 'json:"info,inline"', 'json:"matcher-name,omitempty"',
                    'json:"host,omitempty"', 'json:"matched-at,omitempty"', 'json:"matcher-status"']:
            self.assertIn(tag, src)

    def test_info_fields(self):
        src = self.source('pkg/model/model.go')
        for tag in ['json:"name,omitempty"', 'json:"reference,omitempty"', 'json:"severity,omitempty"',
                    'json:"classification,omitempty"', 'json:"cve-id,omitempty"']:
            self.assertIn(tag, src)

    def test_host_field_is_bare_host(self):
        # "host" is the host part of the request URL; the module scopes it
        # against the target and reads "matched-at" only as a fallback.
        src = self.source('pkg/protocols/utils/fields.go')
        self.assertIn('Host   string `json:"host,omitempty"`', src)
        self.assertIn('host, fields.Port = extractHostPort(host, fields.Port)', src)
        self.assertIn('fields.Host = host', src)
