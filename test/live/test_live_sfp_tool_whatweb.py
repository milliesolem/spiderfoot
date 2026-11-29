import unittest

from test.live.conftest import live_fetch

SOURCE = 'https://raw.githubusercontent.com/urbanadventurer/WhatWeb/master/'


class TestLiveToolWhatweb(unittest.TestCase):
    """WhatWeb still takes the flags sfp_tool_whatweb passes and logs the JSON it parses."""

    def test_cli_flags(self):
        res = live_fetch(SOURCE + 'whatweb')
        self.assertEqual('200', res['code'])
        src = res['content']
        for flag in ["['--log-json', GetoptLong::REQUIRED_ARGUMENT]", "['-q', '--quiet', GetoptLong::NO_ARGUMENT]",
                     "['-U', '--user-agent', GetoptLong::REQUIRED_ARGUMENT]",
                     "['-a', '--aggression', GetoptLong::REQUIRED_ARGUMENT]",
                     "['--follow-redirect', GetoptLong::REQUIRED_ARGUMENT]"]:
            self.assertIn(flag, src)
        # Only these aggression levels are accepted
        self.assertIn('[1, 3, 4].include? arg.to_i', src)
        self.assertIn('%w[never http-only meta-only same-site always]', src)

    def test_json_log_format(self):
        res = live_fetch(SOURCE + 'lib/logging/json.rb')
        self.assertEqual('200', res['code'])
        src = res['content']
        self.assertIn("@f.puts '['", src)
        self.assertIn("@f.puts ']'", src)
        self.assertIn('foo = { target: target.to_s, http_status: status, request_config: {}, plugins: {} }', src)
        self.assertIn('thisplugin[:string] = string unless string.empty?', src)
        self.assertIn('foo[:plugins][plugin_name.to_sym] = thisplugin', src)

    def test_plugin_names(self):
        # The module reads these two plugins by name
        for path, name in [('plugins/http-server.rb', 'HTTPServer'), ('plugins/x-powered-by-header.rb', 'X-Powered-By')]:
            res = live_fetch(SOURCE + path)
            self.assertEqual('200', res['code'], path)
            self.assertIn(f'name "{name}"', res['content'])
