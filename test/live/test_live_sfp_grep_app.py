import json
import unittest

from modules.sfp_grep_app import sfp_grep_app
from test.live.conftest import live_fetch


def call(arguments):
    return live_fetch(
        'https://mcp.grep.app',
        postData=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                             'params': {'name': 'searchGitHub', 'arguments': arguments}}),
        headers={'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'})


class TestLiveGrepApp(unittest.TestCase):
    """sfp_grep_app calls the searchGitHub tool and parses its "Repository:/Path:/URL:/Snippets:" blocks."""

    def test_search_reply_shape(self):
        res = call({'query': 'spiderfoot.net'})
        self.assertEqual('200', res['code'])
        message = sfp_grep_app.parseRpcReply(res['content'])
        content = message['result']['content']
        self.assertTrue(content)
        hit = sfp_grep_app.parseHit(content[0]['text'])
        self.assertTrue(hit['repository'])
        self.assertTrue(hit['url'].startswith('https://github.com/'))
        self.assertIn('spiderfoot.net', hit['snippets'].lower())

    def test_tool_still_takes_query_argument(self):
        res = live_fetch(
            'https://mcp.grep.app',
            postData=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}),
            headers={'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'})
        self.assertEqual('200', res['code'])
        tools = {t['name']: t for t in sfp_grep_app.parseRpcReply(res['content'])['result']['tools']}
        self.assertIn('query', tools['searchGitHub']['inputSchema']['required'])
