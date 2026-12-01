# test_spiderfoothelpers.py
import errno
import os
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path
from unittest import mock

from spiderfoot import SpiderFootHelpers
from test import conftest

# targetTypeFromString() before cryptocurrency addresses were recognised by their
# checksums, to show that no other kind of target changed type.
_TARGET_PATTERNS_BEFORE = [
    (r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$", "IP_ADDRESS"),
    (r"^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/\d+$", "NETBLOCK_OWNER"),
    (r"^.*@.*$", "EMAILADDR"),
    (r"^\+[0-9]+$", "PHONE_NUMBER"),
    (r"^\".+\s+.+\"$", "HUMAN_NAME"),
    (r"^\".+\"$", "USERNAME"),
    (r"^[0-9]+$", "BGP_AS_OWNER"),
    (r"^[0-9a-f:]+$", "IPV6_ADDRESS"),
    (r"^[0-9a-f:]+::/[0-9]+$", "NETBLOCKV6_OWNER"),
    (r"^(([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])\.)+([a-z0-9]|[a-z0-9][a-z0-9\-]*[a-z0-9])$", "INTERNET_NAME"),
    (r"^(bc(0([ac-hj-np-z02-9]{39}|[ac-hj-np-z02-9]{59})|1[ac-hj-np-z02-9]{8,87})|[13][a-km-zA-HJ-NP-Z1-9]{25,35})$",
     "BITCOIN_ADDRESS"),
]


def _target_type_before(target):
    import re
    for pattern, target_type in _TARGET_PATTERNS_BEFORE:
        if re.match(pattern, target, re.IGNORECASE | re.UNICODE):
            return target_type
    return None


class TestSpiderFootHelpers(unittest.TestCase):

    def test_data_path_should_return_a_string(self):
        data_path = SpiderFootHelpers.dataPath()
        self.assertIsInstance(data_path, str)

    def test_cache_path_should_return_a_string(self):
        cache_path = SpiderFootHelpers.cachePath()
        self.assertIsInstance(cache_path, str)

    def test_log_path_should_return_a_string(self):
        log_path = SpiderFootHelpers.logPath()
        self.assertIsInstance(log_path, str)

    def test_paths_follow_the_environment_and_default_to_the_home_directory(self):
        with tempfile.TemporaryDirectory(dir=conftest.TEST_FOLDER) as tmp:
            for name, func, default in (
                ('SPIDERFOOT_DATA', SpiderFootHelpers.dataPath, '.spiderfoot/'),
                ('SPIDERFOOT_CACHE', SpiderFootHelpers.cachePath, '.spiderfoot/cache'),
                ('SPIDERFOOT_LOGS', SpiderFootHelpers.logPath, '.spiderfoot/logs'),
            ):
                with self.subTest(name=name):
                    wanted = os.path.join(tmp, name.lower(), 'new')
                    with mock.patch.dict(os.environ, {name: wanted}):
                        self.assertEqual(wanted, func())
                    self.assertTrue(os.path.isdir(wanted))

                    # unset: under the home directory (here a scratch one)
                    home = os.path.join(tmp, 'home')
                    env = {k: v for k, v in os.environ.items() if k != name}
                    with mock.patch.dict(os.environ, env, clear=True), \
                            mock.patch('spiderfoot.helpers.Path.home', return_value=Path(home)):
                        self.assertEqual(f"{home}/{default}", func())

    def test_target_type(self):
        target_type = SpiderFootHelpers.targetTypeFromString("0.0.0.0")
        self.assertEqual('IP_ADDRESS', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("noreply@spiderfoot.net")
        self.assertEqual('EMAILADDR', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("0.0.0.0/0")
        self.assertEqual('NETBLOCK_OWNER', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("+1234567890")
        self.assertEqual('PHONE_NUMBER', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString('"Human Name"')
        self.assertEqual('HUMAN_NAME', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString('"abc123"')
        self.assertEqual('USERNAME', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("1234567890")
        self.assertEqual('BGP_AS_OWNER', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("::1")
        self.assertEqual('IPV6_ADDRESS', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("spiderfoot.net")
        self.assertEqual('INTERNET_NAME', target_type)
        target_type = SpiderFootHelpers.targetTypeFromString("1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R")
        self.assertEqual('BITCOIN_ADDRESS', target_type)

    def test_target_type_cryptocurrency_addresses(self):
        cases = {
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "BITCOIN_ADDRESS",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4": "BITCOIN_ADDRESS",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed": "ETHEREUM_ADDRESS",
            "0xde709f2102306220921060314715629080e2fb77": "ETHEREUM_ADDRESS",
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t": "TRON_ADDRESS",
            "Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq": "TON_ADDRESS",
            "-1:e56754f83426f69b09267bd876ac97c44821345b7e266bd956a7bfbfb98df35c": "TON_ADDRESS",
            # once taken for an IPv6 address (and then refused as one)
            "0:E56754F83426F69B09267BD876AC97C44821345B7E266BD956A7BFBFB98DF35C": "TON_ADDRESS",
            "MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs": "LITECOIN_ADDRESS",
            "ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz": "LITECOIN_ADDRESS",
            "888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H": "MONERO_ADDRESS",
            "DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F": "DOGECOIN_ADDRESS",
            "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a": "BITCOIN_CASH_ADDRESS",
            "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a": "BITCOIN_CASH_ADDRESS",
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh": "XRP_ADDRESS",
            "XpCNb6S473E5SsrRiE41s7RUNiKUjZFnae": "DASH_ADDRESS",
            # checksums decide, not shapes
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb": None,
            "1a1zp1ep5qgefi2dmptftl5slmv7divfna": None,
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6T": None,
        }
        for target, expected in cases.items():
            with self.subTest(target=target):
                self.assertEqual(expected, SpiderFootHelpers.targetTypeFromString(target))

    def test_target_type_of_other_targets_is_unchanged(self):
        """Nothing detected as a domain, IP, e-mail, phone, ASN, name or username changes type."""
        targets = [
            "0.0.0.0", "1.2.3.4", "255.255.255.255", "999.1.1.1", "10.0.0.0/8", "1.2.3.0/24",
            "noreply@spiderfoot.net", "a@b", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t@example.com",
            "+1234567890", "+905551234567",
            '"Human Name"', '"Ayşe Yılmaz"', '"abc123"', '"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"',
            '"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"', '"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"',
            "1234567890", "15169", "4294967295", "111111111111111111111111111111111",
            "::1", "2001:db8::1", "fe80::1", "cafe", "deadbeef", "0:0", "0:1:2:3:4:5:6:7", "2001:db8::/32", "::/0",
            "spiderfoot.net", "www.spiderfoot.net", "xn--80ak6aa92e.com", "1.2.3.4.in-addr.arpa",
            "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t.example.com", "eqdkbjicfm6ezt8kjkjjlshzjjsqx7xoa4ff.ton",
            "a-b.c", "localhost.localdomain",
            "JohnDoe", "not a target", "",
        ]
        targets += [f"{n * 2654435761 % (1 << 64):x}"[:k] for n in range(1, 40) for k in (4, 8, 12)]
        for target in targets:
            before = _target_type_before(target) if target else None
            with self.subTest(target=target, before=before):
                self.assertEqual(before, SpiderFootHelpers.targetTypeFromString(target))

    def test_target_type_invalid_seed_should_return_none(self):
        target_type = SpiderFootHelpers.targetTypeFromString(None)
        self.assertEqual(None, target_type)

        target_type = SpiderFootHelpers.targetTypeFromString("")
        self.assertEqual(None, target_type)

        target_type = SpiderFootHelpers.targetTypeFromString('""')
        self.assertEqual(None, target_type)

    def test_urlRelativeToAbsolute_argument_url_relative_path_should_return_an_absolute_path(self):
        relative_url = SpiderFootHelpers.urlRelativeToAbsolute('/somewhere/else/../../path?param=value#fragment')
        self.assertIsInstance(relative_url, str)
        self.assertEqual('/path?param=value#fragment', relative_url)

    def test_url_base_dir_should_return_a_string(self):
        base_dir = SpiderFootHelpers.urlBaseDir('http://localhost.local/path?param=value#fragment')
        self.assertIsInstance(base_dir, str)
        self.assertEqual('http://localhost.local/', base_dir)

    def test_url_base_url_should_return_a_string(self):
        base_url = SpiderFootHelpers.urlBaseUrl('http://localhost.local/path?param=value#fragment')
        self.assertIsInstance(base_url, str)
        self.assertEqual('http://localhost.local', base_url)

    def test_url_base_dir_should_ignore_slashes_in_query_and_fragment(self):
        cases = {
            'https://spiderfoot.net/blog/index.php?id=1/2/3': 'https://spiderfoot.net/blog/',
            'https://spiderfoot.net/blog/post.html#x/y': 'https://spiderfoot.net/blog/',
            'https://spiderfoot.net/blog/?next=/a/b': 'https://spiderfoot.net/blog/',
            'https://spiderfoot.net?next=/a/b': 'https://spiderfoot.net/',
            'https://spiderfoot.net/a/b/c.html': 'https://spiderfoot.net/a/b/',
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(expected, SpiderFootHelpers.urlBaseDir(url))

    def test_url_base_url_should_ignore_query_and_fragment(self):
        cases = {
            'https://SpiderFoot.net#x/y': 'https://spiderfoot.net',
            'https://spiderfoot.net?next=/a': 'https://spiderfoot.net',
            'https://spiderfoot.net:8443/a?b': 'https://spiderfoot.net',
            'spiderfoot.net/a#b': 'spiderfoot.net',
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(expected, SpiderFootHelpers.urlBaseUrl(url))

    def test_dictionaryWordsFromWordlists_should_return_a_set(self):
        words = SpiderFootHelpers.dictionaryWordsFromWordlists()
        self.assertIsInstance(words, set)
        self.assertTrue(len(words))

    def test_dictionaryWordsFromWordlists_argument_wordlists_missing_wordlist_should_raise_IOError(self):
        with self.assertRaises(IOError):
            SpiderFootHelpers.dictionaryWordsFromWordlists(['does not exist'])

    def test_humanNamesFromWordlists_should_return_a_set(self):
        names = SpiderFootHelpers.humanNamesFromWordlists()
        self.assertIsInstance(names, set)
        self.assertTrue(len(names))

    def test_humanNamesFromWordlists_argument_wordlists_missing_wordlist_should_raise_IOError(self):
        with self.assertRaises(IOError):
            SpiderFootHelpers.humanNamesFromWordlists(['does not exist'])

    def test_turkishLower(self):
        self.assertEqual('istanbul', SpiderFootHelpers.turkishLower('İSTANBUL'))
        self.assertEqual('ışık', SpiderFootHelpers.turkishLower('IŞIK'))
        self.assertEqual('ılgın ismail', SpiderFootHelpers.turkishLower('Ilgın İsmail'))
        self.assertIsNone(SpiderFootHelpers.turkishLower(None))

    def test_dictionaryWordsFromWordlists_includes_turkish_words(self):
        words = SpiderFootHelpers.dictionaryWordsFromWordlists()
        for word in ['örnek', 'iletişim', 'ıslak', 'kitap', 'olarak', 'haberler', 'hakkında']:
            with self.subTest(word=word):
                self.assertIn(word, words)
        # English and the other default languages are still loaded
        self.assertIn('example', words)
        self.assertIn('beispiel', words)

    def test_dictionaryWordsFromWordlists_turkish_words_match_however_the_caller_lowercases(self):
        words = SpiderFootHelpers.dictionaryWordsFromWordlists(['turkish'])
        for spelling in ['Islak', 'Irmak', 'İletişim', 'Örnek', 'Çerez']:
            with self.subTest(spelling=spelling):
                # Turkish rules, str.lower(), and str.lower() after folding "İ" to "I" (sfp_names)
                self.assertIn(SpiderFootHelpers.turkishLower(spelling), words)
                self.assertIn(spelling.lower(), words)
                self.assertIn(spelling.replace('İ', 'I').lower(), words)
        self.assertNotIn('example', words)

    def test_dictionaryWordsFromWordlists_turkish_leaves_out_common_names(self):
        # Most Turkish surnames are ordinary words; like the English list,
        # which leaves out "smith", the Turkish list leaves out common names
        # so that "Ayşe Yılmaz" can still be recognised as a name.
        words = SpiderFootHelpers.dictionaryWordsFromWordlists(['turkish'])
        for name in ['yılmaz', 'şahin', 'kaya', 'demir', 'çelik', 'deniz', 'çağla']:
            with self.subTest(name=name):
                self.assertNotIn(name, words)
        # A rare surname that is a common word stays a dictionary word
        self.assertIn('örnek', words)

    def test_dictionaryWordsFromWordlists_turkish_does_not_hide_first_names(self):
        # Loading Turkish must not make a first name from names.dict a
        # dictionary word that the other default lists do not already make
        # one; otherwise sfp_names stops reporting "Frank Miller" on English pages.
        names = SpiderFootHelpers.humanNamesFromWordlists(['names'])
        others = SpiderFootHelpers.dictionaryWordsFromWordlists(['english', 'german', 'french', 'spanish'])
        turkish = SpiderFootHelpers.dictionaryWordsFromWordlists(['turkish'])
        self.assertEqual(set(), (turkish & names) - others)

        words = SpiderFootHelpers.dictionaryWordsFromWordlists()
        for name in ['adam', 'alan', 'anne', 'frank', 'kim', 'martin', 'ray', 'sam', 'tim']:
            with self.subTest(name=name):
                self.assertIn(name, names)
                self.assertNotIn(name, words)

    def test_humanNamesFromWordlists_includes_turkish_first_names(self):
        names = SpiderFootHelpers.humanNamesFromWordlists()
        for name in ['Mehmet', 'Ayşe', 'Zeynep', 'Mustafa', 'Fatma', 'Göktuğ', 'Ömer', 'İbrahim', 'İsmail', 'Işıl', 'Ilgın', 'Azra']:
            with self.subTest(name=name):
                self.assertIn(SpiderFootHelpers.turkishLower(name), names)
                self.assertIn(name.replace('İ', 'I').lower(), names)
        # The existing list is still loaded
        self.assertIn('aaron', names)

    def test_turkish_wordlists_ship_with_readme(self):
        from importlib import resources
        readme = resources.files('spiderfoot.dicts.tr').joinpath('README.md').read_text(encoding='utf-8')
        self.assertIn('Apache License', readme)
        self.assertIn('CC0', readme)
        self.assertTrue(resources.files('spiderfoot.dicts.tr').joinpath('LICENSE-Apache-2.0.txt').is_file())

    def test_usernamesFromWordlists_should_return_a_set(self):
        users = SpiderFootHelpers.usernamesFromWordlists()
        self.assertIsInstance(users, set)
        self.assertTrue(len(users))

    def test_usernamesFromWordlists_argument_wordlists_missing_wordlist_should_raise_IOError(self):
        with self.assertRaises(IOError):
            SpiderFootHelpers.usernamesFromWordlists(['does not exist'])

    def test_buildGraphData_invalid_data_type_should_raise_TypeError(self):
        invalid_types = [None, "", bytes(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootHelpers.buildGraphData(invalid_type)

    def test_buildGraphData_empty_data_should_raise_ValueError(self):
        with self.assertRaises(ValueError):
            SpiderFootHelpers.buildGraphData([])

    def test_buildGraphData_data_row_with_invalid_number_of_columns_should_raise_ValueError(self):
        with self.assertRaises(ValueError):
            SpiderFootHelpers.buildGraphData(
                [
                    ['only one column']
                ]
            )

    def test_buildGraphData_should_return_a_set(self):
        graph_data = SpiderFootHelpers.buildGraphData(
            [
                ["test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test"]
            ]
        )
        self.assertIsInstance(graph_data, set)

    def test_buildGraphGexf_should_return_bytes(self):
        gexf = SpiderFootHelpers.buildGraphGexf('test root', 'test title', [["test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "ENTITY", "test", "test", "test"]])
        self.assertIsInstance(gexf, bytes)

    def test_buildGraphJson_should_return_a_string(self):
        json = SpiderFootHelpers.buildGraphJson('test root', [["test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "test", "ENTITY", "test", "test", "test"]])
        self.assertIsInstance(json, str)

    def test_dataParentChildToTree_invalid_data_type_should_return_TypeError(self):
        invalid_types = [None, "", bytes(), list(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootHelpers.dataParentChildToTree(invalid_type)

    def test_dataParentChildToTree_empty_data_should_return_ValueError(self):
        with self.assertRaises(ValueError):
            SpiderFootHelpers.dataParentChildToTree(dict())

    def test_dataParentChildToTree_should_return_dict(self):
        tree = SpiderFootHelpers.dataParentChildToTree({"test": {"123": "456"}})
        self.assertIsInstance(tree, dict)

    def test_genScanInstanceId_should_return_a_string(self):
        scan_instance_id = SpiderFootHelpers.genScanInstanceId()
        self.assertIsInstance(scan_instance_id, str)

    def test_extractLinksFromHtml_argument_data_not_containing_links_should_return_an_empty_dict(self):
        parse_links = SpiderFootHelpers.extractLinksFromHtml('url', '<html>example html content</html>', 'domains')
        self.assertIsInstance(parse_links, dict)
        self.assertFalse(parse_links)

    def test_extractLinksFromHtml_argument_data_containing_malformed_html_with_links_should_return_a_dict_of_urls(self):
        url = 'http://spiderfoot.net/'
        parse_links = SpiderFootHelpers.extractLinksFromHtml(
            url,
            '<!DOCTYPE html><html lang="en-US"><meta charset="UTF-8" /><link rel="pingback" href="http://spiderfoot.net/xmlrpc.php">example html content<unclosed tag><a href="http://spiderfoot.net/path"></a><a href="/relative-path"></a></html>',
            'domains'
        )
        self.assertIsInstance(parse_links, dict)

        self.assertEqual(
            parse_links,
            {
                'http://spiderfoot.net/xmlrpc.php': {'source': url, 'original': 'http://spiderfoot.net/xmlrpc.php'},
                'http://spiderfoot.net/path': {'source': url, 'original': 'http://spiderfoot.net/path'},
                'http://spiderfoot.net/relative-path': {'source': url, 'original': '/relative-path'},
            }
        )

    def test_extractLinksFromHtml_invalid_url_should_raise_TypeError(self):
        invalid_types = [None, bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootHelpers.extractLinksFromHtml(invalid_type, 'example html content', 'domains')

    def test_extractLinksFromHtml_invalid_data_should_raise_TypeError(self):
        invalid_types = [None, bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                with self.assertRaises(TypeError):
                    SpiderFootHelpers.extractLinksFromHtml("", invalid_type, 'domains')

    def test_extractLinksFromHtml_invalid_domains_should_return_a_dict(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                parse_links = SpiderFootHelpers.extractLinksFromHtml('url', 'example html content', invalid_type)
                self.assertIsInstance(parse_links, dict)

    def test_extractHashesFromText_should_return_a_list(self):
        invalid_types = [None, list(), bytes(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                hashes = SpiderFootHelpers.extractHashesFromText(invalid_type)
                self.assertIsInstance(hashes, list)

    def test_extractHashesFromText_argument_data_should_return_hahes(self):
        md5_hash = "e17cff4eb3e8fbe6ca3b83fb47532dba"
        sha1_hash = "f81efbe70f8116fcf3dc4e9b37725dcb949719f5"
        sha256_hash = "7cd444af3d8de9e195b1f1cb55e7b7d9409dcd4648247c853a2f64b7578dc9b7"
        sha512_hash = "a55a2fe120d7d7d6e2ba930e6c56faa30b9d24a3178a0aff1d89312a89d61d8a9d5b7743e3af6b1a318d99974a1145ed76f85aa8c6574074dfb347613ccd3249"

        hashes = SpiderFootHelpers.extractHashesFromText(f"spiderfoot{md5_hash}spiderfoot{sha1_hash}spiderfoot{sha256_hash}spiderfoot{sha512_hash}spiderfoot")

        self.assertIsInstance(hashes, list)
        self.assertIn(("MD5", md5_hash), hashes)
        self.assertIn(("SHA1", sha1_hash), hashes)
        self.assertIn(("SHA256", sha256_hash), hashes)
        self.assertIn(("SHA512", sha512_hash), hashes)

    def test_extractHashesFromText_should_refuse_0x_prefixed_values(self):
        address = "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        tx_hash = "88df016429689c079f3b2f6ad39fa052532c56795b733da78a91ebe6a713944b"
        md5_hash = "e17cff4eb3e8fbe6ca3b83fb47532dba"

        self.assertEqual([], SpiderFootHelpers.extractHashesFromText(f"to 0x{address} tx 0X{tx_hash} n=0x{md5_hash}"))

        # The same value written bare is still a hash
        self.assertEqual([("SHA1", address)], SpiderFootHelpers.extractHashesFromText(f"0x{address} sha1:{address}"))

    def test_extractHashesFromText_should_find_hashes_separated_by_one_character(self):
        md5_a = "e17cff4eb3e8fbe6ca3b83fb47532dba"
        md5_b = "d98a9a02a99a9acd22d7653cbcc1f31f"
        self.assertEqual([("MD5", md5_a), ("MD5", md5_b)], SpiderFootHelpers.extractHashesFromText(f"{md5_a}_{md5_b}"))
        # Not part of a longer hex string
        self.assertEqual([], SpiderFootHelpers.extractHashesFromText(f"{md5_a}ab"))

    def test_valid_email_should_return_a_boolean(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                valid_email = SpiderFootHelpers.validEmail(invalid_type)
                self.assertIsInstance(valid_email, bool)
                self.assertFalse(valid_email)

        valid_email = SpiderFootHelpers.validEmail('%@localhost.local')
        self.assertIsInstance(valid_email, bool)
        self.assertFalse(valid_email)

        valid_email = SpiderFootHelpers.validEmail('...@localhost.local')
        self.assertIsInstance(valid_email, bool)
        self.assertFalse(valid_email)

        valid_email = SpiderFootHelpers.validEmail('root@localhost.local\n.com')
        self.assertIsInstance(valid_email, bool)
        self.assertFalse(valid_email)

        valid_email = SpiderFootHelpers.validEmail('root@localhost')
        self.assertIsInstance(valid_email, bool)
        self.assertFalse(valid_email)

        valid_email = SpiderFootHelpers.validEmail('root@localhost.local')
        self.assertIsInstance(valid_email, bool)
        self.assertTrue(valid_email)

    def test_validPhoneNumber_should_return_a_boolean(self):
        invalid_types = [None, "", bytes(), list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                valid_phone = SpiderFootHelpers.validPhoneNumber(invalid_type)
                self.assertIsInstance(valid_phone, bool)
                self.assertFalse(valid_phone)

        valid_phone = SpiderFootHelpers.validPhoneNumber('+1234567890')
        self.assertIsInstance(valid_phone, bool)
        self.assertFalse(valid_phone)

        valid_phone = SpiderFootHelpers.validPhoneNumber('+12345678901234567890')
        self.assertIsInstance(valid_phone, bool)
        self.assertFalse(valid_phone)

        valid_phone = SpiderFootHelpers.validPhoneNumber('+12345678901')
        self.assertIsInstance(valid_phone, bool)
        self.assertTrue(valid_phone)

    def test_validLEI_should_return_a_boolean(self):
        invalid_types = [None, "", bytes(), list(), dict(), int()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                valid_phone = SpiderFootHelpers.validLEI(invalid_type)
                self.assertIsInstance(valid_phone, bool)
                self.assertFalse(valid_phone)

        valid_lei = SpiderFootHelpers.validLEI('7ZW8QJWVPR4P1J1KQYZZ')
        self.assertIsInstance(valid_lei, bool)
        self.assertFalse(valid_lei)

        valid_lei = SpiderFootHelpers.validLEI('7ZW8QJWVPR4P1J1KQY45')
        self.assertIsInstance(valid_lei, bool)
        self.assertTrue(valid_lei)

    def test_countryCodes_should_return_a_dict(self):
        country_code_dict = SpiderFootHelpers.countryCodes()
        self.assertIsInstance(country_code_dict, dict)

    def test_countryNameFromCountryCode_argument_countryCode_should_return_country_as_a_string(self):
        country_name = SpiderFootHelpers.countryNameFromCountryCode('US')
        self.assertIsInstance(country_name, str)
        self.assertEqual(country_name, "United States")

    def test_countryCodes_keeps_the_names_existing_callers_use(self):
        codes = SpiderFootHelpers.countryCodes()
        self.assertEqual("Turkey", codes["TR"])
        self.assertEqual("Czech Republic", codes["CZ"])
        self.assertEqual("Macedonia", codes["MK"])
        self.assertEqual("Swaziland", codes["SZ"])
        self.assertEqual("Ivory Coast", codes["CI"])
        self.assertEqual("Cape Verde", codes["CV"])

    def test_countryNameAliases_map_to_names_in_countryCodes(self):
        names = set(SpiderFootHelpers.countryCodes().values())
        aliases = SpiderFootHelpers.countryNameAliases()
        self.assertIsInstance(aliases, dict)
        for alias, canonical in aliases.items():
            with self.subTest(alias=alias):
                self.assertIn(canonical, names)
                self.assertNotIn(alias, names)

    def test_countryNameFromName(self):
        cases = {
            "Türkiye": "Turkey",
            "TÜRKİYE": "Turkey",
            "turkiye": "Turkey",
            "Turkey": "Turkey",
            " Czechia ": "Czech Republic",
            "North Macedonia": "Macedonia",
            "Eswatini": "Swaziland",
            "Côte d'Ivoire": "Ivory Coast",
            "Côte d’Ivoire": "Ivory Coast",
            "COTE D'IVOIRE": "Ivory Coast",
            "Cabo Verde": "Cape Verde",
            "Korea, Republic of": "South Korea",
            "Viet  Nam": "Vietnam",
            "united states of america": "United States",
            # Geolocation database names
            "The Netherlands": "Netherlands",
            "Republic of Lithuania": "Lithuania",
            "Hashemite Kingdom of Jordan": "Jordan",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(expected, SpiderFootHelpers.countryNameFromName(name))

        for invalid in [None, "", "Atlantis", "TR", 1]:
            with self.subTest(name=invalid):
                self.assertIsNone(SpiderFootHelpers.countryNameFromName(invalid))

    def test_multiTenantHosts(self):
        hosts = SpiderFootHelpers.multiTenantHosts()
        self.assertIsInstance(hosts, frozenset)
        for host in ["docs.google.com", "sites.google.com", "github.com", "bit.ly", "t.co", "dropbox.com", "forms.office.com", "qrco.de"]:
            with self.subTest(host=host):
                self.assertIn(host, hosts)
        for host in hosts:
            with self.subTest(host=host):
                self.assertEqual(host, host.strip().lower())
                self.assertFalse(host.startswith("www."))
                self.assertNotIn("/", host)

    def test_isMultiTenantHost(self):
        for host in ["docs.google.com", "DOCS.GOOGLE.COM.", "www.dropbox.com", "https://bit.ly/3abc", "//t.co/x", "http://user@github.com:443/a"]:
            with self.subTest(host=host):
                self.assertTrue(SpiderFootHelpers.isMultiTenantHost(host))
        for host in [None, "", "spiderfoot.net", "someone.github.io", "evil-docs.google.com.example", "google.com", 1,
                     "http://[docs.google.com/x", "//[::1"]:
            with self.subTest(host=host):
                self.assertFalse(SpiderFootHelpers.isMultiTenantHost(host))

    def test_accountSites(self):
        sites = SpiderFootHelpers.accountSites()
        self.assertEqual(("Steam", "gaming", "https://steamcommunity.com/id/{account}"), sites["steam"])
        self.assertEqual(("Telegram", "social", "https://t.me/{account}"), sites["telegram"])
        self.assertIsNone(sites["discord"][2])
        self.assertIs(sites, SpiderFootHelpers.accountSites())
        with self.assertRaises(TypeError):
            sites["new"] = ("New", "social", None)
        for key, (label, category, template) in sites.items():
            with self.subTest(key=key):
                self.assertTrue(label)
                self.assertNotIn("(User)", label)
                self.assertEqual(category, category.lower())
                if template is not None:
                    self.assertTrue(template.startswith("https://"))
                    self.assertEqual(1, template.count("{account}"))

    def test_accountEventData(self):
        self.assertEqual("Steam (Category: gaming)\n<SFURL>https://steamcommunity.com/id/xpaw</SFURL>",
                         SpiderFootHelpers.accountEventData("steam", "xpaw"))
        # The name as looked up: case kept, percent-encoded
        self.assertEqual("Telegram (Category: social)\n<SFURL>https://t.me/BotFather</SFURL>",
                         SpiderFootHelpers.accountEventData("telegram", "BotFather"))
        self.assertEqual("Steam (Category: gaming)\n<SFURL>https://steamcommunity.com/id/Bob%20Smith%2F%3F</SFURL>",
                         SpiderFootHelpers.accountEventData("steam", "Bob Smith/?"))
        self.assertEqual("Bluesky (Category: social)\n<SFURL>https://bsky.app/profile/alice.bsky.social</SFURL>",
                         SpiderFootHelpers.accountEventData("bluesky", "alice"))
        # No public profile page: the name, lower-cased
        self.assertEqual("Discord (Category: social)\nUsername danny is registered (Discord has no public profile URL)",
                         SpiderFootHelpers.accountEventData("discord", "Danny"))
        with self.assertRaises(KeyError):
            SpiderFootHelpers.accountEventData("myspace", "tom")
        for name in ["", None, 42]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                SpiderFootHelpers.accountEventData("steam", name)

    def test_countryNameFromTld_argument_tld_should_return_country_as_a_string(self):
        tlds = ['com', 'net', 'org', 'gov', 'mil']
        for tld in tlds:
            with self.subTest(tld=tld):
                country_name = SpiderFootHelpers.countryNameFromTld(tld)
                self.assertIsInstance(country_name, str)
                self.assertEqual(country_name, "United States")

    def test_extractEmailsFromText_should_return_list_of_emails_from_string(self):
        emails = SpiderFootHelpers.extractEmailsFromText("<html><body><p>From:noreply@spiderfoot.net</p><p>Subject:Hello user@spiderfoot.net, here's some text</p></body></html>")
        self.assertIsInstance(emails, list)
        self.assertIn('noreply@spiderfoot.net', emails)
        self.assertIn('user@spiderfoot.net', emails)

    def test_extractEmailsFromText_should_strip_sentence_ending_full_stop(self):
        emails = SpiderFootHelpers.extractEmailsFromText("Write to admin@spiderfoot.net. Or to support@spiderfoot.net.\nThanks")
        self.assertEqual(['admin@spiderfoot.net', 'support@spiderfoot.net'], emails)

        # An ellipsis may mean the address was cut short
        self.assertEqual([], SpiderFootHelpers.extractEmailsFromText("contact admin@spiderfoot.ne..."))

        # Dots inside the address are kept
        self.assertEqual(['first.last@mail.spiderfoot.net'], SpiderFootHelpers.extractEmailsFromText("first.last@mail.spiderfoot.net."))

    def test_extractEmailsFromText_invalid_data_should_return_list(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                emails = SpiderFootHelpers.extractEmailsFromText(invalid_type)
                self.assertIsInstance(emails, list)

    def test_extractPgpKeysFromText_should_return_list_of_pgp_keys_from_string(self):
        key1 = "-----BEGIN PGP PUBLIC KEY BLOCK-----Version: software v1.2.3\nComment: sample comment\n\nmQINBFRUAGoBEACuk6ze2V2pZtScf1Ul25N2CX19AeL7sVYwnyrTYuWdG2FmJx4x\nDLTLVUazp2AEm/JhskulL/7VCZPyg7ynf+o20Tu9/6zUD7p0rnQA2k3Dz+7dKHHh\neEsIl5EZyFy1XodhUnEIjel2nGe6f1OO7Dr3UIEQw5JnkZyqMcbLCu9sM2twFyfa\na8JNghfjltLJs3/UjJ8ZnGGByMmWxrWQUItMpQjGr99nZf4L+IPxy2i8O8WQewB5\nfvfidBGruUYC+mTw7CusaCOQbBuZBiYduFgH8hRW97KLmHn0xzB1FV++KI7syo8q\nXGo8Un24WP40IT78XjKO\n=nUop\n-----END PGP PUBLIC KEY BLOCK-----"
        key2 = "-----BEGIN PGP PRIVATE KEY BLOCK-----Version: software v1.2.3\nComment: sample comment\n\nmQINBFRUAGoBEACuk6ze2V2pZtScf1Ul25N2CX19AeL7sVYwnyrTYuWdG2FmJx4x\nDLTLVUazp2AEm/JhskulL/7VCZPyg7ynf+o20Tu9/6zUD7p0rnQA2k3Dz+7dKHHh\neEsIl5EZyFy1XodhUnEIjel2nGe6f1OO7Dr3UIEQw5JnkZyqMcbLCu9sM2twFyfa\na8JNghfjltLJs3/UjJ8ZnGGByMmWxrWQUItMpQjGr99nZf4L+IPxy2i8O8WQewB5\nfvfidBGruUYC+mTw7CusaCOQbBuZBiYduFgH8hRW97KLmHn0xzB1FV++KI7syo8q\nXGo8Un24WP40IT78XjKO\n=nUop\n-----END PGP PRIVATE KEY BLOCK-----"
        keys = SpiderFootHelpers.extractPgpKeysFromText(f"<html><body><p>sample{key1}sample</p><p>sample{key2}sample</p></body></html>")
        self.assertIsInstance(keys, list)
        self.assertIn(key1, keys)
        self.assertIn(key2, keys)
        self.assertEqual(len(keys), 2)

    def test_extractIbansFromText_should_return_a_list(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                ibans = SpiderFootHelpers.extractIbansFromText(invalid_type)
                self.assertIsInstance(ibans, list)

        # Example IBANS from https://www.iban.com/structure
        ibans = [
            "AL35202111090000000001234567",
            "AD1400080001001234567890",
            "AT483200000012345864",
            "AZ96AZEJ00000000001234567890",
            "BH02CITI00001077181611",
            "BY86AKBB10100000002966000000",
            "BE71096123456769",
            "BA393385804800211234",
            "BR1500000000000010932840814P2",
            "BG18RZBB91550123456789",
            "CR23015108410026012345",
            "HR1723600001101234565",
            "CY21002001950000357001234567",
            "CZ5508000000001234567899",
            "DK9520000123456789",
            "DO22ACAU00000000000123456789",
            "EG800002000156789012345180002",
            "SV43ACAT00000000000000123123",
            "EE471000001020145685",
            "FO9264600123456789",
            "FI1410093000123458",
            "FR7630006000011234567890189",
            "GE60NB0000000123456789",
            "DE75512108001245126199",
            "GI04BARC000001234567890",
            "GR9608100010000001234567890",
            "GL8964710123456789",
            "GT20AGRO00000000001234567890",
            "VA59001123000012345678",
            "HU93116000060000000012345676",
            "IS750001121234563108962099",
            "IQ20CBIQ861800101010500",
            "IE64IRCE92050112345678",
            "IL170108000000012612345",
            "IT60X0542811101000000123456",
            "JO71CBJO0000000000001234567890",
            "KZ563190000012344567",
            "XK051212012345678906",
            "KW81CBKU0000000000001234560101",
            "LV97HABA0012345678910",
            "LB92000700000000123123456123",
            "LI7408806123456789012",
            "LT601010012345678901",
            "LU120010001234567891",
            "MT31MALT01100000000000000000123",
            "MR1300020001010000123456753",
            "MU43BOMM0101123456789101000MUR",
            "MD21EX000000000001234567",
            "MC5810096180790123456789085",
            "ME25505000012345678951",
            "NL02ABNA0123456789",
            "MK07200002785123453",
            "NO8330001234567",
            "PK36SCBL0000001123456702",
            "PS92PALS000000000400123456702",
            "PL10105000997603123456789123",
            "PT50002700000001234567833",
            "QA54QNBA000000000000693123456",
            "RO09BCYP0000001234567890",
            "LC14BOSL123456789012345678901234",
            "SM76P0854009812123456789123",
            "ST23000200000289355710148",
            "SA4420000001234567891234",
            "RS35105008123123123173",
            "SC52BAHL01031234567890123456USD",
            "SK8975000000000012345671",
            "SI56192001234567892",
            "ES7921000813610123456789",
            "SE7280000810340009783242",
            "CH5604835012345678009",
            "TL380010012345678910106",
            "TN5904018104004942712345",
            "TR320010009999901234567890",
            "UA903052992990004149123456789",
            "AE460090000000123456789",
            "GB33BUKB20201555555555",
            "VG21PACG0000000123456789"
        ]
        for iban in ibans:
            with self.subTest(iban=iban):
                extract_ibans = SpiderFootHelpers.extractIbansFromText(iban)
                self.assertIsInstance(extract_ibans, list)
                self.assertIn(iban, extract_ibans)

        # Invalid IBANs
        ibans = [
            # Invalid country code
            "ZZ21PACG0000000123456789",
            # Invalid length for country code
            "VG123456789012345",
            # Invalid mod 97 remainder
            "VG21PACG0000000123456111"
        ]
        for iban in ibans:
            with self.subTest(iban=iban):
                extract_ibans = SpiderFootHelpers.extractIbansFromText(iban)
                self.assertIsInstance(extract_ibans, list)
                self.assertNotIn(iban, extract_ibans)

    def test_extractIbansFromText_should_not_join_neighbouring_words(self):
        cases = {
            # Grouped IBAN followed by more words on the same line
            "IBAN DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX": ["DE89370400440532013000"],
            "Hesap: TR33 0006 1005 1978 6457 8413 26 Şube: 1234": ["TR330006100519786457841326"],
            # Compact IBAN right after a word and a space
            "iban DE89370400440532013000 bic COBADEFFXXX": ["DE89370400440532013000"],
            # Grouped with non-breaking spaces
            "IBAN&nbsp;BE71&nbsp;0961&nbsp;2345&nbsp;6769 and GB82 WEST 1234 5698 7654 32":
                ["BE71096123456769", "GB82WEST12345698765432"],
            # Wrong check digits, even though the next group would make up the length
            "IBAN DE89 3704 0044 0532 0130 01 BIC COBADEFFXXX": [],
            # Inside a longer token
            "xDE89370400440532013000": [],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(expected, SpiderFootHelpers.extractIbansFromText(text))

    def test_extractIbansFromText_should_find_lowercase_and_widely_spaced_ibans(self):
        cases = {
            "iban=de89370400440532013000&bic=cobadeffxxx": ["DE89370400440532013000"],
            "iban: gb82 west 1234 5698 7654 32 thanks": ["GB82WEST12345698765432"],
            "IBAN DE89  3704  0044  0532  0130  00   BIC COBADEFFXXX": ["DE89370400440532013000"],
            "TR33 0006 1005 1978 6457 8413 26 ": ["TR330006100519786457841326"],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(expected, SpiderFootHelpers.extractIbansFromText(text))

    def test_extractIbansFromText_should_return_ibans_in_order_of_appearance_once(self):
        text = "GB82WEST12345698765432, BE71 0961 2345 6769, GB82 WEST 1234 5698 7654 32"
        self.assertEqual(["GB82WEST12345698765432", "BE71096123456769"], SpiderFootHelpers.extractIbansFromText(text))

    def test_validIban(self):
        self.assertTrue(SpiderFootHelpers.validIban("TR330006100519786457841326"))
        self.assertTrue(SpiderFootHelpers.validIban("gb82west12345698765432"))
        for invalid in [None, "", "TR33 0006 1005 1978 6457 8413 26", "TR330006100519786457841327", "ZZ21PACG0000000123456789", "DE8937040044053201300", 1234]:
            with self.subTest(iban=invalid):
                self.assertFalse(SpiderFootHelpers.validIban(invalid))

    def test_extractCreditCardsFromText_should_return_a_list(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                cards = SpiderFootHelpers.extractCreditCardsFromText(invalid_type)
                self.assertIsInstance(cards, list)

        cards = SpiderFootHelpers.extractCreditCardsFromText("spiderfoot4111 1111 1111 1111spiderfoot")
        self.assertIsInstance(cards, list)
        self.assertEqual(["4111111111111111"], cards)

    def test_extractCreditCardsFromText_should_find_grouped_and_compact_numbers(self):
        dump = ('4242-4242-4242-4242|12/27|123\n'           # 4-4-4-4 with dashes, then expiry and CVV
                '5555 5555 5555 4444 123 12/27\n'           # 4-4-4-4 followed by more digits
                '3782 822463 10005\n'                       # Amex 4-6-5
                '3056 930902 5904\n'                        # Diners 4-6-4
                '6205 5000 0000 0000 004\n'                 # UnionPay 4-4-4-4-3
                'visa 4242424242424242 again\n')            # compact, repeated
        self.assertEqual(
            ['4242424242424242', '5555555555554444', '378282246310005', '30569309025904', '6205500000000000004'],
            SpiderFootHelpers.extractCreditCardsFromText(dump)
        )

    def test_extractCreditCardsFromText_should_not_join_neighbouring_numbers(self):
        # Removing every space would make up the Luhn-valid Visa number 4111111111111111
        self.assertEqual([], SpiderFootHelpers.extractCreditCardsFromText("order 4111 111 111 111 111 items"))
        # 13-19 digits inside a longer number are not a card number
        self.assertEqual([], SpiderFootHelpers.extractCreditCardsFromText("ref 94242424242424242"))

    def test_extractCreditCardsFromText_should_ignore_numbers_outside_card_ranges(self):
        # Luhn-valid, but a millisecond timestamp and an order number
        self.assertEqual([], SpiderFootHelpers.extractCreditCardsFromText("created=1795931508018 order=1234567812345670"))
        # Luhn-invalid
        self.assertEqual([], SpiderFootHelpers.extractCreditCardsFromText("card 4242 4242 4242 4241 and 5555-5555-5555-4445"))
        # All zeros
        self.assertEqual([], SpiderFootHelpers.extractCreditCardsFromText("0000000000000000"))

    def test_creditCardIssuerMatches(self):
        self.assertTrue(SpiderFootHelpers.creditCardIssuerMatches('9792000000000001'))   # Troy
        self.assertTrue(SpiderFootHelpers.creditCardIssuerMatches('2200000000000004'))   # Mir
        self.assertTrue(SpiderFootHelpers.creditCardIssuerMatches('378282246310005'))    # Amex
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches('4242424242424'[:12] + '0' * 8))
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches('378282246310005' + '0'))
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches('1795931508018'))
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches('4242-4242-4242-4242'))
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches(None))
        self.assertFalse(SpiderFootHelpers.creditCardIssuerMatches('\u00b2' * 16))

    def test_validCreditCard(self):
        self.assertTrue(SpiderFootHelpers.validCreditCard('4111111111111111'))
        self.assertTrue(SpiderFootHelpers.validCreditCard('9792000000000003'))
        # Non-ASCII digits: str.isdigit() accepts them, int() rejects some ('²')
        for invalid in [None, '', '4111111111111112', '4111 1111 1111 1111', '411111111111', '1234567812345670', '0000000000000000',
                        '4111111111111111\u00b2', '\u00b2' * 16, '\u0664' + '\u0661' * 15]:
            with self.subTest(number=invalid):
                self.assertFalse(SpiderFootHelpers.validCreditCard(invalid))

    def test_sslDerToPem_should_return_a_certificate_as_a_string(self):
        pem = SpiderFootHelpers.sslDerToPem(
            b"0\x82\x07J0\x82\x062\xa0\x03\x02\x01\x02\x02\x10\x0c\x1f\xcb\x18E\x18\xc7\xe3\x86gA#mks\xf10\r\x06\t*\x86H\x86\xf7\r\x01\x01\x0b\x05\x000O1\x0b0\t\x06\x03U\x04\x06\x13\x02US1\x150\x13\x06\x03U\x04\n\x13\x0cDigiCert Inc1)0\'\x06\x03U\x04\x03\x13 DigiCert TLS RSA SHA256 2020 CA10\x1e\x17\r230113000000Z\x17\r240213235959Z0\x81\x961\x0b0\t\x06\x03U\x04\x06\x13\x02US1\x130\x11\x06\x03U\x04\x08\x13\nCalifornia1\x140\x12\x06\x03U\x04\x07\x13\x0bLos Angeles1B0@\x06\x03U\x04\n\x0c9Internet\xc2\xa0Corporation\xc2\xa0for\xc2\xa0Assigned\xc2\xa0Names\xc2\xa0and\xc2\xa0Numbers1\x180\x16\x06\x03U\x04\x03\x13\x0fwww.example.org0\x82\x01\x220\r\x06\t*\x86H\x86\xf7\r\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x000\x82\x01\n\x02\x82\x01\x01\x00\xc2\x80w\x89Y\xb8Eo\xbaJ\xd9\x11\xfa{\xad\xc7W\xd0z\xfb\xb6\xfa\xdd\x05\xbb\xa2\x81q\xbb\xe1\x7f!\xd2_.\xf0\xd2rNu4\xf8\x8db\xe3J\xdaQ\x90\xd4\x01=\x9c\x0c\xc0q\xf7\xe6/\xb6\xd6\x07g&\xd0\xde\xff\x17\xce\xf0\x85\xfd1\xc1f\xca\x87e\x05G*_\xc0\xab\xb8\x8c\xc3\xbf\xd0\x17\x7fc\xa3\\\xf0F\xfb\x86\xaa\xfbM\xd7*^\x7f\x9a\xe0\x13\x97}\xbe\xfb}5W\r]^\x81\x985\xea\x16B\xa2\xd3\xb0t\xf7Y-\xed8\xe7\xfez\x1b\xb36\xe6~\xae?\x9e\xa6\x16\x83\xdeS\x01N\x81\x00\xae\xbbB\xf5\x1fu)4\xcd\xe9\x84\x808\xae<7\x14\xc0\xf0\'\xce0R\xb9\x8a\xdc_\x22\xa0y\xf8ONI\x04\xe2u|\xaa/*\x1e\x03\xecqL\xa3*a\xfco\xca\x91\x1e\x93Z.x\x08X\xf6\xee\xbb4 ]\x9a\xe6\xaf\xc6\xd7\xf2\xbf\n{\xfa\x8e\x92w\xe3l{\x0c@\x86dJ\x15\xecp\xd7r\x8ec0\xe1\x0b\xefZ0\x97.%\x02\x03\x01\x00\x01\xa3\x82\x03\xd80\x82\x03\xd40\x1f\x06\x03U\x1d#\x04\x180\x16\x80\x14\xb7k\xa2\xea\xa8\xaa\x84\x8cy\xea\xb4\xda\x0f\x98\xb2\xc5\x95v\xb9\xf40\x1d\x06\x03U\x1d\x0e\x04\x16\x04\x14\xb0\x93?\xe8\x17\x82\xfdl\xb2\xb6\x17\x87\xcb\xe3\x80\xfe\x82\x9b\x01\x9e0\x81\x81\x06\x03U\x1d\x11\x04z0x\x82\x0fwww.example.org\x82\x0bexample.net\x82\x0bexample.edu\x82\x0bexample.com\x82\x0bexample.org\x82\x0fwww.example.com\x82\x0fwww.example.edu\x82\x0fwww.example.net0\x0e\x06\x03U\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa00\x1d\x06\x03U\x1d%\x04\x160\x14\x06\x08+\x06\x01\x05\x05\x07\x03\x01\x06\x08+\x06\x01\x05\x05\x07\x03\x020\x81\x8f\x06\x03U\x1d\x1f\x04\x81\x870\x81\x840@\xa0>\xa0<\x86:http://crl3.digicert.com/DigiCertTLSRSASHA2562020CA1-4.crl0@\xa0>\xa0<\x86:http://crl4.digicert.com/DigiCertTLSRSASHA2562020CA1-4.crl0>\x06\x03U\x1d \x0470503\x06\x06g\x81\x0c\x01\x02\x020)0\'\x06\x08+\x06\x01\x05\x05\x07\x02\x01\x16\x1bhttp://www.digicert.com/CPS0\x7f\x06\x08+\x06\x01\x05\x05\x07\x01\x01\x04s0q0$\x06\x08+\x06\x01\x05\x05\x070\x01\x86\x18http://ocsp.digicert.com0I\x06\x08+\x06\x01\x05\x05\x070\x02\x86=http://cacerts.digicert.com/DigiCertTLSRSASHA2562020CA1-1.crt0\t\x06\x03U\x1d\x13\x04\x020\x000\x82\x01\x7f\x06\n+\x06\x01\x04\x01\xd6y\x02\x04\x02\x04\x82\x01o\x04\x82\x01k\x01i\x00v\x00\xee\xcd\xd0d\xd5\xdb\x1a\xce\xc5\\\xb7\x9d\xb4\xcd\x13\xa22\x87F|\xbc\xec\xde\xc3QHYFq\x1f\xb5\x9b\x00\x00\x01\x85\xabH\x05#\x00\x00\x04\x03\x00G0E\x02!\x00\xaa\xdf\x9f+\xa8\xc5t`:\xb6\xfd\x04Z\xdfkk\x1d\x16`\x15x\xad\xefc\x81\x98*\xd38\xb8\xd9\x05\x02 @a\xd7\x22\xa9>\xf8\x17\xd4\x1a\xde\x13L\x01Rj\xe29U!%.\xfb*\x01u\xf7w\xd3\xdb\xce\xfb\x00w\x00s\xd9\x9e\x89\x1bL\x96x\xa0 }G\x9d\xe6\xb2\xc6\x1c\xd0Q^q\x19*\x8ck\x80\x10z\xc1wr\xb5\x00\x00\x01\x85\xabH\x05\x9f\x00\x00\x04\x03\x00H0F\x02!\x00\xd7d\x94\x14\xaek\x80\xba\x91\xce\xf8\x1c\xaf\xb6sW\x89\xe5\xf9\x9b}\x96Z\x00\xcd\x12\xdf=\xce\xefH\xf0\x02!\x00\x97=\xbc\x12s\x1dk\x13\xe0c\x15\xac\x19\x95X\xcb\x8f\xfdO\xb0\xcd\nA\x07,|p\xd9%D\xcb\xc0\x00v\x00H\xb0\xe3k\xda\xa6G4\x0f\xe5j\x02\xfa\x9d0\xeb\x1cR\x01\xcbV\xdd,\x81\xd9\xbb\xbf\xab9\xd8\x84s\x00\x00\x01\x85\xabH\x05^\x00\x00\x04\x03\x00G0E\x02!\x00\xde[\x84{a\xa3%\x8c\'p\x90\x07\xfdb`Q!2\x05\x15\x90XG\x0c\xcf\xe7\x94OS\x84,!\x02 \x0f\xbc\xf2W\xca\x9e\xda\xdaL\xf0%}\xcf\xed\xfa\x87\xe5y(\xde\xb3\xe1\x0b4h]\x87z[\xe4$\n0\r\x06\t*\x86H\x86\xf7\r\x01\x01\x0b\x05\x00\x03\x82\x01\x01\x00Y\xe4J\xd8\xa9\x82\xba\x9aJ\xf1c\x0cmv&u\xb3<t\xbe\xc5\xf7=\xa7\x91\x92\xf8\xcf\x06-X\x10\xed\xf3\xb8\xd6\xfcl\xff\x13\x962\xcdO\xe9\x87$\x85\x0bt\xa2\xc2\xf6\x0f\xf5\xa7\xd8}v\x8a\xae\xe9\xc9X+n\x00o\xb9\xcd$\xee\xc4B\xc5L\x16\x85\x9d4a9#\xbf\xc6\x8e\x95\xc9\x84\xa9\xb2\xe5A\x0fDx\xd7\x95\xb9\xcf\xd9t\xbfXO\xe7\x16\xff|@0\xc4lN\x22M\xcb\x83g:\x93\xbf+\xc5\xc5\x9c\x1a\xf2C\xa1%;\x84\xf6\xf7Sn\xa8\x85\xae\xde\x14t\x910\x06\r\xf2\x07\xd4\xc4\x08\xbaCd\xc5\xe2?\xda\xac\xc5A\xaf\xa47\xe8Bvt\xf7\x13\xbbJ}6Y\x81\x9b\xc7D\xdf\x89s\xb93B\xe8`\xc2Ma]\x12Z\x10\xf6\xef\xff3\x89\x14P\xe8\xd6\x9f\xc6\xb9\\+5\xdb\xad\xed\xdd6\xb6%\xf2\x95\x8a\xaci?\x9a\xfe\x1a\xf8\x15(m\xea\x18Z\xc2\xd2b\x18\xaf@x\xb5\xfa^\t\x8fS\xf9\xcc\xf8#\xa1\x831#\xf4\xc6"
        )
        self.assertIsInstance(pem, str)
        self.assertTrue(pem.startswith('-----BEGIN CERTIFICATE-----'))

    def test_sslDerToPem_invalid_cert_should_raise_TypeError(self):
        invalid_types = [None, "", list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type), self.assertRaises(TypeError):
                SpiderFootHelpers.sslDerToPem(invalid_type)

    def test_extractUrlsFromText_should_extract_urls_from_string(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                cards = SpiderFootHelpers.extractUrlsFromText(invalid_type)
                self.assertIsInstance(cards, list)

        urls = SpiderFootHelpers.extractUrlsFromText("abchttps://example.spiderfoot.net/path\rabchttp://example.spiderfoot.net:1337/path\rabc")
        self.assertIsInstance(urls, list)
        self.assertIn("https://example.spiderfoot.net/path", urls)
        self.assertIn("http://example.spiderfoot.net:1337/path", urls)

    def test_extractUrlsFromText_should_trim_trailing_punctuation(self):
        cases = {
            # String literals in source code
            "url = 'https://spiderfoot.net/download/';": "https://spiderfoot.net/download/",
            "fetch('https://spiderfoot.net/api/v1/scan'),": "https://spiderfoot.net/api/v1/scan",
            # Prose and Markdown
            "See https://spiderfoot.net/docs/install.": "https://spiderfoot.net/docs/install",
            "(see https://spiderfoot.net/a/b), then": "https://spiderfoot.net/a/b",
            "[docs](https://spiderfoot.net/docs/);": "https://spiderfoot.net/docs/",
            "Hosts: https://spiderfoot.net/x:": "https://spiderfoot.net/x",
            # A ')' closing a '(' inside the URL is part of it
            "https://en.wikipedia.org/wiki/Example_(disambiguation).": "https://en.wikipedia.org/wiki/Example_(disambiguation)",
            "(https://en.wikipedia.org/wiki/Example_(disambiguation))": "https://en.wikipedia.org/wiki/Example_(disambiguation)",
            # Punctuation inside the URL is kept
            "https://spiderfoot.net/a;b,c/d.html?x=1": "https://spiderfoot.net/a;b,c/d.html",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual([expected], SpiderFootHelpers.extractUrlsFromText(text))

    def test_extractUrlsFromRobotsTxt_should_return_list(self):
        invalid_types = [None, "", bytes(), list(), dict()]
        for invalid_type in invalid_types:
            with self.subTest(invalid_type=invalid_type):
                robots_txt = SpiderFootHelpers.extractUrlsFromRobotsTxt(invalid_type)
                self.assertIsInstance(robots_txt, list)

        robots_txt = SpiderFootHelpers.extractUrlsFromRobotsTxt("disallow:")
        self.assertIsInstance(robots_txt, list)
        self.assertFalse(robots_txt)

        robots_txt = SpiderFootHelpers.extractUrlsFromRobotsTxt("disallow: /disallowed/path\n")
        self.assertIsInstance(robots_txt, list)
        self.assertIn("/disallowed/path", robots_txt)

    def test_extractUrlsFromRobotsTxt_should_honour_user_agent_groups(self):
        robots = (
            "# Block one named crawler completely\n"
            "User-agent: GPTBot\n"
            "Disallow: /\n"
            "\n"
            "User-agent: Googlebot\n"
            "User-agent: Bingbot\n"
            "Disallow: /search\n"
            "\n"
            "Sitemap: https://spiderfoot.net/sitemap.xml\n"
            "User-agent: *\n"
            "Disallow: /private/  # members only\n"
            "Allow: /private/public\n"
            "Disallow:\n"
            "Disallow: /tmp\n"
        )
        self.assertEqual(["/private/", "/tmp"], SpiderFootHelpers.extractUrlsFromRobotsTxt(robots))

        # A group for SpiderFoot replaces the "*" group
        self.assertEqual(["/admin"], SpiderFootHelpers.extractUrlsFromRobotsTxt(robots + "\nuser-agent: spiderfoot/4.0\ndisallow: /admin\n"))

        # Or for the product token of the User-Agent SpiderFoot sends
        from spiderfoot.config import DEFAULT_USER_AGENT
        product = DEFAULT_USER_AGENT.split("/")[0]
        robots_for_product = f"User-agent: *\nDisallow: /a\nUser-agent: {product}\nDisallow: /\n"
        self.assertEqual(["/"], SpiderFootHelpers.extractUrlsFromRobotsTxt(robots_for_product, DEFAULT_USER_AGENT))
        self.assertEqual(["/a"], SpiderFootHelpers.extractUrlsFromRobotsTxt(robots_for_product))

        # A matching group with no Disallow lines allows everything
        self.assertEqual([], SpiderFootHelpers.extractUrlsFromRobotsTxt("User-agent: *\nDisallow: /\n\nUser-agent: SpiderFoot\nAllow: /\n"))

        # No group for SpiderFoot or "*": nothing is disallowed
        self.assertEqual([], SpiderFootHelpers.extractUrlsFromRobotsTxt("User-agent: GPTBot\nDisallow: /\n"))

        # Byte order mark and CRLF line endings
        self.assertEqual(["/x"], SpiderFootHelpers.extractUrlsFromRobotsTxt("﻿User-agent: *\r\nDisallow: /x\r\n"))

        # Every group naming us counts, case-insensitively; groups for others never do
        merged = ("User-agent: *\nDisallow: /a\nUser-agent: spiderfoot\nDisallow: /b\n\n"
                  "User-agent: Other\nDisallow: /c\nUser-agent: SPIDERFOOT\nDisallow: /d\n")
        self.assertEqual(["/b", "/d"], SpiderFootHelpers.extractUrlsFromRobotsTxt(merged))

        # Any other line ends a group's User-agent list, so a later agent starts a group of its own
        delayed = "User-agent: *\nCrawl-delay: 5\nUser-agent: ExampleCrawler\nDisallow: /x\n"
        self.assertEqual([], SpiderFootHelpers.extractUrlsFromRobotsTxt(delayed))
        self.assertEqual(["/x"], SpiderFootHelpers.extractUrlsFromRobotsTxt(delayed, "ExampleCrawler/1.0 (+https://example.org)"))

        # Only the product token is compared, and a blank User-Agent is the same as none
        tokens = "User-agent: mozilla\nDisallow: /m\nUser-agent: *\nDisallow: /s\n"
        self.assertEqual(["/m"], SpiderFootHelpers.extractUrlsFromRobotsTxt(tokens, DEFAULT_USER_AGENT))
        self.assertEqual(["/s"], SpiderFootHelpers.extractUrlsFromRobotsTxt(tokens, "ExampleCrawler/1.0"))
        self.assertEqual(["/s"], SpiderFootHelpers.extractUrlsFromRobotsTxt(tokens, "  "))

    def test_sanitise_input(self):
        safe = SpiderFootHelpers.sanitiseInput("example-string")
        self.assertIsInstance(safe, bool)
        self.assertTrue(safe)

        safe = SpiderFootHelpers.sanitiseInput("example-string\n")
        self.assertIsInstance(safe, bool)
        self.assertFalse(safe)

        safe = SpiderFootHelpers.sanitiseInput("example string")
        self.assertIsInstance(safe, bool)
        self.assertFalse(safe)

        safe = SpiderFootHelpers.sanitiseInput("-example-string")
        self.assertIsInstance(safe, bool)
        self.assertFalse(safe)

        safe = SpiderFootHelpers.sanitiseInput("..example-string")
        self.assertIsInstance(safe, bool)
        self.assertFalse(safe)

        safe = SpiderFootHelpers.sanitiseInput("12")
        self.assertIsInstance(safe, bool)
        self.assertFalse(safe)

    def test_csv_cell_neutralises_formulas_and_keeps_plain_numbers(self):
        cases = {
            '=1+1': "'=1+1", '+1+1': "'+1+1", '-2+3': "'-2+3", '@SUM(A1)': "'@SUM(A1)", '\tx': "'\tx", '\rx': "'\rx",
            '- 5': "'- 5", '-': "'-", '-5': '-5', '+3.25': '+3.25', '-1.5e3': '-1.5e3', '.5': '.5', '': '',
            'a=b': 'a=b', "'=1": "'=1", '-١': "'-١", '+１': "'+１",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(SpiderFootHelpers.csvCell(value), expected)
        for value in (0, -5, 2.5, None, b'=1'):
            self.assertEqual(SpiderFootHelpers.csvCell(value), value)

    def test_csv_cell_is_the_rule_of_the_web_ui_and_of_sf_py(self):
        """sfwebui's CSV exports and sfp__stor_stdout (sf.py -o csv) share one rule; a module never imports sfwebui."""
        import modules.sfp__stor_stdout
        import sfwebui
        self.assertIs(sfwebui.csv_cell, SpiderFootHelpers.csvCell)
        with open(modules.sfp__stor_stdout.__file__, encoding="utf-8") as f:
            source = f.read()
        self.assertIn("SpiderFootHelpers.csvCell", source)
        self.assertNotIn("sfwebui", source)


class TestOfflineTestSupport(unittest.TestCase):
    """test/conftest.py: tests read no list from the internet and keep out of ~/.spiderfoot."""

    def setUp(self):
        with open(conftest.PUBLIC_SUFFIX_LIST, encoding='utf-8') as fp:
            self.tld_data = fp.read()

    def test_spiderfoot_paths_are_this_test_process_own(self):
        home = os.path.join(str(Path.home()), '.spiderfoot')
        for name, func in (('SPIDERFOOT_DATA', SpiderFootHelpers.dataPath),
                           ('SPIDERFOOT_CACHE', SpiderFootHelpers.cachePath),
                           ('SPIDERFOOT_LOGS', SpiderFootHelpers.logPath)):
            with self.subTest(name=name):
                path = func()
                self.assertEqual(os.environ[name], path)
                self.assertTrue(path.startswith(conftest.TEST_FOLDER + os.sep), path)
                self.assertFalse(path.startswith(home), path)
        self.assertEqual(conftest.TEST_FOLDER, os.path.dirname(conftest.TEST_DATABASE))

    def test_default_test_options_read_the_bundled_tld_list(self):
        from sflib import SpiderFoot

        opts = conftest.default_test_options()
        self.assertEqual('@' + conftest.PUBLIC_SUFFIX_LIST, opts['_internettlds'])
        sf = SpiderFoot(opts)
        self.assertEqual(self.tld_data, sf.optValueToData(opts['_internettlds']))

        # the trimmed list records where it came from
        self.assertIn('// Source: https://publicsuffix.org/list/public_suffix_list.dat', self.tld_data)
        self.assertRegex(self.tld_data, r'// VERSION: \d{4}-\d\d-\d\d')
        self.assertRegex(self.tld_data, r'// Fetched: \d{4}-\d\d-\d\d')

        # and keeps the suffixes tests use, in the sections SpiderFoot parses
        tlds = self.tld_data.splitlines()
        for domain in ('spiderfoot.net', 'example.com', 'example.org', 'example.io', 'example.co.uk',
                       'example.com.tr', 'example.gov.tr', 'github.io'):
            with self.subTest(domain=domain):
                self.assertTrue(sf.isDomain(domain, tlds))
        self.assertEqual('example.co.uk', sf.hostDomain('www.example.co.uk', tlds))
        self.assertEqual('example.com.tr', sf.hostDomain('a.b.example.com.tr', tlds))
        self.assertFalse(sf.isDomain('spiderfoot.not_a_tld', tlds))
        private = self.tld_data.split('===BEGIN PRIVATE DOMAINS===')[1].splitlines()
        self.assertIn('github.io', private)

    def test_this_process_cache_holds_the_bundled_tld_list(self):
        from sflib import SpiderFoot

        hours = conftest.default_test_options()['_internettlds_cache']
        self.assertEqual(self.tld_data, SpiderFoot({}).cacheGet('internet_tlds', hours))

    def test_seed_offline_cache_writes_what_the_scanner_reads(self):
        from sflib import SpiderFoot

        before = os.environ['SPIDERFOOT_CACHE']
        own = sorted(os.listdir(before))
        with tempfile.TemporaryDirectory(dir=conftest.TEST_FOLDER) as tmp:
            cache_dir = os.path.join(tmp, 'not', 'yet', 'made')
            self.assertEqual(cache_dir, conftest.seed_offline_cache(cache_dir))
            self.assertEqual(before, os.environ['SPIDERFOOT_CACHE'])
            self.assertEqual(1, len(os.listdir(cache_dir)))

            # read back as sfscan.py does: cacheGet("internet_tlds", _internettlds_cache)
            hours = conftest.default_test_options()['_internettlds_cache']
            with mock.patch.dict(os.environ, {'SPIDERFOOT_CACHE': cache_dir}):
                self.assertEqual(self.tld_data, SpiderFoot({}).cacheGet('internet_tlds', hours))
        # this process's own cache was not touched
        self.assertEqual(own, sorted(os.listdir(before)))

    def test_seed_offline_cache_leaves_other_threads_and_the_environment_alone(self):
        """A web UI or scanner thread of this process keeps its own cache while a test seeds another."""
        from sflib import SpiderFoot

        own = os.environ['SPIDERFOOT_CACHE']
        seen = {}
        cachePut = SpiderFoot.cachePut

        def put(sf, label, data):
            other = threading.Thread(target=lambda: seen.setdefault('other thread', SpiderFootHelpers.cachePath()))
            other.start()
            other.join(10)
            seen['seeding thread'] = SpiderFootHelpers.cachePath()
            seen['environment'] = os.environ['SPIDERFOOT_CACHE']
            return cachePut(sf, label, data)

        with tempfile.TemporaryDirectory(dir=conftest.TEST_FOLDER) as tmp, \
                mock.patch.object(SpiderFoot, 'cachePut', put):
            conftest.seed_offline_cache(tmp)
            self.assertEqual(1, len(os.listdir(tmp)))
        self.assertEqual({'other thread': own, 'seeding thread': tmp, 'environment': own}, seen)
        self.assertEqual(own, SpiderFootHelpers.cachePath())

    def test_offline_guard_layers(self):
        root = os.path.dirname(os.path.dirname(conftest.__file__))
        for layer, guarded in (('unit', True), ('unit/modules', True), ('unit/mcp', True), ('integration', True),
                               ('integration/modules', False), ('live', False), ('acceptance', False)):
            with self.subTest(layer=layer):
                path = os.path.join(root, 'test', *layer.split('/'), 'test_x.py')
                self.assertEqual(guarded, conftest._offline_layer(path))

    def test_offline_guard_allows_loopback_and_blocks_the_rest(self):
        check = conftest.offline_guard.check
        with socket.socket(socket.AF_INET) as v4, socket.socket(socket.AF_INET6) as v6:
            for event, args in (
                ('socket.connect', (v4, ('127.0.0.1', 5001))),
                ('socket.connect', (v4, ('127.10.0.1', 80))),
                ('socket.connect', (v4, ('localhost', 80))),
                ('socket.connect', (v4, ('0.0.0.0', 80))),
                ('socket.connect', (v6, ('::1', 80, 0, 0))),
                ('socket.connect', (v6, ('::ffff:127.0.0.1', 80, 0, 0))),
                ('socket.sendto', (v4, ('127.0.0.1', 5353))),
                ('socket.getaddrinfo', ('localhost', 80, 0, 0, 0)),
                ('socket.getaddrinfo', ('LocalHost.', 80, 0, 0, 0)),
                ('socket.getaddrinfo', (None, 80, 0, 0, 0)),
                ('socket.getaddrinfo', (b'127.0.0.1', 80, 0, 0, 0)),
                # a numeric address needs no lookup; connecting to it is checked
                ('socket.getaddrinfo', ('192.0.2.1', 80, 0, 0, 0)),
                ('socket.gethostbyname', ('localhost',)),
                ('socket.gethostbyaddr', ('127.0.0.1',)),
                ('socket.gethostbyaddr', ('::ffff:127.0.0.1',)),
                ('socket.getnameinfo', (('::1', 80), 0)),
                ('socket.bind', (v4, ('0.0.0.0', 0))),
            ):
                with self.subTest(event=event, target=args[1] if isinstance(args[0], socket.socket) else args[0]):
                    self.assertIsNone(check(event, args))

            for event, args, error in (
                ('socket.connect', (v4, ('192.0.2.1', 443)), OSError),
                ('socket.connect', (v4, ('example.org', 443)), OSError),
                ('socket.connect', (v6, ('2001:db8::1', 443, 0, 0)), OSError),
                # DNS through a loopback stub resolver still asks the internet
                ('socket.sendto', (v4, ('127.0.0.53', 53)), OSError),
                ('socket.sendto', (v4, ('192.0.2.53', 53)), OSError),
                ('socket.getaddrinfo', ('example.org', 443, 0, 0, 0), socket.gaierror),
                ('socket.gethostbyname', ('one.one.one.one',), socket.gaierror),
                # glibc asks the DNS server for these unless the hosts file
                # or a local resolver answers them: online on some machines only
                ('socket.getaddrinfo', ('api.localhost', 80, 0, 0, 0), socket.gaierror),
                ('socket.getaddrinfo', ('localhost.localdomain', 80, 0, 0, 0), socket.gaierror),
                ('socket.gethostbyname', ('ip6-localhost',), socket.gaierror),
                ('socket.connect', (v4, ('app.localhost', 80)), OSError),
                ('socket.gethostbyaddr', ('1.1.1.1',), socket.herror),
                # a PTR query unless the hosts file names the address
                ('socket.gethostbyaddr', ('127.0.0.5',), socket.herror),
                ('socket.gethostbyaddr', ('0.0.0.0',), socket.herror),
                ('socket.getnameinfo', (('192.0.2.1', 80), 0), socket.herror),
            ):
                with self.subTest(event=event, target=args[1] if isinstance(args[0], socket.socket) else args[0]):
                    found = check(event, args)
                    self.assertIsNotNone(found)
                    self.assertIsInstance(found[1], error)
                    self.assertIn('SF_OFFLINE=1 blocked', str(found[1]))
                    if event == 'socket.connect':
                        self.assertEqual(errno.ENETUNREACH, found[1].errno)

        with socket.socket(socket.AF_UNIX) as unix:
            self.assertIsNone(check('socket.connect', (unix, '/run/example.sock')))

    def test_offline_guard_env(self):
        with mock.patch.object(conftest, 'OFFLINE', False):
            self.assertEqual({}, conftest.offline_guard_env())
        env = {'SF_OFFLINE': '1', 'SF_OFFLINE_REPORT': '/tmp/reports', 'PYTHONPATH': conftest.OFFLINE_GUARD_DIR}
        with mock.patch.object(conftest, 'OFFLINE', True), mock.patch.dict(os.environ, env):
            self.assertEqual(env, conftest.offline_guard_env())

    def test_offline_guard_covers_python_child_processes(self):
        """A process started from a test imports the guard through PYTHONPATH and reports what it blocked."""
        probe = textwrap.dedent("""\
            import socket
            try:
                socket.getaddrinfo('offline-guard-check.invalid', 443)
            except OSError as e:
                print(e)
            with socket.socket() as server:
                server.bind(('127.0.0.1', 0))
                server.listen(1)
                socket.create_connection(('127.0.0.1', server.getsockname()[1]), timeout=5).close()
            print('loopback ok')
            """)
        with tempfile.TemporaryDirectory(dir=conftest.TEST_FOLDER) as tmp:
            env = dict(os.environ, SF_OFFLINE='1', PYTHONPATH=conftest.OFFLINE_GUARD_DIR, SF_OFFLINE_REPORT=tmp)
            res = subprocess.run([sys.executable, '-c', probe], env=env, capture_output=True, text=True, timeout=60)
            reports = os.listdir(tmp)
            self.assertEqual(1, len(reports), res.stdout + res.stderr)
            with open(os.path.join(tmp, reports[0]), encoding='utf-8') as fp:
                report = fp.read()

        self.assertEqual(0, res.returncode, res.stderr)
        self.assertIn("SF_OFFLINE=1 blocked socket.getaddrinfo of 'offline-guard-check.invalid'", res.stdout)
        self.assertIn('loopback ok', res.stdout)
        self.assertEqual(1, len(report.splitlines()))
        self.assertIn("socket.getaddrinfo 'offline-guard-check.invalid' (child process", report)
        self.assertIn('python -c', report)

    def test_offline_guard_fails_a_test_that_leaves_the_machine(self):
        """Run pytest on a small test tree with SF_OFFLINE=1, as CI does."""
        root = os.path.dirname(os.path.dirname(conftest.__file__))
        with tempfile.TemporaryDirectory(dir=conftest.TEST_FOLDER) as tmp:
            for sub in ('unit', 'live'):
                os.makedirs(os.path.join(tmp, 'test', sub))
            with open(os.path.join(tmp, 'test', 'conftest.py'), 'w') as fp:
                fp.write('from test.conftest import *  # noqa: F401,F403\n')
            with open(os.path.join(tmp, 'test', 'unit', 'test_guarded.py'), 'w') as fp:
                fp.write(textwrap.dedent("""\
                    import socket
                    import subprocess
                    import sys


                    def test_lookup_error_swallowed():
                        try:
                            socket.getaddrinfo('offline-guard-check.invalid', 443)
                        except OSError as e:
                            assert 'SF_OFFLINE=1 blocked' in str(e)


                    def test_loopback():
                        with socket.socket() as server:
                            server.bind(('127.0.0.1', 0))
                            server.listen(1)
                            socket.create_connection(('localhost', server.getsockname()[1]), timeout=5).close()


                    def test_lookup_in_a_child_process():
                        code = ("import socket\\n"
                                "try:\\n"
                                "    socket.getaddrinfo('child-guard-check.invalid', 443)\\n"
                                "except OSError:\\n"
                                "    pass\\n")
                        subprocess.run([sys.executable, '-c', code], check=True, timeout=60)


                    def test_request_through_an_inherited_proxy():
                        # without the guard dropping the caller's proxy settings, this
                        # would only connect to the proxy on loopback, and pass
                        import requests
                        try:
                            requests.get('http://proxy-guard-check.invalid/', timeout=5)
                        except requests.RequestException:
                            pass
                    """))
            with open(os.path.join(tmp, 'test', 'live', 'test_live_unguarded.py'), 'w') as fp:
                fp.write(textwrap.dedent("""\
                    from test import conftest


                    def test_live_layer_is_not_guarded():
                        assert conftest.OFFLINE
                        assert conftest._OfflineState.nodeid is None
                    """))

            # a proxy on loopback in the caller's environment, as behind a local proxy
            proxy = 'http://127.0.0.1:9'
            env = dict(os.environ, SF_OFFLINE='1', PYTHONPATH=root, HTTP_PROXY=proxy, https_proxy=proxy, ALL_PROXY=proxy)
            env.pop('PYTEST_XDIST_WORKER', None)
            env.pop('PYTEST_ADDOPTS', None)
            res = subprocess.run(
                [sys.executable, '-m', 'pytest', '-p', 'no:cacheprovider', '-p', 'no:xdist', '-q', '-rA', 'test'],
                cwd=tmp, env=env, capture_output=True, text=True, timeout=120,
            )

        out = res.stdout + res.stderr
        self.assertEqual(1, res.returncode, out)
        self.assertIn('FAILED test/unit/test_guarded.py::test_lookup_error_swallowed', out)
        self.assertIn("socket.getaddrinfo 'offline-guard-check.invalid' (thread MainThread)", out)
        self.assertIn('FAILED test/unit/test_guarded.py::test_lookup_in_a_child_process', out)
        self.assertIn("socket.getaddrinfo 'child-guard-check.invalid' (child process", out)
        self.assertIn('FAILED test/unit/test_guarded.py::test_request_through_an_inherited_proxy', out)
        self.assertIn("socket.getaddrinfo 'proxy-guard-check.invalid' (thread MainThread)", out)
        self.assertIn('PASSED test/unit/test_guarded.py::test_loopback', out)
        self.assertIn('PASSED test/live/test_live_unguarded.py::test_live_layer_is_not_guarded', out)
        self.assertIn('3 failed, 2 passed', out)
