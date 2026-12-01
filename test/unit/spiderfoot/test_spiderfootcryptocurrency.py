# test_spiderfootcryptocurrency.py
"""spiderfoot.cryptocurrency: address validation, scan target detection and the text finder.

Published addresses and vectors used below (fetched 2026-12-01 unless noted):
  Bitcoin   1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, the genesis block reward (en.bitcoin.it/wiki/Genesis_block);
            BIP-173 and BIP-350 test vectors (github.com/bitcoin/bips).
  Ethereum  EIP-55 test vectors (github.com/ethereum/ERCs, ERCS/erc-55.md).
  Tron      TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t, Tether's USDT TRC-20 contract (tether.to), which
            TronGrid also reports as 41a614f803b6fd780986a42c78ec9c7f77e6ded13c.
  TON       the "root dns" contract in raw and both user-friendly forms, from TEP-2
            (github.com/ton-blockchain/TEPs, text/0002-address.md); masterchain system contracts
            -1:333..3 and -1:555..5 as the toncenter.com v3 API's address_book writes them.
  Litecoin  MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs, Dogecoin DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F and
  Dogecoin  Monero 4AcQxuMB..., the Tor Project's donation addresses (donate.torproject.org/cryptocurrency).
  Monero    the Monero General Fund's subaddress 888tNkZr... and primary address 44AFFq5k...
            (getmonero.org/get-started/contributing); 4AzKEX4g..., the address of the test keys in
            monero's tests/unit_tests/base58.cpp, and that file's base58 block vectors; a stagenet
            integrated address, 5F38Rw9H..., from the wallet RPC docs (docs.getmonero.org).
  Bitcoin   CashAddr test vectors (github.com/bitcoincashorg/bitcoincash.org, spec/cashaddr.md).
  Cash
  XRP       special addresses and the genesis account (github.com/XRPLF/xrpl-dev-portal,
            docs/concepts/accounts/addresses.md).
  on chain  outputs of recent Litecoin, Dogecoin, Dash and Bitcoin Cash blocks (Blockchair API).
Keccak-256 of "" and "abc": the Keccak team's known answers, as Ethereum uses them. CRC-16/XMODEM
of "123456789" is 0x31c3 (the CRC catalogue's check value).

Other addresses are made by the encoders at the top of this file, written from the specs and
checked against the published vectors in test_independent_encoders_reproduce_published_vectors.
"""
import base64
import binascii
import hashlib
import re
import unittest

from spiderfoot import SpiderFootDb, SpiderFootTarget, cryptocurrency
from spiderfoot.cryptocurrency import COINS, canonical, detect, find, keccak256, validate

# ---------------------------------------------------------------- independent encoders

BTC_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
XRP_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz'
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def b58encode(data, alphabet=BTC_ALPHABET):
    n = int.from_bytes(data, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    return alphabet[0] * (len(data) - len(data.lstrip(b'\0'))) + out


def b58check(version, body, alphabet=BTC_ALPHABET):
    payload = bytes([version]) + body
    return b58encode(payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4], alphabet)


def regroup(data, frombits, tobits):
    acc = bits = 0
    out = []
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & ((1 << tobits) - 1))
    if bits:
        out.append((acc << (tobits - bits)) & ((1 << tobits) - 1))
    return out


def segwit(hrp, witver, program, bech32m=None):
    """The BIP-173 / BIP-350 reference encoder."""
    if bech32m is None:
        bech32m = witver != 0
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]

    def polymod(values):
        chk = 1
        for v in values:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if ((b >> i) & 1) else 0
        return chk

    data = [witver] + regroup(program, 8, 5)
    values = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + data
    mod = polymod(values + [0] * 6) ^ (0x2bc830a3 if bech32m else 1)
    return hrp + '1' + ''.join(CHARSET[d] for d in data + [(mod >> 5 * (5 - i)) & 31 for i in range(6)])


def cashaddr(version, body, prefix='bitcoincash'):
    """The CashAddr encoder of spec/cashaddr.md."""
    def polymod(v):
        c = 1
        for d in v:
            c0 = c >> 35
            c = ((c & 0x07ffffffff) << 5) ^ d
            if c0 & 0x01:
                c ^= 0x98f2bc8e61
            if c0 & 0x02:
                c ^= 0x79b76d99e2
            if c0 & 0x04:
                c ^= 0xf33e5fb3c4
            if c0 & 0x08:
                c ^= 0xae2eabe2a8
            if c0 & 0x10:
                c ^= 0x1e4f43e470
        return c ^ 1

    payload = regroup(bytes([version]) + body, 8, 5)
    mod = polymod([ord(x) & 0x1f for x in prefix] + [0] + payload + [0] * 8)
    return prefix + ':' + ''.join(CHARSET[d] for d in payload + [(mod >> 5 * (7 - i)) & 0x1f for i in range(8)])


def monero(prefix, body):
    """Monero: prefix, keys (and payment ID), Keccak-256 checksum, base58 in 8 byte blocks.

    The checksum uses the module's keccak256, which test_keccak256 checks on its own.
    """
    raw = bytes([prefix]) + body
    raw += keccak256(raw)[:4]
    sizes = [0, 2, 3, 5, 6, 7, 9, 10, 11]
    out = ''
    for i in range(0, len(raw), 8):
        block = raw[i:i + 8]
        n = int.from_bytes(block, 'big')
        enc = ''
        while n:
            n, r = divmod(n, 58)
            enc = BTC_ALPHABET[r] + enc
        out += enc.rjust(sizes[len(block)], '1')
    return out


def ton(flags, workchain, account, urlsafe=True):
    """TEP-2 user-friendly address. binascii.crc_hqx(data, 0) is CRC-16/XMODEM."""
    raw = bytes([flags, workchain]) + account
    raw += binascii.crc_hqx(raw, 0).to_bytes(2, 'big')
    return (base64.urlsafe_b64encode if urlsafe else base64.b64encode)(raw).decode()


def seed(label, n=20):
    return hashlib.sha256(label.encode()).digest()[:n]


# ---------------------------------------------------------------- vectors

GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'
BIP173_P2WPKH = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
USDT_TRC20 = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
TON_ROOT_DNS_RAW = '-1:e56754f83426f69b09267bd876ac97c44821345b7e266bd956a7bfbfb98df35c'
TON_ROOT_DNS_BOUNCEABLE = 'Ef_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXDvq'
TON_ROOT_DNS_NON_BOUNCEABLE = 'Uf_lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7-_uY3zXGYv'
XMR_GENERAL_FUND = '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRxbANsAnjyPbb3iQ1YBRk1UXcdRsiKc9dhwMVgN5S9cQUiyoogDavup3H'
XMR_GENERAL_FUND_PRIMARY = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A'
XMR_TEST_KEYS_ADDRESS = '4AzKEX4gXdJdNeM6dfiBFL7kqund3HYGvMBF3ttsNd9SfzgYB6L7ep1Yg1osYJzLdaKAYSLVh6e6jKnAuzj3bw1oGy9kXCb'
XMR_TEST_KEYS = bytes.fromhex('f724bc5c6cfbb9d97602c300423a2f28641874513a035778a0c1778d833201e9'
                              '220939689edf1abd5bc1d031f73ecd6c993add66d6808870456afeb8e7eeb68d')
XMR_STAGENET_INTEGRATED = ('5F38Rw9HKeaLQGJSPtbYDacR7dz8RBFnsfAKMaMuwUNYX6aQbBcovzDPyrQF9KXF9tVU6Xk3K8no1BywnJX6'
                           'GvZXCkbHUXdPHyiUeRyokn')

PUBLISHED = {
    'BITCOIN_ADDRESS': [GENESIS, '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', BIP173_P2WPKH, BIP173_P2WPKH.upper(),
                        'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
                        # legacy Bitcoin Cash addresses are Bitcoin addresses (CashAddr spec examples)
                        '1BpEi6DfDAUFd7GtittLSdBeYJvcoaVggu', '3CWFddi6m4ndiGyKqzYvsFYagqDLPVMTzC'],
    'ETHEREUM_ADDRESS': ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
                         '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
                         '0x52908400098527886E0F7030069857D2E4169EE7', '0xde709f2102306220921060314715629080e2fb77',
                         '0x532Fb5D00f40ced99B16d1E295C77Cda2Eb1BB4F'],
    'TRON_ADDRESS': [USDT_TRC20],
    'TON_ADDRESS': [TON_ROOT_DNS_BOUNCEABLE, TON_ROOT_DNS_NON_BOUNCEABLE,
                    'Ef/lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7+/uY3zXDvq',  # the same in standard base64
                    'Ef8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM0vF', 'Ef9VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVbxn'],
    'LITECOIN_ADDRESS': ['MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs', 'LUVeEHzd87pFfBVaoY9uC4LypXzM66Ykvr',
                         'MKtEcNCGiXFLkAKTnFtXLbqrXtdoDinEjQ', 'ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz'],
    'MONERO_ADDRESS': [XMR_GENERAL_FUND, XMR_GENERAL_FUND_PRIMARY, XMR_TEST_KEYS_ADDRESS,
                       '4AcQxuMBUfJM7uAWpZP1Vs1BzQLC1QR6zZL3sMYdBuayWmpZHmaVYo7EQ3cSneyHYf2LRKJnRtrGz5ogZzjmmGygAyusEcJ'],
    'DOGECOIN_ADDRESS': ['DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F', 'DQQfx6Qxuu9UrQL3T6EvhF7i4RmNmq1nv9',
                         'A6ddpaM64ubMLZuuJ2gaN1uAVZQC3z3mnh', '9ttt1BNvcqEtdWLdPUu7QRzUs7BaawYJnf'],
    'BITCOIN_CASH_ADDRESS': ['bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
                             'bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4y0qverfuy',
                             'qqq3728yw0y47sqn6l2na30mcw6zm78dzqre909m2r',
                             'BITCOINCASH:PPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVN0H829PQ',
                             'PR95SY3J9XWD2AP32XKYKTTR4CVCU7AS4YC93KY28E',
                             'pqq3728yw0y47sqn6l2na30mcw6zm78dzq5ucqzc37',
                             'qpafk678vzl5f54pal8jga3y9004ta8snczjy570u5',
                             'pzmqxhxtsvsm4gy60rhrjn00wnhw459y9c2gkplf57'],
    'XRP_ADDRESS': ['rrrrrrrrrrrrrrrrrrrrrhoLvTp', 'rrrrrrrrrrrrrrrrrrrrBZbvji', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
                    'rrrrrrrrrrrrrrrrrNAMEtxvNvQ', 'rrrrrrrrrrrrrrrrrrrn5RM1rHd', 'rDTXLQ7ZKZVKz33zJbHjgVShjsBnqMBhmN'],
    'DASH_ADDRESS': ['XpCNb6S473E5SsrRiE41s7RUNiKUjZFnae'],
}


def generated():
    """Valid addresses of every kind, from fixed payloads: (event type, address, what it is)."""
    h20, h32 = seed('hash160'), seed('hash256', 32)
    keys = seed('spend', 32) + seed('view', 32)
    out = []
    for version, event_type in ((0x00, 'BITCOIN_ADDRESS'), (0x05, 'BITCOIN_ADDRESS'), (0x41, 'TRON_ADDRESS'),
                                (0x30, 'LITECOIN_ADDRESS'), (0x32, 'LITECOIN_ADDRESS'), (0x1e, 'DOGECOIN_ADDRESS'),
                                (0x16, 'DOGECOIN_ADDRESS'), (0x4c, 'DASH_ADDRESS'), (0x10, 'DASH_ADDRESS')):
        out.append((event_type, b58check(version, h20), f"Base58Check {version:#04x}"))
        out.append((event_type, b58check(version, bytes(20)), f"Base58Check {version:#04x}, zero hash"))
    for hrp, event_type in (('bc', 'BITCOIN_ADDRESS'), ('ltc', 'LITECOIN_ADDRESS')):
        out.append((event_type, segwit(hrp, 0, h20), f"{hrp} P2WPKH"))
        out.append((event_type, segwit(hrp, 0, h32), f"{hrp} P2WSH"))
        out.append((event_type, segwit(hrp, 1, h32), f"{hrp} P2TR"))
        out.append((event_type, segwit(hrp, 1, h32).upper(), f"{hrp} P2TR, upper case"))
    for version, body, what in ((0x00, h20, 'P2PKH'), (0x08, h20, 'P2SH'), (0x0b, h32, 'P2SH32'),
                                (0x10, h20, 'token-aware P2PKH'), (0x18, h20, 'token-aware P2SH'),
                                (0x1b, h32, 'token-aware P2SH32')):
        out.append(('BITCOIN_CASH_ADDRESS', cashaddr(version, body), f"CashAddr {what}"))
        out.append(('BITCOIN_CASH_ADDRESS', cashaddr(version, body).split(':')[1], f"CashAddr {what}, no prefix"))
    out.append(('BITCOIN_CASH_ADDRESS', cashaddr(0, h20).upper(), "CashAddr, upper case"))
    out.append(('MONERO_ADDRESS', monero(18, keys), "Monero standard"))
    out.append(('MONERO_ADDRESS', monero(42, keys), "Monero subaddress"))
    out.append(('MONERO_ADDRESS', monero(19, keys + seed('payment id', 8)), "Monero integrated"))
    out.append(('MONERO_ADDRESS', monero(19, XMR_TEST_KEYS + bytes(8)), "Monero integrated, published keys"))
    for flags in (0x11, 0x51):
        for workchain in (0x00, 0xff):
            out.append(('TON_ADDRESS', ton(flags, workchain, h32), f"TON {flags:#04x} {workchain}"))
            out.append(('TON_ADDRESS', ton(flags, workchain, h32, urlsafe=False), f"TON {flags:#04x} {workchain}, base64"))
    out.append(('XRP_ADDRESS', b58check(0, h20, XRP_ALPHABET), "XRP"))
    return out


def invalid():
    """Strings that are not mainnet addresses of any kind: (string, why)."""
    h20, h32 = seed('hash160'), seed('hash256', 32)
    keys = seed('spend', 32) + seed('view', 32)
    return [
        ('11' + GENESIS[1:], "Bitcoin with an extra leading 1 (a zero byte too many)"),
        (GENESIS.swapcase(), "base58 in the wrong case"),
        (GENESIS[:-1], "a character short"),
        (GENESIS + '1', "a character long"),
        ('1HesYJSP1QqcyPEjnQ9vzBL1wujruNGe7R ', "trailing space"),
        ('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD', "EIP-55 checksum broken by one letter's case"),
        ('0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed', "0X prefix"),
        ('0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae', "39 hex digits"),
        ('5aaeb6053f3e94c9b9a09f33669435e7ef1beaed', "no 0x"),
        (b58check(0x6f, h20), "Bitcoin testnet version byte"),
        (b58check(0xc4, h20), "Bitcoin testnet P2SH version byte"),
        (b58check(0x3a, h20), "Litecoin testnet P2SH version byte"),
        (b58check(0x71, h20), "Dogecoin testnet version byte"),
        (b58check(0x41, seed('hash160', 21)), "Tron version byte with a 21 byte hash"),
        (b58check(0x41, h20)[:-1] + 'x', "Tron with a broken checksum"),
        (segwit('tb', 0, h20), "Bitcoin testnet SegWit"),
        (segwit('tltc', 0, h20), "Litecoin testnet SegWit"),
        (segwit('rltc', 0, h20), "Litecoin regtest SegWit"),
        (segwit('ltc', 0, h20, bech32m=True), "witness v0 with a bech32m checksum"),
        (segwit('ltc', 1, h32, bech32m=False), "witness v1 with a bech32 checksum"),
        (segwit('ltc', 0, seed('x', 25)), "witness v0 with a 25 byte program"),
        (segwit('ltc', 0, h20)[:6] + segwit('ltc', 0, h20)[6:].upper(), "bech32 in mixed case"),
        (cashaddr(0, h20, 'bchtest'), "Bitcoin Cash testnet"),
        (cashaddr(0, h20, 'bchreg'), "Bitcoin Cash regtest"),
        ('bitcoincash:' + cashaddr(0, h20, 'bchtest').split(':')[1], "testnet payload under the mainnet prefix"),
        (cashaddr(0, h32), "CashAddr P2PKH with a 32 byte hash"),
        (cashaddr(0x20, h20), "CashAddr type 4"),
        (cashaddr(0x80, h20), "CashAddr reserved bit set"),
        (cashaddr(0x01, seed('x', 24)), "CashAddr 192 bit hash"),
        ('bitcoincash:Qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a', "CashAddr in mixed case"),
        ('bitcoin:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a', "CashAddr with another prefix"),
        ('bitcoincash:qvch8mmxy0rtfrlarg7ucrxxfzds5pamg73h7370aa87d80gyhqxq5nlegake', "spec vector, 32 byte P2PKH"),
        ('bitcoincash:qpzry9x8gf2tvdw0s3jn54khce6mua7lcw20ayyn', "spec checksum vector, 19 byte hash"),
        (monero(24, keys), "Monero stagenet prefix"),
        (monero(53, keys), "Monero testnet prefix"),
        (monero(18, keys + bytes(8)), "standard prefix with a payment ID"),
        (monero(19, keys), "integrated prefix without a payment ID"),
        (XMR_STAGENET_INTEGRATED, "Monero stagenet integrated address from the RPC docs"),
        (XMR_GENERAL_FUND[:-1] + '4', "Monero with a broken checksum"),
        (ton(0x91, 0x00, h32), "TON testnet bounceable"),
        (ton(0xd1, 0x00, h32), "TON testnet non-bounceable"),
        (ton(0x11, 0x01, h32), "TON workchain 1"),
        (ton(0x11, 0x00, h32)[:-1] + 'A', "TON with a broken CRC"),
        (TON_ROOT_DNS_BOUNCEABLE.replace('_', '/', 1), "TON mixing base64 and base64url"),
        (TON_ROOT_DNS_BOUNCEABLE[:-1], "TON 47 characters"),
        ('0:' + 'ab' * 31, "raw TON with 62 hex digits"),
        ('1:' + 'ab' * 32, "raw TON in workchain 1"),
        (b58check(0x00, h20, XRP_ALPHABET)[:-2] + 'zz', "XRP with a broken checksum"),
        (b58check(0x23, h20, XRP_ALPHABET), "XRP Ledger node public key prefix"),
        ('', "empty"),
        ('x' * 200, "long"),
        ('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNä', "non-ASCII"),
    ]


class TestCryptocurrency(unittest.TestCase):

    def test_independent_encoders_reproduce_published_vectors(self):
        self.assertEqual(GENESIS, b58check(0, bytes.fromhex('62e907b15cbf27d5425399ebf6f0fb50ebb88f18')))
        self.assertEqual(BIP173_P2WPKH, segwit('bc', 0, bytes.fromhex('751e76e8199196d454941c45d1b3a323f1433bd6')))
        self.assertEqual('bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2',
                         cashaddr(0, bytes.fromhex('F5BF48B397DAE70BE82B3CCA4793F8EB2B6CDAC9')))
        self.assertEqual('bchtest:pr6m7j9njldwwzlg9v7v53unlr4jkmx6eyvwc0uz5t',
                         cashaddr(8, bytes.fromhex('F5BF48B397DAE70BE82B3CCA4793F8EB2B6CDAC9'), 'bchtest'))
        self.assertEqual(TON_ROOT_DNS_BOUNCEABLE, ton(0x11, 0xff, bytes.fromhex(TON_ROOT_DNS_RAW[3:])))
        self.assertEqual(TON_ROOT_DNS_NON_BOUNCEABLE, ton(0x51, 0xff, bytes.fromhex(TON_ROOT_DNS_RAW[3:])))
        self.assertEqual(XMR_TEST_KEYS_ADDRESS, monero(18, XMR_TEST_KEYS))
        self.assertEqual('rrrrrrrrrrrrrrrrrrrrrhoLvTp', b58check(0, bytes(20), XRP_ALPHABET))
        self.assertEqual('rrrrrrrrrrrrrrrrrrrrBZbvji', b58check(0, bytes(19) + b'\x01', XRP_ALPHABET))
        self.assertEqual(USDT_TRC20, b58check(0x41, bytes.fromhex('a614f803b6fd780986a42c78ec9c7f77e6ded13c')))

    def test_keccak256(self):
        self.assertEqual('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470', keccak256(b'').hex())
        self.assertEqual('4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45', keccak256(b'abc').hex())
        # The same permutation with SHA-3's padding is hashlib's sha3_256: lengths around the
        # 136 byte block (one, two and three blocks, the pad byte alone in a block) and longer.
        for n in list(range(0, 140)) + [271, 272, 273, 1000]:
            data = bytes(range(256)) * (n // 256) + bytes(range(n % 256))
            with self.subTest(length=n):
                self.assertEqual(hashlib.sha3_256(data).digest(), cryptocurrency._keccak(data, 0x06))

    def test_crc16_xmodem(self):
        self.assertEqual(0x31c3, cryptocurrency._crc16_xmodem(b'123456789'))
        for data in (b'', bytes(range(34)), seed('crc', 32) * 3):
            self.assertEqual(binascii.crc_hqx(data, 0), cryptocurrency._crc16_xmodem(data))

    def test_cashaddr_checksum_vectors(self):
        for vector in ('prefix:x64nx6hz', 'p:gpf8m4h7', 'bitcoincash:qpzry9x8gf2tvdw0s3jn54khce6mua7lcw20ayyn',
                       'bchtest:testnetaddress4d6njnut', 'bchreg:555555555555555555555555555555555555555555555udxmlmrz'):
            prefix, _, payload = vector.rpartition(':')
            with self.subTest(vector=vector):
                self.assertEqual(0, cryptocurrency._cashaddr_polymod(
                    [ord(c) & 31 for c in prefix] + [0] + [CHARSET.index(c) for c in payload]))

    def test_monero_base58_block_vectors(self):
        decode = cryptocurrency._monero_b58decode
        for text, data in (('11', b'\x00'), ('1z', b'\x39'), ('5Q', b'\xff'), ('111', b'\x00\x00'), ('LUv', b'\xff\xff'),
                           ('2UzHL', b'\xff' * 3), ('7YXq9G', b'\xff' * 4), ('VtB5VXc', b'\xff' * 5),
                           ('3CUsUpv9t', b'\xff' * 6), ('Ahg1opVcGW', b'\xff' * 7), ('jpXCZedGfVQ', b'\xff' * 8),
                           ('11111111111', bytes(8)), ('22222222222', bytes.fromhex('06156013762879f7')),
                           ('1z111111111', bytes.fromhex('05e022ba374b2a00'))):
            with self.subTest(text=text):
                self.assertEqual(data, decode(text))
        # overflowing blocks, impossible block lengths and characters outside the alphabet
        for text in ('5R', 'zz', 'LUw', '2UzHM', 'jpXCZedGfVR', 'zzzzzzzzzzz', '1', '1111', '11111111',
                     '1111111111110', '111111111111l1111', '111111111111_111111111'):
            with self.subTest(text=text):
                self.assertIsNone(decode(text))

    def test_monero_address_holds_its_keys(self):
        self.assertEqual(bytes([18]) + XMR_TEST_KEYS, cryptocurrency._monero_b58decode(XMR_TEST_KEYS_ADDRESS)[:-4])

    def test_coins(self):
        self.assertEqual(['BITCOIN_ADDRESS', 'ETHEREUM_ADDRESS', 'TRON_ADDRESS', 'TON_ADDRESS', 'LITECOIN_ADDRESS',
                          'MONERO_ADDRESS', 'DOGECOIN_ADDRESS', 'BITCOIN_CASH_ADDRESS', 'XRP_ADDRESS', 'DASH_ADDRESS'],
                         list(COINS))
        self.assertEqual(('Litecoin', 'LTC', 'Litecoin address', 'LITECOIN_BALANCE', 'MALICIOUS_CRYPTOCURRENCY_ADDRESS'),
                         tuple(COINS['LITECOIN_ADDRESS']))
        self.assertIsNone(COINS['MONERO_ADDRESS'].balance)
        self.assertEqual('MALICIOUS_BITCOIN_ADDRESS', COINS['BITCOIN_ADDRESS'].malicious)
        for event_type, coin in COINS.items():
            with self.subTest(event_type=event_type):
                self.assertTrue(event_type.endswith('_ADDRESS'))
                self.assertEqual(f"{coin.name} address", coin.label)
                if coin.balance:
                    self.assertEqual(event_type.replace('_ADDRESS', '_BALANCE'), coin.balance)

    def test_event_types_exist(self):
        rows = {row[0]: row for row in SpiderFootDb.eventDetails}
        for event_type, coin in COINS.items():
            with self.subTest(event_type=event_type):
                self.assertEqual([event_type, f"{coin.name} Address", 0, 'ENTITY'], rows[event_type])
                if coin.balance:
                    self.assertEqual([coin.balance, f"{coin.name} Balance", 0, 'DESCRIPTOR'], rows[coin.balance])
                self.assertEqual('DESCRIPTOR', rows[coin.malicious][3])
                self.assertIn(event_type, SpiderFootTarget._validTypes)
        self.assertNotIn('MONERO_BALANCE', rows)
        self.assertEqual(['MALICIOUS_CRYPTOCURRENCY_ADDRESS', 'Malicious Cryptocurrency Address', 0, 'DESCRIPTOR'],
                         rows['MALICIOUS_CRYPTOCURRENCY_ADDRESS'])

    def test_published_addresses_are_valid_for_their_coin_only(self):
        for event_type, addresses in PUBLISHED.items():
            for address in addresses:
                with self.subTest(address=address):
                    self.assertEqual(event_type, detect(address))
                    self.assertEqual([event_type], [t for t in COINS if validate(t, address)])

    def test_generated_addresses_are_valid_for_their_coin_only(self):
        for event_type, address, what in generated():
            with self.subTest(what=what, address=address):
                self.assertEqual(event_type, detect(address))
                self.assertEqual([event_type], [t for t in COINS if validate(t, address)])

    def test_invalid_addresses(self):
        for text, why in invalid():
            with self.subTest(why=why, text=text):
                self.assertIsNone(detect(text))
                self.assertEqual([], [t for t in COINS if validate(t, text)])

    def test_every_single_character_change_is_caught(self):
        # Each address with each of its characters changed to every other one of its
        # alphabet (case changes included). The checksums catch all of them.
        base64url = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        # (address, alphabet, first character that may change: prefixes such as "ltc1" are fixed)
        samples = [(GENESIS, BTC_ALPHABET, 0), (USDT_TRC20, BTC_ALPHABET, 0),
                   ('MTQBNhAP58vpWKsns4ZFUDoh5NK7XECVrs', BTC_ALPHABET, 0),
                   ('DJwRnafcjDbzqWM5vsCphuyQuTc2QB3a8F', BTC_ALPHABET, 0),
                   ('XpCNb6S473E5SsrRiE41s7RUNiKUjZFnae', BTC_ALPHABET, 0),
                   ('rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', XRP_ALPHABET, 0), (XMR_GENERAL_FUND, BTC_ALPHABET, 0),
                   ('ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz', CHARSET, 4),
                   ('bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a', CHARSET, 12),
                   (TON_ROOT_DNS_BOUNCEABLE, base64url, 0),
                   ('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0123456789abcdefABCDEF', 2)]
        for address, alphabet, start in samples:
            event_type = detect(address)
            for i in range(start, len(address)):
                for ch in alphabet:
                    changed = address[:i] + ch + address[i + 1:]
                    # case changes of an Ethereum address are checked below
                    if changed.lower() == address.lower() and event_type == 'ETHEREUM_ADDRESS':
                        continue
                    if changed != address:
                        self.assertFalse(validate(event_type, changed), changed)
        # EIP-55: every single letter's case flipped
        address = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
        for i, ch in enumerate(address[2:], start=2):
            if ch.isalpha():
                self.assertFalse(validate('ETHEREUM_ADDRESS', address[:i] + ch.swapcase() + address[i + 1:]))

    def test_bitcoin_addresses_are_never_litecoin_or_bitcoin_cash(self):
        for address in PUBLISHED['BITCOIN_ADDRESS'] + [GENESIS]:
            for event_type in ('LITECOIN_ADDRESS', 'BITCOIN_CASH_ADDRESS', 'DOGECOIN_ADDRESS', 'DASH_ADDRESS'):
                self.assertFalse(validate(event_type, address), (event_type, address))

    def test_shared_version_bytes(self):
        # DigiByte's and PIVX's mainnet P2PKH addresses use version 30, as Dogecoin's do
        # (DigiByte-Core/digibyte src/kernel/chainparams.cpp, PIVX-Project/PIVX src/chainparams.cpp):
        # the string cannot tell them apart, and they are Dogecoin addresses, as documented
        lookalike = b58check(30, seed('digibyte'))
        self.assertTrue(lookalike.startswith('D'))
        self.assertEqual('DOGECOIN_ADDRESS', detect(lookalike))
        self.assertIn('DigiByte', cryptocurrency.__doc__)
        # Litecoin's old P2SH version and legacy Bitcoin Cash addresses are Bitcoin's 5 and 0
        self.assertEqual('BITCOIN_ADDRESS', detect(b58check(5, seed('litecoin p2sh'))))

    def test_cashaddr_plain(self):
        h20, h32 = seed('hash160'), seed('hash256', 32)
        # a token-aware address and its plain form share the hash; only the type's token bit differs
        for token, plain, body, what in ((0x10, 0x00, h20, 'P2PKH'), (0x18, 0x08, h20, 'P2SH'),
                                         (0x1b, 0x0b, h32, 'P2SH32')):
            for form in (cashaddr(token, body), cashaddr(token, body).split(':')[1].upper(),
                         cashaddr(plain, body), cashaddr(plain, body).upper().split(':')[1]):
                with self.subTest(what=what, form=form):
                    self.assertEqual(cashaddr(plain, body), cryptocurrency.cashaddr_plain(form))
        # the CashAddr spec's P2PKH example, with the token bit set
        self.assertEqual('bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
                         cryptocurrency.cashaddr_plain('bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9w'))
        for text in (None, '', 'notanaddress', cashaddr(0x10, h20, 'bchtest'), GENESIS,
                     'bitcoincash:zpm2qsznhks23z7629mms6s4cwef74vcwvrqekrq9q'):
            with self.subTest(text=text):
                self.assertIsNone(cryptocurrency.cashaddr_plain(text))

    def test_raw_ton_is_a_target_but_not_valid_in_text(self):
        self.assertEqual('TON_ADDRESS', detect(TON_ROOT_DNS_RAW))
        self.assertEqual('TON_ADDRESS', detect(TON_ROOT_DNS_RAW.upper()))
        self.assertEqual('TON_ADDRESS', detect('0:' + 'ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e'))
        self.assertFalse(validate('TON_ADDRESS', TON_ROOT_DNS_RAW))
        self.assertEqual([], find(f"raw {TON_ROOT_DNS_RAW} form"))

    def test_validate_takes_unknown_types_and_non_strings(self):
        self.assertFalse(validate('INTERNET_NAME', GENESIS))
        self.assertFalse(validate('BITCOIN_ADDRESS', None))
        self.assertFalse(validate('BITCOIN_ADDRESS', b'1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'))
        self.assertIsNone(detect(None))
        self.assertIsNone(detect(12345))
        self.assertEqual([], find(None))
        self.assertEqual([], find(''))

    def test_canonical(self):
        self.assertEqual('bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
                         canonical('BITCOIN_CASH_ADDRESS', 'QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A'))
        self.assertEqual('bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
                         canonical('BITCOIN_CASH_ADDRESS', 'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a'))
        self.assertEqual(BIP173_P2WPKH, canonical('BITCOIN_ADDRESS', BIP173_P2WPKH.upper()))
        self.assertEqual('ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz',
                         canonical('LITECOIN_ADDRESS', 'LTC1QR0467SWS40GY7AKTA0K6TARKS2F5TTDLJZP4RZ'))
        self.assertEqual(TON_ROOT_DNS_BOUNCEABLE, canonical('TON_ADDRESS', 'Ef/lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7+/uY3zXDvq'))
        # case is part of these
        for event_type, address in (('BITCOIN_ADDRESS', GENESIS), ('TRON_ADDRESS', USDT_TRC20),
                                    ('ETHEREUM_ADDRESS', '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'),
                                    ('TON_ADDRESS', TON_ROOT_DNS_RAW), ('MONERO_ADDRESS', XMR_GENERAL_FUND)):
            self.assertEqual(address, canonical(event_type, address))
        self.assertEqual('not an address', canonical('BITCOIN_CASH_ADDRESS', 'not an address'))

    def test_find_in_order_once_each_in_canonical_form(self):
        text = (f"BTC {GENESIS}, TRC20: {USDT_TRC20}; again {USDT_TRC20}\n"
                f"<a href=\"https://tonviewer.com/{TON_ROOT_DNS_NON_BOUNCEABLE}\">TON</a> "
                "bch=QPM2QSZNHKS23Z7629MMS6S4CWEF74VCWVY22GDX6A and bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a "
                f"xmr:{XMR_GENERAL_FUND}?tx_amount=1 {{\"xrp\":\"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh\"}} "
                "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed "
                "LTC1QR0467SWS40GY7AKTA0K6TARKS2F5TTDLJZP4RZ")
        self.assertEqual([
            ('BITCOIN_ADDRESS', GENESIS),
            ('TRON_ADDRESS', USDT_TRC20),
            ('TON_ADDRESS', TON_ROOT_DNS_NON_BOUNCEABLE),
            ('BITCOIN_CASH_ADDRESS', 'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a'),
            ('MONERO_ADDRESS', XMR_GENERAL_FUND),
            ('XRP_ADDRESS', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh'),
            ('ETHEREUM_ADDRESS', '0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED'),
            ('LITECOIN_ADDRESS', 'ltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz'),
        ], find(text))
        self.assertEqual([('TRON_ADDRESS', USDT_TRC20), ('XRP_ADDRESS', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh')],
                         find(text, ['TRON_ADDRESS', 'XRP_ADDRESS']))
        self.assertEqual([], find(text, []))

    def test_find_every_generated_address_in_text(self):
        addresses = [(t, a) for t, a, _ in generated()]
        # an address written twice (with and without its prefix, in either case) is found once
        expected = list(dict.fromkeys((t, canonical(t, a)) for t, a in addresses))
        self.assertEqual(expected, find(' | '.join(a for _, a in addresses)))

    def test_find_after_percent_escapes(self):
        # URL-encoded payment and QR code links: the hex digits of %3A, %20 or %2F end a token
        contexts = ('chl=litecoin%3A{}', 'text=Send%20to%20{}&x=1', 'pay%3a{}%26amount%3D1',
                    '?u=https%3A%2F%2Fexplorer.example%2F%23%2Faddress%2F{}')
        for event_type, address, what in generated():
            for context in contexts:
                with self.subTest(what=what, context=context):
                    self.assertEqual([(event_type, canonical(event_type, address))], find(context.format(address)))
        # but an escape cut short, or a letter or digit after the address, is still part of a longer token
        for text in (f"%3{USDT_TRC20}", f"x%3{GENESIS}", f"%3A{USDT_TRC20}0", f"%2F{TON_ROOT_DNS_BOUNCEABLE}-x"):
            with self.subTest(text=text):
                self.assertEqual([], find(text))

    def test_find_skips_addresses_inside_longer_tokens(self):
        for text in (f"x{USDT_TRC20}", f"{USDT_TRC20}0", f"id_{TON_ROOT_DNS_BOUNCEABLE}", f"{TON_ROOT_DNS_BOUNCEABLE}-x",
                     f"{TON_ROOT_DNS_BOUNCEABLE}=", f"a{XMR_GENERAL_FUND}", "tltc1qr0467sws40gy7akta0k6tarks2f5ttdljzp4rz",
                     f"0x{'0' * 24}5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                     cashaddr(0, seed('hash160'), 'bchtest')):
            with self.subTest(text=text):
                self.assertEqual([], find(text))

    def test_find_ignores_hashes_keys_and_other_coins(self):
        text = (
            # a transaction hash, a Monero view key (from the getmonero.org donation page) and a
            # TON raw address without its checksum
            "3f1c9b2e7d4a6f8e0b5c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a "
            "f359631075708155cc3d92a32b75a7d02a5dcf27756707b47a2b31b21c389501 "
            f"{TON_ROOT_DNS_RAW} "
            # Stellar and Zcash, from the Tor Project's donation page; neither is supported
            "GABWGQEQESRX5TKDTPIYJFPKGJDMEW6VLOOLBTIFPJIN7XT6KAFXJQPJ t1NnsSG46uPPPMr3D3MdBCKrMpr9XXis8sz "
            # base64 of 36 bytes that is not a TON address, and random base58 tokens
            f"{base64.urlsafe_b64encode(bytes([0x11, 0]) + seed('x', 32) + b'12').decode()} "
            "3yZe7d 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ "
            "Telegram invite t.me/+AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        )
        self.assertEqual([], find(text))

    def test_find_scales_to_large_pages(self):
        # 2000 address-like tokens that fail their checksums
        tokens = [b58check(0x41, seed(f"t{i}")) for i in range(2000)]
        tokens = [t[:-1] + ('y' if t.endswith('z') else 'z') for t in tokens]
        self.assertEqual([], find(' '.join(tokens)))

    def test_detect_needs_the_whole_string(self):
        for text in (f" {USDT_TRC20}", f"{USDT_TRC20} ", f"\"{USDT_TRC20}\"", f"tron:{USDT_TRC20}", f"{GENESIS}\n"):
            with self.subTest(text=text):
                self.assertIsNone(detect(text))

    def test_patterns_only_take_ascii(self):
        # Python's \d and [a-z] with re.I would take other scripts' digits and letters
        for pattern in cryptocurrency._FINDERS:
            self.assertNotIn('\\d', pattern[1].pattern)
            self.assertFalse(pattern[1].flags & re.IGNORECASE)

    def test_ton_raw(self):
        # Both user-friendly forms and the raw form name the same account
        for address in (TON_ROOT_DNS_BOUNCEABLE, TON_ROOT_DNS_NON_BOUNCEABLE, TON_ROOT_DNS_RAW, TON_ROOT_DNS_RAW.upper(),
                        'Ef/lZ1T4NCb2mwkme9h2rJfESCE0W34ma9lWp7+/uY3zXDvq'):
            with self.subTest(address=address):
                self.assertEqual(TON_ROOT_DNS_RAW, cryptocurrency.ton_raw(address))
        # tonapi.io writes the USDT jetton master EQCxE6mU... as 0:b113...
        self.assertEqual('0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
                         cryptocurrency.ton_raw('EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs'))
        for text in (None, '', 'not an address', TON_ROOT_DNS_BOUNCEABLE[:-1] + 'A', '1:' + 'ab' * 32, GENESIS):
            with self.subTest(text=text):
                self.assertIsNone(cryptocurrency.ton_raw(text))

    def test_format_amount_is_exact(self):
        for units, decimals, expected in (
                (820601394, 8, '8.20601394'), (0, 8, '0.0'), (1, 8, '0.00000001'), (5460, 8, '0.0000546'),
                (2100000000000000, 8, '21000000.0'), ('929188090649245', 6, '929188090.649245'),
                (10 ** 18, 18, '1.0'), (123456789012345678901234567890, 18, '123456789012.34567890123456789'),
                (7, 0, '7.0'), (-5, 2, '-0.05')):
            with self.subTest(units=units, decimals=decimals):
                self.assertEqual(expected, cryptocurrency.format_amount(units, decimals))


class TestLooksLike(unittest.TestCase):

    def test_a_mistyped_address_is_told_from_other_text(self):
        self.assertTrue(cryptocurrency.looks_like('1BoatSLRHtKNngkdXEeobR76b53LETtpyX'))  # one character off
        self.assertIsNone(detect('1BoatSLRHtKNngkdXEeobR76b53LETtpyX'))
        self.assertTrue(cryptocurrency.looks_like('0x' + 'a' * 40))
        for text in ('alice', 'john.doe', 'evil@example.com', 'xX_GamerTag_Xx', '', 'TR7NHqjeKQxGTCi8', None):
            self.assertFalse(cryptocurrency.looks_like(text), text)
