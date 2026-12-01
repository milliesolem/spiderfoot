# -*- coding: utf-8 -*-
"""Cryptocurrency addresses: the coins SpiderFoot knows, and strict checks.

Every address format here carries a checksum. An address is accepted only
when its checksum, version (or network) byte and length are right, so a
random token that merely looks like an address is not reported:

    validate('LITECOIN_ADDRESS', 'ltc1q...')    # True or False
    detect('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t')  # 'TRON_ADDRESS', for scan targets
    for event_type, address in find(page_text):  # addresses in free text
        ...

COINS maps each address event type to what SpiderFoot knows about the coin.
Only mainnet addresses count; testnet and regtest forms are refused.

Formats that look alike are told apart by their version bytes. Where two
chains share one, the string alone cannot tell them apart: a legacy
Litecoin P2SH address starting with "3" is indistinguishable from a
Bitcoin one (both use version 0x05), and so are legacy Bitcoin Cash
addresses; those are Bitcoin addresses here. DigiByte and PIVX P2PKH
addresses ("D...") use Dogecoin's version 0x1e and are Dogecoin addresses
here, so a Dogecoin balance of such an address says nothing about what it
holds on those chains.

Nothing outside the standard library is used. Monero and EIP-55 need
Keccak-256, which is the original Keccak padding and not hashlib's
sha3_256 (the later SHA-3 standard), so it is implemented here.
"""

import base64
import hashlib
import re
import typing


class Coin(typing.NamedTuple):
    """What SpiderFoot knows about a coin."""

    name: str
    ticker: str
    # how a scan target of this type is described, e.g. "Litecoin address"
    label: str
    # event type of an address's balance; None where balances are private (Monero)
    balance: typing.Optional[str]
    # event type of an address reported as malicious
    malicious: str


_MALICIOUS = 'MALICIOUS_CRYPTOCURRENCY_ADDRESS'

# Address event type -> coin. Also the scan target types for cryptocurrency
# addresses, in the order they are listed.
COINS: typing.Dict[str, Coin] = {
    'BITCOIN_ADDRESS': Coin('Bitcoin', 'BTC', 'Bitcoin address', 'BITCOIN_BALANCE', 'MALICIOUS_BITCOIN_ADDRESS'),
    # also the address format of BNB Smart Chain, Polygon, Arbitrum and other EVM chains
    'ETHEREUM_ADDRESS': Coin('Ethereum', 'ETH', 'Ethereum address', 'ETHEREUM_BALANCE', _MALICIOUS),
    # TRX and TRC-20 tokens such as USDT
    'TRON_ADDRESS': Coin('Tron', 'TRX', 'Tron address', 'TRON_BALANCE', _MALICIOUS),
    'TON_ADDRESS': Coin('TON', 'TON', 'TON address', 'TON_BALANCE', _MALICIOUS),
    'LITECOIN_ADDRESS': Coin('Litecoin', 'LTC', 'Litecoin address', 'LITECOIN_BALANCE', _MALICIOUS),
    'MONERO_ADDRESS': Coin('Monero', 'XMR', 'Monero address', None, _MALICIOUS),
    'DOGECOIN_ADDRESS': Coin('Dogecoin', 'DOGE', 'Dogecoin address', 'DOGECOIN_BALANCE', _MALICIOUS),
    'BITCOIN_CASH_ADDRESS': Coin('Bitcoin Cash', 'BCH', 'Bitcoin Cash address', 'BITCOIN_CASH_BALANCE', _MALICIOUS),
    'XRP_ADDRESS': Coin('XRP', 'XRP', 'XRP address', 'XRP_BALANCE', _MALICIOUS),
    'DASH_ADDRESS': Coin('Dash', 'DASH', 'Dash address', 'DASH_BALANCE', _MALICIOUS),
}

# Longer than any address (a Monero integrated address has 106 characters).
_MAX_LENGTH = 120

B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
# The XRP Ledger's base58 alphabet: the same characters in another order.
XRP_ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz'
BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
BECH32_CONST = 1            # BIP-173, witness version 0
BECH32M_CONST = 0x2bc830a3  # BIP-350, witness versions 1 to 16

# Version byte of a 21 byte Base58Check payload (version and a 20 byte hash).
_BASE58CHECK_VERSIONS = {
    0x00: 'BITCOIN_ADDRESS',   # P2PKH, "1..."
    0x05: 'BITCOIN_ADDRESS',   # P2SH, "3..."; Litecoin's old P2SH form and legacy Bitcoin Cash too
    0x41: 'TRON_ADDRESS',      # "T..."
    0x30: 'LITECOIN_ADDRESS',  # P2PKH, "L..."
    0x32: 'LITECOIN_ADDRESS',  # P2SH, "M..."
    0x1e: 'DOGECOIN_ADDRESS',  # P2PKH, "D..."; DigiByte's and PIVX's P2PKH too
    0x16: 'DOGECOIN_ADDRESS',  # P2SH, "9..." or "A..."
    0x4c: 'DASH_ADDRESS',      # P2PKH, "X..."
    0x10: 'DASH_ADDRESS',      # P2SH, "7..."
}

# Bech32 human-readable part of native SegWit addresses
_SEGWIT_HRP = {'BITCOIN_ADDRESS': 'bc', 'LITECOIN_ADDRESS': 'ltc'}

CASHADDR_PREFIX = 'bitcoincash'
# CashAddr type bit of the token-aware forms (CashTokens): types 2 and 3 are
# types 0 (P2PKH) and 1 (P2SH) with it set
_CASHADDR_TOKEN_BIT = 0x10

# Monero address prefix (a varint, one byte for these) -> decoded length:
# standard address, subaddress, integrated address (with an 8 byte payment ID)
_MONERO_PREFIXES = {18: 69, 42: 69, 19: 77}
# Monero base58 encodes 8 byte blocks in 11 characters; a last, shorter
# block of n bytes takes _MONERO_BLOCK_LENGTHS[n] characters.
_MONERO_BLOCK_LENGTHS = (0, 2, 3, 5, 6, 7, 9, 10, 11)

# TON user-friendly address flags: bounceable, non-bounceable (testnet adds 0x80)
_TON_FLAGS = (0x11, 0x51)
# Workchains in use: the basic workchain (0) and the masterchain (-1)
_TON_WORKCHAINS = (0x00, 0xff)
# The raw form, "<workchain>:<64 hex digits>", has no checksum: only a whole
# string (a scan target) is taken as one, never something found in text.
_TON_RAW_RE = re.compile(r'(?:0|-1):[0-9a-fA-F]{64}')

_ETHEREUM_RE = re.compile(r'0x[0-9a-fA-F]{40}')

# Candidates in free text. Each is checked by validate() before it is
# reported; the patterns only find the strings worth checking, not part of
# a longer token. A percent-escape ends a token too, as in URL-encoded
# payment and QR code links: chl=litecoin%3Altc1q..., text=Send%20to%20T...
# Its hex digits are never the start of one ("3A1..." is not a candidate).
_ESCAPED = r'(?<=%[0-9A-Fa-f]{2})'
_NOT_IN_ESCAPE = r'(?!(?<=%)[0-9A-Fa-f]{2})'
_START = r'(?:(?<![A-Za-z0-9])' + _NOT_IN_ESCAPE + r'|' + _ESCAPED + r')'
_B58 = '1-9A-HJ-NP-Za-km-z'
_BECH32_LOWER = 'ac-hj-np-z02-9'
_BECH32_UPPER = 'AC-HJ-NP-Z02-9'
_CASHADDR_LOWER = r'[qpzr][' + _BECH32_LOWER + r']{41}(?:[' + _BECH32_LOWER + r']{19})?'
_CASHADDR_UPPER = r'[QPZR][' + _BECH32_UPPER + r']{41}(?:[' + _BECH32_UPPER + r']{19})?'
_FINDERS = (
    # Base58Check (Bitcoin, Tron, Litecoin, Dogecoin, Dash) and XRP, which
    # uses the same characters: 25 to 35 of them.
    (('BITCOIN_ADDRESS', 'TRON_ADDRESS', 'LITECOIN_ADDRESS', 'DOGECOIN_ADDRESS', 'DASH_ADDRESS', 'XRP_ADDRESS'),
     re.compile(_START + r'([' + _B58 + r']{25,35})(?![A-Za-z0-9])')),
    # Native SegWit: "bc1"/"ltc1", a witness version, a 2 to 40 byte program
    # and a 6 character checksum; all lower case or all upper case.
    (('BITCOIN_ADDRESS', 'LITECOIN_ADDRESS'),
     re.compile(_START + r'((?:bc|ltc)1[' + _BECH32_LOWER + r']{11,71}'
                r'|(?:BC|LTC)1[' + _BECH32_UPPER + r']{11,71})(?![A-Za-z0-9])')),
    (('ETHEREUM_ADDRESS',),
     re.compile(_START + r'(0x[0-9a-fA-F]{40})(?![A-Za-z0-9])')),
    # CashAddr, with or without its prefix: a 20 or 32 byte hash.
    (('BITCOIN_CASH_ADDRESS',),
     re.compile(_START + r'((?:bitcoincash:)?' + _CASHADDR_LOWER
                + r'|(?:BITCOINCASH:)?' + _CASHADDR_UPPER + r')(?![A-Za-z0-9])')),
    # Monero: "4..." standard and integrated, "8..." subaddress; 95 or 106 characters.
    (('MONERO_ADDRESS',),
     re.compile(_START + r'([48][' + _B58 + r']{94}(?:[' + _B58 + r']{11})?)(?![A-Za-z0-9])')),
    # TON user-friendly: 48 characters of base64url ("EQ", "UQ", "Ef", "Uf"
    # for mainnet). A "/" may sit on either side, as in an explorer URL.
    (('TON_ADDRESS',),
     re.compile(r'(?:(?<![A-Za-z0-9_+-])' + _NOT_IN_ESCAPE + r'|' + _ESCAPED + r')'
                r'([EU][Qf][A-Za-z0-9_-]{46})(?![A-Za-z0-9_+=-])')),
    # ... or of standard base64, with "+" and "/".
    (('TON_ADDRESS',),
     re.compile(r'(?:(?<![A-Za-z0-9_+/-])' + _NOT_IN_ESCAPE + r'|' + _ESCAPED + r')'
                r'([EU][Qf][A-Za-z0-9+/]{46})(?![A-Za-z0-9_+/=-])')),
)


# ---------------------------------------------------------------- Keccak-256

_MASK64 = (1 << 64) - 1


def _keccak_round_constants() -> typing.List[int]:
    """The 24 iota round constants, from the LFSR of the Keccak reference."""
    constants = []
    lfsr = 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if lfsr & 1:
                rc |= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ 0x71) & 0xff if lfsr & 0x80 else lfsr << 1
        constants.append(rc)
    return constants


_KECCAK_RC = _keccak_round_constants()


def _rol64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(lanes: typing.List[int]) -> None:
    """Keccak-f[1600] on 25 lanes, lane (x, y) at index x + 5 * y."""
    for rc in _KECCAK_RC:
        # theta
        c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rol64(c[(x + 1) % 5], 1)
            for y in range(0, 25, 5):
                lanes[x + y] ^= d
        # rho and pi: walk from (1, 0), rotating each lane by the t-th triangular number
        x, y = 1, 0
        current = lanes[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            current, lanes[x + 5 * y] = lanes[x + 5 * y], _rol64(current, (t + 1) * (t + 2) // 2 % 64)
        # chi
        for y in range(0, 25, 5):
            row = lanes[y:y + 5]
            for x in range(5):
                lanes[y + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
        # iota
        lanes[0] ^= rc


def _keccak(data: bytes, pad: int, rate: int = 136, size: int = 32) -> bytes:
    """Keccak sponge: pad=0x01 is Keccak-256, pad=0x06 is SHA3-256."""
    padded = bytearray(data)
    padded.append(pad)
    padded.extend(b'\0' * (-len(padded) % rate))
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), rate):
        for i in range(rate // 8):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i:start + 8 * i + 8], 'little')
        _keccak_f1600(lanes)
    return b''.join(lane.to_bytes(8, 'little') for lane in lanes)[:size]


def keccak256(data: bytes) -> bytes:
    """Keccak-256 as Ethereum and Monero use it (not SHA3-256)."""
    return _keccak(bytes(data), 0x01)


# ---------------------------------------------------------------- encodings

def _b58decode(text: str, alphabet: str = B58_ALPHABET) -> typing.Optional[bytes]:
    """Decode base58; each leading first-alphabet character is a zero byte."""
    n = 0
    for ch in text:
        digit = alphabet.find(ch)
        if digit < 0:
            return None
        n = n * 58 + digit
    zeros = len(text) - len(text.lstrip(alphabet[0]))
    return b'\0' * zeros + n.to_bytes((n.bit_length() + 7) // 8, 'big')


def _b58check(text: str, alphabet: str = B58_ALPHABET) -> typing.Optional[bytes]:
    """Payload of a Base58Check string, or None if it is not one or its checksum is wrong."""
    raw = _b58decode(text, alphabet)
    if raw is None or len(raw) < 5:
        return None
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        return None
    return payload


def _base58check_type(text: str) -> typing.Optional[str]:
    """Event type of a Base58Check address, by its version byte."""
    payload = _b58check(text)
    if payload is None or len(payload) != 21:
        return None
    return _BASE58CHECK_VERSIONS.get(payload[0])


def _convertbits(data: typing.Iterable[int], frombits: int, tobits: int,
                 pad: bool = False) -> typing.Optional[typing.List[int]]:
    """Regroup 5-bit words into bytes, rejecting non-zero or oversized padding,
    or with pad=True bytes into 5-bit words, padding the last with zeros."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def _bech32_polymod(values: typing.Iterable[int]) -> int:
    generator = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _one_case(text: str) -> bool:
    """Bech32 and CashAddr strings are all lower case or all upper case."""
    return text == text.lower() or text == text.upper()


def _segwit(text: str, hrp: str) -> bool:
    """A native SegWit address (BIP-173 / BIP-350) for the human-readable part hrp."""
    if not _one_case(text):
        return False
    text = text.lower()
    if len(text) > 90 or not text.startswith(hrp + '1'):
        return False
    data = [BECH32_CHARSET.find(c) for c in text[len(hrp) + 1:]]
    if -1 in data or len(data) < 7:
        return False
    witver = data[0]
    if witver > 16:
        return False
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _bech32_polymod(expanded + data) != (BECH32_CONST if witver == 0 else BECH32M_CONST):
        return False
    program = _convertbits(data[1:-6], 5, 8)
    if program is None or not 2 <= len(program) <= 40:
        return False
    return witver != 0 or len(program) in (20, 32)


def _cashaddr_polymod(values: typing.Iterable[int]) -> int:
    generator = (0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470)
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07ffffffff) << 5) ^ d
        for i in range(5):
            if (c0 >> i) & 1:
                c ^= generator[i]
    return c ^ 1


def _cashaddr_decode(text: str) -> typing.Optional[typing.Tuple[int, bytes]]:
    """Version byte and hash of a Bitcoin Cash CashAddr address, with or
    without the "bitcoincash:" prefix, or None if it is not one."""
    if not _one_case(text):
        return None
    text = text.lower()
    prefix, sep, payload = text.rpartition(':')
    if sep and prefix != CASHADDR_PREFIX:
        return None
    data = [BECH32_CHARSET.find(c) for c in payload]
    if -1 in data or len(data) <= 8:
        return None
    if _cashaddr_polymod([ord(c) & 31 for c in CASHADDR_PREFIX] + [0] + data) != 0:
        return None
    raw = _convertbits(data[:-8], 5, 8)
    if not raw:
        return None
    version, hashed = raw[0], bytes(raw[1:])
    # Version byte: a reserved bit (0), four type bits and three size bits.
    # Types: 0 P2PKH, 1 P2SH, 2 and 3 their token-aware forms (CashTokens).
    # Sizes: 160 bit hashes, and 256 bit ones for P2SH (P2SH32).
    kind, size = version >> 3, version & 7
    if kind > 3:
        return None
    if size == 0:
        return (version, hashed) if len(hashed) == 20 else None
    return (version, hashed) if size == 3 and kind in (1, 3) and len(hashed) == 32 else None


def _cashaddr(text: str) -> bool:
    """A Bitcoin Cash CashAddr address, with or without the "bitcoincash:" prefix."""
    return _cashaddr_decode(text) is not None


def _cashaddr_encode(version: int, hashed: bytes) -> str:
    """The CashAddr address, with its prefix, of a version byte and a hash."""
    data = _convertbits(bytes([version]) + hashed, 8, 5, pad=True)
    checksum = _cashaddr_polymod([ord(c) & 31 for c in CASHADDR_PREFIX] + [0] + data + [0] * 8)
    words = data + [(checksum >> 5 * (7 - i)) & 31 for i in range(8)]
    return f"{CASHADDR_PREFIX}:{''.join(BECH32_CHARSET[w] for w in words)}"


def _monero_b58decode(text: str) -> typing.Optional[bytes]:
    """Decode Monero's block-wise base58."""
    if len(text) % 11 not in _MONERO_BLOCK_LENGTHS:
        return None
    out = bytearray()
    for start in range(0, len(text), 11):
        block = text[start:start + 11]
        size = _MONERO_BLOCK_LENGTHS.index(len(block))
        n = 0
        for ch in block:
            digit = B58_ALPHABET.find(ch)
            if digit < 0:
                return None
            n = n * 58 + digit
        if n >> (8 * size):
            return None
        out += n.to_bytes(size, 'big')
    return bytes(out)


def _monero(text: str) -> bool:
    """A Monero standard address, subaddress or integrated address."""
    if len(text) not in (95, 106):
        return False
    raw = _monero_b58decode(text)
    if raw is None or _MONERO_PREFIXES.get(raw[0]) != len(raw):
        return False
    return keccak256(raw[:-4])[:4] == raw[-4:]


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021 if crc & 0x8000 else crc << 1) & 0xffff
    return crc


def _ton_bytes(text: str) -> typing.Optional[bytes]:
    """The 36 bytes of a TON user-friendly address in base64 or base64url, or None."""
    if len(text) != 48 or (re.search(r'[_-]', text) and re.search(r'[+/]', text)):
        return None
    try:
        raw = base64.b64decode(text.replace('-', '+').replace('_', '/'), validate=True)
    except ValueError:  # binascii.Error
        return None
    return raw if len(raw) == 36 else None


def _ton(text: str) -> bool:
    """A mainnet TON user-friendly address (TEP-2): flags, workchain, account ID, CRC16."""
    raw = _ton_bytes(text)
    if raw is None or raw[0] not in _TON_FLAGS or raw[1] not in _TON_WORKCHAINS:
        return False
    return int.from_bytes(raw[34:], 'big') == _crc16_xmodem(raw[:34])


def _ethereum(text: str) -> bool:
    """0x and 40 hex digits; mixed case must be a valid EIP-55 checksum."""
    if not _ETHEREUM_RE.fullmatch(text):
        return False
    digits = text[2:]
    if digits == digits.lower() or digits == digits.upper():
        return True
    hashed = keccak256(digits.lower().encode('ascii')).hex()
    return all(ch == (ch.upper() if int(hashed[i], 16) >= 8 else ch.lower()) for i, ch in enumerate(digits))


def _xrp(text: str) -> bool:
    """A classic XRP Ledger address: "r...", version 0x00 and a 20 byte account ID."""
    payload = _b58check(text, XRP_ALPHABET)
    return payload is not None and len(payload) == 21 and payload[0] == 0


def _legacy_or_segwit(event_type: str) -> typing.Callable[[str], bool]:
    def check(text: str) -> bool:
        if event_type in _SEGWIT_HRP and _segwit(text, _SEGWIT_HRP[event_type]):
            return True
        return _base58check_type(text) == event_type
    return check


_VALIDATORS: typing.Dict[str, typing.Callable[[str], bool]] = {
    'BITCOIN_ADDRESS': _legacy_or_segwit('BITCOIN_ADDRESS'),
    'ETHEREUM_ADDRESS': _ethereum,
    'TRON_ADDRESS': _legacy_or_segwit('TRON_ADDRESS'),
    'TON_ADDRESS': _ton,
    'LITECOIN_ADDRESS': _legacy_or_segwit('LITECOIN_ADDRESS'),
    'MONERO_ADDRESS': _monero,
    'DOGECOIN_ADDRESS': _legacy_or_segwit('DOGECOIN_ADDRESS'),
    'BITCOIN_CASH_ADDRESS': _cashaddr,
    'XRP_ADDRESS': _xrp,
    'DASH_ADDRESS': _legacy_or_segwit('DASH_ADDRESS'),
}


# ---------------------------------------------------------------- public API

def validate(event_type: str, address: str) -> bool:
    """Is address a valid mainnet address of the coin event_type names?

    The whole string must be the address, with its checksum verified. The
    raw TON form "0:<hex>", which has no checksum, is not accepted here;
    detect() takes it as a scan target.

    Args:
        event_type (str): address event type, a key of COINS
        address (str): address

    Returns:
        bool: the address is valid
    """
    if not isinstance(address, str) or not address.isascii() or len(address) > _MAX_LENGTH:
        return False
    check = _VALIDATORS.get(event_type)
    return bool(check and check(address))


def detect(text: str) -> typing.Optional[str]:
    """Event type of a string that is, as a whole, one address (a scan target).

    Besides what validate() accepts, the raw TON form ("0:" or "-1:" and
    64 hex digits) is taken as a TON address.

    Args:
        text (str): the string, without surrounding space

    Returns:
        str: address event type, or None
    """
    if not isinstance(text, str):
        return None
    if _TON_RAW_RE.fullmatch(text):
        return 'TON_ADDRESS'
    for event_type in COINS:
        if validate(event_type, text):
            return event_type
    return None


def looks_like(text: str) -> bool:
    """Whether a whole string has the shape of an address, checksum aside.

    For telling a mistyped address apart from other text: what detect()
    refuses but this accepts is most likely an address with a typo.
    """
    return isinstance(text, str) and any(pattern.fullmatch(text) for _, pattern in _FINDERS)


def canonical(event_type: str, address: str) -> str:
    """The form an address is reported in.

    Bech32 and CashAddr addresses are case insensitive and are written in
    lower case, CashAddr with its "bitcoincash:" prefix; TON addresses in
    standard base64 are written in base64url, as wallets show them. Other
    addresses, and anything that is not a valid address, are returned as
    they are.

    Args:
        event_type (str): address event type
        address (str): a valid address of that type

    Returns:
        str: the address in canonical form
    """
    if not validate(event_type, address):
        return address
    if event_type == 'BITCOIN_CASH_ADDRESS':
        address = address.lower()
        return address if ':' in address else f"{CASHADDR_PREFIX}:{address}"
    if event_type in _SEGWIT_HRP and _segwit(address, _SEGWIT_HRP[event_type]):
        return address.lower()
    if event_type == 'TON_ADDRESS':
        return address.replace('+', '-').replace('/', '_')
    return address


def ton_raw(address: str) -> typing.Optional[str]:
    """The raw form ("0:<64 hex digits>") of a TON address.

    The bounceable and non-bounceable user-friendly forms of an account
    differ in text but name the same account; the raw form, in which APIs
    such as tonapi.io answer, is the same for both. Hex digits are written
    in lower case.

    Args:
        address (str): a TON address, user-friendly or raw

    Returns:
        str: the raw form, or None if address is not a mainnet TON address
    """
    if not isinstance(address, str):
        return None
    if _TON_RAW_RE.fullmatch(address):
        workchain, _, account = address.partition(':')
        return f"{workchain}:{account.lower()}"
    if not validate('TON_ADDRESS', address):
        return None
    raw = _ton_bytes(address)
    return f"{-1 if raw[1] == 0xff else 0}:{raw[2:34].hex()}"


def cashaddr_plain(address: str) -> typing.Optional[str]:
    """The plain form of a Bitcoin Cash address, under which its coins are found.

    A token-aware CashTokens address ("z..." for P2PKH, "r..." for P2SH)
    encodes the same locking script as the plain address ("q...", "p...")
    with the same hash; it only tells wallets that the owner accepts tokens.
    Balance indexes such as Haskoin keep the coins under the plain form and
    answer 0 for the token-aware one. Plain addresses are returned in
    canonical() form.

    Args:
        address (str): a Bitcoin Cash address, with or without its prefix, in either case

    Returns:
        str: "bitcoincash:q..." or "bitcoincash:p...", or None if address is not a valid Bitcoin Cash address
    """
    if not validate('BITCOIN_CASH_ADDRESS', address):
        return None
    version, hashed = _cashaddr_decode(address)
    return _cashaddr_encode(version & ~_CASHADDR_TOKEN_BIT, hashed)


def format_amount(units: int, decimals: int) -> str:
    """An amount in a coin's smallest unit (satoshi, sun, drops), written in whole coins.

    Exact, without float rounding or exponent notation. Trailing zeros are
    dropped but one digit always follows the point, as in the balances
    sfp_blockchain reports: format_amount(820601394, 8) is "8.20601394"
    and format_amount(0, 8) is "0.0".

    Args:
        units (int): amount in the smallest unit
        decimals (int): number of decimal places of the coin or token

    Returns:
        str: amount in whole coins
    """
    units = int(units)
    whole, fraction = divmod(abs(units), 10 ** decimals)
    digits = str(fraction).rjust(decimals, '0').rstrip('0') if decimals else ''
    return f"{'-' if units < 0 else ''}{whole}.{digits or '0'}"


def find(text: str, types: typing.Optional[typing.Iterable[str]] = None) -> typing.List[typing.Tuple[str, str]]:
    """Addresses in free text, in order of appearance.

    Only whole tokens are considered (an address inside a longer string of
    letters and digits is not one), and each must pass validate(). Each
    address is returned once, in canonical() form; Ethereum addresses,
    which are case insensitive, once whatever their case.

    Args:
        text (str): text to search
        types (list): address event types to look for; all of COINS if None

    Returns:
        list: (event type, address) tuples
    """
    if not isinstance(text, str) or not text:
        return []
    wanted = set(COINS if types is None else types)

    found = []
    for event_types, pattern in _FINDERS:
        candidates = [t for t in event_types if t in wanted]
        if not candidates:
            continue
        for match in pattern.finditer(text):
            for event_type in candidates:
                if validate(event_type, match.group(1)):
                    found.append((match.start(1), event_type, canonical(event_type, match.group(1))))
                    break

    ret = []
    seen = set()
    for _, event_type, address in sorted(found):
        key = (event_type, address.lower() if event_type == 'ETHEREUM_ADDRESS' else address)
        if key in seen:
            continue
        seen.add(key)
        ret.append((event_type, address))
    return ret
