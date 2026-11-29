# -*- coding: utf-8 -*-
# -------------------------------------------------------------------------------
# Name:         sfp_bitcoin
# Purpose:      SpiderFoot plug-in for scanning retrieved content by other
#               modules (such as sfp_spider) and identifying bitcoin numbers.
#
# Author:      Steve Micallef <steve@binarypool.com>
#
# Created:     27/05/2017
# Copyright:   (c) Steve Micallef 2017
# Licence:     MIT
# -------------------------------------------------------------------------------

import codecs
import re
from hashlib import sha256

from spiderfoot import SpiderFootEvent, SpiderFootPlugin

BASE58_DIGITS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
BECH32_CONST = 1            # BIP-173, witness version 0
BECH32M_CONST = 0x2bc830a3  # BIP-350, witness versions 1 to 16

# Legacy P2PKH ('1') and P2SH ('3') Base58Check addresses, 26 to 35 characters
LEGACY_RE = re.compile(r"(?<![A-Za-z0-9])([13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])")
# Native SegWit addresses: "bc1", a witness version, a 2 to 40 byte program and a 6 character checksum.
# Bech32 strings are either all lower case or all upper case.
BECH32_RE = re.compile(r"(?<![A-Za-z0-9])(bc1[ac-hj-np-z02-9]{11,71}|BC1[AC-HJ-NP-Z02-9]{11,71})(?![A-Za-z0-9])")


class sfp_bitcoin(SpiderFootPlugin):

    meta = {
        'name': "Bitcoin Finder",
        'summary': "Identify bitcoin addresses in scraped webpages.",
        'flags': [],
        'useCases': ["Footprint", "Investigate", "Passive"],
        'categories': ["Content Analysis"]
    }

    opts = {}
    optdescs = {}

    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()

        for opt in list(userOpts.keys()):
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ["TARGET_WEB_CONTENT"]

    def producedEvents(self):
        return ["BITCOIN_ADDRESS"]

    def to_bytes(self, n, length):
        h = '%x' % n
        return codecs.decode(('0' * (len(h) % 2) + h).zfill(length * 2), "hex")

    def decode_base58(self, bc, length):
        n = 0
        for char in bc:
            n = n * 58 + BASE58_DIGITS.index(char)
        return self.to_bytes(n, length)

    def check_bc(self, bc):
        """Validate a legacy Base58Check address (version byte and checksum).

        Args:
            bc (str): address

        Returns:
            bool: address is valid
        """
        bcbytes = self.decode_base58(bc, 25)
        if len(bcbytes) != 25:
            return False

        # 0x00 is P2PKH ("1..."), 0x05 is P2SH ("3...")
        if bcbytes[0] not in (0, 5):
            return False

        return bcbytes[-4:] == sha256(sha256(bcbytes[:-4]).digest()).digest()[:4]

    @staticmethod
    def bech32_polymod(values):
        generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        chk = 1
        for value in values:
            top = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ value
            for i in range(5):
                chk ^= generator[i] if ((top >> i) & 1) else 0
        return chk

    @staticmethod
    def convertbits(data, frombits, tobits):
        """Regroup 5-bit words into bytes, rejecting non-zero or oversized padding.

        Args:
            data (list): values to convert
            frombits (int): bits per input value
            tobits (int): bits per output value

        Returns:
            list: converted values, or None if the padding is invalid
        """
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
        if bits >= frombits or ((acc << (tobits - bits)) & maxv):
            return None
        return ret

    def check_bech32(self, bc):
        """Validate a native SegWit address (BIP-173 / BIP-350).

        Args:
            bc (str): address starting with bc1

        Returns:
            bool: address is valid
        """
        if bc.lower() != bc and bc.upper() != bc:
            return False

        bc = bc.lower()
        if len(bc) > 90:
            return False

        values = [BECH32_CHARSET.find(c) for c in bc[3:]]
        if -1 in values or len(values) < 7:
            return False

        hrp = [ord(c) >> 5 for c in "bc"] + [0] + [ord(c) & 31 for c in "bc"]
        const = self.bech32_polymod(hrp + values)

        witver = values[0]
        if witver > 16:
            return False

        if witver == 0 and const != BECH32_CONST:
            return False

        if witver != 0 and const != BECH32M_CONST:
            return False

        program = self.convertbits(values[1:-6], 5, 8)
        if program is None or len(program) < 2 or len(program) > 40:
            return False

        if witver == 0 and len(program) not in (20, 32):
            return False

        return True

    def handleEvent(self, event):
        eventName = event.eventType
        srcModuleName = event.module
        eventData = event.data
        sourceData = self.sf.hashstring(eventData)

        if sourceData in self.results:
            return

        self.results[sourceData] = True

        self.debug(f"Received event, {eventName}, from {srcModuleName}")

        addrs = list()

        # Does not support keys or testnet addresses
        for address in LEGACY_RE.findall(eventData):
            self.debug(f"Potential Bitcoin address match: {address}")
            if self.check_bc(address):
                addrs.append(address)

        for address in BECH32_RE.findall(eventData):
            self.debug(f"Potential Bitcoin address match: {address}")
            if self.check_bech32(address):
                # Bech32 is case insensitive; lower case is the canonical form
                addrs.append(address.lower())

        for address in dict.fromkeys(addrs):
            evt = SpiderFootEvent("BITCOIN_ADDRESS", address, self.__name__, event)
            self.notifyListeners(evt)

# End of sfp_bitcoin class
