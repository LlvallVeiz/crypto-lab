"""Tests for HMAC-SHA256 (RFC 2104 / RFC 4231)."""

import hashlib
import hmac as stdlib_hmac
import os
import random
import unittest

from cryptolab.hmac import hmac_sha256, hmac_sha256_hex


class TestRfc4231Vectors(unittest.TestCase):
    def test_case_1(self):
        # RFC 4231 section 4.2: key = 0x0b * 20, data = "Hi There".
        self.assertEqual(
            hmac_sha256_hex(b"\x0b" * 20, b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7",
        )

    def test_case_2(self):
        # RFC 4231 section 4.3: key = "Jefe", data = "what do ya want for nothing?"
        self.assertEqual(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c7"
            "5a003f089d2739839dec58b964ec3843",
        )

    def test_case_3(self):
        # RFC 4231 section 4.4: key = 0xaa * 20, data = 0xdd * 50.
        self.assertEqual(
            hmac_sha256_hex(b"\xaa" * 20, b"\xdd" * 50),
            "773ea91e36800e46854db8ebd09181a7"
            "2959098b3ef8c122d9635514ced565fe",
        )

    def test_case_6_long_key(self):
        # RFC 4231 section 4.7: 131-byte key (longer than the block size,
        # so it must be hashed before use).
        key = b"\xaa" * 131
        data = b"Test Using Larger Than Block-Size Key - Hash Key First"
        self.assertEqual(
            hmac_sha256_hex(key, data),
            "60e431591ee0b67f0d8a26aacbf5b77f"
            "8e0bc6213728c5140546040f0ee37f54",
        )


class TestAgainstStdlib(unittest.TestCase):
    def test_matches_hmac_module(self):
        rng = random.Random(7)
        cases = [
            (b"", b""),
            (b"key", b"The quick brown fox jumps over the lazy dog"),
            (os.urandom(131), os.urandom(200)),  # long key + long message
            (os.urandom(64), os.urandom(64)),  # key exactly one block
            (os.urandom(65), os.urandom(10)),  # key just over one block
        ]
        for key, msg in cases:
            expected = stdlib_hmac.new(key, msg, hashlib.sha256).digest()
            self.assertEqual(hmac_sha256(key, msg), expected)

    def test_output_length(self):
        self.assertEqual(len(hmac_sha256(b"k", b"m")), 32)


if __name__ == "__main__":
    unittest.main()
