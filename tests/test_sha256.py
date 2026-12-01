"""Tests for the from-scratch SHA-256 implementation (FIPS 180-4)."""

import hashlib
import os
import random
import unittest

from cryptolab.sha256 import sha256, sha256_hex


class TestKnownVectors(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_abc(self):
        self.assertEqual(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_abcdbcdecdef(self):
        # FIPS 180-4 example: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        self.assertEqual(
            sha256_hex(msg),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        )

    def test_million_a(self):
        # FIPS 180-4 example: one million 'a' characters.
        self.assertEqual(
            sha256_hex(b"a" * 1_000_000),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        )

    def test_output_length(self):
        self.assertEqual(len(sha256(b"test")), 32)


class TestAgainstStdlib(unittest.TestCase):
    def test_matches_hashlib_on_random_inputs(self):
        rng = random.Random(20261201)
        # Lengths straddling the 55/56/64-byte padding boundaries.
        for length in (0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1000):
            data = bytes(rng.randrange(256) for _ in range(length))
            self.assertEqual(
                sha256(data), hashlib.sha256(data).digest(), f"length {length}"
            )

    def test_matches_hashlib_on_random_binary(self):
        for _ in range(20):
            data = os.urandom(random.Random().randrange(0, 500))
            self.assertEqual(sha256(data), hashlib.sha256(data).digest())


if __name__ == "__main__":
    unittest.main()
