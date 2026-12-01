"""Tests for the from-scratch AES-128 implementation (FIPS 197)."""

import os
import unittest

from cryptolab.aes import (
    SBOX,
    decrypt_block,
    decrypt_cbc,
    decrypt_ecb,
    encrypt_block,
    encrypt_cbc,
    encrypt_ecb,
    expand_key,
)


class TestSBox(unittest.TestCase):
    def test_sbox_known_entries(self):
        # FIPS 197, Figure 7: S(0x00)=0x63, S(0x53)=0xed, S(0xff)=0x16.
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual(SBOX[0xFF], 0x16)

    def test_sbox_is_a_permutation(self):
        self.assertEqual(sorted(SBOX), list(range(256)))


class TestFipsVector(unittest.TestCase):
    KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
    CIPHERTEXT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_encrypt_block_matches_fips_197(self):
        self.assertEqual(encrypt_block(self.PLAINTEXT, self.KEY), self.CIPHERTEXT)

    def test_decrypt_block_matches_fips_197(self):
        self.assertEqual(decrypt_block(self.CIPHERTEXT, self.KEY), self.PLAINTEXT)

    def test_block_round_trip_random(self):
        for _ in range(10):
            key = os.urandom(16)
            block = os.urandom(16)
            self.assertEqual(decrypt_block(encrypt_block(block, key), key), block)


class TestKeyExpansion(unittest.TestCase):
    def test_first_round_key_is_the_key(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        self.assertEqual(expand_key(key)[0], list(key))

    def test_eleven_round_keys_of_16_bytes(self):
        keys = expand_key(os.urandom(16))
        self.assertEqual(len(keys), 11)
        self.assertTrue(all(len(k) == 16 for k in keys))

    def test_bad_key_length(self):
        with self.assertRaises(ValueError):
            expand_key(b"short")


class TestModes(unittest.TestCase):
    KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

    def test_ecb_round_trip_various_lengths(self):
        for length in (0, 1, 15, 16, 17, 31, 32, 100):
            data = os.urandom(length)
            self.assertEqual(decrypt_ecb(encrypt_ecb(data, self.KEY), self.KEY), data)

    def test_cbc_round_trip_various_lengths(self):
        for length in (0, 1, 15, 16, 17, 31, 32, 100):
            data = os.urandom(length)
            self.assertEqual(
                decrypt_cbc(encrypt_cbc(data, self.KEY, self.IV), self.KEY, self.IV),
                data,
            )

    def test_cbc_iv_changes_ciphertext(self):
        data = b"same plaintext block!" * 2
        c1 = encrypt_cbc(data, self.KEY, bytes(16))
        c2 = encrypt_cbc(data, self.KEY, bytes(range(16)))
        self.assertNotEqual(c1, c2)

    def test_ecb_identical_blocks_identical_ciphertext(self):
        # ECB's defining weakness, documented here as a property test.
        data = b"A" * 32
        ct = encrypt_ecb(data, self.KEY)
        self.assertEqual(ct[:16], ct[16:32])

    def test_tampered_padding_rejected(self):
        ct = bytearray(encrypt_cbc(b"hello world", self.KEY, self.IV))
        ct[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            decrypt_cbc(bytes(ct), self.KEY, self.IV)

    def test_bad_lengths_rejected(self):
        with self.assertRaises(ValueError):
            decrypt_ecb(b"short", self.KEY)
        with self.assertRaises(ValueError):
            encrypt_cbc(b"data", self.KEY, b"short iv")


if __name__ == "__main__":
    unittest.main()
