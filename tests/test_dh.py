"""Tests for Diffie-Hellman key exchange (RFC 3526)."""

import unittest

from cryptolab.dh import (
    GROUP_14_GENERATOR,
    GROUP_14_PRIME,
    SMALL_GENERATOR,
    SMALL_PRIME,
    demo_exchange,
    generate_private,
    public_value,
    shared_secret,
)
from cryptolab.rsa import is_probable_prime


class TestGroup14(unittest.TestCase):
    def test_prime_is_2048_bits(self):
        self.assertEqual(GROUP_14_PRIME.bit_length(), 2048)

    def test_prime_hex_length(self):
        self.assertEqual(len(f"{GROUP_14_PRIME:x}"), 512)

    def test_prime_matches_closed_form(self):
        # RFC 3526 section 3: p = 2**2048 - 2**1984 - 1 + 2**64 * X,
        # so (p + 2**1984 + 1 - 2**2048) must be a multiple of 2**64.
        residue = GROUP_14_PRIME + (1 << 1984) + 1 - (1 << 2048)
        self.assertEqual(residue % (1 << 64), 0)
        self.assertGreater(residue >> 64, 0)

    def test_prime_is_probably_prime(self):
        # Miller-Rabin with deterministic small bases is exact below 2**64;
        # for a 2048-bit prime this is a strong probabilistic check.
        self.assertTrue(is_probable_prime(GROUP_14_PRIME, rounds=20))

    def test_generator_is_two(self):
        self.assertEqual(GROUP_14_GENERATOR, 2)


class TestSmallGroupDemo(unittest.TestCase):
    def test_textbook_worked_example(self):
        # Classic example: p=23, g=5, a=6, b=15 -> A=8, B=19, secret=2.
        result = demo_exchange(SMALL_PRIME, SMALL_GENERATOR, 6, 15)
        self.assertEqual(result["alice_public"], 8)
        self.assertEqual(result["bob_public"], 19)
        self.assertEqual(result["alice_secret"], 2)
        self.assertEqual(result["bob_secret"], 2)
        self.assertTrue(result["agree"])

    def test_random_small_exchange_agrees(self):
        for a in (2, 3, 7, 11, 21):
            for b in (2, 5, 13, 17):
                result = demo_exchange(SMALL_PRIME, SMALL_GENERATOR, a, b)
                self.assertTrue(result["agree"])
                self.assertEqual(result["alice_secret"], result["bob_secret"])


class TestGroup14Exchange(unittest.TestCase):
    def test_random_exchange_agrees(self):
        alice_priv = generate_private(GROUP_14_PRIME)
        bob_priv = generate_private(GROUP_14_PRIME)
        alice_pub = public_value(alice_priv, GROUP_14_PRIME, GROUP_14_GENERATOR)
        bob_pub = public_value(bob_priv, GROUP_14_PRIME, GROUP_14_GENERATOR)
        alice_secret = shared_secret(alice_priv, bob_pub, GROUP_14_PRIME)
        bob_secret = shared_secret(bob_priv, alice_pub, GROUP_14_PRIME)
        self.assertEqual(alice_secret, bob_secret)
        self.assertNotEqual(alice_secret, 1)
        self.assertTrue(1 < alice_secret < GROUP_14_PRIME)

    def test_private_exponent_range(self):
        priv = generate_private(GROUP_14_PRIME)
        self.assertTrue(1 < priv < GROUP_14_PRIME - 1)
        self.assertLessEqual(priv.bit_length(), 256)

    def test_out_of_range_inputs_rejected(self):
        with self.assertRaises(ValueError):
            public_value(1, GROUP_14_PRIME)
        with self.assertRaises(ValueError):
            shared_secret(42, GROUP_14_PRIME, GROUP_14_PRIME)


if __name__ == "__main__":
    unittest.main()
