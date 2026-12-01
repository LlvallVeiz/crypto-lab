"""Tests for the from-scratch RSA implementation."""

import unittest

from cryptolab.rsa import (
    decrypt,
    encrypt,
    generate_keypair,
    generate_prime,
    is_probable_prime,
    sign,
    verify,
)

# Small key size keeps the test suite fast; the maths is identical.
TEST_BITS = 512


class TestMillerRabin(unittest.TestCase):
    KNOWN_PRIMES = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 97, 101, 104729,
        1299709,  # the 100,000th prime
        2305843009213693951,  # 2**61 - 1 (Mersenne prime)
        618970019642690137449562111,  # 2**89 - 1 (Mersenne prime)
    ]
    KNOWN_COMPOSITES = [
        0, 1, 4, 6, 8, 9, 15, 21, 25, 27, 561,  # 561 is a Carmichael number
        1105, 1729,  # Carmichael numbers -- Fermat test fails, Miller-Rabin must not
        2305843009213693953,  # 2**61 + 1
        3215031751,  # strong pseudoprime to bases 2, 3, 5, 7
    ]

    def test_primes_accepted(self):
        for p in self.KNOWN_PRIMES:
            self.assertTrue(is_probable_prime(p), f"{p} should be prime")

    def test_composites_rejected(self):
        for n in self.KNOWN_COMPOSITES:
            self.assertFalse(is_probable_prime(n), f"{n} should be composite")


class TestPrimeGeneration(unittest.TestCase):
    def test_generated_prime_has_right_size_and_is_prime(self):
        for bits in (64, 128):
            p = generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(is_probable_prime(p))
            self.assertEqual(p % 2, 1)


class TestKeypair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pair = generate_keypair(TEST_BITS)

    def test_modulus_is_product_of_primes(self):
        priv = self.pair.private
        self.assertEqual(priv.n, priv.p * priv.q)
        self.assertTrue(is_probable_prime(priv.p))
        self.assertTrue(is_probable_prime(priv.q))
        self.assertNotEqual(priv.p, priv.q)

    def test_modulus_bit_length(self):
        self.assertEqual(self.pair.bits, TEST_BITS)

    def test_encrypt_decrypt_round_trip(self):
        k = self.pair.public.modulus_bytes
        for message in (b"hello, RSA!", b"", b"A" * 40, bytes(range(32))):
            ct = encrypt(message, self.pair.public)
            pt = decrypt(ct, self.pair.private)
            # Textbook decryption returns the full modulus-length block;
            # the message is the right-aligned part of it.
            self.assertEqual(pt, message.rjust(k, b"\x00"))

    def test_ciphertext_length_equals_modulus(self):
        ct = encrypt(b"test", self.pair.public)
        self.assertEqual(len(ct), self.pair.public.modulus_bytes)

    def test_message_too_long_rejected(self):
        with self.assertRaises(ValueError):
            encrypt(b"A" * 100, self.pair.public)

    def test_wrong_key_cannot_decrypt(self):
        other = generate_keypair(TEST_BITS)
        ct = encrypt(b"secret", self.pair.public)
        # Decrypting with an unrelated key yields garbage, not the message.
        self.assertNotEqual(decrypt(ct, other.private).lstrip(b"\x00"), b"secret")


class TestSignVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pair = generate_keypair(TEST_BITS)

    def test_sign_verify_round_trip(self):
        for message in (b"sign me", b"", b"a" * 500):
            sig = sign(message, self.pair.private)
            self.assertTrue(verify(message, sig, self.pair.public))

    def test_tampered_message_fails(self):
        sig = sign(b"original", self.pair.private)
        self.assertFalse(verify(b"originaX", sig, self.pair.public))

    def test_tampered_signature_fails(self):
        sig = bytearray(sign(b"original", self.pair.private))
        sig[0] ^= 0x01
        self.assertFalse(verify(b"original", bytes(sig), self.pair.public))

    def test_wrong_key_fails(self):
        other = generate_keypair(TEST_BITS)
        sig = sign(b"original", self.pair.private)
        self.assertFalse(verify(b"original", sig, other.public))

    def test_signature_length_equals_modulus(self):
        sig = sign(b"x", self.pair.private)
        self.assertEqual(len(sig), self.pair.public.modulus_bytes)


if __name__ == "__main__":
    unittest.main()
