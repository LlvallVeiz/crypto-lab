"""RSA from scratch (PKCS#1 / RFC 8017 concepts, textbook core).

Implements, with no third-party libraries:

* Miller-Rabin primality testing (deterministic bases below 2**64, plus
  random bases for larger candidates),
* prime generation and RSA key generation (default 1024-bit modulus:
  two 512-bit primes -- fast enough for a lab, weak by modern standards),
* textbook RSA encryption/decryption of byte strings, and
* RSASSA-PKCS1-v1_5 signing/verification with a SHA-256 digest
  (DigestInfo prefix ``30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01
  05 00 04 20`` followed by the 32-byte digest).

Security notes (read before using anything here):

* Textbook RSA encryption has **no padding** and is malleable -- it is
  here so the maths is visible, not to protect data.  Real RSA encryption
  needs OAEP (RFC 8017 section 7.1).
* PKCS#1 v1.5 signatures are shown for the classic construction; modern
  code should use RSA-PSS.
* 1024-bit keys are below the modern minimum (2048 bits).  Key generation
  uses ``secrets`` for randomness, but the surrounding code is a lab, not
  a crypto library.

Educational only -- do not use in production.
"""

from __future__ import annotations

import secrets

from .sha256 import sha256

__all__ = [
    "is_probable_prime",
    "generate_prime",
    "generate_keypair",
    "encrypt",
    "decrypt",
    "sign",
    "verify",
    "RSAKeyPair",
    "PublicKey",
    "PrivateKey",
]

# Deterministic Miller-Rabin bases that are exact for n < 2**64
# (Jim Sinclair / Sorenson-Webster set).
_SMALL_BASES = (2, 3, 5, 7, 11, 13, 17)

# First primes used for cheap trial division before Miller-Rabin.
_TRIAL_PRIMES = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251,
)

# DER prefix of DigestInfo for SHA-256 (RFC 8017 section 9.2, note 1).
_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

# Default public exponent (Fermat prime F4 -- fast encryption, standard).
PUBLIC_EXPONENT = 65537


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test.

    Returns ``False`` for composites (always correct) and ``True`` for
    primes and for composites with probability at most ``4**-rounds``.
    For ``n < 2**64`` the fixed base set makes the test deterministic.
    """
    if n < 2:
        return False
    for p in _TRIAL_PRIMES:
        if n % p == 0:
            return n == p
    # Write n - 1 = 2**s * d with d odd.
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    if n < 2**64:
        bases = [a for a in _SMALL_BASES if a < n - 1]
    else:
        bases = [secrets.randbelow(n - 3) + 2 for _ in range(rounds)]
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int, rounds: int = 40) -> int:
    """Generate a random ``bits``-bit prime (top and bottom bits set)."""
    if bits < 8:
        raise ValueError("prime size too small")
    while True:
        # Top bit set (exact bit length), bottom bit set (odd).
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate, rounds):
            return candidate


class PublicKey:
    """RSA public key (n, e)."""

    def __init__(self, n: int, e: int = PUBLIC_EXPONENT):
        self.n = n
        self.e = e

    @property
    def modulus_bytes(self) -> int:
        """Length of the modulus in bytes."""
        return (self.n.bit_length() + 7) // 8

    def to_dict(self) -> dict:
        return {"n": self.n, "e": self.e}

    @classmethod
    def from_dict(cls, data: dict) -> "PublicKey":
        return cls(int(data["n"]), int(data["e"]))


class PrivateKey(PublicKey):
    """RSA private key (n, e, d, p, q)."""

    def __init__(self, n: int, e: int, d: int, p: int, q: int):
        super().__init__(n, e)
        self.d = d
        self.p = p
        self.q = q

    def public(self) -> PublicKey:
        return PublicKey(self.n, self.e)

    def to_dict(self) -> dict:
        return {"n": self.n, "e": self.e, "d": self.d, "p": self.p, "q": self.q}

    @classmethod
    def from_dict(cls, data: dict) -> "PrivateKey":
        return cls(int(data["n"]), int(data["e"]), int(data["d"]),
                   int(data["p"]), int(data["q"]))


class RSAKeyPair:
    """A generated RSA key pair (public + private halves)."""

    def __init__(self, public: PublicKey, private: PrivateKey):
        self.public = public
        self.private = private

    @property
    def bits(self) -> int:
        return self.public.n.bit_length()


def generate_keypair(bits: int = 1024, e: int = PUBLIC_EXPONENT) -> RSAKeyPair:
    """Generate an RSA key pair with a ``bits``-bit modulus.

    Picks two distinct ``bits // 2``-bit primes ``p`` and ``q``, computes
    ``n = p*q`` and ``phi = (p-1)(q-1)``, and takes ``d`` as the modular
    inverse of ``e`` modulo ``phi`` (requires gcd(e, phi) == 1; if not,
    fresh primes are drawn).
    """
    if bits < 256 or bits % 2 != 0:
        raise ValueError("bits must be an even number >= 256")
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue  # product of two half-size primes can be one bit short
        phi = (p - 1) * (q - 1)
        # Python 3.8+: pow(e, -1, phi) is the modular inverse.
        try:
            d = pow(e, -1, phi)
        except ValueError:
            continue  # gcd(e, phi) != 1; try fresh primes
        return RSAKeyPair(PublicKey(n, e), PrivateKey(n, e, d, p, q))


def _os2ip(data: bytes) -> int:
    return int.from_bytes(data, "big")


def _i2osp(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


def encrypt(message: bytes, public: PublicKey) -> bytes:
    """Textbook RSA encryption: c = m**e mod n.

    The message must be shorter than the modulus.  No padding is applied
    (see the module docstring) -- this is for study, not for real data.
    """
    k = public.modulus_bytes
    if len(message) >= k:
        raise ValueError("message too long for this RSA modulus")
    m = _os2ip(message)
    if m >= public.n:
        raise ValueError("message representative out of range")
    return _i2osp(pow(m, public.e, public.n), k)


def decrypt(ciphertext: bytes, private: PrivateKey) -> bytes:
    """Textbook RSA decryption: m = c**d mod n (leading zero bytes kept)."""
    k = private.modulus_bytes
    if len(ciphertext) != k:
        raise ValueError("ciphertext length must equal the modulus length")
    c = _os2ip(ciphertext)
    if c >= private.n:
        raise ValueError("ciphertext representative out of range")
    m = pow(c, private.d, private.n)
    return _i2osp(m, k)


def _emsa_pkcs1_v1_5_encode(message: bytes, em_len: int) -> bytes:
    """EMSA-PKCS1-v1_5 encoding of a SHA-256 digest (RFC 8017 section 9.2).

    EM = 0x00 || 0x01 || PS (0xFF bytes) || 0x00 || DigestInfo || H(m).
    """
    digest = sha256(message)
    t = _SHA256_DER_PREFIX + digest
    if em_len < len(t) + 11:
        raise ValueError("intended encoded message length too short")
    ps = b"\xff" * (em_len - len(t) - 3)
    return b"\x00\x01" + ps + b"\x00" + t


def sign(message: bytes, private: PrivateKey) -> bytes:
    """RSASSA-PKCS1-v1_5 signature of ``message`` with SHA-256."""
    k = private.modulus_bytes
    em = _emsa_pkcs1_v1_5_encode(message, k)
    return _i2osp(pow(_os2ip(em), private.d, private.n), k)


def verify(message: bytes, signature: bytes, public: PublicKey) -> bool:
    """Verify an RSASSA-PKCS1-v1_5 / SHA-256 signature.

    Returns ``True`` only if the signature decrypts (under the public key)
    to exactly the expected EMSA-PKCS1-v1_5 encoding of the message.
    """
    k = public.modulus_bytes
    if len(signature) != k:
        return False
    s = _os2ip(signature)
    if s >= public.n:
        return False
    try:
        expected = _emsa_pkcs1_v1_5_encode(message, k)
    except ValueError:
        return False
    return _i2osp(pow(s, public.e, public.n), k) == expected
