"""SHA-256 from scratch (FIPS 180-4).

Pure-Python implementation of the SHA-256 hash function.  The initial hash
values and the 64 round constants are *derived* at import time from the
fractional parts of the square roots (first 8 primes) and cube roots
(first 64 primes) of primes, exactly as FIPS 180-4 specifies -- so the
magic numbers in this file are computed, not copied, and every step can
be audited against the standard.

    SHA-256("")    = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

Educational only -- do not use in production.  Use ``hashlib`` instead.
"""

from __future__ import annotations

__all__ = ["sha256", "sha256_hex", "sha256_file"]

_MASK32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Deriving the FIPS 180-4 constants from primes (exact integer arithmetic)
# ---------------------------------------------------------------------------

def _first_primes(n: int) -> list[int]:
    """Return the first ``n`` primes (simple sieve of Eratosthenes)."""
    # Upper bound for the n-th prime (Rosser): p_n < n (ln n + ln ln n) for n>=6.
    import math

    if n < 6:
        limit = 15
    else:
        limit = int(n * (math.log(n) + math.log(math.log(n)))) + 10
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i : limit + 1 : i] = b"\x00" * ((limit - i * i) // i + 1)
    return [i for i, is_p in enumerate(sieve) if is_p][:n]


def _icbrt(n: int) -> int:
    """Integer cube root: the largest integer ``y`` with ``y**3 <= n``."""
    if n < 0:
        raise ValueError("cube root of a negative number")
    if n == 0:
        return 0
    # Newton iteration, starting from a safe over-estimate.
    y = 1 << ((n.bit_length() + 2) // 3 + 1)
    while True:
        y_next = (2 * y + n // (y * y)) // 3
        if y_next >= y:
            break
        y = y_next
    while (y + 1) ** 3 <= n:
        y += 1
    while y**3 > n:
        y -= 1
    return y


def _frac32_root(p: int, root: int) -> int:
    """``floor(frac(p ** (1/root)) * 2**32)`` computed exactly in integers.

    frac(x) * 2**32 == floor(x * 2**32) - floor(x) * 2**32, and
    floor(p**(1/root) * 2**32) is an exact integer root of ``p << (32*root)``.
    """
    from math import isqrt

    if root == 2:
        scaled = isqrt(p << 64)
        whole = isqrt(p)
    elif root == 3:
        scaled = _icbrt(p << 96)
        whole = _icbrt(p)
    else:  # pragma: no cover - only roots 2 and 3 are ever used here
        raise ValueError("unsupported root")
    return (scaled - (whole << 32)) & _MASK32


_PRIMES = _first_primes(64)

# Initial hash values: fractional parts of sqrt of the first 8 primes.
_H0: tuple[int, ...] = tuple(_frac32_root(p, 2) for p in _PRIMES[:8])

# Round constants: fractional parts of cbrt of the first 64 primes.
_K: tuple[int, ...] = tuple(_frac32_root(p, 3) for p in _PRIMES)


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _pad(message: bytes) -> bytes:
    """Merkle-Damgard padding: 0x80, zeroes, then the 64-bit bit-length."""
    bit_len = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0)
    padded += bit_len.to_bytes(8, "big")
    return bytes(padded)


def _compress(block: bytes, h: list[int]) -> list[int]:
    """One 512-bit compression round; ``h`` is the 8-word running state."""
    w = [int.from_bytes(block[i : i + 4], "big") for i in range(0, 64, 4)]
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & _MASK32)

    a, b, c, d, e, f, g, hh = h
    for t in range(64):
        s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        temp1 = (hh + s1 + ch + _K[t] + w[t]) & _MASK32
        s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (s0 + maj) & _MASK32
        hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & _MASK32, c, b, a, (temp1 + temp2) & _MASK32

    return [(x + y) & _MASK32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


def sha256(message: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of ``message``."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("sha256() expects bytes")
    h = list(_H0)
    padded = _pad(bytes(message))
    for i in range(0, len(padded), 64):
        h = _compress(padded[i : i + 64], h)
    return b"".join(word.to_bytes(4, "big") for word in h)


def sha256_hex(message: bytes) -> str:
    """Return the hex digest of ``message``."""
    return sha256(message).hex()


def sha256_file(path: str) -> bytes:
    """Return the SHA-256 digest of the file at ``path`` (streamed)."""
    h = list(_H0)
    buf = bytearray()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            buf += chunk
    return sha256(bytes(buf))
