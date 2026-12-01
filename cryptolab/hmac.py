"""HMAC-SHA256 (RFC 2104 / RFC 4231) built on the from-scratch SHA-256.

    HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))

where K' is the key padded (or hashed) to the 64-byte block size,
ipad = 0x36 repeated, opad = 0x5c repeated.

Test vector (RFC 4231, Test Case 1)::

    key  = 0x0b * 20
    data = "Hi There"
    HMAC-SHA-256 = b0344c61d8db38535ca8afceaf0bf12b
                   881dc200c9833da726e9376c2e32cff7

Educational only -- do not use in production.  Use ``hmac`` from the
standard library instead.
"""

from __future__ import annotations

from .sha256 import sha256

__all__ = ["hmac_sha256", "hmac_sha256_hex"]

_BLOCK_SIZE = 64  # SHA-256 block size in bytes


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """Return the 32-byte HMAC-SHA256 of ``message`` under ``key``."""
    if not isinstance(key, (bytes, bytearray)) or not isinstance(
        message, (bytes, bytearray)
    ):
        raise TypeError("hmac_sha256() expects bytes")
    key = bytes(key)
    if len(key) > _BLOCK_SIZE:
        # Keys longer than the block size are hashed first (RFC 2104).
        key = sha256(key)
    key = key + b"\x00" * (_BLOCK_SIZE - len(key))
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return sha256(opad + sha256(ipad + bytes(message)))


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    """Return the hex HMAC-SHA256 of ``message`` under ``key``."""
    return hmac_sha256(key, message).hex()
