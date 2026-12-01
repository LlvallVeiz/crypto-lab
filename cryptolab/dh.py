"""Diffie-Hellman key exchange (RFC 3526 MODP groups, RFC 2631 / RFC 8446).

Implements textbook finite-field Diffie-Hellman: each party picks a
private exponent ``a`` and publishes ``g**a mod p``; the shared secret
``g**(ab) mod p`` is computed by both sides and must agree.

The default group is the **2048-bit MODP group (group 14)** from
RFC 3526 section 3::

    p = 2**2048 - 2**1984 - 1 + 2**64 * (floor(2**1918 * pi) + 124476)
    g = 2

The prime below is that group's hex value, transcribed from RFC 3526.
A small-prime demo group (p = 23, g = 5, the classic textbook example)
is included for teaching.

Security notes: raw DH provides no authentication -- a real protocol
must authenticate the exchanged public values (e.g. signed, as in TLS).
Private exponents here are drawn with ``secrets`` and are 256 bits for
the 2048-bit group, following the "double the strength" guidance of
RFC 3526 section 1.  The derived shared secret is a raw integer; real
protocols hash it through a KDF before using it as a key.

Educational only -- do not use in production.
"""

from __future__ import annotations

import secrets

__all__ = [
    "GROUP_14_PRIME",
    "GROUP_14_GENERATOR",
    "SMALL_PRIME",
    "SMALL_GENERATOR",
    "generate_private",
    "public_value",
    "shared_secret",
    "demo_exchange",
]

# RFC 3526 section 3 -- 2048-bit MODP group (group 14), generator 2.
# Hex value transcribed from the RFC; see README for the closed form.
GROUP_14_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
GROUP_14_GENERATOR = 2

# Classic textbook demo group (small enough to follow by hand).
SMALL_PRIME = 23
SMALL_GENERATOR = 5


def generate_private(p: int, bits: int = 256) -> int:
    """Draw a private exponent uniformly from [2, p - 2].

    ``bits`` caps the size of the exponent; for the 2048-bit group the
    default 256 bits matches RFC 3526's "double the strength" guidance
    for a 128-bit security level.
    """
    if bits < 2:
        raise ValueError("private exponent needs at least 2 bits")
    upper = min(p - 2, (1 << bits) - 1)
    return secrets.randbelow(upper - 1) + 2


def public_value(private: int, p: int, g: int = 2) -> int:
    """Compute the public value ``g**private mod p``."""
    if not 1 < private < p - 1:
        raise ValueError("private exponent out of range")
    return pow(g, private, p)


def shared_secret(private: int, peer_public: int, p: int) -> int:
    """Compute the shared secret ``peer_public**private mod p``."""
    if not 1 < private < p - 1:
        raise ValueError("private exponent out of range")
    if not 1 < peer_public < p:
        raise ValueError("peer public value out of range")
    return pow(peer_public, private, p)


def demo_exchange(p: int = SMALL_PRIME, g: int = SMALL_GENERATOR,
                  alice_private: int | None = None,
                  bob_private: int | None = None) -> dict:
    """Run a full two-party exchange and return every intermediate value.

    With the default group (p = 23, g = 5) and the classic textbook
    private values a = 6, b = 15, the public values are A = 8, B = 19
    and the shared secret is 2 -- the worked example from the
    original Diffie-Hellman paper's teaching tradition.
    """
    alice_private = alice_private if alice_private is not None else 6
    bob_private = bob_private if bob_private is not None else 15
    alice_public = public_value(alice_private, p, g)
    bob_public = public_value(bob_private, p, g)
    alice_secret = shared_secret(alice_private, bob_public, p)
    bob_secret = shared_secret(bob_private, alice_public, p)
    return {
        "p": p,
        "g": g,
        "alice_private": alice_private,
        "bob_private": bob_private,
        "alice_public": alice_public,
        "bob_public": bob_public,
        "alice_secret": alice_secret,
        "bob_secret": bob_secret,
        "agree": alice_secret == bob_secret,
    }
