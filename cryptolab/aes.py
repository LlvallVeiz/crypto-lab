"""AES-128 from scratch (FIPS 197).

Pure-Python implementation of AES with a 128-bit key: SubBytes, ShiftRows,
MixColumns, AddRoundKey and the key-expansion schedule, plus ECB and CBC
block-cipher modes with PKCS#7 padding.

The S-box is *derived* at import time from the GF(2^8) multiplicative
inverse followed by the FIPS 197 affine transformation, so the table can
be audited against the standard instead of copied blindly.

Test vector (FIPS 197, Appendix B / C.1 -- AES-128)::

    key        = 000102030405060708090a0b0c0d0e0f
    plaintext  = 00112233445566778899aabbccddeeff
    ciphertext = 69c4e0d86a7b0430d8cdb78070b4c55a

Educational only -- do not use in production.  Use ``cryptography`` or
your platform's vetted AES instead.
"""

from __future__ import annotations

__all__ = [
    "encrypt_block",
    "decrypt_block",
    "encrypt_ecb",
    "decrypt_ecb",
    "encrypt_cbc",
    "decrypt_cbc",
    "expand_key",
]

_BLOCK = 16  # AES block size in bytes
_NK = 4  # key words (128-bit key)
_NR = 10  # rounds for AES-128


# ---------------------------------------------------------------------------
# GF(2^8) arithmetic -- the field with reducing polynomial x^8+x^4+x^3+x+1
# ---------------------------------------------------------------------------

def _xtime(a: int) -> int:
    """Multiply by x in GF(2^8)."""
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF


def _gf_mul(a: int, b: int) -> int:
    """Multiply two GF(2^8) elements (Russian-peasant multiplication)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _gf_pow(a: int, e: int) -> int:
    """Raise a GF(2^8) element to a power (square-and-multiply)."""
    result = 1
    while e:
        if e & 1:
            result = _gf_mul(result, a)
        a = _gf_mul(a, a)
        e >>= 1
    return result


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox() -> tuple[list[int], list[int]]:
    """Build the S-box and inverse S-box per FIPS 197 section 5.1.1.

    s(x) = A . x^{-1} + 0x63, where x^{-1} is the GF(2^8) inverse
    (0 maps to 0) and A is the circulant affine matrix -- equivalently
    s = inv ^ rotl(inv,1) ^ rotl(inv,2) ^ rotl(inv,3) ^ rotl(inv,4) ^ 0x63.
    """
    sbox = [0] * 256
    for x in range(256):
        inv = 0 if x == 0 else _gf_pow(x, 254)
        s = inv
        for n in (1, 2, 3, 4):
            s ^= _rotl8(inv, n)
        sbox[x] = s ^ 0x63
    inv_sbox = [0] * 256
    for x, y in enumerate(sbox):
        inv_sbox[y] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sbox()

# Round constants for key expansion: Rcon[i] = x^(i-1) in GF(2^8).
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


# ---------------------------------------------------------------------------
# Key expansion (FIPS 197 section 5.2)
# ---------------------------------------------------------------------------

def expand_key(key: bytes) -> list[list[int]]:
    """Expand a 16-byte key into 11 round keys (each 16 bytes).

    Returns a list of 11 round keys; round key ``i`` is used in round ``i``.
    """
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key")
    # w[i] is a 4-byte word; the key fills w[0..3] column by column.
    w: list[list[int]] = [list(key[4 * i : 4 * i + 4]) for i in range(_NK)]
    for i in range(_NK, 4 * (_NR + 1)):
        temp = list(w[i - 1])
        if i % _NK == 0:
            # RotWord, SubWord, then XOR with Rcon[i/Nk].
            temp = [SBOX[temp[1]], SBOX[temp[2]], SBOX[temp[3]], SBOX[temp[0]]]
            temp[0] ^= _RCON[i // _NK - 1]
        w.append([a ^ b for a, b in zip(w[i - _NK], temp)])
    # Flatten each group of 4 words into one 16-byte round key.
    return [sum((w[4 * r + c] for c in range(4)), []) for r in range(_NR + 1)]


# ---------------------------------------------------------------------------
# Core round transformations.  The state is a list of 16 bytes in
# column-major order: state[4*col + row] is row ``row`` of column ``col``.
# ---------------------------------------------------------------------------

def _sub_bytes(state: list[int]) -> list[int]:
    return [SBOX[b] for b in state]


def _inv_sub_bytes(state: list[int]) -> list[int]:
    return [INV_SBOX[b] for b in state]


def _shift_rows(state: list[int]) -> list[int]:
    out = [0] * 16
    for row in range(4):
        for col in range(4):
            out[4 * col + row] = state[4 * ((col + row) % 4) + row]
    return out


def _inv_shift_rows(state: list[int]) -> list[int]:
    out = [0] * 16
    for row in range(4):
        for col in range(4):
            out[4 * col + row] = state[4 * ((col - row) % 4) + row]
    return out


def _mix_columns(state: list[int]) -> list[int]:
    out = [0] * 16
    for col in range(4):
        c = state[4 * col : 4 * col + 4]
        out[4 * col + 0] = _gf_mul(c[0], 2) ^ _gf_mul(c[1], 3) ^ c[2] ^ c[3]
        out[4 * col + 1] = c[0] ^ _gf_mul(c[1], 2) ^ _gf_mul(c[2], 3) ^ c[3]
        out[4 * col + 2] = c[0] ^ c[1] ^ _gf_mul(c[2], 2) ^ _gf_mul(c[3], 3)
        out[4 * col + 3] = _gf_mul(c[0], 3) ^ c[1] ^ c[2] ^ _gf_mul(c[3], 2)
    return out


def _inv_mix_columns(state: list[int]) -> list[int]:
    out = [0] * 16
    for col in range(4):
        c = state[4 * col : 4 * col + 4]
        out[4 * col + 0] = (
            _gf_mul(c[0], 14) ^ _gf_mul(c[1], 11) ^ _gf_mul(c[2], 13) ^ _gf_mul(c[3], 9)
        )
        out[4 * col + 1] = (
            _gf_mul(c[0], 9) ^ _gf_mul(c[1], 14) ^ _gf_mul(c[2], 11) ^ _gf_mul(c[3], 13)
        )
        out[4 * col + 2] = (
            _gf_mul(c[0], 13) ^ _gf_mul(c[1], 9) ^ _gf_mul(c[2], 14) ^ _gf_mul(c[3], 11)
        )
        out[4 * col + 3] = (
            _gf_mul(c[0], 11) ^ _gf_mul(c[1], 13) ^ _gf_mul(c[2], 9) ^ _gf_mul(c[3], 14)
        )
    return out


def _add_round_key(state: list[int], round_key: list[int]) -> list[int]:
    return [a ^ b for a, b in zip(state, round_key)]


def encrypt_block(block: bytes, key: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    if len(block) != _BLOCK:
        raise ValueError("block must be exactly 16 bytes")
    round_keys = expand_key(key)
    state = _add_round_key(list(block), round_keys[0])
    for rnd in range(1, _NR):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[rnd])
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[_NR])
    return bytes(state)


def decrypt_block(block: bytes, key: bytes) -> bytes:
    """Decrypt one 16-byte block with AES-128."""
    if len(block) != _BLOCK:
        raise ValueError("block must be exactly 16 bytes")
    round_keys = expand_key(key)
    state = _add_round_key(list(block), round_keys[_NR])
    for rnd in range(_NR - 1, 0, -1):
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, round_keys[rnd])
        state = _inv_mix_columns(state)
    state = _inv_shift_rows(state)
    state = _inv_sub_bytes(state)
    state = _add_round_key(state, round_keys[0])
    return bytes(state)


# ---------------------------------------------------------------------------
# PKCS#7 padding (RFC 5652 section 6.3)
# ---------------------------------------------------------------------------

def _pkcs7_pad(data: bytes) -> bytes:
    pad_len = _BLOCK - (len(data) % _BLOCK)
    return data + bytes([pad_len]) * pad_len


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % _BLOCK != 0:
        raise ValueError("invalid padded data length")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > _BLOCK or data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad_len]


# ---------------------------------------------------------------------------
# Modes of operation
# ---------------------------------------------------------------------------

def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """AES-128-ECB encryption with PKCS#7 padding.

    ECB encrypts every block independently -- identical plaintext blocks
    produce identical ciphertext blocks.  Included for completeness and
    test-vector checking only; prefer CBC (or, in real code, an
    authenticated mode such as GCM).
    """
    padded = _pkcs7_pad(plaintext)
    return b"".join(
        encrypt_block(padded[i : i + _BLOCK], key)
        for i in range(0, len(padded), _BLOCK)
    )


def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    """AES-128-ECB decryption, stripping PKCS#7 padding."""
    if len(ciphertext) % _BLOCK != 0:
        raise ValueError("ciphertext length must be a multiple of 16")
    plain = b"".join(
        decrypt_block(ciphertext[i : i + _BLOCK], key)
        for i in range(0, len(ciphertext), _BLOCK)
    )
    return _pkcs7_unpad(plain)


def encrypt_cbc(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CBC encryption with PKCS#7 padding.

    ``iv`` must be 16 random bytes; reuse of an IV with the same key
    leaks whether two messages share a first block.
    """
    if len(iv) != _BLOCK:
        raise ValueError("IV must be exactly 16 bytes")
    padded = _pkcs7_pad(plaintext)
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), _BLOCK):
        block = bytes(a ^ b for a, b in zip(padded[i : i + _BLOCK], prev))
        prev = encrypt_block(block, key)
        out += prev
    return bytes(out)


def decrypt_cbc(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CBC decryption, stripping PKCS#7 padding."""
    if len(iv) != _BLOCK:
        raise ValueError("IV must be exactly 16 bytes")
    if len(ciphertext) % _BLOCK != 0:
        raise ValueError("ciphertext length must be a multiple of 16")
    out = bytearray()
    prev = iv
    for i in range(0, len(ciphertext), _BLOCK):
        block = ciphertext[i : i + _BLOCK]
        plain = decrypt_block(block, key)
        out += bytes(a ^ b for a, b in zip(plain, prev))
        prev = block
    return _pkcs7_unpad(bytes(out))
