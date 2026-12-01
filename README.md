# crypto-lab

A cryptography lab: **AES-128, SHA-256, HMAC-SHA256, RSA and Diffie-Hellman,
all implemented from scratch in pure Python** (standard library only, no
third-party crypto libraries). Every algorithm is verified against published
test vectors from its standard.

> ⚠️ **Educational only — do not use in production.** These implementations
> are written to be read and learned from, not to protect real data. They
> have not been audited, they are slow, and several constructions here
> (textbook RSA, unauthenticated DH, ECB mode) are insecure by design.
> Real code should use `hashlib`, `hmac`, and the `cryptography` package.

## What is implemented

| Module | Algorithm | Standard | Test vectors used |
|---|---|---|---|
| `cryptolab/aes.py` | AES-128 (SubBytes, ShiftRows, MixColumns, AddRoundKey, key expansion), ECB + CBC with PKCS#7 padding | FIPS 197 | FIPS 197 App. B/C.1: key `000102…0f`, plaintext `00112233…ff` → ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a` |
| `cryptolab/sha256.py` | SHA-256 (padding, message schedule, compression) | FIPS 180-4 | `SHA-256("")`, `SHA-256("abc")`, the 56-byte FIPS example, one million `'a'`s; plus `hashlib` as an oracle |
| `cryptolab/hmac.py` | HMAC-SHA256 | RFC 2104 / RFC 4231 | RFC 4231 test cases 1, 2, 3, 6 (incl. the 131-byte long-key case); plus stdlib `hmac` as an oracle |
| `cryptolab/rsa.py` | Miller-Rabin primality test, prime generation, RSA key generation, textbook encrypt/decrypt, RSASSA-PKCS1-v1_5 sign/verify with SHA-256 | PKCS#1 / RFC 8017 | Round-trip tests; Miller-Rabin checked against known primes, composites and Carmichael numbers (561, 1105, 1729) |
| `cryptolab/dh.py` | Diffie-Hellman key exchange | RFC 3526 | 2048-bit MODP group 14 (`p = 2^2048 − 2^1984 − 1 + 2^64·(⌊2^1918·π⌋ + 124476)`, `g = 2`); classic small-prime demo `p = 23, g = 5, a = 6, b = 15 → secret 2` |

Implementation notes worth reading in the code:

- **AES:** the S-box is *derived* at import time from the GF(2⁸) inverse
  plus the FIPS 197 affine transform, not pasted as a magic table.
- **SHA-256:** the initial hash values and all 64 round constants are
  *computed* from the square/cube roots of the first primes, exactly as
  FIPS 180-4 defines them, using exact integer arithmetic.
- **RSA:** textbook encryption has **no padding** and is malleable — it is
  included so the maths is visible. Signatures use the real
  PKCS#1 v1.5 encoding with the SHA-256 `DigestInfo` prefix. Default keys
  are 1024-bit (two 512-bit primes); modern use needs ≥ 2048 bits.
- **Diffie-Hellman:** the exchange itself is unauthenticated — a real
  protocol must authenticate the public values. The shared secret is a
  raw integer; hash it through a KDF before using it as a key.

## Requirements

- Python 3.12 (uses only the standard library — nothing to install)
- No build step

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The suite covers the FIPS/RFC vectors above, CBC/ECB round-trips,
padding rejection, HMAC against the stdlib oracle, RSA encrypt/decrypt
and sign/verify round-trips (including tampered-message/signature
rejection), Miller-Rabin on known primes/composites, DH agreement on
both the small demo group and the full 2048-bit group, and CLI smoke
tests.

## CLI usage

```bash
# AES-128-CBC encrypt/decrypt (keys, IVs and data are hex)
python -m cryptolab aes encrypt --key 000102030405060708090a0b0c0d0e0f \
    --iv 00000000000000000000000000000000 --hex 00112233445566778899aabbccddeeff
python -m cryptolab aes decrypt --key 000102030405060708090a0b0c0d0e0f \
    --iv 00000000000000000000000000000000 --hex <ciphertext>
# ECB mode (for test-vector checking only — prefer CBC)
python -m cryptolab aes encrypt --mode ecb --key <32-hex-chars> --text "hello"

# SHA-256 of text or a file
python -m cryptolab sha256 --text "abc"
python -m cryptolab sha256 --file README.md

# HMAC-SHA256 (RFC 4231 test case 1)
python -m cryptolab hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --text "Hi There"

# RSA: generate a key pair, encrypt, decrypt, sign, verify
python -m cryptolab rsa genkey --bits 1024 --out key.json        # also writes key.json.pub.json
python -m cryptolab rsa encrypt --pubkey key.json.pub.json --text "hello"
python -m cryptolab rsa decrypt --key key.json --hex <ciphertext>
python -m cryptolab rsa sign --key key.json --text "sign me"
python -m cryptolab rsa verify --pubkey key.json.pub.json --signature <hex> --text "sign me"

# Diffie-Hellman: small-prime worked example, or the full group-14 exchange
python -m cryptolab dh demo
python -m cryptolab dh exchange

# Benchmark AES + SHA-256 throughput on a fixed buffer
python -m cryptolab bench
```

## Project layout

```
crypto-lab/
├── cryptolab/
│   ├── __init__.py    # public API
│   ├── __main__.py    # `python -m cryptolab` entry point
│   ├── aes.py         # AES-128 + ECB/CBC + PKCS#7
│   ├── sha256.py      # SHA-256
│   ├── hmac.py        # HMAC-SHA256
│   ├── rsa.py         # Miller-Rabin, RSA keygen/encrypt/sign
│   ├── dh.py          # Diffie-Hellman (RFC 3526 group 14)
│   └── cli.py         # argparse CLI
├── tests/
│   ├── test_aes.py
│   ├── test_sha256.py
│   ├── test_hmac.py
│   ├── test_rsa.py
│   ├── test_dh.py
│   └── test_cli.py
└── README.md
```

## License

MIT — see `LICENSE` if present. Learning material; no warranty of any kind.
