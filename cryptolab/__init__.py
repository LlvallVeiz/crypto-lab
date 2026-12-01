"""crypto-lab: AES, SHA-256, HMAC, RSA and Diffie-Hellman from scratch.

Educational implementations in pure Python (standard library only).
Do NOT use in production -- use ``hashlib``, ``hmac`` and ``cryptography``.
"""

from .aes import decrypt_cbc, decrypt_ecb, encrypt_cbc, encrypt_ecb
from .dh import demo_exchange
from .hmac import hmac_sha256
from .rsa import decrypt, encrypt, generate_keypair, sign, verify
from .sha256 import sha256

__version__ = "0.1.0"

__all__ = [
    "sha256",
    "hmac_sha256",
    "encrypt_ecb",
    "decrypt_ecb",
    "encrypt_cbc",
    "decrypt_cbc",
    "encrypt",
    "decrypt",
    "sign",
    "verify",
    "generate_keypair",
    "demo_exchange",
]
