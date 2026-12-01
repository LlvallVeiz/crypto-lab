"""Command-line interface for crypto-lab.

Usage examples (run from the repository root)::

    python -m cryptolab aes encrypt --key 000102...0f --iv 00000000000000000000000000000000 \\
        --text 00112233445566778899aabbccddeeff
    python -m cryptolab sha256 --text "abc"
    python -m cryptolab sha256 --file README.md
    python -m cryptolab hmac --key 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b --text "Hi There"
    python -m cryptolab rsa genkey --bits 1024 --out key.json
    python -m cryptolab rsa encrypt --pubkey key.pub.json --text "hello"
    python -m cryptolab dh demo
    python -m cryptolab bench

All keys, IVs, plaintexts and ciphertexts on the command line are hex.
RSA keys are stored as JSON files holding the integer parameters.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .aes import decrypt_cbc, decrypt_ecb, encrypt_cbc, encrypt_ecb
from .dh import (
    GROUP_14_GENERATOR,
    GROUP_14_PRIME,
    demo_exchange,
    generate_private,
    public_value,
    shared_secret,
)
from .hmac import hmac_sha256_hex
from .rsa import (
    PrivateKey,
    PublicKey,
    decrypt,
    encrypt,
    generate_keypair,
    sign,
    verify,
)
from .sha256 import sha256_file, sha256_hex


def _hex_arg(value: str) -> bytes:
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not valid hex: {value!r}")


def _read_input(args: argparse.Namespace) -> bytes:
    """Read bytes from --text (UTF-8), --hex, or --file (exactly one)."""
    sources = [args.text is not None, args.hex is not None, args.file is not None]
    if sum(sources) != 1:
        raise SystemExit("provide exactly one of --text, --hex or --file")
    if args.text is not None:
        return args.text.encode("utf-8")
    if args.hex is not None:
        return bytes.fromhex(args.hex)
    with open(args.file, "rb") as fh:
        return fh.read()


def _load_public(path: str) -> PublicKey:
    with open(path, "r", encoding="utf-8") as fh:
        return PublicKey.from_dict(json.load(fh))


def _load_private(path: str) -> PrivateKey:
    with open(path, "r", encoding="utf-8") as fh:
        return PrivateKey.from_dict(json.load(fh))


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------

def cmd_aes(args: argparse.Namespace) -> int:
    key = _hex_arg(args.key)
    if len(key) != 16:
        print("error: AES-128 key must be 16 bytes (32 hex chars)", file=sys.stderr)
        return 2
    data = _read_input(args)
    if args.mode == "ecb":
        result = encrypt_ecb(data, key) if args.action == "encrypt" else decrypt_ecb(data, key)
    else:
        iv = _hex_arg(args.iv) if args.iv else os.urandom(16)
        if args.action == "encrypt":
            if args.iv is None:
                print(f"iv: {iv.hex()}")
            result = encrypt_cbc(data, key, iv)
        else:
            if args.iv is None:
                print("error: --iv is required to decrypt CBC", file=sys.stderr)
                return 2
            result = decrypt_cbc(data, key, iv)
    if args.out:
        with open(args.out, "wb") as fh:
            fh.write(result)
        print(f"wrote {len(result)} bytes to {args.out}")
    else:
        print(result.hex())
    return 0


def cmd_sha256(args: argparse.Namespace) -> int:
    if args.file:
        print(sha256_file(args.file).hex())
    else:
        print(sha256_hex(_read_input(args)))
    return 0


def cmd_hmac(args: argparse.Namespace) -> int:
    key = _hex_arg(args.key)
    print(hmac_sha256_hex(key, _read_input(args)))
    return 0


def cmd_rsa(args: argparse.Namespace) -> int:
    if args.rsa_action == "genkey":
        pair = generate_keypair(args.bits)
        pub_path = args.out + ".pub.json"
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(pair.private.to_dict(), fh, indent=2)
        with open(pub_path, "w", encoding="utf-8") as fh:
            json.dump(pair.public.to_dict(), fh, indent=2)
        print(f"private key: {args.out}")
        print(f"public key:  {pub_path}")
        print(f"modulus: {pair.bits} bits")
        return 0

    if args.rsa_action == "encrypt":
        result = encrypt(_read_input(args), _load_public(args.pubkey))
        print(result.hex())
        return 0
    if args.rsa_action == "decrypt":
        data = bytes.fromhex(args.hex) if args.hex else _read_input(args)
        # Textbook decryption returns the full modulus-length block;
        # strip the leading zero bytes that are not part of the message.
        print(decrypt(data, _load_private(args.key)).lstrip(b"\x00").decode("utf-8", "replace"))
        return 0
    if args.rsa_action == "sign":
        signature = sign(_read_input(args), _load_private(args.key))
        print(signature.hex())
        return 0
    if args.rsa_action == "verify":
        ok = verify(
            _read_input(args),
            bytes.fromhex(args.signature),
            _load_public(args.pubkey),
        )
        print("valid" if ok else "INVALID")
        return 0 if ok else 1
    raise AssertionError("unreachable rsa action")


def cmd_dh(args: argparse.Namespace) -> int:
    if args.dh_action == "demo":
        result = demo_exchange()
        print(f"p = {result['p']}, g = {result['g']}")
        print(f"Alice private a = {result['alice_private']}, public A = {result['alice_public']}")
        print(f"Bob   private b = {result['bob_private']}, public B = {result['bob_public']}")
        print(f"Alice secret = {result['alice_secret']}")
        print(f"Bob   secret = {result['bob_secret']}")
        print(f"agree: {result['agree']}")
        return 0
    # Full 2048-bit exchange.
    alice_priv = generate_private(GROUP_14_PRIME)
    bob_priv = generate_private(GROUP_14_PRIME)
    alice_pub = public_value(alice_priv, GROUP_14_PRIME, GROUP_14_GENERATOR)
    bob_pub = public_value(bob_priv, GROUP_14_PRIME, GROUP_14_GENERATOR)
    alice_secret = shared_secret(alice_priv, bob_pub, GROUP_14_PRIME)
    bob_secret = shared_secret(bob_priv, alice_pub, GROUP_14_PRIME)
    print("RFC 3526 group 14 (2048-bit MODP) exchange")
    print(f"Alice public: {alice_pub:x}")
    print(f"Bob   public: {bob_pub:x}")
    print(f"shared secret agrees: {alice_secret == bob_secret}")
    print(f"shared secret (sha256 of secret, hex): "
          f"{sha256_hex(alice_secret.to_bytes(256, 'big'))}")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    size = args.size
    data = os.urandom(size)
    key = bytes(range(16))
    iv = bytes(16)

    start = time.perf_counter()
    for _ in range(args.rounds):
        encrypt_cbc(data, key, iv)
    elapsed = time.perf_counter() - start
    print(f"AES-128-CBC encrypt: {size * args.rounds / elapsed / 1e6:.2f} MB/s "
          f"({args.rounds} x {size} bytes in {elapsed:.2f}s)")

    start = time.perf_counter()
    for _ in range(args.rounds):
        sha256_hex(data)
    elapsed = time.perf_counter() - start
    print(f"SHA-256:             {size * args.rounds / elapsed / 1e6:.2f} MB/s "
          f"({args.rounds} x {size} bytes in {elapsed:.2f}s)")
    return 0


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def _input_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("input (exactly one)")
    group.add_argument("--text", help="input as UTF-8 text")
    group.add_argument("--hex", help="input as hex")
    group.add_argument("--file", help="input from a file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptolab",
        description="Cryptography lab: AES, SHA-256, HMAC, RSA and "
                    "Diffie-Hellman implemented from scratch (educational).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_aes = sub.add_parser("aes", help="AES-128 encrypt/decrypt (ECB/CBC)")
    p_aes.add_argument("action", choices=["encrypt", "decrypt"])
    p_aes.add_argument("--key", required=True, help="16-byte key as hex")
    p_aes.add_argument("--mode", choices=["ecb", "cbc"], default="cbc")
    p_aes.add_argument("--iv", help="16-byte IV as hex (CBC; random if omitted on encrypt)")
    p_aes.add_argument("--out", help="write output to a file instead of stdout")
    _input_args(p_aes)
    p_aes.set_defaults(func=cmd_aes)

    p_sha = sub.add_parser("sha256", help="SHA-256 hash")
    _input_args(p_sha)
    p_sha.set_defaults(func=cmd_sha256)

    p_hmac = sub.add_parser("hmac", help="HMAC-SHA256")
    p_hmac.add_argument("--key", required=True, help="key as hex")
    _input_args(p_hmac)
    p_hmac.set_defaults(func=cmd_hmac)

    p_rsa = sub.add_parser("rsa", help="RSA key generation, encryption, signing")
    rsa_sub = p_rsa.add_subparsers(dest="rsa_action", required=True)
    p_gen = rsa_sub.add_parser("genkey", help="generate a key pair")
    p_gen.add_argument("--bits", type=int, default=1024, help="modulus size in bits")
    p_gen.add_argument("--out", required=True, help="private key JSON output path")
    p_enc = rsa_sub.add_parser("encrypt", help="encrypt with a public key")
    p_enc.add_argument("--pubkey", required=True)
    _input_args(p_enc)
    p_dec = rsa_sub.add_parser("decrypt", help="decrypt with a private key")
    p_dec.add_argument("--key", required=True, help="private key JSON path")
    _input_args(p_dec)
    p_sign = rsa_sub.add_parser("sign", help="sign with a private key")
    p_sign.add_argument("--key", required=True, help="private key JSON path")
    _input_args(p_sign)
    p_ver = rsa_sub.add_parser("verify", help="verify a signature")
    p_ver.add_argument("--pubkey", required=True)
    p_ver.add_argument("--signature", required=True, help="signature as hex")
    _input_args(p_ver)
    p_rsa.set_defaults(func=cmd_rsa)

    p_dh = sub.add_parser("dh", help="Diffie-Hellman key exchange")
    dh_sub = p_dh.add_subparsers(dest="dh_action", required=True)
    dh_sub.add_parser("demo", help="small-prime worked example (p=23, g=5)")
    dh_sub.add_parser("exchange", help="full RFC 3526 group 14 exchange")
    p_dh.set_defaults(func=cmd_dh)

    p_bench = sub.add_parser("bench", help="throughput benchmark (AES + SHA-256)")
    p_bench.add_argument("--size", type=int, default=65536, help="buffer size in bytes")
    p_bench.add_argument("--rounds", type=int, default=20, help="repetitions")
    p_bench.set_defaults(func=cmd_bench)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
