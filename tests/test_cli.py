"""Smoke tests for the ``python -m cryptolab`` command-line interface."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PYTHON = sys.executable


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PYTHON, "-m", "cryptolab", *args],
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestCliSha256(unittest.TestCase):
    def test_sha256_text(self):
        proc = run_cli("sha256", "--text", "abc")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_sha256_file(self):
        with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
            fh.write(b"abc")
            path = fh.name
        proc = run_cli("sha256", "--file", path)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.startswith("ba7816bf"))


class TestCliAes(unittest.TestCase):
    KEY = "000102030405060708090a0b0c0d0e0f"
    PLAINTEXT_HEX = "00112233445566778899aabbccddeeff"

    def test_aes_cbc_round_trip(self):
        enc = run_cli(
            "aes", "encrypt", "--key", self.KEY, "--mode", "cbc",
            "--iv", "00000000000000000000000000000000",
            "--hex", self.PLAINTEXT_HEX,
        )
        self.assertEqual(enc.returncode, 0, enc.stderr)
        ciphertext = enc.stdout.strip()
        dec = run_cli(
            "aes", "decrypt", "--key", self.KEY, "--mode", "cbc",
            "--iv", "00000000000000000000000000000000",
            "--hex", ciphertext,
        )
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertEqual(dec.stdout.strip(), self.PLAINTEXT_HEX)

    def test_aes_ecb_round_trip(self):
        enc = run_cli("aes", "encrypt", "--key", self.KEY, "--mode", "ecb",
                      "--text", "hello aes")
        self.assertEqual(enc.returncode, 0, enc.stderr)
        dec = run_cli("aes", "decrypt", "--key", self.KEY, "--mode", "ecb",
                      "--hex", enc.stdout.strip())
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertEqual(dec.stdout.strip(), b"hello aes".hex())

    def test_aes_bad_key_rejected(self):
        proc = run_cli("aes", "encrypt", "--key", "abcd", "--text", "x")
        self.assertNotEqual(proc.returncode, 0)


class TestCliHmac(unittest.TestCase):
    def test_hmac_rfc4231_case_1(self):
        proc = run_cli(
            "hmac", "--key", "0b" * 20, "--text", "Hi There",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            proc.stdout.strip(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        )


class TestCliDh(unittest.TestCase):
    def test_dh_demo(self):
        proc = run_cli("dh", "demo")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("agree: True", proc.stdout)
        self.assertIn("Alice secret = 2", proc.stdout)


class TestCliRsa(unittest.TestCase):
    def test_genkey_encrypt_decrypt_sign_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = str(Path(tmp) / "key.json")
            gen = run_cli("rsa", "genkey", "--bits", "512", "--out", key_path)
            self.assertEqual(gen.returncode, 0, gen.stderr)
            self.assertTrue(Path(key_path).exists())
            pub_path = key_path + ".pub.json"
            self.assertTrue(Path(pub_path).exists())
            with open(pub_path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["e"], 65537)

            enc = run_cli("rsa", "encrypt", "--pubkey", pub_path, "--text", "hello rsa")
            self.assertEqual(enc.returncode, 0, enc.stderr)
            dec = run_cli("rsa", "decrypt", "--key", key_path, "--hex", enc.stdout.strip())
            self.assertEqual(dec.returncode, 0, dec.stderr)
            self.assertEqual(dec.stdout.strip(), "hello rsa")

            sig = run_cli("rsa", "sign", "--key", key_path, "--text", "sign me")
            self.assertEqual(sig.returncode, 0, sig.stderr)
            ver = run_cli("rsa", "verify", "--pubkey", pub_path,
                          "--signature", sig.stdout.strip(), "--text", "sign me")
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertIn("valid", ver.stdout)
            bad = run_cli("rsa", "verify", "--pubkey", pub_path,
                          "--signature", sig.stdout.strip(), "--text", "tampered")
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("INVALID", bad.stdout)


class TestCliBench(unittest.TestCase):
    def test_bench_runs(self):
        proc = run_cli("bench", "--size", "1024", "--rounds", "2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("AES-128-CBC", proc.stdout)
        self.assertIn("SHA-256", proc.stdout)


if __name__ == "__main__":
    unittest.main()
