"""Tests for the DER decoder, using a certificate generated at import time."""

from __future__ import annotations

import base64
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
import unittest

from cert_sentinel.der import DerError, parse_certificate, read_tlv, decode_oid


def _make_cert(days_valid: int = 10, bits: int = 2048) -> bytes:
    """Generate a self-signed cert with openssl (available on CI runners)."""
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "k.pem"
        crt = Path(tmp) / "c.der"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa", f"-pkeyopt", f"rsa_keygen_bits:{bits}",
             "-keyout", str(key), "-out", str(crt), "-outform", "DER",
             "-days", str(days_valid), "-nodes", "-subj", "/CN=test.example.com/O=Sentinel",
             "-addext", "subjectAltName=DNS:test.example.com,DNS:www.example.com,IP:127.0.0.1"],
            check=True, capture_output=True,
        )
        return crt.read_bytes()


class DerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.der = _make_cert()

    def test_read_tlv(self):
        tag, value, nxt = read_tlv(b"\x30\x03\x02\x01\x05rest")
        self.assertEqual(tag, 0x30)
        self.assertEqual(value, b"\x02\x01\x05")
        self.assertEqual(nxt, 5)

    def test_decode_oid(self):
        self.assertEqual(decode_oid(bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])),
                         "1.2.840.113549.1.1.11")

    def test_parse_fields(self):
        cert = parse_certificate(self.der)
        self.assertIn("CN=test.example.com", cert.subject)
        self.assertEqual(cert.issuer, cert.subject)
        self.assertTrue(cert.is_self_signed)
        self.assertIn("test.example.com", cert.dns_names)
        self.assertIn("www.example.com", cert.dns_names)
        self.assertIn("127.0.0.1", cert.ip_addresses)
        self.assertTrue(cert.san_present)
        self.assertEqual(cert.public_key_algorithm, "RSA")
        self.assertEqual(cert.public_key_bits, 2048)
        self.assertIn("sha256", cert.signature_algorithm.lower())
        self.assertIsInstance(cert.not_after, datetime)
        self.assertGreater(cert.not_after, datetime.now(timezone.utc))

    def test_weak_key_detected(self):
        cert = parse_certificate(_make_cert(bits=1024))
        self.assertEqual(cert.public_key_bits, 1024)

    def test_bad_input(self):
        with self.assertRaises(DerError):
            parse_certificate(b"\x30\x00")


if __name__ == "__main__":
    unittest.main()
