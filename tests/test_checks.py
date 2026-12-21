"""Tests for the policy engine: hostname matching and expiry severities."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from cert_sentinel.der import ParsedCertificate
from cert_sentinel.models import ScanResult, Target
from cert_sentinel.checks import evaluate


def _result(**cert_kwargs) -> ScanResult:
    defaults = dict(
        subject="CN=example.com",
        issuer="CN=Some CA",
        signature_algorithm="sha256WithRSA",
        public_key_algorithm="RSA",
        public_key_bits=2048,
        san_present=True,
        dns_names=["example.com", "*.wild.example.com"],
        not_before=datetime.now(timezone.utc) - timedelta(days=90),
        not_after=datetime.now(timezone.utc) + timedelta(days=90),
    )
    defaults.update(cert_kwargs)
    cert = ParsedCertificate(**defaults)
    return ScanResult(
        target=Target(name="t", host="1.2.3.4", expect_name="example.com"),
        scanned_at=datetime.now(timezone.utc),
        cert=cert,
        tls_version="TLSv1.3",
    )


class CheckTests(unittest.TestCase):
    def codes(self, r):
        return {f.code for f in r.findings}

    def test_healthy(self):
        r = evaluate(_result())
        self.assertEqual(r.worst_severity, "PASS")
        self.assertIn("SAN_MATCH", self.codes(r))

    def test_expired(self):
        r = _result(not_after=datetime.now(timezone.utc) - timedelta(days=1))
        evaluate(r)
        self.assertIn("EXPIRED", self.codes(r))
        self.assertEqual(r.worst_severity, "FAIL")

    def test_expiring_critical(self):
        r = _result(not_after=datetime.now(timezone.utc) + timedelta(days=3))
        evaluate(r)
        self.assertIn("EXPIRING_CRITICAL", self.codes(r))

    def test_expiring_warn(self):
        r = _result(not_after=datetime.now(timezone.utc) + timedelta(days=20))
        evaluate(r)
        self.assertIn("EXPIRING_SOON", self.codes(r))
        self.assertEqual(r.worst_severity, "WARN")

    def test_san_mismatch(self):
        r = _result()
        r.target.expect_name = "other.com"
        evaluate(r)
        self.assertIn("SAN_MISMATCH", self.codes(r))
        self.assertEqual(r.worst_severity, "FAIL")

    def test_wildcard_match(self):
        r = _result()
        r.target.expect_name = "api.wild.example.com"
        evaluate(r)
        self.assertIn("SAN_MATCH", self.codes(r))

    def test_wildcard_does_not_match_two_labels(self):
        r = _result()
        r.target.expect_name = "a.b.wild.example.com"
        evaluate(r)
        self.assertIn("SAN_MISMATCH", self.codes(r))

    def test_weak_signature_and_key(self):
        r = _result(signature_algorithm="sha1WithRSA", public_key_bits=1024)
        evaluate(r)
        self.assertIn("WEAK_SIGNATURE", self.codes(r))
        self.assertIn("WEAK_KEY", self.codes(r))

    def test_connect_error(self):
        r = ScanResult(target=Target(name="t", host="x"), scanned_at=datetime.now(timezone.utc),
                       error="Connection refused")
        evaluate(r)
        self.assertEqual(r.worst_severity, "FAIL")


if __name__ == "__main__":
    unittest.main()
