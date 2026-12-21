"""Domain models shared across the scanner, checks and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .der import ParsedCertificate


@dataclass
class Target:
    """A single TLS endpoint to audit."""

    name: str
    host: str
    port: int = 443
    # Server Name Indication: defaults to host. Override when probing by IP.
    sni: str | None = None
    # Hostname that must appear in the certificate SAN, defaults to sni/host.
    expect_name: str | None = None
    group: str = "default"
    critical: bool = False


@dataclass
class Finding:
    """One check result."""

    code: str
    severity: str  # PASS | INFO | WARN | FAIL
    message: str


@dataclass
class ScanResult:
    """Everything we learned about one target."""

    target: Target
    scanned_at: datetime
    cert: ParsedCertificate | None = None
    tls_version: str | None = None
    chain_length: int = 0
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def worst_severity(self) -> str:
        order = {"PASS": 0, "INFO": 1, "WARN": 2, "FAIL": 3}
        if self.error:
            return "FAIL"
        return max(
            (f.severity for f in self.findings),
            key=lambda s: order.get(s, 0),
            default="INFO",
        )
