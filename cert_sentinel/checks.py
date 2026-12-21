"""Rule engine: turn a parsed certificate into actionable findings.

Rules are intentionally explicit and data-driven so new policies can be
added without touching the reporter or CLI.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress

from .models import Finding, ScanResult

# Severity thresholds, in days before expiry.
DEFAULT_WARN_DAYS = 30
DEFAULT_FAIL_DAYS = 7
MIN_KEY_BITS = 2048
WEAK_SIGNATURES = ("sha1", "md5")


def _host_matches(name: str, cert, expected: str) -> bool:
    """RFC 6125-ish hostname check: SAN first, CN only as fallback."""
    candidates = list(cert.dns_names) + list(cert.ip_addresses)
    if not candidates and cert.subject:
        cn = next(
            (p.split("=", 1)[1] for p in cert.subject.split(", ") if p.startswith("CN=")),
            "",
        )
        candidates = [cn]
    expected = expected.strip().rstrip(".")
    try:
        ipaddress.ip_address(expected)
        return expected in cert.ip_addresses
    except ValueError:
        pass
    expected_l = expected.lower()
    for candidate in candidates:
        c = candidate.lower().rstrip(".")
        if c == expected_l:
            return True
        # Wildcard only matches exactly one left-most label.
        if c.startswith("*.") and not c[2:].startswith("*"):
            suffix = c[1:]  # ".example.com"
            if expected_l.endswith(suffix) and expected_l.count(".") == c.count("."):
                return True
    return False


def evaluate(
    result: ScanResult,
    *,
    warn_days: int = DEFAULT_WARN_DAYS,
    fail_days: int = DEFAULT_FAIL_DAYS,
    min_key_bits: int = MIN_KEY_BITS,
    now: datetime | None = None,
) -> ScanResult:
    """Populate ``result.findings`` in place and return the same object."""
    now = now or datetime.now(timezone.utc)
    target = result.target

    if result.error or result.cert is None:
        result.findings.append(Finding("CONNECT_FAIL", "FAIL", result.error or "no certificate"))
        return result

    cert = result.cert
    findings: list[Finding] = []

    # 1. Validity window ---------------------------------------------------
    if cert.not_after:
        days = (cert.not_after - now).total_seconds() / 86400
        if days < 0:
            findings.append(Finding("EXPIRED", "FAIL", f"已过期 {-days:.0f} 天"))
        elif days <= fail_days:
            findings.append(Finding("EXPIRING_CRITICAL", "FAIL", f"仅剩 {days:.1f} 天"))
        elif days <= warn_days:
            findings.append(Finding("EXPIRING_SOON", "WARN", f"剩余 {days:.1f} 天"))
        else:
            findings.append(Finding("VALIDITY_OK", "PASS", f"剩余 {days:.0f} 天"))
    else:
        findings.append(Finding("NO_NOT_AFTER", "WARN", "无法解析有效期"))

    if cert.not_before and cert.not_before > now:
        findings.append(Finding("NOT_YET_VALID", "FAIL", "证书尚未生效"))

    # 2. Hostname / SAN ----------------------------------------------------
    expected = target.expect_name or target.sni or target.host
    if cert.san_present:
        if _host_matches(expected, cert, expected):
            findings.append(Finding("SAN_MATCH", "PASS", f" SAN 覆盖 {expected}"))
        else:
            findings.append(Finding("SAN_MISMATCH", "FAIL", f" SAN 不匹配 {expected}"))
    else:
        findings.append(Finding("NO_SAN", "WARN", "缺少 subjectAltName 扩展"))

    # 3. Trust signals -----------------------------------------------------
    if cert.is_self_signed:
        findings.append(Finding("SELF_SIGNED", "WARN", "自签名证书"))

    # 4. Crypto strength ---------------------------------------------------
    if any(w in cert.signature_algorithm.lower() for w in WEAK_SIGNATURES):
        findings.append(Finding("WEAK_SIGNATURE", "FAIL", cert.signature_algorithm))
    else:
        findings.append(Finding("SIGNATURE_OK", "PASS", cert.signature_algorithm))

    bits = cert.public_key_bits
    if bits is not None and bits < min_key_bits:
        findings.append(Finding("WEAK_KEY", "FAIL", f"{cert.public_key_algorithm} {bits} bit"))
    elif bits is not None:
        findings.append(Finding("KEY_OK", "PASS", f"{cert.public_key_algorithm} {bits} bit"))

    # 5. Operational context ----------------------------------------------
    if target.critical and result.chain_length <= 1:
        findings.append(Finding("CHAIN_SHORT", "WARN", "关键节点但未收到完整链"))

    tls = result.tls_version or ""
    if tls in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding("OLD_TLS", "FAIL", f"协商到旧协议 {tls}"))
    elif tls:
        findings.append(Finding("TLS_OK", "PASS", tls))

    result.findings = findings
    return result
