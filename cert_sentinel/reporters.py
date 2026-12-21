"""Output adapters: human table, JSON and Prometheus exposition format."""

from __future__ import annotations

import json
from typing import Iterable

from .models import ScanResult

SEVERITY_MARK = {"PASS": "OK", "INFO": "..", "WARN": "!!", "FAIL": "XX"}


def render_table(results: Iterable[ScanResult]) -> str:
    rows = list(results)
    header = f"{'状态':<6} {'目标':<24} {'到期':<12} {'剩余':>7}  关键问题"
    lines = [header, "-" * len(header) * 2]
    for r in rows:
        days = ""
        expire = "-"
        if r.cert and r.cert.not_after:
            expire = r.cert.not_after.strftime("%Y-%m-%d")
        for f in r.findings:
            if f.code in ("EXPIRED", "EXPIRING_CRITICAL", "EXPIRING_SOON", "VALIDITY_OK"):
                days = f.message
        problems = "; ".join(
            f.message for f in r.findings if f.severity in ("WARN", "FAIL")
        ) or "-"
        lines.append(
            f"{SEVERITY_MARK.get(r.worst_severity, '??'):<6} "
            f"{r.target.name[:24]:<24} {expire:<12} {days:>7}  {problems[:60]}"
        )
    return "\n".join(lines)


def render_json(results: Iterable[ScanResult]) -> str:
    payload = []
    for r in results:
        cert = r.cert
        payload.append(
            {
                "target": {
                    "name": r.target.name,
                    "host": r.target.host,
                    "port": r.target.port,
                    "group": r.target.group,
                    "critical": r.target.critical,
                },
                "scanned_at": r.scanned_at.isoformat(),
                "tls_version": r.tls_version,
                "chain_length": r.chain_length,
                "severity": r.worst_severity,
                "error": r.error,
                "certificate": {
                    "subject": cert.subject if cert else None,
                    "issuer": cert.issuer if cert else None,
                    "serial": cert.serial_number if cert else None,
                    "not_before": cert.not_before.isoformat() if cert and cert.not_before else None,
                    "not_after": cert.not_after.isoformat() if cert and cert.not_after else None,
                    "dns_names": cert.dns_names if cert else [],
                    "signature_algorithm": cert.signature_algorithm if cert else None,
                    "public_key": (
                        f"{cert.public_key_algorithm} {cert.public_key_bits}"
                        if cert and cert.public_key_bits else None
                    ),
                } if cert else None,
                "findings": [
                    {"code": f.code, "severity": f.severity, "message": f.message}
                    for f in r.findings
                ],
            }
        )
    return json.dumps(payload, ensure_ascii=False, indent=2)


def render_prometheus(results: Iterable[ScanResult]) -> str:
    """Emit metrics scrapeable by Prometheus / VictoriaMetrics."""
    lines = [
        "# HELP cert_sentinel_days_left Days until certificate expiry.",
        "# TYPE cert_sentinel_days_left gauge",
        "# HELP cert_sentinel_severity Worst finding severity (0=PASS..3=FAIL).",
        "# TYPE cert_sentinel_severity gauge",
    ]
    sev_num = {"PASS": 0, "INFO": 1, "WARN": 2, "FAIL": 3}
    for r in results:
        labels = (
            f'target="{r.target.name}",group="{r.target.group}",'
            f'host="{r.target.host}",port="{r.target.port}"'
        )
        if r.cert and r.cert.not_after:
            from datetime import datetime, timezone
            days = (r.cert.not_after - datetime.now(timezone.utc)).total_seconds() / 86400
            lines.append(f"cert_sentinel_days_left{{{labels}}} {days:.2f}")
        lines.append(
            f"cert_sentinel_severity{{{labels}}} {sev_num.get(r.worst_severity, 3)}"
        )
    return "\n".join(lines)
