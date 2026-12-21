"""TLS connection + certificate chain retrieval.

Uses only the standard library. On Python 3.13+ it additionally reads the
peer chain via SSLSocket.get_unverified_chain(); on older versions chain
length falls back to 0 without failing the scan.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from .der import DerError, parse_certificate
from .models import ScanResult, Target


def scan(target: Target, timeout: float = 5.0, verify: bool = False) -> ScanResult:
    """Connect to a target, retrieve its leaf certificate and TLS version.

    Args:
        target: endpoint definition.
        timeout: socket timeout in seconds.
        verify: when True, use system trust store for the handshake. The
            default False lets us audit expired / self-signed certs, which is
            the whole point of an inventory tool. Trust is *evaluated* later
            by the checks module, not during transport.
    """
    result = ScanResult(target=target, scanned_at=datetime.now(timezone.utc))
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    sni = target.sni or target.host

    try:
        with socket.create_connection((target.host, target.port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                der = tls.getpeercert(binary_form=True)
                result.tls_version = tls.version()
                if not der:
                    result.error = "peer returned no certificate"
                    return result
                try:
                    result.cert = parse_certificate(der)
                except DerError as exc:
                    result.error = f"DER parse failed: {exc}"
                    return result
                get_chain = getattr(tls, "get_unverified_chain", None)
                if callable(get_chain):
                    result.chain_length = len(get_chain() or [])
    except (OSError, ssl.SSLError, ValueError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    return result
