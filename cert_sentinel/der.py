"""Minimal ASN.1 DER decoder for X.509 certificates.

Pure standard library. No cryptography / pyOpenSSL required.

The goal is not to be a complete ASN.1 implementation, but to extract the
fields an SRE actually needs during an incident: validity window, SANs,
issuer/subject, signature algorithm, key size and basic constraints.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress


class DerError(ValueError):
    """Raised when the certificate bytes are not the shape we expect."""


# --- ASN.1 universal tags -------------------------------------------------
T_BOOLEAN = 0x01
T_INTEGER = 0x02
T_BIT_STRING = 0x03
T_OCTET_STRING = 0x04
T_NULL = 0x05
T_OID = 0x06
T_UTF8 = 0x0C
T_SEQUENCE = 0x30
T_SET = 0x31
T_UTC_TIME = 0x17
T_GENERALIZED_TIME = 0x18

# --- Common Object Identifiers --------------------------------------------
OID_SAN = "2.5.29.17"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"

OID_RSA = "1.2.840.113549.1.1.1"
OID_EC = "1.2.840.10045.2.1"

SIG_ALGS = {
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}

EC_CURVE_BITS = {
    "1.2.840.10045.3.1.7": 256,   # prime256v1 / secp256r1
    "1.3.132.0.34": 384,          # secp384r1
    "1.3.132.0.35": 521,          # secp521r1
    "1.3.132.0.10": 256,          # secp256k1
}

NAME_LABELS = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
}

KU_FLAGS = [
    "digitalSignature", "nonRepudiation", "keyEncipherment",
    "dataEncipherment", "keyAgreement", "keyCertSign",
    "cRLSign", "encipherOnly", "decipherOnly",
]

EKU_NAMES = {
    "2.5.29.37.0": "anyExtendedKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
}


@dataclass
class ParsedCertificate:
    """Fields extracted from a DER-encoded X.509 certificate."""

    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    dns_names: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    signature_algorithm: str = "unknown"
    public_key_algorithm: str = "unknown"
    public_key_bits: int | None = None
    is_self_signed: bool = False
    san_present: bool = False
    key_usage: list[str] = field(default_factory=list)
    extended_key_usage: list[str] = field(default_factory=list)
    is_ca: bool | None = None


def read_tlv(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read one TLV triple. Returns (tag, value_bytes, next_offset)."""
    if offset + 2 > len(data):
        raise DerError("truncated TLV header")
    tag = data[offset]
    length_byte = data[offset + 1]
    pos = offset + 2
    if length_byte < 0x80:
        length = length_byte
    else:
        count = length_byte & 0x7F
        if count == 0:
            raise DerError("indefinite length is not valid DER")
        if pos + count > len(data):
            raise DerError("truncated length field")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DerError("TLV value exceeds buffer")
    return tag, data[pos:end], end


def iter_tlv(data: bytes):
    """Iterate over (tag, value) pairs in a concatenated DER buffer."""
    pos = 0
    while pos < len(data):
        tag, value, pos = read_tlv(data, pos)
        yield tag, value


def decode_oid(data: bytes) -> str:
    if not data:
        raise DerError("empty OID")
    arcs = [str(data[0] // 40), str(data[0] % 40)]
    acc = 0
    for byte in data[1:]:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(str(acc))
            acc = 0
    if acc:
        raise DerError("unterminated OID arc")
    return ".".join(arcs)


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.hex()


def parse_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii").strip()
    if tag == T_UTC_TIME:
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    elif tag == T_GENERALIZED_TIME:
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise DerError(f"unexpected time tag 0x{tag:02x}")
    month, day, hour, minute = (int(rest[i:i + 2]) for i in (0, 2, 4, 6))
    second = int(rest[8:10]) if len(rest) >= 10 and rest[8:10].isdigit() else 0
    # X.509 times are UTC. Make it explicit so comparisons with ``now``
    # elsewhere in the codebase never mix naive and aware datetimes.
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def parse_name(data: bytes) -> str:
    """Parse a Name (RDNSequence) into 'CN=...,O=...' form."""
    parts: list[str] = []
    for tag, rdn in iter_tlv(data):
        if tag != T_SET:
            continue
        for inner_tag, atv in iter_tlv(rdn):
            if inner_tag != T_SEQUENCE:
                continue
            fields = list(iter_tlv(atv))
            if len(fields) < 2:
                continue
            oid = decode_oid(fields[0][1])
            value = _decode_text(fields[1][1])
            label = NAME_LABELS.get(oid, oid)
            parts.append(f"{label}={value}")
    return ", ".join(parts)


def parse_algorithm(data: bytes) -> str:
    fields = list(iter_tlv(data))
    if not fields:
        return "unknown"
    return decode_oid(fields[0][1])


def _parse_spki(data: bytes) -> tuple[str, int | None]:
    """Return (algorithm name, key size in bits) from SubjectPublicKeyInfo."""
    fields = list(iter_tlv(data))
    if len(fields) < 2:
        return "unknown", None
    alg_tag, alg_value = fields[0]
    _, key_value = fields[1]
    if alg_tag != T_SEQUENCE:
        return "unknown", None

    alg_fields = list(iter_tlv(alg_value))
    if not alg_fields:
        return "unknown", None
    alg_oid = decode_oid(alg_fields[0][1])
    curve_oid = ""
    if len(alg_fields) > 1 and alg_fields[1][0] == T_OID:
        curve_oid = decode_oid(alg_fields[1][1])

    if alg_oid == OID_RSA:
        inner = key_value[1:]  # BIT STRING: skip the unused-bits byte
        try:
            tag, seq, _ = read_tlv(inner, 0)
            if tag == T_SEQUENCE:
                rsa_fields = list(iter_tlv(seq))
                if rsa_fields and rsa_fields[0][0] == T_INTEGER:
                    modulus = int.from_bytes(rsa_fields[0][1], "big")
                    return "RSA", modulus.bit_length()
        except DerError:
            pass
        return "RSA", None
    if alg_oid == OID_EC:
        return "ECDSA", EC_CURVE_BITS.get(curve_oid)
    return "unknown", None


def _parse_san(ext_value: bytes) -> tuple[list[str], list[str]]:
    """Decode subjectAltName. GeneralName uses context-specific tags."""
    dns_names: list[str] = []
    ips: list[str] = []
    try:
        _, seq, _ = read_tlv(ext_value, 0)
        for tag, value in iter_tlv(seq):
            if tag == 0x82:  # [2] dNSName, IA5String
                dns_names.append(value.decode("ascii", "replace"))
            elif tag == 0x87:  # [7] iPAddress, OCTET STRING
                try:
                    ips.append(str(ipaddress.ip_address(value)))
                except ValueError:
                    ips.append(value.hex())
    except DerError:
        pass
    return dns_names, ips


def _parse_key_usage(ext_value: bytes) -> list[str]:
    try:
        _, bits, _ = read_tlv(ext_value, 0)
        data = bits[1:]  # skip unused-bits byte
        if not data:
            return []
        value = int.from_bytes(data, "big")
        return [name for i, name in enumerate(KU_FLAGS) if value & (1 << (7 - i))]
    except DerError:
        return []


def _parse_eku(ext_value: bytes) -> list[str]:
    names: list[str] = []
    try:
        _, seq, _ = read_tlv(ext_value, 0)
        for tag, value in iter_tlv(seq):
            if tag == T_OID:
                oid = decode_oid(value)
                names.append(EKU_NAMES.get(oid, oid))
    except DerError:
        pass
    return names


def parse_certificate(der: bytes) -> ParsedCertificate:
    """Parse a DER-encoded X.509 certificate into the fields we care about."""
    result = ParsedCertificate()
    if not der:
        raise DerError("empty certificate")

    tag, cert, _ = read_tlv(der, 0)
    if tag != T_SEQUENCE:
        raise DerError("certificate is not a SEQUENCE")

    top = list(iter_tlv(cert))
    if len(top) < 3:
        raise DerError("certificate missing tbs/signature fields")
    _, tbs = top[0]
    _, sig_alg = top[1]

    sig_fields = list(iter_tlv(sig_alg))
    if sig_fields:
        sig_oid = decode_oid(sig_fields[0][1])
        result.signature_algorithm = SIG_ALGS.get(sig_oid, sig_oid)

    tbs_fields = list(iter_tlv(tbs))
    idx = 0
    # version [0] EXPLICIT is optional
    if tbs_fields and tbs_fields[0][0] == 0xA0:
        idx = 1
    if len(tbs_fields) < idx + 6:
        raise DerError("tbsCertificate has too few fields")

    _, serial = tbs_fields[idx]
    result.serial_number = serial.hex().upper().lstrip("0") or "0"

    _, issuer = tbs_fields[idx + 2]
    result.issuer = parse_name(issuer)

    _, validity = tbs_fields[idx + 3]
    time_fields = list(iter_tlv(validity))
    if len(time_fields) >= 2:
        result.not_before = parse_time(*time_fields[0])
        result.not_after = parse_time(*time_fields[1])

    _, subject = tbs_fields[idx + 4]
    result.subject = parse_name(subject)
    result.is_self_signed = result.subject == result.issuer

    _, spki = tbs_fields[idx + 5]
    result.public_key_algorithm, result.public_key_bits = _parse_spki(spki)

    # extensions [3] EXPLICIT, at the end of tbsCertificate
    for tag, value in tbs_fields[idx + 6:]:
        if tag != 0xA3:
            continue
        try:
            _, ext_seq, _ = read_tlv(value, 0)
        except DerError:
            continue
        for _, ext in iter_tlv(ext_seq):
            ext_fields = list(iter_tlv(ext))
            if len(ext_fields) < 2:
                continue
            oid = decode_oid(ext_fields[0][1])
            ext_value = ext_fields[-1][1]  # extnValue (OCTET STRING content)
            if oid == OID_SAN:
                result.san_present = True
                result.dns_names, result.ip_addresses = _parse_san(ext_value)
            elif oid == OID_BASIC_CONSTRAINTS:
                try:
                    _, bc_seq, _ = read_tlv(ext_value, 0)
                    bc_fields = list(iter_tlv(bc_seq))
                    result.is_ca = bool(
                        bc_fields and bc_fields[0][0] == T_BOOLEAN
                        and bc_fields[0][1] != b"\x00"
                    )
                except DerError:
                    pass
            elif oid == OID_KEY_USAGE:
                result.key_usage = _parse_key_usage(ext_value)
            elif oid == OID_EXT_KEY_USAGE:
                result.extended_key_usage = _parse_eku(ext_value)

    return result
