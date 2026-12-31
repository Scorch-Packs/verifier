"""SPEC §10.3.4 and §10.3.6 — the X.509 certificates an RFC 3161 token is checked against.

Read for what the specification asks of them and nothing more: the signed
``tbsCertificate`` bytes, the signature, the issuer and subject names as the
exact DER they are (§10.3.6 compares names byte for byte), the serial number,
the validity, the public key, and five extensions — basic constraints, key
usage, extended key usage, subject key identifier, subject alternative name —
with every other extension kept only as its OID and its critical flag, because
a critical extension this package does not process is a capability limit, and
a certificate that carries one is never used as though it did not.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field
from functools import cached_property
from typing import Dict, List, Optional, Tuple

from . import der
from .der import DerError, DerValue, Reading, TooManyValues
from .display import cut, shown
from .signatures import CURVES_BY_OID, EcPublicKey, RsaPublicKey, digest, ec_point_from_bytes

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
OID_SUBJECT_ALT_NAME = "2.5.29.17"

OID_KP_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"

#: §10.3.4 step 9: the extensions a certificate may mark critical and still be
#: used. Each is processed where it matters, or — subject alternative name —
#: concerns a name check this specification does not make.
CRITICAL_EXTENSIONS_PROCESSED = (
    OID_BASIC_CONSTRAINTS,
    OID_KEY_USAGE,
    OID_EXT_KEY_USAGE,
    OID_SUBJECT_ALT_NAME,
)

KEY_USAGE_DIGITAL_SIGNATURE = 0
KEY_USAGE_NON_REPUDIATION = 1
KEY_USAGE_KEY_CERT_SIGN = 5
#: RFC 5280 §4.2.1.3 names nine. A BIT STRING may be as long as the download, and a set of
#: every bit it asserts was nine hundred times its size.
KEY_USAGE_BITS = 9


class CertificateError(ValueError):
    """The bytes are not a certificate this module reads."""


@dataclass(frozen=True)
class AlgorithmIdentifier:
    oid: str
    #: The parameters' encoding, or None when absent.
    parameters: Optional[DerValue]

    def parameters_absent_or_null(self) -> bool:
        if self.parameters is None:
            return True
        return self.parameters.is_universal(der.TAG_NULL) and not self.parameters.content


def read_algorithm(value: DerValue, what: str) -> AlgorithmIdentifier:
    der.expect(value, der.TAG_SEQUENCE, what)
    parts = value.children()
    if not 1 <= len(parts) <= 2:
        raise DerError("%s has %d members" % (what, len(parts)))
    oid = der.oid_of(parts[0], what + ".algorithm")
    return AlgorithmIdentifier(oid, parts[1] if len(parts) == 2 else None)


@dataclass(frozen=True)
class Extension:
    oid: str
    critical: bool
    value: bytes


@dataclass
class PublicKey:
    #: "rsa", "ec", or "other" — a key §10.3.4 does not define.
    kind: str
    rsa: Optional[RsaPublicKey] = None
    ec: Optional[EcPublicKey] = None
    #: Why the key is "other", in words.
    unsupported: str = ""


@dataclass
class Certificate:
    der: bytes
    tbs: bytes
    signature_algorithm: AlgorithmIdentifier
    signature: bytes
    serial: int
    issuer: bytes
    subject: bytes
    not_before: int
    not_after: int
    public_key: PublicKey
    extensions: Dict[str, Extension] = field(default_factory=dict)
    basic_constraints: Optional[Tuple[bool, Optional[int]]] = None
    key_usage: Optional[frozenset] = None
    ext_key_usage: Optional[List[str]] = None
    subject_key_identifier: Optional[bytes] = None

    # A certificate can be as large as the download that carries it, and a path search
    # comes back to one a thousand times. So whatever reads the whole of it does so once.

    @cached_property
    def sha256(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @cached_property
    def _tbs_digests(self) -> Dict[str, bytes]:
        return {}

    def tbs_digest(self, name: str) -> bytes:
        """The digest its issuer signed, under the hash its signature algorithm names."""
        if name not in self._tbs_digests:
            self._tbs_digests[name] = digest(name, self.tbs)
        return self._tbs_digests[name]

    @property
    def self_issued(self) -> bool:
        return self.issuer == self.subject

    @cached_property
    def _subject_text(self) -> str:
        return describe_name(self.subject)

    def subject_text(self) -> str:
        return self._subject_text

    def unprocessed_critical(self) -> List[str]:
        return self._unprocessed_critical

    @cached_property
    def _unprocessed_critical(self) -> List[str]:
        return sorted(
            oid
            for oid, extension in self.extensions.items()
            if extension.critical and oid not in CRITICAL_EXTENSIONS_PROCESSED
        )


def _public_key(value: DerValue, reading: Reading) -> PublicKey:
    der.expect(value, der.TAG_SEQUENCE, "subjectPublicKeyInfo")
    parts = value.children()
    if len(parts) != 2:
        raise DerError("subjectPublicKeyInfo has %d members" % len(parts))
    algorithm = read_algorithm(parts[0], "subjectPublicKeyInfo.algorithm")
    unused, key_bytes = der.decode_bit_string(parts[1], "subjectPublicKey")
    if unused:
        raise DerError("subjectPublicKey has unused bits")
    if algorithm.oid == OID_RSA_ENCRYPTION:
        if not algorithm.parameters_absent_or_null():
            raise DerError("an rsaEncryption key carries parameters other than NULL")
        rsa_key = der.read_exactly_one(key_bytes, "RSAPublicKey", reading)
        der.expect(rsa_key, der.TAG_SEQUENCE, "RSAPublicKey")
        members = rsa_key.children()
        if len(members) != 2:
            raise DerError("RSAPublicKey has %d members" % len(members))
        n = der.decode_integer(members[0], "modulus")
        e = der.decode_integer(members[1], "publicExponent")
        if n <= 0 or e <= 0:
            raise DerError("an RSA key with a non-positive modulus or exponent")
        return PublicKey("rsa", rsa=RsaPublicKey(n, e))
    if algorithm.oid == OID_EC_PUBLIC_KEY:
        if algorithm.parameters is None or not algorithm.parameters.is_universal(der.TAG_OID):
            return PublicKey("other", unsupported="an EC key without a named curve")
        curve_oid = der.decode_oid(algorithm.parameters.content)
        curve = CURVES_BY_OID.get(curve_oid)
        if curve is None:
            return PublicKey("other", unsupported="an EC key on curve %s" % cut(curve_oid))
        try:
            x, y = ec_point_from_bytes(curve, key_bytes)
        except ValueError as exc:
            return PublicKey("other", unsupported="an EC key that is %s" % exc)
        return PublicKey("ec", ec=EcPublicKey(curve, x, y))
    return PublicKey("other", unsupported="a key of algorithm %s" % cut(algorithm.oid))


def _extensions(value: DerValue) -> Dict[str, Extension]:
    der.expect(value, der.TAG_SEQUENCE, "extensions")
    out: Dict[str, Extension] = {}
    items = value.children()
    if not items:
        raise DerError("an empty extensions list")
    for item in items:
        der.expect(item, der.TAG_SEQUENCE, "extension")
        parts = item.children()
        if not 2 <= len(parts) <= 3:
            raise DerError("an extension has %d members" % len(parts))
        oid = der.oid_of(parts[0], "extnID")
        critical = False
        if len(parts) == 3:
            # DER omits a DEFAULT FALSE; one encoded anyway is read, not refused —
            # it changes no meaning, and real certificates carry it (§10.3.2).
            critical = der.decode_boolean(parts[1], "critical")
        body = der.expect(parts[-1], der.TAG_OCTET_STRING, "extnValue").content
        if oid in out:
            raise DerError("extension %s appears twice (RFC 5280 §4.2)" % cut(oid))
        out[oid] = Extension(oid, critical, body)
    return out


def _decode_known(cert: Certificate, reading: Reading) -> None:
    extension = cert.extensions.get(OID_BASIC_CONSTRAINTS)
    if extension is not None:
        value = der.read_exactly_one(extension.value, "basicConstraints", reading)
        der.expect(value, der.TAG_SEQUENCE, "basicConstraints")
        parts = value.children()
        ca = False
        path_len: Optional[int] = None
        index = 0
        if index < len(parts) and parts[index].is_universal(der.TAG_BOOLEAN):
            # An explicit cA FALSE is the DEFAULT spelled out: read, not refused.
            ca = der.decode_boolean(parts[index], "cA")
            index += 1
        if index < len(parts):
            path_len = der.decode_integer(parts[index], "pathLenConstraint")
            if path_len < 0:
                raise DerError("a negative pathLenConstraint")
            index += 1
        if index != len(parts):
            raise DerError("basicConstraints has unexpected members")
        cert.basic_constraints = (ca, path_len)

    extension = cert.extensions.get(OID_KEY_USAGE)
    if extension is not None:
        value = der.read_exactly_one(extension.value, "keyUsage", reading)
        unused, bits = der.decode_bit_string(value, "keyUsage")
        asserted = set()
        for index in range(min(len(bits) * 8 - unused, KEY_USAGE_BITS)):
            if bits[index // 8] & (0x80 >> (index % 8)):
                asserted.add(index)
        cert.key_usage = frozenset(asserted)

    extension = cert.extensions.get(OID_EXT_KEY_USAGE)
    if extension is not None:
        value = der.read_exactly_one(extension.value, "extKeyUsage", reading)
        der.expect(value, der.TAG_SEQUENCE, "extKeyUsage")
        purposes = [der.oid_of(item, "KeyPurposeId") for item in value.children()]
        if not purposes:
            raise DerError("an empty extKeyUsage")
        cert.ext_key_usage = purposes

    extension = cert.extensions.get(OID_SUBJECT_KEY_IDENTIFIER)
    if extension is not None:
        value = der.read_exactly_one(extension.value, "subjectKeyIdentifier", reading)
        cert.subject_key_identifier = der.expect(
            value, der.TAG_OCTET_STRING, "subjectKeyIdentifier"
        ).content


def parse_certificate(data: bytes, reading: Optional[Reading] = None) -> Certificate:
    """RFC 5280 §4.1, strictly. Raises :class:`CertificateError`, and
    :class:`der.TooManyValues` where ``reading`` — its own, when none is given — ends."""
    reading = Reading() if reading is None else reading
    try:
        outer = der.read_exactly_one(data, "certificate", reading)
        der.expect(outer, der.TAG_SEQUENCE, "Certificate")
        parts = outer.children()
        if len(parts) != 3:
            raise DerError("a Certificate has %d members, not 3" % len(parts))
        tbs_value, algorithm_value, signature_value = parts
        der.expect(tbs_value, der.TAG_SEQUENCE, "tbsCertificate")
        signature_algorithm = read_algorithm(algorithm_value, "signatureAlgorithm")
        unused, signature = der.decode_bit_string(signature_value, "signatureValue")
        if unused:
            raise DerError("signatureValue has unused bits")

        fields = tbs_value.children()
        index = 0
        version = 0
        explicit, index = der.optional_context(fields, index, 0)
        if explicit is not None:
            inner = explicit.children()
            if len(inner) != 1:
                raise DerError("[0] version holds %d values" % len(inner))
            # A v1 spelled out is the DEFAULT, read like an explicit FALSE below.
            version = der.decode_integer(inner[0], "version")
        if version not in (0, 1, 2):
            raise DerError("certificate version %s" % shown(version + 1))
        if len(fields) < index + 6:
            raise DerError("tbsCertificate is too short")
        serial = der.decode_integer(fields[index], "serialNumber")
        inner_algorithm = read_algorithm(fields[index + 1], "tbsCertificate.signature")
        if inner_algorithm != signature_algorithm or fields[index + 1].encoded != algorithm_value.encoded:
            raise DerError(
                "tbsCertificate.signature is not signatureAlgorithm (RFC 5280 §4.1.1.2)"
            )
        issuer = der.expect(fields[index + 2], der.TAG_SEQUENCE, "issuer").encoded
        validity = der.expect(fields[index + 3], der.TAG_SEQUENCE, "validity").children()
        if len(validity) != 2:
            raise DerError("validity has %d members" % len(validity))
        not_before = der.decode_certificate_time(validity[0], "notBefore")
        not_after = der.decode_certificate_time(validity[1], "notAfter")
        subject = der.expect(fields[index + 4], der.TAG_SEQUENCE, "subject").encoded
        public_key = _public_key(fields[index + 5], reading)
        index += 6
        _, index = der.optional_context(fields, index, 1)
        _, index = der.optional_context(fields, index, 2)
        extensions: Dict[str, Extension] = {}
        explicit, index = der.optional_context(fields, index, 3)
        if explicit is not None:
            if version != 2:
                raise DerError("extensions in a certificate that is not v3")
            inner = explicit.children()
            if len(inner) != 1:
                raise DerError("[3] extensions holds %d values" % len(inner))
            extensions = _extensions(inner[0])
        if index != len(fields):
            raise DerError("tbsCertificate has %d unexpected trailing members" % (len(fields) - index))
        cert = Certificate(
            der=bytes(data),
            tbs=tbs_value.encoded,
            signature_algorithm=signature_algorithm,
            signature=signature,
            serial=serial,
            issuer=issuer,
            subject=subject,
            not_before=not_before,
            not_after=not_after,
            public_key=public_key,
            extensions=extensions,
        )
        _decode_known(cert, reading)
        return cert
    except DerError as exc:
        raise CertificateError(str(exc)) from exc


def split_concatenated(data: bytes, reading: Optional[Reading] = None) -> List[bytes]:
    """``certificateChain.der``: one or more DER values back to back (§10.2).

    Each element is returned as its own bytes; whether it reads as a
    certificate is the caller's question. Raises :class:`DerError` when the
    bytes are not a run of complete DER values.
    """
    if not data:
        raise DerError("an empty certificate chain")
    reading = Reading() if reading is None else reading
    out: List[bytes] = []
    offset = 0
    while offset < len(data):
        value, end = der.read_der(data, offset, reading)
        if not value.is_universal(der.TAG_SEQUENCE):
            raise DerError("an element of the chain is not a SEQUENCE")
        out.append(bytes(data[offset:end]))
        offset = end
    return out


# ---------------------------------------------------------------------------
# Names, for people
# ---------------------------------------------------------------------------

_ATTRIBUTE_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    "2.5.4.5": "serialNumber",
    "2.5.4.13": "description",
    "2.5.4.97": "organizationIdentifier",
}


def describe_name(encoded: bytes, limit: int = 160) -> str:
    """A readable rendering of a Name, for a report line only — never compared.

    Quoted, escaped and cut at ``limit`` characters overall, because a
    certificate is attacker-supplied text.
    """
    try:
        name = der.read_exactly_one(encoded, "Name")
        parts: List[str] = []
        for rdn in name.children():
            for attribute in rdn.children():
                members = attribute.children()
                label = der.decode_oid(members[0].content)
                label = _ATTRIBUTE_NAMES.get(label, label)
                text = members[1].content.decode("utf-8", "replace")
                parts.append("%s=%s" % (label, text))
    except (DerError, IndexError, TooManyValues):
        return "(a name this program could not render)"
    return shown(", ".join(parts), limit) if parts else "(empty name)"


def pem_certificates(text: bytes) -> List[bytes]:
    """The DER of every ``CERTIFICATE`` block in a PEM file, in order.

    Raises ValueError for a block that is not base64 or a file with no block.
    """
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    out: List[bytes] = []
    rest = text
    while True:
        start = rest.find(begin)
        if start < 0:
            break
        stop = rest.find(end, start)
        if stop < 0:
            raise ValueError("a BEGIN CERTIFICATE block with no END")
        body = b"".join(rest[start + len(begin):stop].split())
        try:
            out.append(base64.b64decode(body, validate=True))
        except (binascii.Error, ValueError) as exc:
            raise ValueError("a CERTIFICATE block that is not base64: %s" % exc) from exc
        rest = rest[stop + len(end):]
    if not out:
        raise ValueError("no -----BEGIN CERTIFICATE----- block")
    return out
