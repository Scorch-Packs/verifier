"""SPEC §10.3 — an RFC 3161 anchor, and whether it is an external confirmation.

§10.3.1's twelve checks, asked in its order of a row the publisher marks
``confirmed``; the first that fails decides the anchor's outcome, and nothing
after it is asked, because a signature that does not verify leaves every claim
inside the token unauthenticated and comparing them would only describe the
forgery. Check 11's availability is the one exception, as in §10.3.5.

    1   the row's own fields            availability (no proof) / integrity
    2   a TimeStampToken, read          integrity / capability (version, extension)
    3   the imprint, and the entry      integrity
    4   the algorithms                  capability / integrity (two hashes named)
    5   the signer's certificate        availability / capability / integrity
    6   the signature                   integrity
    7   the signed content digest       integrity
    8   the ESS binding                 integrity / capability (its hash)
    9   the signer's purpose, validity  integrity / capability (critical extension)
    10  confirmedAt                     integrity
    11  not before its entry            integrity / availability (not run)
    12  a chain to a supplied root      a note when it fails / capability (or the bound)

**What this module will not do, by construction.** It takes a trust root from
one place: the ``TrustRoots`` its caller built from the reader's explicit input
(§10.3.6). It never reads the operating system's store, and a certificate the
token or the bundle carries — self-signed or not — is a candidate on a path,
never the end of one. With no root supplied, no anchor is confirmed. An anchor
whose chain reaches no supplied root is *untrusted*: a note, never integrity —
"this authority is not one you have told this verifier to trust", never "this
timestamp is invalid".
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import heapq
import itertools
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Dict, List, Optional, Sequence, Tuple

from . import der, signatures, x509
from .der import DerError, DerValue, Reading, TooManyValues
from .display import cut, shown, shown_list, shown_path
from .report import Finding, Kind, UsageError
from .x509 import Certificate, CertificateError

# ---------------------------------------------------------------------------
# Object identifiers
# ---------------------------------------------------------------------------

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_ID_DATA = "1.2.840.113549.1.7.1"
OID_ID_CT_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_ATTR_SIGNING_CERTIFICATE = "1.2.840.113549.1.9.16.2.12"
OID_ATTR_SIGNING_CERTIFICATE_V2 = "1.2.840.113549.1.9.16.2.47"

OID_SHA256 = signatures.OID_SHA256

#: §10.3.4 step 4: signature algorithms, by OID, to (family, the hash they name
#: or None when the digestAlgorithm supplies it).
SIGNATURE_ALGORITHMS: Dict[str, Tuple[str, Optional[str]]] = {
    "1.2.840.113549.1.1.1": ("rsa", None),
    "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"),
    "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    "1.2.840.10045.4.3.2": ("ec", "sha256"),
    "1.2.840.10045.4.3.3": ("ec", "sha384"),
    "1.2.840.10045.4.3.4": ("ec", "sha512"),
}

#: §10.3.6: a certificate's own signature names its hash, so ``rsaEncryption``
#: alone is not one of these.
CERTIFICATE_SIGNATURE_ALGORITHMS = {
    oid: spec for oid, spec in SIGNATURE_ALGORITHMS.items() if spec[1] is not None
}


def _parameters_defined(family: str, algorithm: x509.AlgorithmIdentifier) -> bool:
    """§10.3.4's table: RSASSA-PKCS1-v1_5's parameters NULL or absent (RFC 4055
    §5), ECDSA's absent (RFC 5758 §3.2). An identifier the table lists, with
    other parameters, is one it does not define."""
    if family == "ec":
        return algorithm.parameters is None
    return algorithm.parameters_absent_or_null()

#: §10.3.6: at most eight certificates on a path, the trust root included.
MAX_PATH = 8

#: §10.3.6: the work each of the two passes of one anchor's path search may do — a certificate visited at
#: a depth, or an issuer's signature checked — before it stops, as capability.
#: An honest chain takes a handful. Material whose certificates all name one
#: another took time factorial in their number before the search remembered
#: what it had tried; remembering makes it quadratic, and this bounds that.
MAX_PATH_WORK = 1024

#: And how many candidates it may look at, checked or not: passing one over takes no
#: step, and a crowd of one name is met again at every certificate that names it. A
#: search that took a step to ask about every one it met would look at fewer than this in
#: :data:`MAX_PATH_WORK` steps: each is on the path, at most eight to a visit, or is in a
#: pair already asked about, which is met again at most once for each depth.
MAX_PATH_LOOKS = 16 * MAX_PATH_WORK

#: §10.3.6: and what its RSA checks may cost together (:func:`signatures.rsa_check_cost`),
#: because a step is not a cost: a thousand checks under the largest keys §10.3.4
#: defines are minutes, where a thousand under ordinary ones are a second.
#: Sixteen of the dearest check there is — a path has at most seven — so what
#: stops the search is never the size of an honest path's keys; and at 4,096 bits
#: and exponent 65537, or below, the count of steps is reached first. An ECDSA
#: check's cost is its curve's, not its author's, and the count bounds it.
MAX_PATH_RSA_COST = 16 * signatures.RSA_MAX_CHECK_COST

#: A check no dearer than this is an ordinary one: the steps run out before any number
#: of them reaches the cost bound. 4,096 bits and exponent 65537 is well inside it.
ORDINARY_RSA_COST = MAX_PATH_RSA_COST // MAX_PATH_WORK

#: §10.3.9 (1.26): what one step, and one candidate looked at, count for in the work of a
#: whole run, in :func:`signatures.rsa_check_cost`'s unit: about what they were measured to
#: take. A signature check counts for its own cost besides (:func:`_check_cost`).
STEP_COST = 10 ** 7
LOOK_COST = 2 * 10 ** 6

#: §10.3.9: what every anchor may cost whatever the others did: four checks of the dearest
#: ECDSA key there is — the token's own signature and a path of three more — and 64 steps.
#: Eight checks under RSA keys of 8,192 bits and exponent 65537 are inside it too, so an
#: honest anchor lives on it and no other anchor can take it away. It is what makes the
#: time a run takes follow its size.
ANCHOR_ALLOWANCE = 4 * signatures.ECDSA_MAX_CHECK_COST + 64 * STEP_COST

#: §10.3.9: and what all the anchors of one run may cost together beyond that: 256 of the
#: dearest checks §10.3.4 defines, some forty seconds where they were measured.
MAX_RUN_EXCESS = 256 * signatures.RSA_MAX_CHECK_COST


class RunWork:
    """What one run's ``rfc3161`` anchors have left to spend past their allowances. One
    object for a run, whatever number of bundles it reads."""

    def __init__(self) -> None:
        self.left = MAX_RUN_EXCESS


class AnchorWork:
    """One anchor's part of a run's work (§10.3.9): its own allowance first, then the
    run's. Asked before the work it is about; once refused, always refused."""

    def __init__(self, run: Optional[RunWork] = None) -> None:
        self.run = RunWork() if run is None else run
        self.own = ANCHOR_ALLOWANCE
        self.refused = False

    def take(self, units: int) -> bool:
        beyond = max(0, units - self.own)
        if self.refused or beyond > self.run.left:
            self.refused = True
            return False
        self.own = max(0, self.own - units)
        self.run.left -= beyond
        return True


RUN_WORK_SPENT = (
    "checking it would take this run past the bound this verifier sets on the work of all "
    "its RFC 3161 anchors together (§10.3.9)")

# ---------------------------------------------------------------------------
# Outcomes (§12's C14) and the round (§10.3.7)
# ---------------------------------------------------------------------------

CONFIRMED = "CONFIRMED"
UNTRUSTED = "UNTRUSTED"
FAILED = "FAILED"
INCOMPLETE = "INCOMPLETE"
UNAVAILABLE = "UNAVAILABLE"
NOT_ASKED = "NOT_ASKED"
OUTCOMES = (CONFIRMED, UNTRUSTED, FAILED, INCOMPLETE, UNAVAILABLE, NOT_ASKED)

_OUTCOME_OF_KIND = {
    Kind.INTEGRITY: FAILED,
    Kind.CAPABILITY: INCOMPLETE,
    Kind.AVAILABILITY: UNAVAILABLE,
}

ROUND_ESTABLISHED = "ESTABLISHED"
ROUND_NOT_CONFIRMED = "NOT_CONFIRMED"
ROUND_NO_ACCURACY = "NO_ACCURACY"
ROUND_REACHES = "REACHES_ROUND"
ROUND_ANSWERS = (ROUND_ESTABLISHED, ROUND_NOT_CONFIRMED, ROUND_NO_ACCURACY, ROUND_REACHES)


class Problem(Exception):
    """A check that failed: which one, in which class, and why."""

    def __init__(self, check: int, kind: Kind, message: str) -> None:
        super().__init__(message)
        self.check = check
        self.kind = kind
        self.message = message


def _malformed(check: int, message: str) -> Problem:
    return Problem(check, Kind.INTEGRITY, message)


def _cannot_read(check: int, message: str) -> Problem:
    return Problem(check, Kind.CAPABILITY, message)


# ---------------------------------------------------------------------------
# Trust roots (§10.3.6) — the reader's, and only the reader's
# ---------------------------------------------------------------------------


@dataclass
class TrustRoots:
    """The certificates a reader supplied. Built only by :func:`load_trust_roots`
    or by a caller holding certificates the READER chose — never from a token,
    a bundle, a directory of artifacts, or the operating system."""

    certificates: List[Certificate] = field(default_factory=list)
    #: Where each came from, for the report.
    sources: List[str] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.certificates)


def trust_roots_from_der(certificates: Sequence[bytes], source: str = "supplied") -> TrustRoots:
    roots = TrustRoots()
    for index, data in enumerate(certificates):
        try:
            cert = x509.parse_certificate(data)
        except (CertificateError, TooManyValues) as exc:
            raise UsageError(
                "trust root %d (%s) is not a certificate this program reads: %s"
                % (index + 1, shown_path(source), exc)
            ) from exc
        if any(existing.der == cert.der for existing in roots.certificates):
            continue
        roots.certificates.append(cert)
        roots.sources.append(source)
    return roots


def load_trust_roots(paths: Sequence[str]) -> TrustRoots:
    """``--tsa-root PATH``: a file of one or more PEM certificates, or one DER
    certificate. Anything else is the reader's input malformed — a usage error,
    which nothing about the log could have caused."""
    roots = TrustRoots()
    for path in paths:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            raise UsageError(
                "could not read --tsa-root %s: %s"
                % (shown_path(path), exc.strerror or type(exc).__name__),
                where=shown_path(path),
            ) from exc
        if b"-----BEGIN" in data:
            try:
                blocks = x509.pem_certificates(data)
            except ValueError as exc:
                raise UsageError(
                    "--tsa-root %s: %s" % (shown_path(path), exc), where=shown_path(path)
                ) from exc
        else:
            blocks = [data]
        try:
            loaded = trust_roots_from_der(blocks, path)
        except UsageError as exc:
            raise UsageError(
                "--tsa-root %s: %s" % (shown_path(path), exc.message), where=shown_path(path)
            ) from exc
        for cert, source in zip(loaded.certificates, loaded.sources):
            if any(existing.der == cert.der for existing in roots.certificates):
                continue
            roots.certificates.append(cert)
            roots.sources.append(source)
    return roots


# ---------------------------------------------------------------------------
# §10.3.2 — the token
# ---------------------------------------------------------------------------


@dataclass
class TstInfo:
    version: int
    policy: str
    hash_algorithm: x509.AlgorithmIdentifier
    hashed_message: bytes
    serial: int
    gen_time_text: str
    #: Seconds since the epoch, comparing as the exact instant does
    #: (:func:`verifier.der.decode_generalized_time`).
    gen_time: Fraction
    #: Seconds, exactly, or None when the token states no accuracy.
    accuracy: Optional[Fraction]
    ordering: bool = False
    nonce: Optional[int] = None


@dataclass
class SignerInfo:
    sid_issuer: Optional[bytes]
    sid_serial: Optional[int]
    sid_key_identifier: Optional[bytes]
    digest_algorithm: x509.AlgorithmIdentifier
    #: The ``[0] IMPLICIT`` encoding exactly as received; the signature covers
    #: it with its first octet replaced by the SET OF tag (RFC 5652 §5.4).
    signed_attrs_encoded: bytes
    attributes: Dict[str, List[DerValue]]
    signature_algorithm: x509.AlgorithmIdentifier
    signature: bytes


@dataclass
class Token:
    certificates: List[bytes]
    signer: SignerInfo
    econtent: bytes
    tstinfo: TstInfo
    #: The identifiers of each ESS attribute present, by its OID.
    ess: Dict[str, List[EssCertId]]


def _set_of_in_der_order(values: List[DerValue]) -> bool:
    """X.690 §11.6: ascending order of the encodings, the shorter padded with
    zero octets at its trailing end."""
    for first, second in zip(values, values[1:]):
        a, b = first.encoded, second.encoded
        width = max(len(a), len(b))
        if a.ljust(width, b"\x00") > b.ljust(width, b"\x00"):
            return False
    return True


def _algorithm(value: DerValue, what: str) -> x509.AlgorithmIdentifier:
    return x509.read_algorithm(value, what)


def _implicit_integer(value: DerValue, what: str) -> int:
    """An ``[n] IMPLICIT INTEGER``: a context tag around an INTEGER's content."""
    if value.constructed:
        raise DerError("%s must be primitive" % what)
    shadow = DerValue(der.CLASS_UNIVERSAL, False, der.TAG_INTEGER, value.content)
    return der.decode_integer(shadow, what)


def _accuracy(value: DerValue) -> Fraction:
    der.expect(value, der.TAG_SEQUENCE, "accuracy")
    parts = value.children()
    index = 0
    seconds = millis = micros = 0
    if index < len(parts) and parts[index].is_universal(der.TAG_INTEGER):
        seconds = der.decode_integer(parts[index], "accuracy.seconds")
        if seconds < 0:
            raise DerError("accuracy.seconds is negative")
        index += 1
    if index < len(parts) and parts[index].is_context(0):
        millis = _implicit_integer(parts[index], "accuracy.millis")
        if not 1 <= millis <= 999:
            raise DerError("accuracy.millis is %s, outside RFC 3161's 1..999" % shown(millis))
        index += 1
    if index < len(parts) and parts[index].is_context(1):
        micros = _implicit_integer(parts[index], "accuracy.micros")
        if not 1 <= micros <= 999:
            raise DerError("accuracy.micros is %s, outside RFC 3161's 1..999" % shown(micros))
        index += 1
    if index != len(parts):
        raise DerError("accuracy has members out of order or unknown")
    return Fraction(seconds) + Fraction(millis, 1000) + Fraction(micros, 1000000)


def parse_tstinfo(data: bytes, reading: Optional[Reading] = None) -> TstInfo:
    """RFC 3161 §2.4.2, as §10.3.2 reads it. Raises :class:`Problem` (check 2), and
    :class:`der.TooManyValues`."""
    try:
        outer = der.read_exactly_one(data, "TSTInfo", reading)
        der.expect(outer, der.TAG_SEQUENCE, "TSTInfo")
        parts = outer.children()
        if not parts:
            raise DerError("TSTInfo is empty")
        version = der.decode_integer(parts[0], "TSTInfo.version")
    except DerError as exc:
        raise _malformed(2, "the TSTInfo is malformed: %s" % exc) from exc
    if version != 1:
        raise _cannot_read(
            2,
            "the TSTInfo declares version %s; this verifier reads version 1. The token may be "
            "perfectly good." % shown(version),
        )
    try:
        if len(parts) < 5:
            raise DerError("TSTInfo has %d members, too few" % len(parts))
        policy = der.oid_of(parts[1], "TSTInfo.policy")
        imprint = der.expect(parts[2], der.TAG_SEQUENCE, "messageImprint").children()
        if len(imprint) != 2:
            raise DerError("messageImprint has %d members, not 2" % len(imprint))
        hash_algorithm = _algorithm(imprint[0], "messageImprint.hashAlgorithm")
        hashed = der.expect(imprint[1], der.TAG_OCTET_STRING, "messageImprint.hashedMessage")
        serial = der.decode_integer(parts[3], "TSTInfo.serialNumber")
        gen_time = der.decode_generalized_time(parts[4], "TSTInfo.genTime")
        gen_time_text = parts[4].content.decode("ascii")
        index = 5
        accuracy: Optional[Fraction] = None
        if index < len(parts) and parts[index].is_universal(der.TAG_SEQUENCE):
            accuracy = _accuracy(parts[index])
            index += 1
        ordering = False
        if index < len(parts) and parts[index].is_universal(der.TAG_BOOLEAN):
            # DEFAULT FALSE: one spelled out is read, not refused (§10.3.2).
            ordering = der.decode_boolean(parts[index], "TSTInfo.ordering")
            index += 1
        nonce: Optional[int] = None
        if index < len(parts) and parts[index].is_universal(der.TAG_INTEGER):
            nonce = der.decode_integer(parts[index], "TSTInfo.nonce")
            index += 1
        if index < len(parts) and parts[index].is_context(0):
            if not parts[index].constructed:
                raise DerError("TSTInfo.tsa must be an EXPLICIT GeneralName")
            index += 1
        critical: List[str] = []
        if index < len(parts) and parts[index].is_context(1):
            if not parts[index].constructed:
                raise DerError("TSTInfo.extensions must be constructed")
            extensions = parts[index].children()
            if not extensions:
                raise DerError("TSTInfo.extensions is empty")
            for extension in extensions:
                members = der.expect(extension, der.TAG_SEQUENCE, "extension").children()
                if not 2 <= len(members) <= 3:
                    raise DerError("an extension has %d members" % len(members))
                oid = der.oid_of(members[0], "extnID")
                if len(members) == 3 and der.decode_boolean(members[1], "critical"):
                    critical.append(oid)
                der.expect(members[-1], der.TAG_OCTET_STRING, "extnValue")
            index += 1
        if index != len(parts):
            raise DerError("TSTInfo has %d member(s) out of order or unknown" % (len(parts) - index))
    except DerError as exc:
        raise _malformed(2, "the TSTInfo is malformed: %s" % exc) from exc
    if critical:
        raise _cannot_read(
            2,
            "the TSTInfo carries an extension marked critical (%s), and this verifier "
            "implements none. The token may be perfectly good." % shown_list(critical, cut),
        )
    return TstInfo(
        version=version,
        policy=policy,
        hash_algorithm=hash_algorithm,
        hashed_message=hashed.content,
        serial=serial,
        gen_time_text=gen_time_text,
        gen_time=gen_time,
        accuracy=accuracy,
        ordering=ordering,
        nonce=nonce,
    )


def _signer_info(value: DerValue) -> SignerInfo:
    der.expect(value, der.TAG_SEQUENCE, "SignerInfo")
    parts = value.children()
    if len(parts) < 5:
        raise DerError("SignerInfo has %d members, too few" % len(parts))
    der.decode_integer(parts[0], "SignerInfo.version")
    sid = parts[1]
    sid_issuer = sid_serial = sid_key_identifier = None
    if sid.is_universal(der.TAG_SEQUENCE):
        members = sid.children()
        if len(members) != 2:
            raise DerError("issuerAndSerialNumber has %d members" % len(members))
        sid_issuer = der.expect(members[0], der.TAG_SEQUENCE, "sid.issuer").encoded
        sid_serial = der.decode_integer(members[1], "sid.serialNumber")
    elif sid.is_context(0) and not sid.constructed:
        sid_key_identifier = sid.content
    else:
        raise DerError("SignerInfo.sid is neither issuerAndSerialNumber nor [0] subjectKeyIdentifier")
    digest_algorithm = _algorithm(parts[2], "SignerInfo.digestAlgorithm")
    index = 3
    if not (parts[index].is_context(0) and parts[index].constructed):
        raise DerError("the SignerInfo carries no signedAttrs, which a TSTInfo requires")
    signed = parts[index]
    attributes_list = signed.children()
    if not attributes_list:
        raise DerError("signedAttrs is empty")
    if not _set_of_in_der_order(attributes_list):
        raise DerError("signedAttrs is not in DER SET OF order")
    attributes: Dict[str, List[DerValue]] = {}
    for attribute in attributes_list:
        members = der.expect(attribute, der.TAG_SEQUENCE, "Attribute").children()
        if len(members) != 2:
            raise DerError("an Attribute has %d members" % len(members))
        attr_type = der.oid_of(members[0], "attrType")
        values = der.expect(members[1], der.TAG_SET, "attrValues").children()
        if not values:
            raise DerError("attribute %s has no value" % cut(attr_type))
        if attr_type in attributes:
            raise DerError("signedAttrs carries attribute %s twice" % cut(attr_type))
        attributes[attr_type] = values
    index += 1
    if index + 2 > len(parts):
        raise DerError("SignerInfo ends before its signature")
    signature_algorithm = _algorithm(parts[index], "SignerInfo.signatureAlgorithm")
    signature = der.expect(parts[index + 1], der.TAG_OCTET_STRING, "SignerInfo.signature").content
    index += 2
    if index < len(parts) and parts[index].is_context(1) and parts[index].constructed:
        index += 1
    if index != len(parts):
        raise DerError("SignerInfo has unexpected trailing members")
    return SignerInfo(
        sid_issuer=sid_issuer,
        sid_serial=sid_serial,
        sid_key_identifier=sid_key_identifier,
        digest_algorithm=digest_algorithm,
        signed_attrs_encoded=signed.encoded,
        attributes=attributes,
        signature_algorithm=signature_algorithm,
        signature=signature,
    )


def _single(attributes: Dict[str, List[DerValue]], oid: str, name: str) -> Optional[DerValue]:
    values = attributes.get(oid)
    if values is None:
        return None
    if len(values) != 1:
        raise DerError("the %s attribute carries %d values, not exactly one" % (name, len(values)))
    return values[0]


def parse_token(data: bytes, reading: Optional[Reading] = None) -> Token:
    """§10.3.2. Raises :class:`Problem` at check 2, and :class:`der.TooManyValues` where
    ``reading`` — its own, when none is given — ends (§10.3.10)."""
    reading = Reading() if reading is None else reading
    try:
        outer = der.read_exactly_one(data, "TimeStampToken", reading)
        if not outer.is_universal(der.TAG_SEQUENCE):
            raise DerError("a TimeStampToken is a SEQUENCE")
        top = outer.children()
        if (
            len(top) != 2
            or not top[0].is_universal(der.TAG_OID)
            or not top[1].is_context(0)
            or not top[1].constructed
        ):
            raise DerError(
                "this is not a CMS ContentInfo — SEQUENCE { contentType, [0] EXPLICIT content }"
            )
        content_type = der.decode_oid(top[0].content)
    except DerError as exc:
        raise _malformed(
            2,
            "the proof is not an RFC 3161 TimeStampToken: %s. A bare TSTInfo is not a token — it "
            "carries no signature, so nothing in it is an authority's statement (§10.3.2)." % exc,
        ) from exc
    if content_type != OID_SIGNED_DATA:
        raise _malformed(2, "the token's ContentInfo is of type %s, not signedData"
                         % cut(content_type))
    try:
        explicit = top[1].children()
        if len(explicit) != 1:
            raise DerError("the [0] EXPLICIT content holds %d values" % len(explicit))
        signed_data = der.expect(explicit[0], der.TAG_SEQUENCE, "SignedData").children()
        if len(signed_data) < 4:
            raise DerError("SignedData has %d members, too few" % len(signed_data))
        version = der.decode_integer(signed_data[0], "SignedData.version")
        if version != 3:
            raise DerError("SignedData.version is %s; a TSTInfo's is 3 (RFC 5652 §5.1)"
                           % shown(version))
        der.expect(signed_data[1], der.TAG_SET, "SignedData.digestAlgorithms")
        encap = der.expect(signed_data[2], der.TAG_SEQUENCE, "encapContentInfo").children()
        if len(encap) != 2:
            raise DerError(
                "encapContentInfo carries no eContent — an authority's token is never detached"
                if len(encap) == 1 else "encapContentInfo has %d members" % len(encap)
            )
        econtent_type = der.oid_of(encap[0], "eContentType")
        if econtent_type != OID_ID_CT_TSTINFO:
            raise DerError("eContentType is %s, not id-ct-TSTInfo" % cut(econtent_type))
        if not (encap[1].is_context(0) and encap[1].constructed):
            raise DerError("eContent is not [0] EXPLICIT")
        wrapped = encap[1].children()
        if len(wrapped) != 1:
            raise DerError("eContent holds %d values" % len(wrapped))
        econtent = der.expect(wrapped[0], der.TAG_OCTET_STRING, "eContent").content
        index = 3
        certificates: List[bytes] = []
        if index < len(signed_data) and signed_data[index].is_context(0):
            if not signed_data[index].constructed:
                raise DerError("certificates must be constructed")
            for choice in signed_data[index].children():
                if choice.is_universal(der.TAG_SEQUENCE):
                    certificates.append(choice.encoded)
            index += 1
        if index < len(signed_data) and signed_data[index].is_context(1):
            index += 1
        if index != len(signed_data) - 1:
            raise DerError("SignedData has unexpected members before its signerInfos")
        signer_infos = der.expect(signed_data[index], der.TAG_SET, "signerInfos").children()
        if len(signer_infos) != 1:
            raise DerError(
                "the token carries %d SignerInfos; RFC 3161 §2.4.2 allows the authority's "
                "signature and no other" % len(signer_infos)
            )
        signer = _signer_info(signer_infos[0])
        content_type_attr = _single(signer.attributes, OID_ATTR_CONTENT_TYPE, "contentType")
        if content_type_attr is None:
            raise DerError("signedAttrs carries no contentType attribute")
        if der.oid_of(content_type_attr, "contentType") != OID_ID_CT_TSTINFO:
            raise DerError("the signed contentType is not id-ct-TSTInfo")
        message_digest = _single(signer.attributes, OID_ATTR_MESSAGE_DIGEST, "messageDigest")
        if message_digest is None:
            raise DerError("signedAttrs carries no messageDigest attribute")
        der.expect(message_digest, der.TAG_OCTET_STRING, "messageDigest")
        v1 = _single(signer.attributes, OID_ATTR_SIGNING_CERTIFICATE, "signingCertificate")
        v2 = _single(signer.attributes, OID_ATTR_SIGNING_CERTIFICATE_V2, "signingCertificateV2")
        if v1 is None and v2 is None:
            raise DerError(
                "signedAttrs carries neither signingCertificate nor signingCertificateV2, the ESS "
                "attribute RFC 3161 §2.4.1 requires to bind the signer's certificate"
            )
        ess = {
            oid: _ess_identifiers(value, version_)
            for oid, value, version_ in ((OID_ATTR_SIGNING_CERTIFICATE, v1, 1),
                                         (OID_ATTR_SIGNING_CERTIFICATE_V2, v2, 2))
            if value is not None
        }
    except DerError as exc:
        raise _malformed(2, "the TimeStampToken is malformed: %s" % exc) from exc
    tstinfo = parse_tstinfo(econtent, reading)
    return Token(certificates=certificates, signer=signer, econtent=econtent, tstinfo=tstinfo,
                 ess=ess)


# ---------------------------------------------------------------------------
# ESS (RFC 2634 §5.4, RFC 5035)
# ---------------------------------------------------------------------------


@dataclass
class EssCertId:
    #: hashlib name, or None for a hash §10.3.4 does not define.
    hash_name: Optional[str]
    hash_oid: str
    cert_hash: bytes
    issuer: Optional[bytes]
    serial: Optional[int]


def _ess_identifiers(value: DerValue, version: int) -> List[EssCertId]:
    """The ESSCertID(v2) list of a signingCertificate(V2) value."""
    der.expect(value, der.TAG_SEQUENCE, "SigningCertificate")
    members = value.children()
    if not 1 <= len(members) <= 2:
        raise DerError("SigningCertificate has %d members" % len(members))
    ids = der.expect(members[0], der.TAG_SEQUENCE, "SigningCertificate.certs").children()
    if not ids:
        raise DerError("SigningCertificate.certs is empty")
    out: List[EssCertId] = []
    for item in ids:
        parts = der.expect(item, der.TAG_SEQUENCE, "ESSCertID").children()
        index = 0
        hash_oid = "1.3.14.3.2.26" if version == 1 else OID_SHA256
        defined = True
        if version == 2 and index < len(parts) and parts[index].is_universal(der.TAG_SEQUENCE):
            algorithm = _algorithm(parts[index], "ESSCertIDv2.hashAlgorithm")
            # A hash the table lists with other parameters is one it does not
            # define: step 8's capability, not a malformed token.
            defined = algorithm.parameters_absent_or_null()
            hash_oid = algorithm.oid
            index += 1
        if index >= len(parts):
            raise DerError("an ESSCertID carries no certHash")
        cert_hash = der.expect(parts[index], der.TAG_OCTET_STRING, "certHash").content
        index += 1
        issuer = serial = None
        if index < len(parts):
            issuer_serial = der.expect(parts[index], der.TAG_SEQUENCE, "issuerSerial").children()
            if len(issuer_serial) != 2:
                raise DerError("IssuerSerial has %d members" % len(issuer_serial))
            names = der.expect(issuer_serial[0], der.TAG_SEQUENCE, "IssuerSerial.issuer").children()
            if len(names) != 1 or not (names[0].is_context(4) and names[0].constructed):
                raise DerError("IssuerSerial.issuer is not exactly one directoryName")
            inner = names[0].children()
            if len(inner) != 1:
                raise DerError("a directoryName holds %d values" % len(inner))
            issuer = der.expect(inner[0], der.TAG_SEQUENCE, "directoryName").encoded
            serial = der.decode_integer(issuer_serial[1], "IssuerSerial.serialNumber")
            index += 1
        if index != len(parts):
            raise DerError("an ESSCertID has unexpected members")
        if version == 1:
            name: Optional[str] = "sha1"
            if len(cert_hash) != 20:
                raise DerError("an ESSCertID's SHA-1 certHash is %d bytes" % len(cert_hash))
        else:
            name = signatures.SIGNATURE_DIGESTS.get(hash_oid) if defined else None
        out.append(EssCertId(name, hash_oid, cert_hash, issuer, serial))
    return out


# ---------------------------------------------------------------------------
# Signatures over certificates (§10.3.6) and over signedAttrs (§10.3.4)
# ---------------------------------------------------------------------------


def _key_problem(cert: Certificate) -> Optional[str]:
    key = cert.public_key
    if key.kind == "other":
        return key.unsupported
    if key.kind == "rsa":
        return signatures.rsa_key_problem(key.rsa)
    return None


def _verify(family: str, cert: Certificate, hash_name: str, digest: bytes,
            signature: bytes) -> bool:
    if family == "rsa":
        return signatures.verify_rsa_pkcs1v15(cert.public_key.rsa, hash_name, digest, signature)
    return signatures.verify_ecdsa(cert.public_key.ec, digest, signature)


def issued_by(cert: Certificate, issuer: Certificate) -> Tuple[Optional[bool], str]:
    """Whether ``issuer``'s key verifies ``cert``'s signature: (True, ""),
    (False, why), or (None, why) when this document does not define what it
    would take (§10.3.6 — capability)."""
    spec = CERTIFICATE_SIGNATURE_ALGORITHMS.get(cert.signature_algorithm.oid)
    if spec is None or not _parameters_defined(spec[0], cert.signature_algorithm):
        return None, "a certificate signed with algorithm %s%s" % (
            cut(cert.signature_algorithm.oid),
            "" if spec is None else " and parameters this document does not define",
        )
    family, hash_name = spec
    problem = _key_problem(issuer)
    if problem is not None:
        return None, "an issuer with %s" % problem
    if issuer.public_key.kind != family:
        return False, "an issuer whose key is not of the signature's kind"
    if _verify(family, issuer, hash_name, cert.tbs_digest(hash_name), cert.signature):
        return True, ""
    return False, "the issuer's key does not verify the signature"


def _issued_by_cost(cert: Certificate, issuer: Certificate) -> Optional[int]:
    """What :func:`issued_by` computes for this pair, in :func:`signatures.rsa_check_cost`'s
    unit, or None where it cannot say yes and answers without checking a signature: an
    algorithm or key this document does not define, a key of another kind, a signature that
    does not fit the key. An ECDSA check is 0, counted as a step only (:data:`MAX_PATH_WORK`)."""
    spec = CERTIFICATE_SIGNATURE_ALGORITHMS.get(cert.signature_algorithm.oid)
    if (spec is None or spec[0] != issuer.public_key.kind
            or not _parameters_defined(spec[0], cert.signature_algorithm)
            or _key_problem(issuer) is not None):
        return None
    if spec[0] != "rsa":
        return 0
    if not signatures.rsa_signature_fits(issuer.public_key.rsa, cert.signature):
        return None
    return signatures.rsa_check_cost(issuer.public_key.rsa)


def _signature_cost(cert: Certificate, signature: bytes) -> int:
    """What checking the token's own signature counts for (§10.3.9): as an issuer's does."""
    if cert.public_key.kind == "ec":
        return signatures.ecdsa_check_cost(cert.public_key.ec)
    if not signatures.rsa_signature_fits(cert.public_key.rsa, signature):
        return 0
    return signatures.rsa_check_cost(cert.public_key.rsa)


def _check_cost(issuer: Certificate, price: Optional[int]) -> int:
    """What a check :func:`_issued_by_cost` priced counts for in a run's work (§10.3.9),
    where an ECDSA check is not free: its curve's cost."""
    if price is not None and issuer.public_key.kind == "ec":
        return signatures.ecdsa_check_cost(issuer.public_key.ec)
    return price or 0


# ---------------------------------------------------------------------------
# The confirmation
# ---------------------------------------------------------------------------


@dataclass
class Confirmation:
    outcome: str
    #: The §10.3.1 check that decided it; 0 for a confirmed anchor.
    check: int = 0
    findings: List[Finding] = field(default_factory=list)
    gen_time: Optional[Fraction] = None
    gen_time_text: Optional[str] = None
    accuracy: Optional[Fraction] = None
    #: (subject, sha256) of the signer's certificate and of the trust root reached.
    signer: Optional[Tuple[str, str]] = None
    root: Optional[Tuple[str, str]] = None
    #: §10.3.7's answer, when the anchored entry's document names a round.
    round_answer: Optional[str] = None


_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def describe_instant(instant: Fraction) -> str:
    """An instant, as an ISO 8601 UTC string with up to twelve fractional digits,
    for a report line. An instant past the calendar's year 9999 — a genTime in its
    last second, plus the second RFC 3161 lets it be coarse, or plus an accuracy —
    is given in seconds since the epoch, which have no last year."""
    whole = instant.numerator // instant.denominator
    rest = instant - whole
    try:
        moment = _EPOCH + datetime.timedelta(seconds=whole)
    except OverflowError:
        return "%s s after 1970-01-01T00:00:00Z" % shown(whole)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if rest:
        digits = ""
        value = rest
        while value and len(digits) < 12:
            value *= 10
            digit = value.numerator // value.denominator
            digits += str(digit)
            value -= digit
        text += "." + digits
    return text + "Z"


def describe_duration(seconds: Fraction) -> str:
    if seconds == int(seconds):
        return "%s s" % shown(int(seconds))
    millis = seconds * 1000
    if millis == int(millis):
        return "%s ms" % shown(int(millis))
    return "%s µs" % shown(int(seconds * 1000000))


def _candidates(token: Token, chain: Sequence[bytes], roots: TrustRoots,
                notes: List[str], reading: Reading) -> List[Certificate]:
    out: List[Certificate] = []
    seen = set()
    sources = (("the token", token.certificates), ("the bundle's certificateChain", chain))
    for label, items in sources:
        unread = 0
        for data in items:
            if data in seen:
                continue
            seen.add(data)
            try:
                out.append(x509.parse_certificate(data, reading))
            except CertificateError:
                unread += 1
        if unread:
            notes.append(
                "%d certificate(s) in %s could not be read as X.509 certificates and were not "
                "candidates (§10.3.4 step 5)" % (unread, label)
            )
    for root in roots.certificates:
        if root.der not in seen:
            seen.add(root.der)
            out.append(root)
    return out


def _check_algorithms(signer: SignerInfo) -> Tuple[str, str]:
    """Check 4. Returns (family, hash name)."""
    digest_oid = signer.digest_algorithm.oid
    hash_name = signatures.SIGNATURE_DIGESTS.get(digest_oid)
    if hash_name is None:
        raise _cannot_read(
            4,
            "the SignerInfo's digestAlgorithm is %s, which this verifier does not accept for a "
            "signature (SHA-256, SHA-384 and SHA-512 are defined; SHA-1 is not). The token may "
            "be perfectly good." % cut(digest_oid),
        )
    if not signer.digest_algorithm.parameters_absent_or_null():
        raise _cannot_read(
            4,
            "the SignerInfo's digestAlgorithm is %s with parameters other than NULL, which "
            "§10.3.4 does not define. The token may be perfectly good." % cut(digest_oid),
        )
    spec = SIGNATURE_ALGORITHMS.get(signer.signature_algorithm.oid)
    if spec is None:
        raise _cannot_read(
            4,
            "the SignerInfo's signatureAlgorithm is %s, which this verifier does not implement "
            "(defined: RSASSA-PKCS1-v1_5 and ECDSA; RSASSA-PSS, EdDSA and SHA-1 signatures are "
            "not). The token may be perfectly good." % cut(signer.signature_algorithm.oid),
        )
    family, named = spec
    if not _parameters_defined(family, signer.signature_algorithm):
        raise _cannot_read(
            4,
            "the SignerInfo's signatureAlgorithm is %s with parameters §10.3.4 does not define "
            "for it (%s). The token may be perfectly good."
            % (cut(signer.signature_algorithm.oid),
               "absent" if family == "ec" else "NULL or absent"),
        )
    if named is not None and named != hash_name:
        raise _malformed(
            4,
            "the signatureAlgorithm names %s and the digestAlgorithm is %s: a token's two must "
            "agree (§10.3.4)" % (named, hash_name),
        )
    return family, hash_name


def _find_signer(token: Token, candidates: List[Certificate],
                 ess: List[EssCertId]) -> Certificate:
    """Check 5."""
    signer = token.signer
    if signer.sid_key_identifier is not None:
        matches = [c for c in candidates if c.subject_key_identifier == signer.sid_key_identifier]
        how = "subject key identifier %s" % shown(signer.sid_key_identifier)
    else:
        matches = [
            c for c in candidates
            if c.issuer == signer.sid_issuer and c.serial == signer.sid_serial
        ]
        how = "issuer %s, serial %s" % (
            x509.describe_name(signer.sid_issuer), shown(signer.sid_serial))
    if not matches:
        raise Problem(
            5,
            Kind.AVAILABILITY,
            "the signer's certificate (%s) is in neither the token, the bundle's "
            "certificateChain nor the trust roots supplied, so the signature could not be "
            "checked. That is material not published, not a fault shown in the token — and it "
            "is not a pass (§10.3.4 step 5)." % how,
        )
    if len(matches) > 1:
        first = ess[0] if ess else None
        if first is not None and first.hash_name is None:
            raise _cannot_read(
                8,
                "%d different certificates match the signer's %s, and the ESS attribute that "
                "would choose between them hashes with %s, which this verifier does not "
                "implement. The token may be perfectly good."
                % (len(matches), how, cut(first.hash_oid)),
            )
        chosen = [
            c for c in matches
            if first is not None
            and hashlib.new(first.hash_name, c.der).digest() == first.cert_hash
        ]
        if len(chosen) != 1:
            raise _malformed(
                8,
                "%d different certificates match the signer's %s, and the ESS attribute names "
                "none of them" % (len(matches), how),
            )
        matches = chosen
    return matches[0]


def _check_key(cert: Certificate, family: str) -> None:
    problem = _key_problem(cert)
    if problem is not None:
        raise _cannot_read(
            5,
            "the signer's certificate carries %s, which this verifier does not implement. The "
            "token may be perfectly good." % problem,
        )
    if cert.public_key.kind != family:
        raise _malformed(
            5,
            "the signature algorithm is %s and the signer's key is %s"
            % ("RSA" if family == "rsa" else "ECDSA", cert.public_key.kind.upper()),
        )


def _check_ess(token: Token, cert: Certificate) -> None:
    """Check 8."""
    for oid, label in (
        (OID_ATTR_SIGNING_CERTIFICATE, "signingCertificate"),
        (OID_ATTR_SIGNING_CERTIFICATE_V2, "signingCertificateV2"),
    ):
        if oid not in token.ess:
            continue
        first = token.ess[oid][0]
        if first.hash_name is None:
            raise _cannot_read(
                8,
                "the %s attribute hashes the certificate with %s, which this verifier does not "
                "implement. The token may be perfectly good." % (label, cut(first.hash_oid)),
            )
        if hashlib.new(first.hash_name, cert.der).digest() != first.cert_hash:
            raise _malformed(
                8,
                "the signed %s attribute names a certificate whose %s is %s; the signer's "
                "certificate hashes to %s. The signed attributes name another certificate — the "
                "substitution they exist to prevent (§10.3.4 step 8)."
                % (label, first.hash_name.upper(), shown(first.cert_hash),
                   hashlib.new(first.hash_name, cert.der).hexdigest()),
            )
        if first.issuer is not None and (
            first.issuer != cert.issuer or first.serial != cert.serial
        ):
            raise _malformed(
                8,
                "the signed %s attribute's issuerSerial does not name the signer's certificate "
                "(§10.3.4 step 8)" % label,
            )


def _check_purpose(cert: Certificate, gen_time: Fraction) -> None:
    """Check 9."""
    unprocessed = cert.unprocessed_critical()
    if unprocessed:
        raise _cannot_read(
            9,
            "the signer's certificate marks critical an extension this verifier does not "
            "process (%s). The token may be perfectly good." % shown_list(unprocessed, cut),
        )
    eku = cert.extensions.get(x509.OID_EXT_KEY_USAGE)
    if eku is None or cert.ext_key_usage is None:
        raise _malformed(
            9,
            "the signer's certificate carries no extended key usage; RFC 3161 §2.3 requires "
            "exactly id-kp-timeStamping, marked critical",
        )
    if not eku.critical:
        raise _malformed(
            9,
            "the signer's extended key usage is not marked critical; RFC 3161 §2.3 requires it "
            "to be",
        )
    if cert.ext_key_usage != [x509.OID_KP_TIME_STAMPING]:
        raise _malformed(
            9,
            "the signer's extended key usage is %s; RFC 3161 §2.3 requires exactly "
            "id-kp-timeStamping (%s) and nothing else"
            % (shown_list(cert.ext_key_usage, cut), x509.OID_KP_TIME_STAMPING),
        )
    if cert.key_usage is not None and not (
        x509.KEY_USAGE_DIGITAL_SIGNATURE in cert.key_usage
        or x509.KEY_USAGE_NON_REPUDIATION in cert.key_usage
    ):
        raise _malformed(
            9,
            "the signer's key usage asserts neither digitalSignature nor nonRepudiation, so its "
            "key is not certified to sign",
        )
    if not cert.not_before <= gen_time <= cert.not_after:
        raise _malformed(
            9,
            "the token's genTime %s is outside its signer's validity, %s to %s: a certificate "
            "cannot vouch for a timestamp made when it was not valid"
            % (describe_instant(gen_time), describe_instant(Fraction(cert.not_before)),
               describe_instant(Fraction(cert.not_after))),
        )


def _ca_problem(cert: Certificate, below: int) -> Tuple[Optional[bool], str]:
    """§10.3.6: may ``cert`` issue the next certificate down? (True, "") when it
    may; (False, why) when it may not; (None, why) for capability."""
    unprocessed = cert.unprocessed_critical()
    if unprocessed:
        return None, "%s marks critical %s, which this verifier does not process" % (
            cert.subject_text(), shown_list(unprocessed, cut))
    if cert.basic_constraints is None or not cert.basic_constraints[0]:
        return False, "%s is not a certification authority (basic constraints, cA)" % (
            cert.subject_text())
    if cert.key_usage is not None and x509.KEY_USAGE_KEY_CERT_SIGN not in cert.key_usage:
        return False, "%s's key usage does not assert keyCertSign" % cert.subject_text()
    path_len = cert.basic_constraints[1]
    if path_len is not None and path_len < below:
        return False, "%s's pathLenConstraint %d is exceeded" % (cert.subject_text(), path_len)
    return True, ""


def find_trust_path(
    signer: Certificate,
    pool: Sequence[Certificate],
    roots: TrustRoots,
    gen_time: Fraction,
    spending: Optional[AnchorWork] = None,
) -> Tuple[Optional[Certificate], List[str], List[str]]:
    """§10.3.6. Returns (the trust root reached or None, reasons a step failed,
    reasons a step could not be judged).

    A certificate is searched from at most once per depth, and an issuer's
    signature over a certificate checked at most once: what a depth allows
    (``pathLenConstraint``, the eight) is the same however it was reached. A
    path the first search excluded only because it would have revisited a
    certificate is not looked for again — at worst an anchor reads untrusted,
    never confirmed and never failed. The work is bounded in steps by
    :data:`MAX_PATH_WORK`, in candidates looked at by :data:`MAX_PATH_LOOKS`, and
    in what its RSA checks cost by :data:`MAX_PATH_RSA_COST`, each counted anew for
    the checks put off; a dear trust root has a :data:`MAX_PATH_RSA_COST` of its own.
    All of it is ``spending``'s too, the run's (§10.3.9)."""
    failed: List[str] = []
    unknown: List[str] = []
    spending = AnchorWork() if spending is None else spending
    trusted = {root.der for root in roots.certificates}
    named: Dict[bytes, List[Certificate]] = {}
    for candidate in pool:
        if candidate.der not in trusted:
            named.setdefault(candidate.subject, []).append(candidate)
    searched = set()
    verdicts: Dict[Tuple[bytes, bytes], Tuple[Optional[bool], str]] = {}
    work = [0]
    cost = [0]
    looks = [0]
    root_cost: Dict[bytes, int] = {}
    # Ordinary checks are made as they are met, wherever they lead and whether the issuer is
    # a trust root or not. Put off until those are done, the whole search over: a dearer
    # check, the reader's roots first and then the cheapest; and last one that can only say
    # no. So no certificate anyone added can have the cost bound spent, on its own key or on
    # a root's, before an honest path of ordinary keys is tried.
    put_off: List[Tuple[int, int, int, Certificate, Certificate, List[Certificate]]] = []
    # In the second pass a trust root is checked where it is met, dear or not: a crowd of
    # its name would otherwise take the steps first. What a dear one costs is
    # counted apart, against that root alone and in no steps, so that certificates naming
    # it take nothing from any other path: that is what putting it off was for.
    at_once = [False]
    turn = itertools.count()
    stopped = (
        None,
        "the search stopped after %d steps, the bound this verifier sets on one anchor's "
        "path (§10.3.6)" % MAX_PATH_WORK,
    )
    too_many = (
        "the search passed over candidate issuers after the first %d it met, the bound this "
        "verifier sets on one anchor's path (§10.3.6)" % MAX_PATH_LOOKS)
    too_dear = (
        None,
        "the search stopped where its RSA signature checks would together cost more than the "
        "bound this verifier sets on one anchor's path (§10.3.6)",
    )

    def ordinary(price: Optional[int]) -> bool:
        return price is not None and price <= ORDINARY_RSA_COST

    def spend() -> bool:
        work[0] += 1
        return work[0] <= MAX_PATH_WORK

    def issued(cert: Certificate, issuer: Certificate) -> Tuple[Optional[bool], str]:
        """Each bound is asked before the check, never after it. Once refused, always
        refused: the totals only grow."""
        key = (cert.der, issuer.der)
        if key not in verdicts:
            price = _issued_by_cost(cert, issuer)
            if issuer.der in trusted and not ordinary(price):
                total = root_cost[issuer.der] = root_cost.get(issuer.der, 0) + (price or 0)
            else:
                if not spend():
                    return stopped
                cost[0] += price or 0
                total = cost[0]
            if total > MAX_PATH_RSA_COST:
                return too_dear
            if not spending.take(STEP_COST + _check_cost(issuer, price)):
                return None, RUN_WORK_SPENT
            verdicts[key] = issued_by(cert, issuer)
        return verdicts[key]

    def visit(cert: Certificate, path: List[Certificate]) -> Optional[Certificate]:
        for root in roots.certificates:
            if cert.der == root.der:
                return root
        if len(path) >= MAX_PATH:
            return None
        if (cert.der, len(path)) in searched:
            return None
        if not spend():
            unknown.append(stopped[1])
            return None
        if not spending.take(STEP_COST):
            unknown.append(RUN_WORK_SPENT)
            return None
        searched.add((cert.der, len(path)))
        for root in roots.certificates:
            if root.subject == cert.issuer:
                found = consider(cert, root, path)
                if found is not None:
                    return found
        if len(path) + 1 >= MAX_PATH:
            failed.append("a path longer than %d certificates" % MAX_PATH)
            return None
        above = {c.der for c in path}
        for issuer in named.get(cert.issuer, ()):
            looks[0] += 1
            if looks[0] > MAX_PATH_LOOKS:
                unknown.append(too_many)
                break
            if not spending.take(LOOK_COST):
                unknown.append(RUN_WORK_SPENT)
                break
            if issuer.der in above:
                continue
            found = consider(cert, issuer, path)
            if found is not None:
                return found
        if cert.issuer not in named and all(r.subject != cert.issuer for r in roots.certificates):
            failed.append("no certificate in the material or the roots is the issuer of %s"
                          % cert.subject_text())
        return None

    def consider(cert: Certificate, issuer: Certificate,
                 path: List[Certificate]) -> Optional[Certificate]:
        """Follow an ordinary check now, and put any other off."""
        price = _issued_by_cost(cert, issuer)
        if ordinary(price) or (at_once[0] and issuer.der in trusted):
            return follow(cert, issuer, path)
        rank = 2 if price is None else 0 if issuer.der in trusted else 1
        heapq.heappush(put_off, (rank, price or 0, next(turn), cert, issuer, path))
        return None

    def follow(cert: Certificate, issuer: Certificate,
               path: List[Certificate]) -> Optional[Certificate]:
        ok, why = issued(cert, issuer)
        if not ok:
            (unknown if ok is None else failed).append(why)
            return None
        if issuer.der in trusted:  # its own extensions and validity are not judged
            return issuer
        allowed, why = _ca_problem(issuer, below=len(path) - 1)
        if not allowed:
            (unknown if allowed is None else failed).append(why)
            return None
        if not issuer.not_before <= gen_time <= issuer.not_after:
            failed.append("%s was not valid at genTime" % issuer.subject_text())
            return None
        return visit(issuer, path + [issuer])

    root = visit(signer, [signer])
    # The bounds afresh: ordinary certificates, however many, must not use up what an
    # honest path through one dear key has yet to be given.
    work[0] = cost[0] = looks[0] = 0
    at_once[0] = True
    while root is None and put_off and work[0] <= MAX_PATH_WORK and not spending.refused:
        _rank, _price, _turn, cert, issuer, path = heapq.heappop(put_off)
        root = follow(cert, issuer, path)
    return root, failed, unknown


def confirm(
    *,
    proof_b64: Optional[str],
    attested_hash: str,
    target_hash: str,
    recomputed: bool,
    confirmed_at: object,
    published_at_ms: Optional[int],
    chain_der: Optional[bytes],
    roots: TrustRoots,
    where: str,
    confirmed_row: bool = True,
    run: Optional[RunWork] = None,
) -> Confirmation:
    """§10.3.1's checks 1-12 for one row, after the bundle-level checks §10.2
    makes (which the caller runs). Never raises for anything in the row.

    ``confirmed_row`` False is a row read only to be reported (§10.3.1): its
    ``confirmedAt`` has no meaning this document checks (§10.2), so check 10 is
    not asked of it. ``run`` is what the whole run's anchors share (§10.3.9); without
    one, this anchor is a run of its own."""
    spending = AnchorWork(run)
    findings: List[Finding] = []
    notes: List[str] = []
    result = Confirmation(outcome=FAILED, findings=findings)

    def stop(problem: Problem) -> Confirmation:
        result.outcome = _OUTCOME_OF_KIND[problem.kind]
        result.check = problem.check
        findings.append(Finding(problem.kind, where, "check %d: %s" % (problem.check, problem.message)))
        for note in notes:
            findings.append(Finding(Kind.NOTE, where, note))
        return result

    # -- 1. the row --------------------------------------------------------
    if proof_b64 is None:
        return stop(Problem(1, Kind.AVAILABILITY, "the anchor carries no proof, so nothing could "
                                                 "be checked beyond the attested digest it declares"))
    try:
        token_bytes = base64.b64decode(proof_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        return stop(_malformed(1, "the proof is not valid base64: %s" % exc))

    # -- 2. the token ------------------------------------------------------
    reading = Reading()  # this anchor's own (§10.3.10): no other can use it up
    try:
        token = parse_token(token_bytes, reading)
    except Problem as problem:
        return stop(problem)
    except TooManyValues as exc:
        return stop(_cannot_read(
            2, "the token was not read to its end: %s. The token may be perfectly good." % exc))
    info = token.tstinfo
    result.gen_time = info.gen_time
    result.gen_time_text = info.gen_time_text
    result.accuracy = info.accuracy

    # -- 3. the imprint, and the entry -------------------------------------
    if info.hash_algorithm.oid != OID_SHA256 or not info.hash_algorithm.parameters_absent_or_null():
        return stop(_malformed(
            3,
            "TSTInfo.messageImprint.hashAlgorithm is %s, not id-sha256 (%s)"
            % (cut(info.hash_algorithm.oid), OID_SHA256),
        ))
    if info.hashed_message.hex() != attested_hash:
        return stop(_malformed(
            3,
            "the token timestamps %s, which is not the attestedHash %s"
            % (shown(info.hashed_message), attested_hash),
        ))
    if attested_hash != target_hash:
        return stop(_malformed(3, "attestedHash %s is not the entry hash %s"
                                  % (attested_hash, target_hash)))

    # -- 4. the algorithms --------------------------------------------------
    try:
        family, hash_name = _check_algorithms(token.signer)
    except Problem as problem:
        return stop(problem)

    # -- 5. the signer's certificate ---------------------------------------
    chain: List[bytes] = []
    try:
        if chain_der is not None:
            try:
                chain = x509.split_concatenated(chain_der, reading)
            except DerError as exc:
                notes.append(
                    "the bundle's certificateChain does not read as concatenated DER certificates "
                    "(%s), so its certificates were not used (§10.3.4 step 5)" % exc
                )
        candidates = _candidates(token, chain, roots, notes, reading)
    except TooManyValues as exc:
        return stop(_cannot_read(
            5,
            "the certificates the token and the bundle carry were not read to their end: %s. The "
            "token may be perfectly good." % exc))
    ess: List[EssCertId] = []
    for oid in (OID_ATTR_SIGNING_CERTIFICATE_V2, OID_ATTR_SIGNING_CERTIFICATE):
        ess.extend(token.ess.get(oid, ())[:1])
    try:
        cert = _find_signer(token, candidates, ess)
        _check_key(cert, family)
    except Problem as problem:
        return stop(problem)
    result.signer = (cert.subject_text(), cert.sha256)

    # -- 6. the signature ---------------------------------------------------
    if not spending.take(_signature_cost(cert, token.signer.signature)):
        return stop(_cannot_read(
            6, "the token's own signature was not checked: %s. The token may be perfectly good."
            % RUN_WORK_SPENT))
    signed = signatures.digest(hash_name, b"\x31" + token.signer.signed_attrs_encoded[1:])
    if not _verify(family, cert, hash_name, signed, token.signer.signature):
        return stop(_malformed(
            6,
            "the token's signature does not verify under its signer's key (%s, sha256 %s): it "
            "is not that certificate's signature over these signed attributes"
            % (cert.subject_text(), cert.sha256),
        ))

    # -- 7. the content -----------------------------------------------------
    message_digest = token.signer.attributes[OID_ATTR_MESSAGE_DIGEST][0].content
    actual = signatures.digest(hash_name, token.econtent)
    if message_digest != actual:
        return stop(_malformed(
            7,
            "the signed messageDigest is %s and the TSTInfo's %s digest is %s: the timestamp "
            "is not the content that was signed"
            % (shown(message_digest), hash_name.upper(), actual.hex()),
        ))

    # -- 8. the binding -----------------------------------------------------
    try:
        _check_ess(token, cert)
    except Problem as problem:
        return stop(problem)

    # -- 9. the signer may timestamp -----------------------------------------
    try:
        _check_purpose(cert, info.gen_time)
    except Problem as problem:
        return stop(problem)

    # -- 10. confirmedAt ----------------------------------------------------
    stated = int(info.gen_time * 1000 // 1)
    if not confirmed_row:
        pass
    elif isinstance(confirmed_at, bool) or not isinstance(confirmed_at, int):
        return stop(_malformed(
            10,
            "confirmedAt is %s on a confirmed row; it is the token's genTime truncated to whole "
            "milliseconds, %d (§10.3.5)"
            % ("null" if confirmed_at is None else shown(confirmed_at), stated),
        ))
    elif confirmed_at != stated:
        return stop(_malformed(
            10,
            "confirmedAt is %s and the token's genTime %s truncated to whole milliseconds is %d: "
            "the row misstates the token it carries (§10.3.5)"
            % (shown(confirmed_at), cut(info.gen_time_text), stated),
        ))

    # -- 11. not before its entry ---------------------------------------------
    if published_at_ms is None:
        findings.append(Finding(
            Kind.AVAILABILITY, where,
            "check 11: no entry publishedAt was available, so genTime could not be compared "
            "against it, and whether the token admits an instant at or after its entry's "
            "publication is not known (§10.3.5)",
        ))
    else:
        published = Fraction(published_at_ms, 1000)
        if info.accuracy is not None:
            latest = info.gen_time + info.accuracy
            accused = latest < published
            reach = "genTime plus its accuracy of %s" % describe_duration(info.accuracy)
        else:
            latest = info.gen_time + 1
            accused = latest <= published
            reach = ("genTime plus the one second RFC 3161 lets a genTime be coarse — the token "
                     "states no accuracy")
        if accused:
            return stop(_malformed(
                11,
                "the token's latest admissible instant, %s (%s), is BEFORE the entry's own "
                "publishedAt (%d ms). An authority cannot have timestamped a digest before the "
                "entry it digests was published (§10.3.5)."
                % (describe_instant(latest), reach, published_at_ms),
            ))

    # -- 12. a chain to a supplied root --------------------------------------
    pool = [c for c in candidates]
    if not roots:
        result.outcome = UNTRUSTED
        result.check = 12
        findings.append(Finding(
            Kind.NOTE, where,
            "check 12: every check the token's own material can settle held — its signature, "
            "content digest and ESS binding, and a signer (%s, sha256 %s) certified to timestamp "
            "and valid at genTime %s. No trust root was supplied, so no RFC 3161 anchor can be "
            "counted: this authority is not one you have told this verifier to trust (--tsa-root). "
            "That is not a finding about the token.%s"
            % (cert.subject_text(), cert.sha256, cut(info.gen_time_text), _self_issued_hint(pool)),
        ))
        for note in notes:
            findings.append(Finding(Kind.NOTE, where, note))
        return result
    root, failed, unknown = find_trust_path(cert, pool, roots, info.gen_time, spending)
    if root is None:
        if unknown:
            return stop(_cannot_read(
                12,
                "no path from the signer (%s) reaches a trust root you supplied, and at least one "
                "step could not be judged: %s. A verifier implementing that might find one."
                % (cert.subject_text(), shown_list(sorted(set(unknown)), str, "; ")),
            ))
        result.outcome = UNTRUSTED
        result.check = 12
        findings.append(Finding(
            Kind.NOTE, where,
            "check 12: every check the token's own material can settle held, and no path from "
            "its signer (%s, sha256 %s) reaches any of the %d trust root(s) you supplied (%s). "
            "This authority is not one you have told this verifier to trust; that is not a "
            "finding that the timestamp is invalid, and the anchor is not counted.%s"
            % (cert.subject_text(), cert.sha256, len(roots.certificates),
               shown_list(sorted(set(failed)), str, "; ") or "no issuer found", _self_issued_hint(pool)),
        ))
        for note in notes:
            findings.append(Finding(Kind.NOTE, where, note))
        return result

    result.outcome = CONFIRMED
    result.check = 0
    result.root = (root.subject_text(), root.sha256)
    for note in notes:
        findings.append(Finding(Kind.NOTE, where, note))
    return result


def _self_issued_hint(pool: Sequence[Certificate]) -> str:
    roots = [c for c in pool if c.self_issued]
    if not roots:
        return ""
    return (
        " The material carries %d self-issued certificate(s) — %s — which are claims, not roots: "
        "supply one with --tsa-root only if you hold it from the authority itself, not from this "
        "bundle." % (
            len(roots),
            "; ".join("%s, sha256 %s" % (c.subject_text(), c.sha256) for c in roots[:3]),
        )
    )


def round_answer(confirmation: Confirmation, round_scheduled_ms: int) -> str:
    """§10.3.7, for an anchored entry whose bound document names a round."""
    if confirmation.outcome != CONFIRMED:
        return ROUND_NOT_CONFIRMED
    if confirmation.accuracy is None or confirmation.gen_time is None:
        return ROUND_NO_ACCURACY
    if confirmation.gen_time + confirmation.accuracy < Fraction(round_scheduled_ms, 1000):
        return ROUND_ESTABLISHED
    return ROUND_REACHES
