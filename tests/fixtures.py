"""Fixture builders for the test suite.

A note on what is and is not a test vector here. The builders below *construct
inputs* — a coherent chain, a leaf set that matches it, a proof against it —
using the package's own encoders. That is legitimate: an input built by the
encoder is not evidence that the encoder is right, and no assertion in the suite
treats it as such.

The actual vectors live in the test files and are hand-written from the
specification's prose: exact SCJ strings, hand-assembled preimages compared
against ``hashlib`` directly, RFC 6962 structure restated with raw ``hashlib``
calls, and the remembered CT reference roots.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import replace
from typing import Dict, List, Optional, Tuple

from verifier.canonical_json import scj_bytes
from verifier.chain import Entry, TierStat, entry_hash, leaf_format_for
from verifier.chain import RARITY_ORDER
from verifier.commitment import holder_commitment
from verifier.hashes import metadata_content_hash, sha256_hex
from verifier.leaf import Leaf, encode_leaf, sort_leaves
from verifier.merkle import inclusion_proof, leaf_hash, merkle_root

EDITION_A = "0f0e0d0c-0b0a-4908-8706-050403020100"
EDITION_B = "1f1e1d1c-1b1a-4918-8716-151413121110"
HOLDER_HOUSE = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeffff"
HOLDER_OTHER = "11111111-2222-4333-8444-555555556666"

METADATA_A = {
    "formatVersion": 1,
    "name": "Ember Scorch",
    "rarity": "rare",
    "editionCap": 50,
    "flavorText": "Turn Ls into heat.",
}
METADATA_B = {
    "formatVersion": 1,
    "name": "Common Cinder",
    "rarity": "common",
    "editionCap": None,
}

ARTWORK_A = b"not really a png, but exactly these bytes"


def unwrapped(text: str) -> str:
    """A text report with its line wrapping undone — the break, the indent and the
    ``|`` that marks a continued line — and every run of white space one space: what
    to look for a phrase in, and above all what to look for its ABSENCE in, which a
    phrase broken over two lines would pass."""
    return " ".join(re.sub(r"\n *\| ", " ", text).split())


def salt_hex_for(seq: int) -> str:
    """A distinct 32-byte salt per entry, so the default fixtures do not trip
    the salt-reuse check of §4."""
    return sha256_hex(b"salt-for-entry-%d" % seq)


def make_leaf(
    edition_id: str,
    serial_no: int,
    salt_hex: str,
    holder_id: str,
    format_version: int = 1,
) -> Leaf:
    """One card, with the holder commitment §4 specifies for ``format_version``.

    At v1 the commitment is per holder per entry; at v2 it is keyed to this
    leaf's own ``(editionId, serialNo)`` as well, so two cards held by the same
    account carry different values. A fixture that got that wrong would build a
    v2 leaf set whose commitments are v1's, and every check over it would pass
    while testing nothing about v2.
    """
    return Leaf(
        edition_id=edition_id,
        serial_no=serial_no,
        issued_at=1_760_000_000_000 + serial_no,
        artwork_content_hash=sha256_hex(ARTWORK_A),
        metadata_content_hash=metadata_content_hash(
            METADATA_A if edition_id == EDITION_A else METADATA_B
        ).split(":", 1)[1],
        holder_commitment=holder_commitment(
            format_version,
            holder_id,
            bytes.fromhex(salt_hex),
            edition_id=edition_id,
            serial_no=serial_no,
        ),
    )


#: Which rarity tier each fixture edition belongs to, for §6.2a. EDITION_A is
#: METADATA_A ("rare"); EDITION_B is METADATA_B ("common").
EDITION_RARITY = {EDITION_A: "rare", EDITION_B: "common"}


def tier_stats_for(leaves: List[Leaf]) -> List[TierStat]:
    """The §6.2a lines a v2 entry would carry for this leaf set.

    In the rarity enum's own order, omitting a tier with no live cards, with
    ``sum(cards) == leafCount``. Every fixture holds one edition per holder, so
    ``distinctHolders`` is 1 and ``topHolderCards`` is the whole tier.
    """
    counts: Dict[str, int] = {}
    for leaf in leaves:
        tier = EDITION_RARITY[leaf.edition_id]
        counts[tier] = counts.get(tier, 0) + 1
    return [
        TierStat(tier=tier, cards=counts[tier], distinct_holders=1, top_holder_cards=counts[tier])
        for tier in RARITY_ORDER
        if tier in counts
    ]


def tier_stats_json(stats) -> List[Dict[str, object]]:
    lines: List[Dict[str, object]] = []
    for stat in stats:
        line: Dict[str, object] = {
            "tier": stat.tier,
            "cards": stat.cards,
            "distinctHolders": stat.distinct_holders,
            "topHolderCards": stat.top_holder_cards,
        }
        # §6.2b's fifth member, which this serializer dropped: a format-3 entry
        # with a tier could not round-trip through it, and no fixture had one.
        if stat.company_cards is not None:
            line["companyCards"] = stat.company_cards
        lines.append(line)
    return lines


def leaf_json(leaf: Leaf) -> Dict[str, object]:
    """The published spelling of §7.1: content hashes prefixed, commitment bare."""
    return {
        "artworkContentHash": "sha256:" + leaf.artwork_content_hash,
        "editionId": leaf.edition_id,
        "holderCommitment": leaf.holder_commitment,
        "issuedAt": leaf.issued_at,
        "metadataContentHash": "sha256:" + leaf.metadata_content_hash,
        "serialNo": leaf.serial_no,
    }


def leaves_for(seq: int, salt_hex: str, format_version: int = 1) -> List[Leaf]:
    """A small, canonically sorted leaf set that grows by one card per entry."""
    leaves = [
        make_leaf(EDITION_A, index, salt_hex, HOLDER_HOUSE, format_version)
        for index in range(2)
    ]
    leaves += [
        make_leaf(EDITION_B, index, salt_hex, HOLDER_OTHER, format_version)
        for index in range(seq + 1)
    ]
    return sort_leaves(leaves)


def root_for(leaves: List[Leaf], format_version: int = 1) -> str:
    return merkle_root(
        [leaf_hash(encode_leaf(leaf, format_version)) for leaf in leaves]
    ).hex()


def make_entry(
    seq: int,
    prev_entry_hash: Optional[str],
    leaves: List[Leaf],
    salt_hex: str,
    published_at: Optional[int] = None,
    entry_type: str = "daily_root",
    corrects_seq: int = 0,
    correction_reason: str = "",
    format_version: int = 1,
    tier_stats=None,
) -> Entry:
    if format_version >= 2 and tier_stats is None:
        tier_stats = tier_stats_for(leaves)
    entry = Entry(
        seq=seq,
        entry_hash="00" * 32,  # replaced below with the real one
        prev_entry_hash=prev_entry_hash,
        merkle_root=root_for(leaves, format_version),
        leaf_count=len(leaves),
        salt_hex=salt_hex,
        published_at=published_at if published_at is not None else 1_760_000_000_000 + seq * 86_400_000,
        format_version=format_version,
        entry_type=entry_type,
        corrects_seq=corrects_seq,
        correction_reason=correction_reason,
        tier_stats=None if tier_stats is None else tuple(tier_stats),
    )
    return _with_hash(entry)


def _with_hash(entry: Entry) -> Entry:
    computed = entry_hash(entry)
    return replace(entry, entry_hash=computed)


def entry_json(entry: Entry) -> Dict[str, object]:
    document: Dict[str, object] = {
        "seq": entry.seq,
        "entryHash": entry.entry_hash,
        "prevEntryHash": entry.prev_entry_hash,
        "merkleRoot": entry.merkle_root,
        "leafCount": entry.leaf_count,
        "salt": entry.salt_hex,
        "publishedAt": entry.published_at,
        "formatVersion": entry.format_version,
        "entryType": entry.entry_type,
        "correctsSeq": entry.corrects_seq,
        "correctionReason": entry.correction_reason,
    }
    if entry.tier_stats is not None:
        # §9.1 and §8 both show an entry object with no `tierStats` member,
        # while §6.3 puts it inside the preimage from formatVersion 2 — so a
        # document following those two shapes literally cannot have its entry
        # hash recomputed at all. Reported as a SPEC defect; the fixture
        # publishes it, because the alternative is a fixture that cannot verify.
        document["tierStats"] = tier_stats_json(entry.tier_stats)
    if entry.draw_open_seq is not None:
        document["drawOpenSeq"] = entry.draw_open_seq
    return document


def build_chain(
    length: int = 3, format_version: int = 1
) -> Tuple[List[Entry], Dict[int, List[Leaf]]]:
    entries: List[Entry] = []
    leaf_sets: Dict[int, List[Leaf]] = {}
    previous: Optional[str] = None
    for seq in range(1, length + 1):
        salt_hex = salt_hex_for(seq)
        leaves = leaves_for(seq, salt_hex, format_version)
        entry = make_entry(seq, previous, leaves, salt_hex, format_version=format_version)
        entries.append(entry)
        leaf_sets[seq] = leaves
        previous = entry.entry_hash
    return entries, leaf_sets


def leaf_set_document(entry: Entry, leaves: List[Leaf]) -> Dict[str, object]:
    return {
        "entryHash": entry.entry_hash,
        "leafCount": len(leaves),
        # §3.2 and §7.3: this MUST be §0.3's leaf format for the entry's format
        # and type — the entry's own formatVersion at 1-3, and 3 at format 4,
        # which is why it is read from the table rather than from the entry
        # (it was `entry.format_version` until SPEC 1.7). Hard-coding 1 here
        # would have made every v2 fixture refuse itself for a reason that has
        # nothing to do with what is being tested.
        "leafFormatVersion": leaf_format_for(entry.format_version, entry.entry_type),
        "leafSetFormatVersion": 1,
        "leaves": [leaf_json(leaf) for leaf in leaves],
        "merkleRoot": entry.merkle_root,
        "publishedAt": entry.published_at,
        "salt": entry.salt_hex,
        "seq": entry.seq,
    }


def entries_envelope(entries: List[Entry]) -> Dict[str, object]:
    """The §9.1 document in the shape §9.1 actually specifies."""
    return {
        "entriesFormatVersion": 1,
        "count": len(entries),
        "entries": [entry_json(entry) for entry in entries],
    }


def proof_document(entry: Entry, leaves: List[Leaf], index: int) -> Dict[str, object]:
    leaf_format = leaf_format_for(entry.format_version, entry.entry_type)
    hashes = [leaf_hash(encode_leaf(leaf, leaf_format)) for leaf in leaves]
    leaf = leaves[index]
    return {
        "found": True,
        "proofFormatVersion": 1,
        "leafFormatVersion": leaf_format,
        "entry": entry_json(entry),
        "leaf": leaf_json(leaf),
        "leafHash": hashes[index].hex(),
        "leafIndex": index,
        "treeSize": len(leaves),
        "auditPath": [sibling.hex() for sibling in inclusion_proof(index, hashes)],
        "leafSetSha256": sha256_hex(scj_bytes(leaf_set_document(entry, leaves))),
    }


# ---------------------------------------------------------------------------
# A tiny DER writer, so the RFC 3161 tests build a token independently of the
# reader they exercise.
# ---------------------------------------------------------------------------


def der_len(count: int) -> bytes:
    if count < 0x80:
        return bytes([count])
    body = count.to_bytes((count.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_len(len(content)) + content


def der_sequence(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return der(0x31, b"".join(items))


def der_integer(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return der(0x02, body)


def der_octet_string(data: bytes) -> bytes:
    return der(0x04, data)


def der_oid(encoded_hex: str) -> bytes:
    return der(0x06, bytes.fromhex(encoded_hex))


def der_explicit(tag_number: int, content: bytes) -> bytes:
    return der(0xA0 | tag_number, content)


OID_SHA256_DER = "608648016503040201"
OID_SIGNED_DATA_DER = "2a864886f70d010702"
OID_TSTINFO_DER = "2a864886f70d0109100104"


def der_oid_dotted(dotted: str) -> bytes:
    """X.690 §8.19, written out: base-128 arcs, the first two folded together."""
    arcs = [int(arc) for arc in dotted.split(".")]
    body = bytearray()
    for arc in [40 * arcs[0] + arcs[1]] + arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(chunk))
    return der(0x06, bytes(body))


def der_null() -> bytes:
    return b"\x05\x00"


def der_boolean(value: bool) -> bytes:
    return der(0x01, b"\xff" if value else b"\x00")


def der_bit_string(data: bytes, unused: int = 0) -> bytes:
    return der(0x03, bytes([unused]) + data)


def generalized_time_ms(ms: int) -> str:
    """An instant in integer milliseconds as a DER GeneralizedTime: whole seconds,
    then a fraction with its trailing zeros removed (X.690 §11.7, RFC 3161)."""
    import time

    seconds, millis = divmod(ms, 1000)
    text = time.strftime("%Y%m%d%H%M%S", time.gmtime(seconds))
    if millis:
        text += "." + ("%03d" % millis).rstrip("0")
    return text + "Z"


def accuracy_der(seconds: Optional[int] = None, millis: Optional[int] = None,
                 micros: Optional[int] = None) -> bytes:
    """RFC 3161's Accuracy; its module is IMPLICIT TAGS, so millis is [0] and
    micros [1] around an INTEGER's content octets."""
    body = b""
    if seconds is not None:
        body += der_integer(seconds)
    if millis is not None:
        body += der(0x80, der_integer(millis)[2:])
    if micros is not None:
        body += der(0x81, der_integer(micros)[2:])
    return der_sequence(body)


def tstinfo_der(
    digest: bytes,
    hash_oid_hex: str = OID_SHA256_DER,
    gen_time: str = "20260821000000Z",
    accuracy: bytes = b"",
    version: int = 1,
) -> bytes:
    return der_sequence(
        der_integer(version),
        der_oid("2a03"),  # a policy OID; its value is not checked by §10.3
        der_sequence(
            der_sequence(der_oid(hash_oid_hex), der(0x05, b"")),
            der_octet_string(digest),
        ),
        der_integer(42),
        der(0x18, gen_time.encode("ascii")),
        accuracy,
    )


def unsigned_timestamp_token(digest: bytes, hash_oid_hex: str = OID_SHA256_DER) -> bytes:
    """SignedData around the TSTInfo with no digest algorithm, no certificate and
    no SignerInfo: the token this suite used until §10.3.1 began requiring a
    signature, kept so a test can show that such a token is refused."""
    signed_data = der_sequence(
        der_integer(3),
        der_set(),
        der_sequence(
            der_oid(OID_TSTINFO_DER),
            der_explicit(0, der_octet_string(tstinfo_der(digest, hash_oid_hex))),
        ),
        der_set(),
    )
    return der_sequence(der_oid(OID_SIGNED_DATA_DER), der_explicit(0, signed_data))


# ---------------------------------------------------------------------------
# A test timestamp authority (SPEC §10.3), written from the byte layouts of RFC
# 5280, RFC 5652, RFC 3161, RFC 5035 and RFC 8017 — never from the reader it
# exercises. Its RSA keys are derived from fixed labels by a prime search, so
# the certificates rebuild byte for byte; they certify nothing, and a test that
# wants an anchor counted must hand ``test_tsa().root_der`` to the verifier as a
# trust root, as a reader would hand it theirs.
# ---------------------------------------------------------------------------

_SMALL_PRIMES = [p for p in range(3, 1000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]


def _probable_prime(n: int) -> bool:
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _label_prime(label: str, bits: int) -> int:
    import hashlib

    seed = b""
    counter = 0
    while len(seed) * 8 < bits:
        seed += hashlib.sha256(("%s/%d" % (label, counter)).encode()).digest()
        counter += 1
    candidate = int.from_bytes(seed[: bits // 8], "big") | (3 << (bits - 2)) | 1
    while not (_probable_prime(candidate) and (candidate - 1) % 65537):
        candidate += 2
    return candidate


class _RsaKey:
    def __init__(self, label: str, bits: int = 2048) -> None:
        p = _label_prime(label + "/p", bits // 2)
        q = _label_prime(label + "/q", bits // 2)
        self.n = p * q
        self.e = 65537
        self.d = pow(self.e, -1, (p - 1) * (q - 1))
        self.size = (self.n.bit_length() + 7) // 8

    def spki(self) -> bytes:
        rsa_public_key = der_sequence(der_integer(self.n), der_integer(self.e))
        return der_sequence(
            der_sequence(der_oid_dotted("1.2.840.113549.1.1.1"), der_null()),
            der_bit_string(rsa_public_key),
        )

    def sign_sha256(self, message: bytes) -> bytes:
        """RSASSA-PKCS1-v1_5 (RFC 8017 §8.2.1) over SHA-256."""
        import hashlib

        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
            message
        ).digest()
        encoded = b"\x00\x01" + b"\xff" * (self.size - len(digest_info) - 3) + b"\x00" + digest_info
        return pow(int.from_bytes(encoded, "big"), self.d, self.n).to_bytes(self.size, "big")


def _name(common_name: str) -> bytes:
    attribute = der_sequence(der_oid_dotted("2.5.4.3"), der(0x0C, common_name.encode("utf-8")))
    organisation = der_sequence(
        der_oid_dotted("2.5.4.10"), der(0x0C, b"scorch-verifier test suite - certifies nothing")
    )
    return der_sequence(der_set(organisation), der_set(attribute))


def _extension(dotted: str, critical: bool, value: bytes) -> bytes:
    return der_sequence(
        der_oid_dotted(dotted), *( [der_boolean(True)] if critical else [] ), der_octet_string(value)
    )


SHA256_WITH_RSA = der_sequence(der_oid_dotted("1.2.840.113549.1.1.11"), der_null())
OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"


def _bits(*positions: int) -> bytes:
    """A DER KeyUsage BIT STRING asserting ``positions`` (0 = digitalSignature)."""
    top = max(positions)
    value = 0
    for position in positions:
        value |= 0x80 >> position if top < 8 else (1 << (15 - position))
    size = 1 if top < 8 else 2
    raw = value.to_bytes(size, "big")
    unused = size * 8 - top - 1
    return der_bit_string(raw, unused=unused)


def make_certificate(
    issuer: "_RsaKey",
    issuer_name: bytes,
    subject: "_RsaKey",
    subject_name: bytes,
    serial: int,
    authority: bool,
    *,
    path_len: Optional[int] = None,
    eku: Optional[Tuple[str, ...]] = (OID_TIME_STAMPING,),
    eku_critical: bool = True,
    key_usage: Optional[Tuple[int, ...]] = None,
    not_before: bytes = der(0x17, b"000101000000Z"),
    not_after: bytes = der(0x18, b"20991231235959Z"),
    extra: Tuple[bytes, ...] = (),
    subject_key_identifier: Optional[bytes] = None,
    spki: Optional[bytes] = None,
) -> bytes:
    """An X.509 v3 certificate (RFC 5280 §4.1) signed sha256WithRSAEncryption."""
    if authority:
        constraints = [der_boolean(True)] + ([der_integer(path_len)] if path_len is not None else [])
        extensions = [
            _extension("2.5.29.19", True, der_sequence(*constraints)),
            _extension("2.5.29.15", True, _bits(*(key_usage or (5, 6)))),
        ]
    else:
        extensions = [
            _extension("2.5.29.19", True, der_sequence()),
            _extension("2.5.29.15", True, _bits(*(key_usage or (0,)))),
        ]
        if eku is not None:
            extensions.append(
                _extension("2.5.29.37", eku_critical, der_sequence(*[der_oid_dotted(o) for o in eku]))
            )
    if subject_key_identifier is not None:
        extensions.append(_extension("2.5.29.14", False, der_octet_string(subject_key_identifier)))
    extensions.extend(extra)
    tbs = der_sequence(
        der_explicit(0, der_integer(2)),
        der_integer(serial),
        SHA256_WITH_RSA,
        issuer_name,
        der_sequence(not_before, not_after),
        subject_name,
        spki if spki is not None else subject.spki(),
        der_explicit(3, der_sequence(*extensions)),
    )
    return der_sequence(tbs, SHA256_WITH_RSA, der_bit_string(issuer.sign_sha256(tbs)))


def _certificate(issuer: "_RsaKey", issuer_name: bytes, subject: "_RsaKey", subject_name: bytes,
                 serial: int, authority: bool) -> bytes:
    return make_certificate(issuer, issuer_name, subject, subject_name, serial, authority)


ESS_V1 = "1.2.840.113549.1.9.16.2.12"
ESS_V2 = "1.2.840.113549.1.9.16.2.47"


def ess_attribute(cert: bytes, version: int = 2, *, cert_hash: Optional[bytes] = None,
                  issuer_serial: Optional[Tuple[bytes, int]] = None,
                  hash_oid: Optional[str] = None, hash_parameters: bytes = b"") -> bytes:
    """signingCertificate (RFC 2634 §5.4) or signingCertificateV2 (RFC 5035)."""
    import hashlib

    if version == 1:
        digest = cert_hash if cert_hash is not None else hashlib.sha1(cert).digest()
        members = [der_octet_string(digest)]
    else:
        digest = cert_hash if cert_hash is not None else hashlib.sha256(cert).digest()
        members = []
        if hash_oid is not None:
            members.append(der_sequence(der_oid_dotted(hash_oid), hash_parameters))
        members.append(der_octet_string(digest))
    if issuer_serial is not None:
        issuer, serial = issuer_serial
        members.append(der_sequence(der_sequence(der(0xA4, issuer)), der_integer(serial)))
    return der_sequence(
        der_oid_dotted(ESS_V1 if version == 1 else ESS_V2),
        der_set(der_sequence(der_sequence(der_sequence(*members)))),
    )


def cms_token(
    tstinfo: bytes,
    signer_key: "_RsaKey",
    issuer_name: bytes,
    serial: int,
    certificates: List[bytes],
    *,
    ess: Optional[List[bytes]] = None,
    content_type: Optional[str] = "1.2.840.113549.1.9.16.1.4",
    message_digest: Optional[bytes] = None,
    sort_attributes: bool = True,
    digest_oid: str = "2.16.840.1.101.3.4.2.1",
    signature_oid: str = "1.2.840.113549.1.1.1",
    signature: Optional[bytes] = None,
    signer_infos: Optional[int] = None,
    sid_key_identifier: Optional[bytes] = None,
    signed_data_version: int = 3,
    trailing: bytes = b"",
    digest_parameters: bytes = b"\x05\x00",
    signature_parameters: bytes = b"\x05\x00",
    unsigned_attributes: bytes = b"",
    detached: bool = False,
    content_info_type: str = "2a864886f70d010702",
) -> bytes:
    """A CMS ContentInfo/SignedData timestamp token (RFC 5652 §5, RFC 3161
    §2.4.2) with every knob §10.3 turns on. Signs SHA-256 with RSASSA-PKCS1-v1_5
    unless ``signature`` overrides the signature value. A ``*_parameters`` of
    ``b""`` leaves that AlgorithmIdentifier's parameters absent."""
    import hashlib

    attributes = []
    if content_type is not None:
        attributes.append(der_sequence(der_oid_dotted("1.2.840.113549.1.9.3"),
                                       der_set(der_oid_dotted(content_type))))
    if message_digest is not False:
        digest = message_digest if message_digest is not None else hashlib.sha256(tstinfo).digest()
        attributes.append(der_sequence(der_oid_dotted("1.2.840.113549.1.9.4"),
                                       der_set(der_octet_string(digest))))
    attributes.extend(ess if ess is not None else [])
    if sort_attributes:
        attributes = sorted(attributes)
    signed_set = der(0x31, b"".join(attributes))
    if sid_key_identifier is not None:
        sid = der(0x80, sid_key_identifier)
        version = 3
    else:
        sid = der_sequence(issuer_name, der_integer(serial))
        version = 1
    value = signature if signature is not None else signer_key.sign_sha256(signed_set)
    signer_info = der_sequence(
        der_integer(version),
        sid,
        der_sequence(der_oid_dotted(digest_oid), digest_parameters),
        b"\xa0" + signed_set[1:],
        der_sequence(der_oid_dotted(signature_oid), signature_parameters),
        der_octet_string(value),
        unsigned_attributes,
    )
    count = 1 if signer_infos is None else signer_infos
    encapsulated = [der_oid(OID_TSTINFO_DER)]
    if not detached:
        encapsulated.append(der_explicit(0, der_octet_string(tstinfo)))
    signed_data = der_sequence(
        der_integer(signed_data_version),
        der_set(der_sequence(der_oid_dotted(digest_oid), digest_parameters)),
        der_sequence(*encapsulated),
        *([der_explicit(0, b"".join(certificates))] if certificates else []),
        der_set(*([signer_info] * count)),
    )
    return der_sequence(der_oid(content_info_type), der_explicit(0, signed_data)) + trailing


class _TestTsa:
    def __init__(self) -> None:
        self.root_key = _RsaKey("scorch-verifier test TSA root")
        self.tsa_key = _RsaKey("scorch-verifier test TSA")
        self.root_name = _name("Test TSA Root")
        self.tsa_name = _name("Test TSA")
        self.root_der = _certificate(self.root_key, self.root_name, self.root_key, self.root_name,
                                     1, True)
        self.tsa_serial = 2
        self.tsa_der = _certificate(self.root_key, self.root_name, self.tsa_key, self.tsa_name,
                                    self.tsa_serial, False)

    def token(self, tstinfo: bytes) -> bytes:
        """A TimeStampToken (RFC 3161 §2.4.2) around ``tstinfo``: one SignerInfo,
        signed attributes contentType, messageDigest and signingCertificateV2
        (RFC 5035), in DER SET OF order, and both certificates."""
        return cms_token(
            tstinfo, self.tsa_key, self.root_name, self.tsa_serial,
            [self.tsa_der, self.root_der], ess=[ess_attribute(self.tsa_der)],
        )


_TSA: List[_TestTsa] = []
_KEYS: Dict[str, "_RsaKey"] = {}


def test_tsa() -> _TestTsa:
    """Built once per process: the prime search is the slow part."""
    if not _TSA:
        _TSA.append(_TestTsa())
    return _TSA[0]


test_tsa.__test__ = False  # not a test, whatever its name


def test_key(label: str, bits: int = 2048) -> "_RsaKey":
    """Another RSA key derived from ``label``, built once per process."""
    name = "%s/%d" % (label, bits)
    if name not in _KEYS:
        _KEYS[name] = _RsaKey("scorch-verifier test key " + label, bits)
    return _KEYS[name]


test_key.__test__ = False


def test_name(common_name: str) -> bytes:
    return _name(common_name)


test_name.__test__ = False


def timestamp_token(
    digest: bytes,
    hash_oid_hex: str = OID_SHA256_DER,
    gen_time: str = "20260821000000Z",
    accuracy: bytes = b"",
) -> bytes:
    """A TimeStampToken over ``digest``, signed by the test authority."""
    return test_tsa().token(tstinfo_der(digest, hash_oid_hex, gen_time, accuracy))


# ---------------------------------------------------------------------------
# A tiny OpenTimestamps writer (SPEC §10.4)
# ---------------------------------------------------------------------------

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00" + bytes.fromhex("bf89e2e884e89294")


def varuint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varbytes(data: bytes) -> bytes:
    return varuint(len(data)) + data


def ots_pending(digest: bytes, uri: bytes = b"https://alice.btc.calendar.test") -> bytes:
    attestation = (
        b"\x00" + bytes.fromhex("83dfe30d2ef90c8e") + varbytes(varbytes(uri))
    )
    # append an operand, then hash with sha256, then attest
    timestamp = b"\xf0" + varbytes(b"\x01\x02") + b"\x08" + attestation
    return OTS_MAGIC + varuint(1) + b"\x08" + digest + timestamp


def anchor_bundle(entry: Entry, *, include_rfc3161: bool = True) -> Dict[str, object]:
    import base64

    digest = bytes.fromhex(entry.entry_hash)
    anchors: List[Dict[str, object]] = []
    if include_rfc3161:
        # A real token from the test authority, a second after the entry: an
        # honest row, which no trust root the reader has NOT supplied can make
        # count (§10.3.6). confirmedAt is its genTime, to the millisecond.
        authority = test_tsa()
        chain_der = authority.tsa_der + authority.root_der
        stamped = entry.published_at + 1000
        anchors.append(
            {
                "kind": "rfc3161",
                "service": "example TSA",
                "serviceUrl": "https://tsa.test/tsr",
                "state": "confirmed",
                "attestedHash": entry.entry_hash,
                "submittedAt": entry.published_at,
                "confirmedAt": stamped,
                "proof": base64.b64encode(
                    timestamp_token(digest, gen_time=generalized_time_ms(stamped))
                ).decode("ascii"),
                "certificateChain": {
                    "der": base64.b64encode(chain_der).decode("ascii"),
                    "sha256": sha256_hex(chain_der),
                    "source": "the token itself",
                },
                "revocation": {
                    "status": "good",
                    "response": None,
                    "source": "ocsp",
                    "checkedAt": entry.published_at + 2000,
                    "note": "a certificate in the token could not be read",
                },
            }
        )
    anchors.append(
        {
            "kind": "opentimestamps",
            "service": "opentimestamps",
            "serviceUrl": None,
            "state": "pending",
            "attestedHash": entry.entry_hash,
            "submittedAt": entry.published_at,
            "confirmedAt": None,
            "proof": base64.b64encode(ots_pending(digest)).decode("ascii"),
            "certificateChain": None,
            "revocation": None,
        }
    )
    return {
        "bundleFormatVersion": 1,
        "entry": {"seq": entry.seq, "entryHash": entry.entry_hash},
        "anchors": anchors,
    }


# ---------------------------------------------------------------------------
# A whole artifact directory
# ---------------------------------------------------------------------------


def write_artifact_directory(
    root: str,
    length: int = 3,
    format_version: int = 1,
    envelope: bool = False,
) -> Tuple[List[Entry], Dict[int, List[Leaf]]]:
    """Write a whole artifact directory.

    ``envelope`` picks §9.1's CONFORMING shape over the legacy bare array. It
    defaults to the legacy shape only because the dev-chain fixture uses it;
    ``tests/test_entries_envelope.py`` runs the loaders over both.
    """
    entries, leaf_sets = build_chain(length, format_version)
    os.makedirs(os.path.join(root, "leaf-sets"), exist_ok=True)
    os.makedirs(os.path.join(root, "anchors"), exist_ok=True)
    os.makedirs(os.path.join(root, "proofs"), exist_ok=True)

    payload = (
        entries_envelope(entries)
        if envelope
        else [entry_json(entry) for entry in entries]
    )
    with open(os.path.join(root, "entries.json"), "wb") as handle:
        handle.write(json.dumps(payload, indent=2).encode("utf-8"))

    for entry in entries:
        leaves = leaf_sets[entry.seq]
        document = leaf_set_document(entry, leaves)
        raw = scj_bytes(document)
        path = os.path.join(root, "leaf-sets", "%d.json" % entry.seq)
        with open(path, "wb") as handle:
            handle.write(raw)
        with open(path + ".etag", "w", encoding="utf-8") as handle:
            handle.write('"%s"' % sha256_hex(raw))
        with open(os.path.join(root, "anchors", "%d.json" % entry.seq), "wb") as handle:
            handle.write(json.dumps(anchor_bundle(entry)).encode("utf-8"))

    head = entries[-1]
    with open(os.path.join(root, "proofs", "head.json"), "wb") as handle:
        handle.write(
            json.dumps(proof_document(head, leaf_sets[head.seq], 1)).encode("utf-8")
        )

    with open(os.path.join(root, "metadata-a.json"), "wb") as handle:
        handle.write(json.dumps(METADATA_A).encode("utf-8"))
    with open(os.path.join(root, "holders.json"), "wb") as handle:
        handle.write(json.dumps({"holderIds": [HOLDER_HOUSE]}).encode("utf-8"))

    return entries, leaf_sets
