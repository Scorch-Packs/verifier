"""SPEC §10 — external attestations: the bundle, RFC 3161 tokens, OpenTimestamps.

§10.1 is the sentence the rest of this module hangs on: both services timestamp a
32-byte digest, and that digest is the entry's ``entryHash``, which is
``SHA256(entryPreimage)``. So the "file" being timestamped is the entry preimage
of §6.3, whose byte layout is fully specified — which is what makes an
attestation checkable by a stranger with an ordinary client. Anchoring a bare
number nobody could tie back to an entry would be an attestation to nothing.

An RFC 3161 anchor is checked by :mod:`verifier.rfc3161` — §10.3.1's twelve
checks, the token's signature and its signer's chain to a trust root the reader
supplied among them — and only a row that passes all twelve is counted as an
external confirmation. With no root supplied none is: "this authority is not one
you have told this verifier to trust", never "this timestamp is invalid".

An OpenTimestamps anchor is read by §10.4's local checks and given one of
§10.4.1's outcomes, and since 1.15 none is counted: a confirmation needs the
Bitcoin block its attestation names, obtained from a source the reader chose, and
the specification defines no such source. Before 1.15 a ``confirmed`` row whose
proof declared the right digest was counted whatever its attestations were — a
pending-only proof, an unrecognised tag, a block height no chain has reached —
because the digest and the ``state`` are both the publisher's to write.

What this module still does NOT do, and says so in the report: it checks no
Bitcoin block (§10.4.1), and it does not check an RFC 3161 signer's revocation
status (§10.3.6). The two kinds are counted apart (§10.2), because they do not
meet one rule.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import rfc3161
from .der import DerError, decode_oid, read_der  # noqa: F401 (re-exported)
from .canonical_json import READ_RANGE_REFUSAL, beyond_read_range
from .display import cut, shown, shown_list
from .hashes import HashFormatError, require_bare_hash, sha256_hex
from .report import CapabilityError, Finding, IntegrityError, Kind
from .void_references import round_scheduled_ms

BUNDLE_FORMAT_VERSION = 1

KINDS = ("rfc3161", "opentimestamps", "public_archive")
STATES = ("pending", "confirmed", "failed")


class BundleError(IntegrityError):
    """The bundle was read and is not in the shape §10.2 defines."""


class OtsError(ValueError):
    """The bytes are not readable as a detached OpenTimestamps proof."""


class OtsUnknownOp(Exception):
    """A timestamp op this reader does not implement.

    **Not an** :class:`OtsError`, and the distinction is the whole point. §10.4:
    *"An unrecognised op or tag SHOULD be reported and MUST NOT be refused — the
    format is extensible and a real client accepts ops this table does not
    list."* An unknown op was raising ``OtsError``, which the bundle checker
    reports as an INTEGRITY failure, so an honest ``.ots`` file carrying one
    extra op flipped the top-line verdict to FAILED. The tag path had this right
    and the op path did not — the same rule reaching one of the two places the
    condition holds. Found by review.

    The walk cannot continue past one, because the operand width of an unknown
    op is unknowable, so it stops and says where. That is a statement about this
    reader, which is what a capability failure is.
    """

    def __init__(self, op: int, offset: int) -> None:
        super().__init__("unknown timestamp op 0x%02x" % op)
        self.op = op
        self.offset = offset


class OtsBeyondBound(Exception):
    """A proof holds more than this reader reads of one (§10.4.2), and the message says
    what. **Not an** :class:`OtsError`, for :class:`OtsUnknownOp`'s reason: it is a
    statement about this reader, and the proof may be perfectly good."""


# ---------------------------------------------------------------------------
# SPEC §10.4 — OpenTimestamps
# ---------------------------------------------------------------------------

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00" + bytes.fromhex("bf89e2e884e89294")
assert len(OTS_MAGIC) == 31, "SPEC §10.4 states the magic is 31 bytes"

OTS_HASH_OPS = {0x02: ("sha1", 20), 0x03: ("ripemd160", 20), 0x08: ("sha256", 32), 0x67: ("keccak256", 32)}
OTS_APPEND = 0xF0
OTS_PREPEND = 0xF1
OTS_ATTESTATION = 0x00
OTS_FORK = 0xFF

#: Attestation tags. Any tag not listed is reported by its hex rather than
#: refused: an unknown attestation is something this reader does not recognise,
#: which is a capability statement about the reader.
OTS_ATTESTATION_TAGS = {
    "83dfe30d2ef90c8e": "pending",
    "0588960d73d71901": "bitcoin",
    "06869a0d73d71b45": "litecoin",
    "30fe8087b5c7ead7": "ethereum",
}

#: §10.4.2: the most levels followed. An op on a path is two of them, so 128 ops; the longer
#: path in ``fixtures/dev-chain/`` is 77.
OTS_MAX_DEPTH = 256

#: §10.4.2 (1.28): the most attestations read of one proof. Each can be eleven bytes and
#: becomes an object of some two hundred and sixty. The two proofs of
#: ``fixtures/dev-chain/`` carry two and one.
OTS_MAX_ATTESTATIONS = 1024


@dataclass
class OtsAttestation:
    tag_hex: str
    name: str
    detail: str
    #: The block height a Bitcoin, Litecoin or Ethereum attestation names, as
    #: READ FROM THE FILE. Nothing here checks that a block at it exists.
    height: Optional[int] = None


# SPEC §10.4.1 — one outcome per opentimestamps row, decided in the table's
# order. There is deliberately no CONFIRMED: it needs the named block's header
# from a source the reader chose (§10.4.1's steps 3 and 4), the specification
# defines none, and a constant nothing can reach would be a promise this program
# does not keep. Its count is reported as `confirmed_by_kind["opentimestamps"]`,
# which is therefore always 0.
OTS_UNAVAILABLE = "UNAVAILABLE"
OTS_FAILED = "FAILED"
OTS_INCOMPLETE = "INCOMPLETE"
OTS_UNVERIFIED = "UNVERIFIED"
OTS_CONTRADICTION = "CONTRADICTION"
OTS_PENDING = "PENDING"
OTS_OUTCOMES = (
    OTS_UNVERIFIED, OTS_PENDING, OTS_CONTRADICTION, OTS_FAILED, OTS_INCOMPLETE, OTS_UNAVAILABLE,
)

#: The one attestation §10.4.1 defines a confirmation against.
OTS_BITCOIN = "bitcoin"


@dataclass
class OtsProof:
    major_version: int
    hash_op: str
    digest_hex: str
    attestations: List[OtsAttestation] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    #: The op byte that stopped the walk, if one did. Reported as a CAPABILITY
    #: finding, never as an integrity one (§10.4).
    unrecognised_op: Optional[int] = None
    #: The bound of §10.4.2 that stopped the walk, if one did, in words. CAPABILITY too.
    beyond: Optional[str] = None

    @property
    def stopped(self) -> bool:
        """The walk did not reach the proof's end, so what lies past it is unknown."""
        return self.beyond is not None or self.unrecognised_op is not None


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def read(self, count: int) -> bytes:
        if self.offset + count > len(self.data):
            raise OtsError("ran off the end of the proof")
        chunk = self.data[self.offset:self.offset + count]
        self.offset += count
        return chunk

    def read_byte(self) -> int:
        return self.read(1)[0]

    def read_varuint(self) -> int:
        value = 0
        shift = 0
        while True:
            byte = self.read_byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise OtsError("implausible varuint")

    def read_varbytes(self) -> bytes:
        return self.read(self.read_varuint())

    @property
    def exhausted(self) -> bool:
        return self.offset >= len(self.data)


def parse_ots(data: bytes) -> OtsProof:
    """Read a detached ``.ots`` file far enough to report what it commits to.

    The MUST of §10.4 is only that the file's declared 32-byte digest equals
    ``attestedHash``. Walking the timestamp tree is a SHOULD, and a *pending*
    attestation is an ordinary state — a proof is upgraded hours after
    submission once the public record commits, so reporting pending as a failure
    would be wrong.
    """
    reader = _Reader(data)
    if reader.read(len(OTS_MAGIC)) != OTS_MAGIC:
        raise OtsError("this is not a detached OpenTimestamps proof (bad magic)")
    major = reader.read_varuint()
    notes: List[str] = []
    if major != 1:
        raise CapabilityError(
            "the OpenTimestamps proof declares major version %d; this verifier reads "
            "version 1. The proof may be perfectly good." % major,
            where="opentimestamps",
        )
    op = reader.read_byte()
    if op not in OTS_HASH_OPS:
        # A file-hash op outside the table has an unknowable digest width, so
        # nothing after it can be read. That is a limit of this reader, not a
        # defect in the file — the same taxonomy point as the timestamp ops
        # below, one field earlier, and it was raising OtsError here too.
        #
        # A KNOWN but wrong op is a different matter and stays an integrity
        # finding at the call site: §10.4 warns that 0x67 (keccak256) also
        # yields 32 bytes, so a proof whose op byte is 0x67 and whose digest
        # happens to equal attestedHash is an attestation to a different
        # function's output.
        raise CapabilityError(
            "the OpenTimestamps proof declares file-hash op 0x%02x, which this reader does "
            "not implement, so it cannot know how many digest bytes follow. The proof may "
            "be perfectly good." % op,
            where="opentimestamps",
        )
    name, size = OTS_HASH_OPS[op]
    digest = reader.read(size)
    attestations: List[OtsAttestation] = []
    unrecognised_op: Optional[int] = None
    beyond: Optional[str] = None
    try:
        _parse_timestamp(reader, attestations, 0)
    except OtsUnknownOp as exc:
        unrecognised_op = exc.op
    except OtsBeyondBound as exc:
        beyond = str(exc)
    if not reader.exhausted and unrecognised_op is None and beyond is None:
        notes.append(
            "%d trailing bytes after the timestamp tree were not read"
            % (len(reader.data) - reader.offset)
        )
    return OtsProof(
        major_version=major,
        hash_op=name,
        digest_hex=digest.hex(),
        attestations=attestations,
        notes=notes,
        unrecognised_op=unrecognised_op,
        beyond=beyond,
    )


def _parse_timestamp(reader: _Reader, out: List[OtsAttestation], depth: int) -> None:
    """``timestamp := (0xff item)* item``"""
    if depth > OTS_MAX_DEPTH:
        raise OtsBeyondBound("holds more than %d ops on one path" % (OTS_MAX_DEPTH // 2))
    tag = reader.read_byte()
    while tag == OTS_FORK:
        _parse_item(reader, out, depth + 1)
        tag = reader.read_byte()
    _parse_item(reader, out, depth + 1, tag)


def _parse_item(
    reader: _Reader, out: List[OtsAttestation], depth: int, tag: Optional[int] = None
) -> None:
    """``item := 0x00 attestation | op timestamp``"""
    if tag is None:
        tag = reader.read_byte()
    if tag == OTS_ATTESTATION:
        if len(out) >= OTS_MAX_ATTESTATIONS:
            raise OtsBeyondBound("carries more than %d attestations" % OTS_MAX_ATTESTATIONS)
        out.append(_parse_attestation(reader))
        return
    if tag in (OTS_APPEND, OTS_PREPEND):
        reader.read_varbytes()
    elif tag in OTS_HASH_OPS:
        pass
    else:
        # Reported, never refused (§10.4). The attestations found before this
        # point are kept — `out` is the caller's list — so a proof with a real
        # Bitcoin attestation ahead of an unknown op still reports it.
        raise OtsUnknownOp(tag, reader.offset - 1)
    _parse_timestamp(reader, out, depth + 1)


def _parse_attestation(reader: _Reader) -> OtsAttestation:
    """``attestation := tag[8] varbytes(payload)``"""
    tag = reader.read(8)
    payload = reader.read_varbytes()
    tag_hex = tag.hex()
    name = OTS_ATTESTATION_TAGS.get(tag_hex, "unrecognised")
    detail = ""
    height: Optional[int] = None
    inner = _Reader(payload)
    try:
        if name == "pending":
            detail = "upgrade from " + shown(inner.read_varbytes().decode("utf-8", "replace"))
        elif name in ("bitcoin", "litecoin", "ethereum"):
            height = inner.read_varuint()
            detail = "names block height %d, read from the file" % height
        else:
            detail = "%d byte payload" % len(payload)
    except (OtsError, UnicodeDecodeError):
        # §10.4.1: a Bitcoin attestation whose payload is not a readable height
        # names no block, and is treated as one this reader does not recognise.
        height = None
        detail = "%d byte payload, not readable in the shape this tag usually takes" % len(
            payload
        )
    return OtsAttestation(tag_hex=tag_hex, name=name, detail=detail, height=height)


# ---------------------------------------------------------------------------
# SPEC §10.2 — the bundle
# ---------------------------------------------------------------------------


@dataclass
class Anchor:
    kind: str
    #: As served, of whatever type: read by nothing and shown only quoted.
    service: Any
    service_url: Optional[str]
    state: str
    attested_hash: str
    submitted_at: int
    confirmed_at: Optional[int]
    proof_b64: Optional[str]
    certificate_chain: Optional[Dict[str, Any]]
    revocation: Optional[Dict[str, Any]]


@dataclass
class Bundle:
    bundle_format_version: int
    entry_seq: int
    entry_hash: str
    anchors: List[Anchor]


def _require_int(obj: Dict[str, Any], key: str, where: str) -> int:
    if key not in obj:
        raise BundleError("%s is missing the required field %r" % (where, key))
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise BundleError("%s.%s must be an integer" % (where, key))
    return value


def parse_bundle(payload: Any, where: str = "anchor bundle") -> Bundle:
    if not isinstance(payload, dict):
        raise BundleError("%s must be a JSON object" % where)
    version = _require_int(payload, "bundleFormatVersion", where)
    if version != BUNDLE_FORMAT_VERSION:
        raise CapabilityError(
            "%s declares bundleFormatVersion %s; this verifier implements %d. The bundle "
            "may be perfectly good." % (where, shown(version), BUNDLE_FORMAT_VERSION),
            where=where,
        )
    entry = payload.get("entry")
    if not isinstance(entry, dict):
        raise BundleError("%s.entry must be an object carrying seq and entryHash" % where)
    seq = _require_int(entry, "seq", where + ".entry")
    if beyond_read_range(seq):
        # §1's read range, for the one integer of a bundle it names.
        raise BundleError(READ_RANGE_REFUSAL % (where + ".entry.seq", shown(seq)))
    try:
        # §2.1: bare-only. `require_lower_hex` refused a prefixed one too, but
        # with a message about the wrong thing — "is not hex" rather than the
        # rule that actually forbids it.
        entry_hash = require_bare_hash(entry.get("entryHash"), where + ".entry.entryHash")
    except HashFormatError as exc:
        raise BundleError(str(exc)) from exc

    raw_anchors = payload.get("anchors")
    if not isinstance(raw_anchors, list):
        # §9.4: an entry with no attestations is an empty list and a 200.
        # "Nobody has recorded this entry yet" is an answer; a missing array is
        # not the same thing.
        raise BundleError("%s.anchors must be an array (empty is a valid answer)" % where)

    anchors: List[Anchor] = []
    for index, element in enumerate(raw_anchors):
        anchor_where = "%s.anchors[%d]" % (where, index)
        if not isinstance(element, dict):
            raise BundleError("%s must be an object" % anchor_where)
        kind = element.get("kind")
        if kind not in KINDS:
            raise BundleError(
                "%s.kind must be one of %s, got %s"
                % (anchor_where, ", ".join(KINDS), shown(kind))
            )
        state = element.get("state")
        if state not in STATES:
            raise BundleError(
                "%s.state must be one of %s, got %s"
                % (anchor_where, ", ".join(STATES), shown(state))
            )
        try:
            # Not named in §2.1's list, and covered by the sentence above it:
            # "Every other hex field is bare, always."
            attested = require_bare_hash(
                element.get("attestedHash"), anchor_where + ".attestedHash"
            )
        except HashFormatError as exc:
            raise BundleError(str(exc)) from exc
        proof = element.get("proof")
        if proof is not None and not isinstance(proof, str):
            raise BundleError("%s.proof must be a base64 string or null" % anchor_where)
        anchors.append(
            Anchor(
                kind=kind,
                service=element.get("service", ""),
                service_url=element.get("serviceUrl"),
                state=state,
                attested_hash=attested,
                submitted_at=_require_int(element, "submittedAt", anchor_where),
                confirmed_at=element.get("confirmedAt"),
                proof_b64=proof,
                certificate_chain=element.get("certificateChain"),
                revocation=element.get("revocation"),
            )
        )
    return Bundle(
        bundle_format_version=version, entry_seq=seq, entry_hash=entry_hash, anchors=anchors
    )


@dataclass
class Rfc3161Outcome:
    """§12's C14 for one ``rfc3161`` row: its outcome, the check that decided it,
    and — for a row marked ``confirmed`` whose entry names a round — §10.3.7's
    answer."""

    index: int
    state: str
    outcome: str
    check: int = 0
    round_answer: Optional[str] = None


@dataclass
class OtsOutcome:
    """§10.4.1 for one ``opentimestamps`` row: its outcome and, when it carries
    any, the Bitcoin heights its proof names — read from the file, never
    checked."""

    index: int
    state: str
    outcome: str
    bitcoin_heights: List[int] = field(default_factory=list)


@dataclass
class BundleResult:
    seq: int
    checked: int = 0
    #: Outside parties whose proof this program actually checked and accepted,
    #: each by ITS KIND's rule (§10.2). NOT the publisher's `state` count — see
    #: the note at the tally — and never one standard: see ``confirmed_by_kind``.
    confirmed_external: int = 0
    #: The same count per kind, which is how §10.2 requires it to be reported:
    #: an rfc3161 anchor counts on §10.3's confirmation, an opentimestamps one on
    #: §10.4's MUSTs, and a total would read as though both met one rule.
    confirmed_by_kind: Dict[str, int] = field(
        default_factory=lambda: {"rfc3161": 0, "opentimestamps": 0}
    )
    #: Copies Scorch published itself. Corroborate nothing; counted separately
    #: because SPEC 10.2 forbids counting them as external at all.
    self_archived: int = 0
    #: Marked `confirmed` by the publisher and NOT counted by this program.
    claimed_but_unchecked: int = 0
    #: Every rfc3161 row's outcome (§12's C14), in bundle order.
    rfc3161: List[Rfc3161Outcome] = field(default_factory=list)
    #: Every opentimestamps row's outcome (§10.4.1), in bundle order. None of
    #: them is counted: see ``OTS_OUTCOMES``.
    opentimestamps: List[OtsOutcome] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def verify_bundle(
    bundle: Bundle,
    recomputed_entry_hash: Optional[str],
    where: str = "anchor bundle",
    published_at_ms: Optional[int] = None,
    trust: Optional[rfc3161.TrustRoots] = None,
    round_number: Optional[int] = None,
    run: Optional[rfc3161.RunWork] = None,
) -> BundleResult:
    """Check every anchor's attested digest against the recomputed entry hash,
    and every rfc3161 anchor's token by §10.3.

    The comparison that matters is against a hash **this verifier recomputed from
    the preimage** (§10.3.3 step 3). Comparing an attested digest to the entry hash
    the log published would prove only that two copies of the same number agree.

    ``trust`` is the reader's trust roots (§10.3.6) — None or empty means none was
    supplied, and then no rfc3161 anchor is counted. ``round_number`` is the
    Quicknet round the anchored entry's BOUND commitment document names, when it
    is a snapshot or a void (§10.3.7); the caller takes it from C11, never from a
    document C11 did not bind. ``run`` is the work this run's rfc3161 anchors share
    (§10.3.9), one object over every bundle; without one, this bundle is the run.
    """
    run = run if run is not None else rfc3161.RunWork()
    result = BundleResult(seq=bundle.entry_seq)
    findings = result.findings
    roots = trust if trust is not None else rfc3161.TrustRoots()

    if recomputed_entry_hash is None:
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "no independently recomputed entry hash was available for seq %d, so the "
                "attested digests could only be compared against the number the bundle "
                "itself carries" % bundle.entry_seq,
            )
        )
    elif bundle.entry_hash != recomputed_entry_hash:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the bundle names entryHash %s for seq %d, but that entry hashes to %s"
                % (bundle.entry_hash, bundle.entry_seq, recomputed_entry_hash),
            )
        )

    target = recomputed_entry_hash or bundle.entry_hash

    if not bundle.anchors:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "entry %d carries no attestations. §9.4: 'nobody has recorded this entry "
                "yet' is an answer, and it is a different answer from 'there is no such "
                "entry'. A head nobody outside has observed can have its contents replaced "
                "silently (§6.5)." % bundle.entry_seq,
            )
        )

    for index, anchor in enumerate(bundle.anchors):
        # §10.3.8: `service` is "the publisher's words", and it heads every finding
        # on this row — so it is quoted, or it could finish the heading and begin a
        # finding of its own.
        anchor_where = "%s[%d] %s/%s" % (where, index, anchor.kind, shown(anchor.service))
        result.checked += 1

        if anchor.attested_hash != target:
            findings.append(
                Finding(
                    Kind.INTEGRITY,
                    anchor_where,
                    "attestedHash %s is not the entry hash %s" % (anchor.attested_hash, target),
                )
            )
            if anchor.kind == "rfc3161":
                # §10.3.1 check 3, which is also §10.2's bundle rule: it fails a
                # confirmed row, and it is a finding on any row.
                result.rfc3161.append(
                    Rfc3161Outcome(
                        index, anchor.state,
                        rfc3161.FAILED if anchor.state == "confirmed" else rfc3161.NOT_ASKED,
                        3,
                    )
                )
            elif anchor.kind == "opentimestamps":
                # §10.4.1's table: an attestedHash that is not the entry hash
                # is failed, on any row, like every other integrity finding here.
                result.opentimestamps.append(OtsOutcome(index, anchor.state, OTS_FAILED))
            continue

        if anchor.state == "failed":
            findings.append(
                Finding(
                    Kind.NOTE,
                    anchor_where,
                    "state is 'failed' — set by hand on an attestation later found bad. It "
                    "is served deliberately and does not count as an external confirmation.",
                )
            )
        elif anchor.state == "pending":
            findings.append(
                Finding(
                    Kind.NOTE,
                    anchor_where,
                    "state is 'pending' — an ordinary state, not a failure. It does not "
                    "count as an external confirmation.",
                )
            )

        # Whether the proof checked out is RETURNED by the checker rather than
        # inferred from what it appended, and both earlier attempts at inferring
        # it were wrong in opposite directions: counting integrity findings
        # alone let an anchor with `proof: null` through, and widening to
        # availability then disqualified a perfectly good anchor because an
        # unrelated finding said this program had no publishedAt to compare a
        # genTime against. A derived signal that means two things is not a
        # signal. Both caught by the tests, neither by reading.
        proof_held_up = False
        outcome: Optional[Rfc3161Outcome] = None
        ots: Optional[OtsOutcome] = None
        if anchor.kind == "rfc3161":
            outcome = _check_rfc3161(
                anchor, index, target, anchor_where, findings, published_at_ms,
                recomputed=recomputed_entry_hash is not None,
                roots=roots,
                round_number=round_number,
                run=run,
            )
            result.rfc3161.append(outcome)
            proof_held_up = outcome.outcome == rfc3161.CONFIRMED
        elif anchor.kind == "opentimestamps":
            # §10.4.1: the local checks never make a confirmation, so
            # proof_held_up stays False for every opentimestamps row. Until 1.15
            # it was _check_ots's answer to "did the digest match", and the row
            # was counted on that and on the publisher's `state`.
            ots = _check_ots(
                anchor,
                index,
                target,
                anchor_where,
                findings,
                recomputed=recomputed_entry_hash is not None,
            )
            result.opentimestamps.append(ots)
        else:
            findings.append(
                Finding(
                    Kind.NOTE,
                    anchor_where,
                    "a public_archive anchor is a copy Scorch published itself. There is no "
                    "cryptographic proof in it for this verifier to check, and §10.2 forbids "
                    "counting it as an external confirmation at all — it corroborates nothing "
                    "on its own.",
                )
            )

        # §10.2 sets TWO bars here and this package cleared neither. It counted
        # `state == "confirmed"` alone, so a `public_archive` row — Scorch's OWN
        # copy — was counted as an outside party, and so was an rfc3161 row whose
        # token could not be read at all:
        #
        #   "public_archive ... MUST NEVER be counted as an external
        #    confirmation", and "MUST NOT count `confirmed` on the strength of
        #    `state` alone, which is a publisher-written string."
        #
        # So the count now needs an outside KIND, the publisher's label, AND
        # this program having actually checked the proof without objecting.
        # Found by review.
        # And since SPEC 10.3.1, "without objecting" means, for rfc3161, all
        # twelve checks and a chain to a root the reader supplied: 1.12 counted a
        # token nobody signed.
        if anchor.state != "confirmed":
            continue
        if anchor.kind == "public_archive":
            result.self_archived += 1
        elif proof_held_up:
            result.confirmed_external += 1
            result.confirmed_by_kind[anchor.kind] += 1
        else:
            result.claimed_but_unchecked += 1
            if outcome is not None:
                findings.append(Finding(Kind.NOTE, anchor_where, _not_counted(outcome)))
            elif ots is not None and ots.outcome in (OTS_UNVERIFIED, OTS_CONTRADICTION):
                findings.append(Finding(Kind.NOTE, anchor_where, _ots_not_counted(ots)))
            else:
                findings.append(
                    Finding(
                        Kind.NOTE,
                        anchor_where,
                        "the publisher marks this anchor 'confirmed' and this program could not "
                        "check its proof, so it is NOT counted as an external confirmation. "
                        "§10.2: `state` is a publisher-written string and establishes nothing on "
                        "its own.",
                    )
                )

    return result


def _ots_not_counted(ots: OtsOutcome) -> str:
    """The note for a ``confirmed`` opentimestamps row whose proof was read.

    Only two outcomes reach here: a failed, incomplete or unavailable row has
    its own finding already and takes the general note."""
    if ots.outcome == OTS_UNVERIFIED:
        return (
            "the publisher marks this anchor 'confirmed', and its proof carries a Bitcoin "
            "attestation naming block height %s — read from the file. No block was checked: "
            "nothing here shows that a block at that height exists, that this proof's "
            "commitment is in it, or that it is in the chain you accept, so it is NOT counted "
            "as an external confirmation (§10.4.1). This verifier counts no OpenTimestamps "
            "anchor: the specification defines no source of block headers it could check one "
            "against." % shown_list(ots.bitcoin_heights)
        )
    return (
        "PUBLISHER OBLIGATION: the publisher marks this anchor 'confirmed', and its proof, read "
        "to its end, carries no Bitcoin attestation. 'confirmed' states that the proof was "
        "upgraded to one, and this proof contradicts it. It is NOT counted as an external "
        "confirmation (§10.4.1). It is not an integrity failure and is not reported as one: "
        "the proof's digest holds, and an attestation this verifier does not recognise MUST "
        "NOT be refused (§10.4)."
    )


def _not_counted(outcome: Rfc3161Outcome) -> str:
    if outcome.outcome == rfc3161.UNTRUSTED:
        return (
            "the publisher marks this anchor 'confirmed', and its token is everything §10.3 "
            "asks of a token, so it is NOT counted only because no trust root you supplied "
            "reaches its signer (§10.3.6). Whether to trust this authority is your decision, "
            "not the publisher's and not this program's."
        )
    said = {
        rfc3161.FAILED: "did not hold (integrity)",
        rfc3161.INCOMPLETE: "could not be judged by this verifier (capability)",
        rfc3161.UNAVAILABLE: "could not be run, what it needs not being available (availability)",
    }[outcome.outcome]
    return (
        "the publisher marks this anchor 'confirmed' and §10.3.1's check %d %s, so it is NOT "
        "counted as an external confirmation. §10.2: `state` is a publisher-written string "
        "and establishes nothing on its own." % (outcome.check, said)
    )


#: The literal a reader looks for when a comparison was NOT independent. Kept as
#: a constant so a guard can assert on it rather than on a re-typed copy.
NOT_RECOMPUTED_MARKER = "THE BUNDLE DECLARES"


def target_hash_phrase(recomputed: bool) -> str:
    """How every anchor note names the number it compared an attestation to.

    **One function, because two copies of this sentence drifted apart and only
    one of them was fixed.** §10.2 is explicit: *"attestedHash proves nothing
    against entry.entryHash beside it. Both are publisher-written."* Where a run
    obtained no entries document (§9.1), no entry hash can be recomputed and the
    comparison really is between two numbers the publisher wrote. That was the
    normal path while the publisher held §9.1 shut, and is still any run without
    one.

    Round one of review fixed the RFC 3161 note and left the OpenTimestamps note
    saying *"the .ots file commits to the recomputed entry hash"* on the very
    same un-recomputed path. The guard written alongside the fix was a literal
    negative assertion against the RFC 3161 wording, so the OpenTimestamps
    phrasing walked straight past it. Both notes now take their words from here,
    and the guard asserts on :data:`NOT_RECOMPUTED_MARKER` appearing once per
    anchor rather than on one spelling being absent.
    """
    if recomputed:
        return "the entry hash this verifier recomputed"
    return (
        "the entry hash %s (not independently recomputed — no entries document was "
        "available, so this comparison is between two numbers the publisher wrote)"
        % NOT_RECOMPUTED_MARKER
    )


def _decode_proof(anchor: Anchor, where: str, findings: List[Finding]) -> Optional[bytes]:
    if anchor.proof_b64 is None:
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "the anchor carries no proof, so nothing could be checked beyond the "
                "attested digest it declares",
            )
        )
        return None
    try:
        return base64.b64decode(anchor.proof_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        findings.append(
            Finding(Kind.INTEGRITY, where, "the proof is not valid base64: %s" % exc)
        )
        return None


_ROUND_WORDS = {
    rfc3161.ROUND_ESTABLISHED: "ESTABLISHES that this entry existed before its round",
    rfc3161.ROUND_NOT_CONFIRMED: (
        "establishes nothing about the round: it is not an external confirmation (§10.3.1)"
    ),
    rfc3161.ROUND_NO_ACCURACY: (
        "establishes nothing about the round: its token states no accuracy, so there is no "
        "instant before which it was certainly made"
    ),
    rfc3161.ROUND_REACHES: (
        "establishes nothing about the round: genTime plus its accuracy is at or after the "
        "round's scheduled instant"
    ),
}


def _check_rfc3161(
    anchor: Anchor,
    index: int,
    target_hash: str,
    where: str,
    findings: List[Finding],
    published_at_ms: Optional[int] = None,
    recomputed: bool = True,
    roots: Optional[rfc3161.TrustRoots] = None,
    round_number: Optional[int] = None,
    run: Optional[rfc3161.RunWork] = None,
) -> Rfc3161Outcome:
    """§10.3 for one row: §10.3.1's checks, decided for a ``confirmed`` row and
    only reported for any other."""
    roots = roots if roots is not None else rfc3161.TrustRoots()
    row_findings: List[Finding] = []
    chain_der: Optional[bytes] = None
    if anchor.certificate_chain is not None:
        chain_der = _check_certificate_chain(anchor.certificate_chain, where, row_findings)
    if anchor.revocation is not None:
        _report_revocation(anchor.revocation, where, row_findings)
    else:
        # SPEC 10.3 makes this a MUST and this branch did not exist, so the
        # commonest real case -- both dev-chain rfc3161 rows carry
        # `revocation: null` -- produced no output at all. Silence is not the
        # inversion the spec fears, but the MUST was unmet, and the whole point
        # of capturing revocation at stamping time is that its ABSENCE is
        # permanent and has to be said out loud. Found by review.
        row_findings.append(
            Finding(
                Kind.NOTE,
                where,
                "no revocation answer was captured for this token. That is not 'the "
                "certificate was not revoked' -- it is 'nobody asked, or the answer was "
                "not kept'. A certificate issuer stops answering once a certificate "
                "expires, so an answer not captured on the day cannot be obtained later.",
            )
        )
    findings.extend(row_findings)

    confirmed_row = anchor.state == "confirmed"
    # Check 1 includes §10.2's own rules for the row's fields: a confirmed row
    # whose chain or revocation answer is malformed is not one to count.
    if confirmed_row and any(f.kind is Kind.INTEGRITY for f in row_findings):
        return Rfc3161Outcome(index, anchor.state, rfc3161.FAILED, 1)

    confirmation = rfc3161.confirm(
        proof_b64=anchor.proof_b64,
        attested_hash=anchor.attested_hash,
        target_hash=target_hash,
        recomputed=recomputed,
        confirmed_at=anchor.confirmed_at,
        published_at_ms=published_at_ms,
        chain_der=chain_der,
        roots=roots,
        where=where,
        confirmed_row=confirmed_row,
        run=run,
    )

    passed_imprint = confirmation.outcome == rfc3161.CONFIRMED or confirmation.check > 3
    if passed_imprint:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "the token's message imprint is %s, %s (genTime %s, accuracy %s)."
                % (
                    target_hash_phrase(recomputed),
                    target_hash,
                    cut(confirmation.gen_time_text),
                    "not stated" if confirmation.accuracy is None
                    else rfc3161.describe_duration(confirmation.accuracy),
                ),
            )
        )

    if not confirmed_row:
        # §10.3.1: reported and never judged. Every class becomes a note.
        if confirmation.outcome == rfc3161.CONFIRMED:
            said = "would be an external confirmation"
        elif confirmation.outcome == rfc3161.UNTRUSTED:
            said = "holds every check but trust (check 12)"
        else:
            failing = [f for f in confirmation.findings if f.kind is not Kind.NOTE]
            said = "would not be counted — %s" % (
                failing[0].message if failing
                else "check %d: %s" % (confirmation.check, confirmation.outcome.lower())
            )
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "this row is marked '%s' and is never counted (§10.2). Read with §10.3's checks "
                "and reported, never judged (§10.3.1), its token %s." % (anchor.state, said),
            )
        )
        return Rfc3161Outcome(index, anchor.state, rfc3161.NOT_ASKED, confirmation.check)

    findings.extend(confirmation.findings)
    if confirmation.outcome == rfc3161.CONFIRMED:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "an external confirmation (§10.3.1): every check held, and its signer (%s, sha256 "
                "%s) chains to the trust root you supplied, %s (sha256 %s). It shows that an "
                "authority you chose to trust signed this digest at that time — revocation "
                "was not checked (§10.3.6)."
                % (confirmation.signer[0], confirmation.signer[1],
                   confirmation.root[0], confirmation.root[1]),
            )
        )
    outcome = Rfc3161Outcome(index, anchor.state, confirmation.outcome, confirmation.check)
    if round_number is not None:
        scheduled = round_scheduled_ms(round_number)
        outcome.round_answer = rfc3161.round_answer(confirmation, scheduled)
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "§10.3.7: the entry this anchor stamps commits to drand Quicknet round %d, "
                "scheduled at %d ms. This anchor %s. %s"
                % (
                    round_number,
                    scheduled,
                    _ROUND_WORDS[outcome.round_answer],
                    "A sound anchor and a shown timing are two facts; publishedAt is the "
                    "publisher's clock and shows neither."
                    if outcome.round_answer != rfc3161.ROUND_ESTABLISHED
                    else "That is the anchor's showing, under a root you chose — never the "
                    "publisher's clock's.",
                ),
            )
        )
    return outcome


def _check_certificate_chain(
    chain: Any, where: str, findings: List[Finding]
) -> Optional[bytes]:
    """§10.2's rule for ``certificateChain``; returns its bytes when they hold."""
    if not isinstance(chain, dict):
        findings.append(
            Finding(Kind.INTEGRITY, where, "certificateChain must be an object or null")
        )
        return None
    der_b64 = chain.get("der")
    declared = chain.get("sha256")
    if not isinstance(der_b64, str) or not isinstance(declared, str):
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "certificateChain must carry both 'der' and 'sha256' when it is present",
            )
        )
        return None
    try:
        # §2.1 names certificateChain.sha256 among the bare-only fields. Nothing
        # validated it at all: a prefixed value simply failed the equality below
        # and was reported as a DER/digest mismatch, which is a different and
        # much louder accusation than the malformed document it actually is.
        declared = require_bare_hash(declared, where + ".certificateChain.sha256")
    except HashFormatError as exc:
        findings.append(Finding(Kind.INTEGRITY, where, str(exc)))
        return None
    try:
        der_bytes = base64.b64decode(der_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        findings.append(
            Finding(Kind.INTEGRITY, where, "certificateChain.der is not valid base64: %s" % exc)
        )
        return None
    actual = sha256_hex(der_bytes)
    if actual != declared:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "certificateChain.sha256 says %s but the DER it carries hashes to %s"
                % (declared, actual),
            )
        )
        return None
    return der_bytes


def _report_revocation(revocation: Any, where: str, findings: List[Finding]) -> None:
    if not isinstance(revocation, dict):
        findings.append(
            Finding(Kind.INTEGRITY, where, "revocation must be an object or null")
        )
        return
    status = revocation.get("status")
    note = revocation.get("note")
    if status not in ("good", "revoked", "unknown", "unavailable"):
        findings.append(
            Finding(Kind.INTEGRITY, where, "revocation.status is %s" % shown(status))
        )
        return
    message = (
        "the issuer's revocation answer for this token was %r, as the publisher recorded it; "
        "its response was not verified (§10.3.6)" % status
    )
    if note:
        # §10.2: a non-null note on a good status is expected, not a contradiction.
        message += " (the publisher's note: %s)" % shown(note)
    if status == "revoked":
        message += (
            ". A revoked signing certificate is a question about the authority, not about "
            "this ledger, and a timestamp made before revocation may still stand. This "
            "verifier does not make that judgement."
        )
    findings.append(Finding(Kind.NOTE, where, message))


def _check_ots(
    anchor: Anchor,
    index: int,
    target_hash: str,
    where: str,
    findings: List[Finding],
    recomputed: bool = True,
) -> OtsOutcome:
    """§10.4's local checks and §10.4.1's outcome for one row.

    **The return value is an outcome, never "counted".** Until 1.15 this
    function returned True once the header named SHA-256 and the declared digest
    was ``attestedHash``, and the caller counted a ``confirmed`` row on that — so
    the attestations played no part, and a pending-only proof, an unrecognised
    tag and a Bitcoin height no chain has reached were each one more "external
    confirmation". Nothing this function can see makes one.
    """
    # §10.2: an OpenTimestamps attestation carries no certificate, no chain and
    # no revocation question, and serves null for both. A verifier MUST NOT
    # report a missing chain on an OpenTimestamps anchor as a defect — so
    # nothing here looks at certificate_chain or revocation.
    def outcome(name: str, heights: Optional[List[int]] = None) -> OtsOutcome:
        return OtsOutcome(index, anchor.state, name, list(heights or []))

    proof = _decode_proof(anchor, where, findings)
    if proof is None:
        # _decode_proof has said which: no proof at all, or one not base64.
        return outcome(OTS_UNAVAILABLE if anchor.proof_b64 is None else OTS_FAILED)
    try:
        parsed = parse_ots(proof)
    except CapabilityError as exc:
        findings.append(Finding(Kind.CAPABILITY, where, exc.message))
        return outcome(OTS_INCOMPLETE)
    except OtsError as exc:
        findings.append(
            Finding(Kind.INTEGRITY, where, "the .ots proof could not be read: %s" % exc)
        )
        return outcome(OTS_FAILED)

    for note in parsed.notes:
        findings.append(Finding(Kind.NOTE, where, note))

    if parsed.hash_op != "sha256":
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the .ots file commits to a %s digest, not sha256" % parsed.hash_op,
            )
        )
        return outcome(OTS_FAILED)
    if parsed.digest_hex != anchor.attested_hash:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the .ots file's declared digest %s is not the attestedHash %s"
                % (parsed.digest_hex, anchor.attested_hash),
            )
        )
        return outcome(OTS_FAILED)

    if parsed.unrecognised_op is not None:
        # §10.4: reported, never refused. The digest check above is the MUST and
        # it held; walking the tree is a SHOULD, and this one stopped early.
        findings.append(
            Finding(
                Kind.CAPABILITY,
                where,
                "the .ots file carries timestamp op 0x%02x, which this reader does not "
                "implement, so the walk stopped there and any attestation past that point "
                "was not read. §10.4: the format is extensible and an unrecognised op MUST "
                "NOT be refused. The file's declared digest was checked and matched; this "
                "is a limit of this reader, not a fault in the proof."
                % parsed.unrecognised_op,
            )
        )

    if parsed.beyond is not None:
        # §10.4.2: as an unrecognised op is, and for the same reason.
        findings.append(
            Finding(
                Kind.CAPABILITY,
                where,
                "the .ots file %s, the most this verifier reads of one proof (§10.4.2), so the "
                "walk stopped there and nothing past that point was read. The file's declared "
                "digest was checked and matched; this is a limit of this reader, and the proof "
                "may be perfectly good." % parsed.beyond,
            )
        )

    if parsed.attestations:
        described = shown_list(
            parsed.attestations,
            lambda attestation: "%s (%s)" % (attestation.name, attestation.detail),
            "; ",
        )
    else:
        described = "none"

    # §10.4.1: only a Bitcoin attestation that names a height can be the start
    # of a confirmation. Litecoin, Ethereum, pending and unrecognised tags are
    # reported and confirm nothing; neither does a Bitcoin tag whose payload is
    # not a readable height.
    heights = [
        attestation.height
        for attestation in parsed.attestations
        if attestation.name == OTS_BITCOIN and attestation.height is not None
    ]
    other_chains = sorted(
        {
            attestation.name
            for attestation in parsed.attestations
            if attestation.name in ("litecoin", "ethereum")
        }
    )

    if heights:
        result = OTS_UNVERIFIED
        blockchain_note = (
            " The Bitcoin attestation names block height %s, READ FROM THE FILE: this verifier "
            "checks no block, so whether a block at that height exists, whether this proof's "
            "commitment is in it, and whether it is in the chain you accept were not checked "
            "(§10.4.1). Unverified, and not an external confirmation."
            % shown_list(heights)
        )
    elif parsed.stopped:
        # The walk stopped before any Bitcoin attestation, so what lies past that
        # point is unknown: pending and contradiction cannot be told apart.
        result = OTS_INCOMPLETE
        blockchain_note = (
            " No Bitcoin attestation was read before the walk stopped, so this verifier cannot "
            "say whether the proof carries one."
        )
    else:
        result = OTS_CONTRADICTION if anchor.state == "confirmed" else OTS_PENDING
        if any(attestation.name == "pending" for attestation in parsed.attestations):
            blockchain_note = (
                " The proof carries no blockchain attestation yet — pending is an ordinary "
                "state, upgraded hours after submission once the public record commits — so "
                "there is nothing here for a blockchain query to confirm."
            )
        else:
            blockchain_note = (
                " The proof carries no Bitcoin attestation this reader recognises, so there "
                "is nothing here for a blockchain query to confirm."
            )
    if other_chains:
        blockchain_note += (
            " A %s attestation confirms nothing here: §10.4.1 defines a confirmation against "
            "Bitcoin alone." % "/".join(other_chains)
        )

    findings.append(
        Finding(
            Kind.NOTE,
            where,
            "the .ots file commits to %s, %s. Attestations carried: %s.%s"
            % (target_hash_phrase(recomputed), target_hash, described, blockchain_note),
        )
    )
    return outcome(result, heights)
