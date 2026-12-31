"""SPEC §7 — the leaf-set document: parsing it, and what checking it establishes.

The load-bearing sentence of §7.3 is that recomputing the root from the leaves
and comparing it to **the root declared in the same document** shows only that
the document is internally consistent. Regenerate a document with one leaf
removed and a recomputed root, and that check passes. The binding that matters is
to the chain, and it is the verifier's job, not the document's — so
:func:`verify_leaf_set` treats "no entry to bind against" as a missing check
rather than as a pass.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

from .canonical_json import (
    READ_RANGE_REFUSAL,
    beyond_read_range,
    is_canonical,
    read_json,
    MAX_VALUES_OF_THE_LARGEST,
)
from .chain import (
    CARD_SUPERSESSION,
    PACK_COMMITMENTS,
    SUPPLY_ROSTER,
    Entry,
    classify_entry,
    describe_unsupported,
    element_label,
    leaf_format_for,
    member_readable,
)
from .display import shown
from .hashes import (
    HashFormatError,
    require_bare_hash,
    require_bare_hex,
    sha256_hex,
)
from .leaf import (
    LEAF_FORMAT_VERSIONS as LEAF_VERSIONS_IMPLEMENTED,
    Leaf,
    LeafError,
    duplicate_problems,
    encode_leaf,
    order_problems,
    parse_leaf,
)
from .merkle import leaf_hash, merkle_root
from .report import CapabilityError, Finding, IntegrityError, Kind, VerifierError

#: The versions this verifier implements (§0.3). They are deliberately
#: independent: ``leafSetFormatVersion`` governs this document's envelope and
#: ``leafFormatVersion`` governs §3.2's encoder, and a bump in one must not be
#: read as a bump in the other. ``leafFormatVersion`` is the LEAF format — 3 on
#: a format-4 card_issuance's leaf set, 4 on a format-5 one's (1.18) — and never
#: the entry's formatVersion.
LEAF_SET_FORMAT_VERSION = 1
LEAF_FORMAT_VERSIONS = LEAF_VERSIONS_IMPLEMENTED

#: SPEC §12's C3 — every leaf set gets exactly one outcome. The two capability
#: and availability outcomes a parse can end in are assigned by the caller.
BOUND = "bound"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNBOUND = "unbound"

DOCUMENT_FIELDS = (
    "entryHash",
    "leafCount",
    "leafFormatVersion",
    "leafSetFormatVersion",
    "leaves",
    "merkleRoot",
    "publishedAt",
    "salt",
    "seq",
)


class LeafSetError(IntegrityError):
    """The document was read and does not hold together as §7 requires."""


class UnimplementedLeafFormat(CapabilityError):
    """§7.2: the document declares a leaf format this build does not implement.

    **A question left for the chain, not yet an answer** (1.25): beside a
    supported entry §0.3's table already says which leaf format is right, and
    :func:`judge_unimplemented_leaf_format` decides. It is a :class:`CapabilityError`
    because that is what it is wherever the chain cannot say. It carries what §7.3
    compares with an entry this build does not support, whatever the leaf format."""

    def __init__(self, message: str, where: str, seq: int, declared: int,
                 entry_hash: str, published_at: int) -> None:
        super().__init__(message, where=where)
        self.seq = seq
        self.declared = declared
        self.entry_hash = entry_hash
        self.published_at = published_at


@dataclass
class LeafSetDocument:
    seq: int
    entry_hash: str
    merkle_root: str
    leaf_count: int
    leaf_format_version: int
    leaf_set_format_version: int
    published_at: int
    salt_hex: str
    leaves: List[Leaf]
    raw: bytes
    digest_hex: str
    notes: List[str] = field(default_factory=list)


def _require_present(obj: Dict[str, Any], key: str, where: str) -> None:
    if key not in obj:
        raise LeafSetError("%s is missing the required field %r" % (where, key))


def _require_int(obj: Dict[str, Any], key: str, where: str) -> int:
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise LeafSetError(
            "%s.%s must be an integer, got %s %s"
            % (where, key, type(value).__name__, shown(value))
        )
    return value


def _require_read_int(obj: Dict[str, Any], key: str, where: str) -> int:
    """§1's read range, for the integers it names. Not for the two
    format versions: §7.2 makes any integer that is not the version this build
    implements a capability refusal, however large."""
    number = _require_int(obj, key, where)
    if beyond_read_range(number):
        raise LeafSetError(READ_RANGE_REFUSAL % ("%s.%s" % (where, key), shown(number)))
    return number


def parse_leaf_set(raw: bytes, where: str = "leaf set") -> LeafSetDocument:
    """Parse the §7 document from the **exact bytes served**.

    The bytes are kept because §9.2 publishes their digest as the ETag and §8
    republishes it as ``leafSetSha256``; a re-serialization would have a
    different digest even when it carries identical content, which is precisely
    why §9.2 says never to re-serialize.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise LeafSetError("%s must be supplied as bytes" % where)
    raw = bytes(raw)
    try:
        payload = read_json(raw, limit=MAX_VALUES_OF_THE_LARGEST, where=where)
    except (UnicodeDecodeError, ValueError) as exc:
        raise LeafSetError("%s is not readable as UTF-8 JSON: %s" % (where, exc)) from exc

    if not isinstance(payload, dict):
        raise LeafSetError(
            "%s must be a JSON object, not %s" % (where, type(payload).__name__)
        )

    # -- capability gates, checked before anything is called inconsistent ----
    # The document's own version comes before every other member, their presence
    # included: which members a later version has is that version's to say (§7.2).
    _require_present(payload, "leafSetFormatVersion", where)
    leaf_set_version = _require_int(payload, "leafSetFormatVersion", where)
    if leaf_set_version != LEAF_SET_FORMAT_VERSION:
        raise CapabilityError(
            "%s declares leafSetFormatVersion %s; this verifier implements %d. The "
            "document may be perfectly intact — this verifier cannot read it."
            % (where, shown(leaf_set_version), LEAF_SET_FORMAT_VERSION),
            where=where,
        )
    for key in DOCUMENT_FIELDS:
        _require_present(payload, key, where)
    leaf_version = _require_int(payload, "leafFormatVersion", where)
    # Every member but the elements of `leaves` is leafSetFormatVersion's, so a leaf
    # format cannot change what it means: each is read, here and below, before an
    # unimplemented one is refused (§7.2, 1.26). A codec this build lacks excuses the
    # leaves and the root over them, and nothing else.
    seq = _require_read_int(payload, "seq", where)
    if seq < 1:
        raise LeafSetError("%s.seq must be >= 1, got %s" % (where, shown(seq)))
    try:
        # §2.1 names all three of these among the fields that are bare ALWAYS,
        # and says a document carrying a prefixed one "is malformed". Two of
        # them went through `normalize_content_hash`, which strips a `sha256:`
        # silently — so a prefixed leaf-set `entryHash` was accepted here while
        # the identical field was refused in `chain.parse_entry`, and the two
        # documents would then disagree about a string that is compared for
        # equality in §7.3. Found by review, one layer up from where round one
        # applied the same rule.
        entry_hash = require_bare_hash(payload["entryHash"], where + ".entryHash")
        root = require_bare_hash(payload["merkleRoot"], where + ".merkleRoot")
        salt_hex = require_bare_hex(payload["salt"], where + ".salt")
    except HashFormatError as exc:
        raise LeafSetError(str(exc)) from exc

    published_at = _require_read_int(payload, "publishedAt", where)
    leaf_count = _require_read_int(payload, "leafCount", where)

    raw_leaves = payload["leaves"]
    if not isinstance(raw_leaves, list):
        raise LeafSetError(
            "%s.leaves must be an array, got %s" % (where, type(raw_leaves).__name__)
        )

    if leaf_count != len(raw_leaves):
        # §7.2: the cheapest possible tamper, and otherwise caught only
        # indirectly via the root.
        raise LeafSetError(
            "%s declares leafCount %s but carries %d leaves"
            % (where, shown(leaf_count), len(raw_leaves))
        )
    if leaf_version not in LEAF_FORMAT_VERSIONS:
        raise UnimplementedLeafFormat(
            "%s declares leafFormatVersion %s; this verifier implements the version %s "
            "leaf encoder(s), so it read no leaf and cannot recompute this root. The document "
            "may be perfectly intact."
            % (
                where,
                shown(leaf_version),
                " and ".join(str(v) for v in LEAF_FORMAT_VERSIONS),
            ),
            where=where,
            seq=seq,
            declared=leaf_version,
            entry_hash=entry_hash,
            published_at=published_at,
        )

    notes: List[str] = []
    leaves: List[Leaf] = []
    for index, element in enumerate(raw_leaves):
        try:
            # The DECLARED leaf format, already gated above, decides each leaf's
            # member set: at leaf format 4 a leaf carries the issuance's
            # leafNonce, and one without it is malformed (§3.2, §7.2).
            leaf, leaf_notes = parse_leaf(
                element, "%s.leaves[%d]" % (where, index), leaf_format=leaf_version
            )
        except LeafError as exc:
            raise LeafSetError(str(exc)) from exc
        leaves.append(leaf)
        notes.extend(leaf_notes)

    if not is_canonical(raw, payload):
        notes.append(
            "%s: the bytes served are not SCJ-canonical. This is NOT a failure — §1 "
            "forbids requiring canonical bytes in order to read a document, and the "
            "digest is what binds — but it is worth knowing when comparing bytes."
            % where
        )

    return LeafSetDocument(
        seq=seq,
        entry_hash=entry_hash,
        merkle_root=root,
        leaf_count=leaf_count,
        leaf_format_version=leaf_version,
        leaf_set_format_version=leaf_set_version,
        published_at=published_at,
        salt_hex=salt_hex,
        leaves=leaves,
        raw=raw,
        digest_hex=sha256_hex(raw),
        notes=notes,
    )


def judge_unimplemented_leaf_format(
    refusal: UnimplementedLeafFormat, entry: Optional[Entry]
) -> List[Finding]:
    """SPEC §7.2 — what a leaf set declaring an unimplemented leaf format is. Any finding
    that is integrity makes the document's outcome FAILED; otherwise it is unread.

    Beside a SUPPORTED entry (1.25) the leaf format its leaves have is §0.3's, and known;
    a document declaring another is **malformed**, whatever that number may one day
    mean, and exactly as a proof is (§8.2's question 5). Nothing is missing from
    this build that would change the answer, so calling it a capability limit would
    let one edited number hide a document that cannot be this entry's.

    Beside any OTHER entry (1.26) it is held to what §7.3 holds every leaf set to there:
    ``entryHash`` and ``publishedAt``, which no leaf format gives a meaning to. A
    difference is **integrity**, as a proof's is (§8.2's question 4), and is then the
    whole answer: nothing about it may be called possibly intact. Without one, or with
    no entry in the run, the refusal is what it was: **capability**."""
    where = refusal.where
    if entry is None:
        return [refusal.as_finding()]
    if not classify_entry(entry).supported:
        notes: List[Finding] = []
        mismatches = _envelope_binding(refusal, entry, notes, where)
        if mismatches:
            return notes + [Finding(Kind.INTEGRITY, where, message) for message in mismatches]
        return notes + [refusal.as_finding()]
    expected = leaf_format_for(entry.format_version, entry.entry_type)
    if expected == refusal.declared:  # pragma: no cover - this build implements every row
        return [refusal.as_finding()]
    return [Finding(
        Kind.INTEGRITY,
        where,
        "%s declares leafFormatVersion %s, and the chain entry for seq %d is one this verifier "
        "supports — entry format %d, entry type %r — %s (§0.3). So the document is not that "
        "entry's leaf set in any version, and is malformed (§7.2): no leaf in it was read."
        % (
            where,
            shown(refusal.declared),
            refusal.seq,
            entry.format_version,
            entry.entry_type,
            "which commits no leaves"
            if expected is None
            else "whose leaves are leaf format %d" % expected,
        ),
    )]


def recompute_root(document: LeafSetDocument) -> str:
    """The Merkle root over the document's leaves, **in the published order**.

    Sorting here instead would repair a reordered document into one that
    verifies. §3.3's order is checked separately and reported.
    """
    hashes = [
        leaf_hash(encode_leaf(leaf, document.leaf_format_version)) for leaf in document.leaves
    ]
    return merkle_root(hashes).hex()


@dataclass
class LeafSetResult:
    seq: int
    recomputed_root: str
    internally_consistent: bool
    bound_to_chain: bool
    findings: List[Finding] = field(default_factory=list)
    #: SPEC §12's C3 outcome: :data:`BOUND`, :data:`FAILED` (integrity),
    #: :data:`INCOMPLETE` (the chain's entry at this seq is not supported) or
    #: :data:`UNBOUND` (nothing to bind against).
    outcome: str = UNBOUND


def verify_leaf_set(
    document: LeafSetDocument, entry: Optional[Entry], where: str = "leaf set"
) -> LeafSetResult:
    """Check the document against itself, then bind it to the chain (§7.3).

    The document's own checks — order, duplicates, and the root recomputed at
    its OWN ``leafFormatVersion`` against its own ``merkleRoot`` — run whatever
    the chain says, because they depend on nothing else. The binding is to the
    chain element whose ``seq`` equals the document's, and what it compares
    depends on that element's class (§0.5): one rule — compare every member both
    sides carry whose meaning is known for that entry.
    """
    findings: List[Finding] = [Finding(Kind.NOTE, where, note) for note in document.notes]

    for message in duplicate_problems(document.leaves):
        findings.append(Finding(Kind.INTEGRITY, where, message))
    for message in order_problems(document.leaves):
        findings.append(Finding(Kind.INTEGRITY, where, message))

    try:
        recomputed = recompute_root(document)
    except LeafError as exc:
        # :func:`parse_leaf_set` reads every leaf at the leaf format it declares,
        # so a parsed document always encodes; a document assembled by hand can
        # carry a leaf its declared format cannot encode — a leaf-format-4 leaf
        # without its nonce among them — and that is a malformed document, never
        # a traceback (§8.2's rule, for a leaf set).
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the leaves cannot be encoded at the document's leafFormatVersion %d: %s"
                % (document.leaf_format_version, exc),
            )
        )
        return LeafSetResult(
            seq=document.seq,
            recomputed_root="",
            internally_consistent=False,
            bound_to_chain=False,
            findings=findings,
            outcome=FAILED,
        )
    internally_consistent = recomputed == document.merkle_root
    if not internally_consistent:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the root recomputed from the leaves (%s) is not the merkleRoot the same "
                "document declares (%s)" % (recomputed, document.merkle_root),
            )
        )

    bound = False
    incomplete = False
    if entry is None:
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "no chain entry for seq %d was available, so this leaf set could not be "
                "bound to the chain. Recomputing a root and comparing it to the root the "
                "SAME document declares shows only internal consistency (§7.3) — "
                "regenerate a document with one leaf removed and a recomputed root and "
                "that check still passes." % document.seq,
            )
        )
    else:
        verdict = classify_entry(entry)
        if verdict.supported and leaf_format_for(entry.format_version, entry.entry_type) is None:
            # A supported type that commits NO leaves — a draw_open, whose slot
            # is a document's digest (§6.2f). A leaf set offered for it claims
            # leaves its type cannot have, and comparing its root with that slot
            # would compare a Merkle root with a document digest. A
            # pack_commitments's slot is a Merkle root (§6.2x), and still over
            # nothing a leaf set could hold.
            slot, rule = _slot_words(entry)
            if entry.entry_type != PACK_COMMITMENTS:
                slot += ", not a Merkle root"
            findings.append(
                Finding(
                    Kind.INTEGRITY,
                    where,
                    "the chain entry for seq %d is a %s, which commits no leaves: its 32-byte "
                    "slot is %s (%s). A leaf set offered for it is a "
                    "document the format cannot carry, and nothing in it was compared with "
                    "the entry."
                    % (document.seq, entry.entry_type, slot, rule),
                )
            )
        elif verdict.supported:
            mismatches = _supported_binding(document, entry, recomputed)
            for message in mismatches:
                findings.append(Finding(Kind.INTEGRITY, where, message))
            bound = not mismatches
        else:
            # §7.3, against an entry this build does not support: the envelope
            # members the document carries — entryHash and publishedAt, and seq,
            # by which it was matched — and NOTHING ELSE. merkleRoot, salt,
            # leafCount and leafFormatVersion mean something this build does not
            # know for that entry (or, on a refused one, may be the defect), so a
            # difference there is not evidence and an agreement binds to nothing.
            # In particular a leaf set's leafFormatVersion is never compared with
            # an entry's formatVersion: they are different axes (§0.3).
            incomplete = True
            for message in _envelope_binding(document, entry, findings, where):
                findings.append(Finding(Kind.INTEGRITY, where, message))
            if verdict.unsupported:
                findings.append(
                    Finding(
                        Kind.CAPABILITY,
                        where,
                        "the chain entry for seq %d is %s, which this build does not "
                        "implement, so this leaf set could not be bound to it and the "
                        "binding is INCOMPLETE (§7.3): only the envelope members both "
                        "documents carry — entryHash and publishedAt, and seq, by which "
                        "they were matched — were compared."
                        % (document.seq, describe_unsupported(entry)),
                    )
                )
            else:
                # A malformed chain entry: its own finding, made once by the
                # chain, is the one problem (§6.4). Saying so here as a second
                # integrity finding would count one defect twice.
                findings.append(
                    Finding(
                        Kind.NOTE,
                        where,
                        "the chain's element at seq %d was refused as malformed, so this "
                        "leaf set's binding to it is INCOMPLETE (§7.3): only the envelope "
                        "members both documents carry were compared, where that element's "
                        "were readable. The chain's own finding is the integrity one."
                        % document.seq,
                    )
                )

    integrity = any(finding.kind is Kind.INTEGRITY for finding in findings)
    if integrity:
        outcome = FAILED
    elif bound:
        outcome = BOUND
    elif incomplete:
        outcome = INCOMPLETE
    else:
        outcome = UNBOUND
    return LeafSetResult(
        seq=document.seq,
        recomputed_root=recomputed,
        internally_consistent=internally_consistent,
        bound_to_chain=bound,
        findings=findings,
        outcome=outcome,
    )


def _slot_words(entry: Entry) -> Tuple[str, str]:
    """What a leafless type's 32-byte slot is, for a sentence (§6.2f, §6.2q, §6.2r, §6.2x)."""
    if entry.entry_type == PACK_COMMITMENTS:
        return ("a Merkle root over values that are not leaves and that nothing publishes", "§6.2x")
    if entry.entry_type == CARD_SUPERSESSION:
        return ("a generation commitment, or on a cover 32 random bytes", "§6.2r")
    if entry.entry_type == SUPPLY_ROSTER:
        return ("the SHA-256 of its roster document", "§6.2q")
    return ("the SHA-256 of a commitment document", "§6.2f")


def _supported_binding(document: LeafSetDocument, entry: Entry, recomputed: str) -> List[str]:
    """SPEC §7.3, against a SUPPORTED entry: all five shared fields, and the
    sixth binding §0.3 defines — the document's ``leafFormatVersion`` against the
    TABLE's leaf format for the entry's format and type."""
    mismatches: List[str] = []
    if recomputed != entry.merkle_root:
        mismatches.append(
            "recomputed root %s does not equal the chain entry's merkleRoot %s"
            % (recomputed, entry.merkle_root)
        )
    if document.entry_hash != entry.entry_hash:
        mismatches.append(
            "document entryHash %s does not equal the chain entry's entryHash %s"
            % (document.entry_hash, entry.entry_hash)
        )
    # These are duplicated between the two documents. A disagreement is not
    # caught by any hash, because the leaf-set document is not hashed into the
    # chain; only its root and entry hash are.
    if document.leaf_count != entry.leaf_count:
        mismatches.append(
            "document leafCount %d does not equal the entry's %d"
            % (document.leaf_count, entry.leaf_count)
        )
    if document.salt_hex != entry.salt_hex:
        mismatches.append("document salt does not equal the entry's salt")
    if document.published_at != entry.published_at:
        mismatches.append(
            "document publishedAt %d does not equal the entry's %d"
            % (document.published_at, entry.published_at)
        )
    # **The leafFormatVersion binding, and the root does not make it
    # redundant.** A zero-leaf document's root is SHA256("") at every leaf
    # format, so a zero-leaf leaf set declaring the wrong one binds on every
    # other comparison. It is compared with §0.3's TABLE and never with the
    # entry's formatVersion: at format 4 those honestly differ, and until 1.7
    # this line compared the two — which refuses every honest card_issuance
    # leaf set and accepts one declaring 4.
    expected = leaf_format_for(entry.format_version, entry.entry_type)
    if document.leaf_format_version != expected:
        mismatches.append(
            "document leafFormatVersion %d is not §0.3's leaf format for the chain entry it "
            "is bound to — entry format %d, entry type %r, whose leaves are leaf format %d"
            % (document.leaf_format_version, entry.format_version, entry.entry_type, expected)
        )
    return mismatches


def _envelope_binding(
    document: Union[LeafSetDocument, UnimplementedLeafFormat], entry: Entry,
    findings: List[Finding], where: str,
) -> List[str]:
    """The envelope members a leaf set carries, compared against an entry this
    build does not support — each comparison running where the chain element's
    member is readable, and a note where it is not."""
    mismatches: List[str] = []
    for name, ours, theirs in (
        ("entryHash", document.entry_hash, entry.entry_hash),
        ("publishedAt", document.published_at, entry.published_at),
    ):
        if not member_readable(entry, name):
            findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "the %s comparison did not run: the %s of the chain's %s is not "
                    "readable" % (name, name, element_label(entry)),
                )
            )
            continue
        if ours != theirs:
            mismatches.append(
                "document %s %s does not equal the %s %s of the chain's element at seq %d"
                % (name, ours, name, theirs, document.seq)
            )
    return mismatches
