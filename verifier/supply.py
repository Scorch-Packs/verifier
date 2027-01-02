"""SPEC §6.2p-§6.2u (1.23) — the capped supply: the public scan of a run, a
holder's supply evidence, and the head every result is relative to.

Written from ``SPEC.md``'s prose alone. Nothing here was read from the
publisher's code, and nothing here was taken from ``fixtures/spec-1.23/generate.py``:
the vectors' expectations are hand-written in that file, and the tests hold this
module to them as evidence, not as an oracle.

Three things live here, kept apart as §6.2s and §6.2t keep them:

**The supply scan (§6.2t, C16)** is what anyone can check from published
artifacts with no evidence at all: that each roster's document is its entry's
(rule 1, which is C11's binding, made in :mod:`verifier.commitment_document`);
that an edition is in one roster and a card and a metadata object are each under
one edition (rule 2); that no ``supplyTag`` is on two entries, whatever their
types (rule 3); that every card *shown* to the verifier lies inside its roster
(rule 4, the roster range rule); and, of a whole run only, that every
``card_supersession`` is a carrier's companion, every carrier has all of its
companions, and every companion is written by one rule (rule 5). Beside the
scan, and not one of its rules, is §6.2q's comparison of a roster row with the
card's own record: every metadata object the run recomputed (C6, by any route)
whose hash a bound row states is compared with that row, evidence or none.
**It never says which issuance is a numbered card's, nor that any
``card_supersession`` supersedes anything** — a cover and the real thing are the
same random-looking bytes, by design — so it counts ``card_supersession``
entries as entries, never as supersessions.

**A holder's supply evidence (§6.2s, C17)** is asked twelve questions in the
order §6.2s gives, and the first that fails decides exactly one of eight
outcomes: *not superseded*, *superseded*, *issued*, *conflict*, *failed*,
*malformed*, *incomplete* and *unavailable*. A copy of a document is the same
issuance; no outcome says who holds a card, that a holding was not revoked, or
that its unit was not released.

**The head (§6.2u)** is the run's last element, and its status is ``supplied``:
this document defines no signature, checkpoint, witness or trust root, so
nothing here may call a head witnessed, current or final, or carry a result to
another head.

"Counts" is §6.2t's: an element counts when it is supported (§0.5) AND its hash
reproduces (§6.3). Nothing else supersedes, carries a tag the scan reads, or has
a document or leaf a rule is asked of.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .canonical_json import DocumentNotRead, read_json_noting_duplicates
from .chain import (
    CARD_ISSUANCE,
    CARD_SUPERSESSION,
    CORRECTION,
    DAILY_ROOT,
    MALFORMED as ENTRY_MALFORMED,
    MAX_SAFE_INTEGER,
    SUPPLY_ROSTER,
    SUPPLY_TAG_VERSIONS,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    ChainVerdict,
    Entry,
    member_readable,
)
from .commitment_document import BOUND as DOCUMENT_BOUND, CommitmentResult, SupplyRosterDocument
from .display import shown, shown_list
from .hashes import HashFormatError, MetadataUnsupported, lp, metadata_content_hash, u64
from .leaf import Leaf
from .merkle import leaf_hash, verify_inclusion
from .report import Finding, Kind

# ---------------------------------------------------------------------------
# §6.2p — the three derived values, every byte
# ---------------------------------------------------------------------------

OPEN_TAG_DOMAIN = b"scorch:supply:open-tag:v1"
OPEN_COMMIT_DOMAIN = b"scorch:supply:open-commit:v1"
GENERATION_DOMAIN = b"scorch:supply:generation:v1"
assert (len(OPEN_TAG_DOMAIN), len(OPEN_COMMIT_DOMAIN), len(GENERATION_DOMAIN)) == (25, 28, 27), (
    "SPEC §6.2p states the three tags' byte counts"
)


def _bytes32(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 32:
        raise ValueError("%s is exactly 32 bytes wherever it enters §6.2p's hashes" % name)
    return bytes(value)


def opening_tag(opening_secret: bytes) -> bytes:
    """``SHA256(utf8("scorch:supply:open-tag:v1") || openingSecret)`` — 57 bytes hashed."""
    return hashlib.sha256(OPEN_TAG_DOMAIN + _bytes32(opening_secret, "openingSecret")).digest()


def opening_commitment(opening_secret: bytes) -> bytes:
    """``SHA256(utf8("scorch:supply:open-commit:v1") || openingSecret)`` — 60 bytes
    hashed. Two hashes of one secret under two domains, so that nobody without the
    secret can tell which opening tag goes with which opening commitment."""
    return hashlib.sha256(OPEN_COMMIT_DOMAIN + _bytes32(opening_secret, "openingSecret")).digest()


def generation_commitment_preimage(
    edition_id: str, serial_no: int, generation: int, opening_commit: bytes, closing_tag: bytes
) -> bytes:
    """§6.2p — 27 + 40 + 8 + 8 + 32 + 32 = 147 bytes. The slot and the generation
    are inside, so a commitment is of one slot and one generation."""
    if not 1 <= generation <= MAX_SAFE_INTEGER:
        raise ValueError("a generation is counted from 1, up to 2^53-1 (§6.2p)")
    return (
        GENERATION_DOMAIN
        + lp(edition_id.encode("ascii"), "editionId")
        + u64(serial_no, "serialNo")
        + u64(generation, "generation")
        + _bytes32(opening_commit, "openingCommitment")
        + _bytes32(closing_tag, "closingTag")
    )


def generation_commitment(
    edition_id: str, serial_no: int, generation: int, opening_commit: bytes, closing_tag: bytes
) -> bytes:
    return hashlib.sha256(
        generation_commitment_preimage(
            edition_id, serial_no, generation, opening_commit, closing_tag
        )
    ).digest()


# ---------------------------------------------------------------------------
# Names: §6.2s's eight outcomes, its reasons, and §6.2t's rule-5 findings
# ---------------------------------------------------------------------------

NOT_SUPERSEDED = "not_superseded"
SUPERSEDED = "superseded"
ISSUED = "issued"
CONFLICT = "conflict"
FAILED = "failed"
MALFORMED = "malformed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
OUTCOMES = (
    NOT_SUPERSEDED, SUPERSEDED, ISSUED, CONFLICT, FAILED, MALFORMED, INCOMPLETE, UNAVAILABLE,
)
#: How each outcome is printed: §6.2s's words, never "owned", "held",
#: "active" or "current holder".
OUTCOME_WORDS = {
    NOT_SUPERSEDED: "not superseded",
    SUPERSEDED: "superseded",
    ISSUED: "issued",
    CONFLICT: "conflict",
    FAILED: "failed",
    MALFORMED: "malformed",
    INCOMPLETE: "incomplete",
    UNAVAILABLE: "unavailable",
}

#: §6.2u — the one head status a verifier built from this revision reports.
HEAD_SUPPLIED = "supplied"

#: §6.2s — supply evidence document version 1, its seven members, and a
#: predecessor's two.
SUPPLY_EVIDENCE_FORMAT_VERSIONS = (1,)
EVIDENCE_MEMBERS = (
    "closingTag",
    "issuanceSeq",
    "openingSecret",
    "predecessors",
    "rosterSeq",
    "slotAuditPath",
    "supplyEvidenceFormatVersion",
)
PREDECESSOR_MEMBERS = ("openingCommitment", "supersessionSeq")

#: §6.2r — a carrier's companions: one after a format-6 issuance, twelve after a
#: whole-ledger entry. The format's numbers, not a setting.
ISSUANCE_COMPANIONS = 1
WHOLE_LEDGER_COMPANIONS = 12
COMPANION_SALT_BYTES = 32

CARRIER_WITHOUT_COMPANION = "carrier-without-companion"
SUPERSESSION_NOT_A_COMPANION = "supersession-not-a-companion"
COMPANION_PUBLISHED_AT = "companion-published-at"
COMPANION_SALT = "companion-salt"
COMPANION_MEMBER = "companion-member"

#: The bound on a quoted name in a sentence.
_EXCERPT = 40


def _file_name(origin: str) -> str:
    """The last part of a document's origin — or the whole of one that
    :func:`~verifier.display.shown_path` had to quote, whose parts are not a path's."""
    return origin if origin.startswith("'") else os.path.basename(origin)


def _bounded(text: Any) -> str:
    return shown(text, _EXCERPT)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShownLeaf:
    """A leaf shown to the verifier: from a leaf set bound to the chain's entry at
    ``seq`` (§7.3), or a proof whose steps 1-5 held and whose entry agrees, member
    for member, with that chain entry (§6.2s question 6)."""

    seq: int
    leaf: Leaf
    origin: str


@dataclass(frozen=True)
class EvidenceDocument:
    origin: str
    raw: bytes


@dataclass(frozen=True)
class CardMetadata:
    """A metadata object the operator states is the card issued at ``seq`` (§2.2:
    that statement is the operator's; no published artifact pairs an object with a
    card). In a directory it is ``metadata-<seq>.json``."""

    seq: int
    origin: str
    payload: Any


@dataclass(frozen=True)
class RecomputedMetadata:
    """A metadata object C6 recomputed (§2.2), by whatever route it was supplied:
    a file in the directory, ``--metadata`` or ``--metadata-committed``. ``digest``
    is its content hash, bare. Nothing pairs it with a card: §6.2q compares it with
    a roster row only because its hash IS the row's ``metadataContentHash``."""

    origin: str
    payload: Any
    digest: str


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


@dataclass
class EvidenceResult:
    origin: str
    outcome: str
    issuance_seq: Optional[int] = None
    reason: Optional[str] = None
    because: Optional[str] = None
    edition_id: Optional[str] = None
    serial_no: Optional[int] = None
    generation: Optional[int] = None
    slot_index: Optional[int] = None
    superseded_at_seq: Optional[int] = None
    #: §6.2s question 11: with *issued*, the seq of a supersession carrying the
    #: closing tag that the incomplete scan DID see — a note, never a standing.
    supersession_seen_at_seq: Optional[int] = None
    card: Optional[Dict[str, Any]] = None
    roster_record: Optional[str] = None
    differs: List[str] = field(default_factory=list)
    roster_seq: Optional[int] = None
    findings: List[Finding] = field(default_factory=list)

    def to_json(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "file": _file_name(self.origin),
            "issuanceSeq": self.issuance_seq,
            "outcome": self.outcome,
        }
        if self.reason is not None:
            out["reason"] = self.reason
        if self.because is not None:
            out["because"] = self.because
        if self.edition_id is not None:
            out["editionId"] = self.edition_id
            out["serialNo"] = self.serial_no
            out["generation"] = self.generation
            out["slotIndex"] = self.slot_index
            out["rosterSeq"] = self.roster_seq
        if self.superseded_at_seq is not None:
            out["supersededAtSeq"] = self.superseded_at_seq
        if self.supersession_seen_at_seq is not None:
            out["supersessionSeenAtSeq"] = self.supersession_seen_at_seq
        if self.card is not None:
            out["card"] = dict(self.card)
        if self.roster_record is not None:
            out["rosterRecord"] = self.roster_record
        if self.differs:
            out["differs"] = list(self.differs)
        return out


@dataclass
class SupplyResult:
    head: Optional[Dict[str, Any]]
    rosters: List[Dict[str, Any]]
    scan: Dict[str, Any]
    evidence: List[EvidenceResult]
    findings: List[Finding]
    scan_findings: int
    format_6_elements: int
    distinct_issuances: int
    #: §6.2q: every recomputed metadata object compared with a bound roster row
    #: whose metadataContentHash it opens, evidence or none.
    roster_records: List[Dict[str, Any]] = field(default_factory=list)
    #: Of the rows that differ, how many were reported here as integrity, the
    #: roster's — each row once; any other was already the evidence's conflict
    #: (question 10).
    roster_record_findings: int = 0
    #: What §9.9 holds the pull rates to (1.34): each counting roster whose document is
    #: bound, with its own entry's ``publishedAt`` (never another element's of that ``seq``),
    #: and the editions more than one of them names.
    bound_rosters: List[Tuple[int, SupplyRosterDocument]] = field(default_factory=list)
    named_twice: Set[str] = field(default_factory=set)
    #: Where the leaf of every format 6 card came from, where a roster before it
    #: names its edition and no evidence was supplied for its entry: its number was not checked (1.36).
    numbers_unchecked: List[str] = field(default_factory=list)

    def to_json(self) -> Dict[str, Any]:
        return {
            "head": self.head,
            "rosters": self.rosters,
            "supplyScan": self.scan,
            "rosterRecords": [dict(record) for record in self.roster_records],
            "evidence": [result.to_json() for result in self.evidence],
            "distinctIssuancesEstablished": self.distinct_issuances,
        }


# ---------------------------------------------------------------------------
# The run, as §6.2t reads it
# ---------------------------------------------------------------------------


@dataclass
class _Run:
    entries: Sequence[Entry]
    classes: Sequence[str]
    counts: List[bool]
    by_seq: Dict[int, int]  # seq -> index of the first element carrying it
    whole: bool
    origin: str

    def at(self, seq: int) -> Optional[int]:
        return self.by_seq.get(seq)


def _build_run(
    entries: Sequence[Entry], classes: Sequence[str], verdict: ChainVerdict,
    reproduced: Sequence[bool], origin: str,
) -> _Run:
    counts = [
        kind == SUPPORTED and bool(ok) for kind, ok in zip(classes, reproduced)
    ]
    by_seq: Dict[int, int] = {}
    for index, entry in enumerate(entries):
        if member_readable(entry, "seq"):
            by_seq.setdefault(entry.seq, index)
    # §6.2t: "A run is whole when §6.4 returns ok: true for it with unsupported
    # and notRun both empty." A LIMIT is a sub-check of a supported entry that
    # did not run (§6.2a), and is not a §6.4 problem.
    whole = (
        bool(entries)
        and all(counts)
        and not verdict.not_run
        and all(problem.category == Category.LIMIT for problem in verdict.problems)
    )
    return _Run(entries, classes, counts, by_seq, whole, origin)


def _is_type(entry: Entry, kind: str, format_version: Optional[int] = None) -> bool:
    if entry.entry_type != kind:
        return False
    return format_version is None or entry.format_version == format_version


def _head(run: _Run) -> Optional[Dict[str, Any]]:
    """§6.2u — the run's last element's ``(seq, entryHash)`` and ``publishedAt``,
    status ``supplied``. A last element without a readable ``seq`` or
    ``entryHash`` has no head a result can name: its values are reported as
    published, marked unread."""
    if not run.entries:
        return None
    last = run.entries[-1]
    unread = [
        name for name in ("seq", "entryHash", "publishedAt") if not member_readable(last, name)
    ]
    return {
        "seq": last.seq if member_readable(last, "seq") else None,
        "entryHash": last.entry_hash if member_readable(last, "entryHash") else None,
        "publishedAt": last.published_at if member_readable(last, "publishedAt") else None,
        "status": HEAD_SUPPLIED,
        "unread": unread,
    }


def _head_words(head: Optional[Dict[str, Any]]) -> str:
    if head is None:
        return "no head: the run is empty"
    if head["seq"] is None or head["entryHash"] is None:
        return "no head a result can name: the last element's seq or entryHash is not readable"
    return (
        "relative to head seq %d, entryHash %s, publishedAt %s by the publisher's clock — status "
        "SUPPLIED: the run as served or handed over, not shown to be the only log or all of it, "
        "and never carried to another head (§6.2u)"
        % (
            head["seq"],
            head["entryHash"],
            "unread" if head["publishedAt"] is None else head["publishedAt"],
        )
    )


# ---------------------------------------------------------------------------
# §6.2t — the scan
# ---------------------------------------------------------------------------


@dataclass
class _Scan:
    rosters: List[Tuple[int, SupplyRosterDocument]]  # counting rosters, document bound
    rosters_published: List[int]  # the ``publishedAt`` of each one's entry
    roster_rows: List[Dict[str, Any]]
    complete: bool
    incomplete_because: List[str]
    tags: Dict[str, List[int]]  # supplyTag -> seqs of counting format-6 issuances/supersessions
    supersessions_by_tag: Dict[str, List[int]]
    edition_rosters: Dict[str, List[int]]
    hash_editions: Dict[str, Set[str]]
    card_editions: Dict[Tuple[str, str], Set[str]]
    first_roster_seq: Optional[int]
    issuances_scanned: int
    supersessions_scanned: int


def _scan_rosters(
    run: _Run, commitment_results: Dict[int, CommitmentResult]
) -> Tuple[List[Dict[str, Any]], List[Tuple[int, SupplyRosterDocument]], List[int], List[str],
           Optional[int]]:
    rows: List[Dict[str, Any]] = []
    bound: List[Tuple[int, SupplyRosterDocument]] = []
    published: List[int] = []
    unbound: List[str] = []
    first: Optional[int] = None
    for index, (entry, kind) in enumerate(zip(run.entries, run.classes)):
        if kind == SUPPORTED and _is_type(entry, SUPPLY_ROSTER, 6):
            if first is None:
                first = entry.seq
            result = commitment_results.get(entry.seq)
            outcome = "unavailable" if result is None else result.section_6_2f_outcome
            rows.append({"seq": entry.seq, "document": outcome})
            if (
                result is not None
                and result.outcome == DOCUMENT_BOUND
                and isinstance(result.document, SupplyRosterDocument)
            ):
                if run.counts[index]:
                    bound.append((entry.seq, result.document))
                    published.append(entry.published_at)
                else:
                    # Bound, and its entry's hash does not reproduce: it counts for
                    # nothing (§6.2t), and the run is not whole either.
                    unbound.append(
                        "the roster at entry %d does not count: its hash does not reproduce"
                        % entry.seq
                    )
            else:
                unbound.append("the roster at entry %d has no bound document" % entry.seq)
        elif (
            kind == ENTRY_MALFORMED
            and SUPPLY_ROSTER in (entry.entry_type, entry.published_entry_type)
            and entry.format_version == 6
        ):
            # Refused: nothing of it is compared (§0.4). Listed so a reader sees
            # that a roster stood here and was not read.
            rows.append(
                {"seq": entry.seq if member_readable(entry, "seq") else None,
                 "document": "not compared"}
            )
    return rows, bound, published, unbound, first


def scan(
    run: _Run,
    commitment_results: Dict[int, CommitmentResult],
    shown: Sequence[ShownLeaf],
) -> Tuple[_Scan, Dict[str, Any], List[Finding]]:
    findings: List[Finding] = []
    origin = run.origin
    rows, bound, published, unbound, first_roster = _scan_rosters(run, commitment_results)

    # -- rule 3: a supplyTag is on one entry, whatever the types ----------------
    tags: Dict[str, List[int]] = {}
    supersessions_by_tag: Dict[str, List[int]] = {}
    issuances = 0
    supersessions = 0
    for index, entry in enumerate(run.entries):
        if not run.counts[index] or entry.format_version not in SUPPLY_TAG_VERSIONS:
            continue
        if entry.entry_type == CARD_ISSUANCE:
            issuances += 1
        elif entry.entry_type == CARD_SUPERSESSION:
            supersessions += 1
            supersessions_by_tag.setdefault(entry.supply_tag, []).append(entry.seq)
        else:
            continue  # a roster's 32 zero bytes are not a tag (§6.2t rule 3)
        tags.setdefault(entry.supply_tag, []).append(entry.seq)
    repeated = []
    for tag, seqs in tags.items():
        if len(seqs) < 2:
            continue
        repeated.append({"supplyTag": tag, "seqs": list(seqs)})
        for later in seqs[1:]:
            findings.append(
                Finding(
                    Kind.INTEGRITY,
                    origin,
                    "seq %d: SUPPLY SCAN, rule 3 (§6.2t): its supplyTag %s is also carried by "
                    "entry %d. A tag is on one entry, whatever the two entries' types — an opening "
                    "tag on two issuances, a closing tag on two supersessions, or one value in "
                    "both places are the same finding — so two credentials, or two successors, "
                    "stand where the format allows one" % (later, tag, seqs[0]),
                )
            )

    # -- rule 2: an edition in one roster; a card and a metadata object each under
    #    one edition ---------------------------------------------------------------
    edition_rosters: Dict[str, List[int]] = {}
    hash_editions: Dict[str, Set[str]] = {}
    card_editions: Dict[Tuple[str, str], Set[str]] = {}
    hash_first: Dict[str, Tuple[str, int]] = {}
    card_first: Dict[Tuple[str, str], Tuple[str, int]] = {}
    editions_twice: Dict[str, List[int]] = {}
    hashes_twice: Dict[str, List[int]] = {}
    cards_twice: Dict[Tuple[str, str], List[int]] = {}
    for roster_seq, document in bound:
        for row in document.editions:
            hash_editions.setdefault(row.metadata_content_hash, set()).add(row.edition_id)
            card_editions.setdefault(row.card, set()).add(row.edition_id)
            named = edition_rosters.setdefault(row.edition_id, [])
            named.append(roster_seq)
            if len(named) > 1:
                # One finding, the first: an edition named twice also states its
                # card and its hash twice, for the one edition (§6.2t rule 2). Its
                # row still NAMES that card and states that hash, so a later roster
                # naming either under another edition is held to it — where this
                # row is the first to name them.
                card_first.setdefault(row.card, (row.edition_id, roster_seq))
                hash_first.setdefault(row.metadata_content_hash, (row.edition_id, roster_seq))
                editions_twice.setdefault(row.edition_id, [named[0]]).append(roster_seq)
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        origin,
                        "seq %d: SUPPLY SCAN, rule 2 (§6.2t): this roster names edition %s, "
                        "which the roster at entry %d already names. Two rosters of one edition "
                        "are two sets of slots — up to twice its cap, each half verifying on its "
                        "own" % (roster_seq, row.edition_id, named[0]),
                    )
                )
                continue
            seen_card = card_first.get(row.card)
            if seen_card is None:
                card_first[row.card] = (row.edition_id, roster_seq)
            elif seen_card[0] != row.edition_id:
                cards_twice.setdefault(row.card, [seen_card[1]]).append(roster_seq)
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        origin,
                        "seq %d: SUPPLY SCAN, rule 2 (§6.2t): this roster names card %s of series "
                        "%s under edition %s, and the roster at entry %d names that card under "
                        "edition %s. One card under two editionIds has two sets of slots and two "
                        "caps, whatever bytes its metadata objects are (§6.2q)"
                        % (
                            roster_seq, _bounded(row.card_code), _bounded(row.series_slug),
                            row.edition_id, seen_card[1], seen_card[0],
                        ),
                    )
                )
            seen_hash = hash_first.get(row.metadata_content_hash)
            if seen_hash is None:
                hash_first[row.metadata_content_hash] = (row.edition_id, roster_seq)
            elif seen_hash[0] != row.edition_id:
                hashes_twice.setdefault(row.metadata_content_hash, [seen_hash[1]]).append(
                    roster_seq
                )
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        origin,
                        "seq %d: SUPPLY SCAN, rule 2 (§6.2t): this roster states metadataContentHash "
                        "sha256:%s for edition %s, and the roster at entry %d states it for edition "
                        "%s. One metadata object under two editionIds is one card rostered twice"
                        % (
                            roster_seq, row.metadata_content_hash, row.edition_id, seen_hash[1],
                            seen_hash[0],
                        ),
                    )
                )

    # -- rule 4: the roster range rule, for every leaf shown ---------------------
    range_findings: List[Dict[str, Any]] = []
    for item in shown:
        index = run.at(item.seq)
        if index is None or not run.counts[index]:
            continue
        entry = run.entries[index]
        held = None
        for roster_seq, document in bound:  # in seq order: the earliest is held
            if roster_seq >= item.seq:
                break
            found = document.edition(item.leaf.edition_id)
            if found is not None:
                held = (roster_seq, found[1])
                break
        if held is None:
            if any(document.edition(item.leaf.edition_id) for _, document in bound):
                findings.append(
                    Finding(
                        Kind.NOTE,
                        item.origin,
                        "a leaf of entry %d names edition %s, which a roster later in the run "
                        "names. The roster commits nothing written before it, so this breaks no "
                        "rule; the publisher was obliged to write the roster first (§6.2p, §6.2t "
                        "rule 4)" % (item.seq, item.leaf.edition_id),
                    )
                )
            continue
        roster_seq, row = held
        broken = None
        if not 1 <= item.leaf.serial_no <= row.edition_cap:
            broken = ("serial", "its serialNo %d is outside 1..%d, the edition's cap"
                      % (item.leaf.serial_no, row.edition_cap))
        elif item.leaf.metadata_content_hash != row.metadata_content_hash:
            broken = ("metadataContentHash", "its metadataContentHash is not the one the roster "
                      "states for the edition")
        elif item.leaf.artwork_content_hash != row.artwork_content_hash:
            broken = ("artworkContentHash", "its artworkContentHash is not the one the roster "
                      "states for the edition")
        elif entry.entry_type == CARD_ISSUANCE and entry.format_version not in SUPPLY_TAG_VERSIONS:
            broken = ("format", "it is issued by a card_issuance at entry format %d, and a "
                      "rostered edition's cards are issued at format 6 only"
                      % entry.format_version)
        if broken is None:
            continue
        range_findings.append({
            "file": _file_name(item.origin),
            "seq": item.seq,
            "editionId": item.leaf.edition_id,
            "serialNo": item.leaf.serial_no,
            "rule": broken[0],
        })
        findings.append(
            Finding(
                Kind.INTEGRITY,
                item.origin,
                "SUPPLY SCAN, rule 4 (§6.2t, the roster range rule): the leaf of edition %s serial "
                "%d, bound to entry %d, is outside what the roster at entry %d allows: %s. A "
                "stranger can see this from the walk, the roster and this document alone"
                % (item.leaf.edition_id, item.leaf.serial_no, item.seq, roster_seq, broken[1]),
            )
        )

    # -- rule 5: of a whole run only ------------------------------------------------
    companion_findings: List[Dict[str, Any]] = []
    if run.whole:
        companion_findings, companion_messages = _companion_rule(run, first_roster)
        findings.extend(companion_messages)

    # -- one publisher obligation the scan can see ----------------------------------
    if first_roster is not None:
        for index, entry in enumerate(run.entries):
            if (
                run.counts[index]
                and entry.entry_type == CARD_ISSUANCE
                and entry.format_version not in SUPPLY_TAG_VERSIONS
                and entry.seq > first_roster
            ):
                findings.append(
                    Finding(
                        Kind.NOTE,
                        origin,
                        "PUBLISHER OBLIGATION, NOT AN INTEGRITY FINDING: seq %d is a card_issuance "
                        "at entry format %d written after the run's first supply_roster (entry "
                        "%d). From a first roster on every card is issued at format 6, an open "
                        "edition's with a cover tag, because a card issued at an earlier format "
                        "publishes by its format alone what the cover tag hides (§6.2p, §6.2t)"
                        % (entry.seq, entry.format_version, first_roster),
                    )
                )

    incomplete_because: List[str] = []
    if not run.whole:
        incomplete_because.append("the run is not whole")
    incomplete_because.extend(unbound)
    complete = run.whole and not unbound

    scan_json: Dict[str, Any] = {
        "whole": run.whole,
        "complete": complete,
        "repeatedSupplyTags": repeated,
        "editionsRosteredMoreThanOnce": [
            {"editionId": edition, "rosterSeqs": seqs} for edition, seqs in editions_twice.items()
        ],
        "metadataRosteredMoreThanOnce": [
            {"metadataContentHash": "sha256:" + digest, "rosterSeqs": seqs}
            for digest, seqs in hashes_twice.items()
        ],
        "cardsRosteredMoreThanOnce": [
            {"seriesSlug": card[0], "cardCode": card[1], "rosterSeqs": seqs}
            for card, seqs in cards_twice.items()
        ],
        "rosterRangeFindings": range_findings,
        "companionRule": {"checked": run.whole, "findings": companion_findings},
        "scanned": {
            "cardIssuanceFormat6": issuances,
            # Entries of the type, NEVER a number of supersessions (§12's C16).
            "cardSupersessionEntries": supersessions,
        },
    }
    if incomplete_because:
        scan_json["incompleteBecause"] = incomplete_because[0]
        scan_json["incompleteReasons"] = incomplete_because

    state = _Scan(
        rosters=bound,
        rosters_published=published,
        roster_rows=rows,
        complete=complete,
        incomplete_because=incomplete_because,
        tags=tags,
        supersessions_by_tag=supersessions_by_tag,
        edition_rosters=edition_rosters,
        hash_editions=hash_editions,
        card_editions=card_editions,
        first_roster_seq=first_roster,
        issuances_scanned=issuances,
        supersessions_scanned=supersessions,
    )
    return state, scan_json, findings


def _companion_rule(
    run: _Run, first_roster: Optional[int]
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    """§6.2t's rule 5 over a WHOLE run: §6.2r's companion rule and envelope.

    With R1 the run's first ``supply_roster``, a carrier is any format-6
    ``card_issuance`` (one companion) and any ``daily_root`` or ``correction`` (twelve)
    at a seq above R1's. A carrier's companions are the elements after it, up to
    its one or twelve, for as long as each is a ``card_supersession``. Reads no
    time between carriers: whether the carrier schedule was kept is nobody's check."""
    rows: List[Dict[str, Any]] = []
    messages: List[Finding] = []
    origin = run.origin

    def found(seq: int, rule: str, sentence: str, **extra: Any) -> None:
        row = {"seq": seq, "rule": rule}
        row.update(extra)
        rows.append(row)
        messages.append(
            Finding(Kind.INTEGRITY, origin, "seq %d: SUPPLY SCAN, rule 5 (§6.2t, §6.2r), %s: %s"
                    % (seq, rule, sentence))
        )

    carrier: Optional[Entry] = None
    owed = 0
    have = 0

    def close_carrier() -> None:
        if carrier is not None and have < owed:
            found(
                carrier.seq,
                CARRIER_WITHOUT_COMPANION,
                "this carrier has %d of its %d companion(s), and the run goes on past them. A "
                "carrier is written with all of its companions — covers where nothing waits — so "
                "that their number is the carrier's and says nothing of any release" % (have, owed),
                companions=have,
            )

    for entry in run.entries:
        after_roster = first_roster is not None and entry.seq > first_roster
        if entry.entry_type == CARD_SUPERSESSION:
            if carrier is not None and have < owed:
                have += 1
                if entry.published_at != carrier.published_at:
                    found(
                        entry.seq, COMPANION_PUBLISHED_AT,
                        "this companion's publishedAt is %d and its carrier's, at entry %d, is %d. "
                        "A companion takes its carrier's moment, never the moment a unit was "
                        "released, so a moment of its own says which companions are real"
                        % (entry.published_at, carrier.seq, carrier.published_at),
                    )
                if len(entry.salt_hex) // 2 != COMPANION_SALT_BYTES:
                    found(
                        entry.seq, COMPANION_SALT,
                        "this companion's salt is %d bytes, and every companion's is exactly %d — "
                        "lawful on any other entry, and here a difference between companions"
                        % (len(entry.salt_hex) // 2, COMPANION_SALT_BYTES),
                    )
                for member in entry.undefined_members:
                    found(
                        entry.seq, COMPANION_MEMBER,
                        "this companion carries the member %s, which §6.1 does not define at entry "
                        "format 6. It is not hashed and changes no outcome; on a companion it is "
                        "the one channel by which a real supersession could say so"
                        % _bounded(member),
                        member=member,
                    )
                continue
            close_carrier()
            carrier = None
            found(
                entry.seq, SUPERSESSION_NOT_A_COMPANION,
                "this card_supersession stands after no carrier whose companions are still owed%s. "
                "A supersession is written only as a carrier's companion; one standing on its own "
                "publishes, by its presence, that something was released (§13.28's X32)"
                % ("" if first_roster is not None else " — the run has no supply_roster at all"),
            )
            continue
        close_carrier()
        carrier = None
        if after_roster and (
            (entry.entry_type == CARD_ISSUANCE and entry.format_version in SUPPLY_TAG_VERSIONS)
            or entry.entry_type in (DAILY_ROOT, CORRECTION)
        ):
            carrier = entry
            owed = ISSUANCE_COMPANIONS if entry.entry_type == CARD_ISSUANCE else WHOLE_LEDGER_COMPANIONS
            have = 0
    # A carrier whose companions the run ends among has the rest beyond the head,
    # and is no finding (§6.2r).
    return rows, messages


# ---------------------------------------------------------------------------
# §6.2s — supply evidence, in its order of questions
# ---------------------------------------------------------------------------


class _Decided(Exception):
    def __init__(self, result: EvidenceResult) -> None:
        super().__init__(result.outcome)
        self.result = result


def _read_evidence(document: EvidenceDocument) -> Tuple[str, Any]:
    """§6.2s question 1. Returns ``("ok", parsed)``, ``("malformed", why)``,
    ``("unsupported", version)`` or, past one of §9.8's bounds, ``("unread", why)``."""
    try:
        parsed, _any = read_json_noting_duplicates(document.raw)
    except DocumentNotRead as exc:
        return "unread", exc.message
    except (UnicodeDecodeError, ValueError):
        return "malformed", "it is not a UTF-8 JSON document"
    if not isinstance(parsed, dict):
        return "malformed", "it is not a JSON object"
    duplicates = getattr(parsed, "duplicates", ())
    if "supplyEvidenceFormatVersion" in duplicates:
        return "malformed", ("supplyEvidenceFormatVersion is named twice, so the document has no "
                             "one version")
    version = parsed.get("supplyEvidenceFormatVersion")
    if not _is_int(version) or not 1 <= version <= MAX_SAFE_INTEGER:
        return "malformed", ("supplyEvidenceFormatVersion is missing or is not an integer from 1 "
                             "to 2^53-1")
    if version not in SUPPLY_EVIDENCE_FORMAT_VERSIONS:
        return "unsupported", version
    # -- version 1's rules ------------------------------------------------------
    if duplicates:
        return "malformed", "the member %s is named twice" % _bounded(duplicates[0])
    missing = [name for name in EVIDENCE_MEMBERS if name not in parsed]
    if missing:
        return "malformed", "it is missing the member %s" % _bounded(missing[0])
    unknown = sorted(set(parsed) - set(EVIDENCE_MEMBERS))
    if unknown:
        return "malformed", "it carries the member %s, which version 1 does not define" % (
            _bounded(unknown[0])
        )
    for name in ("issuanceSeq", "rosterSeq"):
        value = parsed[name]
        if not _is_int(value) or not 1 <= value <= MAX_SAFE_INTEGER:
            return "malformed", "%s is not an integer from 1 to 2^53-1" % name
    for name in ("openingSecret", "closingTag"):
        if not _is_hex64(parsed[name]):
            return "malformed", "%s is not exactly 64 lowercase hex characters, bare" % name
    path = parsed["slotAuditPath"]
    if not isinstance(path, list):
        return "malformed", "slotAuditPath is not an array"
    for position, element in enumerate(path):
        if not _is_hex64(element):
            return "malformed", (
                "slotAuditPath[%d] is not exactly 64 lowercase hex characters, bare" % position
            )
    predecessors = parsed["predecessors"]
    if not isinstance(predecessors, list):
        return "malformed", "predecessors is not an array"
    for position, element in enumerate(predecessors):
        at = "predecessors[%d]" % position
        if not isinstance(element, dict):
            return "malformed", "%s is not an object" % at
        repeated = getattr(element, "duplicates", ())
        if repeated:
            return "malformed", "%s names the member %s twice" % (at, _bounded(repeated[0]))
        missing = [name for name in PREDECESSOR_MEMBERS if name not in element]
        if missing:
            return "malformed", "%s is missing the member %s" % (at, missing[0])
        unknown = sorted(set(element) - set(PREDECESSOR_MEMBERS))
        if unknown:
            return "malformed", "%s carries the member %s, which version 1 does not define" % (
                at, _bounded(unknown[0])
            )
        seq = element["supersessionSeq"]
        if not _is_int(seq) or not 1 <= seq <= MAX_SAFE_INTEGER:
            return "malformed", "%s.supersessionSeq is not an integer from 1 to 2^53-1" % at
        if not _is_hex64(element["openingCommitment"]):
            return "malformed", (
                "%s.openingCommitment is not exactly 64 lowercase hex characters, bare" % at
            )
    return "ok", parsed


@dataclass(frozen=True)
class _Context:
    run: _Run
    scan: _Scan
    commitment_results: Dict[int, CommitmentResult]
    shown: Dict[int, List[ShownLeaf]]
    obtained: Set[int]
    metadata: Dict[int, CardMetadata]
    head: Optional[Dict[str, Any]]


def evaluate_evidence(document: EvidenceDocument, context: _Context) -> EvidenceResult:
    """§6.2s's twelve questions, in order; the first that fails decides."""
    try:
        return _evaluate(document, context)
    except _Decided as decided:
        return decided.result


def _evaluate(document: EvidenceDocument, ctx: _Context) -> EvidenceResult:
    origin = document.origin
    run = ctx.run

    def decide(outcome: str, kind: Optional[Kind], sentence: str, **values: Any) -> None:
        result = EvidenceResult(origin=origin, outcome=outcome, **values)
        if kind is not None:
            result.findings.append(Finding(kind, origin, sentence))
        raise _Decided(result)

    # -- 1. document --------------------------------------------------------------
    status, parsed = _read_evidence(document)
    if status == "malformed":
        decide(MALFORMED, Kind.INTEGRITY,
               "SUPPLY EVIDENCE MALFORMED (§6.2s question 1): %s. The document is not supply "
               "evidence, and nothing in it was checked — a finding about the document, not "
               "about the log" % parsed)
    if status == "unread":
        decide(INCOMPLETE, Kind.CAPABILITY,
               "supply evidence was not read, and nothing in it was checked (§6.2s question 1): %s"
               % parsed,
               because="capability: it is past a bound on what this verifier reads of one document "
                       "(§9.8)")
    issuance_seq = parsed["issuanceSeq"] if isinstance(parsed, dict) else None
    if status == "unsupported":
        decide(INCOMPLETE, Kind.CAPABILITY,
               "this build does not implement supply evidence format %d (§6.2s question 1): the "
               "document was not read past its version, and nothing was checked. The evidence "
               "may be perfectly sound" % parsed,
               issuance_seq=_issuance_seq_of(document),
               because="capability: supply evidence format %d is not implemented" % parsed)
    predecessors = parsed["predecessors"]
    generation = len(predecessors) + 1
    roster_seq = parsed["rosterSeq"]
    named = [("issuance", issuance_seq), ("roster", roster_seq)] + [
        ("predecessor", p["supersessionSeq"]) for p in predecessors
    ]

    # -- 2. entries: in the run, then supported and reproducing ------------------
    for role, seq in named:
        if run.at(seq) is None:
            decide(UNAVAILABLE, Kind.AVAILABILITY,
                   "supply evidence for entry %d names, as its %s, entry %d, which is not in the "
                   "run this verifier was given, so it was not checked (§6.2s question 2). A "
                   "statement about what was obtained, not about the record"
                   % (issuance_seq, role, seq),
                   issuance_seq=issuance_seq)
    for role, seq in named:
        index = run.at(seq)
        entry = run.entries[index]
        kind = run.classes[index]
        if kind in (UNSUPPORTED_FORMAT, UNSUPPORTED_TYPE):
            decide(INCOMPLETE, Kind.CAPABILITY,
                   "supply evidence for entry %d names, as its %s, entry %d, which this build "
                   "cannot read, so the evidence was not checked (§6.2s question 2)"
                   % (issuance_seq, role, seq),
                   issuance_seq=issuance_seq,
                   because="capability: the %s entry is one this build does not implement" % role)
        if not run.counts[index]:
            decide(INCOMPLETE, Kind.NOTE,
                   "supply evidence for entry %d names, as its %s, entry %d, which %s; that "
                   "entry's own finding is the one that counts, and the evidence was not checked "
                   "(§6.2s question 2)"
                   % (issuance_seq, role, seq,
                      "was refused as malformed" if kind == ENTRY_MALFORMED
                      else "does not reproduce its hash"),
                   issuance_seq=issuance_seq,
                   because="the %s entry's own finding is the one that counts" % role)
    z = run.entries[run.at(issuance_seq)]
    r = run.entries[run.at(roster_seq)]
    s_entries = [run.entries[run.at(p["supersessionSeq"])] for p in predecessors]

    def fail(reason: str, sentence: str, **values: Any) -> None:
        values.setdefault("issuance_seq", issuance_seq)
        decide(FAILED, Kind.INTEGRITY,
               "SUPPLY EVIDENCE FAILED, reason %s (§6.2s): %s. This document is not a valid "
               "issuance of the slot the card names" % (reason, sentence),
               reason=reason, **values)

    # -- 3. types ------------------------------------------------------------------
    if not _is_type(z, CARD_ISSUANCE, 6):
        fail("issuance-entry", "entry %d, which it names as the issuance, is not a "
             "card_issuance at entry format 6" % issuance_seq)
    if not _is_type(r, SUPPLY_ROSTER):
        fail("roster-entry", "entry %d, which it names as the roster, is not a supply_roster"
             % roster_seq)
    for position, s in enumerate(s_entries):
        if not _is_type(s, CARD_SUPERSESSION):
            fail("predecessor-entry", "entry %d, its predecessor %d, is not a card_supersession: "
                 "a value found in an entry of another type is not a predecessor, whatever the "
                 "value is" % (s.seq, position + 1))

    # -- 4. order -----------------------------------------------------------------
    order = [r.seq] + [s.seq for s in s_entries] + [z.seq]
    if any(order[i] >= order[i + 1] for i in range(len(order) - 1)):
        fail("order", "roster < each supersession, in order, < the issuance does not hold "
             "strictly (seqs %s). A generation is committed before it is issued, and no later "
             "entry repairs an issuance written while its predecessor stood"
             % shown_list(order))

    # -- 5. the roster's document --------------------------------------------------
    roster_result = ctx.commitment_results.get(r.seq)
    roster_outcome = "unavailable" if roster_result is None else roster_result.section_6_2f_outcome
    if roster_outcome == "unavailable":
        decide(UNAVAILABLE, Kind.AVAILABILITY,
               "supply evidence for entry %d names the roster at entry %d, whose document was not "
               "obtained, so no slot could be held to it (§6.2s question 5). A statement about "
               "what was obtained, not about the record" % (issuance_seq, r.seq),
               issuance_seq=issuance_seq)
    if roster_outcome != "bound":
        decide(INCOMPLETE, Kind.NOTE,
               "supply evidence for entry %d names the roster at entry %d, whose document is %s; "
               "the roster's own finding is the one that counts, and the evidence was not checked "
               "(§6.2s question 5)" % (issuance_seq, r.seq, roster_outcome),
               issuance_seq=issuance_seq,
               because="the roster's own finding is the one that counts")
    roster: SupplyRosterDocument = roster_result.document

    # -- 6. the card ---------------------------------------------------------------
    leaves = ctx.shown.get(z.seq, [])
    if not leaves:
        if z.seq not in ctx.obtained:
            decide(UNAVAILABLE, Kind.AVAILABILITY,
                   "supply evidence for entry %d: no leaf set or proof for that entry was "
                   "obtained, so the card it issues is not known and nothing was checked (§6.2s "
                   "question 6). The card's identity is read from its leaf and from nowhere else"
                   % issuance_seq,
                   issuance_seq=issuance_seq)
        decide(INCOMPLETE, Kind.NOTE,
               "supply evidence for entry %d: a leaf set or proof for that entry was obtained and "
               "none was bound to it; C3's or C4's finding is the one that counts (§6.2s question 6)"
               % issuance_seq,
               issuance_seq=issuance_seq,
               because="C3's or C4's finding is the one that counts")
    leaf = leaves[0].leaf

    # -- 7. the slot ---------------------------------------------------------------
    named_row = roster.edition(leaf.edition_id)
    slot = roster.slot_index(leaf.edition_id, leaf.serial_no)
    if named_row is None:
        fail("slot", "the roster at entry %d does not name edition %s, the edition of the card "
             "entry %d issues" % (r.seq, leaf.edition_id, z.seq))
    row = named_row[1]
    if slot is None:
        fail("slot", "the card's serialNo %d is outside 1..%d, its edition's cap in the roster at "
             "entry %d" % (leaf.serial_no, row.edition_cap, r.seq))
    if (
        leaf.artwork_content_hash != row.artwork_content_hash
        or leaf.metadata_content_hash != row.metadata_content_hash
    ):
        fail("slot", "the card's %s is not the one the roster at entry %d states for its edition"
             % ("metadataContentHash" if leaf.metadata_content_hash != row.metadata_content_hash
                else "artworkContentHash", r.seq))

    # -- 8. the commitments ------------------------------------------------------------
    secret = bytes.fromhex(parsed["openingSecret"])
    closing = bytes.fromhex(parsed["closingTag"])
    opening_commits = [bytes.fromhex(p["openingCommitment"]) for p in predecessors]
    opening_commits.append(opening_commitment(secret))
    closing_tags = [bytes.fromhex(s.supply_tag) for s in s_entries] + [closing]
    commitments = [
        generation_commitment(leaf.edition_id, leaf.serial_no, j + 1, opening_commits[j],
                              closing_tags[j])
        for j in range(generation)
    ]
    path = [bytes.fromhex(element) for element in parsed["slotAuditPath"]]
    if not verify_inclusion(
        leaf_hash(commitments[0]), slot, roster.slot_count, path, bytes.fromhex(roster.slot_root)
    ):
        fail("slot-commitment", "generation 1's commitment, recomputed for edition %s serial %d, "
             "does not reach the roster's slotRoot at slot index %d of %d — the index computed "
             "from the roster, never taken from the evidence"
             % (leaf.edition_id, leaf.serial_no, slot, roster.slot_count))
    for j, s in enumerate(s_entries):
        if bytes.fromhex(s.merkle_root) != commitments[j + 1]:
            fail("predecessor-commitment", "entry %d's merkleRoot is not the commitment of "
                 "generation %d recomputed from the evidence: the chain of generations does not "
                 "recompute" % (s.seq, j + 2))
    if bytes.fromhex(z.supply_tag) != opening_tag(secret):
        fail("opening-tag", "entry %d's supplyTag is not the opening tag of the evidence's "
             "opening secret" % z.seq)

    slot_values = dict(
        issuance_seq=issuance_seq,
        edition_id=leaf.edition_id,
        serial_no=leaf.serial_no,
        generation=generation,
        slot_index=slot,
        roster_seq=r.seq,
    )

    # -- 9. not superseded before it was issued -------------------------------------
    closing_hex = parsed["closingTag"]
    carrying = ctx.scan.supersessions_by_tag.get(closing_hex, [])
    early = [seq for seq in carrying if seq < z.seq]
    if early:
        fail("superseded-before-issue", "a card_supersession at entry %d carries this "
             "generation's closing tag, before the issuance at entry %d: the generation was "
             "superseded before it was issued" % (early[0], z.seq), **slot_values)

    # -- 10. repeats, and the roster against the card's own record ------------------
    def conflict(reason: str, sentence: str, **extra: Any) -> None:
        values = dict(slot_values)
        values.update(extra)
        decide(CONFLICT, Kind.INTEGRITY,
               "SUPPLY EVIDENCE CONFLICT, reason %s (§6.2s question 10): the evidence for entry "
               "%d opens — generation %d of edition %s serial %d — and %s. %s"
               % (reason, z.seq, generation, leaf.edition_id, leaf.serial_no, sentence,
                  _head_words(ctx.head)),
               reason=reason, **values)

    if len(ctx.scan.tags.get(z.supply_tag, [])) > 1:
        conflict("opening-tag-repeated", "its opening tag is carried by entries %s"
                 % shown_list(ctx.scan.tags[z.supply_tag]))
    for tag in [s.supply_tag for s in s_entries] + [closing_hex]:
        if len(ctx.scan.tags.get(tag, [])) > 1:
            conflict("closing-tag-repeated", "a closing tag on its path is carried by entries %s"
                     % shown_list(ctx.scan.tags[tag]))
    rosters_of_edition = ctx.scan.edition_rosters.get(leaf.edition_id, [])
    if len(rosters_of_edition) > 1 or len(
        ctx.scan.hash_editions.get(leaf.metadata_content_hash, set())
    ) > 1:
        conflict("edition-rostered-twice", "its edition, or its metadata object, is rostered for "
                 "more than one editionId in the run's bound roster documents")
    if len(ctx.scan.card_editions.get(row.card, set())) > 1:
        conflict("card-rostered-twice", "the card its roster row names — %s of series %s — is "
                 "named under another editionId in the run's bound roster documents"
                 % (_bounded(row.card_code), _bounded(row.series_slug)))
    record, differs = _roster_record(ctx.metadata.get(z.seq), leaf, row)
    if differs:
        conflict("roster-record", "the metadata object supplied for this card opens its "
                 "metadataContentHash and does not say what the roster's row says: %s differs. "
                 "Integrity, the roster's: the row promises a card or a supply the card's own "
                 "record does not" % ", ".join(differs),
                 roster_record="differs", differs=differs)

    card = {"seriesSlug": row.series_slug, "cardCode": row.card_code, "editionCap": row.edition_cap}
    values = dict(slot_values, card=card, roster_record=record)
    card_words = (
        "The card the roster's row names is %s of series %s, cap %d — %s"
        % (
            _bounded(row.card_code), _bounded(row.series_slug), row.edition_cap,
            "its metadata object was supplied and AGREES with the row"
            if record == "agrees"
            else "NOT COMPARED with the card's own record: no metadata object opening the leaf's "
            "hash was supplied, so this is the roster's word for which card the slot is",
        )
    )

    # -- 11. the scan ----------------------------------------------------------------
    if not ctx.scan.complete:
        seen = shown_list(carrying)
        decide(ISSUED, Kind.NOTE,
               "SUPPLY EVIDENCE: ISSUED (§6.2s question 11). Entry %d is an issuance of generation "
               "%d of edition %s serial %d (slot %d of the roster at entry %d), and no repeat on "
               "its path was seen; the supply scan was NOT complete (%s), so whether it is the only "
               "one, and whether it is superseded, are NOT stated. %s%s. %s. Not ownership: a copy "
               "of evidence is the same issuance, and nothing here says who holds the card"
               % (z.seq, generation, leaf.edition_id, leaf.serial_no, slot, r.seq,
                  shown_list(ctx.scan.incomplete_because, str, "; "), card_words,
                  "; a supersession carrying its closing tag was seen at entry " + seen
                  if seen else "",
                  _head_words(ctx.head)),
               supersession_seen_at_seq=carrying[0] if carrying else None,
               **values)

    # -- 12. standing ------------------------------------------------------------------
    if carrying:
        decide(SUPERSEDED, Kind.NOTE,
               "SUPPLY EVIDENCE: SUPERSEDED at entry %d (§6.2s question 12). Entry %d is the one "
               "issuance of generation %d of edition %s serial %d (slot %d of the roster at entry "
               "%d), and it stands as HISTORY: the issuance happened, its evidence verifies, and a "
               "later generation was committed from entry %d. Not a defect and not a failure. %s. "
               "%s"
               % (carrying[0], z.seq, generation, leaf.edition_id, leaf.serial_no, slot, r.seq,
                  carrying[0], card_words, _head_words(ctx.head)),
               superseded_at_seq=carrying[0], **values)
    decide(NOT_SUPERSEDED, Kind.NOTE,
           "SUPPLY EVIDENCE: NOT SUPERSEDED (§6.2s question 12). Entry %d is the one issuance of "
           "generation %d of edition %s serial %d (slot %d of the roster at entry %d), and no "
           "supersession of it is in this run. %s. %s. That is a statement about the log as of "
           "that head: not who holds the card, not that a holding was not revoked, and not that "
           "its unit was not released with its supersession still waiting for a carrier (§6.2s, "
           "§11.18)"
           % (z.seq, generation, leaf.edition_id, leaf.serial_no, slot, r.seq, card_words,
              _head_words(ctx.head)),
           **values)
    raise AssertionError("unreachable")  # pragma: no cover


def _issuance_seq_of(document: EvidenceDocument) -> Optional[int]:
    """The ``issuanceSeq`` an unsupported version states, for a sentence only."""
    try:
        parsed, _ = read_json_noting_duplicates(document.raw)
    except (UnicodeDecodeError, ValueError):
        return None
    value = parsed.get("issuanceSeq") if isinstance(parsed, dict) else None
    return value if _is_int(value) else None


def _roster_record(metadata: Optional[CardMetadata], leaf: Leaf, row: Any) -> Tuple[str, List[str]]:
    """§6.2q's comparison of a supplied metadata object with its row, asked only
    when the object recomputes and opens the leaf's hash. Returns
    ``("agrees", [])``, ``("differs", members)`` or ``("not compared", [])``."""
    if metadata is None:
        return "not compared", []
    try:
        digest = metadata_content_hash(metadata.payload)
    except (MetadataUnsupported, HashFormatError):
        return "not compared", []
    if digest.split(":", 1)[1] != leaf.metadata_content_hash:
        return "not compared", []
    return _compare_with_row(metadata.payload, row)


def _compare_with_row(payload: Any, row: Any) -> Tuple[str, List[str]]:
    """§6.2q's comparison itself, of an object already known to recompute and to
    open ``row``'s metadataContentHash: ``("agrees", [])`` or ``("differs",
    members)``. A ``formatVersion`` that is not 2 names no card, and nothing more
    is compared; the rest are compared exactly, as byte strings."""
    if payload.get("formatVersion") != 2:
        return "differs", ["formatVersion"]
    differs = []
    if payload.get("seriesSlug") != row.series_slug:
        differs.append("seriesSlug")
    if payload.get("cardCode") != row.card_code:
        differs.append("cardCode")
    cap = payload.get("editionCap")
    if not _is_int(cap) or cap != row.edition_cap:
        differs.append("editionCap")
    if differs:
        return "differs", differs
    return "agrees", []


# ---------------------------------------------------------------------------
# The whole of it, for one run
# ---------------------------------------------------------------------------


def verify_supply(
    entries: Sequence[Entry],
    classes: Sequence[str],
    verdict: ChainVerdict,
    reproduced: Sequence[bool],
    commitment_results: Dict[int, CommitmentResult],
    shown: Sequence[ShownLeaf],
    obtained: Set[int],
    evidence: Sequence[EvidenceDocument],
    metadata: Sequence[CardMetadata],
    origin: str,
    recomputed: Sequence[RecomputedMetadata] = (),
) -> SupplyResult:
    """§6.2t's scan over the run, then §6.2s for every evidence document, every
    result relative to the run's supplied head (§6.2u) — and §6.2q's comparison of
    every metadata object C6 recomputed (``recomputed``, by any route) with each
    bound roster row whose hash it opens, whether or not evidence was supplied."""
    run = _build_run(entries, classes, verdict, reproduced, origin)
    head = _head(run)
    state, scan_json, findings = scan(run, commitment_results, shown)
    by_seq: Dict[int, List[ShownLeaf]] = {}
    for item in shown:
        by_seq.setdefault(item.seq, []).append(item)
    context = _Context(
        run=run,
        scan=state,
        commitment_results=commitment_results,
        shown=by_seq,
        obtained=set(obtained),
        metadata={item.seq: item for item in metadata},
        head=head,
    )
    results = [evaluate_evidence(document, context) for document in evidence]
    for result in results:
        findings.extend(result.findings)
    distinct = len({
        result.issuance_seq for result in results
        if result.outcome in (NOT_SUPERSEDED, SUPERSEDED, ISSUED)
    })
    records, record_findings = _roster_records(state, recomputed, results, origin)
    findings.extend(record_findings)

    # -- a card with no evidence: a note, never a finding and never a pass --------
    with_evidence = {result.issuance_seq for result in results if result.issuance_seq is not None}
    rostered = {row.edition_id for _, document in state.rosters for row in document.editions}
    numbers_unchecked: List[str] = []
    for item in shown:
        index = run.at(item.seq)
        if index is None:
            continue
        entry = entries[index]
        if not (_is_type(entry, CARD_ISSUANCE, 6) and run.counts[index]):
            continue
        if item.seq in with_evidence:
            continue
        if item.leaf.edition_id in rostered:
            # Evidence is valid only where the roster is the older entry (§6.2s question 4).
            if any(seq < item.seq and document.edition(item.leaf.edition_id)
                   for seq, document in state.rosters):
                numbers_unchecked.append(item.origin)
            sentence = (
                "the card bound to entry %d (edition %s serial %d) is of an edition a roster of "
                "this run names, and no supply evidence was supplied for it: NOT CHECKED. Nothing "
                "of §6.2s was asked of it, and its tag says nothing on its own (§6.2d, §6.2s)"
                % (item.seq, item.leaf.edition_id, item.leaf.serial_no)
            )
        else:
            sentence = (
                "the card bound to entry %d (edition %s serial %d) is of an edition no bound "
                "roster of this run names: there was no slot to check, and its supplyTag is a "
                "tag nothing here can read as a slot's (§6.2d, §6.2s)"
                % (item.seq, item.leaf.edition_id, item.leaf.serial_no)
            )
        findings.append(Finding(Kind.NOTE, item.origin, sentence))

    format_6 = sum(
        1 for entry, kind in zip(entries, classes)
        if kind == SUPPORTED and entry.format_version in SUPPLY_TAG_VERSIONS
    )
    scan_findings = sum(
        len(scan_json[key]) for key in (
            "repeatedSupplyTags", "editionsRosteredMoreThanOnce", "metadataRosteredMoreThanOnce",
            "cardsRosteredMoreThanOnce", "rosterRangeFindings",
        )
    ) + len(scan_json["companionRule"]["findings"])
    return SupplyResult(
        head=head,
        rosters=state.roster_rows,
        scan=scan_json,
        evidence=results,
        findings=findings,
        scan_findings=scan_findings,
        format_6_elements=format_6,
        distinct_issuances=distinct,
        roster_records=records,
        roster_record_findings=len(record_findings),
        bound_rosters=[(published_at, document) for published_at, (_seq, document)
                       in zip(state.rosters_published, state.rosters)],
        named_twice={edition for edition, seqs in state.edition_rosters.items() if len(seqs) > 1},
        numbers_unchecked=numbers_unchecked,
    )


def _roster_records(
    state: _Scan,
    recomputed: Sequence[RecomputedMetadata],
    results: Sequence[EvidenceResult],
    origin: str,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    """§6.2q: "A verifier that recomputes a metadata object (§2.2, C6) whose hash
    **is** a bound roster row's ``metadataContentHash`` MUST compare it with the
    row, and report as **integrity**, the roster's, naming each member that
    differs." Unconditional on evidence, and on the route the object came by.

    Held to the rows of rosters that count and whose document is bound — what
    every other rule of §6.2t reads. An object whose hash no such row states is
    not compared with anything (Y03), and says nothing of any row. One finding per
    differing row: two copies of one object are one object (its hash is its
    bytes), and a row question 10 already made the evidence's conflict, reason
    ``roster-record``, is that finding already (X20j)."""
    records: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    if not recomputed or not state.rosters:
        return records, findings
    reported = {
        (result.roster_seq, result.edition_id)
        for result in results
        if result.outcome == CONFLICT and result.reason == "roster-record"
    }
    for item in recomputed:
        for roster_seq, document in state.rosters:
            for row in document.editions:
                if row.metadata_content_hash != item.digest:
                    continue
                record, differs = _compare_with_row(item.payload, row)
                records.append({
                    "file": _file_name(item.origin),
                    "rosterSeq": roster_seq,
                    "editionId": row.edition_id,
                    "metadataContentHash": "sha256:" + item.digest,
                    "rosterRecord": record,
                    "differs": list(differs),
                })
                key = (roster_seq, row.edition_id)
                if not differs or key in reported:
                    continue
                reported.add(key)
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        origin,
                        "seq %d: SUPPLY ROSTER RECORD (§6.2q): the metadata object %s recomputes "
                        "to sha256:%s, the metadataContentHash this roster states for edition %s, "
                        "and it does not say what that row says: %s differs (the row: %s of "
                        "series %s, cap %d). Integrity, the roster's: the row promises a card or "
                        "a supply the card's own record does not. The object is compared because "
                        "its hash opens the row, not because it was supplied, and it is not taken "
                        "for the card's record on any other ground"
                        % (
                            roster_seq, _file_name(item.origin), item.digest,
                            row.edition_id, ", ".join(differs), _bounded(row.card_code),
                            _bounded(row.series_slug), row.edition_cap,
                        ),
                    )
                )
    return records, findings
