"""SPEC §6.2f-§6.2i and §9.6 — a draw entry's committed document, and its binding.

A ``draw_open`` entry (§6.2f) puts in its 32-byte slot the SHA-256 of a
**document**, not a Merkle root: the publisher's canonical statement of the
Official Rules hash and the frozen terms a promotion opened under. Since SPEC
1.9 a ``draw_digital_close`` (§6.2h) and a ``draw_snapshot`` (§6.2i) do the
same, and their documents state a count and an entry-set digest (§6.2g): the
digital entries final at online close, and the frozen set a draw is ranked
over — the snapshot's beside the drand round its draw is to use (``drandRound``,
§6.2i). Since 1.37 a close's document at version 2 states neither: one digest
(§6.2y) covers its count, its set and a value the publisher keeps, and this
module says that the count was not shown. The entry commits the digest, so the entry's own hash (§6.3) reproduces
without the document. Whether a published document is the one committed is a
separate question, asked here, and its answer is one of four:

    bound        the bytes received hash to the entry's slot, and they are a
                 document of the type's own rules (§6.2f)
    failed       INTEGRITY: the bytes received do not hash to the slot; or they
                 do, and the committed document breaks the type's rules; or a
                 document is offered for an entry whose type commits none
    incomplete   CAPABILITY: the bytes hash to the slot and declare a
                 ``documentVersion`` this build does not implement; or the
                 chain's entry at that seq is one this build does not support
    unavailable  AVAILABILITY: the document was not obtained — not served, not
                 supplied, or larger than this verifier reads — or there was no
                 chain entry to bind it to

**The order of questions is the taxonomy, as it is for an entry (§0.5).** The
digest is asked FIRST, because it needs nothing but the bytes: until the bytes
received are shown to be the bytes committed, nothing they say is about the
record, so a document that does not hash to the slot is a mismatch and is never
also "malformed". Only after the digest holds is the document read — its frozen
envelope (``commitment``, which must name the ENTRY's type, and
``documentVersion``), then the version gate, then the version's rules — the
last of them that the bytes are the SCJ serialization of what they say — and,
for a close at version 1 or a snapshot, one rule of meaning: an empty set states
the empty set's digest (§6.2g). A ``draw_void`` (§6.2k) is bound the same
way; its rule of meaning is that the snapshot it names lies between its open
and itself. What else a void's document says — that the snapshot it names is
its promotion's, that the round is that snapshot's, and the publisher's clock —
is checked against the chain by :mod:`verifier.void_references` (C13), never
here: this module reads one document and its own entry. A ``draw_reschedule``
(§6.2o, 1.20) is bound the same way, and its rule of meaning is the void's and
one more: the round it names is later than the round it supersedes. Whether the
snapshot it names is its promotion's, non-empty, and the round it supersedes the
round in force, is :mod:`verifier.reschedule_references`'s (C15).

**A document that was not obtained is never evidence.** A route may be
shut, or answer 404, and a verifier that read the absence as a broken commitment
would accuse an honest draw_open of tampering on the strength of a page it could
not fetch — §0.3's inversion, arriving from a 404.

**Diagnostics never echo a document's text.** A committed document carries a
free-text prize description, and a hostile one can make any member arbitrarily
long; sentences here name members and rules, and quote only values this module
has already bounded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .canonical_json import SCJError, read_json, read_json_noting_duplicates, scj_bytes
from .chain import (
    DRAW_DIGITAL_CLOSE,
    DRAW_OPEN,
    DRAW_RESCHEDULE,
    DRAW_SNAPSHOT,
    DRAW_VOID,
    MAX_SAFE_INTEGER,
    SUPPLY_ROSTER,
    CARD_SUPERSESSION,
    PACK_COMMITMENTS,
    Entry,
    classify_entry,
    commits_document,
    describe_unsupported,
)
from .display import shown
from .entry_set import empty_entry_set_hash
from .hashes import sha256_hex
from .leaf import UUID_RE
from .report import CapabilityError, Finding, IntegrityError, Kind

#: The entry types this build implements whose slot is a document digest
#: (§6.2f, §6.2h, §6.2i, §6.2k). Until the close and the snapshot were
#: implemented this was ``draw_open`` alone, and both were capability findings;
#: until byte 6 was recorded a void was one too, and until byte 7
#: was (1.20) a reschedule.
COMMITMENT_DOCUMENT_TYPES = (
    DRAW_OPEN, DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT, DRAW_VOID, DRAW_RESCHEDULE, SUPPLY_ROSTER,
)

#: SPEC §6.2f — the ``documentVersion`` values of a draw_open document this
#: build implements. A well-formed version outside this tuple, on bytes that DO
#: hash to the slot, is a capability finding.
DRAW_OPEN_DOCUMENT_VERSIONS = (1,)

#: SPEC §0.3 — each draw type's document has a ``documentVersion`` sequence of
#: its own, never shared: version 1 of a close is not version 1 of an open, and
#: version 2 (1.37) is a close's alone.
DOCUMENT_VERSIONS = {
    DRAW_OPEN: DRAW_OPEN_DOCUMENT_VERSIONS,
    DRAW_DIGITAL_CLOSE: (1, 2),
    DRAW_SNAPSHOT: (1,),
    DRAW_VOID: (1,),
    DRAW_RESCHEDULE: (1,),
    #: 1.23 — a roster document's own sequence (§0.3, §6.2q).
    SUPPLY_ROSTER: (1,),
}

#: SPEC §9.6 — a verifier MAY bound what it reads of a commitment document, at no
#: less than 1 MiB, and a document beyond its bound is NOT OBTAINED. Without all
#: of its bytes a verifier cannot know its digest, so the bound is a statement
#: about this program, never about the record.
MAX_COMMITMENT_DOCUMENT_BYTES = 1 << 20

#: SPEC §6.2f — the members of a draw_open document at documentVersion 1, and of
#: its ``terms`` object. Exactly these: an unknown member is refused, because a
#: document is identified by its bytes and a member nobody defined is a meaning
#: nobody ruled.
DRAW_OPEN_MEMBERS = ("commitment", "documentVersion", "rulesContentHash", "terms")
DRAW_OPEN_TERMS = (
    "entriesCloseAtMs",
    "mailReceiptDeadlineAtMs",
    "prizeArvCents",
    "prizeDescription",
)

#: SPEC §6.2h and §6.2i — the members of a close's and a snapshot's document at
#: documentVersion 1. Four shared, ``commitment`` saying which; the snapshot's
#: fifth is ``drandRound``, the round its draw is to use. A close commits no
#: round, so a close's document that carries one is malformed like any other
#: member nobody defined.
ENTRY_SET_MEMBERS = {
    DRAW_DIGITAL_CLOSE: ("commitment", "documentVersion", "entryCount", "entrySetHash"),
    DRAW_SNAPSHOT: ("commitment", "documentVersion", "drandRound", "entryCount", "entrySetHash"),
}

#: SPEC §6.2h (1.37) — the members of a close's document at documentVersion 2.
#: Neither of version 1's two is among them: a document that states either is
#: malformed, whatever else it holds.
SEALED_CLOSE_MEMBERS = ("commitment", "documentVersion", "sealedEntrySetHash")

#: What a report says beside every bound close at documentVersion 2 (§6.2h: "a
#: verifier MUST say that the count was not shown"). It is the same for every such
#: close, because nothing a verifier is given tells one from another.
COUNT_NOT_SHOWN = (
    "The number of online entries was not shown. Scorch locked it in, and nothing published "
    "lets you check it."
)

#: SPEC §6.2k — a void's document at documentVersion 1: exactly six members.
DRAW_VOID_MEMBERS = (
    "commitment",
    "documentVersion",
    "drandRound",
    "reason",
    "snapshotSeq",
    "voidedFrom",
)
#: SPEC §6.2o (1.20) — a reschedule's document at documentVersion 1: exactly five
#: members — the new round, the promotion's snapshot and the round superseded.
DRAW_RESCHEDULE_MEMBERS = (
    "commitment",
    "documentVersion",
    "drandRound",
    "snapshotSeq",
    "supersededRound",
)
#: SPEC §6.2k — a reason is a slug: a lower-case ASCII letter, then lower-case
#: letters and digits in runs joined by single underscores, 1 to 40 characters.
#: ``\Z`` and not ``$``, which would also match before a trailing newline.
_REASON_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*\Z")
REASON_MAX_CHARACTERS = 40
#: SPEC §6.2k — the two states a promotion is voided from.
VOIDED_FROM = ("snapshot_committed", "awaiting_round")

#: ``\Z`` and not ``$``, as for a reason: ``$`` also matches before a trailing
#: line feed, so a ``rulesContentHash``, an ``entrySetHash`` or a ``prizeArvCents``
#: with one appended — an SCJ ``\n`` escape inside the string, so the bytes were
#: still their own SCJ serialization — bound as a well-formed document.
_RULES_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
#: ``entrySetHash`` (§6.2g) has the same spelling as ``rulesContentHash``.
_ENTRY_SET_HASH_RE = _RULES_HASH_RE
#: A decimal integer as PostgreSQL renders a bigint: ``0``, or an optional ``-``
#: and a non-zero digit followed by digits. No ``+``, no leading zero, no space.
_DECIMAL_INTEGER_RE = re.compile(r"^(0|-?[1-9][0-9]*)\Z")

#: SPEC §6.2q (1.23) — the roster document's five members, and each row's six.
SUPPLY_ROSTER_MEMBERS = ("commitment", "documentVersion", "editions", "slotCount", "slotRoot")
ROSTER_EDITION_MEMBERS = (
    "artworkContentHash",
    "cardCode",
    "editionCap",
    "editionId",
    "metadataContentHash",
    "seriesSlug",
)
#: §6.2q — one spelling of a card, by the alphabet: a row's ``cardCode`` is one or
#: more of the 37 ``A``-``Z``, ``0``-``9`` and ``-``, and its ``seriesSlug`` one or
#: more of the 37 ``a``-``z``, ``0``-``9`` and ``-``. No case folding, trimming or
#: normalisation is applied before the test: a second spelling is refused, never
#: repaired. ``\Z``, not ``$``.
CARD_CODE_RE = re.compile(r"^[A-Z0-9-]+\Z")
SERIES_SLUG_RE = re.compile(r"^[a-z0-9-]+\Z")
#: §6.2q — a row's two content hashes are the prefixed spelling, and no other.
_PREFIXED_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_BARE_HASH_RE = re.compile(r"^[0-9a-f]{64}\Z")

BOUND = "bound"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
OUTCOMES = (BOUND, FAILED, INCOMPLETE, UNAVAILABLE)

#: How much of a member NAME a sentence may quote. Values are never quoted.
_NAME_EXCERPT = 40


class CommitmentDocumentError(IntegrityError):
    """A committed document — bytes that DO hash to the entry's slot — breaks the
    rules of its type and version (§6.2f). Always names the member."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _name(text: Any) -> str:
    """A member name, bounded for a sentence."""
    return shown(text, _NAME_EXCERPT)


def _type_name(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _exact_members(obj: Dict[str, Any], wanted, where: str) -> None:
    missing = [name for name in wanted if name not in obj]
    if missing:
        raise CommitmentDocumentError(
            "%s is missing the required member%s %s"
            % (where, "" if len(missing) == 1 else "s", ", ".join(repr(m) for m in missing)),
            where=where,
        )
    unknown = sorted(set(obj) - set(wanted))
    if unknown:
        shown = ", ".join(_name(name) for name in unknown[:3])
        more = "" if len(unknown) <= 3 else " and %d more" % (len(unknown) - 3)
        raise CommitmentDocumentError(
            "%s carries member%s §6.2f does not define: %s%s"
            % (where, "" if len(unknown) == 1 else "s", shown, more),
            where=where,
        )


def _ms(value: Any, member: str, where: str, nullable: bool = False) -> Optional[int]:
    if value is None and nullable:
        return None
    if not _is_int(value):
        raise CommitmentDocumentError(
            "%s.%s must be integer milliseconds%s, got %s"
            % (where, member, " or null" if nullable else "", _type_name(value)),
            where=where,
        )
    if not 0 <= value <= MAX_SAFE_INTEGER:
        raise CommitmentDocumentError(
            "%s.%s is outside 0 <= n <= 2^53-1 (§1's read range)" % (where, member),
            where=where,
        )
    return value


@dataclass(frozen=True)
class DrawOpenDocument:
    """A draw_open commitment document at documentVersion 1, as committed."""

    document_version: int
    rules_content_hash: str
    entries_close_at_ms: int
    mail_receipt_deadline_at_ms: Optional[int]
    prize_arv_cents: str
    prize_description: str


def _read_committed_envelope(raw: bytes, where: str, kind: str):
    """SPEC §6.2f steps 3 and 4, for a document of type ``kind`` — the ENTRY's
    type, never one the document chooses: a UTF-8 JSON object, its frozen
    envelope (``commitment`` naming ``kind``, then ``documentVersion``), and the
    version gate. Returns ``(parsed, version)``."""
    try:
        parsed = read_json(raw, limit=None, where=where)  # held to MAX_COMMITMENT_DOCUMENT_BYTES
    except (UnicodeDecodeError, ValueError):
        raise CommitmentDocumentError(
            "%s hashes to the entry's slot and is not a UTF-8 JSON document; §6.2f makes a "
            "%s's committed document a JSON object at every documentVersion" % (where, kind),
            where=where,
        ) from None
    if not isinstance(parsed, dict):
        raise CommitmentDocumentError(
            "%s must be a JSON object, got %s" % (where, _type_name(parsed)), where=where
        )

    # -- the frozen envelope: `commitment`, then `documentVersion` -------------
    commitment = parsed.get("commitment")
    if commitment != kind:
        if "commitment" not in parsed:
            why = "it is missing"
        elif not isinstance(commitment, str):
            why = "it is a %s" % _type_name(commitment)
        else:
            why = "it names another commitment"
        raise CommitmentDocumentError(
            "%s.commitment must be the string %r on a %s's committed document "
            "(§6.2f); %s" % (where, kind, kind, why),
            where=where,
        )
    if "documentVersion" not in parsed:
        raise CommitmentDocumentError(
            "%s is missing the required member 'documentVersion'" % where, where=where
        )
    version = parsed["documentVersion"]
    if not _is_int(version):
        raise CommitmentDocumentError(
            "%s.documentVersion must be an integer, got %s" % (where, _type_name(version)),
            where=where,
        )
    if not 1 <= version <= MAX_SAFE_INTEGER:
        raise CommitmentDocumentError(
            "%s.documentVersion is outside 1 <= n <= 2^53-1; no %s document version "
            "could ever have carried it" % (where, kind),
            where=where,
        )
    implemented = DOCUMENT_VERSIONS[kind]
    if version not in implemented:
        raise CapabilityError(
            "%s declares %s documentVersion %d, and this build implements %s. Its bytes "
            "DO hash to the entry's slot, so it is the committed document; this program "
            "cannot read its rules, so it has no opinion on whether the document is well "
            "formed. The record may be perfectly intact."
            % (where, kind, version, ", ".join(str(v) for v in implemented)),
            where=where,
        )
    return parsed, version


def _require_scj(parsed: Dict[str, Any], raw: bytes, where: str, kind: str) -> None:
    """§1's one exception (§6.2f): the bytes are the SCJ serialization of what
    they say."""
    # §1 forbids REQUIRING SCJ in order to read a document; §6.2f makes this one
    # exception, for a reason §1 does not meet. The document is identified by its
    # digest, so a reader who holds its content from anywhere else must be able
    # to rebuild its bytes and reach the same digest. A second spelling of one
    # document is a second digest for one commitment.
    try:
        canonical = scj_bytes(parsed) == raw
    except SCJError:
        canonical = False
    if not canonical:
        raise CommitmentDocumentError(
            "%s hashes to the entry's slot, and its bytes are not the SCJ serialization of "
            "the document they carry (§1, §6.2f): key order, whitespace, escaping or a "
            "repeated member differs. A %s's committed document is defined as those "
            "exact bytes, so that anyone holding its content can rebuild its digest"
            % (where, kind),
            where=where,
        )


def read_draw_open_document(raw: bytes, where: str = "commitment document") -> DrawOpenDocument:
    """SPEC §6.2f — read bytes ALREADY SHOWN to hash to a draw_open's slot.

    Raises :class:`CommitmentDocumentError` (integrity) for a committed document
    that breaks the type's rules, and :class:`~verifier.report.CapabilityError`
    for a well-formed ``documentVersion`` this build does not implement. Asked in
    §6.2f's order: JSON object; the frozen envelope, ``commitment`` then
    ``documentVersion``; the version gate; the version's members and their
    shapes; and last, that the bytes are exactly the SCJ serialization of what
    they say.
    """
    parsed, version = _read_committed_envelope(raw, where, DRAW_OPEN)

    # -- documentVersion 1 --------------------------------------------------------
    _exact_members(parsed, DRAW_OPEN_MEMBERS, where)
    rules_hash = parsed["rulesContentHash"]
    if not isinstance(rules_hash, str) or not _RULES_HASH_RE.match(rules_hash):
        raise CommitmentDocumentError(
            "%s.rulesContentHash must be 'sha256:' followed by 64 lowercase hex characters "
            "(§6.2f)" % where,
            where=where,
        )
    terms = parsed["terms"]
    at = where + ".terms"
    if not isinstance(terms, dict):
        raise CommitmentDocumentError(
            "%s must be a JSON object, got %s" % (at, _type_name(terms)), where=where
        )
    _exact_members(terms, DRAW_OPEN_TERMS, at)
    close_ms = _ms(terms["entriesCloseAtMs"], "entriesCloseAtMs", at)
    receipt_ms = _ms(terms["mailReceiptDeadlineAtMs"], "mailReceiptDeadlineAtMs", at, True)
    arv = terms["prizeArvCents"]
    if not isinstance(arv, str) or not _DECIMAL_INTEGER_RE.match(arv):
        raise CommitmentDocumentError(
            "%s.prizeArvCents must be a decimal integer STRING — 0, or an optional '-' and a "
            "non-zero digit followed by digits — never a JSON number (§6.2f)" % at,
            where=where,
        )
    description = terms["prizeDescription"]
    if not isinstance(description, str):
        raise CommitmentDocumentError(
            "%s.prizeDescription must be a string, got %s" % (at, _type_name(description)),
            where=where,
        )

    # -- the bytes are the SCJ serialization of what they say ---------------------
    _require_scj(parsed, raw, where, DRAW_OPEN)

    return DrawOpenDocument(
        document_version=version,
        rules_content_hash=rules_hash,
        entries_close_at_ms=close_ms,
        mail_receipt_deadline_at_ms=receipt_ms,
        prize_arv_cents=arv,
        prize_description=description,
    )


@dataclass(frozen=True)
class EntrySetDocument:
    """A draw_digital_close or draw_snapshot commitment document at
    documentVersion 1, as committed (§6.2h, §6.2i)."""

    commitment: str
    document_version: int
    entry_count: int
    entry_set_hash: str
    #: A snapshot's ``drandRound`` (§6.2i); None on a close, which commits none.
    drand_round: Optional[int] = None


@dataclass(frozen=True)
class SealedCloseDocument:
    """A draw_digital_close commitment document at documentVersion 2, as committed
    (§6.2h, 1.37). It has no count, and no member here stands for one: code that
    asks this document for ``entry_count`` fails, and never reads a zero."""

    commitment: str
    document_version: int
    sealed_entry_set_hash: str


def _read_sealed_close(parsed: Dict[str, Any], version: int, raw: bytes, where: str):
    """SPEC §6.2h's version 2, after §6.2f's steps 3 and 4: exactly its three members,
    the digest's spelling, and the SCJ bytes. **There is no step 6**: the document
    states no count to hold the empty set's rule to, and §6.2y's digest of no entries
    cannot be told from any other."""
    _exact_members(parsed, SEALED_CLOSE_MEMBERS, where)
    digest = parsed["sealedEntrySetHash"]
    if not isinstance(digest, str) or not _ENTRY_SET_HASH_RE.match(digest):
        raise CommitmentDocumentError(
            "%s.sealedEntrySetHash must be 'sha256:' followed by 64 lowercase hex characters "
            "(§6.2h, §6.2y)" % where,
            where=where,
        )
    _require_scj(parsed, raw, where, DRAW_DIGITAL_CLOSE)
    return SealedCloseDocument(
        commitment=DRAW_DIGITAL_CLOSE, document_version=version, sealed_entry_set_hash=digest
    )


def read_entry_set_document(raw: bytes, entry: Entry, where: str = "commitment document"):
    """SPEC §6.2h and §6.2i — read bytes ALREADY SHOWN to hash to a close's or a
    snapshot's slot, in §6.2f's order: JSON object; the frozen envelope, whose
    ``commitment`` must be ``entry``'s OWN type — a draw_open's or the other
    draw type's document committed in this slot is malformed, whatever it says;
    the version gate; exactly the version's members in their shapes — a close's
    three at version 2, which ends there (:func:`_read_sealed_close`), its four at
    version 1, a snapshot's those four and ``drandRound``; the SCJ bytes; and last,
    §6.2f's step 6, the one rule of meaning the format can check without the
    entries: a document stating ``entryCount`` 0 states the empty set's digest
    for this entry's type and ``drawOpenSeq``, and one stating any other count
    does not state that digest (§6.2g rule 4, and its converse).

    A non-empty ``entrySetHash`` beside a non-zero count is checked here for its
    spelling and for nothing else: the set it digests is a separate artifact (§9.7), recomputed by
    :mod:`verifier.entry_set_pages` against the document this binds. A snapshot's
    ``drandRound`` is checked for its form and for nothing else: nothing this
    revision defines shows when the round's beacon was produced, or which round
    a draw used (§6.2i)."""
    kind = entry.entry_type
    parsed, version = _read_committed_envelope(raw, where, kind)
    if kind == DRAW_DIGITAL_CLOSE and version == 2:
        return _read_sealed_close(parsed, version, raw, where)

    # -- documentVersion 1 --------------------------------------------------------
    _exact_members(parsed, ENTRY_SET_MEMBERS[kind], where)
    drand_round = None
    if kind == DRAW_SNAPSHOT:
        # A drand round as the quicknet engine reads one — an integer from 1,
        # never a bool, a float or a string — in the range an SCJ document
        # carries exactly (§1), which is narrower than drand's uint64. The value
        # is never quoted: a hostile one can be any length.
        drand_round = parsed["drandRound"]
        if not _is_int(drand_round):
            raise CommitmentDocumentError(
                "%s.drandRound must be an integer, got %s (§6.2i): a round is a JSON integer, "
                "never a string, a boolean or a float spelling one"
                % (where, _type_name(drand_round)),
                where=where,
            )
        if not 1 <= drand_round <= MAX_SAFE_INTEGER:
            raise CommitmentDocumentError(
                "%s.drandRound is outside 1 <= n <= 2^53-1 (§6.2i, §1's read range): drand "
                "produces no round below 1, and an SCJ document carries no integer above 2^53-1"
                % where,
                where=where,
            )
    count = parsed["entryCount"]
    if not _is_int(count):
        raise CommitmentDocumentError(
            "%s.entryCount must be an integer, got %s (§6.2h, §6.2i)"
            % (where, _type_name(count)),
            where=where,
        )
    if not 0 <= count <= MAX_SAFE_INTEGER:
        raise CommitmentDocumentError(
            "%s.entryCount is outside 0 <= n <= 2^53-1 (§1's read range)" % where,
            where=where,
        )
    set_hash = parsed["entrySetHash"]
    if not isinstance(set_hash, str) or not _ENTRY_SET_HASH_RE.match(set_hash):
        raise CommitmentDocumentError(
            "%s.entrySetHash must be 'sha256:' followed by 64 lowercase hex characters "
            "(§6.2g)" % where,
            where=where,
        )

    # -- the bytes are the SCJ serialization of what they say ---------------------
    _require_scj(parsed, raw, where, kind)

    # -- step 6: the one rule of meaning (§6.2g rule 4), both ways ---------------
    # The empty set has exactly one digest, and the count is a hashed input of
    # every digest (§6.2g's u64(n)), so the empty digest belongs to n = 0 alone.
    # Both directions are read off the document and its entry; no member of any
    # set is needed, so a sealed close is held to them exactly as a snapshot is.
    # A non-empty digest beside a non-zero count is still checked for
    # its spelling only here.
    empty = empty_entry_set_hash(kind, entry.draw_open_seq)
    if count == 0 and set_hash != empty:
        raise CommitmentDocumentError(
            "%s states entryCount 0, and its entrySetHash is not the digest of the empty "
            "set for a %s of the open at seq %d, which is %s (§6.2g rule 4). An empty set "
            "has exactly one digest, and it depends only on the entry"
            % (where, kind, entry.draw_open_seq, empty),
            where=where,
        )
    if count != 0 and set_hash == empty:
        raise CommitmentDocumentError(
            "%s states entryCount %d, and its entrySetHash is the digest of the EMPTY set for "
            "a %s of the open at seq %d (§6.2g rule 4, §6.2f step 6). The count is hashed into "
            "the digest, so that digest is the empty set's alone and no set of %d entr%s has "
            "it: the document contradicts itself, and nothing outside it is needed to see so"
            % (where, count, kind, entry.draw_open_seq, count, "y" if count == 1 else "ies"),
            where=where,
        )

    return EntrySetDocument(
        commitment=kind,
        document_version=version,
        entry_count=count,
        entry_set_hash=set_hash,
        drand_round=drand_round,
    )


@dataclass(frozen=True)
class DrawVoidDocument:
    """A draw_void commitment document at documentVersion 1, as committed
    (§6.2k)."""

    document_version: int
    drand_round: int
    reason: str
    snapshot_seq: int
    voided_from: str


def _positive_int(
    parsed: Dict[str, Any], member: str, where: str, why: str, rule: str = "§6.2k"
) -> int:
    """§6.2i's rule for a round, which §6.2k applies to ``drandRound`` and to
    ``snapshotSeq``: a JSON integer, 1 <= n <= 2^53-1. The value is never
    quoted: a hostile one can be any length."""
    value = parsed[member]
    if not _is_int(value):
        raise CommitmentDocumentError(
            "%s.%s must be an integer, got %s (%s): never a string, a boolean or a float "
            "spelling one" % (where, member, _type_name(value), rule),
            where=where,
        )
    if not 1 <= value <= MAX_SAFE_INTEGER:
        raise CommitmentDocumentError(
            "%s.%s is outside 1 <= n <= 2^53-1 (%s, §1's read range): %s"
            % (where, member, rule, why),
            where=where,
        )
    return value


def read_draw_void_document(
    raw: bytes, entry: Entry, where: str = "commitment document"
) -> DrawVoidDocument:
    """SPEC §6.2k — read bytes ALREADY SHOWN to hash to a void's slot, in
    §6.2f's order: JSON object; the frozen envelope, whose ``commitment`` must be
    ``"draw_void"``; the version gate; exactly six members in their shapes; the
    SCJ bytes; and last, step 6 — the snapshot it names lies strictly between its
    open and itself: ``entry.drawOpenSeq < snapshotSeq < entry.seq``.

    Nothing here looks at any other entry. Whether ``snapshotSeq`` IS a snapshot
    of this open, whether ``drandRound`` is the round that snapshot committed, and
    the publisher's clock against the round are C13's, against the chain
    (:mod:`verifier.void_references`)."""
    parsed, version = _read_committed_envelope(raw, where, DRAW_VOID)

    # -- documentVersion 1 --------------------------------------------------------
    _exact_members(parsed, DRAW_VOID_MEMBERS, where)
    drand_round = _positive_int(
        parsed, "drandRound", where,
        "drand produces no round below 1, and an SCJ document carries no integer above 2^53-1",
    )
    reason = parsed["reason"]
    if not isinstance(reason, str):
        raise CommitmentDocumentError(
            "%s.reason must be a string, got %s (§6.2k)" % (where, _type_name(reason)),
            where=where,
        )
    # Length first, and in characters: the pattern admits ASCII only, so a slug's
    # characters are its bytes, and a long string is refused before it is scanned.
    if not 1 <= len(reason) <= REASON_MAX_CHARACTERS or not _REASON_RE.match(reason):
        raise CommitmentDocumentError(
            "%s.reason is not a slug (§6.2k): 1 to %d characters, a lower-case letter, then "
            "lower-case letters and digits in runs joined by single underscores — no capital, "
            "space, hyphen or other character, and no leading, trailing or doubled underscore. "
            "It is %d characters long"
            % (where, REASON_MAX_CHARACTERS, len(reason)),
            where=where,
        )
    snapshot_seq = _positive_int(
        parsed, "snapshotSeq", where, "no entry has a seq below 1, and none can above 2^53-1"
    )
    voided_from = parsed["voidedFrom"]
    if not isinstance(voided_from, str) or voided_from not in VOIDED_FROM:
        raise CommitmentDocumentError(
            "%s.voidedFrom must be exactly %s (§6.2k); %s"
            % (
                where,
                " or ".join(repr(state) for state in VOIDED_FROM),
                "it is a %s" % _type_name(voided_from) if not isinstance(voided_from, str)
                else "it names another state",
            ),
            where=where,
        )

    # -- the bytes are the SCJ serialization of what they say ---------------------
    _require_scj(parsed, raw, where, DRAW_VOID)

    # -- step 6: the document against its own entry ----------------------------
    if not entry.draw_open_seq < snapshot_seq < entry.seq:
        raise CommitmentDocumentError(
            "%s.snapshotSeq is %d, and a void of the open at seq %d, at seq %d, voids a snapshot "
            "strictly between the two (§6.2k step 6): %s"
            % (
                where,
                snapshot_seq,
                entry.draw_open_seq,
                entry.seq,
                "it names its open or an entry before it" if snapshot_seq <= entry.draw_open_seq
                else "it names itself or a later entry",
            ),
            where=where,
        )

    return DrawVoidDocument(
        document_version=version,
        drand_round=drand_round,
        reason=reason,
        snapshot_seq=snapshot_seq,
        voided_from=voided_from,
    )


@dataclass(frozen=True)
class DrawRescheduleDocument:
    """A draw_reschedule commitment document at documentVersion 1, as committed
    (§6.2o). ``drand_round`` is the NEW round — the one the promotion is drawn on
    from this entry, and the one §10.3.7 measures an anchor of the entry against."""

    document_version: int
    drand_round: int
    snapshot_seq: int
    superseded_round: int


def read_draw_reschedule_document(
    raw: bytes, entry: Entry, where: str = "commitment document"
) -> DrawRescheduleDocument:
    """SPEC §6.2o — read bytes ALREADY SHOWN to hash to a reschedule's slot, in
    §6.2f's order: JSON object; the frozen envelope, whose ``commitment`` must be
    ``"draw_reschedule"``; the version gate; exactly five members, three
    integers in §6.2i's range; the SCJ bytes; and last, step 6 — the snapshot it
    names lies strictly between its open and itself, and the round it names is
    strictly later than the round it supersedes.

    Nothing here looks at any other entry: which snapshot that is, whether it
    froze anything, and which round was in force are C15's
    (:mod:`verifier.reschedule_references`)."""
    parsed, version = _read_committed_envelope(raw, where, DRAW_RESCHEDULE)

    # -- documentVersion 1 --------------------------------------------------------
    _exact_members(parsed, DRAW_RESCHEDULE_MEMBERS, where)
    rounds = "drand produces no round below 1, and an SCJ document carries no integer above 2^53-1"
    drand_round = _positive_int(parsed, "drandRound", where, rounds, rule="§6.2o")
    snapshot_seq = _positive_int(
        parsed, "snapshotSeq", where, "no entry has a seq below 1, and none can above 2^53-1",
        rule="§6.2o",
    )
    superseded_round = _positive_int(parsed, "supersededRound", where, rounds, rule="§6.2o")

    # -- the bytes are the SCJ serialization of what they say ---------------------
    _require_scj(parsed, raw, where, DRAW_RESCHEDULE)

    # -- step 6: the document against its own entry ----------------------------
    if not entry.draw_open_seq < snapshot_seq < entry.seq:
        raise CommitmentDocumentError(
            "%s.snapshotSeq is %d, and a reschedule of the open at seq %d, at seq %d, names its "
            "promotion's snapshot, strictly between the two (§6.2o, §6.2f step 6): %s"
            % (
                where,
                snapshot_seq,
                entry.draw_open_seq,
                entry.seq,
                "it names its open or an entry before it" if snapshot_seq <= entry.draw_open_seq
                else "it names itself or a later entry",
            ),
            where=where,
        )
    if not superseded_round < drand_round:
        raise CommitmentDocumentError(
            "%s.drandRound is %d and %s.supersededRound is %d: a reschedule moves a promotion to a "
            "strictly LATER round, never to the round it replaces or an earlier one, whose value "
            "may already be public (§6.2o, §6.2f step 6)"
            % (where, drand_round, where, superseded_round),
            where=where,
        )

    return DrawRescheduleDocument(
        document_version=version,
        drand_round=drand_round,
        snapshot_seq=snapshot_seq,
        superseded_round=superseded_round,
    )


@dataclass(frozen=True)
class RosterEdition:
    """One row of a roster document (§6.2q): the card the edition is — its series
    and its card code, exactly as the row spells them — its cap and its two
    content hashes, held here bare (§2.1)."""

    edition_id: str
    edition_cap: int
    series_slug: str
    card_code: str
    artwork_content_hash: str
    metadata_content_hash: str

    @property
    def card(self) -> Tuple[str, str]:
        """The card the row names: (seriesSlug, cardCode), compared as byte strings."""
        return (self.series_slug, self.card_code)


@dataclass(frozen=True)
class SupplyRosterDocument:
    """A ``supply_roster``'s committed document at documentVersion 1 (§6.2q)."""

    document_version: int
    editions: Tuple[RosterEdition, ...]
    slot_count: int
    slot_root: str

    def edition(self, edition_id: str) -> Optional[Tuple[int, RosterEdition]]:
        """The row naming ``edition_id`` and its position, or ``None``."""
        for index, row in enumerate(self.editions):
            if row.edition_id == edition_id:
                return index, row
        return None

    def slot_index(self, edition_id: str, serial_no: int) -> Optional[int]:
        """§6.2q — the slot's index, COMPUTED from the document and never supplied:
        the caps of the editions before it, plus the serial, less one. ``None``
        when the document does not name the edition or the serial is outside
        ``1..editionCap``."""
        offset = 0
        for row in self.editions:
            if row.edition_id == edition_id:
                if not 1 <= serial_no <= row.edition_cap:
                    return None
                return offset + serial_no - 1
            offset += row.edition_cap
        return None


def _roster_hash(row: Dict[str, Any], member: str, where: str) -> str:
    value = row[member]
    if not isinstance(value, str) or not _PREFIXED_HASH_RE.match(value):
        raise CommitmentDocumentError(
            "%s.%s must be 'sha256:' followed by 64 lowercase hex characters — the prefixed "
            "spelling, and no other (§6.2q, §2.1)" % (where, member),
            where=where,
        )
    return value[len("sha256:"):]


def read_supply_roster_document(
    raw: bytes, entry: Entry, where: str = "commitment document"
) -> SupplyRosterDocument:
    """SPEC §6.2q (1.23) — read bytes ALREADY SHOWN to hash to a roster's slot, in
    §6.2f's order with §6.2q's tables and step 6:

    3. a member name that appears twice ANYWHERE in the document is malformed,
       before ``documentVersion`` is read — with two of them, the version a reader
       gates on would be its parser's choice; then the frozen envelope;
    4. the version gate;
    5. exactly the five members and each row's six, of their types; the rows in
       strictly ascending ``editionId`` order, compared as byte strings; each
       ``cardCode`` and ``seriesSlug`` in its 37-character alphabet; the bytes the
       SCJ serialization of what they say;
    6. the document against itself: ``slotCount`` is the sum of the caps, and no two
       rows state one ``metadataContentHash`` or name one card — one
       ``seriesSlug`` and one ``cardCode``.

    Every failure is :class:`CommitmentDocumentError` (malformed) but the version
    gate's, which is capability. Nothing here reads any other entry: the rules
    across rosters are §6.2t's rule 2 (:mod:`verifier.supply`)."""
    # -- step 3: a member named twice, anywhere, before anything is read ----------
    try:
        _parsed, repeated = read_json_noting_duplicates(raw, limit=None, where=where)
    except (UnicodeDecodeError, ValueError):
        repeated = False  # the envelope below refuses it, in its own words
    if repeated:
        raise CommitmentDocumentError(
            "%s names one member twice in one object; §6.2q refuses that at step 3, before "
            "documentVersion is read — with two of a member, which value a reader gates on "
            "would be its parser's choice" % where,
            where=where,
        )
    parsed, version = _read_committed_envelope(raw, where, SUPPLY_ROSTER)

    # -- step 5: documentVersion 1's two tables -----------------------------------
    _exact_members(parsed, SUPPLY_ROSTER_MEMBERS, where)
    editions = parsed["editions"]
    if not isinstance(editions, list) or not editions:
        raise CommitmentDocumentError(
            "%s.editions must be an array of at least one row (§6.2q), got %s"
            % (where, "an empty array" if editions == [] else _type_name(editions)),
            where=where,
        )
    slot_count = _positive_int(
        parsed, "slotCount", where, "a roster has at least one slot, and SCJ no integer "
        "above 2^53-1", rule="§6.2q",
    )
    slot_root = parsed["slotRoot"]
    if not isinstance(slot_root, str) or not _BARE_HASH_RE.match(slot_root):
        raise CommitmentDocumentError(
            "%s.slotRoot must be exactly 64 lowercase hex characters, bare (§6.2q, §2.1)"
            % where,
            where=where,
        )
    rows: List[RosterEdition] = []
    for index, row in enumerate(editions):
        at = "%s.editions[%d]" % (where, index)
        if not isinstance(row, dict):
            raise CommitmentDocumentError(
                "%s must be an object, got %s" % (at, _type_name(row)), where=where
            )
        _exact_members(row, ROSTER_EDITION_MEMBERS, at)
        edition_id = row["editionId"]
        if not isinstance(edition_id, str) or not UUID_RE.match(edition_id):
            raise CommitmentDocumentError(
                "%s.editionId must be a canonical lowercase UUID (§6.2q, §3.1)" % at,
                where=where,
            )
        cap = _positive_int(
            row, "editionCap", at, "an edition in a roster has at least one slot, and SCJ no "
            "integer above 2^53-1", rule="§6.2q",
        )
        card_code = row["cardCode"]
        if not isinstance(card_code, str) or not CARD_CODE_RE.match(card_code):
            raise CommitmentDocumentError(
                "%s.cardCode must be one or more characters, each one of the 37 'A'-'Z', "
                "'0'-'9' and '-' (§6.2q): a card has one spelling in a roster, and a second "
                "case, a space or a character outside ASCII is refused, never folded" % at,
                where=where,
            )
        series_slug = row["seriesSlug"]
        if not isinstance(series_slug, str) or not SERIES_SLUG_RE.match(series_slug):
            raise CommitmentDocumentError(
                "%s.seriesSlug must be one or more characters, each one of the 37 'a'-'z', "
                "'0'-'9' and '-' (§6.2q): a series has one spelling in a roster, and a second "
                "case, a space or a character outside ASCII is refused, never folded" % at,
                where=where,
            )
        rows.append(
            RosterEdition(
                edition_id=edition_id,
                edition_cap=cap,
                series_slug=series_slug,
                card_code=card_code,
                artwork_content_hash=_roster_hash(row, "artworkContentHash", at),
                metadata_content_hash=_roster_hash(row, "metadataContentHash", at),
            )
        )
        if index and not rows[index - 1].edition_id.encode("ascii") < edition_id.encode("ascii"):
            raise CommitmentDocumentError(
                "%s.editions are not in strictly ascending order of editionId, compared as byte "
                "strings (§6.2q, §3.3): row %d does not follow row %d, so an edition is named "
                "twice or the rows are out of order" % (where, index, index - 1),
                where=where,
            )

    # -- the bytes are the SCJ serialization of what they say ---------------------
    _require_scj(parsed, raw, where, SUPPLY_ROSTER)

    # -- step 6: the document against itself ---------------------------------------
    caps = sum(row.edition_cap for row in rows)
    if slot_count != caps:
        raise CommitmentDocumentError(
            "%s.slotCount is %d and the editions' caps sum to %d; §6.2q makes slotCount that "
            "sum, so the slot tree's size and the caps it commits disagree (§6.2f step 6)"
            % (where, slot_count, caps),
            where=where,
        )
    by_hash: Dict[str, int] = {}
    by_card: Dict[Tuple[str, str], int] = {}
    for index, row in enumerate(rows):
        if row.metadata_content_hash in by_hash:
            raise CommitmentDocumentError(
                "%s.editions[%d] and [%d] state one metadataContentHash under two editionIds: one "
                "metadata object, rostered twice, is up to twice its cap (§6.2q, §6.2f step 6)"
                % (where, by_hash[row.metadata_content_hash], index),
                where=where,
            )
        by_hash[row.metadata_content_hash] = index
        if row.card in by_card:
            raise CommitmentDocumentError(
                "%s.editions[%d] and [%d] name one card — seriesSlug %s and cardCode %s — under "
                "two editionIds: one card with two sets of slots, up to twice its cap (§6.2q, "
                "§6.2f step 6)"
                % (where, by_card[row.card], index, _name(row.series_slug), _name(row.card_code)),
                where=where,
            )
        by_card[row.card] = index

    return SupplyRosterDocument(
        document_version=version,
        editions=tuple(rows),
        slot_count=slot_count,
        slot_root=slot_root,
    )


def read_commitment_document(raw: bytes, entry: Entry, where: str = "commitment document"):
    """The reader for ``entry``'s type — chosen by the CHAIN's entry, never by
    what the document says it is."""
    if entry.entry_type == DRAW_OPEN:
        return read_draw_open_document(raw, where)
    if entry.entry_type in (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT):
        return read_entry_set_document(raw, entry, where)
    if entry.entry_type == DRAW_VOID:
        return read_draw_void_document(raw, entry, where)
    if entry.entry_type == DRAW_RESCHEDULE:
        return read_draw_reschedule_document(raw, entry, where)
    if entry.entry_type == SUPPLY_ROSTER:
        return read_supply_roster_document(raw, entry, where)
    # Unreachable: the caller decides from the chain that a document is owed.
    raise AssertionError("no committed document is owed by a %s" % entry.entry_type)


#: What a bound document of each type states, for the report.
_WHAT_IT_STATES = {
    DRAW_DIGITAL_CLOSE: (
        "it commits %(count)d digital entr%(plural)s of the open at seq %(open)d as final at "
        "online close, by entry-set digest %(digest)s. %(recomputed)s Nothing here shows the set "
        "held every digital entry, or no mail-in one (§6.2h, §11.14)."
    ),
    DRAW_SNAPSHOT: (
        "it commits %(count)d entr%(plural)s as the frozen set of the open at seq %(open)d, by "
        "entry-set digest %(digest)s, and drand Quicknet round %(round)d as the round its draw is "
        "to use. %(recomputed)s Nothing here shows the set is complete or its entries eligible, "
        "that the round's beacon did not yet exist when the snapshot was committed, or that any "
        "draw used that round (§6.2i, §11.14)."
    ),
}


@dataclass
class CommitmentResult:
    seq: Optional[int]
    outcome: str
    findings: List[Finding] = field(default_factory=list)
    #: SHA-256 of the bytes received, when there were bytes.
    digest_hex: Optional[str] = None
    document: Optional[Any] = None
    #: True when the outcome is FAILED because the COMMITTED bytes broke the
    #: type's rules (§6.2f steps 3, 5 and 6) rather than because the bytes were
    #: not the committed ones (step 2). §6.2f names the two apart — malformed and
    #: failed — and §13.28's roster cases are held to that.
    malformed: bool = False

    @property
    def section_6_2f_outcome(self) -> str:
        """§6.2f's own five words: bound, failed, malformed, unsupported or
        unavailable. :attr:`outcome` keeps this package's four, under which
        malformed is a failure and unsupported is incomplete."""
        if self.outcome == FAILED and self.malformed:
            return "malformed"
        if self.outcome == INCOMPLETE:
            return "unsupported"
        return self.outcome


def verify_commitment_document(
    entry: Entry,
    raw: Optional[bytes],
    where: str,
    etag: Optional[str] = None,
    unobtained: Optional[str] = None,
) -> CommitmentResult:
    """SPEC §6.2f — bind the document published for ``entry`` to its slot.

    ``entry`` is a SUPPORTED chain entry whose type commits a document
    (:func:`~verifier.chain.commits_document`); the caller decides that from
    the chain, never from the document. ``raw`` is the bytes received, or
    ``None`` when nothing was obtained — in which case ``unobtained``, when
    given, is why, and the reason has already been reported where it happened.
    """
    findings: List[Finding] = []
    seq = entry.seq

    # -- not obtained: availability, and nothing else -------------------------
    if raw is None:
        if unobtained is None:
            findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    where,
                    "entry %d is a %s, and its commitment document (§6.2f, §9.6) was not "
                    "available to this run. The entry's own hash covers the document's digest "
                    "and was checked with the chain; whether a published document is the one "
                    "committed was NOT checked. This is a statement about what was obtained, "
                    "not about the record." % (seq, entry.entry_type),
                )
            )
        return CommitmentResult(seq=seq, outcome=UNAVAILABLE, findings=findings)

    if len(raw) > MAX_COMMITMENT_DOCUMENT_BYTES:
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "the commitment document offered for entry %d is %d bytes, beyond the %d this "
                "verifier reads (§9.6), so it was not read and its digest is unknown. That is a "
                "limit of this program and says nothing about the record."
                % (seq, len(raw), MAX_COMMITMENT_DOCUMENT_BYTES),
            )
        )
        return CommitmentResult(seq=seq, outcome=UNAVAILABLE, findings=findings)

    # -- the digest, first: nothing below is about the record until it holds ----
    digest = sha256_hex(raw)
    if etag is not None:
        # §9.6, as §9.2: a transport hint, never an integrity finding on its own.
        if etag != digest:
            findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "TRANSPORT METADATA, NOT AN INTEGRITY FINDING: the published digest (ETag) "
                    "for this document is not the SHA-256 of the bytes received (%s). §9.6 "
                    "forbids treating that mismatch as an integrity failure on its own; the "
                    "comparison with the entry's slot below is made on the bytes received."
                    % digest,
                )
            )
    if digest != entry.merkle_root:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the document published as entry %d's commitment hashes to %s, and the entry "
                "commits %s in its 32-byte slot (§6.2f). These are not the committed bytes. "
                "Nothing they say was read, because nothing they say is about the record."
                % (seq, digest, entry.merkle_root),
            )
        )
        return CommitmentResult(seq=seq, outcome=FAILED, findings=findings, digest_hex=digest)

    # -- the committed document, by its type's rules ---------------------------
    try:
        document = read_commitment_document(raw, entry, where)
    except CapabilityError as exc:
        findings.append(exc.as_finding())
        return CommitmentResult(seq=seq, outcome=INCOMPLETE, findings=findings, digest_hex=digest)
    except CommitmentDocumentError as exc:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "entry %d's committed document is malformed: %s" % (seq, exc.message),
            )
        )
        return CommitmentResult(
            seq=seq, outcome=FAILED, findings=findings, digest_hex=digest, malformed=True
        )

    if entry.entry_type == DRAW_OPEN:
        said = (
            "it states Official Rules hash %s and the terms the promotion opened under. "
            "Nothing here shows that any Rules text a reader holds has that hash, or that the "
            "Rules say those terms (§11.14)." % document.rules_content_hash
        )
    elif entry.entry_type == DRAW_VOID:
        # The reason is quoted: it has been bounded to 40 characters of
        # [a-z0-9_] above, so it cannot carry anything a sentence must not.
        said = (
            "it commits the voiding of the promotion the open at seq %d began — the snapshot at "
            "seq %d, committed to drand Quicknet round %d — voided from %s, for the reason %r. "
            "Whether that seq is this promotion's snapshot and that round its round is C13's "
            "check against the chain. Nothing here shows the reason is true, or when the "
            "voiding happened (§6.2k, §11.14)."
            % (
                entry.draw_open_seq,
                document.snapshot_seq,
                document.drand_round,
                document.voided_from,
                document.reason,
            )
        )
    elif entry.entry_type == SUPPLY_ROSTER:
        said = (
            "it commits %d edition(s) and %d slot(s), one generation-1 commitment per slot under "
            "slot root %s, each row naming its card by series and card code beside its cap and "
            "content hashes. That no other roster of the run names one of these editions, cards "
            "or metadata hashes is the supply scan's (§6.2t). Nothing here shows the slot tree is "
            "well made, that any slot was issued, that a cap is the one a customer was told, or "
            "that a row says what its card's metadata object says (§6.2q, §11.18)."
            % (len(document.editions), document.slot_count, document.slot_root)
        )
    elif entry.entry_type == DRAW_RESCHEDULE:
        said = (
            "it commits that the promotion the open at seq %d began, whose frozen set is the "
            "snapshot at seq %d, is no longer drawn on drand Quicknet round %d and is drawn on "
            "round %d instead. Whether that seq is this promotion's snapshot, and that round the "
            "round in force, is C15's check against the chain. Nothing here shows the round "
            "replaced lacked a timely attestation, or that the decision was made without knowing "
            "its outcome (§6.2o, §11.14)."
            % (
                entry.draw_open_seq,
                document.snapshot_seq,
                document.superseded_round,
                document.drand_round,
            )
        )
    elif isinstance(document, SealedCloseDocument):
        # §6.2y: never that the digest was recomputed, and nothing about the number.
        said = (
            "it commits which digital entries of the open at seq %d were final at online close, "
            "and how many, by one digest, %s. %s That digest was NOT recomputed, and cannot be: "
            "it also covers a random value the publisher keeps (§6.2y), and it was checked for "
            "form only. Nothing here shows the set held every digital entry, or no mail-in one "
            "(§6.2h, §11.14)."
            % (entry.draw_open_seq, document.sealed_entry_set_hash, COUNT_NOT_SHOWN)
        )
    else:
        said = _WHAT_IT_STATES[entry.entry_type] % {
            "count": document.entry_count,
            "plural": "y" if document.entry_count == 1 else "ies",
            "open": entry.draw_open_seq,
            "digest": document.entry_set_hash,
            "round": document.drand_round,
            "recomputed": (
                "The set is empty, so its one digest was recomputed, and it holds (§6.2g)."
                if document.entry_count == 0
                # §6.2h (1.14): a close's set is sealed, so nobody outside
                # recomputes a non-empty close's digest; a snapshot's is §9.7's.
                else "That digest was NOT recomputed, and cannot be: a close's members are "
                "sealed (§6.2h), its digest is over identifiers no artifact publishes, and it is "
                "committed here and checked for form only."
                if entry.entry_type == DRAW_DIGITAL_CLOSE
                else "That digest was NOT recomputed by this document check: the set's "
                "published identifiers are §9.7's, and C12 recomputes it from them (§6.2g)."
            ),
        }
    findings.append(
        Finding(
            Kind.NOTE,
            where,
            "entry %d's commitment document is the committed one (its SHA-256 is the entry's "
            "slot) and is a well-formed %s document, version %d: %s"
            % (seq, entry.entry_type, document.document_version, said),
        )
    )
    return CommitmentResult(
        seq=seq, outcome=BOUND, findings=findings, digest_hex=digest, document=document
    )


def verify_stray_commitment_document(
    seq: int, chain_entry: Optional[Entry], where: str
) -> CommitmentResult:
    """A commitment document offered for a seq whose chain entry does NOT owe
    one this build can check: none in the run, an entry this build does not
    support or refused, or a supported entry whose type commits no document."""
    findings: List[Finding] = []
    if chain_entry is None:
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "a commitment document was offered for seq %d and the run carries no entry at "
                "that seq, so it could not be bound to anything. A document carries no seq of "
                "its own; on its own it proves nothing." % seq,
            )
        )
        return CommitmentResult(seq=seq, outcome=UNAVAILABLE, findings=findings)
    verdict = classify_entry(chain_entry)
    if verdict.unsupported:
        findings.append(
            Finding(
                Kind.CAPABILITY,
                where,
                "a commitment document was offered for seq %d, which is %s and which this build "
                "does not implement. What that entry's 32-byte slot means is not known here, "
                "so nothing was compared and the binding is INCOMPLETE."
                % (seq, describe_unsupported(chain_entry)),
            )
        )
        return CommitmentResult(seq=seq, outcome=INCOMPLETE, findings=findings)
    if not verdict.supported:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "a commitment document was offered for seq %d, whose chain element was refused "
                "as malformed; nothing was compared. The chain's own finding is the integrity "
                "one." % seq,
            )
        )
        return CommitmentResult(seq=seq, outcome=INCOMPLETE, findings=findings)
    if commits_document(chain_entry.format_version, chain_entry.entry_type):  # pragma: no cover
        raise AssertionError("an owed document is verify_commitment_document's")
    findings.append(
        Finding(
            Kind.INTEGRITY,
            where,
            "a commitment document was offered for seq %d, which is a %s: that type commits no "
            "document (its 32-byte slot is %s), and §9.6 answers 404 for it. A document "
            "offered as its commitment is a claim the format cannot carry, and nothing in it "
            "was compared."
            % (
                seq,
                chain_entry.entry_type,
                "a generation commitment, or on a cover 32 random bytes (§6.2r)"
                if chain_entry.entry_type == CARD_SUPERSESSION
                else "a Merkle root over values nothing publishes (§6.2x)"
                if chain_entry.entry_type == PACK_COMMITMENTS
                else "a Merkle root",
            ),
        )
    )
    return CommitmentResult(seq=seq, outcome=FAILED, findings=findings)
