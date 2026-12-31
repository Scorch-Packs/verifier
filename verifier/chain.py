"""SPEC §6 — the chain entry: its fields, its coherence, its preimage, the chain.

The entry preimage — not the entry hash — is the object external attestations
are about (§6.3, §10.1), so the byte layout here is what a stranger rebuilds
before checking a timestamp.

**``formatVersion`` selects the whole entry format and it is published on every
entry, so this module reads it BEFORE computing anything.** It selects the
preimage layout below and the entry types the format admits (§6.2c), and —
through §0.3's table, by the entry's format AND its type — the leaf encoder
(§3.2) and how ``holderCommitment`` was derived (§4). A version this build does
not implement is a **capability** failure — *"this build does not implement
entry format N"* — and never an integrity one, because reporting "I cannot read
this" as "this record is inconsistent" accuses an intact log of tampering
(§0.3).

**This module's docstring used to say the opposite, and the consequence was
measured rather than argued.** It said that nothing here gates on
``formatVersion``, that "an entry hash reproduces whatever that number is,
because the number is only a ``u32`` inside the preimage", and that gating would
be the §0.3 inversion. That reasoning came from SPEC 1.1, which claimed the
preimage was versioned only by the literal ``scorch:entry:v1`` inside the bytes
being hashed. When Scorch published format 2 — which appends the §6.2a tier
statistics to the preimage — this verifier applied the v1 layout to a v2 entry,
failed to reproduce the hash, and reported **VERDICT: FAILED**, an integrity
failure, on a perfectly honest entry. The worst outcome available to a verifier,
produced by the sentence that was written to avoid it. SPEC 1.2 §0.3 corrects
the document; this module is the correction here.

Two consequences that are easy to lose:

* A **leaf set** and a **proof** both carried a version gate already and a chain
  did not, which is the shape to watch for — a rule applied where the defect was
  noticed rather than everywhere the condition holds.
* When a hash does **not** reproduce under a layout this build DOES implement,
  the message names the layout it applied — *"does not reproduce under the v2
  preimage"*. A verdict that does not say which encoder produced it cannot be
  distinguished from a verdict about the record.

The domain tag stays ``scorch:entry:v1`` at every version, deliberately (§6.3).
The tag is inside the bytes being hashed, so it can never tell a reader which
layout to apply; ``formatVersion`` does that, and it is published. Moving the tag
would change every hash while solving nothing.

**The order in which this module asks questions is the taxonomy (§0.5).** It is
the same at the parser, the chain and the proof, and it is not negotiable; the
first question that fails decides the entry's class:

1. **Envelope.** The five members every format carries (§0.4) — ``seq``,
   ``entryHash``, ``prevEntryHash``, ``formatVersion``, ``publishedAt`` — must
   each be readable, and ``prevEntryHash`` must be null if and only if ``seq`` is
   1. If not, the element is **integrity / malformed**, whatever its format.
2. **Format.** A well-formed ``formatVersion`` this document does not define is
   **capability / unsupported format**. Nothing else is read, and in particular
   not ``entryType``: the type registry belongs to the format.
3. **Type.** ``entryType`` must be a non-empty string. Then §6.2c's registry for
   THAT format decides: a type this build implements there goes on; a type
   registered there and not implemented, or — at an **open** format (4 and 5) —
   any other type, is **capability / unsupported type**; at a **closed** format
   (1, 2, 3) a type not registered there is **integrity / malformed**, because
   the format cannot carry it.
4. **Structure.** §6.1, §6.2 and its subsections. A violation is **integrity /
   malformed**.
5. **Hash.** A hash that does not reproduce under the format's layout is
   **integrity / hash**, naming the layout.

Checking the type before the format turns a future format into tampering, and
dropping any element from the run turns it into a false sequence gap and a false
broken link at its neighbour. **No element leaves the run** (§6.4): an
unsupported entry keeps its envelope, and so does an element refused as
malformed — every member of it that is readable — and :func:`verify_chain` runs
the sequence, link and order comparisons over every element, from envelope
members only. A comparison whose operand is not readable is listed as not run,
never scored as a pass or as a failure.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .canonical_json import READ_RANGE_REFUSAL, beyond_read_range
from .display import shown, shown_list
from .report import CapabilityError
from .leaf import NONCE_LEAF_FORMATS
from .hashes import (
    HashFormatError,
    lp,
    require_bare_hash,
    require_bare_hex,
    sha256_hex,
    u32,
    u64,
    u8,
)

#: SPEC §6.3 — the tag stays at v1 at EVERY entry format version. It is inside
#: the bytes being hashed, so it can never tell a reader which layout to apply.
ENTRY_DOMAIN_TAG = b"scorch:entry:v1"
GENESIS_PREV = b"\x00" * 32

#: SPEC §0.4 and §1 — the envelope's integers are bounded by 2^53 - 1 on READ,
#: because a JSON parser backed by IEEE-754 doubles cannot carry one beyond it.
MAX_SAFE_INTEGER = (1 << 53) - 1

#: The entry formats this document defines and this build implements (§0.3,
#: §0.5 step 2) — at format 4, for the seven entry types §6.2c implements there,
#: and at format 5 (1.18), for ``card_issuance`` — and since 1.19 for the two
#: whole-ledger types, ``daily_root`` and ``correction``, whose leaves are the
#: privacy-cohorted listing's (§6.2n) — and (1.23) format 6, for ``card_issuance``,
#: ``supply_roster`` and ``card_supersession`` (§6.2p-§6.2r). A well-formed version
#: outside this tuple is a CAPABILITY failure, never an integrity one.
ENTRY_FORMAT_VERSIONS = (1, 2, 3, 4, 5, 6)

#: SPEC §6.2c — at a CLOSED format an entryType its registry does not list is
#: MALFORMED, because the format cannot carry it; at an OPEN format it is an
#: unsupported type, because a later revision may register it there.
#:
#: **Two formats are open at 1.18, and that is a decision, not a slip.** 1.7
#: wrote that defining format 5 would close format 4. 1.18 defines format 5 for
#: ONE type — the nonce-bearing ``card_issuance`` (§6.2m) — while the publisher
#: goes on writing its draw types at format 4, where a type it adds next would
#: land. Closing format 4 would turn §13.12's V09a, an unregistered type at
#: format 4, from capability into an integrity finding: an accusation over a
#: record a later revision may well define. So formats 1, 2 and 3 are closed,
#: and 4 and 5 are open. **Format 6 (1.23) is open too** (§6.2c): it registers
#: every type (eleven since 1.32) and implements three, and formats 4 and 5 stay what
#: they were.
OPEN_ENTRY_FORMATS = (4, 5, 6)
CLOSED_ENTRY_FORMATS = (1, 2, 3)
assert sorted(OPEN_ENTRY_FORMATS + CLOSED_ENTRY_FORMATS) == list(ENTRY_FORMAT_VERSIONS), (
    "every entry format this build implements is open or closed, and only those (§6.2c)"
)

#: SPEC §6.2a — "tiers appear in the rarity enum's own order ... and never
#: alphabetically". The Genesis ladder since revision 1.10, in the order it is
#: ENCODED in — a serialization order, and no claim about which tier is rarer.
#: Alphabetical order would be common, epic, ignition, legend, rare, uncommon,
#: which agrees on the first tier and on no other, so an implementation that
#: sorted would pass an entry holding only commons and refuse the next honest
#: one. Until 1.10 this was common, uncommon, rare, ultra, chase, one_of_one,
#: the publisher's earlier names; no entry it published ever
#: committed one of the three it dropped (§6.2a).
RARITY_ORDER = ("common", "uncommon", "rare", "epic", "legend", "ignition")

#: SPEC §6.2b — entry format 3 commits the holder statistics COARSE.
#: k is fixed IN THE FORMAT: changing it is a new entry format version, never
#: a configuration change, because a drifting k silently changes what published
#: history means.
FIRST_COARSE_STATS_VERSION = 3
COARSENING_K = 3
#: The committed value meaning "fewer than k customer holders". It occupies the
#: value the no-ownerless-cards invariant makes unreachable — a card cannot
#: enter a leaf set without a holder — and §6.2b names that dependency so a
#: future ownerless-card feature trips over a sentence and a format gate.
#:
#: **Entry format 5's whole-ledger types are that feature (1.19), and they did
#: trip over it.** Their leaf set is the privacy-cohorted listing (§6.2n), which
#: can hold a VACANT leaf — a card awaiting its removal cohort, held by nobody.
#: The new leaf format and the new (format, type) row §6.2b demands are there,
#: and the sentinel keeps its one meaning: fewer than k customer accounts hold
#: the tier's listed cards — none of them included. 0 is not reused for
#: "ownerless"; a vacant leaf counts in ``cards`` and in no holder count.
COARSE_SENTINEL = 0

#: The entry formats at which a (0, 0) pair READS as §6.2b's sentinel — format 3,
#: and since 1.19 format 5, whose whole-ledger types apply format 3's rules to
#: the listing (§6.2n). Named exactly, never "3 and up" (§6.2b: above format 3
#: "the sentinel means whatever THAT format says").
SENTINEL_WORDING_VERSIONS = (3, 5)

#: The first entry format that carries per-tier statistics (§6.2a).
FIRST_TIER_STATS_VERSION = 2

#: SPEC §6.1 and §6.2 — ``tierStats`` is "present at formatVersion 2, 3, 4 and
#: 5, absent at 1 — exactly those, no range". The rules below are named as SETS
#: and not as a first version, because "and up" is the open-ended version
#: selection §0.3 forbids, and it is what a "from 2" test would have claimed for
#: every format a later revision adds — format 5 among them, which joins each
#: set here by a sentence of §6.3, not by being greater than 4.
TIER_STATS_VERSIONS = (2, 3, 4, 5, 6)
#: SPEC §6.2b, and §6.3: "At format 4 the tier tail is format 3's, byte for byte
#: and rule for rule" — and at format 5, format 4's (1.18), and at format 6,
#: format 5's (1.23).
COARSE_STATS_VERSIONS = (3, 4, 5, 6)
#: SPEC §6.2e and §6.3 — formats 4, 5 and 6 carry u64(drawOpenSeq); format 5's
#: preimage is format 4's, byte for byte, but for the version word (1.18).
DRAW_OPEN_SEQ_VERSIONS = (4, 5, 6)
#: SPEC §6.1 and §6.3 (1.23) — the formats whose preimage ends with
#: ``lp(bytes32(supplyTag))``, on EVERY type: the layout is the format's, not the
#: type's. Named as a set, never "6 and up".
SUPPLY_TAG_VERSIONS = (6,)
#: SPEC §6.2q — a roster carries no tag: its ``supplyTag`` is 32 zero bytes.
ROSTER_SUPPLY_TAG = "0" * 64
#: SPEC §6.2e — the formats at which a ``card_issuance`` published WITHOUT
#: ``drawOpenSeq`` is read with the type's 0 and a publisher conformance note.
#: Format 4 alone: its publisher served the member nowhere until 1.18. Format 5 was defined after it
#: did, and requires the member (§6.2d).
ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS = (4,)

#: SPEC §6.3 states the tag's own byte count; assert it rather than trust it.
assert len(ENTRY_DOMAIN_TAG) == 15, "SPEC §6.3 states the entry tag is 15 bytes"

DAILY_ROOT = "daily_root"
CORRECTION = "correction"
DRAW_OPEN = "draw_open"
DRAW_DIGITAL_CLOSE = "draw_digital_close"
DRAW_SNAPSHOT = "draw_snapshot"
CARD_ISSUANCE = "card_issuance"
DRAW_VOID = "draw_void"
DRAW_RESCHEDULE = "draw_reschedule"
SUPPLY_ROSTER = "supply_roster"
CARD_SUPERSESSION = "card_supersession"
PACK_COMMITMENTS = "pack_commitments"

#: SPEC §6.2c — entryType is published as a name and hashed as one byte, and
#: "the name-to-byte map is permanent and global": a byte, once assigned, means
#: one type at every format for ever. Every type the publisher has named is
#: recorded so that nothing here can give its byte to something else; a type is
#: HASHED here only where this build implements it, because §6.3 says "a
#: verifier MUST NOT hash a type it does not implement under any byte".
ENTRY_TYPE_CODES = {
    DAILY_ROOT: 0,
    CORRECTION: 1,
    DRAW_OPEN: 2,
    DRAW_DIGITAL_CLOSE: 3,
    DRAW_SNAPSHOT: 4,
    CARD_ISSUANCE: 5,
    #: §6.2k. The publisher assigned byte 6, and until the
    #: SPEC recorded it this build read a ``draw_void`` as an unregistered name
    #: at the open format: an unsupported type.
    DRAW_VOID: 6,
    #: §6.2o (1.20). The publisher assigned byte 7, and until the SPEC recorded it this build read a
    #: ``draw_reschedule`` as an
    #: unregistered name at the open format: an unsupported type, never hashed.
    DRAW_RESCHEDULE: 7,
    #: §6.2q and §6.2r (1.23). **The first two bytes this document assigned
    #: before the publisher did** (§6.2c): hashed under these bytes at format 6,
    #: and no other type under them at any format.
    SUPPLY_ROSTER: 8,
    CARD_SUPERSESSION: 9,
    #: §6.2x (1.32). The third byte this document assigned before the publisher
    #: did: hashed under it at format 4, and no other type under it at any format.
    PACK_COMMITMENTS: 10,
}

#: SPEC §6.2c — the first entry format that can carry each type. "A type is
#: registered at every format from its first onward", so formats 1, 2 and 3
#: register {daily_root, correction}, formats 4 and 5 the first eight and
#: pack_commitments, and format 6 all eleven.
FIRST_FORMAT_OF_TYPE = {
    DAILY_ROOT: 1,
    CORRECTION: 1,
    DRAW_OPEN: 4,
    DRAW_DIGITAL_CLOSE: 4,
    DRAW_SNAPSHOT: 4,
    CARD_ISSUANCE: 4,
    DRAW_VOID: 4,
    DRAW_RESCHEDULE: 4,
    SUPPLY_ROSTER: 6,
    CARD_SUPERSESSION: 6,
    PACK_COMMITMENTS: 4,
}

#: SPEC §0.3's table: per (entry format, entry type) this build implements that
#: COMMITS LEAVES, the leaf format of the entry's leaves (§3.2) and the
#: holder-commitment construction (§4). **The leaf format is read from here and
#: never assumed equal to the entry format** — a format-4 card_issuance commits a
#: leaf the FORMAT-3 encoder produced, and a format-5 one a leaf the FORMAT-4
#: encoder produced, nonce and all (§6.2m). An entry whose format, or whose type
#: at its format, has no row has no leaf format a verifier may assume.
#:
#: **The last two rows are 1.19's**: a whole-ledger entry at format 5 commits the
#: privacy-cohorted listing (§6.2n), whose leaves are at LEAF format 5 — five
#: values, no ``issuedAt`` — under the v2 commitment, or a vacancy value for a
#: card awaiting its removal cohort.
#:
#: **The (5, card_issuance) row is the whole of 1.18's entry format, as far as a verifier must
#: choose an encoder.** Format 5's preimage is format 4's but for the version
#: word, so what the number selects is THIS row: leaf format 4, whose leaf ends
#: with the issuance's 32-byte nonce. The format is inside the entry hash
#: (``u32(formatVersion)``, §6.3), so which encoder produced a root is committed
#: and never guessed.
LEAF_AND_COMMITMENT = {
    (1, DAILY_ROOT): (1, 1),
    (1, CORRECTION): (1, 1),
    (2, DAILY_ROOT): (2, 2),
    (2, CORRECTION): (2, 2),
    (3, DAILY_ROOT): (3, 2),
    (3, CORRECTION): (3, 2),
    (4, CARD_ISSUANCE): (3, 2),
    (5, CARD_ISSUANCE): (4, 2),
    (5, DAILY_ROOT): (5, 2),
    (5, CORRECTION): (5, 2),
    #: 1.23: a format-6 issuance commits format 5's leaf, nonce and all — the
    #: leaf did not move; the entry gained ``supplyTag`` (§0.3, §6.2d).
    (6, CARD_ISSUANCE): (4, 2),
}

#: SPEC §6.2n (1.19) — the (entry format, entry type) pairs whose leaf set is the
#: privacy-cohorted public LISTING, not the live ledger: listing presence is not
#: real-time ownership, and absence is not non-ownership.
LISTING_ENTRY_TYPES = {
    (5, DAILY_ROOT),
    (5, CORRECTION),
}

#: SPEC §6.2f — the (entry format, entry type) pairs this build implements whose
#: 32-byte slot is the SHA-256 of a COMMITTED DOCUMENT, not a Merkle root. They
#: commit no leaves, so they have no row in §0.3's leaf table and no leaf format
#: — and that is a rule of the type, not a gap in the table.
#:
#: **Until draw_open was implemented the leaf table's rows were also the set
#: of implemented types**, which was true only while every implemented type
#: committed leaves. ``draw_open`` is the first that does not, so the two
#: questions — "is this
#: type implemented here?" and "what leaf format do its leaves use?" — now have
#: two tables, and nothing may answer the first from the second.
#:
#: The close and the snapshot are here too (§6.2h, §6.2i): each commits a SET
#: of promotion entries through a digest inside its document (§6.2g), and an
#: entry set is not a leaf set. So is the void (§6.2k), which commits neither:
#: its document names the snapshot it voids, by seq — and (1.20) the reschedule
#: (§6.2o), whose document names the snapshot, the round superseded and the new
#: round. At format 5 the reschedule is registered and not implemented.
DOCUMENT_COMMITMENT_TYPES = {
    (4, DRAW_OPEN),
    (4, DRAW_DIGITAL_CLOSE),
    (4, DRAW_SNAPSHOT),
    (4, DRAW_VOID),
    (4, DRAW_RESCHEDULE),
    #: 1.23 — a roster's slot is the SHA-256 of its roster document (§6.2q),
    #: bound by §6.2f's order of questions with §6.2q's step 6.
    (6, SUPPLY_ROSTER),
}

#: SPEC §6.2r (1.23) — the implemented (format, type) pairs that commit NEITHER
#: leaves NOR a document: a ``card_supersession``'s 32-byte slot is a generation
#: commitment, or on a cover 32 random bytes. Its own table, so that "does this
#: type commit leaves?" and "does it commit a document?" are never answered by
#: the absence of a row in the other.
NO_COMMITMENT_TYPES = {
    (6, CARD_SUPERSESSION),
}

#: SPEC §6.2x (1.32) — the implemented (format, type) pairs whose slot IS a Merkle
#: root and that still have no leaf set: the root is over values that are not
#: leaves of this format and that nothing publishes. Its own table for the reason
#: above, and because ``leafCount`` is not 0 here and is not a number of cards.
UNPUBLISHED_ROOT_TYPES = {
    (4, PACK_COMMITMENTS),
}

#: SPEC §6.2x — ``leafCount`` on a ``pack_commitments`` is its tree's size: a power
#: of two between these, both included. The bounds are the type's at this format;
#: another floor would be a new format or a new type, never a setting.
MIN_PACK_TREE = 1 << 8
MAX_PACK_TREE = 1 << 30

#: SPEC §6.2h, §6.2i, §6.2k and §6.2o — the draw types whose ``drawOpenSeq``
#: names an earlier ``draw_open``: the types §6.4's fourth pass reads. They share
#: one set of entry rules (:func:`_check_draw_follower`).
DRAW_FOLLOWER_TYPES = (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT, DRAW_VOID, DRAW_RESCHEDULE)

#: SPEC §6.2k and §6.2o — the follower types that commit no set: their document
#: names the snapshot instead.
_NO_SET_FOLLOWERS = {
    DRAW_VOID: ("§6.2k", "a promotion's voiding"),
    DRAW_RESCHEDULE: ("§6.2o", "the replacement of a promotion's round"),
}

#: Every (entry format, entry type) this build implements (§6.2c), in the order
#: the four tables above list them.
IMPLEMENTED_ENTRY_TYPES = (
    tuple(LEAF_AND_COMMITMENT)
    + tuple(sorted(DOCUMENT_COMMITMENT_TYPES))
    + tuple(sorted(NO_COMMITMENT_TYPES))
    + tuple(sorted(UNPUBLISHED_ROOT_TYPES))
)

#: The entry types this build implements at each format it implements (§6.2c),
#: derived from the tables above so they cannot disagree. A REGISTRY PER FORMAT,
#: because the type set belongs to the format.
ENTRY_TYPES_BY_FORMAT = {
    version: tuple(t for (f, t) in IMPLEMENTED_ENTRY_TYPES if f == version)
    for version in ENTRY_FORMAT_VERSIONS
}

#: The classes §0.5 gives an entry — see :func:`classify_entry`. The two
#: unsupported ones keep the values :attr:`Entry.unsupported` has always used.
SUPPORTED = "supported"
MALFORMED = "malformed"
UNSUPPORTED_FORMAT = "format"
UNSUPPORTED_TYPE = "type"

MIN_SALT_BYTES = 16

#: SPEC §0.4 — the universal entry envelope, frozen across every format past and
#: future: what an entry is as a link in the chain, as distinct from what it
#: commits.
ENVELOPE_MEMBERS = ("seq", "entryHash", "prevEntryHash", "formatVersion", "publishedAt")

#: The members §6.1 requires on an entry of every format and type this build
#: implements (§9.1, and `entry` in §8). ``tierStats`` and ``drawOpenSeq`` are
#: governed per format by §6.2 and §6.2e.
ENTRY_FIELDS = (
    "seq",
    "entryHash",
    "prevEntryHash",
    "merkleRoot",
    "leafCount",
    "salt",
    "publishedAt",
    "formatVersion",
    "entryType",
    "correctsSeq",
    "correctionReason",
)

#: SPEC §6.1 (1.23) — every member entry format 6 defines. A member outside it is
#: §6.1's unread member — not hashed, not compared and not grounds for refusal —
#: and is recorded (:attr:`Entry.undefined_members`) for one rule only: §6.2t's
#: rule 5, under which a companion carries no member the format does not define.
FORMAT_6_MEMBERS = frozenset(
    ENTRY_FIELDS + ("tierStats", "drawOpenSeq", "supplyTag")
)


class EntryError(ValueError):
    """An entry is not in the shape §6 defines. Always names the field."""


@dataclass(frozen=True)
class TierStat:
    """SPEC §6.2a — one rarity tier's line in a ``formatVersion`` 2 entry.

    Four integers and never a percentage. A share is ``topHolderCards / cards``
    and the reader performs that division: canonical serialization is
    integer-only precisely because a rounded decimal has several valid spellings,
    and two implementations that round differently produce different hashes.
    """

    tier: str
    cards: int
    distinct_holders: int
    top_holder_cards: int
    #: §6.2b (format 3): cards held by disclosed company accounts. Always
    #: EXACT — derivable by anyone from the leaf set plus the published
    #: verification ids — and committed for the same reason ``leafCount`` is.
    #: ``None`` at formats 1 and 2, which never carried it.
    company_cards: Optional[int] = None

    def describe(self, format_version: int = 2) -> str:
        """Render one line — with §6.2b's coarse WORDING applied at format 3
        EXACTLY, never inferred from the values alone.

        Found by an early review: this method branded ANY (0, 0) pair
        "fewer than k customer holder(s) (coarse)", version-blind, and the
        report called it for entries of UNIMPLEMENTED formats — directly under
        its own promise that those numbers are "printed as received and
        NOTHING about them was checked". §6.2b is normative against that in
        terms: above format 3 "the sentinel means whatever THAT format says,
        not this one". So the caller passes the entry's version, and any
        format other than 3 gets the numbers as they are. (No type this build
        implements at format 4 or 5 carries a tier, so a line at either is only
        ever an unsupported entry's, printed as received.)"""
        if (
            format_version in SENTINEL_WORDING_VERSIONS
            and self.distinct_holders == 0
            and self.top_holder_cards == 0
        ):
            base = "%s: %s card(s), fewer than %d customer holder(s) (coarse)" % (
                _tier_words(self.tier),
                shown(self.cards),
                COARSENING_K,
            )
        else:
            base = "%s: %s card(s), %s distinct holder(s), largest holding %s" % (
                _tier_words(self.tier),
                shown(self.cards),
                shown(self.distinct_holders),
                shown(self.top_holder_cards),
            )
        if self.company_cards is not None:
            base += ", company holds %s" % shown(self.company_cards)
        return base


def _tier_words(tier: str) -> str:
    """A tier's name for a sentence: the ladder's own names as they are, and any
    other — whatever the publisher wrote there — quoted."""
    return tier if tier in RARITY_ORDER else shown(tier)


class MalformedEntry(EntryError):
    """SPEC §0.5 — an element that is malformed: an unreadable or incoherent
    envelope, an entryType its closed format cannot carry, or a broken rule of
    its format and type. The encoder must refuse to hash it."""


def unpaired_surrogate(text: str) -> Optional[str]:
    """The first unpaired surrogate in ``text``, as ``U+XXXX``, or ``None``.

    SPEC §0 (1.21): ``utf8(s)`` is the string's code points exactly as they are,
    and a string holding an unpaired surrogate has none to give. A Python ``str``
    can hold one, and an ordinary JSON parser hands one over for the escape
    ``"\\ud800"``, so the question has to be asked before ``.encode("utf-8")``
    is. **This is the only thing asked of a string's form.** Nothing in this
    package normalises a string or asks whether it is normalised (§1 rule 9):
    whether text is NFC depends on a Unicode version, and no verdict may.
    """
    for index, char in enumerate(text):
        if 0xD800 <= ord(char) <= 0xDFFF:
            return "U+%04X at index %d" % (ord(char), index)
    return None


def _is_int(value: Any) -> bool:
    # bool is a subclass of int in Python, and `True` would read as 1.
    return isinstance(value, int) and not isinstance(value, bool)


def _require_int(value: Any, field: str) -> int:
    if not _is_int(value):
        raise EntryError(
            "%s must be an integer, got %s %s" % (field, type(value).__name__, shown(value))
        )
    return value


def _require_read_int(value: Any, field: str) -> int:
    """An integer a SUPPORTED entry carries: §1's read range, and §6.2's "every
    integer inside ±(2^53-1)". Never asked of an unsupported entry,
    whose members this build must not interpret (§0.4)."""
    number = _require_int(value, field)
    if beyond_read_range(number):
        raise EntryError(READ_RANGE_REFUSAL % (field, shown(number)))
    return number


def _and_list(items: Sequence[Any]) -> str:
    words = [str(item) for item in items]
    if len(words) <= 1:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def registered_entry_types(format_version: Any) -> Tuple[str, ...]:
    """SPEC §6.2c — the registry of ``format_version``: every type whose first
    format is at or below it. Empty for a format this document does not define,
    which has no registry here at all."""
    if not _is_int(format_version) or format_version not in ENTRY_FORMAT_VERSIONS:
        return ()
    return tuple(
        name for name, first in FIRST_FORMAT_OF_TYPE.items() if first <= format_version
    )


def _unimplemented_type_is_capability(format_version: Any, entry_type: Any) -> bool:
    """SPEC §0.5 step 3, for a well-formed ``entryType`` this build does not
    implement at a format it does: **unsupported type** (capability) when the
    type is registered at the format, or the format is open; **malformed** —
    ``False`` here — when it is not registered at a closed format.

    One sentence of §0.5, asked in one place. It used to be spelled "the open
    format, or else malformed", which held only while no closed format
    registered a type this build does not implement: true of formats 1-3, and
    false of format 4 the day a revision closes it with ``daily_root`` and
    ``correction`` registered there and unimplemented. 1.18 keeps format 4 open
    (see :data:`OPEN_ENTRY_FORMATS`), and the rule is written for the day it is
    not."""
    if format_version in OPEN_ENTRY_FORMATS:
        return True
    return entry_type in registered_entry_types(format_version)


def _table_row(format_version: Any, entry_type: Any) -> Optional[Tuple[int, int]]:
    if not _is_int(format_version) or not isinstance(entry_type, str):
        return None
    return LEAF_AND_COMMITMENT.get((format_version, entry_type))


def _implemented(format_version: Any, entry_type: Any) -> bool:
    """SPEC §6.2c — does this build implement ``entry_type`` at
    ``format_version``? Asked of every table, never of the leaf table alone."""
    if not _is_int(format_version) or not isinstance(entry_type, str):
        return False
    return (format_version, entry_type) in IMPLEMENTED_ENTRY_TYPES


def commits_document(format_version: Any, entry_type: Any) -> bool:
    """SPEC §6.2f — is this an implemented type whose 32-byte slot is the digest
    of a committed document (and which therefore commits no leaves)?"""
    if not _is_int(format_version) or not isinstance(entry_type, str):
        return False
    return (format_version, entry_type) in DOCUMENT_COMMITMENT_TYPES


def commits_nothing(format_version: Any, entry_type: Any) -> bool:
    """SPEC §6.2r (1.23) — is this an implemented type that commits neither leaves
    nor a document (a ``card_supersession``)?"""
    if not _is_int(format_version) or not isinstance(entry_type, str):
        return False
    return (format_version, entry_type) in NO_COMMITMENT_TYPES


def commits_unpublished_root(format_version: Any, entry_type: Any) -> bool:
    """SPEC §6.2x (1.32) — is this an implemented type whose slot is a Merkle root
    over values that are not leaves and that nothing publishes (a
    ``pack_commitments``)?"""
    if not _is_int(format_version) or not isinstance(entry_type, str):
        return False
    return (format_version, entry_type) in UNPUBLISHED_ROOT_TYPES


def leafless_type(format_version: Any, entry_type: Any) -> bool:
    """An implemented type that commits no leaves: one whose slot is a document's
    digest (§6.2f, §6.2q), a generation commitment (§6.2r) or a root over values
    that are not leaves (§6.2x)."""
    return (
        commits_document(format_version, entry_type)
        or commits_nothing(format_version, entry_type)
        or commits_unpublished_root(format_version, entry_type)
    )


def leaf_format_for(format_version: Any, entry_type: Any) -> Optional[int]:
    """SPEC §0.3 — the leaf format of an entry's leaves, by its format AND type.

    ``None`` when §0.3's table has no row for them, and the caller then has no
    leaf format it may assume: not the entry's own ``formatVersion``, not the
    newest leaf format, not any. Guessing one is §0.3's open-ended version
    selection one table further down.

    ``None`` is also the answer for a type this build implements that commits
    no leaves at all — ``draw_open`` (§6.2f) — and :func:`commits_document` is
    how a caller tells that case from an unimplemented one."""
    row = _table_row(format_version, entry_type)
    return None if row is None else row[0]


def commitment_construction_for(format_version: Any, entry_type: Any) -> Optional[int]:
    """SPEC §0.3 and §4 — the holder-commitment construction (1 or 2) of an
    entry's leaves, by its format and type, or ``None`` when the table has no
    row for them."""
    row = _table_row(format_version, entry_type)
    return None if row is None else row[1]


@dataclass(frozen=True)
class Entry:
    """One element of a chain run.

    The five envelope members (§0.4) — ``seq``, ``entry_hash``,
    ``prev_entry_hash``, ``format_version`` and ``published_at`` — are what an
    element is as a link in the chain, and are carried on EVERY element:
    supported, unsupported, or refused as malformed. On a refused element a
    member that was not readable is ``None`` and is named in :attr:`unreadable`,
    which is what tells a null ``prevEntryHash`` (readable: genesis) apart from
    one that could not be read.

    **Every field below them is guaranteed only on a SUPPORTED entry** (§0.5):
    its format and type are implemented and its structure is valid. On an
    unsupported entry they are ``None`` — §0.4 forbids interpreting them —
    except ``entry_type``, kept on an unsupported TYPE so a sentence can name
    it, and ``tier_stats``, kept as received so the report may print them marked
    as unchecked. On a refused element they are ``None``. Code that reads them
    must ask :func:`classify_entry` first.
    """

    seq: Optional[int]
    entry_hash: Optional[str]           # bare lowercase hex, as published
    prev_entry_hash: Optional[str]      # bare lowercase hex, or None at genesis
    merkle_root: Optional[str]
    leaf_count: Optional[int]
    salt_hex: Optional[str]
    published_at: Optional[int]
    format_version: Optional[int]
    entry_type: Optional[str]
    corrects_seq: Optional[int]
    correction_reason: Optional[str]
    #: SPEC §6.2a — required at ``formatVersion`` 2, 3, 4 and 5, absent at 1.
    #: ``None`` means the published document carried no ``tierStats`` at all,
    #: which is correct at v1 and is refused by :func:`check_coherence` above it.
    tier_stats: Optional[Tuple[TierStat, ...]] = None
    #: SPEC §6.2e — read at formats 4 and 5 only. ``None`` means the published entry
    #: carried no ``drawOpenSeq``: on a format-4 ``card_issuance`` the type
    #: fixes the value at 0, so the omission loses nothing and is a publisher
    #: conformance note; on a format-5 ``card_issuance`` (1.18) and on a
    #: ``draw_open`` the member is REQUIRED and its absence is malformed (§6.2d,
    #: §6.2f). A published ``null`` is refused by the parser, never read as
    #: absent.
    draw_open_seq: Optional[int] = None
    #: SPEC §6.1 and §6.3 (1.23) — format 6 only, and required there on every
    #: type: 64 lowercase hex characters, bare. ``None`` below format 6, where
    #: the member does not exist and one of that name is not read.
    supply_tag: Optional[str] = None
    #: SPEC §6.1 (1.23) — on a supported format-6 entry, the names of the members
    #: it carries that format 6 does not define, sorted. Not read, not hashed;
    #: kept for §6.2t's rule 5 alone (a companion carries none).
    undefined_members: Tuple[str, ...] = ()
    #: On a REFUSED element only: its published ``entryType`` when that was a
    #: string, kept so a sentence can name what the element said it was —
    #: unchecked, and never used as the type (§0.4).
    published_entry_type: Optional[str] = None
    #: Why the parser refused this element as malformed (§0.5 steps 1, 3 or 4),
    #: or ``None``. A refused element keeps its place in the run (§6.4).
    refusal: Optional[str] = None
    #: The envelope members of this element that are not readable (§0.4).
    unreadable: Tuple[str, ...] = ()

    @property
    def salt(self) -> bytes:
        assert self.salt_hex is not None, "salt is guaranteed only on a supported entry"
        return bytes.fromhex(self.salt_hex)

    @property
    def draw_open_seq_value(self) -> int:
        """SPEC §6.2e — the value a format-4 or format-5 preimage carries: the published
        integer, or 0 when the member was absent."""
        return 0 if self.draw_open_seq is None else self.draw_open_seq

    @property
    def unsupported(self) -> Optional[str]:
        """Why this build cannot read the entry (§0.5 steps 2 and 3), or ``None``.

        :data:`UNSUPPORTED_FORMAT` — a readable envelope and a ``formatVersion``
        this document does not define. :data:`UNSUPPORTED_TYPE` — a well-formed
        ``entryType`` this build does not implement at the entry's format, which
        is registered there or the format is open (4 or 5). Either way the answer
        is *capability*: the record may be perfectly intact.

        ``None`` is NOT "supported". An element whose envelope is unreadable or
        incoherent, or whose ``entryType`` is not registered at its CLOSED
        format, is malformed and is not unsupported either: it never got as far
        as the question this property answers. :func:`classify_entry` gives the
        whole answer.
        """
        if self.refusal is not None or _envelope_refusal(self) is not None:
            return None
        if self.format_version not in ENTRY_FORMAT_VERSIONS:
            return UNSUPPORTED_FORMAT
        entry_type = self.entry_type
        if (
            isinstance(entry_type, str)
            and entry_type != ""
            and not _implemented(self.format_version, entry_type)
            and _unimplemented_type_is_capability(self.format_version, entry_type)
        ):
            return UNSUPPORTED_TYPE
        return None


# ---------------------------------------------------------------------------
# SPEC §0.4 — the envelope, and what "readable" means
# ---------------------------------------------------------------------------


def _envelope_defect(name: str, value: Any, where: str) -> Optional[str]:
    """``None`` when ``value`` is a readable ``name`` — present and satisfying
    its row of §0.4's table — and otherwise the defect, naming the member.

    Readability is PER MEMBER: an element whose ``entryHash`` is uppercase still
    has a readable ``seq``. The genesis rule is about two members together and
    is asked separately, by :func:`_genesis_refusal`; breaking it leaves both
    members readable.
    """
    at = "%s.%s" % (where, name)
    if name in ("seq", "formatVersion", "publishedAt"):
        if not _is_int(value):
            return "%s must be an integer, got %s %s" % (at, type(value).__name__, shown(value))
        if name == "formatVersion" and value < 1:
            # SPEC 1.3 §0.3: out of range is MALFORMED, not unimplemented. "This
            # build does not implement entry format 0" is a promise that some
            # future build might, and there is no format 0 to implement. Since
            # §0.4 it is an envelope defect, refused before the format is asked.
            return (
                "%s is %s; §6.1 numbers entry formats from 1, so this is not a version "
                "this document could ever have carried" % (at, shown(value))
            )
        floor = 0 if name == "publishedAt" else 1
        if not floor <= value <= MAX_SAFE_INTEGER:
            return "%s is %s; §0.4 requires %d <= %s <= 2^53-1" % (at, shown(value), floor, name)
        return None
    if name == "prevEntryHash" and value is None:
        return None
    try:
        require_bare_hash(value, at)
    except HashFormatError as exc:
        return str(exc)
    return None


def _read_envelope(
    obj: Dict[str, Any], where: str
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Read the five envelope members of one element: (readable values, the
    names that are not readable, a defect sentence for each of them)."""
    values: Dict[str, Any] = {}
    unreadable: List[str] = []
    defects: List[str] = []
    for name in ENVELOPE_MEMBERS:
        if name not in obj:
            unreadable.append(name)
            defects.append("%s is missing the required field %r" % (where, name))
            continue
        defect = _envelope_defect(name, obj[name], where)
        if defect is None:
            values[name] = obj[name]
        else:
            unreadable.append(name)
            defects.append(defect)
    return values, unreadable, defects


def _genesis_refusal(seq: Any, prev_entry_hash: Any) -> Optional[str]:
    """SPEC §0.4 and §6.2 — ``prevEntryHash`` is null IF AND ONLY IF ``seq`` is 1.

    Both halves are refusals, which removes 1.0's ambiguity about whether an
    entry with ``seq 1`` and a stated predecessor hashes 32 zero bytes or the
    stated value: it hashes neither, because it does not hash at all. Since 1.7
    it is an ENVELOPE rule — it binds an element of every format, including one
    this build cannot otherwise read — and it is stated in this one place.

    The two sentences are the ones this program has always printed. Version 1.1
    of this package enforced neither half, and a later round found a copy of the
    rule in ``verify_chain`` reporting the same defect twice, in near-identical
    words; this is the only place it lives now.
    """
    if (prev_entry_hash is None) == (seq == 1):
        return None
    if seq == 1:
        return "seq 1 is genesis and cannot name a predecessor, but prevEntryHash is set"
    return (
        "prevEntryHash is null, which §6.2 permits only at seq 1, and this is seq %d "
        "(§0.4: a genesis claim at a later seq is an envelope defect)" % seq
    )


def _envelope_values(entry: Entry) -> Tuple[Any, ...]:
    return (
        entry.seq,
        entry.entry_hash,
        entry.prev_entry_hash,
        entry.format_version,
        entry.published_at,
    )


def _envelope_refusal(entry: Entry) -> Optional[str]:
    """SPEC §0.5 step 1 over an :class:`Entry`'s own values.

    The parser refuses an element it cannot read and records which members were
    unreadable; an :class:`Entry` can also be CONSTRUCTED, by a caller or a test,
    and step 1 is asked of those too rather than trusted."""
    defects: List[str] = []
    for name, value in zip(ENVELOPE_MEMBERS, _envelope_values(entry)):
        if name in entry.unreadable:
            defects.append("entry.%s is not readable" % name)
            continue
        defect = _envelope_defect(name, value, "entry")
        if defect is not None:
            defects.append(defect)
    if defects:
        return "; ".join(defects)
    return _genesis_refusal(entry.seq, entry.prev_entry_hash)


def member_readable(entry: Entry, name: str) -> bool:
    """SPEC §0.4 — is envelope member ``name`` of this element readable?

    A comparison in §6.4, §7.3 or §8 step 6 runs only when every member it reads
    is readable on both sides."""
    if name in entry.unreadable:
        return False
    value = dict(zip(ENVELOPE_MEMBERS, _envelope_values(entry)))[name]
    return _envelope_defect(name, value, "entry") is None


def element_label(entry: Entry, index: Optional[int] = None) -> str:
    """How a sentence names an element: by its ``seq`` when that is readable,
    and by its position in the run when it is not."""
    if member_readable(entry, "seq"):
        return "seq %d" % entry.seq
    if index is not None:
        return "element %d of the run (its seq is not readable)" % (index + 1)
    return "an element whose seq is not readable"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def parse_entry(obj: Any, where: str = "entry") -> Entry:
    """Read one published entry object (§6.1, §8, §9.1), asking §0.5's
    questions in §0.5's order.

    1. **Envelope.** All five members (§0.4) must be readable, whatever the
       format; one that is not raises :class:`EntryError`, an INTEGRITY refusal.
       The genesis rule is asked by :func:`classify_entry` instead of here,
       because breaking it leaves both members readable and the element keeps
       them for §6.4's comparisons.
    2. **Format.** A well-formed format this document does not define is read by
       :func:`_parse_unsupported_entry`, which keeps the envelope and does not
       interpret anything else — not even ``entryType``.
    3. **Type.** ``entryType`` must be a non-empty string. A type this build does
       not implement is likewise kept as unsupported when the format registers
       it or is open (4 and 5); at a closed format an unregistered type is
       refused, because the format cannot carry it.
    4. **Structure, as far as a parser can see it.** At a format and type this
       build implements, every field of §6.1 must be present and well-shaped.
       ``correctsSeq`` is ``0`` and ``correctionReason`` is ``""`` on every
       entry that is not a correction — zero and empty rather than null —
       matching what §6.3 hashes, so a null in either is refused rather than
       read as the default. §6.2's RULES are :func:`check_coherence`'s.
    """
    if not isinstance(obj, dict):
        raise EntryError("%s must be a JSON object, got %s" % (where, type(obj).__name__))
    values, _unreadable, defects = _read_envelope(obj, where)
    if defects:
        raise EntryError("; ".join(defects))

    format_version = values["formatVersion"]
    if format_version not in ENTRY_FORMAT_VERSIONS:
        return _parse_unsupported_entry(obj, where, values, UNSUPPORTED_FORMAT)

    if "entryType" not in obj:
        raise EntryError("%s is missing the required field 'entryType'" % where)
    entry_type = obj["entryType"]
    # A NAME is the first thing asked of entryType, and a value that is not one
    # is malformed at every format (§0.5 step 3).
    if not isinstance(entry_type, str) or entry_type == "":
        raise EntryError(
            "%s.entryType must be a non-empty string naming the entry type, got %s"
            % (where, shown(entry_type))
        )
    if not _implemented(format_version, entry_type):
        if _unimplemented_type_is_capability(format_version, entry_type):
            return _parse_unsupported_entry(obj, where, values, UNSUPPORTED_TYPE)
        raise EntryError(_closed_format_refusal(where, format_version, entry_type))
    return _parse_supported_entry(obj, where, values)


def _closed_format_refusal(where: str, format_version: int, entry_type: str) -> str:
    return (
        "%s.entryType is %s, which entry format %d does not register (§6.2c). Format %d "
        "is closed — its registry is %s and final — so the format cannot carry this type "
        "and no honest publisher can write it. This is a malformed record, not one this "
        "build merely cannot read."
        % (
            where,
            shown(entry_type),
            format_version,
            format_version,
            "{" + ", ".join(registered_entry_types(format_version)) + "}",
        )
    )


def _parse_supported_entry(obj: Dict[str, Any], where: str, values: Dict[str, Any]) -> Entry:
    format_version = values["formatVersion"]
    for name in ENTRY_FIELDS:
        if name not in obj:
            raise EntryError("%s is missing the required field %r" % (where, name))
    try:
        merkle_root = require_bare_hash(obj["merkleRoot"], where + ".merkleRoot")
        # §2.1 lists `salt` among the bare-only hex fields; §6.1 fixes only
        # a minimum length for it, so no byte count is imposed here.
        salt_hex = require_bare_hex(obj["salt"], where + ".salt")
    except HashFormatError as exc:
        raise EntryError(str(exc)) from exc
    correction_reason = obj["correctionReason"]
    if not isinstance(correction_reason, str):
        raise EntryError(
            "%s.correctionReason must be a string (empty on every entry that is not a "
            "correction, never null)" % where
        )
    draw_open_seq: Optional[int] = None
    if format_version in DRAW_OPEN_SEQ_VERSIONS and "drawOpenSeq" in obj:
        # §6.2e: ABSENT is read as the type's own value and noted; a published
        # null, a non-integer, or any integer the type does not allow is
        # malformed. The last is the type's rule and lives in check_coherence.
        draw_open_seq = obj["drawOpenSeq"]
        if not _is_int(draw_open_seq):
            raise EntryError(
                "%s.drawOpenSeq must be an integer when it is published, got %s %s; "
                "§6.2e reads only an ABSENT member as the type's value, and a null is "
                "not an absence" % (where, type(draw_open_seq).__name__, shown(draw_open_seq))
            )
        _require_read_int(draw_open_seq, where + ".drawOpenSeq")
    # At formats 1, 2 and 3 a published `drawOpenSeq` is a member the format does
    # not define: it is not read, not compared, and not grounds for refusal (§6.1).
    supply_tag: Optional[str] = None
    undefined: Tuple[str, ...] = ()
    if format_version in SUPPLY_TAG_VERSIONS:
        # §6.1, §6.2 and §6.3 (1.23): present on EVERY format-6 entry, whatever its
        # type, because §6.3 hashes it — 32 bytes, published as exactly 64
        # lowercase hex characters, bare. Below format 6 the member does not exist,
        # and one of that name is §6.1's unread member.
        if "supplyTag" not in obj:
            raise EntryError(
                "%s is missing the required field 'supplyTag': every entry at format 6 carries "
                "it, whatever its type, because §6.3 hashes it (§6.1, §6.2)" % where
            )
        try:
            supply_tag = require_bare_hash(obj["supplyTag"], where + ".supplyTag")
        except HashFormatError as exc:
            raise EntryError(
                "%s; §6.3 hashes the tag as 32 raw bytes and a verifier refuses one that is "
                "not exactly 64 lowercase hex characters rather than hash it" % exc
            ) from exc
        undefined = tuple(sorted(name for name in obj if name not in FORMAT_6_MEMBERS))
    return Entry(
        seq=values["seq"],
        entry_hash=values["entryHash"],
        prev_entry_hash=values["prevEntryHash"],
        merkle_root=merkle_root,
        leaf_count=_require_read_int(obj["leafCount"], where + ".leafCount"),
        salt_hex=salt_hex,
        published_at=values["publishedAt"],
        format_version=format_version,
        entry_type=obj["entryType"],
        corrects_seq=_require_read_int(obj["correctsSeq"], where + ".correctsSeq"),
        correction_reason=correction_reason,
        tier_stats=_parse_tier_stats(obj.get("tierStats"), where, format_version, strict=True),
        draw_open_seq=draw_open_seq,
        supply_tag=supply_tag,
        undefined_members=undefined,
    )


def _parse_unsupported_entry(
    obj: Dict[str, Any], where: str, values: Dict[str, Any], why: str
) -> Entry:
    """Keep an entry this build cannot read: its envelope, and nothing it would
    have to interpret.

    §0.4: on an entry whose format, or whose type at its format, this build does
    not implement, everything outside the envelope "belongs to the entry's
    format and type", and a verifier "MUST NOT interpret any of them: not
    validate them further, not compare them, and not use them" — "a member of the
    same name in a format it cannot read may mean something else, or nothing".
    So none of them is retained, and nothing downstream can reach for one by
    mistake. Two exceptions, both for sentences only: ``entryType`` on an
    unsupported TYPE, so the report can name the type it could not read; and the
    statistics, parsed permissively and printed as received, marked unchecked —
    which §0.4 permits.

    (Until 1.7 the element was held to ``seq``, ``entryHash`` and
    ``prevEntryHash`` only and ``publishedAt`` was kept "when readable". §0.4
    freezes all five, so an element missing ``publishedAt`` is refused in
    :func:`parse_entry` before it gets here.)
    """
    try:
        tier_stats = _parse_tier_stats(
            obj.get("tierStats"), where, values["formatVersion"], strict=False
        )
    except EntryError:
        tier_stats = None
    entry_type = obj.get("entryType") if why == UNSUPPORTED_TYPE else None
    return Entry(
        seq=values["seq"],
        entry_hash=values["entryHash"],
        prev_entry_hash=values["prevEntryHash"],
        merkle_root=None,
        leaf_count=None,
        salt_hex=None,
        published_at=values["publishedAt"],
        format_version=values["formatVersion"],
        entry_type=entry_type,
        corrects_seq=None,
        correction_reason=None,
        tier_stats=tier_stats,
    )


def retain_refused(obj: Any, where: str, refusal: str) -> Entry:
    """The element the parser refused, kept in its place (§6.4).

    **No element leaves the run.** 1.6's algorithm took every element's ``seq``,
    ``prevEntryHash`` and ``publishedAt`` for granted, and this build dropped an
    element it refused — so its successor was compared against the element
    before it, and one malformed entry was reported as three problems: itself, a
    false sequence gap and a false broken link (§6.4).

    What is kept is every envelope member that is readable, named as such, and
    nothing else: a refused record's other members may be the defect.
    """
    published_type: Optional[str] = None
    if isinstance(obj, dict):
        values, unreadable, _defects = _read_envelope(obj, where)
        if isinstance(obj.get("entryType"), str):
            published_type = obj["entryType"][:64]
    else:
        values, unreadable = {}, list(ENVELOPE_MEMBERS)
    return Entry(
        seq=values.get("seq"),
        entry_hash=values.get("entryHash"),
        prev_entry_hash=values.get("prevEntryHash"),
        merkle_root=None,
        leaf_count=None,
        salt_hex=None,
        published_at=values.get("publishedAt"),
        format_version=values.get("formatVersion"),
        entry_type=None,
        corrects_seq=None,
        correction_reason=None,
        refusal=refusal,
        unreadable=tuple(unreadable),
        published_entry_type=published_type,
    )


#: The four members of a §6.2a tier line. An unknown member is refused rather
#: than ignored: it would not enter the preimage, so accepting one silently would
#: let this verifier reproduce a hash over a shape it does not understand.
TIER_STAT_FIELDS = ("tier", "cards", "distinctHolders", "topHolderCards")
#: §6.2b adds exactly one member at format 3 — and, rule for rule, at format 4 —
#: and forbids it below.
TIER_STAT_FIELDS_V3 = TIER_STAT_FIELDS + ("companyCards",)


def _parse_tier_stats(
    raw: Any, where: str, format_version: int = 2, strict: bool = True
) -> Optional[Tuple[TierStat, ...]]:
    """Read the §6.2a array. Shape only; §6.2a's RULES live in coherence.

    ``None`` is returned for an absent or null array, which is what §6.1
    specifies at ``formatVersion`` 1. Whether that is correct for THIS entry is a
    coherence question, because it depends on the version, and §6.2 is where a
    combination of fields is refused rather than hashed.

    ``strict`` is for a SUPPORTED entry only. The first draft of this function
    applied format 3's member set to format 4 by testing ``>= 3``, and refused,
    at PARSE, a document this build could not claim to understand — §0.3's
    open-ended version selection, in the parser, on the day format 3 was added.
    An entry this build does not support parses its statistics PERMISSIVELY:
    they are only ever printed as received, so tolerance is honest and refusal
    is a lie about a format or type it does not know.
    """
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise EntryError(
            "%s.tierStats must be an array or absent, got %s" % (where, type(raw).__name__)
        )
    read_int = _require_read_int if strict else _require_int
    stats: List[TierStat] = []
    for index, element in enumerate(raw):
        at = "%s.tierStats[%d]" % (where, index)
        if not isinstance(element, dict):
            raise EntryError("%s must be an object" % at)
        if strict:
            fields = (
                TIER_STAT_FIELDS_V3
                if format_version in COARSE_STATS_VERSIONS
                else TIER_STAT_FIELDS
            )
            for name in fields:
                if name not in element:
                    raise EntryError("%s is missing the required field %r" % (at, name))
            unknown = sorted(set(element) - set(fields))
            if unknown:
                raise EntryError(
                    "%s carries members §6.2a does not define: %s" % (at, shown_list(unknown))
                )
        else:
            for name in TIER_STAT_FIELDS:
                if name not in element:
                    raise EntryError("%s is missing the required field %r" % (at, name))
        tier = element["tier"]
        if not isinstance(tier, str):
            raise EntryError("%s.tier must be a string" % at)
        stats.append(
            TierStat(
                tier=tier,
                cards=read_int(element["cards"], at + ".cards"),
                distinct_holders=read_int(
                    element["distinctHolders"], at + ".distinctHolders"
                ),
                top_holder_cards=read_int(
                    element["topHolderCards"], at + ".topHolderCards"
                ),
                company_cards=(
                    read_int(element["companyCards"], at + ".companyCards")
                    if "companyCards" in element
                    else None
                ),
            )
        )
    return tuple(stats)


# ---------------------------------------------------------------------------
# SPEC §0.5 — the order of questions
# ---------------------------------------------------------------------------


def check_tier_stats(entry: Entry) -> Tuple[str, ...]:
    """SPEC §6.2a — the rules a verifier MUST enforce when rebuilding the
    preimage of a WHOLE-LEDGER entry. Refusals, like everything else in §6.2: an
    incoherent combination is not hashed at all.

    One of them deserves its own sentence. **A tier with no live cards is
    omitted, never published as zero** — an absent tier and an empty tier are
    different facts and only one of them is true. So ``cards`` is at least 1 on
    every published line, which is also what ``1 <= topHolderCards <= cards``
    already implies.

    What is NOT here, deliberately: any check that these numbers are true.
    Nobody outside can derive them from a root, and per-card commitments (§4)
    mean nobody can derive them from the leaves either — which is the reason they
    are published at all. They are committed immutably and they rest on the
    publisher's word, and §11.13 requires a verifier to SAY so rather than print
    them beside values that are checked. That statement is made in the report.

    **Not for a card_issuance**, whose ``tierStats`` is exactly ``[]`` by
    §6.2d and means "not applicable", never "zero cards": §6.2a's
    ``sum(cards) == leafCount`` would refuse every honest issuance, whose count
    is 1. :func:`check_coherence` applies §6.2d to that type instead.

    **Returns the sub-checks that did not run**, and returning them rather than
    raising is a correction. An unknown rarity tier name used to raise
    ``CapabilityError`` from here — which propagated out of
    :func:`entry_preimage` and aborted the entry hash, in flat contradiction of
    the raised message's own sentence, *"the entry hash can still be rebuilt"*.
    It can, and now it is. Only the ordering rule is skipped, only for the line
    that carries the unknown name, and the report says which check was skipped
    instead of implying the whole entry was unreadable.
    """
    limits: List[str] = []
    stats = entry.tier_stats

    if entry.format_version not in TIER_STATS_VERSIONS:
        if stats is not None:
            raise MalformedEntry(
                "tierStats is published from formatVersion %d and this entry declares %d, "
                "so §6.1 makes the field absent here; it is present with %d tier(s)"
                % (FIRST_TIER_STATS_VERSION, entry.format_version, len(stats))
            )
        return ()

    if stats is None:
        raise MalformedEntry(
            "formatVersion %d requires tierStats (§6.1, §6.2a) and the entry carries none. "
            "The array is inside the entry preimage, so without it the hash cannot be "
            "rebuilt at all." % entry.format_version
        )

    coarse = entry.format_version in COARSE_STATS_VERSIONS
    seen: Dict[str, int] = {}
    last_rank = -1
    for index, stat in enumerate(stats):
        # §0 (1.21): a tier name enters the preimage as lp(utf8(tier)), and a
        # string holding an unpaired surrogate has no UTF-8 encoding. Refused
        # here, as malformed, before anything asks for its bytes.
        lone = unpaired_surrogate(stat.tier)
        if lone is not None:
            raise MalformedEntry(
                "tierStats[%d].tier holds an unpaired surrogate (%s), which has no UTF-8 "
                "encoding, so the entry has no preimage (§0, §1 rule 8)" % (index, lone)
            )
        if stat.tier in seen:
            raise MalformedEntry(
                "tierStats names %s twice, at index %d and index %d"
                % (shown(stat.tier), seen[stat.tier], index)
            )
        seen[stat.tier] = index

        if stat.cards < 1:
            raise MalformedEntry(
                "tierStats[%d] (%s) publishes cards %d. §6.2a: a tier with no live cards is "
                "OMITTED, never published as zero — an absent tier and an empty tier are "
                "different facts and only one of them is true."
                % (index, _tier_words(stat.tier), stat.cards)
            )
        if stat.distinct_holders > stat.cards:
            raise MalformedEntry(
                "tierStats[%d] (%s) publishes distinctHolders %d against cards %d; §6.2a "
                "requires distinctHolders <= cards"
                % (index, _tier_words(stat.tier), stat.distinct_holders, stat.cards)
            )
        if coarse and stat.distinct_holders == COARSE_SENTINEL:
            # §6.2b: THE SENTINEL, and suppression is JOINT. An exact
            # topHolderCards beside a bucketed owner count reconstructs the
            # bucket by arithmetic (ceil(cards/top) <= owners <= cards-top+1),
            # so a half-bucketed tuple is refused rather than hashed.
            if stat.top_holder_cards != COARSE_SENTINEL:
                raise MalformedEntry(
                    "tierStats[%d] (%s) is coarsened (distinctHolders is the sentinel) but "
                    "topHolderCards is %d; §6.2b requires joint suppression, or the "
                    "bucket is reconstructed by arithmetic"
                    % (index, _tier_words(stat.tier), stat.top_holder_cards)
                )
        elif coarse:
            # Non-sentinel at v3 means >= k customer holders, and the
            # published count is the TOTAL, so it is >= k too. A value in
            # 1..k-1 is a state the coarsening function cannot emit.
            if stat.distinct_holders < COARSENING_K:
                raise MalformedEntry(
                    "tierStats[%d] (%s) publishes distinctHolders %d; §6.2b requires an "
                    "exact count below k=%d to be the sentinel"
                    % (index, _tier_words(stat.tier), stat.distinct_holders, COARSENING_K)
                )
            if not 1 <= stat.top_holder_cards <= stat.cards:
                raise MalformedEntry(
                    "tierStats[%d] (%s) publishes topHolderCards %d against cards %d; §6.2a "
                    "requires 1 <= topHolderCards <= cards"
                    % (index, _tier_words(stat.tier), stat.top_holder_cards, stat.cards)
                )
        else:
            if not 1 <= stat.top_holder_cards <= stat.cards:
                raise MalformedEntry(
                    "tierStats[%d] (%s) publishes topHolderCards %d against cards %d; §6.2a "
                    "requires 1 <= topHolderCards <= cards"
                    % (index, _tier_words(stat.tier), stat.top_holder_cards, stat.cards)
                )
        if coarse:
            if stat.company_cards is None:
                raise MalformedEntry(
                    "tierStats[%d] (%s): formatVersion %d commits companyCards and none was "
                    "given" % (index, _tier_words(stat.tier), entry.format_version)
                )
            if not 0 <= stat.company_cards <= stat.cards:
                raise MalformedEntry(
                    "tierStats[%d] (%s) publishes companyCards %d against cards %d; §6.2b "
                    "requires 0 <= companyCards <= cards"
                    % (index, _tier_words(stat.tier), stat.company_cards, stat.cards)
                )
        elif stat.company_cards is not None:
            raise MalformedEntry(
                "tierStats[%d] (%s): formatVersion %d has no companyCards in its preimage, "
                "so it must be absent" % (index, _tier_words(stat.tier), entry.format_version)
            )

        if stat.tier not in RARITY_ORDER:
            # NOT a refusal, and not an integrity claim either. An unknown tier
            # name still encodes — the preimage carries lp(utf8(tier)) and
            # nothing else about it — so the hash can still be rebuilt and
            # compared, AND IT IS. The ONE thing that cannot be checked is this
            # line's position, because a name outside the enum has no rank in
            # it. So the ordering comparison skips this line rather than
            # guessing, `last_rank` is left where the last KNOWN tier put it so
            # the rest of the array is still ordered against something real, and
            # the skip is returned to the caller to report.
            limits.append(
                "tierStats[%d] names the rarity tier %s, which is not in the enum this "
                "build knows (%s). The entry hash was still rebuilt and compared — the "
                "preimage carries the tier as length-prefixed text — but §6.2a's ordering "
                "rule could not be checked against a name with no place in the order, so "
                "that ONE check did not run on that ONE line."
                % (index, shown(stat.tier), ", ".join(RARITY_ORDER))
            )
            continue
        rank = RARITY_ORDER.index(stat.tier)
        if rank <= last_rank:
            raise MalformedEntry(
                "tierStats is not in the rarity enum's own order (§6.2a): %s follows %r, "
                "and the enum is %s. Alphabetical order is explicitly not it."
                % (shown(stat.tier), RARITY_ORDER[last_rank], ", ".join(RARITY_ORDER))
            )
        last_rank = rank

    total = sum(stat.cards for stat in stats)
    if total != entry.leaf_count:
        raise MalformedEntry(
            "tierStats accounts for %d card(s) and the entry declares leafCount %d; §6.2a "
            "requires the two to agree" % (total, entry.leaf_count)
        )

    return tuple(limits)


def _coherent_int(value: Any, name: str) -> int:
    if not _is_int(value):
        raise MalformedEntry(
            "%s must be an integer, got %s %s" % (name, type(value).__name__, shown(value))
        )
    if beyond_read_range(value):
        raise MalformedEntry(READ_RANGE_REFUSAL % (name, shown(value)))
    return value


def _check_card_issuance(entry: Entry) -> None:
    """SPEC §6.2d — the rules of a ``card_issuance``, at format 4 and at format 5,
    ahead of anything else in §6.2 so the sentence names the rule the type
    breaks. ``correctsSeq`` and ``correctionReason`` are §6.2's, applied with
    every other type that is not a correction; the salt and the root are §6.2's
    too. The publisher's database enforces the first and third of these and its
    hashing code does not repeat them (§6.2d); this verifier enforces all of
    them, because the format defines them and the database is not something an
    outsider can inspect.

    **The formats differ in one rule here, and in the leaf behind the root.** At
    format 4 an ABSENT ``drawOpenSeq`` is read as the type's 0 and noted — the
    publisher served none until 1.18. Format 5 (1.18) was
    defined after it did, and requires the member: absent is malformed, as it
    is on every draw type (§6.2e). What else format 5 changes is not a member of
    the entry at all: its root is the hash of a leaf-format-4 leaf, which ends
    with the issuance's 32-byte nonce (§0.3, §6.2m), and nothing here can see
    that leaf."""
    if entry.leaf_count != 1:
        raise MalformedEntry(
            "a card_issuance commits exactly one card (§6.2d): leafCount must be exactly 1, "
            "got %d" % entry.leaf_count
        )
    if entry.tier_stats is None:
        raise MalformedEntry(
            "a card_issuance carries tierStats present and exactly [] (§6.2d); this one "
            "carries none, and absent and null are both refused"
        )
    if len(entry.tier_stats) != 0:
        raise MalformedEntry(
            "a card_issuance's tierStats is exactly [] (§6.2d) — 'not applicable to a "
            "one-card entry' — and this one is populated with %d tier(s)"
            % len(entry.tier_stats)
        )
    if entry.draw_open_seq is None:
        if entry.format_version not in ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS:
            raise MalformedEntry(
                "a card_issuance at entry format %d MUST publish drawOpenSeq (§6.2d, §6.2e) and "
                "this one does not. §6.3 hashes it, and only format 4 reads an absent one as "
                "the type's 0; format %d requires it, as every draw type does"
                % (entry.format_version, entry.format_version)
            )
        return
    if not _is_int(entry.draw_open_seq) or entry.draw_open_seq != 0:
        raise MalformedEntry(
            "drawOpenSeq on a card_issuance is 0 by the type's own rule (§6.2d, §6.2e), not "
            "by default, and this one publishes %s" % shown(entry.draw_open_seq)
        )


def _check_draw_open(entry: Entry) -> None:
    """SPEC §6.2f — the rules of a ``draw_open`` entry, the second type this
    build implements at format 4. It commits a promotion's opening, not the card
    ledger: no leaves, no statistics, and a 32-byte slot that is the SHA-256 of
    its commitment document rather than a Merkle root.

    **``drawOpenSeq`` is REQUIRED here, and that is the difference from a
    card_issuance.** §6.2e ruled in 1.7 that a revision implementing a draw type
    "MUST require the member, not derive it", and the value is the type's own —
    a ``draw_open`` IS the open and references none, so it is 0 — but it is a
    preimage input, and this verifier does not supply one the publisher
    withheld. The publisher's encoder refuses any other value for this type.

    What is NOT checked here: the commitment document. The entry commits its
    digest, so the entry's own hash reproduces without it; whether the published
    document is the one committed is §6.2f's separate binding, made in
    :mod:`verifier.commitment_document`."""
    if entry.leaf_count != 0:
        raise MalformedEntry(
            "a draw_open commits a promotion's opening and no card ledger (§6.2f): leafCount "
            "must be exactly 0, got %d" % entry.leaf_count
        )
    if entry.tier_stats is None:
        raise MalformedEntry(
            "a draw_open carries tierStats present and exactly [] (§6.2f); this one carries "
            "none, and absent and null are both refused"
        )
    if len(entry.tier_stats) != 0:
        raise MalformedEntry(
            "a draw_open's tierStats is exactly [] (§6.2f) — it commits no cards — and this "
            "one is populated with %d tier(s)" % len(entry.tier_stats)
        )
    if entry.draw_open_seq is None:
        raise MalformedEntry(
            "a draw_open MUST publish drawOpenSeq (§6.2e, §6.2f) and this one does not. It is "
            "a preimage input, and a verifier implementing a draw type requires it rather "
            "than deriving it"
        )
    if not _is_int(entry.draw_open_seq) or entry.draw_open_seq != 0:
        raise MalformedEntry(
            "drawOpenSeq on a draw_open is 0 — the entry IS the open and references none "
            "(§6.2e, §6.2f) — and this one publishes %s" % shown(entry.draw_open_seq)
        )


def _check_draw_follower(entry: Entry) -> None:
    """SPEC §6.2h, §6.2i, §6.2k and §6.2o — the rules of a ``draw_digital_close``,
    a ``draw_snapshot``, a ``draw_void`` and a ``draw_reschedule`` entry. They are
    ``draw_open``'s rules but for ``drawOpenSeq``: no leaves, no statistics, and a
    32-byte slot that is the SHA-256 of the entry's commitment document. A void and
    a reschedule commit no set either; each document names the snapshot (§6.2k,
    §6.2o).

    **``drawOpenSeq`` is REQUIRED and is a position no rule could supply**: the
    ``seq`` of the open the close or snapshot belongs to, at least 1 and below
    the entry's own ``seq``. Whether that ``seq`` IS a ``draw_open`` is a fact
    about the chain, not the entry, and :func:`verify_chain`'s fourth pass asks
    it; refusing it here would need the whole run, and repeating it there would
    be two problems for one defect."""
    kind = entry.entry_type
    no_set = _NO_SET_FOLLOWERS.get(kind)
    rule = no_set[0] if no_set else "§6.2h, §6.2i"
    if entry.leaf_count != 0:
        raise MalformedEntry(
            "a %s commits %s through its document, and no card ledger (%s): leafCount must be "
            "exactly 0%s — got %d"
            % (
                kind,
                no_set[1] if no_set else "a promotion's entry set",
                rule,
                "" if no_set else " — the entry count is in the document",
                entry.leaf_count,
            )
        )
    if entry.tier_stats is None:
        raise MalformedEntry(
            "a %s carries tierStats present and exactly [] (%s); this one carries "
            "none, and absent and null are both refused" % (kind, rule)
        )
    if len(entry.tier_stats) != 0:
        raise MalformedEntry(
            "a %s's tierStats is exactly [] (%s) — it commits no cards — and this "
            "one is populated with %d tier(s)" % (kind, rule, len(entry.tier_stats))
        )
    if entry.draw_open_seq is None:
        raise MalformedEntry(
            "a %s MUST publish drawOpenSeq (§6.2e, %s) and this one does not. It names the "
            "open the entry belongs to, a position only the publisher knows, and it is a "
            "preimage input; nothing could derive it" % (kind, rule)
        )
    if not _is_int(entry.draw_open_seq) or not 1 <= entry.draw_open_seq < entry.seq:
        raise MalformedEntry(
            "drawOpenSeq on a %s is the seq of an EARLIER draw_open — an integer from 1 to "
            "below the entry's own seq %d (§6.2e, %s) — and this one publishes %s"
            % (kind, entry.seq, rule, shown(entry.draw_open_seq))
        )


def _check_no_leaf_format_6(entry: Entry, rule: str, what: str) -> None:
    """SPEC §6.2q and §6.2r (1.23) — the rules a ``supply_roster`` and a
    ``card_supersession`` share: no leaves, no statistics, ``drawOpenSeq``
    present and ``0``. ``supplyTag``'s presence and form are the parser's, for
    every format-6 type; what its value must be is the type's."""
    kind = entry.entry_type
    if entry.leaf_count != 0:
        raise MalformedEntry(
            "a %s commits %s and no card ledger (%s): leafCount must be exactly 0, got %d"
            % (kind, what, rule, entry.leaf_count)
        )
    if entry.tier_stats is None:
        raise MalformedEntry(
            "a %s carries tierStats present and exactly [] (%s); this one carries none, and "
            "absent and null are both refused" % (kind, rule)
        )
    if len(entry.tier_stats) != 0:
        raise MalformedEntry(
            "a %s's tierStats is exactly [] (%s) — it commits no cards — and this one is "
            "populated with %d tier(s)" % (kind, rule, len(entry.tier_stats))
        )
    if entry.draw_open_seq is None:
        raise MalformedEntry(
            "a %s MUST publish drawOpenSeq (§6.2e, %s) and this one does not. §6.3 hashes it "
            "at format 6 on every type, and it is 0 here" % (kind, rule)
        )
    if not _is_int(entry.draw_open_seq) or entry.draw_open_seq != 0:
        raise MalformedEntry(
            "drawOpenSeq on a %s is 0 by the type's own rule (%s), and this one publishes %s"
            % (kind, rule, shown(entry.draw_open_seq))
        )


def _check_supply_roster(entry: Entry) -> None:
    """SPEC §6.2q (1.23) — a roster's entry: its slot is the SHA-256 of its roster
    document, and its ``supplyTag`` is 32 zero bytes: "a roster carries no tag;
    the member is the format's". Whether the document is the one committed, and
    well made, is §6.2f's binding with §6.2q's step 6, made in
    :mod:`verifier.commitment_document` (C11), never here."""
    _check_no_leaf_format_6(entry, "§6.2q", "an edition's numbered supply through its document")
    if entry.supply_tag != ROSTER_SUPPLY_TAG:
        raise MalformedEntry(
            "a supply_roster's supplyTag is exactly 64 '0' characters — 32 zero bytes — "
            "because a roster carries no tag (§6.2q), and this one carries another value"
        )


def _check_card_supersession(entry: Entry) -> None:
    """SPEC §6.2r (1.23) — a supersession's entry, a real one and a cover alike:
    nothing on the entry says which. Its ``merkleRoot`` is a generation commitment
    or 32 random bytes and its ``supplyTag`` a closing tag or 32 random bytes; no
    rule here reads either. Where it stands, its moment, its salt's length and its
    member set are §6.2t's rule 5, asked of a whole run — not of one entry."""
    _check_no_leaf_format_6(
        entry, "§6.2r", "the end of one generation of a slot, or nothing (a cover),"
    )


def _check_pack_commitments(entry: Entry) -> None:
    """SPEC §6.2x (1.32) — the rules of a ``pack_commitments``, at format 4.

    ``leafCount`` is the size of the tree under the slot: a power of two from 256
    to 2^30, and never a number of cards or of packs. Nothing under the root is
    published, so nothing here or anywhere compares the root with anything.
    ``correctsSeq``, ``correctionReason`` and the salt's length are §6.2's, applied
    with every other type that is not a correction."""
    size = entry.leaf_count
    if not MIN_PACK_TREE <= size <= MAX_PACK_TREE or size & (size - 1):
        raise MalformedEntry(
            "leafCount on a pack_commitments is the size of the tree under its root — a power "
            "of two from %d to %d, and never a number of cards or of packs (§6.2x) — and this "
            "one publishes %d" % (MIN_PACK_TREE, MAX_PACK_TREE, size)
        )
    if entry.tier_stats is None:
        raise MalformedEntry(
            "a pack_commitments carries tierStats present and exactly [] (§6.2x); this one "
            "carries none, and absent and null are both refused"
        )
    if len(entry.tier_stats) != 0:
        raise MalformedEntry(
            "a pack_commitments's tierStats is exactly [] (§6.2x) — it commits no cards — and "
            "this one is populated with %d tier(s)" % len(entry.tier_stats)
        )
    if entry.draw_open_seq is None:
        raise MalformedEntry(
            "a pack_commitments MUST publish drawOpenSeq (§6.2e, §6.2x) and this one does not. "
            "§6.3 hashes it, and a verifier requires it rather than supplying the type's 0"
        )
    if not _is_int(entry.draw_open_seq) or entry.draw_open_seq != 0:
        raise MalformedEntry(
            "drawOpenSeq on a pack_commitments is 0 by the type's own rule (§6.2e, §6.2x), and "
            "this one publishes %s" % shown(entry.draw_open_seq)
        )


def _check_listing_draw_open_seq(entry: Entry) -> None:
    """SPEC §6.2e and §6.2n (1.19) — a whole-ledger entry at format 5 publishes
    ``drawOpenSeq``, and it is ``0``: a listing names no draw. Required, as on a
    format-5 ``card_issuance``; format 5 never reads an absent one as its 0."""
    if entry.draw_open_seq is None:
        raise MalformedEntry(
            "a %s at entry format %d MUST publish drawOpenSeq (§6.2e, §6.2n) and this one "
            "does not. §6.3 hashes it, and only a format-4 card_issuance reads an absent one "
            "as its type's 0" % (entry.entry_type, entry.format_version)
        )
    if not _is_int(entry.draw_open_seq) or entry.draw_open_seq != 0:
        raise MalformedEntry(
            "drawOpenSeq on a %s is 0 by the type's own rule (§6.2e, §6.2n) — a listing names "
            "no draw — and this one publishes %s" % (entry.entry_type, shown(entry.draw_open_seq))
        )


def check_coherence(entry: Entry) -> Tuple[str, ...]:
    """SPEC §0.5 steps 1-4 — refuse an incoherent combination rather than
    hashing whatever is handed over.

    Otherwise the correction fields could be bound in a combination that is
    meaningless and the resulting hash would be perfectly valid, which
    reintroduces at the encoder exactly the ambiguity the binding removed.

    **The envelope, the format gate and the type gate run FIRST, here** — in that
    order, and all through :func:`require_implemented_entry`. Everything below
    this point is §6.2 applied to a format and type this build knows. The version
    gate used to live only in :func:`entry_preimage`, so a caller that wanted
    this function's return value without hashing reached §6.2a's rules with an
    entry format this build cannot read, and reported MALFORMED for a record it
    has no opinion about — §0.3's inversion, introduced by the change that fixed
    §0.3's inversion one function along. Caught by the tests that pin the
    taxonomy.

    Returns the sub-checks that could not be run on an entry this build CAN
    otherwise read and hash — see :func:`check_tier_stats`.
    """
    require_implemented_entry(entry, "entry %s" % entry.seq)

    leaf_count = _coherent_int(entry.leaf_count, "leafCount")
    if leaf_count < 0:
        raise MalformedEntry("leafCount must be >= 0, got %d" % leaf_count)
    corrects_seq = _coherent_int(entry.corrects_seq, "correctsSeq")
    if not isinstance(entry.correction_reason, str):
        raise MalformedEntry(
            "correctionReason must be a string (empty on every entry that is not a "
            "correction, never null)"
        )
    # §0 (1.21): the reason enters the preimage as lp(utf8(correctionReason)),
    # exactly as received and never normalised — and a string holding an unpaired
    # surrogate has no UTF-8 encoding at all. JSON can carry one (``"\ud800"``),
    # so this is refused as malformed here rather than left to raise out of
    # :func:`entry_preimage` as a traceback.
    lone = unpaired_surrogate(entry.correction_reason)
    if lone is not None:
        raise MalformedEntry(
            "correctionReason holds an unpaired surrogate (%s), which has no UTF-8 "
            "encoding, so the entry has no preimage (§0, §1 rule 8)" % lone
        )
    try:
        salt_hex = require_bare_hex(entry.salt_hex, "salt")
        require_bare_hash(entry.merkle_root, "merkleRoot")
    except HashFormatError as exc:
        raise MalformedEntry(str(exc)) from exc
    # `formatVersion < 1`, `seq < 1` and the genesis rule are NOT re-checked
    # here: they are the envelope's (§0.4), refused by require_implemented_entry
    # above, and an unreachable copy of a guard reads as coverage while
    # providing none.
    if len(salt_hex) // 2 < MIN_SALT_BYTES:
        raise MalformedEntry(
            "salt is %d bytes; at least %d are required" % (len(salt_hex) // 2, MIN_SALT_BYTES)
        )

    if entry.entry_type == CARD_ISSUANCE:
        _check_card_issuance(entry)
        limits: Tuple[str, ...] = ()
    elif (entry.format_version, entry.entry_type) in LISTING_ENTRY_TYPES:
        _check_listing_draw_open_seq(entry)
        limits = check_tier_stats(entry)
    elif entry.entry_type == DRAW_OPEN:
        _check_draw_open(entry)
        limits = ()
    elif entry.entry_type in DRAW_FOLLOWER_TYPES:
        _check_draw_follower(entry)
        limits = ()
    elif entry.entry_type == SUPPLY_ROSTER:
        _check_supply_roster(entry)
        limits = ()
    elif entry.entry_type == CARD_SUPERSESSION:
        _check_card_supersession(entry)
        limits = ()
    elif entry.entry_type == PACK_COMMITMENTS:
        _check_pack_commitments(entry)
        limits = ()
    else:
        limits = check_tier_stats(entry)

    if entry.entry_type == CORRECTION:
        if corrects_seq < 1:
            raise MalformedEntry("a correction must name correctsSeq >= 1")
        if corrects_seq >= entry.seq:
            raise MalformedEntry(
                "a correction must correct a strictly earlier entry: correctsSeq %d, seq %d"
                % (corrects_seq, entry.seq)
            )
        if entry.correction_reason == "":
            raise MalformedEntry("a correction must carry a non-empty correctionReason")
    else:
        # §6.2: every type this document implements that is not a correction —
        # daily_root, card_issuance, the draw types at format 4, and (1.23) the
        # supply_roster and card_supersession at format 6.
        # "(This bullet named daily_root only, when it was the only other type.)"
        if corrects_seq != 0:
            raise MalformedEntry(
                "a %s must carry correctsSeq 0, got %d" % (entry.entry_type, corrects_seq)
            )
        if entry.correction_reason != "":
            raise MalformedEntry(
                "a %s must carry an empty correctionReason, got %s"
                % (entry.entry_type, shown(entry.correction_reason))
            )

    return limits


def require_implemented_version(format_version: Any, where: str = "entry") -> int:
    """SPEC §0.3 and §0.5 step 2 — read ``formatVersion`` and refuse an
    unimplemented one as a **capability** failure, worded distinctly from an
    integrity failure.

    This is the gate the chain path did not have. It is a separate function
    rather than three lines inside :func:`entry_preimage` so that every caller
    that needs to ask "can this build read this entry at all?" — the chain, a
    proof, the report — asks the same question of the same table.
    """
    if not _is_int(format_version):
        raise MalformedEntry("%s.formatVersion must be an integer" % where)
    if format_version < 1:
        # SPEC 1.3 §0.3 and §6.4: out of range is MALFORMED, not unimplemented.
        # "This build does not implement entry format 0" is a promise that some
        # future build might, and there is no format 0 to implement. Reporting a
        # nonsense version as a capability limit also hides it from C1, so a
        # document carrying `"formatVersion": 0` scored as NOT EXERCISED rather
        # than as the broken record it is.
        raise MalformedEntry(
            "%s.formatVersion is %s; §6.1 numbers entry formats from 1, so this is not a "
            "version this document could ever have carried" % (where, shown(format_version))
        )
    if format_version > MAX_SAFE_INTEGER:
        raise MalformedEntry(
            "%s.formatVersion is %s; §0.4 requires 1 <= formatVersion <= 2^53-1"
            % (where, shown(format_version))
        )
    if format_version not in ENTRY_FORMAT_VERSIONS:
        raise CapabilityError(
            "this build does not implement entry format %d. It implements entry formats %s "
            "(%s). The record may be perfectly intact — this program cannot rebuild its "
            "preimage, so it does not have an opinion on whether the hash reproduces."
            % (
                format_version,
                _and_list(ENTRY_FORMAT_VERSIONS),
                "; ".join(
                    "at format %d, the entry type%s %s"
                    % (
                        version,
                        "" if len(ENTRY_TYPES_BY_FORMAT[version]) == 1 else "s",
                        _and_list([repr(t) for t in ENTRY_TYPES_BY_FORMAT[version]]),
                    )
                    for version in OPEN_ENTRY_FORMATS
                ),
            ),
            where=where,
        )
    return format_version


def require_implemented_entry_type(
    format_version: Any, entry_type: Any, where: str = "entry"
) -> str:
    """SPEC §0.5 step 3 and §6.2c — the type gate, asked only of a format this
    build implements.

    * an ``entryType`` that is not a non-empty string is **malformed**;
    * a type this build implements at the format goes on;
    * a type registered at the format and not implemented here, or — at an OPEN
      format, 4 or 5 — any other type, is a **capability** failure: *"this build
      does not implement entry type T at entry format N"*;
    * at a CLOSED format, a type not registered there is **malformed**: the
      format cannot carry it, and calling it "a type this build does not
      implement" would tell a reader the record may be intact when its own
      format says it cannot be. 1.6 said every other ``entryType`` "is a
      capability failure" at every format, which let a relabelled format-3
      entry turn a hash mismatch into a capability finding.

    Asked of a format this build does not implement it answers nothing: the
    registry belongs to the format. Callers go through
    :func:`require_implemented_entry`, which asks the format first.
    """
    if not _is_int(format_version) or format_version not in ENTRY_FORMAT_VERSIONS:
        raise CapabilityError(
            "%s: entry format %s has no entry-type registry in this build, so its entry "
            "type %s cannot be judged" % (where, shown(format_version), shown(entry_type)),
            where=where,
        )
    if not isinstance(entry_type, str) or entry_type == "":
        raise MalformedEntry(
            "%s.entryType must be a non-empty string naming the entry type, got %s"
            % (where, shown(entry_type))
        )
    if _implemented(format_version, entry_type):
        return entry_type
    implemented = _and_list([repr(t) for t in ENTRY_TYPES_BY_FORMAT[format_version]])
    if _unimplemented_type_is_capability(format_version, entry_type):
        if entry_type in registered_entry_types(format_version):
            standing = (
                "It is registered at that format (§6.2c, byte %d) and this document does "
                "not define what it commits." % ENTRY_TYPE_CODES[entry_type]
            )
        else:
            standing = (
                "It is not registered there, and format %d is open (§6.2c), so a later "
                "revision may register it." % format_version
            )
        raise CapabilityError(
            "this build does not implement entry type %s at entry format %d. %s This build "
            "implements %s at that format. The record may be perfectly intact — this program "
            "does not know that type's rules, its preimage or its leaf format, so it does "
            "not have an opinion on whether the entry is coherent or its hash reproduces."
            % (shown(entry_type), format_version, standing, implemented),
            where=where,
        )
    raise MalformedEntry(_closed_format_refusal(where, format_version, entry_type))


def require_implemented_entry(entry: Entry, where: str = "entry") -> Entry:
    """§0.5's first three questions, in the only order the taxonomy allows: the
    ENVELOPE, then the FORMAT, then the TYPE within it.

    Reversed, a future format whose ``entryType`` is a name this build has never
    heard of is reported against the type — and, one layer up, a parser that
    checks the type first refuses it as a shape defect, which is an integrity
    claim about a record this program merely cannot read. Every caller that asks
    "can this build read this entry at all?" asks it here: the chain, the
    preimage and the proof.
    """
    refusal = entry.refusal if entry.refusal is not None else _envelope_refusal(entry)
    if refusal is not None:
        raise MalformedEntry(refusal)
    require_implemented_version(entry.format_version, where)
    require_implemented_entry_type(entry.format_version, entry.entry_type, where)
    return entry


@dataclass(frozen=True)
class Classification:
    """The class §0.5 gives one entry, and why."""

    #: :data:`SUPPORTED`, :data:`MALFORMED`, :data:`UNSUPPORTED_FORMAT` or
    #: :data:`UNSUPPORTED_TYPE`.
    kind: str
    #: The rule a malformed entry broke, or the capability sentence for an
    #: unsupported one. Empty for a supported entry.
    why: str = ""
    #: The sub-checks that did not run on a supported entry (§6.2a's ordering
    #: rule against an unknown tier name).
    limits: Tuple[str, ...] = ()

    @property
    def supported(self) -> bool:
        return self.kind == SUPPORTED

    @property
    def unsupported(self) -> bool:
        return self.kind in (UNSUPPORTED_FORMAT, UNSUPPORTED_TYPE)


def classify_entry(entry: Entry) -> Classification:
    """SPEC §0.5 steps 1-4, for one element: the first question that fails
    decides its class.

    **Only a SUPPORTED entry's non-envelope members may be used anywhere**
    (§0.4) — in a correction-target check, a salt comparison, a leaf-set binding,
    a proof's step 6 or a holder commitment. Whether its hash reproduces is step
    5's finding, separate from its class.
    """
    try:
        limits = check_coherence(entry)
    except CapabilityError as exc:
        kind = (
            UNSUPPORTED_FORMAT
            if entry.format_version not in ENTRY_FORMAT_VERSIONS
            else UNSUPPORTED_TYPE
        )
        return Classification(kind, exc.message)
    except (MalformedEntry, EntryError) as exc:
        return Classification(MALFORMED, str(exc))
    return Classification(SUPPORTED, "", tuple(limits))


def describe_unsupported(entry: Entry) -> str:
    """Name WHY an entry is unsupported, for a sentence that needs to say it."""
    if entry.unsupported == UNSUPPORTED_TYPE:
        return "entry type %s at entry format %d" % (shown(entry.entry_type), entry.format_version)
    return "entry format %d" % entry.format_version


# ---------------------------------------------------------------------------
# SPEC §6.3 — the preimage
# ---------------------------------------------------------------------------


def entry_preimage(entry: Entry) -> bytes:
    """SPEC §6.3, at the layout the entry's own ``formatVersion`` selects.

        utf8("scorch:entry:v1")     15 bytes, ASCII, NO length prefix
     || prevEntryHash               32 bytes; 32 ZERO bytes at genesis
     || merkleRoot                  32 bytes
     || u64(seq)
     || u64(publishedAt)            integer milliseconds
     || u64(leafCount)
     || u32(formatVersion)
     || u8(entryType)               §6.2c's byte: 0 daily_root, 1 correction, 2 draw_open,
                                    5 card_issuance
     || u64(correctsSeq)            0 on anything but a correction
     || u32(len(utf8(correctionReason))) || utf8(correctionReason)
     || u32(len(salt))              || salt

        --- formatVersion 2, 3, 4 and 5. A v1 entry stops above. ---
     || u32(tierCount)              0 on a card_issuance or a draw_open (tierStats [])
     || for each tier, in the rarity enum's own order:
          u32(len(utf8(tier))) || utf8(tier)
       || u64(cards) || u64(distinctHolders) || u64(topHolderCards)
       || u64(companyCards)         formatVersion 3, 4 and 5; absent at 2

        --- formatVersion 4, 5 and 6 EXACTLY. Formats 1, 2 and 3 stop above. ---
     || u64(drawOpenSeq)            §6.2e; 0 on a card_issuance and a draw_open

        --- formatVersion 6 EXACTLY (1.23). Formats 4 and 5 stop above. ---
     || lp(bytes32(supplyTag))      u32(32) || 32 RAW bytes; §6.2d, §6.2q, §6.2r

    Genesis is 32 zero bytes, not an absent field: every entry hashes over the
    same field widths, so the first entry is not a special case. The domain tag
    carries no length prefix, is not NUL-terminated, and **stays at v1 at every
    format** — it is inside the bytes being hashed, so it can never tell a
    reader which layout to apply, and moving it would change every hash while
    solving nothing (§6.3). The tail is fixed per FORMAT, not per type: every
    format-4 preimage ends with ``u64(drawOpenSeq)``.

    **Format 5 (1.18) is format 4's layout, byte for byte, with ``u32(5)``.**
    What it changes is the leaf its root commits (§0.3, §6.2m), and that is not
    here: this preimage hashes the 32-byte root and nothing behind it, so every
    member it reads is published on the entry and a format-5 entry hash
    reproduces from the walk alone, before its leaf is published or if it never
    is. The version word is what binds the choice of leaf encoder: an entry
    restated as format 4 hashes another preimage.

    **Format 6 (1.23) is format 5's layout with ``u32(6)`` and one
    length-prefixed field after ``drawOpenSeq``: the entry's ``supplyTag``**, 32
    raw bytes decoded from its hex — on every type, a roster's 32 zero bytes
    included. With a 32-byte salt and no tier line the preimage is 204 bytes.

    Raises :class:`~verifier.report.CapabilityError` for a format, or an entry
    type at an open format, that this build does not implement, and never an
    integrity error for either.
    """
    check_coherence(entry)
    prev = GENESIS_PREV if entry.prev_entry_hash is None else bytes.fromhex(
        entry.prev_entry_hash
    )
    reason = entry.correction_reason.encode("utf-8")
    salt = entry.salt
    try:
        preimage = (
            ENTRY_DOMAIN_TAG
            + prev
            + bytes.fromhex(entry.merkle_root)
            + u64(entry.seq, "seq")
            + u64(entry.published_at, "publishedAt")
            + u64(entry.leaf_count, "leafCount")
            + u32(entry.format_version, "formatVersion")
            + u8(ENTRY_TYPE_CODES[entry.entry_type], "entryType")
            + u64(entry.corrects_seq, "correctsSeq")
            # length-prefixed by UTF-8 **byte** length, not character count
            + u32(len(reason), "correctionReason length")
            + reason
            + u32(len(salt), "salt length")
            + salt
        )
        if entry.format_version in TIER_STATS_VERSIONS:
            preimage += _tier_stats_bytes(entry.tier_stats or ())
        if entry.format_version in DRAW_OPEN_SEQ_VERSIONS:
            preimage += u64(entry.draw_open_seq_value, "drawOpenSeq")
        if entry.format_version in SUPPLY_TAG_VERSIONS:
            # §6.3 (1.23): lp(bytes32(supplyTag)) — u32(32) and the 32 RAW bytes,
            # last, on every format-6 type. "A verifier MUST refuse a supplyTag
            # that is not exactly 32 bytes rather than hash one."
            tag = bytes.fromhex(entry.supply_tag or "")
            if len(tag) != 32:
                raise MalformedEntry(
                    "supplyTag is %d bytes; §6.3 hashes exactly 32 at format 6" % len(tag)
                )
            preimage += lp(tag, "supplyTag")
        return preimage
    except HashFormatError as exc:
        raise MalformedEntry(str(exc)) from exc


def _tier_stats_bytes(stats: Sequence[TierStat]) -> bytes:
    """The §6.3 tail that ``formatVersion`` 2, 3, 4 and 5 append.

    The tiers are encoded **in the order the entry published them**, exactly as
    §3.4 requires of leaves, and for the same reason: sorting them here would
    repair an out-of-order document into one that verifies, and §6.2a's ordering
    rule would then have nothing left to protect. The order is checked, and
    refused, in :func:`check_tier_stats` before this runs.
    """
    out = u32(len(stats), "tierCount")
    for stat in stats:
        name = stat.tier.encode("utf-8")
        out += (
            lp(name, "tier")
            + u64(stat.cards, "cards")
            + u64(stat.distinct_holders, "distinctHolders")
            + u64(stat.top_holder_cards, "topHolderCards")
        )
        # §6.2b: formats 3 and 4 append exactly one field per tier. The
        # presence rule lives in check_tier_stats — by the time bytes are being
        # built, a v3 stat HAS company_cards and a v2 stat does not.
        if stat.company_cards is not None:
            out += u64(stat.company_cards, "companyCards")
    return out


def entry_hash(entry: Entry) -> str:
    """``hex(SHA256(entryPreimage))``."""
    return sha256_hex(entry_preimage(entry))


def preimage_label(format_version: int) -> str:
    """How a message names the layout that was applied (§0.3).

    *"This entry does not reproduce under the v2 preimage"* is a different
    sentence from *"this entry does not reproduce"*, and only the first can be
    told apart from a verdict about the record. Every message in this package
    that reports a hash mismatch on an entry goes through here, so there is one
    place to check rather than a habit to remember.
    """
    return "the v%d preimage" % format_version


# ---------------------------------------------------------------------------
# SPEC §6.4 — chain verification
# ---------------------------------------------------------------------------


class Category(str, Enum):
    EMPTY = "empty"
    FRAGMENT = "fragment"
    LINK = "link"
    ORDER = "order"
    CORRECTION = "correction"
    MALFORMED = "malformed"
    HASH = "hash"
    #: An entry format, or an entry type at its format, this build does not
    #: implement (§0.5 steps 2 and 3). Reported as a CAPABILITY failure and never
    #: as evidence about the record. Its own category rather than a note,
    #: because a run that could not read an entry has not verified that entry
    #: and must not be scored as though it had.
    CAPABILITY = "capability"
    #: A check this build could NOT perform on an entry it can otherwise read
    #: and hash. Distinct from CAPABILITY, and the distinction is the whole
    #: point: CAPABILITY means "I could not read this entry at all, so I have
    #: no opinion on its hash"; LIMIT means "I read it, I compared its hash,
    #: and ONE named sub-check did not run." Collapsing the two made this
    #: program decline a comparison whose own message said it could be made —
    #: an unknown rarity tier name aborted the entry hash, and §12's C1 then
    #: explained the skip as "an entry format this build does not implement",
    #: which was false. Found by running the spec's own adversarial corpus.
    LIMIT = "limit"
    #: §6.4's fourth pass: a supported close or snapshot whose
    #: ``drawOpenSeq`` names no element of the run. AVAILABILITY, exactly as
    #: CORRECTION is: the run does not reach back far enough.
    DRAW_OPEN_ABSENT = "draw-open-absent"
    #: §6.4's fourth pass: a draw lifecycle the chain itself breaks —
    #: an "open" that is not a draw_open, a second close or snapshot of one
    #: open, a snapshot before or without its open's close. INTEGRITY.
    DRAW_LIFECYCLE = "draw-lifecycle"

    # GENESIS is gone, and its removal is a finding rather than tidying. It
    # reported "seq 1 cannot name a predecessor" and "claims genesis but seq is
    # not 1" — both of which §6.2 already refuses to HASH, so every such entry
    # drew TWO problems in near-identical words, one GENESIS and one MALFORMED.
    # §6.4 forbids exactly that ("repeating it reports two problems for one
    # defect") and the same commit that wrote §6.2's refusal reintroduced the
    # bug one line above it. Found by review. The refusal stays where §0.4 and
    # §6.2 put it, because a proof document carries its own entry and must be
    # refused there too, where no chain check runs at all.


@dataclass(frozen=True)
class Problem:
    category: Category
    message: str
    seq: Optional[int] = None
    #: The element's position in the run, for one whose ``seq`` is not readable.
    index: Optional[int] = None

    def render(self) -> str:
        if self.seq is not None:
            where = "seq %d: " % self.seq
        elif self.index is not None:
            where = "element %d of the run: " % (self.index + 1)
        else:
            where = ""
        return where + self.message


@dataclass(frozen=True)
class NotRun:
    """SPEC §6.4 — a comparison that could not run, and why. Stated, never
    scored: "neither a pass nor a failure" (§6.4)."""

    #: "genesis", "sequence", "link" or "order".
    comparison: str
    #: The element the comparison belongs to (the later one of a pair).
    index: int
    seq: Optional[int]
    message: str

    def render(self) -> str:
        return self.message


@dataclass
class ChainVerdict:
    ok: bool
    problems: List[Problem]
    checked: int = 0
    hashes_reproduced: int = 0
    #: SPEC §0.5's class of every element of the run, in run order.
    classes: List[str] = field(default_factory=list)
    #: SPEC §6.4's ``notRun``: comparisons that could not run, naming the member
    #: that stopped them. Part of the result; never a problem and never a pass.
    not_run: List[NotRun] = field(default_factory=list)
    hashes_mismatched: int = 0

    def of(self, *categories: Category) -> List[Problem]:
        return [p for p in self.problems if p.category in categories]

    def count(self, kind: str) -> int:
        """How many elements of the run have the class ``kind``."""
        return sum(1 for c in self.classes if c == kind)


def verify_chain(entries: Sequence[Entry]) -> ChainVerdict:
    """SPEC §6.4. Takes a run ordered by ascending ``seq`` — every element of
    §9.1's ``entries``, as received, refused ones included.

    Collects **every** problem, not just the first: a reader fixing one at a time
    learns nothing about whether the rest of the chain is sound.

    Three passes, transcribed from §6.4's algorithm:

    1. **Classify every element** (§0.5). A malformed element is ONE problem; an
       unsupported one is ONE capability finding; a supported one has its hash
       recomputed under its format's layout. **Nothing is removed from the
       run**: an element keeps its position whatever its class.
    2. **Position, link and order over every element**, from envelope members
       only. A comparison runs only when every member it reads is readable on
       both sides; otherwise it is listed in :attr:`ChainVerdict.not_run`,
       naming the member, and is NOT a problem.
    3. **A correction's target**, for SUPPORTED corrections only — only there
       does ``correctsSeq`` mean what §6.2 says — sought among every element
       with a readable ``seq``, malformed and unsupported ones included,
       because they are in the log.

    Three behaviours are counter-intuitive and all deliberate:

    * An empty run is ``ok: false``. ``ok`` means "I checked this and it holds",
      and over zero entries nothing holds.
    * A run that does not begin at ``seq == 1`` is ``ok: false`` and is reported
      as a **fragment** rather than as corruption. **The verifier continues and
      reports every other finding**, so the fragment note must be worded so it
      cannot be read as a verdict about the rest. (1.0 justified this by saying
      the check fires "before a single hash has been recomputed", which
      describes an early return this algorithm does not perform — and an
      implementer who wrote that early return would lose every later finding.
      This docstring carried that wrong justification until SPEC 1.2.)
    * Equal ``publishedAt`` between neighbours is permitted; only strictly
      backwards is a problem. A backfill can legitimately land several entries in
      one millisecond, and a public verifier crying tampering over a legitimate
      seed is worse than not catching an implausible clock.

    ``ok`` is stricter than §6.4's own: it is false whenever ANY problem was
    recorded, the capability ones included, because §6.4 says a run with an
    unsupported entry MUST NOT be reported as verified.
    """
    problems: List[Problem] = []
    not_run: List[NotRun] = []
    classes: List[str] = []

    if len(entries) == 0:
        return ChainVerdict(
            ok=False,
            problems=[Problem(Category.EMPTY, "nothing was verified")],
        )

    def seq_of(entry: Entry) -> Optional[int]:
        return entry.seq if member_readable(entry, "seq") else None

    # -- pass 1: classify every element (§0.5); nothing leaves the run ---------
    reproduced = 0
    mismatched = 0
    for index, entry in enumerate(entries):
        verdict = classify_entry(entry)
        classes.append(verdict.kind)
        seq = seq_of(entry)
        if verdict.kind == MALFORMED:
            # ONE problem for the element, whatever else is wrong with it.
            problems.append(Problem(Category.MALFORMED, "malformed: %s" % verdict.why, seq, index))
            continue
        if verdict.unsupported:
            # §0.3's central rule: an entry this build cannot read is "I cannot
            # read this", never "this record is inconsistent". Applying the v1
            # layout to a v2 entry and reporting the mismatch is how an honest
            # chain gets called forged.
            problems.append(Problem(Category.CAPABILITY, verdict.why, seq, index))
            continue
        for limit in verdict.limits:
            problems.append(Problem(Category.LIMIT, limit, seq, index))
        try:
            recomputed = entry_hash(entry)
        except (MalformedEntry, EntryError) as exc:  # pragma: no cover - classified above
            problems.append(Problem(Category.MALFORMED, "malformed: %s" % exc, seq, index))
            classes[-1] = MALFORMED
            continue
        if recomputed != entry.entry_hash:
            mismatched += 1
            problems.append(
                Problem(
                    Category.HASH,
                    # §0.3: a verdict that does not say which encoder produced
                    # it cannot be distinguished from a verdict about the record.
                    "hash does not reproduce under %s: recomputed %s, published %s"
                    % (preimage_label(entry.format_version), recomputed, entry.entry_hash),
                    seq,
                    index,
                )
            )
        else:
            reproduced += 1

    # -- pass 2: position, link and order over EVERY element, envelope only ----
    for index, entry in enumerate(entries):
        seq = seq_of(entry)
        if index == 0:
            # §6.4's algorithm, transcribed: `if e.seq != 1: problem(...)`. That
            # is the WHOLE first-element check, and it used to be three branches.
            # The other two duplicated §6.2's null-iff-seq-1 refusal in different
            # words, so a `seq 1` entry naming a predecessor produced two
            # problems for one defect and — worse — a `seq 7` entry with a null
            # predecessor was reported as a genesis claim INSTEAD of as the
            # fragment it also is. One defect, one problem.
            if seq is None:
                not_run.append(
                    NotRun(
                        "genesis",
                        index,
                        None,
                        "whether the run begins at seq 1 was not determined: the first "
                        "element's seq is not readable",
                    )
                )
            elif seq != 1:
                problems.append(
                    Problem(
                        Category.FRAGMENT,
                        "not a chain from genesis - this run begins at seq %d, so it is a "
                        "fragment. Verifying a suffix says nothing about the head it "
                        "descends from." % seq,
                        seq,
                        index,
                    )
                )
            continue

        previous = entries[index - 1]
        here = element_label(entry, index)
        there = element_label(previous, index - 1)

        previous_seq = seq_of(previous)
        if seq is not None and previous_seq is not None:
            if seq != previous_seq + 1:
                problems.append(
                    Problem(
                        Category.LINK,
                        "sequence gap: %d follows %d" % (seq, previous_seq),
                        seq,
                        index,
                    )
                )
        else:
            not_run.append(
                NotRun(
                    "sequence",
                    index,
                    seq,
                    "the sequence comparison of %s against %s did not run: %s seq is not "
                    "readable" % (here, there, "its" if seq is None else "the predecessor's"),
                )
            )

        if member_readable(entry, "prevEntryHash") and member_readable(previous, "entryHash"):
            # Compared AS PUBLISHED (§6.5): a link points at the stored hash, so
            # an entry whose own hash this build cannot recompute — unsupported,
            # or refused — is still a link target.
            if entry.prev_entry_hash != previous.entry_hash:
                problems.append(
                    Problem(
                        Category.LINK,
                        "link mismatch: prevEntryHash %s does not equal the stored "
                        "entryHash %s of %s"
                        % (
                            "null" if entry.prev_entry_hash is None else entry.prev_entry_hash,
                            previous.entry_hash,
                            there,
                        ),
                        seq,
                        index,
                    )
                )
        else:
            not_run.append(
                NotRun(
                    "link",
                    index,
                    seq,
                    "the link comparison of %s against %s did not run: %s"
                    % (
                        here,
                        there,
                        "its prevEntryHash is not readable"
                        if not member_readable(entry, "prevEntryHash")
                        else "the predecessor's entryHash is not readable",
                    ),
                )
            )

        if member_readable(entry, "publishedAt") and member_readable(previous, "publishedAt"):
            if entry.published_at < previous.published_at:
                problems.append(
                    Problem(
                        Category.ORDER,
                        "publishedAt %d precedes its predecessor's %d"
                        % (entry.published_at, previous.published_at),
                        seq,
                        index,
                    )
                )
        else:
            not_run.append(
                NotRun(
                    "order",
                    index,
                    seq,
                    "the publishedAt ordering comparison of %s against %s did not run: %s"
                    % (
                        here,
                        there,
                        "its publishedAt is not readable"
                        if not member_readable(entry, "publishedAt")
                        else "the predecessor's publishedAt is not readable",
                    ),
                )
            )

    # -- pass 3: a correction's target, for SUPPORTED corrections only ----------
    readable_seqs = {seq_of(entry) for entry in entries} - {None}
    for index, (entry, kind) in enumerate(zip(entries, classes)):
        if kind != SUPPORTED or entry.entry_type != CORRECTION:
            continue
        if entry.corrects_seq not in readable_seqs:
            problems.append(
                Problem(
                    Category.CORRECTION,
                    "corrects entry %d, which is not in this log" % entry.corrects_seq,
                    entry.seq,
                    index,
                )
            )
        # No `elif target.seq >= entry.seq` here, deliberately. §6.2 already
        # refuses to HASH a correction naming a later-or-equal seq, so such an
        # entry arrives as MALFORMED in pass 1 — and reporting it here as well
        # gave two problems for one defect, which §6.4 forbids in terms and §6.5
        # builds a whole rule on. Found by review.
        #
        # The finding above is CORRECTION and is reported as an AVAILABILITY
        # failure, not an integrity one: "corrects seq N, which is not in this
        # log" is the same fact as FRAGMENT — the reader was handed a window
        # that does not reach back far enough. See
        # __main__._AVAILABILITY_CATEGORIES, which has a test now.

    # -- pass 4: a close's or a snapshot's open, and the lifecycle -----
    _draw_lifecycle(entries, classes, seq_of, problems, not_run)

    return ChainVerdict(
        ok=len(problems) == 0,
        problems=problems,
        checked=len(entries),
        hashes_reproduced=reproduced,
        classes=classes,
        not_run=not_run,
        hashes_mismatched=mismatched,
    )


def _draw_lifecycle(
    entries: Sequence[Entry],
    classes: Sequence[str],
    seq_of,
    problems: List[Problem],
    not_run: List[NotRun],
) -> None:
    """SPEC §6.4's fourth pass — read from the chain alone, for SUPPORTED
    closes, snapshots, voids and (1.20) reschedules only: only there does ``drawOpenSeq`` mean what
    §6.2h says, and §6.2h has already refused 0 and anything at or above the
    entry's own ``seq``, so nothing here repeats that.

    1. The ``seq`` named must be in the run (else AVAILABILITY, as a
       correction's target), readable as an entry this build supports (else
       NOT RUN), and a ``draw_open`` (else INTEGRITY).
    2. Per open: one close, one snapshot and one void at most — each one after
       the first is one problem — the first snapshot after the first close, and
       (§6.2k) the first void after the first snapshot; a snapshot with no close
       between it and its open, or a void with no snapshot, is a problem only
       when every element between them is supported, because an unreadable one
       may be the missing entry.
    3. (1.20, §6.2o) A reschedule follows its open's snapshot by the void's rule,
       any number of them is never a problem, and a void and a reschedule never
       share an open: whichever came second is one problem, at the void when it
       follows the first reschedule, else at the first reschedule.

    What it does NOT ask: whether an open has a close, a snapshot or a void at
    all — a promotion still open has none — anything about instants, or
    anything a document says. Which snapshot a void names, and which round, are
    in its document, and :mod:`verifier.void_references` asks them (C13); which
    round a reschedule supersedes, :mod:`verifier.reschedule_references` (C15)."""
    position = {}
    for index, entry in enumerate(entries):
        seq = seq_of(entry)
        if seq is not None:
            position.setdefault(seq, index)

    followers: Dict[int, Dict[str, List[int]]] = {}
    for index, (entry, kind) in enumerate(zip(entries, classes)):
        if kind != SUPPORTED or entry.entry_type not in DRAW_FOLLOWER_TYPES:
            continue
        target = position.get(entry.draw_open_seq)
        if target is None:
            problems.append(
                Problem(
                    Category.DRAW_OPEN_ABSENT,
                    "%s follows entry %d, which is not in this log: the open it belongs to "
                    "(§6.2h, §6.4) could not be read" % (entry.entry_type, entry.draw_open_seq),
                    entry.seq,
                    index,
                )
            )
            continue
        if classes[target] != SUPPORTED:
            not_run.append(
                NotRun(
                    "draw",
                    index,
                    entry.seq,
                    "whether entry %d, which %s %d names as its open, is a draw_open was not "
                    "determined: that element was %s"
                    % (
                        entry.draw_open_seq,
                        "the " + entry.entry_type + " at seq",
                        entry.seq,
                        "refused as malformed" if classes[target] == MALFORMED
                        else "of a format or type this build does not implement",
                    ),
                )
            )
            continue
        opened = entries[target]
        if opened.entry_type != DRAW_OPEN:
            problems.append(
                Problem(
                    Category.DRAW_LIFECYCLE,
                    "%s follows entry %d, which is a %s, not a draw_open (§6.2h, §6.4)"
                    % (entry.entry_type, entry.draw_open_seq, opened.entry_type),
                    entry.seq,
                    index,
                )
            )
            continue
        followers.setdefault(target, {kind: [] for kind in DRAW_FOLLOWER_TYPES})[
            entry.entry_type
        ].append(index)

    for target, named in sorted(followers.items()):
        open_seq = entries[target].seq
        for kind_name, word, rule in (
            (DRAW_DIGITAL_CLOSE, "close", "§6.2h"),
            (DRAW_SNAPSHOT, "snapshot", "§6.2i"),
            (DRAW_VOID, "void", "§6.2k"),
            # No row for DRAW_RESCHEDULE, deliberately: §6.2o sets no cap, and a
            # second, third or later reschedule of one open is never a problem.
        ):
            first = named[kind_name][:1]
            for index in named[kind_name][1:]:
                problems.append(
                    Problem(
                        Category.DRAW_LIFECYCLE,
                        "a second %s of the open at seq %d — the first is seq %d. An open has "
                        "one %s (%s, §6.4), and a second is a restatement"
                        % (kind_name, open_seq, entries[first[0]].seq, word, rule),
                        entries[index].seq,
                        index,
                    )
                )
        # The same rule twice, one step apart: a snapshot follows its open's
        # close, and (§6.2k) a void follows its open's snapshot.
        _follows(
            entries, classes, target, named[DRAW_SNAPSHOT], named[DRAW_DIGITAL_CLOSE],
            "snapshot", "close",
            "A snapshot freezes the entry set after the close and the mail intake (§6.2i, §6.4)",
            problems, not_run,
        )
        _follows(
            entries, classes, target, named[DRAW_VOID], named[DRAW_SNAPSHOT],
            "void", "snapshot",
            "A void is of a committed promotion: it follows the snapshot it voids (§6.2k, §6.4)",
            problems, not_run,
        )
        # 1.20, §6.2o: the void's rule, for the first reschedule.
        _follows(
            entries, classes, target, named[DRAW_RESCHEDULE], named[DRAW_SNAPSHOT],
            "reschedule", "snapshot",
            "A reschedule supersedes a round a snapshot committed: it follows its open's "
            "snapshot (§6.2o, §6.4)",
            problems, not_run,
        )
        # 1.20, §6.2o: a void and a reschedule never share an open. One problem,
        # at whichever came second.
        voided, rescheduled = named[DRAW_VOID][:1], named[DRAW_RESCHEDULE][:1]
        if voided and rescheduled:
            void_index, reschedule_index = voided[0], rescheduled[0]
            if void_index > reschedule_index:
                problems.append(
                    Problem(
                        Category.DRAW_LIFECYCLE,
                        "a draw_void of the open at seq %d after its draw_reschedule at seq %d. "
                        "A void is never written once a round of its promotion is superseded "
                        "(§6.2o, §6.4)" % (open_seq, entries[reschedule_index].seq),
                        entries[void_index].seq,
                        void_index,
                    )
                )
            else:
                problems.append(
                    Problem(
                        Category.DRAW_LIFECYCLE,
                        "a draw_reschedule of the open at seq %d after its draw_void at seq %d. "
                        "A voided promotion is never drawn, so it has no round to replace "
                        "(§6.2k, §6.2o, §6.4)" % (open_seq, entries[void_index].seq),
                        entries[reschedule_index].seq,
                        reschedule_index,
                    )
                )


def _follows(
    entries: Sequence[Entry],
    classes: Sequence[str],
    target: int,
    later: List[int],
    earlier: List[int],
    later_word: str,
    earlier_word: str,
    why: str,
    problems: List[Problem],
    not_run: List[NotRun],
) -> None:
    """One lifecycle order rule of §6.4's fourth pass, for the open at index
    ``target``: its FIRST ``later`` entry follows its FIRST ``earlier`` one.

    An ``earlier`` entry after it is one problem, at the ``later`` entry. None at
    all is one problem only when the run from the open to it is contiguous and
    every element between them is supported — a withheld one in a sequence gap
    is the gap's one problem (pass 2), and an unreadable one may be the missing
    entry, so either is NOT RUN, listed."""
    if not later:
        return
    open_seq = entries[target].seq
    index = later[0]
    entry = entries[index]
    if earlier:
        if earlier[0] > index:
            problems.append(
                Problem(
                    Category.DRAW_LIFECYCLE,
                    "the %s of the open at seq %d comes before its %s at seq %d. %s"
                    % (later_word, open_seq, earlier_word, entries[earlier[0]].seq, why),
                    entry.seq,
                    index,
                )
            )
        return
    between = classes[target + 1 : index]
    contiguous = entry.seq - open_seq == index - target
    if contiguous and all(kind == SUPPORTED for kind in between):
        problems.append(
            Problem(
                Category.DRAW_LIFECYCLE,
                "the %s of the open at seq %d has no %s of that open before it, and every entry "
                "between them was read. %s" % (later_word, open_seq, earlier_word, why),
                entry.seq,
                index,
            )
        )
    else:
        not_run.append(
            NotRun(
                "draw",
                index,
                entry.seq,
                "whether the %s at seq %d follows a %s of the open at seq %d was not "
                "determined: %s, and the %s may be there"
                % (
                    later_word,
                    entry.seq,
                    earlier_word,
                    open_seq,
                    "the run between them is not contiguous" if not contiguous
                    else "an element between them could not be read",
                    earlier_word,
                ),
            )
        )


#: SPEC §9.1 and §0.3 — ``entriesFormatVersion``. Version 1 is the SINGLE
#: document (1.1–1.15): the whole run, read whole, here. Version 2 is a PAGE of
#: 1.16's walk, read by ``entries_pages`` and never here — a page is one part of
#: a run, and what a completed walk obtained reaches this module as an
#: :class:`EntriesRun`, which no document can be.
ENTRIES_FORMAT_VERSION = 1
PAGED_ENTRIES_FORMAT_VERSION = 2
ENTRIES_FORMAT_VERSIONS = (ENTRIES_FORMAT_VERSION, PAGED_ENTRIES_FORMAT_VERSION)


@dataclass(frozen=True)
class EntriesRun:
    """SPEC §9.1 (1.16) — the run a COMPLETED walk obtained: every element of
    every page, in the walk's order, as received.

    The walk has already held every page to §9.1's seven rules, so these are
    exactly the entries at ``seq`` 1 through ``head_seq`` of the head its first
    page pinned — and nothing else about any element has been read. What each
    element IS, is §0.5's question, asked by :func:`parse_entries` and
    :func:`verify_chain` exactly as they ask it of a 1.15 document. A Python
    object and not a JSON shape, so nothing read from a file or a socket can
    present itself as a completed walk."""

    head_seq: int
    elements: Tuple[Any, ...]
    pages: int


def _published_leaf_nonce(element: Any, entry: Entry, where: str) -> Optional[str]:
    """SPEC §6.2m (1.18) — a format-5 ``card_issuance`` served in §9.1's run WITH
    a member named ``leafNonce``: the refusal that makes the element MALFORMED
    (§0.5 step 4, integrity), or ``None``.

    **The nonce on the public entry is the one member whose presence defeats
    the property its format exists for, so it is forbidden, not ignored.** A
    format-5 ``card_issuance`` is served in full from the moment it is written,
    and its root is the hash of a leaf that ends with that nonce: published on
    the entry, the nonce lets anyone holding a candidate card — its holder above
    all — test it against the root before the issuance's disclosure opens.
    §6.1's general rule — a member a format does not
    define is not read and is not grounds for refusal — keeps holding for every
    other member; this one §6.2m forbids by name, as §6.2 refuses ``tierStats``
    where it does not belong although the arithmetic would hold there too. The
    member's VALUE is never read: right, wrong or not even hex, publishing the
    field at all is the defect. The element keeps its place in the run (§6.4).

    Asked of the element only when the parser read it as a ``card_issuance`` at
    an entry format whose leaf ends with a nonce (§0.3) — a member of that name
    on an entry this build cannot read is not a nonce it can name, and on a
    format-4 issuance, whose leaf has none, it is §6.1's unread member. Asked of
    §9.1's run only: §8's proof is served only once the issuance's disclosure
    opens, and carries the nonce in its own leaf."""
    if not isinstance(element, dict) or "leafNonce" not in element:
        return None
    if leaf_format_for(entry.format_version, entry.entry_type) not in NONCE_LEAF_FORMATS:
        return None
    return (
        "%s, entry %d — a %s at entry format %d, whose leaf ends with a nonce (§3.2) — "
        "carries a member named leafNonce, which §6.2m forbids on the entry: a format-%d entry "
        "never publishes its leaf's nonce, which is disclosed only in the issuance's leaf set "
        "and proof once its disclosure opens. Served here, it lets anyone holding a candidate "
        "card — its holder above all — test it against the entry's root before then, which is "
        "the guessing the format exists to prevent. Malformed "
        "whatever the member's value: publishing the field at all is the defect."
        % (where, entry.seq, entry.entry_type, entry.format_version, entry.format_version)
    )


def parse_entries(payload: Any, where: str = "entries") -> Tuple[List[Entry], List[str], List[str]]:
    """Read the §9.1 run. Returns (entries, refusals, notes).

    ``payload`` is an :class:`EntriesRun` — what a completed walk of 1.16's
    pages obtained (``entries_pages``) — or the single document, in either shape
    it was ever served in.

    ``entries`` is **every element of the run, in order** — an element the
    parser refused is kept in its place by :func:`retain_refused`, carrying its
    readable envelope and the refusal, and is reported ONCE, by
    :func:`verify_chain`. ``refusals`` repeats the refusal sentences for a
    caller that wants them; reporting them as well as the chain's own finding
    would be two problems for one defect. (Until 1.7 a refused element was
    removed from ``entries``, which is how one malformed entry became three findings: §6.4.)

    **Both the 1.1 envelope and the 1.0 bare array are accepted**, and the
    difference between them is a note, never a refusal. Version 1.1 of this
    package demanded a bare list and raised `EntryError` — an INTEGRITY error —
    for the envelope, which is the shape §9.1 actually specifies. A conforming
    publisher would have been told its log was forged, on the strength of this
    verifier being out of date. That is §0.3's worst outcome reached from the
    one document the specification marks REQUIRED, and it is why the version
    fork below is a capability question and the shape fork is a note.
    """
    notes: List[str] = []

    if isinstance(payload, EntriesRun):
        # SPEC §9.1 (1.16): a completed walk. Its pages were held to §9.1 by the
        # walk — contiguous from seq 1 to the head it pinned — and nothing about
        # any element was read but its seq, so everything below is asked of the
        # run exactly as it is asked of a single document's `entries`.
        elements = list(payload.elements)
    elif isinstance(payload, dict):
        declared = payload.get("entriesFormatVersion")
        if not isinstance(declared, int) or isinstance(declared, bool):
            raise EntryError(
                "%s is an object, so it is the §9.1 envelope, and its entriesFormatVersion is "
                "missing or is not an integer" % where,
            )
        if declared == PAGED_ENTRIES_FORMAT_VERSION:
            # Not a capability question — version 2 is implemented, by the walk —
            # and not the whole run: a page is one part of a walk, and only a
            # walk that reached its head is a run (§9.1). The loaders hand a page
            # to the walk and never here.
            raise EntryError(
                "%s is a page of §9.1's walk (entriesFormatVersion 2), not the single entries "
                "document: a page is read only as one step of a walk, and the entries before "
                "and after it are not in it" % where,
            )
        if declared != ENTRIES_FORMAT_VERSION:
            # Capability, not integrity: the record may be perfectly intact and
            # this deployment simply predates the format.
            raise CapabilityError(
                "%s declares entriesFormatVersion %s and this verifier implements %s. The "
                "record may be perfectly intact; this program cannot read this envelope."
                % (where, shown(declared), " and ".join(str(v) for v in ENTRIES_FORMAT_VERSIONS)),
                where=where,
            )
        elements = payload.get("entries")
        if not isinstance(elements, list):
            raise EntryError("%s envelope must carry an `entries` array" % where)
        declared_count = payload.get("count")
        if isinstance(declared_count, int) and not isinstance(declared_count, bool):
            if declared_count != len(elements):
                # The only truncation signal the format has, so it is a finding
                # rather than a note.
                raise EntryError(
                    "%s declares count %s and carries %d entries"
                    % (where, shown(declared_count), len(elements)),
                )
        else:
            notes.append(
                "%s carries no integer `count`, so the one truncation signal §9.1 provides "
                "could not be checked" % where
            )
    elif isinstance(payload, list):
        elements = payload
        notes.append(
            "%s is a bare JSON array. SPEC §9.1 specifies a walk of pages (entriesFormatVersion "
            "2) and, before 1.16, an envelope carrying entriesFormatVersion, count and entries; "
            "a bare array is the pre-1.1 shape and is accepted here. This is a note about the "
            "PUBLISHER's conformance, not a fault in "
            "the record — and it means `count` was unavailable, so nothing here would notice a "
            "truncated response." % where
        )
    else:
        raise EntryError(
            "%s must be a completed §9.1 walk, the §9.1 envelope object or a JSON array of "
            "entries, got %s" % (where, type(payload).__name__),
        )

    entries: List[Entry] = []
    refusals: List[str] = []
    for index, element in enumerate(elements):
        at = "%s[%d]" % (where, index)
        try:
            entries.append(parse_entry(element, at))
        except EntryError as exc:
            refusals.append(str(exc))
            entries.append(retain_refused(element, at, str(exc)))
            continue
        # §6.2m: a leaf's nonce served on its format-5 entry is malformed (§0.5
        # step 4), and the element keeps its place in the run like any refused one.
        leaked = _published_leaf_nonce(element, entries[-1], at)
        if leaked is not None:
            refusals.append(leaked)
            entries[-1] = retain_refused(element, at, leaked)

    # §6.4: the run MUST already be ascending, and a verifier MUST NOT sort it.
    # Reported distinctly from a sequence gap, because "served out of order" and
    # "an entry is missing" are different facts about the publisher. Asked of
    # every READABLE seq, in order; an element whose seq is not readable has no
    # place in the order to be out of.
    seqs = [entry.seq for entry in entries if member_readable(entry, "seq")]
    if any(seqs[i] < seqs[i - 1] for i in range(1, len(seqs))):
        raise EntryError(
            "%s is not in ascending seq order. §6.4 requires the run to arrive ordered and "
            "forbids a verifier from sorting it: sorting would turn a truncated or interleaved "
            "response into a clean report." % where,
        )

    return entries, refusals, notes
