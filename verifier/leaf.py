"""SPEC §3 — the leaf: its fields, its canonical bytes, its order, duplicates.

A leaf is one card as the log commits to it. No holder identity is ever
published; ``holderCommitment`` (§4) is the only holder-derived value.

The encoder refuses rather than coerces. That is not fastidiousness: a hash that
is one byte short still encodes, still produces a root, and the difference
surfaces later as an honest log that appears not to reproduce.

**Leaf format 4 (since 1.18) is leaf format 3's bytes and one field more: the
issuance's ``leafNonce``**, 32 bytes the publisher draws fresh and at random for
one ``card_issuance`` at entry format 5 (§6.2m), encoded last as
``lp(bytes32(leafNonce))``. It is what makes that entry's root — published the
moment the card is issued — the hash of something nobody outside can enumerate:
without the nonce, a candidate card cannot be tested against the root at all.
It is published in the leaf set and the proof,
and nowhere else, once the issuance's disclosure opens.

**Leaf format 5 (since 1.19) is the privacy-cohorted listing's leaf (§6.2n):
five values and no ``issuedAt``** — ``editionId``, ``serialNo``, the two content
hashes and ``holderCommitment``. It is what a whole-ledger entry at entry format
5 commits. The instant the card's holding began is not in it, because one
issuing transaction stamps every card of a pack with one instant, and a public
instant shared by a pack's cards would show which cards came from one pack.
A leaf-format-5 leaf object that carries ``issuedAt`` is **malformed**: the
member is the defect, whatever its value (§3.1, §7.2).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .canonical_json import MAX_SAFE_INTEGER
from .display import shown, shown_list
from .hashes import (
    HashFormatError,
    hash_to_bytes32,
    lp,
    normalize_content_hash,
    require_bare_hash,
    u32,
    u64,
)

#: SPEC §3.1 — canonical lowercase UUID, and nothing else. ``\Z``, not ``$``,
#: which would also match before a trailing line feed.
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)

#: The six published fields of a leaf at leaf formats 1, 2 and 3, in the key
#: order §7.1 shows them in.
LEAF_FIELDS = (
    "artworkContentHash",
    "editionId",
    "holderCommitment",
    "issuedAt",
    "metadataContentHash",
    "serialNo",
)

#: SPEC §3.1 (1.18) — the member a leaf-format-4 leaf carries beside the six,
#: and the only one: the issuance's leaf nonce (§6.2m).
LEAF_NONCE_FIELD = "leafNonce"

#: SPEC §3.2 — the leaf formats whose leaf ends with ``lp(bytes32(leafNonce))``.
#: Named as a set, as every per-format rule in this package is, so a later leaf
#: format joins it by a sentence of the specification and never by being
#: greater than 3.
NONCE_LEAF_FORMATS = (4,)

#: SPEC §3.1 and §3.2 (1.19) — the leaf formats whose leaf carries NO ``issuedAt``:
#: the privacy-cohorted listing's leaf, committed by a whole-ledger entry at entry
#: format 5 (§6.2n). Named as a set, like :data:`NONCE_LEAF_FORMATS`.
LISTING_LEAF_FORMATS = (5,)

#: The member a listing leaf MUST NOT carry. Every other member a leaf format
#: does not define stays a note (it cannot change the root); this one is
#: refused, because publishing it is the correlation the format removes.
ISSUED_AT_FIELD = "issuedAt"

#: The five published fields of a leaf at leaf format 5, in SCJ key order.
LISTING_LEAF_FIELDS = tuple(f for f in LEAF_FIELDS if f != ISSUED_AT_FIELD)

#: The seven published fields of a leaf at leaf format 4, in SCJ key order —
#: ``leafNonce`` sorts between ``issuedAt`` and ``metadataContentHash`` (§1).
LEAF_FIELDS_WITH_NONCE = tuple(sorted(LEAF_FIELDS + (LEAF_NONCE_FIELD,)))

#: The LEAF formats this verifier implements (§0.3's "leaf format" row) — a
#: different axis from the entry format since 1.7: a format-4 card_issuance
#: commits a leaf the format-3 encoder produced, and a format-5 one (1.18) a leaf
#: the format-4 encoder produced, which carries the issuance's nonce. Which leaf
#: format an entry's leaves use is read from §0.3's table
#: (``chain.leaf_format_for``) and never assumed equal to the entry format.
#:
#: §3.2 gives ONE encoder parameterised by the leaf format, and §1.2 changes
#: nothing inside it at version 2 — so a v2 leaf is the same seven fields with
#: ``u32(2)`` in front. What version 2 does change is the entry preimage (§6.3)
#: and the derivation of ``holderCommitment`` (§4), neither of which is here.
#: Version 4 is the first since 1 to change the leaf's own bytes: one field more,
#: last (:data:`NONCE_LEAF_FORMATS`).
#:
#: A leaf format outside this tuple is a CAPABILITY failure where a document
#: declares it and nothing binds it yet (§7.2), never an integrity one.
#: Version 5 (1.19) is the second: one field fewer, ``issuedAt`` gone
#: (:data:`LISTING_LEAF_FORMATS`).
LEAF_FORMAT_VERSIONS = (1, 2, 3, 4, 5)

#: The version a caller gets when it does not name one. Kept only for the
#: encoder's default argument; every reader in this package passes the version
#: it read from the document.
LEAF_FORMAT_VERSION = 1


class LeafError(ValueError):
    """A leaf is not in the shape §3 defines. Always names the field."""


def require_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise LeafError("%s must be a string, got %s" % (field, type(value).__name__))
    if not UUID_RE.match(value):
        if UUID_RE.match(value.lower()):
            raise LeafError(
                "%s is not a canonical lowercase UUID; uppercase is invalid input and "
                "is rejected rather than normalised (§0, §3.1): %s" % (field, shown(value))
            )
        raise LeafError("%s is not a canonical lowercase UUID: %s" % (field, shown(value)))
    return value


def require_non_negative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        # A JSON string, a float, or true would each coerce to something in a
        # lenient reader and produce a root that does not match (§7.2).
        raise LeafError(
            "%s must be an integer, got %s %s" % (field, type(value).__name__, shown(value))
        )
    if value < 0:
        raise LeafError("%s must not be negative: %s" % (field, shown(value)))
    return value


def require_published_integer(value: Any, field: str) -> int:
    """§3.1's range for ``serialNo`` and ``issuedAt``, ``0 <= n <= 2^53-1``,
    applied on READ as §1 requires: a value outside it is a malformed document,
    refused "before using it".

    Only the encoder's u64 refusal stood here, so an in-u64 value beyond 2^53-1
    was hashed into a root that cannot match — a JavaScript reader receives a
    different number — and one beyond u64 reached :func:`encode_leaf` after
    parsing and escaped as a ``LeafError`` traceback.
    """
    number = require_non_negative_int(value, field)
    if number > MAX_SAFE_INTEGER:
        raise LeafError(
            "%s is %s; §3.1 requires 0 <= n <= 2^53-1, and §1 refuses a value outside "
            "that range as malformed before it is used" % (field, shown(number))
        )
    return number


@dataclass(frozen=True)
class Leaf:
    """One card. Hashes are held in **bare** lowercase hex, 64 characters."""

    edition_id: str
    serial_no: int
    #: ``None`` on a leaf read at a listing leaf format (:data:`LISTING_LEAF_FORMATS`,
    #: 1.19), which has no ``issuedAt``; an integer at every other leaf format.
    issued_at: Optional[int]
    artwork_content_hash: str
    metadata_content_hash: str
    holder_commitment: str
    #: SPEC §3.1 (1.18) — the issuance's 32-byte nonce, bare lowercase hex, on a
    #: leaf read at a leaf format that carries one (:data:`NONCE_LEAF_FORMATS`),
    #: and ``None`` on every other. Never inferred: a leaf read at leaf format 3
    #: has none whatever members its object carried, and :func:`encode_leaf`
    #: refuses a leaf whose nonce disagrees with the format it is asked for.
    leaf_nonce: Optional[str] = None

    @property
    def sort_key(self) -> Tuple[bytes, int]:
        """SPEC §3.3 — ascending by ``editionId`` as a **byte string**, then by
        ``serialNo``. Byte order, code-point order and UTF-16 order all coincide
        here because the id is constrained to lowercase hex and hyphens; the byte
        comparison is written out because locale collation is not stable across
        runtimes and would make the answer depend on where the verifier ran."""
        return (self.edition_id.encode("ascii"), self.serial_no)

    @property
    def identity(self) -> Tuple[str, int]:
        return (self.edition_id, self.serial_no)

    def describe(self) -> str:
        return "%s #%d" % (self.edition_id, self.serial_no)


def parse_leaf(
    obj: Any, where: str = "leaf", leaf_format: Optional[int] = None
) -> Tuple[Leaf, List[str]]:
    """Strictly read one published leaf object. Returns (leaf, notes).

    SPEC §7.2: a verifier that reads a missing ``serialNo`` as zero, or a string
    ``issuedAt`` as a date, produces a root that does not match and reports an
    honest log as broken. So every field is checked by type and named on
    refusal.

    ``leaf_format`` is the leaf format the DOCUMENT declares and the caller has
    already gated (§7.2, §8.2): it decides the member set. At leaf format 4
    (1.18) ``leafNonce`` is a field like the six, required and held to its form
    — 64 lowercase hex characters, bare, decoding to exactly 32 bytes — because
    it enters ``encodeLeaf``: absent, it is not a leaf that format can encode,
    and a nonce read loosely is a root that cannot reproduce. At every other
    leaf format it is not a field at all.

    Keys the leaf format does not define are returned as a *note*, not an
    error: they do not enter ``encodeLeaf`` and so cannot change the root, and
    refusing them would turn an additive publisher change into a false
    accusation. A ``leafNonce`` member on a leaf read at leaf format 3 is one of
    those: not read, never encoded.
    """
    if not isinstance(obj, dict):
        raise LeafError("%s must be a JSON object, got %s" % (where, type(obj).__name__))
    carries_nonce = leaf_format in NONCE_LEAF_FORMATS
    listing = leaf_format in LISTING_LEAF_FORMATS
    if listing and ISSUED_AT_FIELD in obj:
        # §3.1, §7.2 (1.19): the one member a listing leaf MUST NOT carry. Not a
        # note: it cannot change the root (encodeLeaf at leaf format 5 has no
        # place for it), and that is exactly why it is refused — a document can
        # verify and still publish the instant the format exists to withhold.
        raise LeafError(
            "%s carries a member named issuedAt, which a leaf at leaf format %d MUST NOT "
            "carry (§3.1, §6.2n): the privacy-cohorted listing commits no instant, and a "
            "served one is the issuing-transaction correlation the format removes. The "
            "member is the defect, whatever its value" % (where, leaf_format)
        )
    if carries_nonce:
        fields = LEAF_FIELDS_WITH_NONCE
    elif listing:
        fields = LISTING_LEAF_FIELDS
    else:
        fields = LEAF_FIELDS
    for field in fields:
        if field not in obj:
            if field == LEAF_NONCE_FIELD:
                raise LeafError(
                    "%s is missing the required field 'leafNonce': a leaf at leaf format %d "
                    "ends with the issuance's 32-byte nonce (§3.2, §6.2m), so without it the "
                    "leaf cannot be encoded and its root cannot be recomputed" % (where, leaf_format)
                )
            raise LeafError("%s is missing the required field %r" % (where, field))
    try:
        leaf_nonce = (
            # §2.1 (1.18): bare ALWAYS, like holderCommitment — never prefixed,
            # never uppercase, exactly 32 bytes. Raw bytes in §3.2's encoding,
            # never the text (§0.1).
            require_bare_hash(obj[LEAF_NONCE_FIELD], where + "." + LEAF_NONCE_FIELD)
            if carries_nonce
            else None
        )
        leaf = Leaf(
            edition_id=require_uuid(obj["editionId"], where + ".editionId"),
            serial_no=require_published_integer(obj["serialNo"], where + ".serialNo"),
            issued_at=(
                None
                if listing
                else require_published_integer(obj["issuedAt"], where + ".issuedAt")
            ),
            artwork_content_hash=normalize_content_hash(
                obj["artworkContentHash"], where + ".artworkContentHash"
            ),
            metadata_content_hash=normalize_content_hash(
                obj["metadataContentHash"], where + ".metadataContentHash"
            ),
            # §2.1 lists holderCommitment among the fields that are bare
            # ALWAYS, and says in terms that a document carrying a prefixed one
            # "is malformed". This used to normalise and emit a note, with a
            # comment arguing the opposite of §2.1 — that refusing would accuse
            # an honest log over a spelling. Two honest verifiers reading that
            # sentence and reading §2.1 reach opposite verdicts on the same
            # document, which is the interop failure §2.1 was written to close.
            # Found by review, in round two, one layer up from the three call
            # sites round one fixed.
            holder_commitment=require_bare_hash(
                obj["holderCommitment"], where + ".holderCommitment"
            ),
            leaf_nonce=leaf_nonce,
        )
    except HashFormatError as exc:
        raise LeafError(str(exc)) from exc

    notes: List[str] = []
    # §7.1 fixes the published spelling at the publication boundary: content
    # hashes prefixed, always; holderCommitment bare. A departure changes the
    # document's bytes - and so its digest - without changing the root.
    for field in ("artworkContentHash", "metadataContentHash"):
        if isinstance(obj[field], str) and not obj[field].startswith("sha256:"):
            notes.append(
                "%s.%s is published bare; §7.1 publishes content hashes in the "
                "prefixed sha256: form, always" % (where, field)
            )
    unexpected = sorted(set(obj) - set(fields))
    if unexpected:
        notes.append(
            "%s carries fields §3.1 does not define at %s (%s). They are not part of "
            "encodeLeaf and cannot change the root, but they do change the document "
            "digest."
            % (
                where,
                "this leaf format" if leaf_format is None else "leaf format %d" % leaf_format,
                shown_list(unexpected),
            )
        )
    return leaf, notes


def encode_leaf(leaf: Leaf, leaf_format: int = LEAF_FORMAT_VERSION) -> bytes:
    """SPEC §3.2 — the canonical leaf bytes, ``encodeLeaf(leaf, leafFormat)``.

        u32(leafFormat)                  the LEAF format, from §0.3's table
     || lp(utf8(editionId))              u32(36) || 36 ASCII characters
     || u64(serialNo)
     || u64(issuedAt)
     || lp(bytes32(artworkContentHash))  u32(32) || 32 raw bytes
     || lp(bytes32(metadataContentHash))
     || lp(bytes32(holderCommitment))
     || lp(bytes32(leafNonce))           leaf format 4 ONLY (1.18): u32(32) || 32 raw bytes

    At leaf format 5 (1.19) — the privacy-cohorted listing's leaf (§6.2n) — the
    ``u64(issuedAt)`` word is ABSENT and nothing replaces it: ``u32(5)``, the
    edition, the serial, the two content hashes and the commitment, 160 bytes.

    The leaf format is not a field of the leaf object: it comes from §0.3's
    table, by the entry's format and type — 3 at entry format 4, 4 at entry
    format 5 — and is inside the leaf as well as declared beside it, so a leaf
    lifted out of its entry still says which encoder produced it. There is no
    domain tag: leaves are separated from internal nodes by the ``0x00`` prefix
    in §5, and a leaf-format-4 leaf from every earlier one by its first four
    bytes.

    **The nonce is last, length-prefixed, raw** — the same ``lp`` of 32 raw
    bytes as the three hashes before it, decoded from its hex first (§0.1) — so
    the encoding stays injective and no field can be read as another. It is what
    a format-5 entry's root rests its secrecy on (§6.2m): the leaf hash is a
    test of a candidate card only to someone who also holds the nonce.

    **Refused rather than dropped, in both directions** — the rule §6.3 applies
    to a format's tail: a leaf with no nonce cannot be encoded at a format that
    ends with one, and a leaf carrying one cannot be encoded at a format that
    has no place for it, because the bytes would silently leave it out.
    """
    if isinstance(leaf_format, bool) or not isinstance(leaf_format, int):
        raise LeafError("the leaf format must be an integer")
    if leaf_format < 1:
        raise LeafError("the leaf format must be >= 1, got %d" % leaf_format)
    carries_nonce = leaf_format in NONCE_LEAF_FORMATS
    if carries_nonce and leaf.leaf_nonce is None:
        raise LeafError(
            "a leaf at leaf format %d ends with the issuance's leafNonce (§3.2), and this leaf "
            "carries none; refusing rather than encoding a leaf the format does not define"
            % leaf_format
        )
    if not carries_nonce and leaf.leaf_nonce is not None:
        raise LeafError(
            "leaf format %d has no leafNonce (§3.2), and this leaf carries one; refusing "
            "rather than encoding it without the nonce it was read with" % leaf_format
        )
    listing = leaf_format in LISTING_LEAF_FORMATS
    if listing and leaf.issued_at is not None:
        raise LeafError(
            "leaf format %d has no issuedAt (§3.2, §6.2n), and this leaf carries one; refusing "
            "rather than encoding it without the instant it was read with" % leaf_format
        )
    if not listing and leaf.issued_at is None:
        raise LeafError(
            "leaf format %d encodes u64(issuedAt) (§3.2), and this leaf carries none; refusing "
            "rather than inventing one" % leaf_format
        )
    try:
        edition_bytes = require_uuid(leaf.edition_id, "editionId").encode("ascii")
        encoded = (
            u32(leaf_format, "leafFormat")
            + lp(edition_bytes, "editionId")
            + u64(require_non_negative_int(leaf.serial_no, "serialNo"), "serialNo")
            + (
                b""
                if listing
                else u64(require_non_negative_int(leaf.issued_at, "issuedAt"), "issuedAt")
            )
            + lp(hash_to_bytes32(leaf.artwork_content_hash, "artworkContentHash"))
            + lp(hash_to_bytes32(leaf.metadata_content_hash, "metadataContentHash"))
            + lp(hash_to_bytes32(leaf.holder_commitment, "holderCommitment"))
        )
        if carries_nonce:
            encoded += lp(nonce_to_bytes32(leaf.leaf_nonce), LEAF_NONCE_FIELD)
        return encoded
    except HashFormatError as exc:
        raise LeafError(str(exc)) from exc


def nonce_to_bytes32(text: Any, field: str = LEAF_NONCE_FIELD) -> bytes:
    """SPEC §3.2 and §0.1 — the 32 raw bytes ``leafNonce`` enters the leaf as.

    Bare lowercase hex of exactly 32 bytes, and nothing else: unlike a content
    hash, which §2.1 lets a reader take in either spelling, a nonce has one
    (§2.1's bare-only list), so a ``sha256:`` prefix — or any other text — is
    refused rather than stripped."""
    return bytes.fromhex(require_bare_hash(text, field))


def sort_leaves(leaves: List[Leaf]) -> List[Leaf]:
    """SPEC §3.3 — ascending by editionId, then serialNo."""
    return sorted(leaves, key=lambda leaf: leaf.sort_key)


def order_problems(leaves: List[Leaf]) -> List[str]:
    """Report any position where the published order is not canonical.

    The order is load-bearing, not tidiness (§3.3): the root is a function of
    leaf order as well as of leaf content. This verifier hashes the leaves **in
    the order the document published them** and reports a departure from
    canonical order as a problem, rather than silently sorting — sorting would
    repair a reordered document into one that verifies, which is the opposite of
    what a verifier is for.
    """
    problems: List[str] = []
    for index in range(1, len(leaves)):
        previous, current = leaves[index - 1], leaves[index]
        if previous.sort_key > current.sort_key:
            problems.append(
                "leaves are not in canonical order (§3.3) at index %d: %s precedes %s"
                % (index, previous.describe(), current.describe())
            )
    return problems


def duplicate_problems(leaves: List[Leaf]) -> List[str]:
    """SPEC §3.4 — a leaf set MUST NOT contain two leaves sharing
    ``(editionId, serialNo)``, and a verifier encountering one MUST fail.

    Two cards with one identity is impossible in a correct ledger, so a duplicate
    means supply has been double-counted in the artifact whose entire purpose is
    that supply is countable."""
    seen: Dict[Tuple[str, int], int] = {}
    problems: List[str] = []
    for index, leaf in enumerate(leaves):
        if leaf.identity in seen:
            problems.append(
                "duplicate leaf identity %s at indices %d and %d (§3.5): supply is "
                "double-counted" % (leaf.describe(), seen[leaf.identity], index)
            )
        else:
            seen[leaf.identity] = index
    return problems
