"""SPEC §6.2g — the entry-set digest a close and a snapshot commit (1.9).

A ``draw_digital_close`` and a ``draw_snapshot`` each commit a SET of promotion
entries, and neither document carries it: each carries a count and one digest,

    entrySetPreimage =
        utf8("scorch:draw-entry-set:v1")   24 bytes, no length prefix
     || u8(entryType)                      3 draw_digital_close, 4 draw_snapshot
     || u64(drawOpenSeq)                   the entry's own drawOpenSeq
     || u64(n)                             the count
     || lp(utf8(id_1)) || ... || lp(utf8(id_n))

    entrySetHash = "sha256:" || hex(SHA256(entrySetPreimage))

over identifiers that are non-empty, valid Unicode, and STRICTLY ascending in
the order of their UTF-8 bytes. That order is the one being hashed, and it is
deliberately not SCJ's key order (UTF-16 code units, §1 rule 2): the two differ
for a supplementary-plane character against one in U+E000-U+FFFF, and a reader
who sorted with the JSON serializer's comparator would reach another digest.

The EMPTY set's digest depends only on the entry, so a verifier can always
recompute it (:func:`empty_entry_set_hash`). Since §9.7 a non-empty set's
identifiers are published too — §9.7's pages of public entry identifiers
(§6.2j), walked by :mod:`verifier.entry_set_pages` — and :func:`entry_set_hash`
recomputes the digest from them. It refuses a set that has no digest rather
than repairing it: an unsorted list is not sorted here, and a repeated
identifier is not merged.
"""

from __future__ import annotations

from typing import Iterable, List, Sequence

from .chain import DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT, ENTRY_TYPE_CODES
from .hashes import lp, sha256_hex, u64, u8

#: SPEC §6.2g — the construction's domain tag. Its own byte count is stated in
#: the specification; assert it rather than trust it.
ENTRY_SET_DOMAIN_TAG = b"scorch:draw-entry-set:v1"
assert len(ENTRY_SET_DOMAIN_TAG) == 24, "SPEC §6.2g states the entry-set tag is 24 bytes"

#: The entry types that commit an entry set (§6.2h, §6.2i).
ENTRY_SET_TYPES = (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT)

#: How ``entrySetHash`` is spelled: ``sha256:`` and 64 lowercase hex.
PREFIX = "sha256:"


class EntrySetError(ValueError):
    """A set of identifiers that has no §6.2g digest. Always names the rule."""


def _identifier_bytes(identifier, position: int) -> bytes:
    if not isinstance(identifier, str) or identifier == "":
        raise EntrySetError(
            "identifier %d is not a non-empty string (§6.2g rule 1)" % position
        )
    try:
        return identifier.encode("utf-8")
    except UnicodeEncodeError:
        # Python's str can hold an unpaired surrogate; UTF-8 cannot encode one.
        raise EntrySetError(
            "identifier %d carries an unpaired surrogate, which is not valid Unicode "
            "(§1 rule 8, §6.2g rule 1)" % position
        ) from None


def entry_set_preimage(entry_type: str, draw_open_seq: int, identifiers: Sequence[str]) -> bytes:
    """SPEC §6.2g — the bytes hashed, for ``identifiers`` as given.

    The identifiers MUST already be in strictly ascending UTF-8 byte order; a set
    that is not is refused, never sorted, because sorting would turn a list in
    the wrong order into one that reaches the committed digest."""
    if entry_type not in ENTRY_SET_TYPES:
        raise EntrySetError(
            "%r commits no entry set; §6.2g is a draw_digital_close's and a draw_snapshot's"
            % (entry_type,)
        )
    encoded: List[bytes] = [
        _identifier_bytes(identifier, position)
        for position, identifier in enumerate(identifiers, start=1)
    ]
    for position in range(1, len(encoded)):
        # bytes compare as unsigned octets, a proper prefix first: rule 2.
        if not encoded[position - 1] < encoded[position]:
            raise EntrySetError(
                "identifier %d is %s identifier %d in UTF-8 byte order; §6.2g rules 2 and 3 "
                "require strictly ascending order, so this set has no digest"
                % (
                    position + 1,
                    "the same as" if encoded[position - 1] == encoded[position] else "before",
                    position,
                )
            )
    out = (
        ENTRY_SET_DOMAIN_TAG
        + u8(ENTRY_TYPE_CODES[entry_type], "entryType")
        + u64(draw_open_seq, "drawOpenSeq")
        + u64(len(encoded), "n")
    )
    for position, data in enumerate(encoded, start=1):
        out += lp(data, "identifier %d" % position)
    return out


def entry_set_hash(entry_type: str, draw_open_seq: int, identifiers: Iterable[str]) -> str:
    """SPEC §6.2g — ``sha256:`` and the hex digest of :func:`entry_set_preimage`."""
    return PREFIX + sha256_hex(entry_set_preimage(entry_type, draw_open_seq, list(identifiers)))


def empty_entry_set_hash(entry_type: str, draw_open_seq: int) -> str:
    """SPEC §6.2g rule 4 — the digest of the empty set, the one a verifier can
    always recompute: 41 bytes, every one of them published by the entry."""
    return entry_set_hash(entry_type, draw_open_seq, ())
