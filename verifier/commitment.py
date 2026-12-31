"""SPEC §4 — the holder commitment, at both constructions.

**The construction depends on the entry's format and type, through §0.3's table
— both published and readable**, and a verifier MUST select by it and MUST NOT
try both — trying both turns a capability question into an integrity verdict,
which §0.3 names as the worst mistake available here.

    // formatVersion 1 — historical entries only.
    holderCommitment = hex(SHA256(
          utf8("scorch:holder:v1")     16 bytes, no length prefix
       || lp(utf8(holderId))           u32(36) || 36 ASCII characters
       || lp(salt)                     u32(32) || 32 RAW BYTES
    ))

    // entry formats 2 and 3, and card_issuance at entry formats 4 and 5 — PER CARD.
    holderCommitment = hex(SHA256(
          utf8("scorch:holder:v2")     16 bytes, no length prefix
       || lp(utf8(verificationId))
       || lp(utf8(editionId))
       || u64(serialNo)
       || lp(salt)
    ))

**v2 is one value per CARD, not per holder, and that is the whole change.** Under
v1 every card an account held in one entry carried the same value; cards cannot
move, so the group was static, matched across entries by overlap, and one public
"this card is mine" post attached a name to all of it. Under v2 no two leaves
share a value and the commitment groups nothing — though the published
``issuedAt`` still groups the cards of one issuing transaction. What that does
and does not buy is §11.6 and §11.7, printed on every run.

**The id keyed into v2 is a dedicated verification id, not an account
identifier**, and §11.7 is the limit that matters: the commitment's privacy is
exactly that id's entropy, and nothing published lets a reader check it.

The domain tag exists so a holder commitment can never be confused with a leaf
hash or a chain-entry hash. All three are "SHA-256 over some concatenated
bytes", and keeping them mutually unsubstitutable is cheaper than arguing later
about whether it mattered. The tag is also the one thing that differs between
the two constructions independently of the fields, so a v1 commitment can never
be mistaken for a v2 one over the same card.

Recomputing one of these is a **disclosure** check, not a proof. See §11.5: it
confirms that no chase serial sits in the accounts that were named, and nothing
in the log commits to that set of accounts being complete.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from .chain import (
    LEAF_AND_COMMITMENT,
    commitment_construction_for,
    registered_entry_types,
)
from .display import shown, shown_list
from .hashes import HashFormatError, lp, require_bare_hex, sha256_hex, u64
from .leaf import Leaf, require_uuid
from .report import CapabilityError

HOLDER_DOMAIN_TAG_V1 = b"scorch:holder:v1"
HOLDER_DOMAIN_TAG_V2 = b"scorch:holder:v2"
MIN_SALT_BYTES = 16

#: The entry formats at which this verifier can derive a holder commitment —
#: for the entry types §0.3's table gives a row there. A format outside this
#: set, or a type at a format without a row, is a CAPABILITY failure and never
#: an integrity one (§0.3). Derived from the table, so the two cannot drift.
#:
#: **Five FORMATS, two CONSTRUCTIONS, and the counts differ on purpose.** §4
#: assigns formats 2 and 3, and card_issuance at formats 4 and 5, the same
#: per-card derivation — "3 changed the entry's statistics and 4 the entry's tail
#: and types; neither changed this", and 5 (1.18) put a nonce in the LEAF, beside
#: the commitment and not inside it — so all four select
#: :func:`holder_commitment_preimage_v2`, whose name carries the CONSTRUCTION's
#: version and not the entry's.
#:
#: **Found by an early review: this read ``(1, 2)`` while
#: ``chain.ENTRY_FORMAT_VERSIONS`` read ``(1, 2, 3)``.** The commit adding format
#: 3 extended the entry and leaf sets and left this one — the fix landing where
#: it was noticed — and a later commit then edited README, ``__init__`` and
#: ``--help`` to say "formats 1, 2 and 3 are all implemented" over a build that
#: raised ``CapabilityError`` on every v3 commitment. **The cost was not
#: cosmetic: C5 — the disclosed-holdings check — could not be run against a live v3 log at all.**
COMMITMENT_VERSIONS = tuple(sorted({version for (version, _type) in LEAF_AND_COMMITMENT}))


def construction_for(format_version: int, entry_type: Optional[str] = None) -> Optional[int]:
    """SPEC §0.3 and §4 — which construction (1 or 2) an entry's leaves use.

    Selected by the entry's format AND type. A caller that names no type gets an
    answer only at a format where every type REGISTERED there (§6.2c) has a row,
    all with one construction — formats 1, 2 and 3. At formats 4 and 5, which
    also register the publisher's draw types — format 4 implementing them, and
    neither giving them leaves — the type is required: a draw type has no leaf
    format and no commitment a verifier may assume, and answering for it would
    be guessing."""
    if entry_type is not None:
        return commitment_construction_for(format_version, entry_type)
    registered = registered_entry_types(format_version)
    constructions = {commitment_construction_for(format_version, t) for t in registered}
    if registered and None not in constructions and len(constructions) == 1:
        return constructions.pop()
    return None


# The spec states each tag's own length in the encoding. If the two ever
# disagree, the encoding is wrong and every commitment computed here is wrong
# with it, so it is asserted at import rather than trusted.
assert len(HOLDER_DOMAIN_TAG_V1) == 16, "SPEC §4 states the holder tag is 16 bytes"
assert len(HOLDER_DOMAIN_TAG_V2) == 16, "SPEC §4 states the holder tag is 16 bytes"


class CommitmentError(ValueError):
    """The inputs to a holder commitment are not in the form §4 defines."""


def salt_from_hex(salt_hex: str, field: str = "salt") -> bytes:
    """Salts are published in the clear, as hex, on the entry (§6.1, §7.1)."""
    try:
        # §2.1 lists `salt` among the bare-only hex fields, and §6.1 fixes only a
        # MINIMUM length for it, so the byte length is left open here and is
        # checked below against §4's floor.
        require_bare_hex(salt_hex, field)
    except HashFormatError as exc:
        raise CommitmentError(str(exc)) from exc
    salt = bytes.fromhex(salt_hex)
    if len(salt) < MIN_SALT_BYTES:
        raise CommitmentError(
            "%s is %d bytes; SPEC §4 requires at least %d"
            % (field, len(salt), MIN_SALT_BYTES)
        )
    return salt


def _checked_salt(salt: bytes) -> bytes:
    if not isinstance(salt, (bytes, bytearray)):
        raise CommitmentError("salt must be bytes")
    salt = bytes(salt)
    if len(salt) < MIN_SALT_BYTES:
        raise CommitmentError(
            "salt is %d bytes; SPEC §4 requires at least %d" % (len(salt), MIN_SALT_BYTES)
        )
    return salt


def _checked_uuid(value: str, field: str) -> str:
    try:
        return require_uuid(value, field)
    except ValueError as exc:
        raise CommitmentError(str(exc)) from exc


def holder_commitment_preimage_v1(holder_id: str, salt: bytes) -> bytes:
    """SPEC §4, ``formatVersion`` 1 — per holder per entry."""
    _checked_uuid(holder_id, "holderId")
    return (
        HOLDER_DOMAIN_TAG_V1
        + lp(holder_id.encode("ascii"), "holderId")
        + lp(_checked_salt(salt), "salt")
    )


def holder_commitment_preimage_v2(
    verification_id: str, edition_id: str, serial_no: int, salt: bytes
) -> bytes:
    """SPEC §4, entry formats 2 and 3 and a format-4 or format-5 card_issuance —
    per card.

    ``editionId`` and ``serialNo`` are taken from **the leaf this commitment sits
    in**, which is what makes the value per card rather than per holder.
    """
    _checked_uuid(verification_id, "verificationId")
    _checked_uuid(edition_id, "editionId")
    if isinstance(serial_no, bool) or not isinstance(serial_no, int) or serial_no < 0:
        raise CommitmentError(
            "serialNo must be a non-negative integer, got %s" % shown(serial_no)
        )
    try:
        return (
            HOLDER_DOMAIN_TAG_V2
            + lp(verification_id.encode("ascii"), "verificationId")
            + lp(edition_id.encode("ascii"), "editionId")
            + u64(serial_no, "serialNo")
            + lp(_checked_salt(salt), "salt")
        )
    except HashFormatError as exc:
        raise CommitmentError(str(exc)) from exc


def holder_commitment_preimage(
    format_version: int,
    holder_id: str,
    salt: bytes,
    edition_id: Optional[str] = None,
    serial_no: Optional[int] = None,
    entry_type: Optional[str] = None,
) -> bytes:
    """Select the construction by the ENTRY's format and type (§0.3, §4).

    ``format_version`` is a required first argument on purpose. §4 says a
    verifier MUST select by it and MUST NOT try both, and a default here would
    be a silent choice made by this module rather than by the published record.
    ``entry_type`` is required where the format alone does not decide — at
    formats 4 and 5 — and see :func:`construction_for` for why.
    """
    construction = require_construction(format_version, entry_type)
    if construction == 1:
        return holder_commitment_preimage_v1(holder_id, salt)
    if edition_id is None or serial_no is None:
        raise CommitmentError(
            "formatVersion %d keys the commitment to the leaf's editionId and serialNo "
            "as well as the id and the salt (§4); neither may be omitted" % format_version
        )
    return holder_commitment_preimage_v2(holder_id, edition_id, serial_no, salt)


def require_construction(format_version: int, entry_type: Optional[str] = None) -> int:
    """:func:`construction_for`, refusing — as a CAPABILITY failure — a format, or
    a type at its format, whose construction this verifier does not implement."""
    if isinstance(format_version, bool) or not isinstance(format_version, int):
        raise CommitmentError("formatVersion must be an integer")
    # By §0.3's TABLE. Not `>= 2`: an open-ended test would claim every future
    # format for this construction, which is the "version read from the build
    # where a set was meant" defect this project has fixed four times.
    construction = construction_for(format_version, entry_type)
    if construction is not None:
        return construction
    if entry_type is None and registered_entry_types(format_version):
        raise CapabilityError(
            "at entry format %d the holder-commitment construction is selected by the entry "
            "TYPE as well as the format (§0.3, §4), and no type was given. This verifier "
            "derives it there for %s only. The record may be perfectly intact."
            % (
                format_version,
                " and ".join(
                    repr(t) for (f, t) in LEAF_AND_COMMITMENT if f == format_version
                ),
            ),
            where="holder commitment",
        )
    raise CapabilityError(
        "this verifier implements the holder commitment at entry formats %s, for the entry "
        "types §0.3's table names; this entry declares format %s%s. The record may be "
        "perfectly intact — this program cannot derive its commitments."
        % (
            ", ".join(str(v) for v in COMMITMENT_VERSIONS),
            shown(format_version),
            "" if entry_type is None else " and type %s" % shown(entry_type),
        ),
        where="holder commitment",
    )


def holder_commitment(
    format_version: int,
    holder_id: str,
    salt: bytes,
    edition_id: Optional[str] = None,
    serial_no: Optional[int] = None,
    entry_type: Optional[str] = None,
) -> str:
    """Bare lowercase hex, 64 characters — the spelling §7.1 publishes."""
    return sha256_hex(
        holder_commitment_preimage(
            format_version, holder_id, salt, edition_id, serial_no, entry_type
        )
    )


# ---------------------------------------------------------------------------
# Salt reuse (SPEC §4, conformance C8)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SaltReuse:
    salt_hex: str
    seqs: Tuple[int, ...]

    def describe(self) -> str:
        return "salt %s… is reused by entries %s" % (
            self.salt_hex[:16],
            shown_list(self.seqs),
        )


def find_salt_reuse(entries: Iterable) -> List[SaltReuse]:
    """SPEC §4 — a conforming verifier SHOULD check for a repeated salt across
    entries and report it.

    Nothing in the arithmetic forces a fresh salt per entry, and reusing one
    makes a holder's commitments byte-identical day to day, collapsing the only
    property re-salting buys. Because the salt is a published field of every
    entry, spotting reuse is comparing two hex strings that are already public.

    This is a **publisher-obligation** finding, not an integrity failure: a
    reused salt does not make any hash fail to reproduce, and reporting it as
    tampering would be exactly the kind of overclaim §11 forbids.
    """
    seen: Dict[str, List[int]] = {}
    for entry in entries:
        if entry.salt_hex is None:
            # An entry of a format this build cannot read, whose `salt` was not
            # published in the shape this build's formats give it. There is
            # nothing to compare, and nothing to say about it.
            continue
        seen.setdefault(entry.salt_hex, []).append(entry.seq)
    return [
        SaltReuse(salt_hex, tuple(seqs))
        for salt_hex, seqs in seen.items()
        if len(seqs) > 1
    ]


# ---------------------------------------------------------------------------
# House-holdings disclosure (SPEC §11.5, conformance C5)
# ---------------------------------------------------------------------------


@dataclass
class DisclosureResult:
    salt_hex: str
    format_version: int
    #: v1 only: one commitment per disclosed id, which is the whole point of v1.
    #: Empty at v2, where a disclosed id has no single value — see below.
    commitments: Dict[str, str]
    #: disclosed id -> the published leaves that id accounts for.
    matched: Dict[str, List[Leaf]]


def check_disclosed_holders(
    holder_ids: Iterable[str],
    salt: bytes,
    leaves: Iterable[Leaf],
    salt_hex: str,
    format_version: int,
    entry_type: Optional[str] = None,
) -> DisclosureResult:
    """Recompute the commitments for a disclosed set of ids and report which
    published leaves they account for.

    **The two versions are different shapes of check, not one check with a
    different hash inside it, and that is why ``format_version`` is required.**

    * At v1 a disclosed holder id has exactly one commitment under this entry's
      salt, so the check is: compute it once, then look for leaves carrying it.
      This is also §11.6's linkability, running in the reader's favour for once.
    * At v2 the commitment is keyed to ``(editionId, serialNo)`` as well, so a
      disclosed id has **no single value** — there is one candidate per card, and
      the check is: for every published leaf, recompute what this id's commitment
      would be *for that leaf* and compare. Computing one value per id and
      matching it, as the v1 code did, finds nothing at v2 and would have
      reported "these accounts hold no chase serials" for purely arithmetic
      reasons — the exact false reassurance §7.3 records for a mismatched salt.

    The wording of the result is the point either way. This shows what the
    accounts *named here* hold. It cannot show the named set is complete — an
    operator willing to lie names three accounts and uses a fourth — so the
    caller must present it as a disclosure (§11.5).
    """
    ids = list(holder_ids)
    leaves = list(leaves)
    matched: Dict[str, List[Leaf]] = {holder_id: [] for holder_id in ids}
    commitments: Dict[str, str] = {}

    # Asked BEFORE any leaf is looked at. Raised only from inside the loop below,
    # a format with no construction answered "nobody holds anything" whenever
    # there were no leaves to loop over.
    construction = require_construction(format_version, entry_type)
    if construction == 1:
        commitments = {
            holder_id: holder_commitment(1, holder_id, salt) for holder_id in ids
        }
        by_commitment: Dict[str, List[Leaf]] = {}
        for leaf in leaves:
            by_commitment.setdefault(leaf.holder_commitment, []).append(leaf)
        matched = {
            holder_id: list(by_commitment.get(commitment, []))
            for holder_id, commitment in commitments.items()
        }
    else:
        for holder_id in ids:
            for leaf in leaves:
                candidate = holder_commitment(
                    format_version,
                    holder_id,
                    salt,
                    edition_id=leaf.edition_id,
                    serial_no=leaf.serial_no,
                    entry_type=entry_type,
                )
                if candidate == leaf.holder_commitment:
                    matched[holder_id].append(leaf)

    return DisclosureResult(
        salt_hex=salt_hex,
        format_version=format_version,
        commitments=commitments,
        matched=matched,
    )
