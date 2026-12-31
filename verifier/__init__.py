"""An independent verifier for the Scorch transparency log.

The specification version this package implements is :data:`SPEC_VERSION`, and it
is deliberately not restated here: this docstring carried "SPEC 1.4" through the
commit that removed two other stale copies of the same number.

Standard library only. How far it is independent of the publisher, version by
version, is ``CLEANROOM.md``'s to record.

Module map, each named for the section of the specification it implements:

    canonical_json   §1   SCJ, the serialization that is hashed
    hashes           §2   content hashes, and the §0 byte primitives
    leaf             §3   leaf fields, encodeLeaf, canonical order, duplicates
    commitment       §4   the holder commitment, salt reuse, disclosure
    merkle           §5   RFC 6962 tree, audit path, verifyInclusion
    chain            §6   entry preimage, entry hash, verifyChain
    commitment_document  §6.2f-§6.2o, §9.6  a draw entry's committed document
    void_references      §6.2k, C13  a void's references, against the chain
    reschedule_references  §6.2o, C15  a reschedule's references, against the chain
    entry_set        §6.2g  the entry-set digest a close and a snapshot commit
    entry_set_pages  §6.2j, §9.7  a published entry set, walked and recomputed
    leafset          §7   the leaf-set document
    proof            §8   the inclusion-proof document
    entries_pages    §9.1  the chain's run, walked in pages under one pinned head
    supply           §6.2p-§6.2u, C16, C17  the capped supply: the scan and a holder's evidence
    fetch            §9   obtaining artifacts, and the §9.5 status taxonomy
    anchors          §10  anchor bundles, RFC 3161 TSTInfo, OpenTimestamps
    report           §11  the limits, §12 the conformance ledger, the taxonomy
    display               untrusted text, quoted, escaped and cut for a person to read

The taxonomy in ``report`` is the spine of the whole package: capability,
availability and integrity failures are different claims and are never rendered
as one another (§0.3).

**Entry formats 1, 2, 3, 4 and 5 are implemented — at format 4, for the entry
types ``card_issuance``, ``draw_open``, ``draw_digital_close``, ``draw_snapshot``,
``draw_void``, (since 1.20) ``draw_reschedule`` and (since 1.32)
``pack_commitments``; at format 5, for ``card_issuance`` (since 1.18) and for the
whole-ledger types ``daily_root`` and ``correction`` (since 1.19).**
``formatVersion`` is published on every entry and selects the WHOLE entry
format — the entry preimage layout (§6.3), the entry types it admits (§6.2c),
and through §0.3's table, by format AND type, the leaf encoder (§3.2) and how
``holderCommitment`` is derived (§4) — so every reader in this package reads it
before computing anything, and a version outside
:data:`~verifier.chain.ENTRY_FORMAT_VERSIONS` is a capability failure. ``chain``
was the one path with no such gate, and it reported an honest v2 entry as an
integrity failure until SPEC 1.2. The leaf format is a separate axis: a format-4
card_issuance commits a leaf the format-3 encoder produced, and a format-5 one a
leaf the format-4 encoder produced — the same six values and the issuance's
32-byte nonce, which the entry never publishes (§6.2m). A format-5 whole-ledger
entry commits the privacy-cohorted listing (§6.2n) at leaf format 5: five values
and no ``issuedAt``, a listing that may lag the live ledger on purpose. **Entry
format 6 is implemented too**, for ``card_issuance``, ``supply_roster`` and
``card_supersession`` (§6.2p-§6.2r): its preimage ends with the entry's
``supplyTag``, and :mod:`verifier.supply` runs the supply scan and a holder's
supply evidence against the run, relative to a head whose status is ``supplied``.
"""

__all__ = [
    "anchors",
    "canonical_json",
    "chain",
    "commitment",
    "fetch",
    "hashes",
    "leaf",
    "leafset",
    "merkle",
    "proof",
    "report",
    "supply",
]

# **RE-EXPORTED, NEVER RESTATED — found by an early review.**
#
# Both of these were literals here, and both were stale: `SPEC_VERSION` said
# "1.2" while `report.render()` printed "SPEC 1.4", and `ENTRY_FORMAT_VERSIONS`
# said `(1, 2)` while `chain.ENTRY_FORMAT_VERSIONS` said `(1, 2, 3)`. The commit
# that noticed the problem edited the DOCSTRING twenty lines above to read
# "formats 1, 2 and 3 are all implemented" and left the constants beneath it —
# the fix landing where the defect was noticed, in the same file.
#
# **This is a public MIT library and these are its self-declaration**, so a
# consumer writing `from verifier import ENTRY_FORMAT_VERSIONS` — the obvious
# import, and the one the docstring points at — was told a v3 entry is
# unreadable by a build that reads it fine.
#
# A second copy of a constant is a second thing to update, and this file had two
# of them. It now has none: these names are bindings, not values.

#: The specification document this package implements. Defined in
#: :mod:`verifier.report`, which prints it, and imported here so the printed
#: banner and the exported constant cannot say different things.
from .report import SPEC_VERSION  # noqa: E402,F401

#: The entry formats it implements — a different number from the one above and
#: from the four other version fields §0.3 keeps independent. Defined in
#: :mod:`verifier.chain`, which enforces it.
from .chain import ENTRY_FORMAT_VERSIONS  # noqa: E402,F401
