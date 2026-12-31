"""SPEC §8 — the per-card inclusion-proof document, and the one class it ends in.

Everything needed to check it is in one response, so nobody has to fetch a second
document to finish the check. This document is **not** SCJ and is not hashed; it
is an ordinary JSON response.

§8 lists **six** steps and all six land here. The header used to say "six things"
over a list of four, which is how a reader ends up believing two checks exist
that do not:

1. ``leafFormatVersion`` is **§0.3's leaf format for the entry's format and
   type**, refusing the document if it is not. *1.6 checked
   ``leafFormatVersion == entry.formatVersion``, which refuses every honest
   card_issuance proof — whose leaf format is 3 beside entry format 4, and 4
   beside entry format 5 — and accepts one declaring the entry's own number;*
2. recompute ``leafHash`` from ``leaf`` via §3.2 at THAT leaf format and §5.1,
   and compare — at leaf format 4 over the leaf's seven values, its
   ``leafNonce`` last (1.18);
3. ``treeSize == entry.leafCount`` and ``0 <= leafIndex < treeSize``;
4. ``verifyInclusion(...)`` against ``entry.merkleRoot`` (§5.3);
5. recompute ``entryHash`` from ``entry`` via §6.3 — at formats 4 and 5 with
   ``drawOpenSeq`` as §6.2e gives it — and compare;
6. **bind the entry to the chain** — the entries document (§9.1) carries an entry
   at this ``seq``; if that entry is supported, every member §6.1 defines for
   its format and type is equal to the one embedded here (twelve at formats 1-3,
   thirteen at formats 4 and 5) and the chain verifies from ``seq 1``; if it is
   not, the five envelope members are equal and the proof is not bound.

**Step 6 is the one that is easy to skip and is what makes the other five mean
anything** — a self-consistent fabricated entry has a self-consistent hash. It is
also the one that cannot be run where the entries document (§9.1) was not
obtained. So a proof whose first five
steps reproduced and whose sixth had nothing to bind against is reported as
**unbound**, never as failed: three byte-identical proofs that verify used to be
counted as "3 proof(s) did not verify" in the same table that reported the
missing entries document as an availability finding. Found by review.

**Every proof document ends in exactly one of §8.2's six classes** — malformed,
failed, unsupported, unbound, verified, answered — reached by §0.5's order of
questions: the document, ``found``, ``proofFormatVersion``, the embedded
``entry`` (§0.5 steps 1-4), ``leafFormatVersion``, the remaining members' shapes,
and then §8's steps. Integrity first: a document with any integrity finding is
malformed or failed, whatever else could not run. :func:`classify_proof` is the
one function that gives a document its class; :func:`parse_proof` and
:func:`verify_proof` are its two halves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .canonical_json import READ_RANGE_REFUSAL, beyond_read_range
from .chain import (
    CARD_ISSUANCE,
    DRAW_OPEN_SEQ_VERSIONS,
    ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS,
    SUPPLY_TAG_VERSIONS,
    MALFORMED as ENTRY_MALFORMED,
    Entry,
    EntryError,
    MalformedEntry,
    classify_entry,
    describe_unsupported,
    element_label,
    entry_hash,
    leaf_format_for,
    member_readable,
    parse_entry,
    preimage_label,
)
from .display import shown
from .hashes import HashFormatError, require_bare_hash
from .leafset import _slot_words
from .leaf import (
    LEAF_FORMAT_VERSIONS as LEAF_VERSIONS_IMPLEMENTED,
    Leaf,
    LeafError,
    encode_leaf,
    parse_leaf,
)
from .merkle import leaf_hash, verify_inclusion
from .report import CapabilityError, Finding, IntegrityError, Kind

PROOF_FORMAT_VERSION = 1
#: §0.3 keeps these independent on purpose: ``proofFormatVersion`` governs this
#: document's own shape and ``leafFormatVersion`` governs §3.2's encoder.
LEAF_FORMAT_VERSIONS = LEAF_VERSIONS_IMPLEMENTED

#: SPEC §8.2 — the six classes a proof document can end in, and nothing else. A
#: document that stops this verifier without one of them — an uncaught
#: exception, a crash — is a defect in the verifier, not a seventh class.
MALFORMED = "malformed"
FAILED = "failed"
UNSUPPORTED = "unsupported"
UNBOUND = "unbound"
VERIFIED = "verified"
ANSWERED = "answered"
PROOF_CLASSES = (MALFORMED, FAILED, UNSUPPORTED, UNBOUND, VERIFIED, ANSWERED)

#: SPEC §0.4 — the envelope, as (published name, attribute) pairs: what step 6
#: compares against a chain entry this build does not support, and all it
#: compares for a proof whose own entry is unsupported.
_ENVELOPE = (
    ("seq", "seq"),
    ("entryHash", "entry_hash"),
    ("prevEntryHash", "prev_entry_hash"),
    ("formatVersion", "format_version"),
    ("publishedAt", "published_at"),
)


class ProofError(IntegrityError):
    """The proof document was read and is not in the shape §8 defines — §8.2's
    MALFORMED class."""


@dataclass
class ProofDocument:
    found: bool
    #: Present only when ``found`` is false (§8.1).
    not_found_entry: Optional[int] = None
    reason: str = ""
    proof_format_version: Optional[int] = None
    leaf_format_version: Optional[int] = None
    entry: Optional[Entry] = None
    #: ``None`` when the embedded entry is unsupported: §8.2's questions 5 and 6
    #: read members whose meaning at that format or type is unknown, so they are
    #: not asked and nothing they govern is read.
    leaf: Optional[Leaf] = None
    leaf_hash_hex: str = ""
    leaf_index: int = 0
    tree_size: int = 0
    audit_path: List[str] = field(default_factory=list)
    leaf_set_sha256: str = ""
    notes: List[str] = field(default_factory=list)


def _require_int(obj: Dict[str, Any], key: str, where: str) -> int:
    if key not in obj:
        raise ProofError("%s is missing the required field %r" % (where, key))
    value = obj[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProofError(
            "%s.%s must be an integer, got %s %s"
            % (where, key, type(value).__name__, shown(value))
        )
    return value


def _require_read_int(obj: Dict[str, Any], key: str, where: str) -> int:
    """§1's read range, for the integers it names. Not for the format
    versions, which §8.2's question 3 and 5 decide."""
    number = _require_int(obj, key, where)
    if beyond_read_range(number):
        raise ProofError(READ_RANGE_REFUSAL % ("%s.%s" % (where, key), shown(number)))
    return number


def _gate_proof_format_version(version: int, where: str) -> None:
    if version != PROOF_FORMAT_VERSION:
        # §8.2 question 3: "the document's whole shape is that version's, so
        # nothing in it is read".
        raise CapabilityError(
            "%s declares proofFormatVersion %s; this verifier implements %d. The proof "
            "may be perfectly good — this verifier cannot read it, so nothing in it was read."
            % (where, shown(version), PROOF_FORMAT_VERSION),
            where=where,
        )


def parse_proof(payload: Any, where: str = "proof") -> ProofDocument:
    """§8.2's questions 1 to 6, in order. Raises :class:`ProofError` for a
    MALFORMED document and :class:`~verifier.report.CapabilityError` for one in a
    ``proofFormatVersion`` this build does not implement; returns the document
    otherwise — including one whose embedded entry is UNSUPPORTED, because step
    6's envelope comparison still runs over it (:func:`verify_proof`).

    The order is §0.5's, and it is the reason this function was rewritten rather
    than extended. It used to gate ``leafFormatVersion`` BEFORE it read the entry,
    as a capability question — so a proof declaring a leaf format the table does
    not give its entry was "a format this build cannot read" rather than the
    malformed document it is, and the entry's own class was decided after a
    member whose meaning depends on it.
    """
    # -- question 1: the document ----------------------------------------------
    if not isinstance(payload, dict):
        raise ProofError(
            "%s must be a JSON object, got %s" % (where, type(payload).__name__)
        )
    if "found" not in payload:
        raise ProofError("%s is missing the required field 'found'" % where)
    found = payload["found"]
    if not isinstance(found, bool):
        raise ProofError("%s.found must be a boolean" % where)

    # -- question 2: an answer ---------------------------------------------------
    if not found:
        return _parse_not_found(payload, where)

    # -- question 3: proofFormatVersion -----------------------------------------
    proof_version = _require_int(payload, "proofFormatVersion", where)
    _gate_proof_format_version(proof_version, where)

    # -- question 4: the entry, by §0.5's steps 1-4 -------------------------------
    if "entry" not in payload:
        raise ProofError("%s is missing the required field 'entry'" % where)
    try:
        entry = parse_entry(payload["entry"], where + ".entry")
    except EntryError as exc:
        raise ProofError(str(exc)) from exc
    # The entry embedded in a proof carries its own `formatVersion` and selects
    # the whole entry format with it (§0.3), exactly as it does on the chain. The
    # same five questions classify it wherever it is read; an implementation
    # that asks them in one order here and another on the chain has two
    # taxonomies.
    verdict = classify_entry(entry)
    if verdict.kind == ENTRY_MALFORMED:
        raise ProofError("%s.entry is malformed: %s" % (where, verdict.why))
    if verdict.unsupported:
        # §8's steps 1-5 do not run, and questions 5 and 6 are not asked: each
        # reads a member whose meaning at that format or type is unknown. Step
        # 6's envelope comparison does run (verify_proof).
        return ProofDocument(found=True, proof_format_version=proof_version, entry=entry)

    # -- question 5: leafFormatVersion, against §0.3's table ------------------------
    leaf_version = _require_int(payload, "leafFormatVersion", where)
    expected = leaf_format_for(entry.format_version, entry.entry_type)
    if expected is None:
        # A supported type that commits no leaves — a draw_open (§6.2f). §0.3
        # gives it no leaf format, so no leafFormatVersion can be the right one,
        # and a found proof of a leaf in it is a claim its type cannot carry.
        raise ProofError(
            "%s claims a leaf in its entry, which is a %s: that type commits no leaves — its "
            "32-byte slot is %s (%s) — so §0.3 gives it no leaf format and §8 step 1 refuses "
            "the document"
            % ((where, entry.entry_type) + _slot_words(entry))
        )
    if leaf_version != expected:
        # A verifier implementing this document implements every leaf format the
        # table names, so "a leaf format it does not implement" cannot arise for
        # a supported entry: the only question is whether it is the RIGHT one.
        raise ProofError(
            "%s declares leafFormatVersion %s, and §0.3's leaf format for its entry — entry "
            "format %d, entry type %r — is %d. §8 step 1 refuses the document; the leaf "
            "format is read from the table and never from the entry's formatVersion."
            % (where, shown(leaf_version), entry.format_version, entry.entry_type, expected)
        )

    # -- question 6: the members §8 requires, in their shapes ---------------------
    for key in ("leaf", "leafHash", "leafIndex", "treeSize", "auditPath"):
        if key not in payload:
            raise ProofError("%s is missing the required field %r" % (where, key))
    try:
        # At the leaf format question 5 just held to the table: at leaf format 4
        # (1.18) the leaf carries the issuance's leafNonce, required and bare.
        leaf, leaf_notes = parse_leaf(payload["leaf"], where + ".leaf", leaf_format=leaf_version)
    except LeafError as exc:
        raise ProofError(str(exc)) from exc

    try:
        # §2.1 names leafHash, every auditPath element and leafSetSha256 among
        # the fields that are bare ALWAYS. leafHash went through
        # `normalize_content_hash`, which strips a `sha256:` silently, so a
        # prefixed one was accepted here; the other two were refused by the hex
        # check but with a message about the wrong thing ("is not hex"). All
        # three now name the actual rule.
        leaf_hash_hex = require_bare_hash(payload["leafHash"], where + ".leafHash")
        raw_path = payload["auditPath"]
        if not isinstance(raw_path, list):
            raise ProofError(
                "%s.auditPath must be an array, got %s" % (where, type(raw_path).__name__)
            )
        audit_path = [
            require_bare_hash(sibling, "%s.auditPath[%d]" % (where, index))
            for index, sibling in enumerate(raw_path)
        ]
        leaf_set_sha = payload.get("leafSetSha256")
        leaf_set_sha256 = (
            ""
            if leaf_set_sha is None
            else require_bare_hash(leaf_set_sha, where + ".leafSetSha256")
        )
    except HashFormatError as exc:
        raise ProofError(str(exc)) from exc

    notes = list(leaf_notes)
    if "leafSetSha256" not in payload:
        notes.append(
            "%s carries no leafSetSha256, so the leaf-set bytes cannot be bound to this "
            "proof without a second request (§9.2)" % where
        )

    return ProofDocument(
        found=True,
        proof_format_version=proof_version,
        leaf_format_version=leaf_version,
        entry=entry,
        leaf=leaf,
        leaf_hash_hex=leaf_hash_hex,
        leaf_index=_require_read_int(payload, "leafIndex", where),
        tree_size=_require_read_int(payload, "treeSize", where),
        audit_path=audit_path,
        leaf_set_sha256=leaf_set_sha256,
        notes=notes,
    )


def _parse_not_found(payload: Dict[str, Any], where: str) -> ProofDocument:
    """SPEC §8.1 — "not in this entry" is an answer, not an error, and is
    served with HTTP 200. A card leaves the live set when it is revoked or
    consumed by fusion, and a card issued after an entry was published was never
    in it. Reporting either as "not found" would tell a holder their card is
    missing from the record when what happened is that they asked about the
    wrong day.

    §8.2 question 2: a ``proofFormatVersion``, when present, is gated as in
    question 3 — and an unimplemented one is UNSUPPORTED rather than an answer,
    because the document's whole shape is that version's. Until 1.7 this branch
    returned before any version gate, so a not-found document in a format this
    build cannot read was accepted as an answer (§8.1).
    When absent, that is a publisher conformance note.
    """
    notes: List[str] = []
    proof_version: Optional[int] = None
    if "proofFormatVersion" in payload:
        proof_version = _require_int(payload, "proofFormatVersion", where)
        _gate_proof_format_version(proof_version, where)
    else:
        notes.append(
            "this not-found document carries no proofFormatVersion. §8.1 publishes one; "
            "its absence is a note about the PUBLISHER's conformance (§12), not a fault in "
            "the record."
        )
    reason = payload.get("reason", "")
    if not isinstance(reason, str):
        raise ProofError("%s.reason must be a string" % where)
    # §8.1 renamed this key to `entrySeq` in 1.1, because 1.0 reused `entry` for
    # an integer here and an object above — a typed client needed a union on a
    # key whose type depended on a sibling boolean. Scorch still serves the old
    # shape, so both are read; reading only the new one rendered a conforming
    # document as "entry None".
    entry_seq = payload.get("entrySeq")
    legacy_key = entry_seq is None and "entry" in payload
    if legacy_key:
        entry_seq = payload.get("entry")
    if entry_seq is not None and (isinstance(entry_seq, bool) or not isinstance(entry_seq, int)):
        raise ProofError(
            "%s.entry must be the integer seq in a not-found response (§8.1)" % where
        )
    if legacy_key:
        notes.append(
            "this not-found document carries `entry` rather than §8.1's `entrySeq`. "
            "That is the pre-1.1 shape and is read here; it is a note about the "
            "PUBLISHER's conformance, not a fault in the record."
        )
    return ProofDocument(
        found=False,
        not_found_entry=entry_seq,
        reason=reason,
        proof_format_version=proof_version,
        notes=notes,
    )


@dataclass
class ProofResult:
    #: Every step that COULD be run, ran and held.
    ok: bool
    #: False when a capability failure stopped a step from running at all, so a
    #: caller cannot read ``ok`` as "every step ran and held".
    readable: bool = True
    #: Whether step 6 — the binding to the chain — completed. A proof with ``ok``
    #: true and ``bound`` false has reproduced steps 1-5 against itself and has
    #: not been bound to anything; §8 is explicit that step 6 is what makes the
    #: other five mean anything, so the two are reported separately and a caller
    #: may not score the first as the second.
    bound: bool = False
    steps: Dict[str, bool] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    #: SPEC §8.2 — exactly one of :data:`PROOF_CLASSES`.
    proof_class: str = ""
    #: The parsed document, when there was one to parse.
    document: Optional[ProofDocument] = None
    #: SPEC §6.2s question 6 (1.23): steps 1-5 held AND step 6's comparison of
    #: members with a SUPPORTED chain entry held — "whether the whole chain
    #: verifies is not part of it". :attr:`bound` asks that as well, so the two
    #: differ exactly on a run that is not whole.
    members_agree: bool = False


def classify_proof(
    payload: Any,
    chain_entries: Optional[Dict[int, Entry]] = None,
    chain_ok_from_genesis: Optional[bool] = None,
    leaf_set_digests: Optional[Dict[int, str]] = None,
    where: str = "proof",
    entries_document_present: bool = False,
) -> ProofResult:
    """SPEC §8.2 — read one proof document and give it exactly one class.

    A MALFORMED document (§8.2 questions 1, 3, 4, 5, 6) and one in a
    ``proofFormatVersion`` this build does not implement (UNSUPPORTED, nothing in
    it read) end here; everything else ends in :func:`verify_proof`."""
    try:
        document = parse_proof(payload, where)
    except CapabilityError as exc:
        return ProofResult(
            ok=True, readable=False, findings=[exc.as_finding()], proof_class=UNSUPPORTED
        )
    except ProofError as exc:
        return ProofResult(ok=False, findings=[exc.as_finding()], proof_class=MALFORMED)
    result = verify_proof(
        document,
        chain_entries,
        chain_ok_from_genesis,
        leaf_set_digests,
        where,
        entries_document_present=entries_document_present,
    )
    result.document = document
    return result


def verify_proof(
    document: ProofDocument,
    chain_entries: Optional[Dict[int, Entry]] = None,
    chain_ok_from_genesis: Optional[bool] = None,
    leaf_set_digests: Optional[Dict[int, str]] = None,
    where: str = "proof",
    entries_document_present: bool = False,
) -> ProofResult:
    """Run §8's six steps over a parsed document and give it its class.

    ``chain_entries`` is the parsed §9.1 document keyed by ``seq``; ``None``
    means no usable entry could be obtained, which is an availability failure and
    not a pass. ``chain_ok_from_genesis`` is whether that chain verified from
    ``seq 1`` (§6.4).

    ``entries_document_present`` splits that ``None`` in two, and the split is a
    correction. There are two ways to have no entries to bind against — the
    document was absent, or it was there and this program could read nothing out
    of it — and step 6 reported both as *"the entries document was not
    available"*. On the second, that sentence is simply false: the document was
    served, it was read, and every element in it was refused. Telling a reader
    the publisher did not serve something the publisher did serve points the
    blame at the wrong party, which is the same class of mistake as §0.3's."""
    findings: List[Finding] = [Finding(Kind.NOTE, where, note) for note in document.notes]

    if not document.found:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "the card is not in entry %s: %s. §8.1: this is an answer, not an error — "
                "a card leaves the live set when it is revoked or consumed by fusion, and a "
                "card issued after an entry was published was not in it in that issuance "
                "episode, though the same serial may be in an earlier entry under an earlier "
                "episode (§3.1)."
                % (
                    shown(document.not_found_entry),
                    "the publisher's reason is %s" % shown(document.reason)
                    if document.reason else "no reason given",
                ),
            )
        )
        # §8.1: "not in this entry" is an answer, not an error — and not a
        # check either, so it is not reported as bound.
        return ProofResult(
            ok=True,
            readable=True,
            bound=False,
            steps={"answered": True},
            findings=findings,
            proof_class=ANSWERED,
        )

    entry = document.entry
    assert entry is not None
    verdict = classify_entry(entry)

    if verdict.kind == ENTRY_MALFORMED:
        # `parse_proof` refuses such an entry, so this is reached only by a
        # caller that assembled a ProofDocument by hand. Malformed, not failed:
        # no step ran.
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the entry inside this proof is malformed: %s" % verdict.why,
            )
        )
        return ProofResult(
            ok=False, readable=True, bound=False, steps={}, findings=findings,
            proof_class=MALFORMED,
        )

    if verdict.unsupported:
        return _verify_unsupported_entry(
            document, entry, chain_entries, findings, where, entries_document_present
        )

    steps: Dict[str, bool] = {}
    members_agree = False
    bound = False
    readable = True

    # -- step 1: the leaf format is §0.3's, by the entry's format and type ------
    leaf_format = leaf_format_for(entry.format_version, entry.entry_type)
    if leaf_format is None or document.leaf_format_version != leaf_format or document.leaf is None:
        # `parse_proof` refuses this too (§8.2 question 5); a hand-assembled
        # document can still carry it, and no later step may run on it, because
        # every one of them reads the leaf at the wrong encoder or none.
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the document's leafFormatVersion %s is not §0.3's leaf format %s for its "
                "entry (entry format %d, entry type %r); §8 step 1 refuses it"
                % (shown(document.leaf_format_version),
                   "(none: the type commits no leaves)" if leaf_format is None else leaf_format,
                   entry.format_version, entry.entry_type),
            )
        )
        return ProofResult(
            ok=False, readable=True, bound=False, steps={}, findings=findings,
            proof_class=MALFORMED,
        )

    # -- step 2: recompute the leaf hash, at the table's leaf format -------------
    try:
        encoded = encode_leaf(document.leaf, leaf_format)
    except LeafError as exc:
        # `parse_proof` reads the leaf at this same leaf format, so a parsed
        # document always encodes; a hand-assembled one can carry a leaf the
        # format cannot encode — a leaf-format-4 leaf without its nonce among
        # them — and that is §8.2's malformed, never a traceback.
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the leaf cannot be encoded at leaf format %d (§3.2): %s" % (leaf_format, exc),
            )
        )
        return ProofResult(
            ok=False, readable=True, bound=False, steps={}, findings=findings,
            proof_class=MALFORMED,
        )
    recomputed_leaf_hash = leaf_hash(encoded).hex()
    steps["leafHash"] = recomputed_leaf_hash == document.leaf_hash_hex
    if not steps["leafHash"]:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the leaf hash recomputed from the %s published leaf values at leaf format "
                "%d (%s) is not the leafHash the document carries (%s)"
                % (
                    "seven" if document.leaf.leaf_nonce is not None else "six",
                    leaf_format,
                    recomputed_leaf_hash,
                    document.leaf_hash_hex,
                ),
            )
        )

    # -- steps 3 and 4: the audit path against the entry's root ------------------
    path_bytes = [bytes.fromhex(sibling) for sibling in document.audit_path]
    steps["inclusion"] = verify_inclusion(
        bytes.fromhex(recomputed_leaf_hash),
        document.leaf_index,
        document.tree_size,
        path_bytes,
        bytes.fromhex(entry.merkle_root),
    )
    if not steps["inclusion"]:
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "the audit path does not reproduce entry %d's merkleRoot from this leaf at "
                "index %d in a tree of %d"
                % (entry.seq, document.leaf_index, document.tree_size),
            )
        )
    steps["treeSize"] = document.tree_size == entry.leaf_count
    if not steps["treeSize"]:
        # leafCount is inside the entry hash; treeSize is the tree the path was
        # computed over. A disagreement means the path is about a different tree
        # than the entry commits to, even where the walk happens to reproduce.
        findings.append(
            Finding(
                Kind.INTEGRITY,
                where,
                "treeSize %d does not equal the entry's leafCount %d, which is the count "
                "committed inside the entry hash"
                % (document.tree_size, entry.leaf_count),
            )
        )

    # -- step 5: recompute the entry hash ----------------------------------------
    if (
        entry.format_version in ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS
        and entry.entry_type == CARD_ISSUANCE
        and entry.draw_open_seq is None
    ):
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "PUBLISHER CONFORMANCE: the format-4 card_issuance inside this proof (seq %d) "
                "carries no drawOpenSeq. §6.3 hashes it, so the publisher MUST publish it "
                "(§6.2e, §8); for this type the value is fixed at 0, so 0 was used and "
                "nothing is lost. This is neither an integrity nor a capability finding."
                % entry.seq,
            )
        )
    try:
        recomputed_entry_hash = entry_hash(entry)
        steps["entryHash"] = recomputed_entry_hash == entry.entry_hash
        if not steps["entryHash"]:
            findings.append(
                Finding(
                    Kind.INTEGRITY,
                    where,
                    # §0.3: name the layout that was applied. Without it this
                    # sentence is indistinguishable from a verdict about the
                    # record when the real answer is "wrong encoder".
                    "entry %d does not reproduce under %s: recomputed %s, published %s"
                    % (
                        entry.seq,
                        preimage_label(entry.format_version),
                        recomputed_entry_hash,
                        entry.entry_hash,
                    ),
                )
            )
    except MalformedEntry as exc:  # pragma: no cover - classified as supported above
        steps["entryHash"] = False
        findings.append(
            Finding(Kind.INTEGRITY, where, "entry %d is malformed: %s" % (entry.seq, exc))
        )

    # -- step 6: bind the entry to the chain --------------------------------------
    #
    # `chainBinding` is deliberately NOT written into `steps` on the
    # availability path. It used to be, as False, and `ok = all(steps.values())`
    # then made three byte-identical proofs that reproduce every check this
    # program can run report as "3 proof(s) did not verify" — in the same table
    # that reported the missing entries document as an availability finding. §12
    # has NOT EXERCISED for exactly this case. Found by review.
    if chain_entries is None:
        why = (
            "the entries document was served but this program could not read a single "
            "entry out of it (see the findings on that document), so there was nothing "
            "to bind to and step 6 of §8 could not be run"
            if entries_document_present
            else "the entries document was not available, so step 6 of §8 could not be run"
        )
        findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                why + ". Steps 1-5 check this proof against itself; step 6 is what makes "
                "them mean anything, and a self-consistent fabricated entry has a "
                "self-consistent hash.",
            )
        )
    else:
        chain_entry = chain_entries.get(entry.seq)
        if chain_entry is None:
            # §8.2: the entries document "yielded no entry" — availability, and
            # this proof is UNBOUND. Until 1.7 this was an integrity finding, but
            # a run that does not reach this seq is the window it was handed —
            # §11.12: a verifier cannot tell the whole log from a truncated one.
            findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    where,
                    "the entries document carries no entry at seq %d, so step 6 of §8 "
                    "could not complete. Steps 1-5 check this proof against itself; step 6 "
                    "is what makes them mean anything." % entry.seq,
                )
            )
        else:
            chain_verdict = classify_entry(chain_entry)
            if chain_verdict.supported:
                differences = _supported_differences(entry, chain_entry)
                members_agree = not differences and all(steps.values())
                steps["chainBinding"] = not differences and bool(chain_ok_from_genesis)
                bound = steps["chainBinding"]
                for message in differences:
                    findings.append(
                        Finding(
                            Kind.INTEGRITY,
                            where,
                            "the entry inside this proof disagrees with entry %d of the "
                            "chain: %s" % (entry.seq, message),
                        )
                    )
                if not differences and chain_ok_from_genesis is False:
                    findings.append(
                        Finding(
                            Kind.NOTE,
                            where,
                            "the proof binds to the entries document, but the chain itself "
                            "did not verify from seq 1 — see the chain findings. An "
                            "inclusion proof against an unverified chain shows membership in "
                            "a root, not that the root is the published one.",
                        )
                    )
            else:
                # The CHAIN's entry at this seq is one this build does not
                # support. The envelope means the same at every format, so its
                # five members are compared and a disagreement there is real;
                # every other member means something this build does not know for
                # it — or, on a refused element, may be the defect — so a
                # difference there would be an accusation about nothing.
                # Binding is not claimed either way.
                readable = False
                differences = _envelope_differences(entry, chain_entry, findings, where)
                for message in differences:
                    steps["chainBinding"] = False
                    findings.append(
                        Finding(
                            Kind.INTEGRITY,
                            where,
                            "the entry inside this proof disagrees with entry %d of the "
                            "chain: %s" % (entry.seq, message),
                        )
                    )
                if chain_verdict.unsupported:
                    findings.append(
                        Finding(
                            Kind.CAPABILITY,
                            where,
                            "entry %d of the chain is %s, which this build does not "
                            "implement, so this proof's entry could be compared with it on "
                            "the five envelope members only (§0.4) and step 6 of §8 was not "
                            "completed" % (entry.seq, describe_unsupported(chain_entry)),
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            Kind.NOTE,
                            where,
                            "the chain's element at seq %d was refused as malformed, so this "
                            "proof's entry could be compared with it on the envelope members "
                            "only and step 6 of §8 was not completed. The chain's own "
                            "finding is the integrity one." % entry.seq,
                        )
                    )

    # -- the leaf-set digest, when both halves are held (§9.2) -----------------
    if document.leaf_set_sha256 and leaf_set_digests:
        published = leaf_set_digests.get(entry.seq)
        if published is not None:
            steps["leafSetDigest"] = published == document.leaf_set_sha256
            if not steps["leafSetDigest"]:
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        where,
                        "leafSetSha256 %s does not equal the SHA-256 of the leaf-set "
                        "document actually received for seq %d (%s)"
                        % (document.leaf_set_sha256, entry.seq, published),
                    )
                )

    integrity = any(f.kind is Kind.INTEGRITY for f in findings)
    ok = all(steps.values()) and not integrity
    if integrity:
        proof_class = FAILED
    elif bound:
        proof_class = VERIFIED
    else:
        proof_class = UNBOUND
    return ProofResult(
        ok=ok, readable=readable, bound=bound, steps=steps, findings=findings,
        proof_class=proof_class, members_agree=members_agree and not integrity,
    )


def _verify_unsupported_entry(
    document: ProofDocument,
    entry: Entry,
    chain_entries: Optional[Dict[int, Entry]],
    findings: List[Finding],
    where: str,
    entries_document_present: bool,
) -> ProofResult:
    """SPEC §8.2 question 4 — the proof's own entry is an unsupported format or
    type. §8's steps 1-5 do not run, "each reads a member whose meaning at that
    format or type is unknown", while step 6's envelope comparison DOES, "because
    the envelope means the same at every format". An envelope disagreement found
    while every other step was unrunnable is still an integrity finding: the
    document is then FAILED, never possibly intact."""
    findings.append(
        Finding(
            Kind.CAPABILITY,
            where,
            "the entry inside this proof (seq %d) is %s, which this build does not "
            "implement, so steps 1-5 of §8 did not run: each reads a member whose meaning "
            "at that format or type is unknown. Only step 6's comparison of the five "
            "envelope members (§0.4) can run." % (entry.seq, describe_unsupported(entry)),
        )
    )
    steps: Dict[str, bool] = {}
    differences: List[str] = []
    if chain_entries is None:
        findings.append(
            Finding(
                Kind.NOTE,
                where,
                "step 6's envelope comparison did not run either: %s"
                % (
                    "the entries document was served and no entry could be read from it"
                    if entries_document_present
                    else "the entries document was not available"
                ),
            )
        )
    else:
        chain_entry = chain_entries.get(entry.seq)
        if chain_entry is None:
            findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "step 6's envelope comparison did not run either: the entries document "
                    "carries no entry at seq %d" % entry.seq,
                )
            )
        else:
            differences = _envelope_differences(entry, chain_entry, findings, where)
            steps["chainEnvelope"] = not differences
            for message in differences:
                findings.append(
                    Finding(
                        Kind.INTEGRITY,
                        where,
                        "the entry inside this proof disagrees with entry %d of the chain: %s"
                        % (entry.seq, message),
                    )
                )
    return ProofResult(
        ok=not differences,
        readable=False,
        bound=False,
        steps=steps,
        findings=findings,
        proof_class=FAILED if differences else UNSUPPORTED,
    )


def _envelope_differences(
    inside: Entry, chain: Entry, findings: List[Finding], where: str
) -> List[str]:
    """SPEC §8 step 6, against an entry one side cannot read: the five envelope
    members (§0.4), each comparison running where both sides' member is
    readable, and a note naming the member where it is not. Nothing else."""
    differences: List[str] = []
    for name, attribute in _ENVELOPE:
        if not (member_readable(inside, name) and member_readable(chain, name)):
            findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "step 6's %s comparison did not run: the %s of %s is not readable"
                    % (
                        name,
                        name,
                        "the proof's entry"
                        if not member_readable(inside, name)
                        else "the chain's " + element_label(chain),
                    ),
                )
            )
            continue
        left, right = getattr(inside, attribute), getattr(chain, attribute)
        if left != right:
            differences.append("%s differs (%s vs %s)" % (name, shown(left), shown(right)))
    return differences


def _draw_open_seq_compared(entry: Entry) -> Optional[int]:
    # §8 step 6: at formats 4 and 5 drawOpenSeq "is compared by the value §6.2e
    # gives it, so that absent and 0 agree" — absent being readable at format 4
    # only (§6.2d). Below format 4 the member does not exist.
    if entry.format_version in DRAW_OPEN_SEQ_VERSIONS:
        return entry.draw_open_seq_value
    return None


def _supported_differences(inside: Entry, chain: Entry) -> List[str]:
    """SPEC §8 step 6, against a SUPPORTED chain entry: **every member §6.1
    defines for its format and type is equal** — twelve at formats 1, 2 and 3,
    thirteen at formats 4 and 5 — not merely the hash.

    Comparing only ``entryHash`` would let a proof carry a *different* field set
    whose hash happens to be quoted correctly; the fields are what the caller
    just verified the root and the preimage against. ``tierStats`` is the member
    1.3 and 1.5 were each written to stop this comparison forgetting,
    ``drawOpenSeq`` is the one format 4 adds, and ``supplyTag`` the one format 6
    adds — fourteen there (1.23).
    """
    differences: List[str] = []
    members: List[Tuple[str, Any, Any]] = [
        ("seq", inside.seq, chain.seq),
        ("entryHash", inside.entry_hash, chain.entry_hash),
        ("prevEntryHash", inside.prev_entry_hash, chain.prev_entry_hash),
        ("merkleRoot", inside.merkle_root, chain.merkle_root),
        ("leafCount", inside.leaf_count, chain.leaf_count),
        ("salt", inside.salt_hex, chain.salt_hex),
        ("publishedAt", inside.published_at, chain.published_at),
        ("formatVersion", inside.format_version, chain.format_version),
        ("entryType", inside.entry_type, chain.entry_type),
        ("correctsSeq", inside.corrects_seq, chain.corrects_seq),
        ("correctionReason", inside.correction_reason, chain.correction_reason),
        ("tierStats", inside.tier_stats, chain.tier_stats),
    ]
    if (
        inside.format_version in DRAW_OPEN_SEQ_VERSIONS
        or chain.format_version in DRAW_OPEN_SEQ_VERSIONS
    ):
        members.append(
            ("drawOpenSeq", _draw_open_seq_compared(inside), _draw_open_seq_compared(chain))
        )
    if (
        inside.format_version in SUPPLY_TAG_VERSIONS
        or chain.format_version in SUPPLY_TAG_VERSIONS
    ):
        members.append(("supplyTag", inside.supply_tag, chain.supply_tag))
    for name, left, right in members:
        if left != right:
            differences.append("%s differs (%s vs %s)" % (name, shown(left), shown(right)))
    return differences
