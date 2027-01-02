"""Command line entry point.

    python -m verifier --dir  <path with artifacts>
    python -m verifier --base-url https://example.test

Exit codes are distinct per verdict so a caller can tell an unreachable server
from a broken ledger without parsing the text: 0 verified, 1 integrity failure,
2 incomplete, 3 nothing verified, 4 usage error. 5 is no verdict at all: this
program itself failed or its report could not be written, and the run says nothing
about the log.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .anchors import (
    OTS_CONTRADICTION,
    OTS_FAILED,
    OTS_INCOMPLETE,
    OTS_OUTCOMES,
    OTS_PENDING,
    OTS_UNAVAILABLE,
    OTS_UNVERIFIED,
    BundleError,
    parse_bundle,
    verify_bundle,
)
from . import rfc3161
from .canonical_json import DocumentNotRead, read_json
from .chain import (
    CARD_ISSUANCE,
    CORRECTION,
    DAILY_ROOT,
    DRAW_DIGITAL_CLOSE,
    DRAW_FOLLOWER_TYPES,
    DRAW_OPEN,
    DRAW_RESCHEDULE,
    DRAW_VOID,
    CARD_SUPERSESSION,
    PACK_COMMITMENTS,
    SUPPLY_ROSTER,
    ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS,
    LISTING_ENTRY_TYPES,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    EntriesRun,
    Entry,
    EntryError,
    MalformedEntry,
    commits_document,
    describe_unsupported,
    element_label,
    entry_hash,
    leaf_format_for,
    member_readable,
    parse_entries,
    verify_chain,
)
from . import commitment_document as commitments
from . import entry_set_pages as entry_sets
from . import void_references as voids
from . import reschedule_references as reschedules
from . import display
from . import supply
from . import pull_rates
from . import draw_ranking as rankings
from . import entrant_inclusion as inclusion
from . import answers
from .commitment import (
    CommitmentError,
    check_disclosed_holders,
    find_salt_reuse,
    salt_from_hex,
)
from .entries_pages import DEFAULT_MAX_CHAIN_ENTRIES
from .fetch import (
    DEFAULT_MAX_LEAF_SETS,
    ArtifactSet,
    LoadedDocument,
    add_card_files,
    load_card_folder,
    load_from_directory,
    load_from_https,
)
from .hashes import (
    MATCH,
    HashFormatError,
    MetadataUnsupported,
    artwork_content_hash,
    compare_metadata,
    metadata_content_hash,
    normalize_content_hash,
)
from .leaf import NONCE_LEAF_FORMATS
from .leafset import (
    BOUND,
    FAILED as LEAF_SET_FAILED,
    INCOMPLETE,
    UNBOUND as LEAF_SET_UNBOUND,
    LeafSetError,
    UnimplementedLeafFormat,
    judge_unimplemented_leaf_format,
    parse_leaf_set,
    verify_leaf_set,
)
from . import proof as proofs
from .report import (
    EXIT_CODES,
    FAILED_CHECK,
    GOOD,
    NO,
    PARTLY,
    SPEC_VERSION,
    UNCHECKED,
    Answer,
    CapabilityError,
    Finding,
    IntegrityError,
    Kind,
    Report,
    Status,
    UsageError,
    Verdict,
    VerifierError,
    paragraph,
)

#: Chain problems that are evidence about the record itself.
_INTEGRITY_CATEGORIES = (
    Category.LINK,
    Category.ORDER,
    Category.MALFORMED,
    Category.HASH,
    Category.DRAW_LIFECYCLE,
)

#: Chain problems that mean "this build cannot read that entry".
#:
#: §0.3 names reporting "I cannot read this" as "this record is inconsistent"
#: the single most damaging mistake a verifier can make, and this is the table
#: that keeps the chain path out of it. An entry in a format version this build
#: does not implement lands here, is printed under CAPABILITY FAILURES, and can
#: never reach the INTEGRITY heading or the FAILED verdict.
_CAPABILITY_CATEGORIES = (Category.CAPABILITY, Category.LIMIT)

#: Chain problems that mean "you were not given the whole thing".
#:
#: **CORRECTION belongs here, and putting it under integrity was an inversion.**
#: "This entry corrects seq N, which is not in this log" is the same fact as
#: FRAGMENT — the reader downloaded a window that does not reach back far
#: enough — and FRAGMENT was already classified as availability two lines up.
#: An honest chain, fetched as a suffix, was being reported as tampered with.
#: Found by review. A correction pointing at an entry that IS present but is not
#: earlier is a different matter, and §6.2 refuses to hash it, so it arrives as
#: MALFORMED rather than through here.
#: DRAW_OPEN_ABSENT (§6.4's fourth pass) is the same fact again: a close
#: or snapshot whose open is not in the run that was handed over.
_AVAILABILITY_CATEGORIES = (
    Category.EMPTY,
    Category.FRAGMENT,
    Category.CORRECTION,
    Category.DRAW_OPEN_ABSENT,
)

#: The chain problems that speak to C1 — "recompute every entry hash from its
#: published fields and compare" — rather than to C2's sequence-and-link
#: arithmetic. Used to keep them OUT of C2's score; C1's own wording is built
#: from the partition §12 prescribes, because "the hashes disagree" and "§0.5
#: refused to hash this at all" are different sentences and this tuple cannot
#: say which of the two happened.
_C1_CATEGORIES = (Category.HASH, Category.MALFORMED)

_UNSUPPORTED_CLASSES = (UNSUPPORTED_FORMAT, UNSUPPORTED_TYPE)


def verify_artifacts(
    artifacts: ArtifactSet,
    holder_ids: Sequence[str] = (),
    metadata_objects: Sequence[Tuple[str, object]] = (),
    artwork: Sequence[Tuple[str, bytes]] = (),
    tsa_roots: Optional[rfc3161.TrustRoots] = None,
    metadata_pairings: Sequence[Tuple[str, object, str]] = (),
    beacon_documents: Sequence[Tuple[str, bytes]] = (),
    rank_statements: Sequence[Tuple[object, object, object]] = (),
    inclusion_queries: Sequence[Tuple[object, object]] = (),
    rank_limit: int = 1000,
) -> Report:
    """Run every check §12 asks for over whatever artifacts were obtained.

    ``beacon_documents`` are drand Quicknet beacon records the operator supplied,
    as ``(origin, raw bytes)`` (§10.5), beside any ``beacon-*.json`` a directory
    held. ``rank_statements`` are ``(draw_open seq, rank, entry reference)`` and
    ``inclusion_queries`` ``(draw_open seq, entry reference)`` (§6.2v, §6.2w):
    the operator's, in no published artifact, and checked — never trusted.
    ``rank_limit`` is how many ranks of a recomputed ranking the report lists;
    the whole order is computed whatever it is.

    ``metadata_pairings`` are card metadata objects each with the committed
    value the operator names for it (§2.2: *this object is that card's* is the
    operator's statement, because no published artifact pairs an object with a
    card). ``metadata_objects`` are objects with no pairing stated.

    ``tsa_roots`` are the reader's RFC 3161 trust roots (§10.3.6): the only
    place a root may come from. None, or none in it, and no rfc3161 anchor is
    counted.
    """
    report = Report(source=artifacts.description)
    report.findings.extend(artifacts.findings)
    tsa_roots = tsa_roots if tsa_roots is not None else rfc3161.TrustRoots()

    entries: List[Entry] = []
    classes: List[str] = []
    entries_by_seq: Dict[int, Entry] = {}
    recomputed_entry_hashes: Dict[int, str] = {}
    chain_ok_from_genesis: Optional[bool] = None
    chain_verdict = None
    #: §6.2t: per element of the run, "supported AND its hash reproduces" — what
    #: counts for every supply rule.
    reproduced: List[bool] = []
    #: §6.2s question 6 and §6.2t rule 4: every leaf shown to this run, bound.
    shown_leaves: List["supply.ShownLeaf"] = []
    card_documents_obtained = set()

    # -- the chain (C1, C2) -------------------------------------------------
    if artifacts.entries is None:
        report.observe("entries document (§9.1): NOT AVAILABLE")
        report.mark("C1", Status.NOT_EXERCISED, "no entries document was available")
        report.mark("C2", Status.NOT_EXERCISED, "no entries document was available")
    else:
        run = artifacts.entries.parsed
        if isinstance(run, EntriesRun):
            # §9.1 (1.16): the run a completed walk obtained, and the head it is
            # the log through — never more than that (§11's limit 12).
            report.observe(
                "entries (§9.1): walked %d page(s), pinned at headSeq %d: %s"
                % (run.pages, run.head_seq, artifacts.entries.origin)
            )
            report.count("entries pages walked", run.pages)
        else:
            report.observe("entries document (§9.1): " + artifacts.entries.origin)
        entries_notes: List[str] = []
        try:
            # The per-element refusals parse_entries returns are NOT reported
            # here. Each refused element is still in `entries`, in its place
            # (§6.4), and verify_chain reports it once; reporting the refusal
            # here as well was harmless only while the element was dropped.
            entries, _refusals, entries_notes = parse_entries(
                artifacts.entries.parsed, artifacts.entries.origin
            )
        except CapabilityError as exc:
            # An envelope version this build cannot read. The record may be
            # perfectly intact, and saying otherwise is §0.3's inversion.
            entries = []
            report.findings.append(exc.as_finding())
        except EntryError as exc:
            # A refusal of the DOCUMENT, not of one element: a count that
            # disagrees with its array, or a run out of ascending order.
            entries = []
            report.integrity(str(exc), artifacts.entries.origin)
        for note in entries_notes:
            report.note(note, artifacts.entries.origin)

        verdict = verify_chain(entries)
        classes = list(verdict.classes)
        report.count("entries read", len(entries))
        report.count("entry hashes reproduced", verdict.hashes_reproduced)
        if verdict.count(MALFORMED):
            report.count("entries refused as malformed", verdict.count(MALFORMED))
        unsupported_count = sum(verdict.count(kind) for kind in _UNSUPPORTED_CLASSES)
        if unsupported_count:
            report.count("entries this build does not support", unsupported_count)

        for problem in verdict.problems:
            # Which taxonomy a chain problem belongs to is decided by an explicit
            # table, not by a default: "you were not given the whole chain" and
            # "this chain does not hold" are different claims (§0.3, §6.4).
            if problem.category in _AVAILABILITY_CATEGORIES:
                report.availability(_word_incomplete(problem), artifacts.entries.origin)
            elif problem.category in _CAPABILITY_CATEGORIES:
                report.capability(problem.render(), artifacts.entries.origin)
            elif problem.category in _INTEGRITY_CATEGORIES:
                report.integrity(problem.render(), artifacts.entries.origin)
            else:  # pragma: no cover - a category added without a home here
                report.integrity(
                    "%s (uncategorised chain problem)" % problem.render(),
                    artifacts.entries.origin,
                )

        _mark_c1(report, verdict, len(entries))
        _mark_c2(report, verdict, entries)
        chain_ok_from_genesis = verdict.ok
        chain_verdict = verdict

        for entry, kind in zip(entries, classes):
            if kind == SUPPORTED:
                try:
                    reproduced.append(entry_hash(entry) == entry.entry_hash)
                except (CapabilityError, MalformedEntry, EntryError):  # pragma: no cover
                    reproduced.append(False)
            else:
                reproduced.append(False)
            if not member_readable(entry, "seq"):
                continue
            entries_by_seq.setdefault(entry.seq, entry)
            if kind != SUPPORTED:
                # Its entryHash is a published value, not a checked one (§6.4).
                # Leaving the seq out of this map is what makes every downstream
                # comparison say "not independently recomputed" rather than
                # quietly comparing against the publisher's own number.
                continue
            try:
                recomputed_entry_hashes.setdefault(entry.seq, entry_hash(entry))
            except (CapabilityError, MalformedEntry, EntryError):  # pragma: no cover
                pass

        _observe_entries(report, entries, classes, artifacts.entries.origin)
        _note_listing_regression(report, entries, classes, artifacts.entries.origin)

        # -- salt reuse (C8) ------------------------------------------------
        if entries:
            _mark_c8(report, entries, classes, artifacts.entries.origin)

    # -- leaf sets (C3) -----------------------------------------------------
    # What each of a holder's files is until something below says otherwise.
    report.card_files.update((name, CARD_NOT_CHECKED) for name in artifacts.card_files)
    report.card_failures += [
        f for f in artifacts.findings if f.kind is Kind.INTEGRITY and f.where in report.card_files]
    leaf_set_digests: Dict[int, str] = {}
    leaves_by_seq: Dict[int, list] = {}
    all_leaves = []
    outcomes = {BOUND: 0, LEAF_SET_FAILED: 0, INCOMPLETE: 0, LEAF_SET_UNBOUND: 0, "unreadable": 0}
    read_leaf_sets = 0
    for document in artifacts.leaf_sets:
        try:
            parsed = parse_leaf_set(document.raw, document.origin)
        except UnimplementedLeafFormat as exc:
            # §7.2: which of two classes this is, the chain's entry says.
            said = judge_unimplemented_leaf_format(exc, entries_by_seq.get(exc.seq))
            report.findings.extend(said)
            failed = any(finding.kind is Kind.INTEGRITY for finding in said)
            outcomes[LEAF_SET_FAILED if failed else "unreadable"] += 1
            if failed:
                _answer_card_file(report, document.origin, None, said)
            continue
        except CapabilityError as exc:
            report.add_error(exc)
            outcomes["unreadable"] += 1
            continue
        except (LeafSetError, IntegrityError) as exc:
            report.add_error(exc)
            outcomes[LEAF_SET_FAILED] += 1
            _answer_card_file(report, document.origin, None, report.findings[-1:])
            continue
        read_leaf_sets += 1
        card_documents_obtained.add(parsed.seq)
        leaf_set_digests[parsed.seq] = parsed.digest_hex
        leaves_by_seq[parsed.seq] = parsed.leaves
        all_leaves.extend(parsed.leaves)
        report.observe(
            "leaf set seq %d (%d leaves, sha256 %s): %s"
            % (parsed.seq, len(parsed.leaves), parsed.digest_hex, document.origin)
        )

        if document.etag:
            # §9.2 — the caller holds a published digest for these bytes. It is
            # a transport hint, and §9.2 says a verifier "MUST NOT treat a
            # mismatch as an integrity failure on its own": a CDN may rewrite an
            # ETag over intact bytes. This was report.integrity, which turned a
            # stale cache into FAILED over a record whose root, chain binding
            # and leafSetSha256 all held. What the bytes
            # prove is decided by those checks, which read the bytes received.
            if document.etag != parsed.digest_hex:
                report.note(
                    "TRANSPORT METADATA, NOT AN INTEGRITY FINDING: the published digest "
                    "(ETag) for this document is %s but the bytes received hash to %s. "
                    "§9.2 forbids treating that mismatch as an integrity failure on its "
                    "own; the root, the chain binding and any leafSetSha256 are checked "
                    "against the bytes received, and they decide what those bytes prove."
                    % (display.shown(document.etag), parsed.digest_hex),
                    document.origin,
                )
            else:
                report.note(
                    "the bytes received match the published digest %s" % document.etag,
                    document.origin,
                )

        result = verify_leaf_set(parsed, entries_by_seq.get(parsed.seq), document.origin)
        report.findings.extend(result.findings)
        outcomes[result.outcome] += 1
        if result.outcome in (BOUND, LEAF_SET_FAILED):
            _answer_card_file(
                report, document.origin, parsed.seq if result.outcome == BOUND else None,
                result.findings, one_card=len(parsed.leaves) == 1)
        if result.outcome == BOUND:
            shown_leaves.extend(
                supply.ShownLeaf(parsed.seq, leaf, document.origin) for leaf in parsed.leaves
            )

    sealed = sum(
        1
        for f in artifacts.findings
        if f.kind is Kind.NOTE and f.message.startswith(SEALED_LEAF_SET_NOTE)
    )
    _mark_c3(
        report, outcomes, len(artifacts.leaf_sets), read_leaf_sets, sealed,
        held=sum(document.origin in report.card_files for document in artifacts.leaf_sets))
    if sealed:
        report.count("card_issuance leaf sets sealed", sealed)
    if read_leaf_sets:
        report.count("leaf sets read", read_leaf_sets)

    # -- commitment documents (C11) ------------------------------------------
    # Owed by every SUPPORTED entry whose type commits a document (§6.2f) —
    # decided from the classified chain, never from the documents offered.
    documents_by_seq: Dict[int, LoadedDocument] = {}
    for document in artifacts.commitments:
        documents_by_seq.setdefault(document.seq, document)
    commitment_outcomes = {name: 0 for name in commitments.OUTCOMES}
    commitment_results: Dict[int, "commitments.CommitmentResult"] = {}
    owed = 0
    for entry, kind in zip(entries, classes):
        if kind != SUPPORTED or not commits_document(entry.format_version, entry.entry_type):
            continue
        owed += 1
        document = documents_by_seq.pop(entry.seq, None)
        result = commitments.verify_commitment_document(
            entry,
            None if document is None else document.raw,
            artifacts.entries.origin if document is None else document.origin,
            etag=None if document is None else document.etag,
            unobtained=artifacts.commitments_unobtained.get(entry.seq),
        )
        report.findings.extend(result.findings)
        commitment_outcomes[result.outcome] += 1
        commitment_results[entry.seq] = result
        if document is not None:
            report.observe(
                "commitment document for seq %d (%d bytes, sha256 %s): %s"
                % (entry.seq, len(document.raw), result.digest_hex or "not computed",
                   document.origin)
            )
    for seq, document in sorted(documents_by_seq.items()):
        result = commitments.verify_stray_commitment_document(
            seq, entries_by_seq.get(seq), document.origin
        )
        report.findings.extend(result.findings)
        commitment_outcomes[result.outcome] += 1
    _mark_c11(report, commitment_outcomes, owed, len(artifacts.commitments))

    # -- entry sets (C12) ----------------------------------------------------
    # Owed by every SUPPORTED snapshot (§9.7), and held to the document C11
    # bound for it — never to what the pages say they commit. A SUPPORTED close's
    # set is sealed (1.14, §6.2h): owed by nothing, and SEALED unless a set for
    # it was offered anyway, which is then checked exactly as a snapshot's.
    walks = dict(artifacts.entry_sets)
    set_outcomes = {name: 0 for name in entry_sets.OUTCOMES}
    set_results_by_seq: Dict[int, "entry_sets.EntrySetResult"] = {}
    set_walks_by_seq: Dict[int, "entry_sets.EntrySetWalk"] = {}
    sets_owed = 0
    for entry, kind in zip(entries, classes):
        if kind != SUPPORTED or entry.entry_type not in entry_sets.ENTRY_SET_COMMITMENTS:
            continue
        if entry.entry_type in entry_sets.PUBLISHED_ENTRY_SETS:
            sets_owed += 1
        walk = walks.pop(entry.seq, None)
        result = entry_sets.verify_entry_set(
            entry,
            walk,
            commitment_results.get(entry.seq),
            artifacts.entries.origin if walk is None else walk.origin,
        )
        report.findings.extend(result.findings)
        set_outcomes[result.outcome] += 1
        # §6.2v and §6.2w (1.24) read a snapshot's identifiers from here, and only
        # where this outcome is RECOMPUTED.
        set_results_by_seq[entry.seq] = result
        if walk is not None:
            set_walks_by_seq[entry.seq] = walk
        if walk is not None and walk.page_read and entry_sets.states_no_count(
            commitment_results.get(entry.seq)
        ):
            # §6.2y: not how many identifiers the pages hold, nor how many pages. Where the
            # walk stopped can be either, so the notes that tell it go too.
            unreached = {id(note) for note in walk.unreached}
            report.findings[:] = [f for f in report.findings if id(f) not in unreached]
            report.observe(
                "entry set offered for seq %d, a close whose document states no count (digest not "
                "recomputed): %s" % (entry.seq, walk.origin)
            )
        elif walk is not None and walk.pages:
            report.observe(
                "entry set for seq %d (%d identifier(s) over %d page(s), digest %s): %s"
                % (entry.seq, len(walk.identifiers), walk.pages,
                   "recomputed " + result.recomputed if result.recomputed else "not recomputed",
                   walk.origin)
            )
    for seq, walk in sorted(walks.items()):
        result = entry_sets.verify_stray_entry_set(seq, entries_by_seq.get(seq), walk.origin)
        report.findings.extend(result.findings)
        set_outcomes[result.outcome] += 1
    _mark_c12(report, set_outcomes, sets_owed, len(artifacts.entry_sets))

    # -- a void's references (C13) -----------------------------------------
    # Owed by every SUPPORTED draw_void (§6.2k), and asked only of a document
    # C11 bound: the snapshot it names, that snapshot's round, and the
    # publisher's clock against that round.
    void_outcomes = {name: 0 for name in voids.OUTCOMES}
    for entry, kind in zip(entries, classes):
        if kind != SUPPORTED or entry.entry_type != DRAW_VOID:
            continue
        result = voids.verify_void_references(
            entry,
            commitment_results.get(entry.seq),
            entries,
            classes,
            commitment_results,
            artifacts.entries.origin,
        )
        report.findings.extend(result.findings)
        void_outcomes[result.outcome] += 1
    _mark_c13(report, void_outcomes)

    # -- a reschedule's references (C15, 1.20) -----------------------------------
    # Owed by every SUPPORTED draw_reschedule (§6.2o), and asked only of a
    # document C11 bound: the snapshot it names, that it froze an entry, the
    # round in force before it, and the publisher's clock against its new round.
    reschedule_outcomes = {name: 0 for name in reschedules.OUTCOMES}
    reschedule_results = []
    for entry, kind in zip(entries, classes):
        if kind != SUPPORTED or entry.entry_type != DRAW_RESCHEDULE:
            continue
        result = reschedules.verify_reschedule_references(
            entry,
            commitment_results.get(entry.seq),
            entries,
            classes,
            commitment_results,
            artifacts.entries.origin,
        )
        report.findings.extend(result.findings)
        reschedule_outcomes[result.outcome] += 1
        reschedule_results.append(result)
    # The round in force is reported only once every finding of the run is known
    # (§6.2o): its line keeps this place among the others, and is written last.
    rounds_in_force_at = len(report.lines)
    _mark_c15(report, reschedule_outcomes)

    # -- inclusion proofs (C4) ---------------------------------------------
    counted = {name: 0 for name in proofs.PROOF_CLASSES}
    for document, parsed in _parsed_again(artifacts.proofs, report):
        result = proofs.classify_proof(
            parsed,
            # `entries_by_seq or None` and not `artifacts.entries is not None`.
            # A present-but-unreadable entries document — an envelope version
            # this build cannot read, or one with no readable element — left this
            # passing an EMPTY dict, and step 6 then reported "the proof names
            # entry N, which is not in the entries document" as an INTEGRITY
            # finding. The entry is missing from a document this program could
            # not read, which is availability. Same inversion as the chain's,
            # one call site along.
            entries_by_seq or None,
            chain_ok_from_genesis,
            leaf_set_digests,
            document.origin,
            entries_document_present=artifacts.entries is not None,
        )
        report.findings.extend(result.findings)
        counted[result.proof_class] += 1
        if result.proof_class == proofs.VERIFIED:
            _answer_card_file(report, document.origin, result.document.entry.seq)
        elif result.proof_class in (proofs.FAILED, proofs.MALFORMED):
            _answer_card_file(report, document.origin, None, result.findings)
        report.observe(_describe_proof(result, document.origin))
        proof_document = result.document
        if proof_document is not None and proof_document.entry is not None:
            if member_readable(proof_document.entry, "seq"):
                card_documents_obtained.add(proof_document.entry.seq)
            if result.members_agree and proof_document.leaf is not None:
                shown_leaves.append(
                    supply.ShownLeaf(proof_document.entry.seq, proof_document.leaf, document.origin)
                )

    _mark_c4(report, counted, sum(counted.values()))
    report.card_metadata_hashes.update(
        item.leaf.metadata_content_hash for item in shown_leaves
        if item.origin in report.card_files)

    # -- holder commitments (C5) -------------------------------------------
    disclosed: List[str] = list(holder_ids)
    for document in artifacts.holder_disclosures:
        payload = document.parsed
        if isinstance(payload, dict):
            for key in ("holderIds", "holders"):
                value = payload.get(key)
                if isinstance(value, list):
                    disclosed.extend(item for item in value if isinstance(item, str))
    disclosed = list(dict.fromkeys(disclosed))

    if not disclosed:
        report.mark(
            "C5",
            Status.NOT_EXERCISED,
            "no holder id was disclosed to this run (pass --holder-id, or place a "
            "document carrying holderIds in the directory)",
        )
    elif not entries:
        report.mark(
            "C5",
            Status.NOT_EXERCISED,
            "holder ids were supplied but no published salt was available to recompute "
            "against",
        )
    else:
        computed = 0
        unreadable_versions = 0
        for entry, kind in zip(entries, classes):
            if kind in _UNSUPPORTED_CLASSES:
                # An entry this build cannot read: its `salt` is not guaranteed to
                # mean what §4 says, and which commitment construction applies is
                # selected by a format (or type) this build does not implement.
                unreadable_versions += 1
                report.capability(
                    "entry %d is %s, which this build does not implement, so its holder "
                    "commitments cannot be derived. The record may be perfectly intact."
                    % (entry.seq, describe_unsupported(entry)),
                    artifacts.entries.origin,
                )
                continue
            if kind != SUPPORTED:
                # Refused as malformed. Its own finding is the integrity one, and
                # a member named `salt` on a refused record may be the defect
                # (§0.4): no commitment is derived under it.
                continue
            if leaf_format_for(entry.format_version, entry.entry_type) is None:
                # A supported type that commits no leaves — a draw_open (§6.2f)
                # — has no holder commitments to derive. Not a capability
                # finding: there is nothing this build cannot do here.
                continue
            try:
                salt = salt_from_hex(entry.salt_hex)
            except CommitmentError as exc:
                report.integrity("entry %d: %s" % (entry.seq, exc))
                continue
            # Only this entry's own leaves: a commitment is computed under
            # this entry's salt, so leaves published under another salt are not
            # comparable to it.
            leaves_here = leaves_by_seq.get(entry.seq, [])
            try:
                result = check_disclosed_holders(
                    disclosed,
                    salt,
                    leaves_here,
                    entry.salt_hex,
                    entry.format_version,
                    entry.entry_type,
                )
            except CapabilityError as exc:
                unreadable_versions += 1
                report.add_error(exc)
                continue
            except CommitmentError as exc:
                report.integrity("entry %d: %s" % (entry.seq, exc))
                continue
            for holder_id in disclosed:
                matched = result.matched.get(holder_id, [])
                computed += 1
                if entry.format_version == 1:
                    report.note(
                        "DISCLOSURE (not a proof): under entry %d's salt, holder %s commits "
                        "to %s, which accounts for %d of the %d published leaves examined. "
                        "Nothing in the log commits to the disclosed set of accounts being "
                        "complete (§11.5)."
                        % (
                            entry.seq,
                            holder_id,
                            result.commitments[holder_id],
                            len(matched),
                            len(leaves_here),
                        )
                    )
                else:
                    # At v2 there is no single value to quote: the commitment is
                    # keyed to (editionId, serialNo) as well, so the check is one
                    # candidate per card. Quoting "the" commitment here would be
                    # quoting a number that does not exist.
                    report.note(
                        "DISCLOSURE (not a proof): entry %d is format %d, where the "
                        "commitment is per card, so id %s has one candidate value per leaf "
                        "rather than one value. Recomputing all %d of them against this "
                        "entry's salt accounts for %d published leaf/leaves. Nothing in the "
                        "log commits to the disclosed set of accounts being complete "
                        "(§11.5)."
                        % (
                            entry.seq,
                            entry.format_version,
                            holder_id,
                            len(leaves_here),
                            len(matched),
                        )
                    )
        if computed:
            report.mark(
                "C5",
                Status.CHECKED,
                "recomputed %d holder commitment set(s) from %d disclosed id(s) against the "
                "published salts, selecting the construction by each entry's format and type "
                "(§0.3, §4)" % (computed, len(disclosed)),
            )
        elif unreadable_versions:
            report.mark(
                "C5",
                Status.NOT_EXERCISED,
                "%d entry/entries declare a format or type whose holder-commitment "
                "construction this build does not implement" % unreadable_versions,
            )
        else:
            report.mark(
                "C5",
                Status.NOT_EXERCISED,
                "holder ids were supplied and no entry could be used to recompute against",
            )

    # -- metadata content hashes (C6) --------------------------------------
    #
    # §2.2 and §12's counting rule, since 1.22. Every object supplied gets exactly
    # one class — recomputed (with the schema version it was held to), malformed
    # (integrity, the object's own) or unsupported (capability) — and every
    # pairing of a recomputed object with a committed value exactly one of match
    # or mismatch (integrity, of the pairing). An object that was not recomputed
    # was not compared, and is never reported as matching or not matching. A
    # mismatch is a statement about the pair, never about a leaf, an entry or the
    # chain, whose arithmetic reads no metadata object.
    #
    # Where a compared value came from (§2.2: "reported as the operator's unless
    # the run read it from a leaf"). This run reads no committed value from a
    # leaf for a supplied object: every value in ``metadata_pairings`` is the
    # operator's statement, and match and mismatch name it so. What the run can
    # add is whether a leaf in the leaf sets it examined carries that value —
    # an observation, not a reading of the value from that leaf, and no claim
    # that those leaf sets are bound (C3 says that).
    #: Every object C6 recomputes, by any route: §6.2q compares each with a bound
    #: roster row whose metadataContentHash it opens (in _verify_supply).
    recomputed_metadata: List["supply.RecomputedMetadata"] = []
    supplied_metadata: List[Tuple[str, object, Optional[str]]] = (
        [(document.origin, document.parsed, None) for document in artifacts.metadata_objects]
        + [(origin, payload, None) for origin, payload in metadata_objects]
        + [(origin, payload, committed) for origin, payload, committed in metadata_pairings]
    )
    if not supplied_metadata:
        report.mark(
            "C6",
            Status.NOT_EXERCISED,
            "no card metadata object was supplied (pass --metadata FILE, or "
            "--metadata-committed FILE HASH, or place one in the directory)",
        )
    else:
        recomputed_by_version: Dict[int, int] = {}
        malformed_objects = 0
        unsupported_objects = 0
        matches = 0
        mismatches = 0
        not_compared = 0
        refused_values = 0
        stated_carried = 0
        stated_not_carried = 0
        known = {leaf.metadata_content_hash for leaf in all_leaves}
        for origin, payload, committed in supplied_metadata:
            if committed is not None:
                try:
                    normalize_content_hash(committed, "the value the operator stated for it")
                except HashFormatError as exc:
                    # §2.2: refused as §0 and §2.1 say, before anything is
                    # compared. The value's defect, and none of the four outcomes.
                    refused_values += 1
                    report.usage(
                        "the value the operator stated for this metadata object is not a "
                        "content hash in §2.1's form, so the object was not classified or "
                        "compared: %s"
                        % exc,
                        origin,
                    )
                    continue
            try:
                digest = metadata_content_hash(payload)
            except MetadataUnsupported as exc:
                unsupported_objects += 1
                report.capability(
                    "card metadata NOT CHECKED: %s It was neither compared nor refused."
                    % exc.message,
                    origin,
                )
                continue
            except HashFormatError as exc:
                malformed_objects += 1
                report.integrity(
                    "card metadata refused as MALFORMED, so no hash was recomputed or compared "
                    "(the supplied object's own defect, not a finding about any leaf, entry "
                    "or chain): %s" % exc,
                    origin,
                )
                continue
            version = payload["formatVersion"]  # type: ignore[index]
            recomputed_by_version[version] = recomputed_by_version.get(version, 0) + 1
            recomputed_metadata.append(
                supply.RecomputedMetadata(origin, payload, digest.split(":", 1)[1])
            )
            held = "held to the metadata formatVersion %d schema" % version
            if committed is None:
                not_compared += 1
                bare = digest.split(":", 1)[1]
                carried = ""
                if known:
                    carried = (
                        "; a leaf in the leaf sets examined carries that value"
                        if bare in known
                        else "; no leaf in the leaf sets examined carries that value (a note, "
                        "not a mismatch: nothing claimed it would be there)"
                    )
                report.note(
                    "metadata %s hashes to %s. No committed value was named for it, so it was "
                    "hashed and not compared%s" % (held, digest, carried),
                    origin,
                )
                continue
            result = compare_metadata(payload, committed, "the value the operator stated for it")
            stated = (
                "the value sha256:%s the operator stated for it (not read from a leaf by this "
                "run)" % result.committed
            )
            if not known:
                carriage = "no leaf was examined, so no leaf was checked for that value"
            elif result.committed in known:
                stated_carried += 1
                carriage = (
                    "a leaf in the leaf sets examined also carries that value (compared with "
                    "the leaves, not taken from one; whether those leaf sets are bound to the "
                    "chain is C3's finding)"
                )
            else:
                stated_not_carried += 1
                carriage = "no leaf in the leaf sets examined carries that value"
            if result.outcome == MATCH:
                matches += 1
                report.note(
                    "metadata %s MATCHES %s: those 32 bytes commit to exactly this object. "
                    "The value is the operator's, so this match alone does not show that the "
                    "log committed it; %s. A match shows what those bytes commit, not that it "
                    "is true (§11.17)" % (held, stated, carriage),
                    origin,
                )
            else:
                mismatches += 1
                report.integrity(
                    "metadata MISMATCH, %s: it hashes to %s, not to %s; %s. The supplied "
                    "object is not the object those 32 bytes commit; which of the two differs "
                    "is not shown, and this is no finding about any leaf, entry or chain"
                    % (held, digest, stated, carriage),
                    origin,
                )

        recomputed = sum(recomputed_by_version.values())
        parts = []
        if recomputed:
            parts.append(
                "recomputed %d metadata content hash(es) from SCJ (§1, §2.2) — %s"
                % (
                    recomputed,
                    ", ".join(
                        "%d held to the formatVersion %d schema" % (count, version)
                        for version, count in sorted(recomputed_by_version.items())
                    ),
                )
            )
            parts.append("%d matched the value the operator stated for it" % matches)
            parts.append("%d did not (mismatch)" % mismatches)
            if matches or mismatches:
                parts.append(
                    "every value compared was stated by the operator, none read from a leaf "
                    "by this run (%s); a match or mismatch is about that pair, not about the "
                    "chain"
                    % (
                        "%d carried by a leaf in the leaf sets examined, %d by none"
                        % (stated_carried, stated_not_carried)
                        if known
                        else "no leaf was examined"
                    )
                )
            parts.append("%d hashed and not compared, no committed value named" % not_compared)
        parts.append("%d refused as malformed" % malformed_objects)
        parts.append(
            "%d not checked, a format version this build does not read (capability)"
            % unsupported_objects
        )
        if refused_values:
            parts.append("%d not classified, its committed value refused" % refused_values)
        detail = "; ".join(parts)
        if malformed_objects or mismatches:
            report.mark("C6", Status.FAILED, detail)
        elif recomputed:
            report.mark("C6", Status.CHECKED, detail)
        else:
            # Nothing was recomputed: every object raised a CAPABILITY error, or
            # had its committed value refused. C6 never reads as checked on the
            # strength of objects it could not read (§12) — and without this
            # branch it kept the default record and rendered "no artifact
            # requiring this check was present", which is false.
            report.mark(
                "C6",
                Status.NOT_EXERCISED,
                "%d metadata object(s) were supplied and none was recomputed: %s. An "
                "unsupported object may be perfectly well formed; this is a limit of this "
                "program." % (len(supplied_metadata), detail),
            )

    # -- the capped supply (C16, C17; §6.2p-§6.2u) -----------------------------
    #
    # After C6, so that §6.2q's comparison of a roster row with the card's own
    # record is made for every metadata object C6 recomputed, whatever route it
    # came by — not only for metadata-<seq>.json beside evidence.
    supply_result = _verify_supply(
        report,
        artifacts,
        entries,
        classes,
        chain_verdict,
        reproduced,
        commitment_results,
        shown_leaves,
        card_documents_obtained,
        recomputed_metadata,
    )
    _settle_card_answers(
        report, artifacts, supply_result, {item.seq for item in shown_leaves}, bool(entries))

    # -- artwork content hashes (§2.3, not a conformance item) --------------
    known_artwork = {leaf.artwork_content_hash for leaf in all_leaves}
    for origin, data in artwork:
        digest = artwork_content_hash(data)
        bare = digest.split(":", 1)[1]
        report.note(
            "artwork hashes to %s, which %s a published leaf in the leaf sets examined"
            % (digest, "matches" if bare in known_artwork else "does NOT match"),
            origin,
        )

    # -- anchors (C7, C14) ----------------------------------------------------
    anchors_checked = 0
    anchors_failed = 0
    confirmed_by_kind = {"rfc3161": 0, "opentimestamps": 0}
    rfc3161_outcomes = {name: 0 for name in rfc3161.OUTCOMES}
    ots_outcomes = {name: 0 for name in OTS_OUTCOMES}
    round_answers = {name: 0 for name in rfc3161.ROUND_ANSWERS}
    #: §10.3.7's answers per anchored entry, for C18's report of what an anchor
    #: shows about the entry naming a ranking's round (§6.2v).
    round_answers_by_seq: Dict[int, List[str]] = {}
    anchors_against_recomputed = 0
    anchors_against_declared = 0
    if artifacts.bundles:
        if tsa_roots:
            for cert, source in zip(tsa_roots.certificates, tsa_roots.sources):
                report.observe(
                    "RFC 3161 trust root (--tsa-root %s): %s, sha256 %s"
                    % (display.shown_path(source), cert.subject_text(), cert.sha256)
                )
        else:
            report.observe(
                "RFC 3161 trust roots: none supplied (--tsa-root), so no rfc3161 anchor can be "
                "counted as an external confirmation (§10.3.6)"
            )
    anchor_work = rfc3161.RunWork()  # §10.3.9: one for the run, not one for each bundle
    bundles_read = 0
    for document, parsed in _parsed_again(artifacts.bundles, report):
        bundles_read += 1
        try:
            bundle = parse_bundle(parsed, document.origin)
        except CapabilityError as exc:
            report.add_error(exc)
            continue
        except (BundleError, IntegrityError) as exc:
            report.add_error(exc)
            anchors_failed += 1
            continue
        chain_entry = entries_by_seq.get(bundle.entry_seq)
        recomputed = recomputed_entry_hashes.get(bundle.entry_seq)
        if recomputed is None:
            anchors_against_declared += len(bundle.anchors)
        else:
            anchors_against_recomputed += len(bundle.anchors)
        result = verify_bundle(
            bundle,
            recomputed,
            document.origin,
            published_at_ms=(
                chain_entry.published_at
                if chain_entry is not None and member_readable(chain_entry, "publishedAt")
                else None
            ),
            trust=tsa_roots,
            round_number=_bound_round(commitment_results.get(bundle.entry_seq)),
            run=anchor_work,
        )
        report.findings.extend(result.findings)
        report.observe(
            "anchor bundle for seq %d (%d anchor(s)): %s"
            % (bundle.entry_seq, len(bundle.anchors), document.origin)
        )
        anchors_checked += result.checked
        for kind, count in result.confirmed_by_kind.items():
            confirmed_by_kind[kind] += count
        for outcome in result.rfc3161:
            rfc3161_outcomes[outcome.outcome] += 1
            if outcome.round_answer is not None:
                round_answers[outcome.round_answer] += 1
                round_answers_by_seq.setdefault(bundle.entry_seq, []).append(outcome.round_answer)
        for ots in result.opentimestamps:
            ots_outcomes[ots.outcome] += 1
        if any(finding.kind is Kind.INTEGRITY for finding in result.findings):
            anchors_failed += 1

    # §10.2: external confirmations are counted PER KIND. An rfc3161 anchor counts
    # on §10.3's confirmation and an opentimestamps one on §10.4.1's, and a
    # single total read as though both met one rule — which is how 1.12's C7
    # line told a reader three anchors were "externally confirmed" when two of
    # them had been checked against nobody's signature.
    #
    # And until 1.15 this line said "opentimestamps 1 ... no blockchain was
    # queried" in one breath: a count and the sentence that withdraws it. The
    # count rested on the proof's digest and the publisher's state, both
    # publisher-written, so a pending-only proof counted.
    # It is now §10.4.1's count — always 0 here — beside the partition of what
    # the local checks did show.
    per_kind = (
        "external confirmations, per kind: rfc3161 %d (§10.3: its signature, a signer "
        "certified to timestamp and a chain to a trust root you supplied); opentimestamps %d "
        "(§10.4.1: a Bitcoin attestation checked against the block it names, from a source you "
        "chose — this verifier checks no block, so it counts none, limit 11). Of the "
        "opentimestamps anchors: %d unverified (a Bitcoin attestation read from the file, no "
        "block checked), %d pending, %d in contradiction (marked confirmed, no Bitcoin "
        "attestation: a publisher obligation note), %d failed (integrity), %d incomplete "
        "(capability), %d unavailable"
        % (
            confirmed_by_kind["rfc3161"],
            confirmed_by_kind["opentimestamps"],
            ots_outcomes[OTS_UNVERIFIED],
            ots_outcomes[OTS_PENDING],
            ots_outcomes[OTS_CONTRADICTION],
            ots_outcomes[OTS_FAILED],
            ots_outcomes[OTS_INCOMPLETE],
            ots_outcomes[OTS_UNAVAILABLE],
        )
    )
    if not bundles_read:
        report.mark("C7", Status.NOT_EXERCISED, "no anchor bundle was available")
    elif anchors_failed:
        report.mark("C7", Status.FAILED, "%d bundle(s) did not hold" % anchors_failed)
    elif anchors_against_recomputed:
        # C7 is "check an attested digest against the INDEPENDENTLY RECOMPUTED
        # entry hash", and this line asserted the recomputation unconditionally
        # — twelve lines below its own availability finding saying no recomputed
        # hash was available for any of these seqs. §10.2: "attestedHash proves
        # nothing against entry.entryHash beside it. Both are publisher-written."
        # The same false sentence was fixed inside the anchor note in round one
        # and not carried to the conformance detail. Found by review.
        detail = (
            "checked %d attested digest(s) against entry hashes this program recomputed "
            "itself from §6.3; %s" % (anchors_against_recomputed, per_kind)
        )
        if anchors_against_declared:
            detail += (
                "; a further %d could only be compared against the number the bundle "
                "itself declares, which is two publisher-written values agreeing"
                % anchors_against_declared
            )
        report.mark("C7", Status.CHECKED, detail)
    else:
        report.mark(
            "C7",
            Status.NOT_EXERCISED,
            "no anchor bundle this program could read carried an attested digest"
            if not anchors_against_declared
            else "%d attested digest(s) were read and NONE could be compared against an "
            "independently recomputed entry hash — no entry hash was available for any of "
            "these seqs, so the only comparison possible was between the attestedHash and "
            "the entryHash beside it, both written by the publisher (§10.2). That is not "
            "the check C7 names." % anchors_against_declared,
        )
    _mark_c14(report, rfc3161_outcomes, round_answers, bool(tsa_roots))
    if bundles_read:
        report.count("anchors examined", anchors_checked)
        report.count("anchors confirmed: rfc3161 (§10.3)", confirmed_by_kind["rfc3161"])
        # §10.4.1. Renamed in 1.15: "anchors confirmed: opentimestamps (§10.4, no
        # blockchain queried)" was a count of 1 beside a name that withdrew it.
        report.count(
            "anchors confirmed: opentimestamps (§10.4.1)", confirmed_by_kind["opentimestamps"]
        )
        for name, label in (
            (OTS_UNVERIFIED, "opentimestamps anchors unverified: a Bitcoin attestation read "
                             "from the file, no block checked"),
            (OTS_PENDING, "opentimestamps anchors pending: no Bitcoin attestation yet"),
            (OTS_CONTRADICTION, "opentimestamps anchors in contradiction: marked confirmed, "
                                "no Bitcoin attestation"),
        ):
            if ots_outcomes[name]:
                report.count(label, ots_outcomes[name])
        if rfc3161_outcomes[rfc3161.UNTRUSTED]:
            report.count(
                "rfc3161 anchors untrusted: no supplied root reaches them",
                rfc3161_outcomes[rfc3161.UNTRUSTED],
            )

    if not entries:
        report.mark(
            "C8",
            Status.NOT_EXERCISED,
            "no entries were available, so there were no salts to compare",
        )

    # -- a draw's ranking and an entrant's inclusion (C18, C19; 1.24) ---------
    #
    # Last of the checks, because §6.2v's first question is whether the RUN
    # establishes a promotion's round in force — its verdict over everything
    # above — and that verdict is taken here, before any finding about the
    # material the operator supplied for these two: a forged beacon handed to
    # this program does not make an honest log's round in force unknown.
    run_verdict = report.verdict()
    _verify_draws(
        report,
        artifacts,
        entries,
        classes,
        chain_verdict,
        commitment_results,
        set_walks_by_seq,
        set_results_by_seq,
        round_answers_by_seq,
        run_verdict,
        beacon_documents,
        rank_statements,
        inclusion_queries,
        rank_limit,
    )

    # -- the numbers behind the pull rates (C20, 1.34) ------------------------
    # After `run_verdict` for the same reason: the document is no part of the log (§9.9).
    _verify_pull_rates(report, artifacts, supply_result)

    # -- C9, C10: properties of this program -------------------------------
    report.mark(
        "C9",
        Status.CHECKED,
        "findings are typed and rendered under separate headings: %d integrity, %d "
        "capability, %d availability, %d usage, %d notes"
        % (
            len(report.of_kind(Kind.INTEGRITY)),
            len(report.of_kind(Kind.CAPABILITY)),
            len(report.of_kind(Kind.AVAILABILITY)),
            len(report.of_kind(Kind.USAGE)),
            len(report.of_kind(Kind.NOTE)),
        ),
    )
    report.mark("C10", Status.CHECKED, "the §11 limits are printed below, in every full report")

    if artifacts.is_empty():
        report.availability(
            "no artifact of any kind was obtained, so nothing was verified. §6.4: an empty "
            "input set is the likeliest accident in the wild, and a green tick over it "
            "would be the strongest possible claim on the weakest possible evidence.",
            artifacts.description,
        )
    _report_rounds_in_force(
        report, entries, classes, reschedule_results, at=rounds_in_force_at, verdict=run_verdict
    )
    return report


def _verify_draws(
    report: Report,
    artifacts: ArtifactSet,
    entries: List[Entry],
    classes: List[str],
    chain_verdict,
    commitment_results: Dict[int, "commitments.CommitmentResult"],
    set_walks: Dict[int, "entry_sets.EntrySetWalk"],
    set_results: Dict[int, "entry_sets.EntrySetResult"],
    round_answers: Dict[int, List[str]],
    run_verdict: Verdict,
    beacon_documents: Sequence[Tuple[str, bytes]],
    rank_statements: Sequence[Tuple[object, object, object]],
    inclusion_queries: Sequence[Tuple[object, object]],
    rank_limit: int,
) -> None:
    """§12's C18 and C19 (1.24): every promotion's ranking outcome, every beacon
    record, every rank statement and every inclusion query.

    With no beacon record, rank statement or inclusion query supplied this adds
    no line, no counter and no finding: a run is read exactly as SPEC 1.23 read
    it, and C18 and C19 say that nothing was asked of them.
    """
    where = artifacts.entries.origin if artifacts.entries is not None else artifacts.description
    supplied_beacons = [(d.origin, d.raw) for d in artifacts.beacons] + list(beacon_documents)
    beacons = [rankings.verify_beacon_document(raw, origin) for origin, raw in supplied_beacons]

    # A rank statement names its entry by one of §6.2w's two forms; anything
    # else is the statement's own defect — usage, and nothing is compared.
    statements: List["rankings.RankStatement"] = []
    statement_numbers: List[int] = []
    malformed_statements = 0
    for number, (open_seq, rank, reference) in enumerate(rank_statements, 1):
        defect = None
        for value, name in ((open_seq, "the seq of the promotion's draw_open"), (rank, "the rank")):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= inclusion.SEQ_MAX:
                defect = "%s must be an integer from 1" % name
                break
        identifier = None
        if defect is None:
            try:
                identifier, _form = inclusion.resolve_reference(reference)
            except inclusion.ReferenceError_ as exc:
                defect = "its reference has neither accepted form — %s" % exc
        if defect is not None:
            malformed_statements += 1
            report.usage(
                "rank statement %d is MALFORMED (§6.2v): %s. Nothing was compared. This is the "
                "statement's own defect and no finding about the log." % (number, defect),
                where,
            )
            continue
        statements.append(rankings.RankStatement(open_seq, rank, identifier))
        statement_numbers.append(number)

    establishes = run_verdict is Verdict.VERIFIED
    ranked = rankings.verify_rankings(
        entries,
        classes,
        commitment_results,
        set_walks,
        set_results,
        establishes,
        "its verdict, apart from C18's and C19's own findings, is %s" % run_verdict.value,
        beacons,
        statements,
        round_answers,
        where,
    )
    report.findings.extend(ranked.findings)

    answered = inclusion.answer_queries(
        [inclusion.InclusionQuery(open_seq, reference) for open_seq, reference in inclusion_queries],
        entries,
        classes,
        chain_verdict,
        commitment_results,
        set_walks,
        set_results,
        where,
    )
    report.findings.extend(answered.findings)
    report.supplied_failures += [f for f in ranked.findings if f.kind is Kind.INTEGRITY]
    report.asked_identifiers += [s.statement.public_entry_id for s in ranked.statements]
    report.asked_identifiers += [
        r.public_entry_id for r in answered.results if r.public_entry_id is not None]
    report.entry_answers += answers.of_codes(answered.results, bool(entries))
    report.draw_answers += answers.of_places(ranked, bool(entries)) + answers.of_beacons(ranked)

    asked = bool(supplied_beacons or rank_statements or inclusion_queries)
    head = rankings.head_seq(entries)
    head_words = (
        "as of the head at seq %d, which was supplied to this run and not witnessed" % head
        if head is not None
        else "of a run with no readable head"
    )
    listed = max(0, rank_limit)

    if asked:
        for beacon in ranked.beacons:
            if beacon.outcome == rankings.BEACON_VERIFIED:
                report.observe(
                    "beacon record (§10.5): round %d VERIFIED as drand Quicknet's under the pinned "
                    "group key; randomness %s derived from its signature, never read from the "
                    "record; %s: %s"
                    % (beacon.round, beacon.randomness.hex(), _BEACON_USE_WORDS[beacon.use],
                       beacon.origin)
                )
            else:
                report.observe(
                    "beacon record (§10.5): NOT VERIFIED (%s) and not used: %s"
                    % (beacon.outcome, beacon.origin)
                )
        for result in ranked.rankings:
            if result.outcome != rankings.RECOMPUTED:
                report.observe(
                    "ranking of the promotion opened at seq %d (§6.2v), snapshot at seq %d: NOT "
                    "RECOMPUTED — %s: %s."
                    % (result.draw_open_seq, result.snapshot_seq,
                       result.outcome.replace("_", " "), result.detail)
                )
                continue
            shown = result.ranks[:min(listed, 20)]
            report.observe(
                "ranking of the promotion opened at seq %d (§6.2v): RECOMPUTED over the %d "
                "identifier(s) of the frozen set the snapshot at seq %d committed, under that "
                "set's committed digest and the randomness of drand Quicknet round %d — the "
                "round in force, named by the entry at seq %d — seed %s. Rank(s) 1 to %d of %d, "
                "in order: %s. A rank is a position in one order: no rank and no identifier is "
                "a winner, a potential winner, an alternate or a prize, and nothing here shows "
                "that a draw was run or which rank was selected (§11.19). Fixed before the "
                "round's value existed? %s. This ranking is %s."
                % (result.draw_open_seq, len(result.ranks), result.snapshot_seq,
                   result.round_in_force, result.named_by_seq, result.seed.hex(),
                   len(shown), len(result.ranks), ", ".join(shown) if shown else "(none listed)",
                   result.pre_commitment, head_words)
            )
        for number, outcome in zip(statement_numbers, ranked.statements):
            report.observe(
                # The outcome first, where no line is long enough yet to break inside it.
                "rank statement %d (§6.2v): %s — identifier %s at rank %d of the promotion opened "
                "at seq %d: %s."
                % (number, outcome.outcome.replace("_", " "), outcome.statement.public_entry_id,
                   outcome.statement.rank, outcome.statement.draw_open_seq, outcome.detail)
            )
        for result in answered.results:
            name = (
                "identifier %s" % result.public_entry_id
                if result.public_entry_id is not None
                else "a reference with neither accepted form"
            )
            if result.outcome == inclusion.INCLUDED:
                tail = (
                    "%s (%d identifier(s)), %s%s. This shows membership of that set "
                    "and nothing else: not who made the entry or who holds this reference, not "
                    "eligibility, not a rank, and not a right to anything (§11.19). This line "
                    "names the identifier asked about: whoever is shown it learns which member "
                    "of the published set you asked after"
                    % (result.detail, result.entry_count, head_words,
                       "" if result.void_seq is None
                       else "; the promotion is recorded void at seq %d, which does not change "
                            "its frozen set" % result.void_seq)
                )
            elif result.outcome == inclusion.NOT_INCLUDED:
                tail = (
                    "%s (%d identifier(s)), %s%s. This is an answer about that set "
                    "and never a finding. It carries no reason and none is published, and it "
                    "says nothing of whether an entry was received or accepted (§6.2w)"
                    % (result.detail, result.entry_count, head_words,
                       "" if result.void_seq is None
                       else "; the promotion is recorded void at seq %d" % result.void_seq)
                )
            else:
                tail = result.detail
            report.observe(
                # The outcome first, as above: NOT INCLUDED is never broken after its NOT.
                "inclusion query %d (§6.2w): %s — promotion opened at seq %s, %s: %s."
                % (result.number, result.outcome.replace("_", " "), result.draw_open_seq, name,
                   tail)
            )

    _mark_c18(report, ranked, malformed_statements, bool(supplied_beacons), bool(rank_statements))
    _mark_c19(report, answered)

    if not asked:
        return
    report.count("beacon records supplied", len(ranked.beacons))
    report.count(
        "rankings recomputed",
        sum(1 for r in ranked.rankings if r.outcome == rankings.RECOMPUTED),
    )
    if inclusion_queries:
        report.count("inclusion queries answered", len(answered.results))

    def ranking_json(result: "rankings.RankingResult") -> Dict[str, object]:
        row: Dict[str, object] = {
            "drawOpenSeq": result.draw_open_seq,
            "snapshotSeq": result.snapshot_seq,
            "outcome": result.outcome,
        }
        if result.why:
            row["why"] = result.why
        if result.round_in_force is not None:
            row["roundInForce"] = result.round_in_force
            row["namedBySeq"] = result.named_by_seq
        if result.entry_count is not None:
            row["entryCount"] = result.entry_count
        if result.void_seq is not None:
            row["voidSeq"] = result.void_seq
        if result.outcome == rankings.RECOMPUTED:
            row["randomness"] = result.randomness.hex()
            row["seed"] = result.seed.hex()
            row["ranks"] = result.ranks[:listed]
            row["ranksListed"] = min(listed, len(result.ranks))
            row["preCommitment"] = {
                "established": result.pre_commitment_established,
                "detail": result.pre_commitment,
            }
        return row

    def statement_json(number: int, outcome: "rankings.RankStatementResult") -> Dict[str, object]:
        row: Dict[str, object] = {
            "statement": number,
            "drawOpenSeq": outcome.statement.draw_open_seq,
            "rank": outcome.statement.rank,
            "publicEntryId": outcome.statement.public_entry_id,
            "outcome": outcome.outcome,
        }
        if outcome.why:
            row["why"] = outcome.why
        if outcome.holds_rank is not None and outcome.outcome == rankings.DIFFERS:
            row["holdsRank"] = outcome.holds_rank
        return row

    def inclusion_json(result: "inclusion.InclusionResult") -> Dict[str, object]:
        # No reference is echoed: one may be a code key, which §6.2w forbids
        # printing, or a mistyped string that is somebody's address.
        row: Dict[str, object] = {
            "query": result.number,
            "drawOpenSeq": result.draw_open_seq,
            "outcome": result.outcome,
        }
        if result.why:
            row["why"] = result.why
        if result.public_entry_id is not None:
            row["publicEntryId"] = result.public_entry_id
            row["referenceForm"] = result.form
        if result.snapshot_seq is not None:
            row["snapshotSeq"] = result.snapshot_seq
        if result.entry_count is not None:
            row["entryCount"] = result.entry_count
        if result.void_seq is not None:
            row["voidSeq"] = result.void_seq
        return row

    report.draws = {
        "head": {"seq": head, "status": "supplied"},
        "runEstablishesRoundsInForce": establishes,
        "beacons": [
            {
                "origin": beacon.origin,
                "outcome": beacon.outcome,
                **({"round": beacon.round} if beacon.round is not None else {}),
                **({"why": beacon.why} if beacon.why else {}),
                **({"use": beacon.use} if beacon.use else {}),
            }
            for beacon in ranked.beacons
        ],
        "beaconsNotUsed": [
            {"round": beacon.round, "why": beacon.use}
            for beacon in ranked.beacons
            if beacon.outcome == rankings.BEACON_VERIFIED and beacon.use != "ranked"
        ],
        "rankings": [ranking_json(result) for result in ranked.rankings],
        "rankStatements": [
            statement_json(number, outcome)
            for number, outcome in zip(statement_numbers, ranked.statements)
        ],
        "inclusion": [inclusion_json(result) for result in answered.results],
        "inclusionDistinctEntries": answered.distinct_entries,
    }


#: What became of a verified beacon record (§6.2v, "records that rank nothing").
_BEACON_USE_WORDS = {
    "ranked": "a ranking was recomputed with it",
    "superseded": "NOT USED — a reschedule superseded this round for a promotion in this run, and "
                  "a result computed on a superseded round is not that draw's result (§6.2o)",
    "void": "NOT USED — the promotion that names this round is recorded void, and a void "
            "promotion is not drawn",
    "empty": "NOT USED — the promotion that names this round froze no entry",
    "notEstablished": "NOT USED — this run does not establish any promotion's round in force",
    "besideARefusedRecord": "NOT USED — another record stating the same round did not verify, so "
                            "no ranking is reported for it",
    "other": "NOT USED — no promotion in this run draws on this round",
}


def _mark_c18(
    report: Report,
    ranked: "rankings.DrawRankingReport",
    malformed_statements: int,
    beacons_supplied: bool,
    statements_supplied: bool,
) -> None:
    """§12's C18 (1.24). Never CHECKED on the strength of a verified beacon, of a
    round in force, or of outcomes that ranked nothing: a run in which no ranking
    was recomputed exercised nothing, and a run with no beacon is a note."""
    counts = {name: 0 for name in rankings.OUTCOMES}
    for result in ranked.rankings:
        counts[result.outcome] += 1
    statements = {name: 0 for name in rankings.STATEMENT_OUTCOMES}
    for outcome in ranked.statements:
        statements[outcome.outcome] += 1
    refused = sum(
        1 for b in ranked.beacons
        if b.outcome in (rankings.BEACON_MALFORMED, rankings.BEACON_FAILED)
    )
    verified = sum(1 for b in ranked.beacons if b.outcome == rankings.BEACON_VERIFIED)
    if not ranked.rankings and not beacons_supplied and not statements_supplied:
        report.mark(
            "C18",
            Status.NOT_EXERCISED,
            "no supported draw_snapshot was in the run, so there was no promotion to rank, and "
            "no beacon record or rank statement was supplied",
        )
        return
    detail = (
        "%d supported draw_snapshot(s): %d ranking(s) recomputed, %d failed (a supplied beacon "
        "record did not verify — integrity, the record's own), %d incomplete (the run does not "
        "establish the round in force, or capability), %d with no beacon for the round in force "
        "(a note, never a finding), %d void, %d empty; %d beacon record(s) supplied — %d "
        "verified, %d refused, %d not checked (capability); rank statements: %d agree, %d "
        "differ (integrity, the statement's), %d not compared, %d malformed (usage). A recomputed ranking is an order: "
        "it names no winner and shows no draw was run (§11.19)"
        % (
            len(ranked.rankings), counts[rankings.RECOMPUTED], counts[rankings.FAILED],
            counts[rankings.INCOMPLETE], counts[rankings.NO_BEACON], counts[rankings.VOID],
            counts[rankings.EMPTY], len(ranked.beacons), verified, refused,
            len(ranked.beacons) - verified - refused,
            statements[rankings.AGREES], statements[rankings.DIFFERS],
            statements[rankings.NOT_COMPARED], malformed_statements,
        )
    )
    if refused or statements[rankings.DIFFERS]:
        report.mark("C18", Status.FAILED, detail)
    elif counts[rankings.RECOMPUTED]:
        report.mark("C18", Status.CHECKED, detail)
    else:
        report.mark(
            "C18",
            Status.NOT_EXERCISED,
            detail + ". No ranking was recomputed, so nothing was exercised"
            + ("" if beacons_supplied else
               ": no beacon record was supplied (pass --beacon FILE, or place beacon-<round>.json "
               "in the directory)"),
        )


def _mark_c19(report: Report, answered: "inclusion.InclusionReport") -> None:
    """§12's C19 (1.24). CHECKED only when a query reached a set recomputed whole."""
    if not answered.results:
        report.mark(
            "C19",
            Status.NOT_EXERCISED,
            "no inclusion query was supplied (pass --entrant-inclusion OPEN_SEQ REFERENCE)",
        )
        return
    counts = {name: 0 for name in inclusion.OUTCOMES}
    for result in answered.results:
        counts[result.outcome] += 1
    detail = (
        "%d inclusion query/queries naming %d distinct entry/entries: %d included, %d not "
        "included (an answer, never a finding, and never a reason), %d not frozen, %d malformed "
        "(usage, the query's own), %d incomplete, %d unavailable. Membership was asked only of "
        "sets this run obtained whole and recomputed (C12); no reference was sent anywhere, no "
        "code key is reported, and no close was read. Included is not identity, eligibility, a "
        "rank or a right (§11.19)"
        % (
            len(answered.results), answered.distinct_entries, counts[inclusion.INCLUDED],
            counts[inclusion.NOT_INCLUDED], counts[inclusion.NOT_FROZEN],
            counts[inclusion.MALFORMED], counts[inclusion.INCOMPLETE],
            counts[inclusion.UNAVAILABLE],
        )
    )
    if counts[inclusion.INCLUDED] or counts[inclusion.NOT_INCLUDED]:
        report.mark("C19", Status.CHECKED, detail)
    else:
        report.mark(
            "C19",
            Status.NOT_EXERCISED,
            detail + ". No query reached a recomputed set, so nothing was exercised",
        )


def _answer_card_file(
    report: Report, origin: str, seq: Optional[int], findings: Sequence[Finding] = (),
    one_card: bool = True,
) -> None:
    """The line beside the verdict for a holder's leaf set or proof, where ``origin`` is one:
    the entry it was bound to, or ``None`` where it did not hold, with the ``findings`` that
    say why. Some of those name no file (§7.1's, made while it was read)."""
    if seq is None and origin in report.card_files:
        report.card_failures += findings
    _say_of_card_file(
        report, origin,
        CARD_FAILED if seq is None else Answer(
            GOOD, "matches entry %d of the public record." % seq, entry=seq, one_card=one_card))


def _settle_card_answers(
    report: Report, artifacts: ArtifactSet, result: Optional["supply.SupplyResult"],
    shown_seqs: Set[int], entries_read: bool,
) -> None:
    """What a card's answers owe to one another and to the rest of the run, once every check
    of them is done."""
    # A card that fits its entry and that the supply scan found against (§6.2t rule 4) failed.
    for finding in report.of_kind(Kind.INTEGRITY):
        if finding.where in report.card_files:
            report.card_files[finding.where] = CARD_FAILED

    # A card's leaf does not show that its number was given out once: its supply evidence
    # does (§6.2s). The full report has a note of it; this is the same, beside the verdict.
    for origin in result.numbers_unchecked if result is not None else ():
        answer = report.card_files.get(origin)
        if answer is None or answer.state != GOOD or not answer.one_card:
            continue
        # Where another file failed or could not be read, it may be the second one.
        missing = not any(
            other.state in (UNCHECKED, FAILED_CHECK) for other in report.card_files.values())
        report.card_files[origin] = replace(
            answer, state=PARTLY,
            text=answer.text + CARD_NUMBER_UNCHECKED + (CARD_NUMBER_NEEDS if missing else ""),
            advice=CARD_NUMBER_ADVICE if missing else "")

    # What the website did not give is no file the reader left out.
    waiting = {
        item.origin for item in (result.evidence if result is not None else ())
        if item.outcome == supply.UNAVAILABLE and item.issuance_seq in shown_seqs}
    if not entries_read:
        waiting.update(document.origin for document in (
            *artifacts.leaf_sets, *artifacts.proofs, *artifacts.supply_evidence))
    for origin in waiting:
        if report.card_files.get(origin) == CARD_NOT_CHECKED:
            report.card_files[origin] = replace(CARD_NOT_CHECKED, advice=answers.LATER)


def _say_of_card_file(report: Report, origin: str, answer: Answer) -> None:
    """Two files may share a name as shown (:func:`~verifier.display.shown_path` cuts a very
    long one), and then no answer takes the place of a failure."""
    if report.card_files.get(origin, CARD_FAILED).state != FAILED_CHECK:
        report.card_files[origin] = answer


def _answer_card_metadata(report: Report, documents: Sequence[LoadedDocument]) -> None:
    """A holder's metadata object has no line of its own where a card in the folder carries its
    hash: it is that card's, and where it contradicts a roster, that is the evidence's. Any
    other was compared with nothing, or is not one."""
    for document in documents:
        failed = [finding for finding in report.findings
                  if finding.where == document.origin and finding.kind is Kind.INTEGRITY]
        if failed:
            report.card_failures += failed
            report.card_files[document.origin] = CARD_FAILED
            continue
        try:
            digest = metadata_content_hash(document.parsed).split(":", 1)[1]
        except (VerifierError, HashFormatError):
            digest = ""
        if digest not in report.card_metadata_hashes:
            report.card_files.setdefault(document.origin, CARD_NOT_CHECKED)


def _answer_card_evidence(item: "supply.EvidenceResult") -> Answer:
    """The line beside the verdict for a holder's own supply evidence (§6.2s). It says no
    more than the outcome does: not who holds the card, and nothing past this run's head."""
    if item.outcome in (supply.CONFLICT, supply.FAILED, supply.MALFORMED):
        return CARD_FAILED
    if item.card is None or item.outcome not in (
            supply.NOT_SUPERSEDED, supply.SUPERSEDED, supply.ISSUED):
        return CARD_NOT_CHECKED
    state, standing = {
        supply.NOT_SUPERSEDED: (GOOD, "No later entry in the public record replaces it."),
        supply.SUPERSEDED: (
            NO, "Entry %s of the public record replaces it." % item.superseded_at_seq),
        supply.ISSUED: (PARTLY, "This run could not tell whether a later entry replaces it."),
    }[item.outcome]
    return Answer(state, "card %s, number %d of %d.\n%s" % (
        display.shown_path(item.card["cardCode"]), item.serial_no, item.card["editionCap"],
        standing), advice=CARD_REPLACED_ADVICE if state is NO else "", entry=item.issuance_seq)


#: What a card's file is said to be beside the verdict, where it did not pass.
CARD_FAILED = Answer(
    FAILED_CHECK, "FAILED its check.",
    "Download that file again and run this again. If it still fails, write to "
    "support@scorchpacks.com.")
CARD_NOT_CHECKED = Answer(
    UNCHECKED, "could not be checked.",
    "Put every file you downloaded for the card in the folder, then run this again. A card "
    "with a number, such as 14 of 30, has two files.")
CARD_NUMBER_UNCHECKED = "\nIts number is unchecked."
CARD_NUMBER_NEEDS = " That needs the card's second file."
CARD_NUMBER_ADVICE = (
    "Put the card's limited edition record in the folder too, then run this again.")
CARD_REPLACED_ADVICE = "The number was taken back in that entry, so this file is out of date."


def _verify_supply(
    report: Report,
    artifacts: ArtifactSet,
    entries: List[Entry],
    classes: List[str],
    chain_verdict,
    reproduced: List[bool],
    commitment_results: Dict[int, "commitments.CommitmentResult"],
    shown_leaves: List["supply.ShownLeaf"],
    obtained: set,
    recomputed_metadata: Sequence["supply.RecomputedMetadata"] = (),
) -> Optional["supply.SupplyResult"]:
    """SPEC §6.2s-§6.2u (1.23): the supply scan (C16) and every supply evidence
    document handed over (C17), each relative to the run's supplied head — and
    §6.2q's comparison of every metadata object C6 recomputed with the bound
    roster row whose hash it opens."""
    evidence = [
        supply.EvidenceDocument(document.origin, document.raw)
        for document in artifacts.supply_evidence
    ]
    format_6 = any(
        member_readable(entry, "formatVersion") and entry.format_version == 6 for entry in entries
    )
    if chain_verdict is None:
        report.mark("C16", Status.NOT_EXERCISED, "no entries document was available, so there was "
                    "no run to scan")
        if evidence:
            for document in artifacts.supply_evidence:
                report.availability(
                    "supply evidence was supplied and no run was available to hold it to, so it "
                    "was not checked (§6.2s question 2)", document.origin,
                )
            report.mark("C17", Status.NOT_EXERCISED, "%d supply evidence document(s) were "
                        "supplied and no run was available" % len(evidence))
        else:
            report.mark("C17", Status.NOT_EXERCISED, "no supply evidence was supplied")
        return None
    metadata = []
    for seq, document in sorted(artifacts.card_metadata.items()):
        metadata.append(supply.CardMetadata(seq, document.origin, document.parsed))
    result = supply.verify_supply(
        entries,
        classes,
        chain_verdict,
        reproduced,
        commitment_results,
        shown_leaves,
        obtained,
        evidence,
        metadata,
        artifacts.entries.origin if artifacts.entries is not None else "",
        recomputed_metadata,
    )
    report.findings.extend(result.findings)
    names_a_supply_type = any(
        supply_type in (entry.entry_type, entry.published_entry_type)
        for entry in entries
        for supply_type in (supply.SUPPLY_ROSTER, supply.CARD_SUPERSESSION)
    )
    if format_6 or evidence or names_a_supply_type:
        # §6.2u: every supply result names its head and the head's status.
        report.supply = result.to_json()
    if not format_6:
        # §12's C16: "A run with no format-6 entry has nothing to scan, and C16
        # says so — a note, never a pass." Decided on the run alone: evidence
        # handed over beside it does not make a scan of nothing a scan.
        # C17 still gives that evidence its
        # outcome, below.
        report.mark(
            "C16",
            Status.NOT_EXERCISED,
            "the run holds no entry at format 6, so there was nothing to scan (§6.2t) — a note, "
            "never a pass",
        )
        if not evidence:
            report.mark("C17", Status.NOT_EXERCISED, "no supply evidence was supplied")
            return result

    head = result.head
    if head is not None:
        report.observe(
            "supply results' head (§6.2u): seq %s, entryHash %s, publishedAt %s — status %s; "
            "never 'witnessed', 'current' or 'latest'"
            % (
                "unread" if head["seq"] is None else head["seq"],
                head["entryHash"] or "unread",
                "unread" if head["publishedAt"] is None else head["publishedAt"],
                head["status"].upper(),
            )
        )
    if format_6:
        _mark_c16(report, result)

    counts = {name: 0 for name in supply.OUTCOMES}
    for item in result.evidence:
        counts[item.outcome] += 1
        _say_of_card_file(report, item.origin, _answer_card_evidence(item))
        # Evidence that opened shows the record's own fault: a conflict, or a slot superseded
        # before it was issued (§6.2s). Any other failure may be the file's.
        if (item.origin in report.card_files and item.outcome in (supply.FAILED, supply.MALFORMED)
                and item.reason != "superseded-before-issue"):
            report.card_failures += item.findings
    if not evidence:
        report.mark("C17", Status.NOT_EXERCISED, "no supply evidence was supplied; a card with no "
                    "evidence has had nothing of §6.2s checked")
        return result
    for name in supply.OUTCOMES:
        if counts[name]:
            report.count("supply evidence: %s" % supply.OUTCOME_WORDS[name], counts[name])
    report.count("supply evidence documents", len(evidence))
    report.count("supply evidence: distinct issuances established", result.distinct_issuances)
    detail = (
        "%d supply evidence document(s), %d distinct issuance(s) established — a copy is the same "
        "issuance: %s. No outcome says who holds a card, that a holding was not revoked, or that "
        "its unit was not released; each is relative to the supplied head (§6.2s, §6.2u, §11.18)"
        % (
            len(evidence),
            result.distinct_issuances,
            ", ".join(
                "%d %s" % (counts[name], supply.OUTCOME_WORDS[name])
                for name in supply.OUTCOMES if counts[name]
            ),
        )
    )
    if counts[supply.CONFLICT] or counts[supply.FAILED] or counts[supply.MALFORMED]:
        report.mark("C17", Status.FAILED, detail)
    elif counts[supply.NOT_SUPERSEDED] or counts[supply.SUPERSEDED]:
        report.mark("C17", Status.CHECKED, detail)
    else:
        # Never checked on the strength of `issued` outcomes alone (§12's C17).
        report.mark("C17", Status.NOT_EXERCISED, detail)
    return result


def _verify_pull_rates(
    report: Report,
    artifacts: ArtifactSet,
    scanned: Optional["supply.SupplyResult"],
) -> None:
    """SPEC §9.9 (1.34): the publisher's pull rates document, held to the limits this run's
    rosters sealed and to its own counts (C20)."""
    document, error = artifacts.pull_rates, artifacts.pull_rates_error
    if document is not None:
        limits = pull_rates.SealedLimits() if scanned is None else pull_rates.SealedLimits(
            complete=scanned.scan["complete"],
            rosters=scanned.bound_rosters,
            named_twice=scanned.named_twice,
        )
        result = pull_rates.check(document.raw, document.origin, limits)
        report.observe("pull rates document (§9.9), %s: %s" % (
            result.document.lower() if result.as_of is None
            else "which the publisher dated asOf %d" % result.as_of, document.origin))
    elif isinstance(error, IntegrityError):
        # §9.5's integrity state, as everywhere.
        result = pull_rates.PullRates(
            pull_rates.UNAVAILABLE, findings=[error.as_finding()])
    else:
        result = pull_rates.not_obtained(
            artifacts.pull_rates_absent,
            "" if error is None else error.message, "" if error is None else error.where)
    report.findings.extend(artifacts.pull_rates_findings + result.findings)
    for line in result.held:
        report.observe("pull rates (§9.9): " + line)
    report.pull_rates = result.to_json()
    report.pull_rates_held = result.held
    report.pull_rates_not_shown = result.not_shown
    _mark_c20(report, result)


def _mark_c20(report: Report, result: "pull_rates.PullRates") -> None:
    """§12's C20: the document's one outcome, and each series' two. Never checked on the
    strength of a document that was only read."""
    limits, rates = result.outcomes("limits"), result.outcomes("percentages")
    detail = "pull rates document %s" % result.document.lower().replace("_", " ")
    if result.series:
        detail += (
            "; of its %d series, the limits: %d held, %d failed, %d not compared, %d unavailable; "
            "the percentages: %d match, %d failed, %d with none to check" % (
                len(result.series), limits.count(pull_rates.HELD), limits.count(pull_rates.FAILED),
                limits.count(pull_rates.NOT_COMPARED), limits.count(pull_rates.UNAVAILABLE),
                rates.count(pull_rates.MATCH), rates.count(pull_rates.FAILED),
                rates.count(pull_rates.NONE)))
    if result.not_published:
        detail += "; %d rostered series not published, and not checked" % len(result.not_published)
    if result.series:
        detail += (
            ". The count left is the publisher's: nothing here shows that it is true, that a card "
            "is in the right group, or that packs follow the percentages (§11.21)")
    if any(finding.kind is Kind.INTEGRITY for finding in result.findings):
        status = Status.FAILED
    elif pull_rates.HELD in limits or pull_rates.MATCH in rates:
        status = Status.CHECKED
    else:
        status = Status.NOT_EXERCISED
    report.mark("C20", status, detail)


def _mark_c16(report: Report, result: "supply.SupplyResult") -> None:
    """§12's C16, for a run that holds a format-6 entry: the scan, once."""
    scan = result.scan
    for row in result.rosters:
        report.observe("supply_roster at seq %s: document %s" % (row["seq"], row["document"]))
    scanned = scan["scanned"]
    report.count("format-6 card_issuance entries scanned", scanned["cardIssuanceFormat6"])
    # §12's C16: a number of ENTRIES of the type, never of supersessions.
    report.count(
        "format-6 card_supersession entries scanned (entries, not supersessions: one follows "
        "every issuance and twelve every whole-ledger entry)",
        scanned["cardSupersessionEntries"],
    )
    if scan["complete"]:
        state = "COMPLETE: the run is whole and every roster's document is bound"
    else:
        state = "NOT COMPLETE (%s): no absence is stated — not 'no repeat', not 'one roster', not " \
            "'one card'" % "; ".join(scan.get("incompleteReasons", []))
    rule5 = (
        "rule 5 checked over the whole run" if scan["companionRule"]["checked"]
        else "rule 5 NOT CHECKED: it is asked of a whole run only"
    )
    detail = (
        "supply scan %s; %d finding(s) under rules 2-5; %s; %d roster(s)%s; it shows nothing of "
        "how many numbered cards were issued or superseded, that a cap was kept, or that the "
        "carrier schedule was kept (§6.2t, §11.18)"
        % (state, result.scan_findings, rule5, len(result.rosters), _roster_record_words(result))
    )
    if result.scan_findings or result.roster_record_findings:
        # A roster row the card's own record contradicts is integrity, the
        # roster's (§6.2q), with or without evidence; where question 10 already
        # made it an evidence conflict it is C17's, and is not counted twice.
        report.mark("C16", Status.FAILED, detail)
    elif scan["complete"]:
        report.mark("C16", Status.CHECKED, detail)
    else:
        report.mark("C16", Status.NOT_EXERCISED, detail)


def _roster_record_words(result: "supply.SupplyResult") -> str:
    """§6.2q's comparison, as C16's detail states it: never a claim that a row is
    the card's record where no object opening its hash was recomputed."""
    if not result.roster_records:
        return (
            "; no recomputed metadata object opened a bound roster row's hash, so no row was "
            "compared with a card's own record (§6.2q)"
        )
    differ = sum(1 for record in result.roster_records if record["differs"])
    return (
        "; %d comparison(s) of a recomputed metadata object with the bound roster row whose "
        "hash it opens (§6.2q): %d agree, %d differ — each differing row reported once, %d "
        "here as integrity, the roster's, and any other as the supply evidence conflict "
        "question 10 made of it (C17)"
        % (len(result.roster_records), len(result.roster_records) - differ, differ,
           result.roster_record_findings)
    )


def _mark_c1(report: Report, verdict, total: int) -> None:
    """§12's C1 — "partitions every element of the run: hash recomputed and
    reproduced; recomputed and not reproduced (integrity); not recomputed because
    malformed (integrity); not recomputed because unsupported (capability). It
    MUST NOT read as 'every entry' while either 'not recomputed' count is
    non-zero."

    The three outcomes the old wording kept apart still are: "the hashes
    disagree" and "this was refused before any hash was computed" are different
    sentences, and an entry of an unimplemented format or type is a third thing
    again — nothing was compared, and nothing is wrong with it as far as this
    program can tell. What changed is that the refused elements are now IN the
    partition: until 1.7 an element the parser refused was not in the run at
    all, and C1 said nothing about it.
    """
    if total == 0:
        report.mark("C1", Status.NOT_EXERCISED, "no entry was readable")
        return
    reproduced = verdict.hashes_reproduced
    mismatched = verdict.hashes_mismatched
    malformed = verdict.count(MALFORMED)
    unsupported = sum(verdict.count(kind) for kind in _UNSUPPORTED_CLASSES)
    parts = [
        "%d of %d entry hashes recomputed from the published fields and matched"
        % (reproduced, total)
    ]
    if mismatched:
        parts.append(
            "%d of %d entries did not reproduce from their own fields" % (mismatched, total)
        )
    if malformed:
        parts.append(
            "%d of %d were refused as malformed (§0.5) before any hash was computed, so "
            "their published hashes were never compared" % (malformed, total)
        )
    if unsupported:
        parts.append(
            "%d are in an entry format or entry type this build does not implement and were "
            "not compared" % unsupported
        )
    detail = "; ".join(parts)
    if reproduced == total:
        report.whole["hashes"] = total
    if mismatched or malformed:
        report.mark("C1", Status.FAILED, detail)
    elif reproduced:
        report.mark("C1", Status.CHECKED, detail)
    else:
        report.mark(
            "C1",
            Status.NOT_EXERCISED,
            "all %d entries are in an entry format or entry type this build does not "
            "implement. The record may be perfectly intact; see the capability findings."
            % unsupported,
        )


def _mark_c2(report: Report, verdict, entries: List[Entry]) -> None:
    """§12's C2 — "covers every element of the run, the unsupported and refused
    ones included (§6.4), and names every comparison that did not run and the
    member that stopped it. A comparison that did not run is not one that held."

    C2 is the chain's own arithmetic — sequence, links, order — and says nothing
    about entry hashes, which are C1's. A CAPABILITY problem is excluded from
    both: an entry this build cannot hash still has its seq, its link and its
    publishedAt checked like any other, so C2 genuinely ran, and marking it
    FAILED would be the §0.3 inversion arriving through a scoreboard instead of
    through a heading.
    """
    c2_problems = [
        problem
        for problem in verdict.problems
        if problem.category not in _C1_CATEGORIES
        and problem.category not in _CAPABILITY_CATEGORIES
    ]
    not_run = verdict.not_run
    unread = (
        "; %d comparison(s) did not run, and none of them is counted as holding: %s"
        % (len(not_run), "; ".join(item.render() for item in not_run))
        if not_run
        else ""
    )
    if c2_problems:
        report.mark(
            "C2",
            Status.FAILED,
            "; ".join(sorted({problem.category.value for problem in c2_problems})) + unread,
        )
        return
    if not entries:
        report.mark("C2", Status.NOT_EXERCISED, "no entry was readable")
        return
    if not_run:
        detail = (
            "the run of %d entries begins at seq 1, and every sequence, link and order "
            "comparison that could run held" % len(entries)
        )
        if any(item.comparison == "genesis" for item in not_run):
            detail = (
                "the run of %d entries could not be shown to begin at seq 1, and every "
                "sequence, link and order comparison that could run held" % len(entries)
            )
    else:
        report.whole["chain"] = len(entries)
        detail = (
            "the run of %d entries begins at seq 1, is gapless, and every link matches"
            % len(entries)
        )
    unsupported = verdict.of(Category.CAPABILITY)
    if unsupported:
        detail += (
            "; %d entry hash(es) could not be recomputed because this build does not "
            "implement their entry format or entry type, which is C1's question and not "
            "this one — those entries' positions, links and order were checked here like "
            "any other's" % len(unsupported)
        )
    report.mark("C2", Status.CHECKED, detail + unread)


#: The opening of the note ``fetch`` writes for a card_issuance leaf set an origin
#: answered 404 (§9.2, 1.19), by which C3 counts the sealed ones apart.
SEALED_LEAF_SET_NOTE = "SEALED ISSUANCE EVIDENCE (§9.2"


def _mark_c3(
    report: Report, outcomes: Dict[str, int], total: int, read: int, sealed: int = 0,
    held: int = 0,
) -> None:
    """§12's C3 — "gives every leaf set one outcome: bound; a binding that failed
    or a root that did not reproduce (integrity); a binding left incomplete
    because the chain's entry is not supported (capability for an unsupported
    entry; for a malformed one, the chain's own finding is the integrity one); a
    document in a leafSetFormatVersion or leafFormatVersion this verifier does
    not implement (capability); nothing to bind against (availability)." Since 1.25
    an unimplemented leafFormatVersion beside a SUPPORTED entry is among those that
    did not hold (§7.2), and since 1.26 so is one whose entryHash or publishedAt is not
    that of the entry beside it.
    """
    # §12 (1.19): a card_issuance leaf set an origin answered 404 is sealed
    # issuance evidence, counted apart — no outcome, never a finding, never held.
    apart = (
        "; %d card_issuance leaf set(s) sealed (§9.2): not served to the public, counted "
        "apart, and their cards NOT checked" % sealed
        if sealed
        else ""
    )
    if not total:
        report.mark("C3", Status.NOT_EXERCISED, "no leaf-set document was available" + apart)
        return
    partition = (
        "of %d leaf set(s): %d bound, %d did not hold, %d with a binding left incomplete "
        "because the chain's entry is not one this build supports, %d in a version this "
        "build does not implement, %d with nothing to bind against%s"
        % (
            total,
            outcomes[BOUND],
            outcomes[LEAF_SET_FAILED],
            outcomes[INCOMPLETE],
            outcomes["unreadable"],
            outcomes[LEAF_SET_UNBOUND],
            apart,
        )
    )
    if outcomes[BOUND] == total:
        # A holder's own is not a published one: its answer is beside the verdict.
        report.whole["leaf sets"] = total - held
    if outcomes[LEAF_SET_FAILED]:
        report.mark(
            "C3",
            Status.FAILED,
            "%d of %d leaf sets did not hold; %s"
            % (outcomes[LEAF_SET_FAILED], total, partition),
        )
    elif outcomes[BOUND]:
        report.mark(
            "C3",
            Status.CHECKED,
            "%d leaf set(s) recomputed to the merkleRoot of their chain entry, and their "
            "entryHash, salt, leafCount, publishedAt and leaf format matched that entry; %s"
            % (outcomes[BOUND], partition),
        )
    elif read == 0:
        report.mark(
            "C3",
            Status.NOT_EXERCISED,
            "none of the %d leaf-set document(s) present could be read by this verifier; "
            "see the capability findings; %s" % (total, partition),
        )
    else:
        report.mark(
            "C3",
            Status.NOT_EXERCISED,
            "%d leaf set(s) were read but none could be bound to a chain entry, which is "
            "the only binding that establishes anything (§7.3); %s" % (read, partition),
        )


def _mark_c11(report: Report, outcomes: Dict[str, int], owed: int, offered: int) -> None:
    """§12's C11 — "gives every supported entry whose type commits a document, and
    every commitment document offered, one outcome: bound; a document that does
    not hash to the slot, a committed document that breaks its type's rules, or a
    document offered for an entry whose type commits none (integrity); a
    documentVersion this verifier does not implement, or an entry it does not
    support (capability); not obtained, or nothing to bind against
    (availability)." An entry whose document was not obtained is not one whose
    commitment held."""
    if not owed and not offered:
        report.mark(
            "C11",
            Status.NOT_EXERCISED,
            "no supported entry in the run commits a document (§6.2f, §6.2h, §6.2i, §6.2k, "
            "§6.2o, §6.2q), and no commitment document was offered",
        )
        return
    partition = (
        "of %d outcome(s) — %d committed document(s) owed by supported entries, %d document(s) "
        "offered: %d bound, %d did not hold, %d left incomplete (a documentVersion or an "
        "entry this build does not support, a document past the bound of §9.8, or an entry "
        "refused as malformed), %d not "
        "obtained or with nothing to bind against"
        % (
            sum(outcomes.values()),
            owed,
            offered,
            outcomes[commitments.BOUND],
            outcomes[commitments.FAILED],
            outcomes[commitments.INCOMPLETE],
            outcomes[commitments.UNAVAILABLE],
        )
    )
    if outcomes[commitments.FAILED]:
        report.mark("C11", Status.FAILED, partition)
    elif outcomes[commitments.BOUND]:
        report.mark(
            "C11",
            Status.CHECKED,
            "%d commitment document(s) hashed to their entry's 32-byte slot and satisfied "
            "their type's rules (§6.2f, §6.2h, §6.2i, §6.2k, §6.2o, §6.2q); %s"
            % (outcomes[commitments.BOUND], partition),
        )
    else:
        report.mark(
            "C11",
            Status.NOT_EXERCISED,
            "no commitment document could be bound to its entry, which is the only check "
            "C11 names; %s" % partition,
        )


def _mark_c12(report: Report, outcomes: Dict[str, int], owed: int, offered: int) -> None:
    """§12's C12 — "gives every supported close and snapshot, and every entry set
    offered, one outcome: recomputed; a set whose pages break §9.7, name another
    entry, misstate the commitment, or digest to something else, or one offered
    for an entry whose type commits none (integrity); a page documentVersion this
    verifier does not implement, or an entry it does not support (capability);
    not obtained, or no bound commitment to hold it to (availability); and, since
    1.14, sealed — a supported close whose set the verifier does not hold." A set
    not obtained whole is not one whose digest was recomputed, and a sealed set is
    neither: SEALED is counted apart and never makes C12 CHECKED."""
    if not sum(outcomes.values()) and not offered:
        report.mark(
            "C12",
            Status.NOT_EXERCISED,
            "no supported draw_digital_close or draw_snapshot is in the run, and no entry set "
            "was offered",
        )
        return
    partition = (
        "of %d outcome(s) — %d entry set(s) owed by supported snapshots, %d offered: %d "
        "recomputed, %d did not hold, %d left incomplete (a page documentVersion or an entry "
        "this build does not support, a page past the bound of §9.8, or a commitment C11 "
        "could not bind), %d not obtained or "
        "with no bound commitment to hold them to, %d close set(s) sealed — owed by nothing and "
        "NOT recomputed (§6.2h)"
        % (
            sum(outcomes.values()),
            owed,
            offered,
            outcomes[entry_sets.RECOMPUTED],
            outcomes[entry_sets.FAILED],
            outcomes[entry_sets.INCOMPLETE],
            outcomes[entry_sets.UNAVAILABLE],
            outcomes[entry_sets.SEALED],
        )
    )
    if outcomes[entry_sets.FAILED]:
        report.mark("C12", Status.FAILED, partition)
    elif outcomes[entry_sets.RECOMPUTED]:
        report.mark(
            "C12",
            Status.CHECKED,
            "%d entry set(s) obtained whole, every page conforming, and §6.2g's digest "
            "recomputed from the identifiers is the committed one (§9.7); %s"
            % (outcomes[entry_sets.RECOMPUTED], partition),
        )
    else:
        report.mark(
            "C12",
            Status.NOT_EXERCISED,
            "no entry set's digest could be recomputed against its commitment, which is the "
            "only check C12 names; %s" % partition,
        )


def _mark_c13(report: Report, outcomes: Dict[str, int]) -> None:
    """§12's C13 — "gives every supported draw_void exactly one of §6.2k's
    outcomes: held; failed (integrity); incomplete — a check that could not run
    for capability, or because another finding is the one that counts;
    unavailable (availability)." A void whose checks did not all run is not one
    whose references held, and C13 never reads as showing that a voiding
    preceded its round."""
    owed = sum(outcomes.values())
    if not owed:
        report.mark("C13", Status.NOT_EXERCISED, "no supported draw_void is in the run")
        return
    partition = (
        "of %d supported draw_void(s): %d held, %d did not hold, %d left incomplete (a "
        "documentVersion or an entry this build does not read, or another finding that "
        "counts), %d not checked for want of a document or an entry not obtained"
        % (
            owed,
            outcomes[voids.HELD],
            outcomes[voids.FAILED],
            outcomes[voids.INCOMPLETE],
            outcomes[voids.UNAVAILABLE],
        )
    )
    if outcomes[voids.FAILED]:
        report.mark("C13", Status.FAILED, partition)
    elif outcomes[voids.HELD]:
        report.mark(
            "C13",
            Status.CHECKED,
            "%d void(s) name their own promotion's snapshot and the round it committed, and "
            "were published before that round by the publisher's own clock — which shows the "
            "clock and the round agree, never that the voiding preceded the round (§6.2k); %s"
            % (outcomes[voids.HELD], partition),
        )
    else:
        report.mark(
            "C13",
            Status.NOT_EXERCISED,
            "no void's references could be checked in full, which is the only check C13 "
            "names; %s" % partition,
        )


def _report_rounds_in_force(
    report: Report, entries, classes, results, at: int, verdict: Optional[Verdict] = None
) -> None:
    """§6.2o: per open, the round in force at the end of the run — reported only when
    the run establishes it: its verdict is VERIFIED, so every element was read and
    recomputed, the run is contiguous and linked, and no integrity, capability or
    availability finding stands — and every reschedule of that open HELD. A readable subset never carries it: an element
    the run could not read, a gap or a refused link may itself be a later reschedule of
    this open, and a failed chain says nothing about which round it named last. Called
    once every finding of the run is known; its lines go in at ``at``. A round in force
    is reported, never shown used: no artifact here publishes a draw's result (§6.2i)."""
    by_open: Dict[int, List] = {}
    for result, entry in (
        (r, next(e for e, k in zip(entries, classes) if k == SUPPORTED and e.seq == r.seq))
        for r in results
    ):
        by_open.setdefault(entry.draw_open_seq, []).append(result)
    # §6.2o, since 1.24: the run's verdict WITHOUT C18's and C19's own findings,
    # which are about material the operator supplied (§6.2v). The caller takes
    # it before those run; with none supplied it is the report's own.
    if verdict is None:
        verdict = report.verdict()
    lines: List[str] = []
    for open_seq, chain in sorted(by_open.items()):
        last = chain[-1]
        if verdict is not Verdict.VERIFIED:
            lines.append(
                "the promotion of the open at seq %d has %d reschedule(s) in this run, and the "
                "run's verdict is %s, so the run does not establish which round is in force: "
                "its round in force is NOT reported (§6.2o)."
                % (open_seq, len(chain), verdict.value)
            )
        elif all(r.outcome == reschedules.HELD for r in chain):
            lines.append(
                "the promotion of the open at seq %d has %d reschedule(s) in this run, each "
                "holding C15; its round in force is drand Quicknet round %d, named by the "
                "draw_reschedule at seq %d, the last of its open in this run. Any later evidence "
                "of its draw's result must be about the round in force at the end of the chain "
                "(§6.2i, §6.2o); nothing here publishes one, so that a draw used it is not shown, "
                "and no number of reschedules is a finding."
                % (open_seq, len(chain), last.round_in_force, last.seq)
            )
        else:  # pragma: no cover - a reschedule that did not hold leaves no VERIFIED run
            lines.append(
                "the promotion of the open at seq %d has %d reschedule(s) in this run, and not "
                "every one held C15, so its round in force is NOT reported (§6.2o)."
                % (open_seq, len(chain))
            )
    report.lines[at:at] = lines


def _mark_c15(report: Report, outcomes: Dict[str, int]) -> None:
    """§12's C15 (1.20) — "gives every supported draw_reschedule exactly one of
    §6.2o's outcomes". A reschedule whose checks did not all run is not one whose
    references held, and C15 never reads as showing that the round superseded
    lacked a timely attestation, or that the reschedule was outcome-independent."""
    owed = sum(outcomes.values())
    if not owed:
        report.mark("C15", Status.NOT_EXERCISED, "no supported draw_reschedule is in the run")
        return
    partition = (
        "of %d supported draw_reschedule(s): %d held, %d did not hold, %d left incomplete (a "
        "documentVersion or an entry this build does not read, or another finding that "
        "counts), %d not checked for want of a document or an entry not obtained"
        % (
            owed,
            outcomes[reschedules.HELD],
            outcomes[reschedules.FAILED],
            outcomes[reschedules.INCOMPLETE],
            outcomes[reschedules.UNAVAILABLE],
        )
    )
    if outcomes[reschedules.FAILED]:
        report.mark("C15", Status.FAILED, partition)
    elif outcomes[reschedules.HELD]:
        report.mark(
            "C15",
            Status.CHECKED,
            "%d reschedule(s) name their own promotion's non-empty snapshot, supersede the round "
            "in force for a later one, and were published before their new round by the "
            "publisher's own clock — which shows consistency with every committed fact a reader "
            "can see, never that a round lacked a timely attestation or that a reschedule was "
            "outcome-independent (§6.2o); %s" % (outcomes[reschedules.HELD], partition),
        )
    else:
        report.mark(
            "C15",
            Status.NOT_EXERCISED,
            "no reschedule's references could be checked in full, which is the only check C15 "
            "names; %s" % partition,
        )


def _parsed_again(
    documents: Sequence[LoadedDocument], report: Report
) -> Iterator[Tuple[LoadedDocument, Any]]:
    """Each document with what is parsed of it, one at a time. One the loader read and this
    call, deeper in the program, cannot is reported as the loader reports one it cannot, and
    passed over (:class:`~verifier.fetch.UnkeptDocument`)."""
    for document in documents:
        try:
            parsed = document.parsed
        except DocumentNotRead as exc:
            report.add_error(exc)
            continue
        yield document, parsed


def _mark_c4(report: Report, counted: Dict[str, int], total: int) -> None:
    """§12's C4 — "gives every proof document exactly one of §8.2's classes,
    integrity first, and reports the answered ones apart from the rest: an
    answer is neither a pass nor a failure"."""
    if not total:
        report.mark("C4", Status.NOT_EXERCISED, "no inclusion-proof document was available")
        return
    broken = counted[proofs.FAILED] + counted[proofs.MALFORMED]
    classes = (
        "by §8.2's classes: %d verified, %d unbound, %d unsupported, %d failed, %d "
        "malformed"
        % (
            counted[proofs.VERIFIED],
            counted[proofs.UNBOUND],
            counted[proofs.UNSUPPORTED],
            counted[proofs.FAILED],
            counted[proofs.MALFORMED],
        )
    )
    answered = (
        "; %d answered 'not in this entry' (§8.1), which is an answer — neither a pass "
        "nor a failure" % counted[proofs.ANSWERED]
        if counted[proofs.ANSWERED]
        else ""
    )
    if broken:
        report.mark(
            "C4",
            Status.FAILED,
            "%d proof(s) did not verify; %s%s" % (broken, classes, answered),
        )
    elif counted[proofs.VERIFIED]:
        detail = (
            "%d proof(s) verified end to end, including the binding to the chain entry "
            "(step 6 of §8)" % counted[proofs.VERIFIED]
        )
        if counted[proofs.UNBOUND]:
            detail += (
                "; %d more reproduced steps 1-5 and could not be bound to the chain"
                % counted[proofs.UNBOUND]
            )
        report.mark("C4", Status.CHECKED, "%s; %s%s" % (detail, classes, answered))
    elif counted[proofs.UNBOUND]:
        # §12 marks C4 "partly — step 6 needs §9.1", and NOT EXERCISED is the
        # status that says so. Reporting these as FAILED was the third taxonomy
        # inversion of its round: three byte-identical proofs that pass every
        # check this program can run were counted as "3 proof(s) did not
        # verify", in the same table that reported 0 integrity findings and 12
        # availability ones. Found by review.
        report.mark(
            "C4",
            Status.NOT_EXERCISED,
            "%d proof(s) reproduced steps 1-5 — the leaf hash, the audit path against the "
            "entry's own root, treeSize against leafCount, and the entry hash — and could "
            "NOT be bound to the chain (step 6 of §8); the findings beside each say why. "
            "Step 6 is what makes the other five mean anything: a self-consistent "
            "fabricated entry has a self-consistent hash. Nothing here failed; %s%s"
            % (counted[proofs.UNBOUND], classes, answered),
        )
    elif counted[proofs.UNSUPPORTED]:
        report.mark(
            "C4",
            Status.NOT_EXERCISED,
            "%d proof(s) are in a proof format, or carry an entry in an entry format or "
            "type, this build does not implement. They may be perfectly good; %s%s"
            % (counted[proofs.UNSUPPORTED], classes, answered),
        )
    else:
        report.mark(
            "C4",
            Status.NOT_EXERCISED,
            "the proof document(s) present answered 'not in this entry', which is an "
            "answer rather than a check (§8.1)%s" % answered,
        )


def _mark_c8(report: Report, entries: List[Entry], classes: List[str], origin: str) -> None:
    """§12's C8 — "compares the salts of the SUPPORTED entries (§0.5), whatever
    their type and whether or not their hash reproduced ... and excludes every
    unsupported or malformed entry, counted as excluded, by class: a member named
    salt on an entry this verifier cannot read is not a salt it can name (§0.4).
    It MUST say how many salts it compared, not how many entries the run held."
    """
    supported = [entry for entry, kind in zip(entries, classes) if kind == SUPPORTED]
    malformed = sum(1 for kind in classes if kind == MALFORMED)
    unsupported = sum(1 for kind in classes if kind in _UNSUPPORTED_CLASSES)
    reuses = find_salt_reuse(supported)
    for reuse in reuses:
        report.note(
            "PUBLISHER OBLIGATION: " + reuse.describe() + ". Nothing in the "
            "arithmetic forces a fresh salt per entry, and reusing one makes a "
            "holder's commitments byte-identical day to day, collapsing the only "
            "property re-salting buys (§4). This is not an integrity failure and "
            "is not reported as one.",
            origin,
        )
    excluded = ""
    if malformed or unsupported:
        excluded = (
            "; %d entry/entries were excluded — %d refused as malformed and %d this build "
            "does not support — because a member named salt on an entry this verifier "
            "cannot read is not a salt it can name (§0.4)" % (malformed + unsupported,
                                                              malformed, unsupported)
        )
    detail = "compared %d salt(s), one per supported entry; %d salt(s) are reused%s" % (
        len(supported),
        len(reuses),
        excluded,
    )
    if supported:
        report.mark("C8", Status.CHECKED, detail)
    else:
        report.mark("C8", Status.NOT_EXERCISED, detail)


def _note_listing_regression(
    report: Report, entries: List[Entry], classes: List[str], origin: str
) -> None:
    """SPEC §6.2n (1.19): "once the publisher has written a whole-ledger entry at
    format 5, it MUST NOT write one at an earlier format" — a format-3 daily_root
    commits the live ledger with every card's instant, which is what the listing
    withholds. The chain's arithmetic holds either way, so this is a PUBLISHER
    OBLIGATION note, as a reused salt is (C8): not integrity, and stated so that
    a run carrying one is not read as an all-clear about the listing."""
    first_listing: Optional[int] = None
    for entry, kind in zip(entries, classes):
        if kind != SUPPORTED:
            continue
        if (entry.format_version, entry.entry_type) in LISTING_ENTRY_TYPES:
            if first_listing is None:
                first_listing = entry.seq
        elif (
            first_listing is not None
            and entry.entry_type in (DAILY_ROOT, CORRECTION)
            and entry.format_version < 5
        ):
            report.note(
                "PUBLISHER OBLIGATION: entry %d is a format-%d %s written after entry %d, a "
                "format-5 whole-ledger entry. §6.2n forbids it: an earlier format commits the "
                "live ledger, every card's issuedAt included, which the privacy-cohorted "
                "listing withholds. The chain's arithmetic holds and this is not an integrity "
                "failure, but what this entry publishes is outside the listing's protection."
                % (entry.seq, entry.format_version, entry.entry_type, first_listing),
                origin,
            )


def _observe_entries(
    report: Report, entries: List[Entry], classes: List[str], origin: str
) -> None:
    """What each entry's format and type mean to a READER (§11.6, §6.2a, §6.2d).

    §11.6 is a MUST and it is a per-entry MUST: "A verifier MUST report which
    commitment regime applies, per entry, because the two regimes say opposite
    things to a reader." Printing limit 6 once at the bottom of the report does
    not satisfy it when a log carries entries of both versions, which is exactly
    what a log that has changed format carries for ever.
    """
    for index, (entry, kind) in enumerate(zip(entries, classes)):
        label = element_label(entry, index)
        if kind == MALFORMED:
            report.observe(
                "%s was refused as malformed, so this build does not say which commitment "
                "regime applies to it and reads nothing it carries beyond its envelope "
                "(§0.4)." % label
            )
            continue
        if kind in _UNSUPPORTED_CLASSES:
            # §11.6 asks which linkability regime an entry is under. For a
            # format or type this build does not implement, the honest answer is
            # "I do not know" — a future format defines its own commitment, and
            # `>= 2` used to assert the v2 answer for every version above it.
            # That is the open-ended version selection §0.3 forbids, wearing the
            # clothes of a helpful note.
            report.observe(
                "entry %d is %s, which this build does not implement: it cannot "
                "say which linkability regime the entry is under, because a format it "
                "cannot read may define holderCommitment differently (§0.3, §11.6)."
                % (entry.seq, describe_unsupported(entry))
            )
        elif entry.entry_type == CARD_ISSUANCE:
            leaf_format = leaf_format_for(entry.format_version, entry.entry_type)
            if leaf_format in NONCE_LEAF_FORMATS:
                # §6.2m (1.18): the leaf — issuedAt with it — is published only once
                # the issuance is disclosed, so "in the clear" would be false here
                # before then; what the entry itself shows is its place and time.
                report.observe(
                    "entry %d is a format-%d card_issuance: holderCommitment is per CARD — the "
                    "v2 construction under this entry's own salt — so it groups nothing. The "
                    "card's issuedAt is in its leaf, which the public is not owed (§9.2, 1.19): "
                    "a pack's is sealed and its holder holds it, and a leaf the holder shares "
                    "can group the cards of one issuing transaction. The entry alone shows how "
                    "many cards one issuance wrote, in consecutive entries, and when (§4, §6.2m, "
                    "§11.6)." % (entry.seq, entry.format_version)
                )
            else:
                report.observe(
                    "entry %d is a format-%d card_issuance: holderCommitment is per CARD — the "
                    "v2 construction under this entry's own salt — so it groups nothing, but "
                    "the card's issuedAt is published in the clear and can group the cards of "
                    "one issuing transaction, which consecutive card_issuance entries also "
                    "commit (§4, §11.6)." % (entry.seq, entry.format_version)
                )
            # §6.2d and §11.13: one card at one issuance episode. Its leafCount is not a
            # supply count and its tierStats [] is "not applicable", never "zero
            # cards" — so neither is printed as a statistic of any kind.
            report.observe(
                "entry %d commits one card at one issuance episode: its leafCount of 1 is not a "
                "supply count, and its empty tierStats means 'not applicable to a one-card "
                "entry', not 'zero cards in circulation' (§6.2d)." % entry.seq
            )
            if leaf_format in NONCE_LEAF_FORMATS:
                # §6.2m and §11.15 (1.18): what the entry's own checks cover, and
                # what they cannot — so that "the hash reproduced" is never read
                # as "the card was checked" before its leaf is published.
                report.observe(
                    "entry %d's root is the hash of a leaf-format-%d leaf, which ends with the "
                    "issuance's 32-byte leafNonce: the entry publishes no nonce, so it shows "
                    "nothing about which card it commits — to anyone, its holder included — "
                    "until its leaf set or proof is obtained: from the origin where it serves "
                    "one, or from the holder, whose copy of a sealed pack issuance checks here "
                    "like a published one (§6.2m, §9.2). Its own hash, links and order are "
                    "checked like any entry's; the card is checked only where its leaf set or "
                    "proof was obtained (C3, C4), and nowhere else (§11.15)." % (entry.seq, leaf_format)
                )
            if (
                entry.format_version in ISSUANCE_DRAW_OPEN_SEQ_DERIVED_VERSIONS
                and entry.draw_open_seq is None
            ):
                report.note(
                    "PUBLISHER CONFORMANCE: entry %d is a format-4 card_issuance published "
                    "without drawOpenSeq. §6.3 hashes it, so the publisher MUST publish it "
                    "(§6.2e, §9.1); for this type the value is fixed at 0, so 0 was used "
                    "and nothing is lost. This is neither an integrity nor a capability "
                    "finding." % entry.seq,
                    origin,
                )
            continue
        elif entry.entry_type == DRAW_OPEN:
            # §6.2f: a promotion's opening. No card, no leaves, no statistics, and
            # a slot that is a document's digest — so neither §11.6's linkability
            # regime nor §11.13's statistics apply, and neither is printed.
            report.observe(
                "entry %d is a format-%d draw_open: it commits a promotion's opening — the "
                "SHA-256 of its commitment document is its 32-byte slot, which is not a "
                "Merkle root — and no card, so it carries no holderCommitment, its leafCount "
                "of 0 is not a supply count, and its empty tierStats is not a statistic "
                "(§6.2f)." % (entry.seq, entry.format_version)
            )
            continue
        elif entry.entry_type == SUPPLY_ROSTER:
            # §6.2q (1.23): a capped edition's numbered supply, by the digest of a
            # roster document — not cards, not leaves, not a count of issuances.
            report.observe(
                "entry %d is a format-%d supply_roster: it commits the numbered supply of the "
                "editions its roster document names — each one's card, cap and content hashes "
                "and one generation-1 commitment per slot — through the SHA-256 of that "
                "document, which is its 32-byte slot and not a Merkle root. It commits no "
                "leaves, so it carries no holderCommitment, its leafCount of 0 is not a supply "
                "count, its empty tierStats is not a statistic, and its supplyTag of 32 zero "
                "bytes is not a tag (§6.2q)." % (entry.seq, entry.format_version)
            )
            continue
        elif entry.entry_type == CARD_SUPERSESSION:
            # §6.2r (1.23): a supersession or a cover — nothing on it says which.
            report.observe(
                "entry %d is a format-%d card_supersession: a carrier's companion, which either "
                "ends one generation of one slot and commits the next, or is a cover that "
                "supersedes nothing — nothing on the entry says which, and this program never "
                "counts one as a supersession. It commits no leaves and no document, so it "
                "carries no holderCommitment, and its leafCount of 0 and empty tierStats are "
                "not statistics (§6.2r)." % (entry.seq, entry.format_version)
            )
            continue
        elif entry.entry_type == PACK_COMMITMENTS:
            # §6.2x and §11.20 (1.32): what the line does not show is the half a
            # reader is most likely to get wrong, so it is said beside the entry.
            report.observe(
                "entry %d is a format-%d pack_commitments: one root over %d values, each made from "
                "a pack's result or padding, and nothing published says which. Its leafCount is the "
                "size of that tree: not a number of cards, not a supply count and not a number of "
                "packs, which is not published; the entry does not say that it covers any. It "
                "commits no leaves and no document, so it carries no holderCommitment and its "
                "empty tierStats is not a statistic. This run checked its encoding, its hash and "
                "its place in the chain, and nothing about any pack (§6.2x, limit 20)." % (entry.seq, entry.format_version, entry.leaf_count)
            )
            continue
        elif entry.entry_type == DRAW_VOID:
            # §6.2k: a promotion's voiding, by a digest of the document that
            # names the snapshot voided — not cards, not a set, not a count.
            report.observe(
                "entry %d is a format-%d draw_void of the open at seq %d: it commits that "
                "promotion's voiding, through the SHA-256 of its commitment document, which is "
                "its 32-byte slot and not a Merkle root, and which names the snapshot voided "
                "and its round. It commits no card and no set, so it carries no "
                "holderCommitment, its leafCount of 0 is not a supply count or an entry "
                "count, and its empty tierStats is not a statistic (§6.2k)."
                % (entry.seq, entry.format_version, entry.draw_open_seq)
            )
            continue
        elif entry.entry_type == DRAW_RESCHEDULE:
            # §6.2o (1.20): a promotion's round replaced, by a digest of the
            # document that names the snapshot and two rounds.
            report.observe(
                "entry %d is a format-%d draw_reschedule of the open at seq %d: it commits that "
                "the promotion's round is superseded by a later one, through the SHA-256 of its "
                "commitment document, which is its 32-byte slot and not a Merkle root, and which "
                "names the snapshot, the round superseded and the new round. It commits no card "
                "and no set, so it carries no holderCommitment, its leafCount of 0 is not a "
                "supply count or an entry count, and its empty tierStats is not a statistic "
                "(§6.2o)." % (entry.seq, entry.format_version, entry.draw_open_seq)
            )
            continue
        elif entry.entry_type in DRAW_FOLLOWER_TYPES:
            # §6.2h, §6.2i: a set of PROMOTION ENTRIES, by a digest inside the
            # document — not cards, not leaves, not a supply count.
            report.observe(
                "entry %d is a format-%d %s of the open at seq %d: it commits %s, through the "
                "SHA-256 of its commitment document, which is its 32-byte slot and not a Merkle "
                "root. It commits no card, so it carries no holderCommitment, its leafCount of 0 "
                "is not a supply count or an entry count, and its empty tierStats is not a "
                "statistic (%s)."
                % (
                    entry.seq,
                    entry.format_version,
                    entry.entry_type,
                    entry.draw_open_seq,
                    "the promotion's digital entries as final at online close (no mail-in "
                    "entry)"
                    if entry.entry_type == DRAW_DIGITAL_CLOSE
                    else "the promotion's frozen entry set after mail intake and "
                    "reconciliation, and the drand round its draw is to use",
                    "§6.2h" if entry.entry_type == DRAW_DIGITAL_CLOSE else "§6.2i",
                )
            )
            continue
        elif (entry.format_version, entry.entry_type) in LISTING_ENTRY_TYPES:
            # §6.2n (1.19): the whole-ledger leaf set at format 5 is the
            # privacy-cohorted LISTING, which lags the publisher's live holdings
            # on purpose — so presence is not current ownership, absence is not
            # non-ownership, and a commitment that does not open says nothing.
            report.observe(
                "entry %d is a format-%d %s: its leaf set is the privacy-cohorted public "
                "LISTING (§6.2n), not the live ledger. Leaves are at leaf format %d — no "
                "issuedAt — and holderCommitment is per CARD (v2) or, for a card awaiting "
                "its removal cohort, a vacancy value no holder's id reproduces. Cards enter "
                "and leave the listing only in cohorts spanning at least three distinct "
                "customer accounts, so the listing may LAG: a card listed here may have left "
                "its holder since, a card held may not be listed yet, and a commitment you "
                "cannot reproduce shows nothing about who holds the card. One you CAN "
                "reproduce shows your account held it when this entry was written. Its "
                "per-tier statistics count each listed card under its public attribution — "
                "a card awaiting removal under the account it was attributed to — so no "
                "withheld addition or removal moves them: they describe the published "
                "state, not today's holdings (§4, §6.2n, §11.6, §11.16)."
                % (
                    entry.seq,
                    entry.format_version,
                    entry.entry_type,
                    leaf_format_for(entry.format_version, entry.entry_type),
                )
            )
        elif entry.format_version == 1:
            report.observe(
                "entry %d is format %d: holderCommitment is per HOLDER per entry, so "
                "every card one account held that day carries one value and a "
                "stranger CAN group them — permanently, because a published leaf set "
                "is permanent (§11.6)." % (entry.seq, entry.format_version)
            )
        else:
            report.observe(
                "entry %d is format %d: holderCommitment is per CARD, so no two leaves "
                "share a value and the commitment groups nothing — though the published "
                "issuedAt can still group the cards of one issuing transaction (§4, "
                "§11.6). What remains is CONFIRMING a candidate id, not linking — "
                "limit 7." % (entry.seq, entry.format_version)
            )
        if entry.tier_stats is not None:
            # WHICH CHECKS ACTUALLY RAN, not which checks exist. §6.2a is
            # reached only after the version gate, so on an entry in an
            # unimplemented format NONE of these ran — and this note used to
            # claim all five had. Measured against the adversarial corpus:
            # a format-3 entry publishing `cards 1, distinctHolders 99,
            # topHolderCards 50` with `common` listed twice printed
            # "checked their internal coherence only — enum order, no
            # repeat, 1 <= topHolderCards <= cards ..." while checking none
            # of it. Tenth instance of a guard reporting success without
            # checking, and the first one that was purely a sentence.
            if kind == SUPPORTED:
                checked = (
                    "This program checked their internal coherence only — enum order, "
                    "no repeat, distinctHolders <= cards, sum(cards) == leafCount, and "
                    "the exact bounds of §6.2a on every tier published "
                    "EXACT. At format 3, and at format 5's whole-ledger types (§6.2n), "
                    "§6.2b's rules apply IN ADDITION, per tier: a "
                    "coarsened tier carries the joint sentinel, an exact count below "
                    "k=3 is refused, and companyCards is bounded by cards."
                )
            else:
                checked = (
                    "NONE of §6.2a's coherence rules were applied to them: this build "
                    "does not implement %s, so it stopped at the %s "
                    "gate and never reached them. The numbers below are printed as "
                    "received and NOTHING about them was checked."
                    % (
                        describe_unsupported(entry),
                        "type" if entry.unsupported == UNSUPPORTED_TYPE else "version",
                    )
                )
            report.note(
                "entry %d publishes per-tier statistics [%s]. NOT CHECKABLE BY ANYONE "
                "OUTSIDE: nobody can derive distinctHolders or topHolderCards from a "
                "root, and per-card commitments mean nobody can derive them from the "
                "leaves either. %s They are committed "
                "immutably and they rest on the publisher's word (§11.13)."
                % (
                    entry.seq,
                    display.shown_list(
                        entry.tier_stats, lambda stat: stat.describe(entry.format_version), "; "
                    ),
                    checked,
                ),
                origin,
            )


def _describe_proof(result, origin: str) -> str:
    document = result.document
    if document is None:
        return "inclusion proof (%s, nothing in it read): %s" % (result.proof_class, origin)
    if not document.found:
        return "inclusion proof answered 'not in this entry' (§8.1): " + origin
    entry = document.entry
    if document.leaf is None:
        return "inclusion proof naming entry %s, which carries %s (%s): %s" % (
            entry.seq,
            describe_unsupported(entry),
            result.proof_class,
            origin,
        )
    where = (
        "the card's own card_issuance entry %d" % entry.seq
        if entry.entry_type == CARD_ISSUANCE
        else "entry %d" % entry.seq
    )
    return "inclusion proof for %s at index %d of %d in %s (%s): %s" % (
        document.leaf.describe(),
        document.leaf_index,
        document.tree_size,
        where,
        result.proof_class,
        origin,
    )


def _word_incomplete(problem) -> str:
    """Word an availability-class chain problem without accusing the log.

    Every category in ``_AVAILABILITY_CATEGORIES`` gets its own sentence.
    **CORRECTION did not**, and fell through to the fragment clause, so a real
    finding rendered as "…corrects entry 1, which is not in this log This is
    reported as a fragment rather than as corruption…" — an unpunctuated splice
    of two sentences, describing the wrong one. The function special-cased EMPTY
    and treated everything else as a fragment; adding a third category to the
    table did not add a third branch here. Found by review.

    §6.4 also requires the fragment wording to be worded so it cannot be read as
    a verdict about the rest — the verifier continues and reports every other
    finding, so the note must not imply the entries shown are fine or broken.
    """
    if problem.category is Category.EMPTY:
        return (
            "nothing was verified: the entries document carried no readable entry. This "
            "is not a statement that the log is empty, and it is not a pass."
        )
    if problem.category is Category.CORRECTION:
        return (
            problem.render()
            + ". This is the same fact as a fragment: the run you were given does not "
            "reach back far enough to contain the entry this one corrects. It is not "
            "evidence that the correction is wrong, and it is not evidence that the "
            "entry it names is missing from the log."
        )
    if problem.category is Category.DRAW_OPEN_ABSENT:
        return (
            problem.render()
            + ". This is the same fact as a fragment: the run you were given does not "
            "reach back far enough to contain the open this entry names. It is not "
            "evidence that the entry is wrong, and it is not evidence that the open is "
            "missing from the log."
        )
    return (
        problem.render()
        + " This is reported as a fragment rather than as corruption, and it says nothing "
        "either way about the entries shown."
    )


def _bound_round(result: Optional["commitments.CommitmentResult"]) -> Optional[int]:
    """The Quicknet round a BOUND snapshot's or void's document names (§10.3.7).

    Only a document C11 bound: a round read from a document that did not bind to
    its slot is a number the publisher can restate freely, and §10.3.7 measures an
    anchor against the round the ENTRY committed.
    """
    if result is None or result.outcome != commitments.BOUND or result.document is None:
        return None
    round_number = getattr(result.document, "drand_round", None)
    return round_number if isinstance(round_number, int) else None


def _mark_c14(
    report: Report,
    outcomes: Dict[str, int],
    rounds: Dict[str, int],
    roots_supplied: bool,
) -> None:
    """§12's C14 — "gives every rfc3161 anchor exactly one of §10.3.1's outcomes",
    and never reads as checked on the strength of a state, an imprint or a
    signature alone."""
    asked = sum(count for name, count in outcomes.items() if name != rfc3161.NOT_ASKED)
    if not asked and not outcomes[rfc3161.NOT_ASKED]:
        report.mark("C14", Status.NOT_EXERCISED, "no rfc3161 anchor was in the bundles examined")
        return
    partition = (
        "rfc3161 anchors marked confirmed: %d confirmed and counted, %d untrusted (every check "
        "held; no trust root you supplied reaches the signer), %d failed (integrity), %d "
        "incomplete (capability), %d unavailable; %d other row(s) read and not judged (§10.3.1)"
        % (
            outcomes[rfc3161.CONFIRMED],
            outcomes[rfc3161.UNTRUSTED],
            outcomes[rfc3161.FAILED],
            outcomes[rfc3161.INCOMPLETE],
            outcomes[rfc3161.UNAVAILABLE],
            outcomes[rfc3161.NOT_ASKED],
        )
    )
    if not roots_supplied:
        partition += ". No trust root was supplied (--tsa-root), so none could be counted"
    if any(rounds.values()):
        partition += (
            ". §10.3.7, against the round its entry's bound document names: %d anchor(s) "
            "establish the entry existed before it; %d do not, not being confirmed; %d do not, "
            "their token stating no accuracy; %d do not, genTime plus accuracy reaching the "
            "round. Not establishing it is never a finding"
            % (
                rounds[rfc3161.ROUND_ESTABLISHED],
                rounds[rfc3161.ROUND_NOT_CONFIRMED],
                rounds[rfc3161.ROUND_NO_ACCURACY],
                rounds[rfc3161.ROUND_REACHES],
            )
        )
    if outcomes[rfc3161.FAILED]:
        report.mark("C14", Status.FAILED, partition)
    elif outcomes[rfc3161.CONFIRMED] or outcomes[rfc3161.UNTRUSTED]:
        report.mark("C14", Status.CHECKED, partition)
    else:
        report.mark(
            "C14",
            Status.NOT_EXERCISED,
            "no rfc3161 anchor marked confirmed could be checked in full, which is the only "
            "check C14 names; " + partition,
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """``argparse``'s own exit code for a mistyped command line is 2, which is
    INCOMPLETE's. A usage error is 4, whoever finds it."""

    def error(self, message: str) -> None:  # never returns, as argparse's does not
        self.print_usage(sys.stderr)
        # argparse repeats an argument it does not know as it was typed.
        self.exit(
            EXIT_CODES[Verdict.USAGE],
            "%s: error: %s\n" % (self.prog, display.safe_line(message)),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="python -m verifier",
        description=(
            "Independently verify the Scorch transparency log against SPEC %s, entry "
            "formats 1, 2, 3, 4, 5 and 6 (at format 4, card_issuance, the five draw types and "
            "pack_commitments; "
            "at format 5, card_issuance, daily_root and correction; at format 6, "
            "card_issuance, supply_roster and card_supersession). "
            "Reads artifacts from a directory or from an https origin." % SPEC_VERSION
        ),
    )
    parser.add_argument("--dir", help="directory holding published artifacts")
    parser.add_argument("--base-url", help="https origin serving the §9 endpoints")
    parser.add_argument(
        "--card",
        metavar="FOLDER",
        help="a folder holding the record files of a card, as its holder downloads them; checked "
        "against the run that --base-url serves. Nothing in it is sent anywhere",
    )
    parser.add_argument(
        "--seq",
        action="append",
        type=int,
        default=[],
        help="restrict the leaf sets and anchor bundles fetched to these seqs (https only)",
    )
    parser.add_argument(
        "--proof",
        action="append",
        default=[],
        metavar="EDITION:SERIAL[:ENTRY]",
        help="fetch and verify an inclusion proof (https only); repeatable",
    )
    parser.add_argument(
        "--holder-id",
        action="append",
        default=[],
        help="a disclosed holder id to recompute commitments for (§4, C5); repeatable",
    )
    parser.add_argument(
        "--metadata",
        action="append",
        default=[],
        help="a JSON file holding a §2.2 card metadata object (C6), hashed with no committed "
        "value named for it; repeatable",
    )
    parser.add_argument(
        "--metadata-committed",
        action="append",
        nargs=2,
        default=[],
        metavar=("FILE", "HASH"),
        help="a JSON file holding a §2.2 card metadata object, and the committed "
        "metadataContentHash (sha256:<64 hex> or bare) you state is that object's (C6): "
        "reported as match, mismatch, unsupported or malformed, and the value as yours, "
        "not as read from a leaf; repeatable",
    )
    parser.add_argument(
        "--artwork",
        action="append",
        default=[],
        help="an artwork file to hash under §2.3; repeatable",
    )
    parser.add_argument(
        "--max-leaf-sets",
        type=int,
        default=DEFAULT_MAX_LEAF_SETS,
        help="how many entries' leaf sets and bundles to fetch over https (default %(default)d)",
    )
    parser.add_argument(
        "--tsa-root",
        action="append",
        default=[],
        metavar="PATH",
        help="a trust root for RFC 3161 anchors (§10.3.6): a file of PEM certificates, or one "
        "DER certificate; repeatable. Only roots given here are trusted — none is built in, "
        "and none is taken from a token, a bundle or this machine. With none, no RFC 3161 "
        "anchor is counted as an external confirmation.",
    )
    parser.add_argument(
        "--max-entries",
        type=int,
        default=DEFAULT_MAX_CHAIN_ENTRIES,
        metavar="N",
        help="the most entries this run walks of §9.1's paged run (default %d). A head beyond "
        "it is not walked and is reported as not obtained — a limit of this program, which "
        "holds the run in memory, never of the log: §9.1 sets none. Raise it to walk a "
        "longer chain." % DEFAULT_MAX_CHAIN_ENTRIES,
    )
    parser.add_argument(
        "--beacon",
        action="append",
        default=[],
        metavar="FILE",
        help="a drand Quicknet beacon record (§10.5): drand's JSON for one round, with round and "
        "signature. It is verified under a group key pinned in this program, and its randomness "
        "is derived from the signature, never read from the file. A promotion's ranking (§6.2v, "
        "C18) is recomputed only with the beacon of its round in force. This program fetches "
        "nothing from drand; repeatable",
    )
    parser.add_argument(
        "--rank-statement",
        action="append",
        nargs=3,
        default=[],
        metavar=("OPEN_SEQ", "RANK", "REFERENCE"),
        help="a statement you hold that an entry has a rank (§6.2v): the seq of the promotion's "
        "draw_open, the rank, and the entry's reference in one of --entrant-inclusion's two "
        "forms. Reported as agrees, differs or not compared — and never as a win; repeatable",
    )
    parser.add_argument(
        "--entrant-inclusion",
        action="append",
        nargs=2,
        default=[],
        metavar=("OPEN_SEQ", "REFERENCE"),
        help="ask whether one entry is in a promotion's final frozen set (§6.2w, C19): the seq "
        "of the promotion's draw_open, and the entry's reference — its public entry identifier "
        "(64 lowercase hex) or its code key (a UUID). The answer is read from a set this run "
        "obtained whole and recomputed; the reference is sent nowhere, and a code key is never "
        "printed. Included is not identity, eligibility or a prize; not included carries no "
        "reason; repeatable",
    )
    parser.add_argument(
        "--ranks",
        type=int,
        default=1000,
        metavar="N",
        help="how many ranks of a recomputed ranking the JSON report lists (default 1000; the "
        "text report lists at most 20). The whole order is computed whatever this is.",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTPS timeout in seconds")
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    parser.add_argument(
        "--full",
        action="store_true",
        help="print the full report: every check, every note and every limit. A run over "
        "--base-url that asks about nothing else, or only about a card (--card) or a giveaway "
        "(--entrant-inclusion, --rank-statement, --beacon), prints a short one; every other run "
        "prints the full one already",
    )
    parser.add_argument(
        "--save",
        metavar="FILE",
        help="also write the full report (with --json, the JSON one) to FILE, in UTF-8, "
        "replacing what the file held",
    )
    return parser


def _parse_positive(text: str, flag: str, what: str) -> int:
    """A positive decimal integer with no sign and no leading zero, as a seq is (§9.6)."""
    # Length first: `int` itself raises past 4300 digits.
    if len(text) > 16 or not text.isascii() or not text.isdigit() or text.startswith("0"):
        raise UsageError("%s: %s must be a positive integer" % (flag, what))
    value = int(text)
    if value > inclusion.SEQ_MAX:
        raise UsageError("%s: %s must be a positive integer" % (flag, what))
    return value


def _check_reference(reference: str, flag: str) -> None:
    """§6.2w's two forms, refused here before anything is fetched or read — and
    never echoed: a mistyped reference may be most of a real one."""
    try:
        inclusion.resolve_reference(reference)
    except inclusion.ReferenceError_ as exc:
        raise UsageError(
            "%s: the reference has neither accepted form — %s. An entry reference is a public "
            "entry identifier (64 lowercase hex characters) or a code key (a UUID); an email "
            "address, a name or anything else that names a person is not one (§6.2w)."
            % (flag, exc)
        ) from exc


def _parse_proof_argument(text: str) -> Tuple[str, int, Optional[int]]:
    parts = text.split(":")
    if len(parts) not in (2, 3):
        raise UsageError(
            "--proof takes EDITION:SERIAL or EDITION:SERIAL:ENTRY, got %s" % display.shown(text)
        )
    try:
        serial = int(parts[1])
        entry = int(parts[2]) if len(parts) == 3 else None
    except ValueError as exc:
        raise UsageError("--proof serial and entry must be integers: %s" % display.shown(text)) from exc
    return parts[0], serial, entry


#: The exit code of a run that delivered NO verdict because this program itself
#: failed, or its report could not be written. No verdict has it (:data:`verifier.report.EXIT_CODES`). Python's own code
#: for an uncaught exception is 1, which is FAILED's — so before this existed a
#: crash read, to any script, as an accusation against the log.
EXIT_VERIFIER_ERROR = 5


def _no_verdict_json(source: str, kind: str, where: str, message: str) -> str:
    return json.dumps(
        {
            "source": display.safe_line(source),
            "verdict": None,
            "exitCode": EXIT_VERIFIER_ERROR,
            "verifierError": {"type": kind, "where": where, "message": message},
        },
        indent=2,
        ensure_ascii=False,
    )


def _verifier_error(exc: BaseException, source: str, as_json: bool) -> str:
    """What a run says when a defect in this program stopped it (§8.2: a document
    that stops a verifier "is a defect in the verifier, not a seventh class").

    **Not a verdict, and worded and coded so that it cannot be read as one.** The
    exception is named by its type and the place in this program it came from.
    Its message is left out: it may quote whatever the artifact held.
    """
    where = "unknown"
    trace = exc.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        where = "%s:%d, in %s" % (os.path.basename(code.co_filename), trace.tb_lineno, code.co_name)
        trace = trace.tb_next
    kind = type(exc).__name__
    if as_json:
        return _no_verdict_json(source, kind, where, VERIFIER_ERROR_TEXT)
    rule = "=" * 78
    return "\n".join(
        (
            rule,
            "NO VERDICT - THE VERIFIER STOPPED ON A DEFECT OF ITS OWN",
            paragraph("  ", VERIFIER_ERROR_TEXT, "  "),
            paragraph("  source: ", source, "    "),
            paragraph("  stopped by: ", "%s at %s" % (kind, where), "    "),
            rule,
        )
    )


VERIFIER_ERROR_TEXT = (
    "This program met something it was not written for and stopped. That is a defect in this "
    "program. It is NOT a finding about the log: nothing here says the artifacts verified, and "
    "nothing here says they failed. Exit code 5, which no verdict uses. Please report it with the "
    "artifacts that caused it."
)


class _NotSaved(Exception):
    """The file ``--save`` names could not be written: its name, and why."""


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the command line; return its exit code.

    The one ``except Exception`` in this package is here. Every hostile input this
    program knows of ends in a class of its own long before it, and one that
    reaches it is a bug to fix there, not here."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # The report quotes the specification, section marks and all. A console on a
    # legacy code page would otherwise raise mid-print and lose the verdict.
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - platform dependent
            pass

    try:
        text, code = _run(args)
    except _NotSaved as exc:
        text = (
            "NO VERDICT DELIVERED - the full report could not be saved to %s: %s. This says "
            "nothing about the log. Exit code %d." % (*exc.args, EXIT_VERIFIER_ERROR)
        )
        if args.json:
            text = _no_verdict_json(_source(args), "NotSaved", exc.args[0], text)
        code = EXIT_VERIFIER_ERROR
    except Exception as exc:  # noqa: BLE001 - reported as no verdict at all, never as one
        text = _verifier_error(exc, _source(args), args.json)
        code = EXIT_VERIFIER_ERROR
    return code if _delivered(text) else EXIT_VERIFIER_ERROR


def _asks_for_the_short_report(args: argparse.Namespace) -> bool:
    """§11 (1.33, 1.36): only a run over an origin that asked about nothing in particular, or
    about a card or a giveaway, whose answers the short report gives first.

    A folder may hold anything, and every option below asks a question whose answer the full
    report gives and the short one does not."""
    return bool(args.base_url) and not (
        args.full or args.json or args.dir or args.seq or args.proof or args.holder_id
        or args.metadata or args.metadata_committed or args.artwork or args.tsa_root
    )


def _source(args: argparse.Namespace) -> str:
    return display.shown_path(args.dir or args.base_url or "(nothing)")


def _unread(path: str, exc: Exception) -> Tuple[str, str]:
    """A file the operator named that could not be read, and why."""
    why = getattr(exc, "strerror", None) or str(exc)
    return display.shown_path(path), why


def _delivered(text: str) -> bool:
    """Write the report, and say whether it was written.

    A full disk or a closed pipe takes the report after the verdict was reached.
    Whoever asked has then been told nothing, and the exit code must not say
    otherwise: Python's for the exception is 1, FAILED's. Flushed here, because a
    write this small is otherwise attempted only as the interpreter exits.

    **Standard output closed by the caller (``>&-``) is not a lost report.** Python
    then has no ``sys.stdout`` at all, and ``print`` writes nowhere by design: whoever
    started the run that way asked for the exit code alone, and is given the
    verdict's."""
    if sys.stdout is None:
        return True
    try:
        print(text)
        sys.stdout.flush()
        return True
    except (OSError, ValueError) as exc:
        try:
            print(
                "NO VERDICT DELIVERED - the report could not be written (%s). This says nothing "
                "about the log. Exit code %d." % (type(exc).__name__, EXIT_VERIFIER_ERROR),
                file=sys.stderr,
            )
        except (OSError, ValueError):
            pass
        return False


def _run(args: argparse.Namespace) -> Tuple[str, int]:
    """The run the parsed command line asks for: its report, and its exit code."""
    report = Report(source="(nothing)")
    # A metadata file past one of §9.8's bounds: a limit about that file, reported as one in
    # the folder is, and no reason to leave the log itself unread.
    unread: List[DocumentNotRead] = []
    saving = False
    try:
        if bool(args.dir) == bool(args.base_url):
            raise UsageError("give exactly one of --dir or --base-url")
        if args.card and args.dir:
            raise UsageError("--card goes with --base-url; put a card's files in the folder of --dir")
        if args.save:
            # Asked before anything is fetched, so that a long run is not lost to it.
            try:
                with open(args.save, "a", encoding="utf-8"):
                    pass
            except OSError as exc:
                raise UsageError("cannot write to %s: %s" % _unread(args.save, exc)) from exc
            saving = True

        metadata_objects: List[Tuple[str, object]] = []
        for path in args.metadata:
            try:
                with open(path, "rb") as handle:
                    named = display.shown_path(path)
                    metadata_objects.append((named, read_json(handle.read(), where=named)))
            except DocumentNotRead as exc:
                unread.append(exc)
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise UsageError("could not read metadata file %s: %s" % _unread(path, exc)) from exc

        metadata_pairings: List[Tuple[str, object, str]] = []
        for path, committed in args.metadata_committed:
            # §2.2: a committed value not in §2.1's form is refused before
            # anything is compared — the value's defect, and the operator's.
            try:
                normalize_content_hash(committed, "--metadata-committed HASH")
            except HashFormatError as exc:
                raise UsageError(str(exc)) from exc
            try:
                with open(path, "rb") as handle:
                    named = display.shown_path(path)
                    metadata_pairings.append(
                        (named, read_json(handle.read(), where=named), committed)
                    )
            except DocumentNotRead as exc:
                unread.append(exc)
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                raise UsageError("could not read metadata file %s: %s" % _unread(path, exc)) from exc

        artwork: List[Tuple[str, bytes]] = []
        for path in args.artwork:
            try:
                with open(path, "rb") as handle:
                    artwork.append((display.shown_path(path), handle.read()))
            except OSError as exc:
                raise UsageError("could not read artwork file %s: %s" % _unread(path, exc)) from exc

        # Before anything is fetched: a root file the reader named and this program
        # cannot read is the reader's input malformed, and no run should proceed
        # as though it had been given no roots.
        tsa_roots = rfc3161.load_trust_roots(args.tsa_root)

        # §10.5, §6.2v, §6.2w (1.24). A file that cannot be read and a query that
        # has no accepted form are the operator's input, refused before any run.
        beacon_documents: List[Tuple[str, bytes]] = []
        for path in args.beacon:
            try:
                with open(path, "rb") as handle:
                    beacon_documents.append((display.shown_path(path), handle.read()))
            except OSError as exc:
                raise UsageError("could not read beacon file %s: %s" % _unread(path, exc)) from exc
        rank_statements: List[Tuple[object, object, object]] = []
        for open_seq, rank, reference in args.rank_statement:
            _check_reference(reference, "--rank-statement")
            rank_statements.append((
                _parse_positive(open_seq, "--rank-statement", "OPEN_SEQ"),
                _parse_positive(rank, "--rank-statement", "RANK"),
                reference,
            ))
        inclusion_queries: List[Tuple[object, object]] = []
        for open_seq, reference in args.entrant_inclusion:
            _check_reference(reference, "--entrant-inclusion")
            inclusion_queries.append(
                (_parse_positive(open_seq, "--entrant-inclusion", "OPEN_SEQ"), reference)
            )
        if args.ranks < 0:
            raise UsageError("--ranks must not be negative")

        # Before anything is fetched, so that a wrong folder is said at once.
        cards = load_card_folder(args.card) if args.card else None

        if args.dir:
            artifacts = load_from_directory(args.dir, max_entries=args.max_entries)
        else:
            proof_requests = [_parse_proof_argument(text) for text in args.proof]
            artifacts = load_from_https(
                args.base_url,
                seqs=args.seq,
                proof_requests=proof_requests,
                max_leaf_sets=args.max_leaf_sets,
                timeout=args.timeout,
                max_entries=args.max_entries,
            )
            if cards is not None:
                add_card_files(artifacts, cards, args.card)
        artifacts.findings.extend(exc.as_finding() for exc in unread)

        report = verify_artifacts(
            artifacts,
            holder_ids=args.holder_id,
            metadata_objects=metadata_objects,
            metadata_pairings=metadata_pairings,
            artwork=artwork,
            tsa_roots=tsa_roots,
            beacon_documents=beacon_documents,
            rank_statements=rank_statements,
            inclusion_queries=inclusion_queries,
            rank_limit=args.ranks,
        )
        if cards is not None:
            _answer_card_metadata(report, cards.metadata_objects)
    except VerifierError as exc:
        report.source = _source(args)
        report.add_error(exc)
        for limit in unread:
            report.add_error(limit)

    # C9 and C10 are properties of this program rather than of any artifact, so
    # they hold even on a run that never reached an artifact. Neither can make a
    # run count as "something was verified" - see Report.verified_anything.
    if report.conformance["C9"].status is Status.NOT_EXERCISED:
        report.mark(
            "C9",
            Status.CHECKED,
            "findings are typed and rendered under separate headings",
        )
    if report.conformance["C10"].status is Status.NOT_EXERCISED:
        report.mark(
            "C10",
            Status.CHECKED,
            "the §11 limits are printed below, in every full report, this one included",
        )

    whole = report.to_json_text() if args.json else report.render()
    # Whatever the verdict: a run that asked for the file and got a verdict has the report in it.
    if saving:
        _save(args.save, whole)
        text = report.render_short(saved=display.shown_path(args.save))
    else:
        text = report.render_short(offer_save=not args.save)
    return (text if _asks_for_the_short_report(args) else whole), report.exit_code()


def _save(path: str, text: str) -> None:
    """Write the full report to a file the reader named. In UTF-8 whatever the shell, which
    a redirection is not: Windows PowerShell 5.1 rewrites what a program prints."""
    try:
        with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as handle:
            handle.write(text + "\n")
    except OSError as exc:
        raise _NotSaved(*_unread(path, exc)) from exc


if __name__ == "__main__":
    sys.exit(main())
