"""SPEC §6.2k and §12's C13 — a void's references, checked against the chain.

A ``draw_void`` (§6.2k) commits, in its document, three things about
something other than itself: the ``seq`` of the snapshot it voids, the drand
round that snapshot committed, and — through the entry's own ``publishedAt`` —
that it was published before that round. A document can hash to its slot and
satisfy every rule of its type (C11, :mod:`verifier.commitment_document`) and
still name the wrong snapshot or the wrong round, so these are a separate
question, asked here, of every supported void whose document C11 bound:

1. **The publisher's clock.** ``publishedAt`` is before the round's scheduled
   instant: ``publishedAt < 1000 * (1692803367 + 3 * (drandRound - 1))``.
   Equality fails. A pass shows that the publisher's clock and the round agree,
   and NOTHING about when the voiding really happened — the publisher writes
   ``publishedAt``. Only an external attestation made before the round could show
   more, and nothing here makes that comparison. Every sentence this module
   writes about the check says so.
2. **The snapshot named.** The run's element at ``snapshotSeq``: absent is
   availability; malformed or unsupported is not run; a supported entry that is
   not a ``draw_snapshot``, or a snapshot of another open, is integrity — the
   latter not asked when §6.4's fourth pass already refused the void's open,
   which is then the one problem.
3. **The round.** The named snapshot's own document, as C11 bound it: its
   ``drandRound`` equals the void's, or integrity. Not obtained is availability;
   an unread ``documentVersion`` is capability; a document that failed is
   C11's finding, not compared again.

The outcome is ``failed`` when any step found integrity; else ``incomplete``
when any could not run for capability or because another finding counts; else
``unavailable`` when any could not run for availability; else ``held``. And
none is asked until C11 has bound the void's own document: until then nothing
it says is about the record.

What it does not ask: anything §6.4's fourth pass asks (one void per open,
after its snapshot) — the chain alone answers those, and asking again here
would report one defect twice.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from . import commitment_document as commitments
from .chain import (
    DRAW_OPEN,
    DRAW_SNAPSHOT,
    DRAW_VOID,
    MALFORMED,
    SUPPORTED,
    Entry,
    describe_unsupported,
    member_readable,
)
from .report import Finding, Kind

HELD = "held"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
OUTCOMES = (HELD, FAILED, INCOMPLETE, UNAVAILABLE)

#: SPEC §6.2i — drand Quicknet's schedule: round n is produced at Unix time
#: 1692803367 + 3 * (n - 1), and round 0 never.
QUICKNET_GENESIS_SECONDS = 1692803367
QUICKNET_PERIOD_SECONDS = 3


def round_scheduled_ms(round_number: int) -> int:
    """The scheduled instant of a Quicknet round, in integer milliseconds."""
    return 1000 * (QUICKNET_GENESIS_SECONDS + QUICKNET_PERIOD_SECONDS * (round_number - 1))


@dataclass
class VoidReferenceResult:
    seq: int
    outcome: str
    findings: List[Finding] = field(default_factory=list)
    #: The steps that ran and held, by name: "clock", "snapshot", "round".
    held: List[str] = field(default_factory=list)


def verify_void_references(
    void: Entry,
    void_document: Optional["commitments.CommitmentResult"],
    entries: Sequence[Entry],
    classes: Sequence[str],
    documents: Dict[int, "commitments.CommitmentResult"],
    where: str,
) -> VoidReferenceResult:
    """C13 for ``void``, a SUPPORTED ``draw_void`` of the run ``entries`` (whose
    §0.5 classes are ``classes``). ``void_document`` is C11's result for its own
    document and ``documents`` C11's result for every supported entry that owes
    one, by seq."""
    assert void.entry_type == DRAW_VOID
    seq = void.seq
    result = VoidReferenceResult(seq=seq, outcome=HELD)

    # -- nothing is asked until the void's own document is bound ---------------
    outcome = None if void_document is None else void_document.outcome
    if outcome != commitments.BOUND:
        if outcome is None or outcome == commitments.UNAVAILABLE:
            result.outcome = UNAVAILABLE
            result.findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    where,
                    "entry %d is a draw_void, and its commitment document was not obtained "
                    "(C11), so the snapshot and round it names, and the publisher's clock "
                    "against that round, were NOT checked (§6.2k). This is a statement about "
                    "what was obtained, not about the record." % seq,
                )
            )
            return result
        result.outcome = INCOMPLETE
        if outcome == commitments.INCOMPLETE:
            result.findings.append(
                Finding(
                    Kind.CAPABILITY,
                    where,
                    "entry %d is a draw_void whose committed document is in a documentVersion "
                    "this build does not read, so what it names cannot be read and nothing was "
                    "checked against the chain (§6.2k). The record may be perfectly intact."
                    % seq,
                )
            )
        else:
            result.findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "entry %d is a draw_void whose committed document did not bind (C11), so "
                    "nothing it says is about the record and nothing was checked against the "
                    "chain (§6.2k). C11's finding is the one that counts." % seq,
                )
            )
        return result
    document = void_document.document
    integrity: List[str] = []
    capability: List[str] = []
    another: List[str] = []
    availability: List[str] = []

    # -- 1. the publisher's clock ------------------------------------------------
    scheduled = round_scheduled_ms(document.drand_round)
    if void.published_at < scheduled:
        result.held.append("clock")
    else:
        integrity.append(
            "the draw_void at seq %d was published at %d ms by the publisher's own clock, and "
            "the round it voids, drand Quicknet round %d, is scheduled at %d ms: a void is "
            "published BEFORE its round's scheduled instant, equality included (§6.2k). The "
            "record states, on the publisher's own clock, that the promotion was voided once "
            "the round it voids could be known."
            % (seq, void.published_at, document.drand_round, scheduled)
        )

    # -- 2. the snapshot named -----------------------------------------------------
    named = document.snapshot_seq
    position = None
    for index, entry in enumerate(entries):
        if member_readable(entry, "seq") and entry.seq == named:
            position = index
            break
    #: The snapshot whose round step 3 compares: a supported draw_snapshot that
    #: step 2 did not refuse (§6.2k).
    snapshot: Optional[Entry] = None
    if position is None:
        availability.append(
            "the snapshot the draw_void at seq %d names, seq %d, is not in this run, so whether "
            "it is this promotion's snapshot, and the round it committed, were NOT checked "
            "(§6.2k). The run does not reach it; that says nothing about the record."
            % (seq, named)
        )
    elif classes[position] != SUPPORTED:
        refused = classes[position] == MALFORMED
        (another if refused else capability).append(
            "the entry the draw_void at seq %d names as its snapshot, seq %d, %s, so whether it "
            "is this promotion's snapshot, and the round it committed, were not checked "
            "(§6.2k)%s"
            % (
                seq,
                named,
                "was refused as malformed" if refused
                else "is %s, which this build does not implement" % describe_unsupported(
                    entries[position]),
                ". The chain's finding is the one that counts" if refused else "",
            )
        )
    elif entries[position].entry_type != DRAW_SNAPSHOT:
        integrity.append(
            "the draw_void at seq %d names seq %d as the snapshot it voids, and seq %d is a %s: "
            "a voiding is of a committed snapshot, and nothing else (§6.2k)"
            % (seq, named, named, entries[position].entry_type)
        )
    elif entries[position].draw_open_seq != void.draw_open_seq:
        if _open_refused(void, entries, classes):
            another.append(
                "whether the snapshot at seq %d, which the draw_void at seq %d names, belongs to "
                "the void's open was not compared: §6.4's fourth pass refused the void's "
                "drawOpenSeq %d as naming an entry that is not a draw_open, and that is the one "
                "problem" % (named, seq, void.draw_open_seq)
            )
            snapshot = entries[position]
        else:
            integrity.append(
                "the draw_void at seq %d voids the promotion of the open at seq %d, and the "
                "snapshot it names, seq %d, is the snapshot of the open at seq %d: a void names "
                "its own promotion's snapshot (§6.2k)"
                % (seq, void.draw_open_seq, named, entries[position].draw_open_seq)
            )
    else:
        snapshot = entries[position]
        result.held.append("snapshot")

    # -- 3. the round ------------------------------------------------------------------
    if snapshot is not None:
        bound = documents.get(snapshot.seq)
        state = None if bound is None else bound.outcome
        if state == commitments.BOUND:
            committed = bound.document.drand_round
            if committed == document.drand_round:
                result.held.append("round")
            else:
                integrity.append(
                    "the draw_void at seq %d names drand Quicknet round %d, and the snapshot it "
                    "voids, seq %d, committed round %d: a void names the round its snapshot "
                    "committed (§6.2k)" % (seq, document.drand_round, snapshot.seq, committed)
                )
        elif state is None or state == commitments.UNAVAILABLE:
            availability.append(
                "the snapshot at seq %d, which the draw_void at seq %d voids, has no commitment "
                "document this run obtained (C11), so whether the void's round %d is the round "
                "it committed was NOT checked (§6.2k)" % (snapshot.seq, seq, document.drand_round)
            )
        elif state == commitments.INCOMPLETE:
            capability.append(
                "the snapshot at seq %d, which the draw_void at seq %d voids, has a committed "
                "document in a documentVersion this build does not read, so its round was not "
                "compared with the void's (§6.2k)" % (snapshot.seq, seq)
            )
        else:
            another.append(
                "the snapshot at seq %d, which the draw_void at seq %d voids, has a commitment "
                "document that did not bind, so its round was not compared with the void's "
                "(§6.2k). C11's finding is the one that counts" % (snapshot.seq, seq)
            )

    # -- the outcome -----------------------------------------------------------------------
    for message in integrity:
        result.findings.append(Finding(Kind.INTEGRITY, where, message))
    for message in capability:
        result.findings.append(Finding(Kind.CAPABILITY, where, message))
    for message in availability:
        result.findings.append(Finding(Kind.AVAILABILITY, where, message))
    for message in another:
        result.findings.append(Finding(Kind.NOTE, where, message))
    if integrity:
        result.outcome = FAILED
    elif capability or another:
        result.outcome = INCOMPLETE
    elif availability:
        result.outcome = UNAVAILABLE
    else:
        result.findings.append(
            Finding(
                Kind.NOTE,
                where,
                "the draw_void at seq %d names the snapshot at seq %d, which is this promotion's "
                "snapshot, and round %d, which is the round that snapshot committed; and it was "
                "published before that round's scheduled instant BY THE PUBLISHER'S OWN CLOCK. "
                "That last shows only that the publisher's clock and the round agree: nothing "
                "here shows the voiding happened before the round (§6.2k, §11.14)."
                % (seq, named, document.drand_round),
            )
        )
    return result


def _open_refused(void: Entry, entries: Sequence[Entry], classes: Sequence[str]) -> bool:
    """§6.4's fourth pass refuses a supported void whose ``drawOpenSeq`` names a
    supported entry that is not a ``draw_open`` — so the void's open is already
    the one problem."""
    for entry, kind in zip(entries, classes):
        if member_readable(entry, "seq") and entry.seq == void.draw_open_seq:
            return kind == SUPPORTED and entry.entry_type != DRAW_OPEN
    return False
