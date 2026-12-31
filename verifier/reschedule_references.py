"""SPEC §6.2o and §12's C15 — a reschedule's references, checked against the chain.

A ``draw_reschedule`` (§6.2o, 1.20) commits, in its document, three things
about something other than itself: the ``seq`` of its promotion's snapshot, the
round it supersedes, and — through the entry's own ``publishedAt`` — that it
named its new round before that round could be known. A document can hash to its
slot and satisfy every rule of its type (C11) and still name the wrong snapshot
or the wrong round, so these are a separate question, asked here, of every
supported reschedule whose document C11 bound:

1. **The publisher's clock.** ``publishedAt`` is before the NEW round's
   scheduled instant. Equality fails. A pass shows the publisher's clock and the
   round agree, and nothing more. Nothing is compared with the superseded round:
   the reschedule is due at or after its deadline, whose margin nothing publishes.
2. **The snapshot named.** As C13's step 2: absent is availability; malformed
   or unsupported is not run; a supported entry that is not a ``draw_snapshot``,
   or a snapshot of another open, is integrity — the latter a note when §6.4
   already refused the reschedule's open.
3. **The frozen set is not empty.** The snapshot's bound document states an
   ``entryCount`` that is not 0: a promotion that froze no entry is never
   rescheduled.
4. **The round superseded.** The predecessor is the last supported reschedule of
   the same open strictly between the snapshot and this one, else the snapshot.
   When an element between the predecessor and this reschedule cannot be read,
   or the run between them is not contiguous, the predecessor is unknown and the
   comparison is not run. Otherwise the predecessor's bound ``drandRound`` MUST
   equal ``supersededRound``: so a round superseded twice, a duplicate, or a
   round never in force is integrity at the later entry.

The outcome is C13's: ``failed`` on integrity; else ``incomplete`` on capability
or when another finding counts; else ``unavailable``; else ``held``. Nothing is
asked until C11 has bound the reschedule's own document.

What a held C15 never shows (§6.2o, §11.14): that the round superseded lacked a
qualifying attestation by its deadline, or that the decision to supersede it was
made without knowing its outcome. And no count of reschedules is ever a finding:
there is no cap.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from . import commitment_document as commitments
from .chain import (
    DRAW_OPEN,
    DRAW_RESCHEDULE,
    DRAW_SNAPSHOT,
    MALFORMED,
    SUPPORTED,
    Entry,
    describe_unsupported,
    member_readable,
)
from .report import Finding, Kind
from .void_references import round_scheduled_ms

HELD = "held"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
OUTCOMES = (HELD, FAILED, INCOMPLETE, UNAVAILABLE)


@dataclass
class RescheduleReferenceResult:
    seq: int
    outcome: str
    findings: List[Finding] = field(default_factory=list)
    #: The steps that ran and held, by name: "clock", "snapshot", "nonEmpty",
    #: "superseded".
    held: List[str] = field(default_factory=list)
    #: The round in force from this entry, when every step held.
    round_in_force: Optional[int] = None


def _document_state(result: Optional["commitments.CommitmentResult"]) -> Optional[str]:
    return None if result is None else result.outcome


def verify_reschedule_references(
    reschedule: Entry,
    reschedule_document: Optional["commitments.CommitmentResult"],
    entries: Sequence[Entry],
    classes: Sequence[str],
    documents: Dict[int, "commitments.CommitmentResult"],
    where: str,
) -> RescheduleReferenceResult:
    """C15 for ``reschedule``, a SUPPORTED ``draw_reschedule`` of the run
    ``entries`` (whose §0.5 classes are ``classes``). ``reschedule_document`` is
    C11's result for its own document and ``documents`` C11's result for every
    supported entry that owes one, by seq."""
    assert reschedule.entry_type == DRAW_RESCHEDULE
    seq = reschedule.seq
    result = RescheduleReferenceResult(seq=seq, outcome=HELD)

    # -- nothing is asked until the reschedule's own document is bound ------------
    outcome = _document_state(reschedule_document)
    if outcome != commitments.BOUND:
        if outcome is None or outcome == commitments.UNAVAILABLE:
            result.outcome = UNAVAILABLE
            result.findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    where,
                    "entry %d is a draw_reschedule, and its commitment document was not obtained "
                    "(C11), so the snapshot and the round it names, the round it supersedes, and "
                    "the publisher's clock against its new round were NOT checked (§6.2o). This "
                    "is a statement about what was obtained, not about the record." % seq,
                )
            )
            return result
        result.outcome = INCOMPLETE
        if outcome == commitments.INCOMPLETE:
            result.findings.append(
                Finding(
                    Kind.CAPABILITY,
                    where,
                    "entry %d is a draw_reschedule whose committed document is in a "
                    "documentVersion this build does not read, so what it names cannot be read "
                    "and nothing was checked against the chain (§6.2o). The record may be "
                    "perfectly intact." % seq,
                )
            )
        else:
            result.findings.append(
                Finding(
                    Kind.NOTE,
                    where,
                    "entry %d is a draw_reschedule whose committed document did not bind (C11), "
                    "so nothing it says is about the record and nothing was checked against the "
                    "chain (§6.2o). C11's finding is the one that counts." % seq,
                )
            )
        return result
    document = reschedule_document.document
    integrity: List[str] = []
    capability: List[str] = []
    another: List[str] = []
    availability: List[str] = []

    # -- 1. the publisher's clock, against the NEW round ------------------------------
    scheduled = round_scheduled_ms(document.drand_round)
    if reschedule.published_at < scheduled:
        result.held.append("clock")
    else:
        integrity.append(
            "the draw_reschedule at seq %d was published at %d ms by the publisher's own clock, "
            "and the round it names, drand Quicknet round %d, is scheduled at %d ms: a reschedule "
            "names a round BEFORE that round's scheduled instant, equality included (§6.2o). The "
            "record states, on the publisher's own clock, that it named a round whose randomness "
            "could already be known." % (seq, reschedule.published_at, document.drand_round, scheduled)
        )

    # -- 2. the snapshot named ---------------------------------------------------------
    named = document.snapshot_seq
    position: Optional[int] = None
    for index, entry in enumerate(entries):
        if member_readable(entry, "seq") and entry.seq == named:
            position = index
            break
    snapshot_index: Optional[int] = None
    if position is None:
        availability.append(
            "the snapshot the draw_reschedule at seq %d names, seq %d, is not in this run, so "
            "whether it is this promotion's snapshot, whether it froze any entry, and the round "
            "in force were NOT checked (§6.2o). The run does not reach it; that says nothing "
            "about the record." % (seq, named)
        )
    elif classes[position] != SUPPORTED:
        refused = classes[position] == MALFORMED
        (another if refused else capability).append(
            "the entry the draw_reschedule at seq %d names as its snapshot, seq %d, %s, so "
            "whether it is this promotion's snapshot, and the round in force, were not checked "
            "(§6.2o)%s"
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
            "the draw_reschedule at seq %d names seq %d as its promotion's snapshot, and seq %d "
            "is a %s: a reschedule names the snapshot whose round it replaces, and nothing else "
            "(§6.2o)" % (seq, named, named, entries[position].entry_type)
        )
    elif entries[position].draw_open_seq != reschedule.draw_open_seq:
        if _open_refused(reschedule, entries, classes):
            another.append(
                "whether the snapshot at seq %d, which the draw_reschedule at seq %d names, "
                "belongs to the reschedule's open was not compared: §6.4's fourth pass refused "
                "the reschedule's drawOpenSeq %d as naming an entry that is not a draw_open, and "
                "that is the one problem" % (named, seq, reschedule.draw_open_seq)
            )
            snapshot_index = position
        else:
            integrity.append(
                "the draw_reschedule at seq %d replaces the round of the promotion the open at seq "
                "%d began, and the snapshot it names, seq %d, is the snapshot of the open at seq "
                "%d: a reschedule names its own promotion's snapshot (§6.2o)"
                % (seq, reschedule.draw_open_seq, named, entries[position].draw_open_seq)
            )
    else:
        snapshot_index = position
        result.held.append("snapshot")

    if snapshot_index is not None:
        snapshot = entries[snapshot_index]
        snapshot_result = documents.get(snapshot.seq)
        state = _document_state(snapshot_result)

        # -- 3. the frozen set is not empty -------------------------------------------
        if state == commitments.BOUND:
            if snapshot_result.document.entry_count == 0:
                integrity.append(
                    "the draw_reschedule at seq %d replaces the round of a promotion whose "
                    "snapshot, seq %d, froze no entry: nothing is drawn from an empty set, so "
                    "nothing is rescheduled, and a missing attestation of such a draw is no "
                    "technical outage (§6.2o)" % (seq, snapshot.seq)
                )
            else:
                result.held.append("nonEmpty")
        else:
            _not_compared(state, snapshot.seq, seq, "whether it froze any entry",
                          availability, capability, another)

        # -- 4. the round superseded ----------------------------------------------
        here = next((i for i, e in enumerate(entries) if e is reschedule), None)
        predecessor_index = snapshot_index
        for index in range(snapshot_index + 1, here if here is not None else snapshot_index + 1):
            other = entries[index]
            if (
                classes[index] == SUPPORTED
                and other.entry_type == DRAW_RESCHEDULE
                and other.draw_open_seq == reschedule.draw_open_seq
            ):
                predecessor_index = index
        unknown = None
        if here is None or here <= snapshot_index:
            # The reschedule precedes the snapshot it names: §6.4's fourth pass
            # or step 6 has the one problem, and there is no predecessor to read.
            unknown = (another, "the reschedule does not follow the snapshot it names")
        else:
            between = classes[predecessor_index + 1 : here]
            contiguous = (
                member_readable(entries[predecessor_index], "seq")
                and reschedule.seq - entries[predecessor_index].seq == here - predecessor_index
            )
            if any(kind != SUPPORTED and kind != MALFORMED for kind in between):
                unknown = (capability, "an element between them is of a format or type this build "
                           "does not implement, and it may be a reschedule of this open")
            elif any(kind == MALFORMED for kind in between):
                unknown = (another, "an element between them was refused as malformed, and it may "
                           "be a reschedule of this open; the chain's finding is the one that counts")
            elif not contiguous:
                unknown = (another, "the run between them is not contiguous, and a reschedule of "
                           "this open may be in the gap; the gap is the chain's one problem")
        if unknown is not None:
            unknown[0].append(
                "the round the draw_reschedule at seq %d supersedes, %d, was not compared with "
                "the round in force before it: its predecessor cannot be known — %s (§6.2o)"
                % (seq, document.superseded_round, unknown[1])
            )
        else:
            predecessor = entries[predecessor_index]
            predecessor_result = documents.get(predecessor.seq)
            predecessor_state = _document_state(predecessor_result)
            if predecessor_state == commitments.BOUND:
                in_force = predecessor_result.document.drand_round
                if in_force == document.superseded_round:
                    result.held.append("superseded")
                else:
                    integrity.append(
                        "the draw_reschedule at seq %d supersedes drand Quicknet round %d, and the "
                        "round in force before it is %d, named by the %s at seq %d: a reschedule "
                        "supersedes the round in force and no other — a round superseded twice, a "
                        "superseded round revived, or a round the promotion never named (§6.2o)"
                        % (seq, document.superseded_round, in_force, predecessor.entry_type,
                           predecessor.seq)
                    )
            else:
                _not_compared(
                    predecessor_state, predecessor.seq, seq,
                    "whether the round it superseded, %d, is the round in force"
                    % document.superseded_round,
                    availability, capability, another,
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
        result.round_in_force = document.drand_round
        result.findings.append(
            Finding(
                Kind.NOTE,
                where,
                "the draw_reschedule at seq %d names the snapshot at seq %d, which is this "
                "promotion's and froze at least one entry; it supersedes round %d, which was the "
                "round in force, for round %d; and it was published before round %d's scheduled "
                "instant BY THE PUBLISHER'S OWN CLOCK. That shows the record is consistent with "
                "every committed fact a reader can see, and nothing more: not that round %d "
                "lacked a timely attestation, not that the decision was made without knowing its "
                "outcome, and not that any draw used round %d (§6.2o, §11.14)."
                % (seq, named, document.superseded_round, document.drand_round,
                   document.drand_round, document.superseded_round, document.drand_round),
            )
        )
    return result


def _not_compared(
    state: Optional[str],
    other_seq: int,
    seq: int,
    what: str,
    availability: List[str],
    capability: List[str],
    another: List[str],
) -> None:
    """A comparison with another entry's bound document that could not run, by
    why: not obtained is availability, an unread documentVersion capability, and
    a document that did not bind is C11's finding, which counts."""
    if state is None or state == commitments.UNAVAILABLE:
        availability.append(
            "the entry at seq %d, against which the draw_reschedule at seq %d is checked, has no "
            "commitment document this run obtained (C11), so %s was NOT checked (§6.2o)"
            % (other_seq, seq, what)
        )
    elif state == commitments.INCOMPLETE:
        capability.append(
            "the entry at seq %d, against which the draw_reschedule at seq %d is checked, has a "
            "committed document in a documentVersion this build does not read, so %s was not "
            "checked (§6.2o)" % (other_seq, seq, what)
        )
    else:
        another.append(
            "the entry at seq %d, against which the draw_reschedule at seq %d is checked, has a "
            "commitment document that did not bind, so %s was not checked (§6.2o). C11's finding "
            "is the one that counts" % (other_seq, seq, what)
        )


def _open_refused(reschedule: Entry, entries: Sequence[Entry], classes: Sequence[str]) -> bool:
    """§6.4's fourth pass refuses a supported reschedule whose ``drawOpenSeq``
    names a supported entry that is not a ``draw_open``."""
    for entry, kind in zip(entries, classes):
        if member_readable(entry, "seq") and entry.seq == reschedule.draw_open_seq:
            return kind == SUPPORTED and entry.entry_type != DRAW_OPEN
    return False


def rounds_in_force(results: Sequence[RescheduleReferenceResult]) -> Dict[int, int]:
    """For the report: the round in force after each reschedule that HELD, by seq."""
    return {r.seq: r.round_in_force for r in results if r.round_in_force is not None}
