"""SPEC §6.2w and §12's C19 (1.24) — whether one entry is in a promotion's frozen set.

**Three states, and this module reaches one** (§6.2w): an entry *received*, an
entry *accepted*, and an entry *included* in the frozen set a promotion's
``draw_snapshot`` committed. Only the last is in a published artifact, so only
the last is answered here; nothing in this module says, or may be worded to
suggest, that an entry was or was not received or accepted.

**The rules that keep the answer a check, and keep it private** (§6.2w):

* membership is asked only of the identifiers of a set this run **walked whole
  and recomputed** to the bound document's digest (C12) — never of a page, a
  prefix, or anything an origin said about one identifier;
* **nothing here touches the network.** This module is handed the run's results
  and returns answers; it sends no reference, derives no cursor from one, and
  is never called before the walk it reads from has finished;
* a reference given as a **code key** is turned into the public identifier at
  once and the code key is dropped: no result, message or finding carries it;
* **no close is read** — not its count, not its digest — and no §6.2l sealed
  identifier is computed from a reference;
* **there is no third form of reference**: an email address, a name or any other
  datum that names a person is malformed, and is looked up nowhere;
* *not included* carries no reason, because no published artifact carries one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .chain import (
    DRAW_OPEN,
    DRAW_SNAPSHOT,
    DRAW_VOID,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Category,
    Entry,
    member_readable,
)
from . import commitment_document as commitments
from . import entry_set_pages as entry_sets
from .report import Finding, Kind

INCLUDED = "INCLUDED"
NOT_INCLUDED = "NOT_INCLUDED"
NOT_FROZEN = "NOT_FROZEN"
MALFORMED = "MALFORMED"
INCOMPLETE = "INCOMPLETE"
UNAVAILABLE = "UNAVAILABLE"
OUTCOMES = (INCLUDED, NOT_INCLUDED, NOT_FROZEN, MALFORMED, INCOMPLETE, UNAVAILABLE)

PUBLIC_ENTRY_ID_FORM = "public-entry-id"
ENTRY_ID_FORM = "entry-id"

_PUBLIC_ENTRY_ID_RE = re.compile(r"^[0-9a-f]{64}\Z")
_ENTRY_ID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)

#: §6.4's integrity problems (question 2). A run with one shows nothing about
#: which set is a promotion's.
_CHAIN_INTEGRITY = (
    Category.LINK,
    Category.ORDER,
    Category.MALFORMED,
    Category.HASH,
    Category.DRAW_LIFECYCLE,
)

SEQ_MAX = (1 << 53) - 1


class ReferenceError_(ValueError):
    """A reference in neither of §6.2w's two forms. The message never quotes it."""


def resolve_reference(reference: Any) -> Tuple[str, str]:
    """§6.2w's entry reference → ``(public entry identifier, form)``.

    Exactly two forms, and nothing is repaired into one: no case is folded on a
    64-character identifier, no hyphen is supplied, nothing is trimmed. A code
    key's own case does not matter — one UUID is one byte string (§6.2j) — and the
    code key does not leave this function.
    """
    if not isinstance(reference, str):
        raise ReferenceError_("a reference is a string")
    if _PUBLIC_ENTRY_ID_RE.match(reference):
        return reference, PUBLIC_ENTRY_ID_FORM
    if _ENTRY_ID_RE.match(reference):
        return entry_sets.public_entry_id(reference), ENTRY_ID_FORM
    raise ReferenceError_(
        "it is %d character(s) and is neither 64 lowercase hex characters nor a UUID in "
        "8-4-4-4-12 form" % len(reference)
    )


@dataclass
class InclusionQuery:
    """One query as the operator supplied it. ``reference`` is held only until
    :func:`answer_queries` resolves it, and is never reported."""

    draw_open_seq: Any
    reference: Any


@dataclass
class InclusionResult:
    #: 1-based position among the queries supplied: how a report names a query
    #: without repeating a reference that may be a code key, or a mistyped one.
    number: int
    draw_open_seq: Any
    outcome: str
    why: str = ""
    detail: str = ""
    public_entry_id: Optional[str] = None
    form: Optional[str] = None
    snapshot_seq: Optional[int] = None
    entry_count: Optional[int] = None
    void_seq: Optional[int] = None


@dataclass
class InclusionReport:
    results: List[InclusionResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def distinct_entries(self) -> int:
        """Entries, counted apart from references (§6.2w's rule 5)."""
        return len({(r.draw_open_seq, r.public_entry_id) for r in self.results
                    if r.public_entry_id is not None})


def _unread_after(after: Sequence[Tuple[Entry, str]]) -> List[Entry]:
    """§6.2w's question 4: the elements after the open this build could not read.
    While there is one, *not frozen* is not said — it may be the snapshot."""
    return [e for e, k in after if k != SUPPORTED]


def _set_state(recomputed: Any, walk: Any) -> str:
    """C12's outcome for a snapshot's set, as §6.2w's question 6 reads it. Only
    ``recomputed`` lets question 7 be asked: a set walked and not recomputed to
    the committed digest is not the committed set."""
    if recomputed is None or walk is None or recomputed.outcome == entry_sets.UNAVAILABLE:
        return "unavailable"
    if recomputed.outcome == entry_sets.RECOMPUTED:
        return "recomputed"
    return "notRecomputed"


def _document_state(result: Any) -> str:
    """C11's outcome for a snapshot's document, as §6.2w's question 5 reads it."""
    if result is None or result.outcome == commitments.UNAVAILABLE:
        return "unavailable"
    if result.outcome == commitments.BOUND:
        return "bound"
    return "notBound"


def answer_queries(
    queries: Sequence[InclusionQuery],
    entries: Sequence[Entry],
    classes: Sequence[str],
    chain_verdict: Any,
    documents: Dict[int, Any],
    set_walks: Dict[int, Any],
    set_results: Dict[int, Any],
    where: str,
) -> InclusionReport:
    """§6.2w's seven questions, in order, for every query.

    ``set_walks`` and ``set_results`` are C12's: a set's identifiers are read
    here only when C12 recomputed that set. Nothing is fetched.
    """
    report = InclusionReport()
    chain_integrity = (
        chain_verdict is not None
        and any(p.category in _CHAIN_INTEGRITY for p in chain_verdict.problems)
    )
    readable = [(e, k) for e, k in zip(entries, classes) if member_readable(e, "seq")]
    members_of: Dict[int, frozenset] = {}

    for number, query in enumerate(queries, 1):
        result = InclusionResult(number=number, draw_open_seq=query.draw_open_seq, outcome=MALFORMED)
        report.results.append(result)

        # 1. Form.
        open_seq = query.draw_open_seq
        if isinstance(open_seq, bool) or not isinstance(open_seq, int) or not 1 <= open_seq <= SEQ_MAX:
            result.why = "openSeq"
            result.detail = "the promotion is named by the seq of its draw_open, an integer from 1"
            report.findings.append(Finding(
                Kind.USAGE, where,
                "inclusion query %d is MALFORMED (§6.2w): %s. Nothing was asked of the run for "
                "it. This is the query's own defect and no finding about the log."
                % (number, result.detail),
            ))
            continue
        try:
            result.public_entry_id, result.form = resolve_reference(query.reference)
        except ReferenceError_ as exc:
            result.why = "reference"
            result.detail = str(exc)
            report.findings.append(Finding(
                Kind.USAGE, where,
                "inclusion query %d is MALFORMED (§6.2w): its reference has neither accepted "
                "form — %s. It was not repaired, folded or searched for, and nothing was asked "
                "of the run for it. An email address, a name or any other datum that names a "
                "person is not an entry reference. This is the query's own defect and no "
                "finding about the log." % (number, exc),
            ))
            continue

        # 2. The run.
        if chain_integrity:
            result.outcome, result.why = INCOMPLETE, "chainIntegrity"
            result.detail = (
                "§6.4 found an integrity problem in this run, and a run that fails shows "
                "nothing about which set is a promotion's; the chain's finding is the one that "
                "counts"
            )
            continue

        # 3. The promotion.
        named = next(((e, k) for e, k in readable if e.seq == open_seq), None)
        if named is None:
            result.outcome, result.why = UNAVAILABLE, "openNotInRun"
            result.detail = "no element of this run has seq %d: the run does not reach it" % open_seq
            report.findings.append(Finding(
                Kind.AVAILABILITY, where,
                "inclusion query %d was NOT ANSWERED: it names the promotion opened at seq %d, "
                "and no element of this run has that seq. Nothing follows about any entry."
                % (number, open_seq),
            ))
            continue
        open_entry, open_class = named
        if open_class in (UNSUPPORTED_FORMAT, UNSUPPORTED_TYPE):
            result.outcome, result.why = INCOMPLETE, "openUnsupported"
            result.detail = (
                "the element at seq %d is one this build cannot read, so whether it opens a "
                "promotion is unknown (capability)" % open_seq
            )
            continue
        if open_class != SUPPORTED or open_entry.entry_type != DRAW_OPEN:
            result.outcome, result.why = MALFORMED, "notAnOpen"
            result.detail = (
                "the entry at seq %d is a %s, not a draw_open: the query names no promotion"
                % (open_seq, open_entry.entry_type)
            )
            report.findings.append(Finding(
                Kind.USAGE, where,
                "inclusion query %d is MALFORMED (§6.2w): %s. A promotion is named by the seq "
                "of its draw_open. This is the query's own defect and no finding about the log."
                % (number, result.detail),
            ))
            continue

        # 4. The frozen set.
        after = [(e, k) for e, k in readable if e.seq > open_seq]
        snapshot = next(
            (e for e, k in after
             if k == SUPPORTED and e.entry_type == DRAW_SNAPSHOT and e.draw_open_seq == open_seq),
            None,
        )
        if snapshot is None:
            unread = _unread_after(after)
            if unread:
                result.outcome, result.why = INCOMPLETE, "unreadAfterOpen"
                result.detail = (
                    "no snapshot of the open at seq %d was read, and %d element(s) after it could "
                    "not be read by this build — one of them may be the snapshot (capability)"
                    % (open_seq, len(unread))
                )
            else:
                result.outcome, result.why = NOT_FROZEN, "notFrozen"
                result.detail = (
                    "this run holds no draw_snapshot of the open at seq %d, so there is no final "
                    "frozen set to be a member of. That is not NOT INCLUDED, and it says nothing "
                    "of whether an entry was received or accepted" % open_seq
                )
            continue
        result.snapshot_seq = snapshot.seq

        # 5. Its commitment.
        state = _document_state(documents.get(snapshot.seq))
        if state == "unavailable":
            result.outcome, result.why = UNAVAILABLE, "documentNotObtained"
            result.detail = (
                "the commitment document of the snapshot at seq %d was not obtained, so there is "
                "no committed count or digest to hold a set to (C11)" % snapshot.seq
            )
            continue
        if state != "bound":
            result.outcome, result.why = INCOMPLETE, "documentNotBound"
            result.detail = (
                "the commitment document of the snapshot at seq %d did not bind; C11's finding "
                "is the one that counts" % snapshot.seq
            )
            continue

        # 6. Its set.
        walk = set_walks.get(snapshot.seq)
        set_state = _set_state(set_results.get(snapshot.seq), walk)
        if set_state == "unavailable":
            result.outcome, result.why = UNAVAILABLE, "setNotObtained"
            result.detail = (
                "the entry set of the snapshot at seq %d was not obtained whole, and a prefix of "
                "a set is not a smaller set (§9.7, C12)" % snapshot.seq
            )
            continue
        if set_state != "recomputed":
            result.outcome, result.why = INCOMPLETE, "setNotRecomputed"
            result.detail = (
                "the entry set offered for the snapshot at seq %d is not the committed set; C12's "
                "finding is the one that counts, and a list that is not the committed set "
                "includes nobody" % snapshot.seq
            )
            continue

        # 7. Membership — of the recomputed set, and of nothing else.
        if snapshot.seq not in members_of:
            members_of[snapshot.seq] = frozenset(walk.identifiers)
        result.entry_count = len(members_of[snapshot.seq])
        void = next(
            (e for e, k in after
             if k == SUPPORTED and e.entry_type == DRAW_VOID and e.draw_open_seq == open_seq),
            None,
        )
        result.void_seq = None if void is None else void.seq
        if result.public_entry_id in members_of[snapshot.seq]:
            result.outcome, result.why = INCLUDED, ""
            result.detail = (
                "the identifier is a member of the frozen set the snapshot at seq %d committed"
                % snapshot.seq
            )
        else:
            result.outcome, result.why = NOT_INCLUDED, ""
            result.detail = (
                "the identifier is not a member of the frozen set the snapshot at seq %d "
                "committed" % snapshot.seq
            )
    return report
