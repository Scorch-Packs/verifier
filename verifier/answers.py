"""The answers of a giveaway check in plain words (SPEC §11, 1.36): a code looked up
(§6.2w), a place checked (§6.2v) and a random number supplied (§10.5).

Each is made from the outcome §6.2w, §6.2v or §10.5 gave and says no more than it. A
promotion is named by the ``seq`` of its ``draw_open``, as the reader typed it. **No code,
identifier or reference is in any of them**: several are told apart by the order they were
given in. None gives a reason for a code that is not on a list, because none is published.
"""

from __future__ import annotations

from typing import Dict, List, Sequence

from . import draw_ranking as rankings
from . import entrant_inclusion as inclusion
from .report import FAILED_CHECK, GOOD, NO, UNCHECKED, Answer

SUPPORT = "If it is right, write to support@scorchpacks.com."
CHECK_CODE = "Check the number and the code you typed. " + SUPPORT
CHECK_PLACE = "Check the number, the place and the code you typed. " + SUPPORT
CHECK_NUMBER = "Check the giveaway number you typed."
SAVE_AGAIN = "Save the random number again, then run this again."
LATER = "Try again later."
#: Where the public record was not read at all, what was typed is not to blame.
NOTHING_READ = ("", LATER)

#: Why a code could not be looked up (:attr:`InclusionResult.why`), and what to do about it.
_NO_LOOKUP: Dict[str, Sequence[str]] = {
    "notAnOpen": ("Entry %s is not the start of a giveaway.", CHECK_NUMBER),
    "openNotInRun": ("The public record this run read has no entry %s.", CHECK_NUMBER),
    "documentNotObtained": ("The final list of giveaway %s could not be downloaded.", LATER),
    "setNotObtained": ("The final list of giveaway %s could not be downloaded.", LATER),
    "chainIntegrity": ("Something in the public record does not add up.", ""),
}
#: For every other reason: what was read did not let this program say which list is the one.
_LOOKUP_UNFINISHED = ("The final list of giveaway %s could not be confirmed.", "")

#: Why no order was worked out for a place to be held to (:attr:`RankingResult.outcome`).
_NO_ORDER: Dict[str, Sequence[str]] = {
    rankings.VOID: ("Giveaway %s was called off, so it has no draw order.", ""),
    rankings.EMPTY: ("The final list of giveaway %s is empty.", ""),
    rankings.NO_BEACON: (
        "This run was not given the random number for giveaway %s.", SAVE_AGAIN),
    rankings.FAILED: ("The random number for giveaway %s failed its check.", SAVE_AGAIN),
}
_ORDER_UNFINISHED = ("The draw order of giveaway %s could not be confirmed.", "")

#: What became of a random number that is drand's and ranked nothing (:attr:`BeaconResult.use`).
_BEACON_UNUSED = {
    "superseded": (NO, "It is not used: its giveaway moved to a later one."),
    "void": (NO, "It is not used: its giveaway was called off."),
    "empty": (NO, "It is not used: the final list of its giveaway is empty."),
    "other": (NO, "It is not used: no giveaway in the public record draws with it."),
}
_BEACON_UNFINISHED = (UNCHECKED, "What it draws could not be checked.")


def _told(reason: Sequence[str], open_seq: object) -> Sequence[str]:
    text, advice = reason
    return (text % open_seq if "%s" in text else text), advice


def _lines(name: str, number: int, of: int, *lines: str) -> str:
    """The lines of one answer, each beginning with which it is where several were asked."""
    lead = "%s %d: " % (name, number) if of > 1 else ""
    return "\n".join(lead + line for line in lines if line)


def of_codes(
    results: Sequence["inclusion.InclusionResult"], entries_read: bool = True
) -> List[Answer]:
    """One answer for every inclusion query, in the order they were given."""
    said: List[Answer] = []
    for result in results:
        seq, advice = result.draw_open_seq, ""
        void = "" if result.void_seq is None else "Giveaway %s was called off." % seq
        if result.outcome == inclusion.INCLUDED:
            state = NO if void else GOOD
            lines = ["Your code is on the final list of giveaway %s." % seq, void]
        elif result.outcome == inclusion.NOT_INCLUDED:
            state, advice = NO, CHECK_CODE
            lines = ["Your code is NOT on the final list of giveaway %s." % seq, void]
        elif result.outcome == inclusion.NOT_FROZEN:
            state, advice = NO, LATER
            lines = ["No answer yet.", "Giveaway %s has no final list in the public record." % seq]
        else:
            why, advice = _told(_NO_LOOKUP.get(result.why, _LOOKUP_UNFINISHED), seq)
            if not entries_read:
                why, advice = NOTHING_READ
            state, lines = UNCHECKED, ["Your code could not be looked up.", why]
        said.append(Answer(state, _lines("Code", result.number, len(results), *lines), advice))
    return said


def of_places(
    ranked: "rankings.DrawRankingReport", entries_read: bool = True
) -> List[Answer]:
    """One answer for every rank statement, in the order they were given."""
    said: List[Answer] = []
    for number, outcome in enumerate(ranked.statements, 1):
        seq = outcome.statement.draw_open_seq
        orders = [r for r in ranked.rankings if r.draw_open_seq == seq]
        if outcome.outcome == rankings.AGREES:
            state, advice = GOOD, ""
            lines = ["Your place is right.", "Your code is in place %d of %d in giveaway %s."
                     % (outcome.holds_rank, len(orders[0].ranks), seq)]
        elif outcome.outcome == rankings.DIFFERS:
            state, advice = FAILED_CHECK, CHECK_PLACE
            lines = ["The place you typed does NOT match."]
            if outcome.holds_rank is None:
                lines.append("Your code is NOT on the final list of giveaway %s." % seq)
            else:
                lines += ["You typed place %d." % outcome.statement.rank,
                          "This check puts your code in place %d of %d in giveaway %s."
                          % (outcome.holds_rank, len(orders[0].ranks), seq)]
        else:
            reason: Sequence[str] = ("This run found no final list for giveaway %s.", CHECK_NUMBER)
            if orders:
                reason = _NO_ORDER.get(orders[0].outcome, _ORDER_UNFINISHED)
            why, advice = _told(reason, seq) if entries_read else NOTHING_READ
            state, lines = UNCHECKED, ["Your place could not be checked.", why]
        said.append(Answer(
            state, _lines("Place check", number, len(ranked.statements), *lines), advice))
    return said


def of_beacons(ranked: "rankings.DrawRankingReport") -> List[Answer]:
    """One answer for every random number supplied, but for one a place was checked with: that
    answer is the place's."""
    compared = {s.statement.draw_open_seq for s in ranked.statements
                if s.outcome != rankings.NOT_COMPARED}
    said: List[Answer] = []
    for beacon in ranked.beacons:
        if beacon.outcome in (rankings.BEACON_FAILED, rankings.BEACON_MALFORMED):
            said.append(Answer(
                FAILED_CHECK, "The random number FAILED its check.", SAVE_AGAIN, file=beacon.origin))
            continue
        if beacon.outcome != rankings.BEACON_VERIFIED:
            said.append(Answer(
                UNCHECKED, "The random number could not be checked.", file=beacon.origin))
            continue
        drawn = [r for r in ranked.rankings
                 if r.outcome == rankings.RECOMPUTED and r.round_in_force == beacon.round]
        if beacon.use != "ranked":
            state, why = _BEACON_UNUSED.get(beacon.use, _BEACON_UNFINISHED)
            said.append(Answer(state, "The random number is real.\n" + why, file=beacon.origin))
        for order in drawn:
            if order.draw_open_seq not in compared:
                said.append(Answer(
                    GOOD, "The random number is real.\nIt gives the draw order of giveaway %s, "
                    "which has %d places." % (order.draw_open_seq, len(order.ranks)),
                    "To see the first places, add --full."))
    return said
