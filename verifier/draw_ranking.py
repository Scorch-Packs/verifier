"""SPEC §6.2v, §10.5 and §12's C18 (1.24) — a draw's ranking, and the beacon it is ranked with.

**What this module does.** For every supported ``draw_snapshot`` of a run it
asks §6.2v's six questions in §6.2v's order and gives the promotion exactly one
outcome: the ranking recomputed, or the reason it was not. A ranking is a
function of three values and of nothing else (§6.2v):

* the snapshot's set — the identifiers of a set this run obtained whole and
  recomputed to the bound document's digest (C12), in §6.2g's order;
* ``D``, the 32 bytes of that bound document's ``entrySetHash``;
* ``R``, the randomness of the promotion's round in force (§6.2o), **derived**
  here as SHA-256 of a signature that verified as drand Quicknet's for that
  round (§10.5) — never a value a record states.

**What it never does.** It names no winner, potential winner, alternate or
prize: a rank is a position in an order, and who takes a prize is not arithmetic
(§6.2v, §11.19). It ranks nothing on a round a reschedule superseded, nothing
for a void or an empty promotion, and nothing in a run that does not establish
the round in force — not the part it could read, and never the snapshot's own
round as a fallback. It reads no close.

**The beacon is checked by ``quicknet``**, this repository's engine for drand's
Quicknet chain, which is independent of Scorch by construction (its own
``README.md``): the group key is pinned there and bound to the chain hash at
import. This module adds §10.5's record rules that are this document's — the
round's range, and the classification of each outcome — and nothing
cryptographic of its own.

Everything a beacon record or a rank statement gets wrong is an integrity
finding **of that record or that statement**, worded so, and never a finding
about an entry, a document, a set or the chain (§6.2v).
"""

from __future__ import annotations

import functools
import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from quicknet import Outcome as QuicknetOutcome
from quicknet import Reason as QuicknetReason
from quicknet import verify_beacon_record

from .canonical_json import DocumentNotRead, read_json
from .chain import DRAW_RESCHEDULE, DRAW_SNAPSHOT, DRAW_VOID, SUPPORTED, Entry, member_readable
from . import commitment_document as commitments
from . import entry_set_pages as entry_sets
from .display import shown
from .report import Finding, Kind

# ---------------------------------------------------------------------------
# §6.2v — the construction
# ---------------------------------------------------------------------------

#: ``C``: 47 bytes of ASCII, no length prefix. It is what separates a draw's use
#: of a round from every other use of the same round.
RANKING_TAG = b"scorch:draw-candidate-ranking:drand-quicknet:v1"

#: The stream's tag, 24 bytes. It names where the publisher first specified the
#: expansion, not what this use of it is for, and §6.2v forbids "correcting" it.
STREAM_TAG = b"scorch:pack-selection:v1"

TWO_POW_32 = 1 << 32
MAX_BLOCK_INDEX = TWO_POW_32 - 1


class RankingInputError(ValueError):
    """An input §6.2v cannot rank: a programming error in the caller, never a verdict."""


def digest_bytes(entry_set_hash: str) -> bytes:
    """``D``: the 64 hex characters after ``sha256:``, decoded (§0.1)."""
    if (
        not isinstance(entry_set_hash, str)
        or len(entry_set_hash) != 71
        or not entry_set_hash.startswith("sha256:")
    ):
        raise RankingInputError("an entrySetHash is sha256: and 64 lowercase hex characters")
    tail = entry_set_hash[7:]
    if any(c not in "0123456789abcdef" for c in tail):
        raise RankingInputError("an entrySetHash is sha256: and 64 lowercase hex characters")
    return bytes.fromhex(tail)


def ranking_seed(entry_set_hash: str, randomness: bytes) -> bytes:
    """``seed = SHA256(C || 0x00 || D || R)`` — 112 bytes hashed."""
    if not isinstance(randomness, (bytes, bytearray)) or len(randomness) != 32:
        raise RankingInputError("a round's randomness is 32 bytes")
    preimage = RANKING_TAG + b"\x00" + digest_bytes(entry_set_hash) + bytes(randomness)
    return hashlib.sha256(preimage).digest()


class WordStream:
    """``block(i) = SHA256(tag || 0x00 || seed || u32(i))``, ``i`` from 0, read as
    big-endian words, eight to a block, in the order they stand. One stream per
    ranking; it is never restarted."""

    def __init__(self, seed: bytes) -> None:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise RankingInputError("a ranking's seed is 32 bytes")
        self._prefix = STREAM_TAG + b"\x00" + bytes(seed)
        self._index = 0
        self._block = b""
        self._offset = 0
        self.words_taken = 0

    def next_word(self) -> int:
        if self._offset == len(self._block):
            if self._index > MAX_BLOCK_INDEX:  # pragma: no cover - 2^35 words
                raise RankingInputError("the stream's block counter is a u32 and is spent")
            self._block = hashlib.sha256(self._prefix + struct.pack(">I", self._index)).digest()
            self._index += 1
            self._offset = 0
        (word,) = struct.unpack_from(">I", self._block, self._offset)
        self._offset += 4
        self.words_taken += 1
        return word


def uniform(next_word: Callable[[], int], n: int) -> int:
    """A uniform choice in ``[0, n)`` by rejection. Every word is taken once,
    kept or not; ``uniform(1)`` takes one and returns 0."""
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= TWO_POW_32:
        raise RankingInputError("uniform is defined for 1 <= n <= 2^32")
    limit = TWO_POW_32 - (TWO_POW_32 % n)
    while True:
        word = next_word()
        if word < limit:
            return word % n


def rank_positions(next_word: Callable[[], int], count: int, ranks: Optional[int] = None) -> List[int]:
    """The positions holding ranks 1 to ``ranks`` of ``count`` (all of them by
    default): §6.2v's loop, run forwards.

    Only the positions an exchange has moved are held, so a prefix of the order
    costs its own length — the first *K* ranks are the first *K* choices, and a
    longer prefix extends a shorter one without changing it (§6.2v's rule 6).
    """
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise RankingInputError("a ranking is over at least one position")
    wanted = count if ranks is None else ranks
    if isinstance(wanted, bool) or not isinstance(wanted, int) or not 0 <= wanted <= count:
        raise RankingInputError("a ranking of %d position(s) has no rank %s" % (count, shown(wanted)))
    moved: Dict[int, int] = {}
    ordered: List[int] = []
    for r in range(wanted):
        j = r + uniform(next_word, count - r)
        at_j = moved.get(j, j)
        at_r = moved.pop(r, r)
        ordered.append(at_j)
        if j != r:
            moved[j] = at_r
    return ordered


def rank_identifiers(
    identifiers: Sequence[str], entry_set_hash: str, randomness: bytes
) -> Tuple[bytes, List[str]]:
    """The seed and the whole order of ``identifiers``, which are taken in the
    order given — §6.2g's, as a walk of §9.7 yields them."""
    if not identifiers:
        raise RankingInputError("an empty set has no ranking")
    seed = ranking_seed(entry_set_hash, randomness)
    stream = WordStream(seed)
    positions = rank_positions(stream.next_word, len(identifiers))
    return seed, [identifiers[p] for p in positions]


# ---------------------------------------------------------------------------
# §10.5 — the beacon record
# ---------------------------------------------------------------------------

BEACON_VERIFIED = "verified"
BEACON_MALFORMED = "malformed"
BEACON_FAILED = "failed"
BEACON_UNSUPPORTED = "unsupported"

#: §10.5's record: ``round`` is a JSON integer in this range.
ROUND_MAX = (1 << 53) - 1

#: How big a record this program reads. drand serves about 220 bytes.
MAX_BEACON_RECORD_BYTES = 64 * 1024


@dataclass
class BeaconResult:
    """One supplied beacon record, classified by §10.5."""

    origin: str
    outcome: str
    #: The round the record states, when that member is readable — whatever else
    #: is wrong with the record. ``None`` and the record names no round.
    round: Optional[int] = None
    #: The round's randomness, DERIVED from a signature that verified. ``None``
    #: unless the outcome is :data:`BEACON_VERIFIED`.
    randomness: Optional[bytes] = None
    #: A stable word for what decided the outcome (the manifest's ``why``).
    why: str = ""
    detail: str = ""
    #: What became of a verified record: ``ranked``, or why it ranked nothing.
    use: str = ""


def _readable_round(parsed: Any) -> Optional[int]:
    if not isinstance(parsed, dict):
        return None
    value = parsed.get("round")
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= ROUND_MAX else None


def verify_beacon_document(raw: bytes, origin: str) -> BeaconResult:
    """§10.5's four checks, in its order, over one record as supplied."""
    outcome, stated, randomness, why, detail = _classify_record(bytes(raw))
    return BeaconResult(origin, outcome, round=stated, randomness=randomness, why=why,
                        detail=detail)


@functools.lru_cache(maxsize=64)
def _classify_record(raw: bytes) -> Tuple[str, Optional[int], Optional[bytes], str, str]:
    """``(outcome, round, randomness, why, detail)`` for one record's bytes.

    A pure function of the bytes — the key is pinned and nothing else enters — so
    one record's bytes are judged once per process: the pairing is the one
    expensive step this package has, and a run handed the same record twice, or a
    suite that runs one vector under many conditions, need not repeat it.
    """
    if len(raw) > MAX_BEACON_RECORD_BYTES:
        return (BEACON_MALFORMED, None, None, "beaconMalformed",
                "the record is longer than a beacon record can be")
    try:
        parsed = read_json(raw, limit=None)  # held to MAX_BEACON_RECORD_BYTES (§9.8)
    except DocumentNotRead as exc:
        return (BEACON_UNSUPPORTED, None, None, "beaconNotRead", exc.message.rstrip("."))
    except (UnicodeDecodeError, ValueError) as exc:
        return (BEACON_MALFORMED, None, None, "beaconMalformed",
                "the record is not UTF-8 JSON: %s" % exc)
    stated = _readable_round(parsed)
    if stated is None:
        return (
            BEACON_MALFORMED, None, None, "beaconRoundUnreadable",
            "the record states no readable round: §10.5's round is a JSON integer from 1 to "
            "2^53-1 — not a string, not a float",
        )
    checked = verify_beacon_record(parsed)
    if checked.outcome is QuicknetOutcome.VERIFIED:
        return (BEACON_VERIFIED, stated, bytes.fromhex(checked.randomness), "", checked.detail)
    if checked.outcome is QuicknetOutcome.UNSUPPORTED:  # pragma: no cover - a record names no chain
        return (BEACON_UNSUPPORTED, stated, None, "beaconUnsupported", checked.detail)
    if checked.outcome is QuicknetOutcome.MALFORMED:
        return (BEACON_MALFORMED, stated, None, "beaconMalformed", checked.detail)
    why = (
        "beaconRandomnessMismatch"
        if checked.reason is QuicknetReason.RANDOMNESS_MISMATCH
        else "beaconDoesNotVerify"
    )
    return (BEACON_FAILED, stated, None, why, checked.detail)


# ---------------------------------------------------------------------------
# §6.2v — C18's order of questions
# ---------------------------------------------------------------------------

RECOMPUTED = "RECOMPUTED"
FAILED = "FAILED"
INCOMPLETE = "INCOMPLETE"
NO_BEACON = "NO_BEACON"
VOID = "VOID"
EMPTY = "EMPTY"
OUTCOMES = (RECOMPUTED, FAILED, INCOMPLETE, NO_BEACON, VOID, EMPTY)

AGREES = "AGREES"
DIFFERS = "DIFFERS"
NOT_COMPARED = "NOT_COMPARED"
STATEMENT_OUTCOMES = (AGREES, DIFFERS, NOT_COMPARED)

#: Worded once, so that no supplied-material finding can read as one about the log.
NOT_ABOUT_THE_CHAIN = (
    "This is the supplied record's own defect — no finding about any entry, document, entry "
    "set or the chain"
)
STATEMENT_NOT_ABOUT_THE_CHAIN = (
    "This is a finding about the statement the operator supplied — the pairing of an identifier "
    "with a rank — and no finding about any entry, document, entry set or the chain"
)


@dataclass
class RankingResult:
    """C18's outcome for the promotion of one supported ``draw_snapshot``."""

    draw_open_seq: int
    snapshot_seq: int
    outcome: str
    why: str = ""
    detail: str = ""
    round_in_force: Optional[int] = None
    named_by_seq: Optional[int] = None
    entry_count: Optional[int] = None
    randomness: Optional[bytes] = None
    seed: Optional[bytes] = None
    #: The whole order, rank 1 first. Empty unless the outcome is RECOMPUTED.
    ranks: List[str] = field(default_factory=list)
    #: §10.3.7's answer for the entry naming the round in force, as words.
    pre_commitment: str = ""
    pre_commitment_established: bool = False
    void_seq: Optional[int] = None


@dataclass
class RankStatement:
    """An operator's statement that an entry holds a rank (§6.2v)."""

    draw_open_seq: int
    rank: int
    #: The public entry identifier the reference names (§6.2w). Never a code key.
    public_entry_id: str


@dataclass
class RankStatementResult:
    statement: RankStatement
    outcome: str
    why: str = ""
    holds_rank: Optional[int] = None
    detail: str = ""


@dataclass
class DrawRankingReport:
    beacons: List[BeaconResult] = field(default_factory=list)
    rankings: List[RankingResult] = field(default_factory=list)
    statements: List[RankStatementResult] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def _bound_document(result: Any) -> Any:
    if result is None or result.outcome != commitments.BOUND:
        return None
    return result.document


def _round_in_force(rounds: Sequence[Tuple[int, int]]) -> Tuple[int, int]:
    """§6.2o: of the rounds a promotion's snapshot and reschedules named, in chain
    order, the LAST — ``(the seq of the entry naming it, the round)``. Every
    earlier one is superseded, and a result on a superseded round is not the
    draw's."""
    return rounds[-1]


def _void_of(open_seq: int, supported: Sequence[Tuple[Entry, str]]) -> Optional[Entry]:
    """§6.2v's question 2: the supported ``draw_void`` of this open in the run, if any."""
    return next(
        (e for e, _k in supported if e.entry_type == DRAW_VOID and e.draw_open_seq == open_seq),
        None,
    )


def _froze_nothing(document: Any) -> bool:
    """§6.2v's question 3."""
    return document.entry_count == 0


def verify_rankings(
    entries: Sequence[Entry],
    classes: Sequence[str],
    documents: Dict[int, Any],
    set_walks: Dict[int, Any],
    set_results: Dict[int, Any],
    run_establishes: bool,
    run_verdict_words: str,
    beacons: Sequence[BeaconResult],
    statements: Sequence[RankStatement],
    round_answers: Dict[int, List[str]],
    where: str,
) -> DrawRankingReport:
    """§6.2v's order of questions for every supported ``draw_snapshot`` of the run.

    ``run_establishes`` is question 1: the run's verdict, **taken before any
    finding of C18 or C19**, is VERIFIED (§6.2o, §6.2v). ``round_answers`` maps
    an entry's ``seq`` to §10.3.7's answers for the RFC 3161 anchors of that
    entry this run examined (C14).
    """
    report = DrawRankingReport(beacons=list(beacons))

    # Every record supplied is checked, whatever round it states (§6.2v).
    for beacon in report.beacons:
        if beacon.outcome == BEACON_VERIFIED:
            continue
        if beacon.outcome == BEACON_UNSUPPORTED:
            report.findings.append(Finding(
                Kind.CAPABILITY, beacon.origin,
                "beacon record NOT CHECKED: %s. Nothing about the round's value follows."
                % beacon.detail,
            ))
            continue
        named = (
            "states round %d" % beacon.round if beacon.round is not None
            else "states no readable round, so it is no promotion's beacon"
        )
        if beacon.outcome == BEACON_MALFORMED:
            message = (
                "beacon record refused as MALFORMED (§10.5): it %s, and %s. No randomness was "
                "derived from it and nothing was ranked with it. %s."
                % (named, beacon.detail, NOT_ABOUT_THE_CHAIN)
            )
        else:
            message = (
                "beacon record does NOT VERIFY (§10.5): it %s, and %s. Its bytes are nobody's "
                "randomness for that round, and nothing was ranked with it. %s."
                % (named, beacon.detail, NOT_ABOUT_THE_CHAIN)
            )
        report.findings.append(Finding(Kind.INTEGRITY, beacon.origin, message))

    supported = [(e, k) for e, k in zip(entries, classes) if k == SUPPORTED]
    used_rounds: Dict[int, str] = {}
    superseded_rounds: set = set()
    standing_rounds: Dict[int, str] = {}

    for snapshot, _kind in supported:
        if snapshot.entry_type != DRAW_SNAPSHOT:
            continue
        open_seq = snapshot.draw_open_seq
        result = RankingResult(draw_open_seq=open_seq, snapshot_seq=snapshot.seq, outcome=INCOMPLETE)
        report.rankings.append(result)

        # 1. Established.
        if not run_establishes:
            result.why = "notEstablished"
            result.detail = (
                "the run does not establish this promotion's round in force and frozen set: %s. "
                "Nothing is ranked on the part of a run that could be read, and never on the "
                "snapshot's own round as a fallback (§6.2o, §6.2v)" % run_verdict_words
            )
            continue
        document = _bound_document(documents.get(snapshot.seq))
        walk = set_walks.get(snapshot.seq)
        recomputed = set_results.get(snapshot.seq)
        if (
            document is None
            or walk is None
            or recomputed is None
            or recomputed.outcome != entry_sets.RECOMPUTED
        ):  # pragma: no cover - a VERIFIED run bound the document and recomputed the set
            result.why = "notEstablished"
            result.detail = "the snapshot's document did not bind or its set was not recomputed"
            continue
        result.entry_count = document.entry_count

        rounds = [(snapshot.seq, document.drand_round)]
        for later, _k in supported:
            if later.entry_type == DRAW_RESCHEDULE and later.draw_open_seq == open_seq:
                named = _bound_document(documents.get(later.seq))
                if named is None:  # pragma: no cover - a VERIFIED run bound it
                    rounds = []
                    break
                rounds.append((later.seq, named.drand_round))
        if not rounds:  # pragma: no cover
            result.why = "notEstablished"
            result.detail = "a reschedule's document did not bind"
            continue
        result.named_by_seq, result.round_in_force = _round_in_force(rounds)
        for _seq, named_round in rounds:
            if named_round != result.round_in_force:
                superseded_rounds.add(named_round)

        # 2. Void.
        void = _void_of(open_seq, supported)
        if void is not None:
            result.outcome, result.why, result.void_seq = VOID, "void", void.seq
            result.detail = (
                "the promotion is recorded void at seq %d: a void promotion is not drawn, so it "
                "has no ranking, whatever beacon is supplied (§6.2k, §6.2v)" % void.seq
            )
            standing_rounds.setdefault(result.round_in_force, "void")
            continue

        # 3. Empty.
        if _froze_nothing(document):
            result.outcome, result.why = EMPTY, "empty"
            result.detail = "the snapshot froze no entry: nothing is drawn (§6.2v)"
            standing_rounds.setdefault(result.round_in_force, "empty")
            continue

        # 4. The beacon.
        naming = [b for b in report.beacons if b.round == result.round_in_force]
        if not naming:
            result.outcome, result.why = NO_BEACON, "noBeacon"
            result.detail = (
                "no beacon record supplied states round %d, the round in force: nothing was "
                "ranked. No finding of any class — a round's beacon is drand's to publish and "
                "the operator's to supply (§6.2v)" % result.round_in_force
            )
            unreadable = [b for b in report.beacons if b.round is None]
            if unreadable and len(report.beacons) == len(unreadable):
                result.why = "beaconRoundUnreadable"
            continue

        # 5. Its verification.
        refused = [b for b in naming if b.outcome != BEACON_VERIFIED]
        if refused:
            first = refused[0]
            if first.outcome == BEACON_UNSUPPORTED:  # pragma: no cover
                result.outcome, result.why = INCOMPLETE, "beaconUnsupported"
            else:
                result.outcome, result.why = FAILED, first.why
            result.detail = (
                "a beacon record stating round %d, the round in force, does not verify (%s), so "
                "no ranking is reported — not even from another record of the same round"
                % (result.round_in_force, first.origin)
            )
            continue

        # 6. Recomputed.
        result.randomness = naming[0].randomness
        result.seed, result.ranks = rank_identifiers(
            list(walk.identifiers), document.entry_set_hash, result.randomness
        )
        result.outcome = RECOMPUTED
        used_rounds[result.round_in_force] = "ranked"
        answers = round_answers.get(result.named_by_seq, [])
        result.pre_commitment_established = "ESTABLISHED" in answers
        if result.pre_commitment_established:
            result.pre_commitment = (
                "ESTABLISHED by a confirmed RFC 3161 anchor of the entry at seq %d, which names "
                "the round: that entry existed before round %d's scheduled instant (§10.3.7)"
                % (result.named_by_seq, result.round_in_force)
            )
        elif answers:
            result.pre_commitment = (
                "NOT ESTABLISHED: the RFC 3161 anchor(s) of the entry at seq %d this run examined "
                "show nothing about its round (%s). publishedAt is the publisher's clock, so "
                "nothing this run read shows the set and the round were fixed before the round's "
                "value existed (§10.3.7, §11.19)"
                % (result.named_by_seq, ", ".join(sorted(set(answers))))
            )
        else:
            result.pre_commitment = (
                "NOT ESTABLISHED: no RFC 3161 anchor of the entry at seq %d, which names the "
                "round, was examined. publishedAt is the publisher's clock, so nothing this run "
                "read shows the set and the round were fixed before the round's value existed "
                "(§10.3.7, §11.19)" % result.named_by_seq
            )

    # What became of every verified record (§6.2v, "records that rank nothing").
    for beacon in report.beacons:
        if beacon.outcome != BEACON_VERIFIED:
            continue
        if not run_establishes:
            beacon.use = "notEstablished"
        elif beacon.round in used_rounds:
            beacon.use = "ranked"
        elif beacon.round in standing_rounds:
            beacon.use = standing_rounds[beacon.round]
        elif beacon.round in superseded_rounds:
            beacon.use = "superseded"
        elif any(r.round_in_force == beacon.round and r.outcome == FAILED for r in report.rankings):
            beacon.use = "besideARefusedRecord"
        else:
            beacon.use = "other"

    # Rank statements.
    by_open: Dict[int, List[RankingResult]] = {}
    for ranking in report.rankings:
        by_open.setdefault(ranking.draw_open_seq, []).append(ranking)
    for statement in statements:
        candidates = by_open.get(statement.draw_open_seq, [])
        ranked = [r for r in candidates if r.outcome == RECOMPUTED]
        if len(ranked) != 1:
            if not candidates:
                detail = (
                    "no supported draw_snapshot of the open at seq %d is in this run, so no "
                    "ranking was recomputed for it" % statement.draw_open_seq
                )
            else:
                detail = "no ranking was recomputed for that promotion (%s)" % "; ".join(
                    r.outcome for r in candidates
                )
            report.statements.append(
                RankStatementResult(statement, NOT_COMPARED, why="noRanking", detail=detail)
            )
            continue
        order = ranked[0].ranks
        holds = order.index(statement.public_entry_id) + 1 if statement.public_entry_id in order else None
        if holds is not None and holds == statement.rank:
            report.statements.append(RankStatementResult(
                statement, AGREES, holds_rank=holds,
                detail="the identifier holds that rank. That is the whole of what agreement "
                       "shows: not who holds the entry, not that it won or will, and not that "
                       "any better rank was lawfully passed (§6.2v)",
            ))
            continue
        if holds is None:
            why, detail = "notAMember", "the identifier is not a member of the frozen set"
        elif statement.rank > len(order):
            why = "noSuchRank"
            detail = "the ranking has %d rank(s); the identifier holds rank %d" % (len(order), holds)
        else:
            why, detail = "holdsAnotherRank", "the identifier holds rank %d" % holds
        report.statements.append(
            RankStatementResult(statement, DIFFERS, why=why, holds_rank=holds, detail=detail)
        )
        report.findings.append(Finding(
            Kind.INTEGRITY, where,
            "rank statement DIFFERS from the recomputed ranking (§6.2v): the statement puts "
            "identifier %s at rank %d of the promotion opened at seq %d, and %s. %s."
            % (statement.public_entry_id, statement.rank, statement.draw_open_seq, detail,
               STATEMENT_NOT_ABOUT_THE_CHAIN),
        ))
    return report


def head_seq(entries: Sequence[Entry]) -> Optional[int]:
    """The ``seq`` the run ends at — the head every answer is relative to (§11.19)."""
    for entry in reversed(list(entries)):
        if member_readable(entry, "seq"):
            return entry.seq
    return None
