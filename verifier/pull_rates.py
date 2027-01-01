"""SPEC §9.9 (1.34) — the numbers behind the pull rates the publisher shows (C20).

The publisher's own statement of one moment: for each series, its numbered editions in
groups, how many of each group's cards are left and out, and the percentage shown. It is
no part of the log. Two things in it can be held to something else: the editions and the
counts to the limits a ``supply_roster`` sealed (§6.2q), and the percentages to the counts
they stand beside. The count left, the group a card is in, and whether packs follow the
percentages cannot (§11's limit 21), and nothing here says otherwise.

**Every name is read from the document.** This module names no series and no group, and
must not: one it has never met needs no new version of it.

**Every sum is on exact integers.** ``left`` can be 2^53 - 1 and a unit a hundred-millionth
of it, which floating point cannot hold.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from .canonical_json import MAX_SAFE_INTEGER, DocumentNotRead, read_json
from .commitment_document import SERIES_SLUG_RE, SupplyRosterDocument
from .display import cut, shown
from .leaf import UUID_RE
from .report import PULL_RATES, Finding, Kind

PULL_RATES_PATH = "/api/transparency/pull-rates"
#: What the document is called in a folder. §9.9 fixes the name: nothing in the document
#: says when it was saved, and the operator saves it before the pages of the walk.
PULL_RATES_FILE = "pull-rates.json"
PULL_RATES_FORMAT_VERSION = 1
#: The reader's bound on its bytes, and the least §9.9 allows: some 26,000 editions.
MAX_PULL_RATES_BYTES = 1 << 20

# What became of the document: §9.9's questions 1 to 3.
READ = "READ"
NOT_PUBLISHED = "NOT_PUBLISHED"
NOT_GIVEN = "NOT_GIVEN"
UNAVAILABLE = "UNAVAILABLE"
UNSUPPORTED = "UNSUPPORTED"
MALFORMED = "MALFORMED"

# What became of one series' limits (questions 4 and 5) and percentages (question 6).
HELD = "HELD"
FAILED = "FAILED"
NOT_COMPARED = "NOT_COMPARED"
MATCH = "MATCH"
NONE = "NONE"

#: §9.9's printable name: shown to people, so no room for a control character, a second
#: line or a look-alike letter.
_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 '&-]{0,38}[A-Za-z0-9])?\Z")
#: A stated percentage that can be shown as it is. Any other is quoted.
_PERCENTAGE_RE = re.compile(r"^[<>]?[0-9]{1,3}\.[0-9]{1,6}%\Z")

_NOT_DOWNLOADED = "The numbers behind the pull rates could not be downloaded."
_NEWER_FORM = "The numbers behind the pull rates are in a newer form than this program reads."
_NOT_IN_FORM = (
    "The numbers behind the pull rates are not in the form the guide sets, so none of them "
    "were checked."
)
_ALL_NOT_PUBLISHED = (
    "Whether the pull rates' percentages add up. The website did not publish the numbers "
    "behind them."
)
_ONE_NOT_PUBLISHED = (
    "%s: whether the percentages add up. The website did not publish the numbers behind them."
)
#: An edition of a series that is not listed: a failure or not, by the document's date.
_MISSING = (
    "%s: 1 numbered design sealed in the record is missing from the website's numbers.",
    "%s: %s numbered designs sealed in the record are missing from the website's numbers.",
)
_NOT_SHOWN = (
    "Whether the number of cards left is true, whether each card is in the right group, or "
    "whether packs follow the pull rates."
)


# ---------------------------------------------------------------------------
# The document (questions 2 and 3)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Group:
    name: str
    left: int
    out: int
    rate: Optional[str]
    editions: Tuple[str, ...]


@dataclass(frozen=True)
class Series:
    slug: str
    name: str
    pools: Tuple[Tuple[Group, ...], ...]

    @property
    def groups(self) -> List[Group]:
        return [group for pool in self.pools for group in pool]


@dataclass(frozen=True)
class Document:
    as_of: int
    series: Tuple[Series, ...]


class _Newer(Exception):
    """A version above the one this module reads: nothing else of it is read."""


class _Broken(Exception):
    """The first rule of §9.9's tables the document breaks."""

    def __init__(self, at: str, rule: str, member: Optional[str] = None) -> None:
        super().__init__(rule)
        self.at = at
        self.rule = rule
        self.member = member


def _object(value: Any, at: str, members: Sequence[str]) -> Dict[str, Any]:
    """An object of exactly ``members``. A member's name that is not one of them is the
    publisher's text, and is quoted."""
    if not isinstance(value, dict):
        raise _Broken(at, "is not an object")
    for member in members:
        if member not in value:
            raise _Broken(at, "has no member %s" % member, member)
    for member in value:
        if member not in members:
            raise _Broken(at, "has a member %s, which it may not" % shown(member), member)
    return value


def _array(value: Any, at: str, member: str, least: int = 1) -> List[Any]:
    if not isinstance(value, list) or len(value) < least:
        raise _Broken(at, "is not an array" + (" of at least one element" if least else ""), member)
    return value


def _count(value: Any, at: str, member: str) -> int:
    # A bool is an int to Python and not to JSON; 5.0 is a float to both.
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_SAFE_INTEGER:
        raise _Broken(at, "is not an integer from 0 to 2^53-1", member)
    return value


def _name(value: Any, at: str, taken: Set[str]) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise _Broken(
            at, "is not 1 to 40 ASCII letters, digits, spaces, ', & and -, with a letter or a "
            "digit at each end", "name")
    if value in taken:
        raise _Broken(at, "is a name already used", "name")
    taken.add(value)
    return value


def _read_group(value: Any, at: str, taken: Set[str]) -> Group:
    group = _object(value, at, ("name", "left", "out", "rate", "editions"))
    name = _name(group["name"], at + ".name", taken)
    left = _count(group["left"], at + ".left", "left")
    out = _count(group["out"], at + ".out", "out")
    rate = group["rate"]
    if rate is not None and not isinstance(rate, str):
        raise _Broken(at + ".rate", "is neither a string nor null", "rate")
    editions = _array(group["editions"], at + ".editions", "editions", least=0)
    for index, edition in enumerate(editions):
        if not isinstance(edition, str) or not UUID_RE.match(edition):
            raise _Broken("%s.editions[%d]" % (at, index), "is not a lowercase UUID", "editions")
    return Group(name, left, out, rate, tuple(editions))


def _read_document(parsed: Any) -> Document:
    version = parsed.get("pullRatesFormatVersion") if isinstance(parsed, dict) else None
    is_integer = isinstance(version, int) and not isinstance(version, bool)
    if is_integer and version > PULL_RATES_FORMAT_VERSION:
        raise _Newer()
    if version is not None and (not is_integer or version != PULL_RATES_FORMAT_VERSION):
        raise _Broken("pullRatesFormatVersion", "is not the integer 1", "pullRatesFormatVersion")
    top = _object(parsed, "the document", ("pullRatesFormatVersion", "asOf", "series"))
    if version is None:
        raise _Broken("pullRatesFormatVersion", "is not the integer 1", "pullRatesFormatVersion")
    as_of = _count(top["asOf"], "asOf", "asOf")
    slugs: Set[str] = set()
    names: Set[str] = set()
    every: List[Series] = []
    for s, item in enumerate(_array(top["series"], "series", "series")):
        at = "series[%d]" % s
        _object(item, at, ("seriesSlug", "name", "pools"))
        slug = item["seriesSlug"]
        if not isinstance(slug, str) or not SERIES_SLUG_RE.match(slug):
            raise _Broken(at + ".seriesSlug", "is not a series' slug", "seriesSlug")
        if slug in slugs:
            raise _Broken(at + ".seriesSlug", "is a slug already used", "seriesSlug")
        slugs.add(slug)
        name = _name(item["name"], at + ".name", names)
        groups: Set[str] = set()
        pools: List[Tuple[Group, ...]] = []
        for p, pool in enumerate(_array(item["pools"], at + ".pools", "pools")):
            within = "%s.pools[%d]" % (at, p)
            _object(pool, within, ("groups",))
            pools.append(tuple(
                _read_group(group, "%s.groups[%d]" % (within, g), groups)
                for g, group in enumerate(_array(pool["groups"], within + ".groups", "groups"))
            ))
        every.append(Series(slug, name, tuple(pools)))
    return Document(as_of, tuple(every))


# ---------------------------------------------------------------------------
# The percentages of one pool
# ---------------------------------------------------------------------------


def percentages(left: Sequence[int]) -> List[Optional[str]]:
    """§9.9's five steps, for a pool of two groups or more, in the document's order."""
    pool = sum(left)
    if pool == 0:
        return [None] * len(left)
    smallest = min(n for n in left if n > 0)
    decimals = next((d for d in range(1, 6) if smallest * 10 ** (d + 1) >= pool), 6)
    whole = 10 ** (decimals + 2)
    units = [n * whole // pool for n in left]
    owed = whole - sum(units)
    # The largest remainder first, then the larger count, then the earlier group.
    order = sorted(
        (i for i, n in enumerate(left) if n > 0),
        key=lambda i: (-(left[i] * whole % pool), -left[i], i),
    )
    for i in order[:owed]:
        units[i] += 1
    out: List[Optional[str]] = []
    for n, unit in zip(left, units):
        if n == 0:
            out.append(None)
        elif unit == 0:
            out.append("<0.000001%")
        elif unit == whole and n < pool:
            out.append(">99.999999%")
        else:
            out.append("%d.%0*d%%" % (unit // 10 ** decimals, decimals, unit % 10 ** decimals))
    return out


def _rates_owed(series: Series) -> List[Tuple[Group, Optional[str]]]:
    owed: List[Tuple[Group, Optional[str]]] = []
    for pool in series.pools:
        rates = percentages([group.left for group in pool]) if len(pool) > 1 else [None]
        owed += zip(pool, rates)
    return owed


# ---------------------------------------------------------------------------
# The outcomes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SealedLimits:
    """What the run holds to compare with: every bound roster, with its entry's
    ``publishedAt``, the editions more than one of them names, and whether §6.2t's scan of
    the run was complete."""

    complete: bool = False
    rosters: Sequence[Tuple[int, SupplyRosterDocument]] = ()
    named_twice: Set[str] = field(default_factory=set)

    def rows(self) -> Dict[str, Dict[str, "Row"]]:
        """Every row by series and then by edition, whenever it was sealed."""
        rows: Dict[str, Dict[str, Row]] = {}
        for published_at, roster in self.rosters:
            for row in roster.editions:
                rows.setdefault(row.series_slug, {})[row.edition_id] = Row(
                    row.edition_cap, published_at)
        return rows

    def date_of(self, document: Document) -> int:
        """The document's date (§9.9): not ``asOf`` alone, which is the publisher's word. A
        document that lists an edition, under any series, was made after the roster that
        sealed it."""
        listed = {edition for series in document.series for group in series.groups
                  for edition in group.editions}
        return max([document.as_of] + [
            published_at for published_at, roster in self.rosters
            if any(row.edition_id in listed for row in roster.editions)])


class Row(NamedTuple):
    """One edition a roster sealed for a series."""

    cap: int
    published_at: int


@dataclass
class PullRates:
    """What §9.9 made of the document, and what a report says of it."""

    document: str
    refused_member: Optional[str] = None
    as_of: Optional[int] = None
    series: List[Dict[str, Any]] = field(default_factory=list)
    not_published: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    #: What was checked and held, a sentence each.
    held: List[str] = field(default_factory=list)
    #: What a report has to say was not shown, or not checked.
    not_shown: List[str] = field(default_factory=list)

    def add(self, kind: Kind, message: str, where: str = "") -> None:
        self.findings.append(Finding(kind, PULL_RATES + (": " + where if where else ""), message))

    def outcomes(self, question: str) -> List[str]:
        return [series[question] for series in self.series]

    def to_json(self) -> Dict[str, Any]:
        """In the shape of §13.36's MANIFEST.json."""
        return {
            "document": self.document,
            **({"refusedMember": self.refused_member} if self.refused_member else {}),
            **({"asOf": self.as_of} if self.as_of is not None else {}),
            "series": self.series,
            "notPublished": self.not_published,
        }


def not_obtained(state: str, why: str = "", where: str = "") -> PullRates:
    """§9.9's question 1, where there is no document."""
    result = PullRates(state)
    if state == UNAVAILABLE:
        result.add(Kind.AVAILABILITY, _NOT_DOWNLOADED, where)
        if why:
            result.add(Kind.NOTE, "why they could not be: " + why)
        return result
    if state == NOT_PUBLISHED:
        result.not_shown.append(_ALL_NOT_PUBLISHED)
    result.add(Kind.NOTE, (
        "NOT PUBLISHED (§9.9): the website answers 404 for the numbers behind the pull rates, so "
        "the percentages were NOT checked. This is no finding, and changes no verdict."
        if state == NOT_PUBLISHED else
        "NOT GIVEN (§9.9): no %s was supplied, so the pull rates' percentages were NOT checked. "
        "It is what GET %s answers, saved before the pages of the walk. This is no finding, and "
        "changes no verdict." % (PULL_RATES_FILE, PULL_RATES_PATH)), where)
    return result


def check(raw: bytes, origin: str, limits: SealedLimits) -> PullRates:
    """§9.9's order of questions, from the document's bytes on."""
    if len(raw) > MAX_PULL_RATES_BYTES:
        return not_obtained(
            UNAVAILABLE, "it holds more than %d bytes, and was not read" % MAX_PULL_RATES_BYTES,
            origin)
    try:
        # Held to a megabyte, so to no number of values (§9.8).
        document = _read_document(read_json(raw, limit=None, where=origin))
    except DocumentNotRead as exc:
        return PullRates(UNSUPPORTED, findings=[exc.as_finding()])
    except _Newer:
        result = PullRates(UNSUPPORTED)
        result.add(Kind.CAPABILITY, _NEWER_FORM, origin)
        return result
    except _Broken as broken:
        result = PullRates(MALFORMED, refused_member=broken.member)
        result.add(Kind.INTEGRITY, _NOT_IN_FORM, "%s %s" % (broken.at, broken.rule))
        return result
    except ValueError:  # UnicodeDecodeError is one
        result = PullRates(MALFORMED)
        result.add(Kind.INTEGRITY, _NOT_IN_FORM, "the document is not JSON")
        return result

    result = PullRates(READ, as_of=document.as_of)
    rows, date = limits.rows(), limits.date_of(document)
    for series in document.series:
        said: Dict[str, Any] = {"seriesSlug": series.slug}
        _check_limits(result, said, series, rows.get(series.slug, {}), date, limits)
        _check_percentages(result, said, series)
        result.series.append(said)
    result.not_published = sorted(set(rows) - {series.slug for series in document.series})
    for slug in result.not_published:
        # Only its slug is known: its printable name would have been in the document.
        result.not_shown.append(_ONE_NOT_PUBLISHED % cut(slug))
        result.add(Kind.NOTE, "NOT PUBLISHED (§9.9): the series %s has limits sealed in the "
                   "record and is not in the document, so its percentages were NOT checked. This "
                   "is no finding, and changes no verdict." % cut(slug))
    if {HELD, FAILED} & set(result.outcomes("limits")) or {MATCH, FAILED} & set(
            result.outcomes("percentages")):
        result.not_shown.insert(0, _NOT_SHOWN)
    return result


def _check_limits(result: PullRates, said: Dict[str, Any], series: Series,
                  rows: Dict[str, Row], date: int, limits: SealedLimits) -> None:
    """Questions 4 and 5. ``date`` is the document's (:meth:`SealedLimits.date_of`): it
    decides which class an edition not listed is, and never that it may be left out."""
    listed: Dict[str, int] = {}
    for group in series.groups:
        for edition in group.editions:
            listed[edition] = listed.get(edition, 0) + 1
    if not limits.complete or limits.named_twice & set(rows):
        said["limits"] = NOT_COMPARED
        result.add(Kind.NOTE, "%s: its limits were NOT compared (§9.9 question 4): %s. That has "
                   "its own finding above, and this adds none." % (
                       series.name,
                       "an edition of it is named by more than one roster" if limits.complete else
                       "the supply scan of this run is not complete, so a limit may be missing"))
        return
    if not rows:
        said["limits"] = UNAVAILABLE
        result.add(Kind.AVAILABILITY, "%s: its limits are not in the entries this run read, so "
                   "its cards could not be compared with them." % series.name)
        return

    missing = [row.published_at > date for edition, row in rows.items() if edition not in listed]
    findings: List[Dict[str, Any]] = []
    for kind, number, one, more in (
            # "Exactly once" is asked of the sealed editions; of any other, only that it is
            # not one of them.
            ("sealed-not-listed", missing.count(False)) + _MISSING,
            ("listed-more-than-once", sum(listed.get(edition, 0) > 1 for edition in rows),
             "%s: 1 numbered design sealed in the record is listed more than once.",
             "%s: %s numbered designs sealed in the record are listed more than once."),
            ("listed-not-sealed", sum(edition not in rows for edition in listed),
             "%s: 1 numbered design in the website's numbers is not sealed in the record.",
             "%s: %s numbered designs in the website's numbers are not sealed in the record.")):
        if number:
            findings.append({"kind": kind, "editions": number})
            result.add(Kind.INTEGRITY, one % series.name if number == 1
                       else more % (series.name, _number(number)))
    sums = [] if findings else [
        (group, sum(rows[edition].cap for edition in group.editions)) for group in series.groups]
    for group, total in sums:
        counted = group.left + group.out
        if counted != total:
            findings.append(
                {"kind": "group-sum", "group": group.name, "counted": counted, "sealed": total})
            result.add(Kind.INTEGRITY, "%s: the website counts %s %s %s in all. The limits sealed "
                       "in the record add up to %s." % (
                           series.name, _number(counted), group.name,
                           "card" if counted == 1 else "cards", _number(total)))
    since = missing.count(True)
    if since:
        # The document may be older than the roster, and does not show that it is: no failure,
        # and never a pass, however right the rest of the series is.
        said["sealedSince"] = since
        result.add(Kind.AVAILABILITY, _MISSING[0] % series.name if since == 1
                   else _MISSING[1] % (series.name, _number(since)))
    if findings:
        said["limits"] = FAILED
        said["findings"] = findings
        return
    if since:
        said["limits"] = UNAVAILABLE
        return
    said["limits"] = HELD
    said["sealed"] = [{"group": group.name, "cards": total} for group, total in sums]
    cards = sum(row.cap for row in rows.values())
    result.held.append("%s: %s, and %s sealed in the record: %s." % (
        series.name,
        "the 1 numbered design is listed once" if len(rows) == 1
        else "all %s numbered designs are listed once" % _number(len(rows)),
        "%s %s up to the %s" % (
            "its" if len(rows) == 1 else "their",
            "1 card adds" if cards == 1 else _number(cards) + " cards add",
            "limit" if len(rows) == 1 else "limits"),
        ", ".join("%s %s" % (_number(total), group.name) for group, total in sums)))


def _check_percentages(result: PullRates, said: Dict[str, Any], series: Series) -> None:
    """Question 6, asked whatever questions 4 and 5 found."""
    owed = _rates_owed(series)
    wrong = [(group, rate) for group, rate in owed if group.rate != rate]
    for group, rate in wrong:
        stated = group.rate
        if stated is not None and not _PERCENTAGE_RE.match(stated):
            stated = shown(stated)
        makes = "The cards it says are left make it %s." % rate
        if rate is None:
            makes = "No percentage can be worked out for it."
        result.add(Kind.INTEGRITY, "%s: the website shows %s for %s. %s" % (
            series.name, "no percentage" if stated is None else stated, group.name, makes))
    shared = [group for pool in series.pools if len(pool) > 1 for group in pool]
    if wrong:
        said["percentages"] = FAILED
        said["wrong"] = [{"group": group.name, "stated": group.rate, "recalculated": rate}
                         for group, rate in wrong]
    elif any(rate is not None for _, rate in owed):
        said["percentages"] = MATCH
        rates = {group.name: rate for group, rate in owed}
        result.held.append(
            "%s: the percentages match the number of cards Scorch says are left: %s." % (
                series.name, ", ".join(
                    group.name + (": none left" if rates[group.name] is None
                                  else " " + str(rates[group.name])) for group in shared)))
    else:
        said["percentages"] = NONE
        if shared:
            sentence = ("%s: no cards with a percentage are left, so there is none to check."
                        % series.name)
            # Beside what was not shown, and never among what held: it is no check that passed.
            result.not_shown.append(sentence)
            result.add(Kind.NOTE, sentence)
        else:
            result.add(Kind.NOTE, "%s: no two of its groups share a pool, so it has no percentage "
                       "to check (§9.9 question 6)." % series.name)


def _number(value: int) -> str:
    return format(value, ",")
