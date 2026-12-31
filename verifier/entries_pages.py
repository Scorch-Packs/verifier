"""SPEC §9.1 (1.16) — the chain's entries, walked page by page under one pinned head.

Until 1.16, §9.1 was one document holding the whole run, ``{entriesFormatVersion:
1, count, entries}``. A publisher can bound one response and cannot bound one
chain, so past its bound that document could only be refused — the publisher
refuses it once the chain holds more than 4,000 entries — and
from then on nobody could obtain the one input §6.4 cannot do without: a run
beginning at ``seq`` 1. 1.16 serves the same run in bounded pages:

    GET /api/transparency/entries[?limit=<n>]                       the first page
    GET /api/transparency/entries?headSeq=<H>&after=<A>[&limit=<n>] every later one

**The first page pins the head.** Its ``headSeq`` is the newest entry as it
stood, and every later request names it, so every later page is cut from the
same prefix, ``seq`` 1 through ``headSeq``, however much the log grows while the
walk runs. The log is append-only, so that prefix never changes: the walk reads
a fixed run without any transaction spanning its requests, and an entry appended
meanwhile is in no page of it — a later walk's, never a finding of this one.

**The walk** (:func:`walk_entries`) obtains every page and holds each to §9.1's
seven rules, the first that fails ending it with one finding: the page answers
the request; it holds at most ``limit`` entries; it states the walk's version and
head; its entries are contiguous — the k-th is at ``seq`` ``after + k`` — across
every page; none is beyond the head; a page that continues is full and stops
short of the head; and the page that ends the walk reaches it. So a walk that
completes holds exactly the entries at ``seq`` 1 through ``headSeq``, and one that
does not complete holds nothing anyone may verify: entries 1 to k of a head H are
not a run the publisher named.

**Retrieval and verification stay apart.** This module makes no request — a
*page source* hands it each page's bytes, over HTTPS (``fetch``) or from a
directory — and it reads one member of an element, its ``seq``, the page's key,
and nothing else. What an element IS, is §0.5's question, asked of the whole run
once the walk has ended (``chain.parse_entries``, ``chain.verify_chain``), exactly
as it was asked of a 1.15 document.

**The first answer is asked its version first.** A page — ``entriesFormatVersion``
the integer 2 — is walked. Anything else is the single document (1.1–1.15), or a
bare array, or a later version, or not JSON at all, and is handed WHOLE to the
single-document reader, which already answers each of those as 1.15 did. So a
1.16 verifier reads a 1.15 origin exactly as 1.15 did.

The outcome is one of five:

    complete         every page obtained and conforming: the run is entries 1
                     through headSeq (:meth:`EntriesWalk.run`)
    single document  the first answer is not a page: handed to the
                     single-document reader, which decides what it is
    failed           INTEGRITY: a page breaks §9.1's shapes or a rule of the
                     walk, or §9.5's documented 500 answered
    incomplete       CAPABILITY: a page version this build does not implement,
                     or §9.5's 501
    unavailable      AVAILABILITY: a page not obtained, a page beyond this
                     verifier's bound, or a head beyond the run it walks
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional, Tuple

from .canonical_json import (
    MAX_VALUES,
    MAX_VALUES_OF_THE_LARGEST,
    DocumentNotRead,
    read_json,
    require_few_values,
)
from .chain import (
    ENTRIES_FORMAT_VERSION,
    MAX_SAFE_INTEGER,
    PAGED_ENTRIES_FORMAT_VERSION,
    EntriesRun,
)
from .report import (
    CapabilityError,
    Finding,
    IntegrityError,
    Kind,
    VerifierError,
)

#: SPEC §9.1 — the members of a page at ``entriesFormatVersion`` 2. Exactly these.
PAGE_MEMBERS = ("entriesFormatVersion", "headSeq", "after", "limit", "entries", "nextAfter")

#: SPEC §9.1 — the most entries one page holds, and so the largest ``limit`` a
#: page may state. A request that names no limit asks for this many, which is
#: why this verifier names none at the default: the first request stays the URL
#: 1.15 asked, so a 1.15 origin answers it exactly as before.
MAX_PAGE_LIMIT = 1000
DEFAULT_PAGE_LIMIT = MAX_PAGE_LIMIT

#: How much of one page this verifier reads, and §9.1's floor for that bound. A
#: full page is about 1 MB of entries as the publisher writes them; a body beyond
#: this is NOT OBTAINED (§9.1) — a fact about this program, never about the record.
MAX_ENTRIES_PAGE_BYTES = 8 << 20

#: The most entries this verifier walks, asked of the first page's ``headSeq``
#: before any later page is requested. **Not a bound on the log** — §9.1 sets
#: none below 2^53 - 1 — but on this program: it holds the whole run in memory
#: to run §6.4 over it, at a few kilobytes an entry, so a head beyond what the
#: reader's machine can hold, or an absurd one from a hostile origin, is refused
#: up front as NOT OBTAINED instead of ending the run in an exhausted process.
#: A reader with the memory for a longer run raises it (``--max-entries``).
DEFAULT_MAX_CHAIN_ENTRIES = 10_000_000

COMPLETE = "complete"
SINGLE_DOCUMENT = "single document"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
OUTCOMES = (COMPLETE, SINGLE_DOCUMENT, FAILED, INCOMPLETE, UNAVAILABLE)


class EntriesPageError(IntegrityError):
    """A §9.1 page, or a walk of them, that breaks §9.1. Always names the page
    and the rule."""


class _Absent:
    """A value a page or an element does not carry: not JSON at all, not an
    object, or no ``seq``. Never ``None``, which is JSON's ``null``."""

    def __init__(self, what: str) -> None:
        self.what = what


_NOT_JSON = _Absent("not JSON")
_NOT_AN_OBJECT = _Absent("not an object")
_NO_SEQ = _Absent("no seq")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _type_name(value: Any) -> str:
    return "null" if value is None else type(value).__name__


def _page_error(where: str, message: str) -> EntriesPageError:
    return EntriesPageError("%s: %s (§9.1)" % (where, message), where=where)


def _bounded_int(value: Any, member: str, low: int, high: int, where: str) -> int:
    if not _is_int(value):
        raise _page_error(where, "%s must be an integer, got %s" % (member, _type_name(value)))
    if not low <= value <= high:
        # The bound and never the value: a JSON integer can be any length, and
        # a diagnostic must not echo what an origin chose to send.
        raise _page_error(where, "%s is outside %d <= n <= %d" % (member, low, high))
    return value


def _bounded_int_or_null(value: Any, member: str, low: int, high: int, where: str) -> Optional[int]:
    if value is None:
        return None
    if not _is_int(value):
        raise _page_error(
            where, "%s must be null or an integer, got %s" % (member, _type_name(value))
        )
    return _bounded_int(value, member, low, high, where)


@dataclass(frozen=True)
class EntriesPage:
    """One §9.1 page at ``entriesFormatVersion`` 2, as received. ``entries`` are
    the elements exactly as parsed: the walk reads each one's ``seq`` and
    nothing else."""

    head_seq: int
    after: Optional[int]
    limit: int
    entries: Tuple[Any, ...]
    next_after: Optional[int]


def declares_page(parsed: Any) -> bool:
    """Does this parsed JSON declare itself a page of §9.1's walk — an object
    whose ``entriesFormatVersion`` is the integer 2?

    Asked of the FIRST answer, before it is read as a page: anything else — the
    single document, a bare array, a later version, a malformed version — goes
    whole to the single-document reader, which answers each as 1.15 did."""
    if not isinstance(parsed, dict):
        return False
    version = parsed.get("entriesFormatVersion")
    return _is_int(version) and version == PAGED_ENTRIES_FORMAT_VERSION


def parse_entries_page(parsed: Any, where: str) -> EntriesPage:
    """SPEC §9.1 — read one page, in its order of questions: a JSON object; its
    frozen ``entriesFormatVersion`` and the version gate (capability); then
    version 2's members, exactly, and their shapes (integrity).

    ``parsed`` is the page's JSON, parsed once by the walk. A page's bytes are
    not required to be SCJ, and are hashed by nothing: a page is not a committed
    document, and what it carries is checked entry by entry, by §6.4."""
    if parsed is _NOT_JSON:
        raise _page_error(where, "not a UTF-8 JSON document")
    if not isinstance(parsed, dict):
        raise _page_error(where, "must be a JSON object, got %s" % _type_name(parsed))

    # -- the frozen member, and the version gate ------------------------------
    if "entriesFormatVersion" not in parsed:
        raise _page_error(where, "is missing the required member 'entriesFormatVersion'")
    version = parsed["entriesFormatVersion"]
    if not _is_int(version):
        raise _page_error(
            where, "entriesFormatVersion must be an integer, got %s" % _type_name(version)
        )
    if not 1 <= version <= MAX_SAFE_INTEGER:
        raise _page_error(where, "entriesFormatVersion is outside 1 <= n <= 2^53-1")
    if version == ENTRIES_FORMAT_VERSION:
        # Implemented — and not a page. The single document is the whole run, and
        # it answered a request for one page of a walk the first page began.
        raise _page_error(
            where,
            "it is the single entries document, entriesFormatVersion 1, and the walk asked for "
            "a page of entriesFormatVersion 2: one walk is read at the version its first page "
            "stated (rule 3)",
        )
    if version != PAGED_ENTRIES_FORMAT_VERSION:
        raise CapabilityError(
            "%s declares entriesFormatVersion %d, and this build implements 1 (the single "
            "document) and 2 (a page of the walk). The version fixes the shape of what is "
            "served (§0.3, §9.1), so this program cannot read the run it carries and has no "
            "opinion on it. The record may be perfectly intact." % (where, version),
            where=where,
        )

    # -- entriesFormatVersion 2 -------------------------------------------------
    missing = [name for name in PAGE_MEMBERS if name not in parsed]
    if missing:
        raise _page_error(
            where,
            "is missing the required member%s %s"
            % ("" if len(missing) == 1 else "s", ", ".join(repr(m) for m in missing)),
        )
    unknown = set(parsed) - set(PAGE_MEMBERS)
    if unknown:
        # Counted, never named: a member name is whatever the origin sent.
        raise _page_error(
            where,
            "carries %d member%s entriesFormatVersion 2 does not define"
            % (len(unknown), "" if len(unknown) == 1 else "s"),
        )
    head_seq = _bounded_int(parsed["headSeq"], "headSeq", 0, MAX_SAFE_INTEGER, where)
    after = _bounded_int_or_null(parsed["after"], "after", 1, MAX_SAFE_INTEGER, where)
    limit = _bounded_int(parsed["limit"], "limit", 1, MAX_PAGE_LIMIT, where)
    entries = parsed["entries"]
    if not isinstance(entries, list):
        raise _page_error(where, "entries must be an array, got %s" % _type_name(entries))
    next_after = _bounded_int_or_null(parsed["nextAfter"], "nextAfter", 1, MAX_SAFE_INTEGER, where)
    return EntriesPage(
        head_seq=head_seq,
        after=after,
        limit=limit,
        entries=tuple(entries),
        next_after=next_after,
    )


def _seq_of(element: Any) -> Any:
    """An element's ``seq``, the page's key — the one member the walk reads."""
    if not isinstance(element, dict):
        return _NOT_AN_OBJECT
    return element.get("seq", _NO_SEQ)


def _discontinuity(position: int, expected: int, value: Any, rest: Tuple[Any, ...]) -> str:
    """Rule 4's sentence for the entry at ``position`` of a page, whose ``seq``
    is ``value`` where ``expected`` was due. Names what happened — a duplicate, a
    step back, a gap, or the run out of order — and never echoes a value outside
    the envelope's range."""
    at = "entry %d of the page" % position
    if value is _NOT_AN_OBJECT:
        return "%s is not a JSON object, so it has no seq, the walk's key (rule 4)" % at
    if value is _NO_SEQ:
        return "%s has no seq, the walk's key (rule 4)" % at
    if not _is_int(value):
        return "%s has a seq that is not an integer, got %s (rule 4)" % (at, _type_name(value))
    if not 1 <= value <= MAX_SAFE_INTEGER:
        return "%s has a seq outside 1 <= n <= 2^53-1 where seq %d was due (rule 4)" % (
            at,
            expected,
        )
    if value == expected - 1:
        return (
            "%s repeats seq %d, the entry before it: a duplicate, within the page or across "
            "its boundary (rule 4)" % (at, value)
        )
    if value < expected:
        return "%s steps back to seq %d where seq %d was due: out of order (rule 4)" % (
            at,
            value,
            expected,
        )
    if any(_seq_of(element) == expected and _is_int(_seq_of(element)) for element in rest):
        return (
            "%s is at seq %d, and seq %d, which was due here, comes after it in the page: out "
            "of order (rule 4)" % (at, value, expected)
        )
    return "%s is at seq %d where seq %d was due: seq %s is not in its place, a gap (rule 4)" % (
        at,
        value,
        expected,
        "%d" % expected if value == expected + 1 else "%d to %d" % (expected, value - 1),
    )


@dataclass
class EntriesWalk:
    """The pages of one walk — before anything reads what their entries are."""

    origin: str
    #: One of :data:`OUTCOMES`.
    status: str = UNAVAILABLE
    #: The head the first page pinned, once a first page was read.
    head_seq: Optional[int] = None
    #: Every element of every page read, in order. On a COMPLETE walk: exactly
    #: the entries at seq 1 through ``head_seq``.
    elements: List[Any] = field(default_factory=list)
    #: Pages read and parsed, and pages asked for — one more than ``pages`` when
    #: the walk stopped at a page it could not obtain or read.
    pages: int = 0
    requested: int = 0
    findings: List[Finding] = field(default_factory=list)
    #: SINGLE_DOCUMENT: the first answer, whole, and where it came from.
    document_raw: Optional[bytes] = None
    document_origin: Optional[str] = None

    def run(self) -> EntriesRun:
        """The run a completed walk obtained (§9.1). Asked of any other walk it
        raises: a walk that did not reach its head is not a run, and nothing may
        verify the pages it did obtain."""
        if self.status != COMPLETE or self.head_seq is None:
            raise ValueError("only a completed walk is a run (§9.1); this one is %s" % self.status)
        return EntriesRun(head_seq=self.head_seq, elements=tuple(self.elements), pages=self.pages)


#: ``get_page(head_seq, after, page_number) -> (raw bytes, origin)``: the first
#: request with ``head_seq`` and ``after`` both None, every later one with both
#: set; raises a :class:`~verifier.report.VerifierError` when the page was not
#: obtained.
PageSource = Callable[[Optional[int], Optional[int], int], Tuple[bytes, str]]


def walk_entries(
    get_page: PageSource,
    where: str,
    requested_limit: Optional[int] = None,
    max_entries: int = DEFAULT_MAX_CHAIN_ENTRIES,
) -> EntriesWalk:
    """SPEC §9.1 — obtain every page of the run, and hold them to §9.1.

    The first request names no head and no cursor; each next one names the head
    the first page pinned and the previous page's ``nextAfter``; the walk ends at
    the page whose ``nextAfter`` is null. ``requested_limit`` is the ``limit``
    this program asked for — over HTTPS, :data:`DEFAULT_PAGE_LIMIT` when it named
    none — and ``None`` where it made no request (pages a person saved).

    Every rule is asked of every page, in §9.1's order, and the first that fails
    ends the walk with that one finding — one defect, one problem:

    1. the page answers the request: its ``after`` is the walk's cursor, and its
       ``limit`` the one asked for;
    2. it holds at most ``limit`` entries;
    3. it states the version and the head the first page stated;
    4. its k-th entry is an object at ``seq`` ``after + k``: a duplicate, a step
       back, a gap or a ``seq`` that is not an integer breaks the walk, within a
       page or across a boundary — so no cursor can loop or regress;
    5. no entry is beyond the head;
    6. a page that continues is full, its ``nextAfter`` is its last ``seq``, and
       that is short of the head — so an empty page never continues;
    7. the page that ends the walk reaches the head.

    A page not obtained ends the walk UNAVAILABLE, whatever came before it: the
    run was not obtained, and a prefix of it is not a shorter run."""
    walk = EntriesWalk(origin=where)
    head: Optional[int] = None
    cursor: Optional[int] = None
    last = 0  # the seq of the last element read: the walk's position

    def fail(status: str, finding: Finding) -> EntriesWalk:
        walk.status = status
        walk.findings.append(finding)
        return walk

    while True:
        number = walk.requested + 1
        walk.requested = number
        try:
            raw, origin = get_page(head, cursor, number)
        except IntegrityError as exc:
            # §9.5: a 500 with the documented body is the publisher's own integrity state.
            return fail(FAILED, exc.as_finding())
        except CapabilityError as exc:
            return fail(INCOMPLETE, exc.as_finding())
        except VerifierError as exc:
            # A 400 answers a request this program built from values a page had
            # already been held to (§9.1), so it is a page not obtained — never a
            # usage error by whoever ran this program.
            walk.findings.append(
                Finding(
                    Kind.AVAILABILITY if exc.kind is Kind.USAGE else exc.kind,
                    exc.where,
                    exc.message,
                )
            )
            return fail(
                UNAVAILABLE,
                Finding(
                    Kind.AVAILABILITY,
                    where,
                    "page %d of the entries walk (§9.1) was not obtained, so the run was not "
                    "obtained and the chain was NOT verified. %s This is a statement about what "
                    "was obtained, not about the record."
                    % (
                        number,
                        "A publisher whose publication is shut answers the first request this "
                        "way too (§9.7)."
                        if number == 1
                        else "The pages before it are not a shorter run: a walk that does not "
                        "reach its head is no run at all.",
                    ),
                ),
            )
        if len(raw) > MAX_ENTRIES_PAGE_BYTES:
            return fail(
                UNAVAILABLE,
                Finding(
                    Kind.AVAILABILITY,
                    origin,
                    "page %d of the entries walk is %d bytes, beyond the %d this verifier reads "
                    "of one page (§9.1), so it was not read and the run was not obtained. That is "
                    "a limit of this program and says nothing about the record."
                    % (number, len(raw), MAX_ENTRIES_PAGE_BYTES),
                ),
            )
        try:
            # The first answer may be the whole run in one document, so it is held to that
            # one's bound until it says that it is a page (§9.8).
            parsed = read_json(
                raw, limit=MAX_VALUES_OF_THE_LARGEST if number == 1 else MAX_VALUES
            )
            if number == 1 and declares_page(parsed):
                require_few_values(raw)
        except DocumentNotRead as exc:
            return fail(
                INCOMPLETE,
                Finding(
                    Kind.CAPABILITY,
                    origin,
                    "page %d of the entries walk (§9.1) was not read, so the run was not obtained "
                    "and the chain was NOT verified: %s" % (number, exc.message),
                ),
            )
        except (UnicodeDecodeError, ValueError):
            parsed = _NOT_JSON
        if number == 1 and not declares_page(parsed):
            # Not a page: the single document, a bare array, a later version or
            # not JSON — each of which the single-document reader answers as 1.15
            # did. Handed over whole; nothing here has read it.
            walk.status = SINGLE_DOCUMENT
            walk.document_raw = raw
            walk.document_origin = origin
            return walk
        label = "%s (page %d of the entries walk)" % (origin, number)
        try:
            page = parse_entries_page(parsed, label)
        except CapabilityError as exc:
            return fail(INCOMPLETE, exc.as_finding())
        except EntriesPageError as exc:
            return fail(FAILED, exc.as_finding())
        walk.pages = number

        def broken(message: str) -> EntriesWalk:
            return fail(FAILED, _page_error(label, message).as_finding())

        # -- 1. the page answers the request -----------------------------------
        if page.after != cursor:
            return broken(
                "its after is %s, and the walk's cursor is %s: the page does not answer the "
                "request, so whether it continues the run is unknown — a repeated or restarted "
                "page arrives this way (rule 1)"
                % (
                    "null" if page.after is None else page.after,
                    "null (the first request)" if cursor is None else cursor,
                )
            )
        if requested_limit is not None and page.limit != requested_limit:
            return broken(
                "it states limit %d, and limit %d was asked for (rule 1)"
                % (page.limit, requested_limit)
            )

        # -- 2. at most `limit` entries -----------------------------------------
        if len(page.entries) > page.limit:
            return broken(
                "it holds %d entries, more than its limit of %d (rule 2)"
                % (len(page.entries), page.limit)
            )

        # -- 3. one walk, one head ----------------------------------------------
        if head is None:
            head = page.head_seq
            walk.head_seq = head
            if head > max_entries:
                return fail(
                    UNAVAILABLE,
                    Finding(
                        Kind.AVAILABILITY,
                        label,
                        "the walk's first page pins headSeq %d: %d entries, more than the %d "
                        "this verifier walks, so the run was not walked and the chain was NOT "
                        "verified. That is a limit of this program — raise --max-entries to "
                        "walk it — and says nothing about the record." % (head, head, max_entries),
                    ),
                )
        elif page.head_seq != head:
            return broken(
                "it states headSeq %d, and the walk's first page pinned headSeq %d: one walk "
                "reads one head, and a page whose head moved is cut from another run (rule 3)"
                % (page.head_seq, head)
            )

        # -- 4 and 5. contiguous across every page, and never past the head -----
        for position, element in enumerate(page.entries, start=1):
            expected = last + 1
            value = _seq_of(element)
            if not (_is_int(value) and value == expected):
                return broken(_discontinuity(position, expected, value, page.entries[position:]))
            if value > head:
                return broken(
                    "entry %d of the page is at seq %d, beyond the walk's headSeq %d (rule 5)"
                    % (position, value, head)
                )
            last = value
            walk.elements.append(element)

        # -- 6 and 7. a page that continues is full; the last reaches the head --
        if page.next_after is None:
            if last != head:
                return broken(
                    "it ends the walk after seq %d, and the walk's head is seq %d: a walk that "
                    "ends short of its head is a truncated run (rule 7)" % (last, head)
                )
            break
        if len(page.entries) != page.limit:
            return broken(
                "it names a next page and holds %d entries, not its limit of %d: a page that "
                "continues is full, so an empty or short page never continues (rule 6)"
                % (len(page.entries), page.limit)
            )
        if page.next_after != last:
            return broken(
                "its nextAfter is %d, and its last entry is at seq %d: a page continues from "
                "its own last entry (rule 6)" % (page.next_after, last)
            )
        if last >= head:
            return broken(
                "it names a next page after seq %d, which is the walk's head: no page continues "
                "once the head has been read (rule 6)" % last
            )
        cursor = page.next_after

    walk.status = COMPLETE
    return walk
