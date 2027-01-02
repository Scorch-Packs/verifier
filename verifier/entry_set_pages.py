"""SPEC §9.7 and §6.2j — a snapshot's published entry set, walked page by page,
and its digest RECOMPUTED (1.11); and a close's set, SEALED (1.14).

A ``draw_digital_close`` or a ``draw_snapshot`` commits a set of entries by a
count and one §6.2g digest, inside a document whose SHA-256 is the entry's slot
(§6.2h, §6.2i). Until 1.11 nothing published the set, so a verifier could
recompute the digest of the EMPTY set and of nothing else. §9.7 publishes it:

    GET /api/transparency/entry-sets/{seq}[?after=<public entry id>][&limit=<n>]

one bounded page at a time, each carrying the commitment's count and digest
beside up to ``limit`` public entry identifiers (§6.2j) in UTF-8 byte order,
and a ``nextAfter`` cursor. This module does two things with it, in two
separate steps, because they answer two separate questions.

**The walk** (:func:`walk_entry_set`) obtains every page and holds them to
§9.7 — the page's frozen ``documentVersion``, its members and their shapes, the
cursor it answers, the order and uniqueness of every identifier across every
page, the count the pages state, and the same count and digest on every page.
It knows nothing about the chain. A page that breaks §9.7 is integrity; a page
not obtained is availability, and a walk with one page missing has NOT obtained
the set — it is never a smaller set.

**The binding** (:func:`verify_entry_set`) holds a completed walk to the
CHAIN's entry and to its BOUND commitment document (§6.2f): the page names the
entry's own type, ``seq`` and ``drawOpenSeq``; it states the committed count and
digest; it holds exactly the committed count of identifiers; and — the point of
the artifact — **the §6.2g digest recomputed here from those identifiers is the
committed one.** The digest the page states is cross-checked and never trusted:
a page that states the committed digest beside identifiers that hash to
something else is a failed recomputation.

**A close's set is sealed (1.14, §6.2h).** A ``draw_digital_close`` is
digested over its members' §6.2l sealed close identifiers, which no artifact
publishes, and §9.7 serves no close's set. So a supported close whose set this
run does not hold is SEALED: owed by nothing, recomputed by nothing, and no
finding of any class. A close's set this run DOES hold — saved in a directory —
is walked and recomputed exactly as a snapshot's, because what a verifier is
handed is checked, never trusted; recomputed, it also carries a PUBLISHER
OBLIGATION note, since §6.2h forbids publishing it. Beside a document at version 2
(1.37) it is FAILED at the first page read, and nothing is recomputed: that document
states no count and no such digest, so a page that does misstates the close. The
walk's own findings are left out, because they quote the page's count.

The outcome is one of five, in the order of questions:

    recomputed   every page obtained and conforming, bound to its entry, and the
                 digest recomputed from the identifiers is the committed one
    failed       INTEGRITY: a page breaks §9.7, names another entry, misstates
                 the commitment, holds another count, or its identifiers digest
                 to something else; or a set is offered for an entry whose type
                 commits none
    incomplete   CAPABILITY: a page ``documentVersion`` this build does not
                 implement, or an entry this build does not support — and, as a
                 NOTE, a committed document C11 could not bind, whose own finding
                 is the one that counts
    unavailable  AVAILABILITY: a page not obtained, a set beyond this verifier's
                 bound, or no committed count and digest to bind it to
    sealed       a supported close whose set this run does not hold (1.14): no
                 finding, and NOT a recomputation — reported apart from every
                 other outcome

**Privacy.** A page carries public entry identifiers and nothing else about an
entry (§6.2j, §9.7), and this module asks for nothing more: no entry id, account,
source, purchase, mail item or instant. Its sentences quote the count, the
digests and at most a position — never an identifier received in a malformed
spelling, which may be any length.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .canonical_json import read_json
from .chain import (
    DRAW_DIGITAL_CLOSE,
    DRAW_SNAPSHOT,
    MAX_SAFE_INTEGER,
    Entry,
    classify_entry,
    describe_unsupported,
)
from .commitment_document import BOUND as DOCUMENT_BOUND
from .commitment_document import FAILED as DOCUMENT_FAILED
from .commitment_document import UNAVAILABLE as DOCUMENT_UNAVAILABLE
from .commitment_document import SealedCloseDocument
from .entry_set import EntrySetError, entry_set_hash
from .hashes import sha256_hex
from .report import (
    AvailabilityError,
    CapabilityError,
    Finding,
    IntegrityError,
    Kind,
    VerifierError,
)

#: SPEC §9.7 — the route, by the entry's ``seq``.
ENTRY_SET_PATH = "/api/transparency/entry-sets/%d"

#: SPEC §9.7 — the page ``documentVersion`` values this build implements. The
#: page's version also fixes the identifier construction its members use
#: (§6.2j): version 1 carries ``scorch:public-entry-id:v1`` identifiers, and a
#: later construction is a later page version, read here as capability.
ENTRY_SET_PAGE_VERSIONS = (1,)

#: SPEC §9.7 — the members of a page at ``documentVersion`` 1. Exactly these.
PAGE_MEMBERS = (
    "documentVersion",
    "commitment",
    "seq",
    "drawOpenSeq",
    "entryCount",
    "entrySetHash",
    "after",
    "limit",
    "entries",
    "nextAfter",
)

#: The entry types that commit an entry set by a §6.2g digest (§6.2h, §6.2i). A
#: set offered for either is walked and bound; a set offered for any other type
#: is a claim the format cannot carry.
ENTRY_SET_COMMITMENTS = (DRAW_DIGITAL_CLOSE, DRAW_SNAPSHOT)

#: §9.7 (1.14) — the types whose set §9.7 PUBLISHES, and so the sets a
#: supported entry owes and this verifier requests. A close's set is sealed
#: (§6.2h): never requested, and owed by nothing.
PUBLISHED_ENTRY_SETS = (DRAW_SNAPSHOT,)
SEALED_ENTRY_SETS = (DRAW_DIGITAL_CLOSE,)
assert set(PUBLISHED_ENTRY_SETS) | set(SEALED_ENTRY_SETS) == set(ENTRY_SET_COMMITMENTS)
assert not set(PUBLISHED_ENTRY_SETS) & set(SEALED_ENTRY_SETS)

#: SPEC §9.7 — the most identifiers one page holds, and so the largest ``limit``
#: a page may state. It is also what this verifier asks for, so a set of n
#: identifiers costs ``max(1, ceil(n / 1000))`` requests.
MAX_PAGE_LIMIT = 1000
REQUEST_LIMIT = MAX_PAGE_LIMIT

#: How much of one page this verifier reads. A full page is about 70 KB; a body
#: beyond this is NOT OBTAINED (§9.7), a fact about this program.
MAX_ENTRY_SET_PAGE_BYTES = 1 << 20

#: The most identifiers this verifier will walk for one set. A page states its
#: set's count before the walk goes past it, so a count above this is refused
#: up front as NOT OBTAINED rather than walked — again a fact about this
#: program, never about the record.
DEFAULT_MAX_ENTRY_SET_MEMBERS = 1_000_000

#: SPEC §6.2j — a public entry identifier, version 1: 64 lowercase hex. ``\Z``
#: and not ``$``, which would also match before a trailing line feed.
PUBLIC_ENTRY_ID_RE = re.compile(r"^[0-9a-f]{64}\Z")
#: SPEC §6.2j — its construction's domain string: 25 bytes of ASCII.
PUBLIC_ENTRY_ID_DOMAIN = b"scorch:public-entry-id:v1"
assert len(PUBLIC_ENTRY_ID_DOMAIN) == 25, "SPEC §6.2j states the identifier domain is 25 bytes"
#: SPEC §6.2l — the sealed close identifier's domain string: 24 bytes of ASCII.
CLOSE_ENTRY_ID_DOMAIN = b"scorch:close-entry-id:v1"
assert len(CLOSE_ENTRY_ID_DOMAIN) == 24, "SPEC §6.2l states the close identifier domain is 24 bytes"

_ENTRY_SET_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
#: A code key handed to :func:`public_entry_id`, or an entry id to :func:`close_entry_id`.
#: ``\Z`` matters most here: ``bytes.fromhex`` skips whitespace, so an id with a
#: trailing line feed that ``$`` let through became the SAME identifier as the
#: canonical id, silently, instead of being refused.
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")

RECOMPUTED = "recomputed"
FAILED = "failed"
INCOMPLETE = "incomplete"
UNAVAILABLE = "unavailable"
SEALED = "sealed"
OUTCOMES = (RECOMPUTED, FAILED, INCOMPLETE, UNAVAILABLE, SEALED)

#: A walk's own state, before it is bound to anything.
COMPLETE = "complete"


class EntrySetPageError(IntegrityError):
    """A §9.7 page, or a walk of them, that breaks §9.7. Always names the page
    and the rule."""


def public_entry_id(code_key: str) -> str:
    """SPEC §6.2j — the public identifier of the entry whose code key is ``code_key``:

        hex(SHA256(utf8("scorch:public-entry-id:v1") || 0x00 || uuid16(code_key)))

    No verifier needs it to recompute a set's digest — the page carries the
    identifiers, and nothing publishes a code key. It is here for the one reader
    who holds a code key: the entrant, recognising their own entry in a list."""
    if not isinstance(code_key, str) or not _UUID_RE.match(code_key):
        raise ValueError("a code key is a UUID in canonical 8-4-4-4-12 form (§6.2j)")
    return sha256_hex(PUBLIC_ENTRY_ID_DOMAIN + b"\x00" + bytes.fromhex(code_key.replace("-", "")))


def close_entry_id(entry_id: str) -> str:
    """SPEC §6.2l (1.14) — the SEALED close identifier of the entry whose id is
    ``entry_id``, the name a close's digest covers:

        hex(SHA256(utf8("scorch:close-entry-id:v1") || 0x00 || uuid16(entry_id)))

    No verdict uses it, and no verifier can: no artifact publishes an entry id, or
    a sealed identifier. It is here so the construction §6.2l states is held to
    its vectors, and for whoever holds a close's members (§6.2h)."""
    if not isinstance(entry_id, str) or not _UUID_RE.match(entry_id):
        raise ValueError("an entry id is a UUID in canonical 8-4-4-4-12 form (§6.2l)")
    return sha256_hex(CLOSE_ENTRY_ID_DOMAIN + b"\x00" + bytes.fromhex(entry_id.replace("-", "")))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _type_name(value: Any) -> str:
    return "null" if value is None else type(value).__name__


@dataclass(frozen=True)
class EntrySetPage:
    """One §9.7 page at documentVersion 1, as received."""

    document_version: int
    commitment: str
    seq: int
    draw_open_seq: int
    entry_count: int
    entry_set_hash: str
    after: Optional[str]
    limit: int
    entries: Tuple[str, ...]
    next_after: Optional[str]

    def header(self) -> Tuple[Any, ...]:
        """What every page of one set states identically (§9.7)."""
        return (
            self.document_version,
            self.commitment,
            self.seq,
            self.draw_open_seq,
            self.entry_count,
            self.entry_set_hash,
        )


def _page_error(where: str, message: str) -> EntrySetPageError:
    return EntrySetPageError("%s: %s (§9.7)" % (where, message), where=where)


def _public_id_or_null(value: Any, member: str, where: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not PUBLIC_ENTRY_ID_RE.match(value):
        raise _page_error(
            where,
            "%s must be null or a public entry identifier — exactly 64 lowercase hexadecimal "
            "characters (§6.2j)" % member,
        )
    return value


def _bounded_int(value: Any, member: str, low: int, high: int, where: str) -> int:
    if not _is_int(value):
        raise _page_error(where, "%s must be an integer, got %s" % (member, _type_name(value)))
    if not low <= value <= high:
        raise _page_error(where, "%s is outside %d <= n <= %d" % (member, low, high))
    return value


def parse_page(raw: bytes, where: str) -> EntrySetPage:
    """SPEC §9.7 — read one page, in its order of questions: a UTF-8 JSON object;
    its frozen ``documentVersion`` and the version gate (capability); then the
    version's members, exactly, and their shapes (integrity).

    The page's bytes are NOT required to be SCJ, and are hashed by nothing: a
    page is not a committed document. What is committed is the set, through its
    digest, and that is recomputed from the identifiers — never from the bytes
    of the page that carried them."""
    try:
        parsed = read_json(raw, limit=None, where=where)  # held to MAX_ENTRY_SET_PAGE_BYTES
    except (UnicodeDecodeError, ValueError):
        raise _page_error(where, "not a UTF-8 JSON document") from None
    if not isinstance(parsed, dict):
        raise _page_error(where, "must be a JSON object, got %s" % _type_name(parsed))

    # -- the frozen envelope, and the version gate ---------------------------
    if "documentVersion" not in parsed:
        raise _page_error(where, "is missing the required member 'documentVersion'")
    version = parsed["documentVersion"]
    if not _is_int(version):
        raise _page_error(where, "documentVersion must be an integer, got %s" % _type_name(version))
    if not 1 <= version <= MAX_SAFE_INTEGER:
        raise _page_error(where, "documentVersion is outside 1 <= n <= 2^53-1")
    if version not in ENTRY_SET_PAGE_VERSIONS:
        raise CapabilityError(
            "%s declares entry-set page documentVersion %d, and this build implements %s. The "
            "page version fixes the shape of the page and the identifier construction of its "
            "members (§6.2j, §9.7), so this program cannot read the set it carries and has no "
            "opinion on it. The record may be perfectly intact."
            % (where, version, ", ".join(str(v) for v in ENTRY_SET_PAGE_VERSIONS)),
            where=where,
        )

    # -- documentVersion 1 ----------------------------------------------------
    missing = [name for name in PAGE_MEMBERS if name not in parsed]
    if missing:
        raise _page_error(
            where,
            "is missing the required member%s %s"
            % ("" if len(missing) == 1 else "s", ", ".join(repr(m) for m in missing)),
        )
    unknown = sorted(set(parsed) - set(PAGE_MEMBERS))
    if unknown:
        raise _page_error(
            where,
            "carries %d member%s documentVersion 1 does not define"
            % (len(unknown), "" if len(unknown) == 1 else "s"),
        )
    commitment = parsed["commitment"]
    if commitment not in ENTRY_SET_COMMITMENTS:
        raise _page_error(
            where,
            "commitment must be 'draw_digital_close' or 'draw_snapshot', the two types that "
            "commit an entry set",
        )
    seq = _bounded_int(parsed["seq"], "seq", 1, MAX_SAFE_INTEGER, where)
    draw_open_seq = _bounded_int(parsed["drawOpenSeq"], "drawOpenSeq", 1, MAX_SAFE_INTEGER, where)
    entry_count = _bounded_int(parsed["entryCount"], "entryCount", 0, MAX_SAFE_INTEGER, where)
    set_hash = parsed["entrySetHash"]
    if not isinstance(set_hash, str) or not _ENTRY_SET_HASH_RE.match(set_hash):
        raise _page_error(
            where, "entrySetHash must be 'sha256:' followed by 64 lowercase hex characters"
        )
    after = _public_id_or_null(parsed["after"], "after", where)
    limit = _bounded_int(parsed["limit"], "limit", 1, MAX_PAGE_LIMIT, where)
    entries = parsed["entries"]
    if not isinstance(entries, list):
        raise _page_error(where, "entries must be an array, got %s" % _type_name(entries))
    for position, identifier in enumerate(entries, start=1):
        if not isinstance(identifier, str) or not PUBLIC_ENTRY_ID_RE.match(identifier):
            # Never quoted: a malformed identifier can be any length.
            raise _page_error(
                where,
                "entries[%d] is not a public entry identifier — exactly 64 lowercase "
                "hexadecimal characters (§6.2j)" % (position - 1),
            )
    next_after = _public_id_or_null(parsed["nextAfter"], "nextAfter", where)
    return EntrySetPage(
        document_version=version,
        commitment=commitment,
        seq=seq,
        draw_open_seq=draw_open_seq,
        entry_count=entry_count,
        entry_set_hash=set_hash,
        after=after,
        limit=limit,
        entries=tuple(entries),
        next_after=next_after,
    )


@dataclass
class EntrySetWalk:
    """The pages of one set, walked — before anything binds them to the chain."""

    seq: int
    origin: str
    #: :data:`COMPLETE`, :data:`FAILED`, :data:`INCOMPLETE` or :data:`UNAVAILABLE`.
    status: str = UNAVAILABLE
    #: The header every page stated (§9.7), from the first page read.
    header: Optional[EntrySetPage] = None
    identifiers: List[str] = field(default_factory=list)
    #: Pages read and parsed, and pages asked for — one more than ``pages`` when
    #: the walk stopped at a page it could not obtain or read.
    pages: int = 0
    requested: int = 0
    findings: List[Finding] = field(default_factory=list)
    #: Of a set saved in a folder: whether the walk read no page and another saved
    #: one does read, and the notes the folder's reader made, among its own
    #: findings, for pages the walk did not reach. Both are for a close whose
    #: document states no count (§9.7, 1.37), and nothing else asks them.
    another_page_reads: bool = False
    unreached: List[Finding] = field(default_factory=list)

    @property
    def page_read(self) -> bool:
        """Whether any page offered was read as one of documentVersion 1."""
        return self.pages > 0 or self.another_page_reads


#: ``get_page(after, page_number) -> (raw bytes, origin)``, or raises a
#: :class:`~verifier.report.VerifierError` when the page was not obtained.
PageSource = Callable[[Optional[str], int], Tuple[bytes, str]]


def walk_entry_set(
    seq: int,
    get_page: PageSource,
    where: str,
    requested_limit: Optional[int] = None,
    max_members: int = DEFAULT_MAX_ENTRY_SET_MEMBERS,
) -> EntrySetWalk:
    """SPEC §9.7 — obtain every page of the set at ``seq``, and hold them to §9.7.

    The first page is asked for with no cursor; each next one with the previous
    page's ``nextAfter``; the walk ends at the page whose ``nextAfter`` is null.
    ``requested_limit`` is the ``limit`` this program asked for (over HTTPS), and
    ``None`` where it asked for none (a directory of pages a person saved).

    Every rule below is asked of every page, and the first that fails ends the
    walk with that one finding — one defect, one problem:

    * the page answers the request: its ``seq`` is the one asked for, its
      ``after`` is the cursor sent, and over HTTPS its ``limit`` is the one asked;
    * it holds at most ``limit`` identifiers;
    * it states the same documentVersion, commitment, seq, drawOpenSeq,
      entryCount and entrySetHash as the first page;
    * each identifier is strictly after the one before it — across pages too —
      in UTF-8 byte order: a repeat is a duplicate, a step back is out of order,
      and so no cursor can loop or regress;
    * the identifiers so far never exceed the stated count;
    * a page with a ``nextAfter`` is FULL — ``limit`` identifiers — and its
      ``nextAfter`` is its last identifier, so an empty page never continues; and
      no page continues once the stated count is reached;
    * at the end, the identifiers number exactly the stated count.

    A page not obtained ends the walk UNAVAILABLE, whatever came before it: the
    set was not obtained, and a prefix of it is not a smaller set."""
    walk = EntrySetWalk(seq=seq, origin=where)
    cursor: Optional[str] = None
    last: Optional[bytes] = None
    page_number = 0

    def fail(finding_kind: str, finding: Finding) -> EntrySetWalk:
        walk.status = finding_kind
        walk.findings.append(finding)
        return walk

    while True:
        page_number += 1
        walk.requested = page_number
        try:
            raw, origin = get_page(cursor, page_number)
        except IntegrityError as exc:
            # §9.5: a 500 with the documented body is the publisher's own integrity state.
            return fail(FAILED, exc.as_finding())
        except CapabilityError as exc:
            return fail(INCOMPLETE, exc.as_finding())
        except VerifierError as exc:
            # A 400 answers a request this program built from a validated cursor
            # and limit (§9.7), so it is a page not obtained — never a usage error
            # by whoever ran this program.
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
                    "page %d of the entry set of entry %d (§9.7) was not obtained, so the set was "
                    "not obtained and its digest was NOT recomputed. %s This is a statement about "
                    "what was obtained, not about the record."
                    % (
                        page_number,
                        seq,
                        "Nothing was published for it, which is what a publisher whose "
                        "publication is shut answers (§9.7)."
                        if page_number == 1
                        else "The pages before it are not a smaller set.",
                    ),
                ),
            )
        if len(raw) > MAX_ENTRY_SET_PAGE_BYTES:
            return fail(
                UNAVAILABLE,
                Finding(
                    Kind.AVAILABILITY,
                    origin,
                    "page %d of the entry set of entry %d is %d bytes, beyond the %d this "
                    "verifier reads of one page (§9.7), so it was not read and the set was not "
                    "obtained. That is a limit of this program and says nothing about the record."
                    % (page_number, seq, len(raw), MAX_ENTRY_SET_PAGE_BYTES),
                ),
            )
        label = "%s (page %d of entry %d's entry set)" % (origin, page_number, seq)
        try:
            page = parse_page(raw, label)
        except CapabilityError as exc:
            return fail(INCOMPLETE, exc.as_finding())
        except EntrySetPageError as exc:
            return fail(FAILED, exc.as_finding())
        walk.pages = page_number

        def broken(message: str) -> EntrySetWalk:
            return fail(FAILED, _page_error(label, message).as_finding())

        # -- the page answers the request ------------------------------------
        if page.seq != seq:
            return broken("it states seq %d, and it was asked for the entry set of entry %d"
                          % (page.seq, seq))
        if page.after != cursor:
            return broken(
                "its after is %s, and the cursor asked for was %s: the page does not answer the "
                "request, so whether it continues the set is unknown — a repeated or restarted "
                "page arrives this way"
                % (page.after or "null", cursor or "null (the first page)")
            )
        if requested_limit is not None and page.limit != requested_limit:
            return broken("it states limit %d, and limit %d was asked for"
                          % (page.limit, requested_limit))
        if len(page.entries) > page.limit:
            return broken("it holds %d identifiers, more than its limit of %d"
                          % (len(page.entries), page.limit))

        # -- one set: every page states the same commitment ------------------
        if walk.header is None:
            walk.header = page
            if page.entry_count > max_members:
                return fail(
                    UNAVAILABLE,
                    Finding(
                        Kind.AVAILABILITY,
                        label,
                        "the entry set of entry %d states %d identifiers, more than the %d this "
                        "verifier walks, so it was not walked and its digest was NOT recomputed. "
                        "That is a limit of this program and says nothing about the record."
                        % (seq, page.entry_count, max_members),
                    ),
                )
        elif page.header() != walk.header.header():
            changed = [
                name
                for name, mine, first in zip(
                    ("documentVersion", "commitment", "seq", "drawOpenSeq", "entryCount",
                     "entrySetHash"),
                    page.header(),
                    walk.header.header(),
                )
                if mine != first
            ]
            return broken(
                "it states a different %s from page 1 of the same set: one set has one "
                "commitment, and a walk whose pages disagree about it is not one set"
                % " and ".join(changed)
            )

        # -- strictly ascending, across every page ---------------------------
        for identifier in page.entries:
            position = len(walk.identifiers) + 1
            data = identifier.encode("utf-8")
            if last is not None and not last < data:
                return broken(
                    "identifier %d of the set is %s identifier %d in UTF-8 byte order; §6.2g "
                    "rules 2 and 3 require every identifier strictly after the one before it, "
                    "across pages"
                    % (position, "the same as" if last == data else "before", position - 1)
                )
            last = data
            walk.identifiers.append(identifier)
            if len(walk.identifiers) > walk.header.entry_count:
                return broken(
                    "the set's pages hold more identifiers than the entryCount %d they state"
                    % walk.header.entry_count
                )

        # -- the cursor ------------------------------------------------------
        if page.next_after is None:
            break
        if len(page.entries) != page.limit:
            return broken(
                "it names a next page and holds %d identifiers, not its limit of %d: a page "
                "with a continuation is full, so an empty or short page never continues"
                % (len(page.entries), page.limit)
            )
        if page.next_after != page.entries[-1]:
            return broken("its nextAfter is not its own last identifier")
        if len(walk.identifiers) >= walk.header.entry_count:
            return broken(
                "it names a next page after %d identifiers, and the set states entryCount %d: "
                "more identifiers than the stated count would follow"
                % (len(walk.identifiers), walk.header.entry_count)
            )
        cursor = page.next_after

    if len(walk.identifiers) != walk.header.entry_count:
        return fail(
            FAILED,
            _page_error(
                "%s (entry %d's entry set)" % (where, seq),
                "the last page ends the set after %d identifiers, and every page states "
                "entryCount %d: the published set is not the stated one"
                % (len(walk.identifiers), walk.header.entry_count),
            ).as_finding(),
        )
    walk.status = COMPLETE
    return walk


@dataclass
class EntrySetResult:
    seq: int
    outcome: str
    findings: List[Finding] = field(default_factory=list)
    #: The digest recomputed from the identifiers, when it was.
    recomputed: Optional[str] = None
    identifiers: int = 0


def states_no_count(commitment: Any) -> bool:
    """Whether ``commitment``, C11's result, is a bound close at documentVersion 2
    (§6.2h, 1.37). Of such a close nothing may be said of how many entries it holds
    (§6.2y), and what a page offered for it says is no exception."""
    return (
        commitment is not None
        and commitment.outcome == DOCUMENT_BOUND
        and isinstance(commitment.document, SealedCloseDocument)
    )


def verify_entry_set(
    entry: Entry,
    walk: Optional[EntrySetWalk],
    commitment: Any,
    where: str,
) -> EntrySetResult:
    """SPEC §9.7 — bind a walk to ``entry``, a SUPPORTED close or snapshot, and
    to ``commitment``, C11's result for that entry's committed document; and
    recompute the digest. With no walk, a close is SEALED (1.14) and a snapshot
    is not obtained.

    The order of questions: was the set obtained (availability), could its pages
    be read (capability), do they conform (integrity, the walk's own findings);
    do they name THIS entry; is there a committed count and digest to hold them
    to — the document bound by C11, and nothing the page says; do they state it;
    is the count the committed one; and is the digest recomputed from the
    identifiers the committed one."""
    seq = entry.seq
    result = EntrySetResult(seq=seq, outcome=UNAVAILABLE)
    if walk is None and entry.entry_type in SEALED_ENTRY_SETS:
        # §6.2h, §9.7 (1.14): a close's members are sealed and published
        # nowhere, so the absence of its set is the contract — never
        # availability, never a recomputation. What the close commits is its
        # document, and C11 alone says whether that bound.
        result.outcome = SEALED
        bound = commitment is not None and commitment.outcome == DOCUMENT_BOUND
        result.findings.append(
            Finding(
                Kind.NOTE,
                where,
                "entry %d is a draw_digital_close, and its members are SEALED (§6.2h): its digest "
                "is over identifiers no artifact publishes, and §9.7 serves no close's set, so "
                "none was requested and its digest was NOT recomputed — by this verifier or by "
                "anyone outside. Not a finding. %s"
                % (
                    seq,
                    "Its committed document bound (C11), at documentVersion 2: it states one "
                    "digest and no count, and was checked for form, and for nothing more."
                    if states_no_count(commitment)
                    else "Its committed document bound (C11), so what the close commits — a count and "
                    "a digest, unrestated — was checked for form and §6.2g's empty-set rule, and "
                    "for nothing more."
                    if bound
                    else "Its committed document did not bind (C11), and C11's finding is the one "
                    "that counts.",
                ),
            )
        )
        return result
    if walk is None:
        result.findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "entry %d is a %s, and its entry set (§9.7) was not available to this run, so "
                "its digest was NOT recomputed. This is a statement about what was obtained, "
                "not about the record." % (seq, entry.entry_type),
            )
        )
        return result
    if states_no_count(commitment) and not walk.page_read and walk.status == FAILED:
        # A malformed page keeps its class. What is wrong with it is not said: that can
        # be a position in its list, and so a number of identifiers (§6.2y).
        result.outcome = FAILED
        result.findings.append(
            Finding(
                Kind.INTEGRITY,
                walk.origin,
                "a page of an entry set was offered for entry %d, and it is malformed: it has not "
                "§9.7's members in their shapes" % seq,
            )
        )
        return result
    if states_no_count(commitment) and walk.page_read:
        # §9.7 (1.37): one page is enough, whether or not the rest was obtained, and none of
        # the walk's questions are asked. So what the walk found is left out: it quotes counts.
        result.outcome = FAILED
        result.findings.append(
            Finding(
                Kind.INTEGRITY,
                walk.origin,
                "a page of an entry set was offered for entry %d. It states an entryCount and an "
                "entrySetHash, and the entry's committed document, at documentVersion 2, states "
                "neither: the page misstates the commitment it claims to publish (§9.7). Nothing "
                "was recomputed" % seq,
            )
        )
        return result
    result.findings.extend(walk.findings)
    if walk.status != COMPLETE:
        result.outcome = walk.status
        return result
    page = walk.header
    result.identifiers = len(walk.identifiers)

    def failed(message: str) -> EntrySetResult:
        result.outcome = FAILED
        result.findings.append(Finding(Kind.INTEGRITY, walk.origin, message))
        return result

    # -- the pages name this entry --------------------------------------------
    if page.commitment != entry.entry_type:
        return failed(
            "the entry set published for entry %d names a %s, and the chain's entry %d is a %s: "
            "a close's set and a snapshot's are different facts (§6.2h, §6.2i, §9.7)"
            % (seq, page.commitment, seq, entry.entry_type)
        )
    if page.draw_open_seq != entry.draw_open_seq:
        return failed(
            "the entry set published for entry %d names the open at seq %d, and the entry's own "
            "drawOpenSeq is %d (§9.7)" % (seq, page.draw_open_seq, entry.draw_open_seq)
        )

    # -- a committed count and digest to hold it to ---------------------------
    outcome = None if commitment is None else commitment.outcome
    if outcome != DOCUMENT_BOUND:
        if outcome is None or outcome == DOCUMENT_UNAVAILABLE:
            result.outcome = UNAVAILABLE
            result.findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    walk.origin,
                    "the %d identifiers published for entry %d were obtained, and the entry's "
                    "committed document was not (C11), so there is no committed count or "
                    "digest to hold them to and the digest was NOT recomputed against anything "
                    "the chain commits. The count and digest the pages state are the "
                    "publisher's words, not its commitment." % (len(walk.identifiers), seq),
                )
            )
            return result
        result.outcome = INCOMPLETE
        result.findings.append(
            Finding(
                Kind.NOTE,
                walk.origin,
                "the entry set published for entry %d was not held to a commitment: the "
                "entry's committed document %s, and C11's finding is the one that counts. "
                "Nothing here was compared."
                % (
                    seq,
                    "did not bind" if outcome == DOCUMENT_FAILED
                    else "is in a documentVersion this build does not read",
                ),
            )
        )
        return result
    document = commitment.document

    # -- the pages state the commitment, and hold its count --------------------
    if page.entry_count != document.entry_count or page.entry_set_hash != document.entry_set_hash:
        return failed(
            "the entry set published for entry %d states entryCount %d and entrySetHash %s, and "
            "the entry's committed document states %d and %s: the pages misstate the commitment "
            "they claim to publish (§9.7)"
            % (seq, page.entry_count, page.entry_set_hash, document.entry_count,
               document.entry_set_hash)
        )
    if len(walk.identifiers) != document.entry_count:  # pragma: no cover - the walk enforced it
        return failed(
            "the entry set published for entry %d holds %d identifiers, and the entry committed "
            "%d" % (seq, len(walk.identifiers), document.entry_count)
        )

    # -- the digest, recomputed from the identifiers ---------------------------
    try:
        recomputed = entry_set_hash(entry.entry_type, entry.draw_open_seq, walk.identifiers)
    except EntrySetError as exc:  # pragma: no cover - the walk enforced every rule
        return failed("the entry set published for entry %d has no digest: %s" % (seq, exc))
    result.recomputed = recomputed
    if recomputed != document.entry_set_hash:
        return failed(
            "the %d identifiers published as entry %d's %s set digest to %s by §6.2g, and the "
            "entry committed %s. The published list is not the committed set, whatever digest "
            "its pages state."
            % (len(walk.identifiers), seq, entry.entry_type, recomputed, document.entry_set_hash)
        )

    result.outcome = RECOMPUTED
    if entry.entry_type in SEALED_ENTRY_SETS:
        result.findings.append(
            Finding(
                Kind.NOTE,
                walk.origin,
                "PUBLISHER OBLIGATION: the members of entry %d, a draw_digital_close, were "
                "published — %d identifier%s that recompute to its committed digest. §6.2h seals a "
                "close's members, and the publisher's own rule forbids publishing them, "
                "because beside the snapshot's set they can name an entry's route or its "
                "cancellation. The arithmetic holds, so this is not an integrity failure and is not "
                "reported as one (§9.7)."
                % (seq, len(walk.identifiers), "" if len(walk.identifiers) == 1 else "s"),
            )
        )
    result.findings.append(
        Finding(
            Kind.NOTE,
            walk.origin,
            "entry %d's entry set was obtained whole — %d %sidentifier%s over %d "
            "page%s — and §6.2g's digest RECOMPUTED from them is the committed %s. The published "
            "list is exactly the committed set. Nothing here shows the set's membership was "
            "right: which entries were live, digital or mail-in, complete or eligible is the "
            "publisher's classification, and an identifier says nothing of whose entry it is "
            "(§6.2j, §11.14)."
            % (
                seq,
                len(walk.identifiers),
                "" if entry.entry_type in SEALED_ENTRY_SETS else "public entry ",
                "" if len(walk.identifiers) == 1 else "s",
                walk.pages,
                "" if walk.pages == 1 else "s",
                recomputed,
            ),
        )
    )
    return result


def verify_stray_entry_set(seq: int, chain_entry: Optional[Entry], where: str) -> EntrySetResult:
    """An entry set offered for a seq whose chain entry does NOT owe one this
    build can check: none in the run, an entry this build does not support or
    refused, or a supported entry whose type commits no entry set. The pages'
    contents are not about anything until a close or a snapshot is behind them,
    so nothing in them is compared."""
    result = EntrySetResult(seq=seq, outcome=UNAVAILABLE)
    if chain_entry is None:
        result.findings.append(
            Finding(
                Kind.AVAILABILITY,
                where,
                "an entry set was offered for seq %d and the run carries no entry at that seq, so "
                "it could not be bound to anything." % seq,
            )
        )
        return result
    verdict = classify_entry(chain_entry)
    if verdict.unsupported:
        result.outcome = INCOMPLETE
        result.findings.append(
            Finding(
                Kind.CAPABILITY,
                where,
                "an entry set was offered for seq %d, which is %s and which this build does not "
                "implement, so nothing was compared."
                % (seq, describe_unsupported(chain_entry)),
            )
        )
        return result
    if not verdict.supported:
        result.outcome = INCOMPLETE
        result.findings.append(
            Finding(
                Kind.NOTE,
                where,
                "an entry set was offered for seq %d, whose chain element was refused as "
                "malformed; nothing was compared. The chain's own finding is the integrity one."
                % seq,
            )
        )
        return result
    result.outcome = FAILED
    result.findings.append(
        Finding(
            Kind.INTEGRITY,
            where,
            "an entry set was offered for seq %d, which is a %s: that type commits no entry set, "
            "and §9.7 answers 404 for it. A list offered as its set is a claim the format cannot "
            "carry." % (seq, chain_entry.entry_type),
        )
    )
    return result
