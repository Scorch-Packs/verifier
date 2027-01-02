"""SPEC §9 — obtaining the artifacts, from a directory or over HTTPS.

Two things here are worth a reader's attention.

**The status table of §9.5 is a taxonomy, not a list of errors.** ``503`` is a
statement about a database and not about the ledger; ``501`` says the record is
intact and this endpoint will not build a proof for it; only ``500`` is the
integrity state. Collapsing them into "the log is broken" is forbidden, so the
mapping is written out once, here, and every caller inherits it.

**The spec does not define a directory layout.** §9 defines URLs. So the
directory loader classifies a file by the shape of its contents rather than by
its name — the §9.1 single entries document in **either** shape it was served
in, a document with ``leaves``, a document with ``auditPath``, a bundle with
``anchors`` — and reports anything it could not place instead of ignoring it. A
name-based loader would silently skip an artifact that had been renamed, and
silently skipping artifacts is how a verifier ends up printing a green tick over
an empty input set. **The paged artifacts are the exception, by name**: a page
of §9.1's walk (1.16) and of §9.7's are each one step of a walk, and which step
is something only the order it was fetched in can say — so they are read as
``entries-<page>.json`` and ``entry-set-<seq>-<page>.json``, and a page found
under another name is listed and not walked.

**§9.1's run is walked, not fetched (1.16).** Over HTTPS the first request is
the URL 1.15 asked; a page in answer begins a walk of pages under the head it
pins (``entries_pages``), and the single document in answer is read whole, as
1.15 read it. A walk that does not reach its head obtains no run at all.

Classifying by shape has one failure mode worth naming, because this module hit
it: a shape the classifier does not know is indistinguishable from a file that
is not an artifact. When §9.1's envelope arrived, ``_looks_like_entries`` still
demanded a bare array, so the conforming document was filed under "not
recognisable as any artifact" and the run reported no entries document at all.
The classifier is therefore written against the specification's shapes rather
than against the shapes this program happens to have met.
"""

from __future__ import annotations

import http.client
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .canonical_json import (
    MAX_SAFE_INTEGER,
    MAX_VALUES_OF_THE_LARGEST,
    DocumentNotRead,
    read_json,
    require_few_values,
)
from .chain import (
    CARD_ISSUANCE,
    ENTRIES_FORMAT_VERSION,
    EntriesRun,
    commits_document,
    leafless_type,
    leaf_format_for,
)
from .commitment_document import MAX_COMMITMENT_DOCUMENT_BYTES
from .display import shown, shown_path
from .entries_pages import (
    COMPLETE as WALK_COMPLETE,
    DEFAULT_MAX_CHAIN_ENTRIES,
    DEFAULT_PAGE_LIMIT,
    MAX_ENTRIES_PAGE_BYTES,
    MAX_PAGE_LIMIT as MAX_ENTRIES_PAGE_LIMIT,
    SINGLE_DOCUMENT,
    EntriesWalk,
    declares_page,
    walk_entries,
)
from .entry_set_pages import (
    DEFAULT_MAX_ENTRY_SET_MEMBERS,
    ENTRY_SET_PATH,
    MAX_ENTRY_SET_PAGE_BYTES,
    PUBLISHED_ENTRY_SETS,
    REQUEST_LIMIT,
    EntrySetWalk,
    parse_page,
    walk_entry_set,
)
from .pull_rates import (
    MAX_PULL_RATES_BYTES,
    NOT_GIVEN,
    NOT_PUBLISHED,
    PULL_RATES_FILE,
    PULL_RATES_PATH,
    UNAVAILABLE,
)
from .report import (
    CARD_FILES_IN,
    SPEC_VERSION,
    AvailabilityError,
    CapabilityError,
    Finding,
    IntegrityError,
    Kind,
    UsageError,
    VerifierError,
)

#: Sent to Scorch's origin on every request, so a stale version here is a
#: false statement transmitted to the publisher. Interpolated for that reason.
USER_AGENT = "scorch-transparency-verifier/1 (SPEC %s)" % SPEC_VERSION
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
#: How many entries' leaf sets and anchor bundles a run fetches unless told otherwise.
#: Past it the run is INCOMPLETE, so it is far beyond the log: at 50, the default until
#: 2026-12-31, a run of the live log would have ended INCOMPLETE a day after it was
#: measured, at 40 entries and at least thirteen more a day.
DEFAULT_MAX_LEAF_SETS = 10_000

ENTRIES_PATH = "/api/transparency/entries"
LEAF_SET_PATH = "/api/transparency/leaf-sets/%d"
PROOF_PATH = "/api/transparency/proof"
ANCHORS_PATH = "/api/transparency/anchors/%d"
#: SPEC §9.6 — the committed document of an entry whose 32-byte slot is a
#: document digest (§6.2f), byte for byte.
COMMITMENT_PATH = "/api/transparency/commitments/%d"

#: How a commitment document saved to a directory says which entry it belongs
#: to. **Not in the spec, and named rather than shaped for a reason the shape
#: loader cannot meet:** a commitment document carries no ``seq`` of its own —
#: §9.6 addresses it by the URL — and its bytes may not even parse, which is
#: exactly the case its digest exists to catch. So the seq comes from the file
#: name, as the ETag comes from a sidecar (:func:`_sidecar_digest`).
#: ``\Z``, as every pattern in this package; a listed name already
#: ends ``.json``, so a trailing line feed could not reach either name pattern.
COMMITMENT_FILE_RE = re.compile(r"^commitment-([1-9][0-9]{0,15})\.json\Z")

#: How one page of an entry set (§9.7) saved to a directory says which set and
#: which page it is: ``entry-set-<seq>-<page>.json``, page 1 first. **Not in the
#: spec**, and named for the reason a commitment document is: the walk asks for
#: page N+1 by page N's cursor, and a saved page answers that request only if the
#: order it was fetched in survives — which a name keeps and a shape does not.
ENTRY_SET_FILE_RE = re.compile(r"^entry-set-([1-9][0-9]{0,15})-([1-9][0-9]{0,8})\.json\Z")

#: How one page of §9.1's walk saved to a directory says which page it is:
#: ``entries-<page>.json``, page 1 first. **Not in the spec**, and named for the
#: reason an entry-set page is: the walk asks for page N+1 by page N's cursor, and
#: a saved page answers that request only if the order it was fetched in
#: survives. ``entries.json`` — the single document's usual name — is not one.
ENTRIES_PAGE_FILE_RE = re.compile(r"^entries-([1-9][0-9]{0,8})\.json\Z")

#: SPEC §6.2s and §6.2q (1.23) — a card metadata object the operator states is the
#: metadata of the card issued at ``seq``. §2.2 makes that pairing the operator's
#: statement — no published artifact pairs an object with a card — and a file
#: held locally carries no ``seq``, so the file name says it, as
#: ``commitment-<seq>.json`` does for a committed document (§9.6). The object is
#: also C6's, hashed like any other supplied object.
CARD_METADATA_FILE_RE = re.compile(r"^metadata-([1-9][0-9]{0,15})\.json\Z")

#: SPEC §6.2s (1.23) — supply evidence names its own entry, so nothing depends on
#: its file name; §13.28's fixtures use ``supply-evidence-<label>.json``, and a
#: file so named is read as evidence even when it is not JSON, so that a broken
#: one is reported malformed rather than listed as unrecognised. Any other JSON
#: object carrying ``supplyEvidenceFormatVersion`` is evidence too.
SUPPLY_EVIDENCE_FILE_RE = re.compile(r"^supply-evidence-[^/\\]*\.json\Z")

#: SPEC §10.5 (1.24) — a drand Quicknet beacon record held locally. It states its
#: own round, so nothing is read from its file name; §13.29's fixtures use
#: ``beacon-<round>.json``, and a file so named is read as a beacon record even
#: when it is not JSON, so that a broken one is reported malformed rather than
#: listed as unrecognised. A record is not Scorch's and is fetched from nowhere
#: by this program.
BEACON_FILE_RE = re.compile(r"^beacon-[^/\\]*\.json\Z")


@dataclass
class LoadedDocument:
    #: Where it came from, for a sentence: :func:`~verifier.display.shown_path` of a
    #: file's path, or a URL. Never opened.
    origin: str
    raw: bytes
    parsed: Any = None
    etag: Optional[str] = None
    #: The entry this document belongs to, where the document itself does not
    #: say: a commitment document (§9.6), whose seq is its URL's or its name's.
    seq: Optional[int] = None


class UnkeptDocument(LoadedDocument):
    """A document whose bytes are kept and whose :attr:`parsed` is read from them each time
    it is asked for. A run may hold a leaf set, a bundle and proofs for every entry, and
    what is parsed of each can be twenty times its bytes. The bytes were read
    once, and held to §9.8's bounds, before one of these is made.

    Reading them again can fail only where a program that calls this one leaves Python's parser
    less room than §9.8's levels need; every reader of :attr:`parsed` catches that
    (:class:`~verifier.canonical_json.DocumentNotRead`)."""

    @property
    def parsed(self) -> Any:
        return read_json(self.raw, limit=MAX_VALUES_OF_THE_LARGEST, where=self.origin)

    @parsed.setter
    def parsed(self, _value: Any) -> None:
        pass


@dataclass
class ArtifactSet:
    """Everything the verifier was given, however it was obtained."""

    description: str = ""
    entries: Optional[LoadedDocument] = None
    leaf_sets: List[LoadedDocument] = field(default_factory=list)
    proofs: List[LoadedDocument] = field(default_factory=list)
    bundles: List[LoadedDocument] = field(default_factory=list)
    metadata_objects: List[LoadedDocument] = field(default_factory=list)
    holder_disclosures: List[LoadedDocument] = field(default_factory=list)
    #: SPEC §9.6 — commitment documents, each carrying the ``seq`` it was
    #: obtained for, raw and unparsed: what they mean is decided by their digest
    #: against the chain, never by their contents first.
    commitments: List[LoadedDocument] = field(default_factory=list)
    #: The seqs whose commitment document was sought and NOT obtained, and why.
    #: The why is already a finding in :attr:`findings`; this keeps the binding
    #: step from reporting the same absence a second time.
    commitments_unobtained: Dict[int, str] = field(default_factory=dict)
    #: SPEC §6.2s (1.23) — supply evidence documents, raw: each names its own entry.
    supply_evidence: List[LoadedDocument] = field(default_factory=list)
    #: SPEC §6.2s question 10 (1.23) — metadata objects the operator states are the
    #: card issued at a ``seq``, by that ``seq``.
    card_metadata: Dict[int, LoadedDocument] = field(default_factory=dict)
    #: SPEC §9.7 — the entry sets walked, by the ``seq`` they were sought for.
    #: Each walk carries its own findings, reported when it is bound to the
    #: chain — never here as well.
    entry_sets: Dict[int, EntrySetWalk] = field(default_factory=dict)
    #: SPEC §10.5 (1.24) — beacon records, raw: each states its own round.
    beacons: List[LoadedDocument] = field(default_factory=list)
    #: What the reader's own card files are called (``--card``), leaf sets and supply
    #: evidence: the ones whose answer a report repeats beside its verdict.
    card_files: List[str] = field(default_factory=list)
    #: SPEC §9.9 (1.34) — the numbers behind the pull rates, raw, or else what became of
    #: them and what says so. **Apart from** :attr:`findings`: the document is no part of the
    #: log, and what is wrong with it must not reach a question asked of the run (§6.2v).
    pull_rates: Optional[LoadedDocument] = None
    pull_rates_absent: str = NOT_GIVEN
    pull_rates_error: Optional[VerifierError] = None
    pull_rates_findings: List[Finding] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not (
            self.entries
            or self.leaf_sets
            or self.proofs
            or self.bundles
            or self.metadata_objects
            or self.holder_disclosures
            or self.commitments
            or self.entry_sets
            or self.supply_evidence
            or self.beacons
            or self.pull_rates
        )


# ---------------------------------------------------------------------------
# SPEC §9.5 — failure responses
# ---------------------------------------------------------------------------


#: How much of an error body to read before deciding what it is. The documented
#: shape is one sentence; anything past this is not it.
MAX_ERROR_BODY_BYTES = 64 * 1024


def _carries_the_documented_error_body(body: bytes) -> bool:
    """Is this the ``{"error": "<sentence>"}`` shape §9.5 requires?

    Deliberately narrow. Anything that is not a JSON object carrying a non-empty
    string ``error`` — an HTML error page, an empty body, a proxy's own JSON —
    is not Scorch speaking, and the caller must not read it as Scorch speaking.
    """
    if not body:
        return False
    try:
        parsed = read_json(body, limit=None)  # held to MAX_ERROR_BODY_BYTES
    except (DocumentNotRead, ValueError):  # UnicodeDecodeError is a ValueError
        return False
    return (
        isinstance(parsed, dict)
        and isinstance(parsed.get("error"), str)
        and parsed["error"] != ""
    )


def classify_status(status: int, url: str, body: bytes = b""):
    """Return the error this HTTP status means. Never a generic failure.

    ``body`` matters for exactly one status — see the 500 branch. It defaults to
    empty so a caller that has not read the body gets the cautious answer rather
    than the accusatory one. The address is named as any path is (:func:`shown_path`).
    """
    url = shown_path(url)
    if status == 503:
        return AvailabilityError(
            "503 from %s: Scorch could not read its own records just now. This is a "
            "statement about a database, not about the ledger." % url,
            where=url,
        )
    if status == 501:
        return CapabilityError(
            "501 from %s: the stored document is in a format version this endpoint no "
            "longer builds proofs for. The record is intact." % url,
            where=url,
        )
    if status == 500:
        # SPEC §9.5, added in 1.1: a 500 is Scorch's integrity state ONLY when it
        # carries the documented {"error": "..."} body. HTTP 500 is also the
        # default status of an unhandled exception, a proxy fault, a CDN error
        # page and a misconfigured origin, none of which is a statement about the
        # ledger — and treating an undecorated one as the strongest accusation
        # this program can make is §0.3's inversion arriving from the outside.
        # A Cloudflare error page must not make us call an untouched log tampered.
        if _carries_the_documented_error_body(body):
            return IntegrityError(
                "500 from %s: Scorch read the record and will not stand behind an answer "
                "built from it. This is the integrity state." % url,
                where=url,
            )
        return AvailabilityError(
            "500 from %s with no transparency error body. A bare 500 is what an unhandled "
            "exception, a proxy fault or a CDN error page also returns, so this is reported "
            "as not-obtained rather than as a fault in the record. It says nothing about "
            "the ledger." % url,
            where=url,
        )
    if status == 404:
        error = AvailabilityError(
            "404 from %s: no such entry, or no published document at that address." % url,
            where=url,
        )
        # The one status a caller asks again about (§9.2, 1.19): a card_issuance's
        # leaf set answered 404 is sealed issuance evidence, not a missing document.
        error.status = 404  # type: ignore[attr-defined]
        return error
    if status == 400:
        return UsageError("400 from %s: the request was malformed." % url, where=url)
    return AvailabilityError("HTTP %d from %s" % (status, url), where=url)


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that would leave HTTPS.

    §9 says the artifacts are served over HTTPS. A verifier that followed a
    redirect down to plain HTTP would be checking a document an attacker on the
    path could have written, and would then report it as verified.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlparse(newurl).scheme != "https":
            raise AvailabilityError(
                "refused a redirect from %s to %s: that leaves HTTPS"
                % (shown_path(req.full_url), shown(newurl)),
                where=shown_path(req.full_url),
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler())


# ---------------------------------------------------------------------------
# Asking again
# ---------------------------------------------------------------------------
#
# What stands in front of the publisher's site answers some requests of a program
# with a check meant for a browser: a 403 that is not the publisher's, asks to be
# asked again, and passes the same request a moment later. Taken for a final answer,
# one of them leaves the whole run INCOMPLETE. So a refusal that says it is temporary
# is waited out and asked again: the same request, unchanged, a bounded number of
# times. This never answers the check or pretends to be a browser. A document obtained
# at the second time of asking is hashed like any other, and one never obtained is
# availability, as it was.

#: The statuses that can say "not now". Only these are ever asked again: a 400, 404,
#: 500 or 501 is an answer (§9.5).
_TEMPORARY = (403, 429, 503)
#: How many times one address is asked, the first time included. On 2026-12-30 about one
#: request in four was refused, whatever came before it. At that rate five asks would leave
#: one address in 800 unread, and a run of a few hundred INCOMPLETE; ten, one in 600,000.
MAX_ASKS = 10
#: The wait when a refusal names none this program reads, in seconds, and the first wait
#: after a robot check, which passed the same request a second later. It asks for thirty;
#: refused again, it gets them. Either is far slower than a run nobody refuses.
DEFAULT_WAIT = 5
#: The longest single wait. An origin that asks for a longer one is not asked again.
LONGEST_WAIT = 60
#: How long a run waits for an origin that gives it nothing. Past it, an address is asked once.
MAX_WAITING = 900
#: What each document obtained gives back of that, so that a run getting somewhere is not
#: stopped by how long the log is, and one getting nowhere is.
GIVEN_BACK = 10

#: Replaced by the tests, which wait for nothing.
_sleep = time.sleep


class _Waiting:
    """What one run has spent waiting, less what the documents it obtained gave back.
    :func:`load_from_https` starts it again."""

    def __init__(self) -> None:
        self.spent = 0


_WAITING = _Waiting()


def _is_browser_check(status: int, headers: Dict[str, str]) -> bool:
    """A check meant for a browser, sent by what stands in front of the publisher."""
    return status in _TEMPORARY and headers.get("x-vercel-mitigated", "") == "challenge"


def _wait_before_asking_again(
    status: int, headers: Dict[str, str], asks: int
) -> Optional[int]:
    """Seconds to wait before the same request is made again, or None: do not ask again.

    A 403 or 503 is asked again only if it says it is temporary; a 429 always says so.
    ``asks`` is how many times this address has been asked.
    """
    if status not in _TEMPORARY:
        return None
    asked = headers.get("retry-after", "").strip()
    if re.match(r"[0-9]{1,9}\Z", asked):
        wait = max(1, int(asked))
        if wait > LONGEST_WAIT:
            return None
        if asks == 1 and _is_browser_check(status, headers):
            return min(wait, DEFAULT_WAIT)
        return wait
    if asked or status == 429 or _is_browser_check(status, headers):
        return DEFAULT_WAIT  # a date, or nothing: this program's own wait
    return None


def http_get(
    url: str, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = DEFAULT_MAX_BYTES
) -> Tuple[bytes, Dict[str, str]]:
    """The body and headers of a ``200``, or the error §9.5 makes of anything else.

    A refusal that says it is temporary is waited out and asked again (above).
    """
    asks = 0
    while True:
        asks += 1
        try:
            answer = _ask_once(url, timeout, max_bytes)
            _WAITING.spent = max(0, _WAITING.spent - GIVEN_BACK)
            return answer
        except _Refused as refused:
            wait = _wait_before_asking_again(refused.status, refused.headers, asks)
            if wait is None or asks >= MAX_ASKS or _WAITING.spent + wait > MAX_WAITING:
                raise _what_a_refusal_means(refused, url, asks) from refused.__cause__
            # On stderr, never in the report: it is about this minute, not about the record.
            print(
                "%s answered HTTP %d, not now; asking again in %d s"
                % (shown_path(url), refused.status, wait),
                file=sys.stderr,
            )
        _WAITING.spent += wait
        _sleep(wait)


class _Refused(Exception):
    """An HTTP status that is not a success, before anyone has said what it means."""

    def __init__(self, status: int, headers: Dict[str, str], body: bytes) -> None:
        super().__init__(status)
        self.status = status
        self.headers = headers
        self.body = body


def _what_a_refusal_means(refused: _Refused, url: str, asks: int):
    if _is_browser_check(refused.status, refused.headers):
        named = shown_path(url)
        return AvailabilityError(
            "HTTP %d from %s, asked %d time(s): a check for robots answered in place of the "
            "publisher, and no document was obtained. This is a statement about a website's "
            "front door, not about the ledger. Running this again later, or from another "
            "network, may obtain it." % (refused.status, named, asks),
            where=named,
        )
    return classify_status(refused.status, url, refused.body)


def _ask_once(url: str, timeout: float, max_bytes: int) -> Tuple[bytes, Dict[str, str]]:
    # What a sentence calls the address; ``url`` itself is only ever requested.
    named = shown_path(url)
    if urllib.parse.urlparse(url).scheme != "https":
        raise UsageError("refusing to fetch a non-HTTPS URL: %s" % named, where=named)
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise AvailabilityError(
                    "%s returned more than %d bytes; refusing to read further"
                    % (named, max_bytes),
                    where=named,
                )
            headers = {key.lower(): value for key, value in response.headers.items()}
            return raw, headers
    except urllib.error.HTTPError as exc:
        # The body decides whether a 500 is Scorch's integrity state or somebody
        # else's error page (§9.5). Read it defensively and cap it: an origin
        # that is misbehaving is exactly the one that might hand back something
        # enormous, and a verifier that allocates whatever it is sent is a
        # verifier a hostile mirror can exhaust.
        try:
            body = exc.read(MAX_ERROR_BODY_BYTES)
        except Exception:  # noqa: BLE001 — an unreadable body is simply no body
            body = b""
        refusal = {key.lower(): value for key, value in (exc.headers or {}).items()}
        raise _Refused(exc.code, refusal, body) from exc
    except urllib.error.URLError as exc:
        raise AvailabilityError(
            "could not reach %s: %s. This is a statement about a network, not about the "
            "ledger." % (named, shown(str(exc.reason))),
            where=named,
        ) from exc
    except (TimeoutError, OSError) as exc:
        raise AvailabilityError(
            "could not read %s: %s" % (named, shown(str(exc))), where=named
        ) from exc
    except (http.client.HTTPException, ValueError) as exc:
        # An answer that is not HTTP — a status line that is none, a chunk length
        # that is no number, a redirect to an address that is no URL. ``http.client``
        # and ``urllib`` raise these outside OSError, so they left the run as a
        # traceback, or were taken by a caller for a document that is not JSON. No
        # document was obtained: §9.5's availability, whatever the origin sent.
        raise AvailabilityError(
            "could not read %s: what answered is not HTTP this program reads (%s). This is a "
            "statement about a server, not about the ledger." % (named, shown(str(exc))),
            where=named,
        ) from exc


def parse_etag(headers: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    """Return (digest hex or None, note or None) for the §9.2 ETag.

    §9.2 makes the ETag the **strong** digest of the document. A weak validator
    (``W/"..."``) is not a digest of anything, so it is reported rather than
    stripped down to something that looks like one.
    """
    etag = headers.get("etag")
    if etag is None:
        return None, None
    value = etag.strip()
    if value.startswith("W/"):
        return None, "the ETag is a weak validator (%s); §9.2 specifies a strong digest" % shown(value)
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1], None
    return None, "the ETag %s is not a quoted digest as §9.2 describes" % shown(value)


# ---------------------------------------------------------------------------
# Loading from a directory
# ---------------------------------------------------------------------------


#: What identifies an element of the legacy bare array as a chain entry. The
#: envelope's own position members (§0.4) and not ``merkleRoot``, which this
#: test required until 1.7: ``merkleRoot`` is not envelope — a later format MAY
#: change everything beyond the five — so a bare array carrying an honest entry
#: of such a format would not have been recognised as the entries document.
_ENTRY_IDENTITY = {"seq", "entryHash"}


def _entry_shaped(elements: Any) -> bool:
    return isinstance(elements, list) and all(
        isinstance(element, dict) and _ENTRY_IDENTITY <= set(element)
        for element in elements
    )


def _looks_like_entries(parsed: Any) -> bool:
    """Is this the §9.1 entries document, in either shape it is served in?

    **The envelope is the CONFORMING shape and this function did not know it.**
    §9.1 specifies an object carrying ``entriesFormatVersion``, ``count`` and
    ``entries``; ``chain.parse_entries`` was taught to read it and this
    classifier was not, so a directory whose ``entries.json`` was the conforming
    envelope reported "entries document: NOT AVAILABLE" and C1, C2 and C8 went
    NOT EXERCISED. **A conforming publisher verified WORSE than a
    non-conforming one** — the fix applied where the defect was noticed rather
    than everywhere the condition holds, which is this round's recurring shape.
    Found by review.

    An envelope carrying an EMPTY ``entries`` array is still the entries
    document. §6.4 is explicit that an empty run is the likeliest accident in
    the wild and must be reported as "nothing was verified"; classifying it as
    "no entries document at all" would hide the very thing that rule exists to
    surface.
    """
    if isinstance(parsed, dict):
        # A readable version field is the whole reason §9.1 is an envelope, so
        # its presence identifies the document even when `entries` is unreadable
        # — which is what lets an entriesFormatVersion this build cannot read
        # reach the capability branch instead of being silently discarded.
        if "entriesFormatVersion" in parsed:
            return True
        return "entries" in parsed and _entry_shaped(parsed["entries"])
    if isinstance(parsed, list):
        return bool(parsed) and _entry_shaped(parsed)
    return False


def _elements(parsed: Any) -> Any:
    """The elements of the §9.1 run, however it was obtained: a completed walk's
    (:class:`~verifier.chain.EntriesRun`, 1.16), the single document's
    ``entries``, or a bare array. Every discovery helper below reads them here,
    and only here: they read ``isinstance(parsed, list)`` inline once, and a
    conforming origin then discovered nothing (see :func:`entry_seqs`)."""
    if isinstance(parsed, EntriesRun):
        return list(parsed.elements)
    if isinstance(parsed, dict):
        return parsed.get("entries")
    return parsed


def _discovered(parsed: Any) -> List[Tuple[int, Dict[str, Any]]]:
    """``(seq, element)`` for every element of the §9.1 run whose ``seq`` is READABLE:
    an integer, ``1 <= seq <= 2^53-1`` (§0.4).

    The one place discovery takes a ``seq`` from. What it takes is written into a
    URL and held in sets, before anything has classified the element, and a
    publisher can put any JSON there: a list, which no set holds; a number of
    thousands of digits, which no URL can be written with. Each stopped the run,
    so that one crafted element hid whatever the rest of the log would have been
    found to be. §1 says not to use such a value and §0.5 step 1 what it is —
    malformed — and the chain says so of the element itself, which stays in the
    run (§6.4)."""
    elements = _elements(parsed)
    if not isinstance(elements, list):
        return []
    found = []
    for element in elements:
        seq = element.get("seq") if isinstance(element, dict) else None
        if isinstance(seq, int) and not isinstance(seq, bool) and 1 <= seq <= MAX_SAFE_INTEGER:
            found.append((seq, element))
    return found


def entry_seqs(parsed: Any) -> List[int]:
    """The ``seq`` of every element of the §9.1 run, in any shape it arrived in.

    Used to decide which leaf sets and anchor bundles to fetch. That decision
    read ``isinstance(parsed, list)`` directly, so against a CONFORMING origin
    nothing at all was fetched unless the caller passed ``--seq`` by hand.
    """
    return [seq for seq, _element in _discovered(parsed)]


def commitment_seqs(parsed: Any) -> List[int]:
    """The ``seq`` of every element of a §9.1 document whose published format and
    type say its 32-byte slot is a document digest (§6.2f), in either shape.

    Used ONLY to decide which commitment documents to fetch (§9.6). Reading an
    unverified ``entryType`` to choose a URL decides nothing about the record:
    what the document means is settled later, against the classified chain."""
    return [
        seq
        for seq, element in _discovered(parsed)
        if commits_document(element.get("formatVersion"), element.get("entryType"))
    ]


def entry_set_seqs(parsed: Any) -> List[int]:
    """The ``seq`` of every element of a §9.1 document whose published format and
    type say §9.7 publishes its entry set (§6.2i), in either shape — since 1.14 a
    snapshot's alone: a close's set is sealed (§6.2h), so it is never requested.

    Used ONLY to decide which entry sets to fetch (§9.7), as
    :func:`commitment_seqs` decides which documents: what a set means is settled
    later, against the classified chain and the bound document."""
    return [
        seq
        for seq, element in _discovered(parsed)
        if commits_document(element.get("formatVersion"), element.get("entryType"))
        and element.get("entryType") in PUBLISHED_ENTRY_SETS
    ]


def sealed_issuance_seqs(parsed: Any) -> Set[int]:
    """SPEC §9.2 and §9.3 (1.19) — the ``seq`` of every element of a §9.1 document
    whose type is ``card_issuance`` at a format this build implements, in either
    shape, and which no element claims with another type.

    Used ONLY to decide what a ``404`` for that seq's leaf set means. Since 1.19 the
    public API does not owe a stranger a ``card_issuance``'s leaf set or proof: a
    pack's are sealed, and its holder — who holds them — may supply them (§6.2m,
    §9.2). Nothing in an entry says which issuing path wrote it (§6.2d), so the
    rule is the type's, at every format that implements it: such a ``404`` is a
    note, never availability, and never a statement that the card was checked.
    When the published entries disagree about a seq, it is not here, and its
    ``404`` stays availability — the side that hides nothing."""
    issuances: Set[int] = set()
    others: Set[int] = set()
    for seq, element in _discovered(parsed):
        if (
            element.get("entryType") == CARD_ISSUANCE
            and leaf_format_for(element.get("formatVersion"), CARD_ISSUANCE) is not None
        ):
            issuances.add(seq)
        else:
            others.add(seq)
    return issuances - others


def leafless_seqs(parsed: Any) -> Set[int]:
    """The ``seq`` of every element of a §9.1 document that has NO §9.2 leaf set to
    fetch, in either shape: a seq every element of which commits a document
    (§6.2f), and so commits no leaves (§7.3).

    Used ONLY to decide which leaf sets NOT to request. The leaf-set loop used to
    request one for every seq, so a ``draw_open`` drew the 404 §9.2 gives a seq
    with none, filed as availability, and an honest, conforming origin carrying
    one could never verify. A seq that any element claims with a type that does
    not commit a document is still fetched: when the published entries disagree,
    asking is the side that hides nothing."""
    leafless: Set[int] = set()
    others: Set[int] = set()
    for seq, element in _discovered(parsed):
        # Since 1.23 a card_supersession is leafless too: it commits no leaves and
        # no document (§6.2r), and §9.2 answers 404 for its seq. Since 1.32 so is a
        # pack_commitments, whatever leafCount it states (§6.2x).
        if leafless_type(element.get("formatVersion"), element.get("entryType")):
            leafless.add(seq)
        else:
            others.add(seq)
    return leafless - others


def _why(exc: Exception) -> str:
    """Why a file could not be read: the system's reason without the path it
    repeats, which the sentence has, or the parser's own."""
    return getattr(exc, "strerror", None) or str(exc)


#: The endings of a file that holds a leaf set's published digest (:func:`_sidecar_digest`).
SIDECAR_SUFFIXES = (".etag", ".sha256")


def _sidecar_digest(path: str) -> Tuple[Optional[str], Optional[str]]:
    """A published digest stored beside a leaf-set file: (digest or None, note
    or None), the same shape as :func:`parse_etag`.

    Not in the spec — §9.2 carries the digest in an ETag header, which a saved
    file cannot hold. Both ``<file>.etag`` and ``<file>.sha256`` are read so a
    reader who saved the header alongside the body can still bind the two.

    A sidecar that is not UTF-8 text carries no digest anyone could compare, and
    used to escape as a ``UnicodeDecodeError`` traceback. It is reported as a
    note, as an unusable ETag is (:func:`parse_etag`): the ETag is a transport
    hint, and §9.2 forbids its mismatch alone from being an integrity failure,
    so its absence cannot be a stronger finding than that.
    """
    for suffix in SIDECAR_SUFFIXES:
        for candidate in (path + suffix, os.path.splitext(path)[0] + suffix):
            if os.path.isfile(candidate):
                try:
                    with open(candidate, "rb") as handle:
                        data = handle.read()
                except OSError as exc:
                    return None, (
                        "the published-digest sidecar %s could not be read, so no published "
                        "digest was compared against these bytes: %s"
                        % (shown_path(candidate), _why(exc))
                    )
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    return None, (
                        "the published-digest sidecar %s is not UTF-8 text, so no published "
                        "digest was compared against these bytes" % shown_path(candidate)
                    )
                return text.strip().strip('"'), None
    return None, None


def _load_commitment_file(artifacts: ArtifactSet, path: str, seq: int) -> None:
    """A commitment document saved as ``commitment-<seq>.json``: kept as RAW
    bytes, never parsed here, and never read beyond the §9.6 bound."""
    name = shown_path(path)
    if any(document.seq == seq for document in artifacts.commitments) or (
        seq in artifacts.commitments_unobtained
    ):
        artifacts.findings.append(
            Finding(
                Kind.USAGE,
                name,
                "a second commitment document for seq %d was found and was not used. Which one "
                "is the published document is not something this program may decide." % seq,
            )
        )
        return
    try:
        size = os.path.getsize(path)
        if size > MAX_COMMITMENT_DOCUMENT_BYTES:
            reason = (
                "the commitment document for seq %d is %d bytes, beyond the %d this verifier "
                "reads (§9.6), so it was not read and its digest is unknown. That is a limit "
                "of this program and says nothing about the record."
                % (seq, size, MAX_COMMITMENT_DOCUMENT_BYTES)
            )
            artifacts.findings.append(Finding(Kind.AVAILABILITY, name, reason))
            artifacts.commitments_unobtained[seq] = reason
            return
        with open(path, "rb") as handle:
            raw = handle.read(MAX_COMMITMENT_DOCUMENT_BYTES + 1)
    except OSError as exc:
        reason = "could not be read and was not examined: %s" % _why(exc)
        artifacts.findings.append(Finding(Kind.AVAILABILITY, name, reason))
        artifacts.commitments_unobtained[seq] = reason
        return
    document = LoadedDocument(origin=name, raw=raw, seq=seq)
    document.etag, note = _sidecar_digest(path)
    if note:
        artifacts.findings.append(Finding(Kind.NOTE, name, note))
    artifacts.commitments.append(document)


def _walk_saved_entry_set(seq: int, pages: Dict[int, str]) -> Tuple[EntrySetWalk, List[int]]:
    """Walk the pages of one set saved as ``entry-set-<seq>-<page>.json``: page N
    is the answer to the walk's Nth request, and a page the walk asks for that is
    not there is NOT OBTAINED. Returns the walk and the page numbers it did not
    reach."""

    def get_page(_after: Optional[str], number: int) -> Tuple[bytes, str]:
        path = pages.get(number)
        if path is None:
            raise AvailabilityError(
                "entry-set-%d-%d.json is not in the directory, and the walk of entry %d's set "
                "asked for it" % (seq, number, seq),
                where="entry-set-%d-%d.json" % (seq, number),
            )
        try:
            with open(path, "rb") as handle:
                return handle.read(MAX_ENTRY_SET_PAGE_BYTES + 1), shown_path(path)
        except OSError as exc:
            raise AvailabilityError(
                "could not be read and was not examined: %s" % _why(exc), where=shown_path(path)
            ) from exc

    first = pages[min(pages)]
    walk = walk_entry_set(
        seq, get_page, shown_path(os.path.join(os.path.dirname(first), "entry-set-%d-*.json" % seq))
    )
    if not walk.pages:
        walk.another_page_reads = any(
            _reads_as_a_page(get_page, number) for number in sorted(pages) if number > walk.requested
        )
    return walk, sorted(number for number in pages if number > walk.requested)


def _reads_as_a_page(get_page: Callable[[Optional[str], int], Tuple[bytes, str]], number: int) -> bool:
    """Whether the saved page ``number`` is one of §9.7's at documentVersion 1. It is asked
    only where the walk read none, and its answer matters to one kind of close (1.37)."""
    try:
        raw, where = get_page(None, number)
        if len(raw) > MAX_ENTRY_SET_PAGE_BYTES:
            return False
        parse_page(raw, where)
    except VerifierError:
        return False
    return True


def _walk_saved_entries(pages: Dict[int, str], max_entries: int) -> Tuple[EntriesWalk, List[int]]:
    """Walk §9.1's pages saved as ``entries-<page>.json``: page N is the answer
    to the walk's Nth request, and a page the walk asks for that is not there is
    NOT OBTAINED. No request was made, so no ``limit`` is held to one (§9.1 rule
    1); every other rule is. Returns the walk and the page numbers it did not
    reach."""

    def get_page(_head: Optional[int], _after: Optional[int], number: int) -> Tuple[bytes, str]:
        path = pages.get(number)
        if path is None:
            raise AvailabilityError(
                "entries-%d.json is not in the directory, and the entries walk asked for it"
                % number,
                where="entries-%d.json" % number,
            )
        try:
            with open(path, "rb") as handle:
                return handle.read(MAX_ENTRIES_PAGE_BYTES + 1), shown_path(path)
        except OSError as exc:
            raise AvailabilityError(
                "could not be read and was not examined: %s" % _why(exc), where=shown_path(path)
            ) from exc

    first = pages[min(pages)]
    walk = walk_entries(
        get_page,
        shown_path(os.path.join(os.path.dirname(first), "entries-*.json")),
        requested_limit=None,
        max_entries=max_entries,
    )
    return walk, sorted(number for number in pages if number > walk.requested)


#: Said of an origin that answers §9.1's first request with the single document.
SINGLE_DOCUMENT_NOTE = (
    "the origin answered §9.1's first request with the single entries document, "
    "entriesFormatVersion 1 — the shape SPEC 1.1 to 1.15 specified — and not with a page of "
    "1.16's walk. It was read as the whole run, as 1.15 read it, its count held to its entries. "
    "This is a note about the publisher's conformance, not a fault in the record: a publisher "
    "that serves only the single document cannot serve a chain longer than one response holds "
    "(§9.1)."
)


def _adopt_entries_walk(
    artifacts: ArtifactSet, walk: EntriesWalk, where: str, from_origin: bool
) -> None:
    """What the §9.1 walk obtained becomes the run every later check reads — or
    nothing does.

    A COMPLETE walk is the run (:class:`~verifier.chain.EntriesRun`). A first
    answer that was not a page is the single document, handed whole to the
    single-document reader as 1.15 read it. Any other walk obtained no run: its
    own findings say why, and ``artifacts.entries`` stays None, so nothing is
    verified over the pages it did obtain (§9.1)."""
    artifacts.findings.extend(walk.findings)
    if walk.status == WALK_COMPLETE:
        artifacts.entries = LoadedDocument(origin=where, raw=b"", parsed=walk.run())
        return
    if walk.status != SINGLE_DOCUMENT:
        return
    raw = walk.document_raw if walk.document_raw is not None else b""
    origin = walk.document_origin or where
    try:
        # The walk has held these bytes to the same bounds (§9.8).
        parsed = read_json(raw, limit=MAX_VALUES_OF_THE_LARGEST, where=origin)
    except ValueError as exc:  # UnicodeDecodeError is one
        if from_origin:
            artifacts.findings.append(
                Finding(Kind.INTEGRITY, origin, "the entries document is not JSON: %s" % exc)
            )
        else:
            artifacts.findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    origin,
                    "could not be read as JSON and was not examined: %s" % exc,
                )
            )
        return
    artifacts.entries = LoadedDocument(origin=origin, raw=raw, parsed=parsed)
    declared = parsed.get("entriesFormatVersion") if isinstance(parsed, dict) else None
    if (
        from_origin
        and isinstance(declared, int)
        and not isinstance(declared, bool)
        and declared == ENTRIES_FORMAT_VERSION
    ):
        artifacts.findings.append(Finding(Kind.NOTE, origin, SINGLE_DOCUMENT_NOTE))


def _few_enough(artifacts: ArtifactSet, document: LoadedDocument) -> bool:
    """§9.8, for a saved document whose kind is now known, and is none of the largest."""
    try:
        require_few_values(document.raw, where=document.origin)
    except DocumentNotRead as exc:
        artifacts.findings.append(exc.as_finding())
        return False
    return True


def _load_pull_rates(artifacts: ArtifactSet, path: str) -> None:
    """§9.9's document from a folder, where its name says what it is."""
    name = shown_path(path)
    if artifacts.pull_rates is not None or artifacts.pull_rates_error is not None:
        artifacts.pull_rates_findings.append(
            Finding(
                Kind.USAGE,
                name,
                "a second %s was found and was not used. Which one was saved before the pages of "
                "the walk is not something this program may decide." % PULL_RATES_FILE,
            )
        )
        return
    try:
        with open(path, "rb") as handle:
            # One byte past the bound, which is how a longer one is known.
            raw = handle.read(MAX_PULL_RATES_BYTES + 1)
    except OSError as exc:
        artifacts.pull_rates_absent = UNAVAILABLE
        artifacts.pull_rates_error = AvailabilityError(
            "could not be read: %s" % _why(exc), where=name)
        return
    artifacts.pull_rates = LoadedDocument(origin=name, raw=raw)


def load_from_directory(
    directory: str, max_entries: int = DEFAULT_MAX_CHAIN_ENTRIES, pull_rates: bool = True
) -> ArtifactSet:
    """What a folder holds. ``pull_rates`` False is for a folder that is no run of the log's,
    where a file of that name is any other file."""
    artifacts = ArtifactSet(description="directory %s" % shown_path(os.path.abspath(directory)))
    if not os.path.isdir(directory):
        raise UsageError("%s is not a directory" % shown_path(directory), where=shown_path(directory))
    if max_entries < 0:
        raise UsageError("--max-entries must not be negative", where=shown_path(directory))

    json_paths: List[str] = []
    for root, _dirs, files in os.walk(directory):
        for name in sorted(files):
            if name.lower().endswith(".json"):
                json_paths.append(os.path.join(root, name))
    json_paths.sort()

    unclassified: List[str] = []
    entry_set_files: Dict[int, Dict[int, str]] = {}
    entries_page_files: Dict[int, str] = {}
    for path in json_paths:
        # What a report calls the file. Its name is whoever made the folder's: one
        # unpacked from an archive is as untrusted as what is in it.
        name = shown_path(path)
        named = COMMITMENT_FILE_RE.match(os.path.basename(path))
        if named:
            _load_commitment_file(artifacts, path, int(named.group(1)))
            continue
        if pull_rates and os.path.basename(path) == PULL_RATES_FILE:
            _load_pull_rates(artifacts, path)
            continue
        entries_page_named = ENTRIES_PAGE_FILE_RE.match(os.path.basename(path))
        if entries_page_named:
            number = int(entries_page_named.group(1))
            if number in entries_page_files:
                artifacts.findings.append(
                    Finding(
                        Kind.USAGE,
                        name,
                        "a second page %d of the entries walk was found and was not used. Which "
                        "one is the published page is not something this program may decide."
                        % number,
                    )
                )
                continue
            entries_page_files[number] = path
            continue
        if SUPPLY_EVIDENCE_FILE_RE.match(os.path.basename(path)):
            try:
                with open(path, "rb") as handle:
                    raw = handle.read()
            except OSError as exc:
                artifacts.findings.append(
                    Finding(Kind.AVAILABILITY, name, "could not be read and was not examined: %s"
                            % _why(exc))
                )
                continue
            artifacts.supply_evidence.append(LoadedDocument(origin=name, raw=raw, parsed=None))
            continue
        if BEACON_FILE_RE.match(os.path.basename(path)):
            try:
                with open(path, "rb") as handle:
                    raw = handle.read()
            except OSError as exc:
                artifacts.findings.append(
                    Finding(Kind.AVAILABILITY, name, "could not be read and was not examined: %s"
                            % _why(exc))
                )
                continue
            artifacts.beacons.append(LoadedDocument(origin=name, raw=raw, parsed=None))
            continue
        page_named = ENTRY_SET_FILE_RE.match(os.path.basename(path))
        if page_named:
            pages = entry_set_files.setdefault(int(page_named.group(1)), {})
            number = int(page_named.group(2))
            if number in pages:
                artifacts.findings.append(
                    Finding(
                        Kind.USAGE,
                        name,
                        "a second page %d of entry %d's entry set was found and was not used. "
                        "Which one is the published page is not something this program may "
                        "decide." % (number, int(page_named.group(1))),
                    )
                )
                continue
            pages[number] = path
            continue
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
            # What a file is, its contents say, so it is read to the larger bound first.
            parsed = read_json(raw, limit=MAX_VALUES_OF_THE_LARGEST, where=name)
        except DocumentNotRead as exc:
            artifacts.findings.append(exc.as_finding())
            continue
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            artifacts.findings.append(
                Finding(
                    Kind.AVAILABILITY,
                    name,
                    "could not be read as JSON and was not examined: %s" % exc,
                )
            )
            continue

        document = LoadedDocument(origin=name, raw=raw, parsed=parsed)

        metadata_named = CARD_METADATA_FILE_RE.match(os.path.basename(path))
        if metadata_named:
            # The operator's statement that this object is the card issued at that
            # seq (§2.2, §6.2s question 10) — and an object C6 hashes like any other.
            if not _few_enough(artifacts, document):
                continue
            artifacts.card_metadata[int(metadata_named.group(1))] = document
            artifacts.metadata_objects.append(document)
            continue
        if isinstance(parsed, dict) and "supplyEvidenceFormatVersion" in parsed:
            # Read, and held to §9.8, where it is judged.
            artifacts.supply_evidence.append(UnkeptDocument(origin=name, raw=raw))
            continue

        if isinstance(parsed, dict) and {"entrySetHash", "nextAfter"} <= set(parsed):
            # Checked before the entries document: an EMPTY page's `entries: []`
            # is otherwise read as an empty chain.
            artifacts.findings.append(
                Finding(
                    Kind.NOTE,
                    name,
                    "shaped like a page of an entry set (§9.7) but not named "
                    "entry-set-<seq>-<page>.json, so it was not walked: which set and which "
                    "page it answers is not something its contents can say.",
                )
            )
        elif declares_page(parsed):
            # Checked before the entries document, which it would otherwise be
            # taken for: a page is one step of a walk, never the run (§9.1).
            artifacts.findings.append(
                Finding(
                    Kind.NOTE,
                    name,
                    "shaped like a page of the entries walk (§9.1, entriesFormatVersion 2) but "
                    "not named entries-<page>.json, so it was not walked: a page is read only as "
                    "one step of a walk, in the order the walk asks for it.",
                )
            )
        elif _looks_like_entries(parsed):
            if artifacts.entries is None:
                artifacts.entries = document
            else:
                artifacts.findings.append(
                    Finding(
                        Kind.USAGE,
                        name,
                        "a second entries document was found (%s was used). Which one is "
                        "the log is not something this program may decide."
                        % artifacts.entries.origin,
                    )
                )
        elif isinstance(parsed, list) and not parsed:
            # An empty array is a *possible* entries document, and §6.4 is
            # explicit that an empty run is the likeliest accident in the wild.
            artifacts.findings.append(
                Finding(
                    Kind.NOTE,
                    name,
                    "an empty JSON array. If this is meant to be the entries document, "
                    "note that §6.4 makes an empty run 'nothing was verified'.",
                )
            )
        elif isinstance(parsed, dict) and "leaves" in parsed:
            document = UnkeptDocument(origin=name, raw=raw)
            document.etag, note = _sidecar_digest(path)
            artifacts.leaf_sets.append(document)
            if note:
                artifacts.findings.append(Finding(Kind.NOTE, name, note))
        elif isinstance(parsed, dict) and ("auditPath" in parsed or "found" in parsed):
            if _few_enough(artifacts, document):
                artifacts.proofs.append(UnkeptDocument(origin=name, raw=raw))
        elif isinstance(parsed, dict) and (
            "anchors" in parsed or "bundleFormatVersion" in parsed
        ):
            if _few_enough(artifacts, document):
                artifacts.bundles.append(UnkeptDocument(origin=name, raw=raw))
        elif isinstance(parsed, dict) and {"formatVersion", "name", "rarity", "editionCap"} <= set(
            parsed
        ):
            if _few_enough(artifacts, document):
                artifacts.metadata_objects.append(document)
        elif isinstance(parsed, dict) and ("holderIds" in parsed or "holders" in parsed):
            if _few_enough(artifacts, document):
                artifacts.holder_disclosures.append(document)
        else:
            unclassified.append(name)

    if entries_page_files:
        if artifacts.entries is not None:
            artifacts.findings.append(
                Finding(
                    Kind.USAGE,
                    shown_path(entries_page_files[min(entries_page_files)]),
                    "pages of the entries walk (entries-<page>.json) were found beside the "
                    "entries document %s, and were not walked. Which one is the log is not "
                    "something this program may decide." % artifacts.entries.origin,
                )
            )
        else:
            entries_walk, unread_pages = _walk_saved_entries(entries_page_files, max_entries)
            _adopt_entries_walk(artifacts, entries_walk, entries_walk.origin, from_origin=False)
            for number in unread_pages:
                artifacts.findings.append(
                    Finding(
                        Kind.NOTE,
                        shown_path(entries_page_files[number]),
                        "page %d of the entries walk was not reached by the walk, which stopped "
                        "at page %d, and was not examined." % (number, entries_walk.requested),
                    )
                )

    for seq, pages in sorted(entry_set_files.items()):
        walk, unread = _walk_saved_entry_set(seq, pages)
        artifacts.entry_sets[seq] = walk
        walk.unreached = [
            Finding(
                Kind.NOTE,
                shown_path(pages[number]),
                "page %d of entry %d's entry set was not reached by the walk, which stopped "
                "at page %d, and was not examined." % (number, seq, walk.requested),
            )
            for number in unread
        ]
        artifacts.findings.extend(walk.unreached)

    for path in unclassified:
        artifacts.findings.append(
            Finding(
                Kind.NOTE,
                path,
                "not recognisable as any artifact SPEC §7-§10 defines, and was not "
                "examined. It is listed rather than ignored.",
            )
        )

    if artifacts.entries is None and not entries_page_files:
        # Pages that were walked and obtained no run have said why already.
        artifacts.findings.append(
            Finding(
                Kind.AVAILABILITY,
                artifacts.description,
                "no entries document (§9.1) was present. Without a run beginning at seq 1 "
                "the chain cannot be verified at all, and every other check that binds to "
                "the chain is left unbound.",
            )
        )
    return artifacts


# ---------------------------------------------------------------------------
# A holder's own card files, beside a run read from an origin
# ---------------------------------------------------------------------------


#: What a computer puts in a folder by itself, in lower case. Nobody handed these over.
_LEFT_BY_THE_SYSTEM = (".ds_store", "desktop.ini", "thumbs.db")


def load_card_folder(directory: str) -> ArtifactSet:
    """What a holder keeps of a card: its leaf set or proof (§9.2, §8), its supply evidence
    (§6.2s) and its metadata object (§2.2), read as any folder's are. Every other file is
    named and not examined.

    The run itself is the origin's to serve. A folder that holds any of it is refused,
    because which copy is the log is not something this program may decide."""
    cards = load_from_directory(directory, pull_rates=False)
    where = shown_path(directory)
    if cards.entries or cards.commitments or cards.entry_sets or cards.bundles:
        raise UsageError(
            "--card names a folder of one card's own files, and this one also holds part of the "
            "public record, which --base-url downloads. Take those files out, or check the folder "
            "with --dir alone.", where=where)
    if not (cards.leaf_sets or cards.proofs or cards.supply_evidence):
        raise UsageError("no card record was found in this folder. Put the files you downloaded "
                         "for the card in it. Their names end in .json.", where=where)
    # That a folder of card files holds no entries is not a gap: they are downloaded. Nor is
    # what a Mac writes beside each file on a disk of another system, under the file's name.
    beside = {shown_path(os.path.join(root, name)) for root, _dirs, files in os.walk(directory)
              for name in files if name.startswith("._")}
    cards.findings = [
        f for f in cards.findings if f.where != cards.description and f.where not in beside]
    # These have options of their own and are not put beside the run: a holder id that failed
    # is a finding about an entry, and no line of the card's would say so.
    for others, option in (
            (cards.holder_disclosures, "--holder-id"), (cards.beacons, "--beacon")):
        cards.findings += [
            Finding(Kind.NOTE, document.origin,
                    "not one of a card's own records, so it was not examined: --card reads no "
                    "other file. What it holds can be given with %s." % option)
            for document in others
        ]
    cards.findings += _files_not_read(directory)
    return cards


def _files_not_read(directory: str) -> List[Finding]:
    """What :func:`load_from_directory` passes over without a word: every file whose name
    does not end in ``.json``. One of them may be the card's record, renamed on its way
    here, so it is a gap in what was checked and not a note."""
    findings: List[Finding] = []

    def unread(path: str, why: str) -> None:
        findings.append(Finding(Kind.AVAILABILITY, shown_path(path), why))

    def folder(exc: OSError) -> None:
        unread(exc.filename, "this folder could not be read and nothing in it was examined: %s"
               % _why(exc))

    for root, _dirs, files in os.walk(directory, onerror=folder):
        digests = {
            stem + suffix for name in files if name.lower().endswith(".json")
            for stem in (name, os.path.splitext(name)[0]) for suffix in SIDECAR_SUFFIXES
        }
        for name in sorted(files):
            if not (name.lower().endswith(".json") or name in digests or name.startswith("._")
                    or name.lower() in _LEFT_BY_THE_SYSTEM):
                unread(os.path.join(root, name),
                       "its name does not end in .json, so it was not read. A downloaded record's "
                       "name does.")
    return findings


def add_card_files(run: ArtifactSet, cards: ArtifactSet, directory: str) -> None:
    """Put a holder's card files beside the run an origin served."""
    # "Its card is NOT checked here" is not true of a card whose leaf set was handed over.
    sealed = [LEAF_SET_PATH % seq for seq in map(_leaf_set_seq, cards.leaf_sets) if seq]
    run.findings = [
        f for f in run.findings
        if not (f.kind is Kind.NOTE and f.message.startswith("SEALED ISSUANCE EVIDENCE (§9.2")
                and any(f.where.endswith(path) for path in sealed))
    ] + cards.findings
    run.description += CARD_FILES_IN + shown_path(directory)
    # Every other file of the folder is named there too, but a metadata object only where
    # no card there carries its hash (``__main__._answer_card_metadata``).
    run.card_files = list(dict.fromkeys(
        [d.origin for d in cards.leaf_sets + cards.proofs + cards.supply_evidence]
        + [f.where for f in cards.findings]))
    run.leaf_sets += cards.leaf_sets
    run.proofs += cards.proofs
    run.supply_evidence += cards.supply_evidence
    run.metadata_objects += cards.metadata_objects
    run.card_metadata.update(cards.card_metadata)


def _leaf_set_seq(document: LoadedDocument) -> int:
    """The entry a leaf set says it is of, only to know which note it answers; 0 for none."""
    try:
        seq = document.parsed.get("seq")
    except DocumentNotRead:
        return 0
    return seq if isinstance(seq, int) and 0 < seq < 2 ** 53 else 0


# ---------------------------------------------------------------------------
# Loading over HTTPS
# ---------------------------------------------------------------------------


def _https_page_source(origin: str, seq: int, limit: int, timeout: float):
    """§9.7's requests for one set: ``?limit=<n>`` first, then
    ``?after=<cursor>&limit=<n>``. The cursor is always the previous page's
    ``nextAfter``, which the walk has already checked is a public identifier."""

    def get_page(after: Optional[str], _number: int) -> Tuple[bytes, str]:
        query = {"limit": str(limit)} if after is None else {"after": after, "limit": str(limit)}
        url = origin + (ENTRY_SET_PATH % seq) + "?" + urllib.parse.urlencode(query)
        raw, _headers = http_get(url, timeout=timeout, max_bytes=MAX_ENTRY_SET_PAGE_BYTES)
        return raw, shown_path(url)

    return get_page


def _https_entries_source(origin: str, limit: int, timeout: float):
    """§9.1's requests (1.16): the first names no ``headSeq`` and no ``after``;
    every later one names the head the first page pinned and the previous page's
    ``nextAfter``, both of which the walk has already held to §9.1.

    ``limit`` is named only when it is not §9.1's default — a request naming
    none asks for 1000, the most — so the first request is the URL 1.15 asked,
    and a 1.15 origin answers it with the single document exactly as before."""

    def get_page(head_seq: Optional[int], after: Optional[int], _number: int) -> Tuple[bytes, str]:
        query: List[Tuple[str, str]] = []
        if head_seq is not None:
            query.append(("headSeq", str(head_seq)))
            query.append(("after", str(after)))
        if limit != DEFAULT_PAGE_LIMIT:
            query.append(("limit", str(limit)))
        url = origin + ENTRIES_PATH + ("?" + urllib.parse.urlencode(query) if query else "")
        raw, _headers = http_get(url, timeout=timeout, max_bytes=MAX_ENTRIES_PAGE_BYTES)
        return raw, shown_path(url)

    return get_page


def load_from_https(
    base_url: str,
    seqs: Optional[Sequence[int]] = None,
    proof_requests: Sequence[Tuple[str, int, Optional[int]]] = (),
    max_leaf_sets: int = DEFAULT_MAX_LEAF_SETS,
    timeout: float = DEFAULT_TIMEOUT,
    entry_set_page_limit: int = REQUEST_LIMIT,
    max_entry_set_members: int = DEFAULT_MAX_ENTRY_SET_MEMBERS,
    entries_page_limit: int = DEFAULT_PAGE_LIMIT,
    max_entries: int = DEFAULT_MAX_CHAIN_ENTRIES,
) -> ArtifactSet:
    try:
        scheme = urllib.parse.urlparse(base_url).scheme
    except ValueError as exc:
        # The operator's own argument, before anything is asked of anyone.
        raise UsageError(
            "--base-url is not a URL (%s): %s" % (shown(str(exc)), shown(base_url)),
            where="--base-url",
        ) from exc
    if scheme != "https":
        raise UsageError(
            "--base-url must be an https origin; got %s. §9 serves every artifact over "
            "HTTPS, and verifying a document fetched over plain HTTP would be verifying "
            "whatever was on the wire." % shown(base_url),
            where="--base-url",
        )
    if not 1 <= entries_page_limit <= MAX_ENTRIES_PAGE_LIMIT:
        raise UsageError(
            "the entries page limit must be from 1 to %d (§9.1)" % MAX_ENTRIES_PAGE_LIMIT,
            where=shown_path(base_url),
        )
    if max_entries < 0:
        raise UsageError("--max-entries must not be negative", where=shown_path(base_url))
    _WAITING.spent = 0
    origin = base_url.rstrip("/")
    # An address is a name like a file's: the operator typed it, or pasted it from
    # whoever sent it, and a sentence shows it as it shows any path. Requests are made
    # with ``origin``; everything said about one names it through ``shown_path``.
    artifacts = ArtifactSet(description="origin %s" % shown_path(origin))

    # -- the numbers behind the pull rates (§9.9), before the first page of the walk,
    # so that the run they are held to is the later of the two. Asked for once.
    pull_rates_url = origin + PULL_RATES_PATH
    try:
        raw, _headers = http_get(pull_rates_url, timeout=timeout, max_bytes=MAX_PULL_RATES_BYTES)
        artifacts.pull_rates = LoadedDocument(origin=shown_path(pull_rates_url), raw=raw)
    except VerifierError as exc:
        # §9.9 question 1: 404 is a publisher that publishes none. §9.5's integrity state is
        # itself. Every other answer is a document not obtained, whatever its status says of
        # the documents of the log.
        artifacts.pull_rates_absent = (
            NOT_PUBLISHED if getattr(exc, "status", None) == 404 else UNAVAILABLE)
        artifacts.pull_rates_error = exc

    # -- the run (§9.1): a walk of pages, or the single document --------------
    # A page not obtained, at any page, leaves `artifacts.entries` None and says
    # why: no run, so nothing below binds to one and nothing verifies a prefix.
    entries_url = shown_path(origin + ENTRIES_PATH)
    entries_walk = walk_entries(
        _https_entries_source(origin, entries_page_limit, timeout),
        entries_url,
        requested_limit=entries_page_limit,
        max_entries=max_entries,
    )
    _adopt_entries_walk(artifacts, entries_walk, entries_url, from_origin=True)

    wanted: List[int] = []
    if seqs:
        wanted = list(dict.fromkeys(int(seq) for seq in seqs))
    elif artifacts.entries is not None:
        # Both §9.1 shapes, via one reader. This branch used to test
        # `isinstance(parsed, list)` inline, so a conforming envelope discovered
        # no leaf sets and no anchor bundles at all.
        wanted = list(dict.fromkeys(entry_seqs(artifacts.entries.parsed)))

    truncated = False
    if len(wanted) > max_leaf_sets:
        truncated = True
        wanted = wanted[:max_leaf_sets]

    # A type that commits a document commits no leaves (§6.2f, §7.3), so there is
    # no leaf set to ask for; its anchor bundle is still owed like any entry's.
    leafless = leafless_seqs(artifacts.entries.parsed) if artifacts.entries is not None else set()
    sealed = (
        sealed_issuance_seqs(artifacts.entries.parsed) if artifacts.entries is not None else set()
    )

    for seq in wanted:
        if seq not in leafless:
            leaf_set_url = origin + (LEAF_SET_PATH % seq)
            leaf_set_name = shown_path(leaf_set_url)
            try:
                raw, headers = http_get(leaf_set_url, timeout=timeout)
                digest, note = parse_etag(headers)
                read_json(raw, limit=MAX_VALUES_OF_THE_LARGEST, where=leaf_set_name)
                document = UnkeptDocument(origin=leaf_set_name, raw=raw, etag=digest)
                artifacts.leaf_sets.append(document)
                if note:
                    artifacts.findings.append(Finding(Kind.NOTE, leaf_set_name, note))
            except AvailabilityError as exc:
                if seq in sealed and getattr(exc, "status", None) == 404:
                    # §9.2 (1.19): sealed issuance evidence. Not owed to a
                    # stranger, so its absence is no gap in what was published —
                    # and the card is not checked, which the report says.
                    artifacts.findings.append(
                        Finding(
                            Kind.NOTE,
                            leaf_set_name,
                            "SEALED ISSUANCE EVIDENCE (§9.2, 1.19): entry %d is a card_issuance, "
                            "and its leaf set is not served to the public — a pack's is sealed, "
                            "and its holder holds it. Its entry is checked like any entry; its "
                            "card is NOT checked here (C3, C4). The holder can check it, or "
                            "hand it to anyone to check, without this origin: save the walk's "
                            "pages beside the holder's leaf set or proof and run --dir (§12). "
                            "This is not an availability gap and says nothing about the record."
                            % seq,
                        )
                    )
                else:
                    artifacts.findings.append(exc.as_finding())
            except (CapabilityError, IntegrityError, UsageError) as exc:
                artifacts.findings.append(exc.as_finding())
            except ValueError as exc:
                artifacts.findings.append(
                    Finding(Kind.INTEGRITY, leaf_set_name, "not readable as JSON: %s" % exc)
                )

        anchors_url = origin + (ANCHORS_PATH % seq)
        anchors_name = shown_path(anchors_url)
        try:
            raw, _headers = http_get(anchors_url, timeout=timeout)
            read_json(raw, where=anchors_name)
            artifacts.bundles.append(UnkeptDocument(origin=anchors_name, raw=raw))
        except (AvailabilityError, CapabilityError, IntegrityError, UsageError) as exc:
            artifacts.findings.append(exc.as_finding())
        except ValueError as exc:
            artifacts.findings.append(
                Finding(Kind.INTEGRITY, anchors_name, "not readable as JSON: %s" % exc)
            )

    # -- commitment documents (§9.6) --------------------------------------
    if artifacts.entries is not None:
        for seq in dict.fromkeys(commitment_seqs(artifacts.entries.parsed)):
            if seqs and seq not in wanted:
                continue
            commitment_url = origin + (COMMITMENT_PATH % seq)
            commitment_name = shown_path(commitment_url)
            try:
                raw, headers = http_get(
                    commitment_url, timeout=timeout, max_bytes=MAX_COMMITMENT_DOCUMENT_BYTES
                )
            except (AvailabilityError, CapabilityError, IntegrityError, UsageError) as exc:
                # A 404 here is availability like any other (§9.6): the
                # publisher may not serve the route, and an absence is never
                # evidence about the commitment.
                artifacts.findings.append(exc.as_finding())
                artifacts.commitments_unobtained[seq] = exc.message
                continue
            digest, note = parse_etag(headers)
            artifacts.commitments.append(
                LoadedDocument(origin=commitment_name, raw=raw, etag=digest, seq=seq)
            )
            if note:
                artifacts.findings.append(Finding(Kind.NOTE, commitment_name, note))

    # -- entry sets (§9.7) ------------------------------------------------
    if artifacts.entries is not None:
        for seq in dict.fromkeys(entry_set_seqs(artifacts.entries.parsed)):
            if seqs and seq not in wanted:
                continue
            artifacts.entry_sets[seq] = walk_entry_set(
                seq,
                _https_page_source(origin, seq, entry_set_page_limit, timeout),
                shown_path(origin + (ENTRY_SET_PATH % seq)),
                requested_limit=entry_set_page_limit,
                max_members=max_entry_set_members,
            )

    if truncated:
        artifacts.findings.append(
            Finding(
                Kind.AVAILABILITY,
                shown_path(origin),
                "only the first %d entries had their leaf sets and anchor bundles fetched. "
                "The rest were not checked; raise --max-leaf-sets to cover them."
                % max_leaf_sets,
            )
        )

    for edition_id, serial_no, entry_seq in proof_requests:
        query = {"edition": edition_id, "serial": str(serial_no)}
        if entry_seq is not None:
            query["entry"] = str(entry_seq)
        proof_url = origin + PROOF_PATH + "?" + urllib.parse.urlencode(query)
        proof_name = shown_path(proof_url)
        try:
            raw, _headers = http_get(proof_url, timeout=timeout)
            read_json(raw, where=proof_name)
            artifacts.proofs.append(UnkeptDocument(origin=proof_name, raw=raw))
        except AvailabilityError as exc:
            if entry_seq is not None and entry_seq in sealed and getattr(exc, "status", None) == 404:
                # §9.3 (1.19): a card_issuance's proof is sealed issuance
                # evidence, exactly as its leaf set is.
                artifacts.findings.append(
                    Finding(
                        Kind.NOTE,
                        proof_name,
                        "SEALED ISSUANCE EVIDENCE (§9.3, 1.19): entry %d is a card_issuance, and "
                        "its proof is not served to the public — a pack's is sealed, and its "
                        "holder holds it. The card is NOT checked here (C4). Its holder's copy, "
                        "saved beside the walk's pages, is checked with --dir. This is not an "
                        "availability gap and says nothing about the record." % entry_seq,
                    )
                )
            else:
                artifacts.findings.append(exc.as_finding())
        except (CapabilityError, IntegrityError, UsageError) as exc:
            artifacts.findings.append(exc.as_finding())
        except ValueError as exc:
            artifacts.findings.append(
                Finding(Kind.INTEGRITY, proof_name, "not readable as JSON: %s" % exc)
            )

    return artifacts
