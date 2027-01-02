"""SPEC 1.16 §9.1 — the chain's entries, walked in pages under one pinned head.

§9.1 was one document holding the whole run, and the
publisher refuses that document whole once the chain holds more than 4,000
entries, so past that size nobody could obtain the run §6.4 verifies. 1.16
serves the run as a walk of pages of at most 1000 entries, keyed by ``seq``,
under a head the first page pins (§9.1). Everything here is written from §9.1's
prose and §13.21's vectors:

* **the log** G(n) of §13.21, built by this package's encoder and held to the
  entry hashes §13.21 prints — computed from the prose by a script that imports
  nothing of this package — so a wrong generator is a red test, not a green one;
* **an origin written from §9.1**, not from the publisher, which serves no walk:
  it parses every request as §9.1 says, answers ``400`` and ``404`` where §9.1
  says, serves a page as §9.1's table says, and can be told to misbehave in
  exactly one way per test;
* **every row of §13.21's table**, K01-K30, each registered by :func:`vector`
  and held to the table by ``test_every_row_of_section_13_21_is_run_here``;
* the walk itself (:func:`verifier.entries_pages.walk_entries`) rule by rule, the
  directory reader, the CLI's ``--max-entries``, and the separation §9.1 states:
  the walk reads ``seq`` and nothing else, and §0.5 and §6.4 read the run
  exactly as they read a 1.15 document.

**The defect, shown as the comparison that exposes it** (K29, K30, K07):
``test_one_document_cannot_carry_the_log_past_4000_and_the_walk_can`` serves the
same 4,001-entry log as the publisher's single document — refused whole past
4,000, as read from the publisher's source — and as §9.1's
walk. The first obtains no run at all; the second verifies every entry.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import entry_json, unwrapped  # noqa: E402
from verifier import entries_pages as pages  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    MAX_SAFE_INTEGER,
    EntriesRun,
    Entry,
    EntryError,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    parse_entries,
)
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import (  # noqa: E402
    AvailabilityError,
    CapabilityError,
    Kind,
    Status,
    Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGIN = "https://example.test"
ENTRIES = "/api/transparency/entries"

# ---------------------------------------------------------------------------
# The log G(n) of §13.21
# ---------------------------------------------------------------------------

EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
SALT_DOMAIN = b"scorch:spec-1.16:salt"

#: §13.21's printed entry hashes, computed from §6.3's prose with hashlib and
#: struct by a script that imports nothing of this package. The encoder below
#: must reproduce them, or the log every test here walks is not §13.21's.
PRINTED_HASHES = {
    1: "4180fa4300ad1ddf1f42d745d5c38c732f7c37c0bc17cce0e959a7f465c38bca",
    2: "15f1a406fb78ffe9ed7a0ab18a15bcae7f8abc8e4d125d9572779f8726f68430",
    4000: "61f5c3aa348cea9dcdc981cba1d9c46f1f7b0a94d29b58f37feecd618af6fc25",
    4001: "d8f79a1b04c1309fb859d4bc05664682f3dabaf303c6f4fece944ccf04729488",
    5000: "d5038e2becd9f756201ecd8aa2250e90066cd144664bba7a76fa417492f37e4f",
}

_G: List[Entry] = []


def g_entries(n: int) -> List[Entry]:
    """G's first ``n`` entries (§13.21), built once and cached: the log is
    prefix-closed, so G(n) is always the first n of the longest one built."""
    while len(_G) < n:
        k = len(_G) + 1
        entry = Entry(
            seq=k,
            entry_hash="00" * 32,
            prev_entry_hash=_G[-1].entry_hash if _G else None,
            merkle_root=EMPTY_ROOT,
            leaf_count=0,
            salt_hex=hashlib.sha256(SALT_DOMAIN + struct.pack(">Q", k)).hexdigest(),
            published_at=1_790_000_000_000 + 60_000 * k,
            format_version=3,
            entry_type="daily_root",
            corrects_seq=0,
            correction_reason="",
            tier_stats=(),
        )
        _G.append(replace(entry, entry_hash=entry_hash(entry)))
    return _G[:n]


def g(n: int) -> List[Dict[str, Any]]:
    """G(n)'s elements as §9.1 publishes them — fresh objects on every call, so
    a test may tamper with its own copy."""
    return [entry_json(entry) for entry in g_entries(n)]


def honest_pages(log: List[Dict[str, Any]], limit: int, head: Optional[int] = None) -> List[Dict[str, Any]]:
    """§9.1's walk over ``log`` at one ``limit``, page by page, from the prose:
    each page holds ``after + 1`` through ``min(after + limit, headSeq)``, and
    names a next page while that is short of the head."""
    head = len(log) if head is None else head
    walk: List[Dict[str, Any]] = []
    after: Optional[int] = None
    while True:
        start = after or 0
        end = min(start + limit, head)
        next_after = end if end < head else None
        walk.append(
            {
                "entriesFormatVersion": 2,
                "headSeq": head,
                "after": after,
                "limit": limit,
                "entries": log[start:end],
                "nextAfter": next_after,
            }
        )
        if next_after is None:
            return walk
        after = next_after


def page_bytes(page: Any) -> bytes:
    """A page as the publisher should write it: §9.1's order, no whitespace."""
    if isinstance(page, bytes):
        return page
    return json.dumps(page, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# An origin written from §9.1 — and the publisher's single document, as measured
# ---------------------------------------------------------------------------

Tamper = Callable[[Dict[str, Any]], Any]


class PagedOrigin:
    """An origin that serves §9.1's walk over a live log, written from §9.1.

    ``tamper[n]`` rewrites the n-th entries page served — returning a page, raw
    bytes or an exception to raise — so each hostile case changes one thing.
    ``on_served(n)`` runs after the n-th entries page is served: growth.
    Leaf sets and anchor bundles are served honestly for G's zero-leaf entries:
    an empty leaf set (§7) and an empty bundle (§9.4)."""

    def __init__(self, test: unittest.TestCase, log: List[Dict[str, Any]]) -> None:
        self.log = log
        self.requested: List[str] = []
        self.entries_max_bytes: List[int] = []
        self.tamper: Dict[int, Tamper] = {}
        self.on_served: Optional[Callable[[int], None]] = None
        self.served = 0
        original = fetch.http_get
        fetch.http_get = self.get
        test.addCleanup(setattr, fetch, "http_get", original)

    def entries_requests(self) -> List[str]:
        return [r for r in self.requested if urllib.parse.urlparse(r).path == ENTRIES]

    # -- §9.1's request ---------------------------------------------------------

    def _query(self, url: str, query: str):
        def refuse():
            raise fetch.classify_status(400, url, b'{"error":"The request was malformed."}')

        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        names = [name for name, _ in pairs]
        if len(names) != len(set(names)) or not set(names) <= {"headSeq", "after", "limit"}:
            refuse()
        values = dict(pairs)

        def number(text: str, high: int) -> int:
            if not re.fullmatch(r"[1-9][0-9]*", text) or int(text) > high:
                refuse()
            return int(text)

        limit = number(values["limit"], 1000) if "limit" in values else 1000
        if ("headSeq" in values) != ("after" in values):
            refuse()
        if "headSeq" not in values:
            return None, None, limit
        head = number(values["headSeq"], MAX_SAFE_INTEGER)
        after = number(values["after"], MAX_SAFE_INTEGER)
        if after >= head:
            refuse()
        if head > len(self.log):
            raise fetch.classify_status(404, url, b'{"error":"No such entry."}')
        return head, after, limit

    def page(self, head: int, after: Optional[int], limit: int) -> Dict[str, Any]:
        return honest_pages(self.log, limit, head)[0] if after is None else {
            "entriesFormatVersion": 2,
            "headSeq": head,
            "after": after,
            "limit": limit,
            "entries": self.log[after:min(after + limit, head)],
            "nextAfter": min(after + limit, head) if after + limit < head else None,
        }

    def entries_answer(self, url: str, query: str, max_bytes: int) -> bytes:
        head, after, limit = self._query(url, query)
        if head is None:
            head = len(self.log)
        answer: Any = self.page(head, after, limit)
        self.served += 1
        number = self.served
        if number in self.tamper:
            answer = self.tamper[number](answer)
        if isinstance(answer, Exception):
            raise answer
        body = page_bytes(answer)
        if len(body) > max_bytes:
            # What http_get does with a body beyond its bound.
            raise AvailabilityError(
                "%s returned more than %d bytes; refusing to read further" % (url, max_bytes),
                where=url,
            )
        if self.on_served is not None:
            self.on_served(number)
        return body

    def get(self, url: str, timeout: float = 30.0, max_bytes: int = 0):
        parsed = urllib.parse.urlparse(url)
        self.requested.append(url.split(ORIGIN, 1)[1])
        if parsed.path == ENTRIES:
            self.entries_max_bytes.append(max_bytes)
            return self.entries_answer(url, parsed.query, max_bytes), {}
        match = re.match(r"^/api/transparency/(leaf-sets|anchors)/(\d+)$", parsed.path)
        if match and 1 <= int(match.group(2)) <= len(self.log):
            element = self.log[int(match.group(2)) - 1]
            if match.group(1) == "anchors":
                bundle = {"bundleFormatVersion": 1, "anchors": [],
                          "entry": {"seq": element["seq"], "entryHash": element["entryHash"]}}
                return scj_bytes(bundle), {}
            document = {
                "entryHash": element["entryHash"],
                "leafCount": 0,
                "leafFormatVersion": leaf_format_for(3, "daily_root"),
                "leafSetFormatVersion": 1,
                "leaves": [],
                "merkleRoot": element["merkleRoot"],
                "publishedAt": element["publishedAt"],
                "salt": element["salt"],
                "seq": element["seq"],
            }
            body = scj_bytes(document)
            return body, {"etag": '"%s"' % hashlib.sha256(body).hexdigest()}
        raise fetch.classify_status(404, url, b'{"error":"No such entry."}')


class SingleDocumentOrigin(PagedOrigin):
    """The publisher's §9.1 as read from the publisher's source:
    the single document, ``entriesFormatVersion`` 1, reading no
    query parameter, refused whole — a ``503`` with §9.5's body, never truncated —
    once the chain holds more than 4,000 entries."""

    CAP = 4000

    def entries_answer(self, url: str, query: str, max_bytes: int) -> bytes:
        self.served += 1
        if len(self.log) > self.CAP:
            raise fetch.classify_status(
                503, url, b'{"error":"The entries document is too large to serve."}'
            )
        body = page_bytes({"entriesFormatVersion": 1, "count": len(self.log), "entries": self.log})
        if len(body) > max_bytes:
            raise AvailabilityError(
                "%s returned more than %d bytes; refusing to read further" % (url, max_bytes),
                where=url,
            )
        return body


def run_https(test, log, *, limit=None, tamper=None, on_served=None, origin_class=PagedOrigin,
              **kwargs):
    origin = origin_class(test, log)
    origin.tamper.update(tamper or {})
    origin.on_served = on_served
    if limit is not None:
        kwargs["entries_page_limit"] = limit
    return origin, verify_artifacts(load_from_https(ORIGIN, **kwargs))


# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------


def messages(report, kind) -> List[str]:
    return [f.message for f in report.of_kind(kind)]


#: §13.21's rows, each registered by the tests that run it.
COVERED: Dict[str, List[str]] = {}


def vector(*ids: str):
    def mark(function):
        for identifier in ids:
            COVERED.setdefault(identifier, []).append(function.__name__)
        return function

    return mark


class WalkAssertions(unittest.TestCase):
    def assertRunVerified(self, report, length: int, pages_walked: Optional[int] = None):
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertEqual(messages(report, Kind.CAPABILITY), [])
        self.assertEqual(report.counters.get("entries read"), length)
        self.assertEqual(report.counters.get("entry hashes reproduced"), length)
        for code in ("C1", "C2"):
            self.assertIs(report.conformance[code].status, Status.CHECKED,
                          "%s: %s" % (code, report.conformance[code].detail))
        if pages_walked is not None:
            self.assertEqual(report.counters.get("entries pages walked"), pages_walked)
        self.assertIs(report.verdict(), Verdict.VERIFIED, report.render())

    def assertNoRun(self, report):
        """§9.1: a walk that did not complete is no run — nothing ran over it."""
        self.assertNotIn("entries read", report.counters)
        for code in ("C1", "C2"):
            self.assertIs(report.conformance[code].status, Status.NOT_EXERCISED, code)

    def assertWalkBroken(self, report, *phrases: str):
        integrity = messages(report, Kind.INTEGRITY)
        self.assertEqual(len(integrity), 1, integrity)
        for phrase in phrases:
            self.assertIn(phrase, integrity[0])
        self.assertNoRun(report)
        self.assertIs(report.verdict(), Verdict.FAILED)


# ---------------------------------------------------------------------------
# The log, and what §13.21 prints of it
# ---------------------------------------------------------------------------


class TestTheLogOfSection13_21(unittest.TestCase):
    def test_this_package_s_encoder_reproduces_the_printed_hashes(self):
        log = g_entries(5000)
        for seq, printed in PRINTED_HASHES.items():
            self.assertEqual(log[seq - 1].entry_hash, printed, "G's entry %d" % seq)

    def test_every_preimage_is_160_bytes(self):
        for entry in g_entries(3):
            self.assertEqual(len(entry_preimage(entry)), 160)

    def test_the_printed_table_is_the_one_tested_here(self):
        text = section_13_21()
        for seq, printed in PRINTED_HASHES.items():
            self.assertIn("| %s | `%s` |" % ("{:,}".format(seq), printed), text)

    def test_the_log_is_prefix_closed(self):
        self.assertEqual(g(4000), g(4001)[:4000])


def section_13_21() -> str:
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        spec = handle.read()
    start = spec.index("### 13.21 The paged walk (1.16)")
    return spec[start:]


def section_9_1() -> str:
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        spec = handle.read()
    start = spec.index("### 9.1 `GET /api/transparency/entries")
    return spec[start:spec.index("### 9.2 ", start)]


# ---------------------------------------------------------------------------
# The walk, request by request
# ---------------------------------------------------------------------------


class TestTheRequests(WalkAssertions):
    @vector("K05")
    def test_section_13_21_s_walk_is_exactly_the_requests_it_prints(self):
        origin, report = run_https(self, g(5), limit=2, seqs=[5])
        self.assertEqual(
            origin.entries_requests(),
            [
                ENTRIES + "?limit=2",
                ENTRIES + "?headSeq=5&after=2&limit=2",
                ENTRIES + "?headSeq=5&after=4&limit=2",
            ],
        )
        self.assertRunVerified(report, 5, pages_walked=3)
        for request in origin.entries_requests():
            self.assertIn("GET " + request, section_13_21())

    def test_at_the_default_limit_the_first_request_is_the_url_1_15_asked(self):
        """§9.1: a request naming no limit asks for 1000, the most — so the
        verifier names none, and a 1.15 origin answers the first request as before."""
        origin, report = run_https(self, g(2500), seqs=[2500])
        self.assertEqual(pages.DEFAULT_PAGE_LIMIT, 1000)
        self.assertEqual(
            origin.entries_requests(),
            [ENTRIES, ENTRIES + "?headSeq=2500&after=1000", ENTRIES + "?headSeq=2500&after=2000"],
        )
        self.assertRunVerified(report, 2500, pages_walked=3)

    def test_every_entries_request_is_bounded_by_the_page_bound(self):
        origin, _report = run_https(self, g(7), limit=3, seqs=[7])
        self.assertEqual(origin.entries_max_bytes, [pages.MAX_ENTRIES_PAGE_BYTES] * 3)
        self.assertEqual(pages.MAX_ENTRIES_PAGE_BYTES, 8 * 1024 * 1024)

    def test_a_walk_at_limit_L_is_max_1_ceil_n_over_L_pages(self):
        for n in (0, 1, 2, 5, 6, 7):
            for limit in (1, 2, 3, 5, 1000):
                with self.subTest(n=n, limit=limit):
                    origin, report = run_https(self, g(n), limit=limit, seqs=[1] if n else [])
                    self.assertEqual(len(origin.entries_requests()), max(1, -(-n // limit)))
                    self.assertEqual(report.counters.get("entries read"), n)

    def test_the_empty_log_s_page_is_the_bytes_section_13_21_prints(self):
        printed = re.search(r"^(\{\"entriesFormatVersion\":2,\"headSeq\":0.*\})$", section_13_21(),
                            re.M)
        self.assertIsNotNone(printed)
        self.assertEqual(page_bytes(honest_pages([], 1000)[0]), printed.group(1).encode("utf-8"))

    def test_the_verifier_s_page_limit_is_held_to_section_9_1_s_range(self):
        for bad in (0, 1001):
            with self.subTest(limit=bad):
                with self.assertRaises(fetch.UsageError):
                    load_from_https(ORIGIN, entries_page_limit=bad)


# ---------------------------------------------------------------------------
# Honest walks, K01-K09
# ---------------------------------------------------------------------------


class TestHonestWalks(WalkAssertions):
    @vector("K01")
    def test_the_empty_log_is_one_page_and_nothing_verified(self):
        origin, report = run_https(self, [])
        self.assertEqual(origin.entries_requests(), [ENTRIES])
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertEqual(report.counters.get("entries read"), 0)
        self.assertEqual(report.counters.get("entries pages walked"), 1)
        # §6.4: an empty run is "nothing was verified", whatever carried it.
        self.assertIn("nothing was verified", " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertIs(report.verdict(), Verdict.NOTHING_VERIFIED)

    @vector("K02")
    def test_one_entry_one_page(self):
        origin, report = run_https(self, g(1))
        self.assertEqual(origin.entries_requests(), [ENTRIES])
        self.assertRunVerified(report, 1, pages_walked=1)

    @vector("K03")
    def test_one_full_page_that_is_the_last(self):
        origin, report = run_https(self, g(5), limit=5)
        self.assertEqual(origin.entries_requests(), [ENTRIES + "?limit=5"])
        self.assertRunVerified(report, 5, pages_walked=1)

    @vector("K04")
    def test_a_full_page_then_a_page_of_one(self):
        origin, report = run_https(self, g(6), limit=5)
        self.assertEqual(
            origin.entries_requests(), [ENTRIES + "?limit=5", ENTRIES + "?headSeq=6&after=5&limit=5"]
        )
        self.assertRunVerified(report, 6, pages_walked=2)

    @vector("K05")
    def test_pages_of_two_two_and_one(self):
        _origin, report = run_https(self, g(5), limit=2)
        self.assertRunVerified(report, 5, pages_walked=3)

    @vector("K06")
    def test_pages_that_divide_the_log_evenly_and_a_full_last_page(self):
        origin, report = run_https(self, g(6), limit=2)
        self.assertEqual(len(origin.entries_requests()), 3)
        self.assertRunVerified(report, 6, pages_walked=3)

    @vector("K07")
    def test_a_log_past_4000_four_full_pages_and_a_page_of_one(self):
        origin, report = run_https(self, g(4001), seqs=[4001])
        self.assertEqual(
            origin.entries_requests(),
            [ENTRIES] + [ENTRIES + "?headSeq=4001&after=%d" % a for a in (1000, 2000, 3000, 4000)],
        )
        self.assertRunVerified(report, 4001, pages_walked=5)
        self.assertIn("entries (§9.1): walked 5 page(s), pinned at headSeq 4001: " + ORIGIN + ENTRIES,
                      report.lines)

    @vector("K08")
    def test_five_full_pages_of_a_5000_entry_log(self):
        origin, report = run_https(self, g(5000), seqs=[5000])
        self.assertEqual(len(origin.entries_requests()), 5)
        self.assertRunVerified(report, 5000, pages_walked=5)

    @vector("K08")
    def test_every_entry_of_the_long_log_is_discovered_and_bound(self):
        """The run is the chain for everything that binds to it: with no seqs
        given, every one of G(1,200)'s entries has its leaf set and bundle asked
        for, and each binds (C3)."""
        origin, report = run_https(self, g(1200), limit=500, max_leaf_sets=1200)
        self.assertEqual(sum(r.startswith("/api/transparency/leaf-sets/") for r in origin.requested),
                         1200)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertRunVerified(report, 1200, pages_walked=3)


class TestGrowthIsOutsideTheWalk(WalkAssertions):
    @vector("K09")
    def test_the_head_stays_pinned_while_the_log_grows(self):
        live = g(5)
        grown = g(8)

        def grow(number):
            if number == 1:
                live.extend(grown[5:])  # 6, 7 and 8 appended after the first page

        origin, report = run_https(self, live, limit=2, on_served=grow)
        self.assertEqual(len(origin.log), 8, "the origin's log grew while the walk ran")
        self.assertEqual(
            origin.entries_requests(),
            [ENTRIES + "?limit=2", ENTRIES + "?headSeq=5&after=2&limit=2",
             ENTRIES + "?headSeq=5&after=4&limit=2"],
        )
        # Exactly the prefix the first page pinned: verified, and nothing more.
        self.assertRunVerified(report, 5, pages_walked=3)
        for seq in (6, 7, 8):
            self.assertNotIn("/api/transparency/leaf-sets/%d" % seq, origin.requested)
            self.assertNotIn("/api/transparency/anchors/%d" % seq, origin.requested)
        # And the entries appended meanwhile are a later walk's: it reads them.
        later_origin, later = run_https(self, live, limit=2)
        self.assertEqual(later_origin.entries_requests()[0], ENTRIES + "?limit=2")
        self.assertRunVerified(later, 8, pages_walked=4)

    @vector("K09")
    def test_growth_after_the_first_page_never_reaches_the_run_at_any_page(self):
        for pinned, limit in ((5, 1), (5, 2), (5, 4), (4001, 1000)):
            with self.subTest(pinned=pinned, limit=limit):
                live = g(pinned)
                more = g(pinned + 7)[pinned:]
                origin, report = run_https(
                    self, live, limit=limit, seqs=[1],
                    on_served=lambda number: live.extend(more) if number == 1 else None,
                )
                self.assertRunVerified(report, pinned)
                for request in origin.entries_requests()[1:]:
                    self.assertIn("headSeq=%d&" % pinned, request)


# ---------------------------------------------------------------------------
# The rules, K10-K23 and K26
# ---------------------------------------------------------------------------


def on_page(number: int, change: Tamper) -> Dict[int, Tamper]:
    return {number: change}


def replaced(**members) -> Tamper:
    def change(page):
        page = dict(page)
        page.update(members)
        return page

    return change


class TestTheRules(WalkAssertions):
    @vector("K10")
    def test_a_gap_at_the_boundary(self):
        log = g(5)
        origin, report = run_https(self, log, limit=2,
                                   tamper=on_page(2, replaced(entries=[log[3], log[4]])))
        self.assertWalkBroken(report, "is at seq 4 where seq 3 was due", "a gap", "rule 4")
        self.assertEqual(len(origin.entries_requests()), 2, "the walk stopped at page 2")

    @vector("K11")
    def test_a_duplicate_across_the_boundary(self):
        log = g(5)
        _origin, report = run_https(self, log, limit=2,
                                    tamper=on_page(2, replaced(entries=[log[1], log[2]])))
        self.assertWalkBroken(report, "repeats seq 2", "a duplicate", "rule 4")

    @vector("K11")
    def test_a_duplicate_within_a_page(self):
        log = g(5)
        _origin, report = run_https(self, log, limit=2,
                                    tamper=on_page(1, replaced(entries=[log[0], log[0]])))
        self.assertWalkBroken(report, "entry 2 of the page repeats seq 1", "rule 4")

    @vector("K12")
    def test_a_page_out_of_order(self):
        log = g(5)
        _origin, report = run_https(self, log, limit=2,
                                    tamper=on_page(1, replaced(entries=[log[1], log[0]])))
        self.assertWalkBroken(report, "out of order", "rule 4")

    @vector("K12")
    def test_a_step_back_across_the_boundary(self):
        log = g(6)
        _origin, report = run_https(self, log, limit=3,
                                    tamper=on_page(2, replaced(entries=[log[0], log[4], log[5]])))
        self.assertWalkBroken(report, "steps back to seq 1 where seq 4 was due", "rule 4")

    @vector("K13")
    def test_the_head_moving_in_the_middle_of_the_walk(self):
        log = g(8)
        _origin, report = run_https(self, log[:5], limit=2,
                                    tamper=on_page(2, replaced(headSeq=8)))
        self.assertWalkBroken(report, "headSeq 8", "pinned headSeq 5", "rule 3")

    @vector("K13")
    def test_a_server_that_ignores_the_pin_and_serves_its_live_head(self):
        """The defect the pin exists for: an origin that reads its newest entry
        again on every request. The log grew, and the walk says the head moved —
        never that the log is longer, and never a run of entries it did not pin."""
        live = g(5)
        more = g(8)[5:]
        origin = PagedOrigin(self, live)
        honest_page = origin.page

        def unpinned(head, after, limit):
            return honest_page(len(origin.log), after, limit)

        origin.page = unpinned
        origin.on_served = lambda number: live.extend(more) if number == 1 else None
        report = verify_artifacts(load_from_https(ORIGIN, entries_page_limit=2))
        self.assertWalkBroken(report, "headSeq 8", "pinned headSeq 5", "rule 3")

    @vector("K14")
    def test_the_first_page_served_again_as_the_second(self):
        log = g(5)
        first = honest_pages(log, 2)[0]
        origin, report = run_https(self, log, limit=2, tamper=on_page(2, lambda _page: first))
        self.assertWalkBroken(report, "its after is null", "the walk's cursor is 2", "rule 1")
        self.assertEqual(len(origin.entries_requests()), 2)

    @vector("K15")
    def test_the_first_page_claiming_to_be_the_last(self):
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(1, replaced(nextAfter=None)))
        self.assertWalkBroken(report, "ends the walk after seq 2", "head is seq 5", "rule 7")

    @vector("K16")
    def test_an_empty_page_that_ends_the_walk_short_of_its_head(self):
        _origin, report = run_https(self, g(5), limit=2,
                                    tamper=on_page(2, replaced(entries=[], nextAfter=None)))
        self.assertWalkBroken(report, "ends the walk after seq 2", "rule 7")

    @vector("K17")
    def test_an_empty_page_that_continues(self):
        _origin, report = run_https(self, g(5), limit=2,
                                    tamper=on_page(2, replaced(entries=[], nextAfter=3)))
        self.assertWalkBroken(report, "holds 0 entries, not its limit of 2", "rule 6")

    @vector("K17")
    def test_an_endless_walk_of_empty_pages_is_refused_at_its_first_page(self):
        """A hostile origin whose every page is empty and names a later cursor
        would hold a walker that follows nextAfter for ever; rule 6 refuses the
        first such page, so the walk makes two requests and stops."""

        def endless(page):
            after = page["after"] or 0
            return dict(page, entries=[], nextAfter=after + 1)

        origin = PagedOrigin(self, g(5))
        origin.tamper = {n: endless for n in range(1, 50)}
        report = verify_artifacts(load_from_https(ORIGIN, entries_page_limit=2))
        self.assertEqual(len(origin.entries_requests()), 1)
        self.assertWalkBroken(report, "rule 6")

    @vector("K18")
    def test_a_continuation_at_the_head(self):
        _origin, report = run_https(self, g(6), limit=2, tamper=on_page(3, replaced(nextAfter=6)))
        self.assertWalkBroken(report, "names a next page after seq 6, which is the walk's head",
                              "rule 6")

    @vector("K19")
    def test_a_cursor_that_regresses(self):
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(1, replaced(nextAfter=1)))
        self.assertWalkBroken(report, "its nextAfter is 1", "last entry is at seq 2", "rule 6")

    @vector("K20")
    def test_an_entry_beyond_the_head(self):
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(1, replaced(headSeq=1)))
        self.assertWalkBroken(report, "at seq 2, beyond the walk's headSeq 1", "rule 5")

    @vector("K20")
    def test_entries_on_the_empty_log_s_page(self):
        _origin, report = run_https(self, g(1), tamper=on_page(1, replaced(headSeq=0)))
        self.assertWalkBroken(report, "at seq 1, beyond the walk's headSeq 0", "rule 5")

    @vector("K21")
    def test_more_entries_than_the_page_s_limit(self):
        log = g(5)
        _origin, report = run_https(self, log, limit=2,
                                    tamper=on_page(1, replaced(entries=log[:3], nextAfter=3)))
        self.assertWalkBroken(report, "holds 3 entries, more than its limit of 2", "rule 2")

    @vector("K22")
    def test_every_malformed_paging_member_is_refused(self):
        cases = {
            "headSeq a string": (1, replaced(headSeq="5"), "headSeq must be an integer, got str"),
            "headSeq a float": (1, replaced(headSeq=5.0), "headSeq must be an integer, got float"),
            "headSeq a boolean": (1, replaced(headSeq=True), "headSeq must be an integer, got bool"),
            "headSeq negative": (1, replaced(headSeq=-1), "headSeq is outside 0 <= n <="),
            "headSeq 2^53": (1, replaced(headSeq=2 ** 53), "headSeq is outside 0 <= n <="),
            "headSeq 2^64": (1, replaced(headSeq=2 ** 64), "headSeq is outside 0 <= n <="),
            "after 0": (1, replaced(after=0), "after is outside 1 <= n <="),
            "after a string": (2, replaced(after="2"), "after must be null or an integer, got str"),
            "limit 0": (1, replaced(limit=0), "limit is outside 1 <= n <= 1000"),
            "limit 1001": (1, replaced(limit=1001), "limit is outside 1 <= n <= 1000"),
            "limit null": (1, replaced(limit=None), "limit must be an integer, got null"),
            "nextAfter 0": (1, replaced(nextAfter=0), "nextAfter is outside 1 <= n <="),
            "nextAfter a float": (1, replaced(nextAfter=2.5),
                                  "nextAfter must be null or an integer, got float"),
            "entries an object": (1, replaced(entries={}), "entries must be an array, got dict"),
            "a member missing": (1, lambda p: {k: v for k, v in p.items() if k != "after"},
                                 "is missing the required member 'after'"),
            "a member added": (1, replaced(count=5),
                               "carries 1 member entriesFormatVersion 2 does not define"),
            "page 2 an array": (2, lambda p: p["entries"], "must be a JSON object, got list"),
            "page 2 not JSON": (2, lambda p: b"{\"entriesFormatVersion\": 2,", "not a UTF-8 JSON"),
            "page 2 not UTF-8": (2, lambda p: b"\xff\xfe", "not a UTF-8 JSON"),
            "page 2 version a string": (2, replaced(entriesFormatVersion="2"),
                                        "entriesFormatVersion must be an integer, got str"),
            "page 2 version missing": (
                2, lambda p: {k: v for k, v in p.items() if k != "entriesFormatVersion"},
                "is missing the required member 'entriesFormatVersion'"),
        }
        for name, (number, change, phrase) in cases.items():
            with self.subTest(case=name):
                _origin, report = run_https(self, g(5), limit=2, tamper=on_page(number, change))
                self.assertWalkBroken(report, phrase)

    @vector("K22")
    def test_a_first_answer_whose_version_is_not_the_integer_2_goes_to_the_single_reader(self):
        """``2.0`` and ``true`` do not declare a page; the single-document reader
        refuses an envelope whose version is not an integer, as 1.15 did."""
        for bad in (2.0, True, "2"):
            with self.subTest(version=bad):
                _origin, report = run_https(
                    self, g(5), limit=2, tamper=on_page(1, replaced(entriesFormatVersion=bad))
                )
                integrity = messages(report, Kind.INTEGRITY)
                self.assertEqual(len(integrity), 1, integrity)
                self.assertIn("entriesFormatVersion is missing or is not an integer", integrity[0])
                self.assertIs(report.verdict(), Verdict.FAILED)

    @vector("K22")
    def test_a_malformed_value_is_never_echoed(self):
        """An origin chooses the digits of a JSON integer."""
        huge = 10 ** 400
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(1, replaced(headSeq=huge)))
        self.assertNotIn(str(huge)[:50], " ".join(messages(report, Kind.INTEGRITY)))
        log = g(5)
        broken = dict(log[2], seq=huge)
        _origin, report = run_https(self, log, limit=2,
                                    tamper=on_page(2, replaced(entries=[broken, log[3]])))
        self.assertWalkBroken(report, "has a seq outside 1 <= n <= 2^53-1 where seq 3 was due")
        self.assertNotIn(str(huge)[:50], " ".join(messages(report, Kind.INTEGRITY)))

    @vector("K23")
    def test_an_element_whose_seq_is_not_an_integer(self):
        log = g(5)
        for name, element, phrase in (
            ("a string", dict(log[2], seq="3"), "has a seq that is not an integer, got str"),
            ("a float", dict(log[2], seq=3.0), "has a seq that is not an integer, got float"),
            ("a boolean", dict(log[0], seq=True), "has a seq that is not an integer, got bool"),
            ("missing", {k: v for k, v in log[2].items() if k != "seq"}, "has no seq"),
            ("not an object", "entry 3", "is not a JSON object"),
        ):
            with self.subTest(case=name):
                number = 1 if name == "a boolean" else 2
                entries = [element, log[1]] if number == 1 else [element, log[3]]
                _origin, report = run_https(self, log, limit=2,
                                            tamper=on_page(number, replaced(entries=entries)))
                self.assertWalkBroken(report, phrase, "rule 4")

    @vector("K26")
    def test_the_single_document_in_answer_to_a_later_request(self):
        log = g(5)
        document = {"entriesFormatVersion": 1, "count": 5, "entries": log}
        _origin, report = run_https(self, log, limit=2, tamper=on_page(2, lambda _p: document))
        self.assertWalkBroken(report, "it is the single entries document", "rule 3")

    @vector("K10", "K11", "K12", "K13", "K14", "K15", "K16", "K17", "K18", "K19", "K20", "K21")
    def test_no_broken_walk_runs_section_6_4_over_the_pages_it_did_obtain(self):
        """§9.1: entries 1 to k of a head H are not a run the publisher named.
        A walk broken at page 3 of G(6) obtained four good entries, and nothing
        is said of them: no hash recomputed, no salt compared, no leaf set asked."""
        log = g(6)
        origin, report = run_https(self, log, limit=2, tamper=on_page(3, replaced(nextAfter=6)))
        self.assertNoRun(report)
        self.assertNotIn("entry hashes reproduced", report.counters)
        self.assertIs(report.conformance["C8"].status, Status.NOT_EXERCISED)
        self.assertFalse(any(r.startswith("/api/transparency/leaf-sets/") for r in origin.requested))
        self.assertFalse(any(r.startswith("/api/transparency/anchors/") for r in origin.requested))


# ---------------------------------------------------------------------------
# Not obtained, K24, K25, K28 — and the statuses that are not availability
# ---------------------------------------------------------------------------


class TestNotObtained(WalkAssertions):
    def assertNotObtained(self, report, *phrases):
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        availability = " ".join(messages(report, Kind.AVAILABILITY))
        for phrase in phrases:
            self.assertIn(phrase, availability)
        self.assertNoRun(report)
        self.assertIs(report.verdict(), Verdict.NOTHING_VERIFIED)

    @vector("K24")
    def test_a_later_page_not_obtained_leaves_no_run(self):
        statuses = {
            "404": fetch.classify_status(404, ORIGIN + ENTRIES, b'{"error":"No such entry."}'),
            "503": fetch.classify_status(503, ORIGIN + ENTRIES, b'{"error":"Try again."}'),
            "a bare 500": fetch.classify_status(500, ORIGIN + ENTRIES, b"<html>proxy</html>"),
            "400": fetch.classify_status(400, ORIGIN + ENTRIES, b'{"error":"Malformed."}'),
            "a transport failure": fetch.AvailabilityError("could not reach the origin",
                                                           where=ORIGIN + ENTRIES),
        }
        for name, error in statuses.items():
            with self.subTest(status=name):
                origin, report = run_https(self, g(5), limit=2,
                                           tamper=on_page(2, lambda _p, e=error: e))
                self.assertNotObtained(report, "page 2 of the entries walk (§9.1) was not obtained",
                                       "The pages before it are not a shorter run")
                self.assertEqual(len(origin.entries_requests()), 2)
                self.assertEqual(messages(report, Kind.USAGE), [], "a 400 is not the reader's")

    @vector("K24")
    def test_the_first_page_not_obtained_says_what_a_shut_publication_answers(self):
        error = fetch.classify_status(404, ORIGIN + ENTRIES, b'{"error":"Not published."}')
        _origin, report = run_https(self, g(5), tamper=on_page(1, lambda _p: error))
        self.assertNotObtained(report, "page 1 of the entries walk (§9.1) was not obtained",
                               "publication is shut")
        self.assertNotIn("NOT YET IMPLEMENTED", unwrapped(report.render()))

    @vector("K24")
    def test_a_real_transport_failure_through_http_get(self):
        """The socket path, not a stub of it: a URLError inside http_get is
        availability for the walk like any page not obtained."""
        original = fetch._OPENER

        class Refusing:
            def open(self, request, timeout=None):
                raise urllib.error.URLError("connection refused")

        fetch._OPENER = Refusing()
        self.addCleanup(setattr, fetch, "_OPENER", original)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertNotObtained(report, "connection refused", "page 1 of the entries walk")

    def test_the_documented_500_is_the_integrity_state_and_501_capability(self):
        integrity = fetch.classify_status(500, ORIGIN + ENTRIES, b'{"error":"Will not stand."}')
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(2, lambda _p: integrity))
        self.assertEqual(len(messages(report, Kind.INTEGRITY)), 1)
        self.assertIn("This is the integrity state", messages(report, Kind.INTEGRITY)[0])
        self.assertNoRun(report)
        capability = fetch.classify_status(501, ORIGIN + ENTRIES)
        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(2, lambda _p: capability))
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertEqual(len(messages(report, Kind.CAPABILITY)), 1)
        self.assertNoRun(report)

    @vector("K25")
    def test_a_page_beyond_the_reader_s_bound(self):
        def swollen(page):
            # Two entries of 5 MiB each: a 10 MiB page, past the 8 MiB bound.
            entries = [dict(element, correctionReason="x" * (5 << 20)) for element in page["entries"]]
            return dict(page, entries=entries)

        _origin, report = run_https(self, g(5), limit=2, tamper=on_page(2, swollen))
        self.assertNotObtained(report, "returned more than %d bytes" % pages.MAX_ENTRIES_PAGE_BYTES,
                               "page 2 of the entries walk")

    def test_a_page_just_within_the_bound_is_read(self):
        """The bound is not a ceiling on honest pages: a 7 MiB page of entries
        whose reasons are long is read, and its entries reach §0.5 — which
        refuses a daily root with a correction reason, once, as malformed."""
        log = g(2)
        long = dict(log[1], correctionReason="y" * (7 << 20))
        _origin, report = run_https(self, log, tamper=on_page(1, replaced(entries=[log[0], long])))
        self.assertEqual(report.counters.get("entries read"), 2)
        self.assertIn("entries refused as malformed", report.counters)

    @vector("K28")
    def test_a_head_beyond_the_reader_s_bound_is_not_walked(self):
        origin, report = run_https(self, g(5), limit=2, max_entries=4)
        self.assertEqual(len(origin.entries_requests()), 1, "no later page is requested")
        self.assertNotObtained(report, "pins headSeq 5", "more than the 4 this verifier walks",
                               "raise --max-entries")

    def test_the_reader_s_bound_is_the_head_not_a_ceiling_on_the_log(self):
        _origin, report = run_https(self, g(5), limit=2, max_entries=5, seqs=[5])
        self.assertRunVerified(report, 5)
        self.assertGreaterEqual(pages.DEFAULT_MAX_CHAIN_ENTRIES, 10_000_000)


# ---------------------------------------------------------------------------
# Versions, K26-K27
# ---------------------------------------------------------------------------


class TestVersions(WalkAssertions):
    @vector("K27")
    def test_a_page_version_this_build_does_not_implement_is_capability(self):
        tamper = {n: replaced(entriesFormatVersion=3) for n in range(1, 4)}
        _origin, report = run_https(self, g(5), limit=2, tamper=tamper)
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        capability = messages(report, Kind.CAPABILITY)
        self.assertEqual(len(capability), 1, capability)
        self.assertIn("entriesFormatVersion 3", capability[0])
        self.assertIn("implements 1 and 2", capability[0])
        self.assertIs(report.verdict(), Verdict.NOTHING_VERIFIED)

    @vector("K27")
    def test_a_later_page_at_a_version_this_build_does_not_implement_is_capability(self):
        _origin, report = run_https(self, g(5), limit=2,
                                    tamper=on_page(2, replaced(entriesFormatVersion=7)))
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        capability = messages(report, Kind.CAPABILITY)
        self.assertEqual(len(capability), 1, capability)
        self.assertIn("entriesFormatVersion 7", capability[0])
        self.assertNoRun(report)


# ---------------------------------------------------------------------------
# The single document, K29-K30 — and the defect itself
# ---------------------------------------------------------------------------


class TestTheSingleDocument(WalkAssertions):
    @vector("K29")
    def test_the_publisher_s_document_past_4000_entries_obtains_no_run(self):
        origin, report = run_https(self, g(4001), origin_class=SingleDocumentOrigin)
        self.assertEqual(origin.entries_requests(), [ENTRIES])
        availability = " ".join(messages(report, Kind.AVAILABILITY))
        self.assertIn("503 from", availability)
        self.assertIn("a statement about a database, not about the ledger", availability)
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertNoRun(report)
        self.assertIs(report.verdict(), Verdict.NOTHING_VERIFIED)

    @vector("K30")
    def test_the_publisher_s_document_of_4000_entries_is_the_whole_run_noted(self):
        _origin, report = run_https(self, g(4000), origin_class=SingleDocumentOrigin, seqs=[4000])
        self.assertRunVerified(report, 4000)
        self.assertNotIn("entries pages walked", report.counters)
        notes = [f for f in report.of_kind(Kind.NOTE) if "not with a page of 1.16's walk" in f.message]
        self.assertEqual(len(notes), 1)
        self.assertIn("a note about the publisher's conformance, not a fault in the record",
                      notes[0].message)

    @vector("K07", "K29", "K30")
    def test_one_document_cannot_carry_the_log_past_4000_and_the_walk_can(self):
        """The comparison that shows why the walk exists: the same 4,001-entry
        log, served as the publisher serves its single document — refused whole
        past 4,000 — and as §9.1's walk."""
        log = g(4001)
        _origin, capped = run_https(self, log, origin_class=SingleDocumentOrigin, seqs=[4001])
        self.assertNoRun(capped)
        self.assertIs(capped.verdict(), Verdict.NOTHING_VERIFIED)
        _origin, walked = run_https(self, log, seqs=[4001])
        self.assertRunVerified(walked, 4001, pages_walked=5)
        # The cap is the only difference: a log one entry shorter is served whole.
        _origin, under = run_https(self, log[:4000], origin_class=SingleDocumentOrigin, seqs=[4000])
        self.assertRunVerified(under, 4000)

    def test_the_single_document_from_an_origin_is_bounded_as_a_page_is(self):
        """§9.1: from an origin the single document is one response like any page.
        1.15 read up to 64 MiB of it; a document past the page bound is now not
        obtained — availability, never a finding."""
        log = g(2)
        log[1] = dict(log[1], correctionReason="z" * (9 << 20))
        origin, report = run_https(self, log, origin_class=SingleDocumentOrigin)
        self.assertEqual(origin.entries_max_bytes, [pages.MAX_ENTRIES_PAGE_BYTES])
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertIn("returned more than %d bytes" % pages.MAX_ENTRIES_PAGE_BYTES,
                      " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertNoRun(report)

    def test_one_page_is_not_the_run(self):
        """A reader that takes the first answer as the whole run — 1.15's one
        request — has 1,000 of G(4,001)'s entries: the single-document reader
        refuses a page rather than verify a prefix. (1.15 itself read the page's
        version 2 as one it did not implement.)"""
        first = honest_pages(g(4001), 1000)[0]
        with self.assertRaises(EntryError) as caught:
            parse_entries(json.loads(page_bytes(first)), "first page")
        self.assertIn("is a page of §9.1's walk", str(caught.exception))

    def test_a_bare_array_from_the_origin_keeps_1_1_s_note_and_gets_no_second(self):
        origin = PagedOrigin(self, g(2))
        origin.tamper = {1: lambda page: g(2)}
        report = verify_artifacts(load_from_https(ORIGIN, seqs=[2]))
        self.assertRunVerified(report, 2)
        notes = " ".join(messages(report, Kind.NOTE))
        self.assertIn("bare JSON array", notes)
        self.assertNotIn("not with a page of 1.16's walk", notes)

    def test_the_single_document_from_a_directory_is_read_as_before_with_no_note(self):
        directory = tempfile.mkdtemp(prefix="scorch-1-16-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        with open(os.path.join(directory, "entries.json"), "wb") as handle:
            handle.write(page_bytes({"entriesFormatVersion": 1, "count": 3, "entries": g(3)}))
        report = verify_artifacts(load_from_directory(directory))
        self.assertRunVerified(report, 3)
        self.assertNotIn("not with a page of 1.16's walk", unwrapped(report.render()))


# ---------------------------------------------------------------------------
# Pages saved to a directory
# ---------------------------------------------------------------------------


class TestTheDirectory(WalkAssertions):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-1-16-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def save(self, walk, names=None):
        for number, page in enumerate(walk, start=1):
            name = names[number - 1] if names else "entries-%d.json" % number
            with open(os.path.join(self.directory, name), "wb") as handle:
                handle.write(page_bytes(page))

    def verify(self, **kwargs):
        return verify_artifacts(load_from_directory(self.directory, **kwargs))

    @vector("K01", "K02", "K03", "K04", "K05", "K06", "K07", "K08")
    def test_every_honest_walk_verifies_from_its_saved_pages(self):
        for vector_id, n, limit in (("K02", 1, 1000), ("K03", 5, 5), ("K04", 6, 5),
                                    ("K05", 5, 2), ("K06", 6, 2), ("K07", 4001, 1000),
                                    ("K08", 5000, 1000)):
            with self.subTest(vector=vector_id):
                shutil.rmtree(self.directory)
                os.makedirs(self.directory)
                self.save(honest_pages(g(n), limit))
                self.assertRunVerified(self.verify(), n, pages_walked=-(-n // limit))
        shutil.rmtree(self.directory)
        os.makedirs(self.directory)
        self.save(honest_pages([], 1000))
        report = self.verify()
        self.assertEqual(report.counters.get("entries read"), 0)
        self.assertIs(report.verdict(), Verdict.NOTHING_VERIFIED)

    def test_saved_pages_at_different_limits_still_walk(self):
        """No request was made, so no limit is held to one (§9.1 rule 1); every
        page is still held to its own."""
        log = g(5)
        walk = [
            dict(honest_pages(log, 3)[0]),
            {"entriesFormatVersion": 2, "headSeq": 5, "after": 3, "limit": 1000,
             "entries": log[3:], "nextAfter": None},
        ]
        self.save(walk)
        self.assertRunVerified(self.verify(), 5, pages_walked=2)

    def test_a_page_the_walk_asks_for_that_is_not_there(self):
        self.save(honest_pages(g(5), 2)[:2])
        report = self.verify()
        self.assertIn("entries-3.json is not in the directory", " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertNoRun(report)
        self.assertNotIn("no entries document (§9.1) was present", unwrapped(report.render()))

    def test_a_page_past_the_end_of_the_walk_is_listed_not_read(self):
        walk = honest_pages(g(5), 2)
        self.save(walk + [walk[0]])
        report = self.verify()
        self.assertRunVerified(report, 5)
        self.assertIn("page 4 of the entries walk was not reached by the walk",
                      " ".join(messages(report, Kind.NOTE)))

    def test_a_broken_saved_walk_is_the_same_finding_as_a_broken_served_one(self):
        log = g(5)
        walk = honest_pages(log, 2)
        walk[1] = dict(walk[1], entries=[log[3], log[4]])
        self.save(walk)
        self.assertWalkBroken(self.verify(), "a gap", "rule 4")

    def test_a_page_not_named_as_a_page_is_listed_and_not_walked(self):
        self.save(honest_pages(g(2), 1000), names=["entries.json"])
        report = self.verify()
        notes = " ".join(messages(report, Kind.NOTE))
        self.assertIn("not named entries-<page>.json, so it was not walked", notes)
        self.assertIn("no entries document (§9.1) was present", " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertNoRun(report)

    def test_pages_beside_a_single_document_are_the_reader_s_to_resolve(self):
        self.save(honest_pages(g(2), 1000))
        with open(os.path.join(self.directory, "entries.json"), "wb") as handle:
            handle.write(page_bytes({"entriesFormatVersion": 1, "count": 2, "entries": g(2)}))
        report = self.verify()
        self.assertIn("were found beside the entries document", " ".join(messages(report, Kind.USAGE)))
        self.assertIs(report.verdict(), Verdict.USAGE)

    def test_a_single_document_saved_as_page_one_is_the_single_document(self):
        with open(os.path.join(self.directory, "entries-1.json"), "wb") as handle:
            handle.write(page_bytes({"entriesFormatVersion": 1, "count": 3, "entries": g(3)}))
        report = self.verify()
        self.assertRunVerified(report, 3)
        self.assertNotIn("entries pages walked", report.counters)

    def test_a_saved_page_beyond_the_bound_is_not_read(self):
        walk = honest_pages(g(2), 1)
        self.save(walk)
        with open(os.path.join(self.directory, "entries-2.json"), "ab") as handle:
            handle.write(b" " * pages.MAX_ENTRIES_PAGE_BYTES)
        report = self.verify()
        self.assertIn("beyond the %d this verifier reads of one page" % pages.MAX_ENTRIES_PAGE_BYTES,
                      " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertNoRun(report)

    def test_a_saved_page_that_is_not_json_at_page_one(self):
        with open(os.path.join(self.directory, "entries-1.json"), "wb") as handle:
            handle.write(b"not json")
        report = self.verify()
        self.assertIn("could not be read as JSON", " ".join(messages(report, Kind.AVAILABILITY)))
        self.assertNoRun(report)

    @vector("K28")
    def test_the_cli_carries_the_reader_s_bound(self):
        self.save(honest_pages(g(5), 2))
        for argv, verdict in ((["--max-entries", "4"], "NOTHING VERIFIED"), ([], "VERIFIED")):
            with self.subTest(argv=argv):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main(["--dir", self.directory] + argv)
                self.assertIn("VERDICT: %s" % verdict, out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--dir", self.directory, "--max-entries", "-1"])
        self.assertIn("--max-entries must not be negative", unwrapped(out.getvalue()))


# ---------------------------------------------------------------------------
# The walk alone — no origin, no report
# ---------------------------------------------------------------------------


def walk_of(walk_pages, requested_limit=None, max_entries=pages.DEFAULT_MAX_CHAIN_ENTRIES):
    seen = []

    def get_page(head, after, number):
        seen.append((head, after))
        if number > len(walk_pages):
            raise AvailabilityError("no page %d" % number, where="page-%d" % number)
        page = walk_pages[number - 1]
        if isinstance(page, Exception):
            raise page
        return page_bytes(page), "page-%d" % number

    return pages.walk_entries(get_page, "the walk", requested_limit, max_entries), seen


class TestTheWalkAlone(unittest.TestCase):
    def test_a_complete_walk_is_exactly_the_run_and_asks_with_the_pinned_head(self):
        log = g(7)
        walk, seen = walk_of(honest_pages(log, 3), requested_limit=3)
        self.assertEqual(walk.status, pages.COMPLETE)
        self.assertEqual(seen, [(None, None), (7, 3), (7, 6)])
        run = walk.run()
        self.assertIsInstance(run, EntriesRun)
        self.assertEqual((run.head_seq, run.pages), (7, 3))
        self.assertEqual([element["seq"] for element in run.elements], list(range(1, 8)))
        self.assertEqual(list(run.elements), log)

    def test_only_a_complete_walk_is_a_run(self):
        log = g(5)
        for name, walk_pages in (
            ("not obtained", honest_pages(log, 2)[:2]),
            ("broken", [dict(honest_pages(log, 2)[0], nextAfter=None)]),
            ("single document", [{"entriesFormatVersion": 1, "count": 0, "entries": []}]),
        ):
            with self.subTest(case=name):
                walk, _seen = walk_of(walk_pages)
                self.assertNotEqual(walk.status, pages.COMPLETE)
                with self.assertRaises(ValueError):
                    walk.run()

    def test_a_limit_other_than_the_one_asked_for_breaks_rule_one(self):
        walk, _seen = walk_of(honest_pages(g(5), 2), requested_limit=3)
        self.assertEqual(walk.status, pages.FAILED)
        self.assertIn("it states limit 2, and limit 3 was asked for (rule 1)", walk.findings[-1].message)

    def test_at_the_default_limit_a_page_states_1000(self):
        log = g(5)
        walk, _seen = walk_of(honest_pages(log, 5), requested_limit=pages.DEFAULT_PAGE_LIMIT)
        self.assertEqual(walk.status, pages.FAILED)
        self.assertIn("limit 1000 was asked for", walk.findings[-1].message)
        walk, _seen = walk_of(honest_pages(log, 1000), requested_limit=pages.DEFAULT_PAGE_LIMIT)
        self.assertEqual(walk.status, pages.COMPLETE)

    def test_the_first_answer_is_asked_its_version_first(self):
        for name, answer, expected in (
            ("the single document", {"entriesFormatVersion": 1, "count": 0, "entries": []},
             pages.SINGLE_DOCUMENT),
            ("a bare array", [], pages.SINGLE_DOCUMENT),
            ("a later version", {"entriesFormatVersion": 3}, pages.SINGLE_DOCUMENT),
            ("not JSON", b"<html>", pages.SINGLE_DOCUMENT),
            ("version 2.0", {"entriesFormatVersion": 2.0}, pages.SINGLE_DOCUMENT),
            ("a page", honest_pages([], 1000)[0], pages.COMPLETE),
            ("a malformed page", {"entriesFormatVersion": 2}, pages.FAILED),
        ):
            with self.subTest(answer=name):
                walk, seen = walk_of([answer])
                self.assertEqual(walk.status, expected)
                self.assertEqual(len(seen), 1)
                if expected == pages.SINGLE_DOCUMENT:
                    self.assertEqual(walk.document_raw, page_bytes(answer))
                    self.assertEqual(walk.findings, [])

    def test_declares_page_is_the_integer_2_and_nothing_else(self):
        for value, expected in ((2, True), (2.0, False), (True, False), ("2", False), (1, False),
                                (3, False), (None, False)):
            with self.subTest(value=value):
                self.assertIs(pages.declares_page({"entriesFormatVersion": value}), expected)
        self.assertFalse(pages.declares_page([{"entriesFormatVersion": 2}]))

    def test_a_cursor_never_loops_or_regresses(self):
        """Rule 4 asks the k-th entry to be at after + k, and rule 6 makes
        nextAfter the last seq read: any page that would send the walk back, or
        keep it in place, breaks one of them before a request is repeated."""
        log = g(6)
        honest = honest_pages(log, 2)
        for name, page_two in (
            ("the same cursor again", dict(honest[1], entries=honest[0]["entries"], after=2,
                                            nextAfter=2)),
            ("a cursor behind", dict(honest[1], nextAfter=1)),
            ("a cursor ahead", dict(honest[1], nextAfter=5)),
        ):
            with self.subTest(case=name):
                walk, seen = walk_of([honest[0], page_two, honest[2]])
                self.assertEqual(walk.status, pages.FAILED)
                self.assertEqual(len(seen), 2)

    def test_the_head_bound_is_asked_before_any_later_page(self):
        walk, seen = walk_of(honest_pages(g(5), 2), max_entries=4)
        self.assertEqual(walk.status, pages.UNAVAILABLE)
        self.assertEqual(len(seen), 1)
        self.assertEqual(walk.elements[:0], [])

    def test_a_page_source_400_is_availability_never_the_reader_s_usage(self):
        error = fetch.classify_status(400, "u", b'{"error":"Malformed."}')
        walk, _seen = walk_of([honest_pages(g(5), 2)[0], error])
        self.assertEqual(walk.status, pages.UNAVAILABLE)
        self.assertEqual([f.kind for f in walk.findings], [Kind.AVAILABILITY, Kind.AVAILABILITY])


# ---------------------------------------------------------------------------
# Retrieval and verification stay apart
# ---------------------------------------------------------------------------


class TestTheWalkReadsSeqAndNothingElse(WalkAssertions):
    def test_an_element_malformed_beyond_its_seq_is_section_0_5_s_finding_in_its_place(self):
        """The walk completes — it read the seq, which is right — and §0.5
        refuses the element once, in its place, while every other entry of the
        run is verified around it (§6.4): what a 1.15 document got."""
        log = g(5)
        log[2] = dict(log[2], merkleRoot=log[2]["merkleRoot"].upper())
        _origin, report = run_https(self, log, limit=2, seqs=[1])
        self.assertEqual(report.counters.get("entries pages walked"), 3)
        self.assertEqual(report.counters.get("entries read"), 5)
        self.assertEqual(report.counters.get("entries refused as malformed"), 1)
        integrity = messages(report, Kind.INTEGRITY)
        self.assertEqual(len(integrity), 1, integrity)
        self.assertIs(report.verdict(), Verdict.FAILED)

    def test_the_same_run_reads_the_same_whether_walked_or_whole(self):
        """The walk changes how the run is carried, not what is concluded: the
        same log, tampered the same way, gives the same findings from the single
        document and from the walk."""
        log = g(5)
        log[3] = dict(log[3], prevEntryHash="ab" * 32)
        directory = tempfile.mkdtemp(prefix="scorch-1-16-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        with open(os.path.join(directory, "entries.json"), "wb") as handle:
            handle.write(page_bytes({"entriesFormatVersion": 1, "count": 5, "entries": log}))
        whole = verify_artifacts(load_from_directory(directory))
        os.remove(os.path.join(directory, "entries.json"))
        for number, page in enumerate(honest_pages(log, 2), start=1):
            with open(os.path.join(directory, "entries-%d.json" % number), "wb") as handle:
                handle.write(page_bytes(page))
        walked = verify_artifacts(load_from_directory(directory))
        for kind in (Kind.INTEGRITY, Kind.CAPABILITY):
            self.assertEqual(
                [m.replace(directory, "") for m in messages(whole, kind)],
                [m.replace(directory, "") for m in messages(walked, kind)],
            )
        # prevEntryHash is backward-facing (§6.5): entry 4's own hash and its link
        # both break — two findings, from either carrier.
        integrity = messages(walked, Kind.INTEGRITY)
        self.assertEqual(len(integrity), 2, integrity)
        self.assertIn("link mismatch", " ".join(integrity))

    def test_an_entry_in_a_format_this_build_does_not_read_is_capability_and_keeps_its_place(self):
        log = g(5)
        log[1] = dict(log[1], formatVersion=9)
        _origin, report = run_https(self, log, limit=2, seqs=[1])
        self.assertEqual(report.counters.get("entries read"), 5)
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertIn("entry format 9", " ".join(messages(report, Kind.CAPABILITY)))

    def test_parse_entries_reads_a_run_and_refuses_a_page(self):
        log = g(3)
        entries, refusals, notes = parse_entries(EntriesRun(head_seq=3, elements=tuple(log), pages=2))
        self.assertEqual([e.seq for e in entries], [1, 2, 3])
        self.assertEqual((refusals, notes), ([], []))
        with self.assertRaises(EntryError):
            parse_entries(honest_pages(log, 1000)[0])

    def test_every_discovery_helper_reads_a_walked_run(self):
        """A rule implemented at one call site is not implemented: the four
        helpers that choose what to fetch read the run a walk obtained exactly as
        they read a document's ``entries``."""
        log = g(3)
        run = EntriesRun(head_seq=3, elements=tuple(log), pages=1)
        self.assertEqual(fetch.entry_seqs(run), [1, 2, 3])
        self.assertEqual(fetch.commitment_seqs(run), [])
        self.assertEqual(fetch.entry_set_seqs(run), [])
        self.assertEqual(fetch.leafless_seqs(run), set())
        document = {"entriesFormatVersion": 1, "count": 3, "entries": log}
        for helper in (fetch.entry_seqs, fetch.commitment_seqs, fetch.entry_set_seqs,
                       fetch.leafless_seqs):
            self.assertEqual(helper(run), helper(document), helper.__name__)


# ---------------------------------------------------------------------------
# The specification says what the build does
# ---------------------------------------------------------------------------


class TestTheSpecSaysWhatTheBuildDoes(unittest.TestCase):
    def test_every_row_of_section_13_21_is_run_here(self):
        rows = re.findall(r"^\| \*\*(K\d\d)\*\* \|", section_13_21(), re.M)
        self.assertEqual(rows, ["K%02d" % n for n in range(1, 31)])
        self.assertEqual(sorted(COVERED), rows, "a row with no test, or a test with no row")

    def test_section_9_1_s_page_has_the_six_members_the_parser_takes(self):
        table = re.findall(r"^\| `(\w+)` \| ", section_9_1(), re.M)
        self.assertEqual(tuple(table[:6]), pages.PAGE_MEMBERS)

    def test_section_9_1_states_seven_rules_and_the_walk_names_each(self):
        text = section_9_1()
        rules = re.findall(r"^(\d)\. \*\*", text, re.M)
        self.assertEqual(rules, [str(n) for n in range(1, 8)])
        for n in range(1, 8):
            self.assertIn("rule %d" % n, pages.walk_entries.__doc__ + _walk_source())

    def test_section_9_1_s_bounds_are_the_build_s(self):
        text = " ".join(section_9_1().split())
        self.assertIn("a decimal integer from **1 to 1000**", text)
        self.assertIn("at no less than **8 MiB** (8,388,608 bytes)", text)
        self.assertEqual(pages.MAX_PAGE_LIMIT, 1000)
        self.assertEqual(pages.MAX_ENTRIES_PAGE_BYTES, 8_388_608)

    def test_section_9_1_is_no_longer_marked_not_yet_implemented(self):
        heading = section_9_1().splitlines()[0]
        self.assertNotIn("NOT YET IMPLEMENTED", heading)
        self.assertIn("served in pages since 1.16", heading)

    def test_the_version_is_1_16_or_later(self):
        # 1.17 (issuance episodes) moved it past 1.16, and 1.18 (the nonce-bearing
        # issuance) past 1.17; 1.16's box stays, as every earlier one does.
        from verifier.report import SPEC_VERSION
        with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
            spec = handle.read()
        # And 1.19 (the privacy-cohorted listing) past 1.18.
        # And 1.20 (the draw reschedule) past 1.19.
        # And 1.21 (the Unicode form of hashed text) past 1.20.
        # And 1.22 (card metadata formatVersion 2) past 1.21.
        # And 1.23 (the capped supply, entry format 6) past 1.22.
        # And 1.24 (a draw's ranking and entrant inclusion) past 1.23.
        # And 1.25 (an unimplemented leaf format, an RSA exponent's limit) past 1.24.
        # And 1.26 (a leaf set's envelope, the work of a run) past 1.25.
        # And 1.27 (what one RFC 3161 anchor may hold) past 1.26.
        # And 1.28 (what one document and one proof may hold) past 1.27.
        # And 1.29 (how deeply one document may nest) past 1.28.
        # And 1.30 (what a public entry identifier is made from) past 1.29.
        # And 1.31 (the form a publisher issues every hashed string in) past 1.30.
        # And 1.32 (pack_commitments, byte 10) past 1.31.
        # And 1.33 (a short report) past 1.32, 1.34 (the pull rates) past that,
        # 1.36 (short answers) past that, and 1.37 (a close that states no count) past that.
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("**Version:** 1.37.", spec[:200])
        self.assertRegex(spec, r"(?m)^\| 1\.16 \| ")


def _walk_source() -> str:
    with io.open(pages.__file__, encoding="utf-8") as handle:
        return handle.read()


if __name__ == "__main__":
    unittest.main()
