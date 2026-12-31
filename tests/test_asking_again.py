"""A temporary refusal is waited out and asked again; anything else is an answer.

What stands in front of the publisher's site answers some requests of a program with a
check meant for a browser: HTTP 403, ``x-vercel-mitigated: challenge`` and
``Retry-After: 30``, measured on 2026-12-30. The same request passed a moment later, and
one such answer left a run of an intact log INCOMPLETE.
"""

from __future__ import annotations

import contextlib
import email.message
import io
import json
import os
import random
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import build_chain, entry_json  # noqa: E402

from verifier import fetch  # noqa: E402
from verifier.report import AvailabilityError, IntegrityError  # noqa: E402

URL = "https://example.test/x"
CHECK = {"x-vercel-mitigated": "challenge", "Retry-After": "30"}


class _Answer:
    """A ``200``, as ``_OPENER.open`` gives one."""

    def __init__(self, body=b"{}"):
        self.body = body
        self.headers = {"ETag": '"x"'}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, _limit):
        return self.body


def refusal(status, headers=None, body=b"<html>"):
    message = email.message.Message()
    for name, value in (headers or {}).items():
        message[name] = value
    return urllib.error.HTTPError(URL, status, "no", message, io.BytesIO(body))


def _page(entries):
    return json.dumps({"entriesFormatVersion": 1, "count": len(entries),
                       "entries": [entry_json(entry) for entry in entries]}).encode()


class _Asking(unittest.TestCase):
    def setUp(self):
        fetch._WAITING.spent = 0
        self.addCleanup(setattr, fetch._WAITING, "spent", 0)
        self.waits = []
        patch = mock.patch.object(fetch, "_sleep", self.waits.append)
        patch.start()
        self.addCleanup(patch.stop)

    def ask(self, *answers):
        """``http_get`` over these answers in order: (its result or error, requests made)."""
        said = io.StringIO()
        with mock.patch.object(fetch._OPENER, "open", side_effect=list(answers)) as opened:
            with contextlib.redirect_stderr(said):
                try:
                    result = fetch.http_get(URL)
                except Exception as exc:  # noqa: BLE001 — the test says which it expects
                    result = exc
        self.said = said.getvalue()
        self.requests = [call.args[0] for call in opened.call_args_list]
        return result


class TestATemporaryRefusal(_Asking):
    def test_a_robot_check_is_waited_out_and_the_document_obtained(self):
        body, headers = self.ask(refusal(403, CHECK), refusal(403, CHECK), _Answer(b'{"a":1}'))
        self.assertEqual(body, b'{"a":1}')
        self.assertEqual(headers, {"etag": '"x"'})
        self.assertEqual(self.waits, [fetch.DEFAULT_WAIT, 30])
        self.assertEqual(self.said.count("asking again in 5 s"), 1)
        self.assertEqual(self.said.count("asking again in 30 s"), 1)

    def test_the_same_request_is_made_again_and_nothing_pretends_to_be_a_browser(self):
        self.ask(refusal(403, CHECK), _Answer())
        first, second = self.requests
        self.assertEqual(first.full_url, second.full_url)
        self.assertEqual(first.header_items(), second.header_items())
        self.assertEqual(second.get_header("User-agent"), fetch.USER_AGENT)

    def test_an_address_is_shown_escaped_when_it_is_asked_again(self):
        said = io.StringIO()
        with mock.patch.object(fetch._OPENER, "open", side_effect=[refusal(403, CHECK), _Answer()]):
            with contextlib.redirect_stderr(said):
                fetch.http_get(URL + "\x1b[2J\nVERDICT: VERIFIED")
        self.assertNotIn("\x1b", said.getvalue())
        self.assertEqual(said.getvalue().count("\n"), 1)

    def test_one_that_never_passes_is_availability_and_says_who_answered(self):
        result = self.ask(*[refusal(403, CHECK) for _ in range(fetch.MAX_ASKS)])
        self.assertIsInstance(result, AvailabilityError)
        self.assertNotIsInstance(result, IntegrityError)
        self.assertIn("a check for robots answered in place of the publisher", result.message)
        self.assertIn("asked %d time(s)" % fetch.MAX_ASKS, result.message)
        self.assertIn("not about the ledger", result.message)
        self.assertEqual(len(self.waits), fetch.MAX_ASKS - 1)

    def test_which_refusals_say_they_are_temporary(self):
        for status, headers, wait in (
            (503, {"Retry-After": "7"}, 7),
            (429, {}, fetch.DEFAULT_WAIT),
            (429, {"Retry-After": "0"}, 1),
            (403, {"Retry-After": "2"}, 2),
            (403, {"x-vercel-mitigated": "challenge"}, fetch.DEFAULT_WAIT),
            (403, dict(CHECK, **{"Retry-After": "2"}), 2),
            (503, {"Retry-After": "30"}, 30),
            (503, {"Retry-After": "Thu, 31 Dec 2026 00:00:00 GMT"}, fetch.DEFAULT_WAIT),
            (503, {"Retry-After": "-5"}, fetch.DEFAULT_WAIT),
            (503, {"Retry-After": "\u0663"}, fetch.DEFAULT_WAIT),
        ):
            with self.subTest(status=status, headers=headers):
                self.waits.clear()
                self.assertEqual(self.ask(refusal(status, headers), _Answer())[0], b"{}")
                self.assertEqual(self.waits, [wait])


class TestAnAnswerIsNotAskedAgain(_Asking):
    def test_every_other_status_is_asked_once_and_means_what_it_did(self):
        documented = json.dumps({"error": "no"}).encode()
        for status, headers, body, kind in (
            (403, {}, b"", AvailabilityError),
            (503, {}, documented, AvailabilityError),
            (404, dict(CHECK), documented, AvailabilityError),
            (500, dict(CHECK), documented, IntegrityError),
        ):
            with self.subTest(status=status):
                result = self.ask(refusal(status, headers, body))
                self.assertIsInstance(result, kind)
                self.assertEqual(len(self.requests), 1)
                self.assertNotIn("check for robots", result.message)
        self.assertEqual(self.waits, [])
        self.assertEqual(self.said, "")

    def test_a_sealed_404_after_a_robot_check_is_still_known_for_a_404(self):
        self.assertEqual(self.ask(refusal(403, CHECK), refusal(404)).status, 404)

    def test_an_origin_that_asks_for_a_longer_wait_is_not_asked_again(self):
        for asked in (str(fetch.LONGEST_WAIT + 1), "9" * 9):
            for status, more in ((503, {}), (403, CHECK)):
                with self.subTest(asked=asked, status=status):
                    result = self.ask(refusal(status, dict(more, **{"Retry-After": asked})))
                    self.assertIsInstance(result, AvailabilityError)
        self.assertEqual(self.waits, [])


class TestARunWaitsOnlySoLong(_Asking):
    def test_the_waits_of_a_run_are_bounded_together(self):
        for _ in range(40):
            self.ask(*[refusal(403, CHECK) for _ in range(fetch.MAX_ASKS)])
        self.assertLessEqual(sum(self.waits), fetch.MAX_WAITING)
        self.assertGreater(sum(self.waits), fetch.MAX_WAITING - 30)
        self.assertEqual(len(self.requests), 1)

    def test_a_document_obtained_gives_back_ten_seconds_and_never_more_than_was_spent(self):
        fetch._WAITING.spent = fetch.MAX_WAITING
        self.ask(_Answer())
        self.assertEqual(fetch._WAITING.spent, fetch.MAX_WAITING - fetch.GIVEN_BACK)
        fetch._WAITING.spent = 3
        self.ask(_Answer())
        self.assertEqual(fetch._WAITING.spent, 0)
        self.ask(refusal(404))
        self.assertEqual(fetch._WAITING.spent, 0)

    def test_a_long_log_is_read_to_its_end_at_the_rate_measured(self):
        """19 of 72 requests refused, as on 2026-12-30, over 5,000 documents: about a year
        of the log. With five asks an address and 900 seconds a run, it stopped at some 85."""
        chance = random.Random(1)

        def opened(_request, timeout=None):
            if chance.random() < 19 / 72:
                raise refusal(403, CHECK)
            return _Answer()

        with mock.patch.object(fetch._OPENER, "open", side_effect=opened):
            with contextlib.redirect_stderr(io.StringIO()):
                for _ in range(5000):
                    fetch.http_get(URL)
        self.assertGreater(sum(self.waits), fetch.MAX_WAITING)

    def test_a_new_run_starts_with_its_whole_allowance(self):
        """The whole of ``load_from_https``, one request in two refused: every document
        is obtained, and what an earlier run waited does not count against this one."""
        fetch._WAITING.spent = fetch.MAX_WAITING
        entries, _ = build_chain(2)
        page = _page(entries)
        asked = []

        def opened(request, timeout=None):
            asked.append(request.full_url)
            if len(asked) % 2:
                raise refusal(403, CHECK)
            if request.full_url.split("?")[0].endswith(fetch.ENTRIES_PATH):
                return _Answer(page)
            raise refusal(404)

        with mock.patch.object(fetch._OPENER, "open", side_effect=opened):
            with contextlib.redirect_stderr(io.StringIO()):
                artifacts = fetch.load_from_https("https://example.test")
        self.assertEqual(len(artifacts.entries.parsed["entries"]), 2)
        self.assertEqual(len(self.waits) * 2, len(asked))
        self.assertFalse(any("robots" in f.message for f in artifacts.findings))


class TestThePlainCommandCoversTheLog(_Asking):
    def test_a_log_longer_than_fifty_entries_is_covered(self):
        """At 50, the default until 2026-12-31, the live log would have outgrown it a day
        later, and every plain run of an intact log read INCOMPLETE."""
        entries, _ = build_chain(60)
        page = _page(entries)
        asked = []

        def opened(request, timeout=None):
            asked.append(request.full_url)
            if request.full_url.split("?")[0].endswith(fetch.ENTRIES_PATH):
                return _Answer(page)
            raise refusal(404)

        with mock.patch.object(fetch._OPENER, "open", side_effect=opened):
            artifacts = fetch.load_from_https("https://example.test")
        self.assertTrue(any(url.endswith(fetch.ANCHORS_PATH % 60) for url in asked))
        self.assertFalse(any("--max-leaf-sets" in f.message for f in artifacts.findings))


if __name__ == "__main__":
    unittest.main()
