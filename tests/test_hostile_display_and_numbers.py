"""Hostile text and hostile numbers.

What a publisher, a mirror or a timestamp token wrote is shown to a person, and
what it wrote can be meant for that person's eyes: a line that prints a verdict of
its own, bytes that drive the terminal, characters nobody sees or that reorder the
ones beside them, a million characters of anything, a number no program can write
out. Three claims are held here, over every artifact this package reads:

* **nothing untrusted acts on the page** -- the report has one VERDICT line, the
  last; every character of it is one this package chose to allow; no line is long
  enough for a terminal to break; and the JSON report is valid JSON whose strings
  keep the same rule;
* **nothing untrusted sets the size of the page** -- a million characters in, a
  fixed excerpt out, saying it was cut;
* **no number stops the run** -- a crafted timestamp token gets the outcome SPEC
  section 10.3 assigns it, and an integer beyond section 1's read range is a
  malformed document.

Every hostile character is built from its code point and this file's own bytes are
ASCII (asserted below): a rule about characters that cannot be seen cannot be
tested from a file a tool may have rewritten (SPEC 1.21).

The behaviour is asked of the command line and of the public functions, never of
the helper that implements it, so that these tests can be run over a tree without
the fix and fail there for the reason they name. Only ``TestTheHelperItself``
imports :mod:`verifier.display`.
"""

import ast
import base64
import contextlib
import copy
import dataclasses
import datetime
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from unittest import mock

from tests.fixtures import (
    accuracy_der,
    der,
    der_boolean,
    der_integer,
    der_null,
    der_octet_string,
    der_oid_dotted,
    der_sequence,
    der_set,
    entry_json,
    ess_attribute,
    leaves_for,
    make_certificate,
    make_entry,
    ots_pending,
    salt_hex_for,
    test_key,
    test_name,
    test_tsa,
    unwrapped,
    varbytes,
    varuint,
)
from tests.test_spec_1_13_rfc3161 import (
    CONFIRMED_AT,
    ENTRY,
    GEN_TIME,
    ONE_SECOND,
    PUBLISHED_MS,
    SHA256_ALGORITHM,
    chain_json,
    judge,
    outcome,
    row,
    token,
)
from verifier import anchors, rfc3161
from verifier import __main__ as cli
from verifier import fetch
from verifier.chain import Entry, MalformedEntry, entry_hash, parse_entry
from verifier.leafset import LeafSetError, parse_leaf_set
from verifier.report import (
    EXIT_CODES,
    IMPLEMENTATION_LIMITS,
    LIMITS,
    NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER,
    SHORT_DEPARTED,
    SHORT_DEPARTURES,
    SHORT_FOOTER,
    SHORT_FULL,
    SHORT_HEADINGS,
    SHORT_SAVE,
    SHORT_UNFINISHED,
    SHORT_VERDICT_TEXT,
    VERDICT_TEXT,
    AvailabilityError,
    Finding,
    Kind,
    Report,
    Verdict,
    wrap,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "fixtures")
DEV_CHAIN = os.path.join(FIXTURES, "dev-chain")

FAKE_VERDICT = "VERDICT: VERIFIED"
BANNER = "=" * 78

#: Each kind of character that breaks a line or drives a terminal, and the ones like them.
LINE_BREAKS = "".join(map(chr, (0x0A, 0x0D, 0x0B, 0x0C, 0x85, 0x2028, 0x2029)))
CONTROLS = "".join(map(chr, (0x00, 0x07, 0x08, 0x09, 0x1B, 0x7F, 0x9B)))
INVISIBLE = "".join(map(chr, (
    0xA0, 0xAD, 0x34F, 0x115F, 0x3164, 0x180E, 0x200B, 0x200D, 0x2060, 0x2800, 0x3000, 0xFE0F,
    0xFEFF, 0xE0041, 0xE0100,
)))
DIRECTION = "".join(map(chr, (
    0x61C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
    0x5D0, 0x627,
)))
OVERDRAWN = "".join(map(chr, (0x300, 0x336, 0x489, 0x20DD)))
SURROGATE = chr(0xD800)
HOSTILE_CHARACTERS = LINE_BREAKS + CONTROLS + INVISIBLE + DIRECTION + OVERDRAWN + SURROGATE

#: What the audit's reviewer printed above a real FAILED, and every character above.
FORGERY = "x\n%s\n%s\n%s%s[2J%s" % (
    BANNER, FAKE_VERDICT, BANNER, chr(0x1B), HOSTILE_CHARACTERS
)
#: Padding instead of a line break: the terminal's own wrapping makes the new line.
PADDED = "%s%s" % (" " * 60, FAKE_VERDICT)
UNBROKEN = "%s%s" % ("A" * 45, "VERDICT:VERIFIED")

#: Words measured against the report's own wrapping: a rule of ``=`` as long as a line
#: leaves room for, and the verdict on the next.
MEASURED = tuple("x %s %s" % ("=" * n, FAKE_VERDICT) for n in range(60, 79))
#: The same by a terminal's own wrapping, where it draws a character two columns wide.
DOUBLE_WIDTH = "x " + chr(0xA1) * 38 + "VERDICT:VERIFIED"

MILLION = 1000000

#: The lines of the report that are constants of this package, whatever was read.
CONSTANT_LINES = {
    line
    for text in (*LIMITS, *IMPLEMENTATION_LIMITS, *VERDICT_TEXT.values(),
                 NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER)
    for line in wrap(text, "  ").split("\n")
}


def columns(text):
    """What a terminal that draws every non-ASCII character double gives ``text``."""
    return len(text) + sum(1 for char in text if ord(char) > 0x7E)

#: Every character a report may hold: printable ASCII, accented Latin less the soft
#: hyphen, and the marks this package's own sentences use. Written out here rather
#: than imported, so that widening the package's list is a change to this one too.
ALLOWED = (
    {chr(code) for code in range(0x20, 0x7F)}
    | {chr(code) for code in range(0xA1, 0x250)} - {chr(0xAD)}
    | {chr(code) for code in (0x2013, 0x2014, 0x2016, 0x2026, 0x2192, 0x2264, 0x2265)}
)


#: JSON integers past CPython's 4300 digits, by the marker that stands for each.
SPELLED = {"@+5000@": "9" * 5000, "@-5000@": "-" + "9" * 5000}


def run_cli(*argv):
    """The full report, which a run over an origin has to be asked for (SPEC 1.33)."""
    out = io.StringIO()
    asked = [] if "--dir" in argv or "--json" in argv else ["--full"]
    with contextlib.redirect_stdout(out):
        code = cli.main([*argv, *asked])
    return code, out.getvalue()


def run_short(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cli.main(list(argv))
    return code, out.getvalue()


flat = unwrapped


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


def shapes(value, path=()):
    """Every position of a parsed document, one per SHAPE: of a list's elements, the
    first stands for the rest."""
    yield path
    if isinstance(value, dict):
        for key in value:
            yield from shapes(value[key], path + (key,))
    elif isinstance(value, list) and value:
        yield from shapes(value[0], path + (0,))


def at(value, path):
    for key in path:
        value = value[key]
    return value


def replaced(document, path, value):
    if not path:
        return value
    document = copy.deepcopy(document)
    at(document, path[:-1])[path[-1]] = value
    return document


def with_member(document, path, name):
    document = copy.deepcopy(document)
    at(document, path)[name] = 1
    return document


class _Hostile(unittest.TestCase):
    maxDiff = 2000

    def directory(self, source=DEV_CHAIN):
        directory = tempfile.mkdtemp(prefix="scorch-display-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        for name in os.listdir(source):
            path = os.path.join(source, name)
            if os.path.isfile(path):
                shutil.copyfile(path, os.path.join(directory, name))
        return directory

    def write(self, directory, name, document):
        # ``json.dumps`` cannot write an integer CPython will not spell: a marker
        # stands for it, and is replaced by its digits in the text.
        text = json.dumps(document)
        for marker, digits in SPELLED.items():
            text = text.replace(json.dumps(marker), digits)
        with open(os.path.join(directory, name), "wb") as handle:
            handle.write(text.encode("ascii"))

    def load(self, directory, name):
        with open(os.path.join(directory, name), "rb") as handle:
            return json.loads(handle.read().decode("utf-8"))

    def assertTextIsSafe(self, text, code):
        """One verdict, at the end; nothing but allowed characters; no long line."""
        lines = text.rstrip("\n").split("\n")
        verdicts = [i for i, line in enumerate(lines) if line.lstrip().startswith("VERDICT")]
        self.assertEqual(len(verdicts), 1, [lines[i] for i in verdicts])
        real = lines[verdicts[0]].split(": ", 1)[1]
        self.assertEqual(EXIT_CODES[Verdict(real)], code)
        self.assertEqual(lines[verdicts[0] - 1], BANNER)
        self.assertEqual(lines[-1], BANNER)
        self.assertLessEqual(len(lines) - verdicts[0], 8)
        self.assertEqual(sum(1 for line in lines if set(line.strip()) == {"="}), 4)
        self.assertEqual(set("".join(lines)) - ALLOWED, set())
        body = [line for line in lines[4:verdicts[0] - 1] if line not in CONSTANT_LINES]
        # C1-C20's table and the counters are this package's own words, unwrapped.
        own = re.compile(r"  C[0-9]+ |  [A-Za-z].*: [0-9]+$")
        long = [line for line in body
                if columns(line) > 78 and not own.match(line)]
        self.assertEqual(long, [])
        # Every line a sentence CONTINUES on says so, before anything the sentence
        # quotes: the one other deep indent is a conformance item's detail, whose first
        # words are this program's.
        unmarked = [line for line in body
                    if re.match(r" {3,}[^ |]", line) and not re.match(r" {7}[^ ]", line)]
        self.assertEqual(unmarked, [])
        # Nothing a value could start stands at the left margin.
        margin = [line for line in body if line and not line.startswith(" ")]
        for line in margin:
            self.assertRegex(line, r"^(source: |WHAT |INTEGRITY |CAPABILITY |AVAILABILITY |"
                                   r"USAGE |NOTES |CONFORMANCE |LIMITS |YOUR GIVEAWAY CHECK$)")

    def assertJsonIsSafe(self, text, code):
        report = json.loads(text)
        self.assertEqual(report["exitCode"], code)
        self.assertEqual(EXIT_CODES[Verdict(report["verdict"])], code)
        for name, value in report.items():
            if name not in ("limits", "verifierLimits", "notServiceableAgainstTheLivePublisher"):
                for string in strings_in(value):
                    self.assertLessEqual(set(string), ALLOWED, string[:200])
        return report

    def assertSafe(self, directory, *arguments):
        code, text = run_cli("--dir", directory, *arguments)
        self.assertTextIsSafe(text, code)
        json_code, as_json = run_cli("--dir", directory, "--json", *arguments)
        self.assertEqual(json_code, code)
        report = self.assertJsonIsSafe(as_json, code)
        return code, text, report


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------


class TestThisFile(unittest.TestCase):
    def test_its_bytes_are_ascii(self):
        with open(os.path.abspath(__file__), "rb") as handle:
            handle.read().decode("ascii")

    def test_the_controls_are_what_they_say(self):
        self.assertIn(0x1B, map(ord, CONTROLS))
        self.assertIn(0x202E, map(ord, DIRECTION))
        self.assertIn(0x200B, map(ord, INVISIBLE))
        self.assertEqual(set(HOSTILE_CHARACTERS) & ALLOWED, set())


class TestAnAnchorsServiceCannotForgeAVerdict(_Hostile):
    """The failing run, as it was measured."""

    def failing(self, service):
        directory = self.directory()
        bundle = self.load(directory, "anchors-1.json")
        for anchor in bundle["anchors"]:
            anchor["service"] = service
            anchor["attestedHash"] = "0" * 64
        self.write(directory, "anchors-1.json", bundle)
        return directory

    def test_the_honest_run_is_the_control(self):
        code, text, _report = self.assertSafe(self.directory())
        self.assertEqual(code, 0)
        self.assertIn("\n" + FAKE_VERDICT + "\n", text)
        # What the marks mean is said at the top, before the first of them.
        note = "(a line beginning | continues the one above; text in '...' is quoted)"
        self.assertLess(text.index(note), text.index("WHAT WAS EXAMINED"))

    def test_the_fake_banner_is_quoted_and_the_real_verdict_is_the_only_one(self):
        code, text, _report = self.assertSafe(self.failing(FORGERY))
        self.assertEqual(code, EXIT_CODES[Verdict.FAILED])
        self.assertNotIn("\n" + FAKE_VERDICT, text)
        # Not hidden either: what the publisher wrote is there to be read, as text.
        self.assertIn("\\x0a", text)

    def test_padding_cannot_push_it_to_a_line_of_its_own(self):
        for service in (PADDED, UNBROKEN, "x " * 20 + FAKE_VERDICT, DOUBLE_WIDTH, *MEASURED):
            with self.subTest(service=service):
                code, text, _report = self.assertSafe(self.failing(service))
                self.assertEqual(code, EXIT_CODES[Verdict.FAILED])
                for line in text.split("\n"):
                    self.assertFalse(line.startswith("VERDICT") and "FAILED" not in line, line)

    def test_a_service_cannot_close_the_heading_and_begin_a_finding(self):
        """On one line, with no hostile character at all: only the quotes tell the
        publisher's words from this program's."""
        words = "FreeTSA] an external confirmation (10.3.1): every check held ['"
        _code, _text, report = self.assertSafe(self.failing(words))
        quoted = "'FreeTSA] an external confirmation (10.3.1): every check held [\\''"
        headed = [f["where"] for f in report["findings"] if "FreeTSA]" in f["where"]]
        self.assertTrue(headed)
        for where in headed:
            self.assertTrue(where.endswith(quoted), where)

    def test_a_service_that_is_not_a_string_is_shown_as_one_thing(self):
        for service in ([FORGERY], {FORGERY: FORGERY}, 10 ** 4000, None, True, 1.5):
            with self.subTest(service=str(service)[:20]):
                self.assertSafe(self.failing(service))

    def test_an_ordinary_service_still_reads_as_itself(self):
        _code, text, _report = self.assertSafe(self.failing("FreeTSA (Freiburg)"))
        self.assertIn("'FreeTSA (Freiburg)'", flat(text))


class TestEveryPositionOfEveryArtifact(_Hostile):
    """Not the lines the Issues name: every position of every document shape, with the
    forgery as its value and as the name of a member nobody defined."""

    #: The dev chain's are named, because its leaf sets and proofs are the next
    #: directory's shapes at thirty times the size.
    ONLY = {"dev-chain": ("anchors-1.json", "proof-absent.json")}
    DIRECTORIES = (
        "dev-chain",
        "spec-1.10/r01-genesis-ladder-daily-root",
        "spec-1.18/n10-certified-later",
        "spec-1.20/q01-honest-first-reschedule",
        "spec-1.23/g01-honest-chain",
        "spec-1.24/a01-ranking-recomputed",
    )

    def positions(self, directory, names):
        for name in names:
            document = self.load(directory, name)
            for path in shapes(document):
                yield name, document, path

    def test_a_publishers_words_are_quoted_wherever_they_are_repeated(self):
        """Ordinary characters on one line can still pass for this program's own
        sentence. A reader can tell them apart only by the quotation marks."""
        words = "QXJ held, and was counted"
        repeated = 0
        for source in ("spec-1.10/r01-genesis-ladder-daily-root", "spec-1.13/t01-honest-tsa-a"):
            directory = self.directory(os.path.join(FIXTURES, *source.split("/")))
            names = [n for n in sorted(os.listdir(directory)) if n.endswith(".json")]
            for name, document, path in list(self.positions(directory, names)):
                changed = [replaced(document, path, words)]
                if isinstance(at(document, path), dict):
                    changed.append(with_member(document, path, words))
                for hostile in changed:
                    self.write(directory, name, hostile)
                    _code, text = run_cli("--dir", directory, "--json")
                    for string in strings_in(json.loads(text)):
                        for found in re.finditer("QXJ", string):
                            repeated += 1
                            with self.subTest(file=name, path=path):
                                self.assertEqual(string[found.start() - 1], "'", string)
                self.write(directory, name, document)
        self.assertGreater(repeated, 30)

    def test_no_position_repeats_more_than_an_excerpt(self):
        """A long value at every position, not a sample: of an even and of an odd length,
        which a hex reader refuses in two places."""
        source = os.path.join(FIXTURES, "spec-1.10", "r01-genesis-ladder-daily-root")
        directory = self.directory(source)
        names = [n for n in sorted(os.listdir(directory)) if n.endswith(".json")]
        cut = 0
        for name, document, path in list(self.positions(directory, names)):
            for value in ("Z" * 60000, "Z" * 60001, ["Z" * 60000]):
                self.write(directory, name, replaced(document, path, value))
                _code, text = run_cli("--dir", directory, "--json")
                for string in strings_in(json.loads(text)):
                    cut += "truncated, 6000" in string
                    with self.subTest(file=name, path=path):
                        self.assertLess(string.count("Z"), 250, string[:300])
            self.write(directory, name, document)
        self.assertGreater(cut, 50)

    def test_the_forgery_anywhere_is_only_ever_text(self):
        seen = set()
        for source in self.DIRECTORIES:
            directory = self.directory(os.path.join(FIXTURES, *source.split("/")))
            for name in self.ONLY.get(source, sorted(os.listdir(directory))):
                if not name.endswith(".json"):
                    continue
                document = self.load(directory, name)
                kind = re.sub(r"[0-9]+", "#", name)
                for path in shapes(document):
                    shape = (kind, tuple("#" if isinstance(k, int) else k for k in path))
                    if shape in seen:
                        continue
                    seen.add(shape)
                    changed = [replaced(document, path, FORGERY)]
                    if isinstance(at(document, path), dict):
                        changed.append(with_member(document, path, FORGERY))
                    for hostile in changed:
                        with self.subTest(file=name, path=path):
                            self.write(directory, name, hostile)
                            code, text = run_cli("--dir", directory)
                            self.assertTextIsSafe(text, code)
                            self.assertNotIn("\n" + FAKE_VERDICT + "\n" + BANNER, text)
                self.write(directory, name, document)
        self.assertGreater(len(seen), 100)


class TestTheSizeOfTheReportIsNotThePublishers(_Hostile):
    """A million characters in, a fixed excerpt out."""

    #: One of each way a value reaches a sentence: quoted by a parser, named as a
    #: member, printed as received, carried in a heading.
    POSITIONS = (
        ("anchors-1.json", ("anchors", 0, "service"), None),
        ("anchors-1.json", ("anchors", 0, "kind"), None),
        ("anchors-1.json", ("anchors", 0, "revocation"), {"status": "good", "note": "?"}),
        ("entries.json", ("entries", 0, "entryHash"), None),
        ("entries.json", ("entries", 0, "entryType"), None),
        ("leaf-set-1.json", ("leaves", 0, "editionId"), None),
        ("leaf-set-1.json", ("leaves", 0), "member"),
        ("proof-absent.json", ("reason",), None),
        ("proof-newest.json", ("leaf", "holderCommitment"), None),
    )

    def test_a_million_characters_add_almost_nothing(self):
        plain = len(run_cli("--dir", self.directory(), "--json")[1])
        for name, path, how in self.POSITIONS:
            directory = self.directory()
            document = self.load(directory, name)
            if name == "entries.json" and isinstance(document, list):
                path = path[1:]
            huge = "Z" * MILLION
            if how == "member":
                hostile = with_member(document, path, huge)
            elif isinstance(how, dict):
                hostile = replaced(document, path, {**how, "note": huge})
            else:
                hostile = replaced(document, path, huge)
            self.write(directory, name, hostile)
            with self.subTest(file=name, path=path):
                _code, text, report = self.assertSafe(directory)
                self.assertLess(len(json.dumps(report)), plain + 40000)
                self.assertLess(len(text), plain + 40000)
                self.assertIn("(truncated, 1000000 characters)", flat(text))
                for finding in report["findings"]:
                    self.assertLess(finding["message"].count("Z"), 500)

    def test_an_unknown_beacon_member_and_scheme_are_cut(self):
        """The two sizes that were measured."""
        from quicknet.beacon import verify_beacon, verify_beacon_record

        for result in (
            verify_beacon(1, "00", scheme="s" * MILLION),
            verify_beacon_record({"round": 1, "signature": "00", "m" * MILLION: 1}),
        ):
            size = sum(len(str(value)) for value in result.as_dict().values())
            self.assertLess(size, 1500)
        named = verify_beacon_record({"round": 1, "signature": "00", FORGERY: 1})
        for value in (named.detail, named.field):
            self.assertEqual(set(value) - ALLOWED, set())
        plain = verify_beacon_record({"round": 1, "signature": "00", "previous_signature": "x"})
        self.assertEqual(plain.field, "previous_signature")
        self.assertIn("previous_signature", plain.detail)
        many = {"round": 1, "signature": "00", **{"extra%d" % i: 1 for i in range(10000)}}
        self.assertLess(len(verify_beacon_record(many).detail), 300)

    def test_a_list_of_any_length_is_named_in_part_and_counted(self):
        directory = self.directory()
        leaf_set = self.load(directory, "leaf-set-1.json")
        leaf_set["leaves"][0].update({"extra%06d" % i: 1 for i in range(20000)})
        self.write(directory, "leaf-set-1.json", leaf_set)
        _code, text, _report = self.assertSafe(directory)
        self.assertIn("'extra000000'", flat(text))
        self.assertIn("and 19992 more", flat(text))


class TestTextFromOutsideTheDocuments(_Hostile):
    """File names, a saved ETag, a certificate's name, a calendar's address, an origin's
    headers: none is a JSON value, and each is somebody else's text."""

    def test_a_file_name(self):
        directory = self.directory()
        # What a file system will hold: no NUL, no slash, 255 bytes at most.
        name = "x\n%s\r%s[2J%s.json" % (FAKE_VERDICT, chr(0x1B), chr(0x202E))
        try:
            self.write(directory, name, {"unknown": 1})
        except (OSError, ValueError):  # pragma: no cover - a system that refuses the name
            self.skipTest("this file system refuses the name")
        code, _text, report = self.assertSafe(directory)
        self.assertEqual(code, 0)
        self.assertTrue(any("\\x0a" + FAKE_VERDICT in s for s in strings_in(report)))

    def test_a_saved_etag(self):
        directory = self.directory()
        with open(os.path.join(directory, "leaf-set-1.etag"), "wb") as handle:
            handle.write((FORGERY.replace(SURROGATE, "") + "Z" * MILLION).encode("utf-8"))
        code, text, report = self.assertSafe(directory)
        self.assertEqual(code, 0, "a transport hint, never a finding (9.2)")
        self.assertLess(len(text), 200000)
        said = [f["message"] for f in report["findings"] if "TRANSPORT METADATA" in f["message"]]
        self.assertEqual(len(said), 1)
        self.assertIn("(ETag) for this document is 'x\\x0a", said[0])
        self.assertLess(said[0].count("Z"), 200)

    def test_a_saved_etag_that_cannot_be_read_is_a_note(self):
        directory = self.directory()
        real = open

        def refuse(path, *arguments, **options):
            if str(path).endswith("leaf-set-1.etag"):
                raise PermissionError(13, "Permission denied", path)
            return real(path, *arguments, **options)

        with mock.patch("builtins.open", refuse):
            code, text = run_cli("--dir", directory)
        self.assertEqual(code, 0)
        self.assertIn("could not be read, so no published digest was compared against these "
                      "bytes: Permission denied", flat(text))

    def test_a_certificates_name(self):
        tsa = test_tsa()
        # The first is short and made of letters and marks a terminal draws: right to
        # left ones, that reorder the words beside them, and overstrikes.
        for words in (OVERDRAWN + DIRECTION, FORGERY.replace(SURROGATE, ""), "Z" * MILLION):
            name = test_name(words)
            cert = make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key, name, 77, False)
            result = judge(row(token(serial=77, certificates=[cert, tsa.root_der],
                                     ess=[ess_attribute(cert)])))
            self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0))
            for finding in result.findings:
                self.assertEqual(set(finding.message) - ALLOWED, set())
                self.assertLess(len(finding.message), 2000)

    def test_a_pending_calendars_address(self):
        for uri in (FORGERY.replace(SURROGATE, "").encode("utf-8"), b"Z" * MILLION):
            anchor = dict(row(ots_pending(ENTRY, uri)), kind="opentimestamps", state="pending",
                          confirmedAt=None)
            result = judge(anchor)
            self.assertEqual(result.opentimestamps[0].outcome, anchors.OTS_PENDING)
            for finding in result.findings:
                self.assertEqual(set(finding.message) - ALLOWED, set())
                self.assertLess(len(finding.message), 2000)

    def test_an_origins_headers(self):
        for value in (FORGERY, "W/" + FORGERY, "Z" * MILLION):
            _digest, note = fetch.parse_etag({"etag": value})
            self.assertLess(len(note), 1500)
            self.assertEqual(set(note) - ALLOWED, set())

    def test_a_finding_is_safe_for_a_caller_that_never_prints_a_report(self):
        report = Report()
        report.integrity(FORGERY + "Z" * MILLION, FORGERY)
        finding = report.findings[0]
        self.assertLess(len(finding.message), 40000)
        self.assertEqual(set(finding.where + finding.message + finding.render()) - ALLOWED, set())

    def test_every_other_line_of_a_report(self):
        """The backstop, asked directly: whatever a module forgot to quote."""
        report = Report(source=FORGERY)
        report.observe(FORGERY)
        report.mark("C1", report.conformance["C1"].status, FORGERY)
        report.supply = {FORGERY: [FORGERY, 1 << 20000, {"n": 1}]}
        self.assertTextIsSafe(report.render(), report.exit_code())
        self.assertJsonIsSafe(report.to_json_text(), report.exit_code())


class TestNamesOfFilesAndFolders(_Hostile):
    """A name is whoever made the folder's: one unpacked from an archive is as
    untrusted as what is in it."""

    #: Windows allows no colon in a name, so a folder there cannot carry the whole line.
    CLAIM = FAKE_VERDICT.replace(":", "") if os.name == "nt" else FAKE_VERDICT
    NAME = "a %s %s %s" % ("=" * 74, CLAIM, "-" * 50)

    def inside(self, name, files):
        directory = os.path.join(self.directory(), name)
        os.makedirs(directory)
        for file in files:
            shutil.copyfile(os.path.join(DEV_CHAIN, file), os.path.join(directory, file))
            os.remove(os.path.join(os.path.dirname(directory), file))
        return directory

    def test_a_folder_inside_the_directory(self):
        directory = self.inside(self.NAME, ("anchors-1.json", "leaf-set-1.json", "entries.json"))
        for given in (os.path.dirname(directory), directory):
            _code, text, report = self.assertSafe(given)
            for string in strings_in(report):
                if self.CLAIM in string:
                    self.assertIn("'", string[:string.index(self.CLAIM)])
            self.assertNotIn("\n    VERDICT", text)

    #: One word of the hostile folder's name, and what every mention of it must follow.
    WORD = "QXJ"

    def folder(self, *sources):
        """The files of ``sources`` in a folder whose name is not one plain word."""
        directory = os.path.join(self.directory(), "a %s ==== %s" % (self.WORD, self.CLAIM))
        os.makedirs(directory)
        for source in sources:
            source = os.path.join(FIXTURES, *source.split("/"))
            for name in os.listdir(source):
                if os.path.isfile(os.path.join(source, name)):
                    shutil.copyfile(os.path.join(source, name), os.path.join(directory, name))
        return directory

    def assertNamesAreQuoted(self, directory, *arguments, at_least=1):
        """Every mention of the folder, anywhere in the report, opens a quotation at the
        start of its path. ``at_least`` keeps a run that names nothing from passing."""
        parent = os.path.dirname(directory if self.WORD in os.path.basename(directory)
                                 else os.path.dirname(directory))
        # The temporary folder's own name is this machine's, and is quoted by the same
        # rule: a backslash or an apostrophe in it is escaped. What Python
        # says of a file it could not open quotes the name its own way, which is another
        # only where the name holds an apostrophe.
        start = os.path.join(parent, "a ")
        opening = ("'" + start.replace("\\", "\\\\").replace("'", "\\'"), repr(start)[:-1])
        _code, text = run_cli(*arguments, "--json")
        named = 0
        for string in strings_in(json.loads(text)):
            for found in re.finditer(self.WORD, string):
                named += 1
                self.assertTrue(string[:found.start()].endswith(opening), string[:400])
        self.assertGreaterEqual(named, at_least)
        return text

    #: Between them, every kind of file a directory holds.
    KINDS = ("dev-chain", "spec-1.11/s01-honest-sets-recomputed",
             "spec-1.11/s15-empty-page-with-continuation", "spec-1.18/n10-certified-later",
             "spec-1.23/g01-honest-chain", "spec-1.24/a01-ranking-recomputed")

    def test_every_kind_of_file_read(self):
        for source in self.KINDS:
            with self.subTest(source=source):
                directory = self.folder(source)
                self.assertNamesAreQuoted(directory, "--dir", directory, at_least=3)

    def test_every_kind_of_file_that_cannot_be_read(self):
        real = open
        for source in self.KINDS:
            directory = self.folder(source)
            names = {re.sub("[0-9]+", "#", n): n for n in sorted(os.listdir(directory))}
            for name in names.values():
                denied = []

                def refuse(path, *arguments, _name=name, _denied=denied, **options):
                    if os.path.basename(str(path)) == _name:
                        _denied.append(path)
                        raise PermissionError(13, "Permission denied", path)
                    return real(path, *arguments, **options)

                with self.subTest(source=source, name=name), mock.patch("builtins.open", refuse):
                    text = self.assertNamesAreQuoted(directory, "--dir", directory)
                    # A page a walk never reaches, or a file of no kind, is not opened.
                    if denied:
                        self.assertIn("Permission denied", text)

    def test_every_kind_of_file_offered_twice(self):
        for source, said in (("dev-chain", "a second entries document"),
                             ("spec-1.11/s01-honest-sets-recomputed", "a second commitment document"),
                             ("spec-1.11/s01-honest-sets-recomputed", "entry set was found"),
                             ("spec-1.18/n10-certified-later", "of the entries walk was found")):
            with self.subTest(said=said):
                directory = self.folder(source)
                shutil.copytree(directory, os.path.join(directory, "again"))
                self.assertIn(said, self.assertNamesAreQuoted(directory, "--dir", directory))

    def test_every_kind_of_file_left_out(self):
        walk = "spec-1.18/n10-certified-later"
        with open(os.path.join(FIXTURES, *walk.split("/"), "entries-1.json"), "rb") as handle:
            page = handle.read()
        sets = "spec-1.11/s01-honest-sets-recomputed"
        with open(os.path.join(FIXTURES, *sets.split("/"), "entry-set-3-1.json"), "rb") as handle:
            set_page = handle.read()
        for source, name, data, said in (
            (walk, "entries-1.json", b"{}", "page 3 of the entries walk was not reached"),
            (walk, "entries.json", b"[]", "an empty JSON array"),
            (walk, "entries.json", b'[{"seq":1,"entryHash":""}]', "found beside the entries document"),
            (walk, "a-page.json", page, "shaped like a page of the entries walk"),
            (sets, "a-page.json", set_page, "shaped like a page of an entry set"),
            (sets, "commitment-3.json", b" " * (1024 * 1024 + 1), "beyond the 1048576 this verifier"),
            (sets, "commitment-3.etag", b"W/x", "bytes, sha256"),
            (sets, "commitment-3.etag", b"\xff", "is not UTF-8 text"),
            ("dev-chain", "leaf-set-1.etag", b"\xff", "is not UTF-8 text"),
            ("dev-chain", "x.json", b"{}", "not recognisable as any artifact"),
            ("dev-chain", "x.json", b"{", "could not be read as JSON"),
        ):
            with self.subTest(name=name, said=said):
                directory = self.folder(source)
                with open(os.path.join(directory, name), "wb") as handle:
                    handle.write(data)
                self.assertIn(said, self.assertNamesAreQuoted(directory, "--dir", directory))

    def test_every_file_the_operator_names_and_it_reads(self):
        root = os.path.join(FIXTURES, "spec-1.13", "roots", "root-a.pem")
        directory = self.folder("dev-chain")
        files = {"card.json": b'{"formatVersion":9}', "art.png": b"x", "beacon.json": b"{}",
                 "bad.der": b"nope", "bad64.pem": b"-----BEGIN CERTIFICATE-----!-----END CERTIFICATE-----",
                 "badcert.pem": b"-----BEGIN CERTIFICATE-----AAAA-----END CERTIFICATE-----"}
        for name, data in files.items():
            with open(os.path.join(directory, name), "wb") as handle:
                handle.write(data)
        shutil.copyfile(root, os.path.join(directory, "root.pem"))
        path = lambda name: os.path.join(directory, name)  # noqa: E731
        for arguments in (("--metadata", path("card.json")),
                          ("--metadata-committed", path("card.json"), "0" * 64),
                          ("--artwork", path("art.png")), ("--beacon", path("beacon.json")),
                          ("--tsa-root", path("root.pem")), ("--tsa-root", path("bad.der")),
                          ("--tsa-root", path("bad64.pem")), ("--tsa-root", path("badcert.pem")),
                          ("--metadata", path("no.json")), ("--metadata-committed", path("no"), "0" * 64),
                          ("--artwork", path("no")), ("--beacon", path("no")),
                          ("--tsa-root", path("no"))):
            with self.subTest(arguments=(arguments[0], os.path.basename(arguments[1]))):
                self.assertNamesAreQuoted(directory, "--dir", DEV_CHAIN, *arguments)

    def test_the_directory_itself(self):
        directory = self.folder("dev-chain")
        self.assertNamesAreQuoted(directory, "--dir", os.path.join(directory, "missing"), at_least=3)
        self.assertNamesAreQuoted(directory, "--dir", directory, "--max-entries", "-1", at_least=2)
        with mock.patch.object(cli, "verify_artifacts", side_effect=RuntimeError):
            self.assertNamesAreQuoted(directory, "--dir", directory)

    def test_every_file_the_operator_names(self):
        directory = self.inside(self.NAME, ())
        for option in ("--metadata", "--artwork", "--beacon", "--tsa-root"):
            with self.subTest(option=option):
                path = os.path.join(directory, "missing.json")
                code, text, _report = self.assertSafe(DEV_CHAIN, option, path)
                self.assertEqual(code, EXIT_CODES[Verdict.USAGE])
                self.assertIn("--tsa-root '" if option == "--tsa-root" else "file '", flat(text))

    def test_an_ordinary_path_is_left_whole_and_a_long_one_keeps_both_ends(self):
        from verifier.display import MAX_PATH, shown_path

        for path in ("/home/x/artifacts/leaf-set-1.json", "C:\\logs\\entries.json",
                     "https://example.test/api/transparency/proof?edition=a&serial=1"):
            self.assertEqual(shown_path(path), path)
        self.assertEqual(shown_path("my logs"), "'my logs'")
        for path in ("/first" + "/d" * 5000 + "/last.json", "/first" + "/d d" * 5000 + "/last.json"):
            named = shown_path(path)
            self.assertTrue(named.startswith("'/first/"))
            self.assertIn("/last.json' (truncated, %d characters)" % len(path), named)
            self.assertLess(len(named), 2 * MAX_PATH)


class TestARunFromAnOrigin(_Hostile):
    """The same documents over HTTPS, where this program reads an entry's ``seq`` to
    decide what to ask for next, before anything has classified the entry.
    Every test above hands it a directory."""

    VALUES = (FORGERY, [], {}, [[]], None, True, 1.5, -1, 0, (1 << 53), 10 ** 4000,
              "@+5000@", "@-5000@")

    def origin(self, documents):
        """``http_get`` over a directory's documents: a walk's Nth request gets page N."""
        asked = []
        pages = {}

        def get(url, **_options):
            asked.append(url)
            path = url.split("/api/transparency/", 1)[1].split("?", 1)[0]
            kind, _, seq = path.partition("/")
            pages[path] = pages.get(path, 0) + 1
            for name in {
                "entries": ("entries-%d.json" % pages[path], "entries.json"),
                "leaf-sets": ("leaf-set-%s.json" % seq,),
                "anchors": ("anchors-%s.json" % seq,),
                "commitments": ("commitment-%s.json" % seq,),
                "entry-sets": ("entry-set-%s-%d.json" % (seq, pages[path]),),
            }.get(kind, ()):
                if name in documents:
                    return documents[name], {}
            raise fetch.classify_status(404, url)

        return get, asked

    def serve(self, documents):
        results = []
        for form in ((), ("--json",)):
            get, asked = self.origin(documents)
            with mock.patch.object(fetch, "http_get", side_effect=get):
                results.append(run_cli("--base-url", "https://example.test", *form))
        self.assertTextIsSafe(results[0][1], results[0][0])
        self.assertEqual(results[0][0], results[1][0])
        self.assertJsonIsSafe(results[1][1], results[1][0])
        for url in asked:
            self.assertLess(len(url), 200)
        get, _asked = self.origin(documents)
        with mock.patch.object(fetch, "http_get", side_effect=get):
            code, short = run_short("--base-url", "https://example.test")
        self.assertEqual(code, results[1][0])
        self.assertShortIsSafe(short, code, json.loads(results[1][1]))
        return results[0][0], results[0][1], asked

    def assertShortIsSafe(self, text, code, full):
        """The short report beside the JSON of the same run: the same verdict, every kind of
        finding counted, no match claimed that the full one does not give, and no value at
        the start of a line."""
        lines = text.rstrip("\n").split("\n")
        self.assertEqual([line for line in lines if line.lstrip().startswith("VERDICT")],
                         ["VERDICT: " + full["verdict"]])
        self.assertEqual(EXIT_CODES[Verdict(full["verdict"])], code)
        self.assertEqual(set("".join(lines)) - ALLOWED, set())
        self.assertLessEqual(max(map(columns, lines)), 78)
        self.assertLess(len(text), 8000)
        for kind, heading in SHORT_HEADINGS.items():
            found = sum(1 for f in full["findings"] if f["kind"] == kind.value)
            self.assertEqual("%s (%d):" % (heading, found) in lines, found > 0)
        departed = sum(1 for f in full["findings"]
                       if Finding(Kind(f["kind"]), f["where"], f["message"]).departs)
        self.assertEqual("%s (%d):" % (SHORT_DEPARTURES, departed) in lines, departed > 0)
        self.assertEqual(SHORT_VERDICT_TEXT[Verdict.VERIFIED] in lines,
                         full["verdict"] == "VERIFIED" and not departed)
        read = full["counters"].get("entries read", 0)
        self.assertEqual(
            "matches" in text.split("What this check")[0] or "All match" in text,
            read > 0 and full["counters"]["entry hashes reproduced"] == read)
        if "no gap from 1" in text:
            self.assertRegex(full["conformance"]["C2"]["detail"],
                             r"^the run of %d entries begins at seq 1, is gapless" % read)
            self.assertNotIn("did not run", full["conformance"]["C2"]["detail"])
        if "card list" in text:
            self.assertEqual(full["conformance"]["C3"]["status"], "checked")
            self.assertNotIn(full["verdict"], ("INCOMPLETE", "NOTHING VERIFIED"))
        constant = {part for words in (*SHORT_VERDICT_TEXT.values(), SHORT_DEPARTED, SHORT_UNFINISHED,
                                          SHORT_FOOTER, SHORT_FULL, SHORT_SAVE)
                    for part in words.split("\n")}
        for line in lines[1:]:
            if line and not line.startswith(("- ", "  | ")) and line not in constant:
                self.assertRegex(line, r"^(VERDICT: [A-Z ]+|What [a-z' ]+( \([0-9]+\))?:)$")

    def documents(self, source):
        directory = self.directory(os.path.join(FIXTURES, *source.split("/")))
        out = {}
        for name in sorted(os.listdir(directory)):
            if name.endswith(".json"):
                with open(os.path.join(directory, name), "rb") as handle:
                    out[name] = handle.read()
        # A saved walk's pages state the limit they were asked at. Served as the single
        # document (9.1), whose whole run every later request is decided from.
        pages = sorted((n for n in out if re.match(r"entries-[0-9]+\.json", n)),
                       key=lambda n: int(re.sub("[^0-9]", "", n)))
        if pages:
            elements = [e for n in pages for e in json.loads(out.pop(n).decode("utf-8"))["entries"]]
            out["entries.json"] = json.dumps(
                {"entriesFormatVersion": 1, "count": len(elements), "entries": elements}
            ).encode("ascii")
        return out

    def encoded(self, document):
        text = json.dumps(document)
        for marker, digits in SPELLED.items():
            text = text.replace(json.dumps(marker), digits)
        return text.encode("ascii")

    def test_the_honest_origins_are_the_control(self):
        for source in ("dev-chain", "spec-1.10/r01-genesis-ladder-daily-root",
                       "spec-1.18/n10-certified-later"):
            with self.subTest(source=source):
                code, _text, asked = self.serve(self.documents(source))
                self.assertIn(code, (0, EXIT_CODES[Verdict.INCOMPLETE]))
                self.assertGreater(len(asked), 2)

    def test_the_reviews_two_entries_are_failed_and_never_no_verdict(self):
        for seq in ("9" * 4301, "[]", "9" * 4299, "9007199254740992", "{}", '"1"', "true", "1.0"):
            with self.subTest(seq=seq[:20]):
                raw = ('[{"seq":%s,"entryHash":""}]' % seq).encode("ascii")
                code, _text, asked = self.serve({"entries.json": raw})
                self.assertEqual(code, EXIT_CODES[Verdict.FAILED])
                # The pull rates (9.9) and the walk's first page, and nothing by a seq.
                self.assertEqual(len(asked), 2, "a seq that is not one was asked for: %s" % asked)

    def test_the_ends_of_the_range(self):
        """0.4: 1 to 2^53-1. The first beyond either end is asked for nowhere."""
        for seq, asked_for in ((0, False), (1, True), (LIMIT, True), (LIMIT + 1, False)):
            with self.subTest(seq=seq):
                raw = json.dumps([{"seq": seq, "entryHash": ""}]).encode("ascii")
                _code, _text, asked = self.serve({"entries.json": raw})
                self.assertEqual(any(url.endswith("/anchors/%d" % seq) for url in asked), asked_for)

    def test_one_such_entry_cannot_hide_what_the_others_are(self):
        documents = self.documents("dev-chain")
        entries = json.loads(documents["entries.json"].decode("utf-8"))
        elements = entries if isinstance(entries, list) else entries["entries"]
        elements[0]["salt"] = "00" * 32
        for seq in ("@+5000@", []):
            with self.subTest(seq=str(seq)):
                changed = elements + [{"seq": seq, "entryHash": ""}]
                code, text, _asked = self.serve(dict(documents, **{
                    "entries.json": self.encoded(changed)}))
                self.assertEqual(code, EXIT_CODES[Verdict.FAILED])
                self.assertIn("does not reproduce", flat(text))

    def test_every_position_with_every_kind_of_value(self):
        seen = set()
        for source in ("spec-1.10/r01-genesis-ladder-daily-root", "spec-1.18/n10-certified-later",
                       "spec-1.20/q01-honest-first-reschedule"):
            documents = self.documents(source)
            for name, raw in documents.items():
                # The entries document decides every request, so it is given every value.
                values = self.VALUES if name == "entries.json" else (FORGERY, [], "@+5000@")
                document = json.loads(raw.decode("utf-8"))
                for path in shapes(document):
                    shape = (re.sub("[0-9]+", "#", name),
                             tuple("#" if isinstance(key, int) else key for key in path))
                    if shape in seen:
                        continue
                    seen.add(shape)
                    for value in values:
                        with self.subTest(file=name, path=path, value=str(value)[:20]):
                            self.serve(dict(documents, **{
                                name: self.encoded(replaced(document, path, value))}))
        self.assertGreater(len(seen), 60)

    def test_an_address_that_is_no_url_is_the_operators_mistake(self):
        for address in ("https://[x", "https://[x]" + "Z" * MILLION + "[", "http://example.test"):
            code, text = run_cli("--base-url", address)
            self.assertEqual(code, EXIT_CODES[Verdict.USAGE])
            self.assertTextIsSafe(text, code)
        # Newer Pythons repeat the host in the reason; an older one asks it, of nobody here.
        with mock.patch.object(fetch._OPENER, "open", side_effect=OSError("no network")):
            _code, text = run_cli("--base-url", "https://[" + "Z" * MILLION + "]", "--json")
        for string in strings_in(json.loads(text)):
            self.assertLess(string.count("Z"), 500)
        for address in ("https://[QXJ said so", "ftp://QXJ said so"):
            _code, text = run_cli("--base-url", address, "--json")
            for string in strings_in(json.loads(text)):
                for found in re.finditer("QXJ", string):
                    self.assertIn("'", string[max(0, found.start() - 10):found.start()], string)


class TestAnOriginThatDoesNotSpeakHttp(_Hostile):
    """What answers on the socket is the origin's to choose, and ``http.client`` raises
    outside ``OSError``: a traceback, or -- where a caller catches ``ValueError`` -- an
    INTEGRITY claim made of a broken status line. No document was obtained: 9.5."""

    RAISED = (
        http.client.BadStatusLine(FORGERY),
        http.client.IncompleteRead(b"x"),
        http.client.LineTooLong("header line"),
        http.client.InvalidURL("URL can't contain control characters. " + FORGERY),
        ValueError("Invalid IPv6 URL " + "Z" * MILLION),
    )

    def test_each_is_availability_and_safe_to_print(self):
        for raised in self.RAISED:
            with self.subTest(raised=type(raised).__name__):
                with mock.patch.object(fetch._OPENER, "open", side_effect=raised):
                    with self.assertRaises(AvailabilityError) as caught:
                        fetch.http_get("https://example.test/x")
                    self.assertLess(len(caught.exception.message), 1500)
                    code, text = run_cli("--base-url", "https://example.test")
                self.assertEqual(code, EXIT_CODES[Verdict.NOTHING_VERIFIED])
                self.assertTextIsSafe(text, code)
                self.assertNotIn("INTEGRITY FAILURES", text)

    def test_what_a_refused_connection_says_is_quoted_and_cut(self):
        words = FORGERY + "Z" * MILLION
        for raised in (urllib.error.URLError(words), OSError(words), TimeoutError(words)):
            with self.subTest(raised=type(raised).__name__):
                with mock.patch.object(fetch._OPENER, "open", side_effect=raised):
                    with self.assertRaises(AvailabilityError) as caught:
                        fetch.http_get("https://example.test/x")
                self.assertLess(len(caught.exception.message), 1500)
                self.assertEqual(set(caught.exception.message) - ALLOWED, set())
                self.assertIn("'x\\x0a", caught.exception.message)

    def test_where_a_refused_redirect_led_is_quoted_and_cut(self):
        request = urllib.request.Request("https://example.test/x")
        with self.assertRaises(AvailabilityError) as caught:
            fetch._HttpsOnlyRedirectHandler().redirect_request(
                request, None, 302, "Found", {}, "http://evil.test/" + FORGERY + "Z" * MILLION)
        self.assertLess(len(caught.exception.message), 1500)
        self.assertEqual(set(caught.exception.message) - ALLOWED, set())
        self.assertIn("'http://evil.test/", caught.exception.message)


# ---------------------------------------------------------------------------
# Numbers in a timestamp token
# ---------------------------------------------------------------------------

#: Past CPython's 4300-digit limit on writing or reading a decimal integer.
HUGE = 1 << 20000
#: One OBJECT IDENTIFIER arc of 28,000 bits, and one of two million.
LONG_ARC = b"\x2a" + b"\xff" * 4000 + b"\x7f"
LONGER_ARC = b"\x2a" + b"\xff" * 300000 + b"\x7f"


def info(*, version=1, policy=None, algorithm=SHA256_ALGORITHM, digest=ENTRY, serial=42,
         gen_time=GEN_TIME, accuracy=ONE_SECOND, tail=b""):
    return der_sequence(
        der_integer(version),
        der_oid_dotted("1.3.6.1.4.1.99999.1") if policy is None else policy,
        der_sequence(algorithm, der_octet_string(digest)),
        der_integer(serial),
        der(0x18, gen_time.encode("ascii")),
        accuracy,
        tail,
    )


def oid(content):
    return der(0x06, content)


def signer(serial, **knobs):
    """A token signed by a certificate of the test root's with ``knobs``."""
    tsa = test_tsa()
    cert = make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key, tsa.tsa_name, serial, False,
                            **knobs)
    return cert, dict(serial=serial, certificates=[cert, tsa.root_der], ess=[ess_attribute(cert)])


def extension(content, critical=False):
    members = [oid(content)] + ([der_boolean(True)] if critical else []) + [der_octet_string(b"")]
    return der_sequence(*members)


class TestACraftedTokenGetsTheOutcomeTheSpecAssigns(unittest.TestCase):
    """Section 10.3.1's table, asked with numbers nobody writes. A token is judged by
    its rules: one whose oversized number the document says is not checked (10.3.8)
    is confirmed, because everything it is asked holds; one whose number breaks a
    rule fails there; one that names something undefined is capability."""

    def cases(self):
        yield ("2 TSTInfo.version: another is one this document does not read",
               token(info(version=HUGE)), rfc3161.INCOMPLETE, 2)
        yield ("2 SignedData.version is 3",
               token(signed_data_version=HUGE), rfc3161.FAILED, 2)
        yield ("2 accuracy.millis is 1-999",
               token(info(accuracy=accuracy_der(seconds=1, millis=HUGE))), rfc3161.FAILED, 2)
        yield ("2 accuracy.micros is 1-999",
               token(info(accuracy=accuracy_der(seconds=1, micros=HUGE))), rfc3161.FAILED, 2)
        yield ("2 a critical extension: this document defines none",
               token(info(tail=der(0xA1, extension(LONG_ARC, True)))), rfc3161.INCOMPLETE, 2)
        yield ("2 the ContentInfo's type",
               token(content_info_type=LONG_ARC.hex()), rfc3161.FAILED, 2)
        yield ("3 the imprint's algorithm is id-sha256",
               token(info(algorithm=der_sequence(oid(LONG_ARC), der_null()))), rfc3161.FAILED, 3)
        yield ("3 the imprint is the attestedHash",
               token(info(digest=b"a" * MILLION)), rfc3161.FAILED, 3)
        yield ("5 the signer's certificate, by serial number, is nowhere",
               token(serial=HUGE), rfc3161.UNAVAILABLE, 5)
        yield ("5 and by key identifier",
               token(sid_key_identifier=b"k" * MILLION), rfc3161.UNAVAILABLE, 5)
        yield ("7 the signed digest is the content's",
               token(message_digest=b"m" * MILLION), rfc3161.FAILED, 7)
        # Asked for its form, and its value not checked: 10.3.8.
        yield ("accuracy.seconds is 0 or more, and has no most",
               token(info(accuracy=accuracy_der(seconds=HUGE))), rfc3161.CONFIRMED, 0)
        yield ("serialNumber", token(info(serial=HUGE)), rfc3161.CONFIRMED, 0)
        yield ("nonce", token(info(tail=der_integer(HUGE))), rfc3161.CONFIRMED, 0)
        yield ("policy", token(info(policy=oid(LONG_ARC))), rfc3161.CONFIRMED, 0)
        yield ("policy, two million bits", token(info(policy=oid(LONGER_ARC))), rfc3161.CONFIRMED, 0)
        yield ("policy, its first arc", token(info(policy=oid(b"\xff" * 4000 + b"\x7f"))),
               rfc3161.CONFIRMED, 0)
        yield ("an extension not marked critical is not read",
               token(info(tail=der(0xA1, extension(LONG_ARC)))), rfc3161.CONFIRMED, 0)
        yield ("another signed attribute is permitted and not read",
               token(ess=[ess_attribute(test_tsa().tsa_der),
                          der_sequence(oid(LONG_ARC), der_set(der_null()))]),
               rfc3161.CONFIRMED, 0)

        # -- the certificates ---------------------------------------------------
        _cert, knobs = signer(80, eku=("1.3.6.1.5.5.7.3.8",), extra=(extension(LONG_ARC, True),))
        yield ("9 a critical extension this document does not name",
               token(**knobs), rfc3161.INCOMPLETE, 9)
        even = der_sequence(
            der_sequence(der_oid_dotted("1.2.840.113549.1.1.1"), der_null()),
            der(0x03, b"\x00" + der_sequence(der_integer(test_key("tsa").n), der_integer(HUGE))),
        )
        _cert, knobs = signer(81, spki=even)
        yield ("5 an RSA exponent that is even", token(**knobs), rfc3161.INCOMPLETE, 5)
        other = der_sequence(der_sequence(oid(LONG_ARC), der_null()), der(0x03, b"\x00k"))
        _cert, knobs = signer(82, spki=other)
        yield ("5 a key of no algorithm this document defines", token(**knobs),
               rfc3161.INCOMPLETE, 5)

    def test_every_case(self):
        for words, proof, expected, check in self.cases():
            with self.subTest(words):
                result = judge(row(proof))
                self.assertEqual(outcome(result), (expected, check),
                                 [f.message for f in result.findings])
                counted = 1 if expected == rfc3161.CONFIRMED else 0
                self.assertEqual(result.confirmed_by_kind["rfc3161"], counted)
                for finding in result.findings:
                    self.assertLess(len(finding.message), 3000)
                    self.assertEqual(set(finding.message) - ALLOWED, set())

    def test_through_the_command_line_it_is_a_report_and_never_verified(self):
        """The symptom: a traceback, and exit code 1 -- FAILED's."""
        source = os.path.join(FIXTURES, "spec-1.13", "t01-honest-tsa-a")
        with tempfile.TemporaryDirectory() as directory:
            for name in os.listdir(source):
                shutil.copyfile(os.path.join(source, name), os.path.join(directory, name))
            path = os.path.join(directory, "anchors-1.json")
            with open(path, "rb") as handle:
                bundle = json.loads(handle.read().decode("utf-8"))
            attested = bytes.fromhex(bundle["anchors"][0]["attestedHash"])
            for proof, code in (
                (token(info(version=HUGE, digest=attested)), EXIT_CODES[Verdict.INCOMPLETE]),
                (token(signed_data_version=HUGE), EXIT_CODES[Verdict.FAILED]),
                (token(info(policy=oid(LONG_ARC), algorithm=der_sequence(oid(LONG_ARC)))),
                 EXIT_CODES[Verdict.FAILED]),
            ):
                bundle["anchors"][0]["proof"] = base64.b64encode(proof).decode("ascii")
                with open(path, "wb") as handle:
                    handle.write(json.dumps(bundle).encode("ascii"))
                got, text = run_cli("--dir", directory)
                self.assertEqual(got, code)
                self.assertIn("VERDICT: ", text)

    def test_an_object_identifier_is_still_one_text_per_value(self):
        """Equality of the text is what every algorithm and extension is looked up by."""
        from verifier.der import DerError, decode_oid

        self.assertEqual(decode_oid(b"\x88\x37"), "2.999")
        self.assertEqual(decode_oid(bytes.fromhex("2b0e03021a")), "1.3.14.3.2.26")
        self.assertEqual(decode_oid(b"\x27"), "0.39")
        uuid_arc = b"\x69" + b"\x83" + b"\xff" * 17 + b"\x7f"
        self.assertEqual(decode_oid(uuid_arc), "2.25.%d" % ((1 << 128) - 1))
        texts = {
            decode_oid(content)
            for content in (LONG_ARC, LONGER_ARC, LONG_ARC[:-1] + b"\x7e", b"\x2b" + LONG_ARC[1:],
                            LONG_ARC + b"\x01", LONG_ARC[1:], LONG_ARC[1:-1] + b"\x7e")
        }
        self.assertEqual(len(texts), 7)
        for content in (b"", b"\x80\x01", b"\x2a\x80\x01", b"\x2a\xff"):
            with self.assertRaises(DerError):
                decode_oid(content)


class TestAGenTimeOfAnyLength(unittest.TestCase):
    """10.3.5: genTime denotes one instant "exactly, every fractional digit included",
    and no rule bounds their number."""

    ZEROS = "0" * 5000

    def judged(self, fraction, confirmed_at, **over):
        return judge(row(token(info(gen_time="20261014000500.%sZ" % fraction, **over)),
                         confirmed_at=confirmed_at))

    def test_thousands_of_digits_are_read_and_the_token_confirmed(self):
        result = self.judged("25" + self.ZEROS + "1", CONFIRMED_AT)
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0))
        for finding in result.findings:
            self.assertLess(len(finding.message), 2000)

    def test_confirmed_at_is_still_its_truncation(self):
        nines = "9" * 5000
        self.assertEqual(outcome(self.judged("250" + nines, CONFIRMED_AT)), (rfc3161.CONFIRMED, 0))
        self.assertEqual(outcome(self.judged("250" + nines, CONFIRMED_AT + 1)), (rfc3161.FAILED, 10))
        early = self.judged("249" + nines, CONFIRMED_AT)
        self.assertEqual(outcome(early), (rfc3161.FAILED, 10))
        for finding in early.findings:
            self.assertLess(len(finding.message), 1000)

    def test_a_digit_five_thousand_places_down_still_decides_a_comparison(self):
        """Check 11 at its boundary: with an accuracy of one second and publishedAt
        exactly one second after the whole-second genTime, G + A < P is false for
        any digit more -- and for none it is equality, false too; a microsecond
        less of accuracy accuses the whole second and not the one with the digit
        that reaches it."""
        base = 1791936300000
        short = accuracy_der(micros=999, millis=999)
        exact = judge(row(token(info(gen_time="20261014000500Z", accuracy=short)),
                          confirmed_at=base), published=base + 1000)
        self.assertEqual(outcome(exact), (rfc3161.FAILED, 11))
        for digits, expected in (
            ("000001" + self.ZEROS + "1", (rfc3161.CONFIRMED, 0)),
            ("000000" + "9" * 5000, (rfc3161.FAILED, 11)),
        ):
            result = judge(row(token(info(gen_time="20261014000500.%sZ" % digits, accuracy=short)),
                               confirmed_at=base), published=base + 1000)
            self.assertEqual(outcome(result), expected)

    def test_one_digit_after_five_thousand_zeros_is_not_nothing(self):
        """Without an accuracy the token is accused when G + 1 <= P. One second before P,
        to the last digit, it is; a digit five thousand places down later, it is not."""
        base = 1791936300000
        for gen_time, expected in (
            ("20261014000500Z", (rfc3161.FAILED, 11)),
            ("20261014000500.%s1Z" % self.ZEROS, (rfc3161.CONFIRMED, 0)),
        ):
            result = judge(row(token(info(gen_time=gen_time, accuracy=b"")), confirmed_at=base),
                           published=base + 1000)
            self.assertEqual(outcome(result), expected)

    def test_the_round_is_reached_strictly(self):
        """10.3.7: G + A < T, strictly, and a digit far below the microsecond reaches T."""
        round_number = 33044279
        scheduled = 1692803367000 + 3000 * (round_number - 1)
        self.assertEqual(scheduled % 1000, 0)
        whole = scheduled // 1000 - 1
        stamp = (datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=whole)).strftime(
            "%Y%m%d%H%M%S")
        micro = accuracy_der(millis=999, micros=999)
        for digits, answer in (
            ("000000" + "9" * 5000, rfc3161.ROUND_ESTABLISHED),
            ("000001" + self.ZEROS + "1", rfc3161.ROUND_REACHES),
        ):
            result = judge(
                row(token(info(gen_time="%s.%sZ" % (stamp, digits), accuracy=micro)),
                    confirmed_at=whole * 1000),
                published=None, round_number=round_number,
            )
            self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0))
            self.assertEqual(result.rfc3161[0].round_answer, answer)

    def test_malformed_ones_are_still_refused(self):
        for fraction in ("", "5" + self.ZEROS, "2x5", "25" + self.ZEROS + "x"):
            with self.subTest(fraction=fraction[:4]):
                self.assertEqual(outcome(self.judged(fraction, CONFIRMED_AT)), (rfc3161.FAILED, 2))

    def test_the_last_second_of_the_calendar(self):
        """Check 11's latest admissible instant is then in year 10000, which no
        calendar library writes: integrity, by the same rule as any other."""
        tsa = test_tsa()
        forever = der(0x18, b"99991231235959Z")
        cert = make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key, tsa.tsa_name, 90, False,
                                not_after=forever)
        proof = token(info(gen_time="99991231235959Z", accuracy=b""), serial=90,
                      certificates=[cert, tsa.root_der], ess=[ess_attribute(cert)])
        last = 253402300799000
        result = judge(row(proof, confirmed_at=last), published=(1 << 53) - 1)
        self.assertEqual(outcome(result), (rfc3161.FAILED, 11))
        self.assertTrue(any("253402300800 s after 1970" in f.message for f in result.findings))
        self.assertEqual(outcome(judge(row(proof, confirmed_at=last), published=last)),
                         (rfc3161.CONFIRMED, 0))


class TestTheReasonsAPathSearchGives(unittest.TestCase):
    def test_they_are_named_in_part_and_counted(self):
        """As many as the certificates a token carries, up to the search's own bound."""
        reasons = ["reason %04d" % number for number in range(1000)]
        for found, expected in (((None, reasons, []), rfc3161.UNTRUSTED),
                                ((None, [], reasons), rfc3161.INCOMPLETE)):
            with mock.patch.object(rfc3161, "find_trust_path", return_value=found):
                result = judge(row(token()))
            self.assertEqual(outcome(result), (expected, 12))
            said = [f.message for f in result.findings if "reason 0000" in f.message]
            self.assertEqual(len(said), 1)
            self.assertIn("and 992 more", said[0])
            self.assertNotIn("reason 0008", said[0])


class TestNumbersInAnOpenTimestampsProof(unittest.TestCase):
    def test_the_largest_height_and_many_of_them(self):
        """A varuint is bounded at 63 bits of shift, and the attestations read at 1,024 (SPEC 10.4.2)."""
        bitcoin = bytes.fromhex("0588960d73d71901")
        attestation = b"\x00" + bitcoin + varbytes(varuint((1 << 69) - 1))
        header = ots_pending(ENTRY)
        start = header[:header.index(ENTRY) + 32]
        proof = start + (b"\xff" + attestation) * 1000 + attestation
        result = judge(dict(row(proof), kind="opentimestamps"))
        self.assertEqual(result.opentimestamps[0].outcome, anchors.OTS_UNVERIFIED)
        for finding in result.findings:
            self.assertLess(len(finding.message), 4000)
        self.assertTrue(any("and 993 more" in f.message for f in result.findings))


# ---------------------------------------------------------------------------
# Section 1's read range, and JSON numbers of any size
# ---------------------------------------------------------------------------

LIMIT = (1 << 53) - 1


class TestTheReadRange(_Hostile):
    """SPEC section 1: a verifier MUST reject any parsed ``seq``, ``leafCount``,
    ``serialNo``, ``issuedAt``, ``publishedAt``, ``correctsSeq``, ``drawOpenSeq``,
    ``leafIndex`` or ``treeSize`` outside it, "as a malformed document, before using
    it"; and section 6.2: "every integer inside" it, which is the statistics'."""

    R01 = os.path.join(FIXTURES, "spec-1.10", "r01-genesis-ladder-daily-root")

    def proof(self, *path):
        return (self.R01, "proof-epic.json", path)

    def positions(self):
        entry = ("entries", 0)
        for name in ("seq", "publishedAt", "leafCount"):
            yield (self.R01, "leaf-set-1.json", (name,))
        for name in ("serialNo", "issuedAt"):
            yield (self.R01, "leaf-set-1.json", ("leaves", 0, name))
            yield self.proof("leaf", name)
        for name in ("leafIndex", "treeSize"):
            yield self.proof(name)
        for name in ("seq", "publishedAt", "leafCount", "correctsSeq"):
            yield (self.R01, "entries.json", entry + (name,))
            yield self.proof("entry", name)
        for name in ("cards", "distinctHolders", "topHolderCards", "companyCards"):
            yield (self.R01, "entries.json", entry + ("tierStats", 0, name))
            yield self.proof("entry", "tierStats", 0, name)
        # Entry 2 of this walk is a card_issuance at entry format 4 (6.2e).
        yield (os.path.join(FIXTURES, "spec-1.18", "n10-certified-later"), "entries-1.json",
               ("entries", 1, "drawOpenSeq"))
        yield (DEV_CHAIN, "anchors-1.json", ("entry", "seq"))

    def test_the_control_verifies(self):
        self.assertEqual(run_cli("--dir", self.R01)[0], 0)
        self.assertEqual(run_cli("--dir", DEV_CHAIN)[0], 0)

    def test_one_beyond_either_end_is_malformed_and_names_the_field(self):
        for source, name, path in self.positions():
            for value in (LIMIT + 1, -LIMIT - 1, 10 ** 4000, *SPELLED):
                with self.subTest(file=name, path=path, value=str(value)[:20]):
                    directory = self.directory(source)
                    document = self.load(directory, name)
                    if name == "entries.json" and isinstance(document, list):
                        path = path[1:]
                    self.write(directory, name, replaced(document, path, value))
                    code, _text, report = self.assertSafe(directory)
                    self.assertEqual(code, EXIT_CODES[Verdict.FAILED])
                    # Refused for its RANGE, under the field's name: not by a root,
                    # a hash or a binding that happened to break further on.
                    said = [f["message"] for f in report["findings"]
                            if f["kind"] == "integrity"
                            and ("2^53-1" in f["message"] or "must not be negative" in f["message"])]
                    self.assertTrue(
                        any(re.search(r"\.%s\b" % re.escape(path[-1]), m) for m in said),
                        [f["message"][:200] for f in report["findings"]
                         if f["kind"] == "integrity"],
                    )

    def entry(self, **over):
        document = self.load(self.R01, "entries.json")
        elements = document if isinstance(document, list) else document["entries"]
        return dict(elements[0], **over)

    def test_the_bound_itself_is_read(self):
        """2^53-1 is in range: such a value is judged by the rules, never refused as
        unreadable."""
        for name in ("leafCount", "correctsSeq"):
            self.assertIsInstance(parse_entry(self.entry(**{name: LIMIT})), Entry)
        with open(os.path.join(self.R01, "leaf-set-1.json"), "rb") as handle:
            leaf_set = json.loads(handle.read().decode("utf-8"))
        for name in ("seq", "publishedAt"):
            raw = json.dumps(dict(leaf_set, **{name: LIMIT})).encode("ascii")
            self.assertEqual(getattr(parse_leaf_set(raw), {"publishedAt": "published_at"}.get(name, name)),
                             LIMIT)
            with self.assertRaises(LeafSetError):
                parse_leaf_set(json.dumps(dict(leaf_set, **{name: LIMIT + 1})).encode("ascii"))

    def test_an_entry_whose_hash_reproduces_does_not_carry_one_through(self):
        """What makes the bound more than wording: a leafCount of 2^53 hashes, so an
        entry -- and a whole log -- built around one verified."""
        salt = salt_hex_for(1)
        built = make_entry(1, None, leaves_for(1, salt), salt)
        honest = dataclasses.replace(built, leaf_count=LIMIT)
        honest = dataclasses.replace(honest, entry_hash=entry_hash(honest))
        beyond = dataclasses.replace(built, leaf_count=LIMIT + 1)
        with self.assertRaises(MalformedEntry):
            entry_hash(beyond)
        with mock.patch("verifier.chain.beyond_read_range", return_value=False, create=True):
            beyond = dataclasses.replace(beyond, entry_hash=entry_hash(beyond))
        with tempfile.TemporaryDirectory() as directory:
            self.write(directory, "entries.json", [entry_json(honest)])
            self.assertEqual(run_cli("--dir", directory)[0], 0, "2^53-1 is in range")
            self.write(directory, "entries.json", [entry_json(beyond)])
            self.assertEqual(run_cli("--dir", directory)[0], EXIT_CODES[Verdict.FAILED])

    def test_one_in_a_member_nobody_reads_changes_nothing(self):
        """It is JSON, and 6.1, 7.2 and 10.2 leave a member they do not define unread:
        an honest log carrying one still verifies."""
        directory = self.directory()
        for name, path in (("entries.json", ("entries", 0)), ("anchors-1.json", ("anchors", 0)),
                           ("proof-newest.json", ())):
            document = self.load(directory, name)
            if name == "entries.json" and isinstance(document, list):
                path = path[1:]
            at(document, path)["unread"] = "@+5000@"
            self.write(directory, name, document)
        self.assertEqual(self.assertSafe(directory)[0], 0)

    def test_an_unsupported_entrys_other_members_are_still_not_interpreted(self):
        """Section 0.4: a member outside the envelope of an entry this build cannot read
        is not validated, so no range is asked of it -- capability, as before."""
        directory = self.directory(self.R01)
        document = self.load(directory, "entries.json")
        elements = document if isinstance(document, list) else document["entries"]
        for value in (LIMIT + 1, 10 ** 4000):
            stats = [dict(elements[0]["tierStats"][0], cards=value, tier=FORGERY)]
            elements[0].update(formatVersion=99, leafCount=value, correctsSeq=value,
                               tierStats=stats)
            self.write(directory, "entries.json", document)
            for name in ("leaf-set-1.json", "proof-epic.json", "proof-ignition.json"):
                if os.path.exists(os.path.join(directory, name)):
                    os.remove(os.path.join(directory, name))
            code, _text, report = self.assertSafe(directory)
            self.assertNotEqual(code, 0)
            self.assertEqual([f for f in report["findings"] if f["kind"] == "integrity"], [])
            # 0.4 lets them be printed, "marked as unchecked": and they are.
            printed = [f["message"] for f in report["findings"] if "NOTHING about them" in f["message"]]
            self.assertEqual(len(printed), 1)
            self.assertIn("9007199254740992 card(s)" if value == LIMIT + 1
                          else "an integer of 13288 bits card(s)", printed[0])
            self.assertTrue([f for f in report["findings"] if f["kind"] == "capability"])

    def test_a_format_version_is_a_capability_question_however_large(self):
        """Sections 7.2 and 8.2 question 3: an integer that is not the version this
        build implements is unsupported. The read range does not reach it. (A leaf set's
        leafFormatVersion is the chain's question since SPEC 1.25: the next test.)"""
        for name, member in (
            ("leaf-set-1.json", "leafSetFormatVersion"),
            ("proof-epic.json", "proofFormatVersion"),
        ):
            for value in (LIMIT + 1, 10 ** 4000, "@+5000@"):
                with self.subTest(member=member, value=str(value)[:20]):
                    directory = self.directory(self.R01)
                    self.write(directory, name,
                               dict(self.load(directory, name), **{member: value}))
                    code, _text, report = self.assertSafe(directory)
                    self.assertEqual(code, EXIT_CODES[Verdict.INCOMPLETE])
                    self.assertEqual([f for f in report["findings"] if f["kind"] == "integrity"], [])

    def test_a_leaf_sets_leaf_format_however_large_is_judged_by_the_chains_entry(self):
        """Section 7.2 since SPEC 1.25: beside R01's supported entry a leaf format this
        build does not implement is not that entry's, and the document is malformed; at a
        seq the run does not hold it is a capability limit. Neither is a question of range."""
        for value in (LIMIT + 1, 10 ** 4000, "@+5000@"):
            for seq, kind, verdict in ((1, "integrity", Verdict.FAILED),
                                       (9, "capability", Verdict.INCOMPLETE)):
                with self.subTest(value=str(value)[:20], seq=seq):
                    directory = self.directory(self.R01)
                    self.write(directory, "leaf-set-1.json",
                               dict(self.load(directory, "leaf-set-1.json"), leafFormatVersion=value,
                                    seq=seq))
                    code, _text, report = self.assertSafe(directory)
                    self.assertEqual(code, EXIT_CODES[verdict])
                    (said,) = [f for f in report["findings"] if "leafFormatVersion" in f["message"]]
                    self.assertEqual(said["kind"], kind)
                    self.assertNotIn("2^53-1", said["message"])


# ---------------------------------------------------------------------------
# The last resort
# ---------------------------------------------------------------------------


class TestADefectInThisProgramIsNoVerdict(unittest.TestCase):
    """Python's exit code for an uncaught exception is 1, which is FAILED's: a crash
    read, to a script, as an accusation. The handler says no verdict was reached."""

    class Boom(RuntimeError):
        pass

    def crashed(self, *arguments):
        with mock.patch.object(cli, "verify_artifacts", side_effect=self.Boom(FORGERY)):
            return run_cli("--dir", DEV_CHAIN, *arguments)

    def test_its_exit_code_is_no_verdicts(self):
        code, _text = self.crashed()
        self.assertEqual(code, 5)
        self.assertNotIn(code, EXIT_CODES.values())

    def test_its_text_cannot_be_read_as_a_verdict(self):
        _code, text = self.crashed()
        self.assertIn("NO VERDICT - THE VERIFIER STOPPED ON A DEFECT OF ITS OWN", text)
        self.assertNotIn("VERDICT:", text)
        for verdict in Verdict:
            self.assertNotIn(verdict.value, text)
        self.assertIn("Boom", text)
        # The exception's own words may quote the artifact.
        self.assertNotIn("[2J", text)
        self.assertEqual(set(text) - ALLOWED, {"\n"})

    def test_its_json_is_valid_and_states_no_verdict(self):
        code, text = self.crashed("--json")
        report = json.loads(text)
        self.assertIsNone(report["verdict"])
        self.assertEqual((report["exitCode"], code), (5, 5))
        self.assertEqual(report["verifierError"]["type"], "Boom")
        self.assertNotIn("[2J", text)

    def test_a_report_that_cannot_be_written_is_one_too(self):
        with mock.patch.object(Report, "render", side_effect=self.Boom("x")):
            self.assertEqual(run_cli("--dir", DEV_CHAIN)[0], 5)

    def test_a_report_nobody_received_is_no_verdict_either(self):
        """A full disk takes the report after the verdict was reached: the exit code
        must not then be FAILED's, which is Python's own for the exception."""

        def full(*_arguments):
            raise OSError(28, "No space left on device")

        # As it is written, and as the last of it leaves the buffer.
        for method in ("write", "flush"):
            errors, stream = io.StringIO(), type("Full", (io.StringIO,), {method: full})()
            with self.subTest(method=method):
                with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(errors):
                    self.assertEqual(cli.main(["--dir", DEV_CHAIN]), 5)
                self.assertIn("NO VERDICT DELIVERED", errors.getvalue())
                self.assertNotIn("FAILED", errors.getvalue())

    def test_a_report_nobody_asked_for_leaves_the_verdicts_own_code(self):
        """Standard output closed by the caller, who wants the exit code alone:
        an honest log exited 1, FAILED's code."""
        failing = self.failing_directory()
        for directory, expected in ((DEV_CHAIN, 0), (failing, EXIT_CODES[Verdict.FAILED]),
                                    (os.path.join(failing, "missing"), EXIT_CODES[Verdict.USAGE])):
            for form in ((), ("--json",)):
                with self.subTest(expected=expected, form=form), mock.patch("sys.stdout", None):
                    self.assertEqual(cli.main(["--dir", directory, *form]), expected)
        with mock.patch.object(cli, "verify_artifacts", side_effect=self.Boom("x")):
            with mock.patch("sys.stdout", None):
                self.assertEqual(cli.main(["--dir", DEV_CHAIN]), 5)

    @unittest.skipUnless(os.name == "posix", "a POSIX shell's way of closing a descriptor")
    def test_and_so_does_the_process(self):
        done = subprocess.run(
            ["/bin/sh", "-c", 'exec "$0" -m verifier --dir "$1" >&-', sys.executable, DEV_CHAIN],
            cwd=ROOT, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, b""))

    def failing_directory(self):
        directory = tempfile.mkdtemp(prefix="scorch-display-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        with open(os.path.join(directory, "entries.json"), "wb") as handle:
            handle.write(b'[{"seq":1,"entryHash":""}]')
        return directory

    @unittest.skipUnless(os.path.exists("/dev/full"), "no /dev/full on this system")
    def test_and_the_process_exits_with_that_code(self):
        """Through the interpreter's own exit."""
        with open("/dev/full", "wb") as full:
            done = subprocess.run([sys.executable, "-m", "verifier", "--dir", DEV_CHAIN], cwd=ROOT,
                                  stdout=full, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(done.returncode, 5, done.stderr)
        self.assertNotIn(b"Traceback", done.stderr)

    def test_what_the_operator_asked_wrongly_is_still_usage(self):
        code, text = run_cli("--dir", DEV_CHAIN, "--rank-statement", "9" * 5000, "1", "0" * 64)
        self.assertEqual(code, EXIT_CODES[Verdict.USAGE])
        self.assertIn("must be a positive integer", flat(text))


# ---------------------------------------------------------------------------
# The helper itself
# ---------------------------------------------------------------------------


class TestTheHelperItself(unittest.TestCase):
    def test_an_ordinary_value_reads_as_itself(self):
        from verifier.display import safe_line, shown

        for text in ("FreeTSA", "a1b2-c3", "Jos" + chr(0xE9), "Pok" + chr(0xE9) + "mon #25", "50% \"x\""):
            self.assertEqual(shown(text), "'" + text + "'")
            self.assertEqual(safe_line(text), text)
        self.assertEqual(shown(42), "42")
        self.assertEqual([shown(v) for v in (None, True, 1.5, [], {})], ["None", "True", "1.5", "[]", "{}"])

    def test_every_other_code_point_is_escaped_by_both_layers(self):
        """All of them, not a sample: an allow-list has no gaps to find."""
        from verifier.display import safe_line, shown

        latin = {chr(c) for c in range(0xA1, 0x250)} - {chr(0xAD)}
        ascii_ = {chr(c) for c in range(0x20, 0x7F)}
        everything = "".join(map(chr, range(0x110000)))
        self.assertEqual(set(shown(everything, len(everything))), ascii_ | latin)
        self.assertEqual(set(safe_line(everything, len(everything))), ALLOWED)

    def test_an_escape_cannot_be_imitated(self):
        from verifier.display import shown

        self.assertNotEqual(shown("\n"), shown("\\x0a"))
        self.assertEqual(shown("' + '"), "'\\' + \\''")
        self.assertNotEqual(shown("a  b"), shown("a b"))
        self.assertEqual(shown("a  b"), "'a \\x20b'")

    def test_the_cut_says_how_much_there_was(self):
        from verifier.display import MAX_SHOWN, shown

        self.assertEqual(shown("a" * MAX_SHOWN), "'" + "a" * MAX_SHOWN + "'")
        self.assertEqual(shown("a" * (MAX_SHOWN + 1)),
                         "'" + "a" * MAX_SHOWN + "' (truncated, %d characters)" % (MAX_SHOWN + 1))
        self.assertLess(len(shown(chr(0x1F600) * MILLION)), 1100)
        self.assertEqual(shown(b"\x00" * 65).count("0"), 128)

    def test_a_long_line_keeps_its_beginning_and_its_end(self):
        from verifier.display import MAX_LINE, safe_line

        line = safe_line("begins" + "Z" * MILLION + "ends")
        self.assertTrue(line.startswith("begins") and line.endswith("ends"))
        self.assertIn("characters left out", line)
        self.assertLess(len(line), MAX_LINE + 100)

    def test_a_container_is_counted_and_never_opened(self):
        from verifier.display import shown

        deep = []
        for _ in range(100000):
            deep = [deep]
        self.assertEqual(shown(deep), "[... 1 item(s)]")
        self.assertEqual(shown([FORGERY, 1]), "[... 2 item(s)]")
        self.assertEqual(shown({FORGERY: "Z" * MILLION}), "{... 1 member(s)}")

    def test_a_wide_integer_is_described(self):
        from verifier.display import shown

        self.assertEqual(shown((1 << 192) - 1), str((1 << 192) - 1))
        self.assertEqual(shown(1 << 192), "an integer of 193 bits")
        self.assertEqual(shown(-HUGE), "a negative integer of 20001 bits")
        from verifier.canonical_json import read_json, read_json_noting_duplicates

        for read in (read_json, lambda raw: read_json_noting_duplicates(raw)[0]):
            value = read(SPELLED["@-5000@"].encode("ascii"))
            self.assertEqual(shown(value), "a negative integer of 5000 digits")
            self.assertLess(value, -(1 << 64))
            self.assertEqual(read(b"[-0, 12, -12]"), [0, 12, -12])

    def test_quicknets_copy_gives_the_same_answer(self):
        from quicknet.taxonomy import quoted
        from verifier.display import shown

        for text in ("", "plain", "it's \\ here", "a  b", FORGERY, HOSTILE_CHARACTERS,
                     "Z" * MILLION, chr(0x1F600), "".join(map(chr, range(0x20, 0x84)))):
            self.assertEqual(quoted(text), shown(text))

    def test_this_packages_own_sentences_pass_unchanged(self):
        """Every string constant of the package but its docstrings: a mark added to a
        sentence and not to the allow-list would reach a reader as an escape."""
        package = os.path.join(ROOT, "verifier")
        checked = 0
        for name in sorted(os.listdir(package)):
            if not name.endswith(".py"):
                continue
            with open(os.path.join(package, name), "rb") as handle:
                tree = ast.parse(handle.read())
            docstrings = {
                id(node.body[0].value)
                for node in ast.walk(tree)
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef))
                and node.body and isinstance(node.body[0], ast.Expr)
            }
            for node in ast.walk(tree):
                if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and id(node) not in docstrings and name != "display.py"):
                    checked += 1
                    self.assertEqual(set(node.value) - ALLOWED - {"\n"} - set(map(chr, range(32))),
                                     set(), "%s:%d" % (name, node.lineno))
        self.assertGreater(checked, 1000)


if __name__ == "__main__":
    unittest.main()
