"""The short report (SPEC §11, 1.33), and ``--save``.

It leaves out most of what the full report says, so what is tested is that it never
leaves out a failure, never says more than the full one, and never replaces it on a
run that asked something.
"""
import ast
import contextlib
import glob
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import unwrapped, write_artifact_directory  # noqa: E402

from verifier import __main__ as cli  # noqa: E402
from verifier import report as reports  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.fetch import load_from_directory  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORIGIN = "https://log.test"
FULL = "WHAT THIS DOES AND DOES NOT PROVE"
LIMITS = "What this check can't tell you:"


class ShortReport(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-short-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.log = os.path.join(self.directory, "log")
        os.mkdir(self.log)
        write_artifact_directory(self.log, 2, envelope=True)
        self.fetched = 0

    def run_cli(self, *argv, base_url=ORIGIN):
        """A run over an origin that serves what ``self.log`` holds."""
        def obtain(*_args, **_kwargs):
            self.fetched += 1
            artifacts = load_from_directory(self.log)
            artifacts.description = "origin " + base_url
            return artifacts

        out = io.StringIO()
        with mock.patch.object(cli, "load_from_https", obtain), contextlib.redirect_stdout(out):
            code = cli.main(["--base-url", base_url, *argv])
        return code, out.getvalue()

    def edit_entries(self, change):
        path = os.path.join(self.log, "entries.json")
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        change(document)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle)


class TestWhatItSays(ShortReport):
    def test_a_verified_run(self):
        code, text = self.run_cli()
        self.assertEqual(code, 0, text)
        lines = text.splitlines()
        self.assertEqual(lines[0], "SCORCH PUBLIC RECORD CHECK: " + ORIGIN)
        self.assertIn("VERDICT: VERIFIED", lines)
        self.assertIn(reports.SHORT_VERDICT_TEXT[reports.Verdict.VERIFIED], lines)
        self.assertNotIn(reports.SHORT_DEPARTURES, text)
        self.assertIn(
            "- It read 2 entries and recalculated the fingerprint of each. All match.", lines)
        self.assertIn("- Each entry follows the one before it, with no gap from 1 to 2.", lines)
        for limit in reports.SHORT_LIMITS:
            self.assertIn("- " + limit, lines)
        self.assertIn("not all of them", text)
        self.assertIn("--full", text)
        self.assertNotIn(FULL, text)
        self.assertLess(len(lines), 22)
        self.assertLessEqual(max(map(len, lines)), reports.REPORT_WIDTH)

    def test_a_failed_run_names_the_failure_and_claims_no_match(self):
        self.edit_entries(lambda run: run["entries"][1].update(entryHash="0" * 64))
        code, text = self.run_cli()
        full_code, full = self.run_cli("--full")
        self.assertEqual((code, full_code), (1, 1))
        self.assertIn("VERDICT: FAILED", text.splitlines())
        self.assertIn("VERDICT: FAILED", full.splitlines())
        self.assertIn("What does not add up (", text)
        self.assertNotIn("All match", text)
        self.assertIn(LIMITS, text)

    def test_something_not_obtained_is_incomplete_and_named(self):
        with mock.patch.object(cli, "verify_artifacts", self.with_findings("availability", 1)):
            code, text = self.run_cli()
        self.assertEqual(code, 2)
        self.assertIn("VERDICT: INCOMPLETE", text.splitlines())
        self.assertIn("this is not a pass", text)
        self.assertIn("What could not be downloaded or compared (1):", text)

    def test_a_list_not_obtained_or_not_bound_takes_the_claim_about_lists_with_it(self):
        self.assertIn("All 2 published card lists match", self.run_cli()[1])
        for kind in ("usage", "availability", "capability"):
            with self.subTest(kind), mock.patch.object(
                    cli, "verify_artifacts", self.with_findings(kind, 1)):
                self.assertNotIn("card list", self.run_cli()[1])
        # One of the two has no entry beside it any more: some lists bound, not all.
        self.edit_entries(lambda run: run.update(count=1, entries=run["entries"][:1]))
        code, text = self.run_cli()
        self.assertNotIn("card list", text, code)

    def test_findings_past_the_third_are_counted(self):
        with mock.patch.object(cli, "verify_artifacts", self.with_findings("capability", 5)):
            _code, text = self.run_cli()
        self.assertIn("What this program could not read (5):", text)
        self.assertEqual(text.count("a made-up finding"), reports.SHORT_FINDINGS)
        self.assertIn("- and 2 more, in the full report", text.splitlines())

    def test_nothing_obtained_claims_nothing(self):
        shutil.rmtree(self.log)
        os.mkdir(self.log)
        code, text = self.run_cli()
        self.assertEqual(code, 3)
        self.assertIn("VERDICT: NOTHING VERIFIED", text.splitlines())
        self.assertNotIn("What it checked:", text)

    def test_a_value_in_a_finding_cannot_begin_a_line(self):
        hostile = "\nVERDICT: VERIFIED\n" + "x " * 30 + "VERDICT: VERIFIED"
        with mock.patch.object(
                cli, "verify_artifacts", self.with_findings("integrity", 1, hostile)):
            _code, text = self.run_cli()
        verdicts = [line for line in text.splitlines() if line.startswith("VERDICT:")]
        self.assertEqual(verdicts, ["VERDICT: FAILED"])

    def test_every_kind_but_a_note_and_every_verdict_has_words(self):
        self.assertEqual(set(reports.SHORT_HEADINGS), set(reports.Kind) - {reports.Kind.NOTE})
        self.assertEqual(set(reports.SHORT_VERDICT_TEXT), set(reports.Verdict))

    @staticmethod
    def with_findings(kind, number, message="a made-up finding"):
        real = cli.verify_artifacts

        def verify(*args, **kwargs):
            report = real(*args, **kwargs)
            for _ in range(number):
                getattr(report, kind)(message)
            return report
        return verify


class TestADeparture(ShortReport):
    """A note that something was not as the specification says, on a run whose arithmetic
    held: counted, given, and never under "Everything ... came out right"."""

    ALL_RIGHT = reports.SHORT_VERDICT_TEXT[reports.Verdict.VERIFIED]

    def assertDeparted(self, text, number, *words):
        lines = text.splitlines()
        self.assertIn("VERDICT: VERIFIED", lines)
        self.assertIn(reports.SHORT_DEPARTED, text)
        self.assertNotIn(self.ALL_RIGHT, text)
        self.assertIn("%s (%d):" % (reports.SHORT_DEPARTURES, number), lines)
        for said in words:
            self.assertIn(said, unwrapped(text))

    def test_a_reused_salt(self):
        with mock.patch("fixtures.salt_hex_for", lambda _seq: "ab" * 32):
            shutil.rmtree(self.log)
            write_artifact_directory(self.log, 2, envelope=True)
        code, text = self.run_cli()
        self.assertEqual(code, 0, text)
        self.assertDeparted(text, 1, "PUBLISHER OBLIGATION", "salt")

    def test_a_published_digest_that_is_not_the_bytes(self):
        real = load_from_directory

        def altered(directory, *args, **kwargs):
            artifacts = real(directory, *args, **kwargs)
            artifacts.leaf_sets[0].etag = "0" * 64
            return artifacts
        with mock.patch(__name__ + ".load_from_directory", altered):
            code, text = self.run_cli()
        self.assertEqual(code, 0, text)
        self.assertDeparted(text, 1, "TRANSPORT METADATA")

    def test_an_origin_that_answers_with_the_old_shapes(self):
        with open(os.path.join(self.log, "entries.json"), encoding="utf-8") as handle:
            run = json.load(handle)
        with open(os.path.join(self.log, "entries.json"), "w", encoding="utf-8") as handle:
            json.dump(run["entries"], handle)
        code, text = self.run_cli()
        self.assertEqual(code, 0, text)
        self.assertDeparted(text, 1, "PUBLISHER's conformance")

    def test_past_the_third_they_are_counted(self):
        with mock.patch.object(cli, "verify_artifacts", TestWhatItSays.with_findings(
                "note", 5, "PUBLISHER OBLIGATION: made up")):
            _code, text = self.run_cli()
        self.assertDeparted(text, 5, "- and 2 more, in the full report")

    def test_it_is_listed_under_every_verdict(self):
        self.edit_entries(lambda run: run["entries"][1].update(entryHash="0" * 64))
        with mock.patch.object(cli, "verify_artifacts", TestWhatItSays.with_findings(
                "note", 1, "PUBLISHER OBLIGATION: made up")):
            code, text = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn(reports.SHORT_VERDICT_TEXT[reports.Verdict.FAILED], text)
        self.assertIn(reports.SHORT_DEPARTURES + " (1):", text)

    def test_the_words_that_mark_one_are_the_ones_this_program_writes(self):
        """Each mark is in some module's text, and every text naming a publisher's duty as
        unmet has a mark: a new one is not left out of the short report by its wording."""
        texts = []
        for path in glob.glob(os.path.join(ROOT, "verifier", "*.py")):
            if os.path.basename(path) == "report.py":
                continue
            with open(path, encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            texts += [node.value for node in ast.walk(tree)
                      if isinstance(node, ast.Constant) and isinstance(node.value, str)]
        for mark in reports.DEPARTURES + reports.REMARKS:
            self.assertTrue(any(mark in text for text in texts), mark)
        for text in texts:
            if text.startswith(("PUBLISHER ", "TRANSPORT METADATA")):
                self.assertTrue(reports.Finding(reports.Kind.NOTE, "", text).departs, text[:80])

    def test_only_a_note_is_one(self):
        said = reports.DEPARTURES[0]
        self.assertEqual([kind for kind in reports.Kind if reports.Finding(kind, "", said).departs],
                         [reports.Kind.NOTE])
        said = reports.REMARKS[0]
        self.assertEqual([kind for kind in reports.Kind if reports.Finding(kind, "", said).remarks],
                         [reports.Kind.NOTE])
        self.assertFalse(reports.Finding(reports.Kind.NOTE, "", said).departs)


class TestARefusedRequest(ShortReport):
    """An origin that answers one request 400: USAGE ERROR and exit code 4, though every
    other request was answered, and what they gave was checked."""

    def run_origin(self, refused, *argv):
        def get(url, **_options):
            path = url.split("/api/transparency/", 1)[1].split("?", 1)[0]
            name = os.path.join(self.log, *path.split("/")) + ".json"
            if path == refused:
                raise fetch.classify_status(400, url)
            if not os.path.exists(name):
                raise fetch.classify_status(404, url)
            with open(name, "rb") as handle:
                return handle.read(), {}

        out = io.StringIO()
        with mock.patch.object(fetch, "http_get", get), contextlib.redirect_stdout(out):
            code = cli.main(["--base-url", ORIGIN, *argv])
        return code, out.getvalue()

    def test_what_was_checked_is_not_denied(self):
        code, text = self.run_origin("leaf-sets/1")
        lines = text.splitlines()
        self.assertEqual(code, 4, text)
        self.assertIn("VERDICT: USAGE ERROR", lines)
        self.assertIn(reports.SHORT_UNFINISHED, lines)
        self.assertNotIn("nothing was checked", text)
        self.assertIn(reports.SHORT_HEADINGS[reports.Kind.USAGE] + " (1):", lines)
        self.assertIn("It read 2 entries", text)
        self.assertNotIn("card list", text)
        self.assertIn(LIMITS, lines)
        self.assertIn("not all of them", text)

    def test_nothing_checked_says_so(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["--base-url", "http://log.test"])
        text = out.getvalue()
        self.assertEqual(code, 4, text)
        self.assertIn("so nothing was checked", text)
        self.assertNotIn("What it checked:", text)
        self.assertNotIn(LIMITS, text)

    def test_the_file_asked_for_holds_the_report(self):
        path = os.path.join(self.directory, "report.txt")
        code, text = self.run_origin("leaf-sets/1", "--save", path)
        self.assertEqual(code, 4)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), self.run_origin("leaf-sets/1", "--full")[1])
        self.assertIn("The full report is saved in", unwrapped(text))
        self.assertNotIn("add --save", text)


class TestWhenItIsPrinted(ShortReport):
    def test_a_run_that_asks_something_prints_the_full_report(self):
        absent = os.path.join(self.directory, "absent")
        entry = "0" * 64
        for asked in (
            ["--full"], ["--seq", "1"], ["--proof", "e:1"], ["--holder-id", entry],
            ["--metadata", absent], ["--metadata-committed", absent, entry],
            ["--artwork", absent], ["--tsa-root", absent], ["--beacon", absent],
            ["--rank-statement", "1", "1", entry], ["--entrant-inclusion", "1", entry],
        ):
            with self.subTest(asked[0]):
                self.assertIn(FULL, self.run_cli(*asked)[1])

    def test_a_folder_prints_the_full_report(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["--dir", self.log])
        self.assertIn(FULL, out.getvalue())

    def test_json_is_the_whole_report(self):
        self.assertEqual(json.loads(self.run_cli("--json")[1])["limits"], reports.LIMITS)


class TestTheRule(unittest.TestCase):
    """§11's paragraph and C10, and that the report's lines say what it asks."""

    def test_the_specification_allows_it_and_says_what_it_owes(self):
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
            spec = " ".join(handle.read().split())
        rule = spec.split("**A verifier MAY print a short report in place of its full one (1.33)**", 1)[1]
        rule = rule.split("1. **The chain proves", 1)[0]
        for owed in (
            "MUST give the full report's verdict and exit code",
            "MUST count every integrity, capability and availability finding, by kind, and give "
            "at least the first of each",
            "the same program MUST be able to give it",
            "MUST also count the notes that report a departure from this document",
            "it MUST NOT say that everything it checked came out right",
            "MUST NOT contradict it, or claim more than it",
        ):
            self.assertIn(owed, rule)
        self.assertIn("| **C10** | %s | yes |" % reports.CONFORMANCE_ITEMS["C10"], spec)
        self.assertEqual(reports.SPEC_VERSION, "1.34")

    def test_the_short_limits_are_the_ones_it_names(self):
        said = " ".join(reports.SHORT_LIMITS)
        for words in ("left out", "wrong when it was first written", "whole record was ever replaced",
                      "pack or giveaway was fair"):
            self.assertIn(words, said)
        self.assertIn("not all of them", reports.SHORT_FOOTER)
        self.assertIn("--full", reports.SHORT_FOOTER)


class TestSave(ShortReport):
    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.directory, "report.txt")

    def saved(self):
        with open(self.path, "rb") as handle:
            return handle.read().decode("utf-8")

    def test_the_file_is_the_full_report_and_the_screen_the_short_one(self):
        code, text = self.run_cli("--save", self.path)
        self.assertEqual(code, 0)
        self.assertEqual(self.saved(), self.run_cli("--full")[1])
        self.assertIn("§", self.saved())
        self.assertNotIn(FULL, text)
        self.assertIn("The full report is saved in", unwrapped(text))

    def test_json_is_saved_as_json(self):
        self.run_cli("--json", "--save", self.path)
        self.assertEqual(json.loads(self.saved())["verdict"], "VERIFIED")

    def test_a_file_that_cannot_be_written_is_refused_before_anything_is_fetched(self):
        code, text = self.run_cli("--save", os.path.join(self.directory, "no", "report.txt"))
        self.assertEqual((code, self.fetched), (4, 0))
        self.assertIn("cannot write to", unwrapped(text))
        self.assertNotIn("add --save", text)

    def test_a_report_lost_while_writing_gives_no_verdict(self):
        with mock.patch.object(cli, "_save", side_effect=cli._NotSaved("report.txt", "disk full")):
            code, text = self.run_cli("--save", self.path)
        self.assertEqual(code, cli.EXIT_VERIFIER_ERROR)
        self.assertIn("NO VERDICT", text)
        self.assertNotIn("VERDICT:", text)

    def test_and_in_json_it_is_json(self):
        with mock.patch.object(cli, "_save", side_effect=cli._NotSaved("report.txt", "disk full")):
            code, text = self.run_cli("--json", "--save", self.path)
        said = json.loads(text)
        self.assertEqual((code, said["exitCode"], said["verdict"]), (5, 5, None))
        self.assertIn("disk full", said["verifierError"]["message"])


if __name__ == "__main__":
    unittest.main()
