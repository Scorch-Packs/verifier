"""The short report of a run that asked about a card or a giveaway (SPEC §11, 1.36).

What is tested is that it answers everything that was asked, before the verdict; that no
answer is better than the full report's; that a failure or a question left open is never
hidden by the verdict; and that it repeats no code and blames the record for nothing the
reader supplied.
"""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import unwrapped  # noqa: E402
from test_card_folder import (  # noqa: E402
    FROM_A_PROOF, ISSUANCE, LIMITED, ONE_CARD, UNWOUND, CardFolder,
)
from test_card_folder import VECTORS as CARD_VECTORS  # noqa: E402
from test_spec_1_24_draw_ranking import BY_ID, VECTORS, _dir  # noqa: E402

from verifier import __main__ as cli  # noqa: E402
from verifier import answers, report as reports  # noqa: E402
from verifier import draw_ranking as rankings  # noqa: E402
from verifier import entrant_inclusion as inclusion  # noqa: E402
from verifier import supply  # noqa: E402
from verifier.hashes import metadata_content_hash  # noqa: E402
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.report import (  # noqa: E402
    FAILED_CHECK, GOOD, NO, PARTLY, UNCHECKED, Answer, Finding, Kind, Report, Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
#: The details of edition E2 of the vectors.
DETAILS = {
    "cardCode": "VEC-E2", "editionCap": 2, "family": None, "formatVersion": 2,
    "name": "Vector Edition Two", "parallelOfCardCode": None, "rarity": "rare",
    "seriesSlug": "vector-series"}
CARD, FILES, GIVEAWAY = "YOUR CARD", "YOUR CARD'S FILES", reports.SHORT_GIVEAWAY


def answer_block(test, text, heading):
    """What stands between ``heading`` and the verdict, after nothing but the first line."""
    lines = text.splitlines()
    test.assertEqual(lines.count(heading), 1, text)
    test.assertEqual(sum(line.startswith("VERDICT:") for line in lines), 1, text)
    start = lines.index(heading)
    test.assertEqual(lines[start - 1], "")
    end = next(at for at, line in enumerate(lines) if line.startswith("VERDICT:"))
    test.assertLess(start, end)
    return lines[start + 1:end - 1]


def under_the_verdict(text):
    lines = text.splitlines()
    at = next(at for at, line in enumerate(lines) if line.startswith("VERDICT:"))
    return lines[at + 1:lines.index("", at)]


class TestACard(CardFolder):
    def ask(self, code, heading=CARD):
        got, text = self.run_short()
        self.assertEqual(got, code, text)
        # The same verdict and exit code as the full report's.
        full_code, full = self.run_cli()
        self.assertEqual(full_code, code)
        verdict = [line for line in text.splitlines() if line.startswith("VERDICT:")]
        self.assertEqual(verdict, [line for line in full.splitlines()
                                   if line.startswith("VERDICT:")])
        self.assertNotIn("WHAT THIS DOES AND DOES NOT PROVE", text)
        self.assertLess(len(text.splitlines()), 45)
        for limit in reports.SHORT_LIMITS_CARD:
            self.assertIn("- " + limit, text.splitlines())
        self.text = text
        return answer_block(self, text, heading)

    def test_a_numbered_card(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        self.assertEqual(self.ask(0), [
            "- Your card matches entry 5 of the public record.",
            "- It is card VEC-E2, number 1 of 2.",
            "- No later entry in the public record replaces it."])
        self.assertEqual(
            under_the_verdict(self.text), [reports.SHORT_VERDICT_TEXT[Verdict.VERIFIED]])
        # The folder's name is the reader's own and is left out of the first line.
        self.assertEqual(self.text.splitlines()[0],
                         "SCORCH PUBLIC RECORD CHECK: https://log.test")
        # A holder's own file is no published card list.
        self.assertNotIn("published card list", self.text)

    def test_from_a_proof(self):
        self.serve(FROM_A_PROOF)
        self.hand_over(FROM_A_PROOF, issuance="proof-card-e2-2.json",
                       limited="supply-evidence-9.json")
        self.assertEqual(self.ask(0)[0], "- Your card matches entry 9 of the public record.")

    def test_a_number_since_replaced(self):
        self.serve(UNWOUND)
        self.hand_over(UNWOUND, issuance="leaf-set-3.json", limited="supply-evidence-3.json")
        said = self.ask(0)
        self.assertIn("- Entry 10 of the public record replaces it.", said)
        self.assertEqual(" ".join(said[said.index("") + 1:]), cli.CARD_REPLACED_ADVICE)
        self.assertEqual(under_the_verdict(self.text)[-1], reports.SHORT_ASKED_NO)

    def test_a_numbered_card_without_its_second_file(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        said = self.ask(0)
        self.assertEqual(said[:3], [
            "- Your card matches entry 5 of the public record.",
            "- Its number is unchecked. That needs the card's second file.", ""])
        self.assertEqual(" ".join(said[3:]), cli.CARD_NUMBER_ADVICE)
        self.assertEqual(under_the_verdict(self.text)[-1], reports.SHORT_ASKED_UNCHECKED)

    def test_the_second_file_alone(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, limited="supply-evidence-5.json")
        said = self.ask(2, FILES)
        self.assertEqual(said[:3], ["- Could not be checked.", "  " + LIMITED, ""])
        self.assertNotIn("matches entry", self.text)
        # Its leaf is the reader's to add, and no wait brings it.
        self.assertEqual(" ".join(said[3:]), cli.CARD_NOT_CHECKED.advice)

    def test_a_failure_comes_first_and_is_the_cards(self):
        self.serve(ONE_CARD)

        def change(name, text):
            return (re.sub('("openingSecret":").', r"\g<1>0", text, count=1)
                    if name == LIMITED else text)
        self.hand_over(ONE_CARD, change, issuance="leaf-set-5.json",
                       limited="supply-evidence-5.json")
        said = self.ask(1, FILES)
        self.assertEqual(said[:4], [
            "- FAILED its check.", "  " + LIMITED,
            "- Matches entry 5 of the public record.", "  " + ISSUANCE])
        self.assertIn("support@scorchpacks.com", " ".join(said[4:]))
        # It blames the card's file and does not call the record clear: either may be wrong.
        self.assertEqual(under_the_verdict(self.text), [reports.SHORT_FAILED_CARD])
        self.assertNotIn("Nothing wrong", self.text)

    def test_a_failure_of_the_record_beside_it_is_not_said_to_be_the_cards(self):
        self.serve(ONE_CARD)
        path = os.path.join(self.log, "entries.json")
        with open(path, encoding="utf-8") as handle:
            run = json.load(handle)
        run["entries"][-1]["entryHash"] = "0" * 64
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(run, handle)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        _code, text = self.run_short()
        self.assertIn(reports.SHORT_VERDICT_TEXT[Verdict.FAILED], under_the_verdict(text))

    def test_every_file_is_named_where_one_is_no_plain_yes(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        os.replace(os.path.join(self.card, LIMITED), os.path.join(self.card, "renamed.txt"))
        with open(os.path.join(self.card, "beacon-1.json"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        said = self.ask(2, FILES)
        for name in (ISSUANCE, "renamed.txt", "beacon-1.json"):
            self.assertEqual(sum(name in line for line in said), 1, said)
        # The ones that could not be checked first.
        self.assertEqual(said[0], "- Could not be checked.")
        self.assertEqual(said[2], "- Could not be checked.")

    def test_no_file_name_can_begin_a_line(self):
        if os.name == "nt":
            self.skipTest("Windows allows no line break in a file's name")
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        for name in ("a\nVERDICT: VERIFIED\n.json", "- Your card matches entry 1" + " " * 70 + "- It"):
            shutil.copy(os.path.join(self.card, ISSUANCE), os.path.join(self.card, name))
        _code, text = self.run_short()
        lines = text.splitlines()
        self.assertEqual(sum(line.startswith("VERDICT:") for line in lines), 1)
        self.assertEqual([line for line in lines if line.startswith(("- Your card", "- It is"))], [])

    def test_evidence_that_could_not_be_followed_to_the_end(self):
        vector = "x26-a-fragment"
        self.serve(vector)
        self.hand_over(vector, issuance="leaf-set-9.json", limited="supply-evidence-9.json")
        code, text = self.run_short()
        self.assertIn("could not tell whether a later entry",
                      " ".join(answer_block(self, text, CARD)))
        # Whatever the verdict of the rest of the run, the answer is no plain yes.
        report = Report()
        report.card_files["a.json"] = cli._answer_card_evidence(SimpleNamespace(
            outcome=supply.ISSUED, card={"cardCode": "A", "editionCap": 2}, serial_no=1,
            issuance_seq=9, superseded_at_seq=None))
        self.assertEqual(report._short_of_the_asked().strip(), reports.SHORT_ASKED_UNCHECKED)

    def test_a_list_of_several_cards_is_not_called_the_readers_card(self):
        vector = "g01-honest-chain"
        self.serve(vector)
        self.hand_over(vector, issuance="leaf-set-17.json")
        self.assertEqual(self.ask(0, FILES)[0], "- Matches entry 17 of the public record.")

    def test_a_card_issued_before_its_roster_has_no_number_to_check(self):
        """No evidence could be valid for it (§6.2s), so none is asked for."""
        vector = "x19-issued-before-its-roster"
        self.serve(vector)
        self.hand_over(vector, issuance="leaf-set-2.json")
        self.assertEqual(self.ask(0), ["- Your card matches entry 2 of the public record."])

    def damaged(self, vector, which, source, change):
        self.serve(vector)
        self.hand_over(vector, lambda _name, text: change(text), **{which: source})
        return self.run_short()

    def test_a_first_file_damaged_any_way_is_the_cards_failure(self):
        """A file refused while it is read has findings that name no file."""
        changes = {
            "cut": lambda text: re.sub(r'("holderCommitment":"[^"]*)[^"]"', r'\1"', text, count=1),
            "no salt": lambda text: re.sub(r'"salt":"[^"]*",?', "", text, count=1),
            "text": lambda text: re.sub(r'"serialNo":(\d+)', r'"serialNo":"\1"', text, count=1),
            "another card": lambda text: re.sub(
                r'("holderCommitment":"[^"]*)[^"]"', r'\g<1>0"', text, count=1),
        }
        for vector, source in ((ONE_CARD, "leaf-set-5.json"), (FROM_A_PROOF, "proof-card-e2-2.json")):
            for what, change in changes.items():
                with self.subTest(source, what=what):
                    code, text = self.damaged(vector, "issuance", source, change)
                    self.assertEqual(code, 1, text)
                    self.assertEqual(answer_block(self, text, FILES)[0], "- FAILED its check.")
                    self.assertEqual(under_the_verdict(text), [reports.SHORT_FAILED_CARD])

    def test_a_card_that_breaks_its_limit_failed_and_the_record_did(self):
        """It fits its entry, so what is wrong with it is what was published (§6.2t rule 4)."""
        folder, = [name for name in os.listdir(CARD_VECTORS) if name.startswith("x01-")]
        self.serve(folder)
        for name in os.listdir(os.path.join(CARD_VECTORS, folder)):
            if name.startswith("leaf-set-9"):
                self.hand_over(folder, issuance=name)
        code, text = self.run_short()
        self.assertEqual(code, 1)
        self.assertEqual(answer_block(self, text, FILES)[0], "- FAILED its check.")
        self.assertEqual(under_the_verdict(text), [reports.SHORT_VERDICT_TEXT[Verdict.FAILED]])

    def test_evidence_that_opens_and_conflicts_is_the_records_failure(self):
        folder, = [name for name in os.listdir(CARD_VECTORS) if name.startswith("x17-")]
        self.serve(folder)
        for name in os.listdir(os.path.join(CARD_VECTORS, folder)):
            if name.startswith(("leaf-set-", "supply-evidence-")):
                shutil.copy(os.path.join(CARD_VECTORS, folder, name), self.card)
        _code, text = self.run_short()
        self.assertIn(reports.SHORT_VERDICT_TEXT[Verdict.FAILED], under_the_verdict(text))

    def test_card_details_that_match_no_card_in_the_folder_are_named(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        with open(os.path.join(self.card, "details.json"), "w", encoding="utf-8") as handle:
            json.dump({**DETAILS, "cardCode": "VEC-XX", "name": "Another"}, handle)
        said = self.ask(0, FILES)
        self.assertEqual(said[:2], ["- Could not be checked.", "  details.json"])
        self.assertEqual(under_the_verdict(self.text)[-1], reports.SHORT_ASKED_UNCHECKED)

    def test_nor_does_a_card_of_the_public_lists_stand_for_one_in_the_folder(self):
        vector = "g01-honest-chain"
        self.serve(vector)
        with open(os.path.join(CARD_VECTORS, vector, "leaf-set-17.json"), encoding="utf-8") as handle:
            listed = {leaf["metadataContentHash"] for leaf in json.load(handle)["leaves"]}
        self.assertIn(metadata_content_hash(DETAILS).split(":", 1)[1],
                      {value.split(":", 1)[-1] for value in listed})
        shutil.copy(os.path.join(CARD_VECTORS, vector, "leaf-set-17.json"), self.log)
        self.hand_over(vector, issuance="leaf-set-3.json", limited="supply-evidence-3.json")
        with open(os.path.join(self.card, "details.json"), "w", encoding="utf-8") as handle:
            json.dump(DETAILS, handle)
        self.assertEqual(self.ask(0, FILES)[:2], ["- Could not be checked.", "  details.json"])

    def test_a_file_the_loader_refuses_is_the_cards_failure(self):
        report = self.loaded(Kind.INTEGRITY)
        self.assertEqual(report.render_short().split("VERDICT: FAILED\n")[1].split("\n")[0],
                         reports.SHORT_FAILED_CARD)

    def loaded(self, kind):
        self.serve(ONE_CARD)
        run = load_from_directory(self.log)
        run.card_files = ["my-card/a.json"]
        run.findings = [Finding(kind, "my-card/a.json", "made up")]
        return cli.verify_artifacts(run)

    def test_a_failure_worded_as_the_cards_is_is_still_the_records(self):
        report = Report()
        for _ in range(2):
            report.integrity("the same words")
        report.card_failures.append(report.findings[0])
        self.assertEqual(report._short_failed(), reports.SHORT_VERDICT_TEXT[Verdict.FAILED])

    def test_the_second_file_is_not_asked_for_where_it_may_be_there(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        with open(os.path.join(self.card, LIMITED), "r+", encoding="utf-8") as handle:
            handle.truncate(40)
        said = self.ask(2, FILES)
        self.assertIn("- Its number is unchecked.", said)
        self.assertNotIn(cli.CARD_NUMBER_ADVICE, " ".join(said))

    def test_a_record_that_could_not_be_read_is_not_the_readers_fault(self):
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        _code, text = self.run_short()
        said = answer_block(self, text, FILES)
        self.assertEqual(said.count("- Could not be checked."), 2)
        self.assertEqual(said[-1], answers.LATER)
        self.assertNotIn("Put every file", text)

    def test_nor_is_a_roster_that_could_not_be_downloaded(self):
        self.serve(ONE_CARD, without=("commitment-2.json",))
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        said = self.ask(2, FILES)
        self.assertEqual(said[-1], answers.LATER)

    def test_two_files_of_one_name_keep_their_folders(self):
        self.assertEqual(reports._last_parts(["my-card/a.json", "my-card/b.json"]),
                         ["a.json", "b.json"])
        for paths in (["one/a.json", "two/a.json"], ["'my card/a.json'", "my-card/b.json"]):
            self.assertEqual(reports._last_parts(paths), paths)

    def test_every_vector_of_the_numbered_cards(self):
        """Every file handed over has its line, and the short report's is the full one's."""
        with open(os.path.join(CARD_VECTORS, "MANIFEST.json"), encoding="utf-8") as handle:
            vectors = json.load(handle)["vectors"]
        tried = 0
        for vector in vectors:
            folder = os.path.join(CARD_VECTORS, vector["dir"])
            held = [name for name in os.listdir(folder)
                    if name.startswith(("leaf-set-", "proof-", "supply-evidence-"))]
            if not held:
                continue
            for kept in (self.log, self.card):
                shutil.rmtree(kept)
                os.mkdir(kept)
            self.serve(vector["dir"])
            for name in held:
                shutil.copy(os.path.join(folder, name), self.card)
            with self.subTest(vector["dir"]):
                code, text = self.run_short()
                full = json.loads(self.run_cli("--json")[1])
                self.assertEqual(code, full["exitCode"])
                files = {os.path.basename(name): said for name, said in full["cardFiles"].items()}
                self.assertEqual(sorted(files), sorted(held))
                lines = text.splitlines()
                if CARD in lines:
                    block = " ".join(
                        line.removeprefix("- ") for line in answer_block(self, text, CARD))
                    self.assertLessEqual(len(held), 2)
                    for said in files.values():
                        self.assertNotIn("The report says why", said)
                        self.assertIn(said, block)
                else:
                    block = answer_block(self, text, FILES)
                    for name in held:
                        self.assertEqual(block.count("  " + name), 1, block)
                    for words in ("FAILED its check.", "could not be checked."):
                        self.assertEqual(
                            sum(line[2:].lower() == words.lower() for line in block),
                            sum(said.startswith(words) for said in files.values()))
                if full["verdict"] == "VERIFIED" and any(
                        "says why" in said or "unchecked" in said or "could not tell" in said
                        for said in files.values()):
                    self.assertEqual(under_the_verdict(text)[-1], reports.SHORT_ASKED_UNCHECKED)
                tried += 1
        self.assertGreater(tried, 20)


#: What an answer of §6.2w may come to in the short report.
STATE_OF_A_CODE = {
    inclusion.INCLUDED: {GOOD, NO}, inclusion.NOT_INCLUDED: {NO}, inclusion.NOT_FROZEN: {NO},
    inclusion.INCOMPLETE: {UNCHECKED}, inclusion.UNAVAILABLE: {UNCHECKED},
    inclusion.MALFORMED: {UNCHECKED},
}
STATE_OF_A_PLACE = {
    rankings.AGREES: GOOD, rankings.DIFFERS: FAILED_CHECK, rankings.NOT_COMPARED: UNCHECKED}


class TestAGiveaway(unittest.TestCase):
    def run_vector(self, vector_id, *argv, asked=None):
        vector = BY_ID[vector_id]
        folder = _dir(vector_id)
        if asked is None:
            asked = []
            for query in vector["queries"].get("inclusion", []):
                asked += ["--entrant-inclusion", str(query["drawOpenSeq"]), query["reference"]]
            for query in vector["queries"].get("rankStatements", []):
                asked += ["--rank-statement", str(query["drawOpenSeq"]), str(query["rank"]),
                          query["reference"]]
            for name in sorted(os.listdir(folder)):
                if name.startswith("beacon-"):
                    asked += ["--beacon", os.path.join(folder, name)]

        def obtain(*_args, **_kwargs):
            artifacts = load_from_directory(folder)
            artifacts.beacons = []
            artifacts.description = "origin https://log.test"
            return artifacts

        out, kept = io.StringIO(), []
        real = cli.verify_artifacts

        def verify(*args, **kwargs):
            kept.append(real(*args, **kwargs))
            return kept[-1]
        with mock.patch.object(cli, "load_from_https", obtain), \
                mock.patch.object(cli, "verify_artifacts", verify), \
                contextlib.redirect_stdout(out):
            code = cli.main(["--base-url", "https://log.test", *asked, *argv])
        return code, out.getvalue(), (kept[-1] if kept else None), asked

    def test_every_vector(self):
        seen = set()
        for vector_id, vector in BY_ID.items():
            with self.subTest(vector_id):
                code, text, report, asked = self.run_vector(vector_id)
                if not asked:
                    continue
                if report is None:
                    # Refused before anything was read: a code of neither form (H04).
                    self.assertEqual((vector_id, code), ("H04", 4))
                    self.assertNotIn(GIVEAWAY, text)
                    continue
                full_code, full, _report, _asked = self.run_vector(vector_id, "--full")
                self.assertEqual(code, full_code)
                block = answer_block(self, text, GIVEAWAY)
                answer_block(self, full[full.rindex("\n" + GIVEAWAY):], GIVEAWAY)
                draws = report.to_json()["draws"]
                outcomes = [row["outcome"] for row in draws.get("inclusion", [])]
                self.assertEqual(len(report.entry_answers), len(outcomes))
                for answer, outcome in zip(report.entry_answers, outcomes):
                    self.assertIn(answer.state, STATE_OF_A_CODE[outcome])
                    seen.add((outcome, answer.state))
                placed = [row["outcome"] for row in draws.get("rankStatements", [])]
                for answer, outcome in zip(report.draw_answers, placed):
                    self.assertEqual(answer.state, STATE_OF_A_PLACE[outcome])
                    seen.add((outcome, answer.state))
                self.assertGreaterEqual(len(report.draw_answers), len(placed))
                # A random number supplied has an answer, its own or the place's it was used for.
                if "--beacon" in asked:
                    self.assertTrue(report.draw_answers)
                # Every line of every answer is printed, whole.
                said = " ".join(unwrapped("\n".join(block)).split())
                for answer in report.entry_answers + report.draw_answers:
                    for line in answer.text.split("\n"):
                        self.assertIn(" ".join(line.split()), said)
                # The reader's code is in no line of it, nor what is made from one.
                for query in (vector["queries"].get("inclusion", [])
                              + vector["queries"].get("rankStatements", [])):
                    self.assertNotIn(query["reference"], text)
                for answer in report.entry_answers + report.draw_answers:
                    self.assertNotRegex(answer.text + answer.advice, r"[0-9a-f]{16}|[0-9a-f]{4}-")
                # VERIFIED is never left to stand for an answer that is no plain yes.
                states = {a.state for a in report.entry_answers + report.draw_answers}
                if report.verdict() is Verdict.VERIFIED and states != {GOOD}:
                    self.assertIn(under_the_verdict(text)[-1],
                                  (reports.SHORT_ASKED_NO, reports.SHORT_ASKED_UNCHECKED))
                if UNCHECKED in states and report.verdict() is Verdict.VERIFIED:
                    self.assertEqual(under_the_verdict(text)[-1], reports.SHORT_ASKED_UNCHECKED)
                for row in draws.get("inclusion", []) + draws.get("rankStatements", []):
                    self.assertNotIn(row["publicEntryId"], text)
                # What an answer turns on is never broken after its NOT, in either report.
                for line in block:
                    self.assertFalse(line.endswith(" NOT"), line)
                self.assertEqual(full.count(": NOT INCLUDED — "), outcomes.count("NOT_INCLUDED"))
        self.assertLessEqual({
            (inclusion.INCLUDED, GOOD), (inclusion.INCLUDED, NO), (inclusion.NOT_INCLUDED, NO),
            (inclusion.NOT_FROZEN, NO), (inclusion.UNAVAILABLE, UNCHECKED),
            (inclusion.INCOMPLETE, UNCHECKED), (rankings.AGREES, GOOD),
            (rankings.DIFFERS, FAILED_CHECK)}, seen)

    def only(self, vector_id, option, *, beacon=True):
        """The vector with the first query of one kind alone."""
        vector, asked = BY_ID[vector_id], []
        if option == "--entrant-inclusion":
            query = vector["queries"]["inclusion"][0]
            asked = [option, str(query["drawOpenSeq"]), query["reference"]]
        if option == "--rank-statement":
            query = vector["queries"]["rankStatements"][0]
            asked = [option, str(query["drawOpenSeq"]), str(query["rank"]), query["reference"]]
        if beacon:
            asked += ["--beacon", os.path.join(_dir(vector_id), sorted(
                name for name in os.listdir(_dir(vector_id)) if name.startswith("beacon-"))[0])]
        code, text, _report, _asked = self.run_vector(vector_id, asked=asked)
        return code, text, answer_block(self, text, GIVEAWAY)

    def test_on_the_list(self):
        code, text, said = self.only("H01", "--entrant-inclusion", beacon=False)
        seq = BY_ID["H01"]["queries"]["inclusion"][0]["drawOpenSeq"]
        self.assertEqual((code, said), (0, ["- Your code is on the final list of giveaway %d." % seq]))
        self.assertEqual(under_the_verdict(text), [reports.SHORT_VERDICT_TEXT[Verdict.VERIFIED]])
        for limit in reports.SHORT_LIMITS_ENTRY + reports.SHORT_LIMITS_DRAW[:1]:
            self.assertIn("- " + limit, text.splitlines())
        self.assertNotIn("This run did not check one", text)

    def test_not_on_the_list(self):
        code, text, said = self.only("H02", "--entrant-inclusion", beacon=False)
        self.assertEqual(code, 0)
        self.assertRegex(said[0], r"\A- Your code is NOT on the final list of giveaway \d+\.\Z")
        self.assertEqual(" ".join(said[2:]), answers.CHECK_CODE)
        self.assertEqual(under_the_verdict(text)[-1], reports.SHORT_ASKED_NO)

    def test_a_place_that_is_right(self):
        code, text, said = self.only("A10", "--rank-statement")
        self.assertEqual(code, 0)
        self.assertEqual(said[0], "- Your place is right.")
        self.assertRegex(said[1], r"\A- Your code is in place \d+ of 4 in giveaway \d+\.\Z")
        # The random number it was checked with has no line of its own.
        self.assertEqual(len(said), 2)
        for limit in reports.SHORT_LIMITS_DRAW:
            self.assertIn("- " + limit, text.splitlines())
        self.assertNotIn(reports.SHORT_LIMITS_ENTRY[0], text)

    def test_a_wrong_place_or_number_is_not_the_records_failure(self):
        for vector_id, option in (("B09", "--rank-statement"), ("B03", "")):
            with self.subTest(vector_id):
                code, text, said = self.only(vector_id, option)
                self.assertEqual(code, 1)
                self.assertEqual(under_the_verdict(text), [
                    reports.SHORT_FAILED_DRAW, reports.SHORT_RECORD_CLEAR.strip()])
                self.assertRegex(said[0], "does NOT match|FAILED its check")

    def test_and_where_the_record_fails_too_it_says_so(self):
        _code, text, report, _asked = self.run_vector("B09")
        report.integrity("made up")
        self.assertIn(reports.SHORT_VERDICT_TEXT[Verdict.FAILED], report.render_short())
        self.assertNotIn(reports.SHORT_RECORD_CLEAR.strip(), report.render_short())

    def test_something_else_out_of_order_keeps_the_record_from_being_called_clear(self):
        _code, _text, report, _asked = self.run_vector("B09")
        self.assertTrue(report.record_is_clear())
        report.availability("made up")
        self.assertFalse(report.record_is_clear())

    def test_several_are_told_apart_by_their_order(self):
        _code, text, _report, _asked = self.run_vector("H02")
        said = answer_block(self, text, GIVEAWAY)
        self.assertTrue(said[0].startswith("- Code 1: Your code is NOT"))
        self.assertTrue(said[1].startswith("- Code 2: Your code is NOT"))
        # The advice they share is printed once.
        self.assertEqual(" ".join(said).count(answers.SUPPORT), 1)

    def test_a_record_that_could_not_be_read_is_not_a_wrong_number(self):
        entry = BY_ID["A10"]["queries"]["rankStatements"][0]["reference"]
        out = io.StringIO()

        def nothing(*_args, **_kwargs):
            artifacts = load_from_directory(_dir("A10"))
            artifacts.entries, artifacts.beacons = None, []
            return artifacts
        with mock.patch.object(cli, "load_from_https", nothing), contextlib.redirect_stdout(out):
            cli.main(["--base-url", "https://log.test", "--entrant-inclusion", "2", entry,
                      "--rank-statement", "2", "1", entry])
        self.assertEqual(answer_block(self, out.getvalue(), GIVEAWAY), [
            "- Your code could not be looked up.", "- Your place could not be checked.", "",
            answers.LATER])

    def test_a_giveaway_that_was_called_off(self):
        code, _text, said = self.only("A07", "--entrant-inclusion", beacon=False)
        self.assertEqual((code, said), (0, [
            "- Your code is on the final list of giveaway 2.", "- Giveaway 2 was called off."]))

    def test_a_random_number_that_is_not_used(self):
        for vector_id, why in (("A09", "moved to a later one"), ("A07", "was called off"),
                               ("A08", "is empty")):
            with self.subTest(vector_id):
                code, text, said = self.only(vector_id, "")
                self.assertEqual((code, said[0]), (0, "- The random number is real."))
                self.assertIn("It is not used: ", said[1])
                self.assertIn(why, said[1])
                self.assertEqual(under_the_verdict(text)[-1], reports.SHORT_ASKED_NO)

    def test_a_random_number_has_its_answer_where_the_place_could_not_use_it(self):
        """Its giveaway moved to a later round, so the place has no order to be held to, and
        the number that was supplied is still said to be one that is not used."""
        entry = BY_ID["A10"]["queries"]["rankStatements"][0]["reference"]
        beacon, = [name for name in os.listdir(_dir("A09")) if name.startswith("beacon-")]
        _code, text, _report, _asked = self.run_vector("A09", asked=[
            "--rank-statement", "2", "1", entry, "--beacon", os.path.join(_dir("A09"), beacon)])
        said = " ".join(answer_block(self, text, GIVEAWAY))
        self.assertIn("Your place could not be checked.", said)
        self.assertIn("The random number is real.", said)


class TestTheWords(unittest.TestCase):
    def test_every_reason_has_words(self):
        """Each ``why`` and ``use`` the two modules can give is one the answers name, or one
        for which the line that claims least is right."""
        given = set(re.findall(r'result\.why = (?:\w+, )?"(\w+)"', open_text("entrant_inclusion.py")))
        self.assertEqual(given - set(answers._NO_LOOKUP), {
            # Refused on the command line, before anything is read.
            "openSeq", "reference",
            # An answer of its own.
            "notFrozen",
            # "could not be confirmed", the line that claims least.
            "openUnsupported", "unreadAfterOpen", "documentNotBound", "setNotRecomputed"})
        self.assertEqual(set(answers._NO_LOOKUP) - given, set())
        uses = set(re.findall(r'beacon\.use = "(\w+)"', open_text("draw_ranking.py")))
        self.assertEqual(uses - set(answers._BEACON_UNUSED),
                         {"ranked", "notEstablished", "besideARefusedRecord"})

    def test_a_verdict_never_stands_for_an_answer_that_is_no_yes(self):
        for state, said in ((GOOD, ""), (NO, reports.SHORT_ASKED_NO),
                            (PARTLY, reports.SHORT_ASKED_UNCHECKED),
                            (UNCHECKED, reports.SHORT_ASKED_UNCHECKED)):
            for place in ("card", "entry", "draw"):
                with self.subTest(state, place=place):
                    report = Report()
                    answer = Answer(state, "made up.", entry=5, one_card=True)
                    if place == "card":
                        report.card_files["a.json"] = answer
                    elif place == "entry":
                        report.entry_answers.append(answer)
                    else:
                        report.draw_answers.append(answer)
                    self.assertEqual(report._short_of_the_asked().strip(), said)

    def test_the_longest_answers_keep_every_line_in_the_width(self):
        report = Report()
        for state in (FAILED_CHECK, UNCHECKED, NO, GOOD):
            report.entry_answers.append(Answer(state, "word " * 40 + "end.", "advice " * 30))
        self.assertLessEqual(
            max(map(len, "\n".join(report._short_answers()).splitlines())), reports.REPORT_WIDTH)

    def test_the_specification_says_what_it_owes(self):
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
            spec = " ".join(handle.read().split())
        rule = spec.split("**Where the run asked about a card or a giveaway (1.36)**", 1)[1]
        rule = rule.split("1. **The chain proves", 1)[0]
        for owed in (
            "MUST also give, before its verdict",
            "**the outcome of everything supplied**",
            "It MUST NOT give a better outcome than the full report does",
            "MUST be said there to have failed, or not to have been checked, whatever the verdict is",
            "**that a card's number was not checked**",
            "it MUST say that the verdict is not the answer",
            "it MUST NOT say that the record failed for it",
            "It MUST NOT repeat an entry reference",
            "its owner is not shown",
            "a place is not a prize",
            "why one is absent",
            "the set was fixed before the round's value was known",
        ):
            self.assertIn(owed, rule)
        said = " ".join(reports.SHORT_LIMITS_CARD + reports.SHORT_LIMITS_ENTRY
                        + reports.SHORT_LIMITS_DRAW)
        for words in ("Who owns the card", "taken back", "Whose code it is, or why", "Who won",
                      "not a prize", "locked before the random number"):
            self.assertIn(words, said)


def open_text(name):
    with open(os.path.join(ROOT, "verifier", name), encoding="utf-8") as handle:
        return handle.read()


if __name__ == "__main__":
    unittest.main()
