"""``--card``: a holder's own files, checked against the run an origin serves.

The answer about each file is repeated beside the verdict. What is tested is that it is
the full report's own answer, that no file goes unmentioned, and that a folder holding
any of the public record is refused before anything is fetched.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import unwrapped  # noqa: E402

from verifier import __main__ as cli  # noqa: E402
from verifier.fetch import (  # noqa: E402
    LEAF_SET_PATH, _files_not_read, add_card_files, load_card_folder, load_from_directory,
)
from verifier.report import Finding, Kind, Report  # noqa: E402

VECTORS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "spec-1.23")
ONE_CARD = "g04-one-card-of-a-pack-disclosed"
FROM_A_PROOF = "g07-the-card-from-a-proof"
UNWOUND = "g08-an-unwound-pack-and-its-supersessions"
HEADING = "YOUR CARD'S FILES"
ISSUANCE = "scorch-issuance-record-0b3c.json"
LIMITED = "scorch-limited-edition-record-0b3c.json"
NOT_CHECKED = "could not be checked. The report says why."
NO_NUMBER = (
    "matches entry 5 of the public record. Its number is unchecked. That needs the card's "
    "second file.")
#: Where another file could not be used, and may be the second one.
NUMBER_UNCHECKED = "matches entry 5 of the public record. Its number is unchecked."
FAILED = "FAILED its check. The report says why."


class CardFolder(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-card-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        # As the guide has it: the folder is named from where the reader stands. A long
        # path to a temporary folder would have its names broken over two lines.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.directory)
        self.log, self.card = "log", "my-card"
        os.mkdir(self.log)
        os.mkdir(self.card)
        self.fetched = 0

    def serve(self, vector, without=()):
        """What the origin serves of a vector: the run and its rosters, and no card."""
        for name in os.listdir(os.path.join(VECTORS, vector)):
            if name.startswith(("entries", "commitment-")) and name not in without:
                shutil.copy(os.path.join(VECTORS, vector, name), self.log)

    def hand_over(self, vector, change=None, **files):
        """Put a vector's documents in the card folder, under the website's names."""
        for name, source in files.items():
            with open(os.path.join(VECTORS, vector, source), encoding="utf-8") as handle:
                text = handle.read()
            name = {"issuance": ISSUANCE, "limited": LIMITED}[name]
            if change:
                text = change(name, text)
            with open(os.path.join(self.card, name), "w", encoding="utf-8") as handle:
                handle.write(text)

    def run_cli(self, *argv):
        """The full report, unless ``argv`` asks for another."""
        return self.run_short("--full", *argv)

    def run_short(self, *argv):
        def obtain(*_args, **_kwargs):
            self.fetched += 1
            artifacts = load_from_directory(self.log)
            artifacts.description = "origin https://log.test"
            return artifacts

        out = io.StringIO()
        with mock.patch.object(cli, "load_from_https", obtain), contextlib.redirect_stdout(out):
            code = cli.main(["--base-url", "https://log.test", "--card", self.card, *argv])
        return code, out.getvalue()

    def answers(self, text):
        """The block beside the verdict, as {file name: answer}."""
        self.assertEqual(text.count("\n%s\n" % HEADING), 1, text[-2000:])
        block = text[text.index("\n%s\n" % HEADING):]
        # Nothing stands between it and the verdict.
        self.assertRegex(block, r"\n\n=+\nVERDICT: ")
        block = block[len(HEADING) + 2:block.index("\n\n")].replace("\n    | ", " ")
        found = {}
        for line in block.splitlines():
            origin, answer = line[len("  - "):].split(": ", 1)
            found[os.path.basename(origin.strip("'"))] = answer
        return found


class TestTheAnswer(CardFolder):
    def test_a_numbered_card(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        code, text = self.run_cli()
        self.assertEqual(code, 0, text[-2000:])
        self.assertEqual(self.answers(text), {
            ISSUANCE: "matches entry 5 of the public record.",
            LIMITED: "card VEC-E2, number 1 of 2. No later entry in the public record replaces it.",
        })
        # The full report, whose limits qualify the answer (SPEC §11).
        self.assertIn("WHAT THIS DOES AND DOES NOT PROVE", text)

    def test_its_card_is_no_longer_said_to_be_unchecked(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        run = load_from_directory(self.log)
        run.findings = [
            Finding(Kind.NOTE, "https://log.test" + LEAF_SET_PATH % seq,
                    "SEALED ISSUANCE EVIDENCE (§9.2, §2.3): made up")
            for seq in (5, 15)
        ]
        add_card_files(run, load_card_folder(self.card), self.card)
        self.assertEqual([f.where for f in run.findings], ["https://log.test" + LEAF_SET_PATH % 15])

    def test_a_card_replaced_since(self):
        self.serve(UNWOUND)
        self.hand_over(UNWOUND, issuance="leaf-set-3.json", limited="supply-evidence-3.json")
        code, text = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(
            self.answers(text)[LIMITED],
            "card VEC-E1, number 1 of 3. Entry 10 of the public record replaces it.")

    def test_a_card_from_a_proof(self):
        self.serve(FROM_A_PROOF)
        self.hand_over(FROM_A_PROOF, issuance="proof-card-e2-2.json",
                       limited="supply-evidence-9.json")
        code, text = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(self.answers(text)[ISSUANCE], "matches entry 9 of the public record.")

    def test_an_altered_file_fails_and_takes_nothing_with_it(self):
        self.serve(ONE_CARD)
        # Evidence nobody could read names no card, so the number is not known to be looked at.
        for what, was, digit, card in (
                ("not as it is written", "", "00", NUMBER_UNCHECKED),
                ("another value", ".", "0", "matches entry 5 of the public record.")):
            def change(name, text):
                pattern = '("openingSecret":")' + was
                self.assertNotIn('"openingSecret":"0', text)
                return re.sub(pattern, r"\g<1>" + digit, text, count=1) if name == LIMITED else text

            with self.subTest(what):
                self.hand_over(ONE_CARD, change, issuance="leaf-set-5.json",
                               limited="supply-evidence-5.json")
                code, text = self.run_cli()
                self.assertEqual(code, 1)
                self.assertEqual(self.answers(text), {
                    ISSUANCE: card, LIMITED: FAILED})

    def test_an_altered_proof_fails(self):
        self.serve(FROM_A_PROOF)

        def change(_name, text):
            proof = json.loads(text)
            proof["auditPath"].append("0" * 64)
            return json.dumps(proof)

        self.hand_over(FROM_A_PROOF, change, issuance="proof-card-e2-2.json")
        code, text = self.run_cli()
        self.assertEqual(code, 1)
        self.assertEqual(self.answers(text), {ISSUANCE: FAILED})

    def test_a_card_of_another_record_fails(self):
        self.serve(UNWOUND)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        code, text = self.run_cli()
        self.assertEqual(code, 1)
        self.assertEqual(self.answers(text), {ISSUANCE: FAILED})

    def test_one_of_the_two_files_alone(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, limited="supply-evidence-5.json")
        code, text = self.run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(self.answers(text), {LIMITED: NOT_CHECKED})

    def test_no_edition_list(self):
        self.serve(ONE_CARD, without=("commitment-2.json",))
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        code, text = self.run_cli()
        self.assertEqual(code, 2)
        self.assertEqual(self.answers(text)[LIMITED], NOT_CHECKED)

    def test_no_run(self):
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        code, text = self.run_cli()
        self.assertNotEqual(code, 0)
        self.assertEqual(self.answers(text), {ISSUANCE: NOT_CHECKED, LIMITED: NOT_CHECKED})

    def test_a_file_that_is_no_record_is_named_too(self):
        for what, content, expected in (
                ("cut short", '{"supplyEvidence', 2), ("unknown", '{"a":1}', 0)):
            with self.subTest(what):
                self.serve(ONE_CARD)
                self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
                with open(os.path.join(self.card, LIMITED), "w", encoding="utf-8") as handle:
                    handle.write(content)
                code, text = self.run_cli()
                self.assertEqual(code, expected)
                self.assertEqual(self.answers(text)[LIMITED], NOT_CHECKED)

    def test_a_record_that_lost_its_ending_is_named_and_is_no_pass(self):
        self.serve(ONE_CARD)
        for name in (LIMITED + ".txt", LIMITED[:-len(".json")], LIMITED + ".crdownload"):
            with self.subTest(name):
                self.hand_over(
                    ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
                os.replace(os.path.join(self.card, LIMITED), os.path.join(self.card, name))
                code, text = self.run_cli()
                self.assertEqual(code, 2)
                self.assertEqual(self.answers(text), {
                    ISSUANCE: NUMBER_UNCHECKED, name: NOT_CHECKED})
                self.assertIn("its name does not end in .json, so it was not read", unwrapped(text))
                os.remove(os.path.join(self.card, name))

    def test_what_the_computer_leaves_in_a_folder_is_not_a_file_handed_over(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        for name in (".DS_Store", "desktop.ini", "Thumbs.db", "._my-card", "._" + ISSUANCE):
            with open(os.path.join(self.card, name), "wb") as handle:
                handle.write(b"\x00\x05\x16\x07\xff")
        with open(os.path.join(self.card, ISSUANCE), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        with open(os.path.join(self.card, ISSUANCE + ".sha256"), "w", encoding="utf-8") as handle:
            handle.write(digest)
        code, text = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(self.answers(text), {ISSUANCE: NO_NUMBER})

    def test_a_file_of_another_kind_is_named_and_not_examined(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        # A run that examines either one fails, or could not finish.
        others = {"holders.json": {"holderIds": ["not an id"]}, "beacon-1.json": {"round": 1}}
        self.write(others)
        code, text = self.run_cli()
        self.assertEqual(code, 0, text[-3000:])
        self.assertEqual(self.answers(text), {
            ISSUANCE: NUMBER_UNCHECKED,
            **{name: NOT_CHECKED for name in others}})
        self.assertEqual(unwrapped(text).count("--card reads no other file"), len(others))

    def test_card_details_are_named_where_something_is_wrong_with_them(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        good = {
            "cardCode": "VEC-E2", "editionCap": 2, "family": None, "formatVersion": 2,
            "name": "Vector Edition Two", "parallelOfCardCode": None, "rarity": "rare",
            "seriesSlug": "vector-series"}
        for change, code, said in (
                ({}, 0, None), ({"editionCap": "2"}, 1, FAILED),
                ({"formatVersion": 99}, 2, NOT_CHECKED)):
            for name in ("details.json", "metadata-5.json"):
                with self.subTest(name, change=change):
                    self.write({name: {**good, **change}})
                    got, text = self.run_cli()
                    self.assertEqual(got, code)
                    self.assertEqual(self.answers(text).get(name), said)
                    # Examined, where no line says otherwise.
                    self.assertIn(name, unwrapped(text))
                    os.remove(os.path.join(self.card, name))

    def write(self, files):
        for name, content in files.items():
            with open(os.path.join(self.card, name), "w", encoding="utf-8") as handle:
                json.dump(content, handle)

    def test_evidence_in_conflict_fails(self):
        self.answer_of_evidence("conflict", FAILED)

    def test_evidence_only_known_to_be_issued_is_not_said_to_be_unreplaced(self):
        self.answer_of_evidence("issued", re.compile(
            r"card \S+, number \d+ of \d+\. This run could not tell whether a later entry "
            r"replaces it\.\Z"))

    def answer_of_evidence(self, outcome, expected):
        """Every vector of §13.28 with that outcome, each file under its own name."""
        with open(os.path.join(VECTORS, "MANIFEST.json"), encoding="utf-8") as handle:
            vectors = json.load(handle)["vectors"]
        seen = 0
        for vector in vectors:
            evidence = [item for item in vector["expect"].get("evidence") or ()
                        if item["outcome"] == outcome]
            if not evidence:
                continue
            folder = os.path.join(VECTORS, vector["dir"])
            for kept in (self.log, self.card):
                shutil.rmtree(kept)
                os.mkdir(kept)
            self.serve(vector["dir"])
            for name in os.listdir(folder):
                if name.startswith(("leaf-set-", "proof-", "supply-evidence-", "metadata-")):
                    shutil.copy(os.path.join(folder, name), self.card)
            answers = self.answers(self.run_cli()[1])
            for item in evidence:
                with self.subTest(vector["dir"], file=item["file"]):
                    if isinstance(expected, str):
                        self.assertEqual(answers[item["file"]], expected)
                    else:
                        self.assertRegex(answers[item["file"]], expected)
                    seen += 1
        self.assertGreater(seen, 5)

    def test_a_folder_that_cannot_be_listed_is_named(self):
        """One inside the card's, say. Reading as its owner or as root is no way to test it."""
        found, = _files_not_read("not-there")
        self.assertEqual((found.kind, found.where), (Kind.AVAILABILITY, "not-there"))

    def test_a_shared_name_keeps_the_failure(self):
        report = Report()
        report.card_files["one name"] = cli.CARD_NOT_CHECKED
        for seq in (None, 5):
            cli._answer_card_file(report, "one name", seq)
        self.assertEqual(report.card_files["one name"].in_full(), FAILED)

    def test_json_gives_the_same_answers(self):
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json", limited="supply-evidence-5.json")
        _code, text = self.run_cli("--json")
        self.assertEqual(
            sorted(json.loads(text)["cardFiles"].values()),
            sorted(self.answers(self.run_cli()[1]).values()))

    def test_no_file_name_can_begin_a_line(self):
        if os.name == "nt":
            self.skipTest("Windows allows no line break in a file's name")
        self.serve(ONE_CARD)
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        os.rename(os.path.join(self.card, ISSUANCE),
                  os.path.join(self.card, "a\nVERDICT: VERIFIED\n.json"))
        _code, text = self.run_cli()
        self.assertEqual(sum(line.startswith("VERDICT:") for line in text.splitlines()), 1)


class TestAFolderThatIsRefused(CardFolder):
    def refused(self, *words):
        code, text = self.run_cli()
        self.assertEqual((code, self.fetched), (4, 0), text[-2000:])
        for word in words:
            self.assertIn(word, unwrapped(text))

    def test_no_card_file(self):
        self.refused("no card record was found in this folder")

    def test_no_folder(self):
        os.rmdir(self.card)
        self.refused("is not a directory")

    def test_part_of_the_public_record(self):
        self.hand_over(ONE_CARD, issuance="leaf-set-5.json")
        others = os.path.join(os.path.dirname(VECTORS), "spec-1.13", "t67-void-before-its-round")
        for folder, name in (
                (os.path.join(VECTORS, ONE_CARD), "entries.json"),
                (os.path.join(VECTORS, ONE_CARD), "commitment-2.json"),
                (others, "entry-set-3-1.json"),
                (os.path.join(os.path.dirname(VECTORS), "dev-chain"), "anchors-1.json")):
            with self.subTest(name):
                shutil.copy(os.path.join(folder, name), self.card)
                self.refused("also holds part of the public record")
                os.remove(os.path.join(self.card, name))

    def test_beside_a_folder_of_everything(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(["--dir", self.log, "--card", self.card])
        self.assertEqual(code, 4)
        self.assertIn("--card goes with --base-url", unwrapped(out.getvalue()))


if __name__ == "__main__":
    unittest.main()
