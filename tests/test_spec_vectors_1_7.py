"""SPEC 1.7 §13.9–§13.12 — the vectors are the bytes the manifest says, and SPEC.md prints them.

**This module checks bytes, not behaviour.** It imports nothing from ``verifier/`` and classifies
nothing: the reference verifier implements SPEC 1.6, and the classes in
``fixtures/spec-1.7/MANIFEST.json`` are what an implementation of 1.7 must produce. Holding this
package to them before it implements 1.7 would make the suite red for the right reason and teach
nobody anything; asserting today's 1.6 behaviour against them would pin the defects 1.7 fixes.

What it does check is the three ways a vector can be wrong while every reader trusts it:

1. a listed preimage that does not hash to its listed value — an arithmetic slip in the manifest;
2. a fixture file that is not the bytes the manifest names — re-serialised, or line-ending
   translated, which is the failure ``.gitattributes`` exists to prevent;
3. a number printed in ``SPEC.md`` that is not the manifest's — the hand-transcription error
   ``CLEANROOM.md`` records the 1.1 exercise catching twice, by reading the finished document back.

The manifest's preimages are lists of labelled byte segments, so this concatenates and hashes;
it never assembles a preimage from field values. The script that assembled them is not in this
repository (``fixtures/spec-1.7/README.md`` says why).
"""

import hashlib
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.7")
SPEC = os.path.join(ROOT, "SPEC.md")

HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
HEX_TOKEN = re.compile(r"^(?:[0-9a-f]{2})+$")


def _manifest():
    with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as fh:
        return json.loads(fh.read().decode("utf-8"))


def _spec():
    with open(SPEC, "rb") as fh:
        return fh.read().decode("utf-8")


def _section(text, start, end):
    """The text between two headings, which must both exist exactly once."""
    assert text.count(start) == 1, start
    assert text.count(end) == 1, end
    return text[text.index(start):text.index(end)]


def _code_blocks(text):
    return re.findall(r"```\n(.*?)```", text, flags=re.S)


def _hex_and_result(block):
    """A §13.10 block: leading hex tokens on each line, then a line ending ``-> <64 hex>``."""
    body, result = [], None
    for line in block.splitlines():
        if "->" in line:
            result = line.rsplit("->", 1)[1].strip()
            continue
        for token in line.split():
            if not HEX_TOKEN.match(token):
                break
            body.append(token)
    return bytes.fromhex("".join(body)), result


MANIFEST = _manifest()
HASHES = {vector["id"]: vector for vector in MANIFEST["hashVectors"]}


class TheManifestsArithmetic(unittest.TestCase):
    def test_every_listed_preimage_hashes_to_its_listed_value(self):
        self.assertGreaterEqual(len(MANIFEST["hashVectors"]), 9)
        for vector in MANIFEST["hashVectors"]:
            with self.subTest(vector=vector["id"]):
                preimage = b"".join(bytes.fromhex(h) for _, h in vector["segments"])
                self.assertEqual(len(preimage), vector["length"])
                prefix = bytes.fromhex(vector.get("prefix", ""))
                self.assertEqual(hashlib.sha256(prefix + preimage).hexdigest(), vector["sha256"])

    def test_the_positive_controls_are_the_values_other_witnesses_produced(self):
        """§13.7's first row (three implementations, SPEC 1.1) and the format-3 vector the
        publisher's encoder produced on 2026-08-22. If the construction that made every other
        value here could not reproduce these, nothing else it made would be worth checking."""
        self.assertEqual(
            HASHES["H-v1"]["sha256"],
            "528fe9110758ff1476553d8bac371446169fd798de6f71d8ed90882c4dfa06f9",
        )
        self.assertEqual(
            HASHES["H-v3-pinned"]["sha256"],
            "f0407d52a50a19431193971869a6403477b8e71c7d1e94b16b32d5a7feaf0eaa",
        )

    def test_the_format_4_card_issuance_is_168_bytes_ending_in_a_zero_draw_open_seq(self):
        vector = HASHES["H-v4-card-issuance"]
        self.assertEqual(vector["length"], 168)
        self.assertEqual(vector["segments"][-1], ["u64(drawOpenSeq)", "00" * 8])
        self.assertIn(["u8(entryType) card_issuance", "05"], vector["segments"])
        self.assertIn(["u32(formatVersion)", "00000004"], vector["segments"])

    def test_the_card_leaf_is_encoded_at_leaf_format_3_and_is_the_entrys_root(self):
        leaf = HASHES["H-leaf"]
        self.assertEqual(leaf["segments"][0], ["u32(leafFormatVersion)", "00000003"])
        self.assertEqual(leaf["prefix"], "00")
        entry = HASHES["H-v4-card-issuance"]
        self.assertIn(["merkleRoot", leaf["sha256"]], entry["segments"])
        self.assertIn(["holderCommitment (raw bytes)", HASHES["H-commitment"]["sha256"]],
                      leaf["segments"])

    def test_the_wrong_values_are_wrong(self):
        real = {vector["sha256"] for vector in MANIFEST["hashVectors"]}
        for name, control in MANIFEST["negativeControls"].items():
            with self.subTest(control=name):
                self.assertRegex(control["value"], HEX64)
                self.assertNotIn(control["value"], real)


class TheFixtureBytes(unittest.TestCase):
    def test_every_directory_is_a_vector_and_every_vector_a_directory(self):
        directories = {
            name for name in os.listdir(VECTORS) if os.path.isdir(os.path.join(VECTORS, name))
        }
        self.assertEqual(directories, {vector["dir"] for vector in MANIFEST["vectors"]})
        self.assertGreaterEqual(len(directories), 12)

    def test_every_file_is_the_bytes_the_manifest_names_and_nothing_else_is_there(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            with self.subTest(vector=vector["id"]):
                self.assertEqual(set(os.listdir(directory)), set(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as fh:
                        self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest, name)

    def test_no_document_carries_a_bom_or_a_trailing_newline(self):
        """§1 rule 10 and §7.4: a leaf set's digest is over the bytes as served."""
        for vector in MANIFEST["vectors"]:
            for name in vector["files"]:
                with open(os.path.join(VECTORS, vector["dir"], name), "rb") as fh:
                    data = fh.read()
                with self.subTest(vector=vector["id"], file=name):
                    self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                    self.assertFalse(data.endswith(b"\n"))

    def test_the_problem_count_is_stated_for_every_chain_vector(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                self.assertIn("chainIntegrityProblems", vector["expect"])
                self.assertIn(vector["expect"]["referenceVerdict"],
                              ("VERIFIED", "FAILED", "INCOMPLETE"))


class WhatSpecMdPrints(unittest.TestCase):
    """Read the finished document back and recompute its claims."""

    @classmethod
    def setUpClass(cls):
        cls.spec = _spec()
        cls.s13_10 = _section(cls.spec, "### 13.10 ", "### 13.11 ")

    def test_the_version_line_says_1_7_or_a_later_revision_that_keeps_these(self):
        """1.7's vectors are §13.9-§13.12 of every later revision that keeps them;
        1.8 does, and adds §13.13 beside them (its own pins are elsewhere)."""
        found = re.match(r"^\*\*Version:\*\* 1\.([0-9]+)\.", self.spec.splitlines()[2])
        self.assertIsNotNone(found)
        self.assertGreaterEqual(int(found.group(1)), 7)

    def test_the_section_13_10_blocks_reproduce_what_they_print(self):
        blocks = _code_blocks(self.s13_10)
        commitment, leaf, preimage = blocks[1], blocks[2], blocks[4]

        data, printed = _hex_and_result(commitment)
        self.assertEqual(hashlib.sha256(data).hexdigest(), printed)
        self.assertEqual(printed, HASHES["H-commitment"]["sha256"])

        data, printed = _hex_and_result(leaf)
        self.assertEqual(len(data), 168)
        self.assertEqual(hashlib.sha256(b"\x00" + data).hexdigest(), printed)
        self.assertEqual(printed, HASHES["H-leaf"]["sha256"])

        data, printed = _hex_and_result(preimage)
        self.assertEqual(len(data), 168)
        self.assertEqual(hashlib.sha256(data).hexdigest(), printed)
        self.assertEqual(printed, HASHES["H-v4-card-issuance"]["sha256"])

    def test_the_wrong_values_printed_are_the_manifests(self):
        table = self.s13_10[self.s13_10.index("**The three likeliest mistakes"):]
        printed = HEX64.findall(table)
        self.assertEqual(
            sorted(printed),
            sorted(control["value"] for control in MANIFEST["negativeControls"].values()),
        )

    def test_section_13_9s_hashes_are_the_manifests(self):
        table = _section(self.spec, "**Entry hashes at formats 2 and 3**", "### 13.10 ")
        printed = set(HEX64.findall(table))
        self.assertEqual(len(printed), 4)
        self.assertTrue(printed <= {vector["sha256"] for vector in MANIFEST["hashVectors"]})

    def test_the_section_13_11_leaf_set_is_the_fixture_byte_for_byte(self):
        s13_11 = _section(self.spec, "### 13.11 ", "### 13.12 ")
        block = _code_blocks(s13_11)[0]
        lines = block.split("\n\n")[0].splitlines()
        printed_digest = HEX64.findall(block.split("\n\n")[1])[0]
        path = os.path.join(VECTORS, "v04-format4-card-issuance", "leaf-set-2.json")
        with open(path, "rb") as fh:
            fixture = fh.read()
        self.assertEqual("".join(lines).encode("utf-8"), fixture)
        self.assertEqual(hashlib.sha256(fixture).hexdigest(), printed_digest)

    def test_section_13_12_lists_every_vector_and_only_those(self):
        table = _section(self.spec, "### 13.12 ", "**What they catch")
        listed = set(re.findall(r"^\| \*\*(V\d\d[a-e]?)\*\* \|", table, flags=re.M))
        self.assertEqual(listed, {vector["id"] for vector in MANIFEST["vectors"]})

    def test_section_13_12s_problem_counts_are_the_manifests(self):
        """A row whose verdict a later revision restates reads ``1.7: X; 1.10:
        Y`` (V03, SPEC 1.10): X is held to this manifest and Y to the restating
        revision's ``supersedes`` block, so neither half can drift."""
        table = _section(self.spec, "### 13.12 ", "**What they catch")
        rows = re.findall(
            r"^\| \*\*(V\d\d[a-e]?)\*\* \|.*\| (\d+) \| "
            r"(?:(\w+)|1\.7: (\w+); (1\.\d+): (\w+)) \|$",
            table,
            flags=re.M,
        )
        self.assertEqual(len(rows), len(MANIFEST["vectors"]))
        by_id = {vector["id"]: vector["expect"] for vector in MANIFEST["vectors"]}
        restated = 0
        for vector_id, problems, verdict, before, revision, after in rows:
            with self.subTest(vector=vector_id):
                self.assertEqual(int(problems), by_id[vector_id]["chainIntegrityProblems"])
                self.assertEqual(verdict or before, by_id[vector_id]["referenceVerdict"])
                if revision:
                    path = os.path.join(ROOT, "fixtures", "spec-%s" % revision, "MANIFEST.json")
                    with open(path, "rb") as handle:
                        later = json.loads(handle.read().decode("utf-8"))["supersedes"]
                    self.assertEqual(after, later["vectors"][vector_id]["referenceVerdict"])
                    restated += 1
        self.assertEqual(restated, 1)


if __name__ == "__main__":
    unittest.main()
