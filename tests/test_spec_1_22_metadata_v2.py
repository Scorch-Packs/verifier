"""SPEC 1.22 - card metadata formatVersion 2 (section 2.2, section 11.17, section 12's C6, section 13.27).

``fixtures/spec-1.22/vectors.json`` is the machine-readable half of section 13.27. It
was built from the prose by a session that read no publisher source, with a
script that imports neither this package nor any publisher code. The
implementation it holds was written afterwards, by a separate session, from
section 2.2's prose. This file holds the package to every row
and to the rules the rows illustrate.

What is held, kept apart, because section 2.2 keeps them apart:

1. **Four outcomes, never merged.** An object is recomputed, malformed
   (integrity, the object's own) or unsupported (capability); a recomputed object
   compared with a committed value is a match or a mismatch. An object that was
   not recomputed was not compared.
2. **The order of questions.** Object, version, capability, schema, bytes, hash.
   A version this document does not define is capability and no schema rule is
   applied to it; a version-2 object missing an identity member is malformed.
3. **Version 1 is what it was.** Every version-1 row and every earlier vector
   hashes as before, and a version-1 object gains no member and no rule.
4. **A match shows what was committed, not that it is true** - and a mismatch is
   no finding about any leaf, entry or chain.

This file is ASCII, and builds every string above ASCII from the vectors file,
which is ASCII too (the last class holds both to that).
"""

import contextlib
import copy
import hashlib
import io
import json
import os
import shutil
import tempfile
import unittest

import verifier
from tests.fixtures import unwrapped
from verifier.__main__ import main
from verifier.canonical_json import scj_bytes
from verifier.hashes import (
    MALFORMED,
    MATCH,
    METADATA_FORMAT_VERSIONS,
    MISMATCH,
    UNSUPPORTED,
    HashFormatError,
    MetadataMalformed,
    MetadataUnsupported,
    compare_metadata,
    metadata_content_hash,
    metadata_schema_version,
    metadata_scj_bytes,
    validate_metadata,
)
from verifier.report import LIMITS, SPEC_VERSION, CapabilityError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS_PATH = os.path.join(ROOT, "fixtures", "spec-1.22", "vectors.json")
VECTORS_1_21_PATH = os.path.join(ROOT, "fixtures", "spec-1.21", "vectors.json")
DEV_CHAIN = os.path.join(ROOT, "fixtures", "dev-chain")

#: The SHA-256 of ``fixtures/spec-1.22/vectors.json``, as its README and SPEC
#: 1.22's commit give it. A changed vector is a changed contract, and changes
#: here first.
VECTORS_SHA256 = "f7e296fda4238274c4272df2993b5e4a1604708d5bdb8852424c25ee5537055d"
#: 1.22 moves no byte of 1.21's file.
VECTORS_1_21_SHA256 = "274eaac18c2c1cbdcad69b962d6536a475dde8f2517d9695f9f364eace73ea47"

with io.open(VECTORS_PATH, "rb") as _handle:
    RAW = _handle.read()
VECTORS = json.loads(RAW.decode("ascii"))
ACCEPTED = VECTORS["accepted"]
REFUSED = VECTORS["refused"]
UNSUPPORTED_ROWS = VECTORS["unsupported"]
COMPARISONS = VECTORS["comparisons"]
OBJECTS = {row["id"]: row["document"] for row in ACCEPTED + REFUSED + UNSUPPORTED_ROWS}
BY_ID = {row["id"]: row for row in ACCEPTED + REFUSED + UNSUPPORTED_ROWS}


def _run_cli(*argv):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(list(argv))
    return code, buffer.getvalue()


def _allowed_members(row):
    """The member(s) a refused row may be named for.

    Section 2.2: within step 4, which of several defects a verifier names first is
    not fixed, and no vector depends on it. MR16 has two (one unknown, one
    absent), so either name is a correct answer there.
    """
    allowed = set(row["member"].split(", "))
    if row["id"] == "MR16":
        allowed.add("seriesSlug")
    return allowed


class TestTheVectorsFile(unittest.TestCase):
    def test_the_file_is_the_one_its_readme_pins(self):
        self.assertEqual(hashlib.sha256(RAW).hexdigest(), VECTORS_SHA256)

    def test_1_21_s_file_has_not_moved(self):
        with io.open(VECTORS_1_21_PATH, "rb") as handle:
            self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), VECTORS_1_21_SHA256)

    def test_the_row_totals_section_13_27_states(self):
        # Fifteen recomputed (ten at version 2, five at version 1), twenty-eight
        # malformed, three unsupported, ten comparisons: 56 rows.
        self.assertEqual(len(ACCEPTED), 15)
        self.assertEqual(sum(1 for r in ACCEPTED if r["schemaApplied"] == 2), 10)
        self.assertEqual(sum(1 for r in ACCEPTED if r["schemaApplied"] == 1), 5)
        self.assertEqual(len(REFUSED), 28)
        self.assertEqual(len(UNSUPPORTED_ROWS), 3)
        self.assertEqual(len(COMPARISONS), 10)
        self.assertEqual({r["expect"] for r in ACCEPTED}, {"recomputed"})
        self.assertEqual({r["expect"] for r in REFUSED}, {"malformed"})
        self.assertEqual({r["expect"] for r in UNSUPPORTED_ROWS}, {"unsupported"})
        self.assertEqual(
            sorted({r["expect"] for r in COMPARISONS}),
            ["malformed", "match", "mismatch", "unsupported"],
        )


class TestRecomputed(unittest.TestCase):
    """MA01-MA10 at version 2 and MB01-MB05 at version 1: every byte and digest."""

    def test_every_accepted_row_gives_its_bytes_and_its_digest(self):
        for row in ACCEPTED:
            with self.subTest(row=row["id"]):
                document = copy.deepcopy(row["document"])
                data = metadata_scj_bytes(document)
                self.assertEqual(data, bytes.fromhex(row["scjHex"]))
                self.assertEqual(len(data), row["scjLength"])
                self.assertEqual(data, row["scjText"].encode("utf-8"))
                self.assertEqual(metadata_content_hash(document), row["metadataContentHash"])
                self.assertEqual(metadata_schema_version(document), row["schemaApplied"])
                # Nothing is added, defaulted, dropped or rewritten.
                self.assertEqual(document, row["document"])
                self.assertIs(validate_metadata(document), document)

    def test_the_formula_is_sha256_of_the_scj_bytes_at_both_versions(self):
        for row in ACCEPTED:
            with self.subTest(row=row["id"]):
                self.assertEqual(
                    metadata_content_hash(row["document"]),
                    "sha256:" + hashlib.sha256(bytes.fromhex(row["scjHex"])).hexdigest(),
                )

    def test_the_controls_section_13_already_printed_are_reproduced(self):
        # MB01-MB03 are section 13.2's two objects and section 13.26's UM01, and their
        # digests are the ones those sections printed: version 1 hashes as it did.
        printed = {c["metadataContentHash"] for c in VECTORS["controls"]}
        for row_id in ("MB01", "MB02", "MB03"):
            with self.subTest(row=row_id):
                self.assertIn(metadata_content_hash(OBJECTS[row_id]), printed)

    def test_ma01_by_hand(self):
        # The smallest version-2 object, written out as text in SCJ's order, not
        # produced by any serializer.
        text = (
            '{"cardCode":"VEC-001","editionCap":null,"family":null,"formatVersion":2,'
            '"name":"Vector Card","parallelOfCardCode":null,"rarity":"common",'
            '"seriesSlug":"vector-series"}'
        )
        self.assertEqual(metadata_scj_bytes(OBJECTS["MA01"]), text.encode("ascii"))
        self.assertEqual(
            metadata_content_hash(OBJECTS["MA01"]),
            "sha256:97d94fadd9852b0f92da2e42c5355763b81b9fe806e16d5f5df9f15c62781c98",
        )

    def test_ma03_carries_all_twelve_members_in_section_2_2_s_order(self):
        order = [
            "artist", "cardCode", "editionCap", "family", "flavorText", "formatVersion",
            "lore", "name", "parallelOfCardCode", "rarity", "seriesLabel", "seriesSlug",
        ]
        parsed = json.loads(metadata_scj_bytes(OBJECTS["MA03"]).decode("utf-8"))
        self.assertEqual(list(parsed), order)

    def test_ma08_and_ma09_are_two_objects_with_two_digests(self):
        # Hashed as received: neither is normalised into the other, and a
        # verifier does not refuse MA09 for not being NFC.
        self.assertNotEqual(
            metadata_content_hash(OBJECTS["MA08"]), metadata_content_hash(OBJECTS["MA09"])
        )
        self.assertFalse(BY_ID["MA09"]["publisherIssues"])


class TestMalformed(unittest.TestCase):
    """MR01-MR28: refused, integrity, no hash - and never unsupported."""

    def test_every_refused_row_is_malformed_naming_its_member_and_schema(self):
        for row in REFUSED:
            with self.subTest(row=row["id"]):
                with self.assertRaises(MetadataMalformed) as caught:
                    metadata_content_hash(row["document"])
                exc = caught.exception
                self.assertIsInstance(exc, HashFormatError)
                self.assertNotIsInstance(exc, CapabilityError)
                self.assertEqual(exc.schema_version, row["schemaApplied"])
                self.assertTrue(exc.members, "a malformed object names a member")
                self.assertTrue(
                    set(exc.members) <= _allowed_members(row),
                    "%s named %r; the row allows %r" % (row["id"], exc.members, _allowed_members(row)),
                )
                if row["schemaApplied"] is None:
                    expected_step = 2
                elif row["rule"] == "unpaired surrogate":
                    expected_step = 5
                else:
                    expected_step = 4
                self.assertEqual(exc.step, expected_step)

    def test_steps_1_2_and_4_refuse_before_any_bytes_are_made(self):
        # validate_metadata asks steps 1-4 and no more: every row refused at
        # step 4 or earlier is refused by it, and the two surrogate rows (step 5)
        # pass it - the schema is satisfied, and only the bytes are missing.
        for row in REFUSED:
            with self.subTest(row=row["id"]):
                if row["rule"] == "unpaired surrogate":
                    self.assertIs(validate_metadata(row["document"]), row["document"])
                else:
                    with self.assertRaises(MetadataMalformed):
                        validate_metadata(row["document"])

    def test_a_missing_identity_member_is_malformed_not_unsupported(self):
        # MR01-MR05: the headline rule. Version 2 is defined, so its schema applies.
        for row_id in ("MR01", "MR02", "MR03", "MR04", "MR05"):
            with self.subTest(row=row_id):
                result = compare_metadata(OBJECTS[row_id], BY_ID["MA01"]["metadataContentHash"])
                self.assertEqual(result.outcome, MALFORMED)
                self.assertEqual(result.schema_version, 2)
                self.assertIsNone(result.recomputed)

    def test_an_identity_member_inside_a_version_1_object_is_refused(self):
        # MR22: version 1 is closed as it was; MR23: a version-2 body under 1.
        for row_id in ("MR22", "MR23"):
            with self.subTest(row=row_id):
                with self.assertRaises(MetadataMalformed) as caught:
                    validate_metadata(OBJECTS[row_id])
                self.assertEqual(caught.exception.schema_version, 1)
                self.assertIn("cardCode", caught.exception.members)

    def test_neither_body_is_repaired_into_the_other(self):
        # MR05 would hash to MB04's digest if read as version 1, and MR23 to
        # MB04's if its four members were dropped. Neither hashes at all.
        for row_id in ("MR05", "MR23"):
            with self.subTest(row=row_id):
                result = compare_metadata(OBJECTS[row_id], BY_ID["MB04"]["metadataContentHash"])
                self.assertEqual(result.outcome, MALFORMED)
                self.assertNotEqual(result.outcome, MATCH)


class TestUnsupported(unittest.TestCase):
    """MU01-MU03: capability, no hash, and no schema rule applied."""

    def test_every_unsupported_row_is_capability_and_never_malformed(self):
        for row in UNSUPPORTED_ROWS:
            with self.subTest(row=row["id"]):
                for ask in (metadata_schema_version, validate_metadata, metadata_content_hash):
                    with self.assertRaises(MetadataUnsupported) as caught:
                        ask(row["document"])
                    self.assertIsInstance(caught.exception, CapabilityError)
                    self.assertNotIsInstance(caught.exception, HashFormatError)
                    self.assertEqual(caught.exception.version, row["document"]["formatVersion"])

    def test_mu02_is_not_refused_for_lacking_version_1_s_members(self):
        # The 1.21 package checked version 1's required members first and refused
        # MU02 as malformed. Section 2.2's step 3 comes before step 4.
        with self.assertRaises(MetadataUnsupported):
            validate_metadata({"formatVersion": 3, "title": "Vector Card"})

    def test_mu03_s_empty_family_is_not_judged(self):
        # The non-empty rule is version 2's, and this is no version 2.
        self.assertEqual(OBJECTS["MU03"]["family"], "")
        self.assertEqual(OBJECTS["MU03"]["formatVersion"], 2 ** 53 - 1)
        with self.assertRaises(MetadataUnsupported):
            validate_metadata(OBJECTS["MU03"])


class TestComparisons(unittest.TestCase):
    """MH01-MH10: one object, one committed value, exactly one outcome."""

    def test_every_comparison_has_its_one_outcome(self):
        for row in COMPARISONS:
            with self.subTest(row=row["id"]):
                result = compare_metadata(OBJECTS[row["object"]], row["committed"])
                self.assertEqual(result.outcome, row["expect"])
                self.assertEqual(result.recomputed, row.get("recomputed"))
                if row["expect"] in (MATCH, MISMATCH):
                    self.assertIsNotNone(result.recomputed)
                    self.assertEqual(
                        result.schema_version, OBJECTS[row["object"]]["formatVersion"]
                    )
                else:
                    # Not recomputed, so not compared: neither a match nor a mismatch.
                    self.assertIsNone(result.recomputed)

    def test_both_spellings_of_the_committed_value_are_compared_as_32_bytes(self):
        digest = BY_ID["MA01"]["metadataContentHash"]
        prefixed = compare_metadata(OBJECTS["MA01"], digest)
        bare = compare_metadata(OBJECTS["MA01"], digest[len("sha256:"):])
        self.assertEqual((prefixed.outcome, bare.outcome), (MATCH, MATCH))
        self.assertEqual(prefixed.committed, bare.committed)

    def test_a_changed_object_mismatches_its_old_commitment(self):
        committed = BY_ID["MA02"]["metadataContentHash"]
        for member, value in (
            ("cardCode", "VEC-002X"),
            ("family", None),
            ("parallelOfCardCode", "VEC-001"),
            ("seriesSlug", "vector-series-2"),
            ("editionCap", 51),
            ("name", "Vector Card Two "),
        ):
            with self.subTest(member=member):
                changed = dict(OBJECTS["MA02"], **{member: value})
                result = compare_metadata(changed, committed)
                self.assertEqual(result.outcome, MISMATCH)
                self.assertIn("formatVersion 2", result.reason)

    def test_a_committed_value_not_in_section_2_1_s_form_is_refused_before_anything(self):
        # Uppercase, another length, another prefix, not a string: the value's
        # defect, none of the four outcomes - and refused even for an object
        # that would be unsupported or malformed.
        digest = BY_ID["MA01"]["metadataContentHash"][len("sha256:"):]
        for bad in (digest.upper(), digest[:-2], "sha512:" + digest, "SHA256:" + digest, 7, None):
            for row_id in ("MA01", "MU01", "MR01"):
                with self.subTest(bad=bad, row=row_id):
                    with self.assertRaises(HashFormatError):
                        compare_metadata(OBJECTS[row_id], bad)


class TestRulesTheRowsIllustrate(unittest.TestCase):
    """Each case named, beside the vectors."""

    MA01 = OBJECTS["MA01"]

    def test_optional_members_stay_optional_at_version_2(self):
        for member in ("flavorText", "lore", "artist", "seriesLabel"):
            self.assertNotIn(member, self.MA01)
            with self.subTest(member=member):
                one = dict(self.MA01, **{member: "x"})
                self.assertTrue(metadata_content_hash(one).startswith("sha256:"))
                empty = dict(self.MA01, **{member: ""})
                self.assertTrue(metadata_content_hash(empty).startswith("sha256:"))

    def test_the_two_nullable_identity_members_take_null_and_the_others_do_not(self):
        for member in ("family", "parallelOfCardCode"):
            with self.subTest(member=member):
                self.assertIsNone(self.MA01[member])
                self.assertTrue(metadata_content_hash(dict(self.MA01, **{member: None})))
        for member in ("cardCode", "seriesSlug"):
            with self.subTest(member=member):
                with self.assertRaises(MetadataMalformed):
                    validate_metadata(dict(self.MA01, **{member: None}))

    def test_no_type_but_string_or_the_allowed_null_is_converted_into_one(self):
        for member in ("cardCode", "family", "parallelOfCardCode", "seriesSlug"):
            for value in (0, 1, True, False, 1.5, [], {}, ["x"], {"x": "y"}):
                with self.subTest(member=member, value=value):
                    with self.assertRaises(MetadataMalformed) as caught:
                        validate_metadata(dict(self.MA01, **{member: value}))
                    self.assertEqual(caught.exception.members, (member,))

    def test_the_empty_string_rule_is_the_identity_members_alone(self):
        for member in ("cardCode", "family", "parallelOfCardCode", "seriesSlug"):
            with self.subTest(member=member):
                with self.assertRaises(MetadataMalformed):
                    validate_metadata(dict(self.MA01, **{member: ""}))
        # ... and nothing is trimmed: one space is a code point.
        self.assertTrue(metadata_content_hash(OBJECTS["MA06"]))
        for member in ("name", "rarity"):
            with self.subTest(member=member):
                self.assertTrue(metadata_content_hash(dict(self.MA01, **{member: ""})))

    def test_no_relation_between_members_or_objects_is_checked(self):
        # MA04: a parallel of a code no object carries, beside a null family.
        # MA05: a card that is a parallel of itself. Both hash.
        self.assertEqual(OBJECTS["MA04"]["parallelOfCardCode"], "VEC-999")
        self.assertEqual(OBJECTS["MA05"]["parallelOfCardCode"], OBJECTS["MA05"]["cardCode"])
        for row_id in ("MA04", "MA05"):
            self.assertEqual(metadata_content_hash(OBJECTS[row_id]), BY_ID[row_id]["metadataContentHash"])

    def test_names_are_compared_exactly(self):
        for spelled in ("cardcode", "CardCode", "cardCode "):
            with self.subTest(spelled=spelled):
                body = dict(self.MA01)
                body[spelled] = body.pop("cardCode")
                with self.assertRaises(MetadataMalformed):
                    validate_metadata(body)

    def test_a_float_spelling_is_refused_at_both_versions_as_it_was_at_version_1(self):
        # Preserved, not decided: before 1.22 this package refused a float
        # formatVersion and a float editionCap at version 1, and 1.22 does not
        # say otherwise.
        base_v1 = OBJECTS["MB04"]
        for base in (base_v1, self.MA01):
            version = base["formatVersion"]
            with self.subTest(version=version, member="formatVersion"):
                with self.assertRaises(MetadataMalformed) as caught:
                    validate_metadata(dict(base, formatVersion=float(version)))
                self.assertEqual(caught.exception.step, 2)
            with self.subTest(version=version, member="editionCap"):
                with self.assertRaises(MetadataMalformed) as caught:
                    validate_metadata(dict(base, editionCap=50.0))
                self.assertEqual(caught.exception.members, ("editionCap",))
                self.assertEqual(caught.exception.schema_version, version)

    def test_the_version_range_is_one_to_2_53_minus_1(self):
        for value in (0, -1, 2 ** 53, 2 ** 64, True, False, "1", None, 1.0, 2.5):
            with self.subTest(value=value):
                with self.assertRaises(MetadataMalformed) as caught:
                    metadata_schema_version(dict(self.MA01, formatVersion=value))
                self.assertIsNone(caught.exception.schema_version)
        for value in (3, 4, 2 ** 53 - 1):
            with self.subTest(value=value):
                with self.assertRaises(MetadataUnsupported):
                    metadata_schema_version(dict(self.MA01, formatVersion=value))

    def test_an_edition_cap_of_2_53_satisfies_step_4_and_fails_step_5(self):
        for base in (OBJECTS["MB04"], self.MA01):
            with self.subTest(version=base["formatVersion"]):
                big = dict(base, editionCap=2 ** 53)
                self.assertIs(validate_metadata(big), big)
                with self.assertRaises(MetadataMalformed) as caught:
                    metadata_scj_bytes(big)
                self.assertEqual(caught.exception.step, 5)
                self.assertEqual(caught.exception.members, ("editionCap",))

    def test_a_non_object_is_malformed_at_step_1(self):
        for value in ([], "x", 2, None, [OBJECTS["MA01"]]):
            with self.subTest(value=value):
                with self.assertRaises(MetadataMalformed) as caught:
                    metadata_content_hash(value)
                self.assertEqual(caught.exception.step, 1)

    def test_the_four_outcomes_are_four_constants(self):
        self.assertEqual(
            len({MATCH, MISMATCH, UNSUPPORTED, MALFORMED}), 4
        )
        self.assertEqual(METADATA_FORMAT_VERSIONS, (1, 2))


class TestEveryEarlierMetadataVectorIsUnmoved(unittest.TestCase):
    """Version 1 is what it was: section 13.26's fourteen objects, unchanged."""

    def test_section_13_26_s_metadata_objects(self):
        with io.open(VECTORS_1_21_PATH, "rb") as handle:
            older = json.loads(handle.read().decode("ascii"))
        rows = older["metadata"]
        self.assertEqual(len(rows), 14)
        for row in rows:
            with self.subTest(row=row["id"]):
                self.assertEqual(row["document"]["formatVersion"], 1)
                self.assertEqual(metadata_content_hash(row["document"]), row["metadataContentHash"])


class TestTheCommandLine(unittest.TestCase):
    """C6 in a real run over the dev chain: four outcomes, counted apart, and none
    of them a finding about the chain."""

    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.directory)

    def _write(self, row_id):
        path = os.path.join(self.directory, row_id + ".json")
        with open(path, "wb") as handle:
            handle.write(json.dumps(OBJECTS[row_id]).encode("ascii"))
        return path

    def _json_run(self, *argv):
        code, output = _run_cli("--dir", DEV_CHAIN, "--json", *argv)
        return code, json.loads(output)

    def test_a_match_alone_verifies_and_c6_is_checked_at_version_2(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA01"]["metadataContentHash"]
        )
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        c6 = report["conformance"]["C6"]
        self.assertEqual(c6["status"], "checked")
        self.assertIn("1 held to the formatVersion 2 schema", c6["detail"])
        self.assertIn("1 matched the value the operator stated for it", c6["detail"])
        notes = [f["message"] for f in report["findings"] if f["kind"] == "note"]
        self.assertTrue(any("MATCHES" in n and "not that it is true" in n for n in notes), notes)

    def test_a_mismatch_fails_c6_and_leaves_the_chain_checked(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA02"]["metadataContentHash"]
        )
        self.assertEqual((code, report["verdict"]), (1, "FAILED"))
        self.assertEqual(report["conformance"]["C6"]["status"], "failed")
        for item in ("C1", "C2", "C3", "C4", "C7"):
            self.assertEqual(report["conformance"][item]["status"], "checked", item)
        integrity = [f["message"] for f in report["findings"] if f["kind"] == "integrity"]
        self.assertEqual(len(integrity), 1, integrity)
        self.assertIn("MISMATCH", integrity[0])
        self.assertIn("which of the two differs is not shown", integrity[0])
        self.assertIn("no finding about any leaf, entry or chain", integrity[0])

    def test_a_malformed_object_is_refused_and_never_compared(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MR01"), BY_ID["MA01"]["metadataContentHash"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["conformance"]["C6"]["status"], "failed")
        self.assertIn("1 refused as malformed", report["conformance"]["C6"]["detail"])
        messages = " ".join(f["message"] for f in report["findings"])
        self.assertIn("MALFORMED", messages)
        self.assertNotIn("MISMATCH", messages)
        self.assertNotIn("MATCHES", messages)

    def test_an_unsupported_object_is_capability_and_exercises_nothing(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MU02"), BY_ID["MA01"]["metadataContentHash"]
        )
        kinds = {f["kind"] for f in report["findings"]}
        self.assertNotIn("integrity", kinds)
        self.assertIn("capability", kinds)
        self.assertNotEqual(report["verdict"], "VERIFIED")
        self.assertNotEqual(report["verdict"], "FAILED")
        c6 = report["conformance"]["C6"]
        self.assertEqual(c6["status"], "not exercised")
        self.assertIn("none was recomputed", c6["detail"])
        messages = " ".join(f["message"] for f in report["findings"])
        self.assertNotIn("MISMATCH", messages)
        self.assertNotIn("MATCHES", messages)
        self.assertNotEqual(code, 0)

    def test_every_class_is_counted_apart_in_one_run(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA01"]["metadataContentHash"],
            "--metadata-committed", self._write("MB04"), BY_ID["MA01"]["metadataContentHash"],
            "--metadata", self._write("MB01"),
            "--metadata", self._write("MR22"),
            "--metadata", self._write("MU01"),
        )
        detail = report["conformance"]["C6"]["detail"]
        for part in (
            "recomputed 3 metadata content hash(es)",
            "2 held to the formatVersion 1 schema",
            "1 held to the formatVersion 2 schema",
            "1 matched the value the operator stated for it",
            "1 did not (mismatch)",
            "1 hashed and not compared",
            "1 refused as malformed",
            "1 not checked",
        ):
            self.assertIn(part, detail)
        self.assertEqual(report["conformance"]["C6"]["status"], "failed")
        self.assertEqual(code, 1)

    def test_an_unpaired_object_carried_by_no_leaf_is_a_note_not_a_mismatch(self):
        code, report = self._json_run("--metadata", self._write("MA01"))
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        notes = [f["message"] for f in report["findings"] if f["kind"] == "note"]
        (note,) = [n for n in notes if "hashed and not compared" in n]
        self.assertIn("no leaf in the leaf sets examined carries that value", note)
        self.assertIn("not a mismatch", note)

    def test_a_committed_value_not_in_section_2_1_s_form_is_a_usage_error(self):
        digest = BY_ID["MA01"]["metadataContentHash"][len("sha256:"):]
        for bad in (digest.upper(), digest[:-1], "md5:" + digest):
            with self.subTest(bad=bad):
                code, output = _run_cli(
                    "--dir", DEV_CHAIN, "--metadata-committed", self._write("MA01"), bad
                )
                self.assertEqual(code, 4, output)

    def test_limit_17_is_printed_and_claims_nothing_about_supply(self):
        code, output = _run_cli("--dir", DEV_CHAIN)
        flat = unwrapped(output)
        self.assertIn("17. A METADATA HASH THAT REPRODUCES SHOWS WHAT WAS COMMITTED, NOT THAT IT IS TRUE", flat)
        self.assertIn("a parallelOfCardCode is not shown to name a card at all", flat)
        self.assertIn("NOT a proof that the cap was never exceeded", flat)
        seventeen = " ".join(next(t for t in LIMITS if t.startswith("17.")).split())
        for phrase in ("cardCode is not shown unique", "Nor is the object itself published",
                       "A mismatch is about the pair", "none is inferred for it"):
            self.assertIn(phrase, seventeen)


class TestAStatedValueIsTheOperators(unittest.TestCase):
    """Section 2.2: a value the operator states directly is compared the same way,
    and reported as the operator's unless the run read it from a leaf.

    Found by review: a value typed on the command line was
    reported as "the committed value", and a match as showing "what was
    committed", on a VERIFIED run whose leaves carry no such value. Nothing in
    this package reads a committed value from a leaf for a supplied object, so
    every value compared is the operator's, and the report says so - and says
    whether the leaves examined carry it, which is all the run can show about the
    log. The pair's arithmetic, the four outcomes and the exit codes are unmoved.
    """

    # One of the metadataContentHash values the dev chain's leaves carry is
    # MB01's: a positive control for the carried branch, from the vectors.
    CARRIED = "350cde23dd59aa35fb4b7015a4e165b83811455aa75d317f4090323c3d0b324c"

    def setUp(self):
        self.directory = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.directory)

    def _write(self, row_id):
        path = os.path.join(self.directory, row_id + ".json")
        with open(path, "wb") as handle:
            handle.write(json.dumps(OBJECTS[row_id]).encode("ascii"))
        return path

    def _json_run(self, *argv):
        code, output = _run_cli("--dir", DEV_CHAIN, "--json", *argv)
        return code, json.loads(output)

    def _c6_lines(self, report):
        return [
            f for f in report["findings"]
            if "MATCHES" in f["message"] or "MISMATCH" in f["message"]
        ]

    def _assert_attributed(self, message):
        self.assertIn("the operator stated for it", message)
        self.assertIn("not read from a leaf by this run", message)
        # The defect itself: the operator's value named as the log's.
        self.assertNotIn("the committed value", message)
        self.assertNotIn("That shows what was committed", message)

    def test_the_controls_are_what_they_say(self):
        leaves = set()
        for name in ("leaf-set-1.json", "leaf-set-2.json"):
            with open(os.path.join(DEV_CHAIN, name), "rb") as handle:
                for leaf in json.loads(handle.read().decode("ascii"))["leaves"]:
                    leaves.add(leaf["metadataContentHash"])
        self.assertIn("sha256:" + self.CARRIED, leaves)
        self.assertEqual(BY_ID["MB01"]["metadataContentHash"], "sha256:" + self.CARRIED)
        self.assertNotIn(BY_ID["MA01"]["metadataContentHash"], leaves)
        self.assertNotIn(BY_ID["MA02"]["metadataContentHash"], leaves)

    def test_b1_a_stated_match_no_leaf_carries_is_the_operator_s(self):
        # The review's own command: MA01 and its hash, over the dev chain.
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA01"]["metadataContentHash"]
        )
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        (line,) = self._c6_lines(report)
        self.assertEqual(line["kind"], "note")
        message = line["message"]
        self.assertIn("MATCHES", message)
        self._assert_attributed(message)
        self.assertIn("no leaf in the leaf sets examined carries that value", message)
        self.assertIn("does not show that the log committed it", message)
        self.assertIn("not that it is true (\u00a711.17)", message)
        c6 = report["conformance"]["C6"]
        self.assertEqual(c6["status"], "checked")
        self.assertIn("1 matched the value the operator stated for it", c6["detail"])
        self.assertIn("every value compared was stated by the operator", c6["detail"])
        self.assertIn("0 carried by a leaf in the leaf sets examined, 1 by none", c6["detail"])
        self.assertNotIn("the committed value", c6["detail"])

    def test_a_stated_mismatch_is_the_operator_s(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA02"]["metadataContentHash"]
        )
        self.assertEqual((code, report["verdict"]), (1, "FAILED"))
        (line,) = self._c6_lines(report)
        self.assertEqual(line["kind"], "integrity")
        message = line["message"]
        self.assertIn("MISMATCH", message)
        self._assert_attributed(message)
        self.assertIn("no leaf in the leaf sets examined carries that value", message)
        self.assertIn("no finding about any leaf, entry or chain", message)
        detail = report["conformance"]["C6"]["detail"]
        self.assertIn("1 did not (mismatch)", detail)
        self.assertIn("every value compared was stated by the operator", detail)
        for item in ("C1", "C2", "C3", "C4", "C7"):
            self.assertEqual(report["conformance"][item]["status"], "checked", item)

    def test_a_stated_value_a_leaf_carries_is_still_the_operator_s(self):
        # Version 1, and the one value the dev chain's leaves carry: the match is
        # reported, the leaf carrying it is reported, and the value is still the
        # operator's - the run compared it with the leaves, it did not take it
        # from one.
        code, report = self._json_run(
            "--metadata-committed", self._write("MB01"), BY_ID["MB01"]["metadataContentHash"]
        )
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        (line,) = self._c6_lines(report)
        message = line["message"]
        self.assertIn("formatVersion 1 schema MATCHES", message)
        self._assert_attributed(message)
        self.assertIn("a leaf in the leaf sets examined also carries that value", message)
        self.assertIn("C3", message)
        self.assertIn("1 carried by a leaf in the leaf sets examined, 0 by none",
                      report["conformance"]["C6"]["detail"])

    def test_a_mismatch_whose_stated_value_a_leaf_carries(self):
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), "sha256:" + self.CARRIED
        )
        self.assertEqual(code, 1)
        (line,) = self._c6_lines(report)
        self._assert_attributed(line["message"])
        self.assertIn("a leaf in the leaf sets examined also carries that value",
                      line["message"])
        self.assertIn("no finding about any leaf, entry or chain", line["message"])

    def test_with_no_leaf_examined_carriage_is_said_to_be_unchecked(self):
        from verifier.__main__ import verify_artifacts
        from verifier.fetch import ArtifactSet

        report = verify_artifacts(
            ArtifactSet(),
            metadata_pairings=[
                ("MA01", OBJECTS["MA01"], BY_ID["MA01"]["metadataContentHash"]),
                ("MA01b", OBJECTS["MA01"], BY_ID["MA02"]["metadataContentHash"]),
            ],
        )
        lines = [f.message for f in report.findings
                 if "MATCHES" in f.message or "MISMATCH" in f.message]
        self.assertEqual(len(lines), 2, lines)
        for message in lines:
            self._assert_attributed(message)
            self.assertIn("no leaf was examined, so no leaf was checked for that value",
                          message)
            self.assertNotIn("leaf sets examined carries", message)
        detail = report.conformance["C6"].detail
        self.assertIn("no leaf was examined", detail)

    def test_each_file_is_held_to_its_own_stated_value(self):
        # R1 N3: the only two-pairing test used one value twice.
        code, report = self._json_run(
            "--metadata-committed", self._write("MA01"), BY_ID["MA01"]["metadataContentHash"],
            "--metadata-committed", self._write("MB01"), BY_ID["MB01"]["metadataContentHash"],
        )
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        detail = report["conformance"]["C6"]["detail"]
        self.assertIn("2 matched the value the operator stated for it", detail)
        self.assertIn("0 did not (mismatch)", detail)
        self.assertIn("1 carried by a leaf in the leaf sets examined, 1 by none", detail)

    def test_an_unreadable_paired_file_stops_the_run(self):
        # R1 N3: a paired file that cannot be read is a usage error, never
        # skipped into a VERIFIED run.
        missing = os.path.join(self.directory, "absent.json")
        broken = os.path.join(self.directory, "broken.json")
        with open(broken, "wb") as handle:
            handle.write(b"{\"formatVersion\": 2,")
        for path in (missing, broken):
            with self.subTest(path=os.path.basename(path)):
                code, output = _run_cli(
                    "--dir", DEV_CHAIN, "--metadata-committed", path,
                    BY_ID["MA01"]["metadataContentHash"],
                )
                self.assertEqual(code, 4, output)
                self.assertNotIn("VERIFIED", output)


class TestWhatIsShipped(unittest.TestCase):
    def test_the_package_implements_the_document_s_version(self):
        with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
            head = handle.read(300)
        self.assertIn("**Version:** 1.32.", head)
        # 1.22 until the package implemented SPEC 1.23 (the capped supply),
        # and 1.23 until SPEC 1.24 (a draw's ranking and entrant inclusion).
        self.assertEqual(SPEC_VERSION, "1.32")
        self.assertEqual(verifier.SPEC_VERSION, "1.32")

    def test_this_file_is_ascii(self):
        with io.open(os.path.abspath(__file__), "rb") as handle:
            data = handle.read()
        self.assertTrue(all(byte < 0x80 for byte in data))
        self.assertTrue(all(byte < 0x80 for byte in RAW))

    def test_scj_needs_no_version_gate_to_give_the_same_bytes(self):
        # The witness the vectors README names: the SCJ serializer alone, with
        # no metadata schema, gives every accepted row's bytes. The schema
        # decides WHETHER an object is hashed, never HOW.
        for row in ACCEPTED:
            with self.subTest(row=row["id"]):
                self.assertEqual(scj_bytes(row["document"]), bytes.fromhex(row["scjHex"]))


if __name__ == "__main__":
    unittest.main()
