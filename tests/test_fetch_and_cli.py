"""SPEC §9, §11 and §12 — obtaining artifacts, the taxonomy, and the CLI verdict.

The most important tests in the suite are here, and they are the ones about
*wording*: §0.2 calls reporting "I cannot read this" as "this record is
inconsistent" the single most damaging mistake a verifier can make, and §6.4
forbids a green tick over an empty input set. Both are asserted end to end
through the command line, because that is where a reader actually meets them.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from fixtures import unwrapped, write_artifact_directory
from verifier.__main__ import main
from verifier.fetch import classify_status, load_from_directory, load_from_https, parse_etag
from verifier.report import (
    AvailabilityError,
    CapabilityError,
    IntegrityError,
    LIMITS,
    UsageError,
)


def run_cli(*argv):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(list(argv))
    return code, buffer.getvalue()


class TestStatusTaxonomy(unittest.TestCase):
    """SPEC §9.5 — a verifier MUST distinguish these and MUST NOT collapse them."""

    def test_503_is_availability(self):
        error = classify_status(503, "https://x.test/e")
        self.assertIsInstance(error, AvailabilityError)
        self.assertIn("not about the ledger", error.message)

    def test_501_is_capability(self):
        error = classify_status(501, "https://x.test/e")
        self.assertIsInstance(error, CapabilityError)
        self.assertIn("intact", error.message)

    def test_500_with_the_documented_body_is_integrity(self):
        error = classify_status(
            500, "https://x.test/e", b'{"error":"the stored record does not match"}'
        )
        self.assertIsInstance(error, IntegrityError)

    def test_500_without_the_documented_body_is_NOT_integrity(self):
        """SPEC §9.5, added in 1.1.

        A bare 500 is what an unhandled exception, a proxy fault and a CDN error
        page all return. Calling that the integrity state accuses an untouched
        ledger of tampering on the strength of somebody else's error page —
        §0.3's inversion, arriving from outside the program.
        """
        for body in (
            b"",
            b"<html><head><title>502 Bad Gateway</title></head></html>",
            b'{"message":"upstream connect error"}',   # JSON, but not ours
            b'{"error":""}',                            # ours in shape, empty in fact
            b"not json at all",
        ):
            with self.subTest(body=body[:24]):
                error = classify_status(500, "https://x.test/e", body)
                self.assertIsInstance(error, AvailabilityError)
                self.assertNotIsInstance(error, IntegrityError)
                self.assertIn("says nothing about", error.message)

    def test_404_is_availability_not_integrity(self):
        self.assertIsInstance(classify_status(404, "https://x.test/e"), AvailabilityError)

    def test_400_is_a_usage_error(self):
        self.assertIsInstance(classify_status(400, "https://x.test/e"), UsageError)

    def test_the_five_are_distinct_types(self):
        kinds = {
            classify_status(code, "u", b'{"error":"x"}').kind
            for code in (500, 501, 503, 404, 400)
        }
        self.assertEqual(len(kinds), 4)  # 404 and 503 are both availability


class TestEveryChainProblemHasATaxonomy(unittest.TestCase):
    def test_no_category_falls_through_to_a_default(self):
        # If a category is ever added without being placed in one of these two
        # tables, it would be reported under whichever kind the else-branch
        # happens to use. §0.2 makes that the worst mistake available, so the
        # tables are asserted to be exhaustive rather than assumed to be.
        from verifier.__main__ import (
            _AVAILABILITY_CATEGORIES,
            _CAPABILITY_CATEGORIES,
            _INTEGRITY_CATEGORIES,
        )
        from verifier.chain import Category

        tables = (
            set(_AVAILABILITY_CATEGORIES),
            set(_CAPABILITY_CATEGORIES),
            set(_INTEGRITY_CATEGORIES),
        )
        placed = set().union(*tables)
        self.assertEqual(placed, set(Category))
        # Pairwise disjoint, not merely two-of-three disjoint. A third table was
        # added for CAPABILITY and this assertion had to grow with it, which is
        # the point: the check is over the tables that exist, not over two named
        # ones.
        for left in range(len(tables)):
            for right in range(left + 1, len(tables)):
                self.assertFalse(tables[left] & tables[right])


class TestEtag(unittest.TestCase):
    def test_a_strong_digest_is_read(self):
        digest, note = parse_etag({"etag": '"%s"' % ("ab" * 32)})
        self.assertEqual(digest, "ab" * 32)
        self.assertIsNone(note)

    def test_a_weak_validator_is_reported_not_stripped(self):
        digest, note = parse_etag({"etag": 'W/"%s"' % ("ab" * 32)})
        self.assertIsNone(digest)
        self.assertIn("weak validator", note)

    def test_no_etag_is_not_an_error(self):
        self.assertEqual(parse_etag({}), (None, None))


class TestHttpsGuard(unittest.TestCase):
    def test_a_plain_http_origin_is_refused(self):
        with self.assertRaises(UsageError):
            load_from_https("http://scorchpacks.test")

    def test_a_file_url_is_refused(self):
        with self.assertRaises(UsageError):
            load_from_https("file:///etc/passwd")


class TestDirectoryLoading(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-verify-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def test_classifies_artifacts_by_shape(self):
        write_artifact_directory(self.directory, 2)
        artifacts = load_from_directory(self.directory)
        self.assertIsNotNone(artifacts.entries)
        self.assertEqual(len(artifacts.leaf_sets), 2)
        self.assertEqual(len(artifacts.bundles), 2)
        self.assertEqual(len(artifacts.proofs), 1)
        self.assertEqual(len(artifacts.metadata_objects), 1)
        self.assertEqual(len(artifacts.holder_disclosures), 1)

    def test_reads_a_sidecar_digest(self):
        write_artifact_directory(self.directory, 1)
        artifacts = load_from_directory(self.directory)
        self.assertTrue(artifacts.leaf_sets[0].etag)

    def test_an_unrecognised_file_is_listed_rather_than_ignored(self):
        with open(os.path.join(self.directory, "notes.json"), "w", encoding="utf-8") as handle:
            handle.write('{"something": "else"}')
        artifacts = load_from_directory(self.directory)
        self.assertTrue(any("not recognisable" in f.message for f in artifacts.findings))

    def test_a_missing_directory_is_a_usage_error(self):
        with self.assertRaises(UsageError):
            load_from_directory(os.path.join(self.directory, "nope"))


class TestCliVerdicts(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-verify-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.directory, *parts)

    def rewrite(self, relative, mutate):
        path = self.path(*relative.split("/"))
        with open(path, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
        document = mutate(document)
        with open(path, "wb") as handle:
            handle.write(json.dumps(document).encode("utf-8"))

    # -- the empty case ----------------------------------------------------

    def test_an_empty_directory_is_never_green(self):
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 3)
        self.assertIn("NOTHING VERIFIED", output)
        self.assertNotIn("VERDICT: VERIFIED", output)

    def test_an_empty_entries_array_is_never_green(self):
        with open(self.path("entries.json"), "w", encoding="utf-8") as handle:
            handle.write("[]")
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 3)
        self.assertIn("NOTHING VERIFIED", output)

    # -- the good case -----------------------------------------------------

    def test_a_complete_artifact_set_verifies(self):
        write_artifact_directory(self.directory, 3)
        code, output = run_cli("--dir", self.directory, "--holder-id",
                               "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeffff")
        self.assertEqual(code, 0, output)
        self.assertIn("VERDICT: VERIFIED", output)
        for item in ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11"):
            self.assertIn(item, output)
        self.assertNotIn("INTEGRITY FAILURES", output)

    def test_the_limits_are_printed_on_every_run(self):
        write_artifact_directory(self.directory, 1)
        _code, output = run_cli("--dir", self.directory)
        for limit in LIMITS:
            # The renderer wraps, so compare on a distinctive fragment.
            fragment = limit.split(".")[0]
            self.assertIn(fragment.split(" ")[-1], output)
        self.assertIn("DISCLOSURE", output)
        flat = unwrapped(output)
        self.assertIn("does NOT prove the cap was never exceeded", flat)
        # SPEC 1.2 rewrote limit 6: linkability is now a per-VERSION fact and a
        # verifier MUST report which applies per entry. Both halves are pinned.
        self.assertIn("LINKABILITY DEPENDS ON THE ENTRY'S formatVersion", flat)
        self.assertIn("THIS REMAINS TRUE OF EVERY v1 ENTRY FOR EVER", flat)
        self.assertIn("is format 1: holderCommitment is per HOLDER per entry", flat)
        # ...and the flat claim it replaced must not come back. 1.1 said
        # holdings are linkable full stop, which is false of a v2 entry.
        self.assertNotIn("Identity-blind, and not unlinkable in either direction", flat)
        # SPEC 1.2 limit 13.
        self.assertIn(
            "THE PER-TIER STATISTICS ARE THE ONE COMMITTED NUMBER NOBODY OUTSIDE CAN CHECK",
            flat,
        )
        self.assertIn("not safe against confirming", flat)

        # SPEC 1.1 corrected limit 1. The old wording — "the chain proves SUPPLY
        # has not been altered" — is stronger than the mechanism supports, and
        # limit 3 in the same list says why: cards can be issued that never enter
        # a leaf set, and then supply changed while every root stayed intact.
        # Pinned in BOTH directions so neither the fix nor the overclaim can
        # return unnoticed.
        self.assertIn("PUBLISHED LEAF SETS have not been altered since publication", flat)
        self.assertNotIn("The chain proves supply has not been altered", flat)

        # The four limits 1.1 added, each on a distinctive clause.
        self.assertIn("Nothing here is signed by Scorch", flat)
        self.assertIn("consistency proofs do not exist", flat)
        self.assertIn("self-certifying", flat)
        self.assertIn("cannot tell the whole log from a truncated one", flat)

    def test_the_conformance_table_states_its_own_ceiling(self):
        """A score with no ceiling beside it is the misleading half of a report.

        §12 says no verifier can be fully conforming against the live publisher
        today, and names the three missing artifacts. That belongs next to the
        ten CHECKED lines, not only in the document — a reader who sees ten
        greens and no caveat has been told something untrue by omission.
        """
        write_artifact_directory(self.directory, 1)
        _code, output = run_cli("--dir", self.directory)
        flat = unwrapped(output)
        self.assertIn("CEILING", flat)
        self.assertIn("no verifier can be fully conforming against Scorch today", flat)
        self.assertIn("/api/transparency/entries", flat)
        # It must not be mistaken for a fault in this program or in the record.
        self.assertIn("for reasons outside this program", flat)

    def test_json_output_carries_the_verdict_and_the_limits(self):
        write_artifact_directory(self.directory, 1)
        code, output = run_cli("--dir", self.directory, "--json")
        payload = json.loads(output)
        self.assertEqual(payload["exitCode"], code)
        self.assertEqual(len(payload["limits"]), 21)   # SPEC 1.34 added 21; 1.32 added 20; 1.24 added 19; 1.23 added 18; 1.22 added 17; 1.19 added 16; 1.18 added 15; 1.8 added 14; 1.2 added 13; 1.0 had 7
        self.assertEqual(len(payload["conformance"]), 20)   # SPEC 1.8 added C11; 1.11 C12; 1.12 C13; 1.13 C14; 1.20 C15; 1.23 C16 and C17; 1.24 C18 and C19; 1.34 C20

        # The ceiling was in the TEXT report and missing from the JSON one, so a
        # machine reader got ten greens and no caveat — the misleading half, and
        # the exact omission this file's own text test calls "untrue by
        # omission". A mutation run showed nothing here could notice.
        ceiling = payload["notServiceableAgainstTheLivePublisher"]
        self.assertIn("no verifier can be fully conforming", ceiling)
        self.assertIn("/api/transparency/entries", ceiling)

    # -- integrity ---------------------------------------------------------

    def test_a_tampered_entry_field_is_an_integrity_failure(self):
        write_artifact_directory(self.directory, 3)
        self.rewrite(
            "entries.json",
            lambda document: [
                dict(entry, leafCount=entry["leafCount"] + 1) if entry["seq"] == 2 else entry
                for entry in document
            ],
        )
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 1)
        self.assertIn("INTEGRITY FAILURES", output)
        # §0.3: the message must NAME the layout that was applied. "does not
        # reproduce" alone cannot be told apart from "I applied the wrong
        # encoder", which is exactly how an honest v2 entry got called forged.
        self.assertIn("does not reproduce under the v1 preimage", unwrapped(output))

    def test_a_tampered_leaf_is_an_integrity_failure(self):
        write_artifact_directory(self.directory, 2)
        self.rewrite(
            "leaf-sets/1.json",
            lambda document: {
                **document,
                "leaves": [dict(document["leaves"][0], serialNo=99)] + document["leaves"][1:],
            },
        )
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 1)
        self.assertIn("INTEGRITY FAILURES", output)

    # -- capability, which must NEVER be rendered as integrity -------------

    def test_an_unreadable_format_version_is_capability_not_integrity(self):
        write_artifact_directory(self.directory, 2)
        for seq in (1, 2):
            self.rewrite(
                "leaf-sets/%d.json" % seq,
                lambda document: {**document, "leafSetFormatVersion": 2},
            )
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 2)
        self.assertIn("CAPABILITY FAILURES", output)
        self.assertNotIn("INTEGRITY FAILURES", output)
        self.assertIn("may be perfectly intact", unwrapped(output))

    # -- availability, likewise --------------------------------------------

    def test_a_missing_entries_document_is_availability_not_integrity(self):
        write_artifact_directory(self.directory, 2)
        os.remove(self.path("entries.json"))
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 2)
        self.assertIn("AVAILABILITY FAILURES", output)
        self.assertNotIn("INTEGRITY FAILURES", output)
        self.assertIn("could not be bound to the chain", unwrapped(output))

    def test_a_fragment_is_reported_as_a_fragment(self):
        write_artifact_directory(self.directory, 3)
        self.rewrite("entries.json", lambda document: document[1:])
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 2)
        self.assertIn("fragment", output)
        self.assertNotIn("INTEGRITY FAILURES", output)

    # -- usage --------------------------------------------------------------

    def test_both_sources_at_once_is_a_usage_error(self):
        code, output = run_cli("--dir", self.directory, "--base-url", "https://x.test")
        self.assertEqual(code, 4)
        self.assertIn("USAGE ERRORS", output)

    def test_neither_source_is_a_usage_error(self):
        code, output = run_cli()
        self.assertEqual(code, 4)
        self.assertIn("USAGE ERRORS", output)

    def test_even_a_usage_error_prints_the_limits(self):
        # §12 C10 is about this program's output, so it holds on every run - and
        # it still does not make a run with nothing verified come out green.
        code, output = run_cli()
        self.assertEqual(code, 4)
        flat = unwrapped(output)
        self.assertIn("C10 CHECKED", flat)
        self.assertIn("DISCLOSURE, not a proof", flat)
        self.assertNotIn("VERDICT: VERIFIED", output)


class TestSaltReuseReporting(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-verify-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def test_a_reused_salt_is_reported_without_being_called_tampering(self):
        entries, leaf_sets = write_artifact_directory(self.directory, 2)
        path = os.path.join(self.directory, "entries.json")
        with open(path, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
        # Rebuild entry 2 under entry 1's salt, keeping every hash coherent.
        from fixtures import entry_json, leaves_for, make_entry

        shared = document[0]["salt"]
        rebuilt = make_entry(
            2,
            document[0]["entryHash"],
            leaves_for(2, shared),
            shared,
            published_at=document[1]["publishedAt"],
        )
        document[1] = entry_json(rebuilt)
        with open(path, "wb") as handle:
            handle.write(json.dumps(document).encode("utf-8"))
        # The leaf-set documents no longer match the rebuilt entry, so drop them
        # to keep this test about the salt and nothing else.
        shutil.rmtree(os.path.join(self.directory, "leaf-sets"))
        shutil.rmtree(os.path.join(self.directory, "anchors"))
        os.remove(os.path.join(self.directory, "proofs", "head.json"))

        code, output = run_cli("--dir", self.directory)
        self.assertIn("PUBLISHER OBLIGATION", unwrapped(output))
        self.assertIn("is reused by entries 1, 2", unwrapped(output))
        self.assertNotIn("INTEGRITY FAILURES", output)
        self.assertNotEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
