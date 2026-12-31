"""Hostile inputs that escaped as tracebacks, and an
ETag mismatch that was reported as an integrity failure.

**Hostile inputs.** §8.2: "a crafted document MUST NOT be able to cause" an uncaught
exception, a crash or a traceback. Four inputs did, each at a different
boundary, and each is pinned here at that boundary and end to end through the
command line — where an uncaught exception fails the test rather than printing
a verdict:

* a leaf ``serialNo`` or ``issuedAt`` outside §3.1's range reached
  ``encode_leaf`` and escaped as ``LeafError``. §1 makes such a value a
  malformed document, refused before it is used;
* a JSON document nested past the interpreter's recursion limit escaped from
  the standard parser as ``RecursionError``;
* a card metadata object carrying an unpaired surrogate (or an ``editionCap``
  past ±(2^53−1)) escaped from the SCJ serializer as ``SCJError``;
* a ``.etag`` or ``.sha256`` sidecar that is not UTF-8 escaped from the
  directory loader as ``UnicodeDecodeError``.

**The ETag.** §9.2: a verifier "MAY compare [the ETag] as a transport hint and MUST
NOT treat a mismatch as an integrity failure on its own". The mismatch is a
note carrying both digests; the bytes received are judged by the root, the
chain binding and ``leafSetSha256``, and those tests are here too, so the fix
cannot pass by weakening them.
"""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from fixtures import (
    METADATA_A,
    build_chain,
    entry_json,
    leaf_set_document,
    write_artifact_directory,
    unwrapped,
)
from verifier.__main__ import main, verify_artifacts
from verifier.canonical_json import JSONDepthError, MAX_SAFE_INTEGER, read_json, scj_bytes
from verifier.fetch import (
    ArtifactSet,
    LoadedDocument,
    _carries_the_documented_error_body,
    load_from_directory,
)
from verifier.hashes import HashFormatError, metadata_content_hash, sha256_hex
from verifier.leaf import LeafError, parse_leaf
from verifier.leafset import LeafSetError, parse_leaf_set
from verifier import proof as proofs
from verifier.report import CapabilityError, Kind, Status, VerifierError

#: Far past any interpreter's default recursion limit, and still a small file.
DEEP = 200_000


def deeply_nested(depth=DEEP):
    return "[" * depth + "]" * depth


def flat(text):
    """A report's text with its line wrapping undone, to look for a phrase in."""
    return unwrapped(text)


def run_cli(*argv):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(list(argv))
    return code, buffer.getvalue()


class _Directory(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-hostile-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def path(self, *parts):
        return os.path.join(self.directory, *parts)

    def rewrite(self, relative, mutate, indent=None):
        path = self.path(*relative.split("/"))
        with open(path, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
        mutate(document)
        with open(path, "wb") as handle:
            handle.write(json.dumps(document, indent=indent).encode("utf-8"))

    def write(self, relative, data):
        with open(self.path(*relative.split("/")), "wb") as handle:
            handle.write(data)

    def report(self):
        return verify_artifacts(load_from_directory(self.directory))


def messages(report, kind):
    return [finding.message for finding in report.findings if finding.kind is kind]


# ---------------------------------------------------------------------------
# Out-of-range leaf integers
# ---------------------------------------------------------------------------


class TestLeafIntegersOutsideTheSpecRange(_Directory):
    def leaf(self, **over):
        document = leaf_set_document(*self.first_entry())["leaves"][0]
        document.update(over)
        return document

    def first_entry(self):
        entries, leaf_sets = build_chain(1)
        return entries[0], leaf_sets[1]

    def test_the_parse_refuses_both_fields_past_2_53_minus_1(self):
        for field in ("serialNo", "issuedAt"):
            for value in (MAX_SAFE_INTEGER + 1, 2 ** 64):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(LeafError) as caught:
                        parse_leaf(self.leaf(**{field: value}))
                    self.assertIn("2^53-1", str(caught.exception))
                    self.assertIn(field, str(caught.exception))

    def test_the_parse_accepts_the_bound_itself(self):
        # The positive control: the refusal is §3.1's range, not a stricter one.
        leaf, _notes = parse_leaf(self.leaf(serialNo=MAX_SAFE_INTEGER, issuedAt=MAX_SAFE_INTEGER))
        self.assertEqual((leaf.serial_no, leaf.issued_at), (MAX_SAFE_INTEGER, MAX_SAFE_INTEGER))

    def test_a_leaf_set_carrying_one_is_a_malformed_document_not_a_traceback(self):
        write_artifact_directory(self.directory, 2)
        self.rewrite("leaf-sets/1.json", lambda d: d["leaves"][0].update(serialNo=2 ** 64))
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 1, output)
        # The path before "is" is one long word, and may be broken anywhere to fit a line.
        self.assertIn(" is 18446744073709551616; §3.1 requires 0 <= n <= 2^53-1", flat(output))
        report = self.report()
        self.assertIs(report.conformance["C3"].status, Status.FAILED)

    def test_an_in_u64_value_past_2_53_is_refused_before_it_is_hashed(self):
        # Before the fix this was hashed, and reported as a root that does not
        # match: right verdict, wrong reason, and a JavaScript reader would have
        # hashed a different number.
        write_artifact_directory(self.directory, 2)
        self.rewrite("leaf-sets/1.json", lambda d: d["leaves"][0].update(issuedAt=2 ** 53))
        integrity = " ".join(messages(self.report(), Kind.INTEGRITY))
        self.assertIn("issuedAt is 9007199254740992", integrity)
        self.assertNotIn("root recomputed from the leaves", integrity)

    def test_a_proof_carrying_one_is_classed_malformed(self):
        write_artifact_directory(self.directory, 2)
        self.rewrite("proofs/head.json", lambda d: d["leaf"].update(serialNo=2 ** 64))
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 1, output)
        with open(self.path("proofs", "head.json"), "rb") as handle:
            result = proofs.classify_proof(json.loads(handle.read()))
        self.assertEqual(result.proof_class, proofs.MALFORMED)


# ---------------------------------------------------------------------------
# JSON nested past the parser's recursion limit
# ---------------------------------------------------------------------------


class TestDeeplyNestedJSON(_Directory):
    """Until SPEC 1.29 this was a ``ValueError``, answered as bytes that are no JSON are:
    availability in a folder, and an accusation over HTTPS. Since then it is a
    capability limit wherever the document came from (§9.8)."""

    def test_the_reader_raises_a_capability_limit(self):
        with self.assertRaises(JSONDepthError) as caught:
            read_json(deeply_nested().encode("ascii"))
        self.assertIsInstance(caught.exception, CapabilityError)
        self.assertNotIsInstance(caught.exception, ValueError)

    def test_the_reader_still_reads_ordinary_documents(self):
        self.assertEqual(read_json(b'{"a":[1,[2,[3]]]}'), {"a": [1, [2, [3]]]})

    def test_a_nested_entries_document_ends_the_run_as_any_unread_one_does(self):
        write_artifact_directory(self.directory, 2)
        self.write("entries.json", b"[")
        truncated_code, _output = run_cli("--dir", self.directory)
        self.write("entries.json", deeply_nested().encode("ascii"))
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, truncated_code, output)
        self.assertIn("nests deeper than the 256 levels this verifier follows", flat(output))
        capability = " ".join(messages(self.report(), Kind.CAPABILITY))
        self.assertIn("says nothing against the document", capability)
        self.assertEqual(messages(self.report(), Kind.INTEGRITY), [])

    def test_every_artifact_shape_in_a_directory(self):
        for relative in ("leaf-sets/1.json", "proofs/head.json", "anchors/1.json",
                         "metadata-a.json", "holders.json"):
            with self.subTest(file=relative):
                write_artifact_directory(self.directory, 2)
                self.write(relative, ('{"leaves":%s}' % deeply_nested()).encode("ascii"))
                code, output = run_cli("--dir", self.directory)
                self.assertIn(code, (1, 2, 3), output)
                self.assertIn("nests deeper than the 256 levels this verifier follows", flat(output))

    def test_the_leaf_set_parser_refuses_it_inside_the_taxonomy(self):
        with self.assertRaises(VerifierError) as caught:
            parse_leaf_set(deeply_nested().encode("ascii"), "ls")
        self.assertIs(caught.exception.kind, Kind.CAPABILITY)
        self.assertEqual(caught.exception.where, "ls")

    def test_an_https_error_body_is_simply_not_the_documented_one(self):
        # §9.5's 500 body is read inside http_get's HTTPError handler, capped at
        # 64 KiB — which is still ~32,000 levels of nesting.
        self.assertFalse(_carries_the_documented_error_body(deeply_nested(32_000).encode()))

    def test_a_nested_metadata_argument_is_a_limit_and_no_usage_error(self):
        path = self.path("metadata.json")
        self.write("metadata.json", deeply_nested().encode("ascii"))
        code, output = run_cli("--dir", self.directory, "--metadata", path)
        self.assertEqual(code, 3, output)  # the folder holds nothing else
        self.assertIn("nests deeper than the 256 levels this verifier follows", flat(output))


# ---------------------------------------------------------------------------
# Metadata with no SCJ serialization
# ---------------------------------------------------------------------------


class TestMetadataWithNoSCJSerialization(_Directory):
    def test_an_unpaired_surrogate_is_a_refused_object(self):
        with self.assertRaises(HashFormatError) as caught:
            metadata_content_hash(dict(METADATA_A, name="\ud800"))
        self.assertIn("unpaired surrogate", str(caught.exception))

    def test_an_edition_cap_past_2_53_is_a_refused_object(self):
        with self.assertRaises(HashFormatError):
            metadata_content_hash(dict(METADATA_A, editionCap=2 ** 60))

    def test_an_ordinary_object_still_hashes(self):
        self.assertTrue(metadata_content_hash(METADATA_A).startswith("sha256:"))

    def test_end_to_end_it_fails_C6_with_a_named_reason(self):
        write_artifact_directory(self.directory, 2)
        # The JSON escape is how a surrogate arrives: the parser accepts it and
        # hands back a str that UTF-8 cannot encode.
        self.write(
            "metadata-a.json",
            b'{"formatVersion":1,"name":"\\ud800","rarity":"rare","editionCap":50}',
        )
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 1, output)
        report = self.report()
        self.assertIs(report.conformance["C6"].status, Status.FAILED)
        self.assertIn("unpaired surrogate", " ".join(messages(report, Kind.INTEGRITY)))
        code, output = run_cli("--dir", self.directory, "--json")
        self.assertEqual(json.loads(output)["verdict"], "FAILED")


# ---------------------------------------------------------------------------
# A digest sidecar that is not UTF-8
# ---------------------------------------------------------------------------


class TestUnreadableDigestSidecar(_Directory):
    def test_either_suffix_is_a_note_and_the_run_still_verifies(self):
        for suffix in (".etag", ".sha256"):
            with self.subTest(suffix=suffix):
                write_artifact_directory(self.directory, 2)
                os.remove(self.path("leaf-sets", "1.json.etag"))
                self.write("leaf-sets/1.json" + suffix, b"\xff\xfe\x80")
                artifacts = load_from_directory(self.directory)
                (leaf_set,) = [d for d in artifacts.leaf_sets if d.origin.endswith("1.json")]
                self.assertIsNone(leaf_set.etag)
                notes = [f.message for f in artifacts.findings if f.kind is Kind.NOTE]
                self.assertTrue(any("is not UTF-8 text" in n for n in notes), notes)
                code, output = run_cli("--dir", self.directory)
                self.assertEqual(code, 0, output)
                self.assertIn("VERDICT: VERIFIED", output)


# ---------------------------------------------------------------------------
# An ETag mismatch is transport metadata, not integrity
# ---------------------------------------------------------------------------


class TestEtagMismatchIsNotIntegrity(_Directory):
    WRONG = "00" * 32

    def test_an_etag_only_mismatch_keeps_the_verdict_the_bytes_warrant(self):
        write_artifact_directory(self.directory, 2)
        self.write("leaf-sets/1.json.etag", ('"%s"' % self.WRONG).encode("ascii"))
        with open(self.path("leaf-sets", "1.json"), "rb") as handle:
            received = sha256_hex(handle.read())
        report = self.report()
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertEqual(messages(report, Kind.AVAILABILITY), [])
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        (note,) = [m for m in messages(report, Kind.NOTE) if "TRANSPORT METADATA" in m]
        # Both digests, so a reader can see what disagreed with what.
        self.assertIn(self.WRONG, note)
        self.assertIn(received, note)
        code, output = run_cli("--dir", self.directory)
        self.assertEqual(code, 0, output)
        self.assertIn("VERDICT: VERIFIED", output)

    def test_the_same_holds_for_an_etag_received_over_https(self):
        # The HTTPS loader fills LoadedDocument.etag from the header; the
        # comparison is the one code path both loaders share.
        entries, leaf_sets = build_chain(1)
        payload = [entry_json(entry) for entry in entries]
        raw = scj_bytes(leaf_set_document(entries[0], leaf_sets[1]))
        report = verify_artifacts(
            ArtifactSet(
                description="https test",
                entries=LoadedDocument(origin="e", raw=b"", parsed=payload),
                leaf_sets=[LoadedDocument(origin="ls", raw=raw, etag=self.WRONG)],
            )
        )
        self.assertEqual(messages(report, Kind.INTEGRITY), [])
        self.assertTrue(any(self.WRONG in m for m in messages(report, Kind.NOTE)))
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)

    def test_altered_bytes_are_still_an_integrity_failure_from_the_root(self):
        # The sidecar is left alone, so it now disagrees with the bytes too; the
        # integrity finding must come from the arithmetic, not from the ETag.
        write_artifact_directory(self.directory, 2)
        self.rewrite("leaf-sets/1.json", lambda d: d["leaves"][0].update(serialNo=99))
        report = self.report()
        integrity = messages(report, Kind.INTEGRITY)
        self.assertTrue(any("does not equal the chain entry's merkleRoot" in m for m in integrity))
        self.assertFalse(any("published digest" in m for m in integrity))
        self.assertIs(report.conformance["C3"].status, Status.FAILED)

    def test_content_preserving_byte_changes_still_fail_the_proof_binding(self):
        # Re-serialized with whitespace: the same leaves, the same root, and
        # different bytes. The ETag mismatch is a note; leafSetSha256 against
        # the bytes received (§9.2's MUST) is still integrity.
        write_artifact_directory(self.directory, 2)
        self.rewrite("leaf-sets/2.json", lambda d: None, indent=2)
        report = self.report()
        integrity = " ".join(messages(report, Kind.INTEGRITY))
        self.assertIn("leafSetSha256", integrity)
        self.assertNotIn("published digest", integrity)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertIs(report.conformance["C4"].status, Status.FAILED)
        self.assertTrue(
            any("TRANSPORT METADATA" in m for m in messages(report, Kind.NOTE))
        )


if __name__ == "__main__":
    unittest.main()
