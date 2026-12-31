"""SPEC §9.1's envelope, through the LOADERS — finding 2.

Round one taught ``chain.parse_entries`` to read the §9.1 envelope and did not
touch ``fetch._looks_like_entries``, which still demanded a bare list. The
measured consequence: a directory whose ``entries.json`` is the **conforming**
envelope reported *"entries document: NOT AVAILABLE"*, and C1, C2 and C8 went
NOT EXERCISED. **A conforming publisher verified worse than a non-conforming
one.**

``--base-url`` was worse: leaf-set and anchor discovery was gated on
``isinstance(artifacts.entries.parsed, list)``, so against a conforming origin
nothing was fetched at all unless ``--seq`` was passed by hand.

**Every envelope test in the suite called ``parse_entries`` directly**, which is
why a green suite said nothing about either loader. Everything here goes through
``load_from_directory`` or ``load_from_https``.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import (  # noqa: E402
    anchor_bundle,
    build_chain,
    entries_envelope,
    entry_json,
    leaf_set_document,
    write_artifact_directory,
)
from verifier import fetch  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import Status  # noqa: E402
from verifier.__main__ import verify_artifacts  # noqa: E402


class TestTheDirectoryLoader(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-envelope-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def _run(self, **kwargs):
        write_artifact_directory(self.directory, 2, **kwargs)
        return verify_artifacts(load_from_directory(self.directory))

    def test_the_conforming_envelope_is_recognised_as_the_entries_document(self):
        write_artifact_directory(self.directory, 2, envelope=True)
        artifacts = load_from_directory(self.directory)
        self.assertIsNotNone(
            artifacts.entries,
            "§9.1's own shape must be recognised; it was reported NOT AVAILABLE",
        )

    def test_the_conforming_envelope_exercises_C1_C2_and_C8(self):
        report = self._run(envelope=True)
        for code in ("C1", "C2", "C8"):
            self.assertIs(
                report.conformance[code].status,
                Status.CHECKED,
                "%s: %s" % (code, report.conformance[code].detail),
            )

    def test_a_conforming_publisher_does_not_verify_WORSE_than_a_legacy_one(self):
        """The finding, stated as the comparison that exposes it."""
        envelope = self._run(envelope=True)
        shutil.rmtree(self.directory, ignore_errors=True)
        os.makedirs(self.directory, exist_ok=True)
        legacy = self._run(envelope=False)
        for code in ("C1", "C2", "C8"):
            self.assertEqual(
                envelope.conformance[code].status,
                legacy.conformance[code].status,
                code,
            )

    def test_the_legacy_bare_array_still_works_and_is_still_noted(self):
        report = self._run(envelope=False)
        self.assertIs(report.conformance["C1"].status, Status.CHECKED)
        self.assertIn(
            "bare JSON array", " ".join(f.message for f in report.findings)
        )

    def test_an_envelope_is_not_noted_as_a_conformance_gap(self):
        report = self._run(envelope=True)
        self.assertNotIn(
            "bare JSON array", " ".join(f.message for f in report.findings)
        )

    def test_an_empty_envelope_is_still_the_entries_document(self):
        """§6.4: an empty run is the likeliest accident in the wild and must be
        reported as "nothing was verified" — not as "there was no entries
        document", which is a different fact and hides it."""
        write_artifact_directory(self.directory, 1, envelope=True)
        path = os.path.join(self.directory, "entries.json")
        with open(path, "wb") as handle:
            handle.write(
                json.dumps({"entriesFormatVersion": 1, "count": 0, "entries": []}).encode()
            )
        artifacts = load_from_directory(self.directory)
        self.assertIsNotNone(artifacts.entries)
        report = verify_artifacts(artifacts)
        self.assertIn("nothing was verified", " ".join(f.message for f in report.findings))

    def test_an_envelope_version_this_build_cannot_read_reaches_the_gate(self):
        """Classified as the entries document, so ``parse_entries`` can raise the
        CAPABILITY failure. Filed under "unrecognisable" instead, it would have
        been silently discarded."""
        write_artifact_directory(self.directory, 1, envelope=True)
        path = os.path.join(self.directory, "entries.json")
        with open(path, "rb") as handle:
            payload = json.loads(handle.read().decode("utf-8"))
        payload["entriesFormatVersion"] = 99
        with open(path, "wb") as handle:
            handle.write(json.dumps(payload).encode("utf-8"))
        report = verify_artifacts(load_from_directory(self.directory))
        text = " ".join(f.message for f in report.findings)
        self.assertIn("entriesFormatVersion 99", text)

    def test_a_v2_envelope_verifies_end_to_end_from_a_directory(self):
        report = self._run(envelope=True, format_version=2)
        self.assertIs(report.conformance["C1"].status, Status.CHECKED)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)


class TestTheHttpsLoader(unittest.TestCase):
    """``load_from_https`` with ``http_get`` stubbed — no network, and the point
    is the DISCOVERY logic, which is pure."""

    def setUp(self):
        self.entries, self.leaf_sets = build_chain(2)
        self.requested = []

    def _serve(self, entries_payload):
        entries_body = json.dumps(entries_payload).encode("utf-8")

        def fake_get(url, timeout=30.0, max_bytes=0):
            self.requested.append(url)
            if url.endswith("/api/transparency/entries"):
                return entries_body, {}
            for entry in self.entries:
                if url.endswith("/leaf-sets/%d" % entry.seq):
                    body = scj_bytes(
                        leaf_set_document(entry, self.leaf_sets[entry.seq])
                    )
                    return body, {"etag": '"%s"' % __import__(
                        "hashlib"
                    ).sha256(body).hexdigest()}
                if url.endswith("/anchors/%d" % entry.seq):
                    return json.dumps(anchor_bundle(entry)).encode("utf-8"), {}
            raise fetch.AvailabilityError("404", where=url)

        original = fetch.http_get
        fetch.http_get = fake_get
        self.addCleanup(setattr, fetch, "http_get", original)

    def _fetched_paths(self):
        return [url.split("/api/transparency/")[-1] for url in self.requested]

    def test_a_conforming_origin_discovers_its_leaf_sets_and_bundles(self):
        self._serve(entries_envelope(self.entries))
        artifacts = load_from_https("https://example.test")
        self.assertEqual(len(artifacts.leaf_sets), 2, self._fetched_paths())
        self.assertEqual(len(artifacts.bundles), 2, self._fetched_paths())

    def test_a_legacy_origin_discovers_exactly_the_same_things(self):
        self._serve([entry_json(entry) for entry in self.entries])
        artifacts = load_from_https("https://example.test")
        self.assertEqual(len(artifacts.leaf_sets), 2)
        self.assertEqual(len(artifacts.bundles), 2)

    def test_the_conforming_origin_verifies_as_well_as_the_legacy_one(self):
        self._serve(entries_envelope(self.entries))
        conforming = verify_artifacts(load_from_https("https://example.test"))
        self.requested = []
        self._serve([entry_json(entry) for entry in self.entries])
        legacy = verify_artifacts(load_from_https("https://example.test"))
        for code in ("C1", "C2", "C3", "C7", "C8"):
            self.assertEqual(
                conforming.conformance[code].status,
                legacy.conformance[code].status,
                "%s: %s vs %s"
                % (
                    code,
                    conforming.conformance[code].detail,
                    legacy.conformance[code].detail,
                ),
            )

    def test_seq_still_overrides_discovery(self):
        self._serve(entries_envelope(self.entries))
        artifacts = load_from_https("https://example.test", seqs=[2])
        self.assertEqual(len(artifacts.leaf_sets), 1)


class TestTheClassifierItself(unittest.TestCase):
    def test_it_accepts_both_shapes_and_rejects_the_others(self):
        entries, leaf_sets = build_chain(1)
        self.assertTrue(fetch._looks_like_entries(entries_envelope(entries)))
        self.assertTrue(fetch._looks_like_entries([entry_json(entries[0])]))
        self.assertFalse(
            fetch._looks_like_entries(leaf_set_document(entries[0], leaf_sets[1]))
        )
        self.assertFalse(fetch._looks_like_entries(anchor_bundle(entries[0])))
        self.assertFalse(fetch._looks_like_entries({"anything": 1}))

    def test_entry_seqs_reads_both_shapes(self):
        entries, _ = build_chain(3)
        self.assertEqual(fetch.entry_seqs(entries_envelope(entries)), [1, 2, 3])
        self.assertEqual(
            fetch.entry_seqs([entry_json(entry) for entry in entries]), [1, 2, 3]
        )
        self.assertEqual(fetch.entry_seqs({"nothing": True}), [])


if __name__ == "__main__":
    unittest.main()
