# -*- coding: utf-8 -*-
"""SPEC 1.13 §10.3 and C14 — an RFC 3161 anchor, and whether it is an external
confirmation.

The first half points the verifier at every directory of ``fixtures/spec-1.13/``
with the trust roots each vector names, and holds what it says to
``MANIFEST.json``'s ``expect`` block, as the 1.8-1.12 suites do: every expected
value is read from the manifest when the test runs, and nothing in ``verifier/``
knows a vector's name. A key the manifest omits is NOT SPECIFIED by that vector.
The manifest's expectations were written from §10.3 alone; its bytes are
``cryptography``'s certificates and OpenSSL's CMS, never this package's; and
OpenSSL's own verdicts over them (``opensslWitness``) are recorded and not
asserted here.

The second half takes §10.3.1's twelve checks one at a time, from the prose,
with tokens the test-side authority in ``tests/fixtures.py`` signs — written
from the RFCs' byte layouts, never from the reader it exercises — and then the
primitives under them: RFC 6979's ECDSA answers, a Bleichenbacher-style RSA
forgery a lax parser accepts, and the DER the token must be. Last, the trust
root's one door (``--tsa-root``), the dev chain, and the SPEC's own text.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from fractions import Fraction
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.fixtures import (  # noqa: E402
    ESS_V2,
    OID_SERVER_AUTH,
    OID_TIME_STAMPING,
    accuracy_der,
    cms_token,
    der,
    der_bit_string,
    der_boolean,
    der_explicit,
    der_integer,
    der_null,
    der_octet_string,
    der_oid_dotted,
    der_sequence,
    der_set,
    ess_attribute,
    make_certificate,
    test_key,
    test_name,
    test_tsa,
    unwrapped,
)
from verifier import anchors, der as derlib, rfc3161, signatures, x509  # noqa: E402
from verifier import commitment_document as commitments  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.anchors import parse_bundle, verify_bundle  # noqa: E402
from verifier.chain import SUPPORTED, entry_hash, parse_entries, verify_chain  # noqa: E402
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.report import (  # noqa: E402
    CONFORMANCE_ITEMS,
    EXIT_CODES,
    IMPLEMENTATION_LIMITS,
    SPEC_VERSION,
    Kind,
    Status,
    UsageError,
    Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.13")
DEV_CHAIN = os.path.join(ROOT, "fixtures", "dev-chain")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

OUTCOMES = {
    "CONFIRMED": rfc3161.CONFIRMED,
    "UNTRUSTED": rfc3161.UNTRUSTED,
    "FAILED": rfc3161.FAILED,
    "INCOMPLETE": rfc3161.INCOMPLETE,
    "UNAVAILABLE": rfc3161.UNAVAILABLE,
    "NOT_ASKED": rfc3161.NOT_ASKED,
}
ROUNDS = {
    "ESTABLISHED": rfc3161.ROUND_ESTABLISHED,
    "NOT_CONFIRMED": rfc3161.ROUND_NOT_CONFIRMED,
    "NO_ACCURACY": rfc3161.ROUND_NO_ACCURACY,
    "REACHES_ROUND": rfc3161.ROUND_REACHES,
}
RFC3161_COUNTER = "anchors confirmed: rfc3161 (§10.3)"


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: Optional[str] = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_18() -> str:
    return section("### 13.18 RFC 3161 confirmation (1.13)")


def section_10_3() -> str:
    return section("### 10.3 RFC 3161", "### 10.4 OpenTimestamps")


def root_paths(labels: List[str]) -> List[str]:
    return [os.path.join(VECTORS, MANIFEST["roots"][label]["file"]) for label in labels]


def vector(vector_id: str) -> Dict[str, Any]:
    (found,) = [v for v in MANIFEST["vectors"] if v["id"] == vector_id]
    return found


# ---------------------------------------------------------------------------
# One run per vector
# ---------------------------------------------------------------------------


class Run:
    def __init__(self, vector_: Dict[str, Any]):
        self.vector = vector_
        self.directory = os.path.join(VECTORS, vector_["dir"])
        self.roots = rfc3161.load_trust_roots(root_paths(vector_["tsaRoots"]))
        self.artifacts = load_from_directory(self.directory)
        self.report = verify_artifacts(self.artifacts, tsa_roots=self.roots)
        self.rows = self._rows()

    @property
    def expect(self) -> Dict[str, Any]:
        return self.vector["expect"]

    def _rows(self) -> Dict[Tuple[int, int], anchors.Rfc3161Outcome]:
        """C14's outcome for every rfc3161 row, rebuilt the way
        ``verify_artifacts`` makes it: the entry hash recomputed from a
        supported entry, its publishedAt, and the round of a document C11
        bound — never a document that did not bind."""
        entries, _r, _n = parse_entries(
            self.artifacts.entries.parsed, self.artifacts.entries.origin
        )
        chain = verify_chain(entries)
        by_seq = {e.seq: (e, kind) for e, kind in zip(entries, chain.classes)}
        documents = {d.seq: d for d in self.artifacts.commitments}
        out: Dict[Tuple[int, int], anchors.Rfc3161Outcome] = {}
        for document in self.artifacts.bundles:
            bundle = parse_bundle(document.parsed, document.origin)
            entry, kind = by_seq[bundle.entry_seq]
            round_number = None
            if entry.entry_type in commitments.COMMITMENT_DOCUMENT_TYPES:
                raw = documents.get(entry.seq)
                bound = commitments.verify_commitment_document(
                    entry, None if raw is None else raw.raw, "x"
                )
                if bound.outcome == commitments.BOUND:
                    round_number = getattr(bound.document, "drand_round", None)
            result = verify_bundle(
                bundle,
                entry_hash(entry) if kind == SUPPORTED else None,
                document.origin,
                published_at_ms=entry.published_at,
                trust=self.roots,
                round_number=round_number,
            )
            for row in result.rfc3161:
                out[(bundle.entry_seq, row.index)] = row
        return out


_RUNS: Dict[str, Run] = {}


def runs():
    for v in MANIFEST["vectors"]:
        if v["id"] not in _RUNS:
            _RUNS[v["id"]] = Run(v)
        yield _RUNS[v["id"]]


def run(vector_id: str) -> Run:
    for result in runs():
        if result.vector["id"] == vector_id:
            return result
    raise KeyError(vector_id)


# ---------------------------------------------------------------------------
# The vectors are the ones §13.18 prints, and their bytes are the manifest's
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_18Prints(unittest.TestCase):
    def test_the_manifest_holds_every_row_of_section_13_18_s_first_table_in_order(self):
        rows = re.findall(r"^\| \*\*(T\d\d[a-z]?)\*\* \|", section_13_18(), re.M)
        self.assertEqual(len(rows), 43, "§13.18's first table was not found whole")
        self.assertEqual(
            [v["id"] for v in MANIFEST["vectors"] if v["id"] not in ("T60", "T61", "T67")], rows
        )

    def test_every_row_s_check_and_verdict_are_the_manifest_s(self):
        for v in MANIFEST["vectors"]:
            if v["id"] in ("T60", "T61", "T67"):
                continue
            with self.subTest(vector=v["id"]):
                (line,) = [text for text in section_13_18().splitlines()
                           if text.startswith("| **%s** |" % v["id"])]
                cells = [cell.strip() for cell in line.strip("|").split("|")]
                (first,) = [a for a in v["expect"]["anchors"] if a["state"] == "confirmed"]
                self.assertEqual(cells[5], "—" if first["check"] == 0 else str(first["check"]))
                self.assertEqual(cells[6], v["expect"]["referenceVerdict"])
                self.assertEqual(cells[3], "".join(v["tsaRoots"]) or "—")

    def test_every_round_row_of_section_13_18_is_a_manifest_row(self):
        table = section_13_18().split("**What an anchor shows about a round**", 1)[1]
        words = {"**established**": "ESTABLISHED", "no accuracy": "NO_ACCURACY",
                 "reaches the round": "REACHES_ROUND", "not confirmed": "NOT_CONFIRMED"}
        t60 = [line for line in table.splitlines() if line.startswith("| T60 |")]
        self.assertEqual(len(t60), 7)
        expected = [a["round"] for a in vector("T60")["expect"]["anchors"]]
        self.assertEqual([words[line.strip("|").split("|")[-1].strip()] for line in t60], expected)
        self.assertEqual({a["round"] for a in vector("T61")["expect"]["anchors"]}, {"NOT_CONFIRMED"})
        self.assertEqual([a["round"] for a in vector("T67")["expect"]["anchors"]], ["ESTABLISHED"])

    def test_every_directory_holds_exactly_the_files_the_manifest_lists_with_their_bytes(self):
        for v in MANIFEST["vectors"]:
            with self.subTest(vector=v["id"]):
                directory = os.path.join(VECTORS, v["dir"])
                self.assertEqual(sorted(os.listdir(directory)), sorted(v["files"]))
                for name, digest in v["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_roots_are_the_manifest_s_and_nothing_else_is_in_their_directory(self):
        directory = os.path.join(VECTORS, "roots")
        self.assertEqual(sorted(os.listdir(directory)),
                         sorted(os.path.basename(r["file"]) for r in MANIFEST["roots"].values()))
        for label, root in MANIFEST["roots"].items():
            with self.subTest(root=label):
                with open(os.path.join(VECTORS, root["file"]), "rb") as handle:
                    data = handle.read()
                self.assertEqual(hashlib.sha256(data).hexdigest(), root["fileSha256"])
                (certificate,) = x509.pem_certificates(data)
                self.assertEqual(hashlib.sha256(certificate).hexdigest(), root["certificateSha256"])

    def test_no_private_key_is_in_the_repository_s_vectors(self):
        for folder, _dirs, files in os.walk(VECTORS):
            for name in files:
                with open(os.path.join(folder, name), "rb") as handle:
                    data = handle.read()
                with self.subTest(file=name):
                    self.assertNotIn(b"PRIVATE KEY", data)

    def test_every_token_carries_the_gen_time_the_manifest_says(self):
        """Read off the bytes, not through the reader under test: the DER of a
        GeneralizedTime is tag 0x18, a length, and its ASCII."""
        for v in MANIFEST["vectors"]:
            (bundle_name,) = [n for n in v["files"] if n.startswith("anchors-")]
            with open(os.path.join(VECTORS, v["dir"], bundle_name), "rb") as handle:
                bundle = json.loads(handle.read().decode("utf-8"))
            rows = [a for a in bundle["anchors"] if a["kind"] == "rfc3161"]
            self.assertEqual(len(rows), len(v["tokens"]), v["id"])
            for anchor, described in zip(rows, v["tokens"]):
                with self.subTest(vector=v["id"], service=anchor["service"]):
                    text = described["genTime"].encode("ascii")
                    self.assertIn(b"\x18" + bytes([len(text)]) + text,
                                  base64.b64decode(anchor["proof"]))

    def test_the_baseline_records_1_12_counting_what_this_revision_refuses(self):
        """§13.18's last column: 1.12's reference verifier, run over every
        directory before this revision's verifier was written. Every token it
        counted that §10.3.1 does not confirm is the defect 1.13 fixed."""
        baseline = MANIFEST["baseline"]["vectors"]
        self.assertEqual(sorted(baseline), sorted({v["dir"] for v in MANIFEST["vectors"]}))
        counted_then_refused = []
        for v in MANIFEST["vectors"]:
            if v["tsaRoots"] != ["A"]:
                continue
            then = baseline[v["dir"]]["anchorsConfirmed"]
            now = v["expect"]["confirmedRfc3161"]
            if then > now:
                counted_then_refused.append(v["id"])
        for vector_id in ("T04", "T05", "T08", "T09", "T20", "T21", "T22", "T23", "T24", "T25",
                          "T26", "T27", "T28", "T29", "T30", "T31", "T35", "T36", "T37",
                          "T39", "T41", "T43", "T44", "T45", "T46", "T47"):
            self.assertIn(vector_id, counted_then_refused)
        self.assertEqual(baseline["t20-bare-tstinfo"]["verdict"], "VERIFIED")
        self.assertEqual(baseline["t38-gentime-within-a-second-no-accuracy"]["verdict"], "FAILED")


class TestThePublishersWitnessIsWhatSection13_18Says(unittest.TestCase):
    """``publisherWitness`` is recorded, not asserted against ``expect``; these
    hold §13.18's account of it to the record, so neither drifts alone."""

    def paragraph(self) -> str:
        text = section_13_18().split("**The publisher's own verifier was then run", 1)[1]
        return " ".join(text.split("And **1.12's reference verifier**", 1)[0].split())

    def test_where_the_publisher_and_this_document_part_is_where_section_13_18_says(self):
        witness = MANIFEST["publisherWitness"]["vectors"]
        verified_not_confirmed, refused_but_confirmed = set(), set()
        for v in MANIFEST["vectors"]:
            expected = {item["index"]: item for item in v["expect"]["anchors"]}
            self.assertEqual(sorted(row["index"] for row in witness[v["id"]]), sorted(expected))
            for row in witness[v["id"]]:
                item = expected[row["index"]]
                if item["state"] != "confirmed":
                    continue
                if row["verified"] and item["outcome"] != "CONFIRMED":
                    verified_not_confirmed.add(v["id"])
                if not row["verified"] and item["outcome"] == "CONFIRMED":
                    refused_but_confirmed.add(v["id"])
        self.assertEqual(verified_not_confirmed, {"T33", "T35", "T36", "T37", "T37b", "T45", "T47"})
        self.assertEqual(refused_but_confirmed, {"T07", "T42"})
        for vector_id in sorted(verified_not_confirmed | refused_but_confirmed | {"T46"}):
            self.assertIn(vector_id, self.paragraph())
        (row,) = witness["T46"]
        self.assertEqual(row["failure"], "malformed")

    def test_its_round_answers_are_section_10_3_7_s_row_for_row(self):
        words = {"proven": "ESTABLISHED", "accuracy_unavailable": "NO_ACCURACY",
                 "interval_reaches": "REACHES_ROUND"}
        for vector_id in ("T60", "T67"):
            rows = MANIFEST["publisherWitness"]["vectors"][vector_id]
            self.assertEqual([words[row["createdBeforeRound"]] for row in rows],
                             [item["round"] for item in vector(vector_id)["expect"]["anchors"]])

    def test_the_confirmed_at_its_route_would_publish_is_check_10_s(self):
        for v in MANIFEST["vectors"]:
            for row in MANIFEST["publisherWitness"]["vectors"][v["id"]]:
                if row["verified"] and v["id"] not in ("T35", "T36"):
                    with self.subTest(vector=v["id"], index=row["index"]):
                        self.assertEqual(row["confirmedAtWouldBe"], row["rowConfirmedAt"])
                        self.assertEqual(row["confirmedAtWouldBe"], int(row["genTimeMicros"]) // 1000)

    def test_the_witness_changed_no_expectation(self):
        self.assertIn("no expectation was changed because of it",
                      MANIFEST["publisherWitness"]["note"])
        self.assertIn("No expectation was changed because of either witness", self.paragraph())


# ---------------------------------------------------------------------------
# What the verifier says about each vector
# ---------------------------------------------------------------------------


class TestEachVectorGetsTheOutcomesItsExpectBlockNames(unittest.TestCase):
    def test_every_rfc3161_row_gets_its_outcome_and_the_check_that_decided_it(self):
        for result in runs():
            expected = result.expect["anchors"]
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(len(result.rows), len(expected))
                for item in expected:
                    row = result.rows[(item["seq"], item["index"])]
                    self.assertEqual(row.state, item["state"])
                    self.assertEqual(row.outcome, OUTCOMES[item["outcome"]], item)
                    self.assertEqual(row.check, item["check"], item)
                    if "round" in item:
                        self.assertEqual(row.round_answer, ROUNDS[item["round"]], item)

    def test_the_counted_rfc3161_anchors_are_the_confirmed_ones_and_no_others(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                self.assertEqual(result.report.counters[RFC3161_COUNTER],
                                 result.expect["confirmedRfc3161"])

    def test_the_verdict_and_the_finding_classes_are_the_manifest_s(self):
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                report = result.report
                self.assertEqual(report.verdict(), Verdict(result.expect["referenceVerdict"]))
                for name, kind in (("integrity", Kind.INTEGRITY), ("capability", Kind.CAPABILITY),
                                   ("availability", Kind.AVAILABILITY)):
                    self.assertEqual(bool(report.of_kind(kind)), result.expect[name], name)

    def test_C14_s_status_and_its_partition_are_the_rows(self):
        pattern = re.compile(
            r"(\d+) confirmed and counted, (\d+) untrusted .*?, (\d+) failed \(integrity\), "
            r"(\d+) incomplete \(capability\), (\d+) unavailable; (\d+) other row"
        )
        for result in runs():
            with self.subTest(vector=result.vector["id"]):
                record = result.report.conformance["C14"]
                self.assertIs(record.status, Status(result.expect["C14"]))
                found = pattern.search(record.detail)
                self.assertIsNotNone(found, record.detail)
                tally = {name: 0 for name in OUTCOMES}
                for item in result.expect["anchors"]:
                    tally[item["outcome"]] += 1
                self.assertEqual(
                    [int(n) for n in found.groups()],
                    [tally[n] for n in ("CONFIRMED", "UNTRUSTED", "FAILED", "INCOMPLETE",
                                        "UNAVAILABLE", "NOT_ASKED")],
                )

    def test_a_failed_anchor_is_exactly_one_integrity_finding(self):
        for result in runs():
            if not result.expect["integrity"]:
                continue
            with self.subTest(vector=result.vector["id"]):
                findings = result.report.of_kind(Kind.INTEGRITY)
                self.assertEqual(len(findings), 1, [f.message for f in findings])
                (item,) = [a for a in result.expect["anchors"] if a["outcome"] == "FAILED"]
                if item["check"] == 3 and not findings[0].message.startswith("check "):
                    # §10.2's own comparison, which is also check 3, made for every row.
                    self.assertIn("is not the entry hash", findings[0].message)
                else:
                    self.assertIn("check %d:" % item["check"], findings[0].message)

    def test_an_untrusted_anchor_is_a_note_that_accuses_nobody(self):
        for result in runs():
            untrusted = [a for a in result.expect["anchors"] if a["outcome"] == "UNTRUSTED"]
            if not untrusted:
                continue
            with self.subTest(vector=result.vector["id"]):
                notes = [f.message for f in result.report.of_kind(Kind.NOTE)
                         if f.message.startswith("check 12:")]
                self.assertEqual(len(notes), len(untrusted))
                for message in notes:
                    lowered = message.lower()
                    self.assertIn("this authority is not one you have told this verifier to "
                                  "trust", lowered)
                    self.assertNotIn("this timestamp is invalid", lowered)
                    self.assertEqual(
                        "no trust root was supplied, so no rfc 3161 anchor can be counted"
                        in lowered,
                        not result.vector["tsaRoots"],
                    )

    def test_the_command_line_gives_every_vector_its_exit_code(self):
        for v in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, v["dir"])
            roots = [arg for path in root_paths(v["tsaRoots"]) for arg in ("--tsa-root", path)]
            for extra in ([], ["--json"]):
                with self.subTest(vector=v["id"], json=bool(extra)):
                    with contextlib.redirect_stdout(io.StringIO()):
                        code = main(["--dir", directory] + roots + extra)
                    self.assertEqual(code, EXIT_CODES[Verdict(v["expect"]["referenceVerdict"])])


class TestTheRoundIsShownOnlyByAConfirmedAnchorWithAnAccuracy(unittest.TestCase):
    def test_T60_s_rows_are_reported_per_row_and_none_is_a_finding(self):
        report = run("T60").report
        notes = [f.message for f in report.of_kind(Kind.NOTE) if f.message.startswith("§10.3.7:")]
        self.assertEqual(len(notes), 7)
        self.assertEqual(sum("ESTABLISHES that this entry existed before its round" in n
                             for n in notes), 3)
        self.assertEqual(sum("its token states no accuracy" in n for n in notes), 1)
        self.assertEqual(sum("reaching the round" in n or "at or after the round's scheduled "
                             "instant" in n for n in notes), 3)
        for note in notes:
            self.assertIn("round 33477412, scheduled at 1793235600000 ms", note)

    def test_the_C14_detail_tallies_the_round_answers(self):
        detail = run("T60").report.conformance["C14"].detail
        self.assertIn("3 anchor(s) establish the entry existed before it; 0 do not, not being "
                      "confirmed; 1 do not, their token stating no accuracy; 3 do not", detail)
        detail = run("T61").report.conformance["C14"].detail
        self.assertIn("0 anchor(s) establish the entry existed before it; 7 do not, not being "
                      "confirmed", detail)

    def test_the_round_is_the_bound_document_s_and_T_is_section_10_3_7_s_formula(self):
        self.assertEqual(anchors.round_scheduled_ms(33477412),
                         (1692803367 + 3 * (33477412 - 1)) * 1000)
        self.assertEqual(anchors.round_scheduled_ms(33477412), MANIFEST["round"]["scheduledAtMs"])


# ---------------------------------------------------------------------------
# §10.3.1's checks, one at a time
# ---------------------------------------------------------------------------

ENTRY = hashlib.sha256(b"scorch-verifier SPEC 1.13 prose test entry").digest()
ENTRY_HEX = ENTRY.hex()
#: 2026-10-14T00:00:00Z, W01's entry 1's publishedAt.
PUBLISHED_MS = 1791936000000
GEN_TIME = "20261014000500.25Z"
CONFIRMED_AT = 1791936300250
SHA256 = "2.16.840.1.101.3.4.2.1"
SHA256_ALGORITHM = der_sequence(der_oid_dotted(SHA256), der_null())
ONE_SECOND = accuracy_der(seconds=1)


def tstinfo(digest: bytes = ENTRY, *, gen_time: str = GEN_TIME, accuracy: bytes = ONE_SECOND,
            version: int = 1, hash_algorithm: bytes = SHA256_ALGORITHM, serial: int = 42,
            tail: bytes = b"") -> bytes:
    """RFC 3161 §2.4.2's TSTInfo, its optional members after ``accuracy`` in ``tail``."""
    return der_sequence(
        der_integer(version),
        der_oid_dotted("1.3.6.1.4.1.99999.1"),
        der_sequence(hash_algorithm, der_octet_string(digest)),
        der_integer(serial),
        der(0x18, gen_time.encode("ascii")),
        accuracy,
        tail,
    )


def token(info: Optional[bytes] = None, *, key=None, issuer_name: Optional[bytes] = None,
          serial: Optional[int] = None, certificates: Optional[List[bytes]] = None,
          ess: Optional[List[bytes]] = None, **knobs) -> bytes:
    """A token from the test authority unless a knob says otherwise."""
    tsa = test_tsa()
    return cms_token(
        tstinfo() if info is None else info,
        tsa.tsa_key if key is None else key,
        tsa.root_name if issuer_name is None else issuer_name,
        tsa.tsa_serial if serial is None else serial,
        [tsa.tsa_der, tsa.root_der] if certificates is None else certificates,
        ess=[ess_attribute(tsa.tsa_der)] if ess is None else ess,
        **knobs,
    )


def chain_json(chain: bytes) -> Dict[str, str]:
    return {"der": base64.b64encode(chain).decode("ascii"),
            "sha256": hashlib.sha256(chain).hexdigest(), "source": "test"}


def row(proof: Optional[bytes], *, state: str = "confirmed", confirmed_at: Any = CONFIRMED_AT,
        attested: str = ENTRY_HEX, chain: Optional[Dict[str, str]] = None,
        revocation: Any = None, proof_text: Optional[str] = None) -> Dict[str, Any]:
    if proof_text is None and proof is not None:
        proof_text = base64.b64encode(proof).decode("ascii")
    return {
        "kind": "rfc3161", "service": "test TSA", "serviceUrl": None, "state": state,
        "attestedHash": attested, "submittedAt": PUBLISHED_MS, "confirmedAt": confirmed_at,
        "proof": proof_text, "certificateChain": chain, "revocation": revocation,
    }


def roots_of(*certificates: bytes) -> rfc3161.TrustRoots:
    return rfc3161.trust_roots_from_der(list(certificates), "test")


def test_root() -> rfc3161.TrustRoots:
    return roots_of(test_tsa().root_der)


test_root.__test__ = False


def judge(*rows: Dict[str, Any], roots: Optional[rfc3161.TrustRoots] = None,
          published: Optional[int] = PUBLISHED_MS, recomputed: Optional[str] = ENTRY_HEX,
          round_number: Optional[int] = None) -> anchors.BundleResult:
    bundle = parse_bundle({"bundleFormatVersion": 1,
                           "entry": {"seq": 1, "entryHash": ENTRY_HEX},
                           "anchors": list(rows)}, "test bundle")
    return verify_bundle(bundle, recomputed, "test bundle", published_at_ms=published,
                         trust=test_root() if roots is None else roots,
                         round_number=round_number)


def outcome(result: anchors.BundleResult, index: int = 0) -> Tuple[str, int]:
    return result.rfc3161[index].outcome, result.rfc3161[index].check


def classes(result: anchors.BundleResult) -> List[Kind]:
    return sorted({f.kind for f in result.findings if f.kind is not Kind.NOTE},
                  key=lambda kind: kind.value)


def messages(result: anchors.BundleResult, kind: Optional[Kind] = None) -> str:
    return "\n".join(f.message for f in result.findings if kind is None or f.kind is kind)


class _Checks(unittest.TestCase):
    def assertOutcome(self, result: anchors.BundleResult, expected: str, check: int,
                      index: int = 0) -> None:
        self.assertEqual(outcome(result, index), (expected, check), messages(result))
        counted = 1 if expected == rfc3161.CONFIRMED else 0
        self.assertEqual(result.confirmed_by_kind["rfc3161"], counted)
        # One class per outcome, and only that one.
        wanted = {
            rfc3161.CONFIRMED: [], rfc3161.UNTRUSTED: [], rfc3161.FAILED: [Kind.INTEGRITY],
            rfc3161.INCOMPLETE: [Kind.CAPABILITY], rfc3161.UNAVAILABLE: [Kind.AVAILABILITY],
        }.get(expected)
        if wanted is not None:
            self.assertEqual(classes(result), wanted, messages(result))


class TestTheHonestTokenIsTheControl(_Checks):
    """The positive control every negative below is a variation of."""

    def test_the_test_authority_s_token_is_confirmed_under_its_root(self):
        result = judge(row(token()))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)
        self.assertIn("an external confirmation (§10.3.1)", messages(result))
        self.assertIn("revocation was not checked (§10.3.6)", messages(result))

    def test_and_counted_only_as_rfc3161(self):
        result = judge(row(token()))
        self.assertEqual(result.confirmed_by_kind, {"rfc3161": 1, "opentimestamps": 0})
        self.assertEqual(result.confirmed_external, 1)


class TestCheck1TheRowsOwnFields(_Checks):
    def test_no_proof_is_availability(self):
        self.assertOutcome(judge(row(None)), rfc3161.UNAVAILABLE, 1)

    def test_a_proof_that_is_not_base64_is_integrity(self):
        self.assertOutcome(judge(row(None, proof_text="not base64!")), rfc3161.FAILED, 1)

    def test_a_chain_whose_sha256_is_not_its_bytes_fails_a_confirmed_row(self):
        chain = chain_json(test_tsa().tsa_der)
        chain["sha256"] = "00" * 32
        self.assertOutcome(judge(row(token(), chain=chain)), rfc3161.FAILED, 1)

    def test_a_malformed_revocation_answer_fails_a_confirmed_row(self):
        self.assertOutcome(judge(row(token(), revocation={"status": "fine"})), rfc3161.FAILED, 1)

    def test_a_revocation_answer_is_reported_and_decides_nothing(self):
        for status in ("good", "revoked", "unknown", "unavailable"):
            with self.subTest(status=status):
                result = judge(row(token(), revocation={"status": status, "response": None,
                                                        "source": None, "checkedAt": None,
                                                        "note": None}))
                self.assertOutcome(result, rfc3161.CONFIRMED, 0)
                self.assertIn("its response was not verified", messages(result))

    def test_a_null_revocation_is_never_read_as_not_revoked(self):
        text = messages(judge(row(token())))
        self.assertIn("no revocation answer was captured", text)
        self.assertNotIn("was not revoked", text.replace("'the certificate was not revoked'", ""))


class TestCheck2ATimeStampTokenThisSectionReads(_Checks):
    def assertMalformed(self, proof: bytes) -> None:
        self.assertOutcome(judge(row(proof)), rfc3161.FAILED, 2)

    def test_a_bare_tstinfo_is_not_a_token(self):
        self.assertMalformed(tstinfo())
        self.assertIn("A bare TSTInfo is not a token", messages(judge(row(tstinfo()))))

    def test_a_content_info_of_another_type(self):
        self.assertMalformed(token(content_info_type="2a864886f70d010701"))

    def test_trailing_bytes_after_the_token(self):
        self.assertMalformed(token(trailing=b"\x00"))

    def test_signed_data_of_another_version(self):
        self.assertMalformed(token(signed_data_version=1))

    def test_a_detached_token(self):
        self.assertMalformed(token(detached=True))

    def test_no_signer_and_two_signers(self):
        self.assertMalformed(token(signer_infos=0))
        self.assertMalformed(token(signer_infos=2))

    def test_signed_attributes_out_of_der_order(self):
        self.assertMalformed(self._reversed())

    def _reversed(self) -> bytes:
        """The three attributes signed in descending order of their encodings."""
        tsa = test_tsa()
        info = tstinfo()
        content_type = der_sequence(der_oid_dotted("1.2.840.113549.1.9.3"),
                                    der_set(der_oid_dotted("1.2.840.113549.1.9.16.1.4")))
        digest = der_sequence(der_oid_dotted("1.2.840.113549.1.9.4"),
                              der_set(der_octet_string(hashlib.sha256(info).digest())))
        ess = ess_attribute(tsa.tsa_der)
        ordered = sorted([content_type, digest, ess])
        return cms_token(info, tsa.tsa_key, tsa.root_name, tsa.tsa_serial,
                         [tsa.tsa_der, tsa.root_der], ess=list(reversed(ordered)),
                         content_type=None, message_digest=False, sort_attributes=False)

    def test_an_attribute_twice(self):
        tsa = test_tsa()
        self.assertMalformed(token(ess=[ess_attribute(tsa.tsa_der), ess_attribute(tsa.tsa_der)]))

    def test_no_content_type_or_another_one(self):
        self.assertMalformed(token(content_type=None))
        self.assertMalformed(token(content_type="1.2.840.113549.1.7.1"))

    def test_no_message_digest(self):
        self.assertMalformed(token(message_digest=False))

    def test_no_ess_attribute(self):
        self.assertMalformed(token(ess=[]))

    def test_unsigned_attributes_are_not_read(self):
        unsigned = der(0xA1, der_sequence(der_oid_dotted("1.2.3.4"), der_set(der_null())))
        self.assertOutcome(judge(row(token(unsigned_attributes=unsigned))), rfc3161.CONFIRMED, 0)

    def test_a_signing_time_attribute_is_permitted_and_not_read(self):
        tsa = test_tsa()
        signing_time = der_sequence(der_oid_dotted("1.2.840.113549.1.9.5"),
                                    der_set(der(0x17, b"991231235959Z")))
        result = judge(row(token(ess=[ess_attribute(tsa.tsa_der), signing_time])))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)

    def test_a_tstinfo_version_2_is_capability(self):
        self.assertOutcome(judge(row(token(tstinfo(version=2)))), rfc3161.INCOMPLETE, 2)

    def test_a_critical_tstinfo_extension_is_capability_and_a_non_critical_one_is_not_read(self):
        def extensions(critical: bool) -> bytes:
            return der(0xA1, der_sequence(
                der_oid_dotted("1.2.3.4"), *([der_boolean(True)] if critical else []),
                der_octet_string(b"\x05\x00")))
        self.assertOutcome(judge(row(token(tstinfo(tail=extensions(True))))),
                           rfc3161.INCOMPLETE, 2)
        self.assertOutcome(judge(row(token(tstinfo(tail=extensions(False))))),
                           rfc3161.CONFIRMED, 0)

    def test_the_optional_members_are_read_in_order_and_explicit_defaults_are_read(self):
        tail = der_boolean(False) + der_integer(7) + der(0xA0, der(0xA4, test_name("TSA")))
        self.assertOutcome(judge(row(token(tstinfo(tail=tail)))), rfc3161.CONFIRMED, 0)
        # Out of order: a nonce before ordering.
        self.assertMalformed(token(tstinfo(tail=der_integer(7) + der_boolean(True))))

    def test_accuracy_millis_and_micros_hold_rfc_3161_s_ranges(self):
        def raw(*members: bytes) -> bytes:
            return der_sequence(*members)
        for label, accuracy in (
            ("millis 0", raw(der_integer(1), der(0x80, b"\x00"))),
            ("millis 1000", raw(der(0x80, b"\x03\xe8"))),
            ("micros 0", raw(der(0x81, b"\x00"))),
            ("micros 1000", raw(der(0x81, b"\x03\xe8"))),
            ("seconds negative", raw(der(0x02, b"\xff"))),
            ("micros before millis", raw(der(0x81, b"\x01"), der(0x80, b"\x01"))),
        ):
            with self.subTest(accuracy=label):
                self.assertMalformed(token(tstinfo(accuracy=accuracy)))
        for label, accuracy in (("millis 999", accuracy_der(millis=999)),
                                ("micros 1", accuracy_der(micros=1)),
                                ("empty", der_sequence())):
            with self.subTest(accuracy=label):
                self.assertOutcome(judge(row(token(tstinfo(accuracy=accuracy)))),
                                   rfc3161.CONFIRMED, 0)

    def test_gen_time_is_der_generalized_time(self):
        for text in ("20261014000500.250Z", "20261014000500.Z", "20261014000500,25Z",
                     "20261014000500.25", "20261014000500.25+0000", "20261014240000Z",
                     "20261032000500Z", "2026101400050Z", "20261014000560Z"):
            with self.subTest(genTime=text):
                self.assertMalformed(token(tstinfo(gen_time=text)))

    def test_der_and_not_ber(self):
        good = token()
        # The outer SEQUENCE's length, in a long form one byte too long.
        length = len(good) - 4
        self.assertEqual(good[:2], b"\x30\x82")
        padded = b"\x30\x83\x00" + good[2:4] + good[4:]
        self.assertEqual(int.from_bytes(padded[2:5], "big"), length)
        self.assertMalformed(padded)
        indefinite = b"\x30\x80" + good[4:] + b"\x00\x00"
        self.assertMalformed(indefinite)


class TestCheck3TheImprintAndTheEntry(_Checks):
    def test_another_digest(self):
        self.assertOutcome(judge(row(token(tstinfo(b"\x00" * 31 + b"\x01")))), rfc3161.FAILED, 3)

    def test_an_attested_hash_that_is_not_the_entry(self):
        result = judge(row(token(tstinfo(b"\x00" * 32)), attested="00" * 32))
        self.assertOutcome(result, rfc3161.FAILED, 3)

    def test_an_imprint_of_another_algorithm_or_with_parameters(self):
        sha512 = der_sequence(der_oid_dotted("2.16.840.1.101.3.4.2.3"), der_null())
        self.assertOutcome(judge(row(token(tstinfo(hashlib.sha512(b"x").digest(),
                                                   hash_algorithm=sha512)))),
                           rfc3161.FAILED, 3)
        odd = der_sequence(der_oid_dotted(SHA256), der_integer(0))
        self.assertOutcome(judge(row(token(tstinfo(hash_algorithm=odd)))), rfc3161.FAILED, 3)
        absent = der_sequence(der_oid_dotted(SHA256))
        self.assertOutcome(judge(row(token(tstinfo(hash_algorithm=absent)))),
                           rfc3161.CONFIRMED, 0)

    def test_confirm_compares_the_attested_hash_with_the_entry_itself(self):
        """§10.3.3 step 3 is confirm()'s own, whatever its caller compared first."""
        confirmation = rfc3161.confirm(
            proof_b64=base64.b64encode(token(tstinfo(b"\x00" * 32))).decode("ascii"),
            attested_hash="00" * 32, target_hash=ENTRY_HEX, recomputed=True,
            confirmed_at=CONFIRMED_AT, published_at_ms=PUBLISHED_MS, chain_der=None,
            roots=test_root(), where="direct",
        )
        self.assertEqual((confirmation.outcome, confirmation.check), (rfc3161.FAILED, 3))

    def test_without_a_recomputed_entry_hash_it_says_whose_number_it_compared(self):
        result = judge(row(token()), recomputed=None)
        self.assertIn(anchors.NOT_RECOMPUTED_MARKER, messages(result))


class TestCheck4TheAlgorithms(_Checks):
    def test_sha1_is_capability(self):
        self.assertOutcome(judge(row(token(digest_oid="1.3.14.3.2.26"))), rfc3161.INCOMPLETE, 4)

    def test_rsassa_pss_and_ed25519_are_capability(self):
        for oid in ("1.2.840.113549.1.1.10", "1.3.101.112"):
            with self.subTest(oid=oid):
                self.assertOutcome(judge(row(token(signature_oid=oid))), rfc3161.INCOMPLETE, 4)

    def test_a_signature_algorithm_naming_another_hash_is_malformed(self):
        result = judge(row(token(signature_oid="1.2.840.113549.1.1.12")))  # sha384WithRSA
        self.assertOutcome(result, rfc3161.FAILED, 4)

    def test_parameters_the_table_does_not_give_are_capability(self):
        for knobs in (
            {"digest_parameters": der_integer(0)},
            {"signature_parameters": der_integer(0)},
            # RFC 5758 §3.2: ECDSA's parameters are absent; NULL is not ECDSA's.
            {"signature_oid": "1.2.840.10045.4.3.2"},
        ):
            with self.subTest(knobs=sorted(knobs)):
                self.assertOutcome(judge(row(token(**knobs))), rfc3161.INCOMPLETE, 4)

    def test_rsa_s_parameters_may_be_null_or_absent(self):
        for knobs in ({"digest_parameters": b""}, {"signature_parameters": b""}):
            with self.subTest(knobs=sorted(knobs)):
                self.assertOutcome(judge(row(token(**knobs))), rfc3161.CONFIRMED, 0)

    def test_rsa_encryption_and_sha256_with_rsa_are_both_rsassa_pkcs1_v1_5(self):
        result = judge(row(token(signature_oid="1.2.840.113549.1.1.11")))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)


class TestCheck5TheSignersCertificate(_Checks):
    def test_a_signer_certificate_nowhere_is_availability_never_a_pass(self):
        tsa = test_tsa()
        result = judge(row(token(certificates=[tsa.root_der])))
        self.assertOutcome(result, rfc3161.UNAVAILABLE, 5)
        self.assertIn("it is not a pass", messages(result, Kind.AVAILABILITY))

    def test_in_the_bundle_s_chain_or_among_the_roots_it_is_found(self):
        tsa = test_tsa()
        result = judge(row(token(certificates=[]), chain=chain_json(tsa.tsa_der)))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)
        # A reader who trusts the authority's own certificate supplies it.
        result = judge(row(token(certificates=[])), roots=roots_of(tsa.tsa_der))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)

    def test_by_subject_key_identifier(self):
        tsa = test_tsa()
        identifier = hashlib.sha1(b"the test TSA").digest()
        cert = make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key, test_name("SKI TSA"),
                                90, False, subject_key_identifier=identifier)
        proof = token(sid_key_identifier=identifier, certificates=[cert],
                      ess=[ess_attribute(cert)])
        self.assertOutcome(judge(row(proof)), rfc3161.CONFIRMED, 0)
        proof = token(sid_key_identifier=b"\x01" * 20, certificates=[cert],
                      ess=[ess_attribute(cert)])
        self.assertOutcome(judge(row(proof)), rfc3161.UNAVAILABLE, 5)

    def test_a_key_of_the_other_kind_is_malformed(self):
        # ecdsa-with-SHA256, parameters absent, and an RSA signer.
        result = judge(row(token(signature_oid="1.2.840.10045.4.3.2", signature_parameters=b"")))
        self.assertOutcome(result, rfc3161.FAILED, 5)

    def test_a_key_the_table_does_not_define_is_capability(self):
        tsa = test_tsa()
        for label, key in (("1024 bits", test_key("small", 1024)),):
            with self.subTest(key=label):
                cert = make_certificate(tsa.root_key, tsa.root_name, key, test_name("Small TSA"),
                                        91, False)
                proof = token(key=key, serial=91, certificates=[cert], ess=[ess_attribute(cert)])
                self.assertOutcome(judge(row(proof)), rfc3161.INCOMPLETE, 5)

    def test_an_unreadable_certificate_is_reported_and_is_not_a_candidate(self):
        tsa = test_tsa()
        result = judge(row(token(certificates=[tsa.tsa_der, der_sequence(der_integer(1))])))
        self.assertOutcome(result, rfc3161.CONFIRMED, 0)
        self.assertIn("could not be read as X.509 certificates", messages(result, Kind.NOTE))

    def test_two_certificates_the_sid_names_are_told_apart_by_the_ess_attribute(self):
        tsa = test_tsa()
        twin = make_certificate(tsa.root_key, tsa.root_name, test_key("twin"), tsa.tsa_name,
                                tsa.tsa_serial, False)
        both = [twin, tsa.tsa_der, tsa.root_der]
        self.assertOutcome(judge(row(token(certificates=both))), rfc3161.CONFIRMED, 0)
        self.assertOutcome(judge(row(token(certificates=both,
                                           ess=[ess_attribute(tsa.root_der)]))),
                           rfc3161.FAILED, 8)


class TestCheck6TheSignature(_Checks):
    def test_a_signature_by_another_key(self):
        proof = token(key=test_key("not the authority"))
        self.assertOutcome(judge(row(proof)), rfc3161.FAILED, 6)

    def test_a_signature_altered_or_of_the_wrong_length(self):
        tsa = test_tsa()
        good = tsa.tsa_key
        size = good.size
        for label, value in (("zeroed", b"\x00" * size), ("short", b"\x01" * (size - 1)),
                             ("modulus", good.n.to_bytes(size, "big"))):
            with self.subTest(signature=label):
                self.assertOutcome(judge(row(token(signature=value))), rfc3161.FAILED, 6)

    def test_nothing_after_a_bad_signature_is_asked(self):
        result = judge(row(token(key=test_key("not the authority")), confirmed_at=None))
        self.assertOutcome(result, rfc3161.FAILED, 6)
        self.assertNotIn("check 10", messages(result))


class TestCheck7TheContent(_Checks):
    def test_a_message_digest_that_is_not_the_tstinfo_s(self):
        self.assertOutcome(judge(row(token(message_digest=b"\x00" * 32))), rfc3161.FAILED, 7)


class TestCheck8TheBinding(_Checks):
    def test_an_ess_attribute_naming_another_certificate(self):
        tsa = test_tsa()
        self.assertOutcome(judge(row(token(ess=[ess_attribute(tsa.root_der)]))),
                           rfc3161.FAILED, 8)

    def test_ess_v1_is_sha1_and_binds(self):
        tsa = test_tsa()
        self.assertOutcome(judge(row(token(ess=[ess_attribute(tsa.tsa_der, 1)]))),
                           rfc3161.CONFIRMED, 0)
        self.assertOutcome(judge(row(token(ess=[ess_attribute(tsa.root_der, 1)]))),
                           rfc3161.FAILED, 8)

    def test_both_present_both_must_bind(self):
        tsa = test_tsa()
        proof = token(ess=[ess_attribute(tsa.tsa_der, 2), ess_attribute(tsa.root_der, 1)])
        self.assertOutcome(judge(row(proof)), rfc3161.FAILED, 8)

    def test_only_the_first_identifier_of_an_attribute_is_asked(self):
        """§10.3.4: step 5 chooses a signer by it, step 8 binds by it, and later ones are not read."""
        tsa = test_tsa()
        twin = make_certificate(tsa.root_key, tsa.root_name, test_key("twin"), tsa.tsa_name,
                                tsa.tsa_serial, False)

        def naming(*certificates):
            return der_sequence(der_oid_dotted(ESS_V2), der_set(der_sequence(der_sequence(
                *[der_sequence(der_octet_string(hashlib.sha256(c).digest())) for c in certificates]))))

        self.assertEqual(naming(twin), ess_attribute(twin))
        for words, held, other, check in (
            ("one certificate matches, and step 8 binds it", [tsa.tsa_der], tsa.root_der, 8),
            ("two match: step 5 takes the other, whose key did not sign", [twin, tsa.tsa_der], twin, 6),
        ):
            with self.subTest(words):
                held = held + [tsa.root_der]
                self.assertOutcome(judge(row(token(
                    certificates=held, ess=[naming(tsa.tsa_der, other)]))), rfc3161.CONFIRMED, 0)
                self.assertOutcome(judge(row(token(
                    certificates=held, ess=[naming(other, tsa.tsa_der)]))), rfc3161.FAILED, check)

    def test_an_issuer_serial_that_is_not_the_certificate_s(self):
        tsa = test_tsa()
        good = ess_attribute(tsa.tsa_der, issuer_serial=(tsa.root_name, tsa.tsa_serial))
        self.assertOutcome(judge(row(token(ess=[good]))), rfc3161.CONFIRMED, 0)
        bad = ess_attribute(tsa.tsa_der, issuer_serial=(tsa.root_name, tsa.tsa_serial + 1))
        self.assertOutcome(judge(row(token(ess=[bad]))), rfc3161.FAILED, 8)

    def test_ess_v2_names_its_hash_and_one_undefined_is_capability(self):
        tsa = test_tsa()
        sha384 = ess_attribute(tsa.tsa_der, cert_hash=hashlib.sha384(tsa.tsa_der).digest(),
                               hash_oid="2.16.840.1.101.3.4.2.2")
        self.assertOutcome(judge(row(token(ess=[sha384]))), rfc3161.CONFIRMED, 0)
        md5 = ess_attribute(tsa.tsa_der, cert_hash=hashlib.md5(tsa.tsa_der).digest(),
                            hash_oid="1.2.840.113549.2.5")
        self.assertOutcome(judge(row(token(ess=[md5]))), rfc3161.INCOMPLETE, 8)
        # SHA-256 named with parameters the table does not give is not SHA-256 as defined.
        odd = ess_attribute(tsa.tsa_der, hash_oid=SHA256, hash_parameters=der_integer(0))
        self.assertOutcome(judge(row(token(ess=[odd]))), rfc3161.INCOMPLETE, 8)
        null = ess_attribute(tsa.tsa_der, hash_oid=SHA256, hash_parameters=der_null())
        self.assertOutcome(judge(row(token(ess=[null]))), rfc3161.CONFIRMED, 0)

    def test_two_certificates_the_sid_names_and_an_ess_hash_it_does_not_define(self):
        tsa = test_tsa()
        twin = make_certificate(tsa.root_key, tsa.root_name, test_key("twin"), tsa.tsa_name,
                                tsa.tsa_serial, False)
        md5 = ess_attribute(tsa.tsa_der, cert_hash=hashlib.md5(tsa.tsa_der).digest(),
                            hash_oid="1.2.840.113549.2.5")
        result = judge(row(token(certificates=[twin, tsa.tsa_der], ess=[md5])))
        self.assertOutcome(result, rfc3161.INCOMPLETE, 8)


class TestCheck9TheSignerMayTimestamp(_Checks):
    def signer(self, serial: int, **knobs) -> bytes:
        tsa = test_tsa()
        cert = make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key,
                                test_name("TSA %d" % serial), serial, False, **knobs)
        return token(serial=serial, certificates=[cert], ess=[ess_attribute(cert)])

    def test_the_extended_key_usage(self):
        for label, knobs in (
            ("absent", {"eku": None}),
            ("not critical", {"eku_critical": False}),
            ("with serverAuth", {"eku": (OID_TIME_STAMPING, OID_SERVER_AUTH)}),
            ("serverAuth alone", {"eku": (OID_SERVER_AUTH,)}),
        ):
            with self.subTest(eku=label):
                self.assertOutcome(judge(row(self.signer(100, **knobs))), rfc3161.FAILED, 9)

    def test_the_key_usage(self):
        self.assertOutcome(judge(row(self.signer(101, key_usage=(5,)))), rfc3161.FAILED, 9)
        self.assertOutcome(judge(row(self.signer(102, key_usage=(1,)))), rfc3161.CONFIRMED, 0)

    def test_the_validity_at_gen_time(self):
        before = der(0x17, b"261014000501Z")  # a second after genTime
        after = der(0x17, b"261014000500Z")   # a quarter second before it
        self.assertOutcome(judge(row(self.signer(103, not_before=before))), rfc3161.FAILED, 9)
        self.assertOutcome(judge(row(self.signer(104, not_after=after))), rfc3161.FAILED, 9)
        exact = der(0x17, b"261014000500Z")
        self.assertOutcome(judge(row(self.signer(105, not_before=exact))), rfc3161.CONFIRMED, 0)

    def test_a_critical_extension_it_does_not_process_is_capability(self):
        policies = der_sequence(der_oid_dotted("2.5.29.32"), der_boolean(True),
                                der_octet_string(der_sequence(der_sequence(
                                    der_oid_dotted("2.5.29.32.0")))))
        self.assertOutcome(judge(row(self.signer(106, extra=(policies,)))),
                           rfc3161.INCOMPLETE, 9)


class TestCheck10ConfirmedAt(_Checks):
    def test_it_is_gen_time_truncated_to_the_millisecond(self):
        for gen_time, stated in (("20261014000500.25Z", 1791936300250),
                                 ("20261014000500.2509Z", 1791936300250),
                                 ("20261014000500.9999Z", 1791936300999),
                                 ("20261014000500Z", 1791936300000),
                                 ("20261014000500.000001Z", 1791936300000)):
            with self.subTest(genTime=gen_time):
                proof = token(tstinfo(gen_time=gen_time))
                self.assertOutcome(judge(row(proof, confirmed_at=stated)), rfc3161.CONFIRMED, 0)
                for wrong in (stated + 1, stated - 1):
                    self.assertOutcome(judge(row(proof, confirmed_at=wrong)), rfc3161.FAILED, 10)

    def test_null_or_another_type_is_integrity(self):
        for value in (None, "1791936300250", 1791936300250.0, True):
            with self.subTest(confirmedAt=value):
                self.assertOutcome(judge(row(token(), confirmed_at=value)), rfc3161.FAILED, 10)


class TestCheck11NotBeforeItsEntry(_Checks):
    def at(self, gen_time: str, accuracy: bytes, published: int) -> anchors.BundleResult:
        proof = token(tstinfo(gen_time=gen_time, accuracy=accuracy))
        instant = derlib.decode_generalized_time(
            derlib.read_exactly_one(der(0x18, gen_time.encode())), "genTime")
        return judge(row(proof, confirmed_at=int(instant * 1000 // 1)), published=published)

    def test_with_an_accuracy_g_plus_a_before_p_is_integrity_and_equality_is_not(self):
        self.assertOutcome(self.at("20261013235958.999Z", ONE_SECOND, PUBLISHED_MS),
                           rfc3161.FAILED, 11)
        self.assertOutcome(self.at("20261013235959Z", ONE_SECOND, PUBLISHED_MS),
                           rfc3161.CONFIRMED, 0)

    def test_without_one_g_plus_one_second_at_or_before_p_is_integrity(self):
        self.assertOutcome(self.at("20261013235959Z", b"", PUBLISHED_MS), rfc3161.FAILED, 11)
        self.assertOutcome(self.at("20261013235959.001Z", b"", PUBLISHED_MS),
                           rfc3161.CONFIRMED, 0)

    def test_an_honest_whole_second_token_in_its_entry_s_second_is_never_accused(self):
        self.assertOutcome(self.at("20261014000000Z", b"", PUBLISHED_MS + 999),
                           rfc3161.CONFIRMED, 0)

    def test_no_published_at_is_availability_and_the_checks_go_on(self):
        result = judge(row(token()), published=None)
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0))
        self.assertEqual(classes(result), [Kind.AVAILABILITY])
        self.assertIn("check 11: no entry publishedAt was available", messages(result))
        # And it is not the decider when a later check fails.
        result = judge(row(token(), confirmed_at=None), published=None)
        self.assertEqual(outcome(result), (rfc3161.FAILED, 10))


class TestCheck12TrustIsTheReadersAndOnlyTheReaders(_Checks):
    def test_no_root_supplied_counts_nothing_and_says_so(self):
        result = judge(row(token()), roots=rfc3161.TrustRoots())
        self.assertOutcome(result, rfc3161.UNTRUSTED, 12)
        text = messages(result, Kind.NOTE)
        self.assertIn("No trust root was supplied, so no RFC 3161 anchor can be counted", text)
        self.assertIn("this authority is not one you have told this verifier to trust", text)
        self.assertIn("self-issued certificate(s)", text)
        self.assertIn("are claims, not roots", text)

    def test_a_root_the_token_carries_is_not_a_root(self):
        tsa = test_tsa()
        self.assertIn(tsa.root_der, token())
        result = judge(row(token()), roots=roots_of(test_tsa_b().root))
        self.assertOutcome(result, rfc3161.UNTRUSTED, 12)

    def test_a_root_is_its_key_not_its_name(self):
        tsa = test_tsa()
        impostor = make_certificate(test_key("impostor root"), tsa.root_name,
                                    test_key("impostor root"), tsa.root_name, 1, True)
        self.assertOutcome(judge(row(token()), roots=roots_of(impostor)), rfc3161.UNTRUSTED, 12)

    def test_an_intermediate_must_be_a_ca_with_room_and_valid_at_gen_time(self):
        tsa = test_tsa()
        intermediate_key = test_key("intermediate")
        name = test_name("Test Intermediate")

        def through(**knobs) -> anchors.BundleResult:
            intermediate = make_certificate(tsa.root_key, tsa.root_name, intermediate_key, name,
                                            50, True, **knobs)
            signer = make_certificate(intermediate_key, name, tsa.tsa_key, test_name("TSA 51"),
                                      51, False)
            proof = token(issuer_name=name, serial=51, certificates=[signer, intermediate],
                          ess=[ess_attribute(signer)])
            return judge(row(proof))

        self.assertOutcome(through(), rfc3161.CONFIRMED, 0)
        self.assertOutcome(through(path_len=0), rfc3161.CONFIRMED, 0)
        self.assertOutcome(through(key_usage=(0,)), rfc3161.UNTRUSTED, 12)
        self.assertOutcome(through(not_after=der(0x17, b"261014000500Z")), rfc3161.UNTRUSTED, 12)
        policies = der_sequence(der_oid_dotted("2.5.29.32"), der_boolean(True),
                                der_octet_string(der_sequence(der_sequence(
                                    der_oid_dotted("2.5.29.32.0")))))
        self.assertOutcome(through(extra=(policies,)), rfc3161.INCOMPLETE, 12)

    def test_an_issuer_that_is_not_a_ca(self):
        tsa = test_tsa()
        key = test_key("not a CA")
        name = test_name("Not A CA")
        middle = make_certificate(tsa.root_key, tsa.root_name, key, name, 60, False)
        signer = make_certificate(key, name, tsa.tsa_key, test_name("TSA 61"), 61, False)
        proof = token(issuer_name=name, serial=61, certificates=[signer, middle],
                      ess=[ess_attribute(signer)])
        result = judge(row(proof))
        self.assertOutcome(result, rfc3161.UNTRUSTED, 12)
        self.assertIn("is not a certification authority", messages(result, Kind.NOTE))

    def test_a_path_len_constraint_is_held(self):
        tsa = test_tsa()
        keys = [test_key("path %d" % i) for i in range(2)]
        names = [test_name("Path %d" % i) for i in range(2)]
        upper = make_certificate(tsa.root_key, tsa.root_name, keys[0], names[0], 70, True,
                                 path_len=0)
        lower = make_certificate(keys[0], names[0], keys[1], names[1], 71, True)
        signer = make_certificate(keys[1], names[1], tsa.tsa_key, test_name("TSA 72"), 72, False)
        proof = token(issuer_name=names[1], serial=72, certificates=[signer, lower, upper],
                      ess=[ess_attribute(signer)])
        result = judge(row(proof))
        self.assertOutcome(result, rfc3161.UNTRUSTED, 12)
        self.assertIn("pathLenConstraint 0 is exceeded", messages(result, Kind.NOTE))

    def test_at_most_eight_certificates(self):
        tsa = test_tsa()

        def ladder(depth: int) -> bytes:
            keys = [test_key("ladder %d" % i) for i in range(depth)]
            names = [test_name("Ladder %d" % i) for i in range(depth)]
            certificates = []
            issuer_key, issuer_name = tsa.root_key, tsa.root_name
            for i in range(depth):
                certificates.append(make_certificate(issuer_key, issuer_name, keys[i], names[i],
                                                     200 + i, True))
                issuer_key, issuer_name = keys[i], names[i]
            signer = make_certificate(issuer_key, issuer_name, tsa.tsa_key, test_name("Deep TSA"),
                                      299, False)
            return token(issuer_name=issuer_name, serial=299,
                         certificates=[signer] + certificates[::-1], ess=[ess_attribute(signer)])

        # signer + six intermediates + the root: eight.
        self.assertOutcome(judge(row(ladder(6))), rfc3161.CONFIRMED, 0)
        self.assertOutcome(judge(row(ladder(7))), rfc3161.UNTRUSTED, 12)

    def test_the_root_s_own_validity_and_extensions_are_not_judged(self):
        tsa = test_tsa()
        expired_root = make_certificate(tsa.root_key, tsa.root_name, tsa.root_key, tsa.root_name,
                                        1, False, eku=None,
                                        not_after=der(0x17, b"010101000000Z"))
        self.assertOutcome(judge(row(token()), roots=roots_of(expired_root)), rfc3161.CONFIRMED, 0)

    def test_a_path_stopped_only_by_an_undefined_algorithm_is_capability(self):
        tsa = test_tsa()
        cert = bytearray(make_certificate(tsa.root_key, tsa.root_name, tsa.tsa_key,
                                          test_name("TSA 80"), 80, False))
        # sha256WithRSAEncryption (…01 01 0b) → sha1WithRSAEncryption (…01 01 05), in the
        # tbsCertificate and outside it: a certificate signed with an algorithm the
        # table does not define. Its signature no longer verifies either way.
        marker = bytes.fromhex("2a864886f70d01010b")
        self.assertEqual(bytes(cert).count(marker), 2)
        cert = bytes(cert).replace(marker, bytes.fromhex("2a864886f70d010105"))
        proof = token(serial=80, certificates=[cert], ess=[ess_attribute(cert)])
        self.assertOutcome(judge(row(proof)), rfc3161.INCOMPLETE, 12)

    def looped(self, count: int) -> anchors.BundleResult:
        """A signer under ``count`` certificates that share one name and one key,
        so each issues every other: the material that made a search without a
        memory factorial."""
        tsa = test_tsa()
        key = test_key("loop")
        name = test_name("Loop CA")
        loop = [make_certificate(key, name, key, name, 600 + i, True) for i in range(count)]
        signer = make_certificate(key, name, tsa.tsa_key, test_name("Looped TSA"), 599, False)
        proof = token(issuer_name=name, serial=599, certificates=[signer] + loop,
                      ess=[ess_attribute(signer)])
        return judge(row(proof))

    def test_certificates_that_all_issue_one_another_end_the_search(self):
        import time

        started = time.perf_counter()
        result = self.looped(16)
        self.assertLess(time.perf_counter() - started, 30)
        self.assertOutcome(result, rfc3161.UNTRUSTED, 12)

    def test_and_past_its_bound_the_search_stops_as_capability(self):
        result = self.looped(40)
        self.assertOutcome(result, rfc3161.INCOMPLETE, 12)
        self.assertIn("the search stopped after %d steps" % rfc3161.MAX_PATH_WORK,
                      messages(result, Kind.CAPABILITY))
        self.assertIn("one anchor's path search after %d steps" % rfc3161.MAX_PATH_WORK,
                      " ".join(IMPLEMENTATION_LIMITS))

    def test_only_the_trust_roots_supplied_are_ever_roots(self):
        """Nothing in rfc3161 consults the operating system's store: the module
        imports no ``ssl``, and a run with ``SSL_CERT_FILE`` naming root A
        still counts nothing when the reader supplied no root."""
        with open(rfc3161.__file__, "rb") as handle:
            source = handle.read().decode("utf-8")
        self.assertNotIn("import ssl", source)
        previous = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = root_paths(["A"])[0]
        try:
            report = verify_artifacts(load_from_directory(os.path.join(VECTORS, "t01-honest-tsa-a")))
        finally:
            if previous is None:
                del os.environ["SSL_CERT_FILE"]
            else:
                os.environ["SSL_CERT_FILE"] = previous
        self.assertEqual(report.counters[RFC3161_COUNTER], 0)


class _TsaB:
    def __init__(self) -> None:
        key = test_key("root B")
        name = test_name("Test Root B")
        self.root = make_certificate(key, name, key, name, 1, True)


_B: List[_TsaB] = []


def test_tsa_b() -> _TsaB:
    if not _B:
        _B.append(_TsaB())
    return _B[0]


test_tsa_b.__test__ = False


class TestRowsNotMarkedConfirmedAreReportedNeverJudged(_Checks):
    def test_a_failed_or_pending_row_s_bad_token_is_only_ever_notes(self):
        bad = token(key=test_key("not the authority"))
        for state in ("failed", "pending"):
            with self.subTest(state=state):
                result = judge(row(bad, state=state, confirmed_at=None))
                self.assertEqual(outcome(result), (rfc3161.NOT_ASKED, 6))
                self.assertEqual(classes(result), [])
                self.assertIn("reported, never judged (§10.3.1)", messages(result, Kind.NOTE))
                self.assertEqual(result.confirmed_by_kind["rfc3161"], 0)

    def test_a_good_token_on_a_pending_row_is_still_not_counted(self):
        result = judge(row(token(), state="pending", confirmed_at=None))
        self.assertEqual(outcome(result), (rfc3161.NOT_ASKED, 0))
        self.assertEqual(result.confirmed_by_kind["rfc3161"], 0)
        self.assertIn("would be an external confirmation", messages(result))

    def test_the_bundle_s_own_comparison_still_applies_to_every_row(self):
        result = judge(row(token(), state="failed", attested="00" * 32, confirmed_at=None))
        self.assertEqual(outcome(result), (rfc3161.NOT_ASKED, 3))
        self.assertEqual(classes(result), [Kind.INTEGRITY])


class TestNothingInARowMakesTheCheckRaise(unittest.TestCase):
    """confirm() returns an outcome for any bytes: a hostile row is a finding,
    never a crashed run. Single-byte changes and truncations of an RSA token
    from the test authority and of T01's ECDSA token, from a fixed seed."""

    def tokens(self) -> List[Tuple[bytes, rfc3161.TrustRoots, int]]:
        with open(os.path.join(VECTORS, "t01-honest-tsa-a", "anchors-1.json"), "rb") as handle:
            t01 = json.loads(handle.read().decode("utf-8"))["anchors"][0]
        return [
            (token(), test_root(), CONFIRMED_AT),
            (base64.b64decode(t01["proof"]), rfc3161.load_trust_roots(root_paths(["A"])),
             t01["confirmedAt"]),
        ]

    def outcome_of(self, proof: bytes, roots: rfc3161.TrustRoots, confirmed_at: int,
                   attested: str) -> str:
        return rfc3161.confirm(
            proof_b64=base64.b64encode(proof).decode("ascii"), attested_hash=attested,
            target_hash=attested, recomputed=True, confirmed_at=confirmed_at,
            published_at_ms=PUBLISHED_MS, chain_der=None, roots=roots, where="fuzz",
        ).outcome

    def test_every_change_gets_an_outcome(self):
        import random

        generator = random.Random(1313)
        for proof, roots, confirmed_at in self.tokens():
            attested = rfc3161.parse_token(proof).tstinfo.hashed_message.hex()
            self.assertEqual(self.outcome_of(proof, roots, confirmed_at, attested),
                             rfc3161.CONFIRMED)
            seen = set()
            for _ in range(250):
                position = generator.randrange(len(proof))
                changed = bytearray(proof)
                changed[position] = generator.randrange(256)
                outcome_ = self.outcome_of(bytes(changed), roots, confirmed_at, attested)
                self.assertIn(outcome_, rfc3161.OUTCOMES)
                seen.add(outcome_)
            for cut in range(0, len(proof), 29):
                self.assertIn(self.outcome_of(proof[:cut], roots, confirmed_at, attested),
                              (rfc3161.FAILED,))
            self.assertIn(rfc3161.FAILED, seen)


class TestRoundAnswers(unittest.TestCase):
    """§10.3.7, by its own arithmetic: strict, and never from an absent accuracy."""

    def confirmation(self, outcome_: str, gen: Fraction, accuracy: Optional[Fraction]):
        return rfc3161.Confirmation(outcome=outcome_, gen_time=gen, accuracy=accuracy)

    def test_the_four_answers(self):
        t = 1793235600000
        at = Fraction(t, 1000)
        cases = (
            (rfc3161.CONFIRMED, at - 2, Fraction(1), rfc3161.ROUND_ESTABLISHED),
            (rfc3161.CONFIRMED, at - 1, Fraction(1), rfc3161.ROUND_REACHES),
            (rfc3161.CONFIRMED, at - Fraction(1, 10 ** 6) - Fraction(999, 10 ** 6),
             Fraction(999, 10 ** 6), rfc3161.ROUND_ESTABLISHED),
            (rfc3161.CONFIRMED, at - 100, None, rfc3161.ROUND_NO_ACCURACY),
            (rfc3161.CONFIRMED, at - 100, Fraction(0), rfc3161.ROUND_ESTABLISHED),
            (rfc3161.UNTRUSTED, at - 100, Fraction(1), rfc3161.ROUND_NOT_CONFIRMED),
            (rfc3161.FAILED, at - 100, Fraction(1), rfc3161.ROUND_NOT_CONFIRMED),
        )
        for outcome_, gen, accuracy, answer in cases:
            with self.subTest(outcome=outcome_, gen=str(gen), accuracy=str(accuracy)):
                self.assertEqual(
                    rfc3161.round_answer(self.confirmation(outcome_, gen, accuracy), t), answer)

    def test_a_round_answer_is_reported_only_for_a_confirmed_row_and_is_never_a_finding(self):
        result = judge(row(token()), round_number=33477412)
        self.assertEqual(result.rfc3161[0].round_answer, rfc3161.ROUND_ESTABLISHED)
        self.assertEqual(classes(result), [])
        result = judge(row(token(), state="pending", confirmed_at=None), round_number=33477412)
        self.assertIsNone(result.rfc3161[0].round_answer)


# ---------------------------------------------------------------------------
# The primitives
# ---------------------------------------------------------------------------

#: RFC 6979 A.2.5 and A.2.6: the key, and the deterministic signature of the
#: message "sample". Checked against OpenSSL 3.0.13's ``dgst -verify`` when this
#: test was written, with a one-bit negative control that it refused.
RFC6979 = {
    "P-256": dict(
        curve=signatures.P256, hash="sha256",
        ux=0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
        uy=0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299,
        r=0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        s=0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
    ),
    "P-384": dict(
        curve=signatures.P384, hash="sha384",
        ux=0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
        uy=0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720,
        r=0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46,
        s=0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8,
    ),
}


def ecdsa_signature(r: int, s: int) -> bytes:
    return der_sequence(der_integer(r), der_integer(s))


class TestEcdsaIsSec1s(unittest.TestCase):
    def test_rfc_6979_s_answers_verify(self):
        for name, case in RFC6979.items():
            with self.subTest(curve=name):
                key = signatures.EcPublicKey(case["curve"], case["ux"], case["uy"])
                digest = hashlib.new(case["hash"], b"sample").digest()
                self.assertTrue(signatures.verify_ecdsa(key, digest,
                                                        ecdsa_signature(case["r"], case["s"])))

    def test_and_nothing_near_them_does(self):
        for name, case in RFC6979.items():
            curve = case["curve"]
            key = signatures.EcPublicKey(curve, case["ux"], case["uy"])
            digest = hashlib.new(case["hash"], b"sample").digest()
            r, s = case["r"], case["s"]
            for label, signature, message in (
                ("r + 1", ecdsa_signature(r + 1, s), digest),
                ("s ^ 1", ecdsa_signature(r, s ^ 1), digest),
                ("another message", ecdsa_signature(r, s), hashlib.new(case["hash"],
                                                                        b"samplf").digest()),
                ("r = 0", ecdsa_signature(0, s), digest),
                ("s = 0", ecdsa_signature(r, 0), digest),
                ("r = n", ecdsa_signature(curve.n, s), digest),
                ("s = n", ecdsa_signature(r, curve.n), digest),
                ("r + n", ecdsa_signature(r + curve.n, s), digest),
                ("not DER", ecdsa_signature(r, s) + b"\x00", digest),
            ):
                with self.subTest(curve=name, case=label):
                    self.assertFalse(signatures.verify_ecdsa(key, message, signature))

    def test_a_key_off_the_curve_is_refused(self):
        case = RFC6979["P-256"]
        key = signatures.EcPublicKey(case["curve"], case["ux"], case["uy"] + 1)
        digest = hashlib.sha256(b"sample").digest()
        self.assertFalse(signatures.verify_ecdsa(key, digest, ecdsa_signature(case["r"],
                                                                              case["s"])))
        size = case["curve"].byte_length
        point = b"\x04" + case["ux"].to_bytes(size, "big") + (case["uy"] + 1).to_bytes(size, "big")
        with self.assertRaises(ValueError):
            signatures.ec_point_from_bytes(case["curve"], point)
        with self.assertRaises(ValueError):
            signatures.ec_point_from_bytes(case["curve"], b"\x02" + point[1:1 + size])

    def test_a_mistyped_curve_constant_refuses_to_load(self):
        broken = signatures.Curve(**{**signatures.P256.__dict__, "gy": signatures.P256.gy + 2})
        with self.assertRaises(ImportError):
            signatures._self_check(broken, signatures.P256.p)


def _integer_cube_root(value: int) -> int:
    root = 1 << ((value.bit_length() + 2) // 3)
    while True:
        smaller = (2 * root + value // (root * root)) // 3
        if smaller >= root:
            break
        root = smaller
    while root ** 3 > value:
        root -= 1
    while (root + 1) ** 3 <= value:
        root += 1
    return root


def _prime_not_one_mod_three(label: str, bits: int) -> int:
    from tests.fixtures import _probable_prime

    seed = int.from_bytes(hashlib.sha512(label.encode()).digest() * (bits // 512 + 1),
                          "big") >> 0
    candidate = (seed % (1 << bits)) | (3 << (bits - 2)) | 1
    while not (candidate % 3 == 2 and _probable_prime(candidate)):
        candidate += 2
    return candidate


class TestRsaIsEncodeAndCompare(unittest.TestCase):
    """RFC 8017 §8.2.2: the encoded message rebuilt and compared whole, so
    Bleichenbacher's 2006 forgery against an exponent-3 key — a block that
    parses as PKCS#1 and carries garbage after the digest — is refused."""

    @classmethod
    def setUpClass(cls) -> None:
        p = _prime_not_one_mod_three("e3 p", 1024)
        q = _prime_not_one_mod_three("e3 q", 1024)
        cls.key = signatures.RsaPublicKey(p * q, 3)

    def lax_parse(self, block: bytes) -> Optional[bytes]:
        """How a lax verifier read the block: padding, then a DigestInfo it
        parsed, then the digest — and whatever followed, ignored."""
        if block[:2] != b"\x00\x01":
            return None
        end = block.index(b"\x00", 2)
        if set(block[2:end]) != {0xFF}:
            return None
        info = block[end + 1:]
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        if not info.startswith(prefix):
            return None
        return info[len(prefix):len(prefix) + 32]

    def test_the_key_is_one_the_table_defines(self):
        self.assertIsNone(signatures.rsa_key_problem(self.key))

    def test_the_forgery_fools_a_lax_parser_and_not_this_one(self):
        k = (self.key.n.bit_length() + 7) // 8
        digest = hashlib.sha256(b"a statement the key never signed").digest()
        head = (b"\x00\x01" + b"\xff" * 8 + b"\x00"
                + bytes.fromhex("3031300d060960864801650304020105000420") + digest)
        top = int.from_bytes(head + b"\xff" * (k - len(head)), "big")
        forged = _integer_cube_root(top)
        block = pow(forged, 3, self.key.n).to_bytes(k, "big")
        # The positive control: the lax reading accepts the forgery.
        self.assertEqual(self.lax_parse(block), digest)
        self.assertTrue(block.startswith(head))
        self.assertFalse(signatures.verify_rsa_pkcs1v15(self.key, "sha256", digest,
                                                        forged.to_bytes(k, "big")))

    def test_the_test_authority_s_signatures_verify_and_their_neighbours_do_not(self):
        tsa = test_tsa()
        key = signatures.RsaPublicKey(tsa.tsa_key.n, tsa.tsa_key.e)
        message = b"signed attributes"
        signature = tsa.tsa_key.sign_sha256(message)
        digest = hashlib.sha256(message).digest()
        self.assertTrue(signatures.verify_rsa_pkcs1v15(key, "sha256", digest, signature))
        flipped = bytes([signature[0] ^ 1]) + signature[1:]
        self.assertFalse(signatures.verify_rsa_pkcs1v15(key, "sha256", digest, flipped))
        self.assertFalse(signatures.verify_rsa_pkcs1v15(key, "sha384",
                                                        hashlib.sha384(message).digest(),
                                                        signature))
        self.assertFalse(signatures.verify_rsa_pkcs1v15(key, "sha256", digest, b"\x00" + signature))

    def test_a_digest_info_without_its_null_is_not_the_encoding(self):
        """RFC 8017 §9.2 note 1 allows a verifier to accept a DigestInfo with the
        NULL omitted; §10.3.4 step 6 does not, and the comparison is whole."""
        tsa = test_tsa()
        key = signatures.RsaPublicKey(tsa.tsa_key.n, tsa.tsa_key.e)
        digest = hashlib.sha256(b"m").digest()
        info = bytes.fromhex("302f300b0609608648016503040201" "0420") + digest
        block = b"\x00\x01" + b"\xff" * (tsa.tsa_key.size - len(info) - 3) + b"\x00" + info
        signature = pow(int.from_bytes(block, "big"), tsa.tsa_key.d, tsa.tsa_key.n).to_bytes(
            tsa.tsa_key.size, "big")
        self.assertFalse(signatures.verify_rsa_pkcs1v15(key, "sha256", digest, signature))

    def test_keys_the_table_does_not_define(self):
        for n, e in ((test_key("small", 1024).n, 65537), (test_tsa().tsa_key.n, 2),
                     (test_tsa().tsa_key.n, 1)):
            with self.subTest(bits=n.bit_length(), e=e):
                self.assertIsNotNone(signatures.rsa_key_problem(signatures.RsaPublicKey(n, e)))


class TestDerIsReadStrictly(unittest.TestCase):
    def bad(self, data: bytes) -> None:
        with self.assertRaises(derlib.DerError):
            derlib.read_exactly_one(data)

    def test_lengths(self):
        self.bad(b"\x04\x80\x00\x00")          # indefinite
        self.bad(b"\x04\x81\x01\x00")          # long form for a short length
        self.bad(b"\x04\x82\x00\x81" + b"\x00" * 0x81)  # a leading zero length byte
        self.bad(b"\x04\x02\x00")              # overruns
        self.bad(b"\x04\x01\x00\x00")          # trailing

    def test_tags_and_constructed_bits(self):
        self.bad(b"\x1f\x01\x00")              # a short tag in the long form
        self.bad(b"\x22\x01\x00")              # a constructed INTEGER
        self.bad(b"\x10\x00")                  # a primitive SEQUENCE

    def test_values(self):
        with self.assertRaises(derlib.DerError):
            derlib.decode_integer(derlib.read_exactly_one(b"\x02\x02\x00\x01"), "x")
        with self.assertRaises(derlib.DerError):
            derlib.decode_integer(derlib.read_exactly_one(b"\x02\x02\xff\x80"), "x")
        with self.assertRaises(derlib.DerError):
            derlib.decode_boolean(derlib.read_exactly_one(b"\x01\x01\x01"), "x")
        with self.assertRaises(derlib.DerError):
            derlib.decode_bit_string(derlib.read_exactly_one(b"\x03\x02\x01\x01"), "x")
        self.assertEqual(derlib.decode_integer(derlib.read_exactly_one(b"\x02\x02\x00\x80"), "x"),
                         128)

    def test_object_identifiers(self):
        self.assertEqual(derlib.decode_oid(bytes.fromhex("883703")), "2.999.3")
        self.assertEqual(derlib.decode_oid(bytes.fromhex("608648016503040201")), SHA256)
        with self.assertRaises(derlib.DerError):
            derlib.decode_oid(bytes.fromhex("2a8086"))   # an arc padded with 0x80
        with self.assertRaises(derlib.DerError):
            derlib.decode_oid(bytes.fromhex("2a86"))     # an arc that never ends

    def test_generalized_time_is_kept_exactly(self):
        value = derlib.read_exactly_one(der(0x18, b"20261029005959.999999Z"))
        self.assertEqual(derlib.decode_generalized_time(value, "t"),
                         Fraction(1793235599) + Fraction(999999, 10 ** 6))


# ---------------------------------------------------------------------------
# The trust root's one door: --tsa-root
# ---------------------------------------------------------------------------


class TestTrustRootsComeFromTheReaderOnly(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def write(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def pem(self, *certificates: bytes) -> bytes:
        out = b""
        for certificate in certificates:
            body = base64.encodebytes(certificate).replace(b"\n", b"")
            lines = [body[i:i + 64] for i in range(0, len(body), 64)]
            out += b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(lines) + b"\n-----END CERTIFICATE-----\n"
        return out

    def test_a_pem_bundle_a_der_file_and_duplicates(self):
        tsa = test_tsa()
        bundle = self.write("bundle.pem", self.pem(tsa.root_der, test_tsa_b().root))
        single = self.write("root.der", tsa.root_der)
        roots = rfc3161.load_trust_roots([bundle, single])
        self.assertEqual([c.der for c in roots.certificates], [tsa.root_der, test_tsa_b().root])
        self.assertEqual(roots.sources, [bundle, bundle])

    def test_anything_else_is_a_usage_error_before_anything_is_read(self):
        # A PEM block of another kind, its marker assembled here so that no
        # scanner reads this file as holding a key: it holds four letters.
        other = b"PRIVATE" + b" KEY"
        for name, data in (("garbage.der", b"not a certificate"),
                           ("key.pem", b"-----BEGIN %s-----\nAAAA\n-----END %s-----\n" % (other, other)),
                           ("broken.pem", b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"),
                           ("unterminated.pem", b"-----BEGIN CERTIFICATE-----\nAAAA\n")):
            with self.subTest(file=name):
                with self.assertRaises(UsageError):
                    rfc3161.load_trust_roots([self.write(name, data)])
        with self.assertRaises(UsageError):
            rfc3161.load_trust_roots([os.path.join(self.tmp, "absent.pem")])

    def test_the_command_line_refuses_a_bad_root_as_usage(self):
        directory = os.path.join(VECTORS, "t01-honest-tsa-a")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["--dir", directory, "--tsa-root", self.write("bad.pem", b"nope")])
        self.assertEqual(code, EXIT_CODES[Verdict.USAGE])
        self.assertIn("--tsa-root", out.getvalue())

    def test_the_command_line_names_the_roots_it_was_given_and_counts_per_kind(self):
        directory = os.path.join(VECTORS, "t01-honest-tsa-a")
        root = root_paths(["A"])[0]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["--dir", directory, "--tsa-root", root])
        text = out.getvalue()
        self.assertEqual(code, 0)
        # The report wraps, and breaks a path longer than a line: compared with the
        # white space out of both.
        self.assertIn(
            "".join(("RFC 3161 trust root (--tsa-root %s)" % root).split()), "".join(unwrapped(text).split())
        )
        self.assertIn(MANIFEST["roots"]["A"]["certificateSha256"], text)
        self.assertIn("anchors confirmed: rfc3161 (§10.3): 1", text)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main(["--dir", directory])
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("RFC 3161 trust roots: none supplied (--tsa-root)", text)
        self.assertIn("anchors confirmed: rfc3161 (§10.3): 0", text)
        self.assertIn("rfc3161 anchors untrusted: no supplied root reaches them: 1", text)

    def test_a_root_file_inside_the_artifact_directory_is_not_a_root(self):
        directory = os.path.join(self.tmp, "artifacts")
        shutil.copytree(os.path.join(VECTORS, "t01-honest-tsa-a"), directory)
        shutil.copy(root_paths(["A"])[0], os.path.join(directory, "root-a.pem"))
        report = verify_artifacts(load_from_directory(directory))
        self.assertEqual(report.counters[RFC3161_COUNTER], 0)


# ---------------------------------------------------------------------------
# The dev chain: FreeTSA's two rows
# ---------------------------------------------------------------------------

#: The self-issued certificate FreeTSA's two dev-chain tokens carry, by its
#: SHA-256. The test hands it to the verifier the way a reader who held
#: FreeTSA's root would; the verifier never takes it from the token itself.
FREETSA_ROOT_SHA256 = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"


class TestTheDevChainsFreeTsaRows(unittest.TestCase):
    def freetsa_root(self) -> bytes:
        with open(os.path.join(DEV_CHAIN, "anchors-1.json"), "rb") as handle:
            bundle = json.loads(handle.read().decode("utf-8"))
        (anchor,) = [a for a in bundle["anchors"] if a["kind"] == "rfc3161"]
        token_ = rfc3161.parse_token(base64.b64decode(anchor["proof"]))
        (root,) = [c for c in token_.certificates
                   if hashlib.sha256(c).hexdigest() == FREETSA_ROOT_SHA256]
        return root

    def test_without_a_root_they_are_untrusted_and_the_chain_still_verifies(self):
        report = verify_artifacts(load_from_directory(DEV_CHAIN))
        self.assertEqual(report.verdict(), Verdict.VERIFIED)
        self.assertEqual(report.counters[RFC3161_COUNTER], 0)
        self.assertEqual(report.counters["rfc3161 anchors untrusted: no supplied root reaches them"],
                         2)
        self.assertIs(report.conformance["C14"].status, Status.CHECKED)

    def test_under_freetsa_s_root_both_are_confirmed_p384_and_sha512_included(self):
        roots = rfc3161.trust_roots_from_der([self.freetsa_root()], "FreeTSA root (test)")
        report = verify_artifacts(load_from_directory(DEV_CHAIN), tsa_roots=roots)
        self.assertEqual(report.verdict(), Verdict.VERIFIED)
        self.assertEqual(report.counters[RFC3161_COUNTER], 2)

    def test_under_the_vectors_roots_they_are_untrusted(self):
        roots = rfc3161.load_trust_roots(root_paths(["A", "B", "A-impostor"]))
        report = verify_artifacts(load_from_directory(DEV_CHAIN), tsa_roots=roots)
        self.assertEqual(report.counters[RFC3161_COUNTER], 0)


# ---------------------------------------------------------------------------
# The SPEC's own text
# ---------------------------------------------------------------------------


class TestTheSpecSaysWhatTheVerifierDoes(unittest.TestCase):
    def test_the_version_is_the_current_one_everywhere_it_is_stated(self):
        # 1.14 (the sealed close) moved it past 1.13, 1.15
        # (OpenTimestamps confirmation) past 1.14, 1.16 (the
        # paged entries walk) past 1.15, 1.17 (issuance episodes) past 1.16, and
        # 1.18 (the nonce-bearing issuance) past 1.17, and
        # 1.19 (the privacy-cohorted listing) past 1.18, and
        # 1.20 (the draw reschedule) past 1.19, and
        # 1.21 (the Unicode form of hashed text) past 1.20.
        # And 1.22 (card metadata formatVersion 2) past 1.21.
        # And 1.23 (the capped supply, entry format 6) past 1.22.
        # And 1.24 (a draw's ranking and entrant inclusion) past 1.23.
        # And 1.25 (an unimplemented leaf format, an RSA exponent's limit) past 1.24.
        # And 1.26 (a leaf set's envelope, the work of a run) past 1.25.
        # And 1.27 (what one RFC 3161 anchor may hold) past 1.26.
        # And 1.28 (what one document and one proof may hold) past 1.27.
        # And 1.29 (how deeply one document may nest) past 1.28.
        # And 1.30 (what a public entry identifier is made from) past 1.29.
        # And 1.31 (the form a publisher issues every hashed string in) past 1.30.
        # And 1.32 (pack_commitments, byte 10) past 1.31.
        # And 1.33 (a short report) past 1.32, 1.34 (the pull rates) past that,
        # 1.36 (short answers) past that, and 1.37 (a close that states no count) past that.
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("**Version:** 1.37.", _spec())

    def test_section_10_3_1_s_table_has_twelve_checks_in_order(self):
        table = section("#### 10.3.1 What a confirmation is", "#### 10.3.2 ")
        numbers = re.findall(r"^\| (\d+) \|", table, re.M)
        self.assertEqual(numbers, [str(n) for n in range(1, 13)])

    def test_the_module_docstring_s_check_list_is_the_table_s(self):
        doc = rfc3161.__doc__
        self.assertEqual(re.findall(r"^    (\d+) ", doc, re.M), [str(n) for n in range(1, 13)])

    def test_C14_is_a_conformance_item_and_section_12_names_fourteen(self):
        # Fifteen since 1.20, whose C15 is a reschedule's references, and seventeen
        # since 1.23, whose C16 and C17 are the supply scan and supply evidence, and
        # nineteen since 1.24, whose C18 and C19 are a draw's ranking and entrant inclusion, and
        # twenty since 1.34, whose C20 is the pull rates.
        self.assertIn("C14", CONFORMANCE_ITEMS)
        self.assertEqual(len(CONFORMANCE_ITEMS), 20)
        twelve = section("## 12. Conformance", "## 13. ")
        self.assertIn("| **C14** |", twelve)
        self.assertIn("twenty MUSTs", twelve)   # fifteen until SPEC 1.23 added C16 and C17; seventeen until 1.24 added C18 and C19; nineteen until 1.34 added C20

    def test_the_words_section_10_3_6_prescribes_are_the_ones_the_verifier_uses(self):
        prose = " ".join(section("#### 10.3.6 Trust", "#### 10.3.7 ").split())
        for phrase in ("this authority is not one you have told this verifier to trust",
                       "no trust root was supplied, so no RFC 3161 anchor can be counted",
                       "no revocation answer was captured"):
            self.assertIn(phrase, prose)
        untrusted = messages(judge(row(token()), roots=rfc3161.TrustRoots())).lower()
        self.assertIn("this authority is not one you have told this verifier to trust", untrusted)
        self.assertIn("no trust root was supplied, so no rfc 3161 anchor can be counted", untrusted)
        self.assertIn("no revocation answer was captured", untrusted)

    def test_no_capability_or_availability_outcome_is_worded_as_a_forgery(self):
        for proof, roots in ((token(digest_oid="1.3.14.3.2.26"), None),
                             (token(certificates=[test_tsa().root_der]), None)):
            text = messages(judge(row(proof), roots=roots)).lower()
            self.assertNotIn("forg", text)
            self.assertNotIn("tamper", text)

    def test_section_13_18_says_where_the_platform_witness_stands(self):
        self.assertFalse("PLATFORM-WITNESS-PENDING" in section_13_18(),
                         "§13.18 still carries its placeholder for the publisher's witness")


if __name__ == "__main__":
    unittest.main()
