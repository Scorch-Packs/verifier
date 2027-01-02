"""SPEC 1.15 §10.4.1 — what an OpenTimestamps anchor may be counted as.

Until 1.15 a ``confirmed`` ``opentimestamps`` row was counted once its ``.ots``
header named SHA-256 and declared the right digest. The attestations the proof
carried played no part, so a pending-only proof, a proof whose only attestation
was a tag nobody recognises, and a Bitcoin attestation naming a block at height
2^62 were each counted as one more external confirmation, under a counter whose
own name said no blockchain had been queried.

The first half holds the verifier to §13.20's seven vectors, whose proof bytes
are read out of SPEC.md and rebuilt here from §10.4's grammar as a positive
control. The second holds ``verify_bundle`` to §10.4.1's table one outcome at a
time, the cases named A to G among them. The third holds
the report — counters, C7, the limits — to saying one thing, never a count and
the sentence that withdraws it. The last pins the prose.

Every test that asserts a count of 0 is a test the 1.14 rule fails: it counted
every one of these rows that said ``confirmed``.
"""

from __future__ import annotations

import base64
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
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.fixtures import (  # noqa: E402
    OTS_MAGIC,
    anchor_bundle,
    build_chain,
    ots_pending,
    test_tsa,
    varbytes,
    varuint,
)
from tests.test_spec_1_13_rfc3161 import FREETSA_ROOT_SHA256  # noqa: E402
from verifier import anchors, rfc3161  # noqa: E402
from verifier.__main__ import verify_artifacts  # noqa: E402
from verifier.anchors import (  # noqa: E402
    OTS_CONTRADICTION,
    OTS_FAILED,
    OTS_INCOMPLETE,
    OTS_OUTCOMES,
    OTS_PENDING,
    OTS_UNAVAILABLE,
    OTS_UNVERIFIED,
    parse_bundle,
    verify_bundle,
)
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.report import IMPLEMENTATION_LIMITS, LIMITS, SPEC_VERSION, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEV_CHAIN = os.path.join(ROOT, "fixtures", "dev-chain")

OTS_COUNTER = "anchors confirmed: opentimestamps (§10.4.1)"
RFC3161_COUNTER = "anchors confirmed: rfc3161 (§10.3)"
UNVERIFIED_COUNTER = (
    "opentimestamps anchors unverified: a Bitcoin attestation read from the file, no block checked"
)
PENDING_COUNTER = "opentimestamps anchors pending: no Bitcoin attestation yet"
CONTRADICTION_COUNTER = (
    "opentimestamps anchors in contradiction: marked confirmed, no Bitcoin attestation"
)
#: 1.14's counter, whose name withdrew its own count. It must not come back.
OLD_COUNTER = "anchors confirmed: opentimestamps (§10.4, no blockchain queried)"

#: Entry 1's hash, which the dev chain's `anchors-1.json` attests to.
ENTRY_1 = "1859e8ce712a485e9bf627dce2519e3d0dbf1f423d573450f7ffe35af6507005"

TAG_PENDING = "83dfe30d2ef90c8e"
TAG_BITCOIN = "0588960d73d71901"
TAG_LITECOIN = "06869a0d73d71b45"
CALENDAR = b"https://alice.btc.calendar.opentimestamps.org"


def _spec() -> str:
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        return handle.read()


def section(heading: str, end: Optional[str] = None) -> str:
    text = _spec().split(heading, 1)[1]
    return text.split(end, 1)[0] if end else text


def section_13_20() -> str:
    return section("### 13.20 OpenTimestamps confirmation (1.15)")


def section_10_4_1() -> str:
    return section("#### 10.4.1 What a confirmation is (1.15)", "\n---\n")


# ---------------------------------------------------------------------------
# Proofs, from §10.4's grammar
# ---------------------------------------------------------------------------


def _attestation(tag_hex: str, payload: bytes) -> bytes:
    return b"\x00" + bytes.fromhex(tag_hex) + varbytes(payload)


def _ots(timestamp: bytes, digest_hex: str = ENTRY_1) -> bytes:
    return OTS_MAGIC + varuint(1) + b"\x08" + bytes.fromhex(digest_hex) + timestamp


PENDING_ONLY = _attestation(TAG_PENDING, varbytes(CALENDAR))


def _bitcoin(height: int) -> bytes:
    return _attestation(TAG_BITCOIN, varuint(height))


#: §13.20's proofs as this file builds them — the control on the bytes the SPEC prints.
BUILT = {
    "O02": _ots(PENDING_ONLY),
    "O03": _ots(_attestation("1122334455667788", b"\x01\x02\x03")),
    "O05": _ots(_bitcoin(2 ** 62)),
    "O06": _ots(b"\xff" + PENDING_ONLY + b"\x99"),
    "O07": _ots(_attestation(TAG_LITECOIN, varuint(2000000))),
}


def spec_proofs() -> Dict[str, bytes]:
    """Every proof §13.20 prints, checked against the length and SHA-256 it states."""
    found = {}
    pattern = re.compile(
        r"\*\*(O\d\d)'s proof\*\*, (\d+) bytes, SHA-256 `([0-9a-f]{64})`:\n\n```\n([0-9a-f\n]+)```"
    )
    for name, length, digest, hex_lines in pattern.findall(section_13_20()):
        data = bytes.fromhex(hex_lines.replace("\n", ""))
        assert len(data) == int(length), (name, len(data), length)
        assert hashlib.sha256(data).hexdigest() == digest, name
        found[name] = data
    return found


#: §13.20's table: vector -> (proof, state). None keeps the dev chain's row.
VECTORS = {
    "O01": (None, None),
    "O02": ("O02", "confirmed"),
    "O03": ("O03", "confirmed"),
    "O04": ("O02", "pending"),
    "O05": ("O05", "confirmed"),
    "O06": ("O06", "confirmed"),
    "O07": ("O07", "confirmed"),
}

#: What §13.20's table says each reaches, transcribed here by hand from the prose.
EXPECT = {
    "O01": (OTS_UNVERIFIED, Verdict.VERIFIED),
    "O02": (OTS_CONTRADICTION, Verdict.VERIFIED),
    "O03": (OTS_CONTRADICTION, Verdict.VERIFIED),
    "O04": (OTS_PENDING, Verdict.VERIFIED),
    "O05": (OTS_UNVERIFIED, Verdict.VERIFIED),
    "O06": (OTS_INCOMPLETE, Verdict.INCOMPLETE),
    "O07": (OTS_CONTRADICTION, Verdict.VERIFIED),
}


def freetsa_roots() -> rfc3161.TrustRoots:
    with open(os.path.join(DEV_CHAIN, "anchors-1.json"), "rb") as handle:
        bundle = json.loads(handle.read().decode("utf-8"))
    (anchor,) = [a for a in bundle["anchors"] if a["kind"] == "rfc3161"]
    token = rfc3161.parse_token(base64.b64decode(anchor["proof"]))
    (root,) = [c for c in token.certificates if hashlib.sha256(c).hexdigest() == FREETSA_ROOT_SHA256]
    return rfc3161.trust_roots_from_der([root], "FreeTSA root (test)")


class VectorDirectory:
    """A copy of the dev chain with entry 1's opentimestamps row replaced."""

    def __init__(self, proof: Optional[bytes], state: Optional[str]) -> None:
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "vector")
        shutil.copytree(DEV_CHAIN, self.path)
        if proof is None:
            return
        bundle_path = os.path.join(self.path, "anchors-1.json")
        with open(bundle_path, "rb") as handle:
            bundle = json.loads(handle.read().decode("utf-8"))
        (row,) = [a for a in bundle["anchors"] if a["kind"] == "opentimestamps"]
        row["proof"] = base64.b64encode(proof).decode("ascii")
        row["state"] = state
        if state != "confirmed":
            row["confirmedAt"] = None
        with open(bundle_path, "wb") as handle:
            handle.write(json.dumps(bundle, indent=2).encode("utf-8"))

    def close(self) -> None:
        shutil.rmtree(self.tmp)


def _ots_rows(report) -> List:
    return [f for f in report.findings if "opentimestamps" in f.where]


# ---------------------------------------------------------------------------
# §13.20
# ---------------------------------------------------------------------------


class TestSection13_20Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proofs = spec_proofs()
        cls.runs = {}
        for name, (proof_name, state) in VECTORS.items():
            for roots_name, roots in (("none", None), ("freetsa", freetsa_roots())):
                directory = VectorDirectory(
                    cls.proofs[proof_name] if proof_name else None, state
                )
                try:
                    artifacts = load_from_directory(directory.path)
                    cls.runs[(name, roots_name)] = verify_artifacts(artifacts, tsa_roots=roots)
                finally:
                    directory.close()

    def test_the_spec_prints_five_proofs_and_this_grammar_builds_the_same_bytes(self):
        # The positive control: the SPEC's bytes and §10.4's grammar agree, so
        # what the runs below read is what the prose describes.
        self.assertEqual(sorted(self.proofs), sorted(BUILT))
        for name, data in BUILT.items():
            self.assertEqual(self.proofs[name], data, name)

    def test_every_vector_counts_no_opentimestamps_anchor(self):
        for (name, roots), report in self.runs.items():
            with self.subTest(vector=name, roots=roots):
                self.assertEqual(report.counters[OTS_COUNTER], 0)
                self.assertNotIn(OLD_COUNTER, report.counters)

    def test_every_vector_reaches_the_verdict_and_outcome_the_table_gives(self):
        for (name, roots), report in self.runs.items():
            outcome, verdict = EXPECT[name]
            with self.subTest(vector=name, roots=roots):
                self.assertEqual(report.verdict(), verdict)
                c7 = report.conformance["C7"]
                self.assertEqual(c7.status, Status.CHECKED, c7.detail)
                counters = {
                    OTS_UNVERIFIED: UNVERIFIED_COUNTER,
                    OTS_PENDING: PENDING_COUNTER,
                    OTS_CONTRADICTION: CONTRADICTION_COUNTER,
                }
                # entry 2's row is pending in every vector; entry 1's is the case.
                want = {OTS_PENDING: 1}
                want[outcome] = want.get(outcome, 0) + 1
                for state, counter in counters.items():
                    self.assertEqual(report.counters.get(counter, 0), want.get(state, 0),
                                     "%s %s" % (name, counter))
                # C7's partition, every count in its place: a swap of two of them
                # is invisible on the dev chain, which holds one of each.
                self.assertIn(
                    "%d unverified (a Bitcoin attestation read from the file, no block checked), "
                    "%d pending, %d in contradiction (marked confirmed, no Bitcoin attestation: a "
                    "publisher obligation note), 0 failed (integrity), %d incomplete (capability), "
                    "0 unavailable"
                    % (want.get(OTS_UNVERIFIED, 0), want.get(OTS_PENDING, 0),
                       want.get(OTS_CONTRADICTION, 0), want.get(OTS_INCOMPLETE, 0)),
                    c7.detail,
                )

    def test_rfc3161_is_untouched_by_every_vector(self):
        # §13.20: untrusted with no root, confirmed under FreeTSA's, in every one.
        for (name, roots), report in self.runs.items():
            with self.subTest(vector=name, roots=roots):
                self.assertEqual(report.counters[RFC3161_COUNTER], 2 if roots == "freetsa" else 0)
                self.assertEqual(report.conformance["C14"].status, Status.CHECKED)

    def test_only_the_contradictions_carry_a_publisher_obligation_note(self):
        for (name, roots), report in self.runs.items():
            with self.subTest(vector=name, roots=roots):
                obligations = [f for f in _ots_rows(report)
                               if f.message.startswith("PUBLISHER OBLIGATION")]
                self.assertEqual(len(obligations), 1 if EXPECT[name][0] == OTS_CONTRADICTION else 0)
                for finding in obligations:
                    self.assertIs(finding.kind, Kind.NOTE)
                    self.assertIn("anchors-1", finding.where)

    def test_no_opentimestamps_finding_but_o06_s_walk_is_a_failure_of_any_kind(self):
        for (name, roots), report in self.runs.items():
            with self.subTest(vector=name, roots=roots):
                kinds = sorted({f.kind.value for f in _ots_rows(report) if f.kind is not Kind.NOTE})
                self.assertEqual(kinds, ["capability"] if name == "O06" else [])

    def test_the_table_in_the_spec_says_what_this_file_expects(self):
        rows = re.findall(r"^\| \*\*(O\d\d)\*\* \| (.*?) \| (\w+)(?: —[^|]*)? \| (\d) \| (\d) \| (\w+) \|$",
                          section_13_20(), re.M)
        self.assertEqual([row[0] for row in rows], sorted(EXPECT))
        for name, _case, outcome, counted, was, verdict in rows:
            with self.subTest(vector=name):
                self.assertEqual(outcome.upper(), EXPECT[name][0])
                self.assertEqual(counted, "0")
                self.assertEqual(verdict, EXPECT[name][1].value)
                # 1.14 counted every row it was told was confirmed.
                self.assertEqual(was, "0" if name == "O04" else "1")


# ---------------------------------------------------------------------------
# §10.4.1, one row at a time
# ---------------------------------------------------------------------------


class TestOneRowAtATime(unittest.TestCase):
    """The cases named A to G, and the rest of the table."""

    def setUp(self):
        entries, _ = build_chain(1)
        self.entry = entries[0]
        self.bundle_json = anchor_bundle(self.entry)

    def _proof(self, timestamp: bytes) -> bytes:
        return _ots(timestamp, self.entry.entry_hash)

    def _run(self, ots_proof: Optional[bytes], state: str = "confirmed", roots=None, **overrides):
        document = copy.deepcopy(self.bundle_json)
        for anchor in document["anchors"]:
            if anchor["kind"] == "opentimestamps":
                anchor["state"] = state
                anchor["confirmedAt"] = self.entry.published_at + 5000 if state == "confirmed" else None
                anchor["proof"] = (
                    None if ots_proof is None else base64.b64encode(ots_proof).decode("ascii")
                )
                anchor.update(overrides)
        return verify_bundle(parse_bundle(document), self.entry.entry_hash, trust=roots)

    def _ots_outcome(self, result):
        (only,) = result.opentimestamps
        return only

    def _text(self, result) -> str:
        return " ".join(f.message for f in result.findings if "opentimestamps" in f.where)

    def _kinds(self, result):
        return sorted({f.kind.value for f in result.findings
                       if "opentimestamps" in f.where and f.kind is not Kind.NOTE})

    def assertNotCounted(self, result):
        self.assertEqual(result.confirmed_by_kind["opentimestamps"], 0)
        self.assertEqual(result.confirmed_external, result.confirmed_by_kind["rfc3161"])

    # -- A: an honest proof with a Bitcoin attestation ----------------------

    def test_A_an_honest_bitcoin_proof_is_read_and_reported_unverified_not_counted(self):
        result = self._run(self._proof(b"\xff" + PENDING_ONLY + _bitcoin(963361)))
        ots = self._ots_outcome(result)
        self.assertEqual(ots.outcome, OTS_UNVERIFIED)
        self.assertEqual(ots.bitcoin_heights, [963361])
        self.assertNotCounted(result)
        self.assertEqual(result.claimed_but_unchecked, 2)  # its row and the untrusted rfc3161 one
        text = self._text(result)
        # Both places the height is named say where it came from.
        self.assertIn("bitcoin (names block height 963361, read from the file)", text)
        self.assertIn("names block height 963361, READ FROM THE FILE", text)
        self.assertIn("No block was checked", text)
        self.assertIn("NOT counted as an external confirmation (§10.4.1)", text)
        self.assertEqual(self._kinds(result), [])

    def test_A_the_dev_chain_s_own_row_is_unverified_and_not_counted(self):
        with open(os.path.join(DEV_CHAIN, "anchors-1.json"), "rb") as handle:
            bundle = parse_bundle(json.loads(handle.read().decode("utf-8")))
        result = verify_bundle(bundle, ENTRY_1, trust=freetsa_roots())
        ots = self._ots_outcome(result)
        self.assertEqual((ots.outcome, ots.state, ots.bitcoin_heights),
                         (OTS_UNVERIFIED, "confirmed", [963361]))
        self.assertEqual(result.confirmed_by_kind, {"rfc3161": 1, "opentimestamps": 0})

    # -- B, C, D, E ---------------------------------------------------------

    def test_B_confirmed_with_only_a_pending_attestation_is_a_contradiction_not_a_count(self):
        result = self._run(self._proof(PENDING_ONLY))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_CONTRADICTION)
        self.assertNotCounted(result)
        self.assertEqual(self._kinds(result), [])
        notes = [f for f in result.findings if f.message.startswith("PUBLISHER OBLIGATION")]
        self.assertEqual(len(notes), 1)
        self.assertIs(notes[0].kind, Kind.NOTE)
        self.assertIn("carries no Bitcoin attestation", notes[0].message)
        self.assertIn("not an integrity failure", notes[0].message)

    def test_C_confirmed_with_only_an_unrecognised_tag_is_a_contradiction_not_a_refusal(self):
        result = self._run(self._proof(_attestation("1122334455667788", b"\x01\x02\x03")))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_CONTRADICTION)
        self.assertNotCounted(result)
        self.assertEqual(self._kinds(result), [])  # §10.4: MUST NOT be refused
        self.assertIn("unrecognised (3 byte payload)", self._text(result))
        self.assertIn("PUBLISHER OBLIGATION", self._text(result))

    def test_D_pending_with_a_pending_proof_is_pending_and_says_nothing_more(self):
        result = self._run(self._proof(PENDING_ONLY), state="pending")
        self.assertEqual(self._ots_outcome(result).outcome, OTS_PENDING)
        self.assertNotCounted(result)
        self.assertEqual(self._kinds(result), [])
        self.assertNotIn("PUBLISHER OBLIGATION", self._text(result))
        self.assertIn("pending is an ordinary state", self._text(result))

    def test_E_a_bitcoin_height_no_chain_has_reached_is_unverified_not_counted(self):
        result = self._run(self._proof(_bitcoin(2 ** 62)))
        ots = self._ots_outcome(result)
        self.assertEqual((ots.outcome, ots.bitcoin_heights), (OTS_UNVERIFIED, [2 ** 62]))
        self.assertNotCounted(result)
        self.assertIn("names block height 4611686018427387904, READ FROM THE FILE",
                      self._text(result))
        self.assertEqual(self._kinds(result), [])

    # -- F: RFC 3161 beside it ---------------------------------------------

    def test_F_rfc3161_is_counted_exactly_as_before_beside_every_ots_outcome(self):
        roots = rfc3161.trust_roots_from_der([test_tsa().root_der], "the test suite")
        for proof, state in ((self._proof(_bitcoin(963361)), "confirmed"),
                             (self._proof(PENDING_ONLY), "confirmed"),
                             (self._proof(PENDING_ONLY), "pending"),
                             (None, "confirmed")):
            with self.subTest(state=state, proof=proof is not None):
                trusted = self._run(proof, state, roots=roots)
                self.assertEqual(trusted.confirmed_by_kind, {"rfc3161": 1, "opentimestamps": 0})
                self.assertEqual([o.outcome for o in trusted.rfc3161], [rfc3161.CONFIRMED])
                bare = self._run(proof, state)
                self.assertEqual(bare.confirmed_by_kind, {"rfc3161": 0, "opentimestamps": 0})
                self.assertEqual([o.outcome for o in bare.rfc3161], [rfc3161.UNTRUSTED])

    # -- the rest of the table ----------------------------------------------

    def test_litecoin_alone_confirms_nothing_and_is_a_contradiction_on_a_confirmed_row(self):
        result = self._run(self._proof(_attestation(TAG_LITECOIN, varuint(2000000))))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_CONTRADICTION)
        self.assertIn("A litecoin attestation confirms nothing here", self._text(result))
        self.assertNotCounted(result)

    def test_a_bitcoin_tag_whose_payload_is_no_height_is_treated_as_unrecognised(self):
        # varbytes holding a varuint that never ends: no height is named.
        result = self._run(self._proof(_attestation(TAG_BITCOIN, b"\x80\x80")))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_CONTRADICTION)
        self.assertEqual(self._ots_outcome(result).bitcoin_heights, [])
        self.assertNotCounted(result)

    def test_a_walk_stopped_before_any_bitcoin_attestation_is_incomplete(self):
        result = self._run(self._proof(b"\xff" + PENDING_ONLY + b"\x99"))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_INCOMPLETE)
        self.assertEqual(self._kinds(result), ["capability"])
        self.assertNotIn("PUBLISHER OBLIGATION", self._text(result))
        self.assertNotCounted(result)

    def test_a_walk_stopped_after_a_bitcoin_attestation_keeps_it(self):
        result = self._run(self._proof(b"\xff" + _bitcoin(963361) + b"\x99"))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_UNVERIFIED)
        self.assertEqual(self._kinds(result), ["capability"])
        self.assertNotCounted(result)

    def test_failed_and_unavailable_rows_have_their_own_outcomes(self):
        cases = [
            (None, {}, OTS_UNAVAILABLE, ["availability"]),
            (b"", {"proof": "not base64!"}, OTS_FAILED, ["integrity"]),
            (b"not an ots file", {}, OTS_FAILED, ["integrity"]),
            (_ots(_bitcoin(963361), "11" * 32), {}, OTS_FAILED, ["integrity"]),
            (_ots(_bitcoin(963361), "11" * 32), {"attestedHash": "11" * 32}, OTS_FAILED,
             ["integrity"]),
        ]
        for proof, overrides, outcome, kinds in cases:
            with self.subTest(outcome=outcome, overrides=overrides):
                result = self._run(proof, **overrides)
                self.assertEqual(self._ots_outcome(result).outcome, outcome)
                self.assertEqual(self._kinds(result), kinds)
                self.assertNotCounted(result)

    def test_a_keccak_header_is_failed(self):
        proof = bytearray(ots_pending(bytes.fromhex(self.entry.entry_hash)))
        proof[len(OTS_MAGIC) + 1] = 0x67
        result = self._run(bytes(proof))
        self.assertEqual(self._ots_outcome(result).outcome, OTS_FAILED)

    def test_an_unimplemented_major_version_is_incomplete(self):
        proof = OTS_MAGIC + varuint(2) + b"\x08" + bytes.fromhex(self.entry.entry_hash)
        result = self._run(proof)
        self.assertEqual(self._ots_outcome(result).outcome, OTS_INCOMPLETE)
        self.assertEqual(self._kinds(result), ["capability"])

    def test_a_failed_row_s_pending_proof_is_pending(self):
        result = self._run(self._proof(PENDING_ONLY), state="failed")
        self.assertEqual(self._ots_outcome(result).outcome, OTS_PENDING)
        self.assertNotIn("PUBLISHER OBLIGATION", self._text(result))

    def test_every_row_gets_exactly_one_outcome_in_bundle_order(self):
        document = copy.deepcopy(self.bundle_json)
        (ots,) = [a for a in document["anchors"] if a["kind"] == "opentimestamps"]
        rows = []
        for proof, state in ((_bitcoin(1), "confirmed"), (PENDING_ONLY, "confirmed"),
                             (PENDING_ONLY, "pending")):
            row = copy.deepcopy(ots)
            row["state"] = state
            row["proof"] = base64.b64encode(self._proof(proof)).decode("ascii")
            rows.append(row)
        document["anchors"] = rows
        result = verify_bundle(parse_bundle(document), self.entry.entry_hash)
        self.assertEqual([(o.index, o.outcome) for o in result.opentimestamps],
                         [(0, OTS_UNVERIFIED), (1, OTS_CONTRADICTION), (2, OTS_PENDING)])
        self.assertEqual(set(o.outcome for o in result.opentimestamps) <= set(OTS_OUTCOMES), True)
        self.assertEqual(result.confirmed_external, 0)
        self.assertEqual(result.claimed_but_unchecked, 2)

    def test_there_is_no_confirmed_outcome_to_reach(self):
        # §10.4.1: confirmed is defined and unreachable by this build. A constant
        # for it would be a promise nothing keeps.
        self.assertFalse(hasattr(anchors, "OTS_CONFIRMED"))
        self.assertNotIn("CONFIRMED", OTS_OUTCOMES)


# ---------------------------------------------------------------------------
# G: the whole run, and what it says
# ---------------------------------------------------------------------------


class TestTheReportSaysOneThing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bare = verify_artifacts(load_from_directory(DEV_CHAIN))
        cls.trusted = verify_artifacts(load_from_directory(DEV_CHAIN), tsa_roots=freetsa_roots())

    def test_G_the_dev_chain_is_still_verified_with_no_ots_anchor_counted(self):
        for report in (self.bare, self.trusted):
            self.assertEqual(report.verdict(), Verdict.VERIFIED)
            self.assertEqual(report.counters[OTS_COUNTER], 0)
            self.assertEqual(report.counters[UNVERIFIED_COUNTER], 1)
            self.assertEqual(report.counters[PENDING_COUNTER], 1)
            self.assertNotIn(CONTRADICTION_COUNTER, report.counters)
            self.assertEqual(report.conformance["C7"].status, Status.CHECKED)
        self.assertEqual(self.trusted.counters[RFC3161_COUNTER], 2)

    def test_no_counter_and_no_detail_pairs_a_count_with_its_withdrawal(self):
        for report in (self.bare, self.trusted):
            self.assertNotIn(OLD_COUNTER, report.counters)
            detail = report.conformance["C7"].detail
            self.assertIn("opentimestamps 0 (§10.4.1", detail)
            self.assertNotIn("the publisher's state only", detail)
            self.assertIn("1 unverified (a Bitcoin attestation read from the file, no block "
                          "checked), 1 pending, 0 in contradiction", detail)

    def test_the_json_report_carries_the_same_counts(self):
        payload = json.loads(self.bare.to_json_text())
        self.assertEqual(payload["counters"][OTS_COUNTER], 0)
        self.assertEqual(payload["counters"][UNVERIFIED_COUNTER], 1)
        self.assertNotIn(OLD_COUNTER, payload["counters"])

    def test_nothing_in_the_report_calls_an_ots_anchor_confirmed(self):
        text = " ".join(f.message for f in _ots_rows(self.trusted))
        self.assertNotIn("externally confirmed", text)
        self.assertNotIn("is an external confirmation", text)
        self.assertIn("NOT counted as an external confirmation", text)

    def test_limit_eleven_and_the_verifier_s_own_limit_say_none_is_counted(self):
        eleven = " ".join(next(t for t in LIMITS if t.startswith("11.")).split())
        self.assertIn("this program counts NONE", eleven)
        self.assertNotIn("still counted on §10.4's MUSTs", eleven)
        own = " ".join(next(t for t in IMPLEMENTATION_LIMITS if "OpenTimestamps" in t).split())
        self.assertIn("checks NO Bitcoin block", own)
        self.assertIn("counts no OpenTimestamps anchor", own)


# ---------------------------------------------------------------------------
# The prose
# ---------------------------------------------------------------------------


class TestTheProse(unittest.TestCase):
    def test_the_version_is_1_15_or_later(self):
        # 1.16 (the paged entries walk) moved it past 1.15,
        # 1.17 (issuance episodes) past 1.16, and 1.18 (the nonce-bearing
        # issuance) past 1.17; 1.15's box stays, as every earlier one does.
        # And 1.19 (the privacy-cohorted listing) past 1.18.
        # And 1.20 (the draw reschedule) past 1.19.
        # And 1.21 (the Unicode form of hashed text) past 1.20.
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
        self.assertIn("**Version:** 1.37.", _spec()[:200])
        self.assertRegex(_spec(), r"(?m)^\| 1\.15 \| ")

    def test_section_10_4_1_s_table_lists_the_outcomes_in_order(self):
        names = re.findall(r"^\| \*\*(\w+)\*\* \|", section_10_4_1(), re.M)
        self.assertEqual(names, ["unavailable", "failed", "incomplete", "confirmed",
                                 "unverified", "contradiction", "pending"])
        # Every outcome but confirmed is one this build reaches, and no other.
        self.assertEqual(sorted(n.upper() for n in names if n != "confirmed"),
                         sorted(OTS_OUTCOMES))

    def test_section_10_4_1_says_publisher_state_is_not_enough_and_none_is_counted(self):
        text = " ".join(section_10_4_1().split())
        self.assertIn("This document defines no source of block headers and no way for a reader "
                      "to supply one", text)
        self.assertIn("counts **no** `opentimestamps` anchor", text)
        self.assertIn("A contradiction is a publisher obligation, never integrity.", text)
        self.assertIn("**Unreachable by a verifier built from this document alone**", text)

    def test_section_10_2_no_longer_counts_on_section_10_4_s_checks(self):
        text = " ".join(section("### 10.2 The bundle", "### 10.3 RFC 3161").split())
        self.assertIn("since 1.15, §10.4.1's confirmation", text)
        self.assertNotIn("which this revision does not change", text)

    def test_limit_eleven_in_the_spec_counts_none(self):
        text = " ".join(section("\n11. **What \"externally confirmed\"", "\n12. **").split())
        self.assertIn("a verifier built from it counts **none**", text)
        self.assertNotIn("is still counted on §10.4's MUSTs", text)

    def test_section_12_gives_c7_s_ots_rows_their_outcomes_and_no_new_requirement(self):
        twelve = " ".join(section("## 12. Conformance", "## 13. ").split())
        self.assertIn("**C7's `opentimestamps` rows** (1.15)", twelve)
        # Fifteen since 1.20 added C15; 1.15 itself added none.
        self.assertIn("twenty MUSTs", twelve)   # fifteen until SPEC 1.23 added C16 and C17; seventeen until 1.24 added C18 and C19; nineteen until 1.34 added C20


if __name__ == "__main__":
    unittest.main()
