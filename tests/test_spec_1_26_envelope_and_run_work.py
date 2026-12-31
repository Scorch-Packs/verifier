# -*- coding: utf-8 -*-
"""SPEC 1.26 — §13.31's cases, and the bounds on what a run's anchors may cost.

1. **A leaf set in a leaf format no version defines, held to its envelope** (§7.2): each case made from a published vector by the change §13.31's row names.
2. **A dear trust root behind a dear key** (§10.3.6), and a test of each
   bound the second pass counts afresh.
3. **The work of a run** (§10.3.9): counted, never timed.
"""

from __future__ import annotations

import copy
import json
import math
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.fixtures import (  # noqa: E402
    der_integer,
    der_sequence,
    ess_attribute,
    make_certificate,
    test_key,
    test_name,
    test_tsa,
)
from tests.test_spec_1_13_rfc3161 import judge, messages, outcome, roots_of, row, token  # noqa: E402
from tests import test_spec_1_25_precedence_and_cost as before  # noqa: E402
from verifier import anchors, rfc3161, signatures, x509  # noqa: E402
from verifier.report import Kind  # noqa: E402

UNDEFINED, V04_LEAF_SET = before.UNDEFINED, before.V04_LEAF_SET
_between, _load = before._between, before._load

#: That module's search builders: an instance, so that its tests are not run again here.
search = before.TestWhatAPathSearchMayCost()

V11C = "v11c-leaf-set-unsupported-entry"
V10A = "v10a-malformed-supported-retained"
LF02 = dict(_load(V11C, "leaf-set-2.json"), leafFormatVersion=UNDEFINED)
LF06 = dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED)
OTHER_HASH = V04_LEAF_SET["entryHash"]


class TestAnUnreadLeafSetIsHeldToItsEnvelope(unittest.TestCase):
    """§13.31's LF rows."""

    report = before.TestALeafFormatNoVersionDefines.report

    CASES = {
        "LF10": (V11C, dict(LF02, entryHash=OTHER_HASH), "integrity"),
        "LF11": (V11C, dict(LF02, publishedAt=LF02["publishedAt"] + 1), "integrity"),
        "LF12": (V10A, LF06, "integrity"),
        "LF13": (V10A, dict(LF06, entryHash=_load(V10A, "entries.json")["entries"][1]["entryHash"]),
                 "capability"),
        "LF14": (V11C, dict(LF02, entryHash=OTHER_HASH, seq=9), "capability"),
        "LF15": (V11C, dict(LF02, leafCount=2), "integrity"),
        "LF16": (V11C, dict(LF02, salt=LF02["salt"].upper()), "integrity"),
        "LF17": (V11C, dict(LF02, leaves=[7]), "capability"),
    }

    @staticmethod
    def said(report):
        return [f for f in report["findings"] if f["kind"] != "note"
                and ("leaf-set-2.json" in f["where"] or "leaf-set-2.json" in f["message"])]

    def test_each_case_gets_its_rows_class_problems_and_verdict(self):
        rows = {case: rest for case, *rest in re.findall(
            r"^\| \*\*(LF\d\d)\*\* \| .+? \| (.+?) \| (\d) \| (\w+) \| (\w+) \|$",
            _between("### 13.31 ", "**A dear trust root behind a dear key**"), re.M)}
        self.assertEqual(sorted(rows), sorted(self.CASES))
        for case, (vector, document, kind) in self.CASES.items():
            expected, problems, _before, verdict = rows[case]
            with self.subTest(case=case):
                report = self.report(vector, "leaf-set-2.json", document)
                self.assertEqual(report["verdict"], verdict, report["findings"])
                self.assertEqual([f["kind"] for f in self.said(report)], [kind], report["findings"])
                self.assertEqual(kind == "capability", expected.startswith("capability"))
                self.assertEqual(sum(f["kind"] == "integrity" and "entries.json" in f["where"]
                                     for f in report["findings"]), int(problems))
                failed = int(kind == "integrity")
                detail = report["conformance"]["C3"]["detail"]
                self.assertIn("%d did not hold" % failed, detail)
                self.assertIn("%d in a version this build does not implement" % (1 - failed), detail)

    def test_beside_an_unsupported_format_it_is_the_same(self):
        """V08's entry 2 is of a format, not a type, this build does not implement."""
        entry = _load("v08-unsupported-future-format", "entries.json")["entries"][1]
        honest = dict(LF02, seq=entry["seq"], entryHash=entry["entryHash"],
                      publishedAt=entry["publishedAt"])
        for change, verdict in (({}, "INCOMPLETE"), ({"entryHash": "0" * 64}, "FAILED"),
                                ({"publishedAt": 0}, "FAILED")):
            with self.subTest(change=change):
                report = self.report("v08-unsupported-future-format", "leaf-set-2.json",
                                     dict(honest, **change))
                self.assertEqual(report["verdict"], verdict, report["findings"])

    def test_one_edited_number_no_longer_hides_what_is_compared(self):
        """The leaf format it has, and one it lacks: one class for one difference."""
        for change in ({"entryHash": OTHER_HASH}, {"publishedAt": 5}, {"leafCount": 2},
                       {"merkleRoot": "xyz"}, {"publishedAt": "5"}, {"leaves": {}},
                       {"entryHash": "sha256:" + LF02["entryHash"]}):
            for declared in (3, UNDEFINED):
                with self.subTest(change=change, declared=declared):
                    report = self.report(V11C, "leaf-set-2.json",
                                         dict(LF02, leafFormatVersion=declared, **change))
                    self.assertEqual(report["verdict"], "FAILED", report["findings"])

    def test_a_document_that_differs_is_never_called_possibly_intact(self):
        report = self.report(V11C, "leaf-set-2.json",
                             dict(LF02, entryHash=OTHER_HASH, publishedAt=5))
        self.assertEqual([f["kind"] for f in self.said(report)], ["integrity"] * 2)
        self.assertNotIn("intact", " ".join(f["message"] for f in self.said(report)))

    def test_what_the_chain_cannot_read_is_not_compared(self):
        """§0.4: a malformed entry's own unreadable member is no evidence of the leaf set."""
        from verifier.chain import parse_entries
        from verifier.leafset import judge_unimplemented_leaf_format, parse_leaf_set

        document = _load(V10A, "entries.json")
        document["entries"][1]["entryHash"] = document["entries"][1]["entryHash"].upper()
        entries, _refusals, _notes = parse_entries(document, "entries")
        with self.assertRaises(Exception) as caught:
            parse_leaf_set(json.dumps(LF06).encode("ascii"), "leaf set")
        said = judge_unimplemented_leaf_format(caught.exception, entries[1])
        self.assertEqual([f.kind for f in said], [Kind.NOTE, Kind.CAPABILITY])
        self.assertIn("did not run", said[0].message)


def dear(label: str):
    """RE09's key: 3,072 bits, a 200-bit exponent, and signatures that verify."""
    key = copy.copy(test_key(label, 3072))
    order, e = 65537 * key.d - 1, (1 << 200) - 1
    while math.gcd(e, order) != 1:
        e -= 2
    key.e, key.d = e, pow(e, -1, order)
    return key


class TestADearTrustRoot(unittest.TestCase):
    """§13.31's RE rows, and the fresh bounds of the second pass."""

    @staticmethod
    def signed_through(issuer_key, issuer_name, certificates, roots, after=()):
        tsa = test_tsa()
        cert = make_certificate(issuer_key, issuer_name, tsa.tsa_key, test_name("Deep TSA"), 1711, False)
        return judge(row(token(issuer_name=issuer_name, serial=1711, ess=[ess_attribute(cert)],
                               certificates=[*certificates, cert, *after])), roots=roots_of(*roots))

    @classmethod
    def two_dear(cls, before: int = 0, after: int = 1100):
        """RE09."""
        root_key, key = dear("dear root"), dear("dear issuer")
        rname, name = test_name("Deep Root"), test_name("Deep CA")
        root = make_certificate(root_key, rname, root_key, rname, 1700, True)
        issuer = make_certificate(root_key, rname, key, name, 1701, True)
        signs = search.signs(3072)
        crowd = [make_certificate(signs, rname, search.number(3072, 17, i), rname, 5000 + i, True)
                 for i in range(before + after)]
        return cls.signed_through(key, name, crowd[:before] + [issuer], [root], crowd[before:])

    @classmethod
    def second_root(cls):
        """RE10."""
        tsa, key, name = test_tsa(), dear("dear issuer"), test_name("Deep CA")
        middle, mname, other = test_key("beside"), test_name("Beside CA"), test_name("Dear Root")
        signs = search.signs(16384)
        root = make_certificate(signs, other, search.number(16384, 256), other, 1780, True)
        copies = [make_certificate(signs, other, middle, mname, 6000 + i, True) for i in range(17)]
        own = make_certificate(tsa.root_key, tsa.root_name, middle, mname, 1702, True)
        issuer = make_certificate(middle, mname, key, name, 1703, True)
        return cls.signed_through(key, name, copies + [own, issuer], [root, tsa.root_der])

    def test_each_case_gets_its_rows_outcome(self):
        rows = dict(re.findall(r"^\| \*\*(RE\d\d)\*\* \| .+? \| .+? \| (.+?) \|$",
                               _between("### 13.31 ", "**What these cases catch.**"), re.M))
        results = {"RE09": self.two_dear(), "RE10": self.second_root()}
        self.assertEqual(sorted(rows), sorted(results))
        for case, result in results.items():
            with self.subTest(case=case):
                self.assertEqual(rows[case], "confirmed")
                self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))

    def test_and_with_the_crowd_before_the_intermediate(self):
        self.assertEqual(outcome(self.two_dear(before=1100, after=0)), (rfc3161.CONFIRMED, 0))

    def asked_of_a_dear_root(self, **knobs):
        """How often RE08's second root, which signed nothing, is asked, and the outcome."""
        real, asked = signatures.verify_rsa_pkcs1v15, []

        def counted(key, *arguments):
            if key.bits == 16384:
                asked.append(1)
                return False
            return real(key, *arguments)

        with mock.patch.object(signatures, "verify_rsa_pkcs1v15", counted):
            result = search.dear_root(**knobs)
        return len(asked), outcome(result)

    def test_a_root_that_signed_nothing_is_asked_until_its_own_bound(self):
        """Its cost is bounded, against it alone, and reaching the bound is a limit."""
        self.assertEqual(self.asked_of_a_dear_root(copies=40, issuer=False),
                         (16, (rfc3161.INCOMPLETE, 12)))

    def test_and_not_once_while_an_ordinary_path_is_there(self):
        """The first pass still puts it off: at once, it would cost seconds for nothing."""
        self.assertEqual(self.asked_of_a_dear_root(), (0, (rfc3161.CONFIRMED, 0)))

    def behind_copies(self, copies: int, *other_roots, **bounds):
        """RE09's chain with no crowd, and before its intermediate ``copies`` of that one's
        name and key, naming the root, signed by nobody in a 16384-bit key's length."""
        root_key, key = dear("dear root"), dear("dear issuer")
        rname, name = test_name("Deep Root"), test_name("Deep CA")
        root = make_certificate(root_key, rname, root_key, rname, 1700, True)
        issuer = make_certificate(root_key, rname, key, name, 1701, True)
        signs = search.signs(16384 if other_roots else 3072)
        added = [make_certificate(signs, rname, key, name, 7000 + i, True) for i in range(copies)]
        real = signatures.verify_rsa_pkcs1v15
        with mock.patch.multiple(rfc3161, **bounds), mock.patch.object(
                signatures, "verify_rsa_pkcs1v15",
                lambda k, *rest: k.bits != 16384 and real(k, *rest)):
            return self.signed_through(key, name, added + [issuer], [*other_roots, root])

    def test_each_dear_root_has_a_bound_of_its_own(self):
        """Two of one name: the first spends all of its own on nobody, and takes nothing
        from the second, which signed the honest intermediate."""
        name = test_name("Deep Root")
        first = make_certificate(search.signs(16384), name, search.number(16384, 256), name, 1790, True)
        result = self.behind_copies(17, first, MAX_PATH_WORK=1024)
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))

    def test_a_dear_roots_check_is_no_step(self):
        """Six certificates of the issuer's name are a check and a visit each: twelve steps."""
        for steps, expected in ((12, rfc3161.CONFIRMED), (11, rfc3161.INCOMPLETE)):
            with self.subTest(steps=steps):
                result = self.behind_copies(5, MAX_PATH_WORK=steps)
                self.assertEqual(outcome(result)[0], expected, messages(result))

    def crowded(self, price_of, after, **bounds):
        """root -> a dear intermediate -> the signer, beside certificates of its name."""
        real = rfc3161._issued_by_cost
        dear_n = test_key("beside").n

        def priced(cert, issuer):
            if issuer.public_key.rsa.n == dear_n:
                return bounds["MAX_PATH_RSA_COST"] // 2
            return price_of(real(cert, issuer))

        with mock.patch.multiple(rfc3161, _issued_by_cost=priced, **bounds):
            return search.honest_beside([], after=after)

    def test_the_second_pass_counts_what_checks_cost_afresh(self):
        """The first spends nearly all of it on ordinary checks that fail."""
        name = test_name("Beside CA")
        crowd = [make_certificate(test_tsa().root_key, name, search.number(2048, 17, i), name, 2000 + i, True)
                 for i in range(9)]
        result = self.crowded(lambda price: 10 if price is not None else None, crowd,
                              MAX_PATH_WORK=12, MAX_PATH_RSA_COST=120, ORDINARY_RSA_COST=10)
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))

    def test_the_second_pass_counts_what_it_looks_at_afresh(self):
        """The first passes over a crowd whose keys cannot have signed: a dear key, once
        tried, leads to an ordinary issuer it must still be allowed to look at."""
        tsa, deep, name = test_tsa(), test_key("deep"), test_name("Deep CA")
        middle, mname = test_key("beside middle"), test_name("Middle CA")
        own = make_certificate(tsa.root_key, tsa.root_name, middle, mname, 1702, True)
        issuer = make_certificate(middle, mname, deep, name, 1703, True)
        crowd = [make_certificate(tsa.root_key, name, search.number(3072, 17, i), name, 2000 + i, True)
                 for i in range(20)]
        real = rfc3161._issued_by_cost

        def priced(cert, holder):
            return (rfc3161.ORDINARY_RSA_COST + 1 if holder.public_key.rsa.n == deep.n
                    else real(cert, holder))

        with mock.patch.multiple(rfc3161, _issued_by_cost=priced, MAX_PATH_LOOKS=10):
            result = self.signed_through(deep, name, [own, issuer], [tsa.root_der], crowd)
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))

    def test_two_dear_intermediates_can_still_be_crowded_out(self):
        """§10.3.6's stated limit: capability, and never untrusted."""
        def certificate(der, subject, issuer):
            made = mock.Mock(der=der, subject=subject, issuer=issuer, not_before=0, not_after=9)
            made.subject_text.return_value = "a certificate"
            return made

        low, high = certificate(b"low", "L", "H"), certificate(b"high", "H", "R")
        crowd = [certificate(b"c%d" % i, "H", "H") for i in range(9)]
        with mock.patch.multiple(
                rfc3161, MAX_PATH_WORK=7, _ca_problem=lambda _cert, below: (True, ""),
                issued_by=lambda _cert, issuer: (issuer not in crowd, "no"),
                _issued_by_cost=lambda _cert, issuer: (
                    rfc3161.ORDINARY_RSA_COST + 1 if issuer in (low, high) else 0)):
            for added, found in (([], True), (crowd, False)):
                root, _failed, unknown = rfc3161.find_trust_path(
                    certificate(b"signer", "S", "L"), [low, high] + added,
                    mock.Mock(certificates=[certificate(b"root", "R", "R")]), 5)
                self.assertEqual((root is not None, bool(unknown)), (found, not found))


class TestTheWorkOfARun(unittest.TestCase):
    """§10.3.9. A crafted anchor is one whose certificates all sign one another."""

    #: Units one check under a 2048-bit key with exponent 65537 counts for, its step included.
    CHECK = 2048 * 2048 * 17 + rfc3161.STEP_COST

    @staticmethod
    def crafted(count: int = 6):
        key, name = test_key("loop"), test_name("Mesh CA")
        cert = make_certificate(key, name, test_tsa().tsa_key, test_name("Mesh TSA"), 1799, False)
        ring = [make_certificate(key, name, key, name, 1800 + i, True) for i in range(count)]
        return row(token(issuer_name=name, serial=1799, certificates=[cert] + ring,
                         ess=[ess_attribute(cert)]))

    def bounded(self, allowance: int, excess: int):
        return mock.patch.multiple(rfc3161, ANCHOR_ALLOWANCE=allowance, MAX_RUN_EXCESS=excess)

    def checks(self, *rows, **knobs):
        real, made = signatures.verify_rsa_pkcs1v15, []

        def counted(*arguments):
            made.append(1)
            return real(*arguments)

        with mock.patch.object(signatures, "verify_rsa_pkcs1v15", counted):
            result = judge(*rows, **knobs)
        return len(made), result

    def test_crafted_anchors_share_one_bound_and_are_then_limits(self):
        crafted = self.crafted()
        alone, result = self.checks(crafted)
        # Its signature; the ring under each of the six; and each of the six under the rest.
        self.assertEqual(alone, 1 + 6 + 6 * 5)
        self.assertEqual(outcome(result), (rfc3161.UNTRUSTED, 12))
        with self.bounded(4 * self.CHECK, 60 * self.CHECK):
            made, result = self.checks(*[crafted] * 30)
        self.assertLessEqual(made, 30 * 4 + 60)
        self.assertEqual(outcome(result, 0), (rfc3161.UNTRUSTED, 12))  # there was enough for it
        for index in range(2, 30):
            self.assertEqual(outcome(result, index), (rfc3161.INCOMPLETE, 12))
        self.assertIn("§10.3.9", messages(result, Kind.CAPABILITY))
        self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])

    def test_honest_anchors_among_them_are_judged_wherever_they_stand(self):
        """None of what the crafted ones spend was an honest one's."""
        crafted, honest = [self.crafted()] * 10, row(token())
        with self.bounded(4 * self.CHECK, 20 * self.CHECK):
            _made, result = self.checks(honest, *crafted, honest, *crafted, honest)
        for index in (0, 11, 22):
            self.assertEqual(outcome(result, index), (rfc3161.CONFIRMED, 0), messages(result))
        self.assertEqual(result.confirmed_by_kind["rfc3161"], 3)

    def test_any_number_of_honest_anchors_draws_nothing(self):
        run = rfc3161.RunWork()
        bundle = anchors.parse_bundle({
            "bundleFormatVersion": 1, "entry": {"seq": 1, "entryHash": row(token())["attestedHash"]},
            "anchors": [row(token())] * 5}, "b")
        for _ in range(3):
            result = anchors.verify_bundle(bundle, None, "b", trust=roots_of(test_tsa().root_der), run=run)
            self.assertEqual(result.confirmed_by_kind["rfc3161"], 5)
        self.assertEqual(run.left, rfc3161.MAX_RUN_EXCESS)

    def test_an_allowance_covers_what_the_document_says(self):
        """Its own signature, and a path of three checks at P-384 or seven at RSA-8192."""
        steps = rfc3161.MAX_PATH * 4 * (rfc3161.STEP_COST + rfc3161.LOOK_COST)
        self.assertLessEqual(4 * signatures.ECDSA_CHECK_COST[signatures.P384.oid] + steps,
                             rfc3161.ANCHOR_ALLOWANCE)
        big = signatures.rsa_check_cost(signatures.RsaPublicKey((1 << 8192) - 1, 65537))
        self.assertLessEqual(8 * big + steps, rfc3161.ANCHOR_ALLOWANCE)
        self.assertLessEqual(4 * rfc3161.ORDINARY_RSA_COST + steps, rfc3161.ANCHOR_ALLOWANCE)
        self.assertEqual(signatures.ECDSA_MAX_CHECK_COST, 25 * 10 ** 8)
        self.assertEqual(rfc3161.MAX_RUN_EXCESS, 256 * signatures.RSA_MAX_CHECK_COST)

    def test_a_tokens_own_signature_is_counted_and_its_limit_is_check_6(self):
        with self.bounded(0, self.CHECK // 2):
            made, result = self.checks(row(token()), row(token(), state="pending"))
        self.assertEqual((made, outcome(result)), (0, (rfc3161.INCOMPLETE, 6)))
        self.assertIn("the token's own signature was not checked", messages(result, Kind.CAPABILITY))
        # A row nobody marks confirmed is reported and not judged, here as everywhere.
        self.assertEqual(outcome(result, 1), (rfc3161.NOT_ASKED, 6))
        self.assertEqual(len([f for f in result.findings if f.kind is not Kind.NOTE]), 1)

    def test_a_signature_of_the_wrong_length_costs_nothing_and_is_still_wrong(self):
        with self.bounded(0, 0):
            _made, result = self.checks(row(token(signature=b"\x01" * 100)))
        self.assertEqual(outcome(result), (rfc3161.FAILED, 6))

    def test_an_ecdsa_check_is_counted_by_its_curve(self):
        for curve, cost in ((signatures.P256, 10 ** 9), (signatures.P384, 25 * 10 ** 8)):
            key = signatures.EcPublicKey(curve, curve.gx, curve.gy)
            holder = mock.Mock(public_key=x509.PublicKey("ec", ec=key))
            self.assertEqual(rfc3161._check_cost(holder, 0), cost)
            self.assertEqual(rfc3161._check_cost(holder, None), 0)
            self.assertEqual(rfc3161._signature_cost(holder, b""), cost)

    def test_an_ecdsa_signature_too_long_for_its_curve_is_never_decoded(self):
        """Its length is its author's, and a search would decode it at every check."""
        for curve, limit in ((signatures.P256, 72), (signatures.P384, 104)):
            with self.subTest(curve=curve.name):
                self.assertEqual(signatures.ecdsa_signature_limit(curve), limit)
                longest = der_sequence(der_integer(curve.n - 1), der_integer(curve.n - 1))
                self.assertEqual(len(longest), limit)  # the longest there is still fits
                key = signatures.EcPublicKey(curve, curve.gx, curve.gy)
                with mock.patch.object(signatures, "decode_ecdsa_signature",
                                       side_effect=signatures.decode_ecdsa_signature) as decoded:
                    self.assertFalse(signatures.verify_ecdsa(key, b"\1" * 32, longest))
                    self.assertEqual(decoded.call_count, 1)
                    self.assertFalse(signatures.verify_ecdsa(key, b"\1" * 32, longest + b"\0"))
                    self.assertEqual(decoded.call_count, 1)

    def test_steps_and_looks_are_counted_too(self):
        """A crowd nothing is ever checked against still costs the run."""
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), search.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(12)]
        real, taken = rfc3161.AnchorWork.take, []

        def watched(work, units):
            taken.append(units)
            return real(work, units)

        with mock.patch.object(rfc3161.AnchorWork, "take", watched):
            search.honest_beside([], after=crowd, issuer=False)
        self.assertEqual(taken.count(rfc3161.LOOK_COST), 12)
        self.assertEqual(taken.count(rfc3161.STEP_COST), 13)  # a visit, and twelve that cannot sign
        # Enough for the signature alone; and for a visit too, and three of the twelve looks.
        for allowance, looks in ((self.CHECK - rfc3161.STEP_COST, 0), (self.CHECK, 3)):
            with self.subTest(looks=looks), self.bounded(allowance, looks * rfc3161.LOOK_COST):
                result = search.honest_beside([], after=crowd, issuer=False)
                self.assertEqual(outcome(result), (rfc3161.INCOMPLETE, 12))
                self.assertIn("§10.3.9", messages(result, Kind.CAPABILITY))

    def test_once_refused_an_anchor_asks_for_nothing_more(self):
        run = rfc3161.RunWork()
        run.left = 10
        work = rfc3161.AnchorWork(run)
        work.own = 5
        self.assertTrue(work.take(3))
        self.assertFalse(work.take(13))
        self.assertFalse(work.take(1))
        self.assertEqual((run.left, work.own), (10, 2))  # and a refusal costs the run nothing
        other = rfc3161.AnchorWork(run)
        other.own = 0
        self.assertTrue(other.take(10))
        self.assertEqual(run.left, 0)

    def test_every_bundle_of_a_run_shares_one_bound(self):
        """Through ``verify_artifacts``, over two bundles of one crafted anchor each."""
        from verifier.__main__ import verify_artifacts
        from verifier.fetch import ArtifactSet, LoadedDocument

        document = {"bundleFormatVersion": 1, "anchors": [self.crafted()],
                    "entry": {"seq": 1, "entryHash": row(token())["attestedHash"]}}
        raw = json.dumps(document).encode("ascii")
        artifacts = ArtifactSet(description="two bundles")
        artifacts.bundles = [mock.Mock(spec=LoadedDocument, raw=raw, parsed=document, origin="b%d" % i,
                                       etag=None) for i in range(2)]
        with self.bounded(4 * self.CHECK, 50 * self.CHECK):
            report = verify_artifacts(artifacts, tsa_roots=roots_of(test_tsa().root_der))
        said = [f.where[:2] for f in report.findings if "§10.3.9" in f.message]
        self.assertEqual(said, ["b1"])
        self.assertEqual(report.verdict().value, "INCOMPLETE")

    def test_a_certificate_is_hashed_once_however_often_it_is_met(self):
        """The other half: its size is the download's, and each check met it again."""
        real, hashed = x509.digest, []

        def counted(name, data):
            hashed.append((name, data))
            return real(name, data)

        with mock.patch.object(x509, "digest", counted):
            made, _result = self.checks(self.crafted())
        self.assertGreater(made, 30)
        self.assertEqual(len(hashed), 7)
        self.assertEqual(len(set(hashed)), 7)
        # By each hash apart, and the digest is that hash's.
        cert = x509.parse_certificate(test_tsa().tsa_der)
        for name in ("sha256", "sha512", "sha256"):
            self.assertEqual(cert.tbs_digest(name), signatures.digest(name, cert.tbs))


if __name__ == "__main__":
    unittest.main()
