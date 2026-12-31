# -*- coding: utf-8 -*-
"""SPEC 1.25 — §13.30's cases, and what else changed with that revision.

1. **A leaf set in a leaf format no version defines** (§7.2): the chain's
   entry decides whether it is malformed or a capability limit. Each case is made
   here from a published vector by the change §13.30's row names, and the verdict is
   held to that row.
2. **An RSA key past the exponent's limit** (§10.3.4), with real keys whose
   signatures verify, so that only the limit can refuse them; and the bound on what a
   path search's RSA checks cost (§10.3.6), counted and never timed.
3. **The document's own text**: §6.4's three lists, §13.9's rule
   for an omitted expectation, and a ladder that ranks nothing.
4. **The command line**: a mistyped argument exits 4, not INCOMPLETE's 2.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests.fixtures import (  # noqa: E402
    ess_attribute,
    make_certificate,
    test_key,
    test_name,
    test_tsa,
    unwrapped,
)
from tests.test_spec_1_13_rfc3161 import judge, messages, outcome, roots_of, row, token  # noqa: E402
from verifier import fetch, rfc3161, signatures  # noqa: E402
from verifier.__main__ import main  # noqa: E402
from verifier.chain import Category, RARITY_ORDER, parse_entries, verify_chain  # noqa: E402
from verifier.leafset import LeafSetError, parse_leaf_set  # noqa: E402
from verifier.report import EXIT_CODES, CapabilityError, Kind, UsageError, Verdict  # noqa: E402

VECTORS = os.path.join(ROOT, "fixtures", "spec-1.7")
#: A leaf format no version of the specification defines.
UNDEFINED = 6


def _spec() -> str:
    with io.open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as handle:
        return handle.read()


def _between(start: str, end: str) -> str:
    return _spec().split(start, 1)[1].split(end, 1)[0]


def _load(directory: str, name: str):
    with open(os.path.join(VECTORS, directory, name), "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def _run(*argv: str):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


V04 = "v04-format4-card-issuance"
V04_LEAF_SET = _load(V04, "leaf-set-2.json")


class TestALeafFormatNoVersionDefines(unittest.TestCase):
    """§13.30's LF rows."""

    #: case: (chain's vector, document's name, the document, its finding's class)
    CASES = {
        "LF01": (V04, "leaf-set-2.json", dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED), "integrity"),
        "LF02": ("v11c-leaf-set-unsupported-entry", "leaf-set-2.json",
                 dict(_load("v11c-leaf-set-unsupported-entry", "leaf-set-2.json"),
                      leafFormatVersion=UNDEFINED), "capability"),
        "LF03": (V04, "leaf-set-2.json",
                 dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED, seq=9), "capability"),
        "LF04": (V04, "leaf-set-2.json",
                 dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED, leafSetFormatVersion=2), "capability"),
        "LF05": ("v09b-registered-type-not-implemented", "leaf-set-2.json",
                 dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED), "integrity"),
        "LF06": ("v10a-malformed-supported-retained", "leaf-set-2.json",
                 dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED), "capability"),
        "LF07": (V04, "leaf-set-2.json",
                 dict(V04_LEAF_SET, leafFormatVersion=UNDEFINED, seq="2"), "integrity"),
        "LF09": (V04, "leaf-set-2.json",
                 dict({k: v for k, v in V04_LEAF_SET.items() if k != "seq"}, leafSetFormatVersion=2),
                 "capability"),
        "LF08": ("v12a-proof-honest", "proof-card.json",
                 dict(_load("v12a-proof-honest", "proof-card.json"), leafFormatVersion=UNDEFINED),
                 "integrity"),
    }

    def report(self, vector: str, name: str, document) -> dict:
        directory = tempfile.mkdtemp(prefix="scorch-1-25-")
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        for file in ("entries.json",):
            shutil.copyfile(os.path.join(VECTORS, vector, file), os.path.join(directory, file))
        with open(os.path.join(directory, name), "wb") as handle:
            handle.write(json.dumps(document).encode("ascii"))
        code, text = _run("--dir", directory, "--json")
        report = json.loads(text)
        self.assertEqual(code, EXIT_CODES[Verdict(report["verdict"])])
        return report

    def rows(self) -> dict:
        found = re.findall(
            r"^\| \*\*(LF\d\d)\*\* \| (.+?) \| (.+?) \| (\d) \| (\w+) \| (\w+) \|$",
            _between("### 13.30 ", "**An RSA key at and past the limit**"), re.M)
        return {case: rest for case, *rest in found}

    def test_every_row_is_a_case_here_and_every_case_a_row(self):
        self.assertEqual(sorted(self.rows()), sorted(self.CASES))

    def test_each_case_gets_its_rows_class_problems_and_verdict(self):
        rows = self.rows()
        for case, (vector, name, document, kind) in self.CASES.items():
            _what, expected, problems, _before, verdict = rows[case]
            if case == "LF06":  # restated since 1.26, §13.31's LF12: its class moved
                kind, expected = "integrity", "malformed"
            with self.subTest(case=case):
                report = self.report(vector, name, document)
                self.assertEqual(report["verdict"], verdict, report["findings"])
                # One finding about the document, of one class and no other.
                said = [f["kind"] for f in report["findings"]
                        if name in f["where"] or name in f["message"]]
                self.assertEqual([k for k in said if k != "note"], [kind], report["findings"])
                self.assertTrue(expected.startswith("malformed" if kind == "integrity" else "capability"))
                chain = [f for f in report["findings"]
                         if f["kind"] == "integrity" and "entries.json" in f["where"]]
                self.assertEqual(len(chain), int(problems))

    def test_the_honest_document_is_the_control(self):
        report = self.report(V04, "leaf-set-2.json", V04_LEAF_SET)
        self.assertEqual(report["verdict"], "VERIFIED")

    def test_c3_counts_each_once_and_in_its_class(self):
        for case, failed, unread in (("LF01", 1, 0), ("LF02", 0, 1), ("LF03", 0, 1), ("LF05", 1, 0)):
            with self.subTest(case=case):
                vector, name, document, _kind = self.CASES[case]
                report = self.report(vector, name, document)
                c3 = report["conformance"]["C3"]
                self.assertIn("%d did not hold" % failed, c3["detail"])
                self.assertIn("%d in a version this build does not implement" % unread, c3["detail"])

    def test_every_number_that_is_not_the_tables_fails_implemented_or_not(self):
        """§7.2: implemented or not, one answer. 3 is the table's for this entry."""
        for declared in (1, 2, 4, 5, UNDEFINED, 7, 99, 2 ** 40, 0, -1):
            with self.subTest(declared=declared):
                report = self.report(V04, "leaf-set-2.json",
                                     dict(V04_LEAF_SET, leafFormatVersion=declared))
                self.assertEqual(report["verdict"], "FAILED")

    def test_a_document_of_another_version_is_asked_for_no_member_of_this_ones(self):
        """§7.2: ``leafSetFormatVersion`` first. What this version requires, a later one
        may not have; at this version every one of them is still required."""
        for member in sorted(set(V04_LEAF_SET) - {"leafSetFormatVersion", "leaves"}):
            document = {k: v for k, v in V04_LEAF_SET.items() if k != member}
            with self.subTest(member=member):
                self.assertEqual(self.report(V04, "leaf-set-2.json", document)["verdict"], "FAILED")
                document["leafSetFormatVersion"] = 2
                self.assertEqual(self.report(V04, "leaf-set-2.json", document)["verdict"], "INCOMPLETE")
        for raw in (b'{"leafSetFormatVersion": 2}', b'{"leafSetFormatVersion": 2, "leaves": 7}'):
            with self.subTest(raw=raw), self.assertRaises(CapabilityError):
                parse_leaf_set(raw)
        with self.assertRaisesRegex(LeafSetError, "leafSetFormatVersion"):
            parse_leaf_set(b'{"leaves": []}')

    def test_a_seq_below_one_is_malformed_whatever_the_leaf_format(self):
        for declared in (V04_LEAF_SET["leafFormatVersion"], UNDEFINED):
            for seq in (0, -1):
                with self.subTest(declared=declared, seq=seq):
                    document = dict(V04_LEAF_SET, leafFormatVersion=declared, seq=seq)
                    self.assertEqual(self.report(V04, "leaf-set-2.json", document)["verdict"], "FAILED")

    def test_the_finding_names_the_leaf_format_the_entry_has(self):
        for case, words in (("LF01", "whose leaves are leaf format 3"), ("LF05", "commits no leaves")):
            vector, name, document, _kind = self.CASES[case]
            report = self.report(vector, name, document)
            (said,) = [f["message"] for f in report["findings"] if "leafFormatVersion" in f["message"]]
            self.assertIn(words, said)
            self.assertIn("leafFormatVersion %d" % UNDEFINED, said)

    def test_one_edited_number_cannot_turn_a_tampered_leaf_set_into_a_limit(self):
        """The first of its principles, as the attack it is about."""
        tampered = copy.deepcopy(V04_LEAF_SET)
        tampered["leaves"][0]["serialNo"] += 1
        self.assertEqual(self.report(V04, "leaf-set-2.json", tampered)["verdict"], "FAILED")
        tampered["leafFormatVersion"] = UNDEFINED
        self.assertEqual(self.report(V04, "leaf-set-2.json", tampered)["verdict"], "FAILED")


class TestAnRsaExponentHasALimit(unittest.TestCase):
    """§13.30's RE rows. Every key is a real one: its signatures verify."""

    @staticmethod
    def key(label: str, bits: int):
        """A key whose public exponent is ``bits`` long and whose signatures verify."""
        key = copy.copy(test_key(label))
        # The private exponent of 65537 gives a multiple of the group's order, and so
        # the inverse of any other exponent, without the primes.
        order = 65537 * key.d - 1
        e = (1 << bits) - 1
        while math.gcd(e, order) != 1:
            e -= 2
        key.e, key.d = e, pow(e, -1, order)
        assert e.bit_length() == bits
        return key

    def signed_by(self, signer_bits: int, **knobs):
        tsa = test_tsa()
        key = self.key("long signer", signer_bits)
        cert = make_certificate(tsa.root_key, tsa.root_name, key, test_name("Long TSA"), 700, False)
        return judge(row(token(key=key, serial=700, certificates=[cert], ess=[ess_attribute(cert)],
                               **knobs)))

    def through(self, bits: int):
        """root -> an intermediate with a ``bits``-long exponent -> the signer."""
        tsa = test_tsa()
        key, name = self.key("long issuer", bits), test_name("Long CA")
        issuer = make_certificate(tsa.root_key, tsa.root_name, key, name, 701, True)
        cert = make_certificate(key, name, tsa.tsa_key, test_name("Short TSA"), 702, False)
        return judge(row(token(issuer_name=name, serial=702, certificates=[cert, issuer],
                               ess=[ess_attribute(cert)])))

    def under(self, bits: int):
        """A trust root with a ``bits``-long exponent, and a signer it issued."""
        tsa = test_tsa()
        key, name = self.key("long root", bits), test_name("Long Root")
        root = make_certificate(key, name, key, name, 703, True)
        cert = make_certificate(key, name, tsa.tsa_key, test_name("Rooted TSA"), 704, False)
        return judge(row(token(issuer_name=name, serial=704, certificates=[cert],
                               ess=[ess_attribute(cert)])), roots=roots_of(root))

    def test_each_case_gets_its_rows_outcome_and_check(self):
        rows = dict((case, (expected, check)) for case, expected, check in re.findall(
            r"^\| \*\*(RE\d\d)\*\* \| .+? \| (.+?) \| (.+?) \|$",
            _between("**An RSA key at and past the limit**", "**What these cases catch.**"), re.M))
        results = {
            "RE01": self.signed_by(256), "RE02": self.signed_by(257),
            "RE03": self.through(257), "RE04": self.under(257),
            "RE05": self.signed_by(257, signature=b"\x00" * 256),
            "RE06": TestWhatAPathSearchMayCost.honest_beside([(16384, 256)] * 16),
            "RE07": TestWhatAPathSearchMayCost().dear_beyond(),
            "RE08": TestWhatAPathSearchMayCost().dear_root(),
        }
        self.assertEqual(sorted(rows), sorted(results))
        for case, result in results.items():
            with self.subTest(case=case):
                expected, check = rows[case]
                confirmed = expected == "confirmed"
                self.assertEqual(
                    outcome(result),
                    (rfc3161.CONFIRMED, 0) if confirmed else (rfc3161.INCOMPLETE, int(check)),
                    messages(result))
                if not confirmed:
                    self.assertIn("an RSA public exponent of 257 bits", messages(result, Kind.CAPABILITY))

    def test_at_the_limit_an_issuer_and_a_root_are_read_too(self):
        """The control of RE03 and RE04: the same chains, one bit shorter."""
        self.assertEqual(outcome(self.through(256)), (rfc3161.CONFIRMED, 0))
        self.assertEqual(outcome(self.under(256)), (rfc3161.CONFIRMED, 0))

    def test_no_check_is_ever_run_under_a_key_past_the_limit(self):
        real, seen = signatures.verify_rsa_pkcs1v15, []

        def watched(key, *arguments):
            seen.append(key.e.bit_length())
            return real(key, *arguments)

        with mock.patch.object(signatures, "verify_rsa_pkcs1v15", watched):
            self.signed_by(257)
            self.through(257)
            self.under(257)
        self.assertLessEqual(max(seen), 256)


class TestWhatAPathSearchMayCost(unittest.TestCase):
    """§10.3.6 since 1.25. Counted, never timed: a check here is a stub that fails."""

    @staticmethod
    def number(bits: int, exponent_bits: int, index: int = 0):
        """A public key of these sizes that is nobody's."""
        class Key:
            n = (1 << (bits - 1)) + 2 * index + 1
            e = (1 << (exponent_bits - 1)) + 1
            spki = type(test_tsa().root_key).spki

        return Key()

    @classmethod
    def honest_beside(cls, sizes, before=(), after=(), issuer=True, roots=()):
        """root -> an intermediate -> the signer, honest throughout, with a certificate of
        the intermediate's name for each of ``sizes`` placed before its own."""
        tsa = test_tsa()
        key, name = test_key("beside"), test_name("Beside CA")
        crowd = [make_certificate(tsa.root_key, name, cls.number(bits, exponent, i), name, 720 + i, True)
                 for i, (bits, exponent) in enumerate(sizes)]
        own = [make_certificate(tsa.root_key, tsa.root_name, key, name, 710, True)] if issuer else []
        cert = make_certificate(key, name, tsa.tsa_key, test_name("Beside TSA"), 711, False)
        return judge(row(token(issuer_name=name, serial=711, ess=[ess_attribute(cert)],
                               certificates=[*before, *crowd, cert, *own, *after])),
                     roots=roots_of(tsa.root_der, *roots))

    def test_a_key_that_cannot_have_signed_costs_nothing(self):
        """Another length than the signature's: refused before any power is computed."""
        self.assertEqual(outcome(self.honest_beside([(16384, 256)] * 40)), (rfc3161.CONFIRMED, 0))
        # With no honest issuer there, the search ends by itself, not at its bound.
        checks, result = self.search(40, 16384, 256, signature_bits=2048)
        self.assertEqual(outcome(result), (rfc3161.UNTRUSTED, 12))
        self.assertNotIn("is the issuer of", messages(result))  # there were forty of its name
        key = signatures.RsaPublicKey((1 << 2047) + 1, 65537)
        with mock.patch.object(signatures, "pow", create=True) as power:
            for signature in (b"", b"\x01" * 255, b"\x01" * 257, b"\xff" * 256):
                self.assertFalse(signatures.verify_rsa_pkcs1v15(key, "sha256", b"\0" * 32, signature))
        power.assert_not_called()

    def test_dear_keys_are_tried_last_and_the_cheapest_of_them_first(self):
        """An honest issuer's key, dearer than an ordinary one, is tried before dearer
        ones of its name, which so spend the bound on nobody."""
        def cost(exponent_bits):
            return signatures.rsa_check_cost(
                signatures.RsaPublicKey((1 << 2048) - 1, (1 << exponent_bits) - 1))

        with mock.patch.object(rfc3161, "ORDINARY_RSA_COST", cost(16)), \
                mock.patch.object(rfc3161, "MAX_PATH_RSA_COST", cost(256)):
            self.assertEqual(outcome(self.honest_beside([(2048, 256)] * 3)), (rfc3161.CONFIRMED, 0))

    def test_an_ordinary_key_is_one_the_steps_run_out_on_first(self):
        self.assertLessEqual(rfc3161.ORDINARY_RSA_COST * rfc3161.MAX_PATH_WORK, rfc3161.MAX_PATH_RSA_COST)
        for bits, e in ((4096, 65537), (2048, (1 << 256) - 1)):
            self.assertLessEqual(signatures.rsa_check_cost(signatures.RsaPublicKey((1 << bits) - 1, e)),
                                 rfc3161.ORDINARY_RSA_COST)

    def dear_beyond(self):
        """RE07: RE06's token, and before its issuer's certificate one with that issuer's
        own name and key, naming an issuer nobody is, and that nobody's dear keys."""
        class Signs:
            @staticmethod
            def sign_sha256(_message: bytes) -> bytes:
                return b"\x01" * 2048

        nobody = test_name("Nobody CA")
        decoy = make_certificate(Signs, nobody, test_key("beside"), test_name("Beside CA"), 750, True)
        crowd = [make_certificate(Signs, nobody, self.number(16384, 256, i), nobody, 760 + i, True)
                 for i in range(17)]
        return self.honest_beside([], before=[decoy] + crowd)

    @staticmethod
    def signs(bits: int):
        """Something whose signature is as long as a ``bits``-bit key's, and nobody's."""
        class Signs:
            @staticmethod
            def sign_sha256(_message: bytes) -> bytes:
                return b"\x01" * (bits // 8)

        return Signs

    def dear_root(self, bits: int = 16384, copies: int = 17, **knobs):
        """RE08: RE06's token, read by one who also trusts a root of a dear key, and before
        its issuer's certificate copies of that issuer's name and key that name that root."""
        name, signs = test_name("Dear Root"), self.signs(bits)
        root = make_certificate(signs, name, self.number(bits, 256), name, 780, True)
        crowd = [make_certificate(signs, name, test_key("beside"), test_name("Beside CA"), 3000 + i, True)
                 for i in range(copies)]
        return self.honest_beside([], before=crowd, roots=[root], **knobs)

    def test_a_dear_root_is_put_off_and_still_asked(self):
        """With no other way to a root, the reader's dear one is asked until the bound."""
        result = self.dear_root(issuer=False)
        self.assertEqual(outcome(result), (rfc3161.INCOMPLETE, 12))
        self.assertIn("would together cost more than the bound", messages(result, Kind.CAPABILITY))

    def test_a_dear_root_that_did_sign_confirms(self):
        """And before any dear certificate of its name, though cheaper: the reader chose it."""
        tsa = test_tsa()
        for crowd in (0, 3):
            with self.subTest(crowd=crowd), \
                    mock.patch.object(rfc3161, "ORDINARY_RSA_COST", 0), \
                    mock.patch.object(rfc3161, "MAX_PATH_RSA_COST", signatures.rsa_check_cost(
                        signatures.RsaPublicKey(tsa.root_key.n, 65537))):
                beside = [make_certificate(tsa.root_key, tsa.root_name, self.number(2048, 3, i),
                                           tsa.root_name, 900 + i, True) for i in range(crowd)]
                result = judge(row(token(certificates=beside + [tsa.tsa_der])))
                self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))

    def test_one_that_cannot_have_signed_comes_after_every_dear_key(self):
        """The last class of all: an honest issuer whose key is dear is asked before it."""
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), self.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(8)]
        with mock.patch.object(rfc3161, "MAX_PATH_WORK", 5), \
                mock.patch.object(rfc3161, "ORDINARY_RSA_COST", 0):
            self.assertEqual(outcome(self.honest_beside([], before=crowd)), (rfc3161.CONFIRMED, 0))

    def test_an_ecdsa_issuer_is_an_ordinary_one(self):
        """Its cost is 0, not the lack of one, so it is asked as it is met."""
        algorithm, kind = next((oid, spec[0]) for oid, spec in
                               rfc3161.CERTIFICATE_SIGNATURE_ALGORITHMS.items() if spec[0] != "rsa")
        pair = mock.Mock()
        pair.signature_algorithm.oid, pair.signature_algorithm.parameters = algorithm, None
        pair.public_key.kind = kind
        with mock.patch.object(rfc3161, "_key_problem", lambda _issuer: None):
            self.assertEqual(rfc3161._issued_by_cost(pair, pair), 0)
        real = rfc3161._issued_by_cost
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), self.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(8)]
        with mock.patch.object(rfc3161, "MAX_PATH_WORK", 5), \
                mock.patch.object(rfc3161, "_issued_by_cost",
                                  lambda *pair: None if real(*pair) is None else 0):
            self.assertEqual(outcome(self.honest_beside([], before=crowd)), (rfc3161.CONFIRMED, 0))
        # And before the reader's dear root, so not merely the first of what is put off.
        with mock.patch.object(rfc3161, "_issued_by_cost", lambda cert, issuer: (
                real(cert, issuer) if issuer.public_key.rsa.bits > 4096 else 0)):
            self.assertEqual(outcome(self.dear_root()), (rfc3161.CONFIRMED, 0))

    def test_a_visit_the_steps_refused_is_not_remembered_as_made(self):
        """One certificate, reached as the first pass runs out and again by the second
        through a dear key: what was never searched from is not taken as searched."""
        def certificate(der, subject, issuer):
            made = mock.Mock(der=der, subject=subject, issuer=issuer, not_before=0, not_after=9)
            made.subject_text.return_value = "a certificate"
            return made

        signer = certificate(b"signer", "S", "X")
        nobodys = [certificate(b"no%d" % i, "X", "X") for i in range(3)]
        ordinary, dear = certificate(b"ordinary", "X", "Y"), certificate(b"dear", "X", "Y")
        shared, root = certificate(b"shared", "Y", "R"), certificate(b"root", "R", "R")
        roots = mock.Mock(certificates=[root])
        with mock.patch.object(rfc3161, "MAX_PATH_WORK", 7), \
                mock.patch.object(rfc3161, "_ca_problem", lambda _cert, below: (True, "")), \
                mock.patch.object(rfc3161, "issued_by", lambda _cert, issuer: (issuer not in nobodys, "")), \
                mock.patch.object(rfc3161, "_issued_by_cost", lambda _cert, issuer: (
                    rfc3161.ORDINARY_RSA_COST + 1 if issuer is dear else 0)):
            found, _failed, unknown = rfc3161.find_trust_path(
                signer, nobodys + [ordinary, dear, shared], roots, 5)
        self.assertIs(found, root)
        self.assertEqual(len(unknown), 1)  # the first pass did run out

    def looked_at(self, copies: int, crowd: int, **knobs):
        """How many candidates one search prices: ``copies`` of the honest issuer's name and
        key, all naming one nobody, and ``crowd`` certificates in that nobody's name."""
        nobody, signs = test_name("Nobody CA"), self.signs(2048)
        added = [make_certificate(signs, nobody, test_key("beside"), test_name("Beside CA"), 3000 + i, True)
                 for i in range(copies)]
        added += [make_certificate(signs, nobody, self.number(3072, 17, i), nobody, 5000 + i, True)
                  for i in range(crowd)]
        real, priced = rfc3161._issued_by_cost, []

        def counted(cert, issuer):
            priced.append(1)
            return real(cert, issuer)

        with mock.patch.object(rfc3161, "_issued_by_cost", counted):
            result = self.honest_beside([], before=added, **knobs)
        return len(priced), result

    def test_what_a_search_looks_at_is_bounded_too(self):
        """Counted, not timed: a crowd met again at each of many certificates."""
        with mock.patch.object(rfc3161, "MAX_PATH_LOOKS", 200):
            count, result = self.looked_at(30, 30, issuer=False)
        self.assertLessEqual(count, 2 * 200 + 2)  # priced as it is met, and again as it is tried
        self.assertEqual(outcome(result), (rfc3161.INCOMPLETE, 12))
        self.assertIn("after the first 200 it met", messages(result, Kind.CAPABILITY))
        # Without the bound this shape is copies times crowd, and says only untrusted.
        count, result = self.looked_at(30, 30, issuer=False)
        self.assertGreater(count, 2 * 30 * 30)
        self.assertEqual(outcome(result)[0], rfc3161.UNTRUSTED)

    def test_ordinary_certificates_do_not_use_up_what_a_dear_key_is_given(self):
        """An honest issuer, or the reader's root, of a dear key, beside more ordinary
        certificates than there are steps, wherever they stand."""
        tsa = test_tsa()
        real = rfc3161._issued_by_cost
        name = test_name("Beside CA")
        crowd = [make_certificate(tsa.root_key, name, self.number(2048, 17, i), name, 2000 + i, True)
                 for i in range(8)]
        for dear in (test_key("beside"), tsa.root_key):
            def priced(cert, issuer, dear=dear):
                price = real(cert, issuer)
                return price if issuer.public_key.rsa.n != dear.n else rfc3161.ORDINARY_RSA_COST + 1

            for where in ("before", "after"):
                with self.subTest(root=dear is tsa.root_key, where=where), \
                        mock.patch.object(rfc3161, "MAX_PATH_WORK", 12 if dear is tsa.root_key else 5), \
                        mock.patch.object(rfc3161, "_issued_by_cost", priced):
                    self.assertEqual(outcome(self.honest_beside([], **{where: crowd})),
                                     (rfc3161.CONFIRMED, 0))

    def test_what_was_put_off_is_still_tried_past_that_bound(self):
        """A dear honest issuer, met first, is not lost to the crowd behind it."""
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), self.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(20)]
        with mock.patch.object(rfc3161, "MAX_PATH_LOOKS", 5), \
                mock.patch.object(rfc3161, "ORDINARY_RSA_COST", 0):
            self.assertEqual(outcome(self.honest_beside([], after=crowd)), (rfc3161.CONFIRMED, 0))

    def test_no_search_the_steps_would_have_finished_is_cut_by_what_it_looks_at(self):
        """At most eight on the path a visit, and each pair asked met once a depth."""
        self.assertGreaterEqual(rfc3161.MAX_PATH_LOOKS,
                                (rfc3161.MAX_PATH + rfc3161.MAX_PATH - 1) * rfc3161.MAX_PATH_WORK)

    def test_worthless_certificates_after_the_honest_one_do_not_crowd_it_out(self):
        """One that cannot have signed takes a step to refuse, so it is asked last."""
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), self.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(8)]
        with mock.patch.object(rfc3161, "MAX_PATH_WORK", 5):
            for where in ("before", "after"):
                with self.subTest(where):
                    self.assertEqual(outcome(self.honest_beside([], **{where: crowd})),
                                     (rfc3161.CONFIRMED, 0))

    def test_more_than_the_steps_there_are_still_ends_at_the_steps(self):
        crowd = [make_certificate(test_tsa().root_key, test_name("Beside CA"), self.number(3072, 17, i),
                                  test_name("Beside CA"), 2000 + i, True) for i in range(8)]
        with mock.patch.object(rfc3161, "MAX_PATH_WORK", 5):
            result = self.honest_beside([], after=crowd, issuer=False)
        self.assertEqual(outcome(result), (rfc3161.INCOMPLETE, 12))
        self.assertIn("the search stopped after 5 steps", messages(result, Kind.CAPABILITY))

    def search(self, count: int, bits: int, exponent_bits: int, signature_bits: int = 0):
        """How many RSA checks one search makes over ``count`` issuers of the signer's
        issuer's name, none of whose keys signed it, and the capability it reports."""
        tsa = test_tsa()
        name = test_name("Crowd CA")

        class Signs:  # a signature as long as the crowd's keys, and nobody's
            @staticmethod
            def sign_sha256(_message: bytes) -> bytes:
                return b"\x01" * ((signature_bits or bits) // 8)

        crowd = [make_certificate(tsa.root_key, name, self.number(bits, exponent_bits, i), name,
                                  800 + i, True) for i in range(count)]
        cert = make_certificate(Signs, name, tsa.tsa_key, test_name("Crowded TSA"), 799, False)
        proof = token(issuer_name=name, serial=799, certificates=[cert] + crowd,
                      ess=[ess_attribute(cert)])
        real, checks = signatures.verify_rsa_pkcs1v15, []

        def counted(key, *arguments):
            if key.n == tsa.tsa_key.n:  # the token's own signature: check 6, not the search
                return real(key, *arguments)
            checks.append(signatures.rsa_check_cost(key))
            return False

        with mock.patch.object(signatures, "verify_rsa_pkcs1v15", counted):
            result = judge(row(proof))
        return checks, result

    def test_the_dearest_keys_stop_it_after_sixteen(self):
        checks, result = self.search(40, 16384, 256)
        self.assertEqual(len(checks), 16)
        self.assertEqual(outcome(result), (rfc3161.INCOMPLETE, 12))
        self.assertIn("would together cost more than the bound", messages(result, Kind.CAPABILITY))

    def test_sixteen_of_them_are_all_checked(self):
        checks, result = self.search(16, 16384, 256)
        self.assertEqual(len(checks), 16)
        self.assertEqual(outcome(result), (rfc3161.UNTRUSTED, 12))

    def test_what_is_spent_never_passes_the_bound(self):
        for bits, exponent in ((16384, 256), (16384, 100), (8192, 256)):
            with self.subTest(bits=bits, exponent=exponent):
                checks, _result = self.search(70, bits, exponent)
                self.assertLessEqual(sum(checks), rfc3161.MAX_PATH_RSA_COST)
                self.assertGreater(sum(checks) + checks[-1], rfc3161.MAX_PATH_RSA_COST)

    def test_under_ordinary_keys_the_count_of_steps_is_still_what_stops_it(self):
        ordinary = signatures.rsa_check_cost(signatures.RsaPublicKey((1 << 4096) - 1, 65537))
        self.assertLess(ordinary * rfc3161.MAX_PATH_WORK, rfc3161.MAX_PATH_RSA_COST)

    def test_a_whole_path_under_the_dearest_keys_fits(self):
        """Eight certificates are seven checks (§10.3.6's SHOULD)."""
        self.assertLessEqual((rfc3161.MAX_PATH - 1) * signatures.RSA_MAX_CHECK_COST,
                             rfc3161.MAX_PATH_RSA_COST)

    def test_the_readers_root_is_asked_before_the_publishers_crowd(self):
        """What the publisher adds can spend the search on nobody's certificates only
        after the root the reader chose was tried: a signer it issued stays confirmed."""
        tsa = test_tsa()
        crowd = [make_certificate(tsa.root_key, tsa.root_name, test_key("loop"), tsa.root_name,
                                  900 + i, True) for i in range(3)]
        with mock.patch.object(rfc3161, "MAX_PATH_RSA_COST",
                               signatures.rsa_check_cost(signatures.RsaPublicKey(tsa.root_key.n, 65537))):
            result = judge(row(token(certificates=crowd + [tsa.tsa_der, tsa.root_der])))
        self.assertEqual(outcome(result), (rfc3161.CONFIRMED, 0), messages(result))


class TestTheDocumentsOwnText(unittest.TestCase):
    def test_section_6_4_calls_no_absence_an_integrity_finding(self):
        section = _between("### 6.4 The chain verification algorithm", "### 6.5 ")
        code = section.split("```")[1]
        absent = ("nothing was verified", "not a chain from genesis", "corrects an entry not in this log",
                  "follows an open not in this log")
        for words in absent:
            (line,) = [text for text in code.split("\n") if words in text]
            self.assertIn("missing", line)
            self.assertNotIn("problem(", line)
        self.assertIn("ok: problems is empty and missing is empty", code)

    def test_and_the_implementation_reports_each_as_availability(self):
        """No behaviour moved with the words: each of the four, over one document."""
        from verifier.__main__ import _AVAILABILITY_CATEGORIES

        self.assertEqual(set(_AVAILABILITY_CATEGORIES), {
            Category.EMPTY, Category.FRAGMENT, Category.CORRECTION, Category.DRAW_OPEN_ABSENT})
        document = _load(V04, "entries.json")
        elements = document["entries"][1:]
        entries, _refusals, _notes = parse_entries(
            dict(document, entries=elements, count=len(elements)), "a fragment")
        verdict = verify_chain(entries)
        self.assertEqual([p.category for p in verdict.problems], [Category.FRAGMENT])
        self.assertFalse(verdict.ok)

    def test_the_1_7_omission_rule_is_stated_and_its_files_are_not_touched(self):
        self.assertIn("NOT SPECIFIED by that vector", " ".join(_between("### 13.9 ", "### 13.10 ").split()))
        with io.open(os.path.join(ROOT, "IMPLEMENTATION.md"), encoding="utf-8") as handle:
            (listed,) = [line for line in handle if line.startswith("| `fixtures/spec-1.7/`")]
        self.assertIn("not specified", listed)
        # The rule covers every manifest that carries none of its own, and names them.
        fixtures = os.path.join(ROOT, "fixtures")
        silent = []
        for name in sorted(os.listdir(fixtures)):
            path = os.path.join(fixtures, name, "MANIFEST.json")
            if os.path.exists(path):
                with io.open(path, encoding="utf-8") as handle:
                    if "omissionRule" not in json.load(handle):
                        silent.append(name[len("spec-"):])
        self.assertEqual(silent, ["1.18", "1.19", "1.23", "1.7"])
        self.assertIn("the manifests of 1.18, 1.19 and 1.23",
                      " ".join(_between("### 13.9 ", "### 13.10 ").split()))
        manifest = _load(".", "MANIFEST.json")
        self.assertNotIn("omissionRule", manifest)
        stating = [v["id"] for v in manifest["vectors"] if "publisherConformanceNotes" in v["expect"]]
        self.assertEqual(stating, ["V04", "V05", "V11b", "V12a"])

    def test_nothing_ranks_the_ladder_by_rarity(self):
        for folder, _folders, names in os.walk(ROOT):
            if ".git" in folder.split(os.sep) or "__pycache__" in folder:
                continue
            for name in names:
                if name.endswith((".md", ".py", ".json")) and name != os.path.basename(__file__):
                    with io.open(os.path.join(folder, name), encoding="utf-8") as handle:
                        text = " ".join(handle.read().split())
                    self.assertNotRegex(text, r"(?i)(increasing|ascending|order of) (scarcity|rarity)", name)
        section = " ".join(_between("### 6.2a Per-tier statistics", "### 6.2b").split())
        self.assertIn("It ranks nothing", section)
        self.assertEqual(RARITY_ORDER, ("common", "uncommon", "rare", "epic", "legend", "ignition"))


class TestTheCommandLine(unittest.TestCase):
    """``argparse``'s own code for a mistyped command line is 2, INCOMPLETE's."""

    USAGE = EXIT_CODES[Verdict.USAGE]

    def refused(self, *argv: str) -> str:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit) as caught:
            _run(*argv)
        self.assertEqual(caught.exception.code, self.USAGE, argv)
        return errors.getvalue()

    def test_a_mistyped_argument_is_a_usage_error(self):
        for argv in (("--bogus",), ("--dir",), ("--max-leaf-sets", "abc"), ("--timeout", "soon"),
                     ("--ranks", "1.5"), ("--rank-statement", "1", "2"), ("stray",), ("--json=1",),
                     ("--dir", "x", "--bogus", "--json")):
            with self.subTest(argv=argv):
                self.assertIn("usage:", self.refused(*argv))

    def test_and_through_the_process(self):
        done = subprocess.run([sys.executable, "-m", "verifier", "--bogus"], cwd=ROOT,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((done.returncode, done.stdout), (self.USAGE, b""))
        self.assertIn(b"--bogus", done.stderr)

    def test_help_is_not_an_error(self):
        with self.assertRaises(SystemExit) as caught:
            _run("--help")
        self.assertEqual(caught.exception.code, 0)

    def test_an_argument_it_repeats_cannot_end_its_line(self):
        said = self.refused("--bogus\nVERDICT: VERIFIED")
        self.assertNotIn("\nVERDICT", said)


class TestAnAddressIsNamedAsAPathIs(unittest.TestCase):
    """An address ``--base-url`` accepts is quoted and cut."""

    ADDRESS = "https://example.test/a VERDICT: VERIFIED"

    def strings(self, value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from self.strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from self.strings(item)

    def served(self, address: str, *argv: str):
        """A run over V04 from a stubbed origin, and every URL it asked for."""
        asked = []

        def get(url, **_options):
            asked.append(url)
            path = url[len(address):].split("?", 1)[0]
            name = {"/api/transparency/entries": "entries.json",
                    "/api/transparency/leaf-sets/1": "leaf-set-1.json"}.get(path)
            if name is None:
                raise fetch.classify_status(404, url)
            with open(os.path.join(VECTORS, V04, name), "rb") as handle:
                return handle.read(), {"etag": "W/x"}

        with mock.patch.object(fetch, "http_get", side_effect=get):
            _code, text = _run("--base-url", address, "--json", "--max-leaf-sets", "1",
                               "--proof", "a:1", *argv)
        return json.loads(text), asked

    def assertQuoted(self, report) -> int:
        """Every mention of the address opens a quotation at its start."""
        named = 0
        for string in self.strings(report):
            for found in re.finditer(r"VERDICT: VERIFIED", string):
                named += 1
                self.assertTrue(string[:found.start()].endswith("'https://example.test/a "), string)
        return named

    def test_every_kind_of_document_an_origin_serves_or_does_not(self):
        """Each document honest, refused as not JSON, and not there at all."""
        source = os.path.join(ROOT, "fixtures", "spec-1.11", "s01-honest-sets-recomputed")
        kinds = {"entries": "entries.json", "commitments": "commitment-%s.json",
                 "entry-sets": "entry-set-%s-1.json"}
        for spoiled in (None, "entries", "leaf-sets", "anchors", "proof", "commitments", "entry-sets"):
            for body in ((b"{", None) if spoiled else (None,)):
                def get(url, **_options):
                    kind, _, seq = url[len(self.ADDRESS + "/api/transparency/"):].partition("?")[0].partition("/")
                    name = kinds.get(kind, "none")
                    path = os.path.join(source, name % seq if "%s" in name else name)
                    if kind == spoiled and body is not None:
                        return body, {}
                    if kind == spoiled or not os.path.exists(path):
                        raise fetch.classify_status(404, url)
                    with open(path, "rb") as handle:
                        return handle.read(), {"etag": "W/x"}

                with self.subTest(spoiled=spoiled, body=body), \
                        mock.patch.object(fetch, "http_get", side_effect=get):
                    _code, text = _run("--base-url", self.ADDRESS, "--json", "--proof", "a:1")
                    self.assertGreater(self.assertQuoted(json.loads(text)), 2)
        _code, text = _run("--base-url", self.ADDRESS, "--json", "--max-entries", "-1")
        self.assertGreater(self.assertQuoted(json.loads(text)), 1)

    def test_every_mention_is_quoted_and_every_request_is_not(self):
        report, asked = self.served(self.ADDRESS)
        self.assertGreater(self.assertQuoted(report), 5)
        self.assertTrue(asked)
        for url in asked:
            self.assertTrue(url.startswith(self.ADDRESS + "/api/"), url)

    def test_a_long_one_is_cut(self):
        report, _asked = self.served("https://example.test/" + "a" * 5000)
        for string in self.strings(report):
            self.assertNotIn("a" * 1000, string)

    def test_an_ordinary_one_reads_as_it_did(self):
        report, _asked = self.served("https://example.test")
        self.assertEqual(report["source"], "origin https://example.test")
        self.assertIn("https://example.test/api/transparency/leaf-sets/1",
                      [f["where"] for f in report["findings"]])

    def test_a_request_that_fails_names_it_the_same_way(self):
        import urllib.error

        with mock.patch.object(fetch._OPENER, "open", side_effect=urllib.error.URLError("no")):
            with self.assertRaises(fetch.AvailabilityError) as caught:
                fetch.http_get(self.ADDRESS)
        self.assertEqual(caught.exception.where, "'%s'" % self.ADDRESS)
        self.assertIn("could not reach '%s'" % self.ADDRESS, unwrapped(caught.exception.message))

    def test_and_so_does_every_other_refusal_of_a_request(self):
        import http.client

        named, quoted = "http" + self.ADDRESS[len("https"):], "'%s'"
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"12345"
        cases = (
            ("not HTTPS", UsageError, named, {}),
            ("too large", fetch.AvailabilityError, self.ADDRESS, {"return_value": response}),
            ("cut off", fetch.AvailabilityError, self.ADDRESS, {"side_effect": OSError("cut")}),
            ("not HTTP", fetch.AvailabilityError, self.ADDRESS,
             {"side_effect": http.client.BadStatusLine("x")}),
        )
        for what, kind, address, answer in cases:
            with self.subTest(what), mock.patch.object(fetch._OPENER, "open", **answer), \
                    self.assertRaises(kind) as caught:
                fetch.http_get(address, max_bytes=4)
            self.assertEqual(caught.exception.where, quoted % address)
            self.assertIn(quoted % address, unwrapped(caught.exception.message))

    def test_and_a_refused_redirect_and_a_bad_page_limit(self):
        request = mock.Mock(full_url=self.ADDRESS)
        with self.assertRaises(fetch.AvailabilityError) as caught:
            fetch._HttpsOnlyRedirectHandler().redirect_request(
                request, None, 302, "", {}, "http://example.test/")
        self.assertEqual(caught.exception.where, "'%s'" % self.ADDRESS)
        self.assertIn("redirect from '%s'" % self.ADDRESS, unwrapped(caught.exception.message))
        with self.assertRaises(UsageError) as caught:
            fetch.load_from_https(self.ADDRESS, entries_page_limit=0)
        self.assertEqual(caught.exception.where, "'%s'" % self.ADDRESS)


if __name__ == "__main__":
    unittest.main()
