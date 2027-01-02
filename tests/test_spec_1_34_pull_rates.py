"""SPEC 1.34 — the numbers behind the pull rates (§9.9, C20, §13.36).

Every vector of ``fixtures/spec-1.34/`` and every row of its percentages; then what a
folder cannot show, over an origin whose every answer is made here; then what a report
says of it, to a word where the words are fixed.
"""
import ast
import base64
import contextlib
import email.message
import hashlib
import io
import json
import os
import random
import re
import shutil
import sys
import tempfile
import types
import unittest
import urllib.error
import urllib.parse
from fractions import Fraction
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fixtures import unwrapped  # noqa: E402

from verifier import __main__ as cli  # noqa: E402
from verifier import fetch, pull_rates  # noqa: E402
from verifier.chain import RARITY_ORDER  # noqa: E402
from verifier.fetch import ArtifactSet, LoadedDocument, load_from_directory  # noqa: E402
from verifier.report import (  # noqa: E402
    CONFORMANCE_ITEMS, DEPARTURES, LIMITS, PULL_RATES, SHORT_LIMITS, SPEC_VERSION, Finding, Kind,
    Status,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.34")
ORIGIN = "https://log.test"
ROUTE = "/api/transparency/pull-rates"
NOT_SHOWN = ("Whether the number of cards left is true, whether each card is in the right group, "
             "or whether packs follow the pull rates.")
NOT_PUBLISHED = ("Whether the pull rates' percentages add up. The website did not publish the "
                 "numbers behind them.")
NOT_DOWNLOADED = "The numbers behind the pull rates could not be downloaded."
KINDS = (Kind.INTEGRITY, Kind.CAPABILITY, Kind.AVAILABILITY)


def read(*path):
    with open(os.path.join(*path), "rb") as handle:
        return handle.read()


def text_of(name):
    return read(ROOT, name).decode("utf-8")


MANIFEST = json.loads(read(VECTORS, "MANIFEST.json"))
BY_ID = {vector["id"]: vector for vector in MANIFEST["vectors"]}


def folder(vector_id):
    return os.path.join(VECTORS, BY_ID[vector_id]["dir"])


def report_of(vector_id):
    return cli.verify_artifacts(load_from_directory(folder(vector_id)))


def document(vector_id="PR01"):
    return json.loads(read(folder(vector_id), "pull-rates.json"))


def said(report, *kinds):
    """What a report says of the pull rates, in findings of these kinds."""
    return [f.message for f in report.findings
            if f.where.startswith(PULL_RATES) and f.kind in (kinds or KINDS)]


def checked(value, vector_id="PR01"):
    """The report on a vector's run beside another pull rates document."""
    artifacts = load_from_directory(folder(vector_id))
    artifacts.pull_rates.raw = value if isinstance(value, bytes) else json.dumps(value).encode()
    return cli.verify_artifacts(artifacts)


def without_edition(group, row):
    """A group as it would be had it never held this edition: fewer out, then fewer left."""
    group["editions"].remove(row.edition_id)
    out = min(group["out"], row.edition_cap)
    group["out"] -= out
    group["left"] -= row.edition_cap - out


def beside_changed_entries(vector_id, change):
    """The report on a vector whose saved entries ``change`` has altered."""
    with tempfile.TemporaryDirectory(prefix="scorch-pull-rates-") as scratch:
        case = os.path.join(scratch, "case")
        shutil.copytree(folder(vector_id), case)
        entries = json.loads(read(case, "entries.json"))
        change(entries["entries"])
        entries["count"] = len(entries["entries"])
        with open(os.path.join(case, "entries.json"), "w", encoding="utf-8") as handle:
            json.dump(entries, handle)
        return cli.verify_artifacts(load_from_directory(case))


class TestEveryVector(unittest.TestCase):
    def test_every_key_of_every_expectation(self):
        self.assertEqual(len(BY_ID), 60)
        for vector_id, vector in BY_ID.items():
            with self.subTest(vector=vector_id):
                expect, report = dict(vector["expect"]), report_of(vector_id)
                found = report.pull_rates
                self.assertEqual(found["document"], expect.pop("document"))
                self.assertEqual(found["series"], expect.pop("series"))
                self.assertEqual(found["notPublished"], expect.pop("notPublished"))
                self.assertEqual(report.verdict().value, expect.pop("referenceVerdict"))
                self.assertEqual(
                    [{"seq": r["seq"], "document": r["document"]}
                     for r in report.supply["rosters"]], expect.pop("rosters"))
                for kind in KINDS:
                    self.assertEqual(bool(report.of_kind(kind)), expect.pop(kind.value), kind)
                member = expect.pop("refusedMember", None)
                self.assertEqual(found.get("refusedMember"), member)
                if member:
                    (finding,) = report.of_kind(Kind.INTEGRITY)
                    self.assertIn(member, finding.where)
                self.assertEqual(expect, {}, "a key of the expectation nothing looked at")

    def test_one_finding_for_each_thing_wrong_and_none_twice(self):
        for vector_id, vector in BY_ID.items():
            with self.subTest(vector=vector_id):
                expect = vector["expect"]
                wrong = sum(len(s.get("findings", ())) + len(s.get("wrong", ()))
                            for s in expect["series"])
                wrong += expect["document"] == "MALFORMED"
                self.assertEqual(len(said(report_of(vector_id), Kind.INTEGRITY)), wrong)

    def test_c20_is_checked_only_where_something_was_compared(self):
        for vector_id, status in (
                ("PR01", Status.CHECKED), ("PR07", Status.CHECKED), ("PR26", Status.CHECKED),
                ("PR25", Status.CHECKED), ("PR12", Status.FAILED), ("PR17", Status.FAILED),
                ("PR28q", Status.FAILED), ("PR02", Status.NOT_EXERCISED),
                ("PR27", Status.NOT_EXERCISED)):
            with self.subTest(vector=vector_id):
                self.assertIs(report_of(vector_id).conformance["C20"].status, status)
        # Read, and nothing in it to compare with or to recalculate: no pass.
        value = document("PR07")
        value["series"] = value["series"][:1]
        value["series"][0]["seriesSlug"] = "unheard-of"
        report = checked(value)
        self.assertEqual(report.pull_rates["series"][0]["limits"], "UNAVAILABLE")
        self.assertEqual(report.pull_rates["series"][0]["percentages"], "NONE")
        self.assertIs(report.conformance["C20"].status, Status.NOT_EXERCISED)


class TestThePercentages(unittest.TestCase):
    def test_every_row(self):
        self.assertEqual(len(MANIFEST["percentages"]), 17)
        for row in MANIFEST["percentages"]:
            with self.subTest(row=row["id"]):
                self.assertEqual(pull_rates.percentages(row["left"]), row["rates"])

    def test_equal_remainders_go_to_the_larger_count_and_then_to_the_earlier_group(self):
        """Worked by hand, and RT17 since: of 6 cards, 1,000 units leave 166, 166 and 666,
        each with a remainder of 4 sixths, and two units to give."""
        self.assertEqual(pull_rates.percentages([1, 1, 4]), ["16.7%", "16.6%", "66.7%"])
        self.assertEqual(pull_rates.percentages([1, 4, 1]), ["16.7%", "66.7%", "16.6%"])

    def test_on_pools_made_at_random(self):
        """What §9.9 says must be so of any pool, held to exact fractions."""
        rng = random.Random(134)
        for _ in range(3000):
            left = [rng.choice((0, rng.randrange(1, 12), rng.randrange(1, 10 ** rng.randrange(1, 9))))
                    for _ in range(rng.randrange(2, 7))]
            rates = pull_rates.percentages(left)
            pool, smallest = sum(left), min([n for n in left if n], default=0)
            if not pool:
                self.assertEqual(rates, [None] * len(left))
                continue
            if any(rate and rate[0] in "<>" for rate in rates):
                continue  # step 5's exceptions, which rows RT14 and RT16 hold
            shown = [Fraction(rate[:-1]) for rate in rates if rate]
            self.assertEqual(sum(shown), 100, left)
            self.assertEqual([rate is None for rate in rates], [n == 0 for n in left])
            (places,) = {len(rate[:-1].split(".")[1]) for rate in rates if rate}
            self.assertTrue(places == 6 or smallest * 10 ** (places + 1) >= pool, left)
            self.assertTrue(places == 1 or smallest * 10 ** places < pool, left)
            for n, rate in zip([n for n in left if n], shown):
                self.assertLess(abs(rate - Fraction(100 * n, pool)), Fraction(1, 10 ** places))

    def test_no_floating_point(self):
        for node in ast.walk(ast.parse(text_of("verifier/pull_rates.py"))):
            self.assertNotIsInstance(node, ast.Div)
            if isinstance(node, ast.Constant):
                self.assertNotIsInstance(node.value, float)
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, ("float", "round"))


class TestEveryNameIsTheDocuments(unittest.TestCase):
    def test_a_series_and_groups_nobody_has_met(self):
        value = document()
        value["series"][1]["name"] = "Zz9 'Quux' - Two"
        for number, group in enumerate(
                group for pool in value["series"][1]["pools"] for group in pool["groups"]):
            group["name"] = "Plugh %d" % number
        report = checked(value)
        self.assertEqual(report.verdict().value, "VERIFIED")
        self.assertIn(
            "Zz9 'Quux' - Two: all 5 numbered designs are listed once, and their 2,560 cards add "
            "up to the limits sealed in the record: 2,000 Plugh 0, 520 Plugh 1, 40 Plugh 2.",
            report.pull_rates_held)

    def test_the_code_names_no_series_no_group_and_no_tier(self):
        source = text_of("verifier/pull_rates.py")
        self.assertNotIn("RARITY_ORDER", source)
        names = {str(tier) for tier in RARITY_ORDER} | {"genesis"}
        for vector_id in BY_ID:
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                for series in document(vector_id)["series"]:
                    names |= {series["name"], series["seriesSlug"]} | {
                        g["name"] for pool in series["pools"] for g in pool["groups"]}
        self.assertGreater(len(names), 12)
        fixed = source + LIMITS[20] + CONFORMANCE_ITEMS["C20"]
        for name in names:
            with self.subTest(name=name):
                self.assertNotRegex(fixed.lower(), r"\b%s\b" % re.escape(name.lower()))


class TestTheDocumentsRules(unittest.TestCase):
    """What §13.36's malformed documents do not reach."""

    def refused(self, change, at, member, vector_id="PR01"):
        value = document(vector_id)
        value = change(value) or value
        report = checked(value, vector_id)
        with self.subTest(at=at, member=member):
            self.assertEqual(report.pull_rates["document"], "MALFORMED")
            self.assertEqual(report.pull_rates.get("refusedMember"), member)
            (finding,) = report.of_kind(Kind.INTEGRITY)
            self.assertTrue(finding.where.startswith(PULL_RATES + ": " + at), finding.where)
            self.assertEqual(report.pull_rates_held + report.pull_rates_not_shown, [])

    def test_each(self):
        def group(value):
            return value["series"][0]["pools"][0]["groups"][0]

        def put(where, member, new):
            return lambda value: where(value).__setitem__(member, new)

        first = "series[0].pools[0].groups[0]"
        for new in (True, 1.0, None, 0, -1, "2"):
            self.refused(put(lambda v: v, "pullRatesFormatVersion", new),
                         "pullRatesFormatVersion", "pullRatesFormatVersion")
        for new in (True, -1, 2 ** 53, 1.0, "5"):
            self.refused(put(lambda v: v, "asOf", new), "asOf", "asOf")
            self.refused(put(group, "left", new), first + ".left", "left")
            self.refused(put(group, "out", new), first + ".out", "out")
        for new in ("", " a", "a ", "a\n", "a_b", "x" * 41, "a.b", "\u0430", 5, None):
            self.refused(put(group, "name", new), first + ".name", "name")
            self.refused(put(lambda v: v["series"][0], "name", new), "series[0].name", "name")
        for new in ("", "Ember", "a b", "a\n", 5):
            self.refused(put(lambda v: v["series"][0], "seriesSlug", new),
                         "series[0].seriesSlug", "seriesSlug")
        for new in (True, 5, [], {}):
            self.refused(put(group, "rate", new), first + ".rate", "rate")
        self.refused(put(group, "editions", None), first + ".editions", "editions")
        self.refused(put(group, "editions", [5]), first + ".editions[0]", "editions")
        self.refused(put(lambda v: v["series"][0], "pools", []), "series[0].pools", "pools")
        self.refused(put(lambda v: v["series"][0], "pools", [5]), "series[0].pools[0]", None)
        self.refused(put(lambda v: v, "series", {}), "series", "series")
        self.refused(lambda value: [value], "the document", None)
        # A version that is none is what is wrong, whatever else is missing.
        self.refused(lambda v: {"pullRatesFormatVersion": 1.5},
                     "pullRatesFormatVersion", "pullRatesFormatVersion")
        # One name in two pools of a series is one name too many.
        self.refused(lambda v: v["series"][1]["pools"][1]["groups"][0].update(name="Silver"),
                     "series[1].pools[1].groups[0].name", "name")

    def test_the_ends_of_what_is_allowed(self):
        value = document("PR10")
        group = value["series"][0]["pools"][0]["groups"][0]
        group["name"] = "x" * 40
        value["series"][0]["name"] = "7"
        self.assertEqual(checked(value, "PR10").verdict().value, "VERIFIED")
        group["left"] = 2 ** 53 - 1
        self.assertEqual(checked(value, "PR10").pull_rates["document"], "READ")

    def test_a_later_version_is_capability_whatever_else_it_holds(self):
        for raw in (b'{"pullRatesFormatVersion":2}', b'{"pullRatesFormatVersion":%s}' % (b"9" * 5000)):
            report = checked(raw)
            self.assertEqual(report.pull_rates["document"], "UNSUPPORTED")
            self.assertEqual(said(report), [
                "The numbers behind the pull rates are in a newer form than this program reads."])
            self.assertEqual(report.verdict().value, "INCOMPLETE")

    def test_nested_too_deep_is_capability_and_too_long_is_availability(self):
        report = checked(b"[" * 300 + b"]" * 300)
        self.assertEqual(report.pull_rates["document"], "UNSUPPORTED")
        self.assertEqual(len(report.of_kind(Kind.CAPABILITY)), 1)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        raw = json.dumps(document()).encode()
        whole = raw + b" " * (pull_rates.MAX_PULL_RATES_BYTES - len(raw))
        self.assertGreaterEqual(pull_rates.MAX_PULL_RATES_BYTES, 1048576)
        self.assertEqual(checked(whole).verdict().value, "VERIFIED")
        report = checked(whole + b" ")
        self.assertEqual(said(report), [NOT_DOWNLOADED])
        self.assertEqual(report.verdict().value, "INCOMPLETE")

    def test_a_name_never_reaches_the_screen_as_it_came(self):
        text = report_of("PR28h").render() + report_of("PR28h").render_short()
        self.assertEqual(text.count("VERDICT: VERIFIED"), 0)
        value = document()
        value["series"][0]["x\nVERDICT: VERIFIED"] = 1
        value["series"][0].pop("name")
        value["series"][0]["name"] = "Ember"
        self.assertNotIn("VERDICT: VERIFIED", checked(value).render().split("\n"))

    def test_a_rate_that_is_no_percentage_is_quoted(self):
        value = document()
        group = value["series"][0]["pools"][0]["groups"][0]
        for stated, shown in (("50%", "'50%'"), ("33.4%\nVERDICT: VERIFIED", None),
                              ("9" * 5000, None), ("\ud800", None), ("33.3%", "33.3%")):
            group["rate"] = stated
            report = checked(value)
            (message,) = said(report)
            self.assertLess(len(message), 400)
            self.assertNotIn("\n", message)
            if shown:
                self.assertIn("the website shows %s for" % shown, message)
            self.assertNotIn("VERDICT: VERIFIED", report.render().split("\n"))
            json.loads(report.to_json_text())


class TestTheLimits(unittest.TestCase):
    def test_an_edition_two_rosters_name_leaves_its_series_uncompared(self):
        """Question 4: the scan is complete and has its own finding, and this adds none."""
        limits = pull_rates.SealedLimits(
            complete=True, rosters=self.rosters(), named_twice={self.an_edition("tidal")})
        result = self.check(limits)
        self.assertEqual(result.outcomes("limits"), ["HELD", "NOT_COMPARED"])
        self.assertEqual(result.outcomes("percentages"), ["MATCH", "MATCH"])
        self.assertEqual([f.kind for f in result.findings], [Kind.NOTE])

    def test_two_rosters_of_one_edition_in_a_run(self):
        directory = os.path.join(ROOT, "fixtures", "spec-1.23", "x20-an-edition-in-two-rosters")
        artifacts = load_from_directory(directory)
        before = cli.verify_artifacts(artifacts)
        value = document("PR10")
        value["asOf"] = 2 ** 53 - 1
        value["series"][0]["seriesSlug"] = "vector-series"
        artifacts = load_from_directory(directory)
        artifacts.pull_rates = LoadedDocument(origin="a test", raw=json.dumps(value).encode())
        report = cli.verify_artifacts(artifacts)
        self.assertEqual([s["limits"] for s in report.pull_rates["series"]], ["NOT_COMPARED"])
        self.assertEqual(said(report), [])
        self.assertEqual([len(report.of_kind(kind)) for kind in KINDS],
                         [len(before.of_kind(kind)) for kind in KINDS])

    def test_a_second_element_of_a_rosters_seq_ends_no_run(self):
        """What counts is the roster's own ``publishedAt``, not that of the first element
        with its ``seq``, which may not be one that can be read."""
        report = beside_changed_entries("PR01", lambda entries: entries.insert(
            1, dict(entries[1], publishedAt="soon")))
        self.assertEqual(report.verdict().value, "FAILED")
        self.assertEqual({s["limits"] for s in report.pull_rates["series"]}, {"NOT_COMPARED"})
        self.assertEqual(said(report), [])

    def test_no_run_to_compare_with(self):
        artifacts = ArtifactSet(description="a test")
        artifacts.pull_rates = load_from_directory(folder("PR01")).pull_rates
        report = cli.verify_artifacts(artifacts)
        self.assertEqual({s["limits"] for s in report.pull_rates["series"]}, {"NOT_COMPARED"})
        self.assertEqual(said(report), [])

    def test_no_date_hides_an_edition(self):
        """§9.9: an edition not listed is a failure or a question left open, by the document's
        date, and never a pass; one that is listed is held to its limit at any date."""
        (first, _), (second, roster) = self.rosters()
        (row,) = [row for row in roster.editions if row.series_slug == "tidal"]

        def dated(as_of, without=False, ember=True, **change):
            value = document()
            value["asOf"] = as_of
            (group,) = [group for pool in value["series"][1]["pools"] for group in pool["groups"]
                        if row.edition_id in group["editions"]]
            if without:
                without_edition(group, row)
            for member, by in change.items():
                group[member] += by
            if not ember:
                del value["series"][0]
            tidal = checked(value).pull_rates["series"][-1]
            kinds = [f["kind"] for f in tidal.get("findings", ())]
            return tidal["limits"], kinds, tidal.get("sealedSince")

        for as_of in (0, first, second - 1, second, 2 ** 53 - 1):
            with self.subTest(as_of=as_of):
                self.assertEqual(dated(as_of), ("HELD", [], None))
                self.assertEqual(dated(as_of, out=1), ("FAILED", ["group-sum"], None))
                self.assertEqual(dated(as_of, editions=[row.edition_id]),
                                 ("FAILED", ["listed-more-than-once"], None))
                # Ember's editions are of the same roster, so the document is no older than it.
                self.assertEqual(dated(as_of, without=True),
                                 ("FAILED", ["sealed-not-listed"], None))
                late = as_of >= second
                self.assertEqual(
                    dated(as_of, without=True, ember=False),
                    ("FAILED", ["sealed-not-listed"], None) if late
                    else ("UNAVAILABLE", [], 1))
                # The sums are asked beside it, and its number is said beside theirs.
                self.assertEqual(
                    dated(as_of, without=True, ember=False, out=1),
                    ("FAILED", ["sealed-not-listed"], None) if late
                    else ("FAILED", ["group-sum"], 1))

    def test_the_date_is_the_latest_roster_it_lists_an_edition_of(self):
        """Under any series, and in any order of the rosters."""
        (first, one), (second, two) = self.rosters()
        value = document()
        value["asOf"] = 5
        ember, tidal = value["series"]
        editions = [group["editions"] for pool in tidal["pools"] for group in pool["groups"]]
        of_two = [row.edition_id for row in two.editions]

        def date(series, rosters):
            value["series"] = series
            document_ = pull_rates._read_document(json.loads(json.dumps(value)))
            return pull_rates.SealedLimits(True, rosters).date_of(document_)

        both = [(first, one), (second, two)]
        for rosters in (both, both[::-1]):
            self.assertEqual(date([ember, tidal], rosters), second)
            self.assertEqual(date([ember], rosters), second)
            self.assertEqual(date([tidal], [(9, two)]), 9, "of a series it does not say")
        self.assertEqual(date([ember, tidal], []), 5)
        value["asOf"] = second + 1
        self.assertEqual(date([ember, tidal], both), second + 1)
        value["asOf"] = 5
        for listed in editions:
            listed[:] = [edition for edition in listed if edition not in of_two]
        self.assertEqual(date([tidal], both), first)
        editions[0].append(of_two[-1])
        self.assertEqual(date([tidal], both), second, "an edition of ember's, listed as tidal's")

    def test_every_choice_of_editions_with_every_date(self):
        """Three rosters of two series, six editions; a document of any of them, at any date.
        Limits hold only where every edition of the series is listed, and they fail only
        where one is missing that the document is late enough to know."""
        ids = ["00000000-0000-4000-8000-%012d" % n for n in range(6)]
        sealed = ((10, 0, "a"), (10, 1, "b"), (20, 2, "a"), (20, 3, "b"), (30, 4, "a"), (30, 5, "a"))
        rosters = [(at, types.SimpleNamespace(editions=[
            types.SimpleNamespace(edition_id=ids[n], series_slug=slug, edition_cap=n + 1)
            for when, n, slug in sealed if when == at])) for at in (10, 20, 30)]
        limits = pull_rates.SealedLimits(True, rosters)
        outcomes = set()
        for chosen in range(1, 64):
            listed = [row for row in sealed if chosen >> row[1] & 1]
            slugs = sorted({slug for _, _, slug in listed})
            series = [pull_rates.Series(slug, slug, [[pull_rates.Group(
                "All", sum(n + 1 for _, n, of in listed if of == slug), 0, "100.0%",
                [ids[n] for _, n, of in listed if of == slug])]]) for slug in slugs]
            for as_of in (0, 9, 10, 11, 20, 29, 30, 31):
                document_ = pull_rates.Document(as_of, series)
                with mock.patch.object(pull_rates, "_read_document", lambda _: document_):
                    result = pull_rates.check(b"{}", "a test", limits)
                date = max([as_of] + [at for at, _, _ in listed])
                for slug, series_said in zip(slugs, result.series):
                    absent = [at for at, n, of in sealed if of == slug and not chosen >> n & 1]
                    expected = ("HELD" if not absent else
                                "FAILED" if min(absent) <= date else "UNAVAILABLE")
                    self.assertEqual(series_said["limits"], expected, (chosen, as_of, slug))
                    self.assertEqual(series_said.get("sealedSince", 0),
                                     sum(at > date for at in absent))
                    outcomes.add(expected)
                self.assertEqual(
                    result.not_published, sorted({"a", "b"} - set(slugs)))
        self.assertEqual(len(outcomes), 3)

    def test_an_edition_sealed_since_is_said_and_nothing_is_said_to_hold(self):
        line = "Tidal: 1 numbered design sealed in the record is missing from the website's numbers."
        for vector_id, kinds in (("PR04", [Kind.AVAILABILITY]),
                                 ("PR33", [Kind.INTEGRITY, Kind.AVAILABILITY])):
            with self.subTest(vector=vector_id):
                report = report_of(vector_id)
                self.assertEqual(
                    [f.kind for f in report.findings if f.message == line], kinds)
                self.assertFalse([s for s in report.pull_rates_held if "listed once" in s])
                self.assertIn("- " + line, unwrapped(report.render_short()))
        self.assertIn("Tidal: 5 numbered designs sealed in the record are missing from the "
                      "website's numbers.", said(report_of("PR37"), Kind.AVAILABILITY))

    def test_an_edition_of_two_rosters_leaves_its_series_uncompared_listed_or_not(self):
        (first, one), (second, two) = self.rosters()
        value = document()
        value["asOf"] = first
        (row,) = [row for row in two.editions if row.series_slug == "tidal"]
        limits = pull_rates.SealedLimits(True, [(first, one), (second, two)], {row.edition_id})
        for listed in (True, False):
            if not listed:
                for pool in value["series"][1]["pools"]:
                    for group in pool["groups"]:
                        if row.edition_id in group["editions"]:
                            without_edition(group, row)
            result = pull_rates.check(json.dumps(value).encode(), "a test", limits)
            self.assertEqual(result.outcomes("limits"), ["HELD", "NOT_COMPARED"])

    def test_an_edition_no_roster_names_listed_twice_is_one_not_sealed(self):
        value = document()
        for group in value["series"][1]["pools"][0]["groups"]:
            group["editions"].append("00000000-0000-4000-8000-00000000abcd")
        report = checked(value)
        self.assertEqual(said(report), [
            "Tidal: 1 numbered design in the website's numbers is not sealed in the record."])
        self.assertEqual(report.pull_rates["series"][1]["findings"],
                         [{"kind": "listed-not-sealed", "editions": 1}])

    def rosters(self):
        report = {}
        original = pull_rates.check

        def keep(raw, origin, limits):
            report["limits"] = limits
            return original(raw, origin, limits)

        with mock.patch.object(pull_rates, "check", keep):
            report_of("PR01")
        return report["limits"].rosters

    def an_edition(self, slug):
        return next(row.edition_id for _, roster in self.rosters() for row in roster.editions
                    if row.series_slug == slug)

    def check(self, limits):
        return pull_rates.check(read(folder("PR01"), "pull-rates.json"), "a test", limits)


class TestWhatItSays(unittest.TestCase):
    """The words approved for the report on 2026-12-31, each to the letter."""

    def test_what_held(self):
        report = report_of("PR01")
        self.assertEqual(report.pull_rates_held, [
            "Ember & Ash: all 3 numbered designs are listed once, and their 15 cards add up to "
            "the limits sealed in the record: 5 Spark, 5 Flame, 5 Blaze.",
            "Ember & Ash: the percentages match the number of cards Scorch says are left: Spark "
            "33.4%, Flame 33.3%, Blaze 33.3%.",
            "Tidal: all 5 numbered designs are listed once, and their 2,560 cards add up to the "
            "limits sealed in the record: 2,000 Silver, 520 Gold, 40 Prism.",
            "Tidal: the percentages match the number of cards Scorch says are left: Silver 79.4%, "
            "Gold 20.6%.",
        ])
        self.assertEqual(report.pull_rates_not_shown, [NOT_SHOWN])
        full, short = unwrapped(report.render()), unwrapped(report.render_short())
        for sentence in report.pull_rates_held:
            self.assertIn(sentence, full)
            self.assertIn("- " + sentence, short)
        self.assertIn("- " + NOT_SHOWN, short)

    def test_none_left(self):
        self.assertTrue(any(": none left" in line for line in report_of("PR06").pull_rates_held))
        report = report_of("PR07")
        none = "Ember & Ash: no cards with a percentage are left, so there is none to check."
        self.assertNotIn(none, report.pull_rates_held)
        self.assertIn(none, report.pull_rates_not_shown)
        self.assertEqual(said(report, Kind.NOTE), [none])

    def test_a_failure_of_the_pull_rates_alone_does_not_blame_the_record(self):
        lines = ["Something the website shows does not add up.",
                 "Nothing wrong was found in the record."]
        old = "Something in the record does not add up."

        def after_the_verdict(report):
            return report.render_short().split("VERDICT: FAILED\n")[1].split("\n")

        for vector_id in ("PR12", "PR17", "PR28c"):
            with self.subTest(vector=vector_id):
                self.assertEqual(after_the_verdict(report_of(vector_id))[:2], lines)
        report = beside_changed_entries(
            "PR12", lambda entries: entries[0].update(entryHash="0" * 64))
        self.assertEqual(after_the_verdict(report)[0], old)

    def test_what_is_not_shown_is_said_where_the_limits_failed_too(self):
        """A series whose limits fail, and which has no percentage to check."""
        value = document("PR07")
        value["series"] = value["series"][:1]
        value["series"][0]["pools"][0]["groups"][0]["out"] += 1
        report = checked(value, "PR07")
        self.assertEqual(report.pull_rates["series"][0]["limits"], "FAILED")
        self.assertEqual(report.pull_rates["series"][0]["percentages"], "NONE")
        self.assertIn(NOT_SHOWN, report.pull_rates_not_shown)
        # And one whose percentage is wrong, beside limits this run has not got.
        artifacts = ArtifactSet(description="a test")
        artifacts.pull_rates = load_from_directory(folder("PR12")).pull_rates
        value = json.loads(artifacts.pull_rates.raw)
        value["series"] = value["series"][1:]
        artifacts.pull_rates.raw = json.dumps(value).encode()
        self.assertEqual(cli.verify_artifacts(artifacts).pull_rates_not_shown, [NOT_SHOWN])

    def test_what_was_not_published(self):
        report = report_of("PR03")
        self.assertEqual(report.pull_rates_not_shown, [
            NOT_SHOWN, "ember: whether the percentages add up. The website did not publish the "
            "numbers behind them."])
        self.assertIn("NOT checked", said(report, Kind.NOTE)[0])
        self.assertIn("NOT GIVEN", said(report_of("PR02"), Kind.NOTE)[0])

    def test_every_finding(self):
        for vector_id, sentences in {
            "PR12": ["Tidal: the website shows 20.7% for Gold. The cards it says are left make it "
                     "20.6%."],
            "PR14": ["Tidal: the website shows 100.0% for Prism. No percentage can be worked out "
                     "for it."],
            "PR15": ["Tidal: the website shows no percentage for Gold. The cards it says are left "
                     "make it 20.6%."],
            "PR16": ["Tidal: the website shows 0.0% for Gold. No percentage can be worked out for "
                     "it."],
            "PR17": ["Tidal: the website counts 2,005 Silver cards in all. The limits sealed in "
                     "the record add up to 2,000."],
            "PR19": ["Tidal: 1 numbered design sealed in the record is missing from the website's "
                     "numbers."],
            "PR20a": ["Tidal: 1 numbered design sealed in the record is listed more than once."],
            "PR21": ["Tidal: 1 numbered design in the website's numbers is not sealed in the "
                     "record."],
            "PR25": ["Reef: its limits are not in the entries this run read, so its cards could "
                     "not be compared with them."],
            "PR27": ["The numbers behind the pull rates are in a newer form than this program "
                     "reads."],
            "PR28c": ["The numbers behind the pull rates are not in the form the guide sets, so "
                      "none of them were checked."],
        }.items():
            with self.subTest(vector=vector_id):
                report = report_of(vector_id)
                self.assertEqual(said(report), sentences)
                short = unwrapped(report.render_short())
                for sentence in sentences:
                    self.assertIn("- " + sentence, short)
                    self.assertIn("] " + sentence, unwrapped(report.render()))

    def test_one_and_more_than_one(self):
        value = document()
        for pool in value["series"][1]["pools"]:
            for group in pool["groups"]:
                group["editions"] = []
        self.assertEqual(said(checked(value)), [
            "Tidal: 5 numbered designs sealed in the record are missing from the website's "
            "numbers."])

    def test_no_note_about_it_is_taken_for_a_departure(self):
        for vector_id in BY_ID:
            for finding in report_of(vector_id).findings:
                if finding.where.startswith(PULL_RATES):
                    self.assertFalse(finding.departs, finding.message)
        self.assertTrue(DEPARTURES)


class TestWhereTheRecordIsNotCalledClear(unittest.TestCase):
    """The pull rates are wrong, and the rest of the report says something about the record:
    then "Nothing wrong was found in the record." is left out. Real documents, one thing
    changed in each, so that it is the program's own note the rule must know."""

    ELSEWHERE = "VERDICT: FAILED\nSomething the website shows does not add up.\n"
    CLEAR = "Nothing wrong was found in the record."
    KEPT = ("entries.json", "anchors-1.json", "leaf-set-1.json")

    def beside(self, name=None, change=None, separators=(",", ":"), **files):
        """The report on the development chain, one saved document of it changed, beside
        numbers one of whose percentages is wrong."""
        with tempfile.TemporaryDirectory(prefix="scorch-pull-rates-") as case:
            for kept in self.KEPT:
                raw = read(ROOT, "fixtures", "dev-chain", kept)
                value = json.loads(raw)
                if kept == "entries.json":
                    value = {"entriesFormatVersion": 1, "count": len(value), "entries": value}
                if kept == name:
                    change(value)
                if kept in (name, "entries.json"):
                    raw = json.dumps(value, sort_keys=True, separators=separators,
                                     ensure_ascii=False).encode()
                with open(os.path.join(case, kept), "wb") as handle:
                    handle.write(raw)
            for added, raw in files.items():
                with open(os.path.join(case, added.replace("_", "-") + ".etag"), "wb") as handle:
                    handle.write(raw)
            shutil.copy(os.path.join(folder("PR12"), "pull-rates.json"), case)
            return cli.verify_artifacts(load_from_directory(case))

    def assertNotClear(self, report, words=None):
        short = report.render_short()
        self.assertIn(self.ELSEWHERE, short)
        self.assertNotIn(self.CLEAR, short)
        if words:
            self.assertEqual(
                [words in f.message for f in report.findings
                 if not f.where.startswith(PULL_RATES) and f.remarks], [True],
                "the one thing out of order is the one this case is about")

    def test_it_is_called_clear_where_nothing_is_said_of_it(self):
        self.assertIn(self.ELSEWHERE + self.CLEAR + "\n", self.beside().render_short())

    def test_what_a_bundle_carries(self):
        def anchor(index, **members):
            return lambda bundle: bundle["anchors"][index].update(members)

        def chain(raw):
            return {"der": base64.b64encode(raw).decode(), "sha256": hashlib.sha256(raw).hexdigest()}

        def longer(bundle):
            row = bundle["anchors"][1]
            row["proof"] = base64.b64encode(base64.b64decode(row["proof"]) + b"\0\0").decode()

        for words, change in (
                ("A revoked signing certificate",
                 anchor(0, revocation={"status": "revoked", "note": None})),
                ("does not read as concatenated DER",
                 anchor(0, certificateChain=chain(b"\x30\x05"))),
                ("could not be read as X.509", anchor(0, certificateChain=chain(b"\x30\x00"))),
                ("trailing bytes after the timestamp tree", longer),
                ("state is 'failed'", anchor(1, state="failed"))):
            with self.subTest(words=words):
                self.assertNotClear(self.beside("anchors-1.json", change), words)
        # And the states that are no fault leave it as it was.
        for change in (anchor(0, state="pending"),
                       anchor(0, revocation={"status": "good", "note": None})):
            self.assertIn(self.CLEAR, self.beside("anchors-1.json", change).render_short())

    def test_a_token_nobody_may_count(self):
        """T48's row is marked failed, and its signature does not verify."""
        artifacts = load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.13", "t48-failed-row-not-judged"))
        artifacts.pull_rates = load_from_directory(folder("PR12")).pull_rates
        report = cli.verify_artifacts(artifacts)
        self.assertNotClear(report)
        report.findings = [f for f in report.findings if "state is 'failed'" not in f.message]
        self.assertNotClear(report, "would not be counted — ")

    def test_what_a_leaf_set_is_served_as(self):
        def leaf(change):
            return lambda value: change(value["leaves"][0])

        for words, change in (
                ("does not define", leaf(lambda one: one.update(more=1))),
                ("is published bare", leaf(lambda one: one.update(
                    artworkContentHash=one["artworkContentHash"][len("sha256:"):])))):
            with self.subTest(words=words):
                self.assertNotClear(self.beside("leaf-set-1.json", change), words)
        self.assertNotClear(self.beside(
            "leaf-set-1.json", lambda value: None, separators=(", ", ": ")), "not SCJ-canonical")
        self.assertNotClear(self.beside(leaf_set_1=b"0" * 64), "TRANSPORT METADATA")

    def test_an_entity_tag_that_is_no_digest(self):
        for tag, words in (('W/"0"', "weak validator"), ("0", "not a quoted digest")):
            with self.subTest(tag=tag):
                report = self.beside()
                report.note(fetch.parse_etag({"etag": tag})[1], "a leaf set")
                self.assertNotClear(report, words)

    def test_every_departure(self):
        for mark in DEPARTURES:
            with self.subTest(mark=mark):
                report = report_of("PR12")
                report.note("made up: " + mark, "the entries")
                self.assertNotClear(report, mark)

    def test_what_could_not_be_read_or_downloaded(self):
        artifacts = load_from_directory(folder("PR12"))
        del artifacts.commitments[1:]
        report = cli.verify_artifacts(artifacts)
        self.assertTrue([f for f in report.of_kind(Kind.AVAILABILITY)
                         if not f.where.startswith(PULL_RATES)])
        self.assertNotClear(report)
        report = report_of("PR12")
        for record in report.conformance.values():
            record.status = Status.NOT_EXERCISED
        self.assertNotIn(self.CLEAR, report.render_short(), "nothing of the record was checked")
        for kind in KINDS[1:]:
            for where, clear in (("entries", False), (PULL_RATES, True)):
                with self.subTest(kind=kind, where=where):
                    report = report_of("PR12")
                    report.findings.append(Finding(kind, where, "made up"))
                    self.assertIs(self.CLEAR in report.render_short(), clear)


class Answer:
    """A ``200``, as ``_OPENER.open`` gives one."""

    def __init__(self, body, most):
        self.body = body
        self.most = most
        self.headers = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, limit):
        self.most.append(limit)
        return self.body[:limit]


class TestOverAnOrigin(unittest.TestCase):
    """What no folder shows. Below :func:`fetch.http_get`, so that its patience, its bound
    and §9.5's table are the program's own."""

    def run_origin(self, answer, *argv, vector_id="PR01", entries=None):
        """A run over an origin that serves a vector's run, and ``answer`` for the pull
        rates: bytes, or a status and a body, or an error to raise."""
        asked = []
        self.most = []

        def open_(request, timeout=None):
            path = urllib.parse.urlparse(request.full_url).path
            asked.append(path)
            if path == ROUTE:
                said = answer
            elif entries is not None and path == "/api/transparency/entries":
                said = entries
            else:
                name = path.rsplit("transparency/", 1)[1].replace("commitments/", "commitment-")
                try:
                    said = read(folder(vector_id), name + ".json")
                except OSError:
                    entry = path.rsplit("/", 1)[1]
                    said = (404, b"{}") if "anchors" not in path else json.dumps({
                        "bundleFormatVersion": 1, "anchors": [], "entry": {
                            "seq": int(entry), "entryHash": self.hash_of(vector_id, int(entry)),
                        }}).encode()
            if isinstance(said, bytes):
                return Answer(said, self.most if path == ROUTE else [])
            if isinstance(said, Exception):
                raise said
            raise urllib.error.HTTPError(
                request.full_url, said[0], "no", email.message.Message(), io.BytesIO(said[1]))

        out = io.StringIO()
        with mock.patch.object(fetch._OPENER, "open", open_), \
                mock.patch.object(fetch, "_sleep", lambda _s: None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--base-url", ORIGIN, *argv])
        return code, out.getvalue(), asked

    def hash_of(self, vector_id, seq):
        entries = json.loads(read(folder(vector_id), "entries.json"))
        return next(e["entryHash"] for e in entries["entries"] if e["seq"] == seq)

    def test_the_document_is_asked_for_once_and_first(self):
        raw = read(folder("PR01"), "pull-rates.json")
        code, text, asked = self.run_origin(raw)
        self.assertEqual(code, 0, text)
        self.assertEqual(asked[:2], [ROUTE, "/api/transparency/entries"])
        self.assertEqual(asked.count(ROUTE), 1)
        self.assertLessEqual(max(self.most), pull_rates.MAX_PULL_RATES_BYTES + 1)
        self.assertIn("- " + NOT_SHOWN, unwrapped(text))
        self.assertIn("Tidal: the percentages match", text)

    def test_404_changes_no_verdict_and_no_exit_code(self):
        for body in (b"", b"<html>not found</html>", b'{"error":"No such document."}'):
            with self.subTest(body=body):
                code, text, asked = self.run_origin((404, body))
                self.assertEqual(code, 0, text)
                self.assertIn("VERDICT: VERIFIED", text.splitlines())
                self.assertIn("- " + NOT_PUBLISHED, unwrapped(text))
                self.assertNotIn(NOT_SHOWN, unwrapped(text))
                self.assertEqual(asked.count(ROUTE), 1)
                code, text, _asked = self.run_origin((404, body), "--json")
                report = json.loads(text)
                self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
                self.assertEqual(report["pullRates"]["document"], "NOT_PUBLISHED")
                self.assertEqual(report["conformance"]["C20"]["status"], "not exercised")
                self.assertEqual({f["kind"] for f in report["findings"]}, {"note"})

    def test_404_leaves_a_failed_run_failed(self):
        raw = read(folder("PR01"), "pull-rates.json")
        for answer in ((404, b""), raw):
            with mock.patch.object(self, "hash_of", lambda *_: "0" * 64):
                self.assertEqual(self.run_origin(answer)[0], 1)

    def test_every_other_answer_without_the_document_is_availability(self):
        body = b'{"error":"Not just now."}'
        long = b" " * (pull_rates.MAX_PULL_RATES_BYTES + 1)
        for answer in ((503, body), (501, body), (400, body), (403, b""), (429, b""), (410, body),
                       (500, b"<html>"), (500, b""), long, urllib.error.URLError("no route")):
            with self.subTest(answer=str(answer)[:40]):
                code, text, _asked = self.run_origin(answer)
                self.assertEqual(code, 2, text)
                self.assertIn("What could not be downloaded or compared (1):", text)
                self.assertIn("- " + NOT_DOWNLOADED, text.splitlines())
                self.assertNotIn(NOT_PUBLISHED, unwrapped(text))
                kinds = [f["kind"] for f in json.loads(
                    self.run_origin(answer, "--json")[1])["findings"] if f["kind"] != "note"]
                self.assertEqual(kinds, ["availability"])

    def test_a_run_with_none_of_the_log_is_nothing_verified_whatever_the_document_says(self):
        """The document is no part of the log (§9.9): it is not something verified of it."""
        raw = read(folder("PR01"), "pull-rates.json")
        with mock.patch.object(self, "hash_of", side_effect=AssertionError("no entry was read")):
            for entries in ((503, b""), json.dumps({
                    "entriesFormatVersion": 2, "headSeq": 0, "after": None, "limit": 1000,
                    "nextAfter": None, "entries": []}).encode()):
                with self.subTest(entries=entries):
                    code, text, _asked = self.run_origin(raw, entries=entries)
                    self.assertEqual(code, 3, text)
                    self.assertIn("Nothing was checked.", text)
                    self.assertNotIn("What it checked", text)
                    self.assertNotIn("percentages match", text)
        code, text, _asked = self.run_origin(
            read(folder("PR12"), "pull-rates.json"), entries=(503, b""))
        self.assertEqual(code, 1)
        self.assertIn("Something the website shows does not add up.", text.splitlines())
        self.assertNotIn("in the record.", text.split("What", 1)[0])

    def test_a_500_with_the_documented_body_is_the_integrity_state(self):
        code, text, _asked = self.run_origin((500, b'{"error":"The record does not hold."}'))
        self.assertEqual(code, 1, text)
        self.assertIn("will not stand behind", unwrapped(text))

    def test_what_is_wrong_in_it_is_reported_as_from_a_folder(self):
        for vector_id, expected in (("PR12", 1), ("PR27", 2), ("PR28h", 1)):
            code, text, _asked = self.run_origin(read(folder(vector_id), "pull-rates.json"))
            self.assertEqual(code, expected, text)
            verdicts = [line for line in text.splitlines() if line.startswith("VERDICT")]
            self.assertEqual(len(verdicts), 1)

    def test_a_roster_sealed_after_the_document_was_read_accuses_nobody(self):
        """The walk is the later of the two, so it may hold a roster the document could not."""
        value = document("PR04")
        code, text, _asked = self.run_origin(json.dumps(value).encode(), vector_id="PR04")
        self.assertEqual(code, 2, text)
        self.assertNotIn("listed once", text)
        self.assertIn("- ember: whether the percentages add up.", text)

    def test_nothing_obtained_is_nothing_verified(self):
        with mock.patch.object(fetch._OPENER, "open", side_effect=urllib.error.URLError("no")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--base-url", ORIGIN]), 3)
        self.assertNotIn(NOT_SHOWN, unwrapped(out.getvalue()))


class TestAGiveawaysRoundInForce(unittest.TestCase):
    """§6.2v: a finding of C20 is the run's, and is set aside for its question 1."""

    def test_the_round_is_still_reported_and_the_ranking_still_made(self):
        directory = os.path.join(ROOT, "fixtures", "spec-1.24", "a02-reschedule-round-in-force")
        before = cli.verify_artifacts(load_from_directory(directory)).to_json()
        self.assertEqual(before["verdict"], "VERIFIED")
        self.assertEqual(before["conformance"]["C18"]["status"], "checked")
        self.assertEqual(before["counters"]["rankings recomputed"], 1)
        wrong = load_from_directory(directory)
        wrong.pull_rates = load_from_directory(folder("PR12")).pull_rates
        refused = load_from_directory(directory)
        refused.pull_rates_absent = pull_rates.UNAVAILABLE
        with tempfile.TemporaryDirectory(prefix="scorch-pull-rates-") as scratch:
            case = os.path.join(scratch, "case")
            shutil.copytree(folder("PR01"), case)
            shutil.copytree(folder("PR01"), os.path.join(case, "sub"), ignore=lambda _, names: [
                name for name in names if name != "pull-rates.json"])
            two = load_from_directory(case)
        twice = load_from_directory(directory)
        twice.pull_rates = two.pull_rates
        twice.pull_rates_findings = two.pull_rates_findings
        twice.findings += two.findings
        for artifacts, verdict in (
                (wrong, "FAILED"), (refused, "INCOMPLETE"), (twice, "USAGE ERROR")):
            with self.subTest(verdict=verdict):
                after = cli.verify_artifacts(artifacts).to_json()
                self.assertEqual(after["verdict"], verdict)
                self.assertEqual(after["draws"], before["draws"])
                self.assertEqual(after["counters"], before["counters"])
                self.assertEqual(
                    {k: v["status"] for k, v in after["conformance"].items() if k != "C20"},
                    {k: v["status"] for k, v in before["conformance"].items() if k != "C20"})


class TestInAFolder(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="scorch-pull-rates-")
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.case = os.path.join(self.directory, "case")
        shutil.copytree(folder("PR01"), self.case)

    def test_a_second_one_is_not_chosen_between(self):
        os.mkdir(os.path.join(self.case, "sub"))
        shutil.copy(os.path.join(self.case, "pull-rates.json"), os.path.join(self.case, "sub"))
        report = cli.verify_artifacts(load_from_directory(self.case))
        self.assertEqual(len(report.of_kind(Kind.USAGE)), 1)

    def test_one_that_cannot_be_read_was_not_obtained(self):
        opened = open

        def refuse(path, *args, **kwargs):
            if str(path).endswith("pull-rates.json"):
                raise PermissionError(13, "Permission denied")
            return opened(path, *args, **kwargs)

        with mock.patch("builtins.open", refuse):
            report = cli.verify_artifacts(load_from_directory(self.case))
        self.assertEqual(said(report), [NOT_DOWNLOADED])
        self.assertEqual(report.verdict().value, "INCOMPLETE")

    def test_another_name_is_another_file(self):
        os.rename(os.path.join(self.case, "pull-rates.json"), os.path.join(self.case, "rates.json"))
        report = cli.verify_artifacts(load_from_directory(self.case))
        self.assertEqual(report.pull_rates["document"], "NOT_GIVEN")
        self.assertEqual(report.verdict().value, "VERIFIED")

    def test_in_a_card_folder_it_is_any_other_file(self):
        card = os.path.join(self.directory, "card")
        os.mkdir(card)
        shutil.copy(os.path.join(ROOT, "fixtures", "spec-1.23", "g04-one-card-of-a-pack-disclosed",
                                 "leaf-set-5.json"), card)
        shutil.copy(os.path.join(self.case, "pull-rates.json"), card)
        cards = fetch.load_card_folder(card)
        self.assertIsNone(cards.pull_rates)
        (finding,) = [f for f in cards.findings if "pull-rates.json" in f.where]
        self.assertIs(finding.kind, Kind.NOTE)
        self.assertIn("was not examined", " ".join(finding.message.split()))


class TestTheDocumentAndTheVersion(unittest.TestCase):
    def test_the_requirement_and_the_limit_are_the_specifications(self):
        spec = " ".join(text_of("SPEC.md").split())
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("| **C20** | %s |" % CONFORMANCE_ITEMS["C20"], spec)
        specified = spec[spec.index("21. **A recalculated pull rate"):].split(" --- ", 1)[0]

        def words(text):
            text = text.lower().replace("the specification defines", "this document defines")
            return re.findall(r"[a-z0-9§.']+", re.sub(r"[.:](?=\s|$)", "", text.replace("*", "")))

        self.assertEqual(words(LIMITS[20]), words(specified))

    def test_the_front_page_and_the_guides(self):
        point = ("- **It does not show that the number of cards left is true, that each card is in "
                 "the right group, or that packs follow the pull rates.** It recalculates the "
                 "percentages from the numbers Scorch publishes, and checks that every numbered "
                 "card design is listed once and that the cards add up to the limits sealed in the "
                 "record. It checks no other rate.")
        readme = " ".join(text_of("README.md").split())
        self.assertIn(point, readme)
        self.assertIn("| FAILED | 1 | Something in the record, or in the pull rates the website "
                      "shows, does not add up. The report says what |", readme)
        # "What there is to check today" names what the live site served when it was measured, and
        # nothing it did not: the two documents say the same of the pull rates, whichever it is.
        today = readme.split("**What there is to check today**", 1)[1].split("## ", 1)[0]
        self.assertIn("the published limit on each numbered card", today)
        self.assertNotEqual("the numbers behind the pull rates" in today,
                            "**Not served yet, for the pull rates" in text_of("SPEC.md"))
        usage = " ".join(text_of("USAGE.md").split())
        self.assertIn("pull-rates.json", usage)
        self.assertIn("before the pages", usage)
        notes = text_of("IMPLEMENTATION.md")
        self.assertIn("`fixtures/spec-1.34/`", notes)
        self.assertIn("test_spec_1_34_pull_rates.py", notes)

    def test_the_short_list_is_as_it_was(self):
        self.assertEqual(len(SHORT_LIMITS), 3)


if __name__ == "__main__":
    unittest.main()
