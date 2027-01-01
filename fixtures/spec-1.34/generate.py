#!/usr/bin/env python3
"""Build every file under fixtures/spec-1.34/ from SPEC 1.34's prose.

    python3 fixtures/spec-1.34/generate.py            # write the files
    python3 fixtures/spec-1.34/generate.py --check    # rebuild in memory, compare byte for byte

The values come from hashlib, struct and json; os and sys only find and write files. It
imports neither this repository's verifier nor any publisher code, and reads no other
fixture. Every constant marked PRINTED is copied from section 13.36, and the script stops
before writing anything if what it builds from the prose is not what section 13.36 prints.

Every percentage, and each case's `expect` block, is written by hand from section 9.9,
but for RT15's, which came from a private evaluator, and RT17's, which a review gave (CLEANROOM.md). Nothing in this file makes a percentage or evaluates a case: there is nothing here to
agree with. Every series, group and count is made up.
"""

import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


# --------------------------------------------------------------------------- primitives


def sha(b):
    return hashlib.sha256(b).digest()


def u8(n):
    return struct.pack(">B", n)


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def lp(b):
    return u32(len(b)) + b


def label(text):
    """32 reproducible bytes for a value nothing here reads. NOT random."""
    return sha(("scorch-verifier fixtures/spec-1.34: " + text).encode("ascii"))


def compact(obj):
    """JSON with no whitespace, members in insertion order (an ordinary response)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def scj(obj):
    """SCJ (section 1) for what is used here: ASCII strings, integers, arrays, objects."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


# --------------------------------------------------------------------------- section 5's tree


# --------------------------------------------------------------------------- the rosters (6.2q) and their entries (6.3)

MEMBERS = ("seq", "entryHash", "prevEntryHash", "merkleRoot", "leafCount", "salt", "publishedAt",
           "formatVersion", "entryType", "correctsSeq", "correctionReason", "tierStats",
           "drawOpenSeq", "supplyTag")


def edition_id(n):
    return "1a2b3c4d-%04x-4a00-8000-000000000036" % n


def roster_document(name, rows):
    """`rows`: (edition number, seriesSlug, cardCode, editionCap), ascending by edition."""
    return scj({
        "commitment": "supply_roster",
        "documentVersion": 1,
        "editions": [{
            "artworkContentHash": "sha256:" + label("artwork %04x" % n).hex(),
            "cardCode": code,
            "editionCap": cap,
            "editionId": edition_id(n),
            "metadataContentHash": "sha256:" + label("metadata %04x" % n).hex(),
            "seriesSlug": slug,
        } for n, slug, code, cap in rows],
        "slotCount": sum(cap for _n, _s, _c, cap in rows),
        # A label, and not the root of a tree: nothing a stranger holds could show it (6.2q).
        "slotRoot": label("slot root " + name).hex(),
    })


def roster_entry(seq, previous, published_at, document):
    entry = {
        "seq": seq, "prevEntryHash": previous, "merkleRoot": sha(document).hex(), "leafCount": 0,
        "salt": label("salt %d" % seq).hex(), "publishedAt": published_at, "formatVersion": 6,
        "entryType": "supply_roster", "correctsSeq": 0, "correctionReason": "", "tierStats": [],
        "drawOpenSeq": 0, "supplyTag": "00" * 32,
    }
    salt = bytes.fromhex(entry["salt"])
    entry["entryHash"] = sha(
        b"scorch:entry:v1" + (b"\x00" * 32 if previous is None else bytes.fromhex(previous))
        + sha(document) + u64(seq) + u64(published_at) + u64(0) + u32(6) + u8(8) + u64(0) + u32(0)
        + u32(len(salt)) + salt + u32(0) + u64(0) + lp(b"\x00" * 32)).hex()
    return {name: entry[name] for name in MEMBERS}


ROSTER_ONE = roster_document("one", [
    (0x01, "tidal", "TID-001-S", 1200), (0x02, "tidal", "TID-002-S", 800),
    (0x03, "tidal", "TID-001-G", 500), (0x04, "tidal", "TID-001-P", 40)])
ROSTER_TWO = roster_document("two", [
    (0x05, "tidal", "TID-003-G", 20), (0x11, "ember", "EMB-001-S", 5),
    (0x12, "ember", "EMB-001-F", 5), (0x13, "ember", "EMB-001-B", 5)])
ROSTER_REEF = roster_document("reef", [(0x21, "reef", "REE-001-K", 749), (0x22, "reef", "REE-001-P", 1)])
ROSTER_VAST = roster_document("vast", [
    (0x31, "vast", "VAS-001-D", 200000000), (0x32, "vast", "VAS-001-G", 1)])

ROSTER_AGAIN = roster_document("again", [(0x02, "tidal", "TID-002-S", 800)])

ONE = roster_entry(1, None, 1798790400000, ROSTER_ONE)
TWO = roster_entry(2, ONE["entryHash"], 1798794000000, ROSTER_TWO)
AGAIN = roster_entry(3, TWO["entryHash"], 1798797000000, ROSTER_AGAIN)
REEF = roster_entry(1, None, 1798790400000, ROSTER_REEF)
VAST = roster_entry(1, None, 1798790400000, ROSTER_VAST)

AS_OF = 1798797600000


# --------------------------------------------------------------------------- the documents (9.9)


def group(name, left, out, rate, *editions):
    return {"name": name, "left": left, "out": out, "rate": rate,
            "editions": [edition_id(n) for n in editions]}


def series(slug, name, *pools):
    return {"seriesSlug": slug, "name": name, "pools": [{"groups": list(p)} for p in pools]}


def document(*members, **changes):
    return dict({"pullRatesFormatVersion": 1, "asOf": AS_OF, "series": list(members)}, **changes)


SILVER = group("Silver", 1990, 10, "79.4%", 0x01, 0x02)
GOLD = group("Gold", 515, 5, "20.6%", 0x03, 0x05)
PRISM = group("Prism", 39, 1, None, 0x04)
TIDAL = series("tidal", "Tidal", [SILVER, GOLD], [PRISM])
SPARK = group("Spark", 4, 1, "33.4%", 0x11)
FLAME = group("Flame", 4, 1, "33.3%", 0x12)
BLAZE = group("Blaze", 4, 1, "33.3%", 0x13)
EMBER = series("ember", "Ember & Ash", [SPARK, FLAME, BLAZE])


# Without edition 0002 and its 800 cards, and with the percentages the rest make.
HIDDEN_SILVER = group("Silver", 1195, 5, "69.9%", 0x01)
HIDDEN_GOLD = group("Gold", 515, 5, "30.1%", 0x03, 0x05)
HIDDEN_OLD_GOLD = group("Gold", 498, 2, "29.4%", 0x03)
HIDDEN_OLD_SILVER = dict(HIDDEN_SILVER, rate="70.6%")

# Section 13.36's table of percentages: (what is left, in the document's order; the rates).
RATES = [
    ("RT01", [900, 300, 120], ["68.2%", "22.7%", "9.1%"], "one decimal: the smallest is over 1%"),
    ("RT02", [1, 1, 1], ["33.4%", "33.3%", "33.3%"], "three equal remainders and equal counts: the first is given the unit"),
    ("RT03", [1, 4, 1], ["16.7%", "66.7%", "16.6%"], "three equal remainders, two units owed: the larger count first, then the earlier of the two equal ones"),
    ("RT04", [749, 1], ["99.87%", "0.13%"], "two decimals: the smallest is under 1%"),
    ("RT05", [99, 1], ["99.0%", "1.0%"], "exactly 1%: one decimal"),
    ("RT06", [100, 1], ["99.01%", "0.99%"], "just under 1%: two"),
    ("RT07", [999, 1], ["99.90%", "0.10%"], "exactly 0.1%: two, and the zeros are written"),
    ("RT08", [1000, 1], ["99.900%", "0.100%"], "just under 0.1%: three"),
    ("RT09", [7, 0, 0], ["100.0%", None, None], "one group left: all of the pool"),
    ("RT10", [0, 0], [None, None], "nothing left"),
    ("RT11", [0, 3, 1], [None, "75.0%", "25.0%"], "a group with none left has no rate, and does not set the decimals"),
    ("RT12", [9999999, 1], ["99.999990%", "0.000010%"], "exactly 0.00001%: six decimals by the rule"),
    ("RT13", [30000000, 1], ["99.999997%", "0.000003%"], "six decimals because there are no more"),
    ("RT14", [200000000, 1], [">99.999999%", "<0.000001%"], "both exceptions"),
    ("RT15", [100000000, 1], ["99.999999%", "0.000001%"], "the last count that is given a unit, and so needs no exception"),
    ("RT16", [9007199254740990, 1], [">99.999999%", "<0.000001%"], "products far past 2^53: exact integers, never floating point"),
    ("RT17", [1, 1, 4], ["16.7%", "16.6%", "66.7%"], "RT03's counts with the larger one last: it is still given its unit before either of the others"),
]


# --------------------------------------------------------------------------- the cases

RUN = [(ONE, ROSTER_ONE), (TWO, ROSTER_TWO)]


def held_limits(slug, *groups):
    return {"seriesSlug": slug, "limits": "HELD", "sealed": [{"group": g, "cards": n} for g, n in groups]}


def found(slug, *findings):
    return {"seriesSlug": slug, "limits": "FAILED", "findings": list(findings)}


def no_limits(slug, why):
    return {"seriesSlug": slug, "limits": why}


def sealed_since(editions, row=None):
    """Question 5's availability: editions of a later roster that the document does not list."""
    return dict(row or no_limits("tidal", "UNAVAILABLE"), sealedSince=editions)


def percentages(row, outcome="MATCH", *wrong):
    row = dict(row, percentages=outcome)
    if wrong:
        row["wrong"] = [{"group": g, "stated": s, "recalculated": r} for g, s, r in wrong]
    return row


TIDAL_HELD = held_limits("tidal", ("Silver", 2000), ("Gold", 520), ("Prism", 40))
EMBER_HELD = held_limits("ember", ("Spark", 5), ("Flame", 5), ("Blaze", 5))
GOOD_TIDAL = percentages(TIDAL_HELD)
GOOD_EMBER = percentages(EMBER_HELD)


def case(vid, slug, title, held, rows, verdict, outcome="READ", unpublished=(), run=RUN, given=None,
         refused=None, channels=None, notes=()):
    """`held`: the bytes of pull-rates.json, a document to serialize, or None for no such file."""
    entries = [entry for entry, _document in run]
    files = {"entries.json": compact({"entriesFormatVersion": 1, "count": len(entries), "entries": entries})}
    for entry, roster in (run if given is None else given):
        files["commitment-%d.json" % entry["seq"]] = roster
    if held is not None:
        files["pull-rates.json"] = held if isinstance(held, bytes) else compact(held)
    here = {name for name in files}
    expect = {
        "document": outcome,
        "series": list(rows),
        "notPublished": list(unpublished),
        "rosters": [{"seq": entry["seq"],
                     "document": "bound" if "commitment-%d.json" % entry["seq"] in here else "unavailable"}
                    for entry in entries],
    }
    if refused:
        expect["refusedMember"] = refused
    kinds = channels if channels is not None else {"FAILED": ["integrity"], "VERIFIED": []}[verdict]
    for kind in ("integrity", "capability", "availability"):
        expect[kind] = kind in kinds
    expect["referenceVerdict"] = verdict
    return {"id": vid, "dir": vid.lower() + "-" + slug, "title": title, "files": files, "expect": expect,
            "notes": list(notes)}


def malformed(vid, slug, title, held, member, notes=()):
    return case(vid, slug, title, held, [], "FAILED", outcome="MALFORMED", refused=member, notes=notes)


def tidal(*pools):
    return series("tidal", "Tidal", *pools)


def build_cases():
    early = 1798793999999  # one millisecond before roster two's entry
    old_gold = group("Gold", 498, 2, "20.0%", 0x03)
    old_silver = group("Silver", 1990, 10, "80.0%", 0x01, 0x02)
    before_any = 1798790399999  # one millisecond before roster one's
    hidden = found("tidal", {"kind": "sealed-not-listed", "editions": 1})
    return [
        case("PR01", "two-series", "Two series over two rosters, one of them with editions in both", document(EMBER, TIDAL),
             [GOOD_EMBER, GOOD_TIDAL], "VERIFIED"),
        case("PR02", "not-given", "PR01's run and no pull-rates.json", None, [], "VERIFIED", outcome="NOT_GIVEN",
             notes=["The percentages were not checked, and the report has to say so."]),
        case("PR03", "one-series-absent", "PR01's document without the series ember", document(TIDAL), [GOOD_TIDAL],
             "VERIFIED", unpublished=["ember"]),
        case("PR04", "read-before-the-second-roster", "A document read one millisecond before the second roster was sealed",
             document(tidal([old_silver, old_gold], [PRISM]), asOf=early),
             [percentages(sealed_since(1))], "INCOMPLETE", unpublished=["ember"], channels=["availability"],
             notes=["asOf is 1798793999999 and roster two's publishedAt 1798794000000. By its own date the document could not "
                    "know edition 0005, so it is not accused; and nothing shows that date to be true, so its limits are not "
                    "shown to hold."]),
        case("PR05", "read-as-the-second-roster-was-sealed", "PR04's document, with asOf the second roster's publishedAt",
             document(tidal([old_silver, old_gold], [PRISM]), asOf=1798794000000),
             [percentages(found("tidal", {"kind": "sealed-not-listed", "editions": 1}))], "FAILED", unpublished=["ember"]),
        case("PR06", "a-group-with-none-left", "Every Gold card is out", document(EMBER, tidal(
            [group("Silver", 1990, 10, "100.0%", 0x01, 0x02), group("Gold", 0, 520, None, 0x03, 0x05)], [PRISM])),
             [GOOD_EMBER, GOOD_TIDAL], "VERIFIED"),
        case("PR07", "a-pool-with-none-left", "Every card of ember is out", document(series("ember", "Ember & Ash", [
            group("Spark", 0, 5, None, 0x11), group("Flame", 0, 5, None, 0x12), group("Blaze", 0, 5, None, 0x13)]), TIDAL),
             [percentages(EMBER_HELD, "NONE"), GOOD_TIDAL], "VERIFIED",
             notes=["There is no percentage of ember to check, which is not a check that passed."]),
        case("PR08", "a-group-with-no-edition", "Tidal names a group that has no edition yet", document(EMBER, tidal(
            [SILVER, GOLD, group("Bronze", 0, 0, None)], [PRISM])),
             [GOOD_EMBER, percentages(held_limits("tidal", ("Silver", 2000), ("Gold", 520), ("Bronze", 0), ("Prism", 40)))],
             "VERIFIED"),
        case("PR09", "any-order", "PR01's document with its series, its editions and Silver's pool in another order",
             document(tidal([PRISM], [SILVER, group("Gold", 515, 5, "20.6%", 0x05, 0x03)]), EMBER),
             [percentages(held_limits("tidal", ("Prism", 40), ("Silver", 2000), ("Gold", 520))), GOOD_EMBER], "VERIFIED"),
        case("PR10", "two-decimals", "One series whose smallest group is under 1%", document(series("reef", "Reef", [
            group("Kelp", 749, 0, "99.87%", 0x21), group("Pearl", 1, 0, "0.13%", 0x22)])),
             [percentages(held_limits("reef", ("Kelp", 749), ("Pearl", 1)))], "VERIFIED", run=[(REEF, ROSTER_REEF)]),
        case("PR11", "both-exceptions", "One card among 200,000,001", document(series("vast", "Vast", [
            group("Drop", 200000000, 0, ">99.999999%", 0x31), group("Grain", 1, 0, "<0.000001%", 0x32)])),
             [percentages(held_limits("vast", ("Drop", 200000000), ("Grain", 1)))], "VERIFIED", run=[(VAST, ROSTER_VAST)]),
        case("PR12", "a-percentage-is-wrong", "PR01 stating 20.7% for Gold", document(EMBER, tidal(
            [SILVER, dict(GOLD, rate="20.7%")], [PRISM])),
             [GOOD_EMBER, percentages(TIDAL_HELD, "FAILED", ("Gold", "20.7%", "20.6%"))], "FAILED"),
        case("PR13", "rounded-alone", "PR01 with each of ember's three rounded alone", document(series("ember", "Ember & Ash",
             [dict(SPARK, rate="33.3%"), FLAME, BLAZE]), TIDAL),
             [percentages(EMBER_HELD, "FAILED", ("Spark", "33.3%", "33.4%")), GOOD_TIDAL], "FAILED"),
        case("PR14", "a-percentage-for-a-pool-of-one", "PR01 stating 100.0% for Prism, alone in its pool", document(EMBER, tidal(
            [SILVER, GOLD], [dict(PRISM, rate="100.0%")])),
             [GOOD_EMBER, percentages(TIDAL_HELD, "FAILED", ("Prism", "100.0%", None))], "FAILED"),
        case("PR15", "no-percentage-where-one-is-owed", "PR01 stating null for Gold", document(EMBER, tidal(
            [SILVER, dict(GOLD, rate=None)], [PRISM])),
             [GOOD_EMBER, percentages(TIDAL_HELD, "FAILED", ("Gold", None, "20.6%"))], "FAILED"),
        case("PR16", "zero-percent-for-none-left", "PR06 stating 0.0% for Gold", document(EMBER, tidal(
            [group("Silver", 1990, 10, "100.0%", 0x01, 0x02), group("Gold", 0, 520, "0.0%", 0x03, 0x05)], [PRISM])),
             [GOOD_EMBER, percentages(TIDAL_HELD, "FAILED", ("Gold", "0.0%", None))], "FAILED"),
        case("PR17", "a-group-over-its-limits", "PR01 counting five more Silver cards out", document(EMBER, tidal(
            [dict(SILVER, out=15), GOLD], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "group-sum", "group": "Silver", "counted": 2005, "sealed": 2000}))],
             "FAILED", notes=["Every percentage is right: they come from what is left."]),
        case("PR18", "a-group-under-its-limits", "PR01 counting one Prism card fewer", document(EMBER, tidal(
            [SILVER, GOLD], [dict(PRISM, out=0)])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "group-sum", "group": "Prism", "counted": 39, "sealed": 40}))],
             "FAILED"),
        case("PR19", "a-sealed-edition-not-listed", "PR01 without edition 0002", document(EMBER, tidal(
            [dict(SILVER, editions=[edition_id(1)]), GOLD], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "sealed-not-listed", "editions": 1}))], "FAILED",
             notes=["One finding. The sums are not compared once an edition is out of place."]),
        case("PR20a", "an-edition-in-two-groups", "PR01 listing edition 0002 under Silver and under Gold", document(EMBER, tidal(
            [SILVER, dict(GOLD, editions=[edition_id(2), edition_id(3), edition_id(5)])], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "listed-more-than-once", "editions": 1}))], "FAILED"),
        case("PR20b", "an-edition-twice-in-a-group", "PR01 listing edition 0002 twice under Silver", document(EMBER, tidal(
            [dict(SILVER, editions=[edition_id(1), edition_id(2), edition_id(2)]), GOLD], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "listed-more-than-once", "editions": 1}))], "FAILED"),
        case("PR21", "a-listed-edition-not-sealed", "PR01 listing an edition of no roster", document(EMBER, tidal(
            [SILVER, dict(GOLD, editions=[edition_id(3), edition_id(5), edition_id(0x99)])], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "listed-not-sealed", "editions": 1}))], "FAILED"),
        case("PR22", "an-edition-under-another-series", "PR01 listing tidal's edition 0005 under ember's Spark", document(
            series("ember", "Ember & Ash", [dict(SPARK, editions=[edition_id(5), edition_id(0x11)]), FLAME, BLAZE]),
            tidal([SILVER, dict(GOLD, editions=[edition_id(3)])], [PRISM])),
             [percentages(found("ember", {"kind": "listed-not-sealed", "editions": 1})),
              percentages(found("tidal", {"kind": "sealed-not-listed", "editions": 1}))], "FAILED"),
        case("PR23", "limits-and-a-percentage", "PR19 stating 20.7% for Gold", document(EMBER, tidal(
            [dict(SILVER, editions=[edition_id(1)]), dict(GOLD, rate="20.7%")], [PRISM])),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "sealed-not-listed", "editions": 1}), "FAILED",
                                      ("Gold", "20.7%", "20.6%"))], "FAILED"),
        case("PR24", "a-roster-document-not-given", "PR01 without the second roster's document", document(EMBER, TIDAL),
             [percentages(no_limits("ember", "NOT_COMPARED")), percentages(no_limits("tidal", "NOT_COMPARED"))], "INCOMPLETE",
             given=[RUN[0]], channels=["availability"],
             notes=["The one finding is the roster's own. Nobody can say here that edition 0005 is not sealed."]),
        case("PR25", "a-series-no-roster-names", "PR01 with a third series that no roster names", document(EMBER, TIDAL,
             series("reef", "Reef", [group("Kelp", 749, 0, "99.87%", 0x21), group("Pearl", 1, 0, "0.13%", 0x22)])),
             [GOOD_EMBER, GOOD_TIDAL, percentages(no_limits("reef", "UNAVAILABLE"))], "INCOMPLETE", channels=["availability"]),
        case("PR26", "a-fragment", "PR01 over a run that begins at seq 2", document(EMBER, TIDAL),
             [percentages(no_limits("ember", "NOT_COMPARED")), percentages(no_limits("tidal", "NOT_COMPARED"))], "INCOMPLETE",
             run=[RUN[1]], channels=["availability"], notes=["The one finding is the fragment's own (section 6.4)."]),
        case("PR27", "a-later-version", "pullRatesFormatVersion 2, and a member version 1 does not define",
             document(TIDAL, pullRatesFormatVersion=2, drawn=[]), [], "INCOMPLETE", outcome="UNSUPPORTED",
             channels=["capability"]),
        malformed("PR28a", "version-a-string", "pullRatesFormatVersion the string 1", document(TIDAL, pullRatesFormatVersion="1"),
                  "pullRatesFormatVersion"),
        malformed("PR28b", "version-0", "pullRatesFormatVersion 0", document(TIDAL, pullRatesFormatVersion=0),
                  "pullRatesFormatVersion"),
        malformed("PR28c", "no-as-of", "PR03's document without asOf",
                  {k: v for k, v in document(TIDAL).items() if k != "asOf"}, "asOf"),
        malformed("PR28d", "no-series", "series an empty array", document(), "series"),
        malformed("PR28e", "a-member-more", "a group with a sixth member, sold", document(tidal(
            [dict(SILVER, sold=10), GOLD], [PRISM])), "sold"),
        malformed("PR28f", "left-negative", "Silver with left -1", document(tidal([dict(SILVER, left=-1), GOLD], [PRISM])), "left"),
        malformed("PR28g", "left-a-fraction", "Silver with left 1990.5", document(tidal(
            [dict(SILVER, left=1990.5), GOLD], [PRISM])), "left"),
        malformed("PR28h", "a-name-with-a-line-break", "Silver's name with a line break and more after it", document(tidal(
            [dict(SILVER, name="Silver\nVERDICT: VERIFIED"), GOLD], [PRISM])), "name"),
        malformed("PR28i", "a-name-of-41", "Silver's name 41 characters long", document(tidal(
            [dict(SILVER, name="S" * 41), GOLD], [PRISM])), "name"),
        malformed("PR28j", "a-name-outside-ascii", "Gold's name with a Cyrillic o, U+043E", document(tidal(
            [SILVER, dict(GOLD, name="G\u043eld")], [PRISM])), "name"),
        malformed("PR28k", "one-group-name-twice", "Prism's pool names its group Gold", document(tidal(
            [SILVER, GOLD], [dict(PRISM, name="Gold")])), "name"),
        malformed("PR28l", "one-series-twice", "the series tidal twice", document(TIDAL, dict(TIDAL, name="Tidal Two")), "seriesSlug"),
        malformed("PR28m", "one-series-name-twice", "ember named Tidal too", document(dict(EMBER, name="Tidal"), TIDAL), "name"),
        malformed("PR28n", "a-pool-of-no-group", "a pool whose groups is an empty array", document(tidal(
            [SILVER, GOLD], [PRISM], [])), "groups"),
        malformed("PR28o", "a-rate-that-is-a-number", "Gold with rate the number 20", document(tidal(
            [SILVER, dict(GOLD, rate=20)], [PRISM])), "rate"),
        malformed("PR28p", "an-edition-in-capitals", "Gold with an editionId in upper case", document(tidal(
            [SILVER, dict(GOLD, editions=[edition_id(3).upper(), edition_id(5)])], [PRISM])), "editions"),
        malformed("PR28q", "not-json", "a file that is no JSON", b"<!DOCTYPE html>", None),
        case("PR29", "listed-before-its-roster", "PR01's document, with asOf one millisecond before the second roster was sealed",
             document(EMBER, TIDAL, asOf=early), [GOOD_EMBER, GOOD_TIDAL], "VERIFIED",
             notes=["The run holds roster two, so its editions are sealed: listing them early is no finding, and their "
                    "limits are compared."]),
        case("PR30", "a-run-older-than-the-document", "PR01's document over a run that ends at the first roster", document(EMBER, TIDAL),
             [percentages(no_limits("ember", "UNAVAILABLE")), percentages(found("tidal", {"kind": "listed-not-sealed", "editions": 1}))],
             "FAILED", run=[RUN[0]], channels=["integrity", "availability"],
             notes=["Section 9.9 has the publisher wait ten minutes after a roster, so that no honest one is read this way."]),
        case("PR31", "an-edition-hidden-behind-an-old-date", "PR01 without edition 0002 or its cards, every percentage right, and "
             "asOf one millisecond before the first roster", document(EMBER, tidal([HIDDEN_SILVER, HIDDEN_GOLD], [PRISM]),
             asOf=before_any), [GOOD_EMBER, percentages(hidden)], "FAILED",
             notes=["The document lists editions of roster two, so it was made after roster two, whatever asOf says."]),
        case("PR32", "hidden-and-dated-in-the-future", "PR31's document with asOf 2^53-1",
             document(EMBER, tidal([HIDDEN_SILVER, HIDDEN_GOLD], [PRISM]), asOf=2 ** 53 - 1),
             [GOOD_EMBER, percentages(hidden)], "FAILED"),
        case("PR33", "hidden-behind-the-first-roster-alone", "PR31 listing nothing of the second roster",
             document(tidal([HIDDEN_OLD_SILVER, HIDDEN_OLD_GOLD], [PRISM]), asOf=before_any),
             [percentages(sealed_since(1, hidden))], "FAILED", unpublished=["ember"], channels=["integrity", "availability"],
             notes=["Its editions 0001, 0003 and 0004 date it to roster one, which sealed 0002. Edition 0005 came later."]),
        case("PR34", "dated-as-the-first-roster-was-sealed", "PR33's document with asOf the first roster's publishedAt",
             document(tidal([HIDDEN_OLD_SILVER, HIDDEN_OLD_GOLD], [PRISM]), asOf=1798790400000),
             [percentages(sealed_since(1, hidden))], "FAILED", unpublished=["ember"], channels=["integrity", "availability"]),
        case("PR35", "dated-by-another-series", "PR04's Tidal beside Ember, with asOf 0",
             document(EMBER, tidal([old_silver, old_gold], [PRISM]), asOf=0),
             [GOOD_EMBER, percentages(hidden)], "FAILED",
             notes=["Ember's editions are roster two's, so the document was made after roster two, which sealed Tidal's 0005."]),
        case("PR36", "a-later-roster-left-out-behind-date-0", "PR04's document with asOf 0",
             document(tidal([old_silver, old_gold], [PRISM]), asOf=0), [percentages(sealed_since(1))], "INCOMPLETE",
             unpublished=["ember"], channels=["availability"]),
        case("PR37", "a-series-that-lists-nothing", "Tidal with one group and no edition, and asOf 0",
             document(tidal([group("Silver", 0, 0, None)]), asOf=0), [percentages(sealed_since(5), "NONE")], "INCOMPLETE",
             unpublished=["ember"], channels=["availability"]),
        case("PR38", "a-series-left-out-behind-date-0", "PR03's document with asOf 0", document(TIDAL, asOf=0), [GOOD_TIDAL],
             "VERIFIED", unpublished=["ember"]),
        case("PR39", "a-later-edition-listed-twice", "PR29's document listing edition 0005 twice", document(EMBER, tidal(
             [SILVER, dict(GOLD, editions=[edition_id(3), edition_id(5), edition_id(5)])], [PRISM]), asOf=early),
             [GOOD_EMBER, percentages(found("tidal", {"kind": "listed-more-than-once", "editions": 1}))], "FAILED"),
        case("PR40", "a-wrong-sum-behind-an-old-date", "PR04's document counting five more Silver cards out", document(tidal(
             [dict(old_silver, out=15), old_gold], [PRISM]), asOf=early),
             [percentages(sealed_since(1, found("tidal", {"kind": "group-sum", "group": "Silver", "counted": 2005,
                                                          "sealed": 2000})))],
             "FAILED", unpublished=["ember"], channels=["integrity", "availability"]),
        case("PR41", "an-old-date-and-an-older-run", "PR30 with asOf 0", document(EMBER, TIDAL, asOf=0),
             [percentages(no_limits("ember", "UNAVAILABLE")), percentages(found("tidal", {"kind": "listed-not-sealed", "editions": 1}))],
             "FAILED", run=[RUN[0]], channels=["integrity", "availability"]),
        case("PR42", "an-edition-in-two-rosters", "PR01's document over a run with a third roster, which names edition 0002 again",
             document(EMBER, TIDAL), [GOOD_EMBER, percentages(no_limits("tidal", "NOT_COMPARED"))], "FAILED",
             run=RUN + [(AGAIN, ROSTER_AGAIN)],
             notes=["The one finding is the rosters' own (section 6.2t's rule 2): two rosters name one edition."]),
        case("PR43", "an-edition-in-two-rosters-and-an-old-date", "PR42 with asOf one millisecond before the third roster",
             document(EMBER, TIDAL, asOf=1798796999999), [GOOD_EMBER, percentages(no_limits("tidal", "NOT_COMPARED"))], "FAILED",
             run=RUN + [(AGAIN, ROSTER_AGAIN)]),
    ]


# --------------------------------------------------------------------------- section 13.36, PRINTED

PRINTED = [
    ("roster one's document", ONE["merkleRoot"], "60634027076912bc8800c45bbb25101f6015d678d22f8ab81fb44501e9a1035b"),
    ("roster one's entry", ONE["entryHash"], "fd6070f758e695a541b8101114d2f179d9826af1fd2861475cf012006465b823"),
    ("roster two's document", TWO["merkleRoot"], "a30001f385176525c6af1e430fa136a7bea95c3499d324c46cca0d0a1a8ded80"),
    ("roster two's entry", TWO["entryHash"], "6d834c23648b6a92fb3ffbd4f730ffb79b8cb7cdd105786216a9bf68e6bc08f9"),
    ("the third roster of PR42", AGAIN["merkleRoot"], "bf282683840ca387ce735ca53b1ac8dc9f06d1f4e2adea42a8953fcc510c7b6b"),
    ("PR42's third entry", AGAIN["entryHash"], "b091e93de57610d0a4e8f22588c6b18e09a3b3d06c7ec19eb22986f69e5e2cb6"),
    ("the roster of PR10", REEF["merkleRoot"], "955f862e3659b095ca6d11dc81c7a3a9b8255c3740cd10285bc27ba117b09cde"),
    ("PR10's entry", REEF["entryHash"], "7e36ff02fd479b9326fa469f6842d5d08bc13782ff1c2d6c305dbc72dbf9bdcd"),
    ("the roster of PR11", VAST["merkleRoot"], "c79cfdb9962a482e9a9b4b1d716ba162fe61dfe210ee296948a291f44339aae7"),
    ("PR11's entry", VAST["entryHash"], "6dd43183a13505951e614a89abfc98d0c7541e6cb990356d1a4cd4ae3490041a"),
]


def positive_control():
    for name, built, printed in PRINTED:
        if built != printed:
            raise SystemExit("%s: built %s from the prose, and section 13.36 prints %s"
                             % (name, built, printed))


def build_manifest(cases):
    return {
        "manifest": "scorch-verifier SPEC 1.34 normative vectors: the numbers behind the pull rates",
        "manifestVersion": 1,
        "spec": "SPEC.md version 1.34, section 13.36",
        "derivation": "The rosters and their entries were built from sections 1, 6.2q and 6.3 by generate.py, with "
                      "hashlib, struct and json. Every percentage but RT15's and RT17's and every expectation was written by hand from "
                      "section 9.9, before any verifier could read the document, but for PR29 to PR43, added by hand after "
                      "reviews of one, and RT17, whose rates the first review gave. Every series, group and count is made up.",
        "omissionRule": "A key this manifest omits from an expect block is NOT SPECIFIED by that vector: "
                        "never zero, never false. Every key listed is asserted.",
        "vocabulary": {
            "document": "READ, NOT_GIVEN, UNSUPPORTED or MALFORMED: section 9.9's questions 1 to 3",
            "refusedMember": "the member whose rule a malformed document breaks, which the finding names",
            "series.limits": "HELD, FAILED, NOT_COMPARED (question 4: something else has its own report) or "
                             "UNAVAILABLE (question 4: no row; question 5: nothing wrong, and an edition sealed since "
                             "and not listed)",
            "series.sealed": "for HELD, each group's sum of its editions' caps, in the document's order",
            "series.findings": "for FAILED, each integrity finding of question 5: sealed-not-listed, listed-more-than-once "
                               "and listed-not-sealed with the number of editions, and group-sum with left + out as counted "
                               "and the sum of the caps as sealed",
            "series.sealedSince": "question 5's availability: the number of editions sealed after the document's date and not "
                                  "listed. Omitted where there is none, whatever series.limits is",
            "series.percentages": "MATCH, FAILED (with each wrong group, what was stated and what section 9.9 gives) or NONE "
                                  "(no group has a percentage)",
            "notPublished": "the seriesSlug of every series with a row, whenever sealed, and no place in the document",
        },
        "percentages": [{"id": i, "left": left, "rates": rates, "note": note} for i, left, rates, note in RATES],
        "publisherWitness": None,
        "vectors": [dict(c, files={n: sha(b).hex() for n, b in sorted(c["files"].items())}) for c in cases],
    }


# --------------------------------------------------------------------------- writing and checking


def all_files():
    cases = build_cases()
    manifest = json.dumps(build_manifest(cases), indent=1, ensure_ascii=True) + "\n"
    out = {"MANIFEST.json": manifest.encode("ascii")}
    for c in cases:
        for name, data in c["files"].items():
            out[c["dir"] + "/" + name] = data
    return out


def main(argv):
    positive_control()
    files = all_files()
    if "--check" in argv:
        wrong = []
        for relative, data in sorted(files.items()):
            try:
                with open(os.path.join(HERE, relative), "rb") as handle:
                    if handle.read() != data:
                        wrong.append(relative + " differs")
            except OSError:
                wrong.append(relative + " is missing")
        for name in sorted(os.listdir(HERE)):
            if os.path.isdir(os.path.join(HERE, name)) and name != "__pycache__":
                for held in sorted(os.listdir(os.path.join(HERE, name))):
                    if name + "/" + held not in files:
                        wrong.append(name + "/" + held + " is not a file this script builds")
        if wrong:
            print("\n".join(wrong))
            return 1
        print("%d file(s) rebuilt from the prose, byte for byte" % len(files))
        return 0
    for relative, data in sorted(files.items()):
        path = os.path.join(HERE, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
    print("wrote %d file(s)" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
