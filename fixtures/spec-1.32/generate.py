#!/usr/bin/env python3
"""Build every file under fixtures/spec-1.32/ from SPEC 1.32's prose.

    python3 fixtures/spec-1.32/generate.py            # write the files
    python3 fixtures/spec-1.32/generate.py --check    # rebuild in memory, compare byte for byte

The values come from hashlib, struct and json; os and sys only find and write files. It
imports neither this repository's verifier nor any publisher code, and reads no other
fixture. Every constant marked PRINTED is copied from section 13.35, and the script stops
before writing anything if what it builds from the prose is not what section 13.35 prints.

Each case's `expect` block is written by hand, from the prose, in the case table below.
Nothing in this file evaluates a case: there is no verifier here to agree with.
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
    return sha(("scorch-verifier fixtures/spec-1.32: " + text).encode("ascii"))


def compact(obj):
    """JSON with no whitespace, members in insertion order (an ordinary response)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def scj(obj):
    """SCJ (section 1) for what is used here: ASCII strings, integers, arrays, objects."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("ascii")


# --------------------------------------------------------------------------- section 5's tree


def leaf_hash(b):
    return sha(b"\x00" + b)


def node_hash(left, right):
    return sha(b"\x01" + left + right)


def split_point(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(hashes):
    if not hashes:
        return sha(b"")
    if len(hashes) == 1:
        return hashes[0]
    k = split_point(len(hashes))
    return node_hash(merkle_root(hashes[:k]), merkle_root(hashes[k:]))


def audit_path(index, hashes):
    if len(hashes) == 1:
        return []
    k = split_point(len(hashes))
    if index < k:
        return audit_path(index, hashes[:k]) + [merkle_root(hashes[k:])]
    return audit_path(index - k, hashes[k:]) + [merkle_root(hashes[:k])]


# --------------------------------------------------------------------------- section 6.2x's values

PACK_TAG = b"scorch:pack-line:leaf:v1"


def pack_value(nonce, result_digest):
    preimage = PACK_TAG + nonce + result_digest
    assert len(PACK_TAG) == 24 and len(preimage) == 88
    return sha(preimage)


PACKS = [
    ("one", b"spec-1.32 vector: the result document of pack one", bytes(range(0xA0, 0xC0))),
    ("two", b"spec-1.32 vector: the result document of pack two", bytes(range(0x40, 0x60))),
    ("three", b"spec-1.32 vector: the result document of pack three", bytes(range(0x10, 0x30))),
]


def padding(prefix, count):
    return [sha(prefix + u32(i)) for i in range(count)]


PAD_ONE = padding(b"spec-1.32 vector padding", 253)
PAD_TWO = padding(b"spec-1.32 vector padding, second line", 512)

PACK_ROWS = [
    {"pack": name, "result": text.decode("ascii"), "resultDigest": sha(text).hex(),
     "packNonce": nonce.hex(), "packValue": pack_value(nonce, sha(text)).hex()}
    for name, text, nonce in PACKS
]
VALUES_ONE = sorted([bytes.fromhex(r["packValue"]) for r in PACK_ROWS] + PAD_ONE)
for _row in PACK_ROWS:
    _row["index"] = VALUES_ONE.index(bytes.fromhex(_row["packValue"]))
HASHES_ONE = [leaf_hash(v) for v in VALUES_ONE]
ROOT_ONE = merkle_root(HASHES_ONE)
ROOT_TWO = merkle_root([leaf_hash(v) for v in sorted(PAD_TWO)])
PATH_ONE = audit_path(PACK_ROWS[0]["index"], HASHES_ONE)


# --------------------------------------------------------------------------- section 6.3's preimage

BYTES = {"daily_root": 0, "card_supersession": 9, "pack_commitments": 10}


def tier_segments(entry):
    tiers = entry["tierStats"]
    out = [("u32(tierCount)", u32(len(tiers)))]
    for t in tiers:
        out.append(("tier " + t["tier"], lp(t["tier"].encode("utf-8")) + u64(t["cards"])
                    + u64(t["distinctHolders"]) + u64(t["topHolderCards"]) + u64(t["companyCards"])))
    return out


def segments(entry, byte=None):
    """Section 6.3, at formats 3, 4, 5 and 6, as labelled segments."""
    version = entry["formatVersion"]
    code = BYTES[entry["entryType"]] if byte is None else byte
    previous = entry["prevEntryHash"]
    reason = entry["correctionReason"].encode("utf-8")
    salt = bytes.fromhex(entry["salt"])
    out = [
        ('utf8("scorch:entry:v1")', b"scorch:entry:v1"),
        ("prevEntryHash", b"\x00" * 32 if previous is None else bytes.fromhex(previous)),
        ("merkleRoot", bytes.fromhex(entry["merkleRoot"])),
        ("u64(seq)", u64(entry["seq"])),
        ("u64(publishedAt)", u64(entry["publishedAt"])),
        ("u64(leafCount)", u64(entry["leafCount"])),
        ("u32(formatVersion)", u32(version)),
        ("u8(entryType)", u8(code)),
        ("u64(correctsSeq)", u64(entry["correctsSeq"])),
        ("u32(len(correctionReason))", u32(len(reason))),
    ]
    if reason:
        out.append(("utf8(correctionReason)", reason))
    out += [("u32(len(salt))", u32(len(salt))), ("salt (raw bytes)", salt)]
    out += tier_segments(entry)
    if version in (4, 5, 6):
        out.append(("u64(drawOpenSeq)", u64(entry["drawOpenSeq"])))
    if version == 6:
        out.append(("lp(bytes32(supplyTag))", lp(bytes.fromhex(entry["supplyTag"]))))
    return out


def hash_of(entry, byte=None):
    return sha(b"".join(value for _name, value in segments(entry, byte))).hex()


MEMBERS = ("seq", "entryHash", "prevEntryHash", "merkleRoot", "leafCount", "salt", "publishedAt",
           "formatVersion", "entryType", "correctsSeq", "correctionReason", "tierStats",
           "drawOpenSeq", "supplyTag")


def sealed(entry, byte=None):
    """The entry with its section 6.3 hash, members in section 6.1's order."""
    whole = dict(entry, entryHash=hash_of(entry, byte))
    return {name: whole[name] for name in MEMBERS if name in whole}


# --------------------------------------------------------------------------- the runs

SALT_ONE = bytes(range(0xC0, 0xE0))
SALT_TWO = bytes(range(0xE0, 0x100))

LINE_ONE = {
    "seq": 1, "prevEntryHash": None, "merkleRoot": ROOT_ONE.hex(), "leafCount": 256,
    "salt": SALT_ONE.hex(), "publishedAt": 1798707600000, "formatVersion": 4,
    "entryType": "pack_commitments", "correctsSeq": 0, "correctionReason": "", "tierStats": [],
    "drawOpenSeq": 0,
}
ONE = sealed(LINE_ONE)
LINE_TWO = {
    "seq": 2, "prevEntryHash": ONE["entryHash"], "merkleRoot": ROOT_TWO.hex(), "leafCount": 512,
    "salt": SALT_TWO.hex(), "publishedAt": 1798794000000, "formatVersion": 4,
    "entryType": "pack_commitments", "correctsSeq": 0, "correctionReason": "", "tierStats": [],
    "drawOpenSeq": 0,
}
TWO = sealed(LINE_TWO)


def changed(base, byte=None, **members):
    return sealed(dict(base, **members), byte)


def without(entry, name):
    return {k: v for k, v in entry.items() if k != name}


# PL05: coherent under every rule of sections 6.2a and 6.2b, the sum against leafCount
# included, so that "exactly []" is the only rule it breaks.
POPULATED = [{"tier": "common", "cards": 256, "distinctHolders": 3, "topHolderCards": 200,
              "companyCards": 0}]

# ---- PL11a: a leaf set that is whole in itself, and agrees with the entry in every member the
# two share but merkleRoot, which is its own 256 leaves' root and can be no other.
EDITION = "0192f0a0-1320-7abc-8def-000000000001"


def leaf(serial, commitment):
    return {
        "artworkContentHash": "sha256:" + label("artwork").hex(),
        "editionId": EDITION,
        "holderCommitment": commitment,
        "issuedAt": 1798700000000,
        "metadataContentHash": "sha256:" + label("metadata").hex(),
        "serialNo": serial,
    }


def leaf_set(entry, leaves):
    root = merkle_root([leaf_hash(encode_leaf(x)) for x in leaves])
    return scj({
        "entryHash": entry["entryHash"], "leafCount": len(leaves), "leafFormatVersion": 3,
        "leafSetFormatVersion": 1, "leaves": leaves, "merkleRoot": root.hex(),
        "publishedAt": entry["publishedAt"], "salt": entry["salt"], "seq": entry["seq"],
    })


# ---- PL13: the same two cards in both whole-ledger entries, each under its own salt.
HOLDERS = {1: "0192f0a0-1320-7abc-8def-0000000000a1", 2: "0192f0a0-1320-7abc-8def-0000000000a2"}


def holder_commitment(verification_id, serial, salt):
    return sha(b"scorch:holder:v2" + lp(verification_id.encode("ascii"))
               + lp(EDITION.encode("ascii")) + u64(serial) + lp(salt)).hex()


def encode_leaf(item):
    """Section 3.2 at leaf format 3."""
    return (u32(3) + lp(item["editionId"].encode("ascii")) + u64(item["serialNo"])
            + u64(item["issuedAt"]) + lp(bytes.fromhex(item["artworkContentHash"][7:]))
            + lp(bytes.fromhex(item["metadataContentHash"][7:]))
            + lp(bytes.fromhex(item["holderCommitment"])))


STRAY_LEAF_SET = leaf_set(
    ONE, [leaf(n, label("PL11a commitment %d" % n).hex()) for n in range(1, 257)])
STRAY_DOCUMENT = scj({"commitment": "pack_commitments", "documentVersion": 1})


def ledger(seq, previous, salt, published_at):
    leaves = [leaf(n, holder_commitment(HOLDERS[n], n, salt)) for n in (1, 2)]
    entry = sealed({
        "seq": seq, "prevEntryHash": previous,
        "merkleRoot": merkle_root([leaf_hash(encode_leaf(x)) for x in leaves]).hex(),
        "leafCount": 2, "salt": salt.hex(), "publishedAt": published_at, "formatVersion": 3,
        "entryType": "daily_root", "correctsSeq": 0, "correctionReason": "",
        "tierStats": [{"tier": "common", "cards": 2, "distinctHolders": 0, "topHolderCards": 0,
                       "companyCards": 0}],
    })
    return entry, leaf_set(entry, leaves)


ROOT_A, LEAVES_A = ledger(1, None, label("PL13 salt 1"), 1798621200000)
BETWEEN = changed(LINE_ONE, seq=2, prevEntryHash=ROOT_A["entryHash"])
ROOT_B, LEAVES_B = ledger(3, BETWEEN["entryHash"], label("PL13 salt 3"), 1798707601000)

# ---- PL12: no byte is assigned to the type, so nothing can say what its hash is. The value
# stored is the hash under byte 11, the next free one: what a verifier that guessed would get.
REVEAL = changed(LINE_TWO, byte=11, entryType="pack_reveal")


# --------------------------------------------------------------------------- section 13.35, PRINTED

PRINTED = [
    ("pack one digest", PACK_ROWS[0]["resultDigest"], "fc00c48661d6170bba49e9816d3f2508bebe0bf96113418408f6bced8929fbfe"),
    ("pack one value", PACK_ROWS[0]["packValue"], "3f4b1a555d80de61e60f77bf70b73e6a58e3319a25a6c88d79b8b4820ac67246"),
    ("pack two digest", PACK_ROWS[1]["resultDigest"], "56cb4f6a578e99e1fb72eaba18a00377dc7c0adca7afdf31b4639a2836ef94e8"),
    ("pack two value", PACK_ROWS[1]["packValue"], "bfb2e54832e647ae92ff00bd968d84a6b9e2d15616325c4fcad9f8435bd1c04c"),
    ("pack three digest", PACK_ROWS[2]["resultDigest"], "4ea848b6613b63c6fc34771aadfe05f2e06b955783f4cc1ccbab8c7e5c9dc454"),
    ("pack three value", PACK_ROWS[2]["packValue"], "fb9cbb7ced470c1c66442328431ab5b686dfd33213dabeb063d59bf5d041341a"),
    ("the indexes", [r["index"] for r in PACK_ROWS], [63, 180, 248]),
    ("pad(0)", PAD_ONE[0].hex(), "c08b830b4432f2731b3cd3de81cf05a05181b19d00af066219598fb84993e1c4"),
    ("pad(252)", PAD_ONE[252].hex(), "2eefc533246c8767f1da0b3534d07a4c238607f026a8176209e478cd599c530c"),
    ("the first value", VALUES_ONE[0].hex(), "01330b97f266122c1edca0bdd39ad9877caea696a37ecf2b4bfecaeb894e9ada"),
    ("the last value", VALUES_ONE[-1].hex(), "ffd26add575ed4ec4a0c64f66f3419c0892180bc125c832352261092a317e8af"),
    ("PT01's root", ROOT_ONE.hex(), "9cfcda2f84fce243d386b48addbcc2c7cc1bcf64c661db524a58663ee761c37e"),
    ("pack one's leaf hash", HASHES_ONE[63].hex(), "fd08f0e21731f86e56cb97b8c736406ee9f40b9f64ddb0e0677e912963ac9b32"),
    ("pack one's path", [h.hex() for h in PATH_ONE], [
        "7c47366aa2f36dde6cf23f958c128efdbd7f93b69f92a702f0d2c833787c5340",
        "be5a0e33332d5d7d6d32ad635a25d40a35b2a42a87efccd14a96ba32d1aa3899",
        "e7165d9073d82436cd4e308dd69884c03c2e5765d565d1e35ebd905c654eda72",
        "6e405f6c361a3d790fc23fa02c9bd5f9de6348714ac47bb908afc70d57599714",
        "9c715c5971a91ca4043093a64f552355044671893dbe30ff3809bd855c31e6f6",
        "cb42a3007bf7eccb903cc7ca34e603f941a6702de2afb046d4decd80d321fce9",
        "7fd1148730855ad691c984bc27a0359c75523cdf5d54b5b5819ce0d6316ac2d8",
        "608df675a7c57896cfc77806d215154ab7a13260a87c15e231bbd51d2fdfa8c8",
    ]),
    ("PL01", ONE["entryHash"], "26fcd86d8ec8083893a79b540effe48bc91022d37bc0e39a708c503afbbe8873"),
    ("PL01 under byte 09", hash_of(LINE_ONE, 9), "6ff862703d727af2c77a1b879166c21c09942659689706e7d6e24a832e2b7668"),
    ("PL01 at u32(5)", hash_of(dict(LINE_ONE, formatVersion=5)), "d410923abea35487dcc2a6936640b9c9dc3107c60549bfc76c5d4681580f2290"),
    ("PL02's root", ROOT_TWO.hex(), "388ec16bd15756666359268f13ef96a2fd20cbdef520d53dec4aa78e54207bd7"),
    ("PL02", TWO["entryHash"], "09ceee3ecd48ef1e12000f7e8a5a49a18cb63d40e260f59637ee0fb22df58db7"),
    ("PL03", hash_of(dict(LINE_ONE, leafCount=0)), "e237026a7bbd4ffd0afa9f6a1660acdd10cb05065b4a36739a5c9aa9ffbd12fe"),
    ("PL04a", hash_of(dict(LINE_ONE, leafCount=255)), "92909fce02e2eb6fdd3c435ef87011cfd064281171420b95dd6d909eee8f6245"),
    ("PL04b", hash_of(dict(LINE_ONE, leafCount=128)), "4b138bd197b62e64212b036b7b43038ac1fac0ea61dc94fe4be1c7003362e327"),
    ("PL04c", hash_of(dict(LINE_ONE, leafCount=257)), "4b489a46d08cb57f97f3dc21a1b583adc18fc9a7cec5625f930487bf6d120ced"),
    ("PL04d", hash_of(dict(LINE_ONE, leafCount=2 ** 31)), "a835fcc361385aa92876311e92adfa0fb919bae7c78b8684d0b69858a76f53cb"),
    ("PL04e", hash_of(dict(LINE_ONE, leafCount=2 ** 30)), "f146c19552bf7fba3a38a7f7f4c503c6940201e437776a1fd962e98e3de16f8b"),
    ("PL06a", hash_of(dict(LINE_ONE, drawOpenSeq=1)), "2f43cd5d99eb03646360912ba37933855ecdd86e6e22995c9b45320cf436767c"),
]


def positive_control():
    for name, built, printed in PRINTED:
        if built != printed:
            raise SystemExit("%s: built %s from the prose, and section 13.35 prints %s"
                             % (name, built, printed))
    if len(b"".join(v for _n, v in segments(LINE_ONE))) != 168:
        raise SystemExit("PL01's preimage is not the 168 bytes section 6.3 gives")


# --------------------------------------------------------------------------- the cases


def element(entry, cls, hashed, recomputed=None):
    row = {"seq": entry["seq"], "cls": cls, "formatVersion": entry["formatVersion"],
           "entryType": entry["entryType"], "hash": hashed}
    if hashed != "NOT_COMPUTED":
        row["recomputedEntryHash"] = recomputed or entry["entryHash"]
    row["publishedEntryHash"] = entry["entryHash"]
    return row


def good(entry):
    return element(entry, "SUPPORTED", "REPRODUCES")


def case(vid, slug, title, spec, entries, expect_entries, verdict, problems=(), refused=None,
         leaf_sets=(), commitments=(), files=None, notes=()):
    held = {"entries.json": compact({"entriesFormatVersion": 1, "count": len(entries),
                                     "entries": entries})}
    held.update(files or {})
    expect = {
        "entries": expect_entries,
        "chainProblems": [{"seq": s, "category": c, "channel": "integrity"} for s, c in problems],
        "leafSets": [{"seq": s, "outcome": o} for s, o in leaf_sets],
        "commitments": [{"seq": s, "outcome": o} for s, o in commitments],
        "integrity": verdict == "FAILED",
        "capability": verdict == "INCOMPLETE",
        "availability": False,
        "referenceVerdict": verdict,
    }
    if refused:
        expect["refusedMember"] = refused
    return {"id": vid, "dir": vid.lower() + "-" + slug, "title": title, "spec": spec,
            "files": held, "expect": expect, "notes": list(notes)}


def malformed(vid, slug, title, entry, member, before=(), notes=(), spec=("6.2x", "0.5")):
    return case(vid, slug, title, list(spec), list(before) + [entry],
                [good(e) for e in before] + [element(entry, "MALFORMED", "NOT_COMPUTED")],
                "FAILED", problems=[(entry["seq"], "malformed")], refused=member, notes=notes)


def unsupported(vid, slug, title, entry, spec, before=(), notes=()):
    return case(vid, slug, title, spec, list(before) + [entry],
                [good(e) for e in before] + [element(entry, "UNSUPPORTED_TYPE", "NOT_COMPUTED")],
                "INCOMPLETE", notes=notes)


def build_cases():
    five = changed(LINE_ONE, formatVersion=5)
    six = changed(LINE_ONE, formatVersion=6, supplyTag="00" * 32)
    three = changed(LINE_ONE, formatVersion=3)
    under_nine = changed(LINE_ONE, byte=9)
    return [
        case("PL01", "honest-first-entry", "An honest pack_commitments, the first entry of its run",
             ["6.2x", "6.3"], [ONE], [good(ONE)], "VERIFIED"),
        case("PL02", "a-second-line", "PL01, then a second at seq 2 with leafCount 512",
             ["6.2x", "6.4"], [ONE, TWO], [good(ONE), good(TWO)], "VERIFIED",
             notes=["The second covers no pack: all 512 values are padding. Nothing published shows "
                    "that, so no finding or sentence may say it."]),
        malformed("PL03", "leaf-count-0", "PL01 publishing leafCount 0",
                  changed(LINE_ONE, leafCount=0), "leafCount"),
        malformed("PL04a", "leaf-count-255", "PL01 publishing leafCount 255: not a power of two",
                  changed(LINE_ONE, leafCount=255), "leafCount"),
        malformed("PL04b", "leaf-count-128", "PL01 publishing leafCount 128: below 256",
                  changed(LINE_ONE, leafCount=128), "leafCount"),
        malformed("PL04c", "leaf-count-257", "PL01 publishing leafCount 257: not a power of two",
                  changed(LINE_ONE, leafCount=257), "leafCount"),
        malformed("PL04d", "leaf-count-2-to-the-31", "PL01 publishing leafCount 2^31: above 2^30",
                  changed(LINE_ONE, leafCount=2 ** 31), "leafCount"),
        case("PL04e", "leaf-count-2-to-the-30", "PL01 publishing leafCount 2^30: the bound is inclusive",
             ["6.2x"], [changed(LINE_ONE, leafCount=2 ** 30)],
             [good(changed(LINE_ONE, leafCount=2 ** 30))], "VERIFIED"),
        malformed("PL05", "tier-stats-populated", "PL01 publishing a populated tierStats",
                  changed(LINE_ONE, tierStats=POPULATED), "tierStats",
                  notes=["The tier line is coherent under sections 6.2a and 6.2b, and its cards sum "
                         "to leafCount: the type's own rule is the only one broken."]),
        malformed("PL06a", "draw-open-seq-1", "PL01 publishing drawOpenSeq 1",
                  changed(LINE_ONE, drawOpenSeq=1), "drawOpenSeq"),
        malformed("PL06b", "draw-open-seq-absent", "PL01 without drawOpenSeq",
                  without(ONE, "drawOpenSeq"), "drawOpenSeq",
                  notes=["The layout has no hash for these members. The stored entryHash is PL01's: "
                         "the hash with 0 supplied, which a verifier must not supply."]),
        malformed("PL07a", "corrects-seq-1", "PL02's second entry publishing correctsSeq 1",
                  changed(LINE_TWO, correctsSeq=1), "correctsSeq", before=[ONE]),
        malformed("PL07b", "correction-reason", "PL01 publishing a non-empty correctionReason",
                  changed(LINE_ONE, correctionReason="restated"), "correctionReason"),
        malformed("PL08", "salt-of-15-bytes", "PL01 with a salt of 15 bytes",
                  changed(LINE_ONE, salt=SALT_ONE[:15].hex()), "salt"),
        unsupported("PL09a", "at-format-5", "PL01 relabelled formatVersion 5, where the type is "
                    "registered and not implemented", five, ["6.2c", "0.5"],
                    notes=["The stored entryHash is the one format 5's layout gives under byte 10, so "
                           "a verifier that hashed it anyway would call it verified."]),
        unsupported("PL09b", "at-format-6", "PL01 relabelled formatVersion 6, with a supplyTag of 32 "
                    "zero bytes", six, ["6.2c", "0.5"]),
        malformed("PL09c", "at-format-3", "PL01 relabelled formatVersion 3, where formats are closed",
                  three, "entryType", spec=("6.2c", "0.5"),
                  notes=["The stored entryHash is format 3's layout under byte 10."]),
        case("PL10", "hashed-under-byte-9", "PL01, its stored entryHash the hash under byte 09",
             ["6.3", "6.2c"], [under_nine],
             [element(under_nine, "SUPPORTED", "MISMATCH", ONE["entryHash"])], "FAILED",
             problems=[(1, "hash")]),
        case("PL11a", "leaf-set-offered", "PL01, and a leaf-set document offered for seq 1",
             ["7.3", "6.2x"], [ONE], [good(ONE)], "FAILED", leaf_sets=[(1, "FAILED")],
             files={"leaf-set-1.json": STRAY_LEAF_SET},
             notes=["The document is whole in itself: 256 leaves, and their own root. It agrees with "
                    "the entry in every other member the two share. The binding fails by the type, "
                    "before any member is compared."]),
        case("PL11b", "commitment-document-offered", "PL01, and a commitment document offered for seq 1",
             ["9.6", "6.2x"], [ONE], [good(ONE)], "FAILED", commitments=[(1, "FAILED")],
             files={"commitment-1.json": STRAY_DOCUMENT}),
        unsupported("PL12", "unregistered-type-after-it", "PL01, then a format-4 entry of the "
                    "unregistered type pack_reveal at seq 2", REVEAL, ["6.2c", "0.5"], before=[ONE],
                    notes=["The stored entryHash is the one byte 11 would give: the value a verifier "
                           "that guessed the next byte would reproduce."]),
        case("PL13", "between-two-daily-roots", "A format-3 daily_root, a pack_commitments at seq 2, and "
             "a second format-3 daily_root at seq 3 listing the same cards, both leaf sets offered",
             ["6.2x", "6.2c", "7.3"], [ROOT_A, BETWEEN, ROOT_B], [good(ROOT_A), good(BETWEEN), good(ROOT_B)],
             "VERIFIED", leaf_sets=[(1, "BOUND"), (3, "BOUND")],
             files={"leaf-set-1.json": LEAVES_A, "leaf-set-3.json": LEAVES_B},
             notes=["The line is not a whole-ledger entry: its 256 is not a supply, and no card left "
                    "or arrived because of it."]),
    ]


# Measured, never derived: the one thing in this file that came from running a verifier.
# It is SPEC 1.31's, which cannot read the type, and nothing in `expect` came from it.
BASELINE = {
    "note": "What this repository's SPEC 1.31 verifier, unchanged at "
            "50c5d323b1925047aeb352c82ae38ad7a5f383c0, says of each directory: byte 10 was an unregistered name "
            "at the open format 4, so an unsupported type, never hashed and never a pass. Recorded, "
            "not asserted against `expect`.",
    "incomplete": ["PL01", "PL02", "PL03", "PL04a", "PL04b", "PL04c", "PL04d", "PL04e", "PL05",
                   "PL06a", "PL06b", "PL07a", "PL07b", "PL08", "PL09a", "PL09b", "PL10", "PL11a",
                   "PL11b", "PL12", "PL13"],
    "failed": ["PL09c"],
}


def build_manifest(cases):
    names = [("u8(entryType) pack_commitments" if n == "u8(entryType)" else n) for n, _v in segments(LINE_ONE)]
    values = [v for _n, v in segments(LINE_ONE)]
    return {
        "manifest": "scorch-verifier SPEC 1.32 normative vectors: pack_commitments, byte 10",
        "manifestVersion": 1,
        "spec": "SPEC.md version 1.32, section 13.35",
        "derivation": "Every value was built from SPEC 1.32's prose alone (section 5.1's tree, section "
                      "6.2x's value, section 6.3's preimage, and for PL13 sections 3.2 and 4) by "
                      "generate.py, with hashlib, struct and json. It imports neither this repository's "
                      "verifier nor the publisher's code. Every expectation was written from sections "
                      "0.5, 6.2c, 6.2x, 7.3 and 9.6, before the verifier could read the type. What "
                      "section 13.35 prints is compared with what was built, and nothing is written if "
                      "one value differs. Not the independent-implementer exercise of sections 13.1-13.7.",
        "omissionRule": "A key this manifest omits from an expect block is NOT SPECIFIED by that vector: "
                        "never zero, never false. Every key listed is asserted.",
        "vocabulary": {
            "entries.cls": "SUPPORTED, MALFORMED or UNSUPPORTED_TYPE: section 0.5's class of that element",
            "entries.hash": "REPRODUCES, MISMATCH, or NOT_COMPUTED (an element section 0.5 did not support)",
            "chainProblems.category": "hash or malformed: section 6.4's integrity problems, at that seq",
            "refusedMember": "the member whose rule the malformed entry breaks, which the finding names",
            "leafSets.outcome": "BOUND or FAILED: section 7.3's binding of the leaf set offered for that seq. "
                                "An empty list means that none was offered and none is missing",
            "commitments.outcome": "FAILED: a document offered for a seq whose type commits none",
        },
        "tree": {
            "id": "PT01",
            "note": "A construction vector. No artifact carries any of it, and no verifier reads it.",
            "leafTag": PACK_TAG.decode("ascii"),
            "packs": PACK_ROWS,
            "padding": {"prefix": "spec-1.32 vector padding", "count": 253,
                        "first": PAD_ONE[0].hex(), "last": PAD_ONE[-1].hex()},
            "treeSize": 256,
            "firstValue": VALUES_ONE[0].hex(),
            "lastValue": VALUES_ONE[-1].hex(),
            "merkleRoot": ROOT_ONE.hex(),
            "packOne": {"leafHash": HASHES_ONE[PACK_ROWS[0]["index"]].hex(),
                        "auditPath": [h.hex() for h in PATH_ONE]},
            "secondLine": {"prefix": "spec-1.32 vector padding, second line", "count": 512,
                           "merkleRoot": ROOT_TWO.hex()},
        },
        "hashVectors": [{
            "id": "H-pack-commitments",
            "title": "PL01's entry, every byte",
            "spec": ["6.3", "6.2x"],
            "fields": ONE,
            "segments": [[n, v.hex()] for n, v in zip(names, values)],
            "length": sum(len(v) for v in values),
            "sha256": ONE["entryHash"],
            "underByte9": hash_of(LINE_ONE, 9),
            "atFormat5": hash_of(dict(LINE_ONE, formatVersion=5)),
        }],
        "baseline": BASELINE,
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
