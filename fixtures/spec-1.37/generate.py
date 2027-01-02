#!/usr/bin/env python3
"""Build every file under fixtures/spec-1.37/ but README.md, from SPEC 1.37's prose.

    python3 fixtures/spec-1.37/generate.py            # write the files
    python3 fixtures/spec-1.37/generate.py --check    # rebuild in memory, compare byte for byte

The values come from hashlib, struct, json and uuid; os and sys only find and write files. It
imports neither this repository's verifier nor any publisher code, and reads no other
fixture. Every constant in PRINTED is copied from sections 13.16, 13.19 and 13.37, and the
script stops before writing anything if what it builds from the prose is not what they print.

Each case's `expect` block is written by hand, from the prose, in the case table below.
Nothing in this file evaluates a case: there is no verifier here to agree with.
"""

import hashlib
import json
import os
import struct
import sys
import uuid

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


def compact(obj):
    """JSON with no whitespace, members in insertion order (an ordinary response)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def scj(obj):
    """SCJ (section 1) for what is used here: strings, integers, objects with ASCII keys."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------- the identifiers

DIGITAL = ["0192f0a0-1234-7abc-8def-0000000000d%d" % n for n in (1, 2, 3)]


def sealed_identifier(entry_id):
    """Section 6.2l."""
    return sha(b"scorch:close-entry-id:v1" + b"\x00" + uuid.UUID(entry_id).bytes).hex()


SEALED = sorted(map(sealed_identifier, DIGITAL))     # section 6.2g's byte order; they are ASCII

# The public identifiers of section 13.16's table: two of the digital entries, the mail-in
# entry, and the third digital entry, in byte order.
MAIL_IN = "9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071"
PUBLIC = [
    "6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5",
    "9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781",
    MAIL_IN,
    "ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc",
]


# --------------------------------------------------------------------------- the two digests

CLOSE, SNAPSHOT = 3, 4          # section 6.2c's bytes
OPEN_SEQ = 2
NONCE_A = bytes(range(0x30, 0x50))
NONCE_B = bytes(range(0xB0, 0xD0))


def prefixed(digest):
    return "sha256:" + digest.hex()


def listed(identifiers):
    return b"".join(lp(i.encode("utf-8")) for i in identifiers)


def entry_set_hash(entry_type, open_seq, identifiers):
    """Section 6.2g, which a close at version 1 and every snapshot state."""
    return prefixed(sha(b"scorch:draw-entry-set:v1" + u8(entry_type) + u64(open_seq)
                        + u64(len(identifiers)) + listed(identifiers)))


def sealed_segments(open_seq, nonce, identifiers):
    """Section 6.2y, as labelled segments."""
    return [
        ('utf8("scorch:sealed-entry-set:v1")', b"scorch:sealed-entry-set:v1"),
        ("u8(entryType) draw_digital_close", u8(CLOSE)),
        ("u64(drawOpenSeq)", u64(open_seq)),
        ("closeNonce (raw bytes)", nonce),
        ("u64(n)", u64(len(identifiers))),
    ] + [("lp(utf8(id_%d))" % n, lp(i.encode("utf-8"))) for n, i in enumerate(identifiers, 1)]


def sealed_entry_set_hash(open_seq, nonce, identifiers):
    return prefixed(sha(b"".join(v for _n, v in sealed_segments(open_seq, nonce, identifiers))))


SETS = [
    ("SE-three", 2, "A", NONCE_A, SEALED),
    ("SE-three-B", 2, "B", NONCE_B, SEALED),
    ("SE-three-open-1", 1, "A", NONCE_A, SEALED),
    ("SE-none", 2, "A", NONCE_A, []),
    ("SE-none-B", 2, "B", NONCE_B, []),
]
SET_ROWS = [
    {"id": name, "drawOpenSeq": seq, "nonce": label, "closeNonce": nonce.hex(), "identifiers": ids,
     "length": sum(len(v) for _n, v in sealed_segments(seq, nonce, ids)),
     "sealedEntrySetHash": sealed_entry_set_hash(seq, nonce, ids)}
    for name, seq, label, nonce, ids in SETS
]
SE = {row["id"]: row["sealedEntrySetHash"] for row in SET_ROWS}

# Two mistakes, over SE-three's inputs. Neither is a section 6.2y digest.
NONCE_AS_HEX = sealed_entry_set_hash(2, NONCE_A.hex().encode("ascii"), SEALED)
DESCENDING = sealed_entry_set_hash(2, NONCE_A, SEALED[::-1])


# --------------------------------------------------------------------------- the documents

OPEN_DOCUMENT = scj({
    "commitment": "draw_open", "documentVersion": 1,
    "rulesContentHash": "sha256:2a2f1590eedf074d5b94b0f746b48e42a63a088c3e08a39093b1f4bef9eaf037",
    "terms": {"entriesCloseAtMs": 1792627200000, "mailReceiptDeadlineAtMs": 1793232000000,
              "prizeArvCents": "12999",
              "prizeDescription": "One sealed display box \u2014 Caf\u00e9 edition"},
})


def close_v1(count, digest):
    return scj({"commitment": "draw_digital_close", "documentVersion": 1, "entryCount": count,
                "entrySetHash": digest})


def close_v2(digest, **changes):
    members = {"commitment": "draw_digital_close", "documentVersion": 2, "sealedEntrySetHash": digest}
    members.update(changes)
    return scj(members)


def snapshot_v1(identifiers):
    return scj({"commitment": "draw_snapshot", "documentVersion": 1, "drandRound": 33477412,
                "entryCount": len(identifiers),
                "entrySetHash": entry_set_hash(SNAPSHOT, OPEN_SEQ, identifiers)})


P01_CLOSE_HASH = entry_set_hash(CLOSE, OPEN_SEQ, SEALED)

SC01_CLOSE = close_v2(SE["SE-three"])
SC02_CLOSE = close_v2(SE["SE-none-B"])
SC04_CLOSE = close_v2(SE["SE-three-B"])
SC05_CLOSE = close_v2(SE["SE-three"], entryCount=3)
SC06_CLOSE = scj({"commitment": "draw_digital_close", "documentVersion": 2,
                  "entrySetHash": P01_CLOSE_HASH})
SC07_CLOSE = close_v2("sha256:" + SE["SE-three"][7:].upper())
SC08_CLOSE = close_v2(SE["SE-three"], documentVersion=1)
SC09_CLOSE = close_v2(SE["SE-three"], documentVersion=3)
SC10_CLOSE = compact({"documentVersion": 2, "commitment": "draw_digital_close",
                      "sealedEntrySetHash": SE["SE-three"]})
FOUR = snapshot_v1(PUBLIC)
ONE = snapshot_v1([MAIL_IN])
SC12_SNAPSHOT = scj({"commitment": "draw_snapshot", "documentVersion": 2, "drandRound": 33477412,
                     "sealedEntrySetHash": SE["SE-three"]})


# --------------------------------------------------------------------------- the pages (section 9.7)


def page(kind, seq, count, digest, after, limit, identifiers, following):
    return compact({"documentVersion": 1, "commitment": kind, "seq": seq, "drawOpenSeq": OPEN_SEQ,
                    "entryCount": count, "entrySetHash": digest, "after": after, "limit": limit,
                    "entries": identifiers, "nextAfter": following})


FOUR_HASH = entry_set_hash(SNAPSHOT, OPEN_SEQ, PUBLIC)
FOUR_PAGES = {
    "entry-set-4-1.json": page("draw_snapshot", 4, 4, FOUR_HASH, None, 2, PUBLIC[:2], PUBLIC[1]),
    "entry-set-4-2.json": page("draw_snapshot", 4, 4, FOUR_HASH, PUBLIC[1], 2, PUBLIC[2:], None),
}
ONE_HASH = entry_set_hash(SNAPSHOT, OPEN_SEQ, [MAIL_IN])
ONE_PAGE = {"entry-set-4-1.json": page("draw_snapshot", 4, 1, ONE_HASH, None, 500, [MAIL_IN], None)}
P09_PAGE = page("draw_digital_close", 3, 3, P01_CLOSE_HASH, None, 500, SEALED, None)


# --------------------------------------------------------------------------- section 6.3's entries

BYTES = {"daily_root": 0, "draw_open": 2, "draw_digital_close": CLOSE, "draw_snapshot": SNAPSHOT}


def hash_of(entry):
    """Section 6.3 at formats 3 and 4, for entries with no correction and no statistics."""
    previous = entry["prevEntryHash"]
    preimage = (b"scorch:entry:v1" + (b"\x00" * 32 if previous is None else bytes.fromhex(previous))
                + bytes.fromhex(entry["merkleRoot"]) + u64(entry["seq"]) + u64(entry["publishedAt"])
                + u64(entry["leafCount"]) + u32(entry["formatVersion"]) + u8(BYTES[entry["entryType"]])
                + u64(0) + u32(0) + lp(bytes.fromhex(entry["salt"])) + u32(0))
    if entry["formatVersion"] == 4:
        preimage += u64(entry["drawOpenSeq"])
    return sha(preimage).hex()


def entry(seq, previous, slot, salt_from, published_at, version, kind, open_seq=None):
    """An entry with its hash, members in section 6.1's order. Its salt is 32 counted bytes."""
    out = {"seq": seq, "entryHash": None, "prevEntryHash": previous, "merkleRoot": slot.hex(),
           "leafCount": 0, "salt": bytes(range(salt_from, salt_from + 32)).hex(),
           "publishedAt": published_at, "formatVersion": version, "entryType": kind,
           "correctsSeq": 0, "correctionReason": "", "tierStats": []}
    if open_seq is not None:
        out["drawOpenSeq"] = open_seq
    out["entryHash"] = hash_of(out)
    return out


FIRST = entry(1, None, sha(b""), 0x10, 1791936000000, 3, "daily_root")
OPEN = entry(2, FIRST["entryHash"], sha(OPEN_DOCUMENT), 0x50, 1792022400123, 4, "draw_open", 0)


def run(close_document, snapshot_document):
    """Entries 1 and 2, a close and a snapshot, each later slot the SHA-256 of its document."""
    close = entry(3, OPEN["entryHash"], sha(close_document), 0x70, 1792627200456, 4,
                  "draw_digital_close", OPEN_SEQ)
    snapshot = entry(4, close["entryHash"], sha(snapshot_document), 0x90, 1793232000789, 4,
                     "draw_snapshot", OPEN_SEQ)
    return [FIRST, OPEN, close, snapshot]


P01 = run(close_v1(3, P01_CLOSE_HASH), FOUR)
P02 = run(close_v1(0, entry_set_hash(CLOSE, OPEN_SEQ, [])), ONE)


# --------------------------------------------------------------------------- PRINTED


def row(close, snapshot):
    """One row of section 13.37's first table of runs: the slot and hash at seq 3, the hash at 4."""
    entries = run(close, snapshot)
    return [entries[2]["merkleRoot"], entries[2]["entryHash"], entries[3]["entryHash"]]


PRINTED = [
    # Section 13.16 and section 13.19: the positive control.
    ("13.19's sealed identifiers", SEALED, [
        "28daae3bbbe7b50476ea6ec6c5c649791a8c74ebf612414768d6344b0faa8fd3",
        "68e8a23150e2c4072e3593e3fe52a9824c5c48cd929b4d2715cd0aec8957102d",
        "8dddae592447f61a762a7a51cce3269f20de1075a62acbaa6e592f7ff273c9ce"]),
    ("13.19's sealed digest", P01_CLOSE_HASH, "sha256:7e9fc4226db07b1215fb70bd2a4828417c0bed6ee90f45bf30bb5cda2d312d25"),
    ("13.19's close document", P01[2]["merkleRoot"], "83fb8a496f4c0ea271015a365b495d5221a13eb155fa9d7874dc5c484d431203"),
    ("13.16's snapshot digest", FOUR_HASH, "sha256:84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71"),
    ("13.16's digest of one", ONE_HASH, "sha256:6bd561c903946c497617c1f823568c4bbab14efaca5006ef0aef923fa391f1d9"),
    ("13.16's snapshot document", P01[3]["merkleRoot"], "7f73e6e8f14be2994398ae429a297b9e93cf6df0beb6fa7e9c3630281d6c5b3b"),
    ("P01's entry 3", P01[2]["entryHash"], "2b77d1ba100d69a8ba2870f67e417fe4d65952406211091aad020b6128b8a45a"),
    ("P01's entry 4", P01[3]["entryHash"], "c50bbd6a116cb3e94fe4534fe1107074f709043e7ed6098328bbcb651ac845b3"),
    # Section 13.37.
    ("the lengths", [r["length"] for r in SET_ROWS], [279, 279, 279, 75, 75]),
    ("SE-three", SE["SE-three"], "sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe"),
    ("SE-three-B", SE["SE-three-B"], "sha256:4edb62d2093deb00a1d41d0b313889cf3109aeace9fe68f70202ffb421ed3b01"),
    ("SE-three-open-1", SE["SE-three-open-1"], "sha256:f209c6359878815c5000824d1af62b4bc6aec0153d10c218904e200cd7b514ed"),
    ("SE-none", SE["SE-none"], "sha256:689ecde8f8cca3b9ce44be11cdb2912d9ef019122c699538254608f6b11d556c"),
    ("SE-none-B", SE["SE-none-B"], "sha256:7e58897a717151fdcb8810d219f12f61da158db66ace662b35693500ba32210c"),
    ("SE-none's segments", [v.hex() for _n, v in sealed_segments(2, NONCE_A, [])], [
        "73636f7263683a7365616c65642d656e7472792d7365743a7631", "03", "0000000000000002",
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", "0000000000000000"]),
    ("the nonce as hex", NONCE_AS_HEX, "sha256:bc31afd96d1195dc7552992ef4069291675ef4eec8a47d0bd35d9acf9ba611b7"),
    ("descending", DESCENDING, "sha256:a2101eb5d6bf1533830bb982af347d73366f2e54fd1e9fec488d92f5cc71cdfd"),
    ("SC01's document", SC01_CLOSE.decode("ascii"), '{"commitment":"draw_digital_close","documentVersion":2,"sealedEntrySetHash":"sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe"}'),
    ("its length", len(SC01_CLOSE), 150),
    ("SC01", row(SC01_CLOSE, FOUR), [
        "017e45e5557dc2a995070e6ef435138b665a123f112c5d93e43f742074de4d21",
        "e0c0fadca7010d5e7ff76096d45782ce7d454fa3cd994334d8a8003b2594a2e7",
        "420de24c1aec863c749280358643840b02979222d8026af591e56610305e73c0"]),
    ("SC02", row(SC02_CLOSE, ONE), [
        "e51acc74c69b4c374621489cf03efc84f3d925c85fc3c4e603c899d05c81ef7a",
        "45a9560ca0b00816cb09fbc898198e2464485694bead7552d1dec7ca88bed7af",
        "6d1de59364de568983e30e3b23872d569efe193aeb05c14af5ca2e47b6418ee8"]),
    ("SC05", row(SC05_CLOSE, FOUR), [
        "0e6150f02c08dfe5f9733fea314d444d23b958d56d0d0dfca91706f2424205f0",
        "83de32e400f2d3b858cfb3144dc4a5463317458be71c19de8608475e6b66214b",
        "7f046f23c676c1d934c2b52d6327ea7f0a8fbbf3e7d5e273953298e79ae60121"]),
    ("SC06", row(SC06_CLOSE, FOUR), [
        "8c36ef48619d0869e64b7e52d36f8b9c7a839a9e4036cd1749e8ac480ea95da9",
        "304e0348ef14bf141a6efa6c8c50f3c21677088aff7adcd256b5e6aefd87d46b",
        "16adc8d9861422c75f9c03dd4cbf6ac354375b012aa882cf6b7c6b06333649e3"]),
    ("SC07", row(SC07_CLOSE, FOUR), [
        "c48092b786f38d2386d659252fe68d2a6f2bd9dcde805e3d97357ad06e39f2e2",
        "56260a07ec3dc0c16b2a1097b4ba55bfacb1d3d20977d41f70f65312b98f3a23",
        "fb99cd4debc76c3587e1791466415a3036c1a77e12792706a736ccfc7c29d3b9"]),
    ("SC08", row(SC08_CLOSE, FOUR), [
        "a7db8d7a55c0add1fe917f87a10cd87096fff5abccb85bc2e97b7f5c26d45d5e",
        "31d0cad9768732dac6fa18afbc50f6bf639859a73e7040a49691327e92e9db61",
        "d91210bb474d0586f1af2057bbdf57c4f01682dd24068bf59f6e78c75824a130"]),
    ("SC09", row(SC09_CLOSE, FOUR), [
        "318340440a8d5d399acf96f2ff729342da80eff5a64c99e51c5b0ac54123abc4",
        "d73bf9e1722b25f9e7142f46c79f9c6f7ac806362d4f318ba5f7754f08969762",
        "ab1189ac9572fdf7b1a7f16814a905219d5862aefdaddbd321a0a77bb29ea1c1"]),
    ("SC10", row(SC10_CLOSE, FOUR), [
        "3504490164bf579feaa25b99dc7eb74871bfa06c96482fa1884aa8f0a1b51270",
        "5f2a0be604ecec5c3a833f46bb5ec631937aaa40aa4201ec5412fa0a2b26b8d6",
        "6be038703ff33ed1ae73f8340f38ef3a046ec96d89d48480c64620e16f4bc5d7"]),
    ("SC12's document", SC12_SNAPSHOT.decode("ascii"), '{"commitment":"draw_snapshot","documentVersion":2,"drandRound":33477412,"sealedEntrySetHash":"sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe"}'),
    ("its length", len(SC12_SNAPSHOT), 167),
    ("its SHA-256", sha(SC12_SNAPSHOT).hex(), "49a2394ad06be551db4a122af347b1822350c6333330f2b86182446c787f2eb1"),
    ("SC12's entry 4", run(SC01_CLOSE, SC12_SNAPSHOT)[3]["entryHash"], "582091823a1d115cf1ab97e69ae7a2e66b1346e89d90d41d6c2e9c84a038fd54"),
]


def positive_control():
    for name, built, printed in PRINTED:
        if built != printed:
            raise SystemExit("%s: built %s from the prose, and SPEC.md prints %s" % (name, built, printed))


# --------------------------------------------------------------------------- the cases

NOT_SHOWN = {"countNotShown": True}


def case(vid, slug, title, spec, close, verdict, third, sealed="SEALED", fourth=None,
         fourth_set=None, snapshot=FOUR, pages=None, slot=None, offered=True, extra=None, notes=()):
    """One directory. `slot` is the document the entry commits, where it is not the one offered;
    `third` and `fourth` are the outcomes at seq 3 and seq 4, written by hand."""
    entries = run(close if slot is None else slot, snapshot)
    pages = FOUR_PAGES if pages is None else pages
    held = {"entries.json": compact({"entriesFormatVersion": 1, "count": 4, "entries": entries}),
            "commitment-2.json": OPEN_DOCUMENT, "commitment-4.json": snapshot}
    if offered:
        held["commitment-3.json"] = close
    held.update(pages)
    held.update(extra or {})
    return {
        "id": vid, "dir": vid.lower() + "-" + slug, "title": title, "spec": list(spec), "files": held,
        "expect": {
            "entries": [{"seq": e["seq"], "cls": "SUPPORTED", "entryType": e["entryType"],
                         "hash": "REPRODUCES", "publishedEntryHash": e["entryHash"],
                         "slot": e["merkleRoot"]} for e in entries],
            "chainProblems": [],
            "commitments": [{"seq": 2, "outcome": "BOUND"}, dict({"seq": 3}, **third),
                            dict({"seq": 4}, **(fourth or {"outcome": "BOUND"}))],
            "entrySets": [{"seq": 3, "outcome": sealed},
                          dict({"seq": 4}, **(fourth_set or {"outcome": "RECOMPUTED"}))],
            "integrity": verdict == "FAILED",
            "capability": verdict == "INCOMPLETE" and offered,
            "availability": not offered,
            "referenceVerdict": verdict,
        },
        "notes": list(notes),
    }


def bound():
    return dict({"outcome": "BOUND"}, **NOT_SHOWN)


def malformed(*members):
    out = {"outcome": "MALFORMED"}
    if members:
        out["refusedMembers"] = list(members)
    return out


def build_cases():
    return [
        case("SC01", "honest-close-at-version-2", "An honest close at version 2, three entries; the "
             "snapshot's set offered whole", ["6.2h", "6.2y", "9.7"], SC01_CLOSE, "VERIFIED", bound()),
        case("SC02", "honest-close-of-none", "An honest close at version 2 with no entries, and a "
             "snapshot of the one mail-in entry", ["6.2h", "6.2y", "9.7"], SC02_CLOSE, "VERIFIED", bound(),
             snapshot=ONE, pages=ONE_PAGE,
             notes=["Nothing published shows that the close was empty, so no finding or sentence may "
                    "say it, or say that it was not."]),
        case("SC03", "close-document-unavailable", "SC01 without the close's document", ["6.2f", "9.6"],
             SC01_CLOSE, "INCOMPLETE", {"outcome": "UNAVAILABLE"}, offered=False),
        case("SC04", "another-nonce", "SC01, the document offered for 3 stating SE-three-B's digest, its "
             "slot and every entry unchanged", ["6.2f", "6.2y"], SC04_CLOSE, "FAILED",
             {"outcome": "FAILED"}, slot=SC01_CLOSE,
             notes=["The document is well formed and its digest is a section 6.2y digest. It is not the "
                    "committed one, and nothing in it is read."]),
        case("SC05", "also-states-a-count", "A version-2 document that also states entryCount 3",
             ["6.2f", "6.2h"], SC05_CLOSE, "FAILED", malformed("entryCount")),
        case("SC06", "version-1-digest-member", "A version-2 document with section 13.19's entrySetHash in "
             "place of its own member", ["6.2f", "6.2h"], SC06_CLOSE, "FAILED", malformed(),
             notes=["It lacks the member version 2 has and holds one it does not have. A finding may "
                    "name either."]),
        case("SC07", "digest-uppercase", "SC01's digest in upper-case hex, after a lower-case sha256:",
             ["6.2f", "6.2h"], SC07_CLOSE, "FAILED", malformed("sealedEntrySetHash")),
        case("SC08", "version-2-members-at-version-1", "SC01's members under documentVersion 1",
             ["6.2f", "6.2h"], SC08_CLOSE, "FAILED", malformed()),
        case("SC09", "version-3", "SC01's members under documentVersion 3", ["6.2f", "0.3"], SC09_CLOSE,
             "INCOMPLETE", {"outcome": "UNSUPPORTED"}),
        case("SC10", "not-scj", "SC01's members with documentVersion first", ["6.2f", "1"], SC10_CLOSE,
             "FAILED", malformed()),
        case("SC11", "close-set-offered", "SC01, and section 13.19's P09 page offered for the close",
             ["9.7"], SC01_CLOSE, "FAILED", bound(), sealed="FAILED",
             extra={"entry-set-3-1.json": P09_PAGE},
             notes=["The page holds the close's true sealed identifiers and their section 6.2g digest. "
                    "It fails because the document states neither of the numbers the page repeats."]),
        case("SC12", "snapshot-at-version-2", "SC01's close, then a snapshot whose document is at "
             "documentVersion 2", ["6.2f", "0.3", "9.7"], SC01_CLOSE, "INCOMPLETE", bound(),
             fourth={"outcome": "UNSUPPORTED"}, fourth_set={"outcome": "INCOMPLETE"}, snapshot=SC12_SNAPSHOT),
    ]


# Measured, never derived: the one thing in this file that came from running a verifier.
# It is SPEC 1.34's, which cannot read version 2, and nothing in `expect` came from it.
BASELINE = {
    "note": "What this repository's SPEC 1.34 verifier, unchanged at c0ccabd5f3f1f8a818f62f801a0abf5de9505278, "
            "says of each directory: documentVersion 2 was one it did not implement, so a limit of the "
            "verifier and never a pass. Recorded, not asserted against `expect`.",
    "vectors": {
        "SC01": "INCOMPLETE", "SC02": "INCOMPLETE", "SC03": "INCOMPLETE",
        "SC04": "FAILED", "SC05": "INCOMPLETE", "SC06": "INCOMPLETE",
        "SC07": "INCOMPLETE", "SC08": "FAILED", "SC09": "INCOMPLETE",
        "SC10": "INCOMPLETE", "SC11": "INCOMPLETE", "SC12": "INCOMPLETE",
    },
}


def build_manifest(cases):
    return {
        "manifest": "scorch-verifier SPEC 1.37 normative vectors: the close that states no count",
        "manifestVersion": 1,
        "spec": "SPEC.md version 1.37, section 13.37",
        "derivation": "Every value was built from SPEC 1.37's prose alone (section 6.2l's identifiers, "
                      "sections 6.2g's and 6.2y's digests, section 6.2h's document, section 6.3's preimage "
                      "and section 9.7's page) by generate.py, with hashlib, struct, json and uuid. It "
                      "imports neither this repository's verifier nor the publisher's code. Every "
                      "expectation was written from sections 6.2f, 6.2h, 6.2y, 9.7 and 13.37, before this "
                      "repository's verifier could read version 2. What sections 13.16, 13.19 and 13.37 "
                      "print is compared with what was built, and nothing is written if one value differs. "
                      "Not the independent-implementer exercise of sections 13.1-13.7.",
        "omissionRule": "A key this manifest omits from an expect block is NOT SPECIFIED by that vector: "
                        "never zero, never false. Every key listed is asserted.",
        "vocabulary": {
            "commitments.outcome": "BOUND, FAILED, MALFORMED, UNSUPPORTED or UNAVAILABLE: section 6.2f's outcome",
            "commitments.countNotShown": "true where the report has to say, beside this close, that the count "
                                         "was not shown (section 6.2h)",
            "commitments.refusedMembers": "the members the finding has to name",
            "entrySets.outcome": "RECOMPUTED, SEALED, FAILED or INCOMPLETE: section 9.7's outcome. INCOMPLETE "
                                 "here is a set offered and not compared, C11's finding being the one that counts",
        },
        "sealedEntrySets": {
            "note": "Construction vectors (section 6.2y). No artifact carries a nonce, a count or an "
                    "identifier, and no verifier computes one of these. The nonces are counted bytes, for "
                    "these vectors and for no real close.",
            "sets": SET_ROWS,
            "segments": [[n, v.hex()] for n, v in sealed_segments(2, NONCE_A, [])],
            "segmentsOf": "SE-none",
            "mistakes": {"nonceHashedAsHex": NONCE_AS_HEX, "identifiersDescending": DESCENDING},
        },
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
