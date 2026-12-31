# -*- coding: utf-8 -*-
"""Rebuild every file of ``fixtures/spec-1.24/`` from SPEC 1.24's prose.

    python fixtures/spec-1.24/generate.py            # write the vectors
    python fixtures/spec-1.24/generate.py --check    # rebuild in memory and compare, byte for byte

**Standard library only, and nothing of this repository's ``verifier`` or
``quicknet`` packages, and nothing of the publisher's code, is imported.** Every
value is built here from the document's text: §6.3's entry preimage, §6.2f-§6.2k
and §6.2o's commitment documents, §6.2g's entry-set digest, §6.2j's and §6.2l's
identifiers, §9.7's page, and — new in 1.24 — §6.2v's ranking. The four beacons
are drand's, recorded as its public HTTP API served them (README.md beside this
file); this script holds each to ``randomness = SHA-256(signature)`` and to
nothing else, because it implements no pairing. That a signature is Quicknet's
is §10.5's check, and the verifier's to make.

**Synthetic data only.** Every entry id here is made up, in the reserved shape
SPEC 1.11's vectors use; no entrant, account, address or mail piece exists
behind any of them.

A positive control runs before anything is written: chain A, built here from
the prose, must be ``fixtures/spec-1.14/p01-sealed-close-honest-snapshot/`` byte
for byte. If this script's reading of §6.3, §6.2g, §6.2h, §6.2i, §6.2j, §6.2l or
§9.7 were wrong, that comparison fails and no vector is produced.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
P01 = os.path.join(os.path.dirname(HERE), "spec-1.14", "p01-sealed-close-honest-snapshot")

# ---------------------------------------------------------------------------
# §0 — the encodings
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def u8(n: int) -> bytes:
    return struct.pack(">B", n)


def u32(n: int) -> bytes:
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(data: bytes) -> bytes:
    return u32(len(data)) + data


# ---------------------------------------------------------------------------
# §6.2c, §6.3 — the entry
# ---------------------------------------------------------------------------

TYPE_BYTES = {
    "daily_root": 0,
    "correction": 1,
    "draw_open": 2,
    "draw_digital_close": 3,
    "draw_snapshot": 4,
    "card_issuance": 5,
    "draw_void": 6,
    "draw_reschedule": 7,
}

ENTRY_TAG = b"scorch:entry:v1"


def entry_segments(entry: Dict[str, Any]) -> List[Tuple[str, bytes]]:
    """§6.3, for formats 3 and 4 with no tier line — every entry these vectors hold."""
    prev = bytes(32) if entry["prevEntryHash"] is None else bytes.fromhex(entry["prevEntryHash"])
    reason = entry["correctionReason"].encode("utf-8")
    salt = bytes.fromhex(entry["salt"])
    segments = [
        ('utf8("scorch:entry:v1")', ENTRY_TAG),
        ("prevEntryHash", prev),
        ("merkleRoot", bytes.fromhex(entry["merkleRoot"])),
        ("u64(seq)", u64(entry["seq"])),
        ("u64(publishedAt)", u64(entry["publishedAt"])),
        ("u64(leafCount)", u64(entry["leafCount"])),
        ("u32(formatVersion)", u32(entry["formatVersion"])),
        ("u8(entryType)", u8(TYPE_BYTES[entry["entryType"]])),
        ("u64(correctsSeq)", u64(entry["correctsSeq"])),
        ("u32(len(correctionReason)) || correctionReason", u32(len(reason)) + reason),
        ("u32(len(salt)) || salt", u32(len(salt)) + salt),
        ("u32(tierCount)", u32(0)),
    ]
    if entry["formatVersion"] >= 4:
        segments.append(("u64(drawOpenSeq)", u64(entry["drawOpenSeq"])))
    return segments


def entry_hash(entry: Dict[str, Any]) -> str:
    return sha256(b"".join(part for _name, part in entry_segments(entry))).hex()


def make_entry(
    seq: int,
    prev: Optional[str],
    entry_type: str,
    slot: str,
    salt: str,
    published_at: int,
    format_version: int = 4,
    draw_open_seq: int = 0,
) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "seq": seq,
        "entryHash": "",
        "prevEntryHash": prev,
        "merkleRoot": slot,
        "leafCount": 0,
        "salt": salt,
        "publishedAt": published_at,
        "formatVersion": format_version,
        "entryType": entry_type,
        "correctsSeq": 0,
        "correctionReason": "",
        "tierStats": [],
    }
    if format_version >= 4:
        entry["drawOpenSeq"] = draw_open_seq
    entry["entryHash"] = entry_hash(entry)
    return entry


def compact(value: Any) -> bytes:
    """A published document's bytes as these vectors write them: no whitespace, the
    members in the order given. Not SCJ, and not hashed (§9.1, §9.7)."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entries_document(entries: Sequence[Dict[str, Any]]) -> bytes:
    return compact({"entriesFormatVersion": 1, "count": len(entries), "entries": list(entries)})


# ---------------------------------------------------------------------------
# §6.2g, §6.2j, §6.2l — identifiers and the entry-set digest
# ---------------------------------------------------------------------------

PUBLIC_ENTRY_ID_TAG = b"scorch:public-entry-id:v1"
CLOSE_ENTRY_ID_TAG = b"scorch:close-entry-id:v1"
ENTRY_SET_TAG = b"scorch:draw-entry-set:v1"


def uuid16(entry_id: str) -> bytes:
    return bytes.fromhex(entry_id.replace("-", ""))


def public_entry_id(entry_id: str) -> str:
    return sha256(PUBLIC_ENTRY_ID_TAG + b"\x00" + uuid16(entry_id)).hex()


def close_entry_id(entry_id: str) -> str:
    return sha256(CLOSE_ENTRY_ID_TAG + b"\x00" + uuid16(entry_id)).hex()


def entry_set_hash(entry_type: str, draw_open_seq: int, identifiers: Sequence[str]) -> str:
    ordered = sorted(identifiers, key=lambda s: s.encode("utf-8"))
    assert len(set(ordered)) == len(ordered), "a set names no entry twice"
    preimage = ENTRY_SET_TAG + u8(TYPE_BYTES[entry_type]) + u64(draw_open_seq) + u64(len(ordered))
    for identifier in ordered:
        preimage += lp(identifier.encode("utf-8"))
    return "sha256:" + sha256(preimage).hex()


# ---------------------------------------------------------------------------
# §6.2f-§6.2k, §6.2o — the commitment documents, as exact SCJ bytes
# ---------------------------------------------------------------------------

#: SPEC 1.11 S01's open, byte for byte (SPEC 1.14 P01's commitment-2.json).
OPEN_ONE = (
    '{"commitment":"draw_open","documentVersion":1,"rulesContentHash":'
    '"sha256:2a2f1590eedf074d5b94b0f746b48e42a63a088c3e08a39093b1f4bef9eaf037","terms":'
    '{"entriesCloseAtMs":1792627200000,"mailReceiptDeadlineAtMs":1793232000000,'
    '"prizeArvCents":"12999","prizeDescription":"One sealed display box — Café edition"}}'
).encode("utf-8")

#: A second promotion's open, for chains L and T. Its Rules hash is the SHA-256
#: of a label: no Rules document exists behind it, and none is needed (§6.2f).
OPEN_TWO = (
    '{"commitment":"draw_open","documentVersion":1,"rulesContentHash":"sha256:%s","terms":'
    '{"entriesCloseAtMs":1792627200000,"mailReceiptDeadlineAtMs":1793232000000,'
    '"prizeArvCents":"45000","prizeDescription":"Three sealed display boxes"}}'
    % sha256(b"scorch-verifier SPEC 1.24 vectors: a second promotion's Official Rules").hex()
).encode("utf-8")


def close_document(count: int, digest: str) -> bytes:
    return (
        '{"commitment":"draw_digital_close","documentVersion":1,"entryCount":%d,"entrySetHash":"%s"}'
        % (count, digest)
    ).encode("utf-8")


def snapshot_document(round_number: int, count: int, digest: str) -> bytes:
    return (
        '{"commitment":"draw_snapshot","documentVersion":1,"drandRound":%d,"entryCount":%d,'
        '"entrySetHash":"%s"}' % (round_number, count, digest)
    ).encode("utf-8")


def void_document(round_number: int, reason: str, snapshot_seq: int, voided_from: str) -> bytes:
    return (
        '{"commitment":"draw_void","documentVersion":1,"drandRound":%d,"reason":"%s",'
        '"snapshotSeq":%d,"voidedFrom":"%s"}' % (round_number, reason, snapshot_seq, voided_from)
    ).encode("utf-8")


def reschedule_document(new_round: int, snapshot_seq: int, superseded: int) -> bytes:
    return (
        '{"commitment":"draw_reschedule","documentVersion":1,"drandRound":%d,"snapshotSeq":%d,'
        '"supersededRound":%d}' % (new_round, snapshot_seq, superseded)
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# §9.7 — the published entry set
# ---------------------------------------------------------------------------


def entry_set_pages(
    seq: int, draw_open_seq: int, identifiers: Sequence[str], digest: str, limit: int
) -> List[bytes]:
    ordered = sorted(identifiers, key=lambda s: s.encode("utf-8"))
    pages: List[bytes] = []
    after: Optional[str] = None
    start = 0
    while True:
        chunk = ordered[start:start + limit]
        more = start + limit < len(ordered)
        pages.append(
            compact(
                {
                    "documentVersion": 1,
                    "commitment": "draw_snapshot",
                    "seq": seq,
                    "drawOpenSeq": draw_open_seq,
                    "entryCount": len(ordered),
                    "entrySetHash": digest,
                    "after": after,
                    "limit": limit,
                    "entries": chunk,
                    "nextAfter": chunk[-1] if more else None,
                }
            )
        )
        if not more:
            return pages
        after = chunk[-1]
        start += limit


# ---------------------------------------------------------------------------
# §6.2v — the draw's ranking, written from the prose
# ---------------------------------------------------------------------------

RANKING_TAG = b"scorch:draw-candidate-ranking:drand-quicknet:v1"
STREAM_TAG = b"scorch:pack-selection:v1"
TWO_32 = 1 << 32


def ranking_seed_segments(entry_set_digest: str, randomness: str) -> List[Tuple[str, bytes]]:
    assert entry_set_digest.startswith("sha256:") and len(entry_set_digest) == 71
    return [
        ('utf8("scorch:draw-candidate-ranking:drand-quicknet:v1")', RANKING_TAG),
        ("0x00", b"\x00"),
        ("D: the 32 bytes of the snapshot's entrySetHash", bytes.fromhex(entry_set_digest[7:])),
        ("R: the 32 bytes of the round's randomness", bytes.fromhex(randomness)),
    ]


def ranking_seed(entry_set_digest: str, randomness: str) -> bytes:
    return sha256(b"".join(part for _n, part in ranking_seed_segments(entry_set_digest, randomness)))


def stream_block(seed: bytes, index: int) -> bytes:
    return sha256(STREAM_TAG + b"\x00" + seed + u32(index))


class Stream:
    """Step 2: the blocks, read as big-endian u32s, eight to a block, in order."""

    def __init__(self, seed: bytes) -> None:
        self.seed = seed
        self.block_index = 0
        self.words: List[int] = []
        self.taken: List[int] = []

    def next(self) -> int:
        if not self.words:
            block = stream_block(self.seed, self.block_index)
            self.block_index += 1
            self.words = list(struct.unpack(">8I", block))
        word = self.words.pop(0)
        self.taken.append(word)
        return word


def uniform(next_word, n: int) -> Tuple[int, int]:
    """Step 3. Returns the choice and how many words were discarded reaching it."""
    assert 1 <= n <= TWO_32
    limit = TWO_32 - (TWO_32 % n)
    discarded = 0
    while True:
        word = next_word()
        if word < limit:
            return word % n, discarded
        discarded += 1


def rank_positions(next_word, count: int) -> Tuple[List[int], int]:
    """Step 4, as the prose states it: a whole array, swapped in place."""
    positions = list(range(count))
    discarded = 0
    for r in range(count):
        choice, thrown = uniform(next_word, count - r)
        discarded += thrown
        j = r + choice
        positions[r], positions[j] = positions[j], positions[r]
    return positions, discarded


def ranking(identifiers: Sequence[str], entry_set_digest: str, randomness: str) -> Dict[str, Any]:
    ordered = sorted(identifiers, key=lambda s: s.encode("utf-8"))
    seed = ranking_seed(entry_set_digest, randomness)
    stream = Stream(seed)
    positions, discarded = rank_positions(stream.next, len(ordered))
    return {
        "seed": seed.hex(),
        "positions": positions,
        "ranks": [ordered[p] for p in positions],
        "wordsTaken": list(stream.taken),
        "wordsDiscarded": discarded,
        "blocksRead": stream.block_index,
    }


# ---------------------------------------------------------------------------
# §10.5 — four Quicknet beacons, as drand's public API served them
# ---------------------------------------------------------------------------

QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
QUICKNET_GENESIS = 1692803367
QUICKNET_PERIOD = 3

BEACONS: Dict[int, Dict[str, str]] = {
    33477412: {
        "randomness": "6c21b3a727df356f96c6edb607947e4e75b0b5fbf632c03122b13c1f32a82b1a",
        "signature": "861a2d212c3c9c89fc3adff7fdd1d82edde9ce9296a8bc91401497f8a0382c6e"
                     "e198654959c2cbec6cb5d724c7820f7b",
    },
    33478517: {
        "randomness": "6322c4c853a522fd599b81632ed1f6c5df01244725cff8b624059beefd47f51d",
        "signature": "ab3255a0381b3cfbc581032db1bdeba2879520eb42c062ffb0bc6c6f8569dcae"
                     "17cd43141f711b40a5dfb9b6314be2ca",
    },
    33479619: {
        "randomness": "6756a1fcafbb0a30abd20ef7585fc8c60646b3fc75a0270690f3e0b1ee4c0c51",
        "signature": "938adc064fc59e1473706746b6bc25813fad3de601a8c7c5c63e8711f2cbf97e"
                     "38ecf521e2557488501dc139e448bff2",
    },
    33480720: {
        "randomness": "14593744810cb8f4a07026c5c478d24744d49a1683dae77430a2e421237e6eda",
        "signature": "95f117839eb7a1ca002ff5581c270c41ec5b906d5b1d27ca48f898911ca95457"
                     "8705a60fc33121c6b55945848d367bbe",
    },
}

for _round, _beacon in BEACONS.items():
    assert sha256(bytes.fromhex(_beacon["signature"])).hex() == _beacon["randomness"], _round


def round_scheduled_ms(round_number: int) -> int:
    return 1000 * (QUICKNET_GENESIS + QUICKNET_PERIOD * (round_number - 1))


def beacon_record(round_number: int, **changes: Any) -> bytes:
    """drand's JSON for one round, members in the order its API serves them."""
    record: Dict[str, Any] = {
        "round": round_number,
        "randomness": BEACONS[round_number]["randomness"],
        "signature": BEACONS[round_number]["signature"],
    }
    for name, value in changes.items():
        if value is None:
            record.pop(name, None)
        else:
            record[name] = value
    return compact(record)


# ---------------------------------------------------------------------------
# The synthetic entries
# ---------------------------------------------------------------------------

#: SPEC 1.11's four, as SPEC 1.14's manifest lists them.
D1 = "0192f0a0-1234-7abc-8def-0000000000d1"
D2 = "0192f0a0-1234-7abc-8def-0000000000d2"
D3 = "0192f0a0-1234-7abc-8def-0000000000d3"
A1 = "0192f0a0-1234-7abc-8def-0000000000a1"
#: An entry that was received and accepted, and is not in the frozen set: it is
#: in no close and no snapshot of these vectors. Why is nobody's to read from a
#: published artifact (§6.2w), and these vectors do not say.
D4 = "0192f0a0-1234-7abc-8def-0000000000d4"

#: Chain L: thirty-seven digital entries and three by mail.
L_DIGITAL = ["0192f0a0-5678-7abc-8def-0000000001%02x" % n for n in range(1, 38)]
L_MAIL = ["0192f0a0-5678-7abc-8def-0000000002%02x" % n for n in range(1, 4)]

#: Chain T's second promotion: four digital entries and one by mail.
T_DIGITAL = ["0192f0a0-9abc-7abc-8def-0000000003%02x" % n for n in range(1, 5)]
T_MAIL = ["0192f0a0-9abc-7abc-8def-000000000401"]

SALTS = {
    "root": "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    "open": "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
    "close": "707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f",
    "snapshot": "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    "void": "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
    "reschedule": "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "reschedule2": "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
    "open2": "3031323334353637383930313233343536373839303132333435363738393031",
    "close2": "4041424344454647484940414243444546474849404142434445464748494041",
    "snapshot2": "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    "extra": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfefe000102030405060708090a0b0c0d0e0f",
}

T_ROOT = 1791936000000
T_OPEN = 1792022400123
T_CLOSE = 1792627200456
T_SNAPSHOT = 1793232000789
EMPTY_ROOT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class Chain:
    """A run under construction, with the documents and sets that go with it."""

    def __init__(self) -> None:
        self.entries: List[Dict[str, Any]] = []
        self.documents: Dict[int, bytes] = {}
        self.sets: Dict[int, List[bytes]] = {}
        self.members: Dict[int, List[str]] = {}

    def head(self) -> Optional[str]:
        return self.entries[-1]["entryHash"] if self.entries else None

    def add(self, entry_type: str, slot: str, salt: str, at: int, **kw: Any) -> Dict[str, Any]:
        entry = make_entry(len(self.entries) + 1, self.head(), entry_type, slot, salt, at, **kw)
        self.entries.append(entry)
        return entry

    def add_document(self, entry_type: str, document: bytes, salt: str, at: int, open_seq: int) -> int:
        entry = self.add(entry_type, sha256(document).hex(), salt, at, draw_open_seq=open_seq)
        self.documents[entry["seq"]] = document
        return entry["seq"]

    def root(self) -> None:
        self.add("daily_root", EMPTY_ROOT, SALTS["root"], T_ROOT, format_version=3)

    def open(self, document: bytes, salt: str = SALTS["open"], at: int = T_OPEN) -> int:
        return self.add_document("draw_open", document, salt, at, 0)

    def close(self, open_seq: int, digital: Sequence[str], salt: str = SALTS["close"],
              at: int = T_CLOSE) -> int:
        sealed = [close_entry_id(e) for e in digital]
        digest = entry_set_hash("draw_digital_close", open_seq, sealed)
        return self.add_document("draw_digital_close", close_document(len(sealed), digest), salt,
                                 at, open_seq)

    def snapshot(self, open_seq: int, entry_ids: Sequence[str], round_number: int, limit: int,
                 salt: str = SALTS["snapshot"], at: int = T_SNAPSHOT) -> int:
        public = sorted((public_entry_id(e) for e in entry_ids), key=lambda s: s.encode("utf-8"))
        digest = entry_set_hash("draw_snapshot", open_seq, public)
        seq = self.add_document(
            "draw_snapshot", snapshot_document(round_number, len(public), digest), salt, at, open_seq
        )
        self.sets[seq] = entry_set_pages(seq, open_seq, public, digest, limit)
        self.members[seq] = public
        return seq

    def reschedule(self, open_seq: int, snapshot_seq: int, superseded: int, new_round: int,
                   salt: str, at: int) -> int:
        return self.add_document(
            "draw_reschedule", reschedule_document(new_round, snapshot_seq, superseded), salt, at,
            open_seq,
        )

    def void(self, open_seq: int, snapshot_seq: int, round_number: int) -> int:
        return self.add_document(
            "draw_void", void_document(round_number, "prize_unavailable", snapshot_seq,
                                       "snapshot_committed"),
            SALTS["void"], 1793233800321, open_seq,
        )

    def unread_element(self) -> int:
        """An element of a type no revision registers, at the open format 4 (§6.2c):
        an unsupported type — capability. Its hash is not one this document can
        state a preimage for, so it is 32 bytes that say so."""
        seq = len(self.entries) + 1
        self.entries.append(
            {
                "seq": seq,
                "entryHash": sha256(b"SPEC 1.24 vectors: an element no revision can read").hex(),
                "prevEntryHash": self.head(),
                "merkleRoot": sha256(b"SPEC 1.24 vectors: an unread slot").hex(),
                "leafCount": 0,
                "salt": SALTS["extra"],
                "publishedAt": 1793234000000,
                "formatVersion": 4,
                "entryType": "example_future_type",
                "correctsSeq": 0,
                "correctionReason": "",
                "tierStats": [],
                "drawOpenSeq": 0,
            }
        )
        return seq

    def files(self) -> Dict[str, bytes]:
        out: Dict[str, bytes] = {"entries.json": entries_document(self.entries)}
        for seq, document in self.documents.items():
            out["commitment-%d.json" % seq] = document
        for seq, pages in self.sets.items():
            for number, page in enumerate(pages, 1):
                out["entry-set-%d-%d.json" % (seq, number)] = page
        return out


def chain_a() -> Chain:
    """SPEC 1.14's P01: an open, a sealed close of three, a snapshot of four."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_ONE)
    chain.close(2, [D1, D2, D3])
    chain.snapshot(2, [D1, D2, D3, A1], 33477412, limit=2)
    return chain


def chain_b() -> Chain:
    """A and one reschedule: round 33477412 superseded by 33478517."""
    chain = chain_a()
    chain.reschedule(2, 4, 33477412, 33478517, SALTS["reschedule"], 1793235312345)
    return chain


def chain_b2() -> Chain:
    """B and a second reschedule: 33478517 superseded by 33479619."""
    chain = chain_b()
    chain.reschedule(2, 4, 33478517, 33479619, SALTS["reschedule2"], 1793238700000)
    return chain


def chain_v() -> Chain:
    """A and its voiding."""
    chain = chain_a()
    chain.void(2, 4, 33477412)
    return chain


def chain_l() -> Chain:
    """A promotion of forty entries, published in three pages of at most sixteen."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_TWO)
    chain.close(2, L_DIGITAL)
    chain.snapshot(2, L_DIGITAL + L_MAIL, 33480720, limit=16)
    return chain


def chain_t() -> Chain:
    """Two promotions whose snapshots commit one round."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_ONE)                                              # seq 2
    chain.open(OPEN_TWO, salt=SALTS["open2"], at=T_OPEN + 1000)       # seq 3
    chain.close(2, [D1, D2, D3])                                      # seq 4
    chain.close(3, T_DIGITAL, salt=SALTS["close2"], at=T_CLOSE + 1000)  # seq 5
    chain.snapshot(2, [D1, D2, D3, A1], 33477412, limit=500)          # seq 6
    chain.snapshot(3, T_DIGITAL + T_MAIL, 33477412, limit=500,
                   salt=SALTS["snapshot2"], at=T_SNAPSHOT + 1000)     # seq 7
    return chain


def chain_g() -> Chain:
    """A promotion that is open and closed, and not yet frozen."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_ONE)
    chain.close(2, [D1, D2, D3])
    return chain


def chain_z() -> Chain:
    """A promotion whose snapshot froze no entry."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_ONE)
    chain.close(2, [])
    chain.snapshot(2, [], 33477412, limit=500)
    return chain


def chain_o() -> Chain:
    """A promotion whose frozen set is one entry, which came by mail."""
    chain = Chain()
    chain.root()
    chain.open(OPEN_ONE)
    chain.close(2, [])
    chain.snapshot(2, [A1], 33477412, limit=500)
    return chain


def snapshot_digest(chain: Chain, seq: int) -> str:
    return json.loads(chain.documents[seq].decode("utf-8"))["entrySetHash"]


def expected_ranking(chain: Chain, snapshot_seq: int, round_number: int) -> Dict[str, Any]:
    return ranking(chain.members[snapshot_seq], snapshot_digest(chain, snapshot_seq),
                   BEACONS[round_number]["randomness"])


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

VERIFIED, FAILED, INCOMPLETE, USAGE = "VERIFIED", "FAILED", "INCOMPLETE", "USAGE ERROR"


def recomputed(chain: Chain, open_seq: int, snapshot_seq: int, round_number: int,
               named_by: int) -> Dict[str, Any]:
    result = expected_ranking(chain, snapshot_seq, round_number)
    # §13.29 says no hashed vector discards a word, which is why the scripted rows
    # exist; hold the vectors to the sentence.
    assert result["wordsDiscarded"] == 0, (snapshot_seq, round_number)
    return {
        "drawOpenSeq": open_seq,
        "snapshotSeq": snapshot_seq,
        "outcome": "RECOMPUTED",
        "roundInForce": round_number,
        "namedBySeq": named_by,
        "entryCount": len(chain.members[snapshot_seq]),
        "randomness": BEACONS[round_number]["randomness"],
        "seed": result["seed"],
        "ranks": result["ranks"],
    }


def not_ranked(open_seq: int, snapshot_seq: int, outcome: str, why: str) -> Dict[str, Any]:
    return {"drawOpenSeq": open_seq, "snapshotSeq": snapshot_seq, "outcome": outcome, "why": why}


def included(open_seq: int, reference: str, identifier: str, snapshot_seq: int, count: int,
             void_seq: Optional[int] = None) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "drawOpenSeq": open_seq, "reference": reference, "outcome": "INCLUDED",
        "publicEntryId": identifier, "snapshotSeq": snapshot_seq, "entryCount": count,
    }
    if void_seq is not None:
        row["voidSeq"] = void_seq
    return row


def answered(open_seq: int, reference: str, outcome: str, why: Optional[str] = None,
             **more: Any) -> Dict[str, Any]:
    row: Dict[str, Any] = {"drawOpenSeq": open_seq, "reference": reference, "outcome": outcome}
    if why is not None:
        row["why"] = why
    row.update(more)
    return row


def build_cases() -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []

    def case(identifier: str, directory: str, title: str, spec: List[str], files: Dict[str, bytes],
             expect: Dict[str, Any], queries: Optional[Dict[str, Any]] = None,
             notes: Optional[List[str]] = None) -> None:
        cases.append({"id": identifier, "dir": directory, "title": title, "spec": spec,
                      "files": files, "queries": queries or {}, "expect": expect,
                      "notes": notes or []})

    pid = public_entry_id

    # -- the ranking, recomputed -------------------------------------------------
    a = chain_a()
    files = a.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A01", "a01-ranking-recomputed",
         "SPEC 1.14's P01, byte for byte, and its round's beacon: the ranking of four entries",
         ["§6.2v", "§10.5", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(a, 2, 4, 33477412, 4)], "c18": "CHECKED"},
         notes=["Every earlier check of the run is P01's, unchanged. The ranking is over the "
                "snapshot's four identifiers in §6.2g's order, seeded by its entrySetHash and the "
                "randomness of round 33477412, which the snapshot itself names: no reschedule.",
                "MANIFEST.json's rankingVectors gives this ranking's seed segment by segment, its "
                "first stream block and every word it takes."])

    b = chain_b()
    files = b.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    files["beacon-33478517.json"] = beacon_record(33478517)
    case("A02", "a02-reschedule-round-in-force",
         "A reschedule supersedes the snapshot's round: the ranking is the round in force's, and "
         "the superseded round's beacon ranks nothing",
         ["§6.2o", "§6.2v", "C15", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(b, 2, 4, 33478517, 5)],
          "beaconsNotUsed": [{"round": 33477412, "why": "superseded"}], "c18": "CHECKED"},
         notes=["The same four identifiers and the same entrySetHash as A01, under another "
                "round's randomness: another seed and another order. A result computed on round "
                "33477412 is not this draw's result (§6.2o)."])

    b2 = chain_b2()
    files = b2.files()
    files["beacon-33479619.json"] = beacon_record(33479619)
    case("A03", "a03-two-reschedules",
         "Two reschedules: the ranking is on the round the second names",
         ["§6.2o", "§6.2v", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(b2, 2, 4, 33479619, 6)], "c18": "CHECKED"})

    large = chain_l()
    files = large.files()
    files["beacon-33480720.json"] = beacon_record(33480720)
    case("A04", "a04-forty-entries-three-pages",
         "Forty entries published in three pages: a ranking that reads five stream blocks",
         ["§6.2v", "§9.7", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(large, 2, 4, 33480720, 4)], "c18": "CHECKED"},
         notes=["Forty choices take at least forty words, eight to a block: an implementation "
                "that reads one block, restarts the stream for each rank, or reads its words "
                "little-endian fails here and not at A01."])

    t = chain_t()
    files = t.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A05", "a05-two-promotions-one-round",
         "Two promotions whose snapshots commit the same round: two rankings, from one beacon",
         ["§6.2v", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(t, 2, 6, 33477412, 6), recomputed(t, 3, 7, 33477412, 7)],
          "c18": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)},
                                {"drawOpenSeq": 3, "reference": pid(D1)},
                                {"drawOpenSeq": 3, "reference": T_MAIL[0]}]},
         notes=["The first promotion's set, count, open and round are A01's, so its entrySetHash, "
                "its seed and its order are A01's exactly: a ranking depends on nothing else. The "
                "second promotion's digest differs, so one round gives it another seed.",
                "An entry of one promotion is not included in another's frozen set."])
    cases[-1]["expect"]["inclusion"] = [
        included(2, pid(D1), pid(D1), 6, 4),
        answered(3, pid(D1), "NOT_INCLUDED", snapshotSeq=7, entryCount=5),
        included(3, T_MAIL[0], pid(T_MAIL[0]), 7, 5),
    ]
    cases[-1]["expect"]["c19"] = "CHECKED"

    one = chain_o()
    files = one.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A06", "a06-one-entry",
         "A frozen set of one entry: one rank, and one word of the stream taken for it",
         ["§6.2v", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(one, 2, 4, 33477412, 4)], "c18": "CHECKED"})

    v = chain_v()
    files = v.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A07", "a07-void-promotion",
         "A voided promotion and its round's beacon: no ranking; its frozen set still holds its "
         "entries",
         ["§6.2k", "§6.2v", "§6.2w", "C18", "C19"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "VOID", "void")], "c18": "NOT_EXERCISED",
          "inclusion": [included(2, pid(D1), pid(D1), 4, 4, void_seq=5)], "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["A void promotion is not drawn (§6.2k), so there is no ranking to recompute, "
                "whatever beacon is supplied. Inclusion is a fact about the frozen set, which a "
                "void does not change: the outcome is INCLUDED, and it names the void."])

    z = chain_z()
    files = z.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A08", "a08-empty-snapshot",
         "A snapshot that froze no entry: nothing to rank, and no reference is included",
         ["§6.2v", "§6.2w", "C18", "C19"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "EMPTY", "empty")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(D1), "NOT_INCLUDED", snapshotSeq=4, entryCount=0)],
          "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]})

    files = chain_b().files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A09", "a09-superseded-round-only",
         "The round in force has no beacon here; the superseded round's beacon is supplied",
         ["§6.2o", "§6.2v", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "NO_BEACON", "noBeacon")],
          "beaconsNotUsed": [{"round": 33477412, "why": "superseded"}], "c18": "NOT_EXERCISED"},
         notes=["Round 33477412's beacon is genuine, and it is not this draw's round: a verifier "
                "that ranked with it would publish the result a reschedule exists to rule out. No "
                "beacon for the round in force is no finding of any class."])

    a = chain_a()
    order = expected_ranking(a, 4, 33477412)["ranks"]
    by_id = {pid(e): e for e in (D1, D2, D3, A1)}
    files = a.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("A10", "a10-rank-statements-agree",
         "Rank statements an operator supplies, each agreeing with the recomputed ranking",
         ["§6.2v", "C18"], files,
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [recomputed(a, 2, 4, 33477412, 4)], "c18": "CHECKED",
          "rankStatements": [
              {"drawOpenSeq": 2, "rank": 1, "reference": order[0], "outcome": "AGREES",
               "publicEntryId": order[0]},
              {"drawOpenSeq": 2, "rank": 3, "reference": by_id[order[2]].upper(),
               "outcome": "AGREES", "publicEntryId": order[2]},
              {"drawOpenSeq": 2, "rank": 4, "reference": order[3], "outcome": "AGREES",
               "publicEntryId": order[3]},
          ]},
         queries={"rankStatements": [
             {"drawOpenSeq": 2, "rank": 1, "reference": order[0]},
             {"drawOpenSeq": 2, "rank": 3, "reference": by_id[order[2]].upper()},
             {"drawOpenSeq": 2, "rank": 4, "reference": order[3]},
         ]},
         notes=["The second statement names its entry by entry id, in upper case: one UUID is one "
                "byte string (§6.2j), and the report names the derived public identifier only.",
                "AGREES says the identifier holds that rank. It names no winner, no alternate and "
                "no prize, and says nothing of any other rank's standing."])

    # -- the ranking, refused or not established ---------------------------------
    files = chain_a().files()
    files["beacon-33477412.json"] = beacon_record(
        33477412, signature=BEACONS[33478517]["signature"], randomness=None)
    case("B01", "b01-beacon-signature-of-another-round",
         "A record naming the round in force and carrying another round's genuine signature",
         ["§10.5", "§6.2v", "C18"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "FAILED", "beaconDoesNotVerify")], "c18": "FAILED"},
         notes=["The signature is a valid point and a genuine Quicknet beacon — of round "
                "33478517. Under round 33477412's message the pairing does not hold. No ranking "
                "is reported, and SHA-256 of these bytes is nobody's randomness for this round."])

    files = chain_a().files()
    files["beacon-33477412.json"] = beacon_record(
        33477412, randomness=BEACONS[33478517]["randomness"])
    case("B02", "b02-beacon-randomness-restated",
         "The round's genuine signature beside another value as its randomness",
         ["§10.5", "§6.2v", "C18"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "FAILED", "beaconRandomnessMismatch")], "c18": "FAILED"},
         notes=["The randomness a ranking uses is derived from the signature and never read from "
                "the record; a record that states another is refused whole rather than corrected."])

    tampered = BEACONS[33477412]["signature"]
    tampered = tampered[:-1] + ("0" if tampered[-1] != "0" else "1")
    files = chain_a().files()
    files["beacon-33477412.json"] = beacon_record(33477412, signature=tampered, randomness=None)
    case("B03", "b03-beacon-signature-altered",
         "The round's signature with its last hex digit changed",
         ["§10.5", "C18"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "FAILED", "beaconRefused")], "c18": "FAILED"},
         notes=["Whether the altered bytes are no point of the curve or a point that is not the "
                "round's signature is §10.5's to say; either way the record is refused."])

    for suffix, title, changes in (
        ("a", "signature in upper-case hex",
         {"signature": BEACONS[33477412]["signature"].upper()}),
        ("b", "round spelled as a string", {"round": "33477412"}),
        ("c", "a member drand's unchained scheme does not define",
         {"previous_signature": BEACONS[33478517]["signature"]}),
        ("d", "randomness of 31 bytes", {"randomness": BEACONS[33477412]["randomness"][:-2]}),
    ):
        files = chain_a().files()
        files["beacon-33477412.json"] = beacon_record(33477412, **changes)
        why = "beaconRoundUnreadable" if suffix == "b" else "beaconMalformed"
        outcome = "NO_BEACON" if suffix == "b" else "FAILED"
        case("B04" + suffix, "b04%s-beacon-%s" % (suffix, {
            "a": "uppercase-signature", "b": "round-a-string",
            "c": "undefined-member", "d": "short-randomness"}[suffix]),
             "A malformed beacon record: " + title, ["§10.5", "C18"], files,
             {"referenceVerdict": FAILED, "integrity": True, "capability": False,
              "availability": False,
              "rankings": [not_ranked(2, 4, outcome, why)],
              "c18": "FAILED"},
             notes=["A record whose round cannot be read names no round, so it is not the round "
                    "in force's beacon: it is refused as malformed — the record's own defect — "
                    "and the promotion has no beacon."] if suffix == "b" else [])

    a = chain_a()
    files = a.files()
    page = json.loads(files["entry-set-4-2.json"].decode("utf-8"))
    last = page["entries"][-1]
    page["entries"][-1] = last[:-1] + ("d" if last[-1] != "d" else "e")
    files["entry-set-4-2.json"] = compact(page)
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B05", "b05-snapshot-set-altered",
         "One identifier of the published set changed: the set is not the committed one",
         ["§9.7", "§6.2v", "§6.2w", "C12", "C18", "C19"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(D1), "INCOMPLETE", "setNotRecomputed"),
                        answered(2, page["entries"][-1], "INCOMPLETE", "setNotRecomputed")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)},
                                {"drawOpenSeq": 2, "reference": page["entries"][-1]}]},
         notes=["C12's finding is the one that counts. A list that is not the committed set ranks "
                "nothing and includes nobody — not the identifier that was put there, and not the "
                "three that are genuine."])

    files = {k: v for k, v in chain_a().files().items() if not k.startswith("entry-set-")}
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B06", "b06-snapshot-set-not-obtained",
         "The snapshot's set was not obtained",
         ["§9.7", "§6.2v", "§6.2w", "C18", "C19"], files,
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": False,
          "availability": True,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(D1), "UNAVAILABLE", "setNotObtained")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]})

    files = chain_a().files()
    files["commitment-4.json"] = snapshot_document(
        33478517, 4, snapshot_digest(chain_a(), 4))
    files["beacon-33478517.json"] = beacon_record(33478517)
    case("B07", "b07-snapshot-document-names-another-round",
         "A snapshot document restated to name another round, and that round's genuine beacon",
         ["§6.2f", "§6.2i", "§6.2v", "C11", "C18"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(D1), "INCOMPLETE", "documentNotBound")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["The restated bytes do not hash to the snapshot's slot (§6.2f step 2), so nothing "
                "in them is read: the round they name is nobody's commitment, and a genuine beacon "
                "for it ranks nothing."])

    second = chain_a()
    second.snapshot(2, [D1, D2, D3], 33478517, limit=500, salt=SALTS["snapshot2"],
                    at=T_SNAPSHOT + 60000)
    files = second.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    files["beacon-33478517.json"] = beacon_record(33478517)
    case("B08", "b08-second-snapshot",
         "A second snapshot of one open, with another set and another round",
         ["§6.4", "§6.2v", "§6.2w", "C18", "C19"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished"),
                       not_ranked(2, 5, "INCOMPLETE", "notEstablished")],
          "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(A1), "INCOMPLETE", "chainIntegrity")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(A1)}]},
         notes=["A frozen set is never restated. §6.4's fourth pass refuses the second snapshot; "
                "a run that holds two shows nothing about which the draw is ranked over, and the "
                "entry the second leaves out is neither included nor not included."])

    a = chain_a()
    order = expected_ranking(a, 4, 33477412)["ranks"]
    files = a.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B09", "b09-rank-statements-differ",
         "Rank statements that are not what the ranking gives",
         ["§6.2v", "C18"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [recomputed(a, 2, 4, 33477412, 4)], "c18": "FAILED",
          "rankStatements": [
              {"drawOpenSeq": 2, "rank": 1, "reference": order[1], "outcome": "DIFFERS",
               "why": "holdsAnotherRank", "holdsRank": 2},
              {"drawOpenSeq": 2, "rank": 2, "reference": pid(D4), "outcome": "DIFFERS",
               "why": "notAMember"},
              {"drawOpenSeq": 2, "rank": 5, "reference": order[0], "outcome": "DIFFERS",
               "why": "noSuchRank", "holdsRank": 1},
          ]},
         queries={"rankStatements": [
             {"drawOpenSeq": 2, "rank": 1, "reference": order[1]},
             {"drawOpenSeq": 2, "rank": 2, "reference": pid(D4)},
             {"drawOpenSeq": 2, "rank": 5, "reference": order[0]},
         ]},
         notes=["Each is an integrity finding of the statement — the pairing an operator supplied "
                "— and no finding about the chain. The ranking itself is recomputed and reported."])

    unread = chain_a()
    unread.unread_element()
    files = unread.files()
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B10", "b10-unread-element-after-snapshot",
         "An element this document cannot read follows the snapshot",
         ["§6.2c", "§6.2o", "§6.2v", "§6.2w", "C18", "C19"], files,
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": True,
          "availability": False,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [included(2, pid(D1), pid(D1), 4, 4)], "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["The unread element may be a reschedule or a voiding of this open in a later "
                "revision's type, so the round in force is not established and nothing is ranked "
                "(§6.2o). The frozen set is the snapshot's whatever follows it, so inclusion is "
                "answered — relative to this run, as every answer is."])

    files = chain_a().files()
    page = json.loads(files["entry-set-4-1.json"].decode("utf-8"))
    page["entryIds"] = [D1, D2]
    files["entry-set-4-1.json"] = compact(page)
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B11", "b11-page-discloses-entry-ids",
         "A page that carries entry ids beside the public identifiers",
         ["§9.7", "§6.2w", "C12", "C19"], files,
         {"referenceVerdict": FAILED, "integrity": True, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, D1, "INCOMPLETE", "setNotRecomputed")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": D1}]},
         notes=["§9.7's page has ten members and no other; one carrying an eleventh is malformed, "
                "whatever it holds. A verifier does not read, use or print the member — these "
                "are synthetic ids, and a real page that carried one would publish the "
                "millisecond a UUIDv7 holds (§6.2j)."])

    files = {k: v for k, v in chain_a().files().items() if k != "commitment-4.json"}
    files["beacon-33477412.json"] = beacon_record(33477412)
    case("B12", "b12-snapshot-document-not-obtained",
         "The snapshot's commitment document was not obtained",
         ["§6.2f", "§6.2v", "§6.2w", "C11", "C18", "C19"], files,
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": False,
          "availability": True,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [answered(2, pid(D1), "UNAVAILABLE", "documentNotObtained")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["The pages state a count and a digest, and a verifier holds a set to the committed "
                "document, never to what its pages say (§9.7)."])

    files = {k: v for k, v in chain_b().files().items() if k != "commitment-5.json"}
    files["beacon-33477412.json"] = beacon_record(33477412)
    files["beacon-33478517.json"] = beacon_record(33478517)
    case("B13", "b13-reschedule-document-not-obtained",
         "A reschedule whose document was not obtained, and both rounds' beacons",
         ["§6.2o", "§6.2v", "§6.2w", "C15", "C18", "C19"], files,
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": False,
          "availability": True,
          "rankings": [not_ranked(2, 4, "INCOMPLETE", "notEstablished")], "c18": "NOT_EXERCISED",
          "inclusion": [included(2, pid(D2), pid(D2), 4, 4)], "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D2)}]},
         notes=["Which round the reschedule names is in a document this run does not hold, so the "
                "round in force is not established. A verifier MUST NOT fall back to the "
                "snapshot's round, or rank with whichever beacon it was handed.",
                "A reschedule never restates the frozen set (§6.2o), so inclusion is answered."])

    # -- entrant inclusion --------------------------------------------------------
    a = chain_a()
    case("H01", "h01-included",
         "Four references to three entries of the frozen set, by public identifier and by entry id",
         ["§6.2j", "§6.2w", "C19"], a.files(),
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "rankings": [not_ranked(2, 4, "NO_BEACON", "noBeacon")], "c18": "NOT_EXERCISED",
          "inclusion": [included(2, pid(D1), pid(D1), 4, 4),
                        included(2, D2, pid(D2), 4, 4),
                        included(2, A1.upper(), pid(A1), 4, 4),
                        included(2, D1, pid(D1), 4, 4)],
          "inclusionDistinctEntries": 3, "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)},
                                {"drawOpenSeq": 2, "reference": D2},
                                {"drawOpenSeq": 2, "reference": A1.upper()},
                                {"drawOpenSeq": 2, "reference": D1}]},
         notes=["The first and the last reference name one entry, in two forms: one entry, "
                "counted once. Nothing in any outcome says which entry came by mail: the third "
                "did, and no published artifact and no word of the report shows it.",
                "No beacon is needed, and none is here: inclusion is a fact about the frozen set."])

    case("H02", "h02-not-included",
         "A well-formed reference to an entry that is not in the frozen set",
         ["§6.2w", "C19"], chain_a().files(),
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "inclusion": [answered(2, pid(D4), "NOT_INCLUDED", snapshotSeq=4, entryCount=4),
                        answered(2, D4, "NOT_INCLUDED", snapshotSeq=4, entryCount=4)],
          "inclusionDistinctEntries": 1, "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D4)},
                                {"drawOpenSeq": 2, "reference": D4}]},
         notes=["Receipt and acceptance are not inclusion. In this synthetic promotion the entry "
                "was received and acknowledged and is not in the final frozen set. NOT_INCLUDED is "
                "an answer about the set, never a finding, and it says nothing of why: not that "
                "the entry was invalid, cancelled, late or never received."])

    g = chain_g()
    case("H03", "h03-not-frozen",
         "A promotion with an open and a close and no snapshot yet",
         ["§6.2w", "C19"], g.files(),
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "inclusion": [answered(2, pid(D1), "NOT_FROZEN")], "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["NOT_FROZEN is not NOT_INCLUDED: no final frozen set exists in this run, so there "
                "is nothing to be a member of. The close is sealed and is never consulted (§6.2h): "
                "this entry is one of its three, and nothing published can show it."])

    malformed = [
        pid(D1)[:-1],                                   # 63 hex characters
        pid(D1).upper(),                                # upper-case hex is another string
        pid(D1) + "0",                                  # 65
        D1.replace("-", ""),                            # a UUID without its hyphens
        "0192f0a0-1234-7abc-8def-0000000000g1",         # not hex
        "entrant@example.test",                         # never a lookup key
        "",
    ]
    case("H04", "h04-malformed-reference",
         "References that have neither accepted form",
         ["§6.2w", "C19"], chain_a().files(),
         {"referenceVerdict": USAGE, "integrity": False, "capability": False,
          "availability": False,
          "inclusion": [answered(2, r, "MALFORMED", "reference") for r in malformed],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": r} for r in malformed]},
         notes=["Each is the query's own defect, reported as a usage error and never as a finding "
                "about the log. Nothing is asked of the run for one: no set is searched for a "
                "near match, no case is folded, and an email address is looked up nowhere."])

    case("H05", "h05-promotion-named-is-not-an-open",
         "Queries that name a snapshot, a close and a daily root as the promotion",
         ["§6.2w", "C19"], chain_a().files(),
         {"referenceVerdict": USAGE, "integrity": False, "capability": False,
          "availability": False,
          "inclusion": [answered(seq, pid(D1), "MALFORMED", "notAnOpen") for seq in (4, 3, 1)],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": seq, "reference": pid(D1)} for seq in (4, 3, 1)]})

    case("H06", "h06-open-not-in-run",
         "A query naming a seq beyond the run's head",
         ["§6.2w", "C19"], chain_a().files(),
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": False,
          "availability": True,
          "inclusion": [answered(9, pid(D1), "UNAVAILABLE", "openNotInRun")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 9, "reference": pid(D1)}]})

    case("H07", "h07-rescheduled-promotion",
         "Inclusion in a promotion whose round was superseded twice",
         ["§6.2o", "§6.2w", "C19"], chain_b2().files(),
         {"referenceVerdict": VERIFIED, "integrity": False, "capability": False,
          "availability": False,
          "inclusion": [included(2, A1, pid(A1), 4, 4)], "c19": "CHECKED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": A1}]},
         notes=["No number of reschedules changes the frozen set or anyone's inclusion in it."])

    stalled = chain_g()
    stalled.unread_element()
    case("H08", "h08-no-snapshot-and-an-unread-element",
         "No snapshot in the run, and an element after the open that cannot be read",
         ["§6.2w", "C19"], stalled.files(),
         {"referenceVerdict": INCOMPLETE, "integrity": False, "capability": True,
          "availability": False,
          "inclusion": [answered(2, pid(D1), "INCOMPLETE", "unreadAfterOpen")],
          "c19": "NOT_EXERCISED"},
         queries={"inclusion": [{"drawOpenSeq": 2, "reference": pid(D1)}]},
         notes=["NOT_FROZEN is said only of a run every element of which, from the open on, was "
                "read: an element this verifier cannot read may be the snapshot."])

    return cases


# ---------------------------------------------------------------------------
# The manifest
# ---------------------------------------------------------------------------


def segments_json(segments: List[Tuple[str, bytes]]) -> List[Dict[str, Any]]:
    return [{"name": name, "length": len(part), "hex": part.hex()} for name, part in segments]


def scripted(words: List[int], count: int) -> Dict[str, Any]:
    queue = list(words)
    taken: List[int] = []

    def next_word() -> int:
        taken.append(queue.pop(0))
        return taken[-1]

    positions, discarded = rank_positions(next_word, count)
    return {"count": count, "words": words, "positions": positions,
            "wordsTaken": len(taken), "wordsDiscarded": discarded}


def build_manifest(cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    a = chain_a()
    b = chain_b()
    digest_a = snapshot_digest(a, 4)
    r01 = expected_ranking(a, 4, 33477412)
    seed = bytes.fromhex(r01["seed"])
    t = chain_t()
    digest_t2 = snapshot_digest(t, 7)

    uniform_rows = []
    for n, words in (
        (1, [0xFFFFFFFF]),
        (2, [0xFFFFFFFF]),
        (3, [0xFFFFFFFE]),
        (3, [0xFFFFFFFF, 0x00000005]),
        (6, [0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFB]),
        ((1 << 31) + 1, [0x80000001, 0x80000000]),
        (1 << 32, [0xFFFFFFFF]),
    ):
        queue = list(words)
        choice, discarded = uniform(lambda: queue.pop(0), n)
        uniform_rows.append({"n": n, "limit": TWO_32 - (TWO_32 % n), "words": words,
                             "choice": choice, "wordsDiscarded": discarded})

    return {
        "manifest": "scorch-verifier SPEC 1.24 normative vectors: the draw's ranking (C18) and "
                    "entrant inclusion (C19)",
        "manifestVersion": 1,
        "spec": "SPEC.md version 1.24",
        "derivation": (
            "Every value here was built from SPEC 1.24's prose alone — §6.3's preimage, §6.2f to "
            "§6.2k and §6.2o's documents, §6.2g's digest, §6.2j's and §6.2l's identifiers, §9.7's "
            "page and §6.2v's ranking — in Python with hashlib, struct and json, by generate.py "
            "beside this file, which imports neither this repository's verifier or quicknet "
            "packages nor the publisher's code, and which first rebuilds SPEC 1.14's P01 byte for "
            "byte as a positive control. Every outcome was written from §6.2v, §6.2w, §10.5 and "
            "§12's C18 and C19, never by running a verifier. The four beacons are drand's own, "
            "recorded from its public HTTP API (README.md); generate.py checks only that each "
            "randomness is SHA-256 of its signature. Synthetic data only: no entry id here names "
            "an entrant."
        ),
        "omissionRule": "A key this manifest omits from an expect block is NOT SPECIFIED by that "
                        "vector — never zero, never false. Every key listed is asserted.",
        "vocabulary": {
            "rankings.outcome": "RECOMPUTED, FAILED, INCOMPLETE, NO_BEACON, VOID or EMPTY — C18's "
                                "outcome for that supported draw_snapshot (§6.2v)",
            "rankings.why": {
                "notEstablished": "question 1: the run does not establish the promotion's round "
                                  "in force and frozen set — its verdict, apart from C18's and "
                                  "C19's own findings, is not VERIFIED",
                "void": "question 2: a draw_void of the open is in the run",
                "empty": "question 3: the snapshot froze no entry",
                "noBeacon": "question 4: no record supplied names the round in force",
                "beaconRoundUnreadable": "question 4: the one record supplied has no readable "
                                         "round, so it names none; it is refused as malformed",
                "beaconMalformed": "question 5: the record naming the round in force is not a "
                                   "well-formed beacon record",
                "beaconDoesNotVerify": "question 5: its signature is not Quicknet's for that round",
                "beaconRandomnessMismatch": "question 5: it states a randomness that is not "
                                            "SHA-256 of its signature",
                "beaconRefused": "question 5: refused, for a reason §10.5 names and this vector "
                                 "does not specify",
            },
            "rankings.ranks": "the public entry identifiers in rank order, rank 1 first — the "
                              "whole order",
            "rankings.namedBySeq": "the entry that names the round in force: the snapshot, or the "
                                   "last reschedule of its open",
            "beaconsNotUsed.why": "what became of a VERIFIED record that ranked nothing: "
                                  "superseded — its round was superseded by a reschedule; void or "
                                  "empty — the promotion naming its round is; notEstablished — "
                                  "the run establishes no round in force; besideARefusedRecord — "
                                  "another record of the same round did not verify; other — no "
                                  "promotion in the run draws on its round",
            "rankStatements.outcome": "AGREES, DIFFERS (integrity, of the statement), or "
                                      "NOT_COMPARED (no ranking was recomputed)",
            "inclusion.outcome": "INCLUDED, NOT_INCLUDED, NOT_FROZEN, MALFORMED, INCOMPLETE or "
                                 "UNAVAILABLE — C19's outcome for that query (§6.2w)",
            "inclusion.why": {
                "reference": "question 1: the reference has neither accepted form",
                "notAnOpen": "question 3: the seq named is a supported entry that is not a "
                             "draw_open",
                "chainIntegrity": "question 2: §6.4 found an integrity problem in the run",
                "openNotInRun": "question 3: no element of the run has that seq",
                "unreadAfterOpen": "question 4: no snapshot of the open was read, and an element "
                                   "after the open is unsupported",
                "documentNotObtained": "question 5: the snapshot's document was not obtained",
                "documentNotBound": "question 5: the snapshot's document did not bind; C11's "
                                    "finding counts",
                "setNotObtained": "question 6: the snapshot's set was not obtained whole",
                "setNotRecomputed": "question 6: the set was walked and is not the committed set; "
                                    "C12's finding counts",
            },
            "inclusion.reference": "the reference exactly as the operator supplied it; where it "
                                   "is an entry id, the report names publicEntryId and never the "
                                   "entry id",
            "inclusionDistinctEntries": "how many distinct public identifiers the well-formed "
                                        "references name",
            "c18 / c19": "the conformance status of that requirement for the run",
        },
        "constructions": {
            "ranking": {"tag": RANKING_TAG.decode("ascii"), "tagLength": len(RANKING_TAG)},
            "stream": {"tag": STREAM_TAG.decode("ascii"), "tagLength": len(STREAM_TAG),
                       "blockPreimageLength": len(STREAM_TAG) + 1 + 32 + 4, "wordsPerBlock": 8},
        },
        "beacons": {
            "chain": QUICKNET_CHAIN_HASH,
            "rounds": [
                {"round": r, "scheduledAtMs": round_scheduled_ms(r),
                 "signature": BEACONS[r]["signature"], "randomness": BEACONS[r]["randomness"]}
                for r in sorted(BEACONS)
            ],
            "note": "Recorded from drand's public HTTP API on 2026-12-11; see README.md.",
        },
        "identifiers": {
            "entryIds": {"chainA": [D1, D2, D3, A1], "notInAnySet": [D4],
                         "chainL": L_DIGITAL + L_MAIL, "chainTSecond": T_DIGITAL + T_MAIL},
            "public": [{"entryId": e, "publicEntryId": public_entry_id(e)}
                       for e in (D1, D2, D3, A1, D4)],
            "note": "Synthetic. Which entries came by mail is in generate.py for the reader of "
                    "these vectors and in no file a verifier is handed.",
        },
        "rankingVectors": {
            "A01": {
                "entrySetHash": digest_a,
                "round": 33477412,
                "randomness": BEACONS[33477412]["randomness"],
                "seedPreimage": segments_json(ranking_seed_segments(
                    digest_a, BEACONS[33477412]["randomness"])),
                "seedPreimageLength": sum(len(p) for _n, p in ranking_seed_segments(
                    digest_a, BEACONS[33477412]["randomness"])),
                "seed": r01["seed"],
                "streamBlock0Preimage": (STREAM_TAG + b"\x00" + seed + u32(0)).hex(),
                "streamBlock0": stream_block(seed, 0).hex(),
                "streamBlock1": stream_block(seed, 1).hex(),
                "identifiersInSetOrder": a.members[4],
                "wordsTaken": r01["wordsTaken"],
                "wordsDiscarded": r01["wordsDiscarded"],
                "positions": r01["positions"],
                "ranks": r01["ranks"],
            },
            "sameSetAnotherRound": {
                "note": "A02: A01's identifiers and entrySetHash under round 33478517.",
                "seed": expected_ranking(b, 4, 33478517)["seed"],
                "ranks": expected_ranking(b, 4, 33478517)["ranks"],
            },
            "sameRoundAnotherDigest": {
                "note": "A01's identifiers and randomness under another snapshot's entrySetHash "
                        "— A05's second promotion's. Not a run: it shows that D is in the seed.",
                "entrySetHash": digest_t2,
                "seed": ranking(a.members[4], digest_t2, BEACONS[33477412]["randomness"])["seed"],
                "ranks": ranking(a.members[4], digest_t2,
                                 BEACONS[33477412]["randomness"])["ranks"],
            },
            "uniform": uniform_rows,
            "scriptedPositions": [
                scripted([7], 1),
                scripted([0xFFFFFFFF, 0, 5, 7], 3),
                scripted([2, 2, 2, 2, 2], 5),
                scripted([0, 0, 0, 0], 4),
                scripted([3, 2, 1, 0], 4),
            ],
            "fortyEntries": {
                "note": "A04's ranking: how much of the stream it reads.",
                "wordsTaken": len(expected_ranking(chain_l(), 4, 33480720)["wordsTaken"]),
                "wordsDiscarded": expected_ranking(chain_l(), 4, 33480720)["wordsDiscarded"],
                "blocksRead": expected_ranking(chain_l(), 4, 33480720)["blocksRead"],
                "positions": expected_ranking(chain_l(), 4, 33480720)["positions"],
            },
        },
        "baseline": BASELINE,
        "publisherWitness": PUBLISHER_WITNESS,
        "vectors": [
            {
                "id": c["id"], "dir": c["dir"], "title": c["title"], "spec": c["spec"],
                "files": {name: hashlib.sha256(data).hexdigest()
                          for name, data in sorted(c["files"].items())},
                "queries": c["queries"], "expect": c["expect"], "notes": c["notes"],
            }
            for c in cases
        ],
    }


# ---------------------------------------------------------------------------
# What others said of these bytes — recorded, never asserted against ``expect``
# ---------------------------------------------------------------------------

#: This repository's SPEC 1.23 verifier, unchanged at
#: 0de91a62738ab71a1b8bc47ba187fd077361a33b, run over every directory with no
#: query (it takes none). It reads a beacon record as a file it does not
#: recognise, ranks nothing and answers nothing; its verdict is the run's own.
_BASELINE_VERDICTS = {
    "VERIFIED": "A01 A02 A03 A04 A05 A06 A07 A08 A09 A10 B01 B02 B03 B04a B04b B04c B04d B09 "
                "H01 H02 H03 H04 H05 H06 H07",
    "FAILED": "B05 B07 B08 B11",
    "INCOMPLETE": "B06 B10 B12 B13 H08",
}
BASELINE = {
    "note": "What this repository's SPEC 1.23 verifier, unchanged at "
            "0de91a62738ab71a1b8bc47ba187fd077361a33b, says of each directory: a beacon record "
            "is a file it does not recognise (a note), it ranks nothing and it answers no query, "
            "so its verdict is the run's own — VERIFIED for B01 to B04d and B09, whose only "
            "defect is in material 1.23 does not read, and for H04 to H06, whose queries it is "
            "never handed. Recorded, not asserted against `expect`.",
    "verdicts": {
        identifier: verdict
        for verdict, identifiers in _BASELINE_VERDICTS.items()
        for identifier in identifiers.split()
    },
}

#: The publisher's own pure ranking code, run read-only AFTER the vectors were
#: built and the verifier implemented from the prose.
PUBLISHER_WITNESS = {
    "at": "the publisher's source, read only",
    "how": "The four files it is in, byte for byte, copied outside both repositories and run under "
           "Node 24's type stripping with a loader that resolves the publisher's import alias and "
           "nothing else; its configuration reduced to the two drand constants the code imports, "
           "copied verbatim; @noble/curves 2.3.0, the version its lockfile pins. No database, no "
           "deployment, and no write to the publisher's repository.",
    "construction": "scorch:draw-candidate-ranking:drand-quicknet:v1",
    "streamDomain": "scorch:pack-selection:v1",
    "rankings": "rankDrawCandidates, over the identifiers read from each vector's pages, the "
                "digest those pages state and the round's signature and randomness, gave the seed "
                "and the whole order `expect` states for all nine recomputed rankings: A01, A02, "
                "A03, A04 (forty entries), A05 (both promotions), A06, A10 and B09.",
    "uniform": "uniformIndex gave the choice and the number of words discarded in all seven rows "
               "of rankingVectors.uniform.",
    "scriptedPositions": "rankPositions gave the positions and took the number of words stated in "
                         "all five rows of rankingVectors.scriptedPositions.",
    "identifiers": "publicEntryId gave the public identifier of all five entry ids of "
                   "identifiers.public, in lower and in upper case.",
    "refuses": [
        "another round's genuine signature under this round's number (B01's record): "
        "BeaconInvalidError",
        "the round's genuine signature beside another randomness (B02's record): "
        "BeaconInvalidError",
        "a beacon of a round other than the one it was told the draw committed: "
        "BeaconInvalidError",
        "an identifier listed twice: TypeError",
    ],
    "notRun": "Its draw writer, its draw verifier's witness, its selection functions and its "
              "database: no draw has been run, and none of them is a published artifact. So this "
              "witnesses the construction, not a draw.",
    "note": "Run after the vectors and expectations were written and the verifier implemented; "
            "nothing in `expect` came from it.",
}


# ---------------------------------------------------------------------------
# Writing and checking
# ---------------------------------------------------------------------------


def positive_control() -> None:
    built = chain_a().files()
    for name in sorted(os.listdir(P01)):
        with open(os.path.join(P01, name), "rb") as handle:
            published = handle.read()
        if built.get(name) != published:
            raise SystemExit(
                "positive control FAILED: chain A's %s is not SPEC 1.14 P01's, byte for byte" % name
            )
    if sorted(built) != sorted(os.listdir(P01)):
        raise SystemExit("positive control FAILED: chain A's files are not P01's")


def manifest_bytes(manifest: Dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def all_files() -> Dict[str, bytes]:
    cases = build_cases()
    out: Dict[str, bytes] = {"MANIFEST.json": manifest_bytes(build_manifest(cases))}
    for c in cases:
        for name, data in c["files"].items():
            out[os.path.join(c["dir"], name)] = data
    return out


def main(argv: Sequence[str]) -> int:
    positive_control()
    files = all_files()
    if "--check" in argv:
        wrong = []
        for relative, data in sorted(files.items()):
            path = os.path.join(HERE, relative)
            try:
                with open(path, "rb") as handle:
                    if handle.read() != data:
                        wrong.append(relative + " differs")
            except OSError:
                wrong.append(relative + " is missing")
        expected_dirs = {os.path.dirname(r) for r in files if os.path.dirname(r)}
        for name in sorted(os.listdir(HERE)):
            path = os.path.join(HERE, name)
            if os.path.isdir(path) and name != "__pycache__":
                if name not in expected_dirs:
                    wrong.append(name + "/ is not a vector this script builds")
                    continue
                for held in sorted(os.listdir(path)):
                    if os.path.join(name, held) not in files:
                        wrong.append(os.path.join(name, held) + " is not a file this script builds")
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
