#!/usr/bin/env python3
"""Build every file under fixtures/spec-1.23/ from SPEC 1.23's prose.

    python3 fixtures/spec-1.23/generate.py            # write the files
    python3 fixtures/spec-1.23/generate.py --check    # rebuild in memory, compare byte for byte

It imports hashlib, json, os, struct and sys, and nothing else: not this repository's
verifier, and no publisher code. It reads four earlier fixture files, as data, for its
positive controls, and stops before writing anything if one of them does not reproduce.

Every "random" value here is SHA-256 of a label, so that the vectors are reproducible.
That is a property of a test vector and the opposite of what SPEC 1.23 requires of a
publisher, whose opening secrets, closing tags and cover tags are drawn from a
cryptographically secure generator and derived from nothing (section 6.2p).

Each case's `expect` block is written by hand, from the prose, in the case table below.
Nothing in this file evaluates a case: there is no verifier here to agree with.
"""

import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.dirname(HERE)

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


def hx(b):
    return b.hex()


def unhex(s):
    return bytes.fromhex(s)


def rnd(label):
    """32 reproducible bytes. NOT random: see the module docstring."""
    return sha(("scorch-verifier fixtures/spec-1.23: " + label).encode("ascii"))


def bare(content_hash):
    return unhex(content_hash[len("sha256:"):])


def compact(obj):
    """JSON with no whitespace, members in insertion order (an ordinary response)."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def scj(obj):
    """SCJ (section 1) for the values used here: ASCII strings with nothing to escape,
    integers, arrays, and objects with ASCII member names, sorted."""
    if obj is None:
        return b"null"
    if isinstance(obj, bool):
        raise ValueError("not used here")
    if isinstance(obj, int):
        return str(obj).encode("ascii")
    if isinstance(obj, str):
        if any(ord(c) < 0x20 or ord(c) > 0x7E or c in '"\\' for c in obj):
            raise ValueError("a string this helper does not serialize")
        return b'"' + obj.encode("ascii") + b'"'
    if isinstance(obj, list):
        return b"[" + b",".join(scj(v) for v in obj) + b"]"
    if isinstance(obj, dict):
        return b"{" + b",".join(scj(k) + b":" + scj(obj[k]) for k in sorted(obj)) + b"}"
    raise ValueError(type(obj))


# ------------------------------------------------------------------- section 5: the tree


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


def inclusion_proof(i, hashes):
    if len(hashes) == 1:
        return []
    k = split_point(len(hashes))
    if i < k:
        return inclusion_proof(i, hashes[:k]) + [merkle_root(hashes[k:])]
    return inclusion_proof(i - k, hashes[k:]) + [merkle_root(hashes[:k])]


def verify_inclusion(leaf, index, tree_size, path, root):
    """Section 5.3, for the generator's own self-check of every path it writes."""
    if index < 0 or tree_size <= 0 or index >= tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for sibling in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(sibling, r)
            while fn != 0 and fn % 2 == 0:
                fn //= 2
                sn //= 2
        else:
            r = node_hash(r, sibling)
        fn //= 2
        sn //= 2
    return sn == 0 and r == root


# ------------------------------------------------------- sections 3.2, 4: leaf, commitment


def holder_commitment(verification_id, edition_id, serial_no, salt):
    return sha(
        b"scorch:holder:v2"
        + lp(verification_id.encode("ascii"))
        + lp(edition_id.encode("ascii"))
        + u64(serial_no)
        + lp(salt)
    )


def encode_leaf(leaf, leaf_format):
    out = u32(leaf_format) + lp(leaf["editionId"].encode("ascii")) + u64(leaf["serialNo"])
    if leaf_format != 5:
        out += u64(leaf["issuedAt"])
    out += lp(bare(leaf["artworkContentHash"]))
    out += lp(bare(leaf["metadataContentHash"]))
    out += lp(unhex(leaf["holderCommitment"]))
    if leaf_format == 4:
        out += lp(unhex(leaf["leafNonce"]))
    return out


# ----------------------------------------------------------- section 6.3: the entry hash

# Only the types this file writes. The other six bytes are section 6.2c's and are not used here.
TYPE_BYTE = {
    "daily_root": 0,
    "card_issuance": 5,
    "supply_roster": 8,
    "card_supersession": 9,
}


def preimage_segments(e, layout=None, type_byte=None):
    """The entry preimage as named segments. `layout` is the entry format whose layout is
    applied; it defaults to the entry's own formatVersion."""
    fmt = e["formatVersion"] if layout is None else layout
    prev = e["prevEntryHash"]
    reason = e["correctionReason"].encode("utf-8")
    salt = unhex(e["salt"])
    tbyte = TYPE_BYTE[e["entryType"]] if type_byte is None else type_byte
    seg = [
        ('utf8("scorch:entry:v1")', b"scorch:entry:v1"),
        ("prevEntryHash", unhex(prev) if prev is not None else b"\x00" * 32),
        ("merkleRoot", unhex(e["merkleRoot"])),
        ("u64(seq)", u64(e["seq"])),
        ("u64(publishedAt)", u64(e["publishedAt"])),
        ("u64(leafCount)", u64(e["leafCount"])),
        ("u32(formatVersion)", u32(e["formatVersion"])),
        ("u8(entryType)", u8(tbyte)),
        ("u64(correctsSeq)", u64(e["correctsSeq"])),
        ("lp(utf8(correctionReason))", lp(reason)),
        ("lp(salt)", lp(salt)),
    ]
    if fmt >= 2:
        tiers = e["tierStats"]
        seg.append(("u32(tierCount)", u32(len(tiers))))
        for t in tiers:
            body = lp(t["tier"].encode("utf-8")) + u64(t["cards"]) + u64(t["distinctHolders"])
            body += u64(t["topHolderCards"])
            if fmt >= 3:
                body += u64(t["companyCards"])
            seg.append(("tier " + t["tier"], body))
    if fmt >= 4:
        seg.append(("u64(drawOpenSeq)", u64(e["drawOpenSeq"])))
    if fmt == 6:
        seg.append(("lp(bytes32(supplyTag))", lp(unhex(e["supplyTag"]))))
    return seg


def entry_hash(e, layout=None, type_byte=None):
    return sha(b"".join(b for _, b in preimage_segments(e, layout, type_byte)))


# ------------------------------------------------ section 6.2p: tags and commitments (1.23)

TAG_OPEN = b"scorch:supply:open-tag:v1"
TAG_OPEN_COMMIT = b"scorch:supply:open-commit:v1"
TAG_GENERATION = b"scorch:supply:generation:v1"


def opening_tag(opening_secret):
    return sha(TAG_OPEN + opening_secret)


def opening_commitment(opening_secret):
    return sha(TAG_OPEN_COMMIT + opening_secret)


def generation_segments(edition_id, serial_no, generation, open_commit, closing_tag):
    return [
        ('utf8("scorch:supply:generation:v1")', TAG_GENERATION),
        ("lp(utf8(editionId))", lp(edition_id.encode("ascii"))),
        ("u64(serialNo)", u64(serial_no)),
        ("u64(generation)", u64(generation)),
        ("openingCommitment", open_commit),
        ("closingTag", closing_tag),
    ]


def generation_commitment(edition_id, serial_no, generation, open_commit, closing_tag):
    return sha(
        b"".join(
            b for _, b in generation_segments(edition_id, serial_no, generation, open_commit, closing_tag)
        )
    )


# ------------------------------------------------------------------------------ the cast

ACCOUNTS = {
    "A": "019b10a1-1b2c-7d3e-8f40-51a2b3c4d5e6",
    "B": "019b20b2-2c3d-7e4f-9051-62b3c4d5e6f7",
    "C": "019b30c3-3d4e-7f50-a162-73c4d5e6f708",
    "D": "019b40d4-4e5f-7061-b273-84d5e6f70819",
}

E0 = "1a2b3c4d-00e0-4a00-8000-00000000000a"  # an open edition: in no roster
E1 = "1a2b3c4d-00e1-4a00-8000-00000000000a"  # rostered, editionCap 3
E2 = "1a2b3c4d-00e2-4a00-8000-00000000000a"  # rostered, editionCap 2
E9 = "1a2b3c4d-00e9-4a00-8000-00000000000a"  # in no roster of chain C
E7 = "1a2b3c4d-00e7-4a00-8000-00000000000a"  # a twin: another editionId, E2's metadata object
E8 = "1a2b3c4d-00e8-4a00-8000-00000000000a"  # E2's card under other bytes: an empty flavorText more
E4 = "1a2b3c4d-00e4-4a00-8000-00000000000a"  # E2's card under other bytes: a cap of 1
E5 = "1a2b3c4d-00e5-4a00-8000-00000000000a"  # another series' card with E2's card code
E6 = "1a2b3c4d-00e6-4a00-8000-00000000000a"  # another card of E2's series, under E2's artwork
EQ = "1a2b3c4d-00ec-4a00-8000-00000000000a"  # rostered in chain Q only, editionCap 12

SERIES = "vector-series"


def metadata(card_code, name, cap, series=SERIES):
    """A section 2.2 version-2 metadata object. Its editionCap is the cap a roster states,
    and its seriesSlug and cardCode are the card a roster row names."""
    return {
        "cardCode": card_code,
        "editionCap": cap,
        "family": None,
        "formatVersion": 2,
        "name": name,
        "parallelOfCardCode": None,
        "rarity": "rare",
        "seriesSlug": series,
    }


METADATA = {
    E0: metadata("VEC-E0", "Vector Open Edition", None),
    E1: metadata("VEC-E1", "Vector Edition One", 3),
    E2: metadata("VEC-E2", "Vector Edition Two", 2),
    E9: metadata("VEC-E9", "Vector Edition Nine", 4),
    E5: metadata("VEC-E2", "Other Series Edition Two", 2, series="other-series"),
    E6: metadata("VEC-E6", "Vector Edition Six", 1),
    EQ: metadata("VEC-EC", "Vector Edition Twelve", 12),
}
METADATA[E7] = METADATA[E2]
METADATA[E8] = dict(METADATA[E2], flavorText="")
METADATA[E4] = dict(METADATA[E2], editionCap=1)
ALL_EDITIONS = (E0, E1, E2, E4, E5, E6, E7, E8, E9, EQ)
EDITIONS = {
    e: {
        "artworkContentHash": "sha256:" + hx(rnd("artwork bytes of edition " + e)),
        "metadataContentHash": "sha256:" + hx(sha(scj(METADATA[e]))),
    }
    for e in ALL_EDITIONS
}
# Two different cards may share artwork: E6 is another card code under E2's artwork.
EDITIONS[E6]["artworkContentHash"] = EDITIONS[E2]["artworkContentHash"]
ROSTER_A = [(E1, 3), (E2, 2)]

GENESIS_SALT = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
GENESIS_AT = 1791936000000
T0 = 1796688000000


def card_of(edition):
    """The card a roster row names for an edition, when the row says what the edition's
    metadata object says: its seriesSlug, its cardCode and its editionCap."""
    m = METADATA[edition]
    return {"seriesSlug": m["seriesSlug"], "cardCode": m["cardCode"], "editionCap": m["editionCap"]}


class Supply:
    """The publisher's side of one roster: every slot's secrets, by generation.

    `ns` separates the secrets of two rosters built in one case. `identity` overrides the
    (seriesSlug, cardCode) a row states for an edition - a row that does not say what its
    metadata object says."""

    def __init__(self, editions, ns="", identity=None):
        self.editions = list(editions)
        self.ns = ns
        self.identity = dict(identity or {})

    def opening_secret(self, e, s, g):
        return rnd("%sopening secret, edition %s serial %d generation %d" % (self.ns, e, s, g))

    def closing_tag(self, e, s, g):
        return rnd("%sclosing tag, edition %s serial %d generation %d" % (self.ns, e, s, g))

    def open_tag(self, e, s, g):
        return opening_tag(self.opening_secret(e, s, g))

    def open_commit(self, e, s, g):
        return opening_commitment(self.opening_secret(e, s, g))

    def generation(self, e, s, g):
        return generation_commitment(e, s, g, self.open_commit(e, s, g), self.closing_tag(e, s, g))

    def supersession(self, e, s, g):
        """What the card_supersession that ends generation g of a slot carries: that
        generation's closing tag, and the next generation's commitment."""
        return self.closing_tag(e, s, g), self.generation(e, s, g + 1)

    def slots(self):
        return [(e, s) for e, cap in self.editions for s in range(1, cap + 1)]

    def slot_index(self, e, s):
        return self.slots().index((e, s))

    def slot_leaf_hashes(self):
        return [leaf_hash(self.generation(e, s, 1)) for e, s in self.slots()]

    def slot_root(self):
        return merkle_root(self.slot_leaf_hashes())

    def audit_path(self, e, s):
        return inclusion_proof(self.slot_index(e, s), self.slot_leaf_hashes())

    def row(self, e, cap):
        series, code = self.identity.get(e, (METADATA[e]["seriesSlug"], METADATA[e]["cardCode"]))
        return {
            "artworkContentHash": EDITIONS[e]["artworkContentHash"],
            "cardCode": code,
            "editionCap": cap,
            "editionId": e,
            "metadataContentHash": EDITIONS[e]["metadataContentHash"],
            "seriesSlug": series,
        }

    def document(self, slot_count=None, editions=None):
        rows = self.editions if editions is None else editions
        doc = {
            "commitment": "supply_roster",
            "documentVersion": 1,
            "editions": [self.row(e, cap) for e, cap in rows],
            "slotCount": sum(cap for _, cap in self.editions) if slot_count is None else slot_count,
            "slotRoot": hx(self.slot_root()),
        }
        return scj(doc)


SUPPLY = Supply(ROSTER_A)

COVER = "cover"  # the companion of a carrier that has nothing to supersede (section 6.2r)

# Section 6.2r: a card_issuance at format 6 carries one companion, and a whole-ledger entry twelve.
# Both numbers are the format's.
WHOLE_LEDGER_COMPANIONS = 12


# ------------------------------------------------------------------------- chain building


class Chain:
    def __init__(self):
        self.entries = []
        self.files = {}  # name -> bytes
        self.leaves = {}  # seq -> leaf object

    # -- entries -------------------------------------------------------------------------
    def _append(self, entry_type, fmt, merkle_root_hex, leaf_count, salt_label=None, tiers=None,
                supply_tag=None, at=None, with_draw_open_seq=True, layout=None, type_byte=None):
        seq = len(self.entries) + 1
        e = {
            "seq": seq,
            "entryHash": None,
            "prevEntryHash": self.entries[-1]["entryHash"] if self.entries else None,
            "merkleRoot": merkle_root_hex,
            "leafCount": leaf_count,
            "salt": hx(rnd("salt, " + (salt_label or "entry %d" % seq))),
            "publishedAt": T0 + seq * 1000 if at is None else at,
            "formatVersion": fmt,
            "entryType": entry_type,
            "correctsSeq": 0,
            "correctionReason": "",
            "tierStats": tiers or [],
        }
        if fmt >= 4:
            e["drawOpenSeq"] = 0
        if supply_tag is not None:
            e["supplyTag"] = hx(supply_tag)
        e["entryHash"] = hx(entry_hash(e, layout, type_byte))
        if not with_draw_open_seq:
            del e["drawOpenSeq"]
        self.entries.append(e)
        return e

    def genesis(self):
        """Section 13.9's zero-leaf format-3 daily_root, member for member."""
        e = {
            "seq": 1,
            "entryHash": None,
            "prevEntryHash": None,
            "merkleRoot": hx(sha(b"")),
            "leafCount": 0,
            "salt": GENESIS_SALT,
            "publishedAt": GENESIS_AT,
            "formatVersion": 3,
            "entryType": "daily_root",
            "correctsSeq": 0,
            "correctionReason": "",
            "tierStats": [],
        }
        e["entryHash"] = hx(entry_hash(e))
        self.entries.append(e)
        return e

    def roster(self, supply=SUPPLY, doc=None, tag=b"\x00" * 32, fmt=6, digest=None):
        d = supply.document() if doc is None else doc
        e = self._append("supply_roster", fmt, hx(sha(d) if digest is None else digest), 0,
                         supply_tag=tag if fmt == 6 else None)
        self.files["commitment-%d.json" % e["seq"]] = d
        return e

    def _companion(self, companion, at):
        """Section 6.2r: one card_supersession written with a carrier, in its transaction,
        and so stamped with its carrier's publishedAt and salted with 32 fresh bytes - the
        envelope every companion has, a supersession's or a cover's. COVER draws 32 + 32
        labelled bytes that supersede nothing and commit nothing; a pair is a real
        supersession's (closing tag, next commitment); None writes none, which is a defect
        or the end of a run."""
        if companion is None:
            return None
        if companion == COVER:
            seq = len(self.entries) + 1
            companion = (rnd("cover supersession tag, entry %d" % seq),
                         rnd("cover supersession commitment, entry %d" % seq))
        return self.supersede(*companion, at=at)

    def issue(self, edition, serial, holder, tag, fmt=6, leaf_overrides=None, leaf_set=True, at=None,
              issued_at=None, companion=COVER):
        seq = len(self.entries) + 1
        salt_hex = hx(rnd("salt, entry %d" % seq))
        published = T0 + seq * 1000 if at is None else at
        leaf = {
            "editionId": edition,
            "serialNo": serial,
            "issuedAt": published - 2 if issued_at is None else issued_at,
            "artworkContentHash": EDITIONS[edition]["artworkContentHash"],
            "metadataContentHash": EDITIONS[edition]["metadataContentHash"],
        }
        leaf.update(leaf_overrides or {})
        leaf["holderCommitment"] = hx(
            holder_commitment(ACCOUNTS[holder], leaf["editionId"], leaf["serialNo"], unhex(salt_hex))
        )
        leaf["leafNonce"] = hx(rnd("leaf nonce, entry %d" % seq))
        root = leaf_hash(encode_leaf(leaf, 4))
        e = self._append("card_issuance", fmt, hx(root), 1, supply_tag=tag if fmt == 6 else None, at=published)
        assert e["salt"] == salt_hex
        self.leaves[seq] = leaf
        if leaf_set:
            self.files["leaf-set-%d.json" % seq] = self.leaf_set_bytes(seq)
        if fmt == 6:
            self._companion(companion, e["publishedAt"])
        return e

    def cover_issue(self, serial, holder="B", companion=COVER):
        """An open edition's card, under a cover tag: a carrier that is nobody's slot."""
        seq = len(self.entries) + 1
        return self.issue(E0, serial, holder, rnd("cover tag, entry %d" % seq), companion=companion)

    def supersede(self, tag, next_commitment, **kw):
        return self._append("card_supersession", 6, hx(next_commitment), kw.pop("leaf_count", 0),
                            supply_tag=tag, **kw)

    def listing(self, cards, companions=None, at=None):
        """A format-5 daily_root over `cards` = [(edition, serial, holder), ...]: the listing
        of section 6.2n at leaf format 5, one tier (none when nothing is listed), its holder
        counts the sentinel pair - and, after it, its companions: twelve covers unless
        `companions` says otherwise, each a COVER, a supersession's pair or, for a defect,
        fewer than twelve."""
        if companions is None:
            companions = [COVER] * WHOLE_LEDGER_COMPANIONS
        seq = len(self.entries) + 1
        salt_hex = hx(rnd("salt, entry %d" % seq))
        leaves = []
        for edition, serial, holder in sorted(cards):
            leaves.append(
                {
                    "artworkContentHash": EDITIONS[edition]["artworkContentHash"],
                    "editionId": edition,
                    "holderCommitment": hx(
                        holder_commitment(ACCOUNTS[holder], edition, serial, unhex(salt_hex))
                    ),
                    "metadataContentHash": EDITIONS[edition]["metadataContentHash"],
                    "serialNo": serial,
                }
            )
        root = merkle_root([leaf_hash(encode_leaf(leaf, 5)) for leaf in leaves])
        tiers = [{"tier": "rare", "cards": len(leaves), "distinctHolders": 0, "topHolderCards": 0,
                  "companyCards": 0}] if leaves else []
        e = self._append("daily_root", 5, hx(root), len(leaves), tiers=tiers, at=at)
        assert e["salt"] == salt_hex
        doc = {
            "entryHash": e["entryHash"],
            "leafCount": len(leaves),
            "leafFormatVersion": 5,
            "leafSetFormatVersion": 1,
            "leaves": leaves,
            "merkleRoot": e["merkleRoot"],
            "publishedAt": e["publishedAt"],
            "salt": e["salt"],
            "seq": seq,
        }
        if leaves:
            self.files["leaf-set-%d.json" % seq] = compact(doc)
        for companion in companions:
            self._companion(companion, e["publishedAt"])
        return e

    def cut(self, last):
        """Keep the run through entry `last`: an earlier head of the same chain."""
        self.entries = self.entries[:last]
        self.leaves = {n: leaf for n, leaf in self.leaves.items() if n <= last}
        for name in list(self.files):
            n = int(name.rsplit("-", 1)[1][:-len(".json")])
            if n > last:
                del self.files[name]
        return self

    # -- documents -----------------------------------------------------------------------
    def leaf_set_bytes(self, seq):
        e = self.entries[seq - 1]
        leaf = self.leaves[seq]
        doc = {
            "entryHash": e["entryHash"],
            "leafCount": 1,
            "leafFormatVersion": 4,
            "leafSetFormatVersion": 1,
            "leaves": [
                {
                    "artworkContentHash": leaf["artworkContentHash"],
                    "editionId": leaf["editionId"],
                    "holderCommitment": leaf["holderCommitment"],
                    "issuedAt": leaf["issuedAt"],
                    "leafNonce": leaf["leafNonce"],
                    "metadataContentHash": leaf["metadataContentHash"],
                    "serialNo": leaf["serialNo"],
                }
            ],
            "merkleRoot": e["merkleRoot"],
            "publishedAt": e["publishedAt"],
            "salt": e["salt"],
            "seq": seq,
        }
        return compact(doc)

    def proof_bytes(self, seq):
        e = self.entries[seq - 1]
        leaf = self.leaves[seq]
        doc = {
            "found": True,
            "proofFormatVersion": 1,
            "leafFormatVersion": 4,
            "entry": dict(e),
            "leaf": {
                "editionId": leaf["editionId"],
                "serialNo": leaf["serialNo"],
                "issuedAt": leaf["issuedAt"],
                "artworkContentHash": leaf["artworkContentHash"],
                "metadataContentHash": leaf["metadataContentHash"],
                "holderCommitment": leaf["holderCommitment"],
                "leafNonce": leaf["leafNonce"],
            },
            "leafHash": e["merkleRoot"],
            "leafIndex": 0,
            "treeSize": 1,
            "auditPath": [],
            "leafSetSha256": hx(sha(self.leaf_set_bytes(seq))),
        }
        return compact(doc)

    def entries_bytes(self, first=1, last=None):
        run = self.entries[first - 1: last]
        return compact({"entriesFormatVersion": 1, "count": len(run), "entries": run})

    def rehash(self, seq, layout=None):
        """Recompute one entry's hash after a deliberate edit, and relink its successors."""
        for e in self.entries[seq - 1:]:
            if e["seq"] > seq:
                e["prevEntryHash"] = self.entries[e["seq"] - 2]["entryHash"]
            full = dict(e)
            full.setdefault("drawOpenSeq", 0)
            e["entryHash"] = hx(entry_hash(full, layout if e["seq"] == seq else None))
        # Every document that states an entry hash is rebuilt, so that the one edit is the
        # case's only defect.
        for name in sorted(self.files):
            if not name.startswith("leaf-set-"):
                continue
            n = int(name[len("leaf-set-"):-len(".json")])
            if n in self.leaves:
                self.files[name] = self.leaf_set_bytes(n)
            else:
                doc = json.loads(self.files[name])
                doc["entryHash"] = self.entries[n - 1]["entryHash"]
                self.files[name] = compact(doc)


def evidence(issuance_seq, roster_seq, edition, serial, generation, supersession_seqs, supply=SUPPLY):
    """The supply evidence document (section 6.2s) of generation `generation` of a slot."""
    return {
        "closingTag": hx(supply.closing_tag(edition, serial, generation)),
        "issuanceSeq": issuance_seq,
        "openingSecret": hx(supply.opening_secret(edition, serial, generation)),
        "predecessors": [
            {"openingCommitment": hx(supply.open_commit(edition, serial, j)), "supersessionSeq": seq}
            for j, seq in zip(range(1, generation), supersession_seqs)
        ],
        "rosterSeq": roster_seq,
        "slotAuditPath": [hx(h) for h in supply.audit_path(edition, serial)],
        "supplyEvidenceFormatVersion": 1,
    }


def ev_bytes(doc):
    return compact(dict(sorted(doc.items())))


def base_chain(last=29):
    """Chain C. Entries 3, 5 and 7 are one pack, issued together to account A; each
    issuance's companion is the entry after it, the listing's twelve are the twelve after it,
    and two of the nineteen companions are real."""
    c = Chain()
    c.genesis()                                                                  # 1
    c.roster()                                                                   # 2
    c.issue(E1, 3, "A", SUPPLY.open_tag(E1, 3, 1), issued_at=T0 + 2998)          # 3  pack P1;   4 cover
    c.issue(E2, 1, "A", SUPPLY.open_tag(E2, 1, 1), issued_at=T0 + 2998)          # 5  pack P1;   6 cover
    c.issue(E0, 41, "A", rnd("cover tag, entry 7"), issued_at=T0 + 2998)         # 7  pack P1, no slot; 8 cover
    c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1),                               # 9  serial == cap
            companion=SUPPLY.supersession(E1, 3, 1))                             # 10 ends generation 1 of E1 serial 3
    c.issue(E1, 3, "C", SUPPLY.open_tag(E1, 3, 2))                               # 11 generation 2; 12 cover
    c.cover_issue(42, companion=SUPPLY.supersession(E1, 3, 2))                   # 13; 14 ends generation 2
    c.issue(E1, 3, "D", SUPPLY.open_tag(E1, 3, 3))                               # 15 generation 3; 16 cover
    c.listing([(E1, 3, "D"), (E2, 1, "A"), (E2, 2, "B")])                        # 17; 18-29 covers
    assert len(c.entries) == 29
    return c.cut(last)


EV3 = lambda: evidence(3, 2, E1, 3, 1, [])
EV5 = lambda: evidence(5, 2, E2, 1, 1, [])
EV9 = lambda: evidence(9, 2, E2, 2, 1, [])
EV11 = lambda: evidence(11, 2, E1, 3, 2, [10])
EV15 = lambda: evidence(15, 2, E1, 3, 3, [10, 14])


# ---------------------------------------------------------------------------- the cases

CASES = []


def case(cid, slug, title, brief=None, r1=None):
    """`brief` maps a case to the twenty vector classes the revision was asked for; `r1`
    names the finding of the independent review of the first draft that a case was added
    or changed for (B1: one card, one cap; B2: a pack's contents and the supersessions)."""
    def register(fn):
        CASES.append({"id": cid, "dir": slug, "title": title, "brief": brief or [], "r1": r1, "build": fn})
        return fn
    return register


def ev_expect(file, seq, outcome, **kw):
    out = {"file": file, "issuanceSeq": seq, "outcome": outcome}
    out.update(kw)
    # With an outcome that names its slot, a verifier names the card the roster's row says
    # that slot is (section 6.2s). Written here from the cast, where the row says what the
    # edition's metadata object says; a case whose row says otherwise passes `card` itself.
    if "editionId" in out and "card" not in out:
        out["card"] = card_of(out["editionId"])
    return out


def std_files(c, keep=None, drop=()):
    files = {"entries.json": c.entries_bytes()}
    for name, data in c.files.items():
        if (keep is None or name in keep) and name not in drop:
            files[name] = data
    return files


def scan(complete=True, repeats=(), twice=(), range_findings=(), why=None, twins=(), cards=(),
         companions=()):
    """Section 6.2t's result. `companions` is rule 5's findings, which are asked of a whole
    run and of no other: for a run that is not whole the rule was not checked. Each is
    (seq, rule) or (seq, rule, detail): a carrier-without-companion finding says how many
    companions the carrier has, and a companion-member finding names the member."""
    whole = why != "the run is not whole"
    out = {
        "complete": complete,
        "repeatedSupplyTags": [{"supplyTag": t, "seqs": s} for t, s in repeats],
        "editionsRosteredMoreThanOnce": [{"editionId": e, "rosterSeqs": s} for e, s in twice],
        "metadataRosteredMoreThanOnce": [{"metadataContentHash": h, "rosterSeqs": s} for h, s in twins],
        "cardsRosteredMoreThanOnce": [{"seriesSlug": sl, "cardCode": cc, "rosterSeqs": s} for sl, cc, s in cards],
        "rosterRangeFindings": list(range_findings),
        "companionRule": {"checked": whole,
                          "findings": [dict({"seq": f[0], "rule": f[1]}, **(f[2] if len(f) > 2 else {}))
                                       for f in companions]},
    }
    assert whole or not companions
    if why:
        out["incompleteBecause"] = why
    return out


def clean_chain():
    return {"integrity": 0, "capability": 0}


def headn(c):
    return {"seq": len(c.entries), "entryHash": c.entries[-1]["entryHash"], "status": "supplied"}


# ---- positive ---------------------------------------------------------------------------


@case("G01", "g01-honest-chain",
      "chain C whole: a roster, a pack of three, a serial equal to its cap, one serial issued at "
      "generations 1, 2 and 3 with a supersession before each later one, a listing, and every "
      "carrier's companions after it",
      brief=[1, 2, 9, 14, 18])
def g01():
    c = base_chain()
    files = std_files(c)
    for n, ev in ((3, EV3), (5, EV5), (9, EV9), (11, EV11), (15, EV15)):
        files["supply-evidence-%d.json" % n] = ev_bytes(ev())
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=3, generation=1,
                      supersededAtSeq=10),
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E2, serialNo=1, generation=1),
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
            ev_expect("supply-evidence-11.json", 11, "superseded", editionId=E1, serialNo=3, generation=2,
                      supersededAtSeq=14),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=3),
        ],
        "companions": {"real": [10, 14], "cover": [4, 6, 8, 12, 16] + list(range(18, 30)),
                       "note": "Which companions are real is the publisher's to know and each "
                               "holder's to find for their own card. Nothing in entries.json says."},
    }


@case("G02", "g02-an-earlier-head",
      "chain C through entry 9 only: the evidence G01 reads superseded reads not superseded as of "
      "this head, which is why a result names its head",
      brief=[18, 19])
def g02():
    c = base_chain(9)
    files = std_files(c)
    for n, ev in ((3, EV3), (5, EV5), (9, EV9)):
        files["supply-evidence-%d.json" % n] = ev_bytes(ev())
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=3, generation=1),
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E2, serialNo=1, generation=1),
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
        "sameBytesAsPrefixOf": "g01-honest-chain/entries.json (its first nine entries)",
        "notes": "The run ends at a carrier, entry 9. Its companion is the next entry of the log "
                 "and is not in this run: rule 5 makes no finding of a carrier that is last.",
    }


@case("G03", "g03-the-public-walk-alone",
      "what a stranger holds: the walk, the roster's document and the listing's leaf set - no "
      "issuance document and no supply evidence",
      brief=[20])
def g03():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-17.json"})
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [],
        "notes": "C17 is not exercised: no supply evidence was supplied. Nothing here shows which "
                 "entry is which card, that any card_issuance is a rostered card's, or that any "
                 "card_supersession supersedes anything.",
    }


@case("G04", "g04-one-card-of-a-pack-disclosed",
      "holder A hands over one card of pack P1 - entry 5's leaf set and its supply evidence - and "
      "nothing of entries 3 and 7, issued with it",
      brief=[20])
def g04():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-5.json"})
    files["supply-evidence-5.json"] = ev_bytes(EV5())
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E2, serialNo=1, generation=1),
        ],
        "disclosure": {
            "packEntries": [3, 5, 7],
            "disclosedEntry": 5,
            "valuesOfTheSiblingsThatAppearNowhereInTheDisclosedFiles": {
                "3": {
                    "openingSecret": hx(SUPPLY.opening_secret(E1, 3, 1)),
                    "openingCommitment": hx(SUPPLY.open_commit(E1, 3, 1)),
                    "generationCommitment": hx(SUPPLY.generation(E1, 3, 1)),
                    "leafNonce": c.leaves[3]["leafNonce"],
                },
                "7": {"leafNonce": c.leaves[7]["leafNonce"]},
            },
            "publicAndUnlinked": "Entry 3's closing tag IS in the walk - as entry 10's supplyTag, since "
                                 "entry 10 supersedes it - and nothing in the disclosed files says that "
                                 "entry 10 has anything to do with entry 3, or that it is not a cover.",
            "note": "The audit path of entry 5's slot (index 3) holds the slot-tree leaf hash of "
                    "index 2 - serial 3 of the other edition, which happens to be entry 3's card. "
                    "It is SHA-256 over a commitment whose two inputs nobody outside holds, and "
                    "neither it nor anything else here ties entry 3 or entry 7 to a card.",
        },
    }


@case("G05", "g05-one-credential-presented-twice",
      "entry 9's supply evidence in two files, byte for byte the same: one issuance, shown twice",
      brief=[5])
def g05():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-9-copy.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
            ev_expect("supply-evidence-9-copy.json", 9, "not_superseded", editionId=E2, serialNo=2,
                      generation=1),
        ],
        "distinctIssuancesEstablished": 1,
        "notes": "Two documents, one issuance entry: a copy is not a second card and says nothing "
                 "about who presents it.",
    }


def generation_nine_chain():
    c = Chain()
    c.genesis()
    c.roster()
    c.issue(E2, 1, "A", SUPPLY.open_tag(E2, 1, 1))                                   # 3  generation 1; 4 cover
    c.cover_issue(51, companion=SUPPLY.supersession(E2, 1, 1))                       # 5; 6 ends generation 1
    c.issue(E2, 1, "B", SUPPLY.open_tag(E2, 1, 2))                                   # 7  generation 2; 8 cover
    for g in range(2, 9):                                                            # 9..22
        c.cover_issue(50 + g, companion=SUPPLY.supersession(E2, 1, g))               # 10, 12, ... 22 end g
    c.issue(E2, 1, "C", SUPPLY.open_tag(E2, 1, 9))                                   # 23 generation 9; 24 cover
    assert len(c.entries) == 24
    return c


@case("G06", "g06-generation-nine",
      "one serial superseded eight times and issued at generation 9 - past the ceiling of eight an "
      "earlier design had - with generations 3 to 8 superseded and never issued",
      brief=[15, 16])
def g06():
    c = generation_nine_chain()
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 1, 1, []))
    files["supply-evidence-7.json"] = ev_bytes(evidence(7, 2, E2, 1, 2, [6]))
    files["supply-evidence-23.json"] = ev_bytes(evidence(23, 2, E2, 1, 9, [6, 10, 12, 14, 16, 18, 20, 22]))
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E2, serialNo=1, generation=1,
                      supersededAtSeq=6),
            ev_expect("supply-evidence-7.json", 7, "superseded", editionId=E2, serialNo=1, generation=2,
                      supersededAtSeq=10),
            ev_expect("supply-evidence-23.json", 23, "not_superseded", editionId=E2, serialNo=1, generation=9),
        ],
        "companions": {"real": [6, 10, 12, 14, 16, 18, 20, 22], "cover": [4, 8, 24]},
    }


@case("G07", "g07-the-card-from-a-proof",
      "entry 9's card supplied as a section 8 proof, whose entry carries supplyTag, in place of a leaf set",
      brief=[1])
def g07():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json"})
    files["proof-card-e2-2.json"] = c.proof_bytes(9)
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "proofs": [{"file": "proof-card-e2-2.json", "cls": "VERIFIED"}],
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
    }


# ---- a pack that was never shown to anyone, unwound (review finding B2) ------------------


def unwound_pack_chain(unwound):
    """Three packs. P1 is three numbered cards to account A - a pack that never certified,
    so nobody was ever shown what it held. P2 is three open-edition cards to account B. P3
    is two cards to account C.

    `unwound` True: P1 was unwound and its three units released. Their supersessions are
    the companions of P2's three issuances - carriers that have nothing to do with P1 -
    and P3 then takes one of the units at generation 2.
    `unwound` False: nothing was unwound. The same carriers, at the same positions, with
    covers for companions; P3 takes a unit that was never issued."""
    c = Chain()
    c.genesis()                                                                      # 1
    c.roster()                                                                       # 2
    c.issue(E1, 1, "A", SUPPLY.open_tag(E1, 1, 1), issued_at=T0 + 2998)              # 3  P1; 4 cover
    c.issue(E1, 2, "A", SUPPLY.open_tag(E1, 2, 1), issued_at=T0 + 2998)              # 5  P1; 6 cover
    c.issue(E2, 1, "A", SUPPLY.open_tag(E2, 1, 1), issued_at=T0 + 2998)              # 7  P1; 8 cover
    for serial, slot in ((61, (E1, 1)), (62, (E1, 2)), (63, (E2, 1))):               # 9, 11, 13: P2
        c.issue(E0, serial, "B", rnd("cover tag, entry %d" % (len(c.entries) + 1)), issued_at=T0 + 8998,
                companion=SUPPLY.supersession(slot[0], slot[1], 1) if unwound else COVER)   # 10, 12, 14
    if unwound:
        c.issue(E1, 1, "C", SUPPLY.open_tag(E1, 1, 2), issued_at=T0 + 14998)         # 15 P3, generation 2; 16
    else:
        c.issue(E1, 3, "C", SUPPLY.open_tag(E1, 3, 1), issued_at=T0 + 14998)         # 15 P3, generation 1; 16
    c.issue(E0, 64, "C", rnd("cover tag, entry 17"), issued_at=T0 + 14998)           # 17 P3; 18 cover
    assert len(c.entries) == 18
    return c


@case("G08", "g08-an-unwound-pack-and-its-supersessions",
      "a pack of three numbered cards that never certified is unwound and its units released; the "
      "three supersessions are the companions of another customer's pack, and one unit is issued again",
      r1="B2")
def g08():
    c = unwound_pack_chain(True)
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E1, 1, 1, []))
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 2, 1, []))
    files["supply-evidence-7.json"] = ev_bytes(evidence(7, 2, E2, 1, 1, []))
    files["supply-evidence-15.json"] = ev_bytes(evidence(15, 2, E1, 1, 2, [10]))
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=1, generation=1,
                      supersededAtSeq=10),
            ev_expect("supply-evidence-5.json", 5, "superseded", editionId=E1, serialNo=2, generation=1,
                      supersededAtSeq=12),
            ev_expect("supply-evidence-7.json", 7, "superseded", editionId=E2, serialNo=1, generation=1,
                      supersededAtSeq=14),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=1, generation=2),
        ],
        "companions": {"real": [10, 12, 14], "cover": [4, 6, 8, 16, 18]},
        "publication": {
            "unwoundPackEntries": [3, 5, 7],
            "carrierPackEntries": [9, 11, 13],
            "samePublicShapeAs": "g09-the-same-carriers-and-nothing-unwound",
            "note": "The evidence for entries 3, 5 and 7 is here to show the arithmetic. In the "
                    "case it models nobody outside the publisher holds it: a pack that never "
                    "certified discloses nothing (section 6.2m), so no one finds entries 10, 12 "
                    "and 14 by a closing tag, counts them, or dates them. The holder of entry 15 "
                    "is given its evidence, which names entry 10 as the supersession of its "
                    "earlier generation: that holder recognises entry 10, and learns nothing from "
                    "where it stands about entries 12 and 14, because the supersessions one "
                    "transaction takes stand at places drawn at random among its companions "
                    "(section 6.2r) - this arrangement is one of the six that draw makes equally "
                    "likely. The log has one companion after every carrier whether or not "
                    "anything was unwound - G09 is the same walk with nothing unwound.",
        },
    }


@case("G09", "g09-the-same-carriers-and-nothing-unwound",
      "G08's three packs with nothing unwound: the same carriers at the same positions, every "
      "companion a cover, and nothing in the walk to tell the two apart",
      r1="B2")
def g09():
    c = unwound_pack_chain(False)
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E1, 1, 1, []))
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 2, 1, []))
    files["supply-evidence-7.json"] = ev_bytes(evidence(7, 2, E2, 1, 1, []))
    files["supply-evidence-15.json"] = ev_bytes(evidence(15, 2, E1, 3, 1, []))
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=1, generation=1),
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E1, serialNo=2, generation=1),
            ev_expect("supply-evidence-7.json", 7, "not_superseded", editionId=E2, serialNo=1, generation=1),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=1),
        ],
        "companions": {"real": [], "cover": [4, 6, 8, 10, 12, 14, 16, 18]},
        "publication": {
            "samePublicShapeAs": "g08-an-unwound-pack-and-its-supersessions",
            "note": "Entry for entry, G08 and G09 have one seq, entryType, formatVersion, leafCount "
                    "and publishedAt. They differ in 32-byte values that are random to anyone who "
                    "does not hold the evidence that opens them.",
        },
    }


# ---- a second roster that is no conflict (review finding B1) -----------------------------

SECOND_ROSTER = [(E5, 2), (E6, 1)]


@case("G10", "g10-two-rosters-of-different-cards",
      "chain C, then a second roster naming two more cards: one with E2's card code in another "
      "series, and one with a card code of its own under E2's artwork - neither is E2's card",
      r1="B1")
def g10():
    c = base_chain()
    second = Supply(SECOND_ROSTER, ns="second roster of other cards ")
    c.roster(supply=second)                                                          # 30
    c.issue(E5, 1, "A", second.open_tag(E5, 1, 1))                                   # 31; 32 cover
    c.issue(E6, 1, "B", second.open_tag(E6, 1, 1))                                   # 33; 34 cover
    files = std_files(c, drop={"leaf-set-17.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-31.json"] = ev_bytes(evidence(31, 30, E5, 1, 1, [], supply=second))
    files["supply-evidence-33.json"] = ev_bytes(evidence(33, 30, E6, 1, 1, [], supply=second))
    files["metadata-9.json"] = scj(METADATA[E2])
    files["metadata-31.json"] = scj(METADATA[E5])
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1,
                      rosterRecord="agrees"),
            ev_expect("supply-evidence-31.json", 31, "not_superseded", editionId=E5, serialNo=1, generation=1,
                      rosterRecord="agrees"),
            ev_expect("supply-evidence-33.json", 33, "not_superseded", editionId=E6, serialNo=1, generation=1,
                      rosterRecord="not compared"),
        ],
        "metadataObjects": [{"file": "metadata-9.json", "forIssuanceSeq": 9},
                            {"file": "metadata-31.json", "forIssuanceSeq": 31}],
        "notes": "A card is its series and its card code together, so VEC-E2 of other-series is "
                 "not VEC-E2 of vector-series; and no rule is made of artwork, so two cards may "
                 "share it. Entry 33's card had no metadata object supplied: its row's card and "
                 "cap are the roster's statement, compared with nothing, and the result says so.",
    }


# ---- a release with nothing sold, and the carrier schedule (second review, R2-1) ----------

DAY = 86400000
SCHEDULE_AT = 300000  # the carrier schedule's instant: 00:05:00 UTC, every day (section 6.2r)
QUEUE = Supply([(EQ, 12)], ns="queue roster ")
# The places the twelve supersessions take among day 3's twelve companions: drawn at random by a
# publisher (section 6.2r), written out here so that the vectors can be rebuilt.
QUEUE_PLACES = [7, 2, 11, 5, 9, 1, 12, 4, 8, 3, 10, 6]


def queue_chain(released):
    """Chain Q. One pack of twelve numbered cards - every serial of an edition whose cap is
    12 - issued to account A and never certified, so never listed. Then the carrier schedule,
    a daily_root at 00:05 UTC each day: day 1 written, day 2 missed, day 3 written. Nobody buys
    anything between them.

    `released` True: after day 1 the pack is unwound and its twelve units released. Day 2's
    instant is missed and not made up; day 3's twelve companions carry all twelve
    supersessions, at the places QUEUE_PLACES gives; and a buyer then takes serial 1 at
    generation 2. `released` False: nothing is unwound; every companion is a cover, and the
    buyer takes an open-edition card at the same position."""
    c = Chain()
    c.genesis()                                                                      # 1
    c.roster(supply=QUEUE)                                                           # 2
    for serial in range(1, 13):                                                      # 3, 5, ... 25
        c.issue(EQ, serial, "A", QUEUE.open_tag(EQ, serial, 1), issued_at=T0 + 2998)  # 4, 6, ... 26 covers
    c.listing([], at=T0 + DAY + SCHEDULE_AT)                                         # 27 day 1; 28-39 covers
    if released:
        by_place = {place: serial for serial, place in zip(range(1, 13), QUEUE_PLACES)}
        day3 = [QUEUE.supersession(EQ, by_place[place], 1) for place in range(1, 13)]
    else:
        day3 = None
    c.listing([], companions=day3, at=T0 + 3 * DAY + SCHEDULE_AT)                    # 40 day 3; 41-52
    bought = T0 + 3 * DAY + 3600000
    if released:
        c.issue(EQ, 1, "C", QUEUE.open_tag(EQ, 1, 2), at=bought)                     # 53 generation 2; 54 cover
    else:
        c.issue(E0, 71, "C", rnd("cover tag, entry 53"), at=bought)                  # 53; 54 cover
    assert len(c.entries) == 54
    return c


def queue_schedule():
    return {"periodMs": DAY, "instants": [T0 + n * DAY + SCHEDULE_AT for n in (1, 2, 3)],
            "written": {"27": T0 + DAY + SCHEDULE_AT, "40": T0 + 3 * DAY + SCHEDULE_AT},
            "missed": [T0 + 2 * DAY + SCHEDULE_AT],
            "note": "The schedule is the publisher's, fixed before entry 2. A verifier reads the "
                    "two entries' publishedAt and checks nothing about the cadence (section 6.2r): "
                    "this block is the publisher's knowledge, written down for the reader."}


QUEUE_COVERS = list(range(4, 27, 2)) + list(range(28, 40))


@case("G11", "g11-twelve-released-with-nothing-sold",
      "a pack of twelve numbered cards, never certified, unwound after day 1 of the carrier schedule; "
      "nothing is sold, day 2's scheduled entry is missed and not made up, and day 3's twelve "
      "companions carry all twelve supersessions; then one unit is issued again",
      r1="R2-1")
def g11():
    c = queue_chain(True)
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, EQ, 1, 1, [], supply=QUEUE))
    files["supply-evidence-25.json"] = ev_bytes(evidence(25, 2, EQ, 12, 1, [], supply=QUEUE))
    files["supply-evidence-53.json"] = ev_bytes(evidence(53, 2, EQ, 1, 2, [47], supply=QUEUE))
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=EQ, serialNo=1, generation=1,
                      supersededAtSeq=47),
            ev_expect("supply-evidence-25.json", 25, "superseded", editionId=EQ, serialNo=12, generation=1,
                      supersededAtSeq=46),
            ev_expect("supply-evidence-53.json", 53, "not_superseded", editionId=EQ, serialNo=1, generation=2),
        ],
        "companions": {"real": list(range(41, 53)), "cover": QUEUE_COVERS + [54]},
        "publication": {
            "samePublicShapeAs": "g12-the-same-schedule-and-nothing-released",
            "schedule": queue_schedule(),
            "queue": {"releasedAfterSeq": 39, "waiting": 12, "writtenAtSeq": 40,
                      "places": {str(serial): 40 + place for serial, place in zip(range(1, 13), QUEUE_PLACES)}},
            "note": "Twelve waiting, k = 1 to 12, with no sale at all: each is written by the first "
                    "scheduled instant that is kept - day 3's, since day 2's was missed - which is "
                    "the bound of section 6.2r, ceil(k/12) periods, plus the one period missed. The "
                    "carrier is written because it is 00:05 on day 3, and would have been with "
                    "nothing waiting: G12. Evidence for the pack's cards is here to show the "
                    "arithmetic; in the case it models nobody outside the publisher holds it.",
        },
    }


@case("G12", "g12-the-same-schedule-and-nothing-released",
      "G11's schedule with nothing released: the same entries at the same moments, every companion "
      "a cover, and nothing in the walk to tell the two apart",
      r1="R2-1")
def g12():
    c = queue_chain(False)
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, EQ, 1, 1, [], supply=QUEUE))
    files["supply-evidence-25.json"] = ev_bytes(evidence(25, 2, EQ, 12, 1, [], supply=QUEUE))
    return files, {
        "verdict": "VERIFIED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=EQ, serialNo=1, generation=1),
            ev_expect("supply-evidence-25.json", 25, "not_superseded", editionId=EQ, serialNo=12, generation=1),
        ],
        "companions": {"real": [], "cover": QUEUE_COVERS + list(range(41, 53)) + [54]},
        "publication": {
            "samePublicShapeAs": "g11-twelve-released-with-nothing-sold",
            "schedule": queue_schedule(),
            "note": "The carrier schedule with an empty queue: day 1's and day 3's entries are "
                    "written at their instants with twelve covers each, and day 2's is missed here "
                    "too. Entry for entry G11 and G12 have one seq, entryType, formatVersion, "
                    "leafCount, publishedAt and salt length; they differ in 32-byte values.",
        },
    }


# ---- the slot ---------------------------------------------------------------------------


def nine(edition, serial, tag, overrides=None, fmt=6):
    """Chain C through pack P1, then one issuance at entry 9 and its companion at entry 10."""
    c = base_chain(8)
    c.issue(edition, serial, "B", tag, leaf_overrides=overrides, fmt=fmt)
    return c


@case("X01", "x01-serial-above-the-cap",
      "entry 9's leaf is serial 3 of an edition whose cap is 2, with an unissued slot's tag and that "
      "slot's evidence",
      brief=[3])
def x01():
    c = nine(E2, 3, SUPPLY.open_tag(E1, 2, 1))
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(evidence(9, 2, E1, 2, 1, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(range_findings=[{"file": "leaf-set-9.json", "seq": 9, "editionId": E2,
                                            "serialNo": 3, "rule": "serial"}]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "failed", reason="slot")],
    }


@case("X02", "x02-an-edition-the-roster-does-not-name",
      "entry 9's leaf names an edition in no roster; the evidence offered for it is an unissued slot's",
      brief=[4])
def x02():
    c = nine(E9, 1, SUPPLY.open_tag(E1, 2, 1))
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(evidence(9, 2, E1, 2, 1, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "failed", reason="slot")],
        "notes": "No roster range finding: the edition is in no roster, so the leaf alone breaks "
                 "no rule. What fails is the claim that this card has a slot.",
    }


@case("X03a", "x03a-metadata-hash-not-the-rosters",
      "entry 9's leaf is serial 2 of the capped edition under another metadataContentHash; its "
      "evidence is the slot's own",
      brief=[4])
def x03a():
    other = "sha256:" + hx(rnd("another metadata object"))
    c = nine(E2, 2, SUPPLY.open_tag(E2, 2, 1), {"metadataContentHash": other})
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(range_findings=[{"file": "leaf-set-9.json", "seq": 9, "editionId": E2,
                                            "serialNo": 2, "rule": "metadataContentHash"}]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "failed", reason="slot")],
    }


@case("X03b", "x03b-artwork-hash-not-the-rosters",
      "the same, with another artworkContentHash",
      brief=[4])
def x03b():
    other = "sha256:" + hx(rnd("other artwork bytes"))
    c = nine(E2, 2, SUPPLY.open_tag(E2, 2, 1), {"artworkContentHash": other})
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(range_findings=[{"file": "leaf-set-9.json", "seq": 9, "editionId": E2,
                                            "serialNo": 2, "rule": "artworkContentHash"}]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "failed", reason="slot")],
    }


@case("X04", "x04-forged-opening-tag",
      "entry 9 carries a tag that is not its slot's opening tag; the entry hashes and links, and "
      "the slot's own evidence does not open it",
      brief=[8])
def x04():
    c = nine(E2, 2, rnd("a forged opening tag"))
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "failed", reason="opening-tag")],
        "notes": "The public scan finds nothing: a tag nobody can open is, to a stranger, a tag.",
    }


@case("X05", "x05-two-credentials-one-opens",
      "two evidence documents for entry 9: the slot's own, and one whose opening secret is another "
      "32 bytes",
      brief=[5, 8])
def x05():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    forged = EV9()
    forged["openingSecret"] = hx(rnd("an opening secret the roster never committed"))
    files["supply-evidence-9-forged.json"] = ev_bytes(forged)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
            ev_expect("supply-evidence-9-forged.json", 9, "failed", reason="slot-commitment"),
        ],
    }


# ---- repeated tags ----------------------------------------------------------------------


@case("X06", "x06-opening-tag-on-two-entries",
      "chain C, and an entry 30 that issues serial 2 again under entry 9's opening tag: two "
      "credentials for one serial and one generation, on two entries",
      brief=[5, 6])
def x06():
    c = base_chain()
    c.issue(E2, 2, "C", SUPPLY.open_tag(E2, 2, 1))                          # 30; 31 cover
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json", "leaf-set-30.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-30.json"] = ev_bytes(evidence(30, 2, E2, 2, 1, []))
    tag = hx(SUPPLY.open_tag(E2, 2, 1))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(repeats=[(tag, [9, 30])]),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "conflict", reason="opening-tag-repeated"),
            ev_expect("supply-evidence-30.json", 30, "conflict", reason="opening-tag-repeated"),
        ],
        "notes": "A stranger sees the repeat with no evidence at all (the same finding, from "
                 "entries.json alone).",
    }


@case("X07", "x07-a-superseded-generation-replayed",
      "chain C, and an entry 30 that reuses the opening tag of entry 3, whose generation entry 10 "
      "superseded",
      brief=[6])
def x07():
    c = base_chain()
    c.issue(E1, 3, "B", SUPPLY.open_tag(E1, 3, 1))                          # 30; 31 cover
    files = std_files(c, keep={"commitment-2.json", "leaf-set-3.json", "leaf-set-30.json", "leaf-set-15.json"})
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-30.json"] = ev_bytes(evidence(30, 2, E1, 3, 1, []))
    files["supply-evidence-15.json"] = ev_bytes(EV15())
    tag = hx(SUPPLY.open_tag(E1, 3, 1))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(repeats=[(tag, [3, 30])]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "conflict", reason="opening-tag-repeated"),
            ev_expect("supply-evidence-30.json", 30, "failed", reason="superseded-before-issue"),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=3),
        ],
        "notes": "Entry 30 is refused before the repeat is asked about: its own generation was "
                 "superseded at entry 10, before it. Generation 3's evidence reveals no earlier "
                 "opening tag, so the repeat does not reach it.",
    }


@case("X08", "x08-two-supersessions-one-closing-tag",
      "chain C, then a second supersession under the closing tag entry 10 carries, committing a "
      "different generation 2, and an issuance under it: a competing extension",
      brief=[7, 17])
def x08():
    c = base_chain()
    alt = Supply(ROSTER_A, ns="competing ")
    c.cover_issue(43, companion=(SUPPLY.closing_tag(E1, 3, 1), alt.generation(E1, 3, 2)))   # 30; 31
    c.issue(E1, 3, "B", alt.open_tag(E1, 3, 2))                                             # 32; 33 cover
    files = std_files(c, drop={"leaf-set-17.json"})
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-5.json"] = ev_bytes(EV5())
    files["supply-evidence-11.json"] = ev_bytes(EV11())
    files["supply-evidence-15.json"] = ev_bytes(EV15())
    competing = {
        "closingTag": hx(alt.closing_tag(E1, 3, 2)),
        "issuanceSeq": 32,
        "openingSecret": hx(alt.opening_secret(E1, 3, 2)),
        "predecessors": [{"openingCommitment": hx(SUPPLY.open_commit(E1, 3, 1)), "supersessionSeq": 31}],
        "rosterSeq": 2,
        "slotAuditPath": [hx(h) for h in SUPPLY.audit_path(E1, 3)],
        "supplyEvidenceFormatVersion": 1,
    }
    files["supply-evidence-32.json"] = ev_bytes(competing)
    tag = hx(SUPPLY.closing_tag(E1, 3, 1))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(repeats=[(tag, [10, 31])]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "conflict", reason="closing-tag-repeated"),
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E2, serialNo=1, generation=1),
            ev_expect("supply-evidence-11.json", 11, "conflict", reason="closing-tag-repeated"),
            ev_expect("supply-evidence-15.json", 15, "conflict", reason="closing-tag-repeated"),
            ev_expect("supply-evidence-32.json", 32, "conflict", reason="closing-tag-repeated"),
        ],
        "notes": "Both branches open the roster's commitment, so neither is preferred: every "
                 "credential whose path crosses the repeated tag is in conflict, and a card of "
                 "another slot is untouched. Each of the two supersessions is a carrier's "
                 "companion: rule 5 is kept, and it is rule 3 that finds them.",
    }


@case("X09", "x09-one-tag-as-an-opening-and-a-closing",
      "chain C, then a supersession whose supplyTag is entry 9's opening tag: one value in both "
      "typed places",
      brief=[6, 7])
def x09():
    c = base_chain()
    c.cover_issue(43, companion=(SUPPLY.open_tag(E2, 2, 1), rnd("a commitment nobody opens")))   # 30; 31
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    tag = hx(SUPPLY.open_tag(E2, 2, 1))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(repeats=[(tag, [9, 31])]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "conflict", reason="opening-tag-repeated")],
    }


# ---- the predecessor transition -----------------------------------------------------------


def short(*steps):
    c = Chain()
    c.genesis()
    c.roster()
    for step in steps:
        step(c)
    return c


def issue_g1(companion=COVER):
    return lambda c: c.issue(E1, 3, "A", SUPPLY.open_tag(E1, 3, 1), companion=companion)


def issue_g2(companion=COVER):
    return lambda c: c.issue(E1, 3, "C", SUPPLY.open_tag(E1, 3, 2), companion=companion)


@case("X10", "x10-reissued-with-no-supersession",
      "generation 2 of a serial issued with no supersession of generation 1 in the log; its "
      "evidence names no predecessor",
      brief=[10, 12])
def x10():
    c = short(issue_g1(), issue_g2())                                   # 3, 4 cover, 5, 6 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 3, 2, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=3, generation=1),
            ev_expect("supply-evidence-5.json", 5, "failed", reason="slot-commitment"),
        ],
        "notes": "No predecessor means generation 1, and generation 2's secrets do not open the "
                 "roster's commitment. The earlier issuance stands, not superseded. The two "
                 "companions are covers, and a cover supersedes nothing.",
    }


@case("X11", "x11-a-supersession-that-is-not-the-slots",
      "generation 2 issued after a supersession whose supplyTag is not the closing tag the slot "
      "committed, though it commits the slot's generation 2: a forged extension",
      brief=[10, 12, 17])
def x11():
    c = short(issue_g1(companion=(rnd("not the committed closing tag"), SUPPLY.generation(E1, 3, 2))),
              issue_g2())                                               # 3, 4 forged, 5, 6 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 3, 2, [4]))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=3, generation=1),
            ev_expect("supply-evidence-5.json", 5, "failed", reason="slot-commitment"),
        ],
    }


@case("X12", "x12-closing-tag-on-an-issuance",
      "the slot's closing tag appears in the log - as the supplyTag of a card_issuance, not of a "
      "supersession - and generation 2's evidence names that entry as its predecessor",
      brief=[10])
def x12():
    c = short(issue_g1(),                                               # 3, 4 cover
              lambda c: c.issue(E0, 7, "B", SUPPLY.closing_tag(E1, 3, 1)),   # 5, 6 cover
              issue_g2())                                               # 7, 8 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-7.json"] = ev_bytes(evidence(7, 2, E1, 3, 2, [5]))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=3, generation=1),
            ev_expect("supply-evidence-7.json", 7, "failed", reason="predecessor-entry"),
        ],
        "notes": "The value is in the log once, in the wrong typed place: it supersedes nothing, "
                 "and it is no repeat.",
    }


@case("X13", "x13-closing-tag-in-the-commitment-slot",
      "the slot's closing tag appears as a supersession's merkleRoot, under another supplyTag",
      brief=[10])
def x13():
    c = short(issue_g1(companion=(rnd("some other tag"), SUPPLY.closing_tag(E1, 3, 1))),
              issue_g2())                                               # 3, 4, 5, 6 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 3, 2, [4]))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E1, serialNo=3, generation=1),
            ev_expect("supply-evidence-5.json", 5, "failed", reason="slot-commitment"),
        ],
    }


@case("X14", "x14-supersession-after-the-issuance",
      "generation 2 issued at entry 5 and its predecessor's supersession written at entry 6, as "
      "that issuance's own companion",
      brief=[11])
def x14():
    c = short(issue_g1(), issue_g2(companion=SUPPLY.supersession(E1, 3, 1)))   # 3, 4 cover, 5, 6
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 3, 2, [6]))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=3, generation=1,
                      supersededAtSeq=6),
            ev_expect("supply-evidence-5.json", 5, "failed", reason="order"),
        ],
        "notes": "Every commitment opens. The order does not hold, and no later head repairs it: "
                 "entry 5 was written while generation 1 stood. This is also what a supersession "
                 "written with the issuance that takes its unit looks like to that unit's holder: "
                 "the companion rule is kept, and the evidence does not verify.",
    }


@case("X15", "x15-predecessors-out-of-order",
      "chain C's generation 3, its two predecessors listed newest first",
      brief=[11])
def x15():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-15.json"})
    doc = EV15()
    doc["predecessors"] = list(reversed(doc["predecessors"]))
    files["supply-evidence-15.json"] = ev_bytes(doc)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-15.json", 15, "failed", reason="order")],
    }


@case("X16", "x16-a-generation-skipped",
      "chain C's generation 3 presented with one predecessor - entry 10 - as though it were generation 2",
      brief=[13])
def x16():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-15.json"})
    doc = EV15()
    doc["predecessors"] = doc["predecessors"][:1]
    files["supply-evidence-15.json"] = ev_bytes(doc)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-15.json", 15, "failed", reason="predecessor-commitment")],
        "notes": "Entry 10 committed generation 2. Generation 3's secrets hashed with the number 2 "
                 "are not that commitment.",
    }


@case("X17", "x17-superseded-before-it-was-issued",
      "a slot's generation 1 superseded at entry 4 and issued at entry 5",
      brief=[11])
def x17():
    c = short(lambda c: c.cover_issue(7, companion=SUPPLY.supersession(E2, 2, 1)),   # 3, 4
              lambda c: c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1)))               # 5, 6 cover
    files = std_files(c)
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E2, 2, 1, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-5.json", 5, "failed", reason="superseded-before-issue")],
    }


@case("X18", "x18-evidence-moved-to-a-pack-sibling",
      "entry 5's evidence presented for entry 3, the card issued beside it",
      brief=[20])
def x18():
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-3.json", "leaf-set-5.json"})
    doc = EV5()
    doc["issuanceSeq"] = 3
    files["supply-evidence-moved.json"] = ev_bytes(doc)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-moved.json", 3, "failed", reason="slot-commitment")],
    }


@case("X19", "x19-issued-before-its-roster",
      "a card of a rostered edition issued at entry 2, and the roster written at entry 3",
      brief=[10])
def x19():
    c = Chain()
    c.genesis()
    c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1), companion=None)
    c.roster()
    files = std_files(c)
    files["supply-evidence-2.json"] = ev_bytes(evidence(2, 3, E2, 2, 1, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 3, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [ev_expect("supply-evidence-2.json", 2, "failed", reason="order")],
        "notes": "A roster commits nothing that was written before it. Entry 2 is before the "
                 "run's first roster, so it is not a carrier and rule 5 asks no companion of it.",
    }


# ---- rosters ------------------------------------------------------------------------------


@case("X20", "x20-an-edition-in-two-rosters",
      "chain C, then a second roster at entry 30 naming one of the two editions again",
      brief=[5])
def x20():
    c = base_chain()
    second = Supply([(E2, 2)], ns="second roster ")
    c.roster(supply=second)
    files = std_files(c, drop={"leaf-set-17.json"})
    for n, ev in ((5, EV5), (9, EV9), (15, EV15)):
        files["supply-evidence-%d.json" % n] = ev_bytes(ev())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(twice=[(E2, [2, 30])]),
        "evidence": [
            ev_expect("supply-evidence-5.json", 5, "conflict", reason="edition-rostered-twice"),
            ev_expect("supply-evidence-9.json", 9, "conflict", reason="edition-rostered-twice"),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=3),
        ],
        "notes": "One finding: the edition. Its metadata hash and its card are stated twice too, "
                 "for the one editionId, and that is not a second finding.",
    }


@case("X20b", "x20b-one-metadata-hash-in-two-rosters",
      "chain C, then a second roster at entry 30 naming another editionId under the metadata hash "
      "one of the two editions already has: the same card, byte for byte, rostered twice under two ids",
      brief=[5], r1="B1")
def x20b():
    c = base_chain()
    second = Supply([(E7, 2)], ns="twin roster ")
    c.roster(supply=second)
    files = std_files(c, drop={"leaf-set-17.json"})
    for n, ev in ((5, EV5), (9, EV9), (15, EV15)):
        files["supply-evidence-%d.json" % n] = ev_bytes(ev())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(twins=[(EDITIONS[E2]["metadataContentHash"], [2, 30])],
                           cards=[(SERIES, "VEC-E2", [2, 30])]),
        "evidence": [
            ev_expect("supply-evidence-5.json", 5, "conflict", reason="edition-rostered-twice"),
            ev_expect("supply-evidence-9.json", 9, "conflict", reason="edition-rostered-twice"),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=3),
        ],
        "notes": "No editionId repeats. One metadata object under two ids is one card with two sets "
                 "of slots, and the second row, saying what that object says, names the same card: "
                 "two findings of rule 2, the object's and the card's. Question 10 reaches the "
                 "object's first.",
    }


@case("X20c", "x20c-one-metadata-hash-twice-in-one-roster",
      "one roster document naming two editionIds under one metadata hash",
      brief=[4], r1="B1")
def x20c():
    c = Chain()
    c.genesis()
    twin = Supply([(E2, 2), (E7, 2)], ns="twin in one ")
    c.roster(supply=twin)
    c.issue(E2, 2, "B", twin.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, [], supply=twin))
    return files, roster_malformed(c)


def roster_malformed(c):
    """A run of genesis, one roster whose document is refused, one issuance and its companion."""
    return {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "malformed"}],
        "supplyScan": scan(complete=False, why="the roster at entry 2 has no bound document"),
        "evidence": [ev_expect("supply-evidence-3.json", 3, "incomplete",
                               because="the roster's own finding is the one that counts")],
    }


@case("X20d", "x20d-one-card-under-two-metadata-objects",
      "chain C, then a second roster at entry 30 naming another editionId for E2's series and card "
      "code under a metadata object that differs by one empty flavorText: every hash differs, and "
      "the card is the same",
      r1="B1")
def x20d():
    c = base_chain()
    second = Supply([(E8, 2)], ns="one card, other bytes ")
    c.roster(supply=second)                                                 # 30
    c.issue(E8, 1, "C", second.open_tag(E8, 1, 1))                          # 31; 32 cover
    files = std_files(c, drop={"leaf-set-17.json"})
    for n, ev in ((5, EV5), (9, EV9), (15, EV15)):
        files["supply-evidence-%d.json" % n] = ev_bytes(ev())
    files["supply-evidence-31.json"] = ev_bytes(evidence(31, 30, E8, 1, 1, [], supply=second))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(cards=[(SERIES, "VEC-E2", [2, 30])]),
        "evidence": [
            ev_expect("supply-evidence-5.json", 5, "conflict", reason="card-rostered-twice"),
            ev_expect("supply-evidence-9.json", 9, "conflict", reason="card-rostered-twice"),
            ev_expect("supply-evidence-15.json", 15, "not_superseded", editionId=E1, serialNo=3, generation=3),
            ev_expect("supply-evidence-31.json", 31, "conflict", reason="card-rostered-twice"),
        ],
        "notes": "The independent review's counterexample to the first draft, which held a "
                 "metadata hash to one editionId and nothing else: no editionId repeats, no "
                 "metadata hash repeats, no tag repeats, every commitment opens, and one card "
                 "would have had its cap twice. The roster row names the card, and a card is "
                 "rostered under one editionId.",
    }


@case("X20e", "x20e-one-card-under-another-cap",
      "chain C, then a second roster at entry 30 naming another editionId for E2's series and card "
      "code under a metadata object that states a cap of 1",
      r1="B1")
def x20e():
    c = base_chain()
    second = Supply([(E4, 1)], ns="one card, another cap ")
    c.roster(supply=second)                                                 # 30
    files = std_files(c, drop={"leaf-set-17.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(cards=[(SERIES, "VEC-E2", [2, 30])]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "conflict", reason="card-rostered-twice")],
    }


@case("X20f", "x20f-one-metadata-hash-and-a-row-that-names-another-card",
      "X20b's twin, its row stating a card code its metadata object does not: the card rule finds "
      "nothing, and the metadata hash is still under two editionIds",
      r1="B1")
def x20f():
    c = base_chain()
    second = Supply([(E7, 2)], ns="twin roster ", identity={E7: (SERIES, "VEC-E7")})
    c.roster(supply=second)
    files = std_files(c, drop={"leaf-set-17.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "bound"}],
        "supplyScan": scan(twins=[(EDITIONS[E2]["metadataContentHash"], [2, 30])]),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "conflict", reason="edition-rostered-twice")],
        "notes": "Why the metadata rule stays beside the card rule: a stranger cannot open a "
                 "metadata hash, so a row may misname its card, and one object under two "
                 "editionIds is then found by its hash alone.",
    }


@case("X20g", "x20g-one-card-twice-in-one-roster",
      "one roster document naming two editionIds for one series and card code, under two metadata hashes",
      r1="B1")
def x20g():
    c = Chain()
    c.genesis()
    both = Supply([(E2, 2), (E8, 2)], ns="one card twice in one ")
    c.roster(supply=both)
    c.issue(E2, 2, "B", both.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, [], supply=both))
    return files, roster_malformed(c)


@case("X20h", "x20h-card-code-in-lower-case",
      "a roster row whose cardCode is vec-e2: a spelling outside the row's alphabet, which has one "
      "spelling of a card",
      r1="B1")
def x20h():
    c = Chain()
    c.genesis()
    spelt = Supply(ROSTER_A, identity={E2: (SERIES, "vec-e2")})
    c.roster(supply=spelt)
    c.issue(E2, 2, "B", spelt.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, [], supply=spelt))
    return files, roster_malformed(c)


@case("X20i", "x20i-series-slug-with-a-capital-and-a-space",
      "a roster row whose seriesSlug is 'Vector Series'",
      r1="B1")
def x20i():
    c = Chain()
    c.genesis()
    spelt = Supply(ROSTER_A, identity={E2: ("Vector Series", "VEC-E2")})
    c.roster(supply=spelt)
    c.issue(E2, 2, "B", spelt.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, [], supply=spelt))
    return files, roster_malformed(c)


@case("X20j", "x20j-a-row-that-names-a-card-its-metadata-does-not",
      "a roster row stating card code VEC-E3 for an edition whose metadata object states VEC-E2; "
      "the holder supplies the object",
      r1="B1")
def x20j():
    c = Chain()
    c.genesis()
    misnamed = Supply(ROSTER_A, identity={E2: (SERIES, "VEC-E3")})
    c.roster(supply=misnamed)                                               # 2
    c.issue(E2, 2, "B", misnamed.open_tag(E2, 2, 1))                        # 3; 4 cover
    c.issue(E1, 1, "A", misnamed.open_tag(E1, 1, 1))                        # 5; 6 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, [], supply=misnamed))
    files["supply-evidence-5.json"] = ev_bytes(evidence(5, 2, E1, 1, 1, [], supply=misnamed))
    files["metadata-3.json"] = scj(METADATA[E2])
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "conflict", reason="roster-record",
                      rosterRecord="differs", differs=["cardCode"]),
            ev_expect("supply-evidence-5.json", 5, "not_superseded", editionId=E1, serialNo=1, generation=1,
                      rosterRecord="not compared"),
        ],
        "metadataObjects": [{"file": "metadata-3.json", "forIssuanceSeq": 3}],
        "notes": "The public scan finds nothing: a stranger cannot open a metadata hash. The "
                 "holder can, and the object that opens the row's hash names another card than "
                 "the row does - integrity, the roster's. Entry 5's card is another row's.",
    }


@case("X21", "x21-roster-slot-count-not-the-sum",
      "the committed roster document states slotCount 6 over caps of 3 and 2",
      brief=[4])
def x21():
    c = Chain()
    c.genesis()
    c.roster(doc=SUPPLY.document(slot_count=6))
    c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, []))
    return files, roster_malformed(c)


@case("X22", "x22-roster-editions-out-of-order",
      "the committed roster document lists its two editions in descending order",
      brief=[4])
def x22():
    c = Chain()
    c.genesis()
    c.roster(doc=SUPPLY.document(editions=list(reversed(ROSTER_A))))
    c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1))
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, []))
    return files, roster_malformed(c)


@case("X23", "x23-roster-document-not-offered",
      "chain C with no roster document: the public scan cannot say an edition is rostered once, and "
      "no evidence can be held to a slot",
      brief=[19])
def x23():
    c = base_chain()
    files = std_files(c, keep={"leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "INCOMPLETE",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "unavailable"}],
        "supplyScan": scan(complete=False, why="the roster at entry 2 has no bound document"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "unavailable")],
    }


@case("X24", "x24-roster-document-restated",
      "the document offered for the roster states a cap of 3 where the committed one states 2",
      brief=[4])
def x24():
    c = base_chain()
    files = std_files(c, keep={"leaf-set-9.json"})
    files["commitment-2.json"] = Supply([(E1, 3), (E2, 3)]).document()
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "failed"}],
        "supplyScan": scan(complete=False, why="the roster at entry 2 has no bound document"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "incomplete",
                               because="the roster's own finding is the one that counts")],
    }


@case("X25", "x25-another-rosters-document-not-offered",
      "chain C, then a second roster of another edition whose document is not offered",
      brief=[19])
def x25():
    c = base_chain()
    other = Supply([(E9, 4)], ns="other roster ")
    c.roster(supply=other)
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json", "leaf-set-3.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    return files, {
        "verdict": "INCOMPLETE",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 30, "document": "unavailable"}],
        "supplyScan": scan(complete=False, why="the roster at entry 30 has no bound document"),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "issued", editionId=E2, serialNo=2, generation=1),
            ev_expect("supply-evidence-3.json", 3, "issued", editionId=E1, serialNo=3, generation=1,
                      supersessionSeenAtSeq=10),
        ],
        "notes": "Entry 30's document might name either edition, or either card, again, so nothing "
                 "is said about uniqueness or about standing. The supersession at entry 10 was "
                 "seen, and is reported as a note.",
    }


@case("X25b", "x25b-a-repeat-seen-in-a-scan-that-is-not-complete",
      "X06's repeated opening tag, and a second roster whose document is not offered: the scan is "
      "not complete, and the repeat it did find still decides",
      brief=[6, 19])
def x25b():
    c = base_chain()
    c.issue(E2, 2, "C", SUPPLY.open_tag(E2, 2, 1))                      # 30; 31 cover
    c.roster(supply=Supply([(E9, 4)], ns="other roster "))              # 32
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json", "leaf-set-30.json", "leaf-set-5.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-30.json"] = ev_bytes(evidence(30, 2, E2, 2, 1, []))
    files["supply-evidence-5.json"] = ev_bytes(EV5())
    tag = hx(SUPPLY.open_tag(E2, 2, 1))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}, {"seq": 32, "document": "unavailable"}],
        "supplyScan": scan(complete=False, repeats=[(tag, [9, 30])],
                           why="the roster at entry 32 has no bound document"),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "conflict", reason="opening-tag-repeated"),
            ev_expect("supply-evidence-30.json", 30, "conflict", reason="opening-tag-repeated"),
            ev_expect("supply-evidence-5.json", 5, "issued", editionId=E2, serialNo=1, generation=1),
        ],
        "notes": "Question 10 is asked before question 11. Withholding one unrelated document "
                 "does not turn a conflict that was seen into an outcome with no channel; it does "
                 "leave a card with no repeat on its path at 'issued'.",
    }


# ---- the run ------------------------------------------------------------------------------


@case("X26", "x26-a-fragment",
      "chain C from entry 2: every entry the evidence names is here and the run is not a log from genesis",
      brief=[19])
def x26():
    c = base_chain()
    files = {"entries.json": c.entries_bytes(first=2)}
    files["commitment-2.json"] = c.files["commitment-2.json"]
    files["leaf-set-9.json"] = c.files["leaf-set-9.json"]
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "INCOMPLETE",
        "chain": {"integrity": 0, "capability": 0, "availability": 1,
                  "note": "a fragment: the run starts at seq 2 (section 6.4)"},
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "issued", editionId=E2, serialNo=2, generation=1)],
    }


@case("X27", "x27-an-element-this-document-cannot-read",
      "chain C, then an element at entry format 7",
      brief=[19])
def x27():
    c = base_chain()
    e = c._append("card_supersession", 7, hx(rnd("format 7 slot")), 0, supply_tag=rnd("format 7 tag"),
                  layout=6)
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "INCOMPLETE",
        "chain": {"integrity": 0, "capability": 1},
        "entries": [{"seq": e["seq"], "class": "unsupported format"}],
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "issued", editionId=E2, serialNo=2, generation=1)],
        "notes": "What entry 30 is cannot be read, so it cannot be ruled out as a supersession.",
    }


@case("X27b", "x27b-a-tag-on-an-entry-whose-hash-does-not-reproduce",
      "entry 10's supplyTag edited to entry 9's opening tag, its hash left as published: the entry "
      "does not reproduce, so it carries no tag and supersedes nothing",
      brief=[6, 19])
def x27b():
    c = base_chain()
    c.entries[9]["supplyTag"] = c.entries[8]["supplyTag"]
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json", "leaf-set-3.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    return files, {
        "verdict": "FAILED",
        "chain": {"integrity": 1, "capability": 0},
        "entries": [{"seq": 10, "class": "hash"}],
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "issued", editionId=E2, serialNo=2, generation=1),
            ev_expect("supply-evidence-3.json", 3, "issued", editionId=E1, serialNo=3, generation=1),
        ],
        "notes": "One edit, one finding: the entry's hash. An element that does not reproduce does "
                 "not count for the scan, so there is no repeat, and entry 9's evidence is not in "
                 "conflict on the strength of an entry nobody can stand behind.",
    }


# ---- the evidence document ------------------------------------------------------------------


def evidence_case(mutate, raw=None):
    c = base_chain()
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    if raw is not None:
        files["supply-evidence-9.json"] = raw
    else:
        doc = EV9()
        mutate(doc)
        files["supply-evidence-9.json"] = ev_bytes(doc)
    return c, files


def evidence_expect(c, outcome, verdict, **kw):
    return {
        "verdict": verdict,
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(),
        # A malformed document is not read, so it names no entry.
        "evidence": [ev_expect("supply-evidence-9.json", None if outcome == "malformed" else 9, outcome, **kw)],
    }


@case("X28a", "x28a-evidence-with-an-undefined-member",
      "entry 9's evidence with a member the document does not define", brief=[5])
def x28a():
    c, files = evidence_case(lambda d: d.update({"holder": "019b20b2-2c3d-7e4f-9051-62b3c4d5e6f7"}))
    return files, evidence_expect(c, "malformed", "FAILED")


@case("X28b", "x28b-evidence-secret-in-upper-case",
      "its openingSecret in upper-case hex", brief=[5])
def x28b():
    c, files = evidence_case(lambda d: d.update({"openingSecret": d["openingSecret"].upper()}))
    return files, evidence_expect(c, "malformed", "FAILED")


@case("X28c", "x28c-evidence-without-its-closing-tag",
      "its closingTag absent", brief=[5])
def x28c():
    c, files = evidence_case(lambda d: d.pop("closingTag"))
    return files, evidence_expect(c, "malformed", "FAILED")


@case("X28d", "x28d-evidence-format-version-2",
      "its supplyEvidenceFormatVersion 2, and a member version 1 does not define beside it", brief=[5])
def x28d():
    c, files = evidence_case(lambda d: d.update({"supplyEvidenceFormatVersion": 2, "epoch": 4}))
    return files, evidence_expect(c, "incomplete", "INCOMPLETE",
                                  because="capability: supply evidence format 2 is not implemented")


@case("X28e", "x28e-evidence-member-named-twice",
      "its closingTag named twice, the first value another slot's", brief=[5])
def x28e():
    good = ev_bytes(EV9())
    other = hx(SUPPLY.closing_tag(E2, 1, 1))
    raw = good.replace(b'{"closingTag":', b'{"closingTag":"' + other.encode("ascii") + b'","closingTag":', 1)
    c, files = evidence_case(None, raw=raw)
    return files, evidence_expect(c, "malformed", "FAILED")


@case("X28f", "x28f-evidence-path-element-short",
      "an element of its slotAuditPath 31 bytes long", brief=[5])
def x28f():
    def cut(d):
        d["slotAuditPath"][0] = d["slotAuditPath"][0][:62]
    c, files = evidence_case(cut)
    return files, evidence_expect(c, "malformed", "FAILED")


# ---- the entries ----------------------------------------------------------------------------


def entry_case(edit, seq, cls, integrity=0, capability=0, extra=None, verdict=None, ev_outcome=None,
               ev_because=None, layout=None, rehash=True):
    c = base_chain()
    edit(c.entries[seq - 1])
    if rehash:
        c.rehash(seq, layout)
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    expect = {
        "verdict": verdict or ("FAILED" if integrity else "INCOMPLETE"),
        "chain": {"integrity": integrity, "capability": capability},
        "entries": [{"seq": seq, "class": cls}],
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, ev_outcome or "issued",
                               **({"because": ev_because} if ev_because else
                                  {"editionId": E2, "serialNo": 2, "generation": 1}))],
    }
    expect.update(extra or {})
    return files, expect


@case("X29a", "x29a-issuance-without-supply-tag",
      "a format-6 card_issuance with no supplyTag member", brief=[10])
def x29a():
    return entry_case(lambda e: e.pop("supplyTag"), 11, "malformed", integrity=1, rehash=False)


@case("X29b", "x29b-supply-tag-in-upper-case",
      "a format-6 card_issuance whose supplyTag is upper-case hex", brief=[10])
def x29b():
    return entry_case(lambda e: e.update({"supplyTag": e["supplyTag"].upper()}), 11, "malformed",
                      integrity=1, rehash=False)


@case("X29c", "x29c-roster-with-a-tag",
      "the supply_roster carrying a supplyTag that is not 32 zero bytes, its hash recomputed", brief=[10])
def x29c():
    return entry_case(lambda e: e.update({"supplyTag": hx(rnd("a tag on a roster"))}), 2, "malformed",
                      integrity=1, ev_outcome="incomplete",
                      ev_because="the roster entry's own finding is the one that counts",
                      extra={"rosters": [{"seq": 2, "document": "not compared"}]})


@case("X29d", "x29d-supersession-counting-a-leaf",
      "a card_supersession with leafCount 1, its hash recomputed", brief=[10])
def x29d():
    return entry_case(lambda e: e.update({"leafCount": 1}), 10, "malformed", integrity=1)


@case("X29e", "x29e-format-6-restated-as-5",
      "the issuance at entry 11 restated as entry format 5, its hash left as published: a 1.22 "
      "member set, and a hash that is format 6's", brief=[10])
def x29e():
    def restate(e):
        e["formatVersion"] = 5
        del e["supplyTag"]
    return entry_case(restate, 11, "hash", integrity=1, rehash=False)


@case("X29f", "x29f-leaf-nonce-on-a-format-6-entry",
      "entry 9 served in the walk with its leafNonce (section 6.2m's prohibition, at format 6)", brief=[10])
def x29f():
    c = base_chain()
    c.entries[8]["leafNonce"] = c.leaves[9]["leafNonce"]
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": {"integrity": 1, "capability": 0},
        "entries": [{"seq": 9, "class": "malformed"}],
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [ev_expect("supply-evidence-9.json", 9, "incomplete",
                               because="the issuance entry's own finding is the one that counts")],
    }


@case("X29g", "x29g-roster-at-format-5",
      "a supply_roster at entry format 5, where the type is not registered", brief=[10])
def x29g():
    c = Chain()
    c.genesis()
    c.roster(fmt=5)
    files = std_files(c, keep=set())
    return files, {
        "verdict": "INCOMPLETE",
        "chain": {"integrity": 0, "capability": 1},
        "entries": [{"seq": 2, "class": "unsupported type"}],
        "head": headn(c),
        "rosters": [],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [],
        "notes": "Hashed here under format 5's layout with byte 8, so that an implementation "
                 "that wrongly reads it finds a hash that reproduces. A verifier does not hash it "
                 "at all.",
    }


@case("X29h", "x29h-daily-root-at-format-6",
      "a daily_root at entry format 6: registered there, and implemented by nothing", brief=[10])
def x29h():
    c = base_chain(16)
    c._append("daily_root", 6, hx(sha(b"")), 0, supply_tag=b"\x00" * 32)
    files = std_files(c, keep={"commitment-2.json"})
    return files, {
        "verdict": "INCOMPLETE",
        "chain": {"integrity": 0, "capability": 1},
        "entries": [{"seq": 17, "class": "unsupported type"}],
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(complete=False, why="the run is not whole"),
        "evidence": [],
    }


@case("X29i", "x29i-supersession-without-draw-open-seq",
      "a card_supersession published without drawOpenSeq", brief=[10])
def x29i():
    return entry_case(lambda e: e.pop("drawOpenSeq"), 10, "malformed", integrity=1, rehash=False)


# ---- outside the roster ---------------------------------------------------------------------


@case("X30", "x30-a-rostered-card-at-format-5",
      "after the roster, a card of a rostered edition issued at entry format 5, which carries no "
      "supply tag", brief=[10])
def x30():
    c = Chain()
    c.genesis()
    c.roster()
    c.issue(E2, 2, "B", None, fmt=5)
    files = std_files(c)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(range_findings=[{"file": "leaf-set-3.json", "seq": 3, "editionId": E2,
                                            "serialNo": 2, "rule": "format"}]),
        "evidence": [],
        "notes": "A card_issuance below format 6 is not a carrier: rule 5 asks no companion of it.",
    }


@case("X30b", "x30b-a-format-5-issuance-is-no-carrier",
      "after the roster, an open-edition card issued at entry format 5 and a card_supersession after "
      "it; then another at format 5, and a format-6 issuance with its companion",
      r1="R2-2")
def x30b():
    c = Chain()
    c.genesis()                                                                      # 1
    c.roster()                                                                       # 2
    c.issue(E0, 81, "B", None, fmt=5)                                                # 3 format 5
    c.supersede(rnd("cover supersession tag, entry 4"), rnd("cover supersession commitment, entry 4"),
                at=c.entries[-1]["publishedAt"])                                     # 4
    c.issue(E0, 82, "B", None, fmt=5)                                                # 5 format 5
    c.cover_issue(83)                                                                # 6; 7 cover
    files = std_files(c)
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(4, "supersession-not-a-companion")]),
        "evidence": [],
        "notes": "A card_issuance below format 6 is not a carrier, whether or not it is the last "
                 "element of the run: entry 4 stands after no carrier, and entry 5 owes no "
                 "companion. A checker that took entry 3 for a carrier would find nothing at 4 "
                 "and a carrier without its companion at 5. Both format-5 issuances break the "
                 "publisher's obligation to issue at format 6 after a roster - a note, never "
                 "integrity (section 6.2t) - and name an open edition, so rule 4 finds nothing.",
    }


@case("X31", "x31-a-listing-above-the-cap",
      "chain C with a listing that holds serial 3 of the edition whose cap is 2", brief=[3])
def x31():
    c = base_chain(16)
    c.listing([(E1, 3, "D"), (E2, 1, "A"), (E2, 2, "B"), (E2, 3, "C")])      # 17; 18-29 covers
    files = std_files(c, keep={"commitment-2.json", "leaf-set-17.json"})
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(range_findings=[{"file": "leaf-set-17.json", "seq": 17, "editionId": E2,
                                            "serialNo": 3, "rule": "serial"}]),
        "evidence": [],
        "notes": "A stranger's finding: the listing's leaf set is public, and its root and its "
                 "entry both verify.",
    }


# ---- where a supersession may stand (review finding B2) --------------------------------------


@case("X32", "x32-a-release-written-as-three-supersessions-of-its-own",
      "G08's unwound pack, its three supersessions written together when the units were released, "
      "as entries of their own: the walk shows a burst of three, which is how many numbered cards "
      "a pack nobody was shown had held",
      r1="B2")
def x32():
    c = Chain()
    c.genesis()                                                                      # 1
    c.roster()                                                                       # 2
    c.issue(E1, 1, "A", SUPPLY.open_tag(E1, 1, 1), issued_at=T0 + 2998)              # 3  P1; 4 cover
    c.issue(E1, 2, "A", SUPPLY.open_tag(E1, 2, 1), issued_at=T0 + 2998)              # 5  P1; 6 cover
    c.issue(E2, 1, "A", SUPPLY.open_tag(E2, 1, 1), issued_at=T0 + 2998)              # 7  P1; 8 cover
    c.supersede(*SUPPLY.supersession(E1, 1, 1))                                      # 9   the release,
    c.supersede(*SUPPLY.supersession(E1, 2, 1))                                      # 10  written as
    c.supersede(*SUPPLY.supersession(E2, 1, 1))                                      # 11  three entries
    c.issue(E1, 1, "C", SUPPLY.open_tag(E1, 1, 2))                                   # 12 generation 2; 13 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E1, 1, 1, []))
    files["supply-evidence-12.json"] = ev_bytes(evidence(12, 2, E1, 1, 2, [9]))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(9, "supersession-not-a-companion"),
                                       (10, "supersession-not-a-companion"),
                                       (11, "supersession-not-a-companion")]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=1, generation=1,
                      supersededAtSeq=9),
            ev_expect("supply-evidence-12.json", 12, "not_superseded", editionId=E1, serialNo=1, generation=2),
        ],
        "notes": "How the first draft of this revision told a publisher to write a release, and "
                 "the independent review's second finding. The supply arithmetic is G08's and "
                 "holds: an entry out of place still supersedes, and no evidence outcome moves. "
                 "What is broken is rule 5, and it is integrity - three findings, one for each "
                 "card_supersession that is no carrier's companion - because the count and the "
                 "moment of those three entries are the publication.",
    }


@case("X33", "x33-a-carrier-with-no-companion",
      "a format-6 card_issuance followed by another issuance: a carrier whose companion was not written",
      r1="B2")
def x33():
    c = Chain()
    c.genesis()                                                                      # 1
    c.roster()                                                                       # 2
    c.issue(E2, 2, "B", SUPPLY.open_tag(E2, 2, 1), companion=None)                   # 3, and no companion
    c.cover_issue(7, holder="A")                                                     # 4; 5 cover
    files = std_files(c)
    files["supply-evidence-3.json"] = ev_bytes(evidence(3, 2, E2, 2, 1, []))
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(3, "carrier-without-companion", {"companions": 0})]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
        "notes": "A log in which companions are written only when there is something to "
                 "supersede shows, by each one, that something was.",
    }


# ---- every companion by one rule (second review, R2-2) --------------------------------------


@case("X33b", "x33b-a-listing-with-eleven-companions",
      "chain C's listing written with eleven companions, then a card issued: a whole-ledger carrier "
      "one companion short",
      r1="R2-1")
def x33b():
    c = base_chain(16)
    c.listing([(E1, 3, "D"), (E2, 1, "A"), (E2, 2, "B")], companions=[COVER] * 11)  # 17; 18-28 covers
    c.cover_issue(44)                                                                # 29; 30 cover
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(17, "carrier-without-companion", {"companions": 11})]),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
        "notes": "A whole-ledger entry carries twelve. One short is a block whose size would vary "
                 "with what was waiting.",
    }


@case("X34", "x34-a-supersession-stamped-after-its-carrier",
      "chain C with entry 10 - a real supersession - stamped one millisecond after its carrier, its "
      "hash recomputed: the moment it was written, not its carrier's",
      r1="R2-2")
def x34():
    c = base_chain()
    c.entries[9]["publishedAt"] += 1
    c.rehash(10)
    files = std_files(c, keep={"commitment-2.json", "leaf-set-3.json", "leaf-set-9.json"})
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(10, "companion-published-at")]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=3, generation=1,
                      supersededAtSeq=10),
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
        "notes": "The independent review's counterexample: a publisher that stamps a supersession "
                 "with a moment of its own and a cover with its carrier's says which companions "
                 "are real. Later than the carrier, as here, is rule 5's finding; earlier would be "
                 "section 6.4's, and the run would not be whole. The supersession still supersedes.",
    }


@case("X35", "x35-a-supersession-with-a-sixteen-byte-salt",
      "chain C with entry 14 - a real supersession - salted with 16 bytes, its hash recomputed: "
      "lawful on any other entry, and a companion's is 32",
      r1="R2-2")
def x35():
    c = base_chain()
    c.entries[13]["salt"] = hx(rnd("a sixteen-byte salt")[:16])
    c.rehash(14)
    files = std_files(c, keep={"commitment-2.json", "leaf-set-11.json"})
    files["supply-evidence-11.json"] = ev_bytes(EV11())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(14, "companion-salt")]),
        "evidence": [
            ev_expect("supply-evidence-11.json", 11, "superseded", editionId=E1, serialNo=3, generation=2,
                      supersededAtSeq=14),
        ],
        "notes": "Section 6.2r's table allows any entry a salt of 16 bytes or more; the envelope "
                 "holds every companion to 32, so that a salt's length cannot tell a supersession "
                 "from a cover.",
    }


@case("X36", "x36-a-second-supersession-after-an-issuance",
      "chain C through entry 10, then a card_supersession stamped with entry 9's moment: an "
      "issuance carries one companion, and this is a second",
      r1="R2-2")
def x36():
    c = base_chain(10)
    c.supersede(rnd("cover supersession tag, entry 11"), rnd("cover supersession commitment, entry 11"),
                at=c.entries[8]["publishedAt"])                                      # 11
    files = std_files(c, keep={"commitment-2.json", "leaf-set-3.json"})
    files["supply-evidence-3.json"] = ev_bytes(EV3())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(11, "supersession-not-a-companion")]),
        "evidence": [
            ev_expect("supply-evidence-3.json", 3, "superseded", editionId=E1, serialNo=3, generation=1,
                      supersededAtSeq=10),
        ],
        "notes": "One companion after an issuance, twelve after a whole-ledger entry, and no more: "
                 "a second after an issuance is a supersession that would not otherwise exist.",
    }


@case("X37", "x37-a-cover-that-says-it-is-one",
      "chain C with entry 4, a cover, served with a member the format does not define - kind, "
      "whose value is cover - its hash unchanged, since the member is not hashed",
      r1="R2-2")
def x37():
    c = base_chain()
    c.entries[3]["kind"] = "cover"
    files = std_files(c, keep={"commitment-2.json", "leaf-set-9.json"})
    files["supply-evidence-9.json"] = ev_bytes(EV9())
    return files, {
        "verdict": "FAILED",
        "chain": clean_chain(),
        "head": headn(c),
        "rosters": [{"seq": 2, "document": "bound"}],
        "supplyScan": scan(companions=[(4, "companion-member", {"member": "kind"})]),
        "evidence": [
            ev_expect("supply-evidence-9.json", 9, "not_superseded", editionId=E2, serialNo=2, generation=1),
        ],
        "notes": "Section 6.1 reads no member a format does not define, and refuses none: the entry "
                 "reproduces. On a companion such a member is the one channel the two 32-byte "
                 "values were built to close, and rule 5 finds it.",
    }


# ------------------------------------------------------------------------ positive controls


def controls():
    """Reproduce values earlier revisions printed, before any new value is trusted."""
    done = []

    def want(name, got, expected):
        if got != expected:
            raise SystemExit("positive control failed: %s\n  got      %s\n  expected %s" % (name, got, expected))
        done.append({"name": name, "value": expected})

    # 1. Section 13.9's zero-leaf format-3 entry.
    c = Chain()
    want("section 13.9 entry hash (format 3, zero leaves)", c.genesis()["entryHash"],
         "d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34")

    # 2. Section 13.24: a format-5 card_issuance - commitment, leaf-format-4 leaf hash, entry hash.
    base = os.path.join(FIXTURES, "spec-1.19", "l02-holder-evidence")
    with open(os.path.join(base, "leaf-set-2.json"), "rb") as fh:
        leaf_set = json.loads(fh.read())
    with open(os.path.join(base, "entries-1.json"), "rb") as fh:
        page = json.loads(fh.read())
    leaf = leaf_set["leaves"][0]
    want("section 13.24 holder commitment (v2)",
         hx(holder_commitment("019a10a1-1b2c-7d3e-8f40-51a2b3c4d5e6", leaf["editionId"], leaf["serialNo"],
                              unhex(leaf_set["salt"]))),
         leaf["holderCommitment"])
    want("section 13.24 leaf hash (leaf format 4)", hx(leaf_hash(encode_leaf(leaf, 4))), leaf_set["merkleRoot"])
    e2 = page["entries"][1]
    want("section 13.24 entry hash (format 5 card_issuance)", hx(entry_hash(e2)), e2["entryHash"])

    # 3. Section 13.24: a format-5 daily_root with tier lines, and its five-leaf root at leaf format 5.
    base = os.path.join(FIXTURES, "spec-1.19", "l01-listing-valid")
    with open(os.path.join(base, "entries-2.json"), "rb") as fh:
        page2 = json.loads(fh.read())
    e9 = [e for e in page2["entries"] if e["seq"] == 9][0]
    want("section 13.24 entry hash (format 5 daily_root, two tier lines)", hx(entry_hash(e9)), e9["entryHash"])
    with open(os.path.join(base, "leaf-set-9.json"), "rb") as fh:
        ls9 = json.loads(fh.read())
    hashes = [leaf_hash(encode_leaf(leaf, 5)) for leaf in ls9["leaves"]]
    want("section 13.24 listing root (five leaves, leaf format 5)", hx(merkle_root(hashes)), e9["merkleRoot"])

    # 4. Section 5.2 against section 5.3, for every index of every size to 9.
    for n in range(1, 10):
        hs = [leaf_hash(u32(i)) for i in range(n)]
        root = merkle_root(hs)
        for i in range(n):
            path = inclusion_proof(i, hs)
            if not verify_inclusion(hs[i], i, n, path, root):
                raise SystemExit("positive control failed: audit path %d of %d" % (i, n))
            if n > 1 and verify_inclusion(hs[i], (i + 1) % n, n, path, root) and hs[i] != hs[(i + 1) % n]:
                raise SystemExit("positive control failed: path %d of %d verifies at another index" % (i, n))
    done.append({"name": "sections 5.2 and 5.3 agree for every index of every tree size from 1 to 9",
                 "value": "held"})
    return done


# --------------------------------------------------------------------------- hash vectors


def hash_vectors():
    c = base_chain()
    seg = lambda pairs: [[name, hx(b)] for name, b in pairs]
    out = {}
    secret = SUPPLY.opening_secret(E2, 2, 1)
    out["openingTag"] = {
        "slot": {"editionId": E2, "serialNo": 2, "generation": 1},
        "openingSecret": hx(secret),
        "segments": seg([('utf8("scorch:supply:open-tag:v1")', TAG_OPEN), ("openingSecret", secret)]),
        "bytes": len(TAG_OPEN) + 32,
        "openingTag": hx(opening_tag(secret)),
    }
    out["openingCommitment"] = {
        "segments": seg([('utf8("scorch:supply:open-commit:v1")', TAG_OPEN_COMMIT), ("openingSecret", secret)]),
        "bytes": len(TAG_OPEN_COMMIT) + 32,
        "openingCommitment": hx(opening_commitment(secret)),
    }
    gs = generation_segments(E2, 2, 1, SUPPLY.open_commit(E2, 2, 1), SUPPLY.closing_tag(E2, 2, 1))
    out["generationCommitment"] = {
        "slot": {"editionId": E2, "serialNo": 2, "generation": 1},
        "segments": seg(gs),
        "bytes": sum(len(b) for _, b in gs),
        "generationCommitment": hx(SUPPLY.generation(E2, 2, 1)),
    }
    out["slotTree"] = {
        "slotCount": 5,
        "slots": [
            {
                "index": SUPPLY.slot_index(e, s),
                "editionId": e,
                "serialNo": s,
                "generationCommitment": hx(SUPPLY.generation(e, s, 1)),
                "slotLeafHash": hx(leaf_hash(SUPPLY.generation(e, s, 1))),
                "auditPath": [hx(h) for h in SUPPLY.audit_path(e, s)],
            }
            for e, s in SUPPLY.slots()
        ],
        "slotRoot": hx(SUPPLY.slot_root()),
    }
    doc = SUPPLY.document()
    out["rosterDocument"] = {"text": doc.decode("ascii"), "bytes": len(doc), "sha256": hx(sha(doc))}
    for name, seq in (("rosterEntry", 2), ("issuanceEntry", 9), ("supersessionEntry", 10),
                      ("coverSupersessionEntry", 4)):
        e = c.entries[seq - 1]
        segs = preimage_segments(e)
        out[name] = {"entry": e, "segments": seg(segs), "bytes": sum(len(b) for _, b in segs),
                     "entryHash": e["entryHash"]}
    leaf = c.leaves[9]
    out["issuanceLeaf"] = {"leaf": leaf, "leafFormat": 4, "bytes": len(encode_leaf(leaf, 4)),
                           "leafHash": hx(leaf_hash(encode_leaf(leaf, 4)))}
    out["evidenceOfGeneration3"] = {"document": EV15(), "generation": 3,
                                    "chain": [
                                        {"generation": g,
                                         "openingCommitment": hx(SUPPLY.open_commit(E1, 3, g)),
                                         "closingTag": hx(SUPPLY.closing_tag(E1, 3, g)),
                                         "generationCommitment": hx(SUPPLY.generation(E1, 3, g))}
                                        for g in (1, 2, 3)],
                                    "openingTag": hx(SUPPLY.open_tag(E1, 3, 3))}
    return out


V1_OBJECT = {"editionCap": 2, "formatVersion": 1, "name": "Vector Edition Two", "rarity": "rare"}


def roster_record_comparisons():
    """Section 6.2q: a metadata object that opens a roster row's metadataContentHash is held
    to that row's seriesSlug, cardCode and editionCap, and is a version-2 object. The rows
    are chain C's roster's and four that say something else."""
    honest = json.loads(SUPPLY.document())["editions"]
    restated = json.loads(Supply([(E1, 3), (E2, 3)]).document())["editions"]
    other_code = json.loads(Supply(ROSTER_A, identity={E2: (SERIES, "VEC-E3")}).document())["editions"]
    other_series = json.loads(Supply(ROSTER_A, identity={E2: ("other-series", "VEC-E2")}).document())["editions"]
    v1_row = dict(honest[1], metadataContentHash="sha256:" + hx(sha(scj(V1_OBJECT))))
    return [
        {"id": "Y01", "object": METADATA[E2], "rosterRow": honest[1], "expect": "agrees", "differs": [],
         "note": "the object's hash is the row's metadataContentHash, and both name card VEC-E2 of "
                 "vector-series with a cap of 2"},
        {"id": "Y02", "object": METADATA[E2], "rosterRow": restated[1], "expect": "differs",
         "differs": ["editionCap"],
         "note": "the same object against a row stating a cap of 3: integrity, the roster's"},
        {"id": "Y03", "object": METADATA[E0], "rosterRow": honest[1], "expect": "not compared", "differs": [],
         "note": "the object does not open the row's hash, so the row says nothing about it"},
        {"id": "Y04", "object": METADATA[E2], "rosterRow": other_code[1], "expect": "differs",
         "differs": ["cardCode"],
         "note": "the same object against a row naming card code VEC-E3: integrity, the roster's "
                 "(X20j)"},
        {"id": "Y05", "object": METADATA[E2], "rosterRow": other_series[1], "expect": "differs",
         "differs": ["seriesSlug"],
         "note": "the same object against a row naming another series: integrity, the roster's"},
        {"id": "Y06", "object": V1_OBJECT, "rosterRow": v1_row, "expect": "differs",
         "differs": ["formatVersion"],
         "note": "a version-1 object opens the row's hash: it names no card at all, so the row "
                 "names one the card's own record does not - integrity, the roster's"},
    ]


# ------------------------------------------------------------------------------- output


def build():
    done = controls()
    out = {}
    vectors = []
    for spec in CASES:
        files, expect = spec["build"]()
        for name, data in files.items():
            out[os.path.join(spec["dir"], name)] = data
        vectors.append(
            {
                "id": spec["id"],
                "dir": spec["dir"],
                "title": spec["title"],
                "workPackageVectors": spec["brief"],
                "reviewFinding": spec["r1"],
                "files": {name: hashlib.sha256(files[name]).hexdigest() for name in sorted(files)},
                "expect": expect,
            }
        )
    manifest = {
        "spec": "1.23",
        "section": "13.28",
        "provenance": "Built by fixtures/spec-1.23/generate.py from SPEC 1.23's prose (sections 2.2, 3.2, 4, 5, "
                      "6.2d, 6.2p to 6.2u, 6.3) with hashlib and struct, importing neither this "
                      "repository's verifier nor any publisher code. Every expect block is written by "
                      "hand in that file's case table; nothing in it evaluates a case. Every secret, tag, "
                      "cover, salt and nonce is SHA-256 of a label, for reproducibility - which a "
                      "publisher's must never be (section 6.2p).",
        "controls": done,
        "accounts": ACCOUNTS,
        "editions": {
            E0: dict(EDITIONS[E0], rostered=False, metadata=METADATA[E0],
                     note="an open edition; its cards carry cover tags"),
            E1: dict(EDITIONS[E1], rostered=True, editionCap=3, metadata=METADATA[E1]),
            E2: dict(EDITIONS[E2], rostered=True, editionCap=2, metadata=METADATA[E2]),
            E9: dict(EDITIONS[E9], rostered=False, metadata=METADATA[E9],
                     note="in no roster of chain C; X25's second roster names it"),
            E7: dict(EDITIONS[E7], rostered=False, metadata=METADATA[E7],
                     note="a twin of the second rostered edition: another editionId and other "
                          "artwork under the same metadata object. In no roster of chain C; X20b's "
                          "and X20f's second rosters and X20c's roster name it"),
            E8: dict(EDITIONS[E8], rostered=False, metadata=METADATA[E8],
                     note="the second rostered edition's card under other bytes: its metadata object "
                          "and an empty flavorText more, so another hash for the same series and "
                          "card code. In no roster of chain C; X20d's second roster and X20g's "
                          "roster name it"),
            E4: dict(EDITIONS[E4], rostered=False, metadata=METADATA[E4],
                     note="the second rostered edition's card under other bytes: its metadata object "
                          "with a cap of 1. In no roster of chain C; X20e's second roster names it"),
            E5: dict(EDITIONS[E5], rostered=False, metadata=METADATA[E5],
                     note="another series' card with the second rostered edition's card code: a "
                          "different card. In no roster of chain C; G10's second roster names it"),
            EQ: dict(EDITIONS[EQ], rostered=False, metadata=METADATA[EQ],
                     note="in no roster of chain C; chain Q's roster, in G11 and G12, names it with "
                          "its cap of 12"),
            E6: dict(EDITIONS[E6], rostered=False, metadata=METADATA[E6],
                     note="another card of chain C's series under the second rostered edition's "
                          "artwork: a different card. In no roster of chain C; G10's second roster "
                          "names it"),
        },
        "outcomes": {
            "not_superseded": "a valid issuance of that generation of that slot; the supply scan was "
                              "complete; no supersession of it is in the run through the stated head",
            "superseded": "a valid issuance; the supply scan was complete; superseded at supersededAtSeq",
            "issued": "a valid issuance; the supply scan was not complete, so neither uniqueness nor "
                      "standing is stated",
            "conflict": "integrity: a tag on its path is carried by more than one entry, its edition, "
                        "its metadata object or its card is rostered more than once, or the metadata "
                        "object supplied for it does not say what its roster row says",
            "failed": "integrity: not a valid issuance of the slot its card names; reason is the "
                      "question of section 6.2s that failed",
            "malformed": "integrity, the evidence document's own",
            "incomplete": "a check could not run - capability, or another finding is the one that counts",
            "unavailable": "availability: an entry, the card's leaf or the roster's document was not obtained",
        },
        "headStatus": "Every result is relative to the head named in expect.head. Its status is "
                      "'supplied' in every vector: SPEC 1.23 defines no witnessed head (section 6.2u).",
        "verdictColumn": "Informative, as in section 13.12: FAILED if any integrity finding, else "
                         "INCOMPLETE if any capability or availability finding, else VERIFIED.",
        "hashVectors": hash_vectors(),
        "rosterRecordComparisons": roster_record_comparisons(),
        "vectors": vectors,
    }
    out["MANIFEST.json"] = (json.dumps(manifest, indent=1, ensure_ascii=True) + "\n").encode("ascii")
    return out


def main(argv):
    out = build()
    if "--check" in argv:
        bad = []
        for rel, data in sorted(out.items()):
            path = os.path.join(HERE, rel)
            if not os.path.exists(path):
                bad.append("missing: " + rel)
            else:
                with open(path, "rb") as fh:
                    if fh.read() != data:
                        bad.append("differs: " + rel)
        on_disk = set()
        for root, _, names in os.walk(HERE):
            for name in names:
                rel = os.path.relpath(os.path.join(root, name), HERE)
                if rel not in ("generate.py", "README.md", "WITNESS-1.22.json") and "__pycache__" not in rel:
                    on_disk.add(rel)
        bad.extend("not generated: " + rel for rel in sorted(on_disk - set(out)))
        if bad:
            print("\n".join(bad))
            return 1
        print("fixtures/spec-1.23: %d files, byte for byte what generate.py builds" % len(out))
        return 0
    for rel, data in out.items():
        path = os.path.join(HERE, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    print("wrote %d files under %s" % (len(out), HERE))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
