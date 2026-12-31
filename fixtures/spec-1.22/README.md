# SPEC 1.22 card-metadata `formatVersion` 2 vectors

The machine-readable half of `SPEC.md` §13.27. **The prose is normative and this file illustrates
it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says which of the
three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `vectors.json` | Every value §13.27 prints, and every object whole. `accepted`: fifteen metadata objects that are recomputed — ten at metadata `formatVersion` 2 (MA01–MA10) and five at version 1 (MB01–MB05) — each with its `document`, the schema version it is held to, its SCJ document as text (`scjText`) and as bytes (`scjHex`, `scjLength`), its `metadataContentHash`, and `publisherIssues`. `refused`: twenty-eight objects that are **malformed** (MR01–MR28), each with the member and the rule that refuses it and the schema applied (`null` where no version could be read). `unsupported`: three objects whose version SPEC 1.22 does not define (MU01–MU03) — capability. `comparisons`: ten pairings of an object with a committed value (MH01–MH10) and the one outcome each has: `match`, `mismatch`, `unsupported` or `malformed`. `controls`: the five values SPEC.md already printed that the generating script reproduced first. `rule`: the two closed member sets and what each `expect` value means. |

SHA-256 of `vectors.json`: `f7e296fda4238274c4272df2993b5e4a1604708d5bdb8852424c25ee5537055d`.

`fixtures/spec-1.21/vectors.json` is not touched by 1.22. Its SHA-256 is what
`fixtures/spec-1.21/README.md` says it is,
`274eaac18c2c1cbdcad69b962d6536a475dde8f2517d9695f9f364eace73ea47`, before and after.

There is no directory to run the verifier over. These are vectors for one encoder and one
classifier — the §2.2 metadata hash and §2.2's order of questions — not published documents: no
published artifact carries a metadata object (`SPEC.md` §2.2, §12).

## The file is ASCII

Every character above `U+007E` in `vectors.json` is a JSON escape, for the reason
`fixtures/spec-1.21/README.md` gives. That includes `U+007F`, which most JSON writers leave
literal, and the two unpaired surrogates of MR20 and MR21, which exist only as escapes: read the
file with an ordinary JSON parser and expect those two strings to have no UTF-8 encoding. For an
accepted row, `scjText` is the SCJ document as a string and `scjHex` is its UTF-8 bytes; **the
bytes are what is hashed**, and they are the comparison to make.

## What `expect` means, and what it does not

`recomputed`, `malformed`, `unsupported`, `match` and `mismatch` are `SPEC.md` §2.2's words, and
`rule.expectValues` restates each. `malformed` is integrity — the supplied object's own defect —
and `unsupported` is capability; neither is ever the other. A refused or unsupported row carries
no hash, because none is computed for it.

`publisherIssues` is **not** a verifier's verdict. It records the publisher's authoring rule
since 1.21 (card metadata is issued only in well-formed NFC); a verifier computes every accepted
row alike and reads that member nowhere. It is `false` for MA09 only.

Nothing here says anything is **true**. A `match` shows that 32 bytes commit to an object. It
does not show that a `cardCode` is unique, that a `parallelOfCardCode` names any card, or that a
family or a series exists (`SPEC.md` §11's limit 17). MA04 and MA05 are in the file to make that
concrete: both are hashed.

## Where the values come from

**SPEC 1.22's prose alone** — §0's `utf8`, §1 and §2.2 — with `hashlib` and `json`, by a script
that imports neither this repository's verifier nor any publisher code. **No publisher source was
read to write these vectors or the prose they illustrate**: the version-2 member set came to whoever wrote
them as an interface contract (four names and their types), not as code. Each SCJ
document was written out by hand as its exact text, never produced by a serializer.

**How to reproduce a row without consulting anyone.** Take the row's `document`. Sort its member
names in ascending code-unit order (they are all ASCII, so byte order). Write `{`, then each
member as its name in double quotes, `:`, and its value — `null` as `null`, an integer in
decimal, a string in double quotes with only §1 rule 7's escapes and everything above ASCII as
literal UTF-8 — separated by `,`, then `}`. No whitespace. Those bytes are `scjHex`. Their
SHA-256, in lowercase hex after `sha256:`, is `metadataContentHash`. MA01, in full:

```
{"cardCode":"VEC-001","editionCap":null,"family":null,"formatVersion":2,"name":"Vector Card","parallelOfCardCode":null,"rarity":"common","seriesSlug":"vector-series"}
```

is 166 bytes and hashes to
`sha256:97d94fadd9852b0f92da2e42c5355763b81b9fe806e16d5f5df9f15c62781c98`.

**Positive controls**, reproduced by the same script before any new value was trusted: §13.1's
fourth row, §13.2's two metadata hashes, and §13.26's UM01 and UM02. MB01, MB02 and MB03 are
three of those, kept as rows.

**The witnesses, afterwards.** Two, and neither is the publisher. This repository's SCJ
serializer (`verifier/canonical_json.py`, which has no metadata version gate) gives every
accepted row's bytes; and a separate JavaScript construction — sorted keys and `JSON.stringify`
for each name and value, on Node 22 — gives every accepted row's bytes and digest. No expectation
changed because of either. **The publisher's encoder has not been run over this file.** That is a
later step, and until it happens these vectors are one author's, from the prose.

**The 1.21 package, unchanged, as a baseline.** Run over every row, the package that conforms to 1.21 gives
MB01–MB05 their digests, refuses MR22–MR28 as malformed, and
reads every object declaring `formatVersion` 2 or above as a capability failure — MA01–MA10 and
MR01–MR21 alike, which is what 1.21 says — with two exceptions that come from its checking
version 1's required members before the version: MR17 (malformed, where 1.22 also says
malformed, for another reason) and **MU02, which it refuses as malformed and 1.22 calls
unsupported**. A verifier implementing 1.22 changes that order (`SPEC.md` §2.2, step 3 before
step 4).

The script is deliberately not in this repository, for the reason `fixtures/spec-1.7/README.md`
gives. Everything is synthetic: no name, code, family, slug or card here is a published one.
