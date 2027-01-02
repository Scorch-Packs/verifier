# SPEC 1.32 pack-line vectors

The machine-readable half of `SPEC.md` §13.35. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

**Synthetic data only.** No pack was sold, opened or resolved to make any value here. The three
"results" are lines of ASCII, and the padding is counted, not random.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, and its expectation (`expect`): each entry's class and hash, the chain's problems, the binding of a leaf set or a document offered, which classes of finding the run has, and the verdict. For a malformed entry, `refusedMember` is the member the finding has to name. Also PT01's tree (`tree`), PL01's preimage segment by segment (`hashVectors`) and `baseline` (below). |
| `plNN-*/` | One directory per row of §13.35's table, twenty-two in all: `entries.json` (a §9.1 document) and, for PL11a, PL11b and PL13, the leaf sets or the commitment document offered. |
| `generate.py` | Rebuilds every file above from the prose, byte for byte. `--check` rebuilds in memory and compares. |

**PT01 has no directory.** It is a tree of three packs and 253 padding values, under PL01's root. No
artifact carries any of it and no verifier reads it, so `tree` holds it and
`tests/test_spec_1_32_pack_commitments.py` rebuilds it.

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.32/<vector>`.

## Where the values come from

**From the prose alone:** §5.1's tree, §6.2x's value, §6.3's preimage, and for PL11a and PL13 §3.2's
leaf, §4's commitment and §7's leaf set. `generate.py` uses `hashlib`, `struct` and `json`, and imports
neither this repository's `verifier` package nor the publisher's code. It checks its tree against §13.5's
roots first. It holds what §13.35 prints in one table, copied by hand, and writes nothing if one value
it builds differs. None did.

Every outcome was written from §0.5, §6.2c, §6.2x, §7.3 and §9.6, as literals in `generate.py`, before
this repository's verifier could read the type.

**What §13.35 leaves open, and what was chosen.**

- **PL05**: the tier line is coherent in itself (256 cards, the entry's `leafCount`), so that the type's own
  rule is the only one broken.
- **PL06b**: a format-4 entry without `drawOpenSeq` has no hash. The one stored is PL01's, which is what a
  verifier that supplied the missing `0` would compute.
- **PL07b**: the reason is `restated`.
- **PL09c**: the stored hash is format 3's layout under byte 10. `drawOpenSeq` is still published.
- **PL11a**: the leaf set is whole in itself: 256 leaves, their own root, and the entry's other members.
  Being offered at all is its only defect.
- **PL11b**: the document is `{"commitment":"pack_commitments","documentVersion":1}`.
- **PL12**: the stored hash is the one byte 11 would give.
- **PL13**: two cards, with coarse statistics.

**SPEC 1.31's verifier, unchanged** (`baseline`): this repository at
`50c5d323b1925047aeb352c82ae38ad7a5f383c0`, run over every directory. Byte 10 was an unregistered name at
an open format, so it answers INCOMPLETE to all of them but PL09c, whose format is closed.

**There is no publisher witness.** The publisher writes no `pack_commitments` yet (`SPEC.md` §12). One is
owed once its writer exists. These vectors are one construction from the prose, and not the
independent-implementer exercise of §13.1–§13.7.

*(That was so when these vectors were built. On 2026-12-31 the publisher's writer was measured, built and
switched off, with no such entry on the live site. Its database reproduces PT01, PL01 and PL02: the publisher's own
code, written by the session that wrote §6.2x, so a second construction and not an independent one. Its reading code
was given the `entries.json` of each of these 22 directories, and no leaf set or commitment document. It reproduces
every entry hash `MANIFEST.json` calls reproduced, and refuses every run holding an element the manifest calls
malformed or mismatched. It differs from the manifest in two places: it refuses PL09a, PL09b and PL12, which end
incomplete for a verifier, and it walks PL11a and PL11b clean, whose defect is a document it was not given.
`SPEC.md` §12 says what was measured. No file here changed. The writer was switched on on 2027-01-02, and §12 has the
measurement of its first entry.)*

`MANIFEST.json` is SHA-256 `1941f9aa10c249d46e0a1261dc1b738c7dd710cd76f88719c202b206d7183e36`.
