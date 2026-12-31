# SPEC 1.8 draw-commitment vectors

The machine-readable half of `SPEC.md` §13.13. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, the class of every entry, §6.2f's outcome for every commitment `seq`, and the report classes and verdict. Also every document's bytes as text, D01's entry preimage as labelled byte segments, and `supersedes` — the one SPEC 1.7 expectation 1.8 changes (below). |
| `dNN-*/` | One directory per vector: `entries.json` (a §9.1 document) and the commitment documents offered, each named `commitment-<seq>.json`, exact bytes (§9.6). A document carries no `seq` of its own, so the name is how a directory says which entry it was offered for. |

## Where the values come from

**The publisher's own code**:
its SCJ serializer (`canonicalize`) over the object
its `draw_open` writer builds, its terms shape check, and its entry encoder, which computed every
entry hash here; its own chain check accepts D07's four-entry run. The tampered documents (D02's
changed byte, D03's missing member, D08's insertion order, D09's version 2) and the edited entries
of D04a and D04b have no publisher witness as honest records, by their nature; D03, D08 and D09's
entries were still hashed by the publisher's encoder over the tampered document's digest.

One construction — the publisher's — cross-checked by this repository's encoder, and **not** the
independent-implementer exercise of §13.1–§13.7. The script that drove the publisher's code is
deliberately not in this repository, for the reason `fixtures/spec-1.7/README.md` gives.

## `supersedes`

SPEC 1.8 implements `draw_open`, so a 1.8 verifier says something different about
`fixtures/spec-1.7/v09b-registered-type-not-implemented/` from what 1.7's manifest records:
its honest `draw_open` is supported and reproduces under the v4 preimage — reaching the hash 1.7
recorded from the publisher's encoder without computing — and the directory holds no commitment
document, which is availability. The verdict is INCOMPLETE either way. **No 1.7 file changed**;
`tests/test_spec_1_7_conformance.py` reads this block, applies it to V09b and to the hash vector
`H-v4-draw-open`, and pins that nothing else is superseded.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_8_draw_commitments.py`.
