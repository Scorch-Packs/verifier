# SPEC 1.9 close, snapshot and entry-set vectors

The machine-readable half of `SPEC.md` §13.14. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, the class of every entry, §6.2f's outcome for every commitment `seq` (and, for one that is not bound, the step that decided it and the member that did; for a bound snapshot, the `drandRound` it states), the chain's integrity problems, and the report classes and verdict. Also every document's bytes as text, the Quicknet rounds the snapshot documents name (`rounds`), §6.2g's entry-set vectors and the close's entry preimage as labelled byte segments, and `supersedes` — the one SPEC 1.8 expectation 1.9 changes (below). |
| `eNN-*/` | One directory per vector: `entries.json` (a §9.1 document) and the commitment documents offered, each named `commitment-<seq>.json`, exact bytes (§9.6). |

## Where the values come from

**Entry hashes and SCJ bytes: the publisher's own code**:
its entry encoder (`entryHash`) computed every entry
hash here, and this repository's rebuilt each new one from SPEC 1.9's prose, segment for segment;
its SCJ serializer (`canonicalize`) reproduces every honest document's bytes; its own chain check
(`verifyChain`) accepts every run but E09a, which it refuses for the reason §6.4 gives, and E09b,
which it accepts and §6.4's fourth pass refuses.

**What the documents say is SPEC 1.9's contract, not a measurement.** The publisher has no writer
and no document builder for `draw_digital_close` or `draw_snapshot` — its database refuses both —
so unlike `fixtures/spec-1.8/`, no publisher code built these documents. **Entry-set digests** were
computed from §6.2g's prose twice, in Python with `hashlib` and in an independent JavaScript
implementation, and the two agree. The identifiers are illustrative strings in the publisher's
entry-id shape; what an identifier is, and whether any is published, SPEC 1.9 does not define.
The rounds are illustrative Quicknet round numbers (`rounds`): no beacon was fetched or checked,
because SPEC 1.9 checks a round's form and nothing else (§6.2i).

Entries 1 and 2 and `commitment-2.json` are SPEC 1.8's D01, byte for byte. The script that drove
the publisher's code is deliberately not in this repository, for the reason
`fixtures/spec-1.7/README.md` gives.

## `supersedes`

SPEC 1.9 implements the close and the snapshot, so a 1.9 verifier says something different about
`fixtures/spec-1.8/d07-close-and-snapshot-unsupported/` from what 1.8's manifest records: both
draw entries are supported and reproduce the publisher's hashes; the document offered for the
close is another open's and does not hash to the close's slot, which is integrity now that the
slot's meaning is known; the snapshot's document is not in the directory, which is availability.
The verdict moves from INCOMPLETE to FAILED. **No 1.8 file changed**;
`tests/test_spec_1_8_draw_commitments.py` reads this block, applies it to D07, and pins that
nothing else is superseded.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_9_close_and_snapshot.py`.
