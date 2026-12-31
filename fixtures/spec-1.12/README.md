# SPEC 1.12 `draw_void` vectors

The machine-readable half of `SPEC.md` §13.17. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256; the class and hash outcome of every entry; §6.4's chain problems; C11's outcome for every commitment `seq` (and, for one not bound, the step that decided it); C12's for every entry set; **C13's for every supported `draw_void`** (and, when it is not `HELD`, the step that decided it); the report classes and verdict. Also every void document's bytes as text, the honest void's entry preimage as labelled byte segments (`hashVectors`), the rounds and their scheduled instants (`round`), and `publisherWitness` (below). |
| `wNN-*/` | One directory per vector: `entries.json` (a §9.1 document), the commitment documents offered (`commitment-<seq>.json`, exact bytes, §9.6) and the entry-set pages offered (`entry-set-<seq>-<page>.json`, §9.7). |

## Where the values come from

**From the prose, first and only.** Every entry hash, every void document and every entry-set page
was built from SPEC 1.12's text — §6.3's preimage, §6.2k's document, §6.2g's digest, §9.7's page —
with `hashlib`, `struct` and `json`, by a script that imports neither this repository's verifier nor
the publisher's code. Every expectation was written from §6.2f, §6.2k, §6.4, §9.6, §9.7 and §12's
C11–C13, never by running a verifier. The base run — entries 1 to 4, their three documents and
their entry-set pages — is SPEC 1.11's S01, byte for byte, and its three format-4 entry hashes were
rebuilt from the prose before any new value was trusted.

**The publisher, afterwards, as a witness.** With the vectors built and the verifier implemented
from the SPEC, the publisher's own code
was run over these bytes, read-only: its entry encoder
(`entryHash`), its void document builder (`drawVoidDocument`) and its chain check (`verifyChain`).
What it said is `MANIFEST.json`'s `publisherWitness`, kept apart from `expect`; nothing in `expect`
came from it. In short:

- it reproduces **every** entry hash the prose produced;
- its builder rebuilds, byte for byte, every void document here whose six members §6.2k admits —
  W01's, W02's and W13's honest ones and the self-consistent adversarial ones alike — and
  **refuses** every `reason` and `voidedFrom` §6.2k makes malformed (W14a–W14d, W15);
- its chain check reports what §6.4's fourth pass reports for a void (W10, W11, W12, W13) and asks
  **none** of C13's questions — so it passes W07, W08, W09 and W21, and W24a and W24b, which §6.2k's
  step 6 refuses. Its database asks each of those on INSERT; **no database was available, so that half of the
  publisher was not run**;
- where §6.2k makes an entry malformed (W18a's `leafCount`, W26's snapshot), its chain check says
  the hash does not reproduce: its encoder leaves those rules to its database.

The script that drove the publisher's code is deliberately not in this repository, for the reason
`fixtures/spec-1.7/README.md` gives; nor is the one that built the vectors, as for 1.11.

## Nothing earlier moved

No 1.7–1.11 fixture changed, and no earlier expectation moves: none of them carries byte 6, so no
`supersedes` block is needed. §13.12's V09a — an unregistered type at format 4 — is still an
unsupported type, and W25 repeats the point with a name after `draw_void`.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_12_draw_void.py`.
