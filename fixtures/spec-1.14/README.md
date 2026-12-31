# SPEC 1.14 sealed-close vectors

The machine-readable half of `SPEC.md` §13.19. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256; every entry's type, published hash and slot; §6.4's chain problems; C11's outcome for every commitment `seq` (and, for one not bound, the step that decided it); C12's for every entry set, `SEALED` included (and, when it fails or is not obtained, the rule that decided it); the report classes and verdict. Also the sealed close identifiers (`identifiers`), the two entry-set digests over them (`entrySetVectors`), the honest close document's bytes as text, the two rebuilt entry hashes, SPEC 1.13's verdicts (`baseline`), the publisher's witness (`publisherWitness`) and `supersedes` (below). |
| `pNN-*/` | One directory per vector: `entries.json` (a §9.1 document), the commitment documents offered (`commitment-<seq>.json`, exact bytes, §9.6) and the entry-set pages offered (`entry-set-<seq>-<page>.json`, §9.7). |

## Where the values come from

**From the prose, first and only.** Every sealed identifier, digest, close document, entry hash and
page was built from SPEC 1.14's text — §6.2l, §6.2g, §6.2h, §6.3, §9.7 — with `hashlib`, `struct`,
`json` and `uuid`, by a script that imports neither this repository's verifier nor the publisher's
code, and which first rebuilt SPEC 1.11 S01's three format-4 entry hashes and its close's public
digest as a positive control. Every expectation was written from §6.2f, §6.2g, §6.2h, §9.7 and §12's
C11–C12, never by running a verifier. The base run is SPEC 1.11's S01 — entries 1 and 2, the open's
and the snapshot's documents and the snapshot's two pages, byte for byte — with the close
re-digested over its members' sealed identifiers, so the close's slot and entry hash and the
snapshot's entry hash are rebuilt; P02 is SPEC 1.11's S02, byte for byte, without the close's page.

**SPEC 1.13's verifier, unchanged**, was then run over every directory, before
this revision's code was written (`baseline`): it reads the honest P01 and P02 as INCOMPLETE, and agrees with
1.14 on every other verdict.

**The publisher, afterwards, as a witness**, read-only:
its golden sealed identifier, which its own tests hold to its database's function and which the construction
here reproduces, and its
entry-set route's answer for a close. Nothing in `expect` came from it. **Its code was not run over
these vectors** — no database was available, and the publisher's close writer and its digest check live in its database.

The script that built the vectors is deliberately not in this repository, as for 1.11–1.13.

## What earlier expectations move

`supersedes` restates, for a 1.14 verifier, every SPEC 1.9 vector (over 1.11's restatement of them)
and SPEC 1.11's S05: the close's set, which those runs reported **not obtained**, is **sealed**. Only
`entrySets` and `why` move, and no verdict: the snapshot's set is still not obtained in each, so each
is still availability. No earlier fixture's bytes changed. Every other SPEC 1.11 and 1.12 vector
offers its close's set, which a 1.14 verifier still walks and recomputes — with the publisher
obligation note where it recomputes — so nothing about them moves.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_14_sealed_close.py`.
