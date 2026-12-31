# SPEC 1.20 `draw_reschedule` vectors

The machine-readable half of `SPEC.md` §13.25. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256; the class and hash outcome of every entry; §6.4's chain problems; C11's outcome for every commitment `seq` (and, for one not bound, the step that decided it); C12's for every entry set; C13's for every supported `draw_void`; **C15's for every supported `draw_reschedule`** (and, when it is not `HELD`, the step that decided it; when it is, the round it superseded and the round it named); the report classes and verdict. Also every reschedule document's bytes as text, Q01's entry preimage as labelled byte segments (`hashVectors`), the rounds and their scheduled instants (`round`), `baseline` and `publisherWitness` (below). |
| `qNN-*/` | One directory per vector: `entries.json` (a §9.1 document), the commitment documents offered (`commitment-<seq>.json`, exact bytes, §9.6) and the entry-set pages offered (`entry-set-<seq>-<page>.json`, §9.7). |

## Where the values come from

**From the prose, first and only.** Every entry hash, every reschedule document and the one new
entry-set page (Q23's empty set) were built from SPEC 1.20's text — §6.3's preimage, §6.2o's
document, §6.2g's digest, §9.7's page — with `hashlib`, `struct` and `json`, by a script that imports
neither this repository's verifier nor the publisher's code. Every expectation was written from
§6.2f, §6.2o, §6.4, §9.6, §9.7 and §12's C11–C15, never by running a verifier. The base run —
entries 1 to 4, their three documents and their entry-set pages — is SPEC 1.11's S01, byte for
byte; Q10 reuses SPEC 1.12's W08 (entries 1–7 and their documents and sets), Q19 W11's snapshot
document and page, and Q22 W01's void.

**SPEC 1.19's verifier, unchanged** (`baseline`): run over every
directory. It reads byte 7 as an unregistered name at the open format 4 — an unsupported type,
capability — so it never hashes a reschedule and never reads one as VERIFIED; it reads FAILED only
where something it can read was changed (Q17b's closed format, Q26's link).

**The publisher, afterwards, as a witness.** With the vectors built and the verifier implemented
from the SPEC, the publisher's own pure code was run over these bytes, read-only: its `entryHash`,
`verifyChain` and `drawRescheduleDocument`, copied verbatim and run under Node's type stripping without its
database modules; and its database's SQL document
format string and entry preimage, transcribed segment by segment. What it said is `MANIFEST.json`'s
`publisherWitness`, kept apart from `expect`; nothing in `expect` came from it. In short:

- its encoder reproduces **every** entry hash the prose produced, for every element it encodes, and
  refuses the elements its encoder rejects (Q17a–Q17d, Q18b–Q18e, Q25's unregistered type);
- the transcribed SQL preimage gives the same hash for every reschedule whose published members are
  the ones the SQL writes;
- its builder, and the SQL format string, rebuild byte for byte every document whose members §6.2o
  admits, and its builder refuses `drandRound` at or below `supersededRound` (Q12, Q13) and every
  integer out of range (Q15f, Q15g);
- its chain check in code reports what §6.4's fourth pass reports for a reschedule before or
  without its snapshot (Q19, Q20) and for a void after one (Q21), but **not** a reschedule after a
  void (Q22), and asks **none** of C15's questions — so it passes Q06–Q09, Q11 and Q23. Its database asks each
  on INSERT; **no database was available, so that half of the
  publisher was not run, and no reschedule its database wrote is here.**

**What is not here.** No `draw_reschedule` written by the publisher's database: none had been published when
these were written, so none was obtained for these vectors. A verifier built from
SPEC 1.20 that agrees with these vectors agrees with the publisher's encoder and builder, not
necessarily with bytes its database will write; the first reschedule the publisher publishes should
be run through it.
