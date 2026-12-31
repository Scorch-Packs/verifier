# SPEC 1.23 capped-supply vectors

The machine-readable half of `SPEC.md` §13.28. **The prose is normative and these files illustrate
it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says which of the three
candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `g01-…` to `g12-…` | Twelve honest cases: directories of the documents a verifier is handed. `entries.json` is the walk (§9.1, as the single document); `commitment-<seq>.json` is a `supply_roster`'s committed document (§6.2q, §9.6); `leaf-set-<seq>.json` and `proof-….json` are a card's issuance evidence (§7, §8); `supply-evidence-<label>.json` is a holder's supply evidence (§6.2s); and `metadata-<seq>.json`, in G10 and X20j, is the metadata object its holder supplies for the card issued at that `seq` (§2.2, §6.2q). |
| `x01-…` to `x37-…` | Sixty-four cases with one defect each — or one withheld document, one unreadable element, one incomplete run. |
| `MANIFEST.json` | Every case's files with their SHA-256, and its `expect` block; `hashVectors`, which gives each preimage of §13.28 segment by segment; `rosterRecordComparisons` (§6.2q); the cast — accounts, editions and their metadata objects; and `controls`, the earlier values the generator reproduced first. |
| `generate.py` | The script that builds all of the above. `python3 fixtures/spec-1.23/generate.py --check` rebuilds every file in memory and compares it byte for byte with what is on disk. |
| `WITNESS-1.22.json` | What the SPEC 1.22 verifier — this repository's package, unchanged — reported for each directory. A measurement, recorded once; `generate.py` does not produce it. |

SHA-256 of `MANIFEST.json`: `20b9a947037d7b182eb8e9fc7bd90652fd2b6411155d46715fc23155dfb7b364`.

No file under any other `fixtures/` directory is touched by 1.23.

## How it was made, and what that is worth

`generate.py` is written from `SPEC.md`'s prose — §2.2, §3.2, §4, §5, §6.2d, §6.2p–§6.2u and §6.3 — with
`hashlib` and `struct`. It imports neither this repository's verifier nor any publisher code, and
reads four earlier fixture files as data, for positive controls it must reproduce before it writes
anything: §13.9's entry hash, and §13.24's holder commitment, leaf hash at leaf format 4, two entry
hashes at entry format 5 and a five-leaf listing root — and it checks §5.2's audit paths against
§5.3 for every index of every tree size to 9.

**Every `expect` block is written by hand**, in the case table of `generate.py`, from the prose.
Nothing in that file evaluates a case, so no expectation is the output of an implementation.

**That is one author at a time, no publisher and no implementation.** The first draft's fifty-six directories
were checked by its author's
private evaluator, by a cold reader's, and by an independent reviewer's reference checker, which
agreed with all fifty-six — and found two defects in the design: one card could be rostered twice
under two metadata objects, and a pack's supersessions published how many numbered cards it held.
**Every file here was rebuilt for the two corrections**: a roster row names its card, and a
`card_supersession` is written only as a carrier's companion, so every `seq` after 2 and every hash
moved. Whoever corrected them ran a private evaluator of its own over all sixty-eight,
mutation-tested twenty-six ways. **A second independent review of the correction found two more
defects** — nothing owed a carrier when nothing was sold, so a released unit could wait for ever;
and nothing held a supersession's `publishedAt` or salt to a cover's — and **every file here was
rebuilt again**: a whole-ledger entry now carries twelve companions and every companion its
carrier's `publishedAt`, so every `seq` after a listing and every hash after entry 3 moved, and
eight cases were added. Whoever made that correction ran a private reference checker of
its own over all seventy-six, which agrees with every expectation; each of its rule-5 mutations is
caught by at least one case. Nobody else has checked these bytes. And what was not done, when 1.23
was written: the publisher wrote nothing at entry format 6, so there was no publisher witness, and
no clean-room verifier had run these directories. *(Since then this repository's verifier runs all of
them, and the live log holds entries at format 6: `SPEC.md` §12.)*

## What the corrections added

`reviewFinding` in `MANIFEST.json` marks each case added or changed for a finding of one of the two reviews.

- **`B1`, one card, one cap** (§6.2q): X20b and X20c (one card, byte-identical metadata, in two
  rosters and in one), X20d (the review's counterexample: one card under a metadata object with an
  empty `flavorText` more), X20e (under another cap), X20g (twice in one roster), X20f (a row that
  misnames its card, found by its metadata hash), X20h and X20i (a second spelling of a card code or
  a series slug), X20j (a row that names a card its metadata object does not, with the object
  supplied) — and G10, where a second roster names two cards that are not E2's: its card code in
  another series, and another card under its artwork.
- **`B2`, a pack's contents and the supersessions** (§6.2r): X32 is the leak, three supersessions
  written together as entries of their own; G08 is the same unwinding written as companions of
  another pack's issuances; G09 is G08's carriers with nothing unwound — the two walks have the same
  `seq`, `entryType`, `formatVersion`, `leafCount` and `publishedAt`, entry for entry; and X33 is a
  carrier with no companion.
- **`R2-1`, a released unit's wait when nothing is sold** (§6.2r's carrier schedule): G11 is chain
  Q — twelve numbered units of a pack that never certified, released with nothing sold, one
  scheduled `daily_root` missed and not made up, and the next one's twelve companions carrying all
  twelve supersessions; G12 is the same schedule with nothing released, the same public shape, and
  the schedule with an empty queue; X33b is a whole-ledger entry one companion short.
- **`R2-2`, every companion by one rule** (§6.2r's envelope, §6.2t's rule 5): X34, a supersession
  stamped one millisecond after its carrier; X35, one salted with 16 bytes; X36, a second companion
  after an issuance; X37, a cover served with a member the format does not define; and X30b, a
  format-5 issuance after the roster that is not the run's last element, which is no carrier.

## The values are reproducible, and a publisher's must not be

Every opening secret, closing tag, cover tag, cover, salt and nonce here is the SHA-256 of a label. That is
so the files can be rebuilt and compared. It is the opposite of what §6.2p requires of a publisher,
whose values are drawn from a cryptographically secure generator and derived from nothing. Do not
read a derivation here as a suggestion.

## What `expect` means, and what it does not

- `evidence[].outcome` is one of §6.2s's eight outcomes, spelled with an underscore:
  `not_superseded`, `superseded`, `issued`, `conflict`, `failed`, `malformed`, `incomplete`,
  `unavailable`. `reason` is §6.2s's reason, for `failed` and `conflict`. `MANIFEST.json`'s `outcomes`
  restates each. `issuanceSeq` is `null` for a malformed document, which is not read.
- `supplyScan` is §6.2t's: whether the scan was complete, and its findings under rules 2, 3, 4 and
  5. A `carrier-without-companion` finding says how many companions the carrier has, and a
  `companion-member` finding names the member. Findings stand whether or not the scan was complete. `companionRule` is rule 5's: `checked` is
  `false` for a run that is not whole, of which the rule is not asked — which is not a pass.
- `evidence[].card` is the card the roster's row names for the slot — `seriesSlug`, `cardCode` and
  `editionCap` — which a verifier reports with *not superseded*, *superseded* and *issued*.
  `evidence[].rosterRecord`, in the cases that supply a metadata object, is §6.2q's comparison of it
  with that row: `agrees`, `differs` or `not compared`; `metadataObjects` says which file is which
  card's, which is the operator's statement and not something a file name carries.
- `companions` and `publication`, in G01, G06, G08, G09, G11 and G12, say which companions supersede
  and which are covers, and in G11 and G12 which scheduled instants were kept and which missed. **That is the publisher's knowledge, written down for the reader of these vectors: no
  verifier can derive it, and none is expected to report it.**
- `rosters[].document` is §6.2f's outcome for the roster's document — or `not compared`, where the
  roster entry itself was refused.
- `head` is the run's last entry, and its `status` is `supplied` in every case: SPEC 1.23 defines no
  other (§6.2u). **No outcome here means anyone holds a card.**
- `verdict` is informative, as §13.12's column is: FAILED on any integrity finding, else INCOMPLETE
  on any capability or availability finding, else VERIFIED. The document defines findings, not
  verdict words.
- `workPackageVectors` maps a case to the twenty vector classes this revision was first asked for
  (§13.28 lists them in order), and `reviewFinding` to the review finding it was added or changed
  for, where there is one: `B1` and `B2` the first review's, `R2-1` and `R2-2` the second's.

## Running a verifier over them

No verifier in this repository implements SPEC 1.23 yet. `python -m verifier --dir <case>` runs the
1.22 package, which reads every format-6 entry as an unsupported format and reports INCOMPLETE — see
`WITNESS-1.22.json`. A 1.23 implementation is held to `MANIFEST.json`'s `expect`, and where it cannot
reproduce one from the prose, that is a candidate defect in the document.
