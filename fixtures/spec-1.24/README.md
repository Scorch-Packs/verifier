# SPEC 1.24 draw-ranking and entrant-inclusion vectors

The machine-readable half of `SPEC.md` §13.29. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

**Synthetic data only.** Every entry id here is made up, in the reserved shape SPEC 1.11's vectors
use. No entrant, account, address or piece of mail exists behind any of them, and no draw was run
to produce any ranking here: the publisher has run none.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256; the queries an operator supplies with it (`queries` — inclusion queries and rank statements, which are in no file a verifier is handed); and its expectation (`expect`): the run's verdict and classes of finding, C18's outcome for every supported `draw_snapshot` — and, where a ranking is recomputed, its round in force, the entry that names it, its seed and its **whole order** — every rank statement's outcome, every inclusion query's, and C18's and C19's statuses. Also the four beacons (`beacons`), the entry ids and their public identifiers (`identifiers`), the construction's values (`rankingVectors`: A01's seed segment by segment, its first two stream blocks and every word it takes; the same set under another round and under another digest; `uniform` at its boundaries; the positions from scripted words), `baseline` and `publisherWitness` (below). |
| `aNN-*/`, `bNN-*/`, `hNN-*/` | One directory per vector: `entries.json` (a §9.1 document), the commitment documents offered (`commitment-<seq>.json`, exact bytes, §9.6), the snapshot's entry-set pages (`entry-set-<seq>-<page>.json`, §9.7) and the beacon records offered (`beacon-<round>.json`, §10.5). |
| `generate.py` | Rebuilds every file above from the prose, byte for byte. `--check` rebuilds in memory and compares. |

The three families: **A01–A10** are honest runs — a ranking recomputed, or not recomputed for a
reason that is no finding; **B01–B13** are a beacon record that is not the round's, a run that does
not establish the round in force or the frozen set, and rank statements that differ; **H01–H08**
are inclusion queries. Several A and B vectors carry inclusion queries too.

## Where the values come from

**From the prose, first and only.** Every entry hash, document, entry-set digest, identifier, page
and ranking was built from SPEC 1.24's text — §6.3's preimage, §6.2f–§6.2k's and §6.2o's documents,
§6.2g's digest, §6.2j's and §6.2l's identifiers, §9.7's page and §6.2v's ranking — by `generate.py`,
with `hashlib`, `struct` and `json`. It imports neither this repository's `verifier` package, nor
its `quicknet` engine, nor the publisher's code. **Before it writes anything it rebuilds SPEC 1.14's
P01** (`fixtures/spec-1.14/p01-sealed-close-honest-snapshot/`) and refuses to continue unless every
file is P01's byte for byte: a positive control on its reading of everything 1.24 did not change.
Its ranking is written as the prose states it — a whole array, exchanged in place — where the
verifier holds only the positions an exchange has moved, so the two share a specification and no
code.

Every outcome was written from §6.2v, §6.2w, §10.5 and §12's C18 and C19, as literals in
`generate.py`, never by running a verifier.

**The four beacons are drand's, not ours.** Rounds 33477412, 33478517, 33479619 and 33480720 of the
Quicknet chain (`52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`) — the rounds
SPEC 1.14's and SPEC 1.20's vectors already commit to — were fetched on 2026-12-11 from
`/{chain hash}/public/{round}` at four relays, `api.drand.sh`, `api2.drand.sh`, `api3.drand.sh` and
`drand.cloudflare.com`, which returned the same `signature` and `randomness` for each. The records
here are those members in the order `api.drand.sh` serves them. `generate.py` implements no pairing:
it checks only that each `randomness` is the SHA-256 of its `signature`. That each signature is
Quicknet's for its round is §10.5's check, made by this repository's `quicknet/` engine under its
pinned group key — which verified all four — and by anyone else who cares to. Nothing about a
beacon came from Scorch.

**SPEC 1.23's verifier, unchanged** (`baseline`): this repository at
`0de91a62738ab71a1b8bc47ba187fd077361a33b`, run over every directory. It reads a beacon record as a
file it does not recognise, ranks nothing and takes no query, so its verdict is the run's own —
VERIFIED for B01–B04d and B09, whose only defect is in material it does not read.

**The publisher, afterwards, as a witness.** With the vectors built and the verifier implemented
from the SPEC, the publisher's own pure ranking code
was run over these inputs, read-only: the four files it is in, byte for byte as its repository holds them,
copied outside both
repositories and run under Node's type stripping with `@noble/curves` at the version its lockfile
pins. What it said is `MANIFEST.json`'s `publisherWitness`, kept apart from `expect`; nothing in
`expect` came from it. In short:

- its `rankDrawCandidates` gave the seed and the whole order `expect` states for all nine
  recomputed rankings — A01, A02, A03, A04's forty entries, both of A05's promotions, A06, A10 and
  B09;
- its `uniformIndex` and `rankPositions` gave every row of `rankingVectors.uniform` and
  `rankingVectors.scriptedPositions`, word counts included;
- its `publicEntryId` gave every public identifier here, from an entry id in either case;
- it refuses B01's and B02's records, a beacon of a round other than the one committed, and an
  identifier listed twice.

**What is not here.** No draw the publisher ran, no snapshot its database wrote, and nothing its
draw writer, its draw verifier's witness or its selection functions produced: those are in its
database and in no published artifact. A verifier that agrees with these vectors agrees with the
publisher's ranking construction, not with a draw; the first real snapshot published, with its
round's beacon, should be run through it. And no vector here shows that an entrant can obtain a
reference: the publisher gives none yet (`SPEC.md` §12).

## Regenerating

```bash
python fixtures/spec-1.24/generate.py --check
```

rebuilds every file and compares; without `--check` it writes them. The output is deterministic.
