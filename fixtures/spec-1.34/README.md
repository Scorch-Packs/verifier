# SPEC 1.34 pull rates vectors

The machine-readable half of `SPEC.md` §13.36. **The prose is normative and these files illustrate it**; where the
two disagree, that is a defect to report, and `SPEC.md` §13.9 says which of the three candidates it might be.

**Synthetic data only.** Every series, group, edition and count is made up. `Silver`, `Prism`, `Ember & Ash` and the
rest are here on purpose: a verifier must take every name from the document, and hold no list of its own (§9.9).

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, and its expectation (`expect`): what became of the document, each series' outcome for its limits and for its percentages, the findings of each, which series are not published, which classes of finding the run has, and the verdict. For a malformed document, `refusedMember` is the member the finding has to name. `percentages` is §13.36's first table: counts and the rates they make. `vocabulary` says what each word means. |
| `prNN-*/` | One directory per row of §13.36's second table, sixty in all: `entries.json` (a §9.1 document), each roster's document as `commitment-<seq>.json`, and the pull rates document as `pull-rates.json`. PR02 has no `pull-rates.json`, and PR24 lacks a roster's document, on purpose. |
| `generate.py` | Rebuilds every file above but this one, byte for byte. `--check` rebuilds in memory and compares. |

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.34/<vector>`.

**A folder cannot show what an origin answers.** That a `404` is a note, that any other failed answer is availability, and
that the document is asked for before the walk are §9.9's and have no vector here: a test of them needs a server.

## Where the values come from

**From the prose alone:** §1's serialization, §6.2q's roster document and §6.3's preimage, with `hashlib`, `struct` and
`json`. `generate.py` imports neither this repository's `verifier` package nor the publisher's code. **It makes no
percentage.** Every one in it, and every expectation, was written by hand from §9.9 before any verifier could read the
document, but for RT15's rates, which came from the private evaluator below, and RT17 and PR29 to PR43, which were added after the first two reviews of one (§13.36). It holds the hashes §13.36 prints in one table and writes nothing if one value it builds differs.

**What §13.36 leaves open, and what was chosen.**

- Each roster's `slotRoot` is the SHA-256 of a label, and the root of no tree. Nothing published can show that (§6.2q), so
  no verifier may report it.
- The runs hold rosters and nothing else. No card is issued in them, so nothing here is a carrier (§6.2r).
- The JSON of `pull-rates.json` has no whitespace, and members in §9.9's order. Neither is a rule.
- PR28h's name holds a line break and `VERDICT: VERIFIED`, PR28j's the Cyrillic letter U+043E in place of an `o`.

**What agrees with them, and why that is not independence.** A private evaluator, kept out of the repository, gives all
sixty expectations. The publisher's rounding function gives all seventeen rows of `percentages`, and agrees with that
evaluator on 20,000 pools made at random. One session wrote §9.9, the evaluator, these vectors and the publisher's route
(`CLEANROOM.md`). `publisherWitness` is `null`: the publisher's route has not been run against these rosters.
