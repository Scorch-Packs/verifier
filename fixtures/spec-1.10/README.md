# SPEC 1.10 rarity-ladder vectors

The machine-readable half of `SPEC.md` §13.15. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, the class of its entry, the tier lines whose order a verifier cannot check (`tierLimits`), the out-of-order pair it must name (`outOfOrder`), the leaf set's binding and each proof's class, and the report classes and verdict. Also the ladder and where it was read (`ladder`), the whole synthetic ledger (`ledger`), every leaf hash and holder commitment (`leaves`), each entry preimage as labelled byte segments (`hashVectors`), and `supersedes` — the one SPEC 1.7 expectation 1.10 changes (below). |
| `r01-genesis-ladder-daily-root/` | A format-3 daily root over all six tiers (`entries.json`, a §9.1 document), its leaf set (`leaf-set-1.json`, §7) and two inclusion proofs (`proof-epic.json`, `proof-ignition.json`, §8), exact bytes. |
| `r02-ladder-out-of-order/`, `r03-unknown-tier/` | `entries.json` only. |

## Where the values come from

**The publisher's own publish path**,
run read-only over a synthetic ledger: its leaf builder
and holder commitments (`leavesFrom`), its tier statistics and coarsening (`tierStatsFrom`,
`coarsenTierStats`) over rows deliberately listed out of tier order, its tree, its entry encoder
(`entryHash`), its leaf-set and entries-document encoders, and its proof builder, served as its
proof route serves it (`{"found": true, ...}`). **Independently**, every leaf hash, holder
commitment, the root, the tier statistics and each entry preimage were rebuilt from SPEC 1.10's
prose in Python with `hashlib` and `struct` alone, and agree byte for byte.

The publisher's entry encoder checks neither the order of the tier lines nor their names, so R02's
exchanged array and R03's unknown name were handed to it as given and hashed by it; only a
verifier refuses R02.

Holders, editions, artwork and metadata hashes and the salt are synthetic, and the `publishedAt`
is illustrative. **Nothing here measures a published chain.** The script that drove the
publisher's code is deliberately not in this repository, for the reason
`fixtures/spec-1.7/README.md` gives.

## `supersedes`

SPEC 1.10 replaces the rarity ladder, so a 1.10 verifier says something different about
`fixtures/spec-1.7/v03-format3-daily-root/` from what 1.7's manifest records: its second tier is
`chase`, a name the publisher retired before any entry it published committed one, and 1.10 keeps
no reading for it. The entry is still supported and its hash still reproduces; that line's order
is not checked, which is a capability limit, and the verdict moves from VERIFIED to INCOMPLETE.
**No 1.7 file changed**; `tests/test_spec_1_7_conformance.py` reads this block after 1.8's, applies
it to V03, and pins that nothing else is superseded.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_10_rarity_ladder.py`.
