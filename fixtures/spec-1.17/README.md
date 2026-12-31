# SPEC 1.17 issuance-episode vectors

The machine-readable half of `SPEC.md` §13.22. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, each entry's class and hash, each leaf set's binding, each proof's class, the integrity count and the reference verdict. Also the serial and its two episodes (`serial`, `episodes`), episode B's leaf and I03's two leaves (`leaves`), and entries 3 and 4's preimages as labelled byte segments (`hashVectors`). I02's `sameBytesAs` names the SPEC 1.7 files its documents must equal. |
| `i01-later-episode/` | Episode A (§13.10's card, `seq` 2) and episode B of the same serial (`seq` 3), each with its leaf set (`leaf-set-2.json`, `leaf-set-3.json`) and its proof (`proof-episode-a.json`, `proof-episode-b.json`). |
| `i02-earlier-episode-unchanged/` | The same chain, with episode A's leaf set and proof only — `fixtures/spec-1.7/v04-format4-card-issuance/`'s `leaf-set-2.json` and `proof-card.json`, byte for byte. |
| `i03-duplicate-in-one-leaf-set/` | The chain and a fourth entry, a format-3 `daily_root` whose one leaf set (`leaf-set-4.json`) holds both episodes' leaves of the serial. |
| `i04a-committed-issued-at-altered-leaf-set/` | The chain, and episode A's leaf set with its `issuedAt` restated as episode B's, nothing recomputed. |
| `i04b-committed-issued-at-altered-proof/` | The chain, episode A's honest leaf set, and episode A's proof with `leaf.issuedAt` restated the same way, its `leafHash` kept. |

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.17/<vector>`.
Entries 1–3 are published as the publisher served a format-4 entry when 1.17 was written, without `drawOpenSeq`,
so every run carries §13.12's publisher conformance notes.

## Where the values come from

**SPEC 1.17's prose alone** — §3.2's leaf, §4's v2 commitment, §5.1, §6.3's format-3 and format-4
preimages and §7's leaf set — with `hashlib` and `struct`, by a script that imports neither this
repository's verifier nor the publisher's code. Its positive control: the same script reproduces
§13.9's zero-leaf entry, §13.10's `card_issuance` and §13.11's leaf set and proof byte for byte,
which is also what I02 asserts.

**There is no publisher witness.** When these were written the publisher wrote no second episode of any
serial. The tampered documents of I04a and I04b have no
honest witness by their nature.

Holders, editions, hashes and salts are synthetic, and the instants are illustrative. **Nothing
here measures a published chain.** The script is deliberately not in this repository, for the
reason `fixtures/spec-1.7/README.md` gives; `MANIFEST.json` lists every new preimage segment by
segment instead, so each byte can be checked against the prose by hand.
