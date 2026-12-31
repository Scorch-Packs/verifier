# SPEC 1.18 nonce-bearing-issuance vectors

The machine-readable half of `SPEC.md` §13.23. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, its expected verdict, chain-problem count and the classes it names, and what SPEC 1.17's verifier, unchanged, reported for it (`spec117Witness`). Also the two chains' public entries (`chains`), the two disclosed leaves (`disclosedLeaves`), W's commitment, leaf and entry, Q1's entry and P1's leaf as labelled byte segments (`hashVectors`), the attack's inputs (`universe`, `holders`, `attackTiming`), and the `supersedes` block restating what a 1.18 verifier says of §13.12's V08, V11c, V11d, V12d and V12e. |
| `n01-format-5-valid/` | Chain A — §13.9's zero-leaf entry, then §13.10's card issued at entry format 5 — with its leaf set (`leaf-set-2.json`, leaf format 4) and its proof (`proof-card-w.json`). |
| `n02-before-certification/` | Chain L's walk to `seq` 5, three pages of two (`entries-1.json` to `entries-3.json`), and nothing else: the public feed the moment packs Q and P were issued. |
| `n03a-…`, `n03b-…` | Chain A with the disclosed leaf set, then the proof, carrying a nonce whose last bit is flipped. |
| `n04a-…`, `n04b-…`, `n04c-…` | Chain A with the disclosed leaf set, then the proof, at leaf format 4 with no `leafNonce`; and the card served as a leaf-format-3 leaf set, its nonce dropped and the entry's root kept. |
| `n05-format-4-unchanged/` | N02's pages with §13.10's format-4 leaf set and proof — `fixtures/spec-1.7/v05-format4-draw-open-seq-present/`'s, byte for byte. |
| `n06a-…`, `n06b-…`, `n06c-…` | Chain L with `seq` 2 rewritten and rehashed; with `seq` 3's `publishedAt` moved; and with `seq` 2 rewritten and `seq` 3's link restated to it. |
| `n07a-…`, `n07b-…` | Chain L with `seq` 4's `entryType` restated as `draw_snapshot`; and its `formatVersion` restated as 4. |
| `n08a-snapshot-as-issuance/` | `fixtures/spec-1.9/e01-open-close-snapshot-bound/`'s chain with its `draw_snapshot` restated as a format-5 `card_issuance`, and the open's and close's documents byte for byte. |
| `n08b-daily-root-as-issuance/` | Chain L with `seq` 1, a `daily_root`, restated as a format-5 `card_issuance`. |
| `n09-never-certified/` | A later walk of chain L, to `seq` 6, with §13.10's documents and pack P's: pack Q's are never published. |
| `n10-certified-later/` | N02's pages, byte for byte, and pack P's leaf set and proof. |
| `n11-nonce-on-the-entry/` | N02's pages with P1's real `leafNonce` added as a member of its entry at `seq` 5 and nothing else — pages 1 and 2 byte for byte: malformed (§6.2m), FAILED. Added after an independent review, from N02's bytes and the nonce N10 discloses, not by the script below. |

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.18/<vector>`.

## Where the values come from

**The 1.18 design, encoded with `hashlib` and `struct`** — §3.2's leaf at leaf formats 3 and 4, §4's
v2 commitment, §5.1, §6.3's format-3, format-4 and format-5 preimages, §7's leaf set, §8's proof and
§9.1's page — by a script that imports neither this repository's verifier nor the publisher's code.
**Not from SPEC 1.18's prose alone:** the script was written in the session that wrote 1.18, from
the design, before the 1.18 text of §3.2, §6.2m and §6.3 existed, so the prose is held to these files rather
than these files derived from it. Its positive control:
the same script reproduces §13.9's zero-leaf entry, §13.10's `card_issuance` and the three wrong
values of §13.10's mistakes table, §13.11's leaf set byte for byte, and §13.22's episode B, before
any new value was written. N05's and N08a's borrowed documents are read from the files named above
and written unchanged.

**The nonces are random.** W's and P1's are in their disclosed leaf sets and proofs, as a disclosure
publishes them. **Q1's, Q2's and R1's are in no file of this repository**: their issuances are never
disclosed here, so nobody can recompute their leaves — which is what N09 is for. Their entries,
their roots included, are public and reproduce like every other.

**There is no publisher witness.** When these were written the publisher wrote no entry at format 5. Holders,
editions, hashes and salts are
synthetic, and the instants are illustrative. **Nothing here measures a published chain.** The
script is deliberately not in this repository, for the reason `fixtures/spec-1.7/README.md` gives;
`MANIFEST.json` lists every new preimage segment by segment instead, so each byte can be checked
against the prose by hand.
