# SPEC 1.19 privacy-cohorted-listing vectors

The machine-readable half of `SPEC.md` §13.24. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, its expected verdict, chain-problem count and classes, and what SPEC 1.18's verifier, unchanged, reported for it (`spec118Witness`). Also the accounts and cards, and for each of chains C, D, P and R (`chains`): its plan of issuances and departures, its entries, its issuance instants, its vacancy values, and §6.2n's rule applied at every listing (`listingTrace`: the holdings and their paths, the previous and the new public attribution, the true removals and additions, which additions are fresh and which re-enter, the cards riding along, the accounts counting towards each floor, what was released, the listing and its vacant leaves, the published `tierStats` and, beside them, `liveHolderTierStats` — what statistics from live holders, the defect a review found, would have published — and `r1Counting` — what counting over attributions, the defect a second review found, would have released and what a reader would have seen move — and `r2Counting` — what counting every true addition, re-entries included, would have released). And B1's leaf, entry 9's preimage and chain D's entry 11 as labelled byte segments, with three wrong values (`hashVectors`). |
| `l01-listing-valid/` | Chain C's walk to `seq` 13, three pages of five; the leaf sets of the genesis entry and of the six format-5 listings (`seq` 4, 7, 9, 11, 12, 13); B1's proof against listing 9 and A2's — vacant — against listing 11. **No `card_issuance` document**: a pack's are sealed. |
| `l02-holder-evidence/` | L01's three pages, byte for byte, and holder A's sealed issuance evidence: A1's leaf set (`seq` 2) and A2's proof (`seq` 3). |
| `l03a-…`, `l03b-…` | L02 with A1's leaf set's `serialNo` moved by one; and with A2's proof's `issuedAt` moved 1 ms, its `leafHash` kept. |
| `l04-issued-at-on-the-listing/` | L01's pages and listing 9 with each card's issuance instant added to its leaf as `issuedAt`, its root unchanged. |
| `l05-listing-at-leaf-format-3/` | L01's pages and listing 9 served at leaf format 3, `issuedAt` in every leaf, the root recomputed at leaf format 3. |
| `l06-listing-without-draw-open-seq/` | L01's walk with entry 4's `drawOpenSeq` removed, its stored hash kept. |
| `l07-listing-restated-as-format-3/` | L01's walk with entry 9's `formatVersion` restated as 3 and its `drawOpenSeq` dropped, its stored hash kept. |
| `l08-withheld-deltas/` | Chain D's walk to `seq` 20 and every listing's leaf set (the genesis's and listings 4, 7 and 9 L01's, byte for byte), and A2's proof against listing 14, where it is vacant: B's one-card pack reversed alone (11, withheld, `common` still `3, 3, 1`); B1 issued again to A before its removal released, which cancels it — B1 rides along (13); A's and C's removals waiting (14); E's, G's and J's additions admitted (17); A's, C's and E's removals released (18); C1 issued again to K after its public removal, a true addition, withheld (20). |
| `l11-re-entries-are-no-cover/` | Chain R's walk and its listings' leaf sets: S1, T1 and U1 listed (5) and removed (6); S1 and T1 issued again to A and B beside C's fresh two-card pack W, a welcome card and a Recipe output — only C votes, withheld (13); E's and G's fresh packs make three fresh voters (16), and all eight enter, the re-entries riding along. |
| `l10-holder-changes-do-not-pad-a-cohort/` | Chain P's walk and its listings' leaf sets: X and Y issued again to A and G while listed, C's two-card pack reversed and E's two-card pack bought. Counted over attributions six accounts would vote and C's pack would leave alone and E's enter alone; counted over identities only C and only E count, and listing 13 is listing 8's. |
| `l09-two-episodes-holder-evidence/` | L08's pages, byte for byte, with A's leaf set for B1's second episode (`seq` 12) and B's proof for its first (`seq` 5). |

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.19/<vector>`. L02 is
how a holder's sealed evidence is checked: the walk's pages and the holder's documents in one folder,
nothing asked of a document endpoint.

## Where the values come from

**The 1.19 design, encoded with `hashlib`, `struct` and `json`** — §3.2's leaf at leaf formats 3, 4
and 5, §4's v2 commitment, §5.1's tree and §5.2's paths, §6.2n's release rule, §6.3's format-3 and
format-5 preimages, §7's leaf set, §8's proof and §9.1's page — by a script that imports neither this
repository's verifier nor the publisher's code. **Not from SPEC 1.19's prose:** the script was written
from the design before 1.19's text of §3.2, §6.2n and §9.2 existed, so the prose is held to these files rather
than these files derived from it. Its positive control:
the same script reproduces §13.9's zero-leaf entry, §13.23's W — commitment, leaf hash and entry hash —
N01's leaf set and walk page byte for byte, and a §5.3 recomputation of every audit path of every tree
up to seven leaves, before any new value was written.

**The nonces and the vacancy values are random**, drawn once from a cryptographically secure
generator. After a first review the script was revised — §6.2n's rule over public
attributions, chain D added — and rebuilt every vector from the same random values: L01–L07 came out
byte for byte as before; after a second, which made the cohorts count only card
identities that visibly enter or leave, again — L01–L07 unchanged, chain D revised and chain P new; and after
a third correction, for cards that re-enter, once more — every earlier vector byte for byte the same, and
chain R new. The six issuances' nonces are in no public file of L01: A1's and A2's are in A's evidence
(L02), as a holder holds them, and B1's, D1's, C1's and A3's are in no file of this repository.

**There is no publisher witness.** When these were written the publisher wrote no whole-ledger entry at format
5 and implemented no leaf format 5.
Accounts, editions, hashes and salts are synthetic, and the instants are illustrative. **Nothing here
measures a published chain.** The script is deliberately not in this repository, for the reason
`fixtures/spec-1.7/README.md` gives; `MANIFEST.json` lists the new leaf and preimage segment by
segment instead, so each byte can be checked against the prose by hand.
