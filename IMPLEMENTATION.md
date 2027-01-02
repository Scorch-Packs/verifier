# Notes for people changing the code

To run the checker, read `README.md`; for its options, `USAGE.md`. Section numbers (§) are `SPEC.md`'s.

**The code is written against SPEC 1.37.** It uses Python's standard library and nothing else, on Python 3.9 or
newer.

## Three rules the code keeps

1. **Three kinds of answer are never mixed.** *Integrity*: something was read and does not add up. *Capability*:
   this program does not implement it. *Availability*: it was not obtained. Only the first says anything against
   the record (§0.3). In the code it is `chain.Category`.
2. **Nothing read from outside is trusted to be shown.** A value a report repeats goes through `display.py`: quoted,
   cut and escaped.
3. **Everything read is bounded**, by counting and never by a clock, so the same input gives the same answer on every
   machine.

## Where things are

| Module | What it does |
|---|---|
| `verifier/__main__.py` | The command line, the order of a run, the conformance table C1 to C20 (§12) |
| `verifier/fetch.py` | Gets the record over HTTPS or from a folder, and asks again when the website says to wait |
| `verifier/entries_pages.py` | The walk over the entries' pages (§9.1) |
| `verifier/chain.py` | Entries: their formats, types, hashes and links (§6) |
| `verifier/canonical_json.py`, `verifier/hashes.py` | The one spelling of JSON that is hashed (§1), and card details (§2.2) |
| `verifier/leaf.py`, `verifier/commitment.py`, `verifier/merkle.py` | One card's leaf (§3), its holder commitment (§4), the tree (§5) |
| `verifier/leafset.py`, `verifier/proof.py` | A published list of cards (§7), and one card's proof (§8) |
| `verifier/commitment_document.py` | The documents a giveaway's or a supply entry's hash stands for (§6.2f to §6.2q) |
| `verifier/entry_set.py`, `verifier/entry_set_pages.py` | A giveaway's set of entries (§6.2g, §9.7) |
| `verifier/void_references.py`, `verifier/reschedule_references.py` | Whether a voided or rescheduled giveaway names the right entries (§6.2k, §6.2o) |
| `verifier/draw_ranking.py`, `verifier/entrant_inclusion.py` | A giveaway's ranking (§6.2v), and whether an entry is in it (§6.2w) |
| `verifier/supply.py` | The limit on numbered cards, and a holder's evidence (§6.2p to §6.2u) |
| `verifier/pull_rates.py` | The numbers behind the pull rates (§9.9). It names no series and no group, and must not: every name comes from the document |
| `verifier/anchors.py`, `verifier/rfc3161.py`, `verifier/der.py`, `verifier/x509.py`, `verifier/signatures.py` | Outside timestamps (§10) |
| `verifier/report.py`, `verifier/display.py` | The report, its limits (§11), and showing outside text safely |
| `verifier/answers.py` | What was asked about a giveaway, answered in plain words (§11) |
| `quicknet/` | The drand Quicknet checker (§10.5). It imports nothing of `verifier/` |

## The sample files, and the tests that hold the code to them

A version with no directory of its own has its cases in `SPEC.md` §13, and the test named after it builds them.
**A vector never changes.** Where a later version reads one differently, the later directory's `MANIFEST.json` says so
under `supersedes`.

| Path | What it holds | Tests |
|---|---|---|
| `fixtures/dev-chain/` | A small real chain from Scorch's development database, entry format 1, with its timestamps | `tests/test_dev_chain_fixtures.py` |
| `fixtures/quicknet/` | Published test values for the drand Quicknet checker | `tests/test_quicknet_*.py` |
| `fixtures/spec-1.7/` | §13.9 to §13.12: entry format 4, one directory per case. A key its manifest omits from an `expect` block is **not specified** by that vector, never zero and never false | `tests/test_spec_1_7_conformance.py`, `tests/test_spec_vectors_1_7.py` |
| `fixtures/spec-1.8/` | §13.13: `draw_open` and its commitment document | `tests/test_spec_1_8_draw_commitments.py` |
| `fixtures/spec-1.9/` | §13.14: a close, a snapshot and their entry-set digests | `tests/test_spec_1_9_close_and_snapshot.py` |
| `fixtures/spec-1.10/` | §13.15: the rarity ladder | `tests/test_spec_1_10_rarity_ladder.py` |
| `fixtures/spec-1.11/` | §13.16: published entry sets and their pages | `tests/test_spec_1_11_entry_sets.py` |
| `fixtures/spec-1.12/` | §13.17: `draw_void` | `tests/test_spec_1_12_draw_void.py` |
| `fixtures/spec-1.13/` | §13.18: RFC 3161 timestamps, honest and forged | `tests/test_spec_1_13_rfc3161.py` |
| `fixtures/spec-1.14/` | §13.19: a close whose members are sealed | `tests/test_spec_1_14_sealed_close.py` |
| `fixtures/spec-1.17/` | §13.22: one serial issued twice | `tests/test_spec_1_17_issuance_episodes.py` |
| `fixtures/spec-1.18/` | §13.23: entry format 5 and the leaf's secret nonce | `tests/test_spec_1_18_issuance_nonce.py` |
| `fixtures/spec-1.19/` | §13.24: the daily list that keeps new holders private | `tests/test_spec_1_19_cohorted_listing.py` |
| `fixtures/spec-1.20/` | §13.25: `draw_reschedule` | `tests/test_spec_1_20_draw_reschedule.py` |
| `fixtures/spec-1.21/` | §13.26: the Unicode form of hashed text | `tests/test_spec_1_21_unicode_form.py` |
| `fixtures/spec-1.22/` | §13.27: card details, version 2 | `tests/test_spec_1_22_metadata_v2.py` |
| `fixtures/spec-1.23/` | §13.28: the limit on numbered cards. Rebuilt by its `generate.py --check` | `tests/test_spec_1_23_supply.py`, `tests/test_spec_1_23_vectors.py` |
| `fixtures/spec-1.24/` | §13.29: a giveaway's ranking, and whether an entry is in it. Rebuilt by its `generate.py --check` | `tests/test_spec_1_24_draw_ranking.py` |
| `fixtures/spec-1.32/` | §13.35: the daily pack line. Rebuilt by its `generate.py --check` | `tests/test_spec_1_32_pack_commitments.py` |
| `fixtures/spec-1.34/` | §13.36: the numbers behind the pull rates. Rebuilt by its `generate.py --check` | `tests/test_spec_1_34_pull_rates.py` |
| `fixtures/spec-1.37/` | §13.37: a close that states no count. Rebuilt by its `generate.py --check` | `tests/test_spec_1_37_sealed_count.py` |

Run everything with `python -m unittest discover`. It takes several minutes; one module at a time
(`python -m unittest tests.test_chain_and_commitment`) is quicker while you work.

A test is only worth having if it can fail. When you add a check, break it on purpose in a copy of the tree and see
that a test notices.

## The six steps of a proof

| Specification | Code |
|---|---|
| §8's six steps | `proof.verify_proof`. Step 6 compares **twelve** members of the entry at formats 1 to 3, and **thirteen** at formats 4 and 5 |

## What is not done, and what is bounded

None of this changes a verdict on a well-formed artifact of a size the publisher makes.

| Specification | What is missing or limited |
|---|---|
| §9.2 | The HTTPS fetch path is exercised with `http_get` stubbed (`tests/test_entries_envelope.py`), which covers discovery and not the socket, and with the opener stubbed (`tests/test_asking_again.py`), which covers what is asked again and the wiring that hands `classify_status` a response body. The §9.7 walk is the same: its requests, cursors and bounds are exercised against a stubbed `http_get` (`tests/test_spec_1_11_entry_sets.py`), never against a live origin, which had published no entry set on 2026-12-31 (§12). §9.1's walk (1.16) is the same: its requests, pin, cursors and bounds are exercised against a stubbed `http_get`, and one transport failure through a stubbed opener (`tests/test_spec_1_16_entries_walk.py`), and, since the publisher opened the route, by hand against its live site: 40 entries in one page on 2026-12-31. A walk of more than one page has not met a live origin. |
| §9.1 | **A page refused as too large is not retried at a smaller `limit`.** §9.1 lets a verifier walk on at a smaller limit after a publisher's `503` for a page beyond its own response bound; this build reports the run not obtained — availability — and does not. A page holds at most 1000 entries of under 1 KB each unless a correction's reason is long, so no honest page is near either bound today. |
| §7.2 / §7.3 | The leaves of a leaf set in a leaf format this build does not implement are not read and its root is not recomputed, so beside an entry it does **not** support, altered leaves, or an altered `merkleRoot` or `salt`, read as a capability limit: those two are checked for their form only. `entryHash` and `publishedAt` are compared with the entry's, and `leafCount` with the number of leaves. |
| §10.3.6 | **Revocation is not checked**, as the specification says: nothing is fetched, and a captured `revocation` answer is reported as the publisher recorded it, its response unverified. Stated in every report under LIMITS OF THIS PARTICULAR VERIFIER. |
| §10.3.4 | RSASSA-PSS, EdDSA, SHA-1 signatures, curves other than P-256 and P-384, and RSA keys outside the sizes the specification defines (a public exponent of 2^256 or more among them) are not implemented: a token using one is a capability finding and is not counted. |
| §10.3.6 | One anchor's certificate-path search has two passes. The first tries ordinary keys, a trust root's or another's, wherever they are met; the second tries what the first put off — dearer keys, the reader's roots before others and then the cheapest first, and last certificates that cannot have signed — and, from each of those that did sign, searches on: ordinary certificates met there are tried as they are met, and so is a trust root, whatever its key costs. Each pass stops after 1024 steps — a certificate visited at a depth, or a signature checked — or sooner, where its RSA checks would together cost more than sixteen of the dearest §10.3.4 defines, and passes over candidates after the first 16384 it looks at; a search a bound cut short that found no path reports capability. A check that computes nothing costs nothing. A trust root of a dear key is counted apart, in no steps and against a cost bound of its own. An honest chain takes a handful of each; the bounds keep certificates that all name one another from multiplying the work, and do not make every anchor quick (below). |
| §10.3.9 | All the RFC 3161 anchors of a run may together cost 256 of the dearest checks §10.3.4 defines, beyond an allowance each has of its own. One left unjudged for that reason is a capability limit and is not counted. Counted from key sizes, steps and candidates, never timed (below). |
| §10.3.10 | At most 65,536 DER values are read of one RFC 3161 anchor, its token and certificates together. An anchor that holds more is a capability limit and is not counted, and what is wrong with the rest of it is not reported (below). A name shown in the report is read apart from that count. |
| §9.8 | At most 1,500,000 JSON values are read of a leaf set, or of a run held whole in one document, and 262,144 of any other. A document that holds more is a capability limit and is not read, so what is wrong with it is not reported, and in a folder it is not known for what it is (below). The largest leaf set this build downloads, 64 MB, can hold 1,320,000. |
| §10.4.2 | At most 1,024 attestations are read of one OpenTimestamps proof, and 128 ops followed on one path. The walk stops there as at an op this build does not implement: a capability limit, never integrity. The two real proofs here hold two attestations and one, and the longer path is 77 ops. |
| §10.3.7 | An anchor of a **later** entry, which the specification lets a verifier use through the chain, is not used: this build asks an entry's own anchors only, and says so. |
| §10.4.1 | **No Bitcoin block is checked**, as the specification says: it defines no source of block headers, so this build counts no OpenTimestamps anchor. Nor does it execute a proof's ops, so it computes no commitment a block could be compared with; a Bitcoin attestation's height is reported as read from the file. Stated in every report under LIMITS OF THIS PARTICULAR VERIFIER. |

## What crafted files can cost

Measured with Python 3.13 on one machine, one run each. They are the worst found, not a proof that nothing is worse.

| What | At most |
|---|---|
| Memory for one crafted leaf set at the 64 MB a download may be | about 1.3 GB |
| Memory for one crafted timestamp at that size | about 1 GB |
| Memory for a real leaf set of 60 MB | about 450 MB |
| Time for crafted certificates, for a whole run | about forty seconds, beyond what honest timestamps of that size take |
| Time for 64 MB of honest P-384 timestamps | about 10 minutes |

One timestamp may spend an allowance of its own, and a run has a shared one beyond that. An honest run may hold any
number of timestamps that each stay inside their own allowance: a signature and three more checks under ECDSA P-384 keys, or
seven more under RSA keys of up to 8,192 bits with exponent 65537. Outside that, a run may hold about 300 whose own
signature is under the dearest key §10.3.4 defines (worked out from the bound), or about 1,800 with eight P-384
certificates each (measured), before the rest read as a capability limit.
