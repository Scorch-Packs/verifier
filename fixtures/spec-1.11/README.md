# SPEC 1.11 published-entry-set vectors

The machine-readable half of `SPEC.md` §13.16. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, each entry's class and hash, each commitment's binding, and each entry set's C12 outcome — with the rule that decided it (`failedAt`), the page it was found on, and, where it was recomputed, the digest, the identifier count and the page count — and the report classes and verdict. Also the public-identifier vectors (`publicEntryIds`), the sets (`identifiers`), the digests over them (`entrySetVectors`), the honest documents (`documents`), and `supersedes` — every SPEC 1.9 expectation 1.11 changes (below). |
| `s01-…` to `s20-…` | `entries.json` (a §9.1 document), `commitment-2.json`, `-3.json` and `-4.json` (§9.6), and the entry-set pages (§9.7) saved as `entry-set-<seq>-<page>.json`, page 1 first, exact bytes. |

**The page file name is not in the specification.** §9.7 addresses a page by its request — `seq`,
`after` and `limit` — and a saved page answers the walk's Nth request only if the order it was
fetched in survives. The reference verifier reads that order from the name, as it reads a
commitment document's `seq` from `commitment-<seq>.json`.

## Where the values come from

**The publisher's own code**,
run read-only with no database: `publicEntryId`
named every entry; `entrySetHash`, `drawDigitalCloseDocument`, `drawSnapshotDocument` and
`commitmentDigest` built both commitments; `entryHash` (through `entryToJson`) hashed every entry;
`buildEntriesDocument` built the entries document; and `buildEntrySetPage` built every honest page,
walked as `GET /api/transparency/entry-sets/{seq}` serves it — no cursor first, then each page's
`nextAfter`. Every adversarial page is an honest page with the one change its title names,
re-serialized as the route serializes, `JSON.stringify`. **Independently**, every public
identifier, entry-set digest, document, slot and entry hash was rebuilt from SPEC 1.11's prose in
Python with `hashlib`, `struct` and `uuid` alone, and agrees byte for byte.

Entries 1 and 2 and `commitment-2.json` are `fixtures/spec-1.9/e01-…`'s, byte for byte. The entry
ids are synthetic; the `publishedAt` values and salts are 1.9's. **Nothing here measures a
published chain.** The script that drove the publisher's code is deliberately not in this
repository, for the reason `fixtures/spec-1.7/README.md` gives.

## `supersedes`

SPEC 1.11 makes every supported `draw_digital_close` and `draw_snapshot` owe its published entry
set (C12), and no 1.9 directory holds one — 1.9 defined none, and its illustrative identifiers are
not §6.2j's form, so no conforming page could carry them. So a 1.11 verifier reports both sets of
every 1.9 run as not obtained (availability), beside whatever 1.9 found, and the three runs that
verified — E01, E08a and E11b — read INCOMPLETE. **No 1.9 file changed**;
`tests/test_spec_1_9_close_and_snapshot.py` reads this block, and
`tests/test_spec_1_11_entry_sets.py` pins that only `availability`, the verdict and the new
`entrySets` moved.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_11_entry_sets.py`.
