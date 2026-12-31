# SPEC 1.13 RFC 3161 vectors

The machine-readable half of `SPEC.md` §13.18. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: the trust roots it supplies (`tsaRoots`, by label), each token's `genTime`, accuracy and signer as built (`tokens`), its files and their SHA-256, and its `expect` — **C14's outcome for every `rfc3161` row** (and the §10.3.1 check that decided it), §10.3.7's answer for a row of an entry whose bound document names a round, the count of `rfc3161` anchors counted, C14's status, the report classes and the verdict. Also the three roots (`roots`), the round and its scheduled instant (`round`), and three records kept apart from `expect`: `opensslWitness`, `publisherWitness` and `baseline` (below). |
| `roots/` | The three certificates the vectors supply as trust roots, PEM: **A** (`root-a.pem`), the root every honest token chains to; **B** (`root-b-self-made.pem`), another root entirely; and **A-impostor** (`root-a-impostor.pem`), root A's subject with another key. Test roots that certify nothing — never anything to configure anywhere else. |
| `tNN-*/` | One directory per directory-shaped vector: `entries.json` (a §9.1 document) and the anchor bundle (`anchors-<seq>.json`, §10.2); T38b, T60 and T67 also carry §13.17's W01 documents and entry-set pages, byte for byte. T02 and T03 reuse T01's directory and T61 reuses T60's, with other roots. |

## Where the values come from

**From the prose, first.** §10.3 was written before any of these bytes existed, and every `expect`
block was written from §10.3, §12's C14 and §13.18 by hand, never by running a verifier.

**The bytes are other implementations'.** Every certificate was built by the `cryptography`
package, from keys derived from fixed labels, under an organisation that says it certifies
nothing; every token's CMS `SignedData` — signed attributes, ESS attribute and signature — is
OpenSSL 3.0.13's (`openssl cms -sign`), over a `TSTInfo` written from RFC 3161 §2.4.2; and T12's
every byte is OpenSSL's own timestamp authority's (`openssl ts -reply`). T23, T24 and T26 are
OpenSSL's output edited as their titles say. No private key is in this repository.

**Three records, kept apart from `expect`, none of which wrote any of it:**

- `opensslWitness` — OpenSSL's `ts -verify` over every token, after the vectors were built. It
  accepts T39's and T40's out-of-range accuracy, T44's SHA-1 signature, T45's critical extension and
  T47's trailing zero, all of which §10.3 refuses; it calls T43's valid RSASSA-PSS signature a
  failure; and it knows nothing of `confirmedAt`, `publishedAt` or a round.
- `publisherWitness` — the publisher's own token verifier, `verifyTimeStampToken`,
  extracted read-only and
  run after this revision's verifier and every `expect` block were written. It reads the token
  alone, so it verifies T33, T35, T36, T37 and T37b, whose faults are in the row, and refuses T07
  and T42, whose certificates are in the bundle. Where it asks §10.3's question it agrees, except
  that it accepts T45's critical extension and T47's trailing zero and calls T46's version 2
  malformed; its answers for T60's seven rows and T67's are §10.3.7's. Eight of its `detail` texts, those that
  say no trust anchor is configured, had the name of a setting taken out of them.
- `baseline` — SPEC 1.12's reference verifier, over every directory before this revision's verifier was written. It counted
  every token from T04 to T31 — a self-made root, a zeroed signature and a bare `TSTInfo` among
  them — counted T37's and T37b's while failing them, and failed T38 and T38b, honest tokens.

The scripts that built the vectors and drove both witnesses are deliberately not in this
repository, for the reason `fixtures/spec-1.7/README.md` gives.

## Nothing earlier moved

No 1.7–1.12 fixture changed, and no earlier expectation moves: none of them carries an `rfc3161`
anchor. The dev chain's two FreeTSA rows, which do, are untrusted under every root this repository
holds — `tests/test_spec_1_13_rfc3161.py` shows them confirmed only when a test hands the verifier
FreeTSA's root, as a reader holding it would.

## Omitted keys

A key an `expect` block omits is **not specified** by that vector — never zero, never false
(`omissionRule`). Every key that is listed is asserted by `tests/test_spec_1_13_rfc3161.py`.
