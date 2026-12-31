# Dev-chain fixtures

Artifacts from the Scorch **dev** transparency chain, captured 2026-08-21. Two entries, 121
cards, six editions. Every holder is a `rehearsal-*@scorch.invalid` fixture account — there is
no customer data here, and the leaf sets carry only salted commitments in any case.

| File | Where it came from |
|---|---|
| `leaf-set-1.json`, `leaf-set-2.json` | `GET /api/transparency/leaf-sets/{seq}`, byte for byte |
| `leaf-set-{seq}.headers` | the response headers as received, for the record |
| `leaf-set-{seq}.etag` | the digest from that `ETag`, in the sidecar name the verifier reads |
| `proof-*.json` | `GET /api/transparency/proof?…` |
| `anchors-1.json`, `anchors-2.json` | `GET /api/transparency/anchors/{seq}` |
| `entries.json` | **not served by anything when it was captured — dumped from the database.** See below. |

## `entries.json` is not a published artifact, and that is the point

`SPEC.md` §9.1 requires `GET /api/transparency/entries`. When these files were captured, on
2026-08-21, Scorch did not serve it: the `/transparency` page rendered the head entry only, as
HTML, and the sole machine-readable route to a historical entry's full field set was the
inclusion-proof endpoint, which needs the caller to know an `(editionId, serialNo)` in that entry.

So this file is the chain **as that endpoint would have served it**, produced by querying the
database directly, so that the verifier could be exercised end to end. It is a sample, and not
evidence about the live record.

**The route has been open on the live site since 2026-12-28, and anyone can run the check from
it** (`SPEC.md` §12, *Measured on the live site*): `python -m verifier --base-url
https://scorchpacks.com`.

`correctsSeq` and `correctionReason` are normalised to `0` and `""` on a daily entry, matching
what the chain preimage actually hashes and what the proof endpoint already emits for the same
fields.

**The `.etag` sidecars are why §9.2 is exercised at all here.** The README used to say the
`.headers` files were "kept for the `ETag`" and nothing read them, so a `--dir` run never bound
the bytes it received to the digest the publisher declared. Found by review — a fixture whose
README describes a check it does not enable.

## What these fixtures do and do not exercise

- **OpenTimestamps** — as far as the proof. Entry 1's row is marked `confirmed` and its proof
  carries a Bitcoin attestation naming block height 963361; entry 2's is still pending, which is
  an ordinary state and a useful second case. The height is read from the file: no block was
  checked, so neither row is an external confirmation (SPEC §10.4.1). *(This line read "fully",
  and "entry 1's proof is confirmed", until SPEC 1.15 — the publisher's label repeated as a fact
  nobody here had checked.)*
- **RFC 3161** — only as far as the token. Both `rfc3161` rows carry `certificateChain: null`
  and `revocation: null`. These two were written by hand, before the publisher captured any validation
  material. **A green run over these fixtures says nothing about how that is captured.**
