# quicknet — an independent verifier for drand Quicknet beacons

**Status: development work, not released, not formally verified.** This document is written for a
cold security review: it states what the engine decides, where every constant and algorithm came
from, the mathematics a reviewer has to check, what the tests do and do not establish, and what is
left open. Nothing here is a proof.

## What it decides

Given a round number and a 48-byte signature — and optionally a randomness value someone claims for
that round — the engine answers one of four things (`taxonomy.py`):

| Outcome | Meaning |
|---|---|
| `verified` | The signature is the valid BLS signature on this round under Quicknet's group key, and the randomness is SHA-256 of it (and equals any supplied value). |
| `malformed` | The input is not a well-formed instance of what this scheme publishes. Nothing cryptographic was tested. |
| `unsupported` | Another chain or scheme. Says nothing about the beacon's integrity. |
| `integrity-failure` | Well-formed and checkable, and the cryptography does not hold. |

Every non-`verified` answer carries one `Reason` (`point-not-on-curve`, `point-not-in-subgroup`,
`signature-does-not-verify`, `randomness-mismatch`, `unsupported-chain`, ...) and the input field
it concerns, plus the ordered list of steps that WERE established before it stopped. Each reason
belongs to exactly one outcome; the tests assert the mapping is total. A point that is not on the
curve is never reported as wrong randomness, and a beacon from another chain is never parsed far
enough to be called malformed.

```python
from quicknet import verify_beacon
result = verify_beacon(123, "b75c69d0b72a5d906e854e808ba7e2accb1542ac355ae486d591aa9d43765482e26cd02df835d3546d23c4b13e0dfc92")
result.outcome      # Outcome.VERIFIED
result.randomness   # 'fb8f7bc29bf24db51871ec8c79f3a1e4bd0557bc0dfcee9ed1d924e69d1c60dc' (derived, never passed through)
result.as_dict()    # JSON-ready
```

`verify_beacon_record` takes drand's own JSON beacon object. `verify_beacon_on_chain` runs the same
engine against caller-established parameters of another chain with the same scheme; it exists for
drand's test networks and must never be given parameters supplied by the party whose randomness is
being checked.

**What `verified` does not establish:** when the round was produced (only when it was scheduled,
`round_time`); that Scorch committed to the round before it existed (a later package's subject);
or anything beyond drand's own trust model — a threshold of the network's operators colluding could
sign a round early.

## Independence

* **No Scorch code, data or oracle.** Nothing imports, copies or calls the publisher's code. No vector
  in the tests came from Scorch. Scorch's website verifies beacons by delegating to the JavaScript
  library `@noble/curves`, so there was no implementation of its own of these primitives to copy. The
  construction constants were measured from the public sources below and agree with what the website's code
  declares. Two of its files are the only code of Scorch's that was read, and only their constants, header
  comment, export
  list and five-line round-message helper; none of it is an input to anything here.
* **No library.** Standard library only (`hashlib`, `struct`, `re`, `dataclasses`, `enum`,
  `functools`, `typing`), as the rest of this repository. The field tower, both groups, the point
  encoding, RFC 9380's hash-to-curve and the pairing are implemented here from the standards' text.
* **Pinned and bound key.** Quicknet's group key is pinned in `beacon.py` and the chain hash is
  recomputed from the pinned parameters at import (drand's `Info.Hash`); a substituted key cannot
  load. `verify_beacon` checks only chains in `KNOWN_CHAINS`, which holds Quicknet alone.

## Sources, as measured on 2026-10-16

rfc-editor.org, datatracker, drand.love and the drand HTTP API were not reachable from the computer this was
written on. Everything below was read from the
standards bodies' and drand's own public git repositories, at these commits:

| What | Repository @ commit | Where |
|---|---|---|
| Curve parameters, tower, twist, point (de)serialization, subgroup checks, optimal ate pairing, pairing and serialization test vectors | `cfrg/draft-irtf-cfrg-pairing-friendly-curves` @ `9a291a37d69373d928ee8d5c2f3c65d742a58105` (editor's copy) | `draft-irtf-cfrg-pairing-friendly-curves.md` |
| hash_to_curve, expand_message_xmd, simplified SWU, the 11-isogeny, the G1 suite; Appendix J/K vectors | `cfrg/draft-irtf-cfrg-hash-to-curve` @ `664b13592116cecc9e52fb192dcde0ade36f904e` (the draft-16 text approved as RFC 9380) | `draft-irtf-cfrg-hash-to-curve.md`, `poc/vectors/` |
| KeyValidate, CoreVerify, the min-sig variant, ciphersuite `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_` | `cfrg/draft-irtf-cfrg-bls-signature` @ `e647d34fa2abbfcf75c04b9e00a918d700aaa776` (draft 07) | `draft-irtf-cfrg-bls-signature.md` |
| Scheme `bls-unchained-g1-rfc9380`: DST, groups, `SHA-256(uint64be(round))`, `RandomnessFromSignature`; chain hash; round time; Quicknet chain info | `drand/drand` @ `e8dd607147c676086312b21c22d923dd6a07209a` | `crypto/schemes.go`, `common/chain/info.go`, `common/time.go`, `common/chain/info_test.go` |
| Quicknet chain info, second copy | `drand/drand-client` @ `0370e7dd5c0f09685ffea290a81af2451e97700e` | `lib/defaults.ts` |

The test vectors' sources are listed in `fixtures/quicknet/README.md`.

Measured Quicknet parameters (`beacon.py`):

```
chain hash   52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971
             = SHA-256(uint32be(3) || int64be(1692803367) || public key || genesis seed || "quicknet")
scheme       bls-unchained-g1-rfc9380
public key   83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d106451
             0d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a
genesis seed f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e
genesis      1692803367, period 3 s; round n is scheduled at genesis + (n - 1) * 3; round 0 has no beacon
DST          BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_
message      SHA-256(uint64be(round))
signature    48-byte compressed G1 point; group key 96-byte compressed G2 point
randomness   SHA-256(the 48 signature bytes)
```

These agree with every value Scorch's website uses.

## The mathematics a reviewer has to check

### Fields and groups (`fields.py`, `curve.py`)

p and r are polynomials in the BLS parameter t = −0xd201000000010000: r = t⁴ − t² + 1,
p = (t − 1)² r / 3 + t, and the G1 cofactor is h = (t − 1)²/3 with #E(GF(p)) = h·r = p − t. The
module **recomputes all three from t at import** and refuses to load on a mismatch. The G2 cofactor
h′ has no one-line formula; the tests check that [h′r] kills random points of E′.

Tower: GF(p²) = GF(p)[u]/(u² + 1), GF(p⁶) = GF(p²)[v]/(v³ − ξ), GF(p¹²) = GF(p⁶)[w]/(w² − v),
ξ = 1 + u. E: y² = x³ + 4 over GF(p); E′: y² = x³ + 4ξ over GF(p²); untwist
ψ(x′, y′) = (x′/w², y′/w³) (M-type). The Frobenius coefficients γᵢ = ξ^(i(p−1)/6) are derived from
p at import, not pasted, and the tests check the Frobenius against plain exponentiation by p.

Group law: affine chord-and-tangent with the identity, P + (−P) and y = 0 as explicit branches.
Subgroup membership: [r]P = O, the draft's normative test — complete because gcd(h, r) =
gcd(h′, r) = 1. Square roots: a^((p+1)/4) in GF(p) (p ≡ 3 mod 4); in GF(p²) by the norm (derivation
in `fp2_sqrt`). **Every candidate root is squared back before use**, so an error in a derivation can
only surface as "not a square", never as a wrong point.

### Point encoding (`encoding.py`)

The draft's deserialization procedure, compressed form only:

1. exactly 48 (G1) or 96 (G2) bytes;
2. the metadata byte's top three bits are not 0x20, 0x60 or 0xE0; the compression bit is set;
3. if the infinity bit is set, everything else is zero (and the result is the identity);
4. x < p (each GF(p) coefficient of x for G2, which is stored **x₁ then x₀**);
5. x³ + b is a square — otherwise there is no point;
6. y is the root whose `sign` matches the S bit, where `sign` is the serialization rule
   (y > (p−1)/2; for GF(p²) the imaginary part decides unless it is zero) — **not** RFC 9380's
   parity `sgn0`, which is a different function;
7. the point is in the prime-order subgroup.

**Uniqueness.** With one accepted form, x reduced below p, y fixed by the sign bit and the
identity's spare bits forced to zero, every group element has exactly one accepted encoding. That
matters more here than almost anywhere: the randomness is SHA-256 of the signature's *bytes*, so a
second accepted encoding of one valid signature would be a second "verified" randomness for the
same round. The tests construct the x + p alias of a valid point and require it refused.

### Hash to G1 (`hash_to_curve.py`) — RFC 9380, suite BLS12381G1_XMD:SHA-256_SSWU_RO_

expand_message_xmd (SHA-256, b = 32, s = 64 bytes), hash_to_field (2 elements, L = 64),
simplified SWU on E′ (A′, B′, Z = 11 from section 8.8.1), the 11-isogeny E′ → E (Appendix E.2;
53 constants extracted mechanically from the RFC source, never retyped; x_den and y_den monic),
point addition, then clear_cofactor = [h_eff] with h_eff = 1 − t = 0xd201000000010001 — **not** h,
which section 7 forbids. Not constant-time, deliberately: every input is public.

### Pairing (`pairing.py`)

The optimal ate pairing as the pairing-friendly-curves draft defines it, raised to the exact
(p¹² − 1)/r — so the draft's printed value of e(BP, BP′) is reproduced coefficient for coefficient,
not merely up to the "α = 3" power some libraries compute. Three deviations from the pseudocode's
face, each producing the identical value (the module docstring has the full argument):

1. **Lines on the twist, scaled by w³.** With λ′ the slope computed on E′, the line through ψ(T)
   at P = (x_P, y_P) is λ′x_P/w − λ′x_T/w³ + y_T/w³ − y_P; the code multiplies by w³ to get
   (y_T − λ′x_T) + (λ′x_P)·v + (−y_P)·vw. w³ squares to ξ, so it lies in GF(p⁴), a proper subfield,
   and every proper-subfield factor is sent to 1 by the final exponentiation: for each proper
   divisor d of 12, r does not divide p^d − 1 (the embedding degree is 12), so p^d − 1 divides
   (p¹² − 1)/r.
2. **t < 0 handled by conjugation.** The loop runs over |t| from T = Q and conjugates at the end.
   Conjugation is the p⁶-Frobenius; it fixes P and maps ψ(Q′) to ψ(−Q′), so it carries each line
   of the |t| loop onto the corresponding line of the draft's signed-digit loop exactly.
3. **Final exponentiation split** as (p⁶ − 1)(p² + 1)·((p⁴ − p² + 1)/r): conjugate-and-invert,
   Frobenius², then square-and-multiply with the exact integer quotient (checked at import).

No vertical line can occur: for Q of order r every T is [k]Q with 2 ≤ k ≤ |t| < r. If one ever did,
the loop raises instead of returning a value.

### Verification (`bls.py`, `beacon.py`)

CoreVerify for the minimal-signature-size variant: the signature decodes to a G1 element (steps
1–3), the key passes KeyValidate (non-identity, in G2; cached, as the draft permits), and
e(H(m), PK) = e(σ, P₂). The code evaluates e(H(m), PK) · e(σ, −P₂) = 1 with one shared final
exponentiation — equivalent by bilinearity, since e(σ, −P₂) = e(σ, P₂)⁻¹ and both sides lie in GT.

One decision beyond the draft: **an identity signature is refused** as malformed. CoreVerify would
reject it anyway except in the negligible event H(m) = O; refusing it makes that explicit. The
pairing-friendly-curves draft calls this "Reject identity" and leaves it to the protocol.

### Order of judgement (`beacon.py`)

1. chain identity and scheme — another chain or scheme is `unsupported` before anything
   scheme-specific is parsed (another scheme's signatures are another length, and judging them by
   this scheme's rules would call an honest record broken); then the group key (KeyValidate);
2. canonical text: round an integer in [1, 2⁶⁴ − 1] (not a bool, float or string), signature 96 and
   randomness 64 lowercase hex characters — uppercase refused, never normalised;
3. the signature decoded to a G1 element;
4. the pairing equation;
5. the supplied randomness, if any, against SHA-256 of the signature.

## Evidence

Every vector comes from outside this project; the generator, `fixtures/quicknet/extract_vectors.py`,
cites repository, commit, path and line for each.

| Layer (`tests/`) | Evidence | Tests | Time |
|---|---|---|---|
| Fields (`test_quicknet_fields.py`) | schoolbook restatements, inverses, roots, Frobenius vs. a^p, tower relations — random elements in bulk | 20 | 0.17 s |
| Groups (`…_curve.py`) | constants vs. the draft's text; [hr] kills random points of E and E′; [r] does not; group law | 7 | 0.35–0.39 s |
| Encoding (`…_encoding.py`) | the draft's two serialization vectors; Ethereum's 34 deserialization cases, each pinned to the reason given; x + p alias; constructed off-subgroup points of E and E′ | 13 | 0.50–0.56 s |
| Hash to G1 (`…_hash_to_curve.py`) | RFC 9380 Appendix J, all 5 messages at u₀, u₁, Q₀, Q₁, P; Appendix K.1, all 10; the isogeny lands 16 random E′ points on E; Z's criteria | 10 | 0.11–0.15 s |
| Pairing (`…_pairing.py`) | the draft's e(BP, BP′), all 12 coefficients; bilinearity; order r | 10 | 0.54–0.61 s |
| BLS (`…_bls.py`) | wrong DST with real signatures: drand's old `bls-unchained-on-g1` scheme signed under the G2 tag; they verify under it (positive control) and not under Quicknet's | 8 | 0.70–0.86 s |
| Beacons (`…_beacon.py`) | Quicknet rounds 123 and 12,040,883; drand-client's walkthrough round 38 with its published randomness; every failure mode with its reason | 32 | 1.42–1.59 s |

Work-package checklist: (1) official/public vectors — RFC 9380, the pairing-friendly-curves draft,
drand's repositories, Ethereum's suite; (2) multiple real rounds incl. a high one — 123 and
12,040,883 (none of the public drand sources examined publishes round 1,000,000's signature, and
drand's API was unreachable);
(3) valid signature; (4) bit-flipped signature — the sign bit gives a valid point that fails the
pairing (`integrity-failure`), bits of x give `point-not-on-curve` / `point-not-in-subgroup`
(`malformed`); (5) wrong round; (6) wrong DST; (7) wrong public key; (8) malformed compressed G1;
(9) malformed compressed G2; (10) subgroup-invalid points, constructed for both groups;
(11) randomness ≠ SHA-256(signature); (12) cross-check against public drand outputs — two Quicknet
signatures from two public sources, a published randomness re-derived, and drand's published
(signature, randomness) pairs for three other schemes.

## Mutation evidence

63 deliberate faults, each applied to its own fresh copy of the tree and run in a fresh subprocess
(`python3.11 -m unittest discover -p 'test_quicknet*.py'`, `PYTHONDONTWRITEBYTECODE=1`, every
`__pycache__` cleared), each mutated file re-read from disk afterwards to confirm the fault was
still present; an unmutated control copy ran green first. **62 killed, each by failing tests with a
clean summary; 1 survived, and it is equivalent.**

| Module | Mutants | What they broke |
|---|---|---|
| `fields` | 12 | the Karatsuba sign; ξ dropped from the v³ fold and from ×v; the 2 in a square; conjugation as identity; a Frobenius coefficient index; an unchecked root; the serialization sign replaced by parity, or reading the real part first; fp2_sqrt's final check (**survived — equivalent**, below) |
| `curve` | 5 | either subgroup check always true; the tangent slope; P + P; the twist coefficient |
| `encoding` | 10 | either subgroup check skipped; sign by parity; x = p accepted; any x ≥ p accepted; forbidden flags, non-zero infinity, cleared compression bit or a wrong length accepted; G2 coefficients read x₀ first |
| `hash_to_curve` | 9 | Z; the cofactor left uncleared; sgn0 inverted; one hex digit of one isogeny constant; Z_pad; DST_prime's length byte; L; encode_to_curve's single map; a non-monic denominator |
| `pairing` | 6 | no conjugation; the line's −y_P dropped, or +y_P; the easy part skipped; the library's ×3 exponent; the product check always true |
| `bls` | 4 | the G2 tag; an identity signature or key accepted; the signature paired with +P₂ |
| `beacon` | 14 | little-endian round; randomness hashed over the hex text; the comparison skipped; the claimed randomness trusted; an unknown chain treated as Quicknet; round 0; a bool round; uppercase normalised; `previous_signature` accepted; round time off by a period; the scheme ignored; the chain hash without the beacon id; unknown members; an unchecked randomness length |
| `taxonomy` | 3 | not-on-curve as integrity; unsupported as malformed; mismatch as malformed |

**The survivor.** Removing `fp2_sqrt`'s final squaring-back check changes no output: given that
`fp_sqrt` checks its own roots, every candidate `fp2_sqrt` can form squares back by construction
(the argument is in its docstring), so no input distinguishes the mutant. The check stays as
defence in depth against a later edit of the derivation.

**What the run taught.**

* Three pairing faults — the missing conjugation, +y_P, and the ×3 exponent — are each killed by
  exactly one test: the draft's printed e(BP, BP′). Each still yields a bilinear, non-degenerate
  pairing, so every signature verdict is unchanged. Without that vector they survive, which is why
  it is in the suite although verification does not need it.
* The first run **hung**: two faults made a test helper's search for a point unbounded. Every
  search is now capped, so a broken square root fails a test instead of stalling CI.
* The second run lost six summaries: a failing subtest labelled with a 5000-digit integer made
  unittest's own reporter raise (CPython's int→str limit). Subtests are labelled with strings now.

## Runtime and CI cost

Measured on one machine (Intel Xeon, 2.8 GHz), medians:

| Operation | Python 3.11 | Python 3.13 |
|---|---|---|
| `import quicknet`, incl. the import-time parameter checks | 55 ms | 53 ms |
| KeyValidate of Quicknet's key (once; cached) | 23 ms | 27 ms |
| decode and subgroup-check a signature | 18 ms | 19 ms |
| hash_to_curve | 5 ms | 9 ms |
| one Miller loop | 12 ms | 18 ms |
| final exponentiation | 112 ms | 101 ms |
| `verify_beacon`, one round, key cached | 155 ms | 145 ms |

**The repository's suite** when this was written: 464 tests in 0.46–0.68 s before this package;
564 tests in 4.5–5.0 s with it (three runs each on Python 3.11 and 3.13; CI runs 3.11). The 100
quicknet tests take 3.6–4.0 s of that. Their budget is sixteen final
exponentiations (≈ 2.5 s), each for a distinct invariant: eight in the beacon tests (two real
Quicknet rounds, the walkthrough's published randomness, the record path, wrong round, wrong key,
the sign-bit flip, the randomness mismatch), four in the BLS tests (the wrong DST, two positive
controls under the G2 tag, a same-scheme foreign key) and four in the pairing tests (the draft's
vector, e(2P, Q), a scalar moved across the pairing, and its off-by-one). Everything a cheaper
layer can discriminate is tested there: a malformed point is refused before any pairing, and the
taxonomy and ordering tests stop at the first gate.

## Limits and open risks

* **Not formally verified, and not independently reviewed yet.** Agreement with RFC 9380's
  vectors, the pairing draft's vector and two real Quicknet beacons is strong evidence, not proof.
* **Standards read from repositories, not from published RFCs.** RFC 9380 as the draft-16 source,
  the BLS signature scheme as an Internet-Draft (07), and the pairing-friendly-curves document as
  the editor's copy. The algorithms and constants used are long-stable, and the vectors pin them,
  but a reviewer with access should compare against the published texts.
* **Not constant-time.** Correct for a verifier of public data; wrong for anything holding a secret.
* **No live cross-check.** drand's HTTP API was unreachable when this was written, so the two Quicknet
  beacons are as recorded in public repositories (their validity is what the engine checks, so a
  wrong recording could only make a test fail, never pass). Quicknet round 1234's randomness, which
  drand/go-clients prints, is kept in the fixtures but cannot be checked without its signature.
* **drand's trust model** (threshold honesty of the League of Entropy) is assumed, not checked.
* **Round width.** Rounds are accepted up to 2⁶⁴ − 1, drand's type. `as_dict()` emits the round as a
  JSON integer, which a JavaScript consumer reads exactly only up to 2⁵³ − 1; every real Quicknet
  round is far below that (about 3.3 × 10⁷ in October 2026), and a round above it cannot verify.
* **Integration is later work.** Nothing here binds a round to a pack; the transparency log's
  `verifier` package and this one share nothing yet.
