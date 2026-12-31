# SPEC 1.7 normative vectors

The machine-readable half of `SPEC.md` §13.9–§13.12. **The prose is normative and these files
illustrate it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says
which of the three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, the class each artifact must receive, and which members are universal (§0.4) and which belong to the format. Also every hash vector of §13.9–§13.10 as an ordered list of labelled byte segments, and the three wrong values of §13.10. |
| `vNN-*/` | One directory per vector, holding documents in the shapes `SPEC.md` §7.1, §8 and §9.1 draw: `entries.json` (a §9.1 document), `leaf-set-{seq}.json` (a §7 document, exact bytes), `proof-*.json` (a §8 document). |

Each directory is self-contained, so a verifier that reads a directory of artifacts (§12) can be
pointed at one directory at a time.

## Where the values come from

**Not from the independent-implementer exercise that produced §13.1–§13.7.** They were assembled
by the specification's author from `SPEC.md`'s prose with nothing but SHA-256 and big-endian
packing, and every format-4 value — and every entry hash these directories expect a verifier to
reproduce — was then reproduced by the publisher's own encoder,
including V04's two leaf-set documents and its proof
byte for byte. Two constructions, one of them the publisher's; not yet three independent ones.
Documents no honest publisher would serve — the tampered and fabricated ones — were built by the
same script and have no publisher witness, by their nature.

The script that assembled them is **deliberately not in this repository**. It builds preimages,
and an implementer who could read it would agree with it by construction. What
is here instead is its output, with every preimage listed segment by segment in `MANIFEST.json`
so that each byte can be checked against the prose by hand. `tests/test_spec_vectors_1_7.py`
checks only that the listed bytes hash to the listed values, that these files are the bytes the
manifest names, and that the numbers printed in `SPEC.md` §13.9–§13.11 are the manifest's. It
imports nothing from `verifier/`, and it classifies nothing.

Entries whose own hash is never recomputed — the format-5 entry of V08, V11c, V11d, V12d and V12e,
and the unregistered type of V09a — carry an arbitrary 32-byte `entryHash`, stated as such in the
manifest: no value of it can be wrong to SPEC 1.7.

## Using them

**Implement from the prose first, then run these.** Vectors handed over beside a specification let
an implementation tune until the numbers match, which is agreement by construction in a smaller costume.

`MANIFEST.json`'s `expect` block is written in SPEC 1.7's terms — §0.5's entry classes, §6.4's
problem count, §7.3's binding outcome, §8.2's proof classes — and not in any one implementation's
output format. `referenceVerdict` is informative: the verdict the reference verifier's rule
gives (FAILED on any integrity finding, else INCOMPLETE on any capability finding, else VERIFIED).

The reference verifier in this repository implements SPEC **1.7**, and
`tests/test_spec_1_7_conformance.py` runs it over every directory here and holds it to `MANIFEST.json`'s
`expect`.
