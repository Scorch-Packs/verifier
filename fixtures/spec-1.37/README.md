# SPEC 1.37 vectors: the close that states no count

The machine-readable half of `SPEC.md` §13.37. **The prose is normative and these files illustrate it**; where the
two disagree, that is a defect to report, and `SPEC.md` §13.9 says which of the three candidates it might be.

**Synthetic data only.** No giveaway was held to make any value here. The entry ids are §13.16's made-up ones, and the
two nonces are counted bytes, not random: they are for these vectors and for no real close.

## What is here

| Path | What it is |
|---|---|
| `MANIFEST.json` | Every vector: its files and their SHA-256, and its expectation (`expect`): each entry's type, hash and slot, §6.2f's outcome for each committed document, §9.7's for each entry set, which classes of finding the run has, and the verdict. `countNotShown` is true where the report has to say that the close's count was not shown. `sealedEntrySets` holds §13.37's five digests with their inputs, the preimage of one, and its two mistakes. `vocabulary` says what each word means. |
| `scNN-*/` | One directory per row of §13.37's last table, twelve in all: `entries.json` (a §9.1 document), the committed documents as `commitment-<seq>.json`, and the entry-set pages as `entry-set-<seq>-<page>.json`. SC03 has no `commitment-3.json`, on purpose. |
| `generate.py` | Rebuilds every file above but this one, byte for byte. `--check` rebuilds in memory and compares. |

Each directory is self-contained: `python -m verifier --dir fixtures/spec-1.37/<vector>`.

**No verifier can compute a digest of `sealedEntrySets`.** Nothing a verifier is given carries a nonce, a count or a sealed
identifier (§6.2y). They are here for whoever writes a close, and for whoever the publisher gives those three to.

## Where the values come from

**From the prose alone:** §6.2l's identifiers, §6.2g's and §6.2y's digests, §6.2h's document, §6.3's preimage and §9.7's
page, with `hashlib`, `struct`, `json` and `uuid`. `generate.py` imports neither this repository's `verifier` package nor
the publisher's code, and reads no other fixture. It first rebuilds §13.19's sealed digest, its close's document and the
entry hashes of its P01, then every value §13.37 prints, and writes nothing if one differs. None did.

The session that wrote this script did not write §13.37, and did not have the script its values came from. So §13.37's
values were reached twice from the same words, by two sessions of one model. `CLEANROOM.md` has what each had read.

Every outcome was written from §6.2f, §6.2h, §6.2y, §9.7 and §13.37, as literals in `generate.py`, before this repository's
verifier could read version 2.

**What §13.37 leaves open, and what was chosen.**

- **SC06 and SC08** each lack a member their version has and hold one it does not. The manifest names no member for
  them: a finding may name either.
- **SC12**: the snapshot's two pages are P01's. They state a count, and a digest of the same four entries, that no
  document this verifier reads commits.

**SPEC 1.34's verifier, unchanged** (`baseline`), was run over every directory before the code for 1.37 was written. It
reads the honest SC01 and SC02 as INCOMPLETE: a limit of its own, which is the honest answer for it, and never a pass.

**There is no publisher witness.** Nothing the publisher wrote has been run over these files (`SPEC.md` §12).
