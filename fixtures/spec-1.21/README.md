# SPEC 1.21 Unicode-form vectors

The machine-readable half of `SPEC.md` §13.26. **The prose is normative and this file illustrates
it**; where the two disagree, that is a defect to report, and `SPEC.md` §13.9 says which of the
three candidates it might be.

## What is here

| Path | What it is |
|---|---|
| `vectors.json` | Every value §13.26 prints. `strings`: fourteen strings, each as its code points, its text, `utf8Hex` and `lpHex`, and `authoring` — what a publisher does with it in card metadata since 1.21. `canonicallyEquivalent` and `distinctCharacters`: which strings are spellings of one text, and which only look as though they might be. `metadata`: fourteen §2.2 objects over those strings, with their SCJ bytes, their `metadataContentHash`, and `publisherIssues`. `scj`: two spellings as the keys of one object. `entrySets`: three §6.2g digests with their preimages. `unpairedSurrogate`: the one string with no bytes to give. |

SHA-256 of `vectors.json`: `274eaac18c2c1cbdcad69b962d6536a475dde8f2517d9695f9f364eace73ea47`.
`tests/test_spec_1_21_unicode_form.py` pins it, and so does the publisher's copy: one file, two repositories, one digest.

There is no directory to run the verifier over. These are vectors for encoders — `utf8`, `lp`,
SCJ, the metadata hash and the entry-set digest — not published documents; the two runs §13.26
describes over a published chain (an unpaired surrogate in a `correctionReason`, and in a tier
name) are built by the test from `fixtures/dev-chain/` and `fixtures/spec-1.10/`, which are
unchanged.

## The file is ASCII, and that is the point

Every character above `U+007E` in `vectors.json` is written as a JSON escape. A file that held two
spellings of one name as literal characters would be one normalising editor, one filesystem or one
well-meaning tool away from holding one spelling twice, and nothing would look different. Read it
with an ordinary JSON parser; compare `codePoints` with what the parser handed over before
trusting any other comparison (the test's first control does).

That is not hypothetical. While this revision was being written, a tool that wrote a test file
replaced each escape in it with the literal character before the file reached the disk. The tests
still passed, and the file no longer said what its author had typed. The test files in both
repositories now build every character from its code-point number and assert that their own bytes
are ASCII.

## `authoring` and `publisherIssues` are not a verifier's verdicts

They record the **publisher's** rule (§1 rule 9, §2.2): card metadata is issued only in well-formed
NFC, and anything else is refused, never converted. A verifier computes `utf8Hex`, `lpHex`,
`scjHex`, `metadataContentHash` and `entrySetHash` for every row alike, and reads neither member.
`depends_on_unicode_version` (UT13, and `null` for UM13) is exactly what it says: a library
carrying Unicode 16.0 or later calls that string not NFC, and an earlier one calls it NFC. That
disagreement is why no hash is defined over a normalised form.

## Where the values come from

**SPEC 1.21's prose alone** — §0's `utf8` and `lp`, §1, §2.2 and §6.2g — with `hashlib`, `struct`
and `json`, by a script that imports neither this repository's verifier nor the publisher's code.
Each SCJ document was written out by hand as its exact text, never produced by a serializer. Its
positive controls: the same script reproduces §13.1's fourth row, §13.2's first metadata hash and
§13.14's ES-utf8-order digest.

**The witnesses, afterwards.** This repository's verifier (Python, Unicode 15.1 on the day) and the
publisher's pure serializer, metadata encoder and entry-set encoder (Node, Unicode 17.0, run without its
database) each reproduce every byte and digest. No
expectation changed because of either. What a publisher must do with a string that is not NFC is §1 rule 9's to say.

The script is deliberately not in this repository, for the reason `fixtures/spec-1.7/README.md`
gives. Everything is synthetic: no name, card or identifier here is a published one.
