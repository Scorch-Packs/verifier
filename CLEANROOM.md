# How this was written, and what that is worth

A checker written by copying the publisher's code agrees with it by construction, and checks nothing. So the
order here is: write the specification, write the checker from the specification, run it on the real record, and
treat a disagreement as three suspects, not one: the publisher, the specification, or the checker.

This page says how far that order was kept, so that you can judge how much the checker's agreement is worth.
**The surest check is one you write yourself from `SPEC.md`.**

## Who wrote it

Scorch directed the work. The specification, the code, the tests and the sample files were written with an AI
model, Claude, in separate working sessions. A *session* below is one of those: it starts without knowing what
another one knew, unless it reads it. Two sessions are separate readers of the same words. They are not two
outside people, and they may share habits, so they may share a mistake.

Nobody outside Scorch has reviewed this repository yet, as far as we know.

## Version 1.0, and what the exercise found

1. The specification was written first, from the publisher's source and its published files, with no test
   vectors in it. Vectors handed over beside a new specification let a writer adjust until the numbers match.
2. Two implementers worked apart. Each was given one file, `SPEC.md`, and told not to look at the publisher's
   code or at any published file. Both wrote Python, so that nothing could be carried across from the
   publisher's TypeScript.
3. A third reader looked only for places where two honest implementers would get different bytes.
4. The author worked the whole format out again in Python from the specification alone.

Both implementations then verified the development chain in `fixtures/dev-chain/`: every entry hash, Merkle
root, audit path and anchor binding. Counting the author's own, which came from someone who had read the publisher's source,
three implementations gave the same bytes on **58 of 61** probes. **The three
that differed were all defects in the specification**, not in the code:

| Probe | The disagreement |
|---|---|
| `{"k": 50.0}` | Two wrote `{"k":50}` and one refused. The document said "integer" without saying whether it meant the value or the type |
| An object with an unknown key | Two refused it and one hashed it. The document said nothing |
| Card details at a version the document did not define | One said it could not check them. Two hashed them without a word |

The third reader found eight more, among them that `salt` is published as 64 hex characters and enters the hash
as 32 bytes, which the document never said. All were corrected in 1.1, and the values of `SPEC.md` §13.1 to §13.7
are the ones all the implementations agreed on.

## Every version since

| Version | Who wrote the specification and the code | What of the publisher's had been read |
|---|---|---|
| 1.2 to 1.11 | How this code was written for them is not recorded, so do not count it as independent | The specification was written from the publisher's source |
| 1.12, 1.13, 1.14 | One session wrote both | Parts of its code or records, first |
| 1.15 | One session wrote both | None. The defect was in this checker's own counting |
| 1.16 to 1.21 | One session wrote both | Parts of its code or records, first |
| 1.22 | One session wrote the document and its vectors. A separate one wrote the code from them | None of its code, by either |
| 1.23 | One session wrote the document and its vectors, corrected after three reviews, each by another session of the model. A separate one wrote the code from them | For the document, nine facts read from its database's design, its publishing workflow and its catalogue: three before the first draft, six for the corrections. For the checker, none of its code |
| 1.24 | One session wrote both | The code of its ranking and of what feeds it, its random-number check, its ranking digest, its public identifiers, the start of its prize module, its publication switch and its list of public pages, first |
| 1.25 to 1.29 | One session wrote both, for each version | None of its code before the work was done. The tools had loaded some of its instruction and status files by themselves, except for 1.26. For 1.27 and 1.28 its code was searched afterwards, for matching limits |
| 1.30 | The session that made the publisher's change also wrote this. Words changed, and no check | The code it describes, open at the time |
| 1.31 | One session. Words changed, and no check | The code for the rule it states, first |
| 1.32 | A session with the publisher's code open wrote the document. A separate one wrote the checker's part from it, and opened none of the publisher's code | For the checker's part: instruction and status files, and two design notes, that its tools had loaded by themselves |
| 1.33 | One session wrote both the rule and the program, for what a report prints. No check changed | Parts of its code, before, none of it about this |
| 1.34 | A session with the publisher's code open, which had just written the publisher's side of it, wrote the document. A separate one wrote the checker's part from it, and opened none of the publisher's code | For the checker's part: instruction and status files, and a note on how the publisher's page gets its numbers, that its tools had loaded by themselves |
| 1.36 | One session wrote both the rule and the program, for what a report prints. No check changed | None of its code for this. Instruction and status files that its tools had loaded by themselves |
| 1.37 | A session with the publisher's code open wrote the document. A separate one wrote the sample files and the checker's part from it, and opened none of the publisher's code | For the checker's part: instruction and status files, and the titles of the project's notes, that its tools had loaded by themselves |

**Work of 2026-12-31, which moved no version:** §12's account of the live site, asking again when the website says to
wait, how many entries' documents a run fetches, and two sentences of the report. One session wrote it.
Before it began, it had read the publisher's code for serving the log, for freezing, drawing and ranking a giveaway,
for a pack's random number and for what a customer is shown of a pack. It had also read the publisher's guide to its
timestamps and three of its instruction and status files. So none of this work is independent. It decides nothing
about whether the record holds.

**The live site measured again on 2027-01-01,** which moved no version: §12's second table, and the lines that date it.
The same session wrote it, by running the checker and asking the site. It had read more of the publisher's code since.

**The live site measured again on 2027-01-02,** after the first pack line was written there. It moved no version: §12's
third table, the lines that date it, and the sentences that said no such entry existed. A session that had read the
publisher's program for writing that line, and its job's log, wrote it, by running the checker and asking the site. It is
not independent, and it decides nothing about whether the record holds.

**The daily pack line, measured on 2026-12-31.** What §12 says of the publisher's writer, and the notes in §6.2c, in
§13.35 and in `fixtures/spec-1.32/README.md`, come from the session that built that writer and had written §6.2x
before it. None of it is independent. The checker, written by another session from the document alone, was then run
once over a log that writer made on a test database, and every check it made passed.

So the versions whose code comes closest to a clean room are 1.22, 1.23, 1.32, 1.34 and 1.37. For the rest, agreement shows
that the specification and the code say the same thing. It is weaker evidence that a stranger would read the
specification the same way.

## The sample files

The vectors under `fixtures/` are mostly built from the specification by a script that uses only Python's own
hashing, not this checker. Where that is not so, the directory's `README.md` or `MANIFEST.json` says so: 1.8 to 1.11
were built with the publisher's own code.

A *publisher witness* is the publisher's own code run over finished vectors, kept apart from what each vector
expects. There is one for 1.21, for most of 1.7, 1.12, 1.13, 1.20 and 1.24, and none for 1.17, 1.18, 1.19, 1.22,
1.23 and 1.37. For 1.14 two of the publisher's answers were compared, and its code was not run over the vectors. For 1.32 its
database gives three of the values, and the session that wrote the specification wrote that code too. So it did for
1.34, whose seventeen rows of percentages the publisher's rounding function was run over, and whose directories it was not.
Some sample files carry the label `scorch-verifier`, the name of the private workshop they were made in.

A checker you write that cannot reproduce a vector from the specification has found a candidate defect in the
specification. We would like to hear of it: `README.md` says how.

## This copy

This repository starts from a clean copy made on 2026-12-31. Work before that was done in a private one, and its
notes, reviews and history are not here. Preparing the copy took references to private work out of the text and
comments. No rule, number, hash or check was changed.
