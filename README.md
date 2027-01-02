# Scorch Checker

**Check the Scorch public record yourself**

Scorch publishes a public record of its card ledger: a list of entries, each sealed to the one before it by
its hash. This repository holds two things:

- **the specification** (`SPEC.md`): every byte of that record, so that anyone can write their own checker;
- **a checker**: a Python program that downloads the record and recomputes it.

**Do you have a card in your Binder?** [Check your card](USAGE.md#check-a-card-from-your-binder).

**Did you enter a giveaway?** [Check your entry](USAGE.md#check-your-entry-in-a-giveaway).

## Run it

1. Get Python 3.9 or newer from https://www.python.org/downloads/ if you do not have it. Nothing else is needed.
   Most Linux computers have it already.
2. Download this folder: the green **Code** button on GitHub, then **Download ZIP**, and unpack it.
3. Open a terminal in the unpacked folder and run:

```bash
python -m verifier --base-url https://scorchpacks.com
```

It downloads every entry, recomputes every hash, and prints a short report: the verdict, what it checked, and
what that does not show. Add `--full` to see every check and every limit, or `--save report.txt` to keep the full
report in a file. If the website asks it to wait, it says so, waits and asks again.

To try it with no internet, on sample files that come with it (this prints the full report):

```bash
python -m verifier --dir fixtures/dev-chain
```

On Windows the command may be `py` instead of `python`, and on a Mac or Linux `python3`.

## What the answer means

| Verdict | Exit code | What it means |
|---|---|---|
| VERIFIED | 0 | Every check that could run came out right. The report lists what could not run, and why |
| FAILED | 1 | Something in the record, or in the pull rates the website shows, does not add up. The report says what |
| INCOMPLETE | 2 | Something could not be read or downloaded. It is not a finding against the record |
| NOTHING VERIFIED | 3 | No record was obtained, so nothing was checked |
| USAGE ERROR | 4 | The command asked for something impossible |

## What it shows, and what it does not

**VERIFIED means the record is consistent with itself.** Every entry is what its hash says, every entry follows
the one before it, and every published list matches the entry that sealed it. Anyone who kept a copy of an
earlier entry can tell if it was changed since.

It does not mean more than that. In particular:

- **It does not show that the record is complete, or that what was first written in it was true.** One party
  writes it, and could write a whole new one. Only somebody outside who recorded an earlier entry could tell.
- **It does not show when an entry was written**, unless an outside timestamp covers it. None did when the live
  site was last measured, on 2027-01-02.
- **It does not check any pack**, or that a giveaway's rules were followed. It names no winner.
- **It does not show that the number of cards left is true, that each card is in the right group, or that packs follow
  the pull rates.** It recalculates the percentages from the numbers Scorch publishes, and checks that every numbered
  card design is listed once and that the cards add up to the limits sealed in the record. It checks no other rate.

The short report names the main limits. The full report prints the whole list, which is §11 of `SPEC.md`, and it is
part of the answer.

**What there is to check today**, measured on the live site on 2027-01-02: the entries themselves, the daily
lists, which held no card yet, the published limit on each numbered card, the numbers behind the pull rates, and the
first pack line. No giveaway had opened. §12 of `SPEC.md` has the whole table.

**A pack line** is an entry that seals what is in any new packs since the last line. Scorch plans to write one each
day. It does not say what is in the packs, or how many there are. You can't check your own pack against it yet.

## Checking more

`USAGE.md` has the rest:

- **a card in your Binder**, from the files you download there: see [Check a card from your
  Binder](USAGE.md#check-a-card-from-your-binder);
- **an entry in a giveaway**, by its code (`--entrant-inclusion`), and the order a giveaway's random number gives
  (`--beacon`);
- outside timestamps, card details, and how to read the report from a script (`--json`).

## What is here

| Path | What it is |
|---|---|
| `SPEC.md` | The specification, **version 1.37**. **This implementation conforms to 1.37** |
| `verifier/` | The checker. Python's standard library only |
| `quicknet/` | A separate checker for the public random numbers giveaways use (drand Quicknet), with its own `README.md` |
| `fixtures/` | Sample files and test cases, with the answer each must give |
| `tests/` | The tests: `python -m unittest discover` |
| `USAGE.md` | Everything the checker can do |
| `IMPLEMENTATION.md` | Notes for people changing the code: what each part does, what is not done, what was measured |
| `CLEANROOM.md` | How this was written, by whom, and how independent that makes it |

## How independent is it

A checker written by copying the publisher's code agrees with it by construction, and checks nothing. So the
specification comes first, the checker is written from the specification, and a disagreement counts as three
suspects, not one. It is in Python so that none of the publisher's TypeScript could be carried across.

**It is not independent throughout.** Scorch made both, with an AI model. For many versions one working session wrote
both the specification and this code, and for most of those it had read parts of the publisher's code first.
`CLEANROOM.md` says so version by version. The surest check is one you write yourself from `SPEC.md`.

## Report a problem

If the checker says FAILED on the live record, or you find a mistake in the specification or the code, write to
support@scorchpacks.com. Send the full report (`--save report.txt`) and the command you ran. For a security
problem, please write before you publish it.

## License

Apache License 2.0 (`LICENSE`). `NOTICE` credits the test values that came from other projects.
