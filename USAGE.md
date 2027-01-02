# Using the checker

`README.md` has the short version. This is the rest: checking one card, timestamps, card metadata, what a
report's lines mean, and a giveaway's ranking.

If a command that starts with `python` does not work, type `py` instead on Windows, and `python3` on a Mac or Linux.

## Check a card from your Binder

1. **Get Python.** You need Python 3.9 or newer. If you do not have it, get it from https://www.python.org/downloads/.
   Most Linux computers have it already. To see, open a terminal and type `python3 --version`.
   On a Mac, then open **Applications**, open the **Python** folder, and double-click **Install Certificates.command**.
2. **Get the checker.** Go to the [checker's front page](https://github.com/Scorch-Packs/Scorch-Checker). Click the green
   **Code** button, then **Download ZIP**. Unpack the ZIP file.
3. **Download the card's records.** Open the card in your Binder on scorchpacks.com and find **Card records**. With
   just one file, it says **Card record**.
   Click **Download issuance record**. A numbered card, such as 14 of 30, also has **Download limited edition
   record**. Download that one too, because the checker needs both.
4. **Put them in a folder.** Inside the checker's folder, the one that holds `README.md`, make a new folder called
   `my-card`. Move the downloaded files into it. Leave their names as they are.
5. **Open a terminal in the checker's folder.** On Windows, open the folder in File Explorer, click the address bar,
   type `cmd` and press Enter. On a Mac, right-click the folder and choose **New Terminal at Folder**. On Linux,
   open the folder, right-click an empty spot and choose **Open in Terminal**.
6. **Run the check.**

   On Windows:

   ```
   py -m verifier --base-url https://scorchpacks.com --card my-card
   ```

   On a Mac or Linux:

   ```
   python3 -m verifier --base-url https://scorchpacks.com --card my-card
   ```

The checker downloads the public record itself. Your card's files stay on your computer and are not sent anywhere.

Your card's answer is at the top, above the verdict:

```
YOUR CARD
- Your card matches entry 60 of the public record.
- It is card SL-003-R, number 14 of 30.
- No later entry in the public record replaces it.
```

| What it says | What it means |
|---|---|
| Your card matches entry 60 of the public record | The card in this file is the one sealed in that entry |
| It is card SL-003-R, number 14 of 30 | This is that numbered card, from an edition whose limit is in the public record |
| No later entry in the public record replaces it | The public record does not show that number being taken back. That can happen after a refund |
| Entry 75 of the public record replaces it | The number was taken back in that entry, so this file is out of date |
| Its number is unchecked | The card matches, but its **limited edition record** was not in the folder. Add it, then run it again |
| Could not be checked | Something was missing. For a numbered card, make sure both files are in the folder, then run it again |
| FAILED its check | The file does not match the public record. Download it again and rerun. If it still fails, write to support@scorchpacks.com |

A match does not show who owns the card, because a file can be copied. The verdict below it covers the whole
public record as well as your card.

To check another card, empty the folder and put that card's files in it.

## Check your entry in a giveaway

You can check that your entry is on the list, and where it landed in the draw. The website does this for you: open
the giveaway on scorchpacks.com and click **Entry list and draw check**. The steps below check it again on your own
computer.

### Is my entry on the list?

You can do this after the entry list is locked.

1. **Get Python and the checker.** Do steps 1 and 2 of [Check a card from your Binder](#check-a-card-from-your-binder).
2. **Copy your code.** Sign in to scorchpacks.com first. Then open the **Entry list and draw check** page. Copy one
   code under **Your entry codes**. Keep your codes private.
3. **Find the giveaway's number.** On the same page, go to **Check it without this page** and click **Records and
   method**. Find the words **log number**. The number is right after them.
4. **Open a terminal in the checker's folder**, as in step 5 for a card.
5. **Run the check.** Put the giveaway's number where it says `NUMBER`, and your code where it says `CODE`. On a Mac or
   Linux, type `python3` in place of `py`.

   ```
   py -m verifier --base-url https://scorchpacks.com --entrant-inclusion NUMBER CODE
   ```

6. **Read the answer.** It is at the top, under **YOUR GIVEAWAY CHECK**.

| What it says | What it means |
|---|---|
| Your code is on the final list | Your entry is on the locked list |
| Your code is NOT on the final list | Your entry is not on the list. Check what you typed. If it is right, write to support@scorchpacks.com |
| No answer yet | The list is not locked yet. Try again later |
| Your code could not be looked up | The next line says why. Check the number and code you typed, or try again later |

### Did my entry land in the right place?

You can do this after the draw.

1. **Find your place.** On the **Entry list and draw check** page, click **Redo the draw**. Next to your code it says
   something like **drawn 3rd**. Your place is 3. Leave out any comma: 1,204th is 1204.
2. **Save the random number.** Under **Records and method**, click **Random number from drand**. A page of letters and
   numbers opens. Save it in the checker's folder with the name `beacon.json`.
3. **Run the check.** Put in the giveaway's number, your place and your code. On a Mac or Linux, type `python3` in place of `py`.

   ```
   py -m verifier --base-url https://scorchpacks.com --beacon beacon.json --rank-statement NUMBER PLACE CODE
   ```

4. **Read the answer.** It is at the top, under **YOUR GIVEAWAY CHECK**.

| What it says | What it means |
|---|---|
| Your place is right | The checker got the same place for your code |
| The place you typed does NOT match | The checker got a different place, and the report says FAILED. Check what you typed. If it is right, write to support@scorchpacks.com |
| Your place could not be checked | The next line says why. Check what you typed, save the random number again, and run it again |
| The random number FAILED its check | The file is not a good copy. Save the random number again, and run it again |

A place in the draw is not a prize. This does not tell you who won.

The short report does not show your code. The full one, from `--full` or `--save`, shows a name made from it, so think
before you share that one.

## The short report and the full one

A plain run over the website prints a **short report**: the verdict, what was checked, every kind of problem found,
and the main limits. So does a check of a card or a giveaway, with your answer first. The **full report** names every
check, every note and every limit in `SPEC.md` §11. It is what every other run prints: one that reads a folder with
`--dir`, or asks about a proof, a timestamp or anything else of yours, because the answer is in it.

| Option | What it does |
|---|---|
| `--full` | Prints the full report |
| `--save FILE` | Writes the full report to `FILE` as well, replacing what the file held. In UTF-8 on every system: in Windows PowerShell 5.1, `> FILE` changes the symbols in a report |
| `--json` | Prints the full report for a script. With `--save`, the file is JSON too |

Both reports of one run give one verdict and one exit code.

The short report also lists **what was not as it should be**: something the publisher did not do as `SPEC.md` says, or
a published digest that is not that of the document received. Neither is a finding against the record, so neither
changes the verdict.

## Checking one card, and what else you can supply

A holder's sealed issuance evidence — their card's leaf set or proof — is checked against the public
chain by saving the walk's pages beside it (`entries-1.json`, `entries-2.json`, …, as §9.1 serves
them) and running `--dir` on the folder; nothing is asked of a document endpoint:

```bash
python -m verifier --dir <the walk's pages and the holder's leaf set or proof>
```

**The numbers behind the pull rates** (§9.9) are read from a folder too, in a file named `pull-rates.json`: what
`GET /api/transparency/pull-rates` answers. **Save it before the pages of the walk**, because it is held to the limits
sealed up to the moment it was made, and nothing in it says when you saved it. A plain run over `--base-url` asks for it
by itself, first. If the website publishes none, or a folder holds none, the report says that the percentages were not
checked, and the verdict and the exit code are what they would have been. In `--json` the answer is `pullRates`.

An RFC 3161 anchor counts as an external confirmation only under a trust root **you** supply —
none is built in, and none is taken from a token, a bundle or this machine (§10.3.6):

```bash
python -m verifier --dir <artifacts> --tsa-root <the authority's root, as a PEM or DER file>
```

Without one, the dev chain's two FreeTSA anchors read *untrusted*: checked, and not counted.

**No OpenTimestamps anchor is counted as an external confirmation, whatever the publisher's `state`
says** (§10.4.1). Counting one needs the Bitcoin block its attestation names, from a source you chose,
and the specification defines none, so this verifier checks no block, fetches none and takes none from
you. It reports what the proof does show: its digest is the recomputed entry hash, and it carries a
Bitcoin attestation naming a block height — read from the file, *unverified* — or none yet
(*pending*), or none on a row marked `confirmed` (*contradiction*, a publisher obligation note). None
of these is a failure, and a sound run with an OpenTimestamps count of 0 is VERIFIED.

No published artifact carries a card metadata object (§2.2, §12), so C6 checks only an object you
supply. `--metadata FILE` hashes it and compares it with nothing; `--metadata-committed FILE HASH`
also states the committed `metadataContentHash` you say is that object's, and reports one of
§2.2's four outcomes — **match**, **mismatch**, **unsupported** or **malformed**. The value is
yours, and the report says so: it is not read from a leaf, so a match alone does not show that the
log committed it, and the report says whether any leaf in the leaf sets examined carries it. A match
shows what those 32 bytes commit, not that it is true (§11.17): not that a `cardCode` is unique,
that a `parallelOfCardCode` names a card, or that an edition's cap was kept (§11.3).

```bash
python -m verifier --dir <artifacts> --metadata-committed card.json sha256:<64 hex>
```

## Exit codes, and what a report repeats from the artifacts

| Exit code | The run's verdict |
|---|---|
| 0 | VERIFIED |
| 1 | FAILED: an artifact was read and its own arithmetic does not hold |
| 2 | INCOMPLETE: something could not be read or obtained |
| 3 | NOTHING VERIFIED |
| 4 | USAGE ERROR: the command line asked for something impossible, a mistyped option included |
| 5 | **none**: this program stopped on a defect of its own — the report says so, and `--json` gives `"verdict": null` — or its report could not be written, on a full disk say. It says nothing about the log. (Run with standard output closed, `>&-`, the program writes no report and gives the verdict's own code) |

What a publisher, a mirror or a timestamp token wrote is not trusted to be shown as it came. A
value a report repeats is in single quotes, cut with its full length stated — at 100 characters, or
fewer for a name — and every character of it but printable ASCII and accented Latin letters is
written as an escape (`\x0a`, `\u202e`), so it cannot end a line, drive a terminal, hide, or reorder
what is beside it.
A file's or a folder's name is quoted the same way unless it is one word of ordinary characters, and
is cut past 400; so is an address given to `--base-url`. Every line, in text and in JSON, goes through the same rule on its way out. The text
report wraps at 78 columns, counting two for a character outside ASCII, and **a line that continues
one which can repeat a value begins with `|`**, before anything the value says. The program's own
fixed text repeats none: the limits and the verdict's explanation are wrapped without the mark, and
the report's title and each requirement of the conformance table are printed whole, past 78 columns
where they are longer.
So on a terminal at least that wide, nothing a value says begins a line. One line begins `VERDICT:`: the last
but its explanation in the full report, and near the top in the short one. Read the exit code or `--json` from a script, never the text (`verifier/display.py`, `verifier/report.py`).

## A draw's ranking, and whether an entry is in the frozen set (SPEC 1.24)

**Read §11.19 first, and what these do not say.** A ranking is an order of a promotion's frozen
set. It is not a result: this program names no winner, no alternate and no prize, because who
takes a prize is decided by determinations that are not arithmetic and that nothing published
carries. An inclusion answer says whether one identifier is in one committed set. It is not
identity, not eligibility, and not a right to anything; *not included* is not a reason, and
receipt or acceptance of an entry is not inclusion. **Nothing here is a statement that a draw is
publicly verifiable today**: when the live site was last measured, on 2027-01-02, no giveaway had
opened, so there was no set to rank and no entry to look for (`SPEC.md` §12).

A promotion's ranking (§6.2v, C18) is recomputed from the snapshot's published set, its committed
digest and the beacon of the promotion's **round in force** — the round its snapshot named, or the
round its last reschedule did. The beacon is drand's, not Scorch's: fetch round *n* from any drand
relay at `/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<n>` and give it
to this program, which fetches nothing from drand itself, verifies the signature under a group key
pinned in `quicknet/`, and derives the randomness — a `randomness` in the file is compared and
never used:

```bash
python -m verifier --dir <the walk, the commitment documents, the snapshot's entry-set pages> --beacon beacon.json
```

A `beacon-<anything>.json` in the directory is read the same way. Nothing is ranked unless the run
is VERIFIED apart from these checks' own findings — not the part of a run that could be read, and
never on the snapshot's round when a reschedule may follow it. With no beacon for the round in
force, nothing is ranked and that is no finding. `--rank-statement OPEN_SEQ RANK REFERENCE` checks a
statement you hold that an entry has a rank: *agrees*, *differs* or *not compared* — never a win.
Beside every recomputed ranking the report says whether a confirmed RFC 3161 anchor shows the
entry naming the round existed before that round (§10.3.7); without one, nothing this program read
shows the set and the round were fixed first.

Whether one entry is in a promotion's final frozen set (§6.2w, C19) is asked with the `seq` of the
promotion's `draw_open` and the entry's reference — its public entry identifier (64 lowercase hex)
or its code key (a UUID):

```bash
python -m verifier --dir <the walk, the commitment documents, the snapshot's entry-set pages> --entrant-inclusion <open seq> <reference>
```

The answer is one of *included*, *not included*, *not frozen*, *malformed*, *incomplete* and
*unavailable*, read only from a set this run obtained whole and recomputed to the committed digest.
The reference is sent nowhere — over `--base-url` a query changes no request this program makes —
and a code key is never printed: the report names the derived public identifier. An email address,
a name or anything else that names a person is not a reference and is looked up nowhere. A
reference on a command line is visible to other users of the machine and is kept in shell history,
and a report of an answer names the identifier asked about — whoever is shown it learns which
member of the published set is yours. Treat both as you would any private identifier.
