"""SPEC §11 and §12 — the verdict, the conformance ledger, and the limits.

The limits below are printed on **every** run, including a failing one, because
they are not a disclaimer attached to a success. §11 forbids overstating any of
them in terms, so the wording stays deliberately close to the specification's.
Two of them are new or rewritten in SPEC 1.2 and neither is cosmetic: limit 6
now says opposite things at the two entry format versions and therefore has to
be reported per entry, and limit 13 says out loud that the per-tier statistics
are the one committed number nobody outside can check.


This module also owns the **failure taxonomy** (§0.3, §9.5), because every other
module in this package raises into it. The taxonomy is the reason this module is
first in the dependency order rather than last:

    capability   — "I cannot read this."  The record may be perfectly intact.
    availability — "I could not obtain this just now."  A statement about a
                   server, a socket or a missing file, never about the ledger.
    integrity    — "I read this and the arithmetic does not hold."
    usage        — "The request you gave *me* was malformed."
    note         — an observation.  Not a failure of any kind.

SPEC §0.3 names reporting "I cannot read this" as "this record is inconsistent"
the single most damaging mistake a verifier can make. Nothing in this program is
permitted to collapse one kind into another, and the renderer below prints them
under separate headings for the same reason.
"""

from __future__ import annotations

import json
import textwrap
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from .display import safe_json, safe_line


#: The version of ``SPEC.md`` this package implements.
#:
#: **It lives here, in a module that imports nothing of this package but
#: :mod:`verifier.display` — which imports nothing — because it is the one place
#: that both the printed banner and the package's public ``__init__`` can read
#: it from without a circular import.** It was previously
#: a literal in the banner AND a separate constant in ``__init__.py``, and an early review found
#: them at 1.4 and 1.2 respectively — two numbers
#: that must always agree, disagreeing, in a library whose consumers read
#: the second one to decide what this build can do.
SPEC_VERSION = "1.37"

#: Where every finding about the pull rates document (§9.9) says it is from. The short report
#: leaves this out: the finding's own sentence names what it is about.
PULL_RATES = "pull rates"


class Kind(str, Enum):
    CAPABILITY = "capability"
    AVAILABILITY = "availability"
    INTEGRITY = "integrity"
    USAGE = "usage"
    NOTE = "note"


#: Order in which findings are printed: worst first.
KIND_ORDER = [Kind.INTEGRITY, Kind.CAPABILITY, Kind.AVAILABILITY, Kind.USAGE, Kind.NOTE]


#: What the notes that report a departure say, and no other note this program writes does.
#: A publisher's own words inside a note can only add one to them, never take one away.
DEPARTURES = (
    "PUBLISHER OBLIGATION",
    "PUBLISHER CONFORMANCE",
    "PUBLISHER's conformance",
    "publisher's conformance",
    "the publisher was obliged",
    "TRANSPORT METADATA, NOT AN INTEGRITY FINDING",
    "so the one truncation signal",
    "is published bare; §7.1",
)
#: What the other notes say that tell of something out of order in what the publisher serves
#: with the record. They change no line for VERIFIED and are not listed in the short report,
#: but the record is not called clear above one (:meth:`Report.record_is_clear`). A mark too
#: many only leaves that sentence out.
REMARKS = (
    "state is 'failed'",
    "would not be counted — ",
    "A revoked signing certificate is a question about the authority",
    "bytes after the timestamp tree were not read",
    "could not be read as X.509 certificates",
    "does not read as concatenated DER certificates",
    "carries fields §3.1 does not define",
    "the bytes served are not SCJ-canonical",
    "the ETag is a weak validator",
    "is not a quoted digest as §9.2 describes",
)


@dataclass(frozen=True)
class Finding:
    """One typed statement about one artifact.

    Its text is one safe, bounded line from the moment it exists
    (:func:`verifier.display.safe_line`), whatever a publisher wrote into the
    part of it this program quotes — so a caller that reads ``findings`` and never
    prints a report is handed the same text a report prints."""

    kind: Kind
    where: str
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "where", safe_line(self.where))
        object.__setattr__(self, "message", safe_line(self.message))

    @property
    def departs(self) -> bool:
        """Whether this is a note that something was not as the specification says it
        should be, though it is no finding against the record (:data:`DEPARTURES`)."""
        return self.kind is Kind.NOTE and any(words in self.message for words in DEPARTURES)

    @property
    def remarks(self) -> bool:
        """Whether this is a note that something is out of order: a departure, or one of
        the smaller things of :data:`REMARKS`."""
        return self.departs or (
            self.kind is Kind.NOTE and any(words in self.message for words in REMARKS))

    def render(self) -> str:
        where = "[" + self.where + "] " if self.where else ""
        return where + self.message


class VerifierError(Exception):
    """Base class. Every raise in this package carries a taxonomy kind."""

    kind: Kind = Kind.INTEGRITY

    def __init__(self, message: str, where: str = "") -> None:
        super().__init__(message)
        self.message = message
        self.where = where

    def as_finding(self) -> Finding:
        return Finding(self.kind, self.where, self.message)


class CapabilityError(VerifierError):
    """A format version, algorithm or encoding this verifier does not implement."""

    kind = Kind.CAPABILITY


class AvailabilityError(VerifierError):
    """An artifact could not be obtained. Says nothing about the ledger."""

    kind = Kind.AVAILABILITY


class IntegrityError(VerifierError):
    """An artifact was read and its own arithmetic does not hold."""

    kind = Kind.INTEGRITY


class UsageError(VerifierError):
    """The operator of this program asked for something impossible."""

    kind = Kind.USAGE


# ---------------------------------------------------------------------------
# SPEC §12 — conformance
# ---------------------------------------------------------------------------

CONFORMANCE_ITEMS: Dict[str, str] = {
    "C1": "recompute every entry hash from its published fields and compare (§6.3)",
    "C2": "verify the chain from seq 1, reporting a fragment as a fragment and an "
          "empty run as unverified (§6.4)",
    "C3": "recompute the Merkle root of every published leaf set and bind it to the "
          "chain per §7.3",
    "C4": "verify an inclusion proof end to end, including the binding of step 6 (§8)",
    "C5": "recompute a holder commitment from a disclosed holder id and the published "
          "salt (§4)",
    "C6": "recompute a metadata content hash from a metadata object, at metadata "
          "formatVersion 1 or 2, and compare it with the committed value named for it (§2.2)",
    "C7": "check an attested digest against the INDEPENDENTLY RECOMPUTED entry hash for "
          "each anchor (§10)",
    "C8": "report a salt reused across entries (§4)",
    "C9": "distinguish capability, availability and integrity failure, and never render "
          "one as another (§0.3, §0.5, §8.2, §9.5)",
    "C10": "state the limits of §11 in its full report, and in a short report what §11 requires of one",
    "C11": "check the committed document of every supported entry that commits one against "
           "its 32-byte slot and its type's rules (§6.2f, §6.2h, §6.2i, §6.2k, §6.2o, §6.2q, "
           "§9.6)",
    "C12": "recompute the entry-set digest of every supported snapshot from its published "
           "entry set, every page, and compare it with the bound commitment document — and "
           "report every supported close's set as sealed, never as obtained or recomputed "
           "(§6.2g, §6.2h, §6.2j, §9.7)",
    "C13": "check every supported void's bound document against the chain: the snapshot it "
           "names is its promotion's, the round is the one that snapshot committed, and it was "
           "published before that round by the publisher's clock (§6.2k)",
    "C14": "count a confirmed RFC 3161 anchor as an external confirmation only once its "
           "token's structure, signature, signer and times hold and its signer chains to a "
           "trust root the reader supplied, and report what each anchor shows about its "
           "entry's round (§10.3)",
    "C15": "check every supported reschedule's bound document against the chain: the snapshot "
           "it names is its promotion's and froze at least one entry, the round it supersedes is "
           "the round in force before it, and it was published before the round it names by the "
           "publisher's clock (§6.2o)",
    "C16": "run the supply scan over the run: bind every supported supply_roster's document, and "
           "report every edition named by more than one roster, every card and every metadata hash "
           "rostered for two editions, every supplyTag carried by more than one format-6 "
           "card_issuance or card_supersession, every leaf shown to it that lies outside its "
           "edition's roster, and — of a whole run — every carrier without all of its companions, "
           "every card_supersession that is not one, and every companion whose publishedAt, salt "
           "length or member set is not §6.2r's — and say whether the scan was complete (§6.2q, "
           "§6.2r, §6.2t)",
    "C17": "give every supply evidence document it is handed exactly one of §6.2s's outcomes, by "
           "§6.2s's order of questions, with the card its roster row names, whether a metadata "
           "object was compared with that row, and the head the outcome is relative to and that "
           "head's status (§6.2q, §6.2s, §6.2u)",
    "C18": "give the promotion of every supported snapshot exactly one of §6.2v's outcomes for its "
           "ranking — recomputed from the set it recomputed, the bound document's digest and a "
           "verified beacon of the round in force, and only where the run establishes that round — "
           "verify every beacon record it is handed, report beside every recomputed ranking what an "
           "anchor shows about the entry naming its round, and give every rank statement its "
           "outcome (§6.2o, §6.2v, §10.3.7, §10.5)",
    "C19": "give every inclusion query exactly one of §6.2w's outcomes, by §6.2w's order of "
           "questions, from a set it recomputed whole, sending nothing derived from the reference "
           "to any origin, and naming no code key (§6.2j, §6.2w)",
    "C20": "recalculate every percentage of the publisher's pull rates document, and hold each "
           "series' editions and counts to the limits its rosters sealed, by §9.9's order of "
           "questions, taking every name from the document; and report a document, or a series, "
           "not published as not checked (§9.9)",
}


class Status(str, Enum):
    CHECKED = "checked"
    FAILED = "failed"
    NOT_EXERCISED = "not exercised"


@dataclass
class ConformanceRecord:
    status: Status = Status.NOT_EXERCISED
    detail: str = "no artifact requiring this check was present"


# ---------------------------------------------------------------------------
# SPEC §11 — what verification proves, and what it does not.
#
# Printed in every full report, a failing run's included, because they are not a
# disclaimer attached to a success. §11 is explicit that overstating any of them
# is forbidden, so the wording stays deliberately close to the specification's.
# ---------------------------------------------------------------------------

LIMITS: List[str] = [
    # SPEC 1.0 said "the chain proves SUPPLY has not been altered", and that is
    # stronger than the mechanism supports and limit 3 in the same list concedes
    # why: if cards can be issued that never enter a leaf set, supply changed
    # while every root and every link stayed intact. Corrected in 1.1.
    "1. The chain proves the PUBLISHED LEAF SETS have not been altered since publication. It "
    "does not prove supply has not been altered — see limit 3 — and it says nothing about "
    "whether the first publication was truthful. A chain computed end to end by one party can "
    "be regenerated from genesis with different contents; the chain only stops that being done "
    "quietly, and only once somebody outside has recorded a head. That is what external "
    "anchoring is for.",

    "2. A reproducing inclusion proof shows that this card, with these six values — seven at "
    "leaf format 4, its leafNonce among them, and five at leaf format 5, with no issuedAt — was "
    "in the set that entry's root covers. At a format-5 whole-ledger entry that set is the "
    "privacy-cohorted listing (limit 16), so the proof shows the card was LISTED there, not "
    "that it was held then. It does not show that the entry is the one published "
    "on the day claimed, and it does not show the set was complete. Neither leafIndex nor "
    "treeSize is pinned by the arithmetic — the root pins the tree — so 'your card is #4 of "
    "900' states a position and a count the proof does not establish, even though treeSize is "
    "checked against the count the publisher committed to.",

    "3. Completeness is not established anywhere. For a capped edition the cap is committed "
    "inside every card's metadataContentHash, so it is fixed at issuance and cannot be "
    "restated later. That does NOT prove the cap was never exceeded: nothing in the "
    "arithmetic establishes that every issued card is in the log. It is also, today, not a "
    "check anyone outside can run at all — the cap lives inside a hash, no published artifact "
    "carries the metadata object that hash digests, and nothing requires every card of one "
    "edition to carry the same metadataContentHash. card_issuance entries do not change "
    "this: one entry per issuance episode shows the issuances the publisher logged, nothing "
    "in the arithmetic shows a card issued without one, and the publisher's statement that its "
    "database cannot issue a card without writing its entry is an assurance about a "
    "database no outsider can inspect. ENTRY FORMAT 6 CHANGES PART OF THIS, AND ONLY PART "
    "(1.23). For an edition a supply_roster names, the cap is published — in the roster's "
    "document, beside the card the edition is and the content hashes every card of the edition "
    "must carry — and a card is rostered once, so the cap is that card's and not one of "
    "several; and a card's holder can show, from evidence only they hold, that their entry is "
    "the one issuance of one of the edition's slots that has not been superseded. It is still "
    "not completeness: limit 18 says exactly what that does and does not establish, and for an "
    "entry at formats 1-5, or an edition in no roster, every sentence above stands as written.",

    "4. For an open edition there is no cap to verify. The log commits to how many existed "
    "that day — at a format-5 whole-ledger entry, how many were listed, which lags live supply "
    "on purpose (limit 16) — which prevents supply being restated downwards later. That is not the same as "
    "the count ever issued: cards leave the ledger, so a daily leaf count and cumulative "
    "issuance diverge. Nor is a count of card_issuance entries a count of serials: a serial "
    "issued again is a second issuance episode under the same (editionId, serialNo), so the "
    "entries count episodes, not serials — and, by limit 3, only the episodes the publisher "
    "logged. At entry format 6 they do not count numbered cards either (1.23): every "
    "card_issuance there carries a supplyTag, an open edition's card a cover tag that looks like "
    "any other, so nothing published says how many of the entries are a rostered edition's.",

    "5. The house-holdings check is a DISCLOSURE, not a proof. Recomputing commitments from "
    "disclosed holder ids and the published salt confirms that no chase serial sits in one "
    "of THOSE accounts. Nothing in the log commits to that set of accounts being complete. "
    "No published artifact carries the holder ids, so today the check cannot be run at all. "
    "At a format-5 whole-ledger entry it runs over the listing (limit 16): a disclosed "
    "account's card awaiting its removal cohort carries a vacancy value and is not found, "
    "though companyCards still counts it.",

    "6. LINKABILITY DEPENDS ON THE ENTRY'S formatVersion, and the two REGIMES say opposite "
    "things to a reader, so this run reports which applies PER ENTRY under WHAT WAS EXAMINED "
    "above. At formatVersion 2 AND 3, and on a format-4 card_issuance or a format-5 one, the "
    "commitment is per CARD: no two leaves share a value and the commitment groups nothing, "
    "so what it leaves is confirmation rather than linkage — see limit 7. (Formats 3, 4 and 5 "
    "changed the entry — and 5 the leaf, by a nonce — and not the commitment, so they inherit "
    "version 2's answer here unchanged: five formats, two regimes.) OTHER PUBLISHED VALUES "
    "STILL GROUP CARDS: issuedAt is published "
    "in the clear, one per card per issuance episode, in every leaf of leaf formats 1 to 4, "
    "and nothing requires it to differ between cards. The publisher stamps it once per "
    "issuing transaction and issues a pack in one transaction, so the cards of one pack carry "
    "an identical issuedAt in every format-1-to-3 leaf set they appear in for as long as that "
    "episode's holdings last, and at formats 4 and 5 are also committed by consecutive "
    "card_issuance entries — at format 5 their issuedAt is in leaves the public is not served "
    "(limit 15); a unit issued again carries the later episode's instant, not the earlier "
    "one's. A stranger holding such leaves "
    "can therefore group cards by the transaction that issued them, and one public 'this "
    "card is mine' names its holder as the holder, at issue, of every card sharing its "
    "issuedAt — narrower than version 1's linkage, and not nothing. A FORMAT-5 WHOLE-LEDGER "
    "ENTRY (1.19) commits leaves at leaf format 5, with NO issuedAt, and its listing gains "
    "and loses cards only in cohorts of at least three customer accounts (limit 16), so "
    "neither the leaf nor the moment a card is listed groups a pack's cards. What the "
    "format-5 entries still show is that card_issuance entries were written at those seqs, "
    "when, and how many in a row. A format-6 card_issuance (1.23) commits format 5's leaf under "
    "the same per-card commitment, so it inherits this answer unchanged; its supplyTag adds "
    "nothing to what consecutive issuances show — it is published with the entry and tests no "
    "candidate card — and every carrier's companions are fixed in number, one or twelve "
    "(§6.2p's residual limit 1). "
    "At formatVersion 1 the commitment was per HOLDER per entry, so every card an "
    "account held that day carried one value; the per-entry salt changed that value, not the "
    "grouping. (editionId, serialNo) is published in the clear and cards cannot move, so "
    "groups matched across entries by their overlap and a holder's entire history was "
    "recoverable — including cards never made public, and holders who opted into nothing. A "
    "published leaf set is permanent, so THIS REMAINS TRUE OF EVERY v1 ENTRY FOR EVER.",

    "7. A published salt is safe against guessing ONLY IF the id keyed into the commitment "
    "is unpredictable — holderId at formatVersion 1, verificationId at formatVersion 2 "
    "AND 3 and on a format-4, format-5 or format-6 card_issuance, which key the same per-card "
    "construction (§4) — and nothing "
    "published lets a reader check that: §4 constrains the FORMAT of that id and not its "
    "entropy, and a sequential, time-ordered or email-derived UUID satisfies it while making "
    "the commitments enumerable once the salt is published, which it always is. What is "
    "certain is the other direction — a published salt is not safe against confirming. "
    "Anyone already holding a candidate id can hash it and learn exactly which cards it "
    "holds, which is inherent to a scheme where outsiders must be able to recompute "
    "commitments.",

    "8. Nothing here is signed by Scorch. There is no publisher key, no detached signature and "
    "no manifest; the authenticity of every artifact rests on TLS to one origin and the DNS "
    "behind it. External anchors partially cover an anchored entryHash and cover nothing else "
    "— not leaf sets, not proofs, not the metadata a card's identity depends on. In limit 5's "
    "own threat model, where the operator is the adversary, this is the assumption the whole "
    "result depends on. Nothing in entry format 6 is signed either (1.23): a roster, a tag and "
    "a supersession are entries in the same unsigned chain, and a supply result is about the "
    "run this verifier was given.",

    "9. The log is not append-only and consistency proofs do not exist. Re-salting rebuilds "
    "every leaf daily, so a card present on one day and absent the next is visible by diffing "
    "two published leaf sets — but nothing in the log explains the absence, distinguishes a "
    "revocation from a fusion, or commits to the two documents describing one continuous "
    "ledger. Nor does it explain a return: a serial absent for a while and then present again "
    "under a later issuedAt, beside a later card_issuance of it, is a later issuance episode — "
    "not a finding. The two episodes are correlatable by their repeated public (editionId, "
    "serialNo), but the log defines no dedicated episode-ending marker or episode-to-episode "
    "link: nothing in it commits that the earlier episode ended, or how. AT A FORMAT-5 "
    "WHOLE-LEDGER ENTRY (1.19) the diff is between two LISTINGS, which change only in cohorts "
    "(limit 16): a card absent from one listing and present in the next entered in a cohort, "
    "at a time that is not its issuance's, and one present and then absent left in a "
    "cohort, at a time that is not its leaving's. At entry format 6 (1.23) a card_supersession "
    "does commit that one generation of a slot ended and which commitment follows it — to "
    "whoever holds that slot's evidence. To everyone else it names no slot and cannot be told "
    "from a cover, and every carrier has its fixed number of them, so the public log still does "
    "not explain an absence or a return, still commits no link between two episodes that a "
    "stranger can follow, and still has no consistency proof.",

    "10. The leaf-set digest and the ETag are self-certifying. Neither appears in any preimage "
    "and neither is anchored; both come from the origin that produced the document. They "
    "detect transport corruption and nothing more.",

    "11. WHAT 'EXTERNALLY CONFIRMED' RESTS ON DEPENDS ON THE ANCHOR'S KIND, AND THE TWO KINDS "
    "DO NOT MEET ONE RULE. An RFC 3161 anchor is counted only when this program itself has "
    "verified the token's signature, a signer certified to timestamp, and a chain to a trust "
    "root YOU supplied — none is built in, and none is taken from the token, the bundle or "
    "this machine — with times that agree with the row and the entry (§10.3). With no root "
    "supplied, none is counted. Even counted, it shows only that an authority you chose to "
    "trust signed that digest at that time: revocation is not checked, and the trust is "
    "yours, not the arithmetic's. An OpenTimestamps anchor is counted only when its Bitcoin "
    "attestation has been checked against the header of the block it names, obtained from a "
    "source YOU chose, in the chain you accept (§10.4.1) — and the specification defines no "
    "such source, so this program counts NONE. What it shows locally is that the proof "
    "commits to the entry hash and which attestations it carries, including the block height "
    "a Bitcoin one names; that height is read from the file, and nothing here shows that the "
    "block exists, that the commitment is in it, or that it is final. So the two are counted "
    "apart, and exactly which checks this program performed is stated under LIMITS OF THIS "
    "PARTICULAR VERIFIER below.",

    "12. A verifier cannot tell the whole log from a truncated one. Given entries 1..N there "
    "is no signed head and no committed total, so entries N+1.. may exist and have been "
    "withheld. §9.1's `headSeq` — like 1.15's `count` before it — is a publisher-written "
    "number and catches an accident, not a decision: a walk shows the log through the head its "
    "first page pinned, and nothing about any entry beyond it. External anchoring narrows "
    "tampering, not withholding. THIS IS THE LIMIT EVERY SUPPLY RESULT OF ENTRY FORMAT 6 IS "
    "CONDITIONAL ON (1.23): 'not superseded' means no supersession in the entries this verifier "
    "was given, and a supersession the publisher wrote and withheld is exactly an entry N+1. So "
    "every supply result names its head and calls it SUPPLIED (§6.2u) — never witnessed, "
    "current or latest: no signed head, witness, checkpoint or consistency proof exists in the "
    "specification.",

    "13. THE PER-TIER STATISTICS ARE THE ONE COMMITTED NUMBER NOBODY OUTSIDE CAN CHECK. Every "
    "other value in an entry is either recomputable from the leaves or checkable against "
    "them. distinctHolders and topHolderCards are neither — per-card commitments are what "
    "make them underivable, which is the same property that makes them worth publishing at "
    "all. They are frozen inside the entry preimage and they rest on the publisher's word. "
    "AT FORMAT 3 THAT INCLUDES THE COARSENING DECISION: a tier published exact asserts at "
    "least k customer holders, the exact counts are in no committed structure (§6.2b), and "
    "the customer/company split rests on the publisher's own account flags — and at a "
    "format-5 whole-ledger entry (1.19), which applies format 3's rules to the listing, the "
    "holder counts cover the listing as attributed, which no withheld addition or removal "
    "moves. companyCards is "
    "the one member that escapes this limit once the §4 disclosure is published — it becomes "
    "recomputable from the leaf set plus the published ids and salt — so it is "
    "checkable-later rather than never; at a format-5 whole-ledger entry with one exception, a "
    "disclosed account's card awaiting its removal cohort, which it counts and no disclosed id "
    "finds under its vacancy value. "
    "WHERE THIS BUILD IMPLEMENTS THE ENTRY'S FORMAT it checks their internal coherence "
    "only, and WHICH rules those are depends on the format: always the enum order, no "
    "repeated tier, distinctHolders <= cards, sum(cards) == leafCount, and the exact bound "
    "1 <= topHolderCards <= cards on every tier published EXACT (§6.2a). At formatVersion 3 "
    "§6.2b's rules apply IN ADDITION, per tier: a coarsened tier must carry the joint "
    "sentinel, an exact count below k=3 is refused, and 0 <= companyCards <= cards. Where it "
    "does NOT implement the format it "
    "reaches none of those rules, prints the numbers as received, and says so on that "
    "entry's own line. The qualification is not pedantry, and it took THREE passes to state "
    "correctly. It stood unconditional while a format-3 entry published `cards 1, "
    "distinctHolders 99, topHolderCards 50` with a tier named twice, and the report claimed "
    "all five rules had been applied to it. It was then made conditional on IMPLEMENTED-ness "
    "and left unconditional on WHICH rules. The correction to THAT over-corrected in turn, "
    "saying format 3 applies §6.2b's rules INSTEAD — also false, because the exact bound is "
    "applied to every tier published EXACT at format 3 and only a COARSENED tier escapes it. "
    "Each pass fixed the error in front of it and introduced its mirror image. Coherent is "
    "not true, unchecked is not coherent, and an overstated ABSENCE is neither. THIS LIMIT "
    "IS ABOUT THE WHOLE-LEDGER ENTRIES: a card_issuance, at format 4, 5 or 6, commits no "
    "statistics — "
    "its empty tierStats means 'not applicable', never 'zero cards' (§6.2d) — and this "
    "program prints none for one; nor does a format-6 supply_roster or card_supersession "
    "(§6.2q, §6.2r).",

    "14. A DRAW ENTRY'S COMMITMENT SHOWS WHAT WAS COMMITTED, NOT THAT IT WAS TRUE. A "
    "commitment document whose SHA-256 is a draw_open entry's 32-byte slot shows that the "
    "publisher committed, at that entry, to that Official Rules content hash and those terms, "
    "and that it cannot now restate them without the change being visible. It does not show "
    "that any Rules text a reader holds has that hash, or that the Rules say those terms — no "
    "published artifact carries the Rules document. A bound draw_snapshot document, or a "
    "draw_digital_close's at version 1, shows that the publisher committed to that entry count "
    "and that entry-set digest — and a snapshot, to that drand round — and cannot restate any of "
    "them unseen. Where this run obtained a set's published identifiers whole (§9.7) and the entry's "
    "document states its digest, it recomputed the digest from them, and a match shows the published list is EXACTLY the committed set; "
    "where it did not (C12), it recomputed nothing beyond the empty set. A CLOSE'S SET IS "
    "SEALED (§6.2h): its digest is over identifiers no artifact publishes, so nobody outside "
    "recomputes a non-empty close's digest or can tell it from any other 32 bytes — what it "
    "states is committed and unrestated, and nothing more; only the snapshot's set is "
    "recomputed. SINCE 1.37 A CLOSE'S DOCUMENT STATES NO COUNT (version 2, §6.2y), so this "
    "program cannot say how many digital entries were committed, or whether there were any; it "
    "says that the count was not shown. The publisher can prove the number to somebody it gives "
    "everything that digest covers, and nothing published proves it. At version 1 the close's "
    "count was public, and its difference from the snapshot's is the live mail-in entries less "
    "the digital entries cancelled between the two. What is left is a guess: the snapshot's "
    "count is public, and so is every card the log records, and somebody who sets one beside "
    "the other may estimate how many entries came with no card. No artifact names which entry "
    "is which. A match shows nothing "
    "about membership: an identifier is a pseudonym that names no person and no source (§6.2j), "
    "and nothing here shows that the close held every digital entry and no mail-in one, that "
    "the snapshot's set is complete or its entries eligible, that cancelled grants were left "
    "out, or that the reconciliation between them was honest — those are the publisher's "
    "classifications, in its database. That the chain holds one close and one snapshot per "
    "open, in order, "
    "says nothing about when either was taken. A snapshot's round is committed, not shown "
    "honoured: this program checked its form only, fetched no beacon, and nothing here shows "
    "that the round's beacon did not yet exist when the snapshot was committed, or that any "
    "draw used that round (since 1.24 a ranking is recomputed, never committed: limit 19). "
    "Nothing here commits a draw's randomness itself, its ranking, "
    "alternates or winners. A VOID, LIKEWISE: a bound draw_void document shows that the "
    "publisher committed to voiding the snapshot it names, committed to that round, from that "
    "state, for that reason, and cannot restate any of them unseen; C13 shows the snapshot it "
    "names is its promotion's and the round is the one that snapshot committed, and the chain "
    "holds one void per open, after its snapshot. IT DOES NOT SHOW THAT THE VOIDING PRECEDED "
    "THE ROUND: the one comparison with the round is the publisher's own publishedAt against "
    "the round's schedule, and a pass shows only that the publisher's clock and the round "
    "agree — only an external attestation of the entry made before the round's scheduled "
    "instant can show more. §10.3.7 says when one does, for a snapshot and a void alike: a "
    "confirmed RFC 3161 anchor of the entry — so under a trust root you supplied — whose "
    "token states its accuracy and whose genTime plus that accuracy is before the round's "
    "scheduled instant; this program asks an entry's own anchors only. Without a root, "
    "without an accuracy, or with an interval that reaches the round, an anchor shows nothing "
    "about the round, and never the contrary. Nor does it show "
    "that the reason is true, that the promotion was not drawn privately, or what the voiding "
    "meant for an entrant, a payment or a prize. A RESCHEDULE, LIKEWISE, WITH TWO "
    "PROPOSITIONS OUT OF REACH (1.20): a bound draw_reschedule document shows that the "
    "publisher committed to replacing one round by a later one for the promotion whose "
    "snapshot it names, and cannot restate either unseen; C15 shows that snapshot is the "
    "promotion's and froze at least one entry, that the round replaced was the round in force, "
    "and that the publisher's clock puts the entry before its new round; the chain shows it "
    "follows the snapshot and that no void stands beside it. IT DOES NOT SHOW THAT THE ROUND "
    "REPLACED LACKED A QUALIFYING ATTESTATION BY ITS DEADLINE, OR THAT THE DECISION TO "
    "REPLACE IT WAS MADE WITHOUT KNOWING THAT ROUND'S OUTCOME: the deadline's margin, the "
    "attestation and the refusal of a late one are the publisher's database's, and nothing "
    "published carries them (§6.2o). A confirmed anchor of the reschedule before its new round "
    "(§10.3.7) shows the new round was named before its value could be known, and nothing "
    "about the round replaced. Any number of reschedules is consistent with an honest log, "
    "and none is evidence of a cancellation, an abandonment or a cap. Like every entry, a draw "
    "entry sits in a "
    "chain only the publisher writes until an external anchor covers a head after it "
    "(limit 1).",

    # §6.2m, the issuance's leaf nonce (since 1.18). Stated on every run, because a
    # format-5 entry's hash reproducing is easy to read as its card being checked.
    "15. A FORMAT-5 card_issuance SHOWS ITS CARD ONLY ONCE ITS LEAF IS PUBLISHED, AND WHAT "
    "HIDES THE CARD UNTIL THEN IS A NONCE NOTHING PUBLISHED LETS A READER CHECK. Its entry is "
    "published whole and checked like any entry — its hash recomputed from its own members, "
    "its links and its order — from the moment it is written. Its root is the hash of a leaf "
    "that ends with a 32-byte leafNonce the entry does not publish (§6.2m), so until the "
    "leaf set or the proof is published the entry says nothing about which card it commits, "
    "to anyone, its holder included, and this program never reports that card as checked. "
    "Once the leaf is published, its root recomputed with the nonce shows the card is the "
    "one the entry committed, which could not be changed afterwards without the change being "
    "visible (limit 1). What keeps the card hidden before then is the nonce's "
    "unpredictability, and that is the publisher's obligation alone: a nonce derived from "
    "anything public or guessable, reused, or served early — in the entries walk above all "
    "— reopens the guessing a holder could do against format 4's root, and nothing here can tell a fresh random nonce from a predictable one; "
    "the one such failure this program can see — a nonce served on the entry itself — is "
    "reported as a malformed entry, an integrity failure. An issuance whose "
    "disclosure never opens keeps its entry verifiable for ever and its card hidden for "
    "ever. SINCE 1.19 A card_issuance's LEAF SET AND PROOF ARE NOT OWED TO THE PUBLIC: a "
    "pack's are sealed, and its holder holds them. A run that asks the origin for one and is "
    "answered 404 reports it as sealed evidence — a note, not availability, and never a "
    "check of the card. The holder's copy is checked like any published one, against the "
    "public walk, by anyone they hand it to (--dir), with nothing asked of the origin but the "
    "walk; a copy that does not reproduce the root the entry published is an integrity "
    "failure. Hiding the card hides "
    "neither that a card was issued at that seq, nor when, nor — through consecutive "
    "entries — how many cards one issuance wrote (limit 6).",

    # §6.2n, the privacy-cohorted listing (since 1.19). Stated on every run, because
    # "the card is in today's leaf set" is easy to read as "it is held today".
    "16. A FORMAT-5 WHOLE-LEDGER ENTRY COMMITS A PRIVACY-COHORTED LISTING, NOT THE LIVE "
    "LEDGER, AND THE COHORTING IS THE PUBLISHER'S TO DO AND NOBODY'S TO CHECK. Its leaf set "
    "(§6.2n) gains a card only when the cards waiting to enter span at least three distinct "
    "customer accounts, and loses one only when the cards waiting to leave do — accounts the "
    "publisher discloses, and accounts whose waiting cards are all single-card Recipe outputs "
    "or welcome cards, do not count towards the three. So it may LAG the publisher's live "
    "holdings, for as long as no cohort forms: a card held may not be listed yet, and a card "
    "that has left its holder may still be listed. Such a card's holderCommitment is a "
    "VACANCY VALUE — 32 random bytes — so its former holder's id does not reproduce it, and "
    "nobody's does. ONLY CARDS THAT VISIBLY MOVE VOTE: an account counts towards a floor only "
    "through a pack card that enters, or leaves, the listing when the cohort is released; a card "
    "that stays listed while its holder changes, or is restored before its removal is released, "
    "rides along under its current holder and votes for nothing; and an entering card votes "
    "only if no earlier listing named it — a re-entry, which anyone can subtract, enters with a "
    "cohort and is no cover. So listing presence is not "
    "current ownership, absence is not "
    "non-ownership, and a commitment that does not reproduce from your id says nothing about "
    "who holds the card. A commitment that DOES reproduce shows your account held the card "
    "when the entry was written, as at every format since 2. leafCount is the listing's size, "
    "not live supply. Nothing published lets a reader tell a vacancy value from a commitment, "
    "check that a cohort really spanned three customer accounts, that the listing was "
    "released no earlier and no later than the rule allows, or that the vacancy values were "
    "random; those are publisher obligations, as the coarsening (limit 13) and the nonce "
    "(limit 15) are. THE STATISTICS MOVE WITH THE LISTING: they count each listed card under "
    "its public attribution — a card awaiting removal under the account it was attributed to, "
    "until its cohort is released — so they describe the published state, not today's "
    "holdings, and no withheld addition or removal moves them; a holder change on a card that "
    "stays listed may, and is no membership change. Nothing published lets a reader check that "
    "either. THREE ACCOUNTS IS A FLOOR, NOT ANONYMITY: a "
    "cohort's members can subtract their own cards, and cooperating accounts can isolate "
    "another's; the floor removes the direct channel of one pack published as its own delta, "
    "and no more.",
    # §2.2 and §11.17, card metadata formatVersion 2 (since 1.22). Stated on every
    # run, because "the metadata hash matched" is easy to read as "the card is
    # what its metadata says", and as a statement about the edition's supply.
    "17. A METADATA HASH THAT REPRODUCES SHOWS WHAT WAS COMMITTED, NOT THAT IT IS TRUE. A "
    "match shows that the 32 bytes a leaf carries commit to exactly the metadata object "
    "supplied — every member of it, at metadata version 2 its cardCode, family, "
    "parallelOfCardCode and seriesSlug among them — and that none of those values can be "
    "restated later without the hash changing. It shows nothing about whether any of them is "
    "true: a cardCode is not shown unique, or to belong to one card; a family or a seriesSlug "
    "is not shown to name anything that exists; and a parallelOfCardCode is not shown to name "
    "a card at all. Two objects that share a value are not thereby shown related. These are "
    "the issuer's statements about its catalogue; the schema checks their type and that a "
    "string is not empty, and nothing else. Nor is the object itself published: the object "
    "compared is whatever the operator supplied, a match says nothing about what any page "
    "displays, and a card for which no object was supplied has had no metadata checked. A "
    "matching editionCap is the cap the issuer committed, NOT a proof that the cap was never "
    "exceeded (limit 3). A mismatch is about the pair and does not say which side is wrong, "
    "and is no finding about the leaf, the entry or the chain; an unsupported or malformed "
    "object was not compared, and its card's metadata is neither checked nor failed against "
    "the log. A version-1 object commits no identity member, and none is inferred for it.",

    "18. A SUPPLY RESULT SHOWS THAT ONE ENTRY IS THE ONE UNSUPERSEDED ISSUANCE OF ONE NUMBERED "
    "CARD IN THE RUN THIS VERIFIER WAS GIVEN — AND NOT WHO HOLDS IT, NOT THAT EVERY CARD HAS SUCH "
    "EVIDENCE, AND NOT THAT THE RUN IS THE LOG (1.23). 'Not superseded' establishes that the "
    "card's card_issuance carries the opening tag of one generation of one slot; that the slot "
    "is serial n of an edition whose cap C >= n, whose card — a series and a card code — and "
    "whose content hashes a roster committed before the card was issued, that card being under "
    "no other edition of the run; that each earlier generation was superseded, in order, before "
    "the next was issued; that no other entry of the run carries that tag or a second "
    "supersession on its path; and that no supersession of this generation is in the run. From "
    "which, against one complete scan and if SHA-256 is collision-resistant, a card of cap C "
    "has at most C entries that can read 'not superseded'. Which card that is, is the roster's "
    "word until the card's own metadata object is compared with the row: a roster that named "
    "one card under two names would pass every stranger's check. It is not current ownership: "
    "evidence is a document, a copy is the same issuance and not a second card, and nothing in "
    "it authenticates an account or a person. It is not 'not revoked' and not 'not released': a "
    "holding can end with no entry written, and its unit can be released with its supersession "
    "still waiting for a carrier. A supersession is not shown lawful, and its absence is not "
    "shown honest. It covers the cards whose evidence was presented and no others: nobody "
    "outside can count the numbered cards issued, because an opening tag and a cover tag are "
    "indistinguishable by design, and a card_supersession and a cover are too — so the public "
    "scan shows no count of supersessions, no count of slots in use and no cap kept. It is "
    "about a run whose head is SUPPLIED (limits 8 and 12). The roster shows what was committed, "
    "not that it is true. And the privacy of it rests partly on where entries stand, which "
    "anyone can check (§6.2t rule 5), and partly on conduct nobody outside can inspect: that "
    "secrets, cover tags, covers and companions' salts are random and kept back, that no "
    "carrier was written because a supersession was waiting, that the carrier schedule was "
    "fixed in advance and kept blind to the queue, that real supersessions stand at random "
    "places among one transaction's companions, and that a supersession was in the log before "
    "its unit was offered again — the publisher's obligations, none of which this verifier "
    "checks or reports as checked.",

    "19. A RECOMPUTED RANKING SHOWS AN ORDER, AND AN INCLUSION ANSWER SHOWS MEMBERSHIP OF ONE SET "
    "— NEITHER SHOWS A DRAW, A WINNER, A PERSON OR A RIGHT (1.24). A recomputed ranking (§6.2v) is "
    "the one order the published construction gives the identifiers of the committed frozen set, "
    "under that set's committed digest and the randomness of the round in force, which verified "
    "as drand Quicknet's for that round (§10.5); so any statement that an identifier holds a rank "
    "can be checked by anyone, and no second order of that promotion on that round exists. IT IS "
    "NOT A RESULT: nothing published says that a draw was run, that the publisher used this "
    "order, which rank was selected for which prize, or how many prizes a promotion awards, and "
    "this verifier names no winner, potential winner, alternate or prize. SELECTION IS NOT "
    "ARITHMETIC: whether an entry's holder is eligible, was reached, declined, forfeited or had "
    "already won, and whether a rank was lawfully passed over, are the Sponsor's determinations; "
    "nothing here recomputes one, and a recomputed ranking is evidence for or against none of "
    "them. THAT THE SET AND THE ROUND WERE FIXED FIRST IS THE ANCHOR'S TO SHOW, NOT THE RANKING'S: "
    "the arithmetic is the same whether the snapshot was written before its round or after; "
    "§10.3.7 says when a confirmed RFC 3161 anchor shows the entry naming the round in force "
    "existed before that round, and without one nothing this run read shows it — publishedAt is "
    "the publisher's clock — and for a rescheduled promotion nothing shows the superseded "
    "round's value was unknown when it was replaced. THE BEACON IS DRAND'S, WITH DRAND'S TRUST "
    "MODEL: a verified beacon is the network's value for its round and says when the round was "
    "scheduled, not when it was produced; a threshold of the network's operators acting together "
    "could produce a value early; a relay can withhold a round and never substitute one. "
    "INCLUDED (§6.2w) shows that an identifier is a member of the frozen set a snapshot committed, "
    "in the run supplied — a set obtained whole and recomputed to the committed digest. It does "
    "NOT show who made the entry or that whoever holds the reference did (a reference is a "
    "string, and a copy of it is the same entry), that the entry was lawful, that its entrant is "
    "eligible, that it holds any rank, or that it confers any right to a prize. NOT INCLUDED and "
    "NOT FROZEN are answers, never findings, and never reasons: nothing published says whether "
    "an absent entry was never received, was not accepted or was taken out, and this verifier "
    "does not say. RECEIPT IS NOT ACCEPTANCE AND ACCEPTANCE IS NOT INCLUSION; only the last is "
    "reached. Membership shows nothing about how the set was made (limit 14). Nothing in a "
    "ranking or an inclusion answer names an entry's route, an account, an instant or a person, "
    "and no close is read to give one; but whoever holds an entry's reference can find that "
    "entry in the published set and compute its rank, and anyone can compute the rank of every "
    "identifier — so were the publisher ever to say which identifier or rank took a prize, the "
    "identifiers ranked above it would be known to have been passed, and for what cause would "
    "not. Whether to publish that is the publisher's decision. Every ranking and every answer "
    "is about the run supplied and the head it ends at (limits 8 and 12): a later entry this "
    "verifier was not given may reschedule or void the promotion.",

    "20. A pack_commitments ENTRY SHOWS THAT A PACK'S RESULT WAS COMMITTED BY THE TIME THE ENTRY "
    "WAS WRITTEN, AND NOTHING ABOUT HOW THAT RESULT WAS REACHED (1.32). WHAT IT GIVES: once a "
    "holder can show their pack's value under an entry, and the chain from that entry is attested "
    "from outside (§10), the result they hold is the one the publisher had committed by that "
    "attestation's time, unchanged since. NOT THE ORDER OF EVENTS: the entry is written after the "
    "pack's randomness is public. Nothing published shows that the pack was bound to that "
    "randomness before it was known. That is the publisher's statement, and only an outside "
    "attestation made of each pack before its randomness could show more. The publisher makes "
    "none. NOT FAIRNESS: nothing the specification defines lets a "
    "stranger redo a pack's draw: the list of cards a pack was drawn from is not published. NOT "
    "COMPLETENESS: nothing shows that every pack is under an entry, and the number of packs under "
    "one is hidden on purpose (§6.2x). NOT YET CHECKABLE BY A HOLDER: no document this revision "
    "defines carries a pack's value or its path to the root. The revision that defines one must "
    "bind it to this construction (§6.2x).",

    # §9.9, the numbers behind the pull rates (since 1.34). Stated on every run, because "the
    # percentages match" is easy to read as "packs follow them".
    "21. A RECALCULATED PULL RATE SHOWS THAT A PERCENTAGE FOLLOWS FROM THE PUBLISHER'S OWN COUNT, "
    "AND NOTHING ABOUT A PACK (1.34). WHAT IT GIVES (§9.9): that the percentages stated are the "
    "ones the stated counts make; that every edition a roster sealed for the series is in one "
    "group and one only; and that each group's cards, left and out together, are exactly as many "
    "as the sealed limits of its editions. So the publisher cannot show more or fewer numbered "
    "cards than it sealed, or leave a numbered card out of its numbers, without that being seen "
    "by anyone who looks at the time. NOT THAT THE COUNT LEFT IS TRUE: how many of a group's cards "
    "are left, and how many are out, is the publisher's statement. The log does not show it, by "
    "design (limit 18). It can also be right and late: the publisher may count a pack's cards as "
    "left until it has finished with that pack, and a card that comes back is left again. NOT "
    "WHICH GROUP A CARD IS IN: a roster names a series and a card code, and no group. An edition "
    "put in the wrong group, with its cards, makes both groups' sums come out right. A card's own "
    "metadata object states its rarity (§2.2), and only someone given that object sees it. NOT "
    "THAT PACKS FOLLOW THE RATES: nothing here looks at a pack. A percentage says what share of "
    "the cards left is in a group, and not how a card is drawn (limit 20). NO OTHER RATE: a pool "
    "of one group has no percentage to recalculate, and a rate the publisher shows for cards with "
    "no limit, or for each pack or box, is in no document this revision defines. ONLY NOW: the "
    "document is replaced and not kept, and nothing commits it. A verifier can say what it was "
    "given and when the publisher dated it, and two readers may be given different ones.",
]

#: Printed in numeric order, matching each limit's own label.
#:
#: SPEC §11 authored its list as 1..11, then 13, then 12 until it was
#: reordered (see that document's own version history), and
#: the consequence was worse than untidy: CommonMark renumbers an ordered
#: list sequentially and ignores the authored digits, so the STATISTICS limit
#: rendered as **12** and the truncation limit as **13** — inverting this
#: module's "limit 13", README's §11.13 row, and every cross-reference into
#: §11. The document is in numeric order now and the two agree.

#: What cannot be run against Scorch as it publishes today (SPEC §12).
#:
#: Not a limit of this program and not a limit of the format — a limit of what
#: is currently served. Printed under the conformance table because a score is
#: misleading without its ceiling.
NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER = (
    "CEILING: no verifier can be fully conforming against Scorch today, for reasons outside "
    "this program. This is what the live site served when it was last measured, on 2027-01-01 "
    "(§12); this run's own lines above say what this run obtained. "
    "The publisher's routes were open: GET /api/transparency/entries (§9.1) served the whole "
    "run, so C1, C2, C3, C8 and C16 could be run against the live origin, C11 over the document "
    "of the log's one supply_roster, and C20 over the pull rates document (§9.9). "
    "The rest had nothing to run on there. No giveaway had been opened, so the log held no draw "
    "entry, and with it no draw document (§9.6), no entry set (§9.7) and no ranking: C12, C13, "
    "C15, C18 and C19. No entry carried an outside attestation, so C7 and C14 had no anchor "
    "to check. No published artifact carries a card metadata object (C6) or a disclosed holder "
    "id (C5). "
    "The public is not owed a card_issuance's leaf set, proof or supply evidence (§9.2, §6.2s): "
    "C3 and C4 reach a pack's card, and C17 a numbered one, through its holder's copy, and a 404 "
    "for one is a sealed note, never a finding. "
    "Two inputs are never the publisher's: a round's beacon is drand's (C18), and an entry "
    "reference is the entrant's own (C19). "
    "A route being open is support, not availability: this program reports a document available "
    "only where this run obtained it, and one not obtained is availability, never integrity. "
    "Nothing here is a statement that a draw is publicly verifiable today."
)

#: Limits that are properties of THIS PROGRAM rather than of the format.
IMPLEMENTATION_LIMITS: List[str] = [
    "RFC 3161 (§10.3): this verifier checks the token's structure, its CMS signature "
    "(RSASSA-PKCS1-v1_5, and ECDSA on P-256 and P-384, over SHA-256, SHA-384 or SHA-512), its "
    "signed content digest and ESS certificate binding, its signer's time-stamping purpose "
    "and validity at genTime, confirmedAt and the entry's publishedAt against genTime and "
    "its accuracy, and a chain to the trust roots given with --tsa-root. It implements those "
    "primitives itself, from the standards, with no library. It builds no default trust set "
    "and takes no root from the token, the bundle or this machine: with no --tsa-root, no "
    "RFC 3161 anchor is counted, and one whose chain reaches none of yours means 'this "
    "authority is not one you have told this verifier to trust', never 'this timestamp is "
    "invalid'. It does NOT check revocation — nothing is fetched, and a captured answer is "
    "reported, not verified — does not check a TSA's policy, nonce or name, does not process "
    "certificate policies or name constraints (a certificate marking one critical is a "
    "capability limit), does not implement RSASSA-PSS, EdDSA or SHA-1 signatures "
    "(capability, never integrity), and stops one anchor's path search after 1024 steps, or "
    "sooner where its RSA signature checks would together cost more than sixteen of the "
    "dearest §10.3.4 defines (capability). It also bounds what all the anchors of one run may "
    "cost together beyond an allowance each has of its own, which covers its signature and a "
    "path of four certificates under ordinary keys: one left unjudged for that reason is a "
    "capability limit (§10.3.9). And it reads at most 65,536 DER values of one anchor, its "
    "token and certificates together, where a real one measured 165: an anchor that holds more "
    "is a capability limit (§10.3.10). A name this report shows is read apart from that count, "
    "to a bound of the same size for each.",
    "OpenTimestamps (§10.4, §10.4.1): this verifier checks NO Bitcoin block, fetches none and "
    "takes none from you, so it counts no OpenTimestamps anchor as an external confirmation, "
    "whatever the publisher's state says. It checks that the .ots file's declared digest is "
    "the recomputed entry hash, walks the proof, and gives every row one outcome: unverified "
    "(a Bitcoin attestation read from the file, its block height named and not checked), "
    "pending (no Bitcoin attestation yet — an ordinary state), contradiction (marked confirmed, "
    "no Bitcoin attestation: a publisher obligation note, never an integrity failure), failed, "
    "incomplete or unavailable. It does not execute the proof's ops, so it computes no "
    "commitment to compare with any block. It reads at most 1,024 attestations of one proof and "
    "follows at most 128 ops on one path, where the largest real proof measured held 2 and 77: a "
    "proof that holds more is a capability limit (§10.4.2).",
    "This verifier reads at most 1,500,000 JSON values of a leaf set, or of a run held whole in "
    "one document, and 262,144 of any other document, and follows arrays and objects at most "
    "256 levels deep in any: one that holds more, or nests deeper, is not read, and is a "
    "capability limit (§9.8). No leaf set small enough for it to download holds so many, and "
    "nothing the specification defines nests more than eight deep.",
    "This verifier checks only the artifacts it was given. Nothing here establishes that the "
    "set of artifacts is the whole log.",
]


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INCOMPLETE = "INCOMPLETE"
    NOTHING_VERIFIED = "NOTHING VERIFIED"
    USAGE = "USAGE ERROR"


#: Exit codes, distinct per verdict, so a caller can tell an unreachable server
#: from a broken ledger without parsing the text.
EXIT_CODES = {
    Verdict.VERIFIED: 0,
    Verdict.FAILED: 1,
    Verdict.INCOMPLETE: 2,
    Verdict.NOTHING_VERIFIED: 3,
    Verdict.USAGE: 4,
}


VERDICT_TEXT = {
    Verdict.VERIFIED: (
        "Every check that could be run against the artifacts supplied reproduced. Read the "
        "limits above before calling this 'the log is proven'; they are part of the result, "
        "not a footnote to it."
    ),
    Verdict.FAILED: (
        "At least one artifact was read and its own arithmetic did not hold. See the "
        "INTEGRITY section. Note that one edited entry produces ONE break, not a cascade "
        "(§6.5)."
    ),
    Verdict.INCOMPLETE: (
        "No integrity failure was found in what could be read, and something could not be "
        "read or could not be obtained. This is NOT an accusation against the log, and it is "
        "NOT a pass."
    ),
    Verdict.NOTHING_VERIFIED: (
        "Nothing was verified. No substantive check ran, so nothing holds. An empty input set "
        "is the likeliest accident in the wild — a failed fetch, a wrong path, a renamed "
        "field, a filter that matched nothing — and a green tick over it would be the "
        "strongest possible claim on the weakest possible evidence (§6.4)."
    ),
    Verdict.USAGE: "This program was invoked incorrectly. Nothing was verified.",
}


#: What an :class:`Answer` came to. GOOD is a yes. NO is an answer that is not one: a code that
#: is not on the list, a card's number since replaced. PARTLY is a yes with something left
#: unchecked. Every state but GOOD puts a line of its own under VERIFIED (:data:`SHORT_ASKED`).
GOOD, NO, PARTLY, UNCHECKED, FAILED_CHECK = "good", "no", "partly", "unchecked", "failed"


@dataclass(frozen=True)
class Answer:
    """What one thing the reader asked about came to, in the words both reports give it. A
    line break in ``text`` is where the short report begins another line.

    ``advice`` is what the reader can do next, which only the short report prints."""

    state: str
    text: str
    advice: str = ""
    #: The entry a card's file was held to, and whether the file is of that one card alone.
    entry: Optional[int] = None
    one_card: bool = False
    #: The file it is about, where the reader needs its name.
    file: str = ""

    def in_full(self) -> str:
        """As the full report and ``--json`` give a card's file."""
        why = " The report says why." if self.state in (UNCHECKED, FAILED_CHECK) else ""
        name = " File: %s." % self.file if self.file else ""
        return self.text.replace("\n", " ") + name + why


#: What stands between an origin and a card's folder in :attr:`Report.source`.
CARD_FILES_IN = ", and the card files in "

#: How many findings of one kind the short report prints; it counts the rest.
SHORT_FINDINGS = 3

#: The findings the short report names: every kind but a note.
SHORT_HEADINGS = {
    Kind.INTEGRITY: "What does not add up",
    Kind.CAPABILITY: "What this program could not read",
    Kind.AVAILABILITY: "What could not be downloaded or compared",
    Kind.USAGE: "What was wrong with the request",
}
#: The notes that are departures (:attr:`Finding.departs`). No verdict turns on one.
SHORT_DEPARTURES = "What was not as it should be"

SHORT_VERDICT_TEXT = {
    Verdict.VERIFIED: "Everything this run could check came out right.",
    Verdict.FAILED: "Something in the record does not add up.",
    Verdict.INCOMPLETE:
        "Something could not be read or downloaded, so this is not a pass.\n"
        "It is not a finding against the record.",
    Verdict.NOTHING_VERIFIED: "Nothing was checked. This says nothing about the record.",
    Verdict.USAGE: "Something was wrong with the request, so nothing was checked.",
}
#: In place of the line for VERIFIED, where there is a departure.
SHORT_DEPARTED = "What was checked adds up, but something was not as it should be."
#: In place of the line for FAILED, where every failure is about the pull rates, which are no
#: part of the record (§9.9). The second only where :meth:`Report.record_is_clear`.
SHORT_FAILED_ELSEWHERE = "Something the website shows does not add up."
SHORT_RECORD_CLEAR = "\nNothing wrong was found in the record."
#: The same, where every failure is about what the reader asked about, and not the record.
SHORT_FAILED_CARD = "Something about your card does not add up."
SHORT_FAILED_DRAW = "Something you typed or saved for the giveaway check does not add up."
#: Below the line for VERIFIED, where an answer is not a plain yes.
SHORT_ASKED_UNCHECKED = "But part of what you asked could not be checked. Look at the top."
SHORT_ASKED_NO = "That is about the public record. Your own answer is at the top."
#: In place of the line for USAGE ERROR, where something was checked all the same.
SHORT_UNFINISHED = "This run could not finish, so this is not a pass."

#: §11's limits in the short report's words. The full report has them whole.
SHORT_LIMITS = [
    "Whether anything was left out, or was wrong when it was first written.",
    "Whether the whole record was ever replaced with a new one.",
    "Whether a pack or giveaway was fair. This run did not check one.",
]
#: In place of the last, where the run asked about a giveaway.
SHORT_LIMIT_FAIR = "Whether a pack or giveaway was fair."
#: And what an answer does not show (limits 18 and 19).
SHORT_LIMITS_CARD = [
    "Who owns the card. A file can be copied.",
    "Whether the card was taken back, if no entry says so yet.",
]
SHORT_LIMITS_ENTRY = ["Whose code it is, or why a code is not on the list."]
SHORT_LIMITS_DRAW = [
    "Who won. A place in the draw is not a prize.",
    "Whether the list was locked before the random number came out.",
]

#: The heading over the answers of a giveaway check, in both reports.
SHORT_GIVEAWAY = "YOUR GIVEAWAY CHECK"

SHORT_FULL = "For the full report, add --full."
SHORT_FOOTER = "These are the main limits, not all of them. " + SHORT_FULL
SHORT_SAVE = "To save it in a file, add --save report.txt."


@dataclass
class Report:
    source: str = ""
    findings: List[Finding] = field(default_factory=list)
    conformance: Dict[str, ConformanceRecord] = field(
        default_factory=lambda: {code: ConformanceRecord() for code in CONFORMANCE_ITEMS}
    )
    counters: Dict[str, int] = field(default_factory=dict)
    lines: List[str] = field(default_factory=list)
    #: What :meth:`render_short` may claim of a whole class of document, and how many it
    #: is: set only where every one of the class held, never where some did.
    whole: Dict[str, int] = field(default_factory=dict)
    #: What each of a holder's own card files came to (``--card``), by its name: repeated
    #: beside the verdict, where the full report's thousand lines do not hide it.
    card_files: Dict[str, Answer] = field(default_factory=dict)
    #: The same of every code looked up, place checked and random number supplied (1.36), in
    #: the order they were given.
    entry_answers: List[Answer] = field(default_factory=list)
    draw_answers: List[Answer] = field(default_factory=list)
    #: The failures of a place or a random number the reader supplied. Each is that one's own
    #: and none is about the record (§6.2v).
    supplied_failures: List[Finding] = field(default_factory=list)
    #: The failures of a card's own files: the file is not what it should be, or does not fit
    #: its entry. One the supply scan found in a card that does fit its entry is not among
    #: them, nor is one that evidence shows once it opened (§6.2s): those are the record's.
    card_failures: List[Finding] = field(default_factory=list)
    #: The metadataContentHash of every card whose file fitted its entry (``--card``).
    card_metadata_hashes: Set[str] = field(default_factory=set)
    #: The public identifier of every entry the reader asked about. The full report names them
    #: in its findings; the short one is the one people share, and never does (§11).
    asked_identifiers: List[str] = field(default_factory=list)
    #: SPEC §6.2s-§6.2u (1.23): the supply scan and every evidence outcome, in
    #: the shape of §13.28's MANIFEST.json, when the run held a format-6 entry or
    #: supply evidence was supplied. ``None`` otherwise, and then absent from JSON.
    supply: Optional[Dict[str, Any]] = None
    #: SPEC §6.2v, §6.2w and §10.5 (1.24): every ranking's outcome, every beacon
    #: record's, every rank statement's and every inclusion query's, in the shape
    #: of §13.29's MANIFEST.json, when a beacon record, a rank statement or an
    #: inclusion query was supplied. ``None`` otherwise, and then absent from JSON.
    draws: Optional[Dict[str, Any]] = None
    #: SPEC §9.9 (1.34): what became of the pull rates document, in the shape of §13.36's
    #: MANIFEST.json. ``None`` where no check of it was made, and then absent from JSON.
    pull_rates: Optional[Dict[str, Any]] = None
    #: The short report's sentences about it: what held, and what was not shown or not checked.
    pull_rates_held: List[str] = field(default_factory=list)
    pull_rates_not_shown: List[str] = field(default_factory=list)

    # -- accumulation ------------------------------------------------------

    def add(self, kind: Kind, message: str, where: str = "") -> None:
        self.findings.append(Finding(kind, where, message))

    def add_error(self, err: VerifierError) -> None:
        self.findings.append(err.as_finding())

    def note(self, message: str, where: str = "") -> None:
        self.add(Kind.NOTE, message, where)

    def integrity(self, message: str, where: str = "") -> None:
        self.add(Kind.INTEGRITY, message, where)

    def availability(self, message: str, where: str = "") -> None:
        self.add(Kind.AVAILABILITY, message, where)

    def capability(self, message: str, where: str = "") -> None:
        self.add(Kind.CAPABILITY, message, where)

    def usage(self, message: str, where: str = "") -> None:
        self.add(Kind.USAGE, message, where)

    def observe(self, line: str) -> None:
        """A neutral statement of what was examined."""
        self.lines.append(line)

    def count(self, name: str, n: int = 1) -> None:
        self.counters[name] = self.counters.get(name, 0) + n

    def mark(self, code: str, status: Status, detail: str) -> None:
        record = self.conformance[code]
        # A failure is sticky: one failed check does not become "checked" because
        # a later artifact of the same class happened to pass.
        if record.status is Status.FAILED and status is not Status.FAILED:
            record.detail = record.detail + "; " + detail
            return
        record.status = status
        record.detail = detail

    # -- verdict -----------------------------------------------------------

    def of_kind(self, kind: Kind) -> List[Finding]:
        return [f for f in self.findings if f.kind is kind]

    def verified_anything(self) -> bool:
        # C9 and C10 are properties of this program, not evidence about a log,
        # so they can never on their own make a run count as "something was
        # verified". Otherwise every empty run would be green (§6.4). C20 is about a
        # document that is no part of the log (§9.9).
        return any(
            record.status is Status.CHECKED
            for code, record in self.conformance.items()
            if code not in ("C9", "C10", "C20")
        )

    def record_is_clear(self) -> bool:
        """Whether the report may say that nothing wrong was found in the record: some of it
        was checked, and outside the pull rates, which are no part of it (§9.9), and what the
        reader supplied for a giveaway check, which is none either (§6.2v), there is no
        finding, nothing that could not be read or downloaded, and no note of anything out of
        order."""
        return self.verified_anything() and not any(
            finding.kind is not Kind.NOTE or finding.remarks
            for finding in self.findings
            if not finding.where.startswith(PULL_RATES)
            and not _among(finding, self.supplied_failures)
        )

    def verdict(self) -> Verdict:
        if self.of_kind(Kind.USAGE):
            return Verdict.USAGE
        if self.of_kind(Kind.INTEGRITY):
            return Verdict.FAILED
        if not self.verified_anything():
            return Verdict.NOTHING_VERIFIED
        if self.of_kind(Kind.CAPABILITY) or self.of_kind(Kind.AVAILABILITY):
            return Verdict.INCOMPLETE
        return Verdict.VERIFIED

    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict()]

    # -- rendering ---------------------------------------------------------

    def render(self) -> str:
        out: List[str] = []
        out.append("=" * 78)
        out.append(
            "SCORCH TRANSPARENCY LOG - INDEPENDENT VERIFIER "
            "(SPEC %s; entry formats 1, 2, 3, 4, 5 and 6)" % SPEC_VERSION
        )
        out.append("=" * 78)
        # Every line below that holds anything but this module's own constants is
        # made safe and then wrapped. Safe, so that a value cannot
        # end its line; wrapped, so that a terminal has no long line to break at a
        # place the value's author chose. What starts at the left margin is this
        # program's.
        out.append(paragraph("source: ", self.source, "    "))
        out.append(READING_NOTE)
        out.append("")

        out.append("WHAT WAS EXAMINED")
        if self.lines:
            for line in self.lines:
                out.append(paragraph("  ", line, "    "))
        else:
            out.append("  nothing")
        if self.counters:
            out.append("")
            for name in sorted(self.counters):
                out.append("  %s: %d" % (name, self.counters[name]))
        out.append("")

        headings = {
            Kind.INTEGRITY:
                "INTEGRITY FAILURES - an artifact was read and its arithmetic does not hold",
            Kind.CAPABILITY:
                "CAPABILITY FAILURES - this verifier cannot read it; the record may be intact",
            Kind.AVAILABILITY:
                "AVAILABILITY FAILURES - could not obtain it; says nothing about the ledger",
            Kind.USAGE:
                "USAGE ERRORS - this program was asked for something impossible",
            Kind.NOTE:
                "NOTES - observations, not failures",
        }
        for kind in KIND_ORDER:
            items = self.of_kind(kind)
            if not items:
                continue
            out.append(headings[kind])
            for item in items:
                out.append(paragraph("  - ", item.render(), "    "))
            out.append("")

        out.append("CONFORMANCE (SPEC §12)")
        for code, description in CONFORMANCE_ITEMS.items():
            record = self.conformance[code]
            out.append("  %-4s %-14s %s" % (code, record.status.value.upper(), description))
            out.append(paragraph("       ", record.detail, "         "))
        out.append("")
        # §12 is explicit that no verifier can be fully conforming against the
        # live publisher today, and the reason is what the log does not hold yet
        # rather than anything in this program. A conformance table that lists ten MUSTs
        # and stays quiet about which are reachable is the kind of report this
        # specification exists not to be — so the ceiling is stated next to the
        # scores rather than left in the document.
        for line in wrap(NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER, "  ").split("\n"):
            out.append(line)
        out.append("")

        out.append("WHAT THIS DOES AND DOES NOT PROVE (SPEC §11 - printed in every full report)")
        for limit in LIMITS:
            out.append(wrap(limit, "  "))
        out.append("")
        out.append("LIMITS OF THIS PARTICULAR VERIFIER")
        for limit in IMPLEMENTATION_LIMITS:
            out.append(wrap(limit, "  "))
        out.append("")

        verdict = self.verdict()
        if self.card_files:
            out.append("YOUR CARD'S FILES")
            for name, answer in self.card_files.items():
                out.append(paragraph("  - ", "%s: %s" % (name, answer.in_full()), "    "))
            out.append("")
        if self.entry_answers or self.draw_answers:
            out.append(SHORT_GIVEAWAY)
            for answer in self.entry_answers + self.draw_answers:
                out.append(paragraph("  - ", answer.in_full(), "    "))
            out.append("")
        out.append("=" * 78)
        out.append("VERDICT: " + verdict.value)
        out.append(wrap(VERDICT_TEXT[verdict], "  "))
        out.append("=" * 78)
        return "\n".join(out)

    def render_short(self, saved: str = "", offer_save: bool = True) -> str:
        """The short report (§11, 1.33): the verdict, what was checked, every kind of
        finding there is, and §11's short list. It leaves out most of what the full
        report says, so it must never say more than that one: each line about a check
        is printed only where the check's own record says it held."""
        verdict = self.verdict()
        departures = [finding for finding in self.findings if finding.departs]
        # An origin can refuse one request (400) of a run that checked all the rest.
        looked = self.verified_anything() or bool(self.of_kind(Kind.INTEGRITY))
        said = SHORT_VERDICT_TEXT[verdict]
        if verdict is Verdict.VERIFIED:
            said = (SHORT_DEPARTED if departures else said) + self._short_of_the_asked()
        elif verdict is Verdict.FAILED:
            said = self._short_failed()
        elif verdict is Verdict.USAGE and looked:
            said = SHORT_UNFINISHED
        out: List[str] = [paragraph(
            "SCORCH PUBLIC RECORD CHECK: ",
            self.source.removeprefix("origin ").split(CARD_FILES_IN)[0], "  "), ""]
        out += self._short_answers()
        out.append("VERDICT: " + verdict.value)
        out.append(said)

        listed = [(heading, self.of_kind(kind)) for kind, heading in SHORT_HEADINGS.items()]
        for heading, items in listed + [(SHORT_DEPARTURES, departures)]:
            if not items:
                continue
            out += ["", "%s (%d):" % (heading, len(items))]
            out += [
                paragraph("- ", self._without_codes(
                    item.message if item.where.startswith(PULL_RATES) else item.render()), "  ")
                for item in items[:SHORT_FINDINGS]
            ]
            if len(items) > SHORT_FINDINGS:
                out.append("- and %d more, in the full report" % (len(items) - SHORT_FINDINGS))

        # Where nothing of the record was checked, that is the one thing to say.
        checked = self._short_checks() if looked else []
        if checked:
            out += ["", "What it checked:"] + [paragraph("- ", line, "  ") for line in checked]
        if looked:
            out += ["", "What this check can't tell you:"]
            out += ["- " + line for line in self._short_limits()]
            out += [paragraph("- ", line, "  ") for line in self.pull_rates_not_shown]
            out += ["", SHORT_FOOTER]
        else:
            out += ["", SHORT_FULL]
        if saved:
            out.append(paragraph("The full report is saved in ", saved + ".", "  "))
        elif offer_save:
            out.append(SHORT_SAVE)
        return "\n".join(out)

    def _without_codes(self, text: str) -> str:
        for identifier in self.asked_identifiers:
            text = text.replace(identifier, "(not shown here)")
        return text

    def _short_answers(self) -> List[str]:
        """What the reader asked, before anything else: every file, code, place and random
        number handed over has its line, and the ones that are no plain yes come first."""
        out: List[str] = []
        worst_first = (FAILED_CHECK, UNCHECKED, NO, PARTLY, GOOD)

        def block(heading: str, answers: List[Answer]) -> None:
            lines = [heading]
            for answer in answers:
                lines += [paragraph("- ", sentence, "  ") for sentence in answer.text.split("\n")]
                if answer.file:
                    lines.append(paragraph("  ", answer.file, "  "))
            # What to do is said once, however many files or codes it goes for. It is this
            # program's own text and repeats no value, so nothing marks where it continues.
            for advice in dict.fromkeys(answer.advice for answer in answers if answer.advice):
                lines += ["", *textwrap.wrap(advice, REPORT_WIDTH)]
            out.extend(lines + [""])

        if self.card_files:
            files = sorted(self.card_files.items(), key=lambda f: worst_first.index(f[1].state))
            held = [answer for _name, answer in files]
            matched = [answer for answer in held if answer.one_card]
            # One card, and nothing wrong with any file of it: no file needs naming.
            if (len(matched) == 1 and len({answer.entry for answer in held}) == 1
                    and len(held) <= 2 and matched[0].entry is not None):
                others = [answer for answer in held if answer is not matched[0]]
                block("YOUR CARD", [
                    replace(matched[0], text="Your card " + matched[0].text)] + [
                    replace(answer, text="It is " + answer.text) for answer in others])
            else:
                names = _last_parts([name for name, _answer in files])
                block("YOUR CARD'S FILES", [
                    replace(answer, text=answer.text[0].upper() + answer.text[1:], file=name)
                    for name, (_path, answer) in zip(names, files)])
        asked = self.entry_answers + self.draw_answers
        if asked:
            block(SHORT_GIVEAWAY, sorted(asked, key=lambda a: worst_first.index(a.state)))
        return out

    def _short_of_the_asked(self) -> str:
        """What stands under VERIFIED beside the line about the record, so that no reader
        takes the verdict for a yes to a question that did not get one."""
        states = {answer.state for answer in
                  [*self.card_files.values(), *self.entry_answers, *self.draw_answers]}
        if states & {UNCHECKED, PARTLY, FAILED_CHECK}:
            return "\n" + SHORT_ASKED_UNCHECKED
        return "\n" + SHORT_ASKED_NO if NO in states else ""

    def _short_failed(self) -> str:
        """The line under FAILED. It blames the record only for a failure that may be its own:
        one of the pull rates, of a card's file, or of a place or a random number the reader
        supplied is said to be that. That the record is clear is never said beside a card's,
        because either side of that comparison may be the one that is wrong."""
        lines: List[str] = []
        for finding in self.of_kind(Kind.INTEGRITY):
            if finding.where.startswith(PULL_RATES):
                lines.append(SHORT_FAILED_ELSEWHERE)
            elif _among(finding, self.supplied_failures):
                lines.append(SHORT_FAILED_DRAW)
            elif _among(finding, self.card_failures):
                lines.append(SHORT_FAILED_CARD)
            else:
                return SHORT_VERDICT_TEXT[Verdict.FAILED]
        return "\n".join(dict.fromkeys(lines)) + (
            SHORT_RECORD_CLEAR if self.record_is_clear() else "")

    def _short_limits(self) -> List[str]:
        limits = list(SHORT_LIMITS)
        if self.entry_answers or self.draw_answers:
            limits[-1] = SHORT_LIMIT_FAIR
        if self.card_files:
            limits += SHORT_LIMITS_CARD
        if self.entry_answers:
            limits += SHORT_LIMITS_ENTRY
        if self.entry_answers or self.draw_answers:
            limits += SHORT_LIMITS_DRAW if self.draw_answers else SHORT_LIMITS_DRAW[:1]
        return limits

    def _short_checks(self) -> List[str]:
        """What the short report says was checked, and held. A requirement scored CHECKED
        may still have left some of its documents unjudged; ``whole`` never has."""
        lines: List[str] = []
        read = self.whole.get("hashes", 0)
        if read == 1:
            lines.append("It read 1 entry and recalculated its fingerprint. It matches.")
        elif read:
            lines.append(
                "It read %d entries and recalculated the fingerprint of each. All match." % read
            )
        linked = self.whole.get("chain", 0)
        if linked > 1:
            lines.append("Each entry follows the one before it, with no gap from 1 to %d." % linked)
        lists = self.whole.get("leaf sets", 0)
        # "All" of the published ones: not where one was refused, not obtained, or not read.
        if lists and not any(
                map(self.of_kind, (Kind.USAGE, Kind.AVAILABILITY, Kind.CAPABILITY))):
            lines.append(
                "The published card list matches the entry that sealed it." if lists == 1
                else "All %d published card lists match the entries that sealed them." % lists
            )
        return lines + self.pull_rates_held

    def to_json(self) -> Dict[str, Any]:
        return {
            "source": safe_line(self.source),
            "verdict": self.verdict().value,
            "exitCode": self.exit_code(),
            "examined": [safe_line(line) for line in self.lines],
            "counters": self.counters,
            "findings": [
                {"kind": f.kind.value, "where": f.where, "message": f.message}
                for f in self.findings
            ],
            **({"cardFiles": safe_json({
                name: answer.in_full() for name, answer in self.card_files.items()
            })} if self.card_files else {}),
            "conformance": {
                code: {
                    "requirement": CONFORMANCE_ITEMS[code],
                    "status": record.status.value,
                    "detail": safe_line(record.detail),
                }
                for code, record in self.conformance.items()
            },
            "notServiceableAgainstTheLivePublisher":
                NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER,
            "limits": LIMITS,
            "verifierLimits": IMPLEMENTATION_LIMITS,
            **({"supply": safe_json(self.supply)} if self.supply is not None else {}),
            **({"draws": safe_json(self.draws)} if self.draws is not None else {}),
            **({"pullRates": safe_json(self.pull_rates)} if self.pull_rates is not None else {}),
        }

    def to_json_text(self) -> str:
        return json.dumps(self.to_json(), indent=2, ensure_ascii=False)


#: The width every line of the text report is wrapped to.
REPORT_WIDTH = 78

#: What begins every line :func:`paragraph` continues on. This program's, never a
#: value's: a line without it is one this program began.
CONTINUED = "| "

#: How to read the report, said at its top.
READING_NOTE = "  (a line beginning | continues the one above; text in '...' is quoted)"


def _among(finding: Finding, findings: List[Finding]) -> bool:
    """Whether it is one of them, and not merely worded as one is."""
    return any(finding is other for other in findings)


def _last_parts(paths: List[str]) -> List[str]:
    """Each path's file name alone, where that still tells them apart: a downloaded record's
    fills a line by itself. A path that had to be quoted or cut stays as it is shown."""
    if any(path.startswith("'") or " " in path for path in paths):
        return paths
    names = [path.replace("\\", "/").rsplit("/", 1)[-1] for path in paths]
    return names if len(set(names)) == len(names) else paths


def _columns(text: str) -> int:
    """How wide a terminal may draw ``text``: two columns for every character that
    is not ASCII, which is what an East Asian terminal gives many of them — so that
    a line counted as fitting does fit, and is never broken by the terminal."""
    if text.isascii():
        return len(text)
    return len(text) + sum(1 for char in text if char > "~")


def paragraph(lead: str, text: str, indent: str, width: int = REPORT_WIDTH) -> str:
    """``lead`` and ``text``, wrapped, every line after the first at ``indent`` and
    behind :data:`CONTINUED`.

    **The mark is what keeps a quoted value from beginning a line.** The lines
    break at spaces, and a value has spaces: one that measured its own words put a
    rule of ``=`` and a verdict on lines of their own, indented and unmarked,
    above the true one.

    ``text`` goes through :func:`~verifier.display.safe_line` here, so no caller
    can print a line without it. A word longer than a line — a path, a URL, an
    identifier with no space in it — is broken at the width, because a word left
    whole is broken by the terminal instead, and what follows the break then
    starts at the left margin, where only this program's own lines may.
    """
    indent += CONTINUED
    lines: List[str] = []
    current, used, empty = lead, _columns(lead), True
    for word in safe_line(text).split(" "):
        need = _columns(word)
        if not empty and used + 1 + need > width:
            lines.append(current)
            current, used, empty = indent, len(indent), True
        elif not empty:
            current, used = current + " ", used + 1
        while used + need > width:
            fits = 0
            while fits < len(word) and used + _columns(word[fits]) <= width:
                used += _columns(word[fits])
                fits += 1
            lines.append(current + word[:fits])
            word, current, used = word[fits:], indent, len(indent)
            need = _columns(word)
        current, used, empty = current + word, used + need, False
    lines.append(current)
    return "\n".join(line.rstrip(" ") for line in lines)


def wrap(text: str, indent: str, width: int = 78) -> str:
    """A tiny word wrapper. `textwrap` would do, but this keeps the output
    formatting obvious to a reader auditing the program."""
    lines: List[str] = []
    current = indent
    for word in text.split():
        if current.strip() and len(current) + 1 + len(word) > width:
            lines.append(current)
            current = indent + "  " + word
        elif current.strip():
            current = current + " " + word
        else:
            current = current + word
    if current.strip():
        lines.append(current)
    return "\n".join(lines)
