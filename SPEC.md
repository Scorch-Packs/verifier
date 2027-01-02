# The Scorch Transparency Log — Format Specification

**Version:** 1.37. **Status:** normative for entry format versions 1, 2, 3, 4, 5 and 6 — at format 4,
for the entry types `card_issuance`, `draw_open`, `draw_digital_close`, `draw_snapshot`,
`draw_void`, `draw_reschedule` and `pack_commitments`, at format 5 for `card_issuance`, `daily_root` and
`correction`, and at format 6 for `card_issuance`, `supply_roster` and `card_supersession` (§6.2c). Since 1.24 it also defines a draw's ranking and an entrant's
inclusion, over the format-4 draw types and one beacon of drand's (§6.2v, §6.2w, §10.5).
**Audience:** anyone implementing an independent verifier.

Scorch publishes a hash-chained, ownership-blind commitment to its card ledger. This document
defines every byte of that publication: how a card is encoded, how the daily Merkle root is
computed, how the chain entry is fingerprinted, what documents are served, and what external
attestations bind. It is written so that a verifier can be implemented **from this document
alone**, in any language, without reference to Scorch's server code.

That is the point of the document, not a nicety. A verifier written by reading the publisher's
source agrees with the publisher by construction and therefore checks nothing.

**How the versions went.** Each version keeps every byte of the ones before it: a hash, a document and a test
vector stay what they were unless the row says otherwise. Notes in the text that say what an earlier version
said, or what the publisher did then, are dated by their version. What the publisher's live site serves is in
§12, under *Measured on the live site*.

| Version | What it changed |
|---|---|
| 1.37 | A close's document has a version 2, which commits the number of digital entries and does not show it (§6.2h, §6.2y, §11's limit 14). No earlier byte moved |
| 1.36 | A short report may answer for a card or a giveaway entry, and what it must say of it (§11, §12's C10). No byte moved |
| 1.34 | The numbers behind the pull rates: a document of present counts, which a verifier recalculates and holds to the sealed limits (§9.9, §12's C20, §11's limit 21). No byte moved |
| 1.33 | A verifier may print a short report in place of its full one, and what it must say (§11, §12's C10). No byte moved |
| 1.32 | Entry type `pack_commitments`, byte 10: one entry in each daily run for the packs resolved since the one before (§6.2x) |
| 1.31 | A publisher MUST issue every string it hashes in NFC; until then a SHOULD outside card metadata (§1 rule 9). No byte of any format moved |
| 1.30 | A public entry identifier is made from the entry's code key, a random UUID (§6.2j). No byte moved |
| 1.29 | How deeply one document may nest |
| 1.28 | What one document, and one OpenTimestamps proof, may hold |
| 1.27 | What one RFC 3161 anchor may hold (§10.3.10) |
| 1.26 | A leaf set's envelope, and the work of a whole run (§7.2, §10.3.6) |
| 1.25 | Three places where two honest readers could reach different answers |
| 1.24 | A draw's ranking, recomputed by anyone, and an entrant's inclusion in the frozen set (§6.2v, §6.2w, §10.5) |
| 1.23 | Entry format 6, with `supply_roster` (byte 8) and `card_supersession` (byte 9): the capped supply of numbered cards (§6.2p to §6.2u) |
| 1.22 | Card metadata `formatVersion` 2 (§2.2) |
| 1.21 | No text is normalised before it is hashed (§0, §1) |
| 1.20 | Entry type `draw_reschedule`, byte 7 (§6.2o) |
| 1.19 | Whole-ledger entries at format 5 commit a listing that does not show which cards came from one pack (§6.2n) |
| 1.18 | Entry format 5 for a `card_issuance`, whose leaf ends with a random nonce (§6.2m) |
| 1.17 | One serial may be issued more than once over its life (§6.2d) |
| 1.16 | The chain is served in bounded pages under one pinned head (§9.1) |
| 1.15 | When an OpenTimestamps anchor counts as an outside confirmation (§10.4.1) |
| 1.14 | A digital close's members are sealed (§6.2h, §6.2l) |
| 1.13 | When an RFC 3161 anchor counts as an outside confirmation (§10.3) |
| 1.12 | Entry type `draw_void`, byte 6 (§6.2k) |
| 1.11 | An entry set is published, and a verifier recomputes its digest (§6.2j, §9.7) |
| 1.10 | The rarity ladder is the publisher's: `common`, `uncommon`, `rare`, `epic`, `legend`, `ignition` (§6.2a) |
| 1.9 | Entry types `draw_digital_close` and `draw_snapshot` (§6.2g to §6.2i) |
| 1.8 | Entry type `draw_open`, the first whose 32-byte slot is a document's digest (§6.2f) |
| 1.7 | Entry format 4, for a `card_issuance` (§6.2d, §6.2e) |
| 1.6 | Two corrections, and no new format: the proof's entry has twelve members (§8), and §11's limits are numbered as they render |
| 1.5 | The three document shapes that did not show format 3's fifth tier member now do |
| 1.4 | Entry format 3: the per-tier holder counts are coarse (§6.2b) |
| 1.3 | Nine corrections to 1.2 |
| 1.2 | Entry format 2: a holder commitment per card, and per-tier statistics in the preimage |
| 1.1 | The corrections two independent implementers and an adversarial reader found in 1.0 |

**Rules first given in a version's own notes, which still hold.** They follow from the sections named, and are kept
in the words they were given in:

- a verifier MUST NOT read a close as a snapshot, or a snapshot as a close: they commit two different sets (§6.2h,
  §6.2i; 1.9);
- a non-empty sealed digest is 32 bytes nobody outside can test, and a verifier MUST NOT report it as recomputed,
  checked against the snapshot, or anything but committed (§6.2l; 1.14);
- a correctly chained reschedule consistent with every committed fact is exactly that, and a verifier MUST NOT report
  it as more (§6.2o; 1.20);
- a verifier MUST NOT add, default or drop a member of a metadata object, or read an object under any version but the
  one it declares (§2.2; 1.22);
- a verifier MUST NOT count `card_supersession` entries as supersessions: a companion with nothing to supersede is a
  cover, and nobody without the evidence can tell the two apart (§6.2r; 1.23).

---

## 0. Conventions

- **MUST / MUST NOT / SHOULD / MAY** are used in the RFC 2119 sense.
- **Hex** means lowercase base-16, no prefix, even length. Uppercase hex is invalid input
  everywhere in this specification; a verifier MUST reject it rather than normalising it.
- **Base64** means the standard alphabet of RFC 4648 §4 (`A–Z a–z 0–9 + /`), with `=` padding,
  and **no** embedded whitespace or line breaks. The URL-safe alphabet is not used and MUST be
  rejected.
- `u8(n)`, `u32(n)`, `u64(n)` are `n` as 1, 4 and 8-byte **unsigned big-endian** integers. Each
  MUST reject a value outside its range rather than truncating, and MUST reject a negative.
- `lp(b)` — *length-prefixed bytes* — is `u32(len(b)) || b`, where `len` is the length in
  **bytes**, never in characters or code points.
- `||` is byte concatenation. `SHA256(x)` is the 32-byte SHA-256 digest of the byte string `x`.
- **Milliseconds** always means integer milliseconds since the Unix epoch, UTC, carried as an
  integer, never as a formatted date string.
- All text is UTF-8 unless stated otherwise.
- `utf8(s)` is the UTF-8 encoding of the string `s` — **its code points exactly as they are, in
  the order they are in.** No Unicode normalisation (NFC, NFD, NFKC or NFKD), no case folding, no
  trimming and no other rewriting is applied to any string before it is hashed, compared or
  ordered, anywhere in this specification: not inside SCJ (§1 rule 9), not in a length-prefixed
  field such as `correctionReason` or a tier name (§6.3), not in an entry-set identifier (§6.2g).
  A string that is not valid Unicode — one holding an unpaired surrogate — has no UTF-8 encoding
  and MUST be rejected wherever `utf8` is asked of it (§1 rule 8). *(1.21 states this once. Until
  then it was stated for SCJ and for entry-set identifiers, and left to be inferred elsewhere.)*

### 0.1 Two domains, and never mix them

Values travel as **hex text** in JSON and as **raw bytes** in a preimage. Every conversion point
is stated explicitly below, because getting one wrong produces a verifier that reports an honest
log as forged — the most damaging outcome this specification has.

The rule, without exception: **any hex-carried value entering a binary encoding is decoded to
its raw bytes first.** That includes `salt`, which is published as 64 hex characters and enters
the entry preimage (§6.3) and the holder commitment (§4) as **32 raw bytes**. A verifier that
feeds the ASCII text produces `u32(64) || "22222..."` instead of `u32(32) || 0x2222…`, passes
every length check in this document, and recomputes a different `entryHash` for every entry ever
published.

Correspondingly, `§5`'s pseudocode operates on **bytes throughout**: `leaf`, `expectedRoot` and
every audit-path sibling are 32-byte strings, not 64-character hex strings.

### 0.2 Why the encoding looks paranoid

Every variable-width field is length-prefixed and every number is a fixed-width big-endian
integer. Field separators and decimal text are the two ways a canonical format silently stops
being canonical: a delimiter can occur inside a value, and a number can be rendered `1000`,
`1e3` or `1 000` depending on the language and locale. Length-prefixing removes the ambiguity
instead of documenting it away.

### 0.3 Format versions

Eleven version numbers exist and they are deliberately independent. Conflating any two would force
a change in one to alter hashes governed by another. *(Five until 1.7. The entry format and the
leaf format shared a row because they shared a number, which stopped being true at format 4 — see
below — and `entriesFormatVersion`, which §9.1 has defined since 1.1, was never listed. Seven until
1.8, which adds the `draw_open` commitment document's own. Still eight at 1.9: each draw type's
document has a `documentVersion` of its own, and the row says so. Nine at 1.11, which adds the
entry-set page's. Ten at 1.23, which adds the supply evidence document's; a `supply_roster`'s
committed document joins the row of commitment documents, with a sequence of its own. Still ten
at 1.24: a ranking has a construction tag and no version number of its own, a beacon record is
drand's, and an inclusion query is no document — §6.2v, §6.2w, §10.5. Eleven at 1.34, which adds the
pull rates document's.)*

| Version | Governs | Where it appears |
|---|---|---|
| `formatVersion` (entry format) | §6 — the entry preimage layout and the entry types it admits (§6.2c); through the table below, the leaf format and the holder-commitment construction of the entry's leaves | on every chain entry |
| leaf format | §3 leaf encoding — since 1.18, at leaf format 4, with the issuance's nonce last, and since 1.19, at leaf format 5, without `issuedAt` (§3.2) | inside every leaf, as its first four bytes; `leafFormatVersion` in the leaf-set and proof documents |
| `leafSetFormatVersion` | §7 leaf-set document envelope | `leafSetFormatVersion` in the leaf-set document |
| `proofFormatVersion` | §8 inclusion-proof document | `proofFormatVersion` in the proof document |
| `entriesFormatVersion` | §9.1 — the shape the chain's entries are served in: `1`, the single document (1.1–1.15), and since 1.16 `2`, a page of the walk | `entriesFormatVersion` in the document or the page |
| `bundleFormatVersion` | §10.2 anchor bundle | `bundleFormatVersion` in the anchor bundle |
| `formatVersion` (card metadata) | §2.2 metadata object — which of its closed schemas the object is held to, and so which members are hashed | inside the metadata object only |
| `documentVersion` (a draw commitment document — and, since 1.23, a `supply_roster`'s) | §6.2f, §6.2h, §6.2i, §6.2k, §6.2o, §6.2q — **one sequence per document type**, never shared; on a close's, also which digest it states (§6.2g at 1, §6.2y at 2) | inside the committed document only |
| `documentVersion` (an entry-set page) | §9.7 — the page's shape, **and the identifier construction its `entries` use** (§6.2j) | in every §9.7 page; a sequence of its own, never a commitment document's |
| `supplyEvidenceFormatVersion` (1.23) | §6.2s — the supply evidence document a rostered card's holder holds | inside that document only; no published artifact carries it |
| `pullRatesFormatVersion` (1.34) | §9.9 — the document of the numbers behind the pull rates, **and the rule its percentages are rounded by** | inside that document only |

**Their current values are NOT all the same, and this line said they were until 1.3 — which is
the same shape of flat declarative §0.3 exists to remove.** An implementation that built its
capability gate from it refuses every document Scorch publishes today. **Nor is the entry format
one number today: the publisher writes at two.**

| Version | Current value |
|---|---|
| `formatVersion` (entry format) | **6** for `card_issuance`, `supply_roster` and `card_supersession`; **5** for `daily_root`; **4** for the draw types *(the first four are read from the live site — §12 — whose `card_issuance` entries were written at 5 until its first `supply_roster`, `seq` 1 to 5. No draw entry and no `correction` has been written there. The draw types were read in the publisher's source; 1.19 defines `correction` at 5 — §6.2n. **1.32 defines `pack_commitments` at 4** — §6.2x — and the live site has served one since 2027-01-02)* |
| leaf format | **5** for `daily_root`, **4** for `card_issuance` *(1.19 defines 5 — §3.2; whole-ledger entries were at 3 until it was written — §12)* |
| `leafSetFormatVersion` | 1 |
| `proofFormatVersion` | 1 |
| `entriesFormatVersion` | 2 *(1.16: a page of the walk, which is what the publisher serves — §9.1)* |
| `bundleFormatVersion` | 1 |
| `formatVersion` (card metadata) | **2** *(1.22 defines it — §2.2. Version 1 stays defined and is what every version-1 hash was and is computed under; nothing re-issues a version-1 object at 2. That the publisher writes 2 is recorded from earlier readings of it and was not measured by 1.22 — §12)* |
| `documentVersion` (`draw_open` and `draw_snapshot` documents) | 1 for each *(none has been written on the live site, so none is served — §12)* |
| `documentVersion` (a `draw_digital_close` document) | **2** *(1.37 defines it — §6.2h. Version 1 stays defined, and a publisher writes no new one. Neither has been written on the live site — §12)* |
| `documentVersion` (a `draw_void` document) | 1 *(none has been written on the live site — §12)* |
| `documentVersion` (a `draw_reschedule` document) | 1 *(1.20: none has been written on the live site — §12. The publisher's code serves one — §9.6)* |
| `documentVersion` (an entry-set page) | 1 *(no set has been published on the live site — §9.7, §12)* |
| `documentVersion` (a `supply_roster` document) | 1 *(1.23 defines it — §6.2q; the publisher serves the one it has written — §12)* |
| `supplyEvidenceFormatVersion` | 1 *(1.23 defines it — §6.2s; the publisher gives it to the card's holder and to nobody else — §12)* |
| `pullRatesFormatVersion` | 1 *(1.34 defines it — §9.9; served on the live site since 2027-01-01 — §12)* |

*(The entry format was 2 until 2026-08-22. The leaf LAYOUT did not change at 3 — a v3 leaf
differs from a v2 leaf only in the version word, and the holder-commitment derivation and its
`scorch:holder:v2` tag are unchanged — but the number moved because through format 3 it versioned
the whole entry format, and format 3 changed the entry's statistics: §6.2b.)*

**The entry format and the leaf format moved together through format 3, and do not at format 4.**
Formats 1, 2 and 3 each changed what an entry commits and carried the leaf version along with it,
so for three versions `formatVersion` on an entry and `leafFormatVersion` on its documents were the
same number, and 1.6 required them to be (§3.2, §8 step 1). **Format 4 changed the entry and not
the leaf**: it appends a member to the preimage and admits new entry types (§6.2c–§6.2e), and its
one implemented type commits a leaf the format-3 encoder produced. So the leaf format is read from
this table, by the entry's format and type, and is never assumed equal to the entry format:

| Entry format | Entry types this document implements at it (§6.2c) | Leaf format of the entry's leaves (§3.2) | Holder-commitment construction (§4) |
|---|---|---|---|
| 1 | `daily_root`, `correction` | 1 | v1 |
| 2 | `daily_root`, `correction` | 2 | v2 |
| 3 | `daily_root`, `correction` | 3 | v2 |
| 4 | `card_issuance` | **3** | v2 |
| 4 | `draw_open` | **none** — it commits no leaves (§6.2f) | none |
| 4 | `draw_digital_close` | **none** — it commits no leaves (§6.2h) | none |
| 4 | `draw_snapshot` | **none** — it commits no leaves (§6.2i) | none |
| 4 | `draw_void` | **none** — it commits no leaves (§6.2k) | none |
| 4 | `draw_reschedule` | **none** — it commits no leaves (§6.2o) | none |
| 4 | `pack_commitments` | **none** — its root is over values that are not leaves, and none is published (§6.2x) | none |
| 5 | `card_issuance` | **4** — the issuance's nonce last (§3.2, §6.2m) | v2 |
| 5 | `daily_root` | **5** — no `issuedAt` (§3.2, §6.2n) | v2, or a vacancy value (§4, §6.2n) |
| 5 | `correction` | **5** — no `issuedAt` (§3.2, §6.2n) | v2, or a vacancy value (§4, §6.2n) |
| 6 | `card_issuance` | **4** — format 5's leaf, unchanged (§6.2d, §6.2m) | v2 |
| 6 | `supply_roster` | **none** — it commits no leaves (§6.2q) | none |
| 6 | `card_supersession` | **none** — it commits no leaves (§6.2r) | none |

**Format 5 changed the leaf and not the entry's layout (1.18).** Its preimage is format 4's, byte for
byte, but for the version word (§6.3), and the one type 1.18 implemented there is format 4's, rule
for rule but one (§6.2d). What the number selects is that type's row: a `card_issuance` at format 5 commits
a leaf the **format-4** encoder produced, which ends with 32 bytes nothing but its leaf set and its
proof publish. The number is inside the entry hash, so the leaf encoder a root was built with is
committed by the entry and never chosen by the verifier. Format 5 registers the other six types;
1.18 implemented none of them, and **1.19 implements two, `daily_root` and `correction`, whose last two
rows commit the privacy-cohorted listing at leaf format 5** (§6.2n). The draw types have no row
at format 5 (§6.2c) — `draw_reschedule` (1.20) included. *(Implementing a registered type at an open format is how 1.8, 1.9 and 1.12
implemented the draw types at format 4: it changes no byte of any entry a verifier could already read,
because the type was registered there and read as unsupported until now. So the whole-ledger leaf
without `issuedAt` needed a row and not a format 6.)*

**Format 6 changed the entry's layout, by one member, and not the leaf (1.23).** Its preimage is
format 5's with `u32(6)` and one length-prefixed field after `drawOpenSeq`, the entry's `supplyTag`
(§6.3), and its `card_issuance` commits the leaf-format-4 leaf a format-5 one does — so the leaf
format and the entry format, which moved apart at format 4 and again at format 5, are two apart at
format 6. Its other two types commit no leaves: a `supply_roster`'s 32-byte slot is a document's
digest (§6.2q) and a `card_supersession`'s is a generation commitment, or on a cover 32 random
bytes (§6.2r). Format 6 registers
all eleven types (§6.2c; ten until 1.32), implements those three, and no whole-ledger or draw type has a row there.

A verifier MUST select the leaf encoder and the commitment construction from this table, and MUST
refuse as malformed a leaf-set or proof document whose `leafFormatVersion` is not the table's leaf
format for the entry it is bound to (§7.3, §8 step 1) — **whether or not it implements the leaf format
that document declares** (1.25: §7.2, §8.2's question 5). **An entry whose format, or whose type at
its format, has no row here has no leaf format a verifier may assume** — not its own
`formatVersion`, not the newest leaf format, not any. Guessing one is §0.3's open-ended version
selection one table further down.

**A row reading "none" is a different fact from a missing row.** A `draw_open` is implemented and
has no leaves: its 32-byte slot is a document's digest, so no leaf set and no found proof can
belong to it, and one offered for it is refused (§7.3, §8.2) rather than left unread. Since 1.9 the
same holds of a `draw_digital_close` and a `draw_snapshot`: each commits a SET of entries, by a
digest inside its document (§6.2g), and **an entry set is not a leaf set** — no leaf, leaf format or
Merkle tree of entries exists in this format. Since 1.12 a `draw_void` is a fourth: no leaves, and
no set either — its document names the snapshot it voids, by `seq` (§6.2k) — and since 1.20 a
`draw_reschedule` is a fifth: its document names the snapshot and two rounds (§6.2o). **Since 1.32 a
`pack_commitments` is a sixth, and the only one whose slot is a Merkle root**: a root over values
that are not leaves of this format and that nothing publishes, so no leaf set or proof can belong to
it either (§6.2x). *(Until 1.8
every implemented type had a leaf format, so the rows of this table were also the list of
implemented types. They are not now: §6.2c's registry says what is implemented, and this table says
only what an implemented type's leaves are.)*

*Measured, not reasoned:* when 1.18 was written the publisher's leaf encoder implemented leaf formats 1, 2, 3
and 4 and refused 5 — no leaf format 5 existed until 1.19 defined one (§3.2), and the live site's `daily_root`
leaf sets are at it now (§12) — and its proof endpoint served a format-4 `card_issuance` proof with
`leafFormatVersion: 3` beside `entry.formatVersion: 4` (§13.10, §13.12's V04).

**The metadata `formatVersion` shares a field name with the entry format and governs different
bytes.** It was absent from this table in 1.0, and both independent implementations reported the
same consequence: a verifier performing §13's metadata check that takes `formatVersion` from the
entry — the only one §9 publishes — writes the wrong number into the metadata object and reports
an honest card as mismatched. The metadata version comes from the metadata object and from nowhere
else. **Since 1.22 it has two defined values, 1 and 2, and the object's own value selects the
schema it is held to** (§2.2): not the entry's format, not the newest version this document
defines, and not whichever schema the object happens to satisfy. Any other integer from 1 is a
version this document does not define — capability, as below. A `formatVersion` that is not an
integer from 1 is no version at all, and the object is malformed (§2.2's order of questions).

**A format change starts a new version and never retroactively alters historical hashes.** A
verifier MUST read a version before applying the encoder it governs, and MUST refuse a version it
does not implement as a **capability** failure, worded distinctly from an **integrity** failure.
Reporting "I cannot read this" as "this record is inconsistent" is the single most damaging
mistake a verifier can make, because it accuses an intact log of tampering.

**`formatVersion` selects the WHOLE entry format — the leaf encoder, the entry preimage layout,
and how the holder commitment is derived, the first and last of them through the table above —
and it is published on every entry, so a verifier reads it BEFORE computing anything.** That is
what makes the rule above satisfiable on the chain at all.

**Version 1.1 of this document said the opposite**, and the consequence was measured rather than
argued. It claimed the entry preimage *"is versioned only by the literal `scorch:entry:v1` inside
the bytes being hashed"* and that *"a verifier cannot read either before computing"*. An
implementation written from that sentence has no version gate to write on the entry path — so
when Scorch published format 2, the verifier applied the v1 layout, failed to reproduce the hash,
and reported **VERDICT: FAILED, integrity failure** on a perfectly honest entry. That is this
document's own worst outcome, produced by this document. Found by independent review, 2026-08-22.

A verifier MUST therefore:

- read `formatVersion` from the published entry and apply the matching layout;
- report a `formatVersion` it does not implement as a **capability** failure — *"this build does
  not implement entry format N"* — and never as an integrity one;
- when a hash does not reproduce under a layout it DOES implement, **name the layout it applied**:
  *"this entry does not reproduce under the v2 preimage"*. A verdict that does not say which
  encoder produced it cannot be distinguished from a verdict about the record.

### 0.4 The universal entry envelope

Every chain entry, at every entry format this document defines **and at every format it ever
will**, carries five members with the same names, types and meanings. They are the **envelope**:
what an entry is as a link in the chain, as distinct from what it commits.

| Member | Type | Rule |
|---|---|---|
| `seq` | integer | `1 ≤ seq ≤ 2^53−1` |
| `entryHash` | string | exactly 64 lowercase hex characters, bare (§2.1) |
| `prevEntryHash` | string, or `null` | 64 lowercase hex characters, bare; **`null` if and only if `seq` is 1** |
| `formatVersion` | integer | `1 ≤ formatVersion ≤ 2^53−1` — the entry format (§0.3) |
| `publishedAt` | integer | milliseconds, `0 ≤ publishedAt ≤ 2^53−1` |

**The envelope is frozen.** A future entry format MAY add members, and MAY change everything that
enters its preimage beyond these five. It MUST carry these five, with these types and these
meanings. So an element that lacks one of them, carries one ill-typed, names a predecessor at
`seq` 1, or names none at any later `seq` is not an entry of any format, past or future, and a
verifier MUST report it **malformed** — an integrity finding — whether or not its `formatVersion`
is one it implements.

A member is **readable** when it is present and satisfies its row, and readability is **per
member**: an element whose `entryHash` is uppercase still has a readable `seq`. The genesis rule
in the third row is a rule about two members together; breaking it makes the element malformed and
leaves both members readable.

What the envelope is for:

- **Sequence, link and order** (§6.4) compare `seq`, `entryHash`, `prevEntryHash` and
  `publishedAt` and nothing else, so they run over **every element of a run** — supported,
  unsupported or refused — wherever the members they compare are readable.
- **Binding** a leaf set or a proof to the chain compares the envelope members both documents
  carry, whatever the format of either (§7.3, §8 step 6).
- **The format gate** reads `formatVersion` (§0.5).

What it is not: everything else an entry publishes — `entryType`, `merkleRoot`, `leafCount`,
`salt`, `correctsSeq`, `correctionReason`, `tierStats`, `drawOpenSeq`, and any member a later
format adds — belongs to the entry's format and type. **On an entry that is not supported (§0.5) —
whose format, or whose type at its format, this verifier does not implement, or which it refused
as malformed — it MUST NOT interpret any of them**: not validate them further, not compare them,
and not use them in a correction-target check (§6.4), a salt comparison (§4, §12's C8), a leaf-set
binding (§7.3), a proof's step 6 (§8) or a holder commitment (§4). It MAY print them, marked as
unchecked. A member of the same name in a format it cannot read may mean something else, or
nothing; in a record it has refused, it may be the defect.

*Why these five and no others.* They are the members every chain operation reads before it knows
what an entry commits. The publisher writes all five on every entry type, and its database's chain
check holds `seq`, `prevEntryHash` and the link on every insert, whatever the type.
`merkleRoot` and `leafCount` sit at the same offsets in every preimage this document
defines and are still not envelope, because their **meaning** is the type's: a `card_issuance`
puts one card's leaf hash in those 32 bytes and a 1 in the count (§6.2d), and a `draw_open` puts
the digest of its commitment document in the same 32 bytes and a 0 in the count (§6.2f) — as, since
1.9, do a `draw_digital_close` and a `draw_snapshot` (§6.2h, §6.2i), and since 1.12 a `draw_void`
(§6.2k). A position
shared by layout is not a meaning shared by format.

### 0.5 The order of questions: capability before integrity

A verifier classifies every entry it reads — an element of the entries document (§9.1), the
`entry` of a proof (§8) — by asking these questions **in this order**, and the first one that
fails decides the entry's class:

1. **Envelope.** Is the element a JSON object whose five envelope members (§0.4) are readable and
   coherent? If not: **malformed**, naming the member. Nothing below is asked.
2. **Format.** Is `formatVersion` one this document defines — 1, 2, 3, 4, 5 or 6? If not, it is a
   well-formed number above them (step 1 refused anything below 1): **unsupported format**,
   *"this build does not implement entry format N"*. Nothing below is asked, and in particular
   `entryType` is not read: the type registry belongs to the format (§6.2c).
3. **Type.** Is `entryType` a non-empty string? If not: **malformed**. Then §6.2c's registry for
   this format decides: a type this document **implements** at the format goes on; a type
   **registered** at the format and not implemented here, or — at an **open** format — a type not
   registered at all, is **unsupported type**; a type not registered at a **closed** format is
   **malformed**, because the format cannot carry it.
4. **Structure.** Does the entry satisfy every rule of its format and type (§6.1, §6.2, §6.2a,
   §6.2b, §6.2d, §6.2e, §6.2f, §6.2h, §6.2i, §6.2k, §6.2n, §6.2o, §6.2q, §6.2r — and, for an element
   of §9.1's run, §6.2m's prohibition of `leafNonce` on a format-5 `card_issuance`, which since 1.23
   is a format-6 one's too)? If not: **malformed**.
5. **Hash.** Does §6.3, under this format's layout, reproduce `entryHash`? If not: **hash**, naming
   the layout applied (§0.3).

| What was found | Class | Channel |
|---|---|---|
| a readable, coherent envelope and a `formatVersion` this document does not define | unsupported format | **capability** |
| a supported format and a well-formed `entryType` this document does not implement at it — registered there, or unregistered at an open format | unsupported type | **capability** |
| an unreadable or incoherent envelope; an `entryType` that is not a non-empty string; an `entryType` not registered at a closed format; a broken rule of a supported format and type | malformed | **integrity** |
| a supported format and type whose hash does not reproduce | hash | **integrity** |

An entry that passes steps 1–4 is **supported**: its format and type are implemented and its
structure is valid, so the verifier knows what every member means. **Only a supported entry's
non-envelope members may be used anywhere** (§0.4); whether its hash reproduces is step 5's
finding, separate from that. The questions about **relationships** — §6.4's sequence, link and
order, a correction's target, §7.3's leaf-set binding, §8's step 6 — come after, and their
envelope parts are asked of every entry whatever its class.

**Reversing steps 2 and 3 is the defect this section exists to prevent.** A reader that judges
the type before the format refuses every entry of a future format as a shape defect — an integrity
claim about a record it merely cannot read. Measured on the reference verifier before its fix: the
run *format 3, an honest format-4 `card_issuance`, format 3* reported **FAILED** with three
integrity findings and no capability finding. The same five steps classify an entry wherever it
is read — in the chain, or inside a proof — and a leaf set's binding acts on what they decided
about the chain's entry; an implementation that asks them in one order in one place and another
order in another has two taxonomies.

**What the capability channel costs, stated so it is not mistaken for a hole.** An edit that
changes a supported entry's `formatVersion` to a number this document does not define — or, at an
open format, 4, 5 or 6, its `entryType` to a type this document does not implement there — turns what would
have been a hash mismatch into a capability finding. That is intended, and inherent to §0.3: a
verifier that cannot read a record must not accuse it. It never yields a pass: a run with a
capability finding is not verified (§6.4), and an editor who wants a pass still has to make every
supported hash, link and binding reproduce. At the closed formats 1–3 the same edit to `entryType`
is caught as malformed (§6.2c).

---

## 1. Canonical JSON (SCJ)

Two artifacts are hashed as JSON text: card metadata (§2.2) and the leaf-set document (§7).
Both use the same serialization, called **SCJ**. SCJ is a restriction of JSON, not an extension.

A conforming serializer MUST produce exactly these bytes:

1. **Objects.** `{`, then members separated by `,`, then `}`. **No whitespace anywhere**, which
   is not the default of every writer — Python's `json.dumps` defaults to
   `separators=(', ', ': ')` and emits two spaces per member.
2. **Key order.** Members are sorted **ascending by UTF-16 code unit sequence** — the ordering
   JavaScript's `<` gives two strings. For keys drawn from ASCII (every key in this
   specification) this is plain byte order. It differs from UTF-8 byte order only for
   supplementary-plane characters, whose UTF-16 code units begin at `0xD800` and therefore sort
   *before* `U+E000`–`U+FFFF`, where UTF-8 sorts them after. §13 carries a vector for this.
3. **Absent members.** A member whose value is *undefined* (absent in the source object) is
   omitted entirely. An explicit `null` is preserved and serialized as `null`. **These are not
   interchangeable and they hash differently** — see §2.2.
4. **Arrays.** `[`, elements separated by `,`, `]`. Order is preserved and is significant. An
   *undefined* element is not representable; a serializer MUST reject one rather than
   substituting `null`.
5. **Numbers.** Only **integers** are permitted, and only in the closed range
   ±(2<sup>53</sup>−1). A value outside it MUST be rejected by the serializer, because a JSON
   parser backed by IEEE-754 doubles cannot read it back exactly.

   **"Integer" is a property of the value, not of the language's type.** A parser in a typed
   language hands back a float for `50.0`; a serializer MUST accept a float whose value is
   integral and render it as the integer, and MUST reject one that is not (`0.5`) or is not
   finite. Rendering is shortest decimal form, leading `-` for negatives, no `+`, no exponent,
   no leading zeros; negative zero renders as `0`.

   *Floats are excluded deliberately: they have multiple valid textual forms and
   language-dependent rounding, so permitting one would let two correct implementations hash the
   same card differently — which reads to an observer as tampering.*
6. **Booleans** render as `true` / `false`. **Null** renders as `null`.
7. **Strings** are `"`-delimited and escaped exactly as follows. **Nothing else is escaped.**

   | Input | Output |
   |---|---|
   | `U+0022` `"` | `\"` |
   | `U+005C` `\` | `\\` |
   | `U+0008` | `\b` |
   | `U+0009` | `\t` |
   | `U+000A` | `\n` |
   | `U+000C` | `\f` |
   | `U+000D` | `\r` |
   | any other `U+0000`–`U+001F` | `\u00xx`, **lowercase** hex, four digits |
   | everything else | the character itself, encoded as UTF-8 |

   In particular `/`, `<`, `>`, `&`, `U+007F` (DEL), `U+2028` and `U+2029` are **not** escaped,
   and characters at or above `U+0080` are emitted as literal UTF-8 bytes, **never** as `\uXXXX`.

   > **Four standard-library defaults produce the wrong bytes.** Python's `json.dumps` has
   > `ensure_ascii=True`, escaping everything above ASCII. Go's `encoding/json` HTML-escapes
   > `<`, `>` and `&` to `<`, `>`, `&` and escapes `U+2028`/`U+2029` unless
   > `SetEscapeHTML(false)`. Java's `BigInteger.toString(16)` drops a leading zero from a digest.
   > .NET's `ToString("X")` and Go's `%X` produce uppercase hex, which §0 declares invalid input.
   > §13's vectors separate all four.

8. **Unpaired surrogates are not valid input.** A code point in `U+D800`–`U+DFFF` that is not
   part of a valid pair MUST be rejected by the serializer. Version 1.0 specified an escape for
   one; that was wrong, because a string type in a UTF-8-native language cannot hold one, so the
   rule was unimplementable in exactly the languages this specification most wants.
9. **No Unicode normalisation is applied.** Strings are hashed as received. `José` written with
   `U+00E9` and with `U+0065 U+0301` are the same name to a human and produce **different**
   `metadataContentHash` values. A verifier MUST NOT normalise before hashing. A publisher MUST
   NOT change the form of an already-issued card's text, since that would change its identity.

   **The form a publisher issues (1.21).** Until 1.21 this rule said only that a publisher
   SHOULD emit NFC. Since 1.21:

   - **Card metadata (§2.2): a publisher MUST NOT issue a metadata object in which any string is
     not well-formed Unicode in Normalization Form C**, and MUST NOT convert a string that is
     not into one that is. It refuses the object; the author supplies the NFC spelling, and that
     is what is issued. A silent conversion would freeze text nobody authored, and would make
     the published bytes depend on the Unicode version of the publisher's library.
   - **Every other string a publisher hashes** — a `correctionReason`, a `prizeDescription`, a
     tier name, an identifier — **MUST be issued the same way (1.31)**: a publisher refuses one
     that is not well-formed NFC, and MUST NOT convert it. Until 1.31 this was a SHOULD. A
     verifier relies on it for none.
   - **NFC, and not NFKC.** NFC recomposes canonically equivalent sequences, so one text has one
     spelling. NFKC also folds compatibility characters, which rewrites what was authored:
     `U+FB01` to `fi`, `U+2026` to three full stops, `U+00A0` to a space, `U+00B2` to `2`. Each
     of those four is NFC as it stands and is issued as it stands.
   - **Normalisation is not punctuation.** `U+2019`, a curly apostrophe, is not a form of
     `U+0027`: no normalisation form maps either to the other. They are two strings, and a card
     that prints one is not the card that prints the other.

   **What a verifier does with all of that: nothing.** A verifier MUST NOT apply the
   publisher's rule. Text that is not NFC, in a record that exists, is a different string and
   never an invalid one — rule 9's first sentence — so a verifier MUST NOT refuse it and MUST
   NOT report it as an integrity or a capability finding, and it hashes it as received. The
   reason is not leniency. **Whether a string is NFC, and what its NFC form is, depend on the
   Unicode version of the library asked.** `U+105D2 U+0307` composes to `U+105C9` under Unicode
   16.0 and later, which assigned both, and is left alone by every earlier version. Measured on
   the day this was written, the publisher's runtime carried Unicode 17.0 and the Python 3.13
   this revision was written with carried 15.1, and they disagree about that pair (§13.26's
   UT13). Those are two runtimes, not the only two: a verifier's Unicode tables are those of
   whatever runtime runs it, and they differ between releases of one language — this
   repository's CI runs Python 3.11, whose tables are Unicode 14.0, and Python 3.12 carries
   15.0. A hash defined over normalised text would therefore make two honest implementations
   disagree about an honest record. A hash over the bytes as received cannot: `utf8` (§0)
   consults no Unicode table, so a committed string has the same bytes, and every hash over
   them is the same, whichever version a verifier carries. That is why the hash is over the
   bytes as received and the form is a rule about authoring. No verdict this document defines
   depends on a Unicode version, and none may.
10. The result is interpreted as **UTF-8 bytes**. No BOM, no trailing newline.

**SCJ is a writing format.** A verifier reading a document Scorch published MUST use an ordinary
JSON parser and MUST NOT require the received bytes to be SCJ-canonical in order to read them:
where the exact bytes matter (§7.4, §9.2) they are checked by digest, which is stronger and
simpler than re-canonicalising. §9.2's *"never a re-serialization"* is addressed to the
**publisher**, and to a verifier tempted to re-emit a document before hashing it — not a claim
that the published bytes are anything other than SCJ.

**One kind of document is the exception, and §6.2f says why:** a draw entry's commitment
document — a `draw_open`'s, since 1.9 a `draw_digital_close`'s and a `draw_snapshot`'s, and since
1.12 a `draw_void`'s — is
*defined* as the SCJ bytes of its content, and a verifier MUST check that it is — after, and only
after, its digest has been shown to be the entry's slot. It is read with an ordinary parser like
everything else; what is required is that re-serializing what was read gives back the bytes.

**Reading integers back is where the ±(2<sup>53</sup>−1) bound bites, and 1.0 imposed it only on
the writer.** A JavaScript verifier parsing `"issuedAt": 9007199254740993` silently receives
`…992`, encodes `u64` of the wrong value, and reports the root broken; a Python verifier reads it
exactly. A verifier MUST therefore reject any parsed `seq`, `leafCount`, `serialNo`, `issuedAt`,
`publishedAt`, `correctsSeq`, `drawOpenSeq`, `leafIndex` or `treeSize` outside that range, as a
**malformed document**, before using it — and, in a `draw_open`'s committed document (§6.2f),
`documentVersion`, `entriesCloseAtMs` and `mailReceiptDeadlineAtMs`; in a `draw_digital_close`'s
or a `draw_snapshot`'s (§6.2h, §6.2i), `documentVersion` and `entryCount` (a close's at version 2
has no `entryCount`), and in a `draw_snapshot`'s also `drandRound`; and in a `draw_void`'s (§6.2k), `documentVersion`, `drandRound`
and `snapshotSeq`.

---

## 2. Content hashes

### 2.1 Prefixed and bare forms — and where each applies

A **content hash** in this specification means exactly two fields: `artworkContentHash` and
`metadataContentHash`. Each appears in two spellings:

- **prefixed** — `sha256:` followed by 64 hex characters. This is the form Scorch **publishes**.
- **bare** — 64 hex characters.

A verifier MUST accept both wherever one of those two fields is read, normalising by stripping a
leading `sha256:` (lowercase, exactly) if present. It MUST NOT strip any other prefix.

**Every other hex field is bare, always, and a `sha256:` prefix on one is an error.** That is
`entryHash`, `prevEntryHash`, `merkleRoot`, `holderCommitment`, `salt`, `leafHash`, every
`auditPath` element, `leafSetSha256`, `certificateChain.sha256` and — since 1.18, a leaf's nonce,
which is not a digest of anything — `leafNonce`; and, since 1.23, an entry's `supplyTag`, a roster
document's `slotRoot`, and every hex member of a supply evidence document (§6.2q, §6.2s). *(A roster
document's two content hashes are content hashes, and it spells them prefixed.)* Version 1.0
left the scope of "content hash" open, which made §6.4's link comparison — a plain string
equality — ambiguous for a chain served with a prefixed `prevEntryHash`. It is not ambiguous:
such a document is malformed.

Where any hash enters a **binary** encoding it is the raw bytes, never the hex and never the
prefix (§0.1).

### 2.2 Metadata content hash

Card metadata is an SCJ object. **Two versions of it are defined, 1 and 2, each a closed schema,
and the object's own `formatVersion` says which it is** (1.22; until then, version 1 alone). One
formula serves both, and it is the one this section has always given:

`metadataContentHash = "sha256:" || hex(SHA256(SCJ(metadata)))`.

**Version 1.** *(This schema and every rule in the list under it are 1.21's, unchanged. 1.22 adds
no member, no rule and no refusal to a version-1 object.)*

```
{
  "formatVersion": 1,          // the METADATA schema version — see §0.3
  "name":          <string>,
  "rarity":        <string>,
  "editionCap":    <positive integer, or null>,
  "flavorText":    <string, optional>,
  "lore":          <string, optional>,
  "artist":        <string, optional>,
  "seriesLabel":   <string, optional>
}
```

- `editionCap` is **required and nullable**. `null` means the edition is open and has no cap. An
  **absent** key, an explicit `null`, and `0` are three different documents that hash
  differently; only explicit `null` is valid for an open edition, and `0` is invalid outright. A
  verifier MUST refuse an absent key rather than defaulting it.
- The four optional text fields are omitted when absent (§1 rule 3), never emitted as `null`.
- **Every string is hashed as received, and issued in NFC (1.21).** A verifier hashes the object
  it is given and normalises nothing in it; two objects that differ only in the Unicode form of
  a string are two cards, with two hashes (§13.26). Since 1.21 a publisher issues an object only
  if every string in it is well-formed NFC, refusing — never converting — any other (§1 rule
  9). That is a rule about what a publisher issues, at whatever `formatVersion` the object
  declares. It is not a check a verifier makes, and it does not move `formatVersion`.
- **An unknown member MUST be rejected**, naming it. It would be hashed, so accepting it silently
  would let a verifier reproduce a hash over a schema it does not understand — and a schema
  change is what `formatVersion` exists to announce.
  **At version 1 that includes the four identity members version 2 defines** (1.22): version 1's
  member set is the eight names above, as it has always been, and a version-1 object carrying
  `cardCode` is refused for it.
- A `formatVersion` that is a version this document does not define — an integer from 1 other
  than `1` and, since 1.22, `2` — is a **capability** failure, not an integrity failure. *(Until
  1.22: "A `formatVersion` other than `1`". The order of questions below says what is asked
  first, and what is no version at all.)*
- Everything here is part of what the card **is** and is frozen when the edition issues its first
  card. **That includes its version** (1.22): `formatVersion` is a member of the object and inside
  the bytes hashed, so an issued card's metadata is never re-issued under another version, and no
  version-1 hash is recomputed, restated or migrated because version 2 exists.

**Version 2 (1.22).** Version 1's eight members, with the types, the rules and the meanings they
have at version 1, and four **identity members**, all of them required:

```
{
  "formatVersion":      2,
  "name":               <string>,
  "rarity":             <string>,
  "editionCap":         <positive integer, or null>,
  "cardCode":           <non-empty string>,
  "family":             <non-empty string, or null>,
  "parallelOfCardCode": <non-empty string, or null>,
  "seriesSlug":         <non-empty string>,
  "flavorText":         <string, optional>,
  "lore":               <string, optional>,
  "artist":             <string, optional>,
  "seriesLabel":        <string, optional>
}
```

The order above is for reading. The bytes are SCJ's (§1 rule 2), which sorts the twelve names
`artist`, `cardCode`, `editionCap`, `family`, `flavorText`, `formatVersion`, `lore`, `name`,
`parallelOfCardCode`, `rarity`, `seriesLabel`, `seriesSlug`, omits an absent optional member
(rule 3) and writes an explicit `null` as `null`.

- **Every rule of version 1's members holds at version 2**, word for word: `editionCap` is
  required and nullable, and `0` is invalid outright; an optional text member is omitted when
  absent and never `null`; every string is hashed as received, and issued by a publisher in NFC.
- **The four identity members are required.** `cardCode` and `seriesSlug` are strings. `family`
  and `parallelOfCardCode` are each a string or an explicit `null`. As with `editionCap`,
  **absent, `null` and a value are three different documents**: an absent identity member is
  refused in all four, never defaulted; `null` is valid in `family` and `parallelOfCardCode` and
  refused in `cardCode` and `seriesSlug`; and no other type — a number, a boolean, an array, an
  object — is valid in any of them, or converted into one that is.
- **An identity member that is a string is not empty.** `""` is refused in all four: it is not
  a spelling of `null`, and a verifier MUST NOT read it as one. *Non-empty* means the string
  holds at least one code point. Nothing is trimmed (§0), so a string of one space is non-empty.
  **This rule is the four identity members' alone**: `name`, `rarity` and the four optional text
  members may be the empty string at version 2, as they may at version 1.
- **An unknown member MUST be rejected**, naming it, as at version 1: version 2's member set is
  the twelve names above and no others. Names are compared exactly, code point for code point —
  `cardcode` is not `cardCode`.
- **That is everything this document asks of the four.** It gives a code or a slug no alphabet,
  no pattern and no length; it relates no member to another — not that `parallelOfCardCode`
  differs from the object's own `cardCode`, and not that `family` is a string where
  `parallelOfCardCode` is; and it relates no object to any other — whether any card carries the
  `cardCode` that a `parallelOfCardCode` names is not a question these bytes can answer
  (§11.17). A verifier MUST NOT add such a rule: it would refuse an object the hash commits.
- **What the four say is the issuer's to mean.** As the publisher uses them: a card's
  code; its family, or `null`; for a parallel, the code of the card it is a parallel of, or
  `null`; and its series' slug. The hash commits the four values, and this document relies on
  none of those readings (§11.17).
- **A publisher MUST NOT issue a version-2 object that breaks this schema.** *(An obligation
  this document states. 1.22 did not measure it: §12.)*

**The order of questions (1.22).** With two schemas, which rule is asked first decides what an
object is called, so the order is fixed. A verifier handed a metadata object asks these, in this
order, and the first that fails decides:

1. **Object.** Is it a JSON object? If not: **malformed**.
2. **Version.** Is `formatVersion` present, and an integer `1 ≤ n ≤ 2^53−1`? If not — absent,
   `null`, a string, a boolean, a fraction, `0`, a negative — **malformed**: no schema is
   selected. It is never read as version 1, or as version 2, by default or because its other
   members fit. *(A boolean is not an integer, in the languages where `true == 1` too.)*
3. **Capability.** Is the version `1` or `2`? If not: **unsupported** — capability, *"this build
   does not implement card metadata format N"* — **and nothing below is asked.** This document
   defines no schema for that version, so no member of the object can be called missing,
   ill-typed, empty or unknown, and none is.
4. **Schema.** Does the object satisfy every rule of the schema its version selects — its closed
   member set, every required member (each member the schema does not mark optional), every
   type, and at version 2 the non-empty rule? If not: **malformed**, naming a member that breaks
   it and the version whose schema was applied. **A version-2 object that lacks an identity
   member is malformed here. It is not unsupported**: its version is one this document defines,
   and the defect is the object's.
5. **Bytes.** Has the object an SCJ serialization (§1)? A string holding an unpaired surrogate
   has none (rule 8), nor has an integer outside ±(2<sup>53</sup>−1) (rule 5) — an `editionCap`
   of 2<sup>53</sup> is a positive integer, satisfies step 4 and fails here. If not:
   **malformed**, naming the member — there are no bytes to hash, and a verifier MUST NOT make
   some by escaping, replacing or dropping anything.
6. **Hash.** `SHA256` of those bytes, under the formula above. The object is **recomputed**.

**An object that breaks several rules is malformed once.** The first step that fails decides its
class. Within step 4, which of several defects a verifier names first is not fixed by this
document, and no vector depends on it.

**Malformed is integrity and unsupported is capability, and a verifier MUST NOT render either as
the other** (§0.3, §12's C9). A malformed object is the *object's* defect — and, no published
artifact carrying one (below), a finding about what the operator supplied, never about an entry,
a leaf or a root. Step 3 before step 4 is §0.5's order, and reversing it is §0.5's defect: a
reader that applies version 2's schema to a version 3 calls a record it cannot read broken.

**Comparing with a committed value (1.22).** A leaf carries a `metadataContentHash` (§3.1). That
is a **committed value**, and it is what a recomputed hash is for. Which committed value an object
is held to is the operator's statement — *this object is that card's* — because no published
artifact pairs an object with a card; how the operator states it is a verifier's interface, not
this format's. A value the operator states directly, in either of §2.1's spellings, is compared
the same way, and reported as the operator's unless the run read it from a leaf. A committed
value that is not a content hash in §2.1's form — uppercase, another length, another prefix — is
refused as §0 and §2.1 say, before anything is compared: that is the value's defect and none of
the four outcomes below.

For one object and one committed value a verifier reports **exactly one** of four outcomes:

| Outcome | When | Channel |
|---|---|---|
| **match** | the object was recomputed, and its hash is the committed value — compared as 32 bytes, each side normalised by §2.1 | none: the comparison held |
| **mismatch** | the object was recomputed, and its hash is not the committed value | **integrity** — of the claim that this object opens that value, naming the schema version applied (§0.3) |
| **unsupported** | step 3: nothing was recomputed | **capability** |
| **malformed** | steps 1, 2, 4 or 5: nothing was recomputed | **integrity** — the object's own |

- **The four are never merged.** An object that was not recomputed was not compared: it is
  neither a match nor a mismatch, and a verifier MUST NOT print *"does not match"* for an object
  it could not, or would not, hash.
- **A mismatch is a statement about the pair.** It shows that the supplied object is not the
  object those 32 bytes commit, and not which of the two is at fault: the object may be another
  card's, or another wording of this one. A verifier MUST word it so, and MUST NOT report it as a
  defect of the leaf, the leaf set, the entry or the chain that carries the value — their
  arithmetic (§5, §6.3) reads no metadata object and is not touched by one.
- **A match is a statement about the pair too**, and §11.17 says how much it is.
- **With no pairing stated**, a verifier MAY report whether a recomputed hash is carried by any
  leaf it examined. Finding it nowhere is then a note and not a mismatch: nothing claimed it
  would be there.

**No published artifact carries a metadata object** — see §12. A verifier can check this hash
only against an object supplied by its operator.

### 2.3 Artwork content hash

`artworkContentHash = "sha256:" || hex(SHA256(<the exact artwork bytes>))`.

Hashed over the bytes, never over a URL: a URL can be repointed at different pixels without
anything appearing to change. **No published artifact carries artwork bytes or a pointer to
them** — see §12. Until one does, this commitment cannot be opened by anyone outside.

---

## 3. The leaf

A leaf is one card, as the log commits to it.

### 3.1 Fields

| Field | Type | Notes |
|---|---|---|
| `editionId` | UUID | canonical lowercase, exactly `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` |
| `serialNo` | integer, `0 ≤ n ≤ 2^53−1` | issue ordinal within the edition; present for open editions too, even where no serial is *displayed*. With `editionId`, the serial's identity — **the same in every issuance episode** of it (below) |
| `issuedAt` | integer ms, `0 ≤ n ≤ 2^53−1` — **leaf formats 1, 2, 3 and 4 only; not a field at leaf format 5** (1.19), where a member of that name is malformed | the instant of the **issuance episode** this leaf's holding belongs to (below; 1.17). **Non-negative**: it is encoded as `u64`, which cannot carry a pre-1970 instant |
| `artworkContentHash` | 32-byte content hash | §2.1, either spelling |
| `metadataContentHash` | 32-byte content hash | §2.1, either spelling |
| `holderCommitment` | 32-byte hash, **bare hex only** | §4 |
| `leafNonce` | 32 bytes, **bare hex only** — **leaf format 4 only** (1.18) | the issuance's nonce (§6.2m): drawn at random for one `card_issuance` at entry format 5 — or, since 1.23, 6 — and published with its leaf and nowhere else. Not a field at leaf formats 1, 2 and 3 |

**No holder identity is ever published.** `holderCommitment` is the only holder-derived value in
the log.

**A leaf at leaf format 4 is the six values and one more (1.18).** `leafNonce` is 32 bytes and
nothing else: not a hash of anything, not derived from the other six, and the same card at another
issuance — or in a whole-ledger entry, at leaf format 3 — carries none of it. It is published as 64
lowercase hex characters, bare (§2.1), and read strictly: absent, not a string, not 32 bytes, upper
case or prefixed, it is malformed. A leaf object read at leaf format 1, 2 or 3 that carries a member
of that name carries a member its format does not define, which is not read (§7.2).

**A leaf at leaf format 5 is five values: the six without `issuedAt` (1.19).** `editionId`,
`serialNo`, `artworkContentHash`, `metadataContentHash` and `holderCommitment` — the material a
card's public verification needs — and no instant, and nothing in its place. It is the leaf of the
privacy-cohorted listing a whole-ledger entry commits at entry format 5 (§6.2n). It drops the instant
because the publisher stamps it once per issuing transaction and issues a pack in one, so the cards of
one pack carried one `issuedAt` in every leaf set that held them (§11's limit 6), and nothing a verifier checks needs it there. **A leaf-format-5 leaf object carrying a member
named `issuedAt` is malformed** (§7.2), whatever its value, and unlike every other member a leaf
format does not define, which is not read: it cannot change the root — leaf format 5 has no place for
it — so a document carrying it verifies and publishes the correlation the format exists to remove.
The card's issuance episode, and its instant, are still committed — by its own `card_issuance`, whose
leaf at leaf format 4 carries `issuedAt` exactly as before (§6.2d, §6.2m).

**A serial persists across issuance episodes (1.17).** `(editionId, serialNo)` names one serial for
its whole lifetime. A unit that leaves the ledger (§6.1) may later be issued again under the same
`(editionId, serialNo)`; that is a new **issuance episode** of the same serial, never a new serial.
Each episode is committed by a `card_issuance` of its own (§6.2d), and its `issuedAt` is **that
episode's** issuance instant: the episode's `card_issuance` leaf, and every leaf set that holds the
unit during the episode, carry it. A leaf of an earlier episode keeps the earlier instant, in every
document that already commits it. So one serial may appear, over the life of the log, under more than
one `issuedAt` — one per episode — and a verifier MUST NOT report that, alone, as an integrity
finding. An ownership event within one episode, such as a Recipe give-back, is not an issuance: it
starts no episode, writes no `card_issuance`, and leaves the episode's `issuedAt` as it was.

### 3.2 Canonical leaf bytes

```
encodeLeaf(leaf, leafFormat) =
    u32(leafFormat)                    // the LEAF format, from §0.3's table — 3 for a card_issuance
                                       //   at entry format 4, 4 for one at 5 or 6, and 5 for a
                                       //   daily_root or a correction at 5
 || lp(utf8(editionId))                // u32(36) || the 36 ASCII characters
 || u64(serialNo)
 || u64(issuedAt)                      // leaf formats 1, 2, 3 and 4 ONLY. ABSENT at leaf format 5
                                       //   (1.19), and nothing takes its place
 || lp(bytes32(artworkContentHash))    // u32(32) || 32 raw bytes
 || lp(bytes32(metadataContentHash))   // u32(32) || 32 raw bytes
 || lp(bytes32(holderCommitment))      // u32(32) || 32 raw bytes

 // --- leaf format 4 EXACTLY (1.18). Leaf formats 1, 2 and 3 stop above. ---
 || lp(bytes32(leafNonce))             // u32(32) || 32 RAW BYTES: the issuance's nonce (§6.2m)
```

**At leaf format 4 the leaf is leaf format 3's, byte for byte but for its first word, and then one
length-prefixed field: the issuance's nonce, as 32 raw bytes — decoded from its hex first (§0.1),
never its 64 characters and never anything derived from them.** With every field of fixed width or
length-prefixed, the encoding is injective as before, and no value can be read as another; the
nonce's place, last, is fixed, as `drawOpenSeq`'s is in format 4's preimage (§6.3). A leaf-format-4
leaf is **204 bytes**, and §13.23 gives every one of them. *(Domain separation is the encoding's,
unchanged: the `0x00` prefix of §5 keeps a leaf from a node, and the first four bytes keep a
leaf-format-4 leaf from every leaf of an earlier format carrying the same six values.)*

The leaf format is **not a field of the leaf object.** It comes from §0.3's table, by the entry's
format and type, and the leaf-set and proof documents declare it as `leafFormatVersion` (§7, §8).
The declared value MUST equal the table's, and a verifier MUST refuse a document where it does
not, as malformed — version 1.0 left two candidate sources with no requirement that they agree,
and an implementation choosing differently reaches the opposite verdict on the same proof.

> **Until 1.7 this paragraph said the declared value MUST equal the entry's `formatVersion`.**
> That was true of formats 1, 2 and 3, whose leaf format is their own number, and is false at
> format 4, whose leaves are format-3 leaves (§0.3). An implementation holding to it refuses every
> honest `card_issuance` proof as malformed — and accepts a dishonest one declaring
> `leafFormatVersion: 4` (§13.12's V04 and V12c are that pair).

Encoding it *inside* the leaf as well as declaring it beside the leaf means a leaf lifted out of
its entry still says which encoder produced it, and a v1 leaf can never be mistaken for a v2 leaf
carrying the same field values.

There is no domain tag on the leaf itself; leaves are domain-separated from internal tree nodes
by the `0x00` prefix in §5.

**At leaf format 5 the leaf is leaf format 3's, byte for byte, without its `u64(issuedAt)` word and
with `u32(5)` first (1.19)**: 4 + 40 + 8 + 3 × 36 = **160 bytes**, and §13.24 gives every one of
them. Every field is still fixed-width or length-prefixed, so the encoding stays injective, and the
first four bytes keep a leaf-format-5 leaf from every leaf of an earlier format: a leaf-format-3 leaf
cut short by eight bytes is not one, because its first word says 3.

A conforming encoder MUST reject, rather than coerce: a non-canonical `editionId`; a negative or
non-integer `serialNo` or `issuedAt`; either outside ±(2<sup>53</sup>−1); a hash that is not
exactly 32 bytes after normalisation; uppercase hex anywhere; and, since 1.18, a leaf with no
`leafNonce` at leaf format 4, and one carrying a nonce at a leaf format that has no place for it —
the bytes would leave it out, and a leaf hashed without what it was read with is not the leaf; and,
since 1.19, a leaf with no `issuedAt` at leaf formats 1–4, and one carrying an `issuedAt` at leaf
format 5, for the same reason.

### 3.3 Canonical order

Leaves are sorted ascending by `editionId`, then by `serialNo`.

`editionId` is compared as a **byte string**, not with locale-aware collation — locale collation
is not stable across runtimes and would make a verifier's answer depend on where it ran. Since
`editionId` is lowercase hex and hyphens, byte order, code-point order and UTF-16 order coincide.

**The order is load-bearing, not tidiness:** the root is a function of leaf order as well as
content.

### 3.4 A verifier hashes the array as received, and refuses one out of order

**This is the ambiguity most likely to make two verifiers disagree, and 1.0 did not resolve it.**
A verifier MUST hash the leaves **in the order the document carries them**, and MUST report a
leaf set whose leaves are not in canonical order as an **integrity** failure, naming the first
out-of-order pair. It MUST NOT sort them first.

Sorting first "repairs" a permuted document into one that verifies — under which every
permutation of a leaf set is valid, `§3.3`'s load-bearing property is destroyed, and §9.2's
*"byte for byte as published"* has nothing left to protect.

### 3.5 Duplicates

A leaf set MUST NOT contain two leaves sharing `(editionId, serialNo)`. A verifier encountering
one MUST fail, naming the pair: two cards with one identity is impossible in a correct ledger, so
a duplicate means supply has been double-counted in the artifact whose whole purpose is that
supply is countable.

**The rule is per leaf set, and it holds whatever the two leaves' `issuedAt` (1.17).** A serial is
held once at a time, so one leaf set — one entry's commitment, one snapshot of the holdings it covers
— holds at most one leaf of it; two leaves of one serial under two different `issuedAt` values, two
episodes at once, are a duplicate like any other (§13.22's I03). **The same `(editionId, serialNo)` in
leaf sets of different entries is not a duplicate**: a whole-ledger entry commits it on every day it
is held — at entry format 5, every day it is listed (§6.2n) — and a serial issued again (§3.1) is
committed by a later `card_issuance` beside the earlier episode's. **The rule holds of the listing
too (1.19):** a listing holds one leaf per `(editionId, serialNo)`, whether the serial is held or
awaiting removal. A serial awaiting removal that is issued again before its removal is published
keeps its one place in the listing, its removal cancelled, under its new holder; one issued again
after its removal was published is a new addition — a re-entry, which enters with a cohort of fresh
cards and votes in none (§6.2n).
Recurrence across
entries is not, in itself, an integrity finding, and a verifier MUST NOT report it as one (§13.22's
I01).

---

## 4. The holder commitment

**The construction depends on the entry's format and type, through §0.3's table — both published
and readable.**

**Each version names an EXACT number, never "and up".** Version 1.2 wrote "2 and up", which is
open-ended version selection — the thing §0.3 forbids — and it rebuilds 1.1's failure one version
later: an implementation reading it that way applies the v2 tail to a v3 entry, fails to reproduce,
and reports **FAILED, integrity failure** on an honest record. A `formatVersion` this document does
not define is a **capability** failure.

**And distinguish out-of-range from merely-unimplemented.** `formatVersion < 1` is not a version at
all — it is a **malformed** document, an integrity finding. A `formatVersion` **above the set this
document defines** is a well-formed document a build does not implement — **capability**. Both
channels exist and §0.3 says confusing them is the worst mistake available.

> **This read "`formatVersion` 3 or higher" until 1.5, and it was the most dangerous line in the
> document.** It was true at 1.3; 1.4 added format 3 and did not touch it. So §4 spent two versions
> telling an implementer that the only format Scorch will ever publish is one to refuse — ten lines
> above §4's own code block defining it, and directly beneath the paragraph warning that reporting
> an honest log as unreadable is the worst outcome available. **The replacement names no number**,
> because a number here goes stale on the next format and already has once.
>
> **It defers to THIS DOCUMENT'S HEADER — *"normative for entry format versions 1, 2, 3 and 4 —
> at format 4, for the entry type `card_issuance`"*, which read *"1, 2 and 3"* until 1.7 — and
> deliberately not to §0.3's current-value table.** 1.5 first wrote "the implemented set is §0.3's
> table", and that was wrong in a way worth keeping: **that table carries each axis's CURRENT
> VALUE, not the set of defined ones.** Its `formatVersion` row read `3`. An implementer building a
> capability gate from it would accept 3 and refuse **1 and 2** — every historical entry, and
> every fixture shipped in this repository — which is the same worst outcome inverted, produced by
> the sentence written to remove it. Found by two independent lenses in the round after the one
> that introduced it. **"Names no number" is not the same property as "points somewhere
> correct."**

```
// formatVersion 1 — historical entries only. Scorch no longer publishes these.
holderCommitment = hex(SHA256(
      utf8("scorch:holder:v1")     // 16 bytes, no length prefix
   || lp(utf8(holderId))           // u32(36) || the 36 ASCII characters
   || lp(salt)                     // u32(32) || 32 RAW BYTES, not the 64 hex characters
))

// entry formats 2 and 3, card_issuance at entry formats 4, 5 and 6, and daily_root and
// correction at entry format 5 — PER CARD.
// (3 changed the entry's statistics, 4 the entry's tail and types, and 5 the LEAF, by a
//  nonce beside this commitment and not inside it — and, at 1.19, by dropping issuedAt
//  from the whole-ledger leaf; and 6 added a member to the entry (1.23). None of them
//  changed this.)
holderCommitment = hex(SHA256(
      utf8("scorch:holder:v2")     // 16 bytes, no length prefix
   || lp(utf8(verificationId))     // u32(36) || the 36 ASCII characters
   || lp(utf8(editionId))          // u32(36) || the 36 ASCII characters
   || u64(serialNo)
   || lp(salt)                     // u32(32) || 32 RAW BYTES
))
```

**v2 is one value PER CARD, not per holder, and that is the whole change.** Under v1 every card an
account held in one entry carried the same value. Cards cannot move, so the group was static:
matching groups across entries by their overlap recovered a holder's entire history through every
rotation of the salt, and one public *"this card is mine"* post attached a name to all of it,
retroactively and permanently. Under v2 no two leaves share a commitment, so the commitment groups
nothing. *(This sentence ended "and there is nothing to group" until 1.7. Other published values
can group cards — §11's limit 6 says which, measured.)*

**The id keyed into v2 is a DEDICATED verification id, not an account identifier.** It exists for
this and for nothing else, and it is full-entropy: the commitment's privacy is exactly that id's
entropy, so a guessable or enumerable id brute-forces offline against every published card and the
grouping returns with no trace.

- `holderId` (v1) and `verificationId` (v2) MUST be canonical lowercase UUIDs.
- `editionId` MUST be a canonical lowercase UUID and `serialNo` a non-negative integer, both
  taken from the leaf this commitment sits in.
- `salt` MUST be at least 16 raw bytes. Scorch uses 32.
- The salt is the **per-entry** salt (§6.1), published as hex and decoded per §0.1. For a
  `card_issuance` that is the salt of the one-card entry itself, so every issued card is committed
  under a salt of its own (§6.2d).

**What the published salt gives the card's own holder, and why format 5 exists (1.18).** The
holder of a card knows its `verificationId`, and the salt is published, so the holder can compute
this commitment for any candidate `(editionId, serialNo)` — which is the point of a scheme in which
outsiders recompute commitments (§11's limit 7). At entry format 4 that made a `card_issuance`'s
root a test: every other input to its one leaf is public or enumerable, so each candidate leaf
could be hashed and compared with the root, before the publisher had disclosed the card to anyone.
The salt is not the problem and stays published; the root was the
test. At entry format 5 the leaf also carries the issuance's 32-byte nonce (§3.2, §6.2m), which
nothing published before the leaf itself carries, so a candidate commitment no longer makes a
testable leaf, and this construction is unchanged.

**The vacancy value: a listing leaf no holder opens (1.19).** At leaf format 5 a listed card is
publicly attributed to one account (§6.2n), and its leaf's `holderCommitment` is this construction,
keyed with that account's `verificationId` and the entry's salt, **when that account holds the card in
the publisher's publishable holdings as the entry is written**. Otherwise — the card is in no
publishable holding: it left the ledger, or the publisher no longer stands behind the holding, and
its removal from the listing waits for a cohort — the leaf carries a **vacancy value**: 32 bytes the publisher draws
from a cryptographically secure generator for that leaf of that entry, derived from nothing, and
never used again. It is not a commitment to any account: keyed with the attributed account's id
and this entry's salt, this construction would tell that account, falsely, that it holds the card
still. A listed card held in the publishable holdings carries its holder's commitment, whoever that
is now (§6.2n's riders). **What a reproducing commitment shows
is unchanged at every format since 2**: an account whose `verificationId` reproduces a leaf's
commitment held that card when the entry was written. **And a commitment that does not reproduce from
an id shows nothing** — not that someone else holds the card, not that nobody does — exactly as it
never has; a vacancy value is one more reason it may not. A vacancy value looks like any commitment:
nothing published tells one from the other, and nothing should, because a leaf marked vacant would
publish the removal its cohort exists to delay. **A vacancy value says nothing about the statistics
either**: the card stays counted under its attributed account until its removal is released (§6.2b,
§6.2n) — an attribution kept for the cohort's sake, which is not a statement that the account holds
the card. The cohort floor counts the attributed account as the account the card left (§6.2n).

The domain tag exists so a holder commitment can never be confused with a leaf hash or a chain
entry hash. All three are "SHA-256 over some concatenated bytes" and keeping them mutually
unsubstitutable is cheaper than arguing later about whether it mattered.

**At v1 the commitment is per HOLDER per entry; at v2 it is per CARD.** A verifier MUST select by
§0.3's table — the entry's format and type — and MUST NOT try both: trying both turns a capability
question into an integrity verdict, which §0.3 names as the worst mistake available here.

**Salt freshness is a publisher obligation, and it is checkable.** Nothing in the arithmetic
forces a fresh salt per entry, and reuse would make a holder's commitments byte-identical day to
day, collapsing the only property re-salting buys. Because the salt is a published field,
spotting reuse is comparing two hex strings that are already public. A conforming verifier
**SHOULD** perform that comparison on every run and report a repeat.

---

## 5. The Merkle tree

The tree is **RFC 6962** — Certificate Transparency's tree — unmodified. Two properties make it
safe and a naive implementation gets both wrong:

- **Domain separation.** Leaves are hashed with a `0x00` prefix and internal nodes with `0x01`.
  Without it, an attacker can present an internal node's preimage — two concatenated child hashes
  — as though it were a leaf, and produce a valid inclusion proof for data never in the tree.
- **Odd nodes are promoted, never duplicated.** Bitcoin's tree duplicates a lone final node,
  making two *different* leaf sets produce the *same* root (CVE-2012-2459). RFC 6962 splits at
  the largest power of two strictly below `n` and carries the remainder up unchanged, so the leaf
  count is structurally part of the root.

**The tree is CT's; the log is not.** Scorch re-salts every entry, so every leaf of every card
changes daily and the whole tree is rebuilt. **RFC 6962 consistency proofs between two entries do
not exist here and MUST NOT be expected.** The log is a hash-chained sequence of daily snapshots,
not an append-only tree. What that costs is stated in §11.9.

### 5.1 Definitions — all operands are 32-byte values, never hex strings

```
emptyRoot()          = SHA256("")                       // the empty byte string
leafHash(b)          = SHA256(0x00 || b)                // b is encodeLeaf(...) from §3.2
nodeHash(l, r)       = SHA256(0x01 || l || r)           // l and r are 32 bytes each

splitPoint(n)        = the largest power of two strictly less than n     // requires n > 1

merkleRoot([])       = emptyRoot()
merkleRoot([h])      = h
merkleRoot(H)        = nodeHash(merkleRoot(H[0:k]), merkleRoot(H[k:]))   where k = splitPoint(len(H))
```

`merkleRoot` takes **leaf hashes**, never raw leaves. Handing it raw bytes reintroduces the
domain-separation hole through the front door.

### 5.2 The audit path

`inclusionProof(i, H)` is RFC 6962's `PATH(m, D[n])`, **closest sibling first**:

```
inclusionProof(i, H):
    require 0 <= i < len(H)
    if len(H) == 1: return []
    k = splitPoint(len(H))
    if i < k:  return inclusionProof(i, H[0:k])   ++ [ merkleRoot(H[k:])  ]
    else:      return inclusionProof(i-k, H[k:])  ++ [ merkleRoot(H[0:k]) ]
```

### 5.3 Verifying an audit path

`verifyInclusion(leafHashBytes, index, treeSize, pathBytes, expectedRootBytes) -> bool`

```
    if index or treeSize is not an integer:                 return false
    if index < 0 or treeSize <= 0 or index >= treeSize:     return false
    if len(leafHashBytes) != 32 or len(expectedRootBytes) != 32:  return false
    for each sibling in path: if len(sibling) != 32:        return false

    fn = index
    sn = treeSize - 1
    r  = leafHashBytes

    for sibling in path:
        if sn == 0: return false                 # path longer than the tree can justify
        if fn is odd or fn == sn:
            r = nodeHash(sibling, r)
            while fn != 0 and fn is even:
                fn = fn // 2
                sn = sn // 2
        else:
            r = nodeHash(r, sibling)
        fn = fn // 2
        sn = sn // 2

    return sn == 0 and r == expectedRootBytes     # sn > 0 means the path never reached the root
```

Load-bearing and not droppable:

- **Every hash is required to be exactly 32 bytes — all of them, and the checks are not
  individually redundant.** `nodeHash` concatenates `0x01 || left || right` with no length
  prefix, so a 64-byte concatenation can be re-split at any point and still reproduce a genuine
  internal node, and therefore a genuine published root. The re-split forgery needs a short leaf
  **and** a long sibling, so removing either check alone still blocks it and removing both opens
  it. The sibling loop additionally bounds the path elements. In a language whose byte strings
  are not length-checked, an implementation without these inherits the hole live.
- **The comparison MUST be a full-length equality**, never a prefix match.

`treeSize` bounds the walk; it does **not** uniquely pin the tree. Trees of different sizes can
share a path shape at a given index, so a lied-about `treeSize` will often recompute the same
answer. **The root is what pins the tree.** §8 requires `treeSize` to be checked against the
entry's own `leafCount` for that reason.

---

## 6. The chain entry

### 6.1 Fields

| Field | Type | Notes |
|---|---|---|
| `seq` | integer, `1 ≤ n ≤ 2^53−1` | **envelope** (§0.4); gapless and monotonic from 1 |
| `prevEntryHash` | 32-byte bare hex, or `null` | **envelope**; `null` **if and only if** `seq == 1` |
| `merkleRoot` | 32-byte bare hex | §5 over that entry's canonical leaf set — on a `card_issuance` a set of one leaf, whose root is that leaf's hash (§6.2d). **On a draw entry — `draw_open`, `draw_digital_close`, `draw_snapshot`, `draw_void` — it is not a Merkle root**: the SHA-256 of the entry's commitment document (§6.2f, §6.2h, §6.2i, §6.2k). **Nor is it one on a `supply_roster`** — the SHA-256 of its roster document (§6.2q) — **or on a `card_supersession`** — a generation commitment (§6.2r) (1.23). **On a `pack_commitments` it is a Merkle root, §5.1's, over values that are not leaves and that nothing publishes** (§6.2x; 1.32) |
| `leafCount` | integer, `0 ≤ n ≤ 2^53−1` | number of leaves this root covers — exactly 1 on a `card_issuance`, exactly 0 on each draw type, on a `supply_roster` and on a `card_supersession`, and on a format-5 `daily_root` or `correction` the listing's size, not live supply (§6.2n). **Never a draw's entry count**, which is inside its document (§6.2g). **On a `pack_commitments`, the number of values under its root: a power of two from 256 to 2^30, and never a number of cards or of packs** (§6.2x; 1.32) |
| `salt` | ≥ 16 raw bytes, published as bare hex | the salt every `holderCommitment` in this entry used. **On a `card_supersession` that is a carrier's companion, exactly 32 bytes**, drawn for it and used nowhere else (§6.2r; 1.23) |
| `publishedAt` | integer ms, `0 ≤ n ≤ 2^53−1` | **envelope**. **On a `card_supersession` that is a carrier's companion, exactly its carrier's** (§6.2r; 1.23) |
| `formatVersion` | integer ≥ 1 | **envelope**; the entry format (§0.3) — the preimage layout (§6.3), the entry types (§6.2c), and through §0.3's table the leaf format and the commitment construction |
| `entryType` | non-empty string | a type §6.2c registers at the entry's format; what any other value is depends on the format (§0.5, §6.2c) |
| `correctsSeq` | integer | the `seq` this corrects; `0` on every entry that is not a `correction` |
| `correctionReason` | string | UTF-8; empty on every entry that is not a `correction` |
| `tierStats` | array, or absent/null | **present at `formatVersion` 2, 3, 4, 5 and 6, absent at 1 — exactly those, no range** (§6.2). Per rarity tier: `{tier, cards, distinctHolders, topHolderCards}` at v2, and **`{tier, cards, distinctHolders, topHolderCards, companyCards}` at v3, v4, v5 and v6** (§6.2b) — `tier` is a string, the rest integers. **Exactly `[]` on a `card_issuance` and on each draw type** (§6.2d, §6.2f, §6.2h, §6.2i, §6.2k) — **and on a `supply_roster` and a `card_supersession`** (§6.2q, §6.2r), **and on a `pack_commitments`** (§6.2x) |
| `drawOpenSeq` | integer, `0 ≤ n ≤ 2^53−1` | **`formatVersion` 4, 5 and 6 only** (§6.2e); **required** — present — on each draw type: `0` on a `draw_open` (§6.2f) and the `seq` of an earlier `draw_open` on a `draw_digital_close`, a `draw_snapshot` or a `draw_void` (§6.2h, §6.2i, §6.2k); `0` on a `card_issuance`, and required there at format 5 (§6.2d); **`0`, and required, on a format-5 `daily_root` or `correction`** (§6.2n); **`0`, and required, on every type implemented at format 6** (§6.2d, §6.2q, §6.2r); **`0`, and required, on a `pack_commitments`** (§6.2x; 1.32) |
| `supplyTag` | 32 bytes, **bare hex only** — exactly 64 lowercase hex characters | **`formatVersion` 6 only** (1.23), and **required** there on every type: on a `card_issuance` its generation's opening tag, or a cover tag (§6.2d); on a `card_supersession` the closing tag of the generation it supersedes, or a cover's 32 random bytes (§6.2r); on a `supply_roster` 32 zero bytes (§6.2q). Below format 6 the member does not exist |
| `entryHash` | 32-byte bare hex | **envelope**; §6.3 |

**An entry member that the entry's format does not define is not read.** It does not enter the
preimage, is not compared (§7.3, §8 step 6) and is not grounds for refusal; `drawOpenSeq` on a
v1–v3 entry is such a member. **No format defines a leaf's nonce as a member of an entry** (1.18):
a format-5 entry's root commits it and the entry never carries it. **A member named `leafNonce` on
a format-5 `card_issuance` in §9.1's run is the one exception to this rule: §6.2m forbids it, and a
verifier MUST refuse that element as malformed** (§0.5 step 4), because its presence defeats the
secrecy the format exists for. Every other member a format does not define stays unread and is not
grounds for refusal. *(1.6 did not say, and a format that adds a published member makes
the silence readable two ways.)* This is not §6.2's rule for `tierStats`, which every format from
1 defines — as absent at 1 — and which is therefore refused where it does not belong.

**`leafCount` is live supply on that day, and is deliberately NOT "the count issued"** — on the
whole-ledger entry types, `daily_root` and `correction`, at entry formats 1, 2 and 3 (at format 5,
the listing's size: below). Cards leave the ledger — a card is in the
set only while it is held, and fusion consumes its inputs — so a daily leaf count and cumulative
issuance diverge the first time anyone forges. **And a unit that leaves the ledger is not always gone
for good (1.17):** one legitimately returned or released may later be issued again under the same
`(editionId, serialNo)`, as a new issuance episode of the same serial (§3.1). How a unit becomes
issuable again is the publisher's process, and nothing here defines or commits it. **At entry format
5 (1.19) a whole-ledger `leafCount` is the size of the privacy-cohorted listing, not live supply**:
it counts the cards listed, a card awaiting its removal cohort included and a card awaiting its
addition cohort not (§6.2n). It equals the count of the publisher's publishable holdings only at an
entry where nothing is pending, and need not anywhere else. **A `card_issuance` is not a snapshot of
anything**: it commits one issuance episode of one card, at the moment that
episode's issuance happens, and its `leafCount` is 1 by definition (§6.2d).

`leafCount` is nonetheless inside the fingerprint, because a root determines its own leaf set
including its size but nobody can *extract* the size from a root. A count left outside the hash
could be restated after publication with every entry still reproducing. Committing it defeats
restatement. It does not, and cannot, prove the count was honest at publication; that is what
publishing the leaves is for.

### 6.2 Field coherence

An encoder MUST refuse an incoherent combination rather than hashing whatever it is handed —
otherwise the correction fields could be bound in a meaningless combination and the resulting
hash would be perfectly valid, reintroducing at the encoder the exact ambiguity the binding
removed.

- `prevEntryHash` is `null` **if and only if** `seq == 1`. Both halves are refusals, which
  removes 1.0's ambiguity about whether an entry with `seq 1` and a stated predecessor hashes
  32 zero bytes (because it is seq 1) or the stated value (because it is non-null). It hashes
  neither: it does not hash at all. **Since 1.7 this is an envelope rule (§0.4)**: it binds an
  entry of every format, including one this verifier cannot otherwise read, and it is reported
  once.
- When `entryType == "correction"`: `correctsSeq ≥ 1`, `correctsSeq < seq`, `correctionReason`
  non-empty.
- When `entryType` is anything else this document implements — `daily_root`, `card_issuance`,
  `draw_open`, `draw_digital_close`, `draw_snapshot`, `draw_void` — `correctsSeq == 0` and
  `correctionReason` empty. *(This bullet named `daily_root`
  only, when it was the only other type. Since 1.20 it holds of `draw_reschedule`, since 1.23
  of `supply_roster` and `card_supersession`, and since 1.32 of `pack_commitments`: of every type
  this document implements but `correction`.)*
- `seq ≥ 1`; `leafCount ≥ 0`; `len(salt) ≥ 16`; `formatVersion ≥ 1`; `merkleRoot` and (when
  present) `prevEntryHash` exactly 32 bytes; every integer inside ±(2<sup>53</sup>−1).
- **`tierStats` is present at `formatVersion` 2, 3, 4, 5 and 6, absent at 1 — exactly those, no
  range.** A v1 entry carrying it is malformed; a v2, v3, v4, v5 or v6 entry without it is malformed.
  Both refusals, because otherwise a v1 layout silently ignores a published array and a later
  layout hashes a tail nobody supplied. *(This bullet said "if and only if `formatVersion` is 2"
  until 1.4 — under which every honest v3 entry, whose statistics §6.2b REQUIRES, was malformed to
  a conforming implementer. Same class as 1.2's §8/§9.1 omission, in the coherence rule instead of
  the document shape. It said "2 and 3" until 1.7, "2, 3 and 4" until 1.18, and "2, 3, 4 and 5"
  until 1.23.)*
- **At v2, v3, v4, v5 and v6 a zero-leaf entry carries `tierStats: []`** — present and empty, encoding
  `u32(0)` — and **not** an absent or null field. §6.2a omits a tier with no cards, so a day with
  no live cards has no tiers, and §13.7's second vector proves zero-leaf entries are published.
  Version 1.2 said "required at ≥ 2" and "a tier with no cards is omitted" and left an honest empty
  day matching both readings and neither rule.
- At `formatVersion` 4, the entry's type has rules of its own: §6.2d for `card_issuance`, §6.2f for
  `draw_open`, §6.2h for `draw_digital_close`, §6.2i for `draw_snapshot`, §6.2k for `draw_void`,
  §6.2o for `draw_reschedule`, §6.2x for `pack_commitments` (1.32),
  and §6.2e for `drawOpenSeq` on every type. At `formatVersion` 5 `card_issuance` has §6.2d's
  rules, §6.2e's, and §6.2m's for the leaf its root commits; and since 1.19 `daily_root` and
  `correction` have the rules above, §6.2a's and §6.2b's for their statistics, and §6.2n's —
  `drawOpenSeq` present and `0`. At `formatVersion` 6 (1.23) `card_issuance` has §6.2d's rules,
  `supply_roster` §6.2q's and `card_supersession` §6.2r's, and on all three `drawOpenSeq` is present
  and `0` and **`supplyTag` is present**: a format-6 entry without it is malformed, whatever its
  type, because §6.3 hashes it.

### 6.2a Per-tier statistics

At `formatVersion` 2 an entry commits, for each rarity tier holding at least one live card,
`(tier, cards, distinctHolders, topHolderCards)` — exact. At `formatVersion` 3 the tuple gains a
member and the holder counts commit coarse; §6.2b modifies this section and names each exact
number, because this document's own rule (§6.1) is that a version is never "and up" — which is
what this sentence said until 1.4, one section below the rule forbidding it.

**Published because per-card commitments make concentration invisible.** Under v1 an outsider
could group the leaves and see that one account held every chase serial. Under v2 they cannot —
which is the point — so the shape has to be stated or the signal is gone.

**`tier` is a STRING and the other three are integers** — §6.3 encodes it as
`u32(len(utf8(tier))) || utf8(tier)`, so `legend` is `00000006 6c6567656e64` and never its index in
the enum. Version 1.2 called the tuple "four integers" in two places, which tells an implementer
the identifier is a number and the obvious number is the enum position: a different preimage on
every v2 entry.

**No value is ever a percentage.** A share is `topHolderCards / cards` and the reader performs
that division: canonical serialization is integer-only precisely because a rounded
decimal has several valid spellings, and two implementations that round differently produce
different hashes.

**A verifier hashes the array AS RECEIVED and MUST NOT sort it**, exactly as §3.4 requires for
leaves and for the same reason: sorting repairs a reordered document into one that verifies, and
then every permutation is valid. An array not in the required order is an **integrity** failure
naming the first out-of-order pair. Version 1.2 stated the order and did not say this, which
reintroduced verbatim the ambiguity §3.4 calls *"the ambiguity most likely to make two verifiers
disagree"*.

Rules a verifier MUST enforce when rebuilding the preimage:

- tiers appear in the rarity enum's own order — `common`, `uncommon`, `rare`, `epic`, `legend`, `ignition`
  — and **never alphabetically**;
- a tier with no live cards is **omitted**, never published as zero: an absent tier and an empty
  tier are different facts and only one of them is true;
- `1 ≤ topHolderCards ≤ cards` and `distinctHolders ≤ cards`;
- no tier appears twice;
- `sum(cards)` over all tiers equals the entry's `leafCount`.

**The enum is the publisher's rarity ladder, in its encoding order (1.10):** `common` and
`uncommon`, then `rare`, `epic`, `legend` and `ignition`. That is the order in which tiers enter
§6.3's preimage, fixed so that one set of statistics has one hash. **It ranks nothing**: this document
does not say that a tier is rarer than the one before it, and a verifier MUST NOT report the order as
if it did. *(It said so until 1.25; the publisher states no such ranking of all six.)* Until 1.10 this section gave `common,
uncommon, rare, ultra, chase, one_of_one` — the publisher's earlier names, of which it renamed `ultra`,
`chase` and `one_of_one` to `epic`, `legend` and `ignition`, in that order. The publisher measured, before it
renamed them, that no published entry committed any tier name, and since then it cannot write a retired one;
**no honest entry carries one, so this document keeps
no reading for them.**

**A name outside the ladder is a capability limit, on one check of one line.** The preimage
carries a tier as length-prefixed text and nothing else about it, so an entry naming a tier this
document does not list is still hashed, and its hash still compared; every other rule above still
runs on that line. What cannot run is the ordering comparison, because the name has no place in the
order: a verifier MUST NOT guess one, MUST continue to order the lines around it against the last
tier it could place, and MUST report the check it skipped as a capability limit — never integrity,
because a later revision may add a tier, and never a clean pass, because a rule did not run. A
retired name, a name differing from a tier only in case, and a name no revision has used are all
the same case. A verifier MUST NOT map a retired name to the tier that replaced it: that would
reproduce an order the publisher never wrote.

**And a verifier MUST state that these numbers are not checkable.** Nobody outside can derive them
from a root, and per-card commitments mean nobody can derive them from the leaves either — which
is the reason they are published at all. They are committed immutably and they rest on the
publisher's word. See §11.13.

### 6.2b Coarse statistics and the company line (formatVersion 3)

At `formatVersion` 3 the statistics of §6.2a are committed **coarse**, and the tuple becomes
`(tier, cards, distinctHolders, topHolderCards, companyCards)`.

**Why coarse.** The counts §6.2a publishes can themselves point at a small group: where one
account holds an entire tier, `distinctHolders: 1` plus one publicly shown card places every other
card in the tier — the grouping v2's per-card commitment removed, restored in aggregate. So small
cells are published as a bucket, in the census/HIPAA small-cell-suppression lineage.

**The rule, exactly:**

- `distinctHolders` and `topHolderCards` are **exact** when at least **k = 3 customer accounts**
  hold the tier, where *customer* excludes the publisher's disclosed accounts (§4's published
  verification ids). Company holdings are derivable by anyone from the leaf set and the published
  ids, so they must not consume the customers' anonymity budget — and the published count is
  still the TOTAL, since total minus derivable-company equals the customer count anyway.
- Below k, **both are the sentinel `0`, jointly.** Suppression is joint or it is nothing: exact
  `topHolderCards` bounds the owner count from both sides
  (`ceil(cards/topHolderCards) ≤ owners ≤ cards − topHolderCards + 1`) and reconstructs the
  bucket by arithmetic.
- `companyCards` is **always exact**, `0 ≤ companyCards ≤ cards`. It answers the one hoarding
  question that is legitimately public, and it is committed for the same reason `leafCount` is: a
  number outside the hash can be restated later.
- **k is part of this format.** Changing k is a new entry format version, never a configuration
  change — a drifting k silently changes what published history means.

**The sentinel occupies a value the format makes unreachable, and that dependency is normative.**
A card cannot enter a leaf set without a holder — the leaf REQUIRES `holderCommitment` (§3) and
the commitment requires an account id (§4) — so a real tier always has at least one holder and
`0` is free. **Any future feature that produces an ownerless card requires a new leaf format and
therefore a new entry format, and MUST NOT reuse `0`.** A verifier reading this sentence years
from now: if you are looking at an entry format above 3 that claims ownerless cards, the sentinel
means whatever THAT format says, not this one.

**Entry format 5's whole-ledger types are that feature, and this is what they say (1.19).** Their
leaf set is the privacy-cohorted listing (§6.2n), which can carry a card no account holds: one
awaiting its removal cohort, under a vacancy value (§4). It has the new leaf format (5) and a new
(format, type) row (§0.3) — the "new entry format" this paragraph asks for is that row, at the open
format 5, since no earlier verifier could read a format-5 `daily_root` at all. **Their statistics are
§6.2b's, rule for rule, with k = 3, computed over the listing's public attribution** (§6.2n): `cards`
counts every listed card of the tier, a vacant one included — so `sum(cards) == leafCount` still
holds — and every listed card, a vacant one included, counts under the account it is attributed to
until its removal cohort is released; a holding awaiting its addition cohort counts nowhere. So no
statistic moves on a change the cohorts withhold, and the coarsening applies to the published,
cohorted state, never to the live one. **The sentinel keeps its one meaning**: fewer than k customer
accounts are attributed the tier's listed cards. `0` is not reused for "ownerless": every listed card
has an attributed account. **`companyCards` counts the listed cards attributed to disclosed
accounts.** It is recomputable from the leaf set and the disclosed ids except for a disclosed
account's card awaiting its removal cohort, whose leaf carries a vacancy value: the difference shows
only that the publisher's own disclosed holdings changed, which §6.2b already makes public, and no
customer's change.

**The exact counts appear in no committed structure.** Not hashed-and-withheld: every other
preimage byte is public (the salt must be published for §4's disclosure to run), so a committed
exact `distinctHolders` would be recoverable from the entry hash in at most `cards` guesses. The
exact numbers live in the publisher's internal storage only. Consequently **a verifier cannot
check the coarsening was applied honestly** — that a tier published exact genuinely had ≥ k
customer holders — and MUST NOT claim to. What it CAN check is below.

**No ledger-derived global holder count exists in any committed or published artifact, ever.**
A precise global (the union count) beside the per-tier lines bounds a bucketed tier's
contribution from below and sharpens exactly the small cells the bucket protects. Per-tier lines
are the only published holder statistics.

Rules a verifier MUST enforce at `formatVersion` 3. **This list REPLACES §6.2a's bounds section
— it does not drop the bounds.** The exact bound survives inside it, on the exact branch only:

- every §6.2a rule on order, omission, duplication and `sum(cards) == leafCount` is unchanged;
- `distinctHolders ≤ cards`;
- **either** `distinctHolders = 0` **and** `topHolderCards = 0` (the sentinel pair, joint),
  **or** `distinctHolders ≥ 3` **and** `1 ≤ topHolderCards ≤ cards`. A value of 1 or 2 is a
  state the coarsening function cannot emit, and a half-bucketed pair is refused rather than
  hashed — both are **malformed**, not capability;
- `companyCards` is present at format 3, absent below it, and `0 ≤ companyCards ≤ cards`.

**The protection is honestly non-uniform, and a publisher's page MUST NOT imply otherwise.** The
bucket's anonymity set is bounded by `cards`, and `cards` cannot be hidden (`sum(cards)` is
committed, and rarity per card is derivable from the leaf set). A one-card tier is a tautology —
"one card, one owner" says nothing about any other card, which is also why it needs no
protection. A two-card tier is barely narrowed. The protection is real from roughly `cards ≥ k`
upward.

**Member table.** The format-3 tier object carries exactly
`tier, cards, distinctHolders, topHolderCards, companyCards`. At implemented formats an unknown
member is refused (it would not enter the preimage, so accepting it silently means reproducing a
hash over a shape not understood). At UNIMPLEMENTED formats a verifier parses the statistics
permissively and only prints them — it cannot know the member set of a format it does not
implement, and refusing one is §0.3's open-ended version selection at the parser.

### 6.2c Entry types, and a registry per format

`entryType` is published as a name and hashed as one byte. **The name-to-byte map is permanent and
global**: a byte, once assigned, means one type at every format for ever and is never reused. This
document records every assignment the publisher has made — including types it does not implement —
so that no implementation gives one of those bytes to something else:

| Type | Byte | First entry format that can carry it | What it commits | Implemented by this document at |
|---|---|---|---|---|
| `daily_root` | 0 | 1 | the whole live card ledger at a moment — at format 5, the privacy-cohorted listing of it (§6.2n) | formats 1, 2, 3 and 5 |
| `correction` | 1 | 1 | the whole live card ledger, correcting an earlier entry — at format 5, the listing (§6.2n) | formats 1, 2, 3 and 5 |
| `draw_open` | 2 | 4 | a promotion's opening: the digest of its commitment document (§6.2f) | format 4 |
| `draw_digital_close` | 3 | 4 | a promotion's digital entries, final at online close: the digest of its commitment document (§6.2h) | format 4 |
| `draw_snapshot` | 4 | 4 | a promotion's frozen entry set, after mail intake and reconciliation, and the drand round its draw is to use: the digest of its commitment document (§6.2i) | format 4 |
| `card_issuance` | 5 | 4 | one card, at one issuance episode of it (§6.2d) | formats 4, 5 and 6 |
| `draw_void` | 6 | 4 | a committed promotion's voiding, before its draw: the digest of its commitment document, which names the snapshot voided (§6.2k) | format 4 |
| `draw_reschedule` | 7 | 4 | a committed promotion's round, past its qualification deadline unattested, replaced by a later one: the digest of its commitment document, which names the snapshot, the round replaced and the new round (§6.2o) | format 4 (1.20) |
| `supply_roster` | 8 | 6 | the numbered supply of the capped editions it names: the digest of its roster document, which states each edition's cap and content hashes and the root of one commitment per slot (§6.2q) | format 6 (1.23) |
| `card_supersession` | 9 | 6 | the end of one generation of one slot, and the next generation's commitment — or, as a cover, nothing: one is written after every format-6 issuance and twelve after every whole-ledger entry, once a roster is in the log, and nothing on it says which it is (§6.2r) | format 6 (1.23) |
| `pack_commitments` | 10 | 4 | the results of the packs resolved since the entry of this type before it: the root of one value per pack, among padding, with nothing under it published (§6.2x) | format 4 (1.32) |

**A type is registered at every format from its first onward.** So the registry of formats 1, 2
and 3 is `{daily_root, correction}`, the registry of formats 4 and 5 is the first eight and
`pack_commitments` — nine (1.32) — and the
registry of format 6 is all eleven (1.32; ten at 1.23). *(Formats 4 and 5 registered "all eight" until 1.23, when
eight was all there were, and the first eight until 1.32. Seven until
1.20, which records byte 7 — the publisher had assigned it, and 1.19 read a
`draw_reschedule` at format 4 as an unregistered name, an unsupported type, which was the honest
answer for it. Six until 1.12,
which records byte 6. The publisher had assigned it; 1.11 did not know it, and
read a `draw_void` at format 4 as an unregistered name — an unsupported type, which was the honest
answer for it.)* **A type this
document implements at a format is one whose every rule it states** — its coherence, what its
32-byte slot and its count mean, and its leaf format (§0.3) — or, for a type that commits none, that
it has none. It implements `daily_root` and `correction` at formats 1, 2 and 3, `card_issuance`,
`draw_open`, `draw_digital_close`, `draw_snapshot`, `draw_void`, (1.20) `draw_reschedule` and
(1.32) `pack_commitments` at
format 4, `card_issuance` at format 5 (1.18), `daily_root` and `correction` at format 5 (1.19),
`card_issuance`, `supply_roster` and `card_supersession` at format 6 (1.23), and nothing else.

**Closed and open.** A **closed** format's registry is final; an **open** format's can still grow
by appending a type with a new byte. Today formats 1, 2 and 3 are closed, and formats 4, 5 and 6
are open. The publisher introduces a type only at a format it still writes, never under a format older
than the type — its encoder refuses to, because, in its own words, *"a verifier reading a v1 entry
has no way to know that byte 5 was going to mean anything"* — so a format it no longer writes new
types at is closed. *(Until 1.18 this paragraph said a format closes once this document defines a
later one, and that the newest is the open one. 1.18 is the first revision to define a format for
one type only, and it keeps format 4 open: see the paragraph on format 5 below.)*

What a verifier does with `entryType`, once it has read a format it implements (§0.5 step 3):

| `entryType` | At a closed format (1, 2, 3) | At an open format (4, 5, 6) |
|---|---|---|
| implemented here at this format | read on | read on |
| registered at this format, not implemented here | *(none exist)* | **unsupported type** — capability |
| not registered at this format | **malformed** — integrity: the format cannot carry it | **unsupported type** — capability: a later revision may register it |

So **`card_issuance` at format 3 is malformed**, as is any name at formats 1–3 other than
`daily_root` and `correction`: no honest publisher can write one, and calling it "a type this build
does not implement" would tell a reader the record may be intact when its own format says it
cannot be. **At format 4, `daily_root` and `correction` are unsupported types**: both are
registered there and neither is implemented here. The publisher writes neither at format 4 at all,
so this document cannot say what one would commit or which leaf format it would carry. **And an
unregistered name at format 4 is an unsupported type**, because format 4 is open. *(Until 1.8
`draw_open` was the first of these, and until 1.9 `draw_digital_close` and `draw_snapshot` were the
next two — the reason this paragraph's example changed twice: §6.2f, §6.2h and §6.2i now state
every rule of the three draw types. A 1.8 verifier reports a close or a snapshot as an unsupported
type, and that remains an honest answer for it, never a pass. **Until 1.12 `draw_void` was such a
name**, unregistered here though the publisher had assigned it byte 6; §6.2k now states its rules,
and a 1.11 verifier's "unsupported type" for one stays honest and is still not a pass. The next
name the publisher assigns is in the same place: unsupported, capability, until a revision of this
document registers it — and a verifier MUST NOT hash it under any byte meanwhile, byte 8 or any
other (§6.3). Until 1.20 the byte named here was 7, which 1.20 registers for `draw_reschedule`
(§6.2o).)*

> **1.6 said every `entryType` other than its two "is a capability failure" (§6.1), at every
> format.** That made `card_issuance` at format 3 — an entry no publisher can write — an *"I cannot
> read this"* rather than a defect, and it let an edit relabelling a format-3 entry's type to any
> unknown name turn a hash mismatch into a capability finding. Closing formats 1–3 removes both.
> At an open format the second remains, as the price of its being extensible; §0.5 states it.

**Format 5, and why format 4 stays open (1.18).** Until 1.18 this paragraph read: *"When a later
revision defines format 5, format 4 closes, and its registry is whatever has been registered at it
by then."* 1.18 defines format 5 — and for one type, `card_issuance`, whose leaf carries a nonce
(§6.2m) — while the publisher goes on writing its four draw types at format 4 (its database holds
a close, a snapshot and a void to `format_version` 4 exactly, and a `draw_open` to at least 4 —
read from the publisher's source), where a draw type it adds next would most likely land — as
`draw_reschedule` did, at format 4 exactly (§6.2o). Closing format 4 would make that next type — honest, and merely
not yet registered here — **malformed**, an integrity finding; and §13.12's V09a, an unregistered
type at format 4, would read FAILED where it reads INCOMPLETE. So format 4 stays open, beside 5.
Format 5 registers nine types, by the rule above (1.32; eight until then, and seven until 1.20).
1.18 implemented only `card_issuance` there, and **1.19 implements `daily_root` and `correction` too** (§6.2n): a draw type at format 5 is an
**unsupported type** — capability — and so is a name not registered there. *(To a 1.18 verifier a
format-5 `daily_root` or `correction` is an unsupported type, which stays an honest answer for it,
and not a pass — §13.24's witness column measures exactly that.)* **A type registered at a format and not implemented there is
an unsupported type at every format, open or closed** (§0.5 step 3); no closed format has one today.
When a later revision closes format 4 or 5, it says so, and from then on an unregistered name there
is malformed to a verifier built from it — and still unsupported to one built from this document,
which is honest about what its author knew, and is not a pass.

**Format 6, and two bytes assigned here first (1.23).** Format 6 is defined for three types:
`card_issuance`, and the two types whose first format it is, `supply_roster` and `card_supersession`
(§6.2p–§6.2r). It registers all eleven and is open (1.32; ten until then); the nine other types
are registered there and, but for `card_issuance`, implemented by nothing, so a `daily_root`, a `correction` or a draw type at
format 6 is an **unsupported type** — capability (§13.28's X29h). **At formats 4 and 5 the two new
names are not registered**, so one there is an unsupported type as any unregistered name at an open
format is (X29g), and at formats 1–3 it is malformed. Formats 4 and 5 stay open and stay what they
were: the publisher's draw types are at 4, its whole-ledger types at 3 or 5, and a format-5
`card_issuance` is read as 1.18 read it. **Bytes 8 and 9 are the first this document has assigned
before the publisher did.** Every earlier byte was read from a map the publisher had already written; these
two were read only to be free — its map ended at 7, `draw_reschedule`. The publisher MUST give byte 8 to
`supply_roster` and
byte 9 to `card_supersession`, and to nothing else. Should it have assigned either to another type
before it implements format 6, that is a conflict a revision of this document resolves **before any
format-6 entry is written**, and never one a verifier resolves by guessing: a verifier hashes these
two types under these two bytes, at format 6, and no other type under them at any format.

**Byte 10, assigned here first too (1.32).** `pack_commitments` is defined at format 4, where the
publisher writes its draw types, and is registered at formats 5 and 6 by the rule above and
implemented at neither: a `pack_commitments` at format 5 or 6 is an **unsupported type** —
capability — and at formats 1–3 it is malformed (§13.35's PL09a–PL09c). The byte was measured only
to be free: the publisher's map ended at 9, `card_supersession`. The publisher MUST give byte 10 to
`pack_commitments` and to nothing else. Should
it have assigned byte 10 to another type before it writes a `pack_commitments`, that is a conflict a
revision of this document resolves **before any such entry is written**, and never one a verifier
resolves by guessing: a verifier hashes this type under this byte, at format 4, and no other type
under it at any format. Formats 4, 5 and 6 stay open. *(Measured again on 2026-12-31: the
publisher's map gives byte 10 to `pack_commitments` and to nothing else, so no such conflict arose.
Its writer was then built and switched off. The live site has served such an entry since 2027-01-02 — §12.)*

**The type also decides what a leaf set means** — not a byte rule, and the place an implementation
most easily goes wrong. A `daily_root`'s or a `correction`'s leaf set is the whole live ledger at a
moment — **at entry format 5, the privacy-cohorted listing of it, which may lag the live ledger by
design (§6.2n)**; a `card_issuance`'s is one card; **a draw entry has none** (§6.2f, §6.2h, §6.2i, §6.2k) — a
close or a snapshot commits a set of promotion entries, which is not a set of cards and not a leaf
set, and a void commits none at all; **nor has a `supply_roster` or a `card_supersession`** (§6.2q,
§6.2r; 1.23), **or a `pack_commitments`, whose `leafCount` is not a number of cards** (§6.2x; 1.32). A
check that compares
consecutive whole-ledger leaf sets to find cards that left MUST NOT treat a `card_issuance`'s
one-card set as one of them: read that way, every issuance reports every other card in circulation
as gone.

### 6.2d `card_issuance` (entry formats 4, 5 and 6)

**One entry per issuance episode.** A `card_issuance` entry commits exactly one card, at the moment
the publisher issues it, in the chain's single sequence — interleaved with every other entry type in
the order the publisher wrote them. *(Measured: every path by which the publisher issues a card
writes the card's entry through one writer, in the same database transaction that issues the
card. That is an assurance about the publisher's database, not something the format can show;
§11's limit 3.)* *(This paragraph was headed "One entry per issued card" until 1.17, which read as
one entry per serial for its lifetime. The construction is unchanged; the unit it counts is the
episode.)*

**Issuance episodes (1.17).** One serial, `(editionId, serialNo)`, may be issued more than once over
its lifetime (§3.1, §6.1), and each issuance is one **episode**, committed by one `card_issuance` of
its own:

- **One entry per episode, and at most one current holding.** A serial has at most one holding at a
  time, and each holding belongs to exactly one episode, whose `card_issuance` committed it. A later
  episode starts only after the unit has left the ledger; its entry is a new `card_issuance`, with a
  fresh salt and its own holder commitment, and **mints no new serial**.
- **Each episode carries its own `issuedAt`** — the instant of that episode's issuance — in its
  `card_issuance` leaf and in every whole-ledger leaf set that holds the unit during it. An ownership
  event within the episode, such as a Recipe give-back, is not an issuance: it writes no
  `card_issuance`, and the episode's instant stays its issuance instant.
- **Earlier leaf sets retain their original instant.** An earlier episode's `card_issuance`, leaf
  set, root and proof are not rewritten when a later episode is issued; no existing commitment is,
  and each verifies exactly as it did (§13.22's I02).
- **Different `issuedAt` values across separate episodes are expected.** A verifier MUST NOT report,
  as an integrity finding, that two `card_issuance` entries — or two leaf sets of different entries
  — commit one `(editionId, serialNo)`, nor that they commit it under different `issuedAt` values
  (§13.22's I01). Within one leaf set, §3.5 still refuses two leaves of one serial (§13.22's I03).
  And a committed leaf's `issuedAt` is as fixed as any member of it: changed after publication, the
  leaf no longer hashes to what was committed (§13.22's I04a and I04b).

**Separate issuance episodes of the same public `(editionId, serialNo)` are correlatable by that
repeated identity.** Each episode's leaf set and proof publish it in the clear and its leaf hash
commits it, so any observer can tell that two `card_issuance` entries name one serial. What the log
does not define is a dedicated episode-to-episode reference or a dedicated episode-ending marker:
no member of a `card_issuance`, its leaf set or its proof points to a prior or a next episode
(below), and nothing commits that an earlier episode ended, or how. A verifier MAY observe that two
entries name one serial; it does not require an explicit episode link, and MUST NOT treat either the
recurrence or the absence of such a link as an integrity finding.

**The entry.** At `formatVersion` 4 with `entryType` `"card_issuance"`, every member of §6.1 other
than `drawOpenSeq` is present (§6.2e says what its absence means); at `formatVersion` 5 (1.18) every
member is, `drawOpenSeq` included; and at `formatVersion` 6 (1.23) every member is, `drawOpenSeq` and
`supplyTag` included. A verifier MUST refuse as **malformed** an entry where any of these does not
hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `1` |
| `merkleRoot` | 32 bytes, bare hex: the issued card's leaf hash (below) |
| `tierStats` | present, and exactly `[]` — not absent, not `null`, not populated |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex *(the publisher draws 32, fresh, per entry)* |
| `drawOpenSeq` | at format 4, absent or the integer `0`; **at formats 5 and 6, present and the integer `0`** (§6.2e) |
| `supplyTag` | **at format 6 only (1.23): present**, and exactly 64 lowercase hex characters, bare (below). At formats 4 and 5 the member does not exist, and one of that name is not read (§6.1) |

*(Measured: the publisher's database enforces the first and third of these on every
`card_issuance` it writes; its hashing code does not repeat them. A verifier enforces all of them,
because the format defines them and the database is not something an outsider can inspect.)*

**The 32-byte slot is a leaf hash.** At format 4, `merkleRoot` is `leafHash(encodeLeaf(leaf, 3))`
(§3.2, §5.1) over the issued card's leaf, encoded at **leaf format 3** (§0.3) — which is also §5.1's
`merkleRoot` of a one-leaf tree, so the member keeps its name and its meaning. The leaf is §3.1's
six values — `editionId`, `serialNo`, `issuedAt`, `artworkContentHash`, `metadataContentHash`,
`holderCommitment` — and nothing else, and its `holderCommitment` is §4's v2 construction keyed
with **this entry's** `salt`. **At format 5 (1.18)** it is `leafHash(encodeLeaf(leaf, 4))`: the
same six values, the same commitment, and the issuance's `leafNonce` last (§3.2), which no member
of the entry carries — §6.2m says why, and what a verifier may and may not conclude before the leaf
is published. **At format 6 (1.23) it is the same**: `leafHash(encodeLeaf(leaf, 4))`, over the same
seven values.

**At format 6 the entry also carries a `supplyTag` (1.23).** Thirty-two bytes, published with the
entry and inside its hash (§6.3):

- **for a card of a rostered edition** (§6.2q), the **opening tag** of the generation of the card's
  slot that this entry is the issuance of (§6.2p). The card's holder holds the evidence that opens it
  (§6.2s); nobody else can tell which slot, or which generation, the tag belongs to;
- **for any other card** — an open edition's, which has no slot — a **cover tag**: 32 bytes the
  publisher draws at random for that entry, derived from nothing and opened by nothing.

**Every format-6 `card_issuance` carries one or the other, and nothing on the entry says which.** That
is deliberate: an entry that showed whether its card is a numbered one would publish, card by card
and before any certification, part of what a pack holds. So a verifier MUST NOT read a `supplyTag`
as evidence that an entry's card is rostered, and MUST NOT report an entry with no evidence as an
issuance of any slot. **What a verifier checks of the tag on the entry is its form and its place in
the hash; what it means is checked only from the card's supply evidence** (§6.2s), and across the run
only that no two entries carry the same one (§6.2t). Every other rule of a format-5 `card_issuance`
holds at format 6 unchanged — one entry per issuance episode, the leaf's nonce and §6.2m's prohibition
of it on the entry, the sealing of the leaf set and the proof (§9.2) — and the publisher, once it has
written an edition's roster, issues that edition's cards at format 6 and at no other (§6.2p; §6.2t's
roster range rule refuses one shown at another).

**The leaf is not in the entry.** It is in the two documents that already exist — published, or,
since 1.19, held by the card's holder and not owed to the public (§9.2, §9.3):

- the **leaf set** at this `seq` (§7, §9.2) — `leafSetFormatVersion` 1, **`leafFormatVersion`
  3** (**4** at entry formats 5 and 6), `leafCount` 1, one leaf, and a recomputed root equal to this
  entry's `merkleRoot`;
- the **inclusion proof** for that card against this `seq` (§8; §9.3, by naming the entry) —
  **`leafFormatVersion` 3** (**4** at entry formats 5 and 6), `treeSize` 1, `leafIndex` 0, an empty
  `auditPath`, and a `leafHash` equal to `entry.merkleRoot`.

No second leaf-set or proof format exists for an issuance, at either entry format: a leaf-format-4
leaf is the same object with one member more (§7.1, §8). A verifier that checks a daily root's leaf
set and proofs already checks these, once §0.3's leaf-format table and §6.2e are applied. **At
format 5 the publisher makes them available only once the issuance's disclosure opens** (§6.2m), and
**since 1.19 not to the public at all for a pack's card**: they are sealed, and its holder holds them
(§9.2, §9.3). Whoever the holder hands them to checks them exactly as a published leaf set or proof
— against the entry the public walk carries, which was published whole at issuance. Without them the
entry alone is public, and what it shows is §6.2m's.

**What a `card_issuance` does NOT commit, measured rather than inferred from its name:**

- **No pack, order, manifest, unit, issuance record, ownership event or account.** The publisher
  keeps those links in its own database. No member of the entry, its leaf set or its proof carries
  or digests any of them.
- **No pack-randomness material.** The beacon round, the binding and the pool a pack was drawn from
  are neither in this entry nor in any other artifact this document defines. Whether a pack was
  drawn fairly is not a question this log answers.
- **Not why the card was issued.** Every issuing path writes the same entry; it does not say which.
- **No link to any other entry.** `correctsSeq` and `drawOpenSeq` are 0, so no member of the format
  references a daily root, a correction or a draw from an issuance — **or another issuance episode
  of the same serial** (1.17). Two episodes share the public `(editionId, serialNo)`, which
  correlates them (above), and no reference beyond it. **At format 6 (1.23) that is still so**: a
  `supplyTag` names no entry, and the supersession between two episodes of a slot (§6.2r) names
  neither. What joins them is the slot's chain of commitments, which only evidence opens (§6.2s).
- **No statistics.** `tierStats: []` means *"not applicable to a one-card entry"* and never *"zero
  cards in circulation"*; a verifier MUST NOT present it as a ledger-wide statistic. **And §6.2a's
  and §6.2b's rules are not asked of it**: they are the whole-ledger types', and for a type whose
  table fixes `tierStats` at `[]` — this one, each draw type, and since 1.23 a `supply_roster` and a
  `card_supersession` — the table is the whole rule. In particular `sum(cards) == leafCount` (§6.2a)
  is not asked of a `card_issuance`, whose `leafCount` is 1 beside no tier line. *(Stated in 1.23, and
  always the reading: §13.10's entry is one. A reader given 1.23's prose and no vector applied the sum rule
  and refused every honest issuance.)*

**Nor is it a statement about the ledger's size.** A chain head that is a `card_issuance` carries
`leafCount: 1`, which is one episode of one card's issuance. A verifier MUST NOT present a
`card_issuance`'s `leafCount` as a supply count.

**Its relationship to the whole-ledger entries is committed nowhere.** The card appears in later
`daily_root` leaf sets while it is held, with the same `editionId`, `serialNo`, `issuedAt` and
content hashes and a **different** `holderCommitment`, because every entry has its own salt — the
same `issuedAt` for as long as **this episode** lasts; a later episode's holdings carry the later
episode's (1.17). **At entry format 5 (1.19) it appears in the listing instead, with no `issuedAt`
at all, from the first entry after its addition cohort is published, which is not the moment it was
issued (§6.2n).**
Nothing in the log commits that it must appear there, or that every card in a daily root had an
issuance entry. A verifier MAY observe either, and MUST NOT report an absence as an integrity
failure (§11's limits 3 and 9).

### 6.2e `drawOpenSeq` (entry format 4)

**Every format-4 preimage ends with `u64(drawOpenSeq)`** (§6.3), whatever the entry's type: the
layout is fixed per format, not per type — and so does every format-5 preimage, which is format 4's
(1.18). **A format-6 preimage carries it in the same place, followed by one field more** (1.23;
§6.3), and on each type implemented at format 6 the member is required and `0`: the format-5 column
of the table below is format 6's. Below format 4 the member does not exist (§6.1).

**What it references.** The `seq` of a `draw_open` entry — on the publisher's
`draw_digital_close`, `draw_snapshot`, `draw_void` and (1.20) `draw_reschedule`, the open that the
close, snapshot, void or reschedule belongs to. It is a
chain position, in the vocabulary the log is addressed by, never an internal identifier. On every
other type it is `0`, including `draw_open` itself, `card_issuance` and (1.32) `pack_commitments`,
where it is required as on a draw type (§6.2x). *(Measured from the
publisher's encoder: it refuses a close or snapshot whose `drawOpenSeq` is below 1 or not below its
own `seq`, and its chain check refuses one naming an entry that is absent or is not a `draw_open`.
Until 1.9 neither type was implemented here and no verifier rule read a non-zero value; §6.2h,
§6.2i and §6.4's fourth pass now do.)*

**On a `card_issuance` its value is `0`, and that is a rule of the type (§6.2d), not a default.**

| Published `drawOpenSeq` on a `card_issuance` | At format 4 | At format 5 (1.18) |
|---|---|---|
| the integer `0` | use `0` | use `0` |
| **absent** | use `0` — the type fixes the value, so the omission loses nothing — and report the omission as a **publisher conformance note**, which is neither an integrity nor a capability finding | **malformed** (integrity): required, as on every draw type |
| `null`, a non-integer, or any other integer | **malformed** (integrity) | **malformed** (integrity) |

**The publisher MUST publish it** on every format-4 and format-5 entry, in §8's `entry` and in §9.1,
because §6.3 hashes it and a document that withholds a preimage input is one only the rule above
can rescue. **It does, read from the publisher's source for 1.18**: one function
writes §8's `entry` and every element of §9.1's pages, and states `drawOpenSeq` on every entry at
format 4 and up — `0` from the type on a `card_issuance` and a `draw_open`, the stored open's `seq`
on a close, a snapshot and a void — after checking that the entry's stored hash reproduces with it.
*(Until 1.18 this paragraph read "Today it does not", which was true then: the proof response carried no
`drawOpenSeq` and §9.1 was not served. The absent row of the table stays,
because a format-4 entry served without the member is still read as 1.7 read it.)* **Format 5 was
defined after the publisher published the member, and requires it**: nothing about a format-5
entry needs rescuing.

**For a type this document does not implement, an absent `drawOpenSeq` is not derivable** — a
close or snapshot's value is a position only the publisher knows — and no rule here needs it,
because such an entry stops at §0.5 step 3 as an unsupported type. A later revision that
implements a draw type MUST require the member, not derive it. **1.8 implements `draw_open`, and
requires it** (§6.2f): on a `draw_open` an absent `drawOpenSeq` is malformed, although the type
fixes its value at `0`. **1.9 implements the close and the snapshot, and requires it there too**,
where no rule could supply it: an integer `1 ≤ drawOpenSeq < seq`, and absent, `null`, `0` or any
other value is malformed (§6.2h). **1.12 implements `draw_void` with the same rule** (§6.2k), **and
1.20 `draw_reschedule`** (§6.2o). *(Read from the publisher's source: the
publisher's database requires `draw_open_seq` on a reschedule exactly as on a void, and its §9.1
function states it from the same stored column.)*

### 6.2f `draw_open` (entry format 4)

**One entry per promotion opening.** A `draw_open` witnesses that a promotion opened, bound to the
exact Official Rules and the frozen terms it opened under. *(Read from the publisher's source:
the publisher writes it inside the database transaction that freezes the
Rules and moves the promotion to open, its database refuses the move without it, and a second
`draw_open` naming the same Rules hash is refused. Those are assurances about the publisher's
database, not something the format can show — §11's limit 14.)*

**The entry.** At `formatVersion` 4 with `entryType` `"draw_open"`, every member of §6.1 is present
— `drawOpenSeq` included — and a verifier MUST refuse as **malformed** an entry where any of these
does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` |
| `merkleRoot` | 32 bytes, bare hex: `SHA256(D)`, the digest of the commitment document `D` (below) |
| `tierStats` | present, and exactly `[]` — not absent, not `null`, not populated |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex *(the publisher draws 32, fresh, per entry)* |
| `drawOpenSeq` | **present**, and the integer `0` — the entry IS the open and references none |

*(Measured: the publisher's encoder refuses a `draw_open` whose `drawOpenSeq` or `leafCount` is not
0; its database refuses one at a format below 4, with a non-zero `leafCount`, or with non-empty
statistics, and checks that the stored document's SHA-256 is `merkleRoot`.)*

**`drawOpenSeq` is required, not derived — the opposite of §6.2e's rule for a `card_issuance`.**
For both types the value is fixed at 0, so for both a verifier could supply it. It does for a
`card_issuance` because the publisher already served those proofs without the member and the
omission loses nothing; that rescue is a concession to a publication that exists. No `draw_open` entry
was ever published without the member — none had been published at all when this rule was written — so
there is nothing to rescue, and one rule holds for every draw type: the member that ties a close
or a snapshot to its open is read from the record, never supplied by the reader. A `draw_open`
without it is malformed.

**The 32-byte slot is a document digest, not a Merkle root.** No tree exists and no leaf set
belongs to the entry; §0.3's table gives `draw_open` no leaf format, and a leaf set or a found proof
offered for it is a document the format cannot carry (§7.3, §8.2). The member keeps the name
`merkleRoot` because every format-4 preimage hashes 32 bytes at that offset (§0.4). **The entry's
own hash (§6.3) commits the digest and not the document**, so §6.4 checks a `draw_open` completely
without the document, and a reproducing entry hash says nothing about any document.

**The commitment document, `documentVersion` 1.** `D` is the SCJ serialization (§1) of a JSON
object with exactly these four members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_open"` |
| `documentVersion` | integer | `1` |
| `rulesContentHash` | string | `sha256:` followed by 64 lowercase hex characters: the content hash of the Official Rules the promotion opened under |
| `terms` | object | exactly the four members below |

and its `terms`, exactly these four:

| Member | Type | Value |
|---|---|---|
| `entriesCloseAtMs` | integer, `0 ≤ n ≤ 2^53−1` | milliseconds: the instant entry closes — under the publisher's current Rules also the mail-in postmark deadline |
| `mailReceiptDeadlineAtMs` | integer, `0 ≤ n ≤ 2^53−1`, or `null` | milliseconds: the instant by which a mail-in entry must be received |
| `prizeArvCents` | string | the prize's approximate retail value in cents, as a **decimal integer string** — `0`, or an optional `-` and a non-zero digit followed by digits; no `+`, no leading zero, no whitespace — and never a JSON number |
| `prizeDescription` | string | the prize's description, exactly as stored; any UTF-8, and issued by a publisher in NFC (§1 rule 9) |

So `D` is one line of UTF-8 with no whitespace, no BOM and no trailing newline, members in the
order SCJ's sort gives them:

```
{"commitment":"draw_open","documentVersion":1,"rulesContentHash":"sha256:<hex>","terms":{"entriesCloseAtMs":<int>,"mailReceiptDeadlineAtMs":<int>|null,"prizeArvCents":"<decimal>","prizeDescription":"<string>"}}
```

*(Informative, measured: the publisher derives `terms` in one database function — epoch
milliseconds floored, the value in cents as PostgreSQL renders a `bigint` — and checks that its
`draw_open` document states exactly that function's output and its frozen Rules hash.
`mailReceiptDeadlineAtMs` is `null` only on a draft that has not stated one, and a promotion cannot
open in that state, so on every `draw_open` its opening path writes it is an integer; the type
permits `null` because the publisher's own type does, and a verifier that refused it would accuse
a document no rule forbids. The publisher computes `rulesContentHash` as
`sha256:` ‖ hex(SHA256(utf8(body) ‖ 0x0a ‖ utf8(SCJ(terms)))) over the Rules' rendered text and the
same terms object. **No artifact in §9 publishes the Rules document**, so a verifier cannot
recompute that hash and MUST NOT claim to have checked it.)*

**Why the bytes are fixed, and why this is §1's one exception.** §1 forbids requiring SCJ in order
to read, because the bytes that matter are checked by digest. This document is what the digest is
OF: it is identified by `SHA256(D)`, and a reader who holds its content from elsewhere — a Rules
hash and the terms — must be able to rebuild `D` and reach the slot without the publisher's copy.
Two spellings of one document would be two digests for one opening. So a verifier MUST check that
`D` is exactly the SCJ serialization of what it parses to, and refuse a committed document that is
not.

**What it means.** The publisher committed, at this `seq`, that the promotion whose Official Rules
have content hash `rulesContentHash` opened with these terms, and it cannot restate either without
the change showing. The document names the promotion by that hash and nothing else. **What it does
not commit, measured rather than inferred from its name:** no draw identifier, slug or internal
id; no entrant, entry, count or customer datum; no randomness; no close, snapshot, eligible set or
winner; not the Rules text; not that the Rules say these terms; not that any later event honoured
them. `drawOpenSeq` on a later close or snapshot names this entry's `seq`, and what those commit is
§6.2h's and §6.2i's, never this document's.

**Binding a document to the entry — the order of questions.** For a **supported** `draw_open` `E`
(§0.5) and the bytes `D` obtained as its commitment document (§9.6), a verifier asks these in this
order, and the first that fails decides the outcome. **Since 1.9 the same questions, in the same
order, bind a `draw_digital_close`'s and a `draw_snapshot`'s document** (§6.2h, §6.2i), **since
1.12 a `draw_void`'s** (§6.2k), **and since 1.20 a `draw_reschedule`'s** (§6.2o): read `"draw_open"` in step 3 as the entry's own `entryType` and the
tables in step 5 as that type's; step 6 is asked of those four types only, each with its own rule.
*(Steps 1–5 and the outcomes are 1.8's, unchanged for a `draw_open`; 1.8's step 6 is step 7.)*

1. **Obtained.** If no bytes were obtained — not served, a `404` or any other §9.5 failure, not
   supplied, or longer than the verifier reads (§9.6) — the outcome is **unavailable**. `E` is
   unaffected: its class and its hash are §0.5's and §6.3's, which never needed `D`.
2. **Digest.** Is `SHA256(D)` equal to `E.merkleRoot`? If not: **failed**. These are not the committed
   bytes, and nothing in them is read — in particular they are never also reported malformed,
   because nothing they say is about the record.
3. **The document's frozen envelope** — at every `documentVersion`, past and future: `D` is UTF-8
   JSON, an object, whose `commitment` is the string `"draw_open"` and whose `documentVersion` is an
   integer `1 ≤ n ≤ 2^53−1`. If not: **malformed**. These ARE the committed bytes, and the committed
   document is broken.
4. **Version.** Is `documentVersion` one this verifier implements? If not: **unsupported** — it is
   the committed document, and this verifier cannot read its rules.
5. **Structure.** Exactly the members and types of the two tables above, and `D` byte-for-byte the
   SCJ serialization of what it parses to. If not: **malformed**.
6. **Meaning** — the document against its own entry. A close at `documentVersion` 1, or a snapshot (§6.2g): when
   `entryCount` is `0`, `entrySetHash` is the empty-set digest for `E`'s type and `drawOpenSeq`,
   and when `entryCount` is not `0`, `entrySetHash` is not that digest. A void (§6.2k):
   `E.drawOpenSeq < snapshotSeq < E.seq`. A reschedule (§6.2o, 1.20): the void's rule, and
   `supersededRound < drandRound`. If not: **malformed**. A `draw_open` has no step 6, and neither has
   a close at `documentVersion` 2, which states no count to ask about (1.37, §6.2h).
   *(The second half was always true of an honest document — the count is hashed, so the empty
   set's digest is `n = 0`'s alone — and was not stated here until a review found a sealed close of three
   entries stating the empty set's digest bound and VERIFIED. It
   needs no member of any set, so it holds for a sealed close as for a snapshot. Stated within
   1.14: no byte, document or vector moved.)*
7. Otherwise: **bound**.

| Outcome | When | Channel |
|---|---|---|
| **bound** | steps 1–6 held — 1–5 for a `draw_open`, and for a close at `documentVersion` 2 | — |
| **failed** | step 2 | integrity |
| **malformed** | step 3, 5 or 6 | integrity |
| **unsupported** | step 4 — or, after step 2, a document past the verifier's bound on nesting (1.29, §9.8) | capability |
| **unavailable** | step 1 | availability |

**A `draw_open` whose document is unavailable is neither verified nor failed**, and a verifier MUST
NOT report it as either: its entry is checked and its commitment is not. A document offered for a
`seq` whose chain entry does not owe one this verifier can check is handled by the same channels:
for an entry it does not support, nothing is compared (capability) — what that entry's slot means
is unknown; for an entry it refused, nothing is compared and the chain's finding is the one problem;
for a supported entry whose type commits no document — `daily_root`, `correction`,
`card_issuance` — the document is a claim the format cannot carry (integrity); and with no chain
entry at that `seq`, there is nothing to bind it to (availability). *(Since 1.9 the same holds of a
close and a snapshot whose document is unavailable: entry checked, commitment not — since 1.12
of a void, and since 1.20 of a reschedule.)*

### 6.2g The entry-set digest (1.9)

**What a close and a snapshot commit is a SET of promotion entries, and neither document carries
it.** A promotion can hold any number of entries, and a document that listed them would be
unbounded. So each carries a **count** and one 32-byte **digest** of the set, and the set itself is
committed only through that digest. *(Since 1.11 the set is also published — beside the
commitment, in bounded pages, never inside it (§9.7). Since 1.37 a close's document at version 2
carries neither a count nor this digest, but §6.2y's, which covers both the count and the set. What
this section says of a close is said of one at version 1.)*

**The construction.** For an entry `E` of type `draw_digital_close` or `draw_snapshot`, and a set
of `n` entry identifiers:

```
entrySetPreimage =
    utf8("scorch:draw-entry-set:v1")   // 24 bytes, ASCII, NO length prefix, not NUL-terminated
 || u8(entryType)                      // §6.2c's byte: 3 draw_digital_close, 4 draw_snapshot
 || u64(drawOpenSeq)                   // E's own drawOpenSeq: the open the set belongs to
 || u64(n)                             // the count; equal to the document's entryCount
 || lp(utf8(id_1)) || lp(utf8(id_2)) || … || lp(utf8(id_n))

entrySetHash = "sha256:" || hex(SHA256(entrySetPreimage))    // 71 characters, lowercase hex
```

and, for the identifiers:

1. **An identifier is a non-empty string** of valid Unicode — no unpaired surrogate (§1 rule 8) —
   encoded as UTF-8, with no normalisation (§1 rule 9). Its length prefix is its UTF-8 **byte**
   length, as `u32` (§0).
2. **The identifiers are in ascending order of their UTF-8 bytes**, compared as unsigned bytes from
   the first, a proper prefix sorting before every longer string it begins: `"A" < "a"`,
   `"a" < "ab"`, `"ab" < "b"`. **This is not SCJ's key order** (§1 rule 2, UTF-16 code units) — the
   two differ for a supplementary-plane character against one in `U+E000`–`U+FFFF`, and §13.14
   carries the vector — **and it is not a locale's, a collation's, a database's or an insertion
   order.** It is the order of the bytes being hashed, so two implementations holding the same set
   reach the same digest whatever order their source returned it in.
3. **Strictly ascending, so no identifier appears twice.** A set with a repeated identifier has no
   digest: one legal entry is one identifier, and two entries nobody can tell apart are a malformed
   set, refused rather than merged.
4. **`n` is the number of identifiers**, and may be `0`. The empty set's preimage is the first
   four rows above and nothing else — 41 bytes, ending `u64(0)` — so its digest depends only on
   values the entry publishes, and §13.14 gives it for both types.

**Why each input is there.** The tag versions the construction and separates it from every other
digest in this document. The type byte keeps a close's digest from ever equalling a snapshot's for
the same entries — they commit different facts (§6.2h, §6.2i). `drawOpenSeq` ties the digest to one
promotion in this chain, so two promotions with the same entries, or with none, commit different
digests. `n` makes the count a hashed input and not only a document member. The length prefixes make
the concatenation unambiguous (§0.2). **A sorted list and one hash, deliberately not a Merkle tree**:
no artifact here proves one entry's membership, and a tree would be machinery with no reader.
*(A later revision that publishes per-entry proofs defines its own construction and a new tag; it
does not reinterpret this one. 1.24 defines an entrant's inclusion without one: membership of a set
a verifier obtained whole and recomputed is read from the list — §6.2w.)*

**What an identifier IS (1.11).** The construction needs only that the publisher names each entry
by exactly one string and two entries by two, and it takes any strings that meet rules 1–3. 1.9 left
open which strings they are; **since 1.11 the identifiers a snapshot's digest covers are the §6.2j
public entry identifiers of its members**, and §9.7 publishes exactly them. **Since 1.14 the
identifiers a close's digest covers are the §6.2l sealed close identifiers of its members**, and no
artifact publishes them (§6.2h). Both kinds are 64 lowercase hex characters — ASCII — so rule 2's
byte order is their plain character order; the construction cannot tell them apart, and does not
need to, because the type byte already keeps a close's digest from a snapshot's. *(1.11 said a
close's digest was over public identifiers too, and §9.7 published them. The publisher's own rule
withdrew that — §6.2h says why — and the change is in which strings are hashed, never
in the construction.)* A digest over any other strings is still a §6.2g digest (§13.14's E01 is
one, over illustrative UUIDs), but no §9.7 page can publish its set, so no verifier can recompute
it. *(Informative: the
publisher's draw-ranking construction takes "the frozen entry set's committed identity" as
`sha256:` and 64 lowercase hex over "the entries in committed order" — which a snapshot's
`entrySetHash`, over the identifiers in rule 2's order, is.)* **Since 1.24 that construction is this
document's (§6.2v): a snapshot's `entrySetHash` is the `D` of its ranking's seed, and rule 2's order
is the order its identifiers are ranked from.**

**What a verifier can check, and what it cannot.** It checks the digest's form, and — because the
empty set's digest depends only on the entry — that a document stating `entryCount` `0` states that
digest (§6.2f's step 6). **Since 1.11 it recomputes a snapshot's non-empty `entrySetHash` from the
set §9.7 publishes**, and only from a set it obtained whole: a verifier that did not retrieve every
page of it MUST NOT claim to have recomputed the digest (§9.7, §12's C12). **A close's non-empty
`entrySetHash` it cannot recompute, and since 1.14 nobody outside can** (§6.2h): the strings it
covers are published nowhere. It is checked for form and, through the count, against the empty-set
rule — a non-empty digest stated beside `entryCount` `0` is malformed, and so is the empty set's
digest stated beside any other count, because `n` is hashed and that digest is `n = 0`'s alone —
and otherwise it is 32 committed bytes, which a verifier MUST NOT report as recomputed or as
checked. A set that breaks rule 1, 2 or 3 has no digest, and is malformed — refused, never sorted
or merged into one that has.

### 6.2h `draw_digital_close` (entry format 4)

**One entry per promotion, at online close.** A `draw_digital_close` commits the promotion's
**digital entries — every entry that is not a mail-in entry — as final at the online close**,
`terms.entriesCloseAtMs` of the open it names (§6.2f). It is not the set a draw is ranked over:
mail-in entries arrive until the separate receipt deadline, `terms.mailReceiptDeadlineAtMs`, and
are in no close. **A close MUST NOT be read as a snapshot, and a mail-in entry MUST NOT be read
into one.** *(Informative: under the publisher's design the close freezes the online entries
as final, the mail batch is logged at the receipt deadline, and the snapshot is taken after it,
so the close and the snapshot bracket the mail intake. Read from the publisher's source:
no writer for either type exists and the publisher's chain check refuses both, so no
honest close has ever been written. Which entries are digital, mail-in or live is the publisher's
classification, in its database; the format records the outcome and cannot show it was right —
§11's limit 14. Until 1.14 this note said the close "publishes the online entry list as final";
1.14 withdrew the publishing, and kept the freeze — below.)*

**The members are sealed (1.14).** A close's digest is §6.2g's, over the **§6.2l sealed close
identifiers** of its members — never their §6.2j public identifiers — and **no artifact publishes
its set**: §9.7 answers a close with a `404` that says so, and a verifier does not ask (§9.7). *Why:*
every digital member of a snapshot is a member of its close, and a close holds no mail-in entry
(§9.7's membership rules), so one public name per entry in both sets made the difference of the two
lists name every mail-in entry and every entry cancelled between close and snapshot; and with the
close's list withheld, a digest over the same public names still let a reader search the snapshot's
subsets of the close's count for it. The publisher's own rule forbids publishing artifacts
from which an individual entry's route or cancellation can be inferred by correlating them. Under
sealed names a close's digest is over strings nobody outside can compute or test, so neither the
difference nor the search has anything to work on. **What stays public, and is still owed:** the
close's entry, its document — at version 1 its count and digest, and since 1.37, at version 2, one
digest and no count (below) — and every attestation of the entry. **What a
verifier can then check of the close:** its entry (this table, §6.3, §6.4's lifecycle pass), its
document (§6.2f: obtained, bound to the slot, its envelope, its version's members and SCJ bytes), and,
at version 1, §6.2g's empty-set rule; and that is the whole of it. *(Read from the publisher's source:
its database digests a close over the sealed identifier of each frozen member and a snapshot over each
member's public identifier, and its database refuses a close
digested any other way; its entry-set route answers a close `404` without reading a member; the commitment
route still serves a close's document; nothing else moved — no document, no `documentVersion`, no page.)*

**The entry.** At `formatVersion` 4 with `entryType` `"draw_digital_close"`, every member of §6.1 is
present — `drawOpenSeq` included — and a verifier MUST refuse as **malformed** an entry where any of
these does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` — never the entry count, which a version-1 document states and nothing states at version 2 |
| `merkleRoot` | 32 bytes, bare hex: `SHA256(D)`, the digest of the commitment document `D` (below) |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex |
| `drawOpenSeq` | **present**, an integer `1 ≤ drawOpenSeq < seq`: the `seq` of the open this close belongs to |

*(The rules are `draw_open`'s but for `drawOpenSeq`, and they are what the publisher's encoder
already writes for the type: an empty tier list, and a `drawOpenSeq` from 1 to below the entry's
own `seq`. It sets no rule on `leafCount`; this document does, because the type commits no leaves.)*
Whether the `seq` it names is a `draw_open` — and whether that open has another close — is a
question about the chain, not the entry, and §6.4's fourth pass asks it.

**The commitment document, `documentVersion` 2 (1.37).** `D` is the SCJ serialization (§1) of a JSON
object with exactly these three members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_digital_close"` |
| `documentVersion` | integer | `2` |
| `sealedEntrySetHash` | string | `sha256:` followed by 64 lowercase hex characters: §6.2y's digest of the number of digital entries, their sealed identifiers and the close's nonce, under this entry's `drawOpenSeq` |

So `D` is one line of UTF-8, 150 bytes whatever the number of entries:

```
{"commitment":"draw_digital_close","documentVersion":2,"sealedEntrySetHash":"sha256:<hex>"}
```

**A publisher MUST write every close at version 2, whatever the number of its entries, zero included.**
One that hid the count of some closes only would show which closes had something to hide. *Why it is hidden:* the
snapshot's count is public, and it has to be, because its whole set is (§9.7). A close's count beside
it gives, all but cancellations, the number of mail-in entries; and a close of none says that every
member of the snapshot came by mail, which is every winner's route. Nothing
the publisher publishes may let one person's route be inferred, and a total is no exception. **The count is
still committed:** the digest covers
it, so the publisher cannot later state another, and whoever it hands
the nonce, the count and the sealed identifiers to can recompute the digest (§6.2y). No artifact this
document defines carries them. **A verifier MUST say that the count was not shown**, and MUST NOT say
that it was checked, or what it is.

**The commitment document, `documentVersion` 1.** What a close stated until 1.37. It stays defined, a
verifier reads it, and that a close is at version 1 is no finding. `D` is the SCJ serialization (§1)
of a JSON object with exactly these four members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_digital_close"` |
| `documentVersion` | integer | `1` |
| `entryCount` | integer, `0 ≤ n ≤ 2^53−1` | the number of digital entries committed |
| `entrySetHash` | string | `sha256:` followed by 64 lowercase hex characters: §6.2g's digest of those entries, under this entry's type and `drawOpenSeq` |

So `D` is one line of UTF-8 with no whitespace, no BOM and no trailing newline:

```
{"commitment":"draw_digital_close","documentVersion":1,"entryCount":<int>,"entrySetHash":"sha256:<hex>"}
```

**Bound by §6.2f's order of questions**, with step 3 requiring `commitment` to be
`"draw_digital_close"` — so a `draw_open`'s or a `draw_snapshot`'s document, committed in a close's
slot, is malformed, whatever it says — step 5 asking the members of the version the document declares,
and step 6 asking, at version 1 only, §6.2g's empty-set rule.

**What it means.** The publisher committed, at this `seq`, to an exact number of digital entries
of the promotion the open at `drawOpenSeq` began, and to which they are, as final at online close. At
version 1 it stated the number, as `entryCount`, and cannot add an entry, drop one or restate the count
without the change showing. At version 2 it stated no number, and the same change shows only to someone
it has given the nonce, the count and the identifiers. **What it does not commit:** which entries
those are, to anyone without the set — and since 1.14 nobody outside the publisher holds it, so to
nobody outside; that every digital entry made before the close is in it, or
that each in it was lawful; any mail-in entry; any person, account or customer datum; randomness, a
ranking or a winner; and the instant of the close itself — that is the open's
`terms.entriesCloseAtMs`, and this entry's `publishedAt` is only when it was written.

### 6.2i `draw_snapshot` (entry format 4)

**One entry per promotion, after mail intake and reconciliation.** A `draw_snapshot` commits the
promotion's **frozen entry set**: every entry eligible to be drawn, digital and mail-in alike, as it
stands after the mail receipt deadline and the publisher's reconciliation — the set a draw's
deterministic ranking is computed over — and, with it, **the drand round the draw is to use**. It is
the last word on who is in the draw and on which round decides it; nothing in this document says how
a draw is ranked, run or won. *(Until 1.24, for the first of the three: §6.2v now defines the
ranking — the one order of this set under the round in force. Still nothing here says how a draw
is run or who wins it.)* *(Informative: the publisher's `draws` row records a snapshot as
`snapshot_hash`, `snapshot_entry_count` and `drand_round`; its ranking record holds that hash to
`sha256:` and 64 lowercase hex, equal to the draw's, and its ranking construction takes it as the
commitment it ranks under. A snapshot document's `entrySetHash`, `entryCount` and `drandRound` are
those three values. Read from the publisher's source: nothing writes any of the three yet, and
nothing writes a `draw_snapshot`.)*

**The entry.** As §6.2h's table, with `entryType` `"draw_snapshot"`: `leafCount` `0`, `merkleRoot`
`SHA256(D)`, `tierStats` `[]`, `correctsSeq` `0`, `correctionReason` `""`, `salt` at least 16 raw
bytes, and `drawOpenSeq` **present**, an integer `1 ≤ drawOpenSeq < seq`. Any other value of any of
them is **malformed**.

**The commitment document, `documentVersion` 1.** `D` is the SCJ serialization of exactly:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_snapshot"` |
| `documentVersion` | integer | `1` |
| `drandRound` | integer, `1 ≤ n ≤ 2^53−1` | the drand Quicknet round selected for this draw before this document is published (below) |
| `entryCount` | integer, `0 ≤ n ≤ 2^53−1` | the number of entries in the frozen set |
| `entrySetHash` | string | `sha256:` followed by 64 lowercase hex characters: §6.2g's digest of the frozen set, under this entry's type and `drawOpenSeq` |

So `D` is one line of UTF-8 with no whitespace, no BOM and no trailing newline, members in the order
SCJ's sort gives them — `drandRound` between `documentVersion` and `entryCount`, never appended:

```
{"commitment":"draw_snapshot","documentVersion":1,"drandRound":<int>,"entryCount":<int>,"entrySetHash":"sha256:<hex>"}
```

**`drandRound`, the round committed with the set.** It is the drand round selected for this draw
before this document is published: the round whose beacon is to supply the draw's randomness. It is
a round of drand's **Quicknet** chain, chain hash
`52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` — a round every 3 seconds from
genesis, round *n* scheduled at Unix time 1692803367 + 3 × (*n* − 1), and round 0 never produced.
That is the one chain `documentVersion` 1 names; a draw on another chain needs a new
`documentVersion`, never a new reading of this one. It is spelled as a JSON integer,
`1 ≤ drandRound ≤ 2^53−1`: drand's own round type is wider, and §1's range is what an SCJ document
carries exactly. Anything else is **malformed** at step 5, refused and never coerced
(§13.14's E10a–E10e): an absent member, a string (`"33477412"`), a boolean, `null`, `0`, a
negative, `2^53` or more — and an integral value spelled `33477412.0` or `3.3477412e7`, which one
reader refuses as not an integer and another, whose parser cannot tell, as bytes that are not the
SCJ serialization of what they say.

**What committing it means.** The round and the frozen set are one commitment: they are in one
document, whose SHA-256 is the entry's slot, which is inside the entry's hash and so inside every
later link. A different round is different bytes, a different digest and a different slot, so the
round cannot be restated without the change showing, exactly as the count and the digest cannot —
and a snapshot naming another round is another commitment, never an amendment of this one
(§13.14's E11a and E11b); a second snapshot of the same open is §6.4's fourth pass's integrity
problem. **Any later evidence of the draw's result — its beacon, its ranking, its winners — MUST be
about this round, unless a `draw_reschedule` superseded it (§6.2o, 1.20): then about the round in
force**, the `drandRound` of the last reschedule of the promotion's open. A result computed from any
other round is not this draw's result. A reschedule supersedes the round; it never restates the
snapshot, whose document, set, count and round stay exactly what this entry committed. *(Until 1.20
this sentence ended at "this round": no type could supersede one.)*

**What a verifier checks, and what it cannot.** It checks the member's presence and form, at
step 5, and nothing else about it. Two things are shown by nothing this section checks, and a
verifier MUST NOT claim either from it: **that the round was still in the future when the snapshot
was committed** — `publishedAt` is the publisher's clock (§6.4), and only an external attestation of
this entry made before the round's scheduled time can show it: since 1.13, §10.3.7 says when an
RFC 3161 anchor of the entry does, and that showing is the anchor's — and **that the draw used this
round** — no artifact here publishes a draw's beacon,
ranking or result, and the revision that defines one defines how it is bound to this member. This
revision commits the round; showing that it was honoured is a later revision's. *(1.24 is that
revision for the ranking: §6.2v computes it on the round in force and on no other, and §10.5 says
how that round's beacon is checked. What stays unshown is that the publisher's draw **used** it: no
artifact publishes a result, and a recomputed ranking is what any statement of one can be checked
against, never evidence that a draw was run — §11.19.)* *(Informative,
read from the publisher's source: `drand_round` is written once, on the one edge
into `snapshot_committed` that also writes `snapshot_hash` and `snapshot_entry_count`, and is
required on every committed draw beside the hash; a CHECK holds its scheduled time to Quicknet's
clock above and later than the database's commit instant, a deferred trigger asks again at COMMIT,
and the draw's ranking record and the beacon it consumes must be that round's. The publisher's code
reads a round only as a JavaScript safe integer of at least 1 — this member's range exactly.)*

Bound by §6.2f's order of questions, step 3 requiring `"draw_snapshot"` and step 6 asking §6.2g's
empty-set rule. **The snapshot's document and a close's at version 1 share four members and mean different things, and only the
snapshot's carries a round**, which is why `commitment` names the type, why the type byte is inside
the digest, and why step 3 compares the document's `commitment` with the ENTRY's type rather than
accepting any draw type. A close commits no round: its document is exactly the members §6.2h gives its version,
and one that carries `drandRound` is malformed (§13.14's E12).

**What it means.** The publisher committed, at this `seq`, to exactly `entryCount` entries as the
frozen set of the promotion the open at `drawOpenSeq` began, and to `drandRound` as the round its
draw is to use, and cannot restate either without the change showing. **What it does not commit:**
which entries those are, to anyone without the set; that the set is complete, or that each entry in
it is eligible; how it relates to the close's set — entries may join from the mail and leave by
reconciliation, so a count or digest that differs from the close's is not a finding, and one that
matches is not a proof; the round's beacon or randomness, which an honest snapshot precedes; the
ranking, a prize slot, an alternate or a winner.

**The lifecycle the chain holds** (§6.4's fourth pass): the open at `drawOpenSeq` is a `draw_open`
earlier in the chain; it has at most one `draw_digital_close` and at most one `draw_snapshot`; and
its snapshot follows its close. Nothing about the instants is checked — `publishedAt` is the
publisher's clock (§6.4), and an open's terms are in a document a verifier may not hold.

### 6.2j The public entry identifier (1.11)

**The string a published entry set names an entry by.** A snapshot's set is published (§9.7) and
digested (§6.2g) as these identifiers and nothing else — and, since 1.14, a close's is digested as
§6.2l's sealed identifiers and published as nothing; the entries themselves — their
ids, accounts, sources, purchases, mail items and instants — are never published, and a verifier
needs none of them.

**The construction, version 1.** For an entry whose **code key** is the UUID `u`:

```
publicEntryId(u) = hex(SHA256( utf8("scorch:public-entry-id:v1")   // 25 bytes, ASCII, NO length prefix
                               || 0x00                             // one zero byte
                               || uuid16(u) ))                     // u's 16 bytes, RFC 9562 order
```

`uuid16` is the 32 hex digits of `u` read left to right, hyphens dropped, as 16 bytes; the case of
`u` does not matter, because one UUID is one byte string. The domain string contains no `0x00`, so
the separator ends it unambiguously, and the 16 bytes after it are fixed-length. The output is
**exactly 64 lowercase hexadecimal characters** — the spelling of every other digest in the log.

**The code key** is a random UUID that the publisher's database makes when it writes the entry. It is
not the entry's id, it says nothing about the entry, and it is never published. An entry written
before the publisher began making code keys keeps the identifier it had: its
code key is its id.

| Code key | Public entry identifier |
|---|---|
| `0192f0a0-1234-7abc-8def-0123456789ab` | `23191f9ed11bf05ac972aad7fa6794602eaed264570b26129e5f34243fb4c9aa` |

*(The publisher's own golden vector. §13.16 gives more, every one computed by the publisher's code
and again from this prose.)*

**What a verifier does with it.** It checks the FORM — exactly `[0-9a-f]{64}`, and an identifier in
a §9.7 page that is not is malformed — and it cannot do more, because no artifact publishes a
code key. **Upper-case hex is not a spelling of the same identifier**: it is another string, with
other UTF-8 bytes and another §6.2g digest, and a verifier MUST NOT case-fold one to make a page
conform. The construction is here for the reader who does hold a code key — the entrant, recognising
their own entry in a published set — and for interoperability; a verifier recomputing a set's
digest never computes it. **Since 1.24 §6.2w defines that reader's check**: an entry reference in one
of two forms, an order of questions and six outcomes. A verifier answering one derives the
identifier from a code key it is handed; recomputing a set's digest still never computes one.

**The version is the page's.** Version 1 is the tag `scorch:public-entry-id:v1` and is what §9.7's
page `documentVersion` 1 carries. A later construction is a new tag, and a new page
`documentVersion`, never a reinterpretation of these bytes; a verifier meeting a page version it
does not implement reports **capability** (§9.7), because it cannot know what the identifiers in it
are.

**What it is, and is not.** A pseudonym: it names no person and says nothing about the entry. It is
**not anonymous**: anyone who holds an entry's code key can compute its identifier and find it in a
published set, and the publisher's own records tie each code key to its entry. Holding an entry's id
is not enough, except for an entry written before code keys. Whatever is published beside an
identifier can be correlated with outside knowledge. **Until 1.14 one such correlation was in the
format itself:** every digital member of a snapshot is a member of the close, and a close holds no
mail-in entry, so a snapshot identifier absent from its close's published set named a mail-in
entry, and a close identifier absent from its snapshot's named a cancellation. **Since 1.14 it is
not**: a close's set is published nowhere and is digested over §6.2l's sealed identifiers, which
share nothing an outsider can test with these, so no published artifact, alone or beside another,
names an entry's route or a cancellation between close and snapshot. What remained was aggregate —
the two counts — and since 1.37 a close's document states none (§6.2h, §11.14). *(Informative, read from the publisher's source:
the database derives the stored identifier from the entry's id by this construction, as a
generated column of the frozen membership, so the identifier published and the identifier hashed
cannot differ; and the publisher's own tests hold its function and that column to the vector
above.)*

### 6.2k `draw_void` (entry format 4) (1.12)

**One entry per voided promotion, before its draw.** A `draw_void` commits that a promotion whose
snapshot is committed (§6.2i), and which has not been drawn, is void: its draw will not be run on
the round that snapshot committed. It names the snapshot it voids, that round, the state the
promotion was voided from and a reason, and it follows the promotion's open as a close and a
snapshot do. *(Informative, read from the publisher's source: the publisher
writes a `draw_void` in the one database transaction that voids the promotion, after the voiding
act and before the promotion's edge into `void`, which its database refuses without that entry;
it writes one only of a promotion whose snapshot is in the log and whose state is
`snapshot_committed` or `awaiting_round`, only while its database's clock is strictly before the
committed round's scheduled instant, and never twice for one promotion; and `void` is a terminal
state there — no edge leaves it, so a voided promotion is not drawn. Those are assurances about the
publisher's database, not something the format can show — §11's limit 14.)*

**The entry.** At `formatVersion` 4 with `entryType` `"draw_void"`, every member of §6.1 is
present — `drawOpenSeq` included — and a verifier MUST refuse as **malformed** an entry where any of
these does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` — a void commits no leaves and no set |
| `merkleRoot` | 32 bytes, bare hex: `SHA256(D)`, the digest of the commitment document `D` (below) |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex *(the publisher draws 32, fresh, per entry)* |
| `drawOpenSeq` | **present**, an integer `1 ≤ drawOpenSeq < seq`: the `seq` of the open whose promotion is voided |

These are §6.2h's rules, with `entryType` `"draw_void"`, and §6.3 hashes it under the same format-4
layout as every other type, with byte **6**. *(The publisher's database also refuses a void at a
format other than 4, with a non-zero `leafCount`, with either statistics list non-empty, or with a
Rules hash; no published member carries a Rules hash, so the last is not a verifier's rule.)*
Whether the `seq` it names is a `draw_open`, and whether that open has another void, are questions
about the chain, not the entry, and §6.4's fourth pass asks them.

**The commitment document, `documentVersion` 1.** `D` is the SCJ serialization (§1) of a JSON
object with exactly these six members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_void"` |
| `documentVersion` | integer | `1` |
| `drandRound` | integer, `1 ≤ n ≤ 2^53−1` | the drand Quicknet round the voided snapshot committed (§6.2i) — the round the draw would have used |
| `reason` | string | why the promotion is void, as a **slug**: 1 to 40 characters, matching `^[a-z][a-z0-9]*(_[a-z0-9]+)*$` — a lower-case ASCII letter, then lower-case letters and digits, in runs joined by single underscores; no upper case, no space, no other character, no leading, trailing or doubled underscore |
| `snapshotSeq` | integer, `1 ≤ n ≤ 2^53−1` | the `seq` of the `draw_snapshot` entry this voids |
| `voidedFrom` | string | exactly `"snapshot_committed"` or `"awaiting_round"`: the promotion's state when it was voided |

So `D` is one line of UTF-8 with no whitespace, no BOM and no trailing newline, members in the order
SCJ's sort gives them:

```
{"commitment":"draw_void","documentVersion":1,"drandRound":<int>,"reason":"<slug>","snapshotSeq":<int>,"voidedFrom":"snapshot_committed"|"awaiting_round"}
```

`drandRound` and `snapshotSeq` are §6.2i's rule for a round exactly: a JSON integer, and an absent
member, a string, a boolean, `null`, `0`, a negative, `2^53` or more, or an integral value spelled
as a float is **malformed** at step 5. A `reason` that is not a slug — empty, longer than 40
characters, carrying a capital, a space, a hyphen, a digit first, or an underscore that does not
join two runs — is malformed, and so is any `voidedFrom` but the two strings. The slug has no
escape to need: every character a slug admits is one SCJ emits as itself (§1 rule 7). *(Measured:
the publisher's document builder, and its database check that rebuilds the same bytes, refuse each
of these; its voiding act takes its reason under the same pattern and the same length.)*

**Bound by §6.2f's order of questions**, step 3 requiring `commitment` to be `"draw_void"` — so
another draw type's document committed in a void's slot is malformed, whatever it says — and its
**step 6** asking that the document name a snapshot between its open and itself:
`E.drawOpenSeq < snapshotSeq < E.seq`. A void naming its own `seq`, a later one, its open or an
earlier one names nothing a voiding could be of; that is a defect in the committed document, and
it is malformed there, before any other entry is looked at.

**What it means.** The publisher committed, at this `seq`, that the promotion the open at
`drawOpenSeq` began is void — the snapshot at `snapshotSeq`, committed to round `drandRound`, will
not be drawn — that it was voided from state `voidedFrom`, and for `reason`; and it cannot restate
any of them without the change showing. *(Informative: `snapshot_committed` is the publisher's
state once a snapshot is committed, and `awaiting_round` its state while the committed round is
awaited; both are before any draw. Which of the two held is the publisher's record, and the format
checks the value's form only.)* **What it does not commit:** that the reason is true, or anything
about a person — the reason is a slug, never prose; any consequence of the voiding for an entrant,
a payment or a prize; that the promotion was not drawn in private; and the instant of the voiding —
`publishedAt` is the publisher's clock (below).

**The void's references — C13.** A bound document makes two claims about other entries — that
`snapshotSeq` is this promotion's snapshot and that `drandRound` is the round it committed — and one
about the publisher's own clock. A verifier MUST check each, for every supported `draw_void` `V`
whose document `D` C11 bound, in this order, and report every one that could not run as not run,
never as held:

1. **The publisher's clock.** `V.publishedAt` MUST be before the round's scheduled instant, in
   milliseconds: `V.publishedAt < 1000 × (1692803367 + 3 × (D.drandRound − 1))` — Quicknet's
   schedule, §6.2i. Equality fails: at that instant the round's randomness may be public. A void
   that breaks it is **integrity**: it states, on the publisher's own clock, that the promotion was
   voided once the round it voids could be known, which the type exists to rule out. **A void that
   keeps it shows that the publisher's clock and the round agree, and nothing more** — the publisher
   writes `publishedAt`, and an honest-looking value is exactly what a dishonest clock would write.
   Only an external attestation of this entry, or of a later head, made before the round's
   scheduled instant can show that the voiding preceded the round: since 1.13, §10.3.7 says when an
   RFC 3161 anchor does, and that showing is the anchor's, never this check's. A verifier MUST NOT
   report this check as showing it.
2. **The snapshot named.** `S`, the element of the run whose readable `seq` is `D.snapshotSeq`:
   - none — **availability**: the run does not reach it, the same fact as an absent open;
   - malformed or unsupported — **not run**, listed: what that element is cannot be read (for a
     malformed one, the chain's finding is the one problem);
   - a supported entry that is not a `draw_snapshot` — **integrity**: the void names something no
     voiding can be of;
   - a supported `draw_snapshot` whose `drawOpenSeq` is not `V.drawOpenSeq` — **integrity**: the
     void names another promotion's snapshot. *(Not asked, and listed as not run, when §6.4's fourth
     pass has already refused `V`'s `drawOpenSeq` as naming a supported entry that is not a
     `draw_open`: that is the one problem, and comparing two opens of which one is not an open
     would report it twice.)*
3. **The round.** Asked when `S` is a supported `draw_snapshot` that step 2 did not refuse: C11's
   outcome for `S`'s own document decides. Bound — its `drandRound` MUST equal `D.drandRound`, and
   a different round is **integrity**: the void names a round its snapshot did not commit. Not
   obtained — **availability**, not compared. A `documentVersion` this verifier does not implement —
   **capability**, not compared. Failed — not compared, and C11's finding for `S` is the one that
   counts.

C13's outcome for `V` is **failed** when any step found integrity; otherwise **incomplete** when any
step could not run for capability, or because another finding is the one that counts; otherwise
**unavailable** when any could not run for availability; otherwise **held**. **And it has no outcome
until C11 has one:** when `V`'s own document did not bind, nothing it says is about the record, so
none of the three is asked — unavailable when the document was not obtained, incomplete (capability)
when its `documentVersion` is one this verifier does not implement, and incomplete with C11's
integrity finding the one that counts when it failed.

*Why these three, and why here.* Each compares one member of the bound document with something the
document does not carry, so none belongs to §6.2f's binding, which reads the document and its own
entry only; and each needs a document, so none belongs to §6.4, which reads the chain alone. The
publisher's database makes all three true of every void it writes — the snapshot is its promotion's,
the round is the promotion's committed round, and its clock is before the round's instant — so an
honest log passes each, and a void that fails one is a record the publisher's own rules could not
have written. *(Read from the publisher's source: its own chain check in code asks none of the
three; its database asks each on INSERT.)*

**The lifecycle the chain holds** (§6.4's fourth pass): the open at `drawOpenSeq` is a `draw_open`
earlier in the chain; it has at most one `draw_void`; its void follows its snapshot; and (1.20) it has
no `draw_reschedule` before its void — a void is never written once any round of its promotion is
superseded (§6.2o), and the void's `drandRound` is therefore always its snapshot's. Nothing
about the instants is checked there — C13's first step is the only comparison with a round, and it
is the publisher's clock.

### 6.2l The sealed close identifier (1.14)

**The string a close's digest names an entry by — and that nothing publishes.** Since 1.14 a
`draw_digital_close`'s digest — §6.2g's, and since 1.37, at `documentVersion` 2, §6.2y's — is over
these identifiers of its members, one per entry, and no
artifact this document defines carries one (§6.2h, §9.7). They are here so that whoever does hold
the entries — the publisher, an auditor it admits, a future revision — computes the same digest,
and so that an implementer knows what a close's digest is over; **a verifier never computes one**,
because no artifact gives it an entry id to compute one from.

**The construction, version 1.** For an entry whose id is the UUID `u`:

```
closeEntryId(u) = hex(SHA256( utf8("scorch:close-entry-id:v1")    // 24 bytes, ASCII, NO length prefix
                              || 0x00                             // one zero byte
                              || uuid16(u) ))                     // u's 16 bytes, RFC 9562 order
```

`uuid16`, the separator and the output's spelling are §6.2j's exactly — 64 lowercase hexadecimal
characters — and only the domain differs. The domain string contains no `0x00`.

| Entry id | Sealed close identifier |
|---|---|
| `0192f0a0-1234-7abc-8def-0123456789ab` | `990883ff15dbe959e3670a9db446be9179dc2350bc9bbfb51dcf7dc438ee509e` |

*(The publisher's own golden vector — the UUID of §6.2j's example, whose public identifier is
`23191f9e…`. §13.19 gives more, computed from this prose.)*

**What it is, and is not.** Two SHA-256 outputs under two domains share nothing a reader can test:
without an entry's id and its code key nobody can compute either name from the other, and no artifact
publishes either, so a reader holding a snapshot's public identifiers has no candidate to test against a close's
digest. It is **deterministic and keyed by no secret** — a close at version 1 is recomputable from its
frozen members for as long as they are kept, and there is no key whose loss would leave it
unverifiable or whose holder could choose another digest. *(At version 2 the digest also covers a
nonce, which the publisher has to keep with them — §6.2y. The identifiers are the same.)* It is **not a secret against an insider**:
anyone holding an entry's id can compute it, which is why it is published nowhere — a published one
would let a holder of one id test that entry's membership of the close, and so its route. **A
verifier MUST NOT ask for, or require, a sealed identifier**, and MUST NOT try to compute one from
anything a page publishes: a §6.2j identifier is not an entry id.

**The version.** Version 1 is the tag `scorch:close-entry-id:v1`. A later construction is a new tag,
and is a revision of this document, because which strings a close's digest covers is part of what
the close commits; it is never a reinterpretation of these bytes.

### 6.2m The issuance's leaf nonce (entry format 5) (1.18)

**Why it exists.** A `card_issuance` is written in the transaction that issues the card (§6.2d),
and §9.1 serves every entry in full, so its `merkleRoot` — the hash of the card's one leaf — and
its `salt` are public the moment the card is issued. At entry format 4 that root is a test. Every
input to the leaf is public or enumerable — the edition and its two content hashes from the
publisher's catalogue, the serial within published bounds, `issuedAt` within moments of the
entry's `publishedAt` — but one: `holderCommitment`, which the card's own holder computes from
their `verificationId` and the published salt (§4). So the holder of a pack whose certification has
not happened, or never will, hashes each candidate leaf, compares it with the root, and the one that
matches is their card. *Measured by the publisher, synthetically:
12 of 12 withheld cards recovered in about 26,700 SHA-256 evaluations, and 0 of 12 with
a wrong holder id.* The publisher's certification gate withholds a card's leaf set
and proof until its pack is certified (§9.2, §9.3), and it cannot withhold a root the entry has
already published.

**What format 5 does.** It changes what the root commits, and not what the entry publishes. A
`card_issuance` at entry format 5 commits a leaf at **leaf format 4**: §3.1's six values and the
issuance's **`leafNonce`**, 32 bytes the publisher draws at random for that issuance alone (§3.2).
The nonce is in no member of the entry, in no page of §9.1 and in no other public artifact until the
issuance's disclosure opens; then it is published in the entry's leaf set (§9.2) and in its card's
proof (§9.3), with the rest of the leaf. Until then a candidate card is a test only together with a
candidate nonce — 2<sup>256</sup> of them for every candidate card, however few candidate cards
there are — and the same holds of the entry hash, whose preimage reaches the leaf only through the
root. **The salt stays public**, because §6.3's preimage and §4's disclosure need it, and it never
mattered on its own: the root was the test, and the root is now the hash of a leaf nobody without
the nonce can build.

**Entry format 6 keeps all of this (1.23).** A `card_issuance` at entry format 6 commits the same
leaf-format-4 leaf, under the same nonce rules, and every sentence of this section holds of it with
6 read for 5 — the obligations below, the prohibition of `leafNonce` on the entry, the table, and
what is and is not hidden. What format 6 adds is beside the leaf and not in it: the entry's
`supplyTag` (§6.2d), which is published with the entry and tests no candidate card, because nothing
derives it from a card. The secret that opens it is in the card's supply evidence, and that is given
to the holder with the leaf, and no earlier (§6.2s).

**The publisher's obligations, none of which anything published lets a verifier check** (§11's
limit 15):

- **Random.** 32 bytes from a cryptographically secure generator, drawn when the issuance is
  written, and derived from nothing: not the `verificationId`, the edition, the serial, `issuedAt`,
  the salt, an entry hash, or any identifier of a pack, order, manifest or unit. A nonce anyone can
  derive restores the test it exists to remove, for whoever can derive it.
- **Fresh.** One per `card_issuance` — per issuance episode (§3.1) — and never used again, as a
  nonce or as anything else. A serial issued again gets a new nonce with its new entry.
- **Kept, and kept back.** The publisher keeps the nonce with the leaf it belongs to, so the leaf
  set and the proof can be published when the issuance's disclosure opens, and publishes it nowhere
  before then: not on the entry (below), not in §9.1's pages, not in §9.4's anchors.
- **Published with its leaf, and only so.** Once disclosure opens, the entry's leaf set and the
  card's proof carry the whole leaf, nonce included, and anyone holding them recomputes the root from
  it. **Since 1.19 a pack's disclosure is to its holder** (§9.2): the publisher makes the leaf set and
  the proof available to the card's holder and serves them to nobody else, and whoever the holder
  shares them with checks them as anyone would a published copy. A Recipe output's or a welcome
  card's, a single card from no pack, the publisher may go on serving publicly.
- **Per issuance, and one way.** Disclosure opens for one issuance — its own entry, at its own
  pack's first successful certification — and never closes. A later issuance of the same serial
  neither opens an earlier one's leaf set and proof nor shuts them again once they are published:
  they are published documents, and a published document never changes (§9.2).

**The nonce covers the issuance's own entry, and nothing else.** A whole-ledger entry that holds
the card commits it at leaf format 3, under that entry's salt and with no nonce, and a published
leaf set of that entry names the card in the clear. Keeping a card out of view until its disclosure
opens is the publisher's to do there — by leaving the card out of the whole-ledger leaf set, which
the format allows and does not check (§6.2d; §11's limits 3 and 9), or by not publishing that leaf
set (§9.2). **At entry format 5 (1.19) the whole-ledger leaf set is the listing** (§6.2n): its leaf
carries no nonce and no `issuedAt`, and a card enters it only in an addition cohort, of cards
whose pack disclosure has opened.

**Never on the entry — and served there, malformed.** A format-5 entry carries exactly §6.1's
members. **`leafNonce` MUST NOT appear on a format-5 `card_issuance` in §9.1's run**, before
disclosure or after: the nonce is disclosed only in the issuance's leaf set (§9.2) and its card's
proof (§9.3), once the issuance's disclosure opens. **The prohibition is security-critical**:
served on the public entry, the nonce restores exactly the test against the root that this format
exists to remove, so the card stays hidden before certification only
if the member is absent. A verifier that finds a member of that name on such an element MUST refuse
the element as **malformed** (§0.5 step 4; integrity), keeping its place in the run (§6.4), and the
run is never verified. **Its value is not read**: a real nonce, a wrong one or a string that is not
hex at all is the same refusal, because publishing the field is the defect, and the verifier cannot
know which value it is. It is not a publisher obligation note: §6.1's rule that a member a format
does not define is not read — which keeps holding for every other member — does not reach this
one, as §6.2 refuses `tierStats` on a v1 entry although the arithmetic there would hold. No honest
log carries it, so the refusal accuses nothing intact. The rule is the run's: §8's proof is served
only once disclosure has opened and carries the nonce in its own leaf, so a member of that name on
its `entry` is a member §6.1 does not read. **The absence of that member shows nothing**: a nonce
served under another name or on another surface, derived, or reused is invisible to every check in
this document.

**What a verifier does with a format-5 `card_issuance`:**

| | What it checks | What it MUST NOT claim |
|---|---|---|
| **The entry, from first publication** | §0.5 and §6.3 like any entry's — every member, the hash under the v5 preimage — and its links and order (§6.4) | anything about the card: its edition, serial or holder, or that the root is any card's leaf hash at all |
| **Its leaf set or proof, once obtained** | §7 and §8 at leaf format 4: the seven values, the nonce among them, reproduce the root the entry committed | that the nonce was random, fresh, or kept back until then |
| **Its leaf set or proof, not obtained** | nothing about the card — since 1.19 a `404` from the publisher is **sealed issuance evidence**, a note: the document is not owed to the public (§9.2) | a check that did not run: C3 and C4 are not exercised for that card, and never held (§12) |

**Disclosure later.** The root is inside the entry's hash, so the leaf published at disclosure must
reproduce the root published at issuance: a card disclosed later is shown to be the card committed
then, and a leaf that does not reproduce the root is integrity (§13.23's N03a, N03b; N10). Nothing is
rewritten: the entry, its page and its hash are those first published, and a page that holds one is
as fixed as any (§9.1).

**Disclosure never.** An issuance whose disclosure never opens — a pack that never certifies —
keeps its entry, in full, verifiable by anyone for as long as the log exists, and keeps its card
unrecoverable by anyone for as long as the nonce is kept back (N09). There is no opaque place in the
chain: every entry's hash reproduces from the walk alone, and every link is a link between hashes a
reader recomputed.

**What it does not hide.** That a `card_issuance` was written at that `seq`, and when; and, through
consecutive entries, how many cards one issuance wrote (§11's limit 6). After disclosure, nothing
that a format-4 issuance publishes is hidden.

**Why in the leaf, and not in §4 or in the entry.** In the leaf, the nonce hides the one value the
entry publishes about the card — its root — and leaves §4's construction as it was, so §11.5's
disclosure check and a holder's own check of their commitment are unchanged. A nonce inside the
holder commitment would hide the root as well, at the cost of a third construction for one type.
And nothing about the nonce enters the entry: a commitment to it there would bind nothing the root
does not already bind, and the nonce itself there is the defect above.

### 6.2n The privacy-cohorted listing (entry format 5) (1.19)

**Why it exists.** A whole-ledger entry's leaf set is published so that anyone can check a root
against the cards behind it, and every card's provenance is public. But at leaf formats 1–3 every
leaf carries `issuedAt`, and the publisher stamps it once per issuing transaction and issues a pack in
one, so every card of one pack carries one instant, to the millisecond, in every leaf set that holds
it; and a pack's cards all enter the whole-ledger leaf set at the first entry after its
disclosure opens. A stranger reading the leaf sets can reconstruct complete pack membership — which the
publisher keeps private by default, and which no check in this document needs (§11's limit 6). At entry format
5 a whole-ledger entry commits a **listing** built so that it
does not: no instant in the leaf (§3.1, §3.2), and cards entering and leaving only in cohorts.

**Four things, never one.** Keep them apart; every rule below depends on it.

- **Authoritative holdings** — which account holds which card, now — are in the publisher's database,
  are the truth about ownership, and are published nowhere. They do not lag.
- **The listing** is what a format-5 `daily_root` or `correction` commits: a set of card identities,
  `(editionId, serialNo)`, one leaf each at leaf format 5. It is the publisher's public statement of
  which cards exist. **Its membership changes only in cohorts**, and the cohorts govern nothing else.
- **The public attribution** gives every listed card one account, over which every per-tier
  statistic is computed (below): the account that holds it in the publishable holdings, while one
  does; and for a card awaiting its removal cohort, the account it was attributed to before it left,
  until that cohort is released. It is not a durable public owner identifier, and nothing publishes
  it per card.
- **The holder commitment** of a listed card is §4's: the v2 commitment of its attributed account
  under the entry's salt, if that account holds the card now, and otherwise a vacancy value. It is
  per entry, re-salted every time. A commitment that reproduces from an id shows that id's account
  held the card when the entry was written; one that does not shows nothing — not that another
  account holds it, and not that yours does not.

None of the four is real-time ownership as the public sees it. **Listing presence is not current
ownership, and absence is not non-ownership.**

**The rule, exactly.** When the publisher writes a format-5 `daily_root` or `correction`:

1. **`H`, the publishable holdings, at that moment:** every card its live ledger holds, less those
   its own rules keep out of any whole-ledger leaf set — a card whose pack's disclosure has not opened
   (§6.2m), a card it does not count as supply, a holding it does not stand behind — each with the
   account that holds it. What `H` leaves out is the publisher's, as at every format (§11's limit 3).
   `V` is the set of card identities in `H`.
2. **`B`, the previous listing:** the card identities of the newest earlier `daily_root` or
   `correction` in the chain, each with its public attribution there — at format 5, that listing; for
   the first format-5 entry, the newest earlier whole-ledger entry at any format, each card attributed
   to the account that held it at that entry — or nothing, if there is none.
3. **True removals** are `B \ V`, the listed identities no longer eligible; **true additions** are
   `V \ B`, the eligible identities not listed. **A card in both `B` and `V` rides along**: it stays
   listed, it is neither a removal nor an addition, and it counts towards neither cohort — whoever
   holds it now, whether or not its holder, its attribution or its commitment changed, and however it
   came to be held again.
4. **Who counts towards the removal floor.** An account counts if it is a **customer** account — not
   one of the publisher's disclosed accounts, the ones §6.2b's `companyCards` counts — and at least one
   true removal is a **pack card** attributed to it in `B`: a card whose listed episode began with the
   issuance of a pack. **No other issuing path counts** — a Recipe output, a welcome card, a
   replacement, or any path a later revision does not classify as a pack's — though its card rides
   along in any cohort.
5. **Who counts towards the addition floor.** An account counts if it is a customer account holding,
   in `H`, at least one true addition that is a pack card — a card whose current episode began with
   the issuance of a pack — **and fresh**: an identity that no earlier whole-ledger entry of the chain,
   at any format, has in its leaf set. A true addition that is not fresh — a **re-entry**, an identity
   some earlier leaf set already named — enters with the cohort like any true addition and **votes
   for nothing**: a reader recognises it from the public history and can subtract it, so it adds no
   cover to the fresh cards beside it. Whether an identity is fresh is decided by the chain's own
   committed leaf sets — durable, append-only and the publisher's own record — whether or not a given
   leaf set was ever served, which errs towards not counting.
6. **Release.** If **at least three distinct accounts** count towards the removal floor, every true
   removal leaves the listing at this entry — those of accounts that did not count included — and
   otherwise none does. Independently, if at least three distinct accounts count towards the addition
   floor, every true addition enters — fresh and re-entering alike — and otherwise none does. **So
   every account that counts is represented by a card that visibly leaves, or visibly enters for the
   first time, at the entry its cohort is released**, and a release with three accounts is never one
   account's fresh cards, with only recognisable cards beside them.
7. **The listing at this entry** is `B`, less the released removals, with the released additions.
   Each listed card's leaf (§3.5) carries its `editionId` and `serialNo`; the content hashes of its
   holding, if it is in `V`, or those it was last listed with, if not; and as `holderCommitment`, §4's
   v2 commitment of its holding account under this entry's salt, if it is in `V` — and otherwise, a
   true removal still waiting, a **vacancy value** (§4).
8. **Its public attribution** is its holding account, if it is in `V`, and otherwise the account it
   was attributed to in `B`.

A `correction` at format 5 represents a whole-ledger state like a `daily_root`, so it applies the
rule exactly as a `daily_root` does, from `B`, when it is written, and names in `correctsSeq` and
`correctionReason` the entry it corrects (§6.2). It therefore cannot change membership outside a
cohort; a correction that needed to would be a new revision's to define. **No third case exists.**

**Holder changes are not membership changes (1.19).** Three cases,
each normative:

- **A listed card that changes holder and stays eligible** — an ownership event, a Recipe give-back,
  a card issued again — rides along (step 3): it stays listed, its leaf opens to its current holder's
  id, its attribution and the statistics follow its current holder, and it counts towards neither
  floor. Counting it would let holder changes on cards that never leave the listing pad a cohort, and
  release one customer's pack as its own visible change while three accounts appeared to vote
  (§13.24's L10).
- **A card awaiting its removal cohort that becomes eligible again** before the cohort is released —
  restored, or issued again — is no longer a true removal: its removal is cancelled, it rides along,
  it never becomes an addition, and it counts towards neither floor (§13.24's L08, entry 13).
- **A card whose removal was released** has left the listing; if it becomes eligible again it is a
  true addition, but a re-entry: it waits until a cohort of fresh cards is released and enters with
  it, and its account votes for nothing (§13.24's L08, entry 20; L11).

Its new `card_issuance`, if any, is written as every issuance is (§6.2d). Platform ownership changes
at once and apart from all of this: the listing is a publication, not the ledger.

**The statistics describe the public attribution.** A format-5 whole-ledger entry's `tierStats` are
§6.2a's and §6.2b's lines, computed over the listing **as attributed** (step 8): `cards` counts the
tier's listed cards; `distinctHolders` and `topHolderCards` count the accounts the tier's listed cards
are attributed to, and how many the largest has; `companyCards` counts the tier's listed cards
attributed to disclosed accounts. **A true removal still waiting is counted under the account it was
attributed to until its cohort is released** — its vacancy value in the leaf notwithstanding — and
leaves the counts in the same entry it leaves the listing; **a true addition still waiting counts
nowhere** until it is admitted. So no statistic moves on a membership change the rule has not
released (§13.24's L08: entries 11 and 17). A card that rides along is counted under its current
holder, so a holder change among listed cards may move a line, as it always could at format 3; it is
not a membership change and releases nothing. **The order is fixed**: the cohorts decide which
identities are public; the statistics are computed over that public listing as attributed; §6.2b's
small-cell coarsening (k = 3) then applies to the result. Coarsening alone does not suffice — a tier
published exact one day and coarse the next is a difference anyone can take — and statistics computed
from authoritative holdings would publish, in aggregate, the very membership changes the cohorts
withhold.

**The floor is three, and it is the format's.** Like §6.2b's k, it is fixed by entry format 5:
changing it is a new format, never a setting, and no publisher configuration lowers it, raises it or
switches it off. The publisher MUST NOT publish a true addition or removal — in the listing or in a
statistic — outside the rule: not a cohort below the floor, not part of one, not a cohort padded by
accounts whose cards do not move, and not a qualifying cohort held back to a later entry. The rule
decides at each entry, and two honest implementations given the same holdings and the same previous
listing write the same listing and the same statistics. **There is no bound on the lag**: while fewer
than three accounts count, the pending changes wait, however long that is.

**Why these accounts count, and not others.** A disclosed account's holdings are derivable by
anyone from the leaf set and the disclosed ids (§6.2b), so a cohort made of it hides nothing. A
Recipe output or a welcome card is one card issued from no pack, often of an edition that names its
path; a cohort that holds one pack beside such cards is one pack, to anyone who can tell them apart.
They ride along — they enter and leave with the cohort they are in — and do not make one. An
account whose cards do not move makes no cohort either, whatever its holder changes; and an account
whose only addition is a re-entry makes no addition cohort, because anyone can subtract it. **Removals
are not judged by freshness**: every card that leaves was listed, and their privacy is in the
departures of several accounts mixing, not in any card being unknown.

**What a reader can conclude, and what not.**

| Observed in a format-5 listing | Shows | Does NOT show |
|---|---|---|
| a leaf whose commitment reproduces from your `verificationId` (§4) | your account held that card when the entry was written | anything about any other leaf |
| a leaf whose commitment does not reproduce from your id | nothing | that another account holds the card, that any does, or that yours does not — it may be vacant, awaiting its removal cohort, or a holding the publisher does not stand behind |
| a card in the listing | the publisher lists it: it entered in an addition cohort, and has not left in a removal cohort | that anyone holds it now |
| a tier line | the listing as attributed, coarsened (§6.2b) | today's holdings: no withheld addition or removal moves it |
| a card not in the listing | nothing about whether it is held | that it is not held — it may be awaiting its addition cohort |
| a card entering or leaving between two listings | it was in a cohort the publisher released then | when it was issued, or when it left its holder; which other cards came from its pack |
| `leafCount` | the listing's size | live supply (§6.1) |

**What a verifier does.** A format-5 `daily_root` or `correction` is checked as every whole-ledger
entry is: §0.5, §6.2's coherence, §6.2a's and §6.2b's statistics rules, `drawOpenSeq` present and
`0` (§6.2e), and §6.3 under the v5 preimage; its leaf set at leaf format 5 by §7, a member named
`issuedAt` on any leaf refused as malformed (§7.2); and proofs against it by §8. **A verifier MUST
NOT present the listing as current ownership**, or a card's absence from it as non-ownership, and
MUST state that it may lag (§11's limit 16). It SHOULD report a whole-ledger entry at an earlier
format written after a format-5 one as a publisher obligation (below) — the arithmetic holds, so it is
not integrity. **Nothing published lets a verifier check the rule**: not `H`, not `P`'s accounts, not
which changes were pending, not which accounts qualified, not that a cohort was released neither
early nor late, not that the statistics were computed over the attribution, and not that a vacancy
value is random. A reader holding every earlier listing can tell which entering cards were re-entries,
but not whose they are or whether three fresh accounts voted: a VERIFIED run says nothing about the
cohorts. Those are publisher obligations, like
the coarsening (§6.2b) and the nonce (§6.2m), and a verifier MUST NOT claim to have checked them.

**What the listing hides, and what it does not.** A stranger with every listing sees cards enter
in groups that span at least three customer accounts, with no instant, and leave the same way; so
which of a group's cards share a pack is not in the listing, and neither is any card's issuance
instant. **It does not hide**: that a card is listed — every listed card's identity and content
hashes are public, which is the card-level provenance the format keeps; the size of each cohort; the
`card_issuance` entries themselves, each public and whole from the moment it is written, which still
show, through consecutive entries and their `publishedAt`, how many cards one issuance wrote and when
(§6.2m, §11's limit 6) — though not which cards, while their documents are sealed. **Three accounts
is a floor, not anonymity.** It removes the direct channel — one customer's pack published as its own
delta, on its own day — and nothing stronger: members of a cohort can subtract their own cards from
it, two cooperating accounts, or one party controlling several, isolate a third's, and a small cohort
is a small crowd. The publisher's own rule asks that pack membership not be made reconstructible incidentally,
not for unlinkability against every party, and this format gives
neither more nor less. **A holder may always share their own evidence** — their issuance documents, or a statement
that a listed card is theirs — and what they share is theirs to disclose (§9.2).

**Entries before format 5 are what they were.** A whole-ledger entry at format 1, 2 or 3 committed
the live ledger with each card's `issuedAt`, and every leaf set published for one stays published and
unchanged (§9.2; §11's limit 6). The first format-5 whole-ledger entry starts from the newest earlier
whole-ledger listing at any format (step 2), so the cards that format already published ride along
and are not re-admitted, and a card it never listed is a true addition from then on. **Once the
publisher has written a whole-ledger entry at format 5, it MUST NOT write one at
an earlier format**: a format-3 `daily_root` commits the live ledger, instants and all, which is what
the listing withholds.

### 6.2o `draw_reschedule` (entry format 4) (1.20)

**One entry per replaced round.** A `draw_reschedule` commits that the drand round a committed
promotion was to be drawn on — the round its snapshot committed (§6.2i), or the round an earlier
reschedule named — is **superseded**, and names the later round the promotion is drawn on instead.
It names the promotion's snapshot, which no reschedule changes, the round superseded and the new
round, and it follows the promotion's open as a close, a snapshot and a void do. *(Informative,
read from the publisher's source: the publisher
writes a `draw_reschedule` in the one database transaction that records the round's disposition as
`superseded` and moves the promotion to the new round, and its database refuses the move, the
disposition and the entry each without the others. It supersedes a round only **at or after that
round's qualification deadline** — the round's scheduled instant less a margin its database holds
as policy, 300 seconds when measured — and only when **no attestation of the round was committed
before it**: a round attested in time is drawn, never replaced. It supersedes only the promotion's
current round, once, and never the round of a promotion drawn, voided or whose snapshot froze no
entry. **Its database, not its operator, chooses the new round**: the first Quicknet round at least a
lead its database holds as policy — 3,600 seconds when measured — past its own clock, and the
reschedule commits only while that round's own qualification deadline is still ahead of the clock.
There is no cap on how many times a promotion's round is replaced, no cancellation and no terminal
state: a promotion whose rounds keep passing unattested stays committed, its reschedules on the
record. The snapshot's members, hash, count and commitment instant are
untouched by any number of reschedules. Every one of these is an assurance about the publisher's
database, not something the format can show — §11's limit 14 — and the margin and the lead are
published nowhere.)*

**The entry.** At `formatVersion` 4 with `entryType` `"draw_reschedule"`, every member of §6.1 is
present — `drawOpenSeq` included — and a verifier MUST refuse as **malformed** an entry where any of
these does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` — a reschedule commits no leaves and no set |
| `merkleRoot` | 32 bytes, bare hex: `SHA256(D)`, the digest of the commitment document `D` (below) |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex *(the publisher draws 32, fresh, per entry)* |
| `drawOpenSeq` | **present**, an integer `1 ≤ drawOpenSeq < seq`: the `seq` of the open whose promotion's round is replaced |

These are §6.2k's rules, with `entryType` `"draw_reschedule"`, and §6.3 hashes it under the same
format-4 layout as every other type, with byte **7**: with a 32-byte salt, 168 bytes, a void's but
for that byte. *(Measured: the publisher's database refuses a reschedule at a format other than 4,
with a non-zero `leafCount`, either statistics list non-empty, a Rules hash, or no document; and its
writer builds the preimage in SQL from exactly §6.3's segments, `07` for the type.)* **At format 5
the type is registered and not implemented** (§6.2c): an unsupported type, capability — the
publisher writes it at format 4 only. Whether the `seq` it names is a `draw_open`, and what else
that open has, are questions about the chain, and §6.4's fourth pass asks them.

**The commitment document, `documentVersion` 1.** `D` is the SCJ serialization (§1) of a JSON
object with exactly these five members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"draw_reschedule"` |
| `documentVersion` | integer | `1` |
| `drandRound` | integer, `1 ≤ n ≤ 2^53−1` | the drand Quicknet round the promotion is drawn on from this entry: the **new** round |
| `snapshotSeq` | integer, `1 ≤ n ≤ 2^53−1` | the `seq` of the promotion's `draw_snapshot` — the same on every reschedule of one promotion |
| `supersededRound` | integer, `1 ≤ n ≤ 2^53−1` | the round replaced: the round in force before this entry (below) |

So `D` is one line of UTF-8 with no whitespace, no BOM and no trailing newline, members in the order
SCJ's sort gives them:

```
{"commitment":"draw_reschedule","documentVersion":1,"drandRound":<int>,"snapshotSeq":<int>,"supersededRound":<int>}
```

The three integers are §6.2i's rule for a round exactly: a JSON integer, and an absent member, a
string, a boolean, `null`, `0`, a negative, `2^53` or more, or an integral value spelled as a float
(`33478517.0`, `3.3478517e7`) is **malformed** at step 5, refused and never coerced. A member not in
the table, at any depth, is malformed; so are bytes that are not the SCJ serialization of what they
parse to. *(Measured: the publisher's document builder refuses each integer outside the range, its
database writes the same bytes with `format('%s')` of three `bigint`s, and its check on INSERT
requires the stored bytes to be exactly that string.)* The round's chain is §6.2i's — Quicknet,
chain hash `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` — and a reschedule onto another chain needs a new `documentVersion`.

**Bound by §6.2f's order of questions**, step 3 requiring `commitment` to be `"draw_reschedule"` —
so a void's, a snapshot's or any other type's document committed in a reschedule's slot is
malformed, whatever it says — and its **step 6** asking two things of the document against its own
entry: `E.drawOpenSeq < snapshotSeq < E.seq`, the void's rule; and **`supersededRound < drandRound`**
— a reschedule moves a promotion to a later round, never to the same or an earlier one, whose value
may already be public. *(Measured: the publisher's builder throws on either, and its database's
disposition row holds the successor strictly above the round superseded.)*

**What it means.** The publisher committed, at this `seq`, that the promotion the open at
`drawOpenSeq` began, whose frozen set is the snapshot at `snapshotSeq`, is no longer drawn on round
`supersededRound` and is drawn on round `drandRound` instead; and it cannot restate any of them
without the change showing. **What it does not commit:** that round `supersededRound` truly had no
qualifying attestation by its deadline; what that deadline was; when the decision was made; who made
it or why; anything about an entrant; and that the new round was chosen by anyone in particular.

**The round in force.** For a promotion, at a position in the chain: its snapshot's `drandRound`,
when no reschedule of its open precedes that position; otherwise the `drandRound` of the last
reschedule of its open before it. So the first reschedule supersedes the snapshot's round, and each
later one the round the one before it named — **a chain of rounds, each strictly later than the
last**, from the snapshot to the round in force. Any later evidence of the draw's result is about the
round in force at the end of the chain (§6.2i). **No artifact this document defines publishes a
draw's result**, so nothing here checks that one used it; the revision that defines one MUST bind it
to the round in force, and a result on any superseded round is not this draw's result. *(1.24:
§6.2v's ranking is so bound — computed on the round in force and on no other, and only where the
run establishes it by the rule that follows. The publisher still publishes no result.)* **A
verifier reports a promotion's round in force only when its run establishes it**: the run's
verdict is VERIFIED — every element read and its hash reproduced, the run contiguous and linked,
and no integrity, capability or availability finding — and every reschedule of the open held C15.
Otherwise it says the round in force is not reported, and why, and never reports the round in
force of the part of the run it could read: an element it could not read, a gap or a refused link
may itself be a later reschedule of the open, and a run that fails shows nothing about which round
its promotion names last. **Since 1.24 the same rule is asked of a promotion with no reschedule**,
whose round in force is its snapshot's `drandRound`, before anything is ranked on it (§6.2v's
question 1); and for this rule a finding of C18 or C19 — about a beacon record, a rank statement or
an inclusion query the operator supplied — is not a finding of the run (§6.2v), and since 1.34 neither
is one of C20, about the pull rates document (§9.9).

**The reschedule's references — C15.** A bound document makes three claims about other entries —
that `snapshotSeq` is this promotion's snapshot, that the snapshot froze at least one entry, and that
`supersededRound` is the round in force before it — and one about the publisher's own clock. A
verifier MUST check each, for every supported `draw_reschedule` `Q` whose document `D` C11 bound, in
this order, and report every one that could not run as not run, never as held:

1. **The publisher's clock.** `Q.publishedAt` MUST be before the **new** round's scheduled instant,
   in milliseconds: `Q.publishedAt < 1000 × (1692803367 + 3 × (D.drandRound − 1))`. Equality fails.
   A reschedule that breaks it states, on the publisher's own clock, that it named a round whose
   randomness could already be known — an outcome-aware choice, which the type exists to rule out —
   and it is **integrity**. **A reschedule that keeps it shows that the publisher's clock and the
   round agree, and nothing more**, exactly as C13's first step (§6.2k); only an external
   attestation of this entry made before the new round can show more (§10.3.7). **Nothing is
   compared with the superseded round's instant**: the reschedule is due at or after that round's
   deadline, which is the round's instant less a margin nothing publishes, so no instant of a
   reschedule — before, at or long after the superseded round — is a finding.
2. **The snapshot named.** `S`, the element of the run whose readable `seq` is `D.snapshotSeq` —
   C13's step 2 exactly: none is **availability**; malformed or unsupported is **not run**, listed;
   a supported entry that is not a `draw_snapshot` is **integrity**; a supported `draw_snapshot`
   whose `drawOpenSeq` is not `Q.drawOpenSeq` is **integrity** — not asked, and listed, when §6.4's
   fourth pass has already refused `Q`'s `drawOpenSeq`.
3. **The frozen set is not empty.** Asked when `S` is a supported `draw_snapshot` step 2 did not
   refuse, of C11's outcome for `S`'s document: bound — its `entryCount` MUST NOT be `0`, and a
   reschedule of a promotion whose snapshot froze no entry is **integrity**: nothing is drawn, so
   nothing is rescheduled, and a missing attestation of such a draw is no technical outage. Not obtained —
   **availability**; a `documentVersion` not implemented —
   **capability**; failed — not compared, C11's finding counts.
4. **The round superseded.** The **predecessor** `P` is the last supported `draw_reschedule` of
   `Q`'s open — `drawOpenSeq` equal to `Q`'s — strictly between `S` and `Q` in the run, or `S` when
   there is none. *(Asked when `S` is the supported snapshot step 2 did not refuse; otherwise not
   run, as step 3.)* **When an element strictly between `P` and `Q` is malformed or unsupported, or
   the run between them is not contiguous, the predecessor cannot be known** — that element, or one
   in the gap, may be a reschedule of this open — and the comparison is **not run**, listed:
   capability for an unsupported element, and otherwise another finding counts (the element's
   refusal, or pass 2's gap). Otherwise C11's outcome for `P`'s document decides: bound — its
   `drandRound` MUST equal `D.supersededRound`, and a different value is **integrity**: the
   reschedule supersedes a round that was not the round in force — a round superseded twice, a
   superseded round revived, or a round the promotion never named. Not obtained — **availability**;
   a `documentVersion` not implemented — **capability**; failed — not compared, C11's finding
   counts.

C15's outcome for `Q` is **failed** when any step found integrity; otherwise **incomplete** when any
step could not run for capability, or because another finding is the one that counts; otherwise
**unavailable** when any could not run for availability; otherwise **held**. **And it has no outcome
until C11 has one:** when `Q`'s own document did not bind, nothing it says is about the record and
none of the four is asked — unavailable when the document was not obtained, incomplete (capability)
when its `documentVersion` is one this verifier does not implement, and incomplete with C11's
integrity finding the one that counts when it failed.

*Why these four, and why here.* Each compares one member of a bound document with something the
document does not carry, so none belongs to §6.2f's binding, and each needs a document, so none
belongs to §6.4. The publisher's database makes all four true of every reschedule it writes — the
successor's deadline is ahead of its clock when it commits, so its instant is too; the snapshot is
the promotion's, and non-empty; and the round superseded is the promotion's current round — so an
honest log passes each, and a reschedule that fails one is a record the publisher's own rules could
not have written. *(Read from the publisher's source: its own chain check in code asks §6.4's
questions of a reschedule and none of C15's; its database asks each on INSERT.)*

**Duplicates, contradictions and what a later record can show.** One defect, one finding, at the
entry that makes it:

| A later record | What it contradicts | Found |
|---|---|---|
| a second reschedule naming the same `supersededRound` — the same document again, or another new round | the first: a round is superseded once | **integrity**, C15 step 4, at the second — its predecessor is the first, whose `drandRound` is not that round |
| a reschedule superseding any round but the one in force — an earlier, a later or an unrelated one | the chain of rounds | **integrity**, C15 step 4 |
| a `draw_void` of the open after any of its reschedules | every reschedule: a void is never written once a round is superseded | **integrity**, §6.4, at the void |
| a reschedule after the open's `draw_void` | the void, which is terminal | **integrity**, §6.4, at the reschedule |
| a second `draw_snapshot` of the open | the frozen set every reschedule names | **integrity**, §6.4, as ever |
| an external attestation of the superseded round's naming entry made before that round (§10.3.7) | **nothing** | **no finding of any class**: a round is attested when the publisher's draw verifier records a qualifying token before the deadline, which is the publisher's act and the publisher's margin; a timely anchor shows it was possible, never that it happened, and a verifier MUST NOT report it as a contradiction |
| any number of reschedules of one open | **nothing** | **no finding**: there is no cap, cancellation or terminal state, and a verifier MUST NOT count reschedules towards one, or read a long chain as abandonment |
| a result of the draw on a superseded round | the reschedule | not publishable today: no artifact here carries a result (§6.2i) |

**What a verifier can establish, and what it cannot.** Four propositions, and a reader asks them in
this order:

1. **A correctly encoded and chained reschedule** — established by C1, C2 and C11: its hash
   reproduces under the v4 preimage with byte 7, it links and orders, and its document is the
   committed one and well formed.
2. **A reschedule consistent with every committed fact a reader can see** — established by C15 and
   §6.4's fourth pass, when every check ran: it names its promotion's snapshot, which froze at least
   one entry; it supersedes the round in force and no other, for a later one; no void stands beside
   it; and the publisher's clock puts it before its new round.
3. **That the round superseded truly had no qualifying attestation by its deadline** — **not
   established, by anything here.** The deadline is the round's instant less a margin the publisher
   does not publish; the attestation that would have qualified the round is a disposition in the
   publisher's database, and a token it records is not published as one. A verifier MUST NOT report
   a held C15, or a reproducing hash, as showing it.
4. **That the decision to supersede it was made without knowing its outcome** — **not established.**
   What the type commits is that the new round was named before its own instant by the publisher's
   clock (C15 step 1), and, where a confirmed RFC 3161 anchor of the reschedule shows it (§10.3.7),
   before that round by an external clock. Neither says anything about the superseded round's
   value: the publisher's database refuses an attestation after the deadline, so once the deadline
   passes the round can no longer be drawn whatever its value — and that refusal is the publisher's
   assurance, not a published fact. A verifier MUST NOT report the anchor, or C15, as showing
   outcome independence.

**The lifecycle the chain holds** (§6.4's fourth pass): the open at `drawOpenSeq` is a `draw_open`
earlier in the chain; its first reschedule follows its snapshot; it has any number of reschedules;
and it has no `draw_void` beside a reschedule, in either order. Nothing about the instants is checked
there — C15's first step is the only comparison with a round, and it is the publisher's clock.

### 6.2p The capped supply: tags and commitments (entry format 6) (1.23)

**Why it exists.** Through 1.22 a capped edition's cap could not be checked by anyone outside (§11's
limit 3 as 1.22 had it). The cap sits inside a hash no published artifact
opens, nothing holds every card of one edition to that hash, and nothing in the log stops one serial
from being issued twice at once: §3.5 refuses two leaves of one serial in one leaf set, and two
`card_issuance` entries are two leaf sets. Since 1.17 a second issuance of a serial is also lawful
(§3.1), so *"issued once"* is not the rule to enforce. The rule is: **a numbered card has at most one
issuance that has not been superseded.** Entry format 6 makes that rule arithmetic, for whoever holds
the card's own evidence, without publishing which entry is which card, or how many numbered cards
any pack held — a pack's contents stay its holder's, and the contents of a pack nobody was shown
stay nobody's (§6.2m, §6.2n).

**Three words.**

- A **slot** is one numbered card of a capped edition: one `(editionId, serialNo)` with
  `1 ≤ serialNo ≤ editionCap`. An edition whose cap is *C* has exactly *C* slots, serials 1 to *C*,
  and a roster (§6.2q) commits every slot of every edition it names in one entry, before any card of
  those editions is committed anywhere. **Which card an edition is, the roster says too**: its row
  names the card by its series and its card code, and a card has one row, under one `editionId`, in
  the whole run (§6.2q, §6.2t) — so a card has one set of slots, whatever bytes describe it.
- A **generation** of a slot is one issuance the slot may have: generation 1 is committed by the
  roster, and generation *g*+1 by the `card_supersession` that supersedes generation *g* (§6.2r). For a
  card of a rostered edition a generation is §3.1's issuance episode seen from the supply side: each
  `card_issuance` of the slot is the issuance of exactly one generation, and no generation has two.
  **Generations are not limited in number**: nothing in this format sets a last one.
- For each generation the publisher draws **two values of 32 bytes each**: the generation's **opening
  secret** and its **closing tag**.

**The derived values, every byte.**

```
openingTag        = SHA256( utf8("scorch:supply:open-tag:v1")    || openingSecret )   // 25 + 32 = 57 bytes
openingCommitment = SHA256( utf8("scorch:supply:open-commit:v1") || openingSecret )   // 28 + 32 = 60 bytes

generationCommitment(editionId, serialNo, g, openingCommitment, closingTag) = SHA256(
      utf8("scorch:supply:generation:v1")    // 27 bytes, ASCII, NO length prefix, not NUL-terminated
   || lp(utf8(editionId))                    // u32(36) || the 36 ASCII characters
   || u64(serialNo)
   || u64(g)                                 // the generation, counted from 1
   || openingCommitment                      // 32 RAW bytes, no length prefix
   || closingTag                             // 32 RAW bytes, no length prefix
)                                            // 27 + 40 + 8 + 8 + 32 + 32 = 147 bytes
```

- `openingSecret`, `openingCommitment` and `closingTag` are **exactly 32 bytes** wherever they enter
  one of these, decoded from their hex first (§0.1): never the 64 characters, never prefixed (§2.1),
  and a value of any other length has no encoding here.
- The three tags are ASCII, written with no length prefix, as §4's and §6.3's are. No two of them
  are equal, none is a prefix of another, and the three preimages have three different lengths.
- `editionId` is a canonical lowercase UUID and `serialNo` an integer `1 ≤ n ≤ 2^53−1`, as in the
  leaf (§3.1); `g` is an integer `1 ≤ g ≤ 2^53−1`.

**Who holds which value, and where it is published.**

| Value | Held, unpublished, by | Published |
|---|---|---|
| a generation's **opening secret** | the publisher; the holder of that generation's card, in their supply evidence (§6.2s) | nowhere, ever |
| its **opening tag** | — | as the `supplyTag` of that generation's `card_issuance` (§6.2d), from the moment it is written |
| its **opening commitment** | the publisher; that holder, who derives it; and the holder of every **later** generation of the slot, in their evidence | nowhere |
| its **closing tag** | the publisher and that holder | as the `supplyTag` of the `card_supersession` that supersedes the generation (§6.2r) — a carrier's companion, which to anyone without the tag is one more companion — and nowhere before |
| its **generation commitment** | generation 1's: the publisher, and inside the roster's slot tree (§6.2q) | generation *g*+1's: as the `merkleRoot` of the `card_supersession` that supersedes generation *g* |
| a **cover**'s two values (§6.2r) | nobody: the publisher draws them and has no use for them again | as the `supplyTag` and the `merkleRoot` of a companion that supersedes nothing |

**Why two hashes of one secret.** The opening tag is public from the moment a card is issued. The
opening commitment is what the holder of a *later* generation must show to open an *earlier*
generation's commitment (§6.2s). Were they one value, every later holder's evidence would name the
entry that issued the card before — which is another customer's pack, by position. Under two domains
the holder of a generation derives both from the one secret they were given, and nobody without that
secret can tell which opening tag goes with which opening commitment.

**Why the closing tag is not derived.** It is committed inside its generation's commitment and
published once, as itself. Its holder needs the value, to recognise the entry that supersedes their
card; nothing would be gained by a secret behind it that nobody is ever shown.

**Why the slot and the generation number are inside the commitment.** A generation commitment says
which slot it is a generation of and which generation it is, so one committed for a slot cannot be
offered as another slot's, and a chain that leaves a generation out does not recompute (§13.28's X16).

**What the arithmetic gives — the supply invariant.** Take one complete supply scan (§6.2t) over a run
through some head, and one slot named by a roster in it. Then, if SHA-256 is collision-resistant:

1. **Generation 1 has one commitment.** The slot's index in the roster's slot tree is fixed by the
   roster's own edition table (§6.2q), and for a fixed index and a fixed tree size §5.3 accepts at
   most one leaf under one root — the walk it makes is one fixed sequence of hashes, so two leaves
   that both reach the root collide somewhere along it.
2. **A commitment has one opening.** The encoding above is injective — every field is of fixed width
   or length-prefixed — so a generation commitment fixes its opening commitment and its closing tag,
   and the opening commitment fixes the opening secret, and with it the opening tag.
3. **A generation has at most one supersession, and so at most one successor.** The scan found no
   `supplyTag` on two entries, so at most one `card_supersession` carries the generation's closing
   tag, and its `merkleRoot` is the one commitment of the next generation. By induction every
   generation of the slot that the run commits has one opening tag.
4. **A generation has at most one issuance.** For the same reason at most one `card_issuance` carries
   that opening tag, and the entry's hash binds the tag to one leaf, which names one card.
5. **At most one issuance of the slot is not superseded.** Evidence for generation *g*+1 is refused
   unless the supersession of generation *g* is in the run before that issuance (§6.2s's question 4),
   and an issuance is refused if its own generation was superseded before it. So of two valid
   issuances of one slot, the earlier generation's has been superseded.
6. **So a card whose cap is *C* has at most *C* issuances that read *not superseded* against that
   run**, one per slot, because a card is held to a slot only if its serial is in `1..C` and its
   content hashes are the roster's (§6.2s's question 7), an edition is in one roster, its metadata
   object is under no other `editionId`, **and the card its row names — its `seriesSlug` and its
   `cardCode` — is under no other `editionId` either** (§6.2t's rule 2). *(The last clause is what
   makes this a statement about a card and not about an `editionId`. Without it two metadata objects
   for one card — one with an empty `flavorText` more — are two hashes, two editions and two caps,
   with every other rule kept: §13.28's X20d.)*

**None of the six steps reads a companion's position or tells a cover from a supersession.** A cover
(§6.2r) is one more `card_supersession` whose `supplyTag` step 3's scan holds to one entry like any
other, and which no evidence names. So where and when a supersession is written is free of the
invariant — it must only stand before the issuance of the generation it commits (step 5) — and
§6.2r uses that freedom for one purpose: that the writing of it tells nobody anything.

**That is a statement about evidence that verifies, and about one run.** It does not say every card
the publisher issued has such evidence, that the run is the only log or the whole log (§6.2u), or that
any card is held by anyone (§11's limit 18).

**The publisher's obligations, none of which anything published lets a verifier check** (§11's limit
18):

- **Random.** An opening secret and a closing tag are each 32 bytes from a cryptographically secure
  generator, drawn when their generation is committed, and derived from nothing: not from each other,
  not from the edition, the serial or the generation number, not from a seed shared with any other
  slot or generation, and not from any identifier of a pack, order, manifest, unit or account. A
  secret anyone can derive lets them link cards this format exists to keep apart.
- **Fresh.** One pair per generation, never used again, as a secret, a tag or anything else. *(What
  a breach looks like, since nothing shows one: a closing tag committed in two generations is on one
  entry when it is published, so no scan finds it, and that one supersession reads as the
  supersession of both — two holders superseded by an entry that commits a successor for one.)*
- **Roster first, and once.** An edition's roster is written before any card of the edition is
  committed in any entry, an edition is named by one roster of the log only, and a metadata object
  — **and a card: one `seriesSlug` and `cardCode`** — is rostered under one `editionId` only
  (§6.2q, §6.2t).
- **A row says what its metadata object says.** The `seriesSlug`, the `cardCode` and the
  `editionCap` a roster row states are those of the version-2 metadata object its
  `metadataContentHash` commits (§2.2, §6.2q). *(A stranger cannot open that hash, so cannot check
  this. A holder given the object can, and §6.2s makes the difference a conflict.)*
- **Every card of a rostered edition is issued at entry format 6**, as the issuance of its slot's
  newest generation, with that generation's opening tag (§6.2d).
- **Once a roster is written, every card is issued at entry format 6, and one with no slot carries a
  cover tag.** From the first `supply_roster` of the log on, the publisher MUST NOT write a
  `card_issuance` at an earlier format, whatever the card: an open edition's card issued at format 5
  beside a numbered one at format 6 would publish, by its format alone, exactly what the cover tag
  hides. A card with no slot is issued at format 6 with 32 random bytes as its `supplyTag`, drawn as
  a secret is and opened by nothing (§6.2d). *(A `card_issuance` at an earlier format written after a
  roster is visible to anyone. §6.2t says what a verifier reports for it.)*
- **A supersession is written as a carrier's companion, and never as an event of its own** (§6.2r).
  Every carrier is written with all of its companions — one after an issuance, twelve after a
  whole-ledger entry — covers where nothing is waiting, each by the one rule §6.2r gives every
  companion; a supersession waits for a carrier that would have been written anyway, oldest first,
  and stands at a place drawn at random among the companions its transaction writes — a whole-ledger
  entry's twelve, or a pack's one per card — never first in queue order; the publisher MUST NOT
  write a carrier because one is waiting; and **a unit is not offered to
  be issued again until its supersession is in the log**, so that a supersession is never written
  with the issuance that takes its unit. *(The positions, and each companion's `publishedAt`, salt
  length and members, are §6.2t's rule 5, which anyone can check. That a carrier was not written
  for the sake of a supersession, that a cover and a salt are random, and where among a
  transaction's companions the real ones stand, nobody can.)*
- **A carrier schedule, kept whether or not anyone buys anything** (§6.2r). From its first roster on,
  the publisher writes a `daily_root` at every instant of a schedule it fixed before that roster — at
  most 24 hours apart, and blind to whether anything waits — and never makes up an instant it
  missed. It is what bounds a released unit's wait when nothing is issued.
- **Kept, kept back, and given to the holder.** The publisher keeps every committed generation's two
  values for as long as the slot exists, publishes the opening secret nowhere, and gives a card's
  supply evidence to its holder with the card's leaf (§6.2s, §9.2). **A committed generation whose
  opening secret is lost can never be issued, and nothing in this format commits it again**: a second
  commitment for one generation is the repeat §6.2t refuses.

**What a reader learns, and what not.**

| Who | Learns | Does NOT learn |
|---|---|---|
| **a stranger**, from the walk and the roster | which cards are rostered — each one's series, card code, cap and content hashes — and how many slots there are; that cards were issued, when, and how many in a row (§11's limit 6, as at format 5); that every carrier has a companion; that no `supplyTag` is repeated | which entry is which card, or whether an issuance is a numbered card's at all; **whether any `card_supersession` supersedes anything, and so how many supersessions there have been, when any was written, or how many units any release returned**; which slot a supersession is of, which issuance it supersedes, or which later issuance follows it; any slot's generation; who holds anything; where one of the publisher's transactions begins or ends, beyond what issuances in a row and their moments show; anything of the queue (§6.2r) |
| **the holder of a generation's card** — once their holding ends, a **former holder** who knows their own closing tag | their own slot, generation and entry; and, later, the entry that supersedes their card — the one companion carrying their closing tag — and so that their card's unit had been released by then, and about when: by that companion's moment | which later entry issues the slot again: the supersession commits the next generation, and the next opening tag is not derivable from that commitment; anything about the carrier their supersession stands beside, which is another transaction's; **anything, from the place theirs stands, about the other companions of its transaction** — whether any is real, or how many: the real ones stand at places drawn at random among all of that transaction's companions, a whole-ledger entry's twelve and a pack's one per card alike (§6.2r); anything about any other card, **the cards issued beside theirs included** (§13.28's G04, X18) |
| **the holder of a later generation**, who receives the predecessors in their evidence | the entries that superseded each earlier generation of their slot, and so a time by which each earlier holding had ended | which entries issued the earlier generations: an opening commitment is not an opening tag, and no published value joins them; anything, from the place a predecessor's supersession stands, about the companions beside it (§6.2r); and, not knowing when an earlier generation's unit began to wait, no count of what waited ahead of it (residual limit 9) |
| **a holder who knows about when their unit began to wait** — from when their own holding ended, say | as a former holder; and, from the moments, that every companion of every transaction written after their unit began to wait and before the one carrying theirs was a real supersession waiting ahead of it — a lower bound on how many units were released ahead of theirs, of every pack and customer together, and exact only as far as they know that moment (residual limit 9) | which cards, slots, editions, issuances, packs or accounts those were; any card's pack siblings; how many of them were any one pack's; and, within the transaction that carries theirs, how many others were real |
| **two holders who compare their evidence**, by choice | what each discloses to the other (§6.2n): each one's slot, generation, entry and supersession; whether their two supersessions stand in one transaction's group; and what limit 9 gives either of them alone | the order in which their two waited, when both stand in one group; anything about a card neither holds, or a pack neither bought |
| **whoever a holder hands evidence to** | everything that holder learned from it — theirs to disclose (§6.2n) | anything about a card the evidence is not for |
| **the buyer of a pack that never certified** | nothing: no leaf, no evidence and no tag was ever given to them (§6.2m) | what the pack held; **whether it held a numbered card, and how many**: the supersessions of its units, if it had any, are companions like every other, and the buyer holds no closing tag to find them by (§13.28's G08, G09). *(A buyer who also holds another numbered card, released just after the pack's, is also a holder who knows about when their unit began to wait, above: residual limit 9 says what that can give, which is never which cards.)* |

**What follows from the construction, and what rests on how the publisher publishes — kept apart.**

*From the construction, and checkable by anyone (§6.2t's rule 5):* the number of `card_supersession`
entries in a run, and the position and `publishedAt` of each, are fixed by the run's carriers and by
nothing else — one after each issuance and twelve after each whole-ledger entry, each stamped with its
carrier's `publishedAt` — and every other member of each is fixed by its type, but for a salt whose
length is fixed at 32 bytes (§6.2r's envelope). Each one's two 32-byte values are, for a supersession, a closing tag drawn at random
and a SHA-256 output over inputs nobody outside holds, and for a cover, 64 bytes drawn at random. So
to anyone who holds neither a closing tag nor the evidence that opens a commitment, **a log in which
a pack was unwound and its units released and a log in which nothing was unwound are the same
sequence of entries with different random-looking bytes** (§13.28's G08 and G09 are one such pair) —
on the assumption residual limit 7 states.

*From the publisher's conduct, and checkable by nobody:* that a carrier was not written because a
supersession was waiting, and that the carrier schedule was fixed in advance and kept blind to the
queue; that a unit's supersession was in the log before the unit was offered again, and so is not
beside the issuance that takes it; that a cover's bytes, and every companion's salt, are random; and
that the real supersessions among the companions one transaction writes — a whole-ledger entry's
twelve, or the one after each card a pack's transaction issues — stand at places drawn at random
among them. A publisher that breaks the first publishes, by the moment of an entry it need not have
written, that something was released; one that breaks the last tells each holder who finds their
own closing tag how many real supersessions stand before it.

**What it does not hide — the residual limits, stated so that nobody has to find them.**

1. **Issuance entries are public and consecutive, as at format 5.** That cards were issued, when, and
   how many one transaction wrote is unchanged (§6.2m, §11's limit 6). A tag adds nothing to it: it is
   published with the entry, before the pack's certification, and tests no candidate card — the
   opening secret is in the evidence, which is given with the leaf and not before. A companion adds
   nothing either: a carrier's companions are fixed by the carrier, one or twelve.
2. **A `card_supersession` is not checkable as a supersession, and is not meant to be.** Nothing
   lets a stranger tell a supersession from a cover, so **their number is fixed by the carriers and
   says nothing about supersessions** — not a count, and not a bound worth stating. The cost of
   that, stated plainly: nobody outside can see how often the publisher supersedes. And a companion
   whose `merkleRoot` no secret opens, written under a real closing tag, ends its generation for
   that generation's holder with no successor anyone can ever issue — which that holder cannot tell
   from an honest supersession.
3. **A holder sees their own card superseded, and when.** The closing tag is for that. It tells them
   that their card's unit had been released by that entry, and nothing about where the unit goes
   next. *(A holder who also knows when their unit began to wait learns a little more: limit 9.)*
   **And the listing still shows what it showed**: it (§6.2n) names every listed card, so a
   serial's leaving it and re-entering it is public, in cohorts, as at format 5. Format 6 adds no
   public event to pair with either. **Where few numbered units are issuable, supply narrows what
   follows**: after a serial leaves the listing in a sold-out run, the next numbered issuance is
   likely that unit, to anyone who knows the supply. No format hides what supply itself shows.
4. **Evidence that is handed over discloses all of it, and its closing tag is a token that outlives
   the handing over.** The recipient learns the card's slot, generation and entry — so that it was
   issued at that position, beside whatever else was issued there, though not what those cards are —
   and, for a later generation, when each earlier generation was superseded. **Anyone who has ever
   been shown the evidence can watch for that card's supersession for ever, from the 32-byte closing
   tag alone**, with no further cooperation from the holder.
5. **The listing still names cards, and the roster now names the capped ones** (§6.2n, §6.2q). A
   listed card's `(editionId, serialNo)` is public, as before, and a rostered edition's series and
   card code are public from its roster on — the catalogue's facts, and no pack's. Format 6
   publishes no link between a listed card and any entry.
6. **Two holders of one slot can prove it to each other.** A later generation's evidence carries each
   earlier generation's opening commitment, and an earlier holder can show the secret behind theirs.
   That takes both of them, and tells nobody else.
7. **Every line of this rests on the secrets being random and kept, and on more than collision
   resistance.** The supply invariant above needs SHA-256 to be collision-resistant and nothing else.
   **The hiding does not follow from that**: that an opening tag cannot be paired with an opening
   commitment, that a generation commitment hides what it commits once its closing tag is public,
   **and that a supersession's two values cannot be told from a cover's**, need SHA-256 to be one-way
   on a 256-bit secret and its outputs to be indistinguishable from random bytes and unlinkable
   across prefixes — the assumption a hash is modelled as a random function for. No attack on it is
   known, and this document relies on it and says so. And the secrets themselves: derived from a
   pack's seed they would join a pack's cards for whoever holds the seed, and published early they
   would be a test. Nothing published shows either.
8. **A released unit waits for a carrier, and that is a cost this design has — bounded by the carrier
   schedule, and by nothing a verifier checks.** Waiting supersessions are written oldest first: one
   with each card issued, to anyone, and twelve with each whole-ledger entry, of which the publisher
   writes one at every instant of its carrier schedule, at most 24 hours apart (§6.2r). So with no
   sale at all the `k`-th waiting is written in less than `⌈k/12⌉` periods — less than a day for
   twelve at the daily period — and every card issued meanwhile shortens that by one place; each
   scheduled instant the publisher misses adds a period. **It delays a unit's return to sale and
   nothing else**: no holder's verification waits on it, no credential is added by it, and the
   earlier generation reads *not superseded* until the companion is written — which says nothing of
   the holding (§6.2r). **The bound is the publisher's to keep**: that the schedule was fixed in
   advance and kept is visible in the whole-ledger entries' `publishedAt` and checked by no rule
   here, and a publisher that stops it and issues nothing leaves its released units unissuable for as
   long as it does. Nor does any of it hold until the publisher builds it. *(At 1.23 its
   whole-ledger writer was dispatched by hand. Since then a clock starts it, for one entry a day
   from the first `supply_roster` on; §12 has what the live site shows of it.)*
9. **The queue is first come, first served, and that shows in time to whoever knows when their own
   unit began to wait.** No placement hides it. A transaction takes the oldest waiting first, so it
   leaves no place to a cover while a supersession waits that it could have taken: **every companion
   of every transaction written while a supersession waits, other than the transaction that takes
   it, carries a real supersession that waited ahead of it.** So a former holder who knows the
   moment their unit began to wait, and finds their closing tag later, can count the companions
   written in between and know that at least so many units were released ahead of theirs. In their
   own transaction the count stops: where theirs stands there says nothing (§6.2r), so between none
   and all of the others in that group may be real. What that is, and what it is not:
   - **Recognition and timing are the holder's own.** That their card was superseded, by which
     entry and at about what moment, is limit 3, and is what the closing tag is for.
   - **The bound is a count of units, of every pack and every customer together.** The companions
     name nothing — no card, slot, edition, issuance, pack or account — so it identifies no other
     card, gives no card's pack siblings, and joins no supersession to an issuance.
   - **Its start is approximate.** A unit begins to wait when the publisher decides it may be
     issued again (§6.2r): the publisher's act, not the holder's. A holder who knows when their
     holding ended knows the start only to within the publisher's own delay, and companions written
     before the release they cannot tell from covers, so what they learn is a lower bound. **The
     publisher publishes its queue nowhere and tells no holder** when their unit was released or
     began to wait, where in the queue it stands, or how many wait.
   - **It is not a pack's contents, except to a reader who knows more than the log.** The count
     becomes a statement about one pack only for a reader who knows, from outside the log, that one
     pack's release was the only release in the span — and the publisher, as measured, releases a
     pack's units together (§12). The reader who can come closest is the buyer of a pack that never
     certified who also holds another numbered card, and has both units released close together,
     when few others are released near them. **In Genesis that gives nothing new**: the number of
     numbered cards in a pack is fixed by its product — none, one or three (§12) — so it is what
     the product already tells its buyer, and nothing of which cards. **Where a series' packs hold
     a varying number of numbered cards, that buyer may bound the pack's numbered count from below
     this way**, and never learn which cards. This document does not remove that and does not call
     it nothing: it is the publisher's to weigh before it sells such a series.
   - **Two holders who compare** learn what each learns alone, and whether their supersessions
     stand in one transaction's group — never, when they do, which of them waited first.
   - **A stranger learns none of it**: without a closing tag no companion is anyone's, and the
     companions' number is the carriers'.

### 6.2q `supply_roster` (entry format 6) (1.23)

**One entry per roster.** A `supply_roster` commits, at one position in the chain, the whole numbered
supply of the editions it names: for each edition the card it is — its series and its card code —
its cap and its two content hashes, and one generation-1 commitment for every slot. *(This document defines the type before the publisher writes it, which no
earlier revision did of a type; §6.2c says what that means for its byte.)*

**The entry.** At `formatVersion` 6 with `entryType` `"supply_roster"`, every member of §6.1 is
present, and a verifier MUST refuse as **malformed** an entry where any of these does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` |
| `merkleRoot` | 32 bytes, bare hex: `SHA256(D)`, the digest of the roster document `D` (below) — not a Merkle root |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex |
| `drawOpenSeq` | **present**, and the integer `0` |
| `supplyTag` | **present**, and exactly 64 `0` characters: 32 zero bytes. A roster carries no tag; the member is the format's (§6.3), as `drawOpenSeq` is |

It commits no leaves: §0.3 gives the type no leaf format, and a leaf set or a found proof offered for
it is a document the format cannot carry (§7.3, §8.2).

**The roster document, `documentVersion` 1.** `D` is the SCJ serialization (§1) of a JSON object with
exactly these five members:

| Member | Type | Value |
|---|---|---|
| `commitment` | string | exactly `"supply_roster"` |
| `documentVersion` | integer | `1` |
| `editions` | array | at least one element, each an object of exactly the six members below, **in strictly ascending order of `editionId`**, compared as byte strings (§3.3) — so no edition is named twice |
| `slotCount` | integer, `1 ≤ n ≤ 2^53−1` | the number of slots: **the sum of every `editionCap` in `editions`** |
| `slotRoot` | string | exactly 64 lowercase hex characters, bare (§2.1): the root of the slot tree (below) |

and each element of `editions`, exactly these six:

| Member | Type | Value |
|---|---|---|
| `artworkContentHash` | string | `sha256:` followed by 64 lowercase hex characters — the prefixed spelling, and no other |
| `cardCode` | string | the card's code: **one or more characters, each one of the 37 `A`–`Z`, `0`–`9` and `-`** (U+002D) |
| `editionCap` | integer, `1 ≤ n ≤ 2^53−1` | the edition's cap: it has this many slots, serials `1` to `editionCap` |
| `editionId` | string | a canonical lowercase UUID (§3.1) |
| `metadataContentHash` | string | `sha256:` followed by 64 lowercase hex characters |
| `seriesSlug` | string | the slug of the card's series: **one or more characters, each one of the 37 `a`–`z`, `0`–`9` and `-`** |

So `D` is one line, members in the order SCJ's sort gives them:

```
{"commitment":"supply_roster","documentVersion":1,"editions":[{"artworkContentHash":"sha256:<hex>","cardCode":"<code>","editionCap":<int>,"editionId":"<uuid>","metadataContentHash":"sha256:<hex>","seriesSlug":"<slug>"},…],"slotCount":<int>,"slotRoot":"<hex>"}
```

**The card a row names.** A row's `seriesSlug` and `cardCode`, together, are **the card the edition
is**: the identity the publisher's catalogue keys a card by, and the one its metadata object states
(§2.2's version 2). *(Measured, §12: the publisher's database holds one row per series and card
code, the series' slug is unique and frozen, and both values are inside the bytes
`metadataContentHash` commits.)* Two rows name the same card when both strings are equal, compared
as byte strings and exactly; **the series is part of it**, so one card code in two series is two
cards (§13.28's G10). `editionId` remains this log's name for the edition, and every commitment and
every leaf uses it; what the row adds is which card that name is a name of.

**One spelling, by the alphabet.** Each of the two strings is held to its 37 characters, so a card
has exactly one spelling in a roster: no second case, no space, no character outside ASCII and so
no second Unicode form (§1 rule 9). A row with `cardCode` `vec-e2`, or `seriesSlug` `Vector Series`,
is not another card and not the same card: **the document is malformed** (§13.28's X20h, X20i).
**What the alphabet does not do is judge resemblance**: two strings in it that differ are two cards,
however alike they read — `VEC-O1`, with a letter, and `VEC-01` are two, as they are in the
publisher's own catalogue — and a verifier reports a row's card exactly as the row spells it.
*(This is a rule of roster rows, and narrower than §2.2, which gives a metadata object's `cardCode`
and `seriesSlug` no alphabet and still gives them none. The publisher's card codes are measured to
lie inside it — its database holds each to `^[A-Z]{2,4}-[0-9]{3}(-[A-Z0-9]+)?$`. **Its series slugs
are not measured to**: no constraint of its database gives a slug a shape, the one this revision
read is `genesis`, and a publisher whose slug is outside the alphabet cannot roster that series
under `documentVersion` 1 — which is a refusal, and never a second spelling.)*

**An open edition is in no roster.** One whose metadata states `editionCap` `null` (§2.2) has no cap
and no slots; its cards are issued with cover tags (§6.2p), and no claim of this section reaches them.

**The slot tree, and a slot's index.** Number the slots from 0, edition by edition in the document's
order and serial by serial within an edition:

```
slotIndex(k, n) = editionCap(editions[0]) + … + editionCap(editions[k−1]) + (n − 1)
                  // the slot of serial n, 1 ≤ n ≤ editionCap(editions[k]), of the k-th edition (k from 0)

slotRoot = merkleRoot([ leafHash(G(0)), leafHash(G(1)), …, leafHash(G(slotCount − 1)) ])     // §5.1
```

where `G(i)` is the 32-byte generation commitment (§6.2p) of **generation 1** of slot `i`, and
`leafHash` is §5.1's, taken over those 32 bytes: `SHA256(0x00 || G(i))`. The tree is §5's, unmodified,
and an audit path in it is §5.2's. **The index is computed, never supplied**: a verifier derives it
from the document and the card's `(editionId, serialNo)`, and holds an audit path to that index and to
`slotCount` (§6.2s). That is what makes a slot one slot — a second commitment for one serial would
have to sit at the same index of the same tree (§6.2p's invariant, step 1).

**The slot commitments are not published.** The document carries their root and no list. A holder's
evidence carries the one audit path it needs; a stranger needs none, and a list would add nothing a
path does not show. **Nothing published shows the tree is well made** — that every index holds a
commitment its publisher can open. A slot whose commitment cannot be opened can never have verifying
evidence, which costs the publisher a card and inflates nothing.

**A member name that appears twice anywhere in `D` makes it malformed, at step 3** — before
`documentVersion` is read, because with two `documentVersion` members the version a reader gates on
would be its parser's choice. *(Step 5's comparison with the SCJ serialization would refuse most such
documents anyway; this fixes the one it leaves to the parser.)*

**Binding the document** is §6.2f's order of questions, with `"supply_roster"` in step 3 and the two
tables above in step 5 — strict ascending order and the two alphabets included — and these three as
step 6, the document against itself: **`slotCount` equals the sum of the caps, no two elements of
`editions` state the same `metadataContentHash`, and no two name the same card** — the same
`seriesSlug` and the same `cardCode`. Its outcomes are §6.2f's five. It is served as
§9.6 says. *(A roster names nothing by `seq`, so it has no check against the chain of the kind C13
and C15 make. Its rules across entries are §6.2t's: an edition, a metadata object and a card are
each in one roster, under one `editionId`.)*

**One card, one edition — and one metadata object, one edition.** `editionId` is this log's name
for an edition, and a name is free: nothing stops a publisher from giving one card two. Two
`editionId`s for one card would be one card with two sets of slots, each roster row true and each
cap kept, and twice the cap issued. So:

- **a card is named by one `editionId`**: no two rows state the same `seriesSlug` and `cardCode`
  under different `editionId`s. **This is the rule that protects a cap.** A metadata hash cannot do
  it alone, because one card has as many valid metadata objects as it has spellings of an optional
  member: an object and the same object with `"flavorText":""` are two hashes, both name the same
  card, and both state the same cap (§13.28's X20d — the case an independent review of this
  revision's first draft found, when the rule below was the only one);
- **a metadata object is under one `editionId`**: no two rows state the same `metadataContentHash`
  under different `editionId`s. Kept beside the first, because a stranger cannot open a hash: a row
  may name a card its object does not, and one object under two `editionId`s is then found by its
  hash and by nothing else (X20f).

Within a document both are the document's own rule, above, and across the documents of a run they
are §6.2t's rule 2. ***No rule is made of `artworkContentHash`***: two cards may share artwork — a
parallel and the card it is a parallel of, for one — and whether they do is nothing a slot depends
on (G10). **Nor of any other member of a metadata object**: a name, a rarity or a family in common
does not make two cards one, and a difference in them does not make one card two.

**The card and its cap are stated twice, and a verifier holding the metadata joins them.** A card's
`metadataContentHash` commits an object that states the card's `seriesSlug`, its `cardCode` and its
`editionCap` (§2.2's version 2), and the roster states the hash and those three side by side. The
publisher MUST state, in a roster row, the three values of the object that row's
`metadataContentHash` commits, and MUST roster no edition whose metadata object is not version 2 —
a version-1 object names no card. A verifier that recomputes a metadata object (§2.2, C6) whose hash
**is** a bound roster row's `metadataContentHash` MUST compare it with the row, and report as
**integrity**, the roster's, naming each member that differs:

- a `formatVersion` that is not `2` — the object names no card, and nothing more is compared;
- a `seriesSlug` or a `cardCode` that is not the row's, compared exactly, as byte strings — nothing
  is trimmed, folded or normalised (§2.2), so an object whose `cardCode` is `vec-e2` differs from a
  row whose `cardCode` is `VEC-E2`;
- an `editionCap` that is not the row's — `null` in the object included.

The roster then promises a card, or a supply, that the card's own record does not (§13.28's Y02,
Y04–Y06). An object that does not open the row's hash is **not compared** with it (Y03). **And
where the object was supplied for a card whose supply evidence is being checked, the difference
decides that evidence's outcome** (§6.2s's question 10; X20j). *(This is the only place a stranger's
view and a holder's differ about a row: the first sees that each card is named once, and the second
whether the name is true. A holder who supplies no object has the roster's word for which card
their slot is, and §6.2s makes a verifier say so.)*

**What it means.** The publisher committed, at this `seq`, that each edition named is that card of
that series, has exactly that many numbered cards, under those content hashes, and one
first-generation commitment per card; it cannot restate any of it unseen. **What it does not commit:** that any slot is, was or will be issued;
any holder, pack or price; that the caps are the ones a customer was told; or anything about an
edition it does not name.

### 6.2r `card_supersession` (entry format 6) (1.23)

**One entry per supersession, and a fixed number after every carrier.** A `card_supersession` that
supersedes ends one generation of one slot and commits the next. It names no slot, no card, no entry
and no account: what it publishes is the closing tag of the generation it ends, and the commitment of
the generation that follows. **And the type is written whether or not there is anything to
supersede**: one stands immediately after every card issued, and twelve after every whole-ledger
entry (below), and one that has nothing to supersede is a **cover**, which carries 64 random bytes in
the same two places. Nothing on the entry says which it is.

**The entry.** At `formatVersion` 6 with `entryType` `"card_supersession"`, every member of §6.1 is
present, and a verifier MUST refuse as **malformed** an entry where any of these does not hold:

| Member | Value |
|---|---|
| `leafCount` | exactly `0` |
| `merkleRoot` | 32 bytes, bare hex: **the generation commitment of the slot's next generation** (§6.2p) — not a Merkle root, and not a document's digest. On a cover: 32 random bytes that commit nothing |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex |
| `drawOpenSeq` | **present**, and the integer `0` |
| `supplyTag` | **present**: exactly 64 lowercase hex characters, bare — **the closing tag of the generation this entry supersedes**. On a cover: 32 random bytes that are no generation's closing tag |

**It commits no leaves and no document.** §0.3 gives the type no leaf format, and no committed
document belongs to it: a leaf set, a found proof or a commitment document offered for its `seq` is a
document the format cannot carry — integrity (§6.2f, §7.3, §8.2) — and nothing in it is compared.
Everything a supersession says is on the entry, so the public walk alone carries it (§9.1).

**What supersedes a generation, exactly.** A generation whose closing tag is `c` is **superseded** in a
run when an element of that run **that counts** (§6.2t: supported, and its hash reproduces) whose
`entryType` is `card_supersession` carries `supplyTag` equal to `c`, and it is superseded **from that
element's `seq` on**. Nothing else supersedes it: not the value `c` in any other member of any entry —
a `merkleRoot`, a `salt`, the `supplyTag` of a `card_issuance` (§13.28's X12, X13) — not an element
this verifier refused or cannot read, not one whose hash does not reproduce (X27b), and not a later
issuance of the slot, which is evidence of nothing without its own chain (§6.2s).

**What it means, and what it does not.**

- **It is not a revocation, and no revocation is in this log.** How a holding ends — a reversal, a
  refund, a correction — is the publisher's process and writes nothing here (§6.1). So an issuance
  may have been revoked with no supersession yet written, and reads *not superseded* until one is;
  and a holding restored to the same holder within its episode (§3.1) writes none at all.
- **It is not a release either, and no release is in this log.** The publisher's decision that a
  unit may be issued again writes nothing when it is made: the supersession waits for a carrier
  (below). So an issuance whose unit has been released reads *not superseded* until that carrier
  is written.
- **It is not the next issuance.** It commits a generation that may be issued much later, or never: a
  superseded slot with no later issuance has no issuance standing, and that is not a finding
  (§13.28's G06 supersedes six generations that were never issued).
- **It is not shown lawful.** That the earlier holding had lawfully ended is the publisher's to
  establish and nobody's to check here. What the format gives the earlier holder is that the
  supersession of their card is **visible to them**, in an entry that cannot be removed unseen.

**Where it stands — the companion rule.** Take a run, and the first `supply_roster` in it. A
**carrier** is an element after that roster — at a higher `seq` — that is

- a `card_issuance` at entry format 6, whatever its card, whose **companion** is the **one** element
  after it; or
- a whole-ledger entry: a `daily_root` or a `correction`, at whatever format this document
  implements it, whose **companions** are the **twelve** elements after it.

Then:

1. **Every one of a carrier's companions is a `card_supersession`**, and a carrier has all of them:
   one, or twelve.
2. **Every `card_supersession` is one of a carrier's companions**: it stands within the one or twelve
   elements after a carrier, with nothing but `card_supersession` entries between the two. So none
   stands before the run's first roster, after a `supply_roster`, a draw entry or a `card_issuance`
   below format 6, or after a carrier's companions are all written.

That is the whole rule of position, and §6.2t's rule 5 is a verifier's check of it. A carrier whose
companions the run ends among has the rest beyond the head, and is no finding. *(Why these carriers:
a card's issuance and a whole-ledger entry are each written by one writer in the publisher's system,
for reasons of their own, and neither is written because a unit was released. A draw entry and a
roster are occasional acts of a person, and companions after each would add a rule for no cover.)*

**One and twelve are the format's.** Like §6.2n's floor of three, they are fixed by entry format 6:
no publisher setting changes either, and another number is another format. **One on an issuance**,
because issuances are where cards are sold: a pack writes several, and one each already drains what
waits as fast as cards are issued. **Twelve on a whole-ledger entry**, because that is the carrier
written whether or not anyone buys anything (the carrier schedule, below), and twelve is the card
count of the largest pack the publisher sells (§12): the units of any one pack, were every card in it
numbered, return together on one such entry. With one there, a release of twelve numbered units in
a time with no sale would take twelve scheduled entries.

**A cover.** A companion written while no supersession is waiting for it carries 32 random bytes as
its `supplyTag` and 32 more as its `merkleRoot`, each drawn as a secret is (§6.2p), used once and kept
by nobody. **A cover supersedes nothing, commits nothing and claims nothing** — not that a card exists,
not that one was issued, and not that one was released. Its `supplyTag` is a tag like any other to
§6.2t's rule 3, which holds it to one entry; no evidence names it, and a verifier has no outcome for
one. *(A cover is to a supersession what §6.2d's cover tag is to an opening tag, and exists for the
same reason.)*

**A companion's envelope — one rule, for a supersession and a cover alike.** What a supersession is,
is in its two 32-byte values and nowhere else. Every other member of every companion is fixed by its
carrier and by this table, so that nothing a publisher chooses for one companion can differ from what
it chooses for another:

| Member | Every companion, a supersession or a cover |
|---|---|
| `seq` | its carrier's `seq` plus its place among the carrier's companions: 1, or 1 to 12 |
| `publishedAt` | **exactly its carrier's `publishedAt`**: it is written in its carrier's transaction (below), and takes its moment from the carrier — never from the moment a unit was released, a decision was recorded or a supersession was drawn |
| `salt` | **exactly 32 bytes**, drawn for that companion from a cryptographically secure generator, as a secret is (§6.2p), and used nowhere else: not the carrier's salt, and not derived from a tag, a commitment or anything of a slot. The entry has no holder commitment, so the salt salts nothing; it is fixed so that it says nothing |
| `supplyTag`, `merkleRoot` | a supersession's closing tag and the next generation's commitment, or a cover's 64 random bytes |
| `entryType`, `formatVersion`, `leafCount`, `tierStats`, `correctsSeq`, `correctionReason`, `drawOpenSeq` | `card_supersession`, `6`, and the values of the table above |
| any other member | **none**: a companion carries no member §6.1 does not define at entry format 6 |

A `publishedAt` equal to its carrier's keeps §6.4's order, under which neighbours may share a
millisecond and only strictly backwards is a problem; a companion stamped earlier than its carrier is
§6.4's finding, and its run is not whole. **What anyone can check, §6.2t's rule 5 checks of every
companion of a whole run**: its place, its `publishedAt`, its salt's length and its member set. What
nobody can: that its salt, and a cover's two values, were drawn at random; that the walk serves
every companion alike — member order, spelling and whitespace, which a parser does not see and the
publisher MUST keep the same (§9.1); and where among the companions of one transaction the real
ones stand (below). **A verifier MUST NOT say that it checked any of those.**

**Why a supersession may not be an event of its own.** The publisher returns numbered units to
sale by acts of its own process, and one such act can return every numbered unit of one pack
together — a pack unwound whole, perhaps one that never certified, whose contents nobody was ever
shown (§6.2m). Written when the units are released, the supersessions of that pack are a burst of
`card_supersession` entries **whose number is the number of numbered cards the pack held**, at a
moment its buyer knows. That is the result of a pack that was never revealed, published by this
log, to everyone (§13.28's X32). One supersession written alone is the same disclosure with the
number 1, and none, with the number 0. An earlier draft of this revision told a publisher to write
a supersession *"when the unit is made issuable again, as an event of its own"*; an independent
review found what that publishes, and this rule replaces it. Renaming the entries, shuffling them
or delaying the burst would not: what leaks is that entries exist which would not otherwise.
**Under the companion rule no entry exists that would not otherwise**, and §6.2p says exactly what
follows from that and what does not.

**When a supersession is written — the publisher's obligations.** None is checkable from published
artifacts beyond what rule 5 reads (§11's limit 18):

- **A supersession waits, in one queue, oldest first.** When a unit's holding has ended and the
  publisher has decided the unit may be issued again — two decisions of its own process, neither
  of which writes anything here — the supersession of the unit's newest generation is drawn and
  kept, and **waits**. The publisher keeps every waiting supersession in one queue, in the order in
  which each began to wait. **Every transaction that writes companions takes the oldest that are
  waiting, up to the number of companions it writes**, and covers fill the rest: one for each card
  it issues, twelve for a whole-ledger entry. Nothing else decides which waits and which is written.
  *(Taken carrier by carrier, in the transaction's order, that is the same set: the queue decides
  in which transaction a supersession is written, and nothing else.)*
- **At random places among the companions of one transaction — a whole-ledger entry's twelve, and
  a pack's one per card alike.** The companions one transaction writes are **one group**: a
  whole-ledger entry's twelve; or the companions of every card one transaction issues — for a pack
  written in one transaction, one after each of its cards, the issuances and their companions
  alternating. **The supersessions a transaction takes stand at places among its group drawn
  uniformly at random**: every assignment of them to distinct places in the group equally likely,
  covers in the rest, and drawn independently of the order in which they waited, of when each began
  to wait or was released, of the slot, card, edition or pack each is of, and of which carrier's
  companion each place is. **Not first, and not in queue order**: there, a holder who found their
  own closing tag at the *k*-th place of a group would know that the *k* − 1 places before it were
  real supersessions too, waiting ahead of theirs — at the fifth of twelve, four; and at the third
  companion of a pack's three, two, which in the case §13.28's G08 models is the numbered count of
  a pack nobody was shown (the third independent review's R3-1). Drawn at random, where a real one
  stands says nothing of where any other stands, or of how many there are. **Which supersessions a
  transaction takes is the queue's, and where they stand in it is chance's**: the bound below reads
  only the first, so the placement moves no supersession to a later transaction and costs nothing.
  - **The grouping is the publisher's, and no reader needs it.** The publisher knows which
    entries one transaction wrote, which companions it took from the queue, and the queue; it
    publishes none of these, and this rule asks it to publish nothing more. The walk marks no
    transaction: a reader sees issuances in a row, a companion after each, twelve after a
    whole-ledger entry, and their moments (§6.2p's residual limit 1, §11's limit 6), and from those
    may guess where one pack ends — which it could before this rule. The rule is an obligation on
    the writer, who knows the group, and needs nobody else to.
  - **No arrangement reorders anything that must be ordered.** A supersession a transaction takes
    was waiting before the transaction began, so its unit is not available to be drawn in that
    transaction (*before its unit is offered again*, below), and the generation it commits is
    issued, if ever, in a later transaction — after every place of this one. And two supersessions
    of one slot are never in one group: the later can begin to wait only once the generation
    between them has been issued, which is after the earlier's transaction committed. So whatever
    the arrangement, each slot's chain keeps §6.2s's order — roster, each supersession in turn,
    then the issuance — and no companion of a transaction stands for an issuance of that
    transaction's own; the issuances and their companions are written together or not at all
    (*in the carrier's transaction*, below), the places only say which companion carries which
    values, and §6.2t's rule 5 reads the same positions, moments, salts and members whichever it is.
  - **The publisher's to do, and nobody's to check.** The publisher MUST draw the arrangement
    with a cryptographically secure generator, after the transaction's supersessions are taken
    and from nothing but the size of its group and how many it took. A reader can check each
    companion's count, place, moment, salt length and members (§6.2t's rule 5); **nothing
    published shows that the arrangement was drawn at random, or from what was waiting** —
    SHA-256 does not, the public scan for a repeated tag (§6.2t's rule 3) does not, and no vector
    can, since every arrangement is a lawful outcome of a uniform draw. A publisher that places
    them otherwise, or publishes its own queue, discloses what this rule hides, and nothing a
    verifier reads finds it. This document defines no proof of the publisher's random choices,
    and a verifier MUST NOT report the placement as checked. What it owes the publisher's own
    tests is in §12.
  - **What no placement removes** is stated as §6.2p's residual limit 9: the queue's order is
    visible in time to whoever knows when their own unit began to wait.
- **A carrier is never written for it.** The publisher MUST NOT issue a card, or write a
  whole-ledger entry, because a supersession is waiting, and MUST NOT hold a carrier back for one.
  A carrier written off its own occasion says, by its moment, that something was released.
- **In the carrier's transaction.** A carrier and all its companions are written together or not
  at all, so that no published head ends among them and an interrupted write leaves none of them.
  A supersession that was waiting when a write failed is still waiting, in its place in the queue.
- **Before its unit is offered again.** A unit is not made available to be drawn into any pack, or
  issued by any other path, until its supersession is in the log. So the supersession's `seq` is
  lower than that of any `card_issuance` of the generation it commits — a verifier refuses evidence
  in which it is not (§6.2s) — **and it is never the companion of an issuance of the transaction
  that takes its unit**: its former holder sees it, and written there it would tell that holder
  which pack their former card has just gone into, before that pack's own holder has been shown it.
  *(What that looks like when it is broken: §13.28's X14, where the companion rule is kept and the
  new holder's evidence does not verify, for ever.)* **So a released unit has a state of its own
  until then — released, and waiting for its supersession** — in which no pack can draw it and no
  path can issue it, and a buyer is never given a unit whose evidence could not verify. It leaves
  that state when the transaction that writes its companion commits, and the publisher SHOULD NOT
  keep it back longer: this format adds that wait to a unit's return to sale, and no other.
- **A cover is random, and a real supersession is not recorded as one anywhere a holder can read.**
  The publisher keeps which companions are real; it publishes that nowhere.

**The carrier schedule — what bounds the wait when nothing is sold.** Issuances are written when
customers buy, and nothing obliges anyone to buy: a capped series can sell out, an open one can sell
nothing for a week, and a whole series' numbered units can be waiting together. So, **from its first
`supply_roster` on, the publisher MUST write a `daily_root` at every instant of a carrier schedule**:
a fixed period `P`, **at most 24 hours**, counted from a fixed first instant, both decided before that
roster is written. Each such entry is a carrier, with its twelve companions — covers where nothing
waits.

- **Fixed in advance, and blind to the queue.** An entry is written at its instant whether twelve
  supersessions wait or none, and at no other instant because one waits. A schedule is changed only
  by a decision of the publisher's that does not depend on whether, or how many, supersessions wait,
  and that takes effect from a scheduled instant and not for one. *(A whole-ledger entry written for
  a reason of its own — a `correction` — is a carrier too, with its twelve, and is written for that
  reason or not at all.)*
- **A missed instant is not made up.** A scheduled entry whose write fails may be retried, on a rule
  that does not read the queue, until the next instant; after that the instant is missed, and the
  next entry is the next instant's. An entry written late because supersessions were waiting would
  say, by its moment, that they were.
- **After an interruption** — the publisher's system down, its writer stopped, a failed release of
  its own software — nothing is owed but the schedule: the next instant's entry is written at that
  instant, every card issued carries its companion again, and the queue keeps its order. What was
  waiting waits longer, by the instants missed, and loses nothing: a waiting supersession is two
  values the publisher drew and kept, and it does not expire.
- **What a verifier sees of it.** Every scheduled entry's `publishedAt` is public, so the cadence is
  too, and a reader can see an instant missed. **This document defines no check of it**:
  `publishedAt` is the publisher's clock, an instant can be missed lawfully, and a run says nothing
  of entries beyond its head (§6.2u). That the schedule was fixed in advance, kept, and blind to the
  queue is the publisher's obligation (§11's limit 18), and a verifier MUST NOT report it as checked.

**Why a whole-ledger entry, and why not hourly.** The publisher's whole-ledger entry is already a
periodic writer for a reason of its own — the listing (§6.2n) — and its own cadence is daily (§12), so the
schedule adds no new kind of entry and no new subsystem. This document requires a
period of at most 24 hours and no shorter one. A shorter one is the publisher's to choose and is not
free: every whole-ledger entry commits and serves the whole listing, and §6.2n releases a cohort at
the first entry at which it qualifies, so hourly entries would publish the listing twenty-four times
a day, in smaller cohorts, at an hour's resolution — a change to what the listing shows, which this
revision does not make. One companion an hour would return twelve units in less than twelve hours,
and twelve a day do it in less than one day; this revision takes the second, and leaves the
listing as it is.

**What waiting costs, and its bound.** A supersession is written no sooner than the carrier that
takes it. Where cards are being issued that is at once: every transaction that issues cards takes
as many of the oldest waiting as it issues cards. Where none is, it is the next scheduled entry,
which takes the twelve oldest. Where in its transaction's group it then stands is drawn at random,
and changes nothing here. So, **while the
schedule is kept, a supersession that begins to wait with `k − 1` others before it is written by the
`⌈k/12⌉`-th scheduled instant after it began to wait — in less than `⌈k/12⌉ × P`** — and one place
sooner for every card issued meanwhile. A supersession that begins to wait later stands behind it and
does not delay it. Each scheduled instant missed adds `P`, and nothing else does.

| `k`, the supersession's place in the queue | Twelve companions on a scheduled entry, `P` = 24 hours, no sale at all | One companion on every carrier, the same schedule, no sale at all |
|---|---|---|
| 1 | less than 1 day | less than 1 day |
| 3 — the numbered cards of one Genesis Collector Box (§12) | less than 1 day | less than 3 days |
| 12 | less than 1 day | less than 12 days |
| 13 | less than 2 days | less than 13 days |
| 1,430 — every numbered unit Genesis has (§12) | less than 120 days | less than 1,430 days |

The third column is the throughput of one companion per carrier, for comparison; this revision as
first corrected had that, and no schedule at all, so every row of it was unbounded.

**That is the format's whole cost: a delay in a unit's return to sale, bounded by the schedule** — a
cost of the design, stated as one (§6.2p's residual limit 8). It is not a limit on re-issuance: every
unit that waits is written, in turn, and there is still no last generation. **No released unit can be
stranded while the schedule is kept**: the queue is served oldest first, every scheduled instant
serves twelve, nothing lets a later supersession be written in an earlier transaction than an
earlier one — within one transaction the places are drawn at random, and all of them are written
together — and writing one needs nothing
but two values the publisher drew and kept. A publisher that stops its schedule *and* issues nothing
leaves its released units unissuable for as long as it does: that is a publisher not operating, which
no format can prevent, and it delays a return to sale and nothing else. And waiting is not a state any
verification waits in: until the companion is written the earlier generation's evidence reads *not
superseded*, exactly as it does for a holding that was revoked and never released (above), and no
evidence of the next generation exists, because the unit has not been issued. *(This revision as
first corrected required no schedule and called the wait "bounded only by the publisher's own
cadence". With the publisher's whole-ledger writer dispatched by hand, and every numbered unit of a
capped series sold, a released unit could wait for ever, with no recovery the text allowed: writing a
whole-ledger entry because units were waiting was forbidden, rightly. An independent review found
that; the schedule and the twelve are its correction.)*

**None of this was built when 1.23 was written.** The publisher's whole-ledger writer was then dispatched by
hand, by a person, with no schedule, and its released units went straight back to sale, a pack at a time, with
no state between. Its log has carried format-6 entries since, each carrier with its companions (§12), and
nothing a verifier reads shows the rest. What a publisher implementing this format owes is what it was: **the
carrier schedule, a released unit's state of
waiting for its supersession, every carrier written with all its companions in one transaction, and
the queue — served oldest first and placed at random within each transaction — are each owed before
the first format-6 entry is written** — the first roster included, since the
schedule runs from it. A verifier sees none of it but the positions and envelopes rule 5 reads, and a
run, however whole, is not shown to be the log, or all of it (§6.2u).

**There is no last generation.** Every supersession commits a next one, so a slot is never out of
generations and there is no block of them to exhaust or extend *(an earlier design of this revision
precommitted a fixed number per slot — eight — which would have been a limit on lawful re-issuance
that no rule of the publisher's makes)*. A generation's evidence carries one short record per
earlier generation (§6.2s), so it grows by about a hundred bytes each time a unit is superseded.

### 6.2s Supply evidence (1.23)

**What it is.** The private half of a rostered card's issuance: the document that ties the public
`supplyTag` of the card's `card_issuance` to one slot of one roster. It is **issuance evidence**, as
the card's leaf set and proof are (§9.2, §9.3): the publisher gives it to the card's holder with the
leaf, once the issuance's disclosure opens (§6.2m), and serves it to nobody else; whoever the holder
hands it to checks it against the public walk, offline.

**The document, `supplyEvidenceFormatVersion` 1.** A JSON object with exactly these seven members:

```json
{
  "supplyEvidenceFormatVersion": 1,
  "issuanceSeq": <int>,            // the card_issuance this evidence is for
  "rosterSeq": <int>,              // the supply_roster that commits the card's slot
  "openingSecret": "<hex>",        // this generation's opening secret (§6.2p)
  "closingTag": "<hex>",           // this generation's closing tag
  "slotAuditPath": ["<hex>", ...], // §5.2's path of the slot's generation-1 commitment in the
                                   //   roster's slot tree, closest sibling first
  "predecessors": [                // one per EARLIER generation of the slot, oldest first:
    { "supersessionSeq": <int>,    //   the card_supersession that superseded that generation
      "openingCommitment": "<hex>" //   that generation's opening commitment
    }, ...
  ]
}
```

- **The generation is not a member: it is `len(predecessors) + 1`.** Evidence with no predecessor is
  generation 1's.
- **The card's identity is not a member either.** It is read from the card's leaf — the leaf of a leaf
  set or a proof bound to the entry at `issuanceSeq` (§7.3, §8) — and from nowhere else, so the
  evidence cannot state one card and the entry commit another.
- `issuanceSeq`, `rosterSeq` and every `supersessionSeq` are integers `1 ≤ n ≤ 2^53−1`;
  `openingSecret`, `closingTag`, every `openingCommitment` and every element of `slotAuditPath` are
  exactly 64 lowercase hex characters, bare (§2.1).
- **The member sets are closed**: a member this version does not define, in the object or in an
  element of `predecessors`, is refused, naming it. **So is a member name that appears twice** in
  either — a reader that kept one of two values would check evidence nobody wrote (§13.28's X28e).
- It is **not SCJ** and is not hashed: an ordinary JSON document, like §8's. *(A document held locally
  names its own entry, so nothing depends on its file name; the reference fixtures use
  `supply-evidence-<label>.json`.)*

**The order of questions.** For one evidence document and one run, a verifier asks these in this
order, and **the first that fails decides the outcome**. `Z`, `R` and `S_1 … S_{g−1}` are the
elements of the run at `issuanceSeq`, `rosterSeq` and the predecessors' `supersessionSeq`s, in the
document's order, and `g` is `len(predecessors) + 1`.

1. **Document.** Is it a JSON object whose `supplyEvidenceFormatVersion` is an integer
   `1 ≤ n ≤ 2^53−1`? If not — and an object in which that member is named twice has no one
   version — **malformed**. Is that version `1`? If not: **incomplete** —
   capability, *"this build does not implement supply evidence format N"* — and nothing below is
   asked, the member set included. Does it satisfy every rule of version 1 above? If not:
   **malformed**, naming the member. *(One that holds more values than the verifier reads,
   or nests deeper, is **incomplete** before any of this is asked: 1.28 and 1.29, §9.8.)*
2. **Entries.** Is every one of `Z`, `R` and `S_1 … S_{g−1}` in the run? If not: **unavailable**. Is
   every one supported (§0.5), with a hash that reproduces (§6.3)? If not: **incomplete** — for an
   unsupported one a capability finding, and for a refused or non-reproducing one the chain's own
   finding is the one that counts. *(Two questions, each asked of all of them before the next: an
   entry missing from the run decides before another entry's class does.)*
3. **Types**, asked in this order: is `Z` a `card_issuance` at entry format 6 — if not, **failed**,
   reason `issuance-entry`; is `R` a `supply_roster` — if not, **failed**, reason `roster-entry`; is
   every `S_j`, in the document's order, a `card_supersession` — if not, **failed**, reason
   `predecessor-entry`. **A value found in an entry of another type is not a predecessor**, whatever
   the value is.
4. **Order.** Is `R.seq < S_1.seq < … < S_{g−1}.seq < Z.seq`, strictly? If not: **failed**, reason
   `order`. A roster commits nothing written before it, and a generation is committed before it is
   issued: an issuance written before its predecessor's supersession was written while that
   predecessor stood, and no later entry repairs that (§13.28's X14).
5. **The roster's document.** What is the outcome of binding `R`'s document (§6.2q)? If
   *unavailable*: **unavailable**. If *failed*, *malformed* or *unsupported*: **incomplete** — the
   roster's finding is the one that counts.
6. **The card.** Has the verifier a leaf for `Z`, from a leaf set bound to `Z` (§7.3) or a proof
   bound to it? **A proof is bound to `Z`, here and in §6.2t, when §8's steps 1–5 hold and step 6's
   comparison of members with `Z` holds**; whether the whole chain verifies is not part of it — that
   is the run's state, asked once, at question 11. If no such document was obtained for `Z`:
   **unavailable**. If one or more were obtained and none bound: **incomplete** — C3's or C4's finding
   is the one that counts. If any bound, its leaf is the card.
7. **The slot.** Does the roster's document name the leaf's `editionId`; is the leaf's `serialNo`
   in `1..editionCap` of that edition; and are the leaf's `artworkContentHash` and
   `metadataContentHash`, each normalised by §2.1 and compared as 32 bytes, that edition's? If not:
   **failed**, reason `slot`.
8. **The commitments**, recomputed with the leaf's `editionId` and `serialNo`:

   ```
   oc_j = predecessors[j−1].openingCommitment            for j = 1 … g−1
   ct_j = S_j.supplyTag                                  for j = 1 … g−1
   oc_g = SHA256( utf8("scorch:supply:open-commit:v1") || openingSecret )
   ct_g = closingTag
   G_j  = generationCommitment(editionId, serialNo, j, oc_j, ct_j)         for j = 1 … g
   ```

   a. Does `verifyInclusion(leafHash(G_1), slotIndex, slotCount, slotAuditPath, slotRoot)` hold
      (§5.3), with `slotIndex` computed from the roster's document (§6.2q) and `slotCount` and
      `slotRoot` the document's? If not: **failed**, reason `slot-commitment`.
   b. For `j = 1 … g−1` in order: is `S_j.merkleRoot` equal to `G_{j+1}`? If not: **failed**, reason
      `predecessor-commitment`.
   c. Is `Z.supplyTag` equal to `SHA256( utf8("scorch:supply:open-tag:v1") || openingSecret )`? If
      not: **failed**, reason `opening-tag`.
9. **Not superseded before it was issued.** Is there a `card_supersession` that counts (§6.2t) in the
   run whose `supplyTag` is `closingTag` and whose `seq` is below `Z.seq`? If so: **failed**, reason
   `superseded-before-issue`.
10. **Repeats, and the roster against the card's own record — asked of what the scan found, whether
    or not it was complete.** In this order:
    - is `Z.supplyTag` a `supplyTag` the scan found on more than one entry — if so, **conflict**,
      reason `opening-tag-repeated`;
    - is any `S_j.supplyTag`, or `closingTag`, one — if so, **conflict**, reason
      `closing-tag-repeated`;
    - is the leaf's `editionId` named by the bound documents of more than one roster of the run, or
      its `metadataContentHash` stated in them for another `editionId` (§6.2t's rule 2) — if so,
      **conflict**, reason `edition-rostered-twice`;
    - is the card its row names — the `seriesSlug` and `cardCode` of `R`'s row for the leaf's
      edition — stated, in the bound documents of the run, for another `editionId` (rule 2) — if so,
      **conflict**, reason `card-rostered-twice` (§13.28's X20d);
    - **was a metadata object supplied for this card** (§2.2: the operator's statement that the
      object is the card's), does it recompute, and is its hash the leaf's `metadataContentHash` —
      and if all three, does §6.2q's comparison of it with the row find a difference: a
      `formatVersion` that is not 2, or a `seriesSlug`, a `cardCode` or an `editionCap` that is not
      the row's? If so, **conflict**, reason `roster-record`, naming each member that differs
      (X20j). *(An object that does not recompute, or whose hash is not the leaf's, has §2.2's
      outcome of its own, is not compared with the row, and decides nothing here.)*

    **A repeat that was seen is a finding whatever else was not read**: were this asked after the
    next question, withholding one unrelated roster's document would turn a conflict into an outcome
    with no channel (§13.28's X25b).
11. **The scan.** Was the supply scan of this run complete (§6.2t)? If not: **issued** — and a
    verifier MUST report, as a note, the `seq` of any supersession carrying `closingTag` that it did
    see.
12. **Standing.** Does a `card_supersession` of the run that counts carry `closingTag`? If so: **superseded**, at
    its `seq`. Otherwise: **not superseded**, as of the run's head (§6.2u).

**The outcomes.** Exactly one per evidence document:

| Outcome | What was established | Channel |
|---|---|---|
| **not superseded** | `Z` is the one issuance of generation `g` of that slot, committed by that roster; no other entry of the run is an issuance of that generation or a second supersession on its path; and no supersession of it is in the run through the stated head | — |
| **superseded** | the same issuance, **which stands as history**, and the `seq` from which its generation is superseded | — |
| **issued** | `Z` is an issuance of generation `g` of that slot, by questions 1–9, and no repeat on its path was seen (question 10). Whether it is the only one, and whether it is superseded, are **not stated**: the scan was not complete | none of its own; what made the scan incomplete has its own |
| **conflict** | the evidence opens, and a tag on its path is on two entries; or its edition, its metadata object or its card is rostered twice; or the metadata object supplied for the card does not say what the roster's row says | **integrity** |
| **failed** | this is not a valid issuance of the slot the card names; the reason names the question | **integrity** |
| **malformed** | nothing: the document is not supply evidence | **integrity**, the document's own |
| **incomplete** | nothing: a question could not be asked | **capability**, or the finding that counts |
| **unavailable** | nothing: an entry, the card's leaf or the roster's document was not obtained | **availability** |

**The reasons are part of the outcome, and the order makes each vector's one.** An evidence document
that breaks several rules gets the reason of the first question it fails; §13.28's vectors each break
one.

**What a verifier MUST say with every outcome, and MUST NOT say with any.**

- **The head.** Every outcome is reported with the head it is relative to and that head's status
  (§6.2u). *Not superseded* is never reported without it, and is never carried to another head: at a
  later head the same evidence may read *superseded* (§13.28's G01 and G02 are one chain at two
  heads).
- **Not ownership.** No outcome says who holds the card. Evidence is a document: whoever has a copy
  presents it equally, **a copy is not a second card** — two documents that name one `Z` are one
  issuance, reported as one (§13.28's G05) — and none of this authenticates an account. A verifier
  MUST NOT use *"owned"*, *"held"*, *"active"* or *"current holder"* for any outcome here. The one
  statement about an account in this format is §4's, about the moment an entry was written.
- **The card, and whether its record was compared.** With *not superseded*, *superseded* and
  *issued* a verifier MUST report **the card the roster's row names** — its `seriesSlug`, its
  `cardCode` and its `editionCap` — because that, and not an `editionId`, is what a cap is a cap
  of. It MUST say whether a metadata object supplied for the card was compared with the row
  (§6.2q): **agrees**, or **not compared** — none was supplied, or the one supplied does not open
  the leaf's hash. **A result with nothing compared is a result about the card the roster names,
  on the roster's word**: a verifier MUST NOT present the row's card or cap as the card's own
  record, which only the object is (§13.28's G10, X20j).
- **Not revocation, and not "not released".** *Not superseded* does not say the holding has not
  been revoked, and it does not say the unit has not been released to be issued again: a
  supersession waits for a carrier (§6.2r). A verifier MUST NOT word *not superseded* as *"this is
  the card's current issuance"*, or as anything that reads as it.
- **History.** *Superseded* is not a defect and not a failure: the issuance happened, its evidence
  verifies for ever, and what changed is that a later generation was committed.
- **Nothing about any other card.** Evidence for one card establishes nothing about the entry beside
  it, and a verifier MUST NOT report a card as checked whose evidence it was not given.

**A card with no evidence.** A bound leaf of a format-6 `card_issuance` for which no supply evidence
was supplied has had nothing of this section checked: a note, never a finding, and never a pass. If
its edition is in no roster of the run there was nothing to check, and a verifier says that instead.

### 6.2t The supply scan (1.23)

What anyone can check from published artifacts, with no evidence at all — and what a holder's result
is conditional on.

**Which elements count.** An element of the run **counts**, for every rule of §6.2r, §6.2s and this
section, when it is supported (§0.5) **and its hash reproduces** (§6.3). A refused element, an
unsupported one and one whose hash does not reproduce count for nothing: such an element supersedes
nothing, carries no tag the scan reads, and has no document or leaf a rule is asked of. What it
contributes is its own finding, from §6.4, and that it makes the run not whole (§13.28's X27b). *(§0.5
calls an entry supported whether or not its hash reproduces, and keeps the two apart for good reason.
The supply rules need both of every element they read, and say so here, once.)*

**A whole run.** A run is **whole** when §6.4 returns `ok: true` for it with `unsupported` and
`notRun` both empty: it starts at `seq` 1, is gapless and linked, and every element of it is supported
and reproduces its hash. Any other run is not whole — a fragment, a run with an element this verifier
cannot read, a run with a refused element — because **an element that was not read cannot be ruled
out as a supersession or as a repeat**.

**The scan is complete** when the run is whole **and** the document of every `supply_roster` in it is
*bound* (§6.2q). Otherwise it is **not complete**, and a verifier says which of the two failed, and
where. *(A whole run with no `supply_roster` is complete, with nothing to scan: C16 says so, as a
note.)* Every finding below that the scan did make stands either way; what an incomplete scan cannot
give is an absence — *"no repeat"*, *"in one roster"*, *"not superseded"*.

**The five rules.** Each is integrity, and each is one finding per defect:

1. **A roster's document is its entry's** — §6.2q's binding, counted by C11.
2. **An edition is in one roster, and a card and a metadata object are each under one edition.** No
   `editionId` is named by the bound documents of two `supply_roster` entries of the run; no card —
   one `seriesSlug` and one `cardCode`, compared exactly (§6.2q) — is named, in the bound documents
   of the run, under two different `editionId`s; and no `metadataContentHash` is stated in them for
   two different `editionId`s. A finding for each of the three, once for each roster after the first
   that names the edition, names the card under another edition, or states the hash for another
   edition, naming both entries. *(Two rosters of one edition are two sets of slots: up to twice the
   cap, each half verifying on its own. One card under two `editionId`s is the same thing by another
   name, whatever its two metadata objects are — §6.2q, §13.28's X20d, X20e — and so is one metadata
   object under two: X20b, where both findings are made, and X20f, where the second row misnames its
   card and the hash alone is found. An edition named twice also states its card and its hash twice,
   for the one edition: that is one finding, the first. Two cards in two series with one card code,
   and two cards under one artwork, are no finding: G10.)*
3. **A `supplyTag` is on one entry.** Among the `card_issuance` and `card_supersession` elements at
   entry format 6 that count, no two carry the same `supplyTag` — **whatever their types**: an
   opening tag on two issuances, a closing tag on two supersessions, and one value on an issuance and
   a supersession are the same finding, once at each entry after the first that carries the value,
   naming the first (§13.28's X06, X08, X09). A `supply_roster`'s `supplyTag` is not a tag and is not
   scanned.
4. **A card shown to the verifier has a serial, content hashes and a format its roster allows** — the
   **roster range rule**. For every leaf of a leaf set or a proof that is bound (§7.3; §6.2s's
   question 6) to an entry that counts, whose `editionId` is named by the bound document of a roster
   at a lower `seq` than that entry: its `serialNo` is in `1..editionCap`; its two content hashes are
   that edition's; and, if the entry is a `card_issuance`, the entry is at format 6. If not: **one
   finding for the leaf**, at the document that carries it, naming a part of the rule it breaks —
   which part is named first is not fixed, and no vector depends on it (§13.28's X01, X03a, X30,
   X31). Where two earlier rosters name the edition — rule 2's finding — the leaf is held to the
   earliest. **The rule is about range, and it is not the slot's rule**: a second `card_issuance` of
   an in-range serial, under a tag nobody can open, passes it, and only that card's evidence — which
   cannot verify — shows anything (§11's limit 18). **This holds of a whole-ledger leaf set too**: the listing
   (§6.2n) is public, so a listing that names serial 901 of an edition whose cap is 900 is a finding
   any stranger can make. A leaf in a leaf set of an entry *before* the roster breaks no rule of this
   document — the roster commits nothing written before it — and a verifier MAY note it: the publisher
   was obliged to write the roster first (§6.2p).

5. **A `card_supersession` is one of a carrier's companions, every carrier has all of its
   companions, and every companion is written by the one rule** — §6.2r's companion rule and its
   envelope. **Asked of a whole run, and of no other**: with an element unread, or the run's start
   missing, which roster is the first and what stands beside what are not known, and a verifier
   says the rule was not checked. It does not need a roster's document. In a whole run, with *R₁*
   its first `supply_roster`, a **carrier** is any `card_issuance` at entry format 6, whose
   companion is the one element after it, and any `daily_root` or `correction`, whose companions
   are the twelve elements after it, at a `seq` above *R₁*'s. A carrier's **companions**, as read
   here, are the elements after it, up to its one or twelve, for as long as each is a
   `card_supersession`. Then:
   - a carrier with fewer companions than its one or twelve, whose run does not end among them: one
     finding at the carrier, `carrier-without-companion`, saying how many it has (§13.28's X33,
     X33b);
   - a `card_supersession` that is no carrier's companion — after a carrier's companions are all
     written, after any element that is neither a carrier nor a companion, before *R₁*, or in a run
     with no `supply_roster` at all: one finding at it, `supersession-not-a-companion` (X32, X30b,
     X36);
   - a companion whose `publishedAt` is not its carrier's: one finding at it,
     `companion-published-at` (X34). *(Earlier than its carrier's is §6.4's order problem, and its
     run is not whole: this rule is then not asked, and the one finding is §6.4's.)*
   - a companion whose `salt` is not exactly 32 bytes: one finding at it, `companion-salt` (X35);
   - a companion carrying a member §6.1 does not define at entry format 6: one finding at it,
     `companion-member`, naming the member (X37).

   One companion may break more than one of the last three, and each is its own finding. **The
   rule reads no time between carriers**: whether the carrier schedule was kept is §6.2r's
   obligation, and nothing here checks it.

   **It is a rule about where entries stand, and it moves no outcome of §6.2s**: a supersession
   that is out of place still supersedes, a carrier without its companions is still an issuance,
   and a companion stamped or salted apart from the rest supersedes exactly what it would have.
   What a finding says is that this log has published, by an entry's presence, its absence or its
   envelope, something the format exists to keep back (§6.2r), and no later entry takes that back.

**One publisher obligation the scan can see.** A `card_issuance` that counts, at an entry format
below 6, written after the run's first `supply_roster`, breaks §6.2p's obligation that every card be
issued at format 6 from then on. Its arithmetic holds, so it is not integrity: a verifier SHOULD
report it as a **publisher obligation** note, as §6.2n does a whole-ledger entry at an earlier format
written after a format-5 one. *(If its leaf is shown and names a rostered edition, rule 4 makes it a
finding.)*

**What a complete scan with no finding shows, and what it does not.** It shows that the rostered
cards, their caps and their slot counts are committed and unrestated, each card under one edition;
that no tag in the run was spent twice; that no card *shown* to the verifier lies outside its roster;
and that every `card_supersession` is one carrier's companion, written by the one rule every
companion is. **It does not show that any
`card_issuance` is the issuance of a slot, or that any `card_supersession` supersedes one** — a
cover and the real thing are the same random-looking bytes — and so **it does not show how many
numbered cards were issued, how many were superseded, or that a cap was kept** — nor that any
released unit was written, or written within any time, which is the carrier schedule's, and
checked by nothing here (§6.2r). It does not show that a row names the card its metadata object names either: nobody outside holds the object. That is shown card by card, to whoever holds each card's evidence (§6.2s), and for the
cards whose evidence nobody presented it is not shown at all (§11's limit 18).

### 6.2u The head a supply result is relative to (1.23)

**Two layers, kept apart.** Everything §6.2s and §6.2t establish is about **one run**. Whether that run
is the log — the only one, and all of it — is a different question, which this document has never
answered (§11's limits 8, 9 and 12) and does not answer now.

**The head.** The head of a run is its last element's `(seq, entryHash)`. Because every entry hashes
its predecessor's hash (§6.3), those two values name the whole run that reproduces under them: a
statement about a head is a statement about every entry up to it.

**A run whose last element has no readable `seq` or `entryHash` (§0.4) has no head a result can
name.** It is not whole, so no result that needs a head — *not superseded*, *superseded* — is reached;
a verifier reports the last element's values as published, marked unread where they are.

**Every supply result names its head, and the head's status.** A verifier MUST report, with every
outcome of §6.2s and with the scan's result, the head's `seq`, its `entryHash` and its `publishedAt` —
the publisher's clock — and the head's **status**. **A verifier built from this document reports
exactly one status: `supplied`**: the run was served by the publisher or handed to the verifier by
its operator, and nothing shows that it is the only log the publisher has shown anyone, or that no
entry exists beyond it.

- **`supplied` is not `current`.** A verifier MUST NOT describe a head as current, latest or live,
  and MUST NOT judge its age: `publishedAt` is reported, and whether that is recent enough is the
  reader's question. A run truncated at an earlier entry is a whole run with an earlier head, and
  reads *not superseded* where a longer one reads *superseded* (§13.28's G02) — which is not an error
  in either, and is why the head is part of the result.
- **An external anchor does not change the status.** A confirmed anchor of an entry (§10) shows that
  entry's hash existed when the anchor says — so the run up to it did — and nothing about entries
  after it, or about what else the publisher has shown anyone.
- **A result is never carried forward.** It is recomputed against each run it is asked of.

**What a consistency layer must supply — the interface, and nothing of its protocol.** A later
revision may define heads that parties other than the publisher have observed. The supply layer asks
exactly three things of it, and this document reserves the status name **`witnessed`** for a head that
has them:

1. **A head**, as above: one `(seq, entryHash)`.
2. **A statement, which the reader verifies, by parties the reader chose**, that they observed that
   head, and that it extends every head they observed before it — that the publisher has not shown
   them two logs.
3. **An instant** for that observation, on a clock that is not the publisher's, so that a reader can
   apply a freshness bound of their own. A head observed longer ago than the reader's bound is
   **stale**, which is a statement about the bound and never about the log.

Nothing of the supply layer goes into such a statement: no tag, no roster and no outcome. **This
document defines no signature, no checkpoint format, no witness and no trust root for any of it**, a
verifier built from it MUST NOT report a head as `witnessed`, and until a revision defines one every
supply result is conditional on the run being the log.

### 6.2v The draw's ranking (1.24)

**One order of a promotion's frozen set, which anyone can recompute.** A draw's **ranking** places
every member of the promotion's frozen set — the set its `draw_snapshot` committed (§6.2i) — at
exactly one **rank**: rank 1, rank 2, … rank *N*, where *N* is the snapshot's `entryCount`. It is a
function of three values and of nothing else: the set's identifiers in the order §6.2g gives them,
the 32 bytes of the snapshot's `entrySetHash`, and the randomness of the promotion's **round in
force** (§6.2o). The first two are committed by the snapshot; the third is drand's, produced by a
network that is not Scorch's and checked under a key this document pins (§10.5). **No artifact of the
publisher carries a ranking, and a verifier needs none**: it recomputes the order from the run it
verified and one beacon. *(Measured, not inferred: the construction is the publisher's own, read
— its draw writer ranks the snapshot's frozen members by public
entry identifier in UTF-8 byte order, seeds the order with the snapshot's commitment and the round's
randomness, and draws on the round its latest reschedule named (§12). Its code, run afterwards as a witness,
gives every ranking in §13.29.)*

**The construction, version 1.** Let

- `E[0], E[1], … E[N−1]` be the snapshot's set: its §6.2j public entry identifiers in §6.2g rule 2's
  order — ascending UTF-8 bytes, the order §9.7 publishes them in — with `N ≥ 1`;
- `D` be 32 bytes: the 64 hex characters that follow `sha256:` in the `entrySetHash` of the
  snapshot's **bound** document, decoded (§0.1);
- `R` be 32 bytes: the randomness of the round in force — `SHA256` of that round's 48-byte signature,
  once the signature has verified (§10.5).

```
C    = utf8("scorch:draw-candidate-ranking:drand-quicknet:v1")   // 47 bytes, ASCII, NO length prefix

seed = SHA256( C || 0x00 || D || R )                              // 47 + 1 + 32 + 32 = 112 bytes hashed

block(i) = SHA256( utf8("scorch:pack-selection:v1")               // 24 bytes, ASCII, NO length prefix
                   || 0x00 || seed || u32(i) )                    // 24 + 1 + 32 + 4 = 61 bytes hashed
stream   = block(0) || block(1) || block(2) || …                  // i = 0, 1, 2, …, at most 2^32 − 1
word     = the next 4 bytes of the stream, as an unsigned big-endian integer    // eight to a block

uniform(n), for 1 ≤ n ≤ 2^32:
    limit = 2^32 − (2^32 mod n)
    repeat  u = the next word           // every word is taken from the stream once, kept or not
    until   u < limit
    return  u mod n

P = [0, 1, …, N − 1]
for r = 0, 1, …, N − 1:                 // every r, the last included
    j = r + uniform(N − r)
    exchange P[r] and P[j]
rank r + 1 is E[P[r]]
```

In the order an implementer is most likely to get them wrong:

1. **`D` and `R` are raw bytes, 32 each** (§0.1), never their hex text; the tag `C` has no length
   prefix and no terminator but the one `0x00` that follows it. The seed's preimage is 112 bytes,
   and §13.29 gives one segment by segment.
2. **The stream's tag is `scorch:pack-selection:v1`, and that is not a mistake to correct.** It
   names where the publisher first specified the expansion, not what this use of it is for. What
   separates a draw's use of a round from every other use of the same round is `C`, which is inside
   the seed; a verifier that "fixes" the stream's tag computes another order for every draw.
3. **One stream per ranking, read in order.** The counter is `u32`, from 0; each block gives eight
   words, most significant byte first; the words are consumed in the order they stand, across block
   boundaries, and the stream is never restarted for a new rank. A ranking of forty entries reads
   five blocks (§13.29's A04).
4. **Rejection, not reduction.** `u mod n` over a uniform 32-bit `u` favours small results whenever
   `n` does not divide 2^32, so every `u` at or above `limit` is discarded and the next word taken.
   A discarded word is consumed: it is never reused for the next choice. When `n` divides 2^32 —
   `n = 1` included — `limit` is 2^32 and nothing is discarded. **`uniform(1)` still takes one
   word**, and returns 0, so the last step of the loop reads a word and changes nothing: an
   implementation that stops one step early reaches the same order, and both conform. The word
   counts in §13.29 include it.
5. **The order of `E` is §6.2g's and nothing else's.** Nothing is sorted, grouped, merged or
   weighted by any other key before or after: one identifier is one position and one chance, and
   two entries are two positions whoever made them.
6. **The first *K* ranks are the first *K* choices.** Rank *r* + 1 is fixed once step *r* has run and
   is never moved by a later step — the loop is the Fisher–Yates shuffle run forwards — so the first
   three ranks are the first three of the first fifteen and of all *N*. Asking for more ranks extends
   the same order; it never changes one already computed.
7. **Nothing else enters.** No counter, nonce, instant, draw identifier, prize, operator input or
   state kept between computations: the same three values give the same order on every machine, for
   ever, and there is no second ranking of one promotion on one round. A different round, or a
   different digest, is a different seed and an unrelated order (§13.29's A02 and
   `sameRoundAnotherDigest`).

**Bounds.** *N* is at least 1: an empty set has no ranking. The construction is defined up to
*N* = 2^32, `uniform`'s domain, and a ranking that long reads fewer than the 2^35 words the stream
holds. A verifier MAY bound *N* by the bound it puts on a set's walk (§9.7); a set beyond it was not
obtained, and nothing is ranked. *(Informative, measured: the publisher's implementation refuses
more than 2^24 entries, which it states as a limit of that implementation and not of the
construction.)*

**What a rank is, and is not.** A rank is a position in one order. **It is not a win.** Which
entries take a prize is decided by walking the order from rank 1 and applying determinations that
are not arithmetic and that no published artifact carries. *(Informative, as the publisher states its own
rules and as its code was read — §12: the publisher selects
potential winners from this one order, from rank 1 on, passes a rank over only for a recorded
cause, and never rerolls, reorders, replaces an entry or draws again; a promotion may award more
than one prize, each selected from the same order, and how many it awards is in no published
artifact — its `draw_open` carries one aggregate value (§6.2f); and whether an entry's holder is
eligible, has forfeited, has declined or has already won is the Sponsor's determination, made and
evidenced on its side.)* So a verifier MUST NOT call any rank, or any identifier, a winner, a
potential winner, an alternate or a prize; MUST NOT say how many ranks matter; and MUST NOT infer
anything about one rank's standing from another's. That rank 3 was awarded a prize, were it ever
published, would not show that ranks 1 and 2 were ineligible, and nothing here lets a reader say
why they were passed.

**The order of questions — C18.** For every supported `draw_snapshot` `S` of a run, a verifier asks
these in this order, and the first that decides gives `S`'s promotion its one outcome:

1. **Established.** Does the run establish the promotion's round in force? This is §6.2o's rule,
   which since 1.24 is asked of every promotion that has a snapshot, rescheduled or not: the run's
   verdict is VERIFIED — every element read and its hash reproduced, the run contiguous and linked,
   and no integrity, capability or availability finding — so that `S`'s document bound (C11), its
   set was obtained whole and recomputed (C12), every reschedule of its open held (C15) and a void of
   it held (C13). **The findings of C18 and C19 themselves, and since 1.34 those of C20, are set aside for
   this question** (below).
   If the run does not: **incomplete**, and nothing is ranked. A verifier MUST NOT rank the part of a
   run it could read: an element it could not read may be a reschedule or a voiding of this open, a
   reschedule whose document it does not hold names a round it has not read, and a set that did not
   recompute is not the committed set. It MUST NOT fall back to the snapshot's own round
   (§13.29's B10, B13).
2. **Void.** Is a supported `draw_void` of `S`'s open in the run? Then: **void**. A void promotion is
   not drawn (§6.2k), so it has no ranking, whatever beacon is supplied.
3. **Empty.** Is the bound document's `entryCount` `0`? Then: **empty**. Nothing is drawn.
4. **The beacon.** Which of the beacon records supplied (§10.5) state, as `round`, the round in
   force? None: **no beacon**. No finding of any class — a round's beacon is drand's to publish and
   the operator's to supply, the round may not have been produced yet, and its absence says nothing
   about the log. A record the verifier did not read, being past its bound on nesting (1.29, §9.8),
   states no round here; that it was not read is a capability finding of its own.
5. **Its verification.** Every such record is verified by §10.5. One that is of a chain or scheme
   this verifier does not implement: **incomplete** (capability). One that is malformed, whose
   signature does not verify, or which states a `randomness` that is not `SHA256` of its signature:
   **failed** — integrity, **the record's own**, and no finding about the chain. No ranking is
   reported beside a record that failed, even when another record of the same round verified.
6. **Recomputed.** The ranking of `E` under `D` and the verified round's `R`: **recomputed**.

| Outcome | When | Channel |
|---|---|---|
| **recomputed** | questions 1–5 held | — |
| **failed** | question 5: a record naming the round in force does not verify | integrity — the supplied record's |
| **incomplete** | question 1; or question 5, an unsupported chain or scheme | whatever finding stopped it: the run's own, or capability |
| **no beacon** | question 4 | none — a note |
| **void** | question 2 | none — a note |
| **empty** | question 3 | none — a note |

**What C18's and C19's findings are about.** A beacon record, a rank statement (below) and an
inclusion query (§6.2w) are material the operator supplied, as a card's metadata object is (§2.2).
A finding about one — a record that does not verify, a statement that differs — is an integrity
finding and makes the run's verdict FAILED, as a metadata mismatch does; **it is never a finding
about an entry, a document, a set or the chain**, and a verifier MUST word it so. For question 1,
and for §6.2o's report of a round in force, the run's verdict is taken **without** them: a forged
beacon handed to a verifier does not make an honest log's round in force unknown. **Nor does anything
found about the pull rates document (1.34)**, which is no part of the log (§9.9): a document not
obtained, not read, malformed or wrong is C20's finding and the run's verdict includes it, and for
these two questions the verdict is taken without it.

**Records that rank nothing.** Every beacon record supplied is verified, whatever round it states.
A verified record of a round **superseded** for a promotion in the run is reported as *not used —
superseded*: a result computed on a superseded round is not that draw's result (§6.2o; §13.29's A02
and A09). A verified record of a round no promotion in the run draws on is reported as *not used*.
Neither is a finding. A record that does not verify is an integrity finding of that record
wherever it points, and one whose `round` cannot be read states no round, so it is no promotion's
beacon (§13.29's B04b).

**What "before its round" rests on.** The ranking is arithmetic: it holds of those three values
whenever they are those three values. That the set and the round were **committed before the
round's randomness existed** is not arithmetic, and `publishedAt` cannot show it — it is the
publisher's clock (§6.4). §10.3.7 says what can: a confirmed RFC 3161 anchor of the entry that names
the round in force — `S`, or the last reschedule of its open — whose `genTime` plus its stated
accuracy is before the round's scheduled instant. For every recomputed ranking a verifier MUST
report §10.3.7's answer for that entry — established, and by which anchor, or not established and
why — beside the ranking and apart from it, and MUST NOT describe a ranking whose pre-commitment is
not established as shown fair, final or independent of its outcome. *(An anchor of the naming entry
covers the snapshot before it, through the chain — §10.3.7; for a rescheduled promotion nothing shows
that the superseded round's value was unknown when it was replaced — §6.2o, §11.14.)*

**Rank statements.** No artifact this document defines states that an identifier holds a rank. A
reader may hold such a statement from elsewhere — a winner's notice, a page of the publisher's, their
own entry reference — and a verifier checks one its operator supplies: the `seq` of a promotion's
`draw_open`, a rank, and one entry reference (§6.2w's two forms). Its outcome is **agrees** — the
ranking was recomputed and the identifier holds that rank; **differs** — it was recomputed and the
identifier holds another rank, or is not a member of the frozen set, or the rank is beyond *N*:
integrity, **of the statement**, with the rank the identifier does hold when it is a member; or
**not compared** — no ranking was recomputed for that promotion, and why. A rank that is not an
integer from 1, a `seq` that is not one, or a reference in neither form is the statement's own
defect — a usage error, and nothing is compared. **Agrees shows that the identifier holds the rank,
and nothing more**: not who holds the entry, not that it won or will, and not that any better rank
was lawfully passed.

**What a recomputed ranking shows, and what it does not.** It shows the one order this construction
gives the committed frozen set under the round in force, so that any statement of a rank can be
checked against it by anyone. It does not show that a draw was run, that the publisher used this
order, who was selected, that any selection, pass-over, forfeiture or alternate was lawful, how many
prizes there are, or — without §10.3.7's answer — that the set and the round were fixed before the
round's value could be known; and it rests on drand's own trust model, in which a threshold of the
network's operators could produce a round's value early (§10.5). §11's limit 19 states each in full.

### 6.2w Entrant inclusion (1.24)

**Whether one entry is in a promotion's frozen set, checked by whoever holds that entry's
reference.** The frozen set is the set a promotion's `draw_snapshot` committed (§6.2i) — the final
population its draw is ranked over, and the only one. Since 1.11 it is published as pseudonymous
identifiers (§6.2j, §9.7) and since 1.11 a verifier recomputes its digest (C12). This section says
how a reader who holds one entry's reference asks whether that entry is a member, what the answer
means, and what it must never be taken to mean. **It adds no artifact**: no proof document, no
route, no lookup. *(Why no per-entry proof: §6.2g commits a set by one digest over a sorted list,
"deliberately not a Merkle tree". Membership of a list a verifier obtained whole and recomputed is
decided by reading the list; a path would need a second commitment the publisher has not made, and
an origin's answer about one identifier would be the publisher's word, not a check.)*

**Three states, and a verifier reaches one.** They are different facts, in this order, and a later
one does not follow from an earlier:

| State | What it is | Who can see it |
|---|---|---|
| **received** | the publisher took in an attempt to enter — an online submission, a piece of mail | the publisher, and whoever it told; no published artifact |
| **accepted** | the publisher recorded it as an entry of the promotion | the publisher, and whoever it told; no published artifact |
| **included** | the entry's public identifier is a member of the promotion's frozen set | anyone holding the entry's reference, from published artifacts, by this section |

An entry can be received and never accepted, and accepted and not included: the frozen set is
taken after the mail receipt deadline and the publisher's reconciliation, and what the publisher
then holds live is its classification, in its database (§9.7, §11.14). **A verifier establishes
the third state and says nothing of the first two.** An acknowledgement of receipt is not
inclusion, and a verifier MUST NOT report it as one, or report a missing acknowledgement as
anything at all: no artifact here carries one.

**The entry reference.** What the reader holds, in exactly one of two forms, both naming the same
member:

- a **public entry identifier** — exactly `[0-9a-f]{64}` (§6.2j); or
- an entry's **code key** — a UUID as 32 hex digits in groups of 8, 4, 4, 4 and 12 joined by hyphens, in
  either case, from which the verifier derives `publicEntryId` by §6.2j's version 1.

Any other string is **malformed**: 63 or 65 hex characters, upper-case hex of 64, a UUID without
its hyphens, an empty string. It is refused and never repaired — no case is folded, no near match
is searched for. **There is no third form.** An email address, a name, a postal address, an account,
an order, a telephone number or a mail tracking number is not an entry reference, and a verifier
MUST NOT accept one, derive one from one, or look one up anywhere. *(Which of the two forms the
publisher gives an entrant, by what channel, and how an entrant with no account receives it, is
the publisher's to decide and is not decided: read from the publisher's source, its own source recorded an
entrant's view of their identifier as "still not decided" when 1.24 was written. Since then its website
shows a signed-in entrant their own public identifiers, in its code; how an entrant with no account
receives one was not measured. Whatever it decides, these two forms are the whole of what a verifier takes.)*

**The query.** One reference, and the `seq` of the promotion's `draw_open` — the promotion's name in
this log from the day it opens (§6.2e), and the one position an entrant can be told when they
enter, before any snapshot exists.

**The order of questions — C19.** For each query, in this order, the first that decides:

1. **Form.** Is the reference in one of the two forms, and the `seq` an integer from 1? If not:
   **malformed** — the query's own defect, a usage error. Nothing is asked of the run.
2. **The run.** Did §6.4 find an integrity problem anywhere in the run — a hash, a link, an order,
   a refused element, a draw lifecycle rule? Then: **incomplete**; the chain's finding is the one
   that counts, and a run that fails shows nothing about which set is a promotion's (§13.29's B08).
3. **The promotion.** The element of the run whose readable `seq` is the one named. None:
   **unavailable** — the run does not reach it. Unsupported: **incomplete** (capability). A
   supported entry that is not a `draw_open`: **malformed** — the query names no promotion.
4. **The frozen set.** `S`, the supported `draw_snapshot` of that open. *(§6.4's fourth pass allows
   one; a second is question 2's.)* None: when every element of the run after the open is
   supported, **not frozen** — the run holds no final frozen set for this promotion, so there is
   nothing to be a member of; when one is not, **incomplete** (capability) — an element this
   verifier could not read may be the snapshot.
5. **Its commitment.** C11's outcome for `S`'s document. Not obtained: **unavailable**. Not bound,
   or in a `documentVersion` this verifier does not implement: **incomplete** — C11's finding
   counts.
6. **Its set.** C12's outcome for `S`'s set. Not obtained whole: **unavailable**. Walked and not
   recomputed to the committed digest, or in a page version this verifier does not implement:
   **incomplete** — C12's finding counts, and a list that is not the committed set includes nobody
   (§13.29's B05).
7. **Membership.** Is the public entry identifier one of the identifiers of the recomputed set?
   **Included**, or **not included**.

| Outcome | When | Channel |
|---|---|---|
| **included** | question 7: a member | — |
| **not included** | question 7: not a member | none: an answer, never a finding |
| **not frozen** | question 4: no snapshot of the open in a run read whole from the open on | none: an answer, never a finding |
| **malformed** | question 1 or 3 | usage — the query's own |
| **incomplete** | question 2, 3, 4, 5 or 6 | the finding that stopped it: the run's, C11's, C12's, or capability |
| **unavailable** | question 3, 5 or 6 | availability |

With **included** and **not included** a verifier reports the snapshot's `seq`, its `entryCount`,
the head the run ends at — an answer is about that run and no other (§11's limits 12 and 19) — and,
when a supported `draw_void` of the open is in the run, that the promotion is recorded void there.
A void does not change the frozen set, and inclusion in a void promotion's set is still inclusion
(§13.29's A07).

**How membership is asked — the rules that keep it a check and keep it private.**

1. **Only of a set recomputed whole.** A verifier answers question 7 from the identifiers of a set
   it walked from its first page to its last and recomputed to the bound document's digest (§9.7).
   It MUST NOT answer from a page, a prefix, the digest a page states, or an origin's reply about
   one identifier: a prefix is not the set, and an answer is not a check.
2. **The reference stays where it is.** A verifier MUST NOT send the reference, the identifier
   derived from it, or anything computed from either to any origin, and MUST NOT choose a walk's
   cursor from it — a walk starts with no cursor and carries only the cursors its own pages
   returned (§9.7). An entrant's check costs the publisher's origin the same requests as anyone's
   walk of the same set, and tells it nothing about which member was looked for.
3. **A code key is never shown.** A verifier that derives the public identifier from a code key
   reports the public identifier, and MUST NOT print, log or store the code key: whoever holds it can
   tell which entry the identifier names.
4. **Nothing reads the close.** A verifier MUST NOT consult a `draw_digital_close`, its count or its
   digest to answer a query, and MUST NOT compute a §6.2l sealed identifier from a reference: a
   close's members are sealed so that nothing published says which entries came by which route
   (§6.2h), and the frozen set alone decides inclusion.
5. **One identifier is one entry.** Two references that name one identifier — the two forms of one
   entry, or one reference given twice — are that one entry, and a verifier counts entries apart
   from references.

**What the answers mean, and what they do not.**

- **Included is not identity, eligibility or a prize.** It shows that the identifier is a member of
  the committed frozen set. It does not show who made the entry, that whoever presents the
  reference is that person — a reference is a string, and a copy of it is the same entry, not a
  second one and not proof of who holds it — that the entry was lawful or its entrant eligible,
  that it has any rank (§6.2v), or that it confers any right to a prize.
- **Not included is not a reason.** It shows that the identifier is not in the frozen set of that
  run. It does not show that the entry was never received, was invalid, was cancelled, was late,
  was a duplicate or was removed, and a verifier MUST NOT say so or choose words that suggest one
  of them: no published artifact carries a reason, and one that did would publish what §6.2h's
  sealing exists to withhold.
- **Not frozen is not "not included".** The promotion has no snapshot in the run. An entry
  received and accepted today is in no frozen set until one is committed.
- **Nothing depends on an acknowledgement having arrived.** Membership is decided by the committed
  set and by nothing an entrant was or was not sent. An entrant whose acknowledgement never reached
  them is in the frozen set, or not, exactly as one who received it; what a failed delivery costs
  is the means to check, which is the publisher's to restore (§12).
- **The answer is about one run.** A verifier cannot tell the whole log from a truncated one
  (§11.12), and reports the head its answer is relative to.
- **A report of an answer is as private as the reference.** It names the public identifier that
  was asked about, so whoever is shown the report learns which member of the published set its
  holder asked after — and, once the round's beacon exists, can compute that member's rank
  (§6.2v). A verifier SHOULD say so where it prints an answer.

**What the publisher owes that this document does not define** — each a gap §12 records, none a
verifier's to fill: giving every entrant, the entrant with no account included, a reference in one
of the two forms and the `seq` of their promotion's open; the channel and wording of that; a way to
obtain it again; and the publication of the snapshot's document and its set. The routes that serve
them are open (§9.1, §9.6, §9.7), and no snapshot has been written yet (§12).

### 6.2x `pack_commitments` (entry format 4) (1.32)

**One entry in each daily run, for the packs resolved since the one before.** A `pack_commitments`
entry commits, under one root, one value for every pack whose result the publisher committed since
the last entry of this type: a value made from the digest of that pack's result. From this entry on,
the publisher cannot change the result of a pack it covers without the change showing to anyone who
holds that pack's value. *(Informative. A pack's **result** is the document the publisher's
database commits when it resolves a paid pack: the cards the pack holds and the randomness they were
drawn with. The publisher calls it the pack's manifest, and this document does not define it. The
publisher is to write one `pack_commitments` in each scheduled daily run, before that run's
`daily_root`. It wrote its first on 2027-01-02: §12.)*

**The entry.** At `formatVersion` 4 with `entryType` `"pack_commitments"`, every member of §6.1 that
format 4 defines is present, `drawOpenSeq` included, and a verifier MUST refuse as **malformed** an
entry where any of these does not hold:

| Member | Value |
|---|---|
| `leafCount` | a power of two, `256 ≤ leafCount ≤ 2^30`: the number of values under the root, and never a number of cards or of packs |
| `merkleRoot` | 32 bytes, bare hex: §5.1's `merkleRoot` over the `leafCount` values (below). Nothing under it is published, so a verifier compares it with nothing |
| `tierStats` | present, and exactly `[]` |
| `correctsSeq` | `0` |
| `correctionReason` | `""` |
| `salt` | at least 16 raw bytes, bare hex *(the publisher draws 32, fresh, per entry; no holder commitment uses it)* |
| `drawOpenSeq` | **present**, and the integer `0` |

§6.3 hashes it under the format-4 layout as every other type, with byte **10**: with a 32-byte salt,
168 bytes (§13.35). **At formats 5 and 6 the type is registered and not implemented** (§6.2c): an
unsupported type, capability. The bounds on `leafCount` are part of this type at this format, as
§6.2b's k is part of format 3: a publisher that wants another floor needs a new format or a new
type, never a configuration change.

**The values, and the root.** Each of the `leafCount` values is 32 bytes, and is one of two things:

```
packValue = SHA256( utf8("scorch:pack-line:leaf:v1")   // 24 bytes, ASCII, NO length prefix
                 || packNonce                          // 32 raw bytes
                 || resultDigest )                     // 32 raw bytes: 88 bytes hashed in all
```

- a **pack's value**, `packValue`, where `resultDigest` is the SHA-256 of the pack's result, the
  exact bytes the publisher committed, and `packNonce` is 32 bytes the publisher draws for that
  pack, unpredictable to anyone else, used for nothing else and never published;
- or **padding**: 32 bytes that nobody without the publisher's secrets can tell from a pack's value.

The root is `merkleRoot([leafHash(v0), …, leafHash(vN−1)])` with §5.1's `leafHash` and `merkleRoot`,
each value taking the place of `b`, as a slot's commitment does in §6.2q. The publisher MUST order
the values by their bytes, ascending, so that a value's place says nothing about when its pack was
sold, and MUST NOT put two equal values under one root. **The publisher MUST put each pack under
exactly one entry**: the first written after its result was committed.

**The number of packs is not published.** The root is over `leafCount` values, a power of two of at
least 256, and an unpublished number of them are padding that nobody without the publisher's secrets
can tell from a pack's value. The publisher writes an entry whether or not any pack was resolved. So
an entry does not say how many packs it covers, or that it covers any. *(Informative: the publisher
is to use 256 until one entry covers more packs than that, and then the smallest power of two that
holds them. Why padded: an audit path to this root has one sibling per level, so without padding
every holder's path would give that day's number of packs to whoever holds it. Why a nonce: a path's
siblings are hashes over other packs' values, and without a nonce anyone who could guess another
pack's result could confirm it.)*

**What it means.** The publisher committed, at this `seq`, a set of pack results under one root, and
it cannot restate any of them without the change showing to whoever holds that pack's value.

**What it does not commit:** how many packs it covers, or which; anything about a pack's contents,
its buyer or its order; that every pack the publisher resolved is under some entry; and **when any
pack was resolved. In particular it does not show that a pack's result, or the commitment that fixed
which randomness the pack would use, existed before that randomness was public.** The entry is
written after both, up to a day later. That a pack was committed before its randomness is the
publisher's own statement, kept by its database, and nothing published lets a stranger check it.

A verifier MUST NOT report a `pack_commitments` entry, or an external attestation of one, as showing
that a pack was fair, that it was drawn from the randomness it names, or that it was fixed before
that randomness.

**What a verifier can establish, and what it cannot.**

1. **A correctly encoded and chained entry** — established by C1 and C2: its hash reproduces under
   the v4 preimage with byte 10, its members hold the table above, and it links and orders.
2. **That a given pack is under it** — **not established by anything this revision defines.** No
   artifact here carries a pack's value, its nonce, its result or an audit path, and a verifier asks
   no origin for one. The revision that defines one MUST bind it to this construction: the value
   recomputed from the result's bytes and the nonce, and §5.3's `verifyInclusion` of
   `leafHash(packValue)` with `treeSize` this entry's `leafCount` against this entry's `merkleRoot`.
3. **That a pack was resolved fairly, from the randomness it names, or before that randomness was
   public** — **not established, and not by a later revision that only adds the path**: §11's
   limit 20.

**No leaf set, no document, no proof.** A `pack_commitments` commits a root and publishes nothing
under it: §9.2 serves no leaf set for its `seq`, §9.3 finds no card in it and §9.6 serves no
document. One offered for it is a document the format cannot carry, refused as §7.3 and §9.6 refuse
one for a draw entry or a `card_supersession`. The walk (§9.1) serves the entry whole, like every
element.

**No lifecycle.** §6.4 asks nothing of a `pack_commitments` beyond its first two passes. Any number
of them may stand in a run, the first entry included, anywhere except between a carrier and the last
of its companions (§6.2r's companion rule). One written there leaves that carrier short of its
companions and the `card_supersession` entries after it no carrier's, and §6.2t's rule 5 finds both
as it would with any other entry in that place: this type adds no rule of its own. No entry refers
to one and it refers to none. **A day without one is not a finding**, and neither is two on one day:
when the publisher began writing them, and whether a run of its job was missed, are not in the
format. A verifier MUST NOT count a `pack_commitments` as a whole-ledger entry, compare its
`leafCount` with any leaf set, or read its `leafCount` as supply.

### 6.2y The sealed entry-set digest (1.37)

**What a close's document at version 2 states in place of a count and a §6.2g digest.** One 32-byte
value over the number of digital entries, their §6.2l sealed identifiers, and a **nonce** that the
publisher makes for that close and keeps. **A verifier never computes one**: no artifact carries the
nonce, the count or the identifiers. The construction is here so that the publisher and anyone it
hands them to compute the same value.

```
sealedEntrySetPreimage =
    utf8("scorch:sealed-entry-set:v1")  // 26 bytes, ASCII, NO length prefix, not NUL-terminated
 || u8(3)                               // §6.2c's byte for draw_digital_close, the only type that has one
 || u64(drawOpenSeq)                    // the close's own drawOpenSeq
 || closeNonce                          // exactly 32 raw bytes, NO length prefix
 || u64(n)                              // the number of digital entries
 || lp(utf8(id_1)) || … || lp(utf8(id_n))

sealedEntrySetHash = "sha256:" || hex(SHA256(sealedEntrySetPreimage))    // 71 characters, lowercase hex
```

- **The identifiers** are the §6.2l sealed identifiers of the close's members, under §6.2g's rules 1 to 4:
  strictly ascending in the order of their UTF-8 bytes, none twice, and `n` may be `0`. So a close of
  `n` entries hashes `75 + 68n` bytes.
- **The nonce** is 32 bytes from a cryptographically secure random source, made for one close and used for no
  other. It is hashed as bytes, never as hex. The publisher MUST keep it with the close's members for as
  long as it keeps them, because without it nobody can recompute the digest, and MUST NOT publish it.
  Whoever holds it can test any count for which they can name the identifiers, and **zero needs no
  identifier at all.**

**Why a nonce, where §6.2l needs none.** §6.2g's digest of an empty set depends only on values the entry
publishes, so anyone could compute it and see that a close held nothing, though its document stated no
count. The nonce makes the digest of an empty set as unguessable as any other. The document is the
same size for every close, and the entry around it says nothing of the number either (`leafCount` is `0`,
always).

**What a verifier checks:** the member's form, in the document bound to the entry's slot (§6.2f), and
nothing more. It MUST report that the count was not shown, and it MUST NOT compare the digest with
§6.2g's empty-set digest, report it as recomputed, or say anything about the number of digital entries.

**The version.** Version 1 is the tag `scorch:sealed-entry-set:v1`. A later construction is a new tag and a
revision of this document. So is any document that would publish a close's nonce, and that one has to
say what publishing it gives away.

### 6.3 The entry preimage and the entry hash

```
entryPreimage =
    utf8("scorch:entry:v1")        // 15 bytes, ASCII, NO length prefix, not NUL-terminated
 || prevEntryHash                  // 32 raw bytes; 32 ZERO bytes when it is null
 || merkleRoot                     // 32 raw bytes
 || u64(seq)
 || u64(publishedAt)               // integer milliseconds
 || u64(leafCount)
 || u32(formatVersion)
 || u8(entryType)                  // §6.2c's byte: 0 daily_root, 1 correction, 2 draw_open,
                                   //   3 draw_digital_close, 4 draw_snapshot, 5 card_issuance,
                                   //   6 draw_void, 7 draw_reschedule, 8 supply_roster,
                                   //   9 card_supersession, 10 pack_commitments
 || u64(correctsSeq)               // 0 on anything but a correction
 || u32(len(utf8(correctionReason))) || utf8(correctionReason)
 || u32(len(salt))                 || salt        // 32 RAW BYTES, not 64 hex characters


 // --- formatVersion 2, 3, 4, 5 and 6. A v1 entry stops above. ---
 || u32(tierCount)                           // 0 on a card_issuance, a draw entry, a supply_roster,
                                             //   a card_supersession or a pack_commitments:
                                             //   tierStats []
 || for each tier, in the rarity enum's own order:
      u32(len(utf8(tier))) || utf8(tier)     // e.g. "legend"
   || u64(cards)
   || u64(distinctHolders)                   // formats 3, 4, 5 and 6: coarse — see §6.2b
   || u64(topHolderCards)                    // formats 3, 4, 5 and 6: coarse, jointly
   || u64(companyCards)                      // formatVersion 3, 4, 5 and 6; absent at 2

 // --- formatVersion 4, 5 and 6 EXACTLY. Formats 1, 2 and 3 stop above. ---
 || u64(drawOpenSeq)                         // §6.2e; 0 on a card_issuance, a draw_open and a
                                             //   pack_commitments,
                                             //   the open's seq on a close, a snapshot, a void
                                             //   or a reschedule; 0 on every type at format 6

 // --- formatVersion 6 EXACTLY (1.23). Formats 4 and 5 stop above. ---
 || lp(bytes32(supplyTag))                   // u32(32) || 32 RAW BYTES, not 64 hex characters:
                                             //   §6.2d, §6.2q, §6.2r

entryHash = hex(SHA256(entryPreimage))
```

**At format 4 the tier tail is format 3's, byte for byte and rule for rule** — the same five-member
tuple and §6.2b's coarse rules — and then one `u64` follows it. No type this document implements at
format 4 carries a tier, so for a `card_issuance`, every draw type and (1.32) a `pack_commitments`
alike the tail is `u32(0)`
followed by `u64(drawOpenSeq)`: with a 32-byte salt the whole preimage is **168 bytes**, and §13.10,
§13.13, §13.14, §13.17, §13.25 and §13.35 give every one of them.

**At format 5 the preimage is format 4's, byte for byte, but for `u32(5)` (1.18)** — for every type
implemented there. A format-5 `daily_root` or `correction` (1.19) carries its tier lines in the tail,
as a format-3 entry does, and then `u64(drawOpenSeq)`, which is `0` (§6.2n); §13.24 gives one,
segment by segment. The same members
in the same places, the same tier tail and the same `u64(drawOpenSeq)` last, so a format-5
`card_issuance` is also 168 bytes with a 32-byte salt (§13.23). What format 5 changes is behind the
root, not in this preimage — the leaf the root is the hash of (§0.3, §6.2m) — so every byte here is
published on the entry, and a format-5 entry hash reproduces from §9.1 alone, before its leaf is
published or if it never is. The version word is what commits the leaf encoder: the same members
hashed as format 4 give another entry hash (§13.23's N07b).

**At format 6 the preimage is format 5's, byte for byte but for `u32(6)`, and then one
length-prefixed field: the entry's `supplyTag`, as 32 raw bytes (1.23)** — decoded from its hex first
(§0.1), and last, where every earlier format ends. No type this document implements at format 6
carries a tier, so the tail is `u32(0)`, `u64(0)` and `u32(32)` followed by the 32 bytes: with a
32-byte salt the whole preimage is **204 bytes**, and §13.28 gives every one of them for each of the
three types. The layout is the format's and not the type's, as `drawOpenSeq`'s place is: a
`supply_roster` hashes 32 zero bytes there (§6.2q). **A verifier MUST refuse a `supplyTag` that is not
exactly 32 bytes rather than hash one**, and the version word commits the layout as it does at format
5 — the same members restated as format 5 leave the field out and give another hash (§13.28's X29e).

**The domain tag stays `scorch:entry:v1` at every version, and that is deliberate rather than an
oversight.** The tag is inside the bytes being hashed, so it can never tell a reader which layout
to apply — `formatVersion` does that, and it is published (§0.3). Moving the tag would change
every hash while solving nothing.

- **Genesis is 32 zero bytes, not an absent field.** Every entry hashes over the same field
  widths, so the first entry is not a special case.
- `entryType` is one byte, not a string. The mapping is §6.2c's table, permanent:
  `daily_root → 0`, `correction → 1`, `draw_open → 2`, `draw_digital_close → 3`,
  `draw_snapshot → 4`, `card_issuance → 5`, `draw_void → 6`, `draw_reschedule → 7` (1.20),
  `supply_roster → 8` and `card_supersession → 9` (1.23), and `pack_commitments → 10` (1.32). A verifier
  MUST NOT hash a type it does not implement under any byte.
- `correctionReason` is length-prefixed by its **UTF-8 byte length**, not its character count.
  It and every tier name are `utf8` of the string exactly as received (§0): never normalised, so
  two reasons that render alike and differ in Unicode form give two entry hashes (§13.26). An
  entry in which either holds an unpaired surrogate has no preimage and is malformed (1.21 says
  so; JSON can carry one, and UTF-8 cannot).
- `salt` is last only for historical reasons; both variable-width fields are length-prefixed,
  which is what makes their relative order irrelevant to unambiguity.

**The preimage — not the hash — is what external attestations are about.** See §10.1.

### 6.4 The chain verification algorithm

`verifyChain(entries)` takes a run of entries and returns `{ ok, problems, missing }`, collecting **every**
problem rather than the first: a reader fixing one at a time learns nothing about whether the
rest of the chain is sound.

**The run MUST already be in ascending `seq` order and a verifier MUST NOT sort it.** Sorting a
chain served out of order hides a defect in the publisher and, worse, turns a genuinely truncated
or interleaved response into a clean report. A run not in ascending order is a **malformed
document**, reported as such and distinctly from a sequence gap.

**Three classes, three lists (1.25).** `problems` holds **integrity** findings and nothing else: what
the run's own members contradict. `missing` holds **availability** findings: what a check needed and
the run handed over does not hold — any entry at all, the entries before its first, or the entry a
correction or a draw entry names. `unsupported` holds **capability** findings. A run with anything in
`missing` was not shown whole, so `ok` is false; it was not shown damaged either, and a verifier MUST
NOT report an item of `missing` as an integrity finding. *(Until 1.25 the algorithm put `missing`'s
items into `problems`, which it called integrity findings; §6.4's prose and its table said
availability, and that is what they are.)*

`verifyChain` returns those **and a capability channel**. Version 1.2 gave it only
`{ok, problems}` and hardcoded the v1 wording, so §0.3's three requirements — read the version,
report an unimplemented one as capability, name the layout applied — reached none of the algorithm
this section makes normative. An implementation following §6.4 literally could not satisfy §12's
C9, which §12 marks serviceable.

**And no element leaves the run.** 1.6's algorithm took `e.seq`, `e.prevEntryHash` and
`e.publishedAt` for granted on every element, and said nothing about an element that could not be
read; an implementation that dropped a refused element from the run made its successor compare
against the element before it. The second pass below is the correction, and it reads only
envelope members (§0.4) so that it can run over every element.

```
verifyChain(E):                  # E: the elements of §9.1's run — every page's `entries`, in
                                 #   the walk's order (1.16) — as received
    problems    = []             # INTEGRITY findings about the record, and only those
    missing     = []             # AVAILABILITY: what the run handed over does not hold (1.25)
    unsupported = []             # CAPABILITY: entries this build cannot read (1.6's `unreadable`,
                                 #   now naming a format OR a type: §0.5 steps 2 and 3)
    notRun      = []             # comparisons that could not run, and why: stated, never scored

    if E is empty:
        return { ok: false, problems, missing: [ "nothing was verified" ], unsupported, notRun }

    # Pass 1 — classify every element (§0.5). NOTHING IS REMOVED FROM E: an element
    # keeps its position whatever its class, and pass 2 reads its envelope like anyone's.
    for each element x of E, in order:
        class = classify(x)                                   # §0.5 steps 1-4
        if class is MALFORMED:
            problem("malformed: " + the rule it broke)        # ONE problem for the element
        else if class is UNSUPPORTED_FORMAT or UNSUPPORTED_TYPE:
            unsupported.append(x.seq, why)                    # CAPABILITY, never integrity
        else:
            if entryHash(x) under §6.3's layout for x.formatVersion != x.entryHash:
                # NAME THE LAYOUT. A verdict that does not say which encoder
                # produced it cannot be told apart from a verdict about the record.
                problem("does not reproduce under the v" + x.formatVersion + " preimage")

    # Pass 2 — position, link and order over EVERY element, from envelope members only.
    # A comparison runs only when every member it reads is readable (§0.4) on both
    # sides; otherwise it goes to notRun, naming the member, and is NOT a problem.
    for i, e in enumerate(E):
        if i == 0:
            if e.seq != 1:  missing.append("not a chain from genesis — this run starts at seq N")
            continue
        p = E[i-1]
        if e.seq != p.seq + 1:                problem("sequence gap")
        if e.prevEntryHash != p.entryHash:    problem("link mismatch")
        if e.publishedAt < p.publishedAt:     problem("publishedAt precedes predecessor")

    # Pass 3 — a correction's target, for SUPPORTED corrections only: only there does
    # correctsSeq mean what §6.2 says. The target is sought among EVERY element with a
    # readable seq — malformed and unsupported ones included, because they are in the log.
    for each supported element e with e.entryType == "correction":
        if no element of E has a readable seq equal to e.correctsSeq:
            missing.append("corrects an entry not in this log")

    # Pass 4 (1.9; voids 1.12; reschedules 1.20) — a close's, a snapshot's, a void's or a
    # reschedule's open, for SUPPORTED ones only: only there does drawOpenSeq mean what §6.2h
    # says. §6.2h already refused 0 and anything >= seq.
    for each supported element e with e.entryType in ("draw_digital_close", "draw_snapshot",
                                                      "draw_void", "draw_reschedule"):
        t = the element of E whose readable seq is e.drawOpenSeq
        if there is none:          missing.append("follows an open not in this log")
        else if t is not supported: notRun("what entry drawOpenSeq names is not readable")
        else if t.entryType != "draw_open":
                                   problem("follows an entry that is not a draw_open")
        else: the pair (e, t) goes on to the lifecycle below
    for each supported draw_open o, over the closes, snapshots, voids and reschedules that named
                                     it, in run order:
        if more than one close:    problem("a second close of one open")  # at each one after the first
        if more than one snapshot: problem("a second snapshot of one open")
        if more than one void:     problem("a second void of one open")
        for its FIRST snapshot s, against its FIRST close:
            if that close comes after s:  problem("a snapshot before its open's close")
            else if it has no close:
                if the run from o to s is gapless and every element between them is supported:
                                          problem("a snapshot without its open's close")
                else:                     notRun("the close may be in a gap or unreadable")
        for its FIRST void v, against its FIRST snapshot (1.12) — the same rule, one step on:
            if that snapshot comes after v:  problem("a void before its open's snapshot")
            else if it has no snapshot:
                if the run from o to v is gapless and every element between them is supported:
                                          problem("a void without its open's snapshot")
                else:                     notRun("the snapshot may be in a gap or unreadable")
        for its FIRST reschedule q, against its FIRST snapshot (1.20) — the void's rule exactly:
            if that snapshot comes after q:  problem("a reschedule before its open's snapshot")
            else if it has no snapshot:
                if the run from o to q is gapless and every element between them is supported:
                                          problem("a reschedule without its open's snapshot")
                else:                     notRun("the snapshot may be in a gap or unreadable")
        if it has a void v and a reschedule (1.20) — any number of reschedules is never a problem:
            if v comes after its FIRST reschedule q:
                                          problem("a void after its open's reschedule")    # at v
            else:                         problem("a reschedule after its open's void")    # at q

    return { ok: problems is empty and missing is empty, problems, missing, unsupported, notRun }
```

**`ok: true` with a non-empty `unsupported` means *"no integrity failure was found in what could
be read"*, and a verifier MUST NOT report it as verified.** `notRun` is part of the result: a
comparison that did not run is reported as not run, never as held (§12's C2).

**A refused entry keeps its place, and that is what stops one defect becoming three.** Measured on
the reference verifier before this rule: a format-3 entry at `seq` 2 whose `merkleRoot` is
uppercase hex was refused — correctly, as malformed — and **dropped**, so `seq` 3 was compared
with `seq` 1 and the report added a false *"sequence gap: 3 follows 1"* and a false link mismatch
(§13.12's V10a). The verdict was right and the findings were not: §6.5 forbids inflating one break
into several, and a reader who counts three problems looks for three causes. So, for an element
refused at §0.5 step 1, 3 or 4, or unsupported at step 2 or 3:

| | Usable | Not usable |
|---|---|---|
| **Sequence continuity** | its `seq`, when readable | — |
| **Predecessor linkage** | its `entryHash` as the target of its successor's link; its `prevEntryHash` as the source of its own — each when readable, compared **as published** (§6.5: a link points at the stored hash) | — |
| **Order** | its `publishedAt`, when readable | — |
| **Its own hash** | — | never recomputed: an unsupported entry's layout is unknown, and a malformed one's inputs are refused. Its `entryHash` is a published value, not a checked one |
| **Everything else it carries** | — | not interpreted (§0.4): not a correction's `correctsSeq`, not a salt for C8, not a binding target beyond the envelope |

**The original finding stands, and is the only one the element contributes.** A malformed element
is one integrity problem; an unsupported element is one capability finding. A comparison that
cannot run because the element's member is unreadable is listed in `notRun` and contributes
nothing — neither a pass nor a failure (§13.12's V10b). What remains in `problems` after that is
a genuine relationship failure, and §6.5 says when one edit legitimately produces more than one.

Three behaviours are counter-intuitive and all deliberate:

- **An empty run is `ok: false`.** `ok` means *"I checked this and it holds"*, and over zero
  entries nothing holds. An empty array is also the likeliest accident in the wild — a failed
  fetch, a wrong URL, a renamed JSON field, a filter that matched nothing — and printing a green
  tick for it is the strongest possible claim on the weakest possible evidence.
- **A run that does not begin at `seq == 1` is `ok: false`**, reported as a *fragment* — in `missing`,
  availability — rather than as corruption. Verifying a suffix proves the suffix is internally consistent and says nothing
  about the head it descends from — precisely the reassurance a reader would take from it. **The
  verifier continues and reports every other finding**; the fragment note must therefore be
  worded so it cannot be read as a verdict about the rest. (1.0 justified this by saying the
  check fires "before a single hash has been recomputed", which describes an early return the
  algorithm does not perform and would have led an implementer to lose every later finding.)
- **Equal `publishedAt` between neighbours is permitted**; only strictly backwards is a problem.
  A backfill seeding several entries in one run can land them inside one millisecond, and a
  public verifier crying tampering over a legitimate seed is a worse failure than not catching an
  implausible clock.

The `correctsSeq < seq` test lives in §6.2, where it refuses to hash, and is deliberately not
repeated here: repeating it reports two problems for one defect.

**The fourth pass (1.9) is a draw's lifecycle, read from the chain alone**, and each rule in it is
one finding for one defect:

| Found | Class |
|---|---|
| a supported close, snapshot or void whose `drawOpenSeq` names no element of the run | **availability** — the run does not reach back far enough, the same fact as a correction's absent target and a fragment |
| … names an element that is malformed or unsupported | **not run**, listed: what that element is cannot be read |
| … names a supported entry that is not a `draw_open` | **integrity** |
| a second close, or a second snapshot, naming one open | **integrity**, once at each entry after the first |
| an open's first snapshot before its first close | **integrity**, at the snapshot |
| an open's snapshot with no close of it in the run, the run between them gapless and every element there supported | **integrity**, at the snapshot — the close's place is between them, and nothing there is one |
| … with a sequence gap between them, or an element there that is malformed or unsupported | **not run**, listed: the close may be in the gap — which is pass 2's one problem — or be that element |
| a second void naming one open (1.12) | **integrity**, once at each void after the first |
| an open's first void before its first snapshot (1.12) | **integrity**, at the void |
| an open's void with no snapshot of it in the run, the run between them gapless and every element there supported (1.12) | **integrity**, at the void |
| … with a sequence gap between them, or an element there that is malformed or unsupported (1.12) | **not run**, listed: the snapshot may be in the gap or be that element |
| an open's first reschedule before its first snapshot, or with no snapshot of it in the run, the run between them gapless and every element there supported (1.20) | **integrity**, at the reschedule |
| … with a sequence gap between them, or an element there that is malformed or unsupported (1.20) | **not run**, listed |
| an open with a void and a reschedule, the void after the first reschedule (1.20) | **integrity**, once, at the void |
| … the first reschedule after the void (1.20) | **integrity**, once, at that reschedule |
| a second, third or any later reschedule of one open (1.20) | **nothing** — there is no cap (§6.2o) |

*Why the chain can ask this.* A close and a snapshot are each written once per promotion, in that
order, after its open (§6.2h, §6.2i), and `drawOpenSeq` is inside both their hashes, so a second
snapshot is a second frozen set for one draw — the restatement this log exists to make visible —
and one before its close commits the final set before the digital set was. A void is written at
most once per promotion, after its snapshot (§6.2k): a second is a second voiding of one promotion,
and one before any snapshot voids a commitment that does not yet exist. A reschedule (1.20)
supersedes a round its snapshot or an earlier reschedule committed, so one before any snapshot
supersedes nothing; and a void and a reschedule are exclusive — a voided promotion is never drawn,
so it has no round to replace, and a promotion whose round was replaced is never voided (§6.2o) —
so whichever came second contradicts the first. *(Which snapshot the void names, and which round,
are in its document; C13 checks them, §6.2k. Which round a reschedule supersedes is in its document;
C15 checks it, §6.2o.)* **What the pass does
not ask:** whether an open has a close or a snapshot at all (a promotion still open has neither, and
a log is read at any moment), anything about instants, or anything any document says. A rule about
the documents is §6.2f's binding; a rule about the chain is here.

**The supply rules of entry format 6 are not a pass of this algorithm (1.23).** `verifyChain` reads a
format-6 element as it reads any — class, hash, position, link and order — and asks nothing about
tags, rosters or generations. §6.2t's scan and §6.2s's evidence are asked afterwards, and what they
may conclude depends on what this algorithm returned: only a run it found whole supports the
statement that something is *absent* from the log.

### 6.5 What a chain break looks like, precisely

**Editing a *content* field of entry *n* — `merkleRoot`, `leafCount`, `salt`, `formatVersion`,
`entryType`, `correctsSeq`, `correctionReason`, and at format 6 `supplyTag` (1.23) — produces exactly
one problem**, not *N − n*:

- Edit the field and leave the stored hash → **that entry** stops reproducing. Entry *n+1*'s link
  still matches, because it points at entry *n*'s **stored** hash and only a field was edited.
- Edit the stored hash too → **the successor's link** breaks instead.

One visible break is entirely sufficient to catch a tamper, and a verifier MUST NOT inflate it to
"every entry after it": that is an overclaim, and this specification forbids overclaims in terms.

**The same holds when the entry cannot be hashed at all.** An entry refused as malformed is one
problem, and an entry in a format or type this verifier does not implement is one capability
finding; neither adds a sequence gap or a link mismatch at its neighbours, because §6.4 keeps it in
the run. *(Under §0.5 an edit to `formatVersion` — or, at an open format, 4, 5 or 6, to `entryType` — can
make an entry unsupported rather than non-reproducing. That is still exactly one finding, of the
capability class, and §0.5 says what that costs.)*

**Editing a *backward-facing* field produces more than one, and 1.0 wrongly generalised from the
content case.** Changing `seq` breaks the link to the predecessor *and* the successor's arithmetic
*and* the entry's own hash — three problems for one edit. That is correct behaviour; it is only
the claim of exactly-one that was wrong.

**The newest entry is the exception.** Rewrite a head field and recompute its stored hash, and the
forward-facing content goes through with no problem reported, because nothing downstream refers to
it. What is still caught on the head is the backward-facing half: `seq` (a gap), `prevEntryHash`
(a link mismatch), and a `publishedAt` moved backwards.

**All three of those are comparisons against a predecessor, so on a chain of length one they do
not exist.** A log on its first day has every field of its only entry freely rewritable with a
recomputed hash, and nothing in the arithmetic objects. Closing that is what external anchoring
(§10) is for — a head nobody has observed can have its contents replaced silently — and a
one-entry log is exactly when a reader should look hardest at whether anyone outside has recorded
it.

---

## 7. The leaf-set document

The document a stranger downloads to check a root against the cards behind it.

### 7.1 Shape

```json
{
  "entryHash": "<hex>",
  "leafCount": <int>,
  "leafFormatVersion": <int>,
  "leafSetFormatVersion": <int>,
  "leaves": [
    {
      "artworkContentHash": "sha256:<hex>",
      "editionId": "<uuid>",
      "holderCommitment": "<hex>",
      "issuedAt": <int ms>,           // leaf formats 1-4 only; MUST NOT appear at leaf format 5 (1.19)
      "leafNonce": "<hex>",           // leaf format 4 only (1.18); absent below
      "metadataContentHash": "sha256:<hex>",
      "serialNo": <int>
    }
  ],
  "merkleRoot": "<hex>",
  "publishedAt": <int ms>,
  "salt": "<hex>",
  "seq": <int>
}
```

Serialized with SCJ (§1), which is what fixes the key order shown — both for the envelope and
within each leaf. Leaves appear in **canonical order** (§3.3) and are hashed as received (§3.4).

- **Content hashes are published prefixed, always.** The leaf encoder accepts both spellings and
  normalises, so both produce the same root — and different document bytes, hence a different
  digest. An ambiguity surviving to the publication boundary is one two honest implementations can
  disagree about, so the boundary picks one.
- `holderCommitment` is published **bare**, and so, at leaf format 4, is `leafNonce` (§2.1, §3.1).
  SCJ's key order puts it between `issuedAt` and `metadataContentHash`.
- The document carries **no** `prevEntryHash`, `formatVersion`, `entryType`, `correctsSeq`,
  `correctionReason` or `drawOpenSeq`, so on its own it contains **insufficient information to
  rebuild the entry preimage of §6.3**. Those come from the entries document (§9.1).
- **`leafFormatVersion` is the LEAF format (§0.3)**, not the entry format. A `card_issuance`'s
  leaf set is this same document with one leaf, `leafCount` 1 and `leafFormatVersion` **3**, bound
  to an entry at `formatVersion` 4 (§6.2d) — or, at `formatVersion` 5 or 6, `leafFormatVersion` **4**,
  its one leaf carrying the issuance's `leafNonce` (§6.2m). **A format-5 `daily_root`'s or
  `correction`'s leaf set** is this same document at `leafFormatVersion` **5** (1.19): the listing
  (§6.2n), every leaf the five members `artworkContentHash`, `editionId`, `holderCommitment`,
  `metadataContentHash`, `serialNo`, in that order.

### 7.2 Parsing

A verifier MUST be **strict** on every field and MUST NOT coerce. A verifier that reads a missing
`serialNo` as zero, or a string `issuedAt` as a date, produces a root that does not match and
reports an honest log as broken — which costs more trust than failing loudly. Every refusal
should name the field.

Required checks:

- the document is a JSON object (not an array, not `null`);
- `leafSetFormatVersion` is an integer and equals the version this verifier implements —
  otherwise a **capability** failure;
- `leafFormatVersion` likewise, and separately: it selects the encoder of §3.2. **One this verifier
  does not implement is classified by the chain's entry at the document's `seq` (1.25)**:
  - **that entry is supported (§0.5): the document is malformed** — integrity. §0.3's table gives
    the leaf format of that entry's leaves, or says it has none, and this is not it;
  - **it is unsupported, or was refused as malformed: its `entryHash` and `publishedAt` are compared
    with the document's, as §7.3 has any leaf set's (1.26).** A difference is **integrity**, and the
    document is then not also reported as one that may be intact. Where neither differs, or the entry's
    own member is not readable (§0.4) and so is not compared, it is a **capability** failure, never an
    integrity one;
  - **the run holds no entry at that `seq`: a capability** failure, never an integrity one. (1.0's
    required-checks list omitted the version, which would have made a routine leaf-format bump read as
    tampering on every historical entry.)

  In every case no leaf is read and no root recomputed. **`leafFormatVersion` governs the elements of
  `leaves` and nothing else (§0.3), so every other member is held to this section all the same
  (1.26)**: present, of its type and inside its range, `entryHash`, `merkleRoot` and `salt` bare
  lowercase hex (§2.1), `leaves` an array and `leafCount` its length. One that is not makes the document
  malformed, whatever the chain holds. `seq` is an integer from 1 to 2^53−1, or the document is malformed.
  `leafSetFormatVersion` is asked before both, **and before any other member is required**: in a version
  of the document it cannot read, a verifier does not know what `seq` is, nor that there is one. A leaf format this verifier does implement goes on, and whether it is
  the RIGHT one is §7.3's question;
- `leaves` is an array; every element is an object carrying all six fields — all seven at leaf
  format 4, `leafNonce` among them (1.18) — with the right types and inside their ranges. The
  member set is the declared `leafFormatVersion`'s: a leaf-format-4 leaf without `leafNonce` is
  malformed, and a member of that name on a leaf at an earlier leaf format is one that format does
  not define, which is not read. **At leaf format 5 (1.19) the member set is five, without
  `issuedAt`, and a leaf carrying a member named `issuedAt` is malformed** — the one member a leaf
  format does not define that is refused rather than left unread, because it cannot change the root
  and is the correlation the format removes (§3.1);
- `leafCount` is an integer and **equals `len(leaves)`**. A declared count disagreeing with the
  array it carries is the cheapest possible tamper and would otherwise be caught only indirectly
  via the root;
- the leaves are in canonical order (§3.4) and carry no duplicate (§3.5).

> **Why the chain decides, and neither rule wins outright (1.25).** *A capability
> limit must not hide tampering*: if the number alone decided, changing one digit of a tampered leaf
> set would turn FAILED into INCOMPLETE beside an entry the verifier reads in full. *A verifier must
> not call a document corrupt because it lacks a future encoder*: and it does not, because no encoder
> could help. A later leaf format comes with a later entry format or a type not implemented before,
> whose entries this verifier reads as unsupported, and there the answer is capability. The row §0.3
> gives an implemented format and type is never changed (§0.3: a format change starts a new version).
> *A supported entry's binding stays enforceable*: §7.3's sixth comparison has one answer for every
> number that is not the table's, implemented or not. And *the same question has one answer in both
> documents*, beside a supported entry: §8.2's question 5 is this rule, for a proof. **A verifier that implements only some of
> the table's leaf formats** reports as capability a document that declares the RIGHT one, where it
> lacks it; one that implements this document lacks none.
>
> **Why the envelope is compared beside an entry that is not supported (1.26).**
> 1.25 left it open, and the same four principles answer it. *A capability limit must not hide
> tampering*: a leaf set naming another entry's hash read FAILED at a leaf format the verifier has, and
> INCOMPLETE once that one number was edited. *A document is not corrupt for want of an encoder*:
> `entryHash` and `publishedAt` mean the same at every format an entry can have (§0.4) and at every leaf
> format, because the document's own version governs them, so comparing them needs no encoder, and an
> honest leaf set of a future format agrees with its entry on both. *Binding stays enforceable* as far
> as it is known: §7.3's one rule, compare every member both sides carry whose meaning is known, now has
> no exception. *Future formats stay coherent, and the same question has one answer in both documents*:
> §8.2 compares a proof's envelope in that same position. **What is still a limit, and must be**:
> whether the leaves are the ones the root was built from. A verifier without the encoder cannot say, so
> a leaf set altered only in its leaves, and declaring a leaf format the verifier lacks, reads INCOMPLETE
> beside such an entry — never VERIFIED.

### 7.3 Binding to the chain

Recomputing the root and comparing it to **the root declared in the same document** shows only
that the document is *internally consistent*. Regenerate it with one leaf removed and a
recomputed root and that check passes. **An internal mismatch is nonetheless an integrity failure
and MUST be reported as one** — 1.0 said the internal check "shows only" internal consistency and
never said a failure mattered.

**The binding that matters is to the chain**, and it is the verifier's job, not the document's.
The document is bound to the entry whose `seq` equals its own. **What is compared depends on
whether that entry is one the verifier supports (§0.5)**, and the rule is one rule: compare every
member both sides carry whose meaning is known for that entry.

**Against a supported entry**, a verifier MUST compare all five shared fields, and the sixth
binding §0.3 defines:

| Document field | Entry field | |
|---|---|---|
| `entryHash` | `entryHash` | envelope (§0.4) |
| `publishedAt` | `publishedAt` | envelope |
| the **recomputed** root | `merkleRoot` | |
| `salt` | `salt` | |
| `leafCount` | `leafCount` | |
| `leafFormatVersion` | **§0.3's leaf format for the entry's format and type** — not its `formatVersion`: 3 for a format-4 `card_issuance`, 4 for a format-5 or a format-6 one, 5 for a format-5 `daily_root` or `correction` | new in 1.7 |

1.0 required only the root and `entryHash`. The `salt` binding is the one that bites: a reader
performing the house-holdings check (§11.5) takes the salt from **this** document, and a salt
differing from the committed one yields "no chase serials in the disclosed accounts" for purely
arithmetic reasons, on a document that otherwise verifies.

**The `leafFormatVersion` binding is new, and the root does not make it redundant.** Every leaf
carries its format in its first four bytes, so a wrong `leafFormatVersion` usually changes the
recomputed root — **unless there are no leaves**. A zero-leaf document's root is `SHA256("")` at
every leaf format, so a zero-leaf leaf set declaring the wrong one binds on all five of 1.6's
comparisons (§13.12's V11a). And it is compared with the TABLE, never with the entry's
`formatVersion`: at formats 4 and 5 those honestly differ (V11b; §13.23's N01). *(1.18: a format-5
entry's leaf set served at leaf format 3, its nonce dropped, fails this binding and the root's —
§13.23's N04c. 1.19: so does a format-5 listing served at leaf format 3 with its instants restored —
§13.24's L05. 1.25: a document in a leaf format the verifier does not implement fails it too, and is
refused as malformed before the other five are asked — §7.2, §13.30's LF01.)*

**Against a supported entry whose type commits no leaves** — a draw entry, `draw_open`,
`draw_digital_close` or `draw_snapshot`, whose 32-byte slot is a document's digest (§6.2f, §6.2h,
§6.2i) — there is nothing to bind. §0.3 gives the type no leaf format and the
publisher serves no leaf set for it, so a leaf-set document offered for its `seq` is a document the
format cannot carry: a verifier MUST report the binding **failed** (integrity) and MUST NOT compare
any member, the recomputed root against the slot least of all — that would compare a Merkle root
with a document digest. **The same holds of a `supply_roster` and of a `card_supersession` (1.23)**,
whose slots are a document's digest and a generation commitment (§6.2q, §6.2r): neither has leaves,
and a leaf set offered for either is refused the same way. **So is one offered for a
`pack_commitments` (1.32)**: its slot is a Merkle root, but over values that are not leaves of this
format and that nothing publishes (§6.2x), so no leaf set can belong to it, whatever `leafCount` it
states. *(A leaf set carries no `supplyTag` and
none is compared: it is bound by the five fields above, and the entry's hash holds the tag.)*

**Against an entry the verifier does not support** — an unsupported format or type, or a malformed
entry — it MUST compare the envelope members the document carries, `entryHash` and `publishedAt`
(and `seq`, by which it was matched), and **MUST NOT compare `merkleRoot`, `salt`, `leafCount` or
`leafFormatVersion`**: what those mean at a format or type it cannot read is not known, so a
difference is not evidence and an agreement binds to nothing (§0.4; V11c, V11d). It MUST report
the binding as **incomplete** — a capability finding for an unsupported entry; for a malformed one
the entry's own finding is the one problem (§6.4) — and MUST still run the document's own checks:
§7.2, and the internal root, which depend only on the document's own `leafFormatVersion`. **The two
comparisons are made of a leaf set whatever leaf format it declares (1.26)**: in one the verifier does
not implement, the root is what it cannot recompute, and the document is a capability limit on its own
account when both comparisons hold (§7.2; §13.31's LF10 to LF13).

> **This settles an asymmetry 1.6 left between this section and §8.** A proof's embedded entry
> carries all five envelope members and is compared on all five against an unsupported chain entry
> (§8 step 6); a leaf set carries three — `seq`, by which it is matched, `entryHash` and
> `publishedAt` — and is compared on those three. The difference is in what the documents carry,
> not in how a verifier treats them. In particular, **a leaf set's
> `leafFormatVersion` is never compared with an unsupported entry's `formatVersion`** — they are
> different axes (§0.3), and an independent review that proposed comparing them could not have
> known that a supported format-4 entry's leaf set honestly declares 3.

### 7.4 The document's bytes

`SHA256(<the exact bytes received>)`, lowercase hex, is the document's digest. It appears as
`leafSetSha256` in a proof (§8) and in the `ETag` (§9.2). It is taken over the response body as
received, before any parsing and before any BOM is stripped; a served document MUST NOT carry a
BOM.

**Neither the digest nor the ETag is committed by anything.** Both are produced by the same
origin that produced the document, appear in no preimage and are anchored nowhere. They detect
transport corruption and nothing else — see §11.10.

---

## 8. The inclusion-proof document

The per-card proof. Everything needed to check it is in one response, so nobody has to fetch a
second document to finish the check.

```json
{
  "found": true,
  "proofFormatVersion": <int>,
  "leafFormatVersion": <int>,
  "entry": {
    "seq": <int>, "entryHash": "<hex>", "prevEntryHash": "<hex>|null",
    "merkleRoot": "<hex>", "leafCount": <int>, "salt": "<hex>",
    "publishedAt": <int ms>, "formatVersion": <int>,
    "entryType": "<a type §6.2c registers at formatVersion>",
    "correctsSeq": <int>, "correctionReason": "<string>",
    "tierStats": [ {"tier": "<string>", "cards": <int>,
                    "distinctHolders": <int>, "topHolderCards": <int>,
                    "companyCards": <int>   // formatVersion 3, 4, 5 and 6; absent at 2
                  } ] | null,
    "drawOpenSeq": <int>,                   // formatVersion 4, 5 and 6 only; absent below (§6.2e)
    "supplyTag": "<hex>"                    // formatVersion 6 only (1.23); absent below
  },
  "leaf": { "editionId": "<uuid>", "serialNo": <int>,
            "issuedAt": <int ms>,           // leaf formats 1-4; MUST NOT appear at 5 (1.19)
            "artworkContentHash": "sha256:<hex>", "metadataContentHash": "sha256:<hex>",
            "holderCommitment": "<hex>",
            "leafNonce": "<hex>" },        // leaf format 4 only (1.18); absent below
  "leafHash": "<hex>",
  "leafIndex": <int>,
  "treeSize": <int>,
  "auditPath": ["<hex>", ...],
  "leafSetSha256": "<hex>"
}
```

> **`tierStats` was missing from both shapes until 1.3, and it is the worst defect this document
> has had.** §6.1 and §6.3 put it inside the preimage; §8 and §9.1 drew the entry without it. A
> publisher following those shapes literally serves a v2 entry **whose hash nobody can recompute at
> all** — from the endpoint §9.1 marks REQUIRED and the response §8 promises is *"enough to redo
> both halves of the check"*. Two independent implementations built it that way and both reported
> **VERDICT: FAILED** on an honest log. It is `null` on a v1 entry and an array — possibly empty —
> **on a v2 or a v3 one**, matching §6.2's presence rule exactly.
>
> *(That sentence said "on a v2 one" until 1.5 — the exact v2-only wording §6.2 was corrected away
> from at 1.4 for making every honest v3 entry malformed to a conforming implementer. It sat one
> line above the paragraph below, which exists to warn about drawing format 3 incompletely, and
> claimed to match §6.2 exactly while stating the rule §6.2 had abandoned. The JSON shapes were
> updated and the prose between them was not.)*
>
> **AND IT HAPPENED AGAIN AT 1.4, ONE MEMBER DEEPER — `companyCards`, added here at 1.5.** Format 3
> put a fifth member in the preimage at §6.3 and named it in §6.2b, and §6.1's field table, §8's
> shape and §9.1's shape all still drew the four-member v2 object. Measured, not reasoned: a
> document in exactly the shape §9.1 drew, at `formatVersion` 3, was refused by the reference
> implementation as *"entry.tierStats[0] is missing the required field 'companyCards'"*. **Same
> defect, same document, four lines below this box warning about it.** A callout is not a
> mechanism: what stops the sixth member repeating this is §13's vectors covering every shape the
> document draws, which is the debt this box now names rather than implies.

- `entry` carries the **whole preimage input set** of §6.3, so a caller can recompute the entry
  fingerprint as well as the root. `correctsSeq` is `0` and `correctionReason` is `""` on every
  entry that is not a correction — **zero and empty rather than `null`**, matching what §6.3
  hashes, so a verifier reading these straight into the preimage does not have to translate a null
  first. **At formats 4, 5 and 6 that set includes `drawOpenSeq`, and at format 6 `supplyTag` too (1.23)** —
  a format-6 `entry` without it has no preimage and is malformed. `drawOpenSeq` the publisher emits on every
  format-4 `entry` — read from its source (§6.2e); it did not when this bullet first said so — and §6.2e says
  what a verifier does with a format-4 `card_issuance` served without it.
- `leafFormatVersion` is the **leaf** format (§0.3): **3** on a `card_issuance` proof beside
  `entry.formatVersion` 4, and **4** beside `entry.formatVersion` 5 or 6, where `leaf` carries the
  issuance's `leafNonce` (§6.2m). A `card_issuance` proof is a one-leaf proof — `treeSize` 1,
  `leafIndex` 0, an empty `auditPath`, and `leafHash` equal to `entry.merkleRoot` (§6.2d). Beside a
  format-5 `daily_root` or `correction` it is **5** (1.19), and `leaf` carries the listing leaf's five
  values, with no `issuedAt` — a member of that name there is malformed (§8.2's question 6).
- This document is **not SCJ** and is not hashed. It is an ordinary JSON response.
- `auditPath` is closest-sibling-first (§5.2).

A conforming verifier given this document MUST first classify it (§8.2), and given a supported one
MUST:

1. check that `leafFormatVersion` is **§0.3's leaf format for `entry`'s format and type**, and
   refuse the document if it is not. *(1.6 checked `leafFormatVersion == entry.formatVersion`,
   which refuses every honest `card_issuance` proof and accepts one declaring 4: §13.12's V04 and
   V12c.)*
2. recompute `leafHash` from `leaf` via §3.2 **at that leaf format** and §5.1, and compare it to
   `leafHash` — at leaf format 4 over the leaf's seven values, its `leafNonce` last (1.18), and at
   leaf format 5 over its five, with no `issuedAt` (1.19);
3. check `treeSize == entry.leafCount` and `0 ≤ leafIndex < treeSize`;
4. run `verifyInclusion(leafHash, leafIndex, treeSize, auditPath, entry.merkleRoot)` (§5.3),
   decoding every hex value to bytes first (§0.1);
5. recompute `entryHash` from `entry` via §6.3 — at formats 4, 5 and 6 with `drawOpenSeq` as §6.2e
   gives it, and at format 6 with `supplyTag` — and compare it to `entry.entryHash`;
6. **bind the entry to the chain** — confirm that the entries document (§9.1) carries an entry at
   this `seq`, and:
   - if that entry is supported (§0.5), that **every member §6.1 defines for its format and type is
     equal** to the one embedded here — twelve at formats 1, 2 and 3, thirteen at formats 4
     and 5, where `drawOpenSeq` is compared by the value §6.2e gives it, so that absent and `0`
     agree at format 4, and fourteen at format 6, `supplyTag` among them (1.23) — and that the chain
     verifies from `seq 1` (§6.4);
   - if it is not, that the **five envelope members** (§0.4) are equal — each comparison running
     where both sides' member is readable. Nothing else is compared, and the proof is not bound
     (§8.2).

**Step 6 is the one that is easy to skip and is what makes the other five mean anything.**
Comparing only `entryHash` is not sufficient on its own reasoning — a self-consistent fabricated
entry has a self-consistent hash — so the comparison is field-by-field against an entry obtained
independently (§13.12's V12b is such an entry: steps 1–5 hold and step 6 refuses it). 1.0 left
this as prose and two implementations chose two different comparisons. *(1.6 said "every one of
its twelve fields", which is right at formats 1–3 and one short at format 4.)* **A leaf's nonce is
not an entry member and is not compared here**: it is in `leaf`, and steps 2 and 4 hold it to the
root the entry commits (§6.2m).

Steps 3 and 6 together are what stop a fabricated `treeSize`/`leafIndex` pair: the root pins the
tree, and `entry.leafCount` pins the size the publisher committed to.

### 8.1 "Not in this entry" is an answer, not an error

```json
{ "found": false, "proofFormatVersion": <int>, "entrySeq": <int>, "reason": "<string>" }
```

served with HTTP 200. A card leaves the live set when it is revoked or consumed by fusion, and a
card issued after an entry was published was not in it — **in that issuance episode**: a serial
issued again (§3.1) may have been in an earlier entry under an earlier episode, which that entry
still commits, and a later episode's absence from an entry published before it began is the same
answer. **And at a format-5 whole-ledger entry (1.19) the entry commits the listing** (§6.2n): a
held card awaiting its addition cohort is not in it, and `found: false` is the answer for it too —
about the listing, never about who holds the card. Reporting any of these as "not found" would tell a
holder their card is missing from the record when what happened is that they asked about the wrong
day. *(This said "was never in it"
until 1.17, which a serial's earlier episode contradicts. A proof's own steps are unchanged: it
answers for the entry it names, and an earlier episode's proof against its own entry verifies as it
always did.)*

**`entrySeq`, not `entry`.** 1.0 reused the key `entry` for an integer here and an object above,
so a typed client needed a union on a key whose type depended on a sibling boolean; and it
carried no version field, in the one response with no other field to infer one from. Both
independent implementations reported it. *(Scorch serves `entry` as an integer and no `proofFormatVersion`;
that is a conformance gap on the publisher — see §12.)*

### 8.2 What a verifier concludes about one proof

A proof document is classified by the same order of questions as an entry (§0.5), and **ends in
exactly one class**:

1. **Document.** A JSON object whose `found` is a boolean? If not: **malformed**.
2. `found` is `false`: **answered** (§8.1). A `proofFormatVersion`, when present, is gated as in
   question 3; when absent, that is a publisher conformance note.
3. **`proofFormatVersion`.** An integer? If not: **malformed**. One this verifier implements? If
   not: **unsupported** — the document's whole shape is that version's, so nothing in it is read.
4. **`entry`.** §0.5's steps 1–4. Malformed: **malformed**. An unsupported format or type:
   **unsupported**, and §8's steps 1–5 do not run — each reads a member whose meaning at that
   format or type is unknown — while step 6's envelope comparison **does**, because the envelope
   means the same at every format. *(A leaf set beside an entry that is not supported is treated the
   same, whatever leaf format it declares: §7.2, §7.3; 1.26.)*
5. **`leafFormatVersion`.** An integer equal to §0.3's leaf format for the entry? If not:
   **malformed** (step 1). *(A verifier implementing this document implements every leaf format
   the table names, so "a leaf format it does not implement" cannot arise for a supported entry.)*
   **An entry whose type commits no leaves — a draw entry (§6.2f, §6.2h, §6.2i) — has no leaf
   format, so no value is the right one**: a found proof naming one is malformed here.
6. **`leaf`, `leafHash`, `leafIndex`, `treeSize`, `auditPath`, `leafSetSha256`.** Present where
   §8 requires them and in their shapes — §3.1's ranges, §2.1's bare hex? If not: **malformed**.
7. §8's steps 1–6.

| Class | When | Channel |
|---|---|---|
| **malformed** | question 1, 3, 4, 5 or 6 refused the document | integrity |
| **failed** | a step or comparison that ran did not hold — the leaf hash, the inclusion, `treeSize`, the entry hash, step 6's comparison (the envelope comparison of an unsupported entry included), or `leafSetSha256` against the leaf-set bytes held (§9.2) | integrity |
| **unsupported** | question 3 or 4 refused a well-formed version or type, and no comparison that ran failed | capability |
| **unbound** | steps 1–5 ran and held and step 6 could not complete: the entries document was unavailable or yielded no entry (availability), or the chain's entry at this `seq` is not supported and its envelope matched (capability — or, for a malformed chain entry, nothing more: the chain's own finding is the integrity one) | availability or capability |
| **verified** | steps 1–6 ran and held, and the chain verified from `seq 1` | — |
| **answered** | `found: false` (§8.1) | — |

**Integrity first.** A document with any integrity finding is **malformed** or **failed**, and a
verifier MUST NOT describe it, count it or summarise it as possibly intact — an envelope
disagreement found while every other step was unrunnable is still an integrity finding (§13.12's
V12e). After integrity: unsupported, then unbound. **"Answered" is §8.1's and nothing else's**: a
verifier MUST NOT report a refusal at any gate as *"not in this entry"*.

**A gate refusal stops exactly the steps that read what the refused version governs**, and every
step that did not run is reported as not run — never as held, never as failed. A refused
`proofFormatVersion` stops everything. An unsupported entry stops steps 1–5 and leaves step 6's
envelope comparison, which reads only members whose meaning no format can change.

**Every refusal is one of these classes.** A document that stops a verifier without a class — an
uncaught exception, a crash, a traceback — is a defect in the verifier, not a seventh class, and a
crafted document MUST NOT be able to cause one. A public verifier that a hostile input can crash
reports nothing at all about the record in front of it.

---

## 9. Published artifacts

Everything below is served over HTTPS from the Scorch origin and requires no authentication.

### 9.1 `GET /api/transparency/entries[?headSeq={n}&after={n}][&limit={n}]` — **REQUIRED; served in pages since 1.16**

**The chain's entries — the run §6.4 verifies, from `seq` 1 to the head, every entry type
interleaved in the one sequence — served as a walk of bounded pages under one pinned head (1.16).**
The first request pins the head; every later request names that head and continues from the last
entry the walk has read. *(1.1–1.15 served the run as one document, `entriesFormatVersion` 1. A
publisher can bound one response and cannot bound one chain, so that document could only be refused
once the chain outgrew a response — measured: the publisher refuses it once the chain holds more than 4,000
entries — and from then on nobody could obtain a run beginning at `seq` 1, the
one input §6.4 cannot do without. How a verifier reads that document now is below.)*

**The request.**

- **The first request names no `headSeq` and no `after`.** It asks for the run as it stands, and its
  page pins the head the whole walk reads.
- **`headSeq` and `after`** are given together or not at all, each a decimal integer from 1 to
  2<sup>53</sup>−1 with no sign and no leading zero, and `after` less than `headSeq`. `headSeq` is the
  head the walk's first page pinned; `after` is the `seq` of the last entry the walk has read, and is
  **exclusive**: the page holds the entries strictly after it.
- **`limit`**, optional: a decimal integer from **1 to 1000**, with no sign and no leading zero; the
  page size, **1000** when absent — which is also the most, so a request that names none asks for the
  largest page.
- `headSeq` without `after`, `after` without `headSeq`, an `after` not less than its `headSeq`, any
  other parameter, a parameter given twice, or a value outside those forms is a **`400`**: the request
  is refused, never repaired into another one.
- A `headSeq` beyond the newest entry the publisher holds is a **`404`**: there is no such entry
  (§9.5).

**The page, `entriesFormatVersion` 2.** `Content-Type: application/json; charset=utf-8`, a JSON
object with exactly these six members:

| Member | Type | Value |
|---|---|---|
| `entriesFormatVersion` | integer | `2`: this shape |
| `headSeq` | integer, `0 ≤ n ≤ 2^53−1` | the walk's head. On the first page, the `seq` of the newest entry when the request was read — `0` when there is none; on every later page, the `headSeq` requested |
| `after` | integer `≥ 1`, or `null` | the `after` requested, or `null` on the first page |
| `limit` | integer, `1 ≤ n ≤ 1000` | the `limit` requested, or `1000` |
| `entries` | array | the entries at `seq` `after + 1` through `min(after + limit, headSeq)` — `after` `null` counting as 0 — in ascending `seq`, each exactly as §6.1 publishes it (below) |
| `nextAfter` | integer `≥ 1`, or `null` | the `seq` of the page's last entry when that is less than `headSeq`; `null` on the page that reaches `headSeq` |

**`entriesFormatVersion` comes first and is frozen**: a reader asks it before anything else, and a
version it does not implement is a **capability** failure. At version 2, a member missing, a member
not defined above, or a member of the wrong type or outside its range is **malformed**. **The member
order, the whitespace and the bytes of a page are not specified and are not hashed**: a verifier MUST
NOT require SCJ of a page (§1's reading rule applies), and MUST NOT hash one. *(The publisher should
write the members in the order above with no whitespace, as §9.7's page is written. Nothing depends on
that.)*

**An element of `entries`** is a chain entry as §6.1 publishes it — the members 1.1–1.15's document
carried, with the same names, types and rules:

```json
{ "seq": <int>, "entryHash": "<hex>", "prevEntryHash": "<hex>|null",
  "merkleRoot": "<hex>", "leafCount": <int>, "salt": "<hex>",
  "publishedAt": <int ms>, "formatVersion": <int>,
  "entryType": "<a type §6.2c registers at formatVersion>",
  "correctsSeq": <int>, "correctionReason": "<string>",
  "tierStats": [ {"tier": "<string>", "cards": <int>,
                  "distinctHolders": <int>, "topHolderCards": <int>,
                  "companyCards": <int>   // formatVersion 3, 4, 5 and 6; absent at 2
                } ] | null,
  "drawOpenSeq": <int>,                   // formatVersion 4, 5 and 6 only; absent below (§6.2e)
  "supplyTag": "<hex>" }                  // formatVersion 6 only (1.23); absent below (§6.1)
```

`correctsSeq` is `0` and `correctionReason` is `""` on every entry that is not a correction, so an
element feeds straight into §6.3. **An element is never omitted because a verifier — or the
publisher's page — might not read its type**: the chain is the whole sequence, and §6.4 runs over
every element of it. **Nor is one served in part, or served one way now and another later** (1.18):
a format-5 `card_issuance` is served in full from the moment it is written, like every element, and
carries no leaf nonce (§6.2m) — what hides its card is the root it commits, not anything missing
from the page. **So is every format-6 element (1.23)**: a `card_issuance` with its `supplyTag` and
without its nonce, and a `supply_roster` and a `card_supersession` whole — a supersession has no
other document, so the walk is the only place its two values are published (§6.2r). **And so is a `pack_commitments` (1.32)**, which has no other document either (§6.2x). **The walk reads one member of an element — its `seq`, the page's key — and
nothing else**: what the element is, is §0.5's question, asked of the whole run once the walk has
ended, exactly as it was asked of 1.15's document.

**The head is pinned, and growth is outside the walk.** The log is append-only: `seq` is gapless and
monotonic from 1 (§6.1), and a published entry never changes (§9.2). So the entries at `seq` 1
through *H* are fixed for ever once *H* exists, and a walk pinned at *H* reads a stable prefix of the
log without any transaction spanning its requests. An entry the publisher appends after the first page
was read is beyond `headSeq`: it is in no page of the walk, it is never a finding, and a later walk
reads it, from a later head. **A verifier MUST NOT extend a walk past its head**, and MUST read a later
page that states another head as the broken walk rule 3 names — never as the log having grown. Every
page but the first is therefore fixed by its `headSeq`, `after` and `limit` for ever, and the publisher
SHOULD serve it so (`Cache-Control: public, max-age=31536000, immutable`); the first states the head
as it stood when it was read, and SHOULD be cached briefly if at all.

**The walk.** The run is the concatenation of `entries` over a walk: the first request names no
`headSeq` and no `after`; each next one names the first page's `headSeq` and the previous page's
`nextAfter` as `after`; the walk ends at the page whose `nextAfter` is `null`. The empty log is one
page — `headSeq` `0`, `entries` `[]`, `nextAfter` `null` — and its run is empty, which §6.4 reports
as nothing verified. A log of *H* entries walked at one limit *L* is `max(1, ⌈H / L⌉)` pages, and its
last page may be full: `nextAfter` is `null` on a page holding exactly `limit` entries when it reaches
the head.

**The first answer is asked its version first.** `entriesFormatVersion` `2` is a page, walked as
below. `1` — or 1.0's bare array of entries — is the single document: a whole run, read as the last
paragraphs of this section say. Any other version is capability (§0.3).

**A verifier MUST hold every page it reads to these rules**, and the first that fails ends the walk
with one **integrity** finding — one defect, one problem:

1. **The page answers the request.** Its `after` is the walk's cursor — `null` for the first
   request, which names none — and, where the verifier made the request, its `limit` is the one asked
   for: 1000 when the request named none. A page that answers another request — a server that ignored
   the cursor and served the first page again, or restarted the run — is refused before any entry in
   it is read.
2. **At most `limit` entries.**
3. **One walk, one head.** Every page states the first page's `entriesFormatVersion` and `headSeq`.
   A page whose head moved — a server that read its newest entry again in the middle of a walk — is
   refused, and so is a version-1 document in answer to a later request: the walk's head is the one
   its first page pinned, and its version the one its first page stated.
4. **Contiguous, across every page.** The *k*-th element of a page's `entries` is a JSON object whose
   `seq` is the integer `after + k` — `after` `null` counting as 0. An element that is not an object, a
   `seq` that is missing or is not an integer, a repeat of the `seq` before it (a duplicate, within a
   page or across a boundary), a step back (out of order) and a step past the next (a gap) each break
   the walk: refused, never skipped, merged or sorted (§6.4). Because the cursor is the last `seq` read
   and every page continues from it, **no walk can loop or regress**.
5. **Never past the head.** No element's `seq` is greater than `headSeq`.
6. **A page that continues is full, and stops short of the head.** A page whose `nextAfter` is not
   `null` holds exactly `limit` entries, and its `nextAfter` is the `seq` of its last entry, which is
   less than `headSeq`. So an empty or short page never names a next page, and no page names one once
   the head has been read.
7. **The walk ends at the head.** A page whose `nextAfter` is `null` ends the walk, and the last `seq`
   read is `headSeq` — for `headSeq` 0, no entry is read and the first page is the last. A walk that
   ends short of its head is a truncated run.

Rules 4–7 bound the walk: a page that continues advances it by exactly its `limit`, and none passes
the head, so a verifier that has read the first page knows the walk is at most `headSeq` pages —
`max(1, ⌈headSeq / limit⌉)` at one limit — and never asks for one more. A walk that completes has
obtained exactly the entries at `seq` 1 through `headSeq`, in order: **that is the run.** *(1.15's
`count` was the document's one truncation signal. At version 2 that work is `headSeq`'s, asked of
every page by rules 5–7: a walk ends at its head or does not end.)*

**Then, and only for a walk that obtained every page,** §6.4 runs over the run as it ran over 1.15's
`entries`, every element in its place, and everything that binds to the chain — §6.2f, §7.3, §8's
step 6, §9.7, §10 — binds to it. **A verifier that did not complete the walk MUST NOT run §6.4 over the
pages it did obtain**, and MUST NOT report them as the chain: entries 1 to *k* of a walk pinned at *H*
are not a run the publisher named.

**What each failure is.**

| What happened | Class |
|---|---|
| A page not obtained — a `404`, a `503`, a bare `500`, a `400` to a request this section defines, a transport failure, a body beyond the reader's bound — at the first page or any later one | **availability**: the run was not obtained; nothing is said about the record |
| A `501` | §9.5's capability state |
| A `500` with §9.5's body | §9.5's integrity state |
| A page `entriesFormatVersion` the verifier does not implement | **capability** |
| A page that holds more values than the verifier reads, or nests deeper (1.28 and 1.29, §9.8) | **capability**: the run was not obtained |
| A page that breaks version 2's members or shapes, or any rule of the walk | **integrity** |
| A first page whose `headSeq` is beyond the reader's bound on the run | **availability**: not walked, a fact about the verifier |

**Bounds.** A page holds at most 1000 entries. An entry is under 1 KB as the publisher writes it — a
correction's reason aside, whose length §6.1 does not bound — so a full page is about 1 MB. A verifier
MAY bound what it reads of one page, at no less than **8 MiB** (8,388,608 bytes), and a page beyond its
bound is **not obtained**. A publisher that cannot serve a page within its own response bound answers
`503` with §9.5's body — never a shorter page, which rule 6 refuses — and a verifier MAY then walk on
at a smaller `limit`: every page is fixed by its `headSeq`, `after` and `limit`, so any limit reads
the same run. A verifier MAY bound the entries it walks: a first page whose `headSeq` is beyond its
bound is not walked, and no later page is requested. **The format sets no bound on the run** below
§0.4's 2<sup>53</sup>−1: a long log is a long walk of short pages, never one long response. *(The
publisher's work per request is one indexed read of at most `limit` entries by `seq` — and, for a
first page, one read of its newest `seq`, past which that page serves nothing even if an entry lands
between the two reads: rule 5.)*

**The single document, `entriesFormatVersion` 1 (1.1–1.15).** It is no longer what §9.1 serves, and
it is still read, because a run held whole in one document is a run like any other:

```json
{ "entriesFormatVersion": 1, "count": <int>, "entries": [ <element>, … ] }
```

— every element as above, from `seq` 1, with `count` equal to `len(entries)`: a document whose
`count` disagrees with its array is malformed, as in 1.15. A verifier MUST read it wherever it is
handed one — §13's vectors are version-1 documents — and, from an origin, as the answer to the first
request: the whole run, read as 1.15 read it, with a **note** that the origin does not serve the walk,
which is about the publisher's conformance and is never a finding about the record. From an origin it
is one response like any page, and a verifier MAY bound it as it bounds a page: one beyond its bound
is not obtained. In answer to any later request of a walk it breaks rule 3. *(1.0's bare array is read
as 1.1–1.15 read it, with the note they gave it.)*

**Privacy.** A page publishes what 1.15's document published — the same elements — and three
integers about where they sit in the run. A verifier MUST NOT require anything else.

> **What the publisher serves, read from its source.** It serves the walk, `entriesFormatVersion` 2, behind a
> publication switch that holds §9.6 and §9.7 too; where the switch is shut the route answers `404` (§9.7),
> and a run is then not obtained — availability, never integrity. *(Until 1.18 it served the single document,
> and refused it whole — `503`, never truncated — past 4,000 entries or 4,000,000 bytes.)* Every element is
> served in full,
> `drawOpenSeq` on each at format 4 (§6.2e); a later page is served `public, max-age=31536000,
> immutable` and the first `public, max-age=60, s-maxage=60`. **That is sound for format 5 as it is
> for every format:** an element never changes once written, so a page pinned at a head is the same
> page for ever, whatever a later certification discloses (§6.2m; §13.23's N10 is N02's pages,
> byte for byte). The single document of 1.15 is not what the route serves.
>
> **Measured on the live site, 2026-12-31:** the switch is open and the route serves the walk. The whole run
> was walked from it, and C1, C2 and C8 ran (§12).

### 9.2 `GET /api/transparency/leaf-sets/{seq}`

The §7 document, **byte for byte as published**, never a re-serialization: a set differing from
the published one by a single byte reproduces a different root, and an honest log then reads as
forged.

- A verifier MUST compute `SHA256(<the bytes it received>)` and MUST compare **that** value
  against `leafSetSha256` from §8 when it holds both. (1.0's sentence had an ambiguous
  antecedent; one reading compared the ETag against `leafSetSha256`, which tests one
  publisher-supplied string against another and detects nothing.)
- The `ETag` carries the same digest, quoted per RFC 7232. A verifier MAY compare it as a
  transport hint and MUST NOT treat a mismatch as an integrity failure on its own: a CDN may
  legitimately weaken or rewrite an ETag while serving intact bytes.
- A published entry never changes, so the response is immutable.
- `404` means no published leaf set for that `seq`.
- **A `card_issuance`'s leaf set names its card, and at entry format 5 the issuance's nonce with
  it (1.18) — and since 1.19 it is not owed to the public.** The entry is public, whole and
  immutable from the moment it is written (§9.1); its leaf set is **issuance evidence**, and:
  - **a pack's card's is sealed.** The publisher makes it available to the card's holder once the
    issuance's disclosure opens — at the pack's first successful certification (§6.2m) — and serves
    it to nobody else, answering a stranger `404`, `no-store`, as for a document it does not publish.
    How it reaches the holder is the publisher's to define, not this document's;
  - **a Recipe output's or a welcome card's** — one card issued from no pack, which says nothing about
    any pack — the publisher MAY go on serving here once disclosure opens, as before.

  Nothing in an entry says which path issued it (§6.2d), so **a verifier reads a `404` for any
  `card_issuance`'s leaf set as sealed issuance evidence** — a note, neither availability nor
  integrity, and never a check of the card: C3 and C4 are not exercised for it (§12). **The holder's
  copy is evidence like a published one.** It is the document the publisher wrote, byte for byte, and
  anyone it is handed to checks it — §7.2, the root it recomputes, and §7.3's binding — against the
  entry at its `seq` in the public walk, with nothing asked of this endpoint; a copy that does not
  reproduce the root the entry published at issuance is integrity (§13.24's L02, L03a). *(Until 1.19
  this bullet said the publisher serves the leaf set once disclosure opens and that a `404` before
  then is availability, and a verifier built from 1.18 reads it so — honestly, though it reports an honest log
  INCOMPLETE where 1.19 reads it VERIFIED.)* **The type's rule covers a format-4 `card_issuance` too,
  deliberately**: a format-4 pack issuance's documents were the same pack-membership evidence, and the
  publisher keeps them private by default as well. A document already served
  stays what it was and verifies for ever; the publisher need not go on serving it to strangers.

- **A rostered card's supply evidence is issuance evidence too, and has no endpoint (1.23).** The
  document of §6.2s holds the secret that ties a format-6 `card_issuance`'s `supplyTag` to the card's
  slot. The publisher gives it to the card's holder with the leaf set, once the issuance's disclosure
  opens, and publishes it nowhere: this document defines no route that serves one, and how it reaches
  the holder is the publisher's to define. A verifier never asks an origin for supply evidence and
  never reports its absence as availability: evidence it was not given is a card it did not check
  (§6.2s). **And nothing of this section serves a `card_supersession`**: it has no leaf set (§6.2r),
  and its `seq` answers `404` here as any entry's with no published leaf set does. **Nor a
  `pack_commitments` (1.32)**: nothing under its root is published (§6.2x), and its `seq` answers
  `404` here too.

### 9.3 `GET /api/transparency/proof?edition={uuid}&serial={n}[&entry={seq}]`

The §8 document. `entry` defaults to the **newest whole-ledger entry** — the newest `daily_root` or
`correction` — and naming one is how a historical proof, **or a card's own `card_issuance`
proof**, is fetched. *(At entry format 5 the newest whole-ledger entry commits the listing, so its
proof answers about the listing — §6.2n, §8.1.)* `edition` MUST be a canonical lowercase UUID and `serial` a bare non-negative
decimal integer with no leading zeros; anything else is a `400`.

*(This said "the newest published entry" until 1.7, which stopped being the same thing once one
entry was written per issued card: the newest entry is usually somebody else's one-card issuance,
against which every other card is "not in this entry". Measured: the publisher's default skips the
per-card entries. A `card_issuance` proof is fetched with `entry` set to that card's issuance
`seq`.)*

**A `card_issuance` proof is the proof of one issuance episode (1.17).** It answers for the entry it
names, and that entry commits one episode (§6.2d): a serial issued more than once has one
`card_issuance` proof per episode, each fetched by naming that episode's `seq`, each carrying its own
episode's `issuedAt`, and each verifying against its own entry. A later episode's proof does not
replace, restate or invalidate an earlier one's, and neither proves anything about the other.

**A `card_issuance` proof is issuance evidence, exactly as its leaf set is (1.18; 1.19).** At entry
format 5 its `leaf` carries the issuance's nonce (§8), so it is §9.2's secret too, and since 1.19 a
pack's card's proof is **sealed**: made available to its holder once the issuance's disclosure opens,
and to nobody else. A stranger asking is answered `404` — sealed issuance evidence to a verifier,
never availability and never *"not in this entry"* (§8.1), which would say the card is not where it
is. The holder's copy carries the whole entry it is bound to (§8), and anyone it is handed to runs
§8's six steps on it against the public walk (§13.24's L02, L03b).

### 9.4 `GET /api/transparency/anchors/{seq}`

The §10.2 bundle. An entry with no attestations is an **empty list and a 200** — *"nobody has
recorded this entry yet"* is an answer, and *"there is no such entry"* is a different one, and
only the second is a `404`. A verifier SHOULD report how long a head has gone unanchored, since
that is the window §6.5 says is unprotected and nothing in the format marks its age.

### 9.5 Failure responses

A verifier MUST distinguish these and MUST NOT collapse them into "the log is broken":

| Status | Means |
|---|---|
| `503` | Scorch could not read its own records just now. **A statement about a database, not about the ledger.** |
| `501` | The stored document is in a format version this endpoint no longer builds proofs for. The record is intact. |
| `500` | **Only when it carries the JSON body below:** Scorch read the record and will not stand behind an answer built from it. The integrity state. **A `500` without that body is NOT an integrity claim** — see the paragraph after this table. |
| `404` | No such entry / no such published document. |
| `400` | The request was malformed. |

Every one of these carries a JSON body of the shape `{"error": "<sentence>"}` and
`Cache-Control: no-store`.

**A `500` that does not carry that body MUST NOT be reported as an integrity failure.** HTTP 500
is also the default status of an unhandled exception, a proxy fault, a CDN error page and a
misconfigured origin, none of which is a statement about the ledger. Treating an undecorated 500
as the strongest accusation a verifier can make is the §0.3 inversion arriving from the outside.

### 9.6 `GET /api/transparency/commitments/{seq}` (1.8)

The committed document of the entry at `seq` (§6.2f), **byte for byte as committed**: the exact
stored bytes `D` whose SHA-256 is that entry's `merkleRoot`. Never a re-serialization, never
wrapped in an envelope, no BOM, no trailing newline, and no transformation beyond a transport
`Content-Encoding` that a client undoes before hashing. *(No envelope, deliberately: wrapping the
document would make the bytes served something other than the bytes committed. Its `seq` is its
URL's.)*

- **`{seq}`** is a positive decimal integer with no sign and no leading zero, as §9.2's is; anything
  else is a `400`.
- **Which `seq`s answer `200`:** exactly the entries whose type commits a document — since 1.20 the
  five draw types, `draw_open`, `draw_digital_close`, `draw_snapshot`, `draw_void` and
  `draw_reschedule` (1.8: a `draw_open` only; 1.9–1.11: the first three; 1.12–1.19: the first four) — **and, since 1.23, a `supply_roster`**, whose roster document (§6.2q) is served here exactly as a draw type's is. Every other `seq` is a **`404`**: no entry there, or an entry whose type commits no
  document (`daily_root`, `correction`, `card_issuance`, since 1.23 `card_supersession`, and since 1.32 `pack_commitments`). A `200` for an entry whose type commits
  no document is a document the format cannot carry (§6.2f), and a verifier holding that entry
  reports it as integrity.
- **`Content-Type: application/json; charset=utf-8`** for every draw document. A verifier MUST NOT
  decide from the content type what the bytes are: it hashes them, and the chain's entry says what
  they must hash to.
- **`ETag`** — strong, quoted — is the SHA-256 of the body, lowercase hex, which for an honest
  response is also the entry's `merkleRoot`. It is a transport hint, exactly as §9.2's is: a
  verifier MAY compare it with the digest of the bytes it received and MUST NOT treat a mismatch as
  an integrity failure on its own; and it MUST NOT compare the ETag with the slot instead of the
  body — that tests one publisher-written string against another and detects nothing.
- A published entry never changes, so the response is immutable.
- **Not obtained is availability, whatever the entry at that `seq` is.** A `404`, a `503`, a `501`,
  a bare `500`, a transport failure or a body beyond the reader's bound is §6.2f's step 1 —
  *unavailable* — and never evidence about the commitment. A `404` on a draw entry's `seq` is a
  conformance gap in the publisher, and a verifier MUST NOT report it as integrity. (A `500` with
  §9.5's documented body is §9.5's integrity state, as everywhere.)
- **Length.** The format sets no maximum; the publisher SHOULD keep the document small — a
  `draw_open` document is a few hundred bytes, a close's or a snapshot's is under 200 whatever
  the number of entries, because it carries their digest and never their list (§6.2g), a
  void's is under 200 because its reason is at most 40 characters (§6.2k), and a reschedule's is
  under 200 because it carries three integers (§6.2o). **A roster's grows with its editions** (1.23):
  about 310 bytes for each edition it names and about 160 more, whatever the number of slots, because
  it carries the slot tree's root and never its leaves (§6.2q) — so a roster of 3,000 editions still
  fits the bound below, and a publisher with more names them in more than one roster. A verifier MAY bound
  what it reads, at no less than **1 MiB** (1,048,576 bytes), and a body beyond its bound is **not obtained**: without all of the
  bytes their digest is unknown, so the bound is a fact about the verifier and never about the
  record.
- **A document held locally carries no `seq`**, so a verifier given one from a directory (§12) must
  be told which entry it belongs to by something outside the document. The reference verifier reads
  it from the file name: `commitment-<seq>.json`.

> **What the publisher serves, read from its source.** Its database stores each document beside its entry and
> holds the stored bytes to the entry's slot, and its route serves those bytes for each type this section
> names, `draw_void` and `draw_reschedule` among them. **That is support, not availability.** The route asks
> the publisher's publication switch before anything else; where the switch is shut the route answers
> **`404`** for every `seq`. So a verifier MUST NOT infer from the publisher's code, or from a change having
> merged, that a reschedule's document is available: it is available for a run when that run obtained it, and
> one not obtained is *not obtained* — availability, never integrity — with C11 and C15 unserviceable for it.
>
> **Measured on the live site, 2026-12-31:** the switch is open and the route answers. It served the document
> of the log's one `supply_roster`,
> whose bytes hash to that entry's slot. It answers `404` for a `daily_root`, a `card_issuance` and a
> `card_supersession`, which commit no document. The log holds no draw entry yet, so no draw document has
> been met there, and what the paragraph above says a verifier may infer stands (§12).

### 9.7 `GET /api/transparency/entry-sets/{seq}[?after={id}][&limit={n}]` (1.11)

**The published entry set of the `draw_snapshot` at `seq`**: the §6.2j
public identifiers of exactly the entries its §6.2g digest was computed over, in §6.2g rule 2's
order, served in bounded pages beside the count and digest its commitment document states.
*(1.11 served a `draw_digital_close`'s set here too. Since 1.14 a close's set is sealed and served
by nothing — §6.2h; how a verifier reads that is below.)* It is
not a commitment document and is not committed: the set is committed, through the digest, and a
verifier recomputes the digest from the identifiers — never from the bytes of a page. *(Measured,
not inferred: the route, its page and its rules below are the publisher's.)*

**The request.**

- **`{seq}`** is a positive decimal integer with no sign and no leading zero, as §9.6's is.
- **`after`**, optional: exactly 64 lowercase hex characters — a position in the order, **not
  necessarily an identifier in the set**. **Exclusive**: the page holds the identifiers strictly after
  it in byte order. Absent on the first request.
- **`limit`**, optional: a decimal integer from **1 to 1000**, with no sign and no leading zero; the
  page size, **500** when absent. **1000 is the publisher's maximum**, and a verifier SHOULD ask for
  it.
- Any other parameter, a parameter given twice, or a value outside those forms is a **`400`**: the
  request is refused, never repaired into another one.

**Which `seq`s answer `200`:** exactly a `draw_snapshot` (1.11: a `draw_digital_close` and a
`draw_snapshot`). Every other `seq` is a **`404`** — no entry there, an entry whose type commits no
set (`daily_root`, `correction`, `card_issuance`, `draw_open`, since 1.12 `draw_void`, whose
document names a snapshot and carries no set of its own, and since 1.20 `draw_reschedule`, likewise), or, since 1.14, a `draw_digital_close`,
whose set is committed and sealed (§6.2h). A set offered for an entry whose type commits none is a
claim the format cannot carry, and a verifier holding that entry reports it as integrity.

**A close's set is sealed, and a verifier reads that from the chain, never from the answer (1.14).**
A supported `draw_digital_close` owes no published set: a verifier **does not request** one, and a
close whose set it does not hold is **sealed** — not owed, not obtained, not recomputed, and never a
finding of any class (C12). It MUST NOT be read as an empty set, as a set not obtained, or as a set
whose digest held. *(The publisher's `404` for a close says, in its body, that the close commits its
entries by count and digest and its members are not published; a verifier needs neither the status
nor the sentence, because §9.5's `404` is also what a shut publication and a missing entry answer.
It knows a close by the chain's entry.)* **A close's set that a verifier holds anyway** — saved in a
directory, or served by an origin that still serves one — beside a document at version 1 is walked and recomputed by every rule
below, exactly as a snapshot's: what a verifier is handed is checked, never trusted, and a close's
set that breaks a rule or does not recompute to the committed digest is **integrity**. One that
recomputes is reported as recomputed, with a **publisher obligation** note: its members were
published, which §6.2h forbids. That note is not integrity — the arithmetic holds, and the
publication is a breach of the publisher's privacy obligation, as §4's reused salt is — and it is
not capability or availability; it moves no verdict. **Beside a bound document at version 2 it is
integrity (1.37):** a page states a count and a §6.2g digest as its close's commitment, and that
document states neither, so the page misstates it. **One page is enough, whether or not the rest was
obtained.** A verifier that has read one page of the shape below for such a close reports that one
finding, and asks none of the walk's or the recomputation's questions of the set. It repeats no count
from a page, and does not say how many identifiers it read (§6.2y). Where it read no such page, the
outcome is the one the table below gives for what it did meet. Nothing is recomputed: the nonce is not
on a page, and a verifier MUST NOT ask for one.

**The page, `documentVersion` 1.** `Content-Type: application/json; charset=utf-8`, a JSON object
with exactly these ten members:

| Member | Type | Value |
|---|---|---|
| `documentVersion` | integer | `1`: this shape, and §6.2j's identifier version 1 |
| `commitment` | string | the entry's type: `"draw_snapshot"` — or `"draw_digital_close"`, on a close's page a verifier holds anyway (above) |
| `seq` | integer | the entry's `seq` — the one requested |
| `drawOpenSeq` | integer, `≥ 1` | the entry's `drawOpenSeq` |
| `entryCount` | integer, `0 ≤ n ≤ 2^53−1` | the committed document's `entryCount` |
| `entrySetHash` | string | the committed document's `entrySetHash`: `sha256:` and 64 lowercase hex |
| `after` | string or `null` | the `after` requested, or `null` on a request without one |
| `limit` | integer, `1 ≤ n ≤ 1000` | the `limit` requested, or `500` |
| `entries` | array of strings | §6.2j public identifiers, the ones strictly after `after`, ascending, at most `limit` |
| `nextAfter` | string or `null` | the last element of `entries` when more of the set follows; `null` on the last page |

**`documentVersion` comes first and is frozen**: a reader asks it before anything else, and one it
does not implement is a **capability** failure, because a later version may carry a later identifier
construction (§6.2j) and a later shape. At version 1, a member missing, a member not defined above, a
member of the wrong type or outside its range, or an element of `entries` that is not exactly
`[0-9a-f]{64}` is **malformed**. **The member order, the whitespace and the bytes of a page are not
specified and are not hashed**: a verifier MUST NOT require SCJ of a page (§1's reading rule
applies), and MUST NOT hash one. *(The publisher writes the members in the order above with no
whitespace. Nothing depends on that.)*

**The walk.** The set is the concatenation of `entries` over a walk: the first request carries no
`after`; each next one carries the previous page's `nextAfter`; the walk ends at the page whose
`nextAfter` is `null`. The publisher reads every page from the frozen membership — never from its
live entries — so every page of one set, at any `limit`, reads the same list, and a page is fixed by
its `seq`, `after` and `limit` for ever (`Cache-Control: public, max-age=31536000, immutable`). The
empty set is one page: `entries` `[]`, `nextAfter` `null`. A set of `n` identifiers at limit `L` is
`max(1, ⌈n / L⌉)` pages — and its last page may be full: `nextAfter` is `null` on a page holding
exactly `limit` identifiers when none follows.

**A verifier MUST hold every page it reads to these rules**, and the first that fails ends the walk
with one **integrity** finding — one defect, one problem:

1. **The page answers the request.** Its `seq` is the one asked for; its `after` is the cursor sent
   (`null` on the first request); and where the verifier sent a `limit`, its `limit` is that one. A
   page that answers another request — a server that ignored the cursor and served the first page
   again, or restarted the set — is refused before any identifier in it is read (§13.16's S06).
2. **At most `limit` identifiers.**
3. **One set, one commitment.** Every page states the same `documentVersion`, `commitment`, `seq`,
   `drawOpenSeq`, `entryCount` and `entrySetHash` as the first page of the walk (S13, S14).
4. **Strictly ascending, across every page.** Each identifier is strictly after the one before it in
   UTF-8 byte order, the first of a page after the last of the page before: an equal one is a
   duplicate (S07), a lesser one is out of order (S08, S16). Refused, never merged or sorted. Because
   the cursor is the last identifier and every identifier passes it, **no walk can loop or regress**.
5. **Never more than the stated count.** The identifiers so far never exceed `entryCount` (S11).
6. **A page that continues is full.** A page with a `nextAfter` holds exactly `limit` identifiers and
   its `nextAfter` is its last one — so an empty or short page never names a next page (S15) — and no
   page names a next one once the identifiers number `entryCount`.
7. **The walk ends at the stated count.** When `nextAfter` is `null`, the identifiers number exactly
   `entryCount`; fewer is a truncated set (S10).

Rules 5 and 6 bound the walk: a verifier that has read the first page knows the set is at most
`max(1, ⌈entryCount / limit⌉)` pages, and never asks for one more.

**The recomputation.** Then, and only for a walk that obtained every page:

1. **Bind the set to the chain's entry**: `commitment` is the entry's type and `drawOpenSeq` the
   entry's. Another is **integrity** — a close's set and a snapshot's are different facts (S19).
2. **Find the commitment — in the document, never on the page.** The count and digest the set is held
   to are the committed document's, bound to the entry's slot by §6.2f (C11). With none — not
   obtained — there is nothing to hold the set to: **availability**, and the digest is not
   recomputed against anything the chain commits. A document that did not bind, or whose
   `documentVersion` this verifier does not implement, leaves the set uncompared; C11's finding is
   the one that counts.
3. **The pages state the commitment**: their `entryCount` and `entrySetHash` are the document's.
   Others are **integrity**: the pages misstate the commitment they claim to publish (S18). A close
   whose document is at version 2 never comes this far: one page was enough, above (1.37).
4. **Recompute.** §6.2g's digest of the concatenated identifiers, under the ENTRY's type byte and
   `drawOpenSeq` — the 41-byte head, then each identifier length-prefixed — and compare it with the
   document's `entrySetHash`. Equal, and the published list is exactly the committed set. Unequal is
   **integrity** (S12), **whatever digest the pages state**: the page's digest is cross-checked in
   step 3 and is never a substitute for this one.

**A verifier that did not obtain every page of a set MUST NOT claim to have recomputed its digest**,
and MUST NOT recompute one over the pages it did obtain: a prefix of a set is not a smaller set.

**What each failure is.**

| What happened | Class |
|---|---|
| A page not obtained — a `404`, a `503`, a bare `500`, a `400` to a request this section defines, a transport failure, a body beyond the reader's bound — at the first page or any later one | **availability**: the set was not obtained; nothing is said about the record |
| A `501` | §9.5's capability state |
| A `500` with §9.5's body | §9.5's integrity state |
| A page `documentVersion` the verifier does not implement | **capability** |
| A page that nests deeper than the verifier reads (1.29, §9.8) | **capability**: the set was not obtained |
| A page that breaks `documentVersion` 1's members or shapes, or any rule of the walk | **integrity** |
| A set naming another type or another open than the entry; pages that misstate the committed count or digest; a recomputed digest that is not the committed one | **integrity** |
| The entry's commitment document not obtained | **availability**: nothing to hold the set to |
| A set offered for an entry this verifier does not support | **capability** |
| A set offered for a supported entry whose type commits none | **integrity** |
| A supported close's set not held — not offered, and not requested (1.14) | **sealed**: not owed and not a finding; nothing recomputed |
| One page or more of a supported close's set held anyway, beside a bound document at version 2 (1.37) | **integrity**, one finding: a page states a count and a digest the document does not |
| A supported close's set held anyway, and recomputed (1.14) | recomputed, with a **publisher obligation** note — never integrity, capability or availability |

**Bounds.** A full page is about 70 KB. A verifier MAY bound what it reads of one page, at no less
than **1 MiB**, and MAY bound the identifiers it walks for one set; a page beyond its bound, or a set
whose stated count is beyond it, is **not obtained** — a fact about the verifier, never about the
record.

**Not served is availability.** The publisher holds this route behind the one publication switch that
holds §9.1 and §9.6, answering before it reads anything. The switch is open on Production, measured on
the live site on 2026-12-31, and no set is published there yet because no snapshot has been written (§12). Where
the switch is shut every `seq` answers `404` with §9.5's body — the same answer as "no such set", by
design, because it says nothing about the record. A verifier reads it as *not obtained*: never as an
empty set, and never as integrity. *(Whether the switch is on is the publisher's decision, not this document's.)*

**What the set claims — the publisher's membership rules, informative.** Read from the publisher's source,
where the database checks every one when a close or a snapshot is written, and none of
which a published artifact can show (§11.14):

- **An entry is LIVE** when it is a grant — not itself a compensation — and no compensation entry
  cancels it. A cancelled grant and a compensation are never members.
- **A close's set** is every live entry of its promotion that is not a mail-in entry, frozen once the
  promotion's online close has passed by the database's clock — and, since 1.14, digested over its
  members' §6.2l sealed identifiers and published nowhere (read from the publisher's source).
- **A snapshot's set** is every live entry of its promotion, digital and mail-in, frozen after the
  mail receipt deadline and after its close; **every digital member of the snapshot is a member of
  the close**. A close member cancelled before the snapshot is not in it, so the two sets are not
  nested either way, and a verifier compares neither with the other.
- Each set's count is the count of its members, and equals the live count of the publisher's
  reconciliation of the promotion's entries against their sources, which must exist when the set is
  frozen. Once frozen under a `seq` the membership is append-only and sealed: it does not change.

**Privacy.** A page carries public identifiers and the commitment's own count and digest — no entry
id, code key, account, email, source, purchase, mail item, review state or instant — and a verifier MUST NOT
require anything else. What a set does disclose is §6.2j's: one pseudonym per entry, recognisable by
anyone who holds the entry's code key. *(Until 1.14 it also disclosed — by the difference between a
close's set and its snapshot's — which snapshot members were mail-in entries, and which close
members were cancelled. Since 1.14 a close's set is published nowhere, and that difference does not
exist; and since 1.37 a close's count is not published either (§6.2h, §11.14).)* **An entrant's check of their own inclusion is a walk of
this set like anyone's (1.24, §6.2w)**: a verifier MUST NOT send an entry's reference, or a cursor
chosen from it, to this route.

### 9.8 What one document may hold (1.28)

A bound on a document's bytes does not bound what reading it costs. A JSON value can be two bytes, and an
ordinary parser makes an object of each: an array of empty arrays takes some twenty-five times its size in
memory, and a leaf set carrying one, in a member nothing reads, took this document's reference verifier
seventy. A run that dies there gives no verdict at all.

**A verifier MAY bound the number of JSON values it reads of one document.** A value is an object, an
array, a string, a number, `true`, `false` or `null`, however deep; a member's name is not one. A document
that holds more is **capability**: never integrity, never read in part, and the run is not VERIFIED
(§6.4) and says why. Of such a bound:

- it MUST be counted from the bytes, never from a clock or from the memory a machine has, so that one
  document gives one answer on every machine, and it MUST be asked **before** the values are made;
- **it MUST be each document's own**, for §10.3.10's reason: one that a run's documents use up together
  lets a crafted one, put first, keep an honest one after it from being read;
- **a leaf set grows with the ledger**, and it SHOULD have room for one value in every 48 bytes of the
  largest leaf set the verifier reads. No leaf set §7.1 allows is denser: a leaf is six values and at least
  342 bytes at leaf format 5, seven and 355 at leaf formats 1 to 3, and eight and 434 at leaf format 4;
- **a run held whole in one document** (§9.1's version 1) grows too, and SHOULD have the same number. That is
  not room for every run a file could hold, for an entry can be denser than a leaf: 1,500,000 is 29,000
  entries of 51 values, the most one has, or 75,000 of 20, the most any but a daily root or a correction
  has. A longer run is read as the walk's pages, which have no such end;
- any other document SHOULD have room for 100,000. The largest is a full page of the walk: an entry that
  states six tiers is 51 values, and a thousand of them 51,000;
- a document whose bytes are already bounded at a megabyte or so — a commitment document (§9.6), a page of
  an entry set (§9.7), a beacon record (§10.5) — needs none, and SHOULD be given none, so that what is
  wrong with it is still said.

**A verifier MAY bound how deeply the arrays and objects of one document nest (1.29)**, and one whose parser
has such a limit of its own SHOULD: that limit is the program's and says nothing about the document, and it
can differ from one version of a language to the next, or with how much of the program is already running. A
document that is one array or object with none inside it has one level, and one that is neither has none. A
document with more levels than the bound is **capability**, exactly as one that holds too many values. Of
such a bound:

- it MUST be counted from the bytes, and asked before the document is parsed, as above, and it SHOULD be low
  enough that the parser's own limit is never what decides. Where that limit is met all the same, it is
  **capability** too;
- it SHOULD leave room for 64 levels. No document this specification defines has more than eight, which are
  the pull rates document (§9.9), its `series`, a series, its `pools`, a pool, its `groups`, a group and its
  `editions` *(until 1.34, five: the page of the walk, its `entries`, an entry, its `tierStats` and one tier)*;
- **it is asked of every document**, those whose bytes are already bounded included, for a megabyte can nest
  half a million deep. It is asked before the questions the document's own section puts in order, with one
  exception: a commitment document's digest (§6.2f step 2) is over bytes, needs no parser, and comes first.
  So a commitment document past the bound is **unsupported**; a page of an entry set, a set not obtained; and
  a beacon record, one not checked, which states no round this verifier read (§6.2v question 4).

A document past either bound is not read, so nothing else is said of it, its being no JSON included: one that
is also altered is a capability limit at such a verifier and integrity at one with no bound. For a page of
the walk that means no run (§9.1); for supply evidence, **incomplete** (§6.2s); for a leaf set, a proof or a
bundle, that this one was not checked. What a file held locally is, its contents say, so one a verifier does
not read is one it cannot name — and if it was the run, another run in the same folder may be taken for it,
as when the first is no JSON.

**A verifier SHOULD also keep nothing that grows faster than the bytes it came from**, as in §10.3.10:
neither a list of a string's characters, nor what was parsed of a document it has finished with, when a run
may hold one of them for every entry.

*(Informative. This document's reference verifier reads 1,500,000 values of a leaf set or of a run in one
document — it downloads at most 64 MB of the first, which can hold 1,320,000 — and 262,144 of any
other, and 256 levels of any. A file in a folder is read to the larger number until it is known what it is. The bounds are of one
document: what a whole run holds still grows with how much was handed to it, and §9.1's bound on the
entries walked is the reader's to lower.)*

### 9.9 `GET /api/transparency/pull-rates` (1.34)

**The numbers behind the pull rates the publisher shows**: for each series, its numbered editions in groups, and for
each group the cards left, the cards out and the percentage shown. A group is what the publisher's site calls a tier.

**It is not part of the log.** No entry commits it, nothing attests it, and the next answer may differ: it is what the
publisher says at one moment. Two things in it can be held to something else. Its editions and its counts are held to
the limits a `supply_roster` sealed (§6.2q), and its percentages to its own counts. Everything else in it is the
publisher's word (§11's limit 21).

**Every name in it is data.** The series, the groups, and which groups share a pool are the publisher's to choose and
to add to. **A verifier MUST take them from the document and MUST NOT hold a list of its own**: a series or a group it
has never met is no finding, and needs no new version of it. That includes the names of §6.2a, which are the daily
statistics' and are not asked of this document.

**The document, `pullRatesFormatVersion` 1.** `Content-Type: application/json; charset=utf-8`, a JSON object with
exactly these three members:

| Member | Type | Value |
|---|---|---|
| `pullRatesFormatVersion` | integer | `1` |
| `asOf` | integer, `0 ≤ n ≤ 2^53−1` | milliseconds since the Unix epoch, by the publisher's clock: a moment **no later than** the reading of the counts |
| `series` | array | at least one element, each an object of exactly the three members below; no two with one `seriesSlug`, and no two with one `name` |

each element of `series`:

| Member | Type | Value |
|---|---|---|
| `seriesSlug` | string | the slug a roster's rows name the series by (§6.2q), in the same 37 characters |
| `name` | string | the series' **printable name** (below) |
| `pools` | array | at least one element, each an object of exactly one member, `groups`: an array of at least one group |

and each group, exactly these five:

| Member | Type | Value |
|---|---|---|
| `name` | string | the group's **printable name**; no two groups of one series, in one pool or in two, have the same one |
| `left` | integer, `0 ≤ n ≤ 2^53−1` | the group's cards that are left |
| `out` | integer, `0 ≤ n ≤ 2^53−1` | the group's cards that are out: every other card of the group |
| `rate` | string or `null` | the percentage shown for the group (below) |
| `editions` | array of strings | the `editionId`s (§3.1) of the group's editions; it may be empty |

**The member order, the whitespace and the bytes of the document are not specified and are not hashed** (§1's reading
rule applies, as it does to a page of §9.7).

**A printable name** is 1 to 40 characters, each one of the ASCII letters and digits, the space, `'`, `&` and `-`, and
the first and the last a letter or a digit. It is shown to people, so the alphabet leaves no room for a control
character, a second line or a look-alike letter. Names are compared as byte strings, exactly.

**A pool** is a set of groups whose cards share one draw, so their percentages add up to 100. A pool of one group
shares nothing, and its `rate` is `null`.

**How a percentage is made.** For a pool of two groups or more, take the groups' `left` counts `n₁ … n_k` in the
document's order, and let `P` be their sum. **All the arithmetic is on exact integers**, never on floating point.

1. A group with `n = 0` has the rate `null`. If `P = 0`, that is every group, and nothing follows.
2. Let `s` be the smallest count above 0. The number of decimals `d` is the least of `1, 2, 3, 4, 5, 6` for which
   `s × 10^(d+1) ≥ P`, or `6` when none is.
3. Let `S = 10^(d+2)`: 100 percent, counted in units of the last decimal. For each group with `n > 0`,
   `u = ⌊n × S ÷ P⌋`, and its remainder is `n × S − u × P`.
4. The units owed are `S` less the sum of every `u`: always fewer than the groups with `n > 0`. Give one unit each to
   that many of those groups, the largest remainder first; between equal remainders, the larger `n` first; between
   equal `n` too, the one earlier in the document's order.
5. The rate is `u ÷ 10^d` written in decimal: the whole part with no leading zero, a point, exactly `d` digits, and
   `%`. `u` here includes the unit step 4 may have given. Two exceptions, met only at `d = 6`: when `u` is 0 it is
   `<0.000001%`, and when `u` is `S` and `n` is less than `P` it is `>99.999999%`.

So the percentages of a pool add up to exactly 100 except where step 5's exceptions stand, and one can differ by a
unit of its last decimal from the figure rounded alone. **That is not a finding:** 33.4%, 33.3% and 33.3% are the
rates of three equal groups.

**What the publisher owes.** It MUST leave out a series with no `supply_roster` in the log, for there is nothing to
hold its numbers to. It MUST read `asOf` before the counts, count every card of every listed edition in exactly one of
`left` and `out`, and show on its site the percentages the document states. It MUST let no copy of the document be
served for longer than five minutes. It SHOULD write `series` in ascending order of `seriesSlug`, and `editions`
ascending; nothing depends on either order, and a verifier does not ask it. A member added, or a rule here changed, is a
new `pullRatesFormatVersion`.

**And it MUST keep a series out around the sealing of a roster.** The first page of the walk may be a copy (§9.1), so a
run that begins after this document was read can still end before a roster the document reflects, and would call that
roster's editions unsealed; and a run can hold a roster sealed since the document was read. So the publisher MUST leave
out a series while any edition it would list for it is in no `supply_roster`, or in one whose entry's `publishedAt` is
less than ten minutes before `asOf`. **Before it seals a further roster with a row of a series it lists, it MUST leave
that series out for ten minutes.** It MUST let no copy of the walk's first page be served for longer than five
minutes either. A series left out is one not published, for that while. A verifier does not ask whether
the publisher waited, and MUST NOT report that it did not.

**When a verifier asks.** Over an origin it MUST ask for this document **before the first page of the walk** (§9.1),
so that the run it holds the document to is the later of the two, but for a first page that is a copy some minutes old,
which the publisher's wait above is for. It MUST NOT ask for it once per roster, or again to get a better answer. In a
folder it is the file `pull-rates.json`, and the operator saves it before the pages of the walk; a verifier takes it to
be so, and its guide for operators MUST say so.

**The order of questions (C20).** For the document, the first that decides:

1. **Was it obtained?** An origin's `404` says that the publisher publishes none: **not published**, a note and never
   a finding, and the run's verdict is what it would have been. A folder without the file is the same, and says *not
   given*. A `500` that carries §9.5's body is §9.5's integrity state, as everywhere. Any other answer without the
   document is **availability**, and so is a body beyond the reader's bound, which MUST NOT be below 1 MiB (1,048,576
   bytes). §9.8's bound on nesting is asked here, and is **capability**.
2. **Is it a version this verifier implements?** A JSON object whose `pullRatesFormatVersion` is an integer above 1 is
   **capability**, and nothing else of it is read.
3. **Does it keep every rule of the tables above?** If not it is **malformed**, one **integrity** finding naming the
   first rule broken, and nothing else of it is read. *(A `rate` is held here to being a string or `null` and no more:
   what it says is question 6's.)*

Then, for each series in it, questions 4 to 6. **The rows** of a series are the rows with its `seriesSlug` in every
`supply_roster` of the run, whenever it was sealed.

**The document's own date is not taken on trust.** `asOf` is the publisher's word, and an old one would excuse an edition
left out. But a document that lists an edition was made after the roster that sealed it. So **the document's date**,
below, is the later of `asOf` and the `publishedAt` of the latest `supply_roster` of the run with a row whose `editionId`
the document lists, under any series. A false `asOf` can then make a failure into a question left open, and never into
a pass.

4. **Are the limits there to compare with?** Where §6.2t's scan of the run is **not complete** (the run is not whole,
   or a `supply_roster` in it has a document that is not bound), **question 5 is not asked, for any series**, for a
   row may be missing from what the verifier holds. Nor is it asked for a series with a row whose edition more than one
   roster names. The run or the roster has its own report of each of these: this adds no finding, and says that the
   limits were **not compared**. Otherwise, a series with no row is **availability**: its limits are not in the entries
   this run holds.
5. **The editions, then the limits.** The `editionId` of every row MUST stand in the series' groups exactly once, and
   every `editionId` in them MUST be a row's of the series.
   - What fails is **integrity**, with one finding for each of three ways: editions sealed and not listed, where the
     row's entry's `publishedAt` is not above the document's date; editions sealed and listed more than once; editions
     listed and not sealed, which are those no row of the series names; each with their number. An edition counts once,
     and in one of the three: one that is not sealed and is listed twice is one edition listed and not sealed.
   - **Editions sealed since and not listed**, where the row's entry's `publishedAt` is above the document's date, are
     one **availability** finding with their number: the document may be older than the roster, and does not show that it
     is. It is made beside any of the others.
   - Only where none of the three ways of integrity failed, **each group's `left + out` MUST equal the sum of its
     editions' `editionCap`**; each group where it does not is one **integrity** finding with both numbers.

   **The limits held only where none of these was found.** A series with an edition sealed since and not listed MUST NOT
   be reported as holding to its limits, or as listing every edition, however right the rest of it is.
6. **The percentages.** Asked whatever 4 and 5 found, for they need nothing but the document. Every group's `rate`
   MUST be exactly the string, or the `null`, that the rules above give. Each one that is not is one **integrity**
   finding with both. A series with no pool of two groups or more has no percentage, and one whose pools of two or
   more have nothing left has none to check: a note, never a finding, and never a pass of them.

Last, **a series with a row that is not in the document is not published**, whenever its roster was sealed: a note for
that series, as question 1's is for all.

**What a verifier says.** For each series, the number of editions, the sum of their limits and each group's, when
question 5 held; and each percentage recalculated, when question 6 did. It names a series and a group exactly as the
document does. It MUST say that **the count left is the publisher's**, and it MUST NOT say that the percentages are
true, that the cards are in the right groups, that a card was drawn at any rate, or that any other rate the publisher
shows was checked (§11's limit 21). For a document or a series not published it MUST say that its percentages were not
checked.

**What the counts give away.** That nobody can count the numbered cards issued stays true of the log (§11's limit 18).
`out` is the publisher's own statement of how many cards of a group are out, made beside the log and not in it. It is
per group, and the publisher MUST NOT serve a count per edition here: that would say which numbered cards have gone
out, which nothing in the log shows.

---

## 10. External attestations

### 10.1 What is attested

Both services timestamp a 32-byte digest, and that digest is the entry's **`entryHash`** —
`SHA256(entryPreimage)`. So the "file" being timestamped is the **entry preimage** of §6.3.

That is what makes an attestation checkable by a stranger with an ordinary client: rebuild the
preimage from the published entry fields, hash it, and the proof is about exactly that. Anchoring
a bare number nobody could tie back to an entry would be an attestation to nothing.

### 10.2 The bundle

```json
{
  "bundleFormatVersion": <int>,
  "entry": { "seq": <int>, "entryHash": "<hex>" },
  "anchors": [
    {
      "kind": "rfc3161" | "opentimestamps" | "public_archive",
      "service": "<string>", "serviceUrl": "<string>|null",
      "state": "pending" | "confirmed" | "failed",
      "attestedHash": "<hex>",
      "submittedAt": <int ms>, "confirmedAt": <int ms>|null,
      "proof": "<base64>|null",
      "certificateChain": { "der": "<base64>", "sha256": "<hex>", "source": "<string>" } | null,
      "revocation": { "status": "good"|"revoked"|"unknown"|"unavailable",
                      "response": "<base64>|null", "source": "<string>|null",
                      "checkedAt": <int ms>|null, "note": "<string>|null" } | null
    }
  ]
}
```

**What is in a bundle depends on who recorded the entry.** An RFC 3161 attestation carries a
signed token, the certificate chain behind it, and whatever the certificate issuer answered about
revocation. An OpenTimestamps attestation carries a proof and **none of those**. A verifier MUST
NOT report a missing chain on an OpenTimestamps anchor as a defect.

- `certificateChain.sha256` is the digest of the concatenated DER bytes carried in `der`.
- `revocation.status`: `unknown` means the responder answered and did not settle the question;
  `unavailable` means it could not be reached, and there is then nothing to publish.
- `revocation.note` MAY be non-null on a `good` status — it also carries qualifications such as a
  certificate in the token that could not be read. A non-null note on a good status is expected,
  not a contradiction.
- **`attestedHash` proves nothing against `entry.entryHash` beside it.** Both are publisher-
  written. The comparison that matters is against a hash the verifier recomputed itself from
  §6.3, and a verifier MUST make that one.
- `failed` rows are served deliberately — that state is set by hand on an attestation later found
  bad, and hiding it would let the bundle tell a tidier story than the record holds.
- **`public_archive` is Scorch's own copy and MUST NEVER be counted as an external
  confirmation.** No verification procedure is defined for it; its `proof` is an opaque blob and
  its `state` is self-asserted. A verifier reports it as the publisher's own archive.
- A verifier MUST count neither `pending` nor `failed` as an external confirmation — and MUST NOT
  count `confirmed` on the strength of `state` alone, which is a publisher-written string. **What
  else a `confirmed` row needs before it is counted is its kind's**: for `rfc3161`, §10.3.1's
  confirmation — since 1.13, the verifier's own verification of the token and a chain to a trust
  root the reader supplied; for `opentimestamps`, since 1.15, §10.4.1's confirmation — a Bitcoin
  attestation the verifier has itself established against block evidence the reader chose, which
  §10.4's local checks never are and which this document gives no means to supply, so a verifier
  built from it counts none (§11.11). 1.14 counted §10.4's local checks, and those rest on a digest
  and a `state` the publisher writes. The two kinds answer
  different questions from different evidence, so a verifier MUST report its count of external
  confirmations **per kind**, and MUST NOT present a total as though every anchor in it met one
  rule.
- **`confirmedAt`** is, on a `confirmed` `rfc3161` row, the token's `genTime` truncated to whole
  milliseconds (§10.3.5) — the instant the authority stated, never the instant the publisher
  received the token. On any other row this document gives it no meaning a verifier checks.

### 10.3 RFC 3161

`proof` is the base64 of the DER `TimeStampToken` (RFC 3161 §2.4.2): a CMS `ContentInfo` whose
content is a `SignedData` (RFC 5652) encapsulating the DER `TSTInfo` an authority signed.

**1.13 rewrote this section, and why.** 1.12 required four checks — the imprint's algorithm, the
imprint, `attestedHash` against the recomputed entry hash, and `genTime` against `publishedAt` —
and made verifying the signature and the chain a SHOULD. A verifier implementing its MUSTs counted
as an outside party a token under a self-made root, a token whose signature bytes were zeroed, and
a bare `TSTInfo` nobody had signed, each exactly as it counted a real authority's (measured on 1.12's
reference verifier, §13.18). A count resting on bytes the publisher can
write in full is the publisher's word, which §10.2 already forbade counting. So a `confirmed`
`rfc3161` row is now counted only when the verifier has established, itself, every property below,
and every way of failing one has one class.

#### 10.3.1 What a confirmation is

An `rfc3161` anchor whose `state` is `confirmed` is an **external confirmation** of the entry its
bundle names — and §10.2 counts it as one — when, and only when, every check below holds, in this
order, and the last establishes trust:

| | Check | Defined in | When it fails |
|---|---|---|---|
| 1 | the row's own fields hold: `proof` present and base64; `certificateChain` and `revocation`, when present, in §10.2's shape, the chain's `sha256` its bytes' | §10.2 | no `proof`: **availability**; otherwise **integrity** |
| 2 | the bytes are a `TimeStampToken` this section reads | §10.3.2 | **integrity** (malformed); a `TSTInfo` version or critical extension this document does not define, or more values than the verifier reads (1.27, §10.3.10): **capability** |
| 3 | its imprint is the SHA-256 the entry is: `attestedHash`, and the recomputed `entryHash` | §10.3.3 | **integrity** |
| 4 | its digest and signature algorithms are ones this document defines | §10.3.4 | **capability**; a `signatureAlgorithm` naming a hash that is not the `digestAlgorithm`: **integrity** |
| 5 | its signer's certificate is in the material, with a key this document defines | §10.3.4 | not there: **availability**; a key it does not define, or more values than the verifier reads (1.27, §10.3.10): **capability**; a key not of the signature's kind: **integrity** |
| 6 | the signature verifies under that key | §10.3.4 | **integrity**; not checked because the run's bound was reached (1.26): **capability** (§10.3.9) |
| 7 | the signed content digest is the `TSTInfo`'s | §10.3.4 | **integrity** |
| 8 | the signed ESS attribute names that certificate | §10.3.4 | **integrity**; a certificate hash this document does not define: **capability** |
| 9 | that certificate may sign timestamps, and did so in its validity | §10.3.4 | **integrity**; a critical extension this document does not name: **capability** |
| 10 | `confirmedAt` is the token's `genTime` | §10.3.5 | **integrity** |
| 11 | the token admits an instant at or after the entry's `publishedAt` | §10.3.5 | **integrity**; no `publishedAt` to compare: **availability**, reported as not run |
| 12 | its signer chains to a trust root the reader supplied | §10.3.6 | **trust not established** — a note, never a failure; a path stopped only by something this document does not define, or by a bound (§10.3.6, §10.3.9): **capability** |

The first check that fails decides the anchor's outcome, and none after it is asked — a signature
that does not verify leaves every claim inside the token unauthenticated, and comparing them would
only describe the forgery — with one exception: check 11's availability is reported and the checks
go on, as 1.12's step 4 did. An anchor that passes all twelve is **confirmed**. One that passes 1–11
and not 12 is **untrusted**: a token that is everything the format asks of it, from an authority
this run was not told to trust. Only a confirmed anchor is counted.

**A row the publisher does not mark `confirmed` is reported and never judged.** A `pending` or
`failed` row is never counted (§10.2). A verifier MAY read its token with the same checks and
report what they found, as notes; it MUST NOT report any of them as a failure of any class.
`failed` is the publisher's own record that an attestation is bad, and reporting that record as
tampering accuses the one row that told the truth; `pending` claims nothing. *(1.12 asked its four
checks of every row, whatever its state.)* §10.2's comparison of `attestedHash` with the recomputed
entry hash, and of `certificateChain.sha256` with its bytes, are the bundle's, not the token's, and
still apply to every row.

#### 10.3.2 The token

DER (X.690) throughout: definite lengths in their shortest form, `INTEGER`s in their shortest two's
complement, and nothing after the outermost value. A member whose `DEFAULT` value is spelled out —
`ordering` FALSE, an extension's `critical` FALSE, basic constraints' `cA` FALSE, a certificate's
`version` v1 — is read as that value, not refused: DER omits it, certificates in use carry it, and
it changes no meaning, while the signature covers the bytes as they came. A verifier MUST refuse as
**malformed** — integrity — a `proof` whose bytes are not:

- **a `ContentInfo`**: `SEQUENCE { contentType OID, [0] EXPLICIT content }`, `contentType`
  `id-signedData` (`1.2.840.113549.1.7.2`). **A bare `TSTInfo` is not a `TimeStampToken`.** It
  carries no signature, so nothing in it is an authority's statement. *(1.12's reference verifier
  read one, noted that it was unsigned, and counted it.)*
- **whose content is a `SignedData`** (RFC 5652 §5.1) of `version` 3, whose `encapContentInfo` has
  `eContentType` `id-ct-TSTInfo` (`1.2.840.113549.1.9.16.1.4`) and an `eContent` — an authority's
  token is never detached — and which has **exactly one `SignerInfo`** (RFC 3161 §2.4.2: the token
  carries the authority's signature and no other). `certificates` (`[0] IMPLICIT`) and `crls`
  (`[1] IMPLICIT`) are optional; an element of `certificates` that is not an X.509 certificate is
  skipped.
- **whose `SignerInfo`** (RFC 5652 §5.3) carries a `sid` — `issuerAndSerialNumber`, or `[0]
  subjectKeyIdentifier` — a `digestAlgorithm`, **`signedAttrs`** (`[0] IMPLICIT`, required because
  the content is not `id-data`), a `signatureAlgorithm` and a `signature`; `unsignedAttrs` are
  optional and not read.
- **whose `signedAttrs`** are a DER `SET OF Attribute` — in ascending order of their encodings
  (X.690 §11.6), no `attrType` twice — holding, each with **exactly one value**: `contentType`
  (`1.2.840.113549.1.9.3`), whose value is `id-ct-TSTInfo`; `messageDigest`
  (`1.2.840.113549.1.9.4`), an `OCTET STRING`; and at least one of the two ESS attributes that bind
  the signer's certificate — `signingCertificate` (`1.2.840.113549.1.9.16.2.12`, RFC 2634 §5.4) or
  `signingCertificateV2` (`1.2.840.113549.1.9.16.2.47`, RFC 5035) — which RFC 3161 §2.4.1, as RFC
  5816 updates it, requires. Other attributes, `signingTime` among them, are permitted and not
  read.
- **whose `eContent` is a `TSTInfo`** (RFC 3161 §2.4.2, a module of `IMPLICIT TAGS`):
  `SEQUENCE { version, policy, messageImprint, serialNumber, genTime, accuracy OPTIONAL, ordering
  OPTIONAL, nonce OPTIONAL, tsa [0] OPTIONAL, extensions [1] OPTIONAL }` — the optional members in
  that order and nothing else — where:
  - `version` is an `INTEGER`, and **1**: another is a version this document does not read,
    **capability**;
  - `messageImprint` is `SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }`;
  - `genTime` is a DER `GeneralizedTime`: exactly `YYYYMMDDHHMMSS`, then optionally `.` and one or
    more digits of which the last is not `0`, then `Z` — a valid date, hours `00`–`23`, minutes and
    seconds `00`–`59`;
  - `accuracy`, when present, is `SEQUENCE { seconds INTEGER OPTIONAL, millis [0] INTEGER OPTIONAL,
    micros [1] INTEGER OPTIONAL }` in that order, with `seconds` ≥ 0 and `millis` and `micros` each
    1–999 when present: RFC 3161's own ranges. *(A reader that does not hold them reads `millis`
    1000 as a whole second and `millis` 0 as nothing: §13.18's T39 and T40, which OpenSSL accepts.)*
  - `extensions`, when present, carry no extension marked critical — this document defines none, so
    one is **capability** — and one not marked critical is not read.

**Where `TSTInfo` lives, because the first implementation of this section got it wrong.** The
`eContent` is `[0] EXPLICIT OCTET STRING`, and the **contents of that OCTET STRING are the DER
encoding of `TSTInfo`** — a second parse, not a value. A DER walker must descend through
context-specific *constructed* tags to reach it; the constructed bit is `0x20`, so `[0] EXPLICIT` is
tag `0xA0`. A walker testing `(tag & 0xC0) == 0xA0` matches nothing at all, skips every `[0]`, and
reports that the token contains no timestamp — an honest token read as malformed.

#### 10.3.3 What it timestamps

1.12's first three steps, unchanged in substance — each that fails is **integrity**, because the
published proof is about another digest:

1. `messageImprint.hashAlgorithm` is `id-sha256` (`2.16.840.1.101.3.4.2.1`), its parameters absent
   or `NULL`;
2. `messageImprint.hashedMessage` equals `attestedHash`;
3. `attestedHash` equals the entry's `entryHash`, **independently recomputed** from §6.3 (§10.2).
   Where none can be recomputed, the comparison is with the bundle's own `entry.entryHash`, and is
   reported as two numbers the publisher wrote.

#### 10.3.4 Who signed it

**4. The algorithms.** Every algorithm this table does not define — an identifier it does not
list, or one it lists with parameters other than its own — is **capability**, never integrity: the
token may be perfectly good, and this document cannot read it (§0.3).

| | Defined | Capability |
|---|---|---|
| `digestAlgorithm` | `id-sha256`, `id-sha384`, `id-sha512` (`2.16.840.1.101.3.4.2.1`, `.2`, `.3`), parameters absent or `NULL` | SHA-1, and every other |
| `signatureAlgorithm` | **RSASSA-PKCS1-v1_5** (RFC 8017 §8.2): `rsaEncryption` (`1.2.840.113549.1.1.1`) and `sha256`/`sha384`/`sha512WithRSAEncryption` (`1.2.840.113549.1.1.11`, `.12`, `.13`), parameters `NULL` or absent. **ECDSA**: `ecdsa-with-SHA256`/`SHA384`/`SHA512` (`1.2.840.10045.4.3.2`, `.3`, `.4`), parameters absent | RSASSA-PSS, EdDSA, DSA, and every other |
| the signer's key (step 5) | `rsaEncryption`: a modulus of 2048 to 16384 bits and an odd public exponent ≥ 3 and, since 1.25, < 2^256. `id-ecPublicKey` (`1.2.840.10045.2.1`) on `prime256v1` (`1.2.840.10045.3.1.7`) or `secp384r1` (`1.3.132.0.34`): an uncompressed point on the curve | every other key type, curve, encoding or size |
| the ESS certificate hash (step 8) | `ESSCertID`'s SHA-1 — a binding, not a signature; `ESSCertIDv2`'s `hashAlgorithm`, by default `id-sha256`, one of the three above | every other |

A `signatureAlgorithm` that names a hash names the `digestAlgorithm`'s; a token where it does not is
**malformed**.

**Why the exponent has an upper limit (1.25).** Checking `s^e mod n` costs about
one multiplication for each bit of `e`, and until 1.25 `e` could be as long as `n`. Measured on this
repository's verifier, one check under a 16384-bit key took 9.5 seconds with such an exponent and
0.01 with 65537, and the certificate is the publisher's to choose. The signer's own signature is one
check a bound on the search (§10.3.6) does not reach, and since 1.26 only §10.3.9's bound on a run may
leave it unmade. 2^256 is FIPS
186-5's upper limit for the exponent; its lower one, 2^16, is not taken, because a small exponent
costs nothing. The limit is asked of every key step 4 defines: the signer's, each issuer's, and a trust
root's. **Outside it is capability, as every other size is**: the token may be perfectly good, and it
is not counted.

**5. The signer's certificate.** The candidates are the X.509 certificates in the token's
`certificates`, those in the bundle's `certificateChain.der` (§10.2), and the trust roots
(§10.3.6) — the first two publisher-supplied, and **neither trusted for being there**. The signer's
certificate is the candidate the `sid` names: for `issuerAndSerialNumber`, the one whose `issuer`
is byte-identical and whose `serialNumber` is equal; for `subjectKeyIdentifier`, the one whose
subject key identifier extension holds those bytes. When more than one distinct certificate
matches, it is the one the first ESS certificate identifier hashes (step 8), and none of them is
integrity there. **None is availability**: the material needed to check the signature was not
published — never integrity, and never a pass. A candidate that does not read as a certificate is
reported and is not a candidate; a `certificateChain` that does not read as concatenated DER
certificates is reported and not used. Its key MUST be one step 4 defines — or **capability** — and
of the signature algorithm's kind, RSA for RSA and EC for ECDSA — or **malformed**.

**6. The signature** MUST verify under that key, over the DER of `signedAttrs` with its `[0]
IMPLICIT` tag replaced by the `SET OF` tag `0x31` (RFC 5652 §5.4): RSASSA-PKCS1-v1_5 by RFC 8017
§8.2.2 — the encoded message rebuilt from the digest, its `DigestInfo` carrying `NULL` parameters,
and compared whole, never parsed — or ECDSA by SEC 1 §4.1.4 — the signature a DER `SEQUENCE { r
INTEGER, s INTEGER }` with `1 ≤ r, s < n`, the digest truncated to the length of `n`. Otherwise
**integrity**.

**7. The content.** `messageDigest` MUST equal the `digestAlgorithm` digest of the `eContent`
octets — the DER `TSTInfo` — or **integrity**: the timestamp is not the content that was signed.

**8. The binding.** Each ESS attribute present MUST name the signer's certificate in its first
`ESSCertID` or `ESSCertIDv2`: its `certHash` is the hash of the certificate's DER, and its
`issuerSerial`, when present, holds one `directoryName` byte-identical to the certificate's `issuer`,
and the certificate's `serialNumber`. Otherwise **integrity**: the signed attributes name another
certificate, which is the substitution they exist to prevent. Later identifiers are not read.

**9. The signer may timestamp.** The signer's certificate MUST carry the extended key usage
extension exactly once, **marked critical**, with **exactly one** purpose, `id-kp-timeStamping`
(`1.3.6.1.5.5.7.3.8`) — RFC 3161 §2.3; MUST, when it carries key usage, assert `digitalSignature` or
`nonRepudiation`; and MUST have been valid at the token's time, `notBefore` ≤ *G* ≤ `notAfter`
(§10.3.5). Otherwise **integrity**: a token whose own signer could not timestamp, or not then, is not
an authority's timestamp. A critical extension other than basic constraints, key usage, extended key
usage and subject alternative name is one this document does not process — **capability**.

#### 10.3.5 When

**The instant.** `genTime` denotes one instant, exactly, every fractional digit included: *G* below,
in seconds since the Unix epoch. **The accuracy**, when present, is *A* = `seconds` + `millis`/1000 +
`micros`/1 000 000, an absent member counting zero (RFC 3161), and the token then states that it was
created within **[*G* − *A*, *G* + *A*]**. **Absent, the token states no bound** on its own deviation:
RFC 3161 says one "may be available through other means, e.g., the TSAPolicyId", and this document
reads no policy. A verifier MUST NOT treat an absent accuracy as zero, and MUST NOT supply one.

**10. `confirmedAt`.** On a `confirmed` row it MUST be a JSON integer equal to ⌊1000 × *G*⌋ — the
token's `genTime` truncated toward the past to whole milliseconds. `null`, another type or another
value is **integrity**: the row misstates the token it carries. *Why truncated, and why milliseconds,
read from the publisher's source: the publisher stores `genTime` to the microsecond
and its route publishes it through a JavaScript `Date`, whole milliseconds, truncated — its database
driver's parser floors every one of the 10⁶ microsecond fractions. A verifier compares at the
precision the artifact publishes, exactly, and asks for none it does not.*

**11. Not before its entry.** An authority cannot have made a token over an entry's hash before the
entry was published, so it is **integrity** when the latest instant the token admits is earlier
than `publishedAt` (*P*, below, in seconds):

- with an accuracy: ***G* + *A* < *P***;
- without one: ***G* + 1 ≤ *P*** — one second being the coarsest resolution RFC 3161 lets `genTime`
  have (it requires seconds and makes fractions optional), so an authority that truncates or rounds
  its clock to the second, as the dev chain's does, is never accused.

*(1.12 compared *G* < *P*, which an honest token stamped in the same second as its entry can fail:
§13.18's T38.)* With no `publishedAt` to compare — the entry is not in the run — the comparison is
**availability**, reported as not run, and does not on its own withhold the count, as in 1.12.

#### 10.3.6 Trust

**12. A trust root is the reader's, and only the reader's.** It is an X.509 certificate a reader
supplies to the verifier, and it means *"I accept a timestamp whose signer is, or chains to, this
certificate's subject and key"*. A verifier MUST take trust roots from the reader's explicit input
and from nowhere else: **not the operating system's trust store, not a certificate the token or the
bundle carries — however it is signed — not the publisher's documentation, and not this document,
which names none.** With none supplied it counts no `rfc3161` anchor. *Which authority Scorch uses is not
decided here; a root for it, when there is one, is the authority's to publish and the
reader's to choose.*

**The path.** From the signer's certificate, each certificate's issuer is a candidate (step 5) whose
`subject` is byte-identical to that certificate's `issuer` and whose key verifies its signature —
`sha256`/`sha384`/`sha512WithRSAEncryption` or `ecdsa-with-SHA256`/`SHA384`/`SHA512`, by step 4's
keys. The path **ends at a trust root** when a certificate on it is byte-identical to one, or is
issued — name and signature — by one. Every certificate on it but the trust root MUST be valid at
*G*; every one that issues another MUST carry basic constraints with `cA` TRUE, key usage (when
present) asserting `keyCertSign`, a `pathLenConstraint` (when present) no smaller than the number of
certificates between it and the signer's, and no critical extension but those step 9 names. A
trust root is the name and key the reader chose: its own validity, extensions and self-signature are
not judged. At most eight certificates, the trust root included. A verifier MAY bound the work of the
search — material whose certificates all name one another can otherwise make it exponential — **in
the number of its steps, in what its signature checks cost, or in both (1.25)**, and a path not found
because a bound was reached is **capability**. A bound on cost MUST be counted from the keys' sizes
and never from a clock, so that one verifier gives one bundle one answer on every machine, and SHOULD
leave room for a path of eight certificates under any keys step 4 defines. It SHOULD count only the
checks that compute something — a signature whose length is not the key's is refused at no cost — and
SHOULD try every key of ordinary cost, a trust root's or another's and wherever in the search it is
met, before any dear one, and last a certificate whose key cannot have made the signature; and SHOULD
give what it puts off a bound of its own. **What it put off leads to further certificates, and a trust
root met there SHOULD be tried at once, whatever its key costs, that cost counted against that root
alone (1.26)**: put off again, it waits behind any number of ordinary certificates
in its name (§13.31's RE09), and counted with the rest, certificates that name it use up what another
path is owed (RE10). Otherwise certificates anyone can make, put beside an honest
path or behind a copy of its issuer's name and key, spend the bound before that path is tried
(§13.30's RE06 to RE08). Candidates looked at and not checked are work too, and SHOULD be bounded. An
honest path that itself relies on a very large key, a trust root's included, can still be crowded out
by enough added certificates, whose own keys may be cheaper: a capability limit, never an accusation.

**The outcome.** A path to a trust root: the anchor is **confirmed**. None: **trust not
established** — a note, never integrity and never a failure of any kind, worded so: *"this authority
is not one you have told this verifier to trust"*, never *"this timestamp is invalid"*; and with no
root supplied, *"no trust root was supplied, so no RFC 3161 anchor can be counted"*. **Capability**
instead when no path was found and one was stopped only by something this document does not define
— an algorithm, a key or a critical extension — so that a verifier defining it might have found one.

**Revocation is not checked.** No certificate status is fetched; the bundle's `revocation` answer is
reported as the publisher recorded it (§10.2), its `response` unverified; and whether an anchor is
counted does not depend on it — a confirmed anchor's signer may since have been revoked, and this
revision does not say. A verifier MUST report a null `revocation` as *"no revocation answer was
captured"* — never as *"the certificate was not revoked"*. **The answer is the part that cannot be
recovered later:** a certificate issuer stops answering about a certificate once it expires, so one
not captured at stamping time is gone.

**A null `certificateChain` on an `rfc3161` anchor does not mean the chain is unavailable.** Scorch
sets `certReq` on its requests, so the authority returns its certificates **inside the token**, in
`SignedData`'s `[0] IMPLICIT certificates` field — which is why step 5 looks there first.

#### 10.3.7 What an anchor shows about a round

A `draw_snapshot` commits its draw's round (§6.2i), a `draw_void` names it (§6.2k), and a
`draw_reschedule` names a new one (§6.2o, 1.20) — for a reschedule, *r* below is its `drandRound`,
the round it names, never `supersededRound` — and `publishedAt` cannot show that any of them existed
before that round: it is the publisher's clock.
An external timestamp can. For an entry whose document C11 bound naming Quicknet round *r*, scheduled
at *T* = 1692803367 + 3(*r* − 1) seconds:

**An `rfc3161` anchor of that entry establishes that the entry existed before its round when, and
only when,** it is **confirmed** (§10.3.1 — so trusted, which needs a root the reader supplied), its
token **states an accuracy**, and ***G* + *A* < *T*** — strictly: at *T* the round's randomness may
be public.

Otherwise it establishes nothing about the round, and a verifier reports which: **not confirmed**;
**no accuracy** — the token bounds its deviation nowhere, so there is no instant before which it was
certainly made; or ***G* + *A* ≥ *T*** — the interval reaches the round, and a token made after it is
one case of that. **None of these is evidence that the entry came after its round** — it may simply
have been timestamped late — and none is a finding of any class. A cryptographically sound anchor
and a shown timing are two facts, and a verifier MUST NOT report the first as the second.

An anchor of a **later** entry also covers an earlier one, through the chain: when every entry from
the earlier to the later is supported and every hash and link between them reproduced (§6.4), a
token over the later entry's hash commits to the earlier's. A verifier MAY use one, and MUST say
which entry's anchor it used. *(This document's reference verifier asks an entry's own anchors only,
and says so.)* C13 is unchanged: its first step still compares the publisher's clock, and a void
this section shows before its round is shown so by its anchor, never by C13. **The same holds of a
reschedule and C15 (1.20)**: an anchor this section counts shows the reschedule existed before the
round it NAMES, so that round's value could not have been known when it was named; it shows nothing
about the round it superseded — not that that round lacked a timely attestation, and not that its
value was unknown when it was replaced (§6.2o). *(Informative, read from the publisher's source: it qualifies
a rescheduled round only on a token of the reschedule's own entry, never the snapshot's.)*

#### 10.3.8 What is recorded and not checked

`policy`, `serialNumber`, `ordering`, `nonce` and `tsa` are read for their form, and their values are
not checked: this document defines no policy, a verifier holds no request to match a nonce to, and
RFC 3161 makes `tsa` a hint. `signingTime`, `unsignedAttrs` and `crls` are not read. Certificate
policies and name constraints are not processed — a certificate on the path that marks either
critical is a capability limit (step 9). `service` and `serviceUrl` are the publisher's words, and
name nobody a verifier has checked.

#### 10.3.9 The work of a run (1.26)

A bundle may hold any number of anchors and a run any number of bundles, so a bound on each anchor's
search (§10.3.6) bounds neither. Whoever writes the certificates chooses what they cost to check: some
thirty small ones that all sign one another cost a thousand signature checks, and need no unusual key.

**A verifier MAY bound the work that all the `rfc3161` anchors of a run cost together.** An anchor it does
not judge for that reason is **capability** — at check 6 when the token's own signature was not checked,
at check 12 when its path was not searched to the end — and never integrity, never *untrusted*, and
never counted: so the run is not VERIFIED (§6.4), and says why. Of such a bound:

- it MUST be counted from what is checked, and from the sizes of keys, and never from a clock, as
  §10.3.6's is, so that one run gives one answer on every machine;
- **it SHOULD NOT be a number of anchors or of bundles, and an anchor that costs no more than an honest
  one SHOULD be judged whatever the others cost.** A bound that anchors use up in turn lets a few crafted
  ones, put first, keep every honest one after them from being counted. So a verifier SHOULD give each
  anchor an allowance no other can use, enough for its own signature and a path of four certificates under
  any key of ordinary cost, and bound together only what anchors cost beyond it. The time a run takes then
  follows its size, crafted or honest;
- a certificate's bytes SHOULD be hashed once for each hash asked of them, however often a search returns
  to it, and a signature longer than its key allows SHOULD be refused before it is read, or one very large
  certificate costs its size at every step.

A row not marked `confirmed` is reported and never judged (§10.3.1), and a bound reached on one is a note.
*(Informative. This document's reference verifier measures cost in one unit, about 2 × 10^−12 seconds
where it was timed: an RSA check is the modulus's length squared by the exponent's, in bits; an ECDSA
check 10^9 on P-256 and 2.5 × 10^9 on P-384. Its allowance is four P-384 checks and a little more, which
is also eight checks under RSA keys of 8192 bits with exponent 65537; and what all anchors may cost beyond
theirs is 256 checks under the dearest key §10.3.4 defines, some forty seconds. **So an anchor whose
own work fits its allowance is never cut off, whatever the size of the run.** One that needs more lives on
what is shared, and that includes honest ones: a path of five or more certificates under P-384 keys needs
more, and of anchors with eight such certificates a run confirms about 1,800. `IMPLEMENTATION.md` gives the
measurements.)*

#### 10.3.10 What one anchor may hold (1.27)

§10.3.9 bounds what an anchor costs to check. This bounds what it costs to read. A DER value can be two
bytes, a token may carry any number of them where this section skips or does not judge them — in
`certificates`, in a signed attribute, in a certificate's extensions — and a reader that makes an object
for each uses a hundred times the token's size in memory. It then ends with no verdict at all.

**A verifier MAY bound the number of DER values it reads of one `rfc3161` anchor**: of its token, of the
`TSTInfo`, and of the certificates the token and the bundle's `certificateChain` carry. An anchor that
holds more is **capability** — at check 2 when the token was not read to its end, at check 5 when the
certificates were not — never integrity, never *untrusted* and never counted, so the run is not VERIFIED
(§6.4), and says why. Of such a bound:

- it MUST be counted from the bytes read, never from a clock or from the memory a machine has, so that one
  anchor gives one answer on every machine;
- **it MUST be each anchor's own.** One that anchors use up together lets a crafted one, put first, keep
  an honest one after it from being counted;
- it SHOULD leave room for 10,000 values. A value whose contents are not read is one, whatever it holds: a
  revocation list in `crls`, or an extension this document does not name;
- the reader's trust roots SHOULD NOT count against it: the reader chose them, not the anchor's author.

An anchor past the bound is not read further, so what is wrong with the rest of it is not reported: one
whose signature also fails is a capability limit at such a verifier and integrity at one with no bound.
Neither counts it.

**A verifier SHOULD also keep nothing that grows faster than the bytes it came from**, where this section
asks for less. Of `keyUsage` it asks for three bits, and RFC 5280 names nine; a `BIT STRING` may assert a
hundred million. An `OBJECT IDENTIFIER` may have as many arcs. Neither is a reason to refuse the
certificate or the token.

*(Informative. This document's reference verifier reads 65,536 values. The two FreeTSA tokens of
`fixtures/dev-chain/`, each with its two certificates, are 165 each, and the largest of §13.18's 161.
A `Name` it shows in a report is read apart from that count, to a bound of the same size for each: no
outcome rests on that reading.)*

### 10.4 OpenTimestamps

`proof` is the base64 of a detached `.ots` file.

**Primitives, which 1.0 named and did not define — so §10.4 was not implementable from this
document at all:**

- `varuint` — base-128, **little-endian**, seven bits per byte, high bit set on every byte except
  the last. `0x08` is 8; `0x80 0x01` is 128.
- `varbytes` — `varuint(len)` followed by that many raw bytes.
- `tag[8]` — eight raw bytes, compared literally.

```
"\x00OpenTimestamps\x00\x00Proof\x00" || 0xbf89e2e884e89294      (31 bytes of magic)
varuint(major version)                                           (1)
u8(file hash op)                                                 (0x08 = sha256)
32 raw bytes — the digest
timestamp
```

```
timestamp   := (0xff item)* item
item        := 0x00 attestation | op timestamp
op          := 0xf0 varbytes   append
             | 0xf1 varbytes   prepend
             | 0x02 | 0x03 | 0x08 | 0x67   sha1 | ripemd160 | sha256 | keccak256
attestation := tag[8] varbytes(payload)
```

Known attestation tags:

| Tag | Meaning | Payload | Pinned by an artifact we hold? |
|---|---|---|---|
| `0x83dfe30d2ef90c8e` | pending | `varbytes` of the calendar URL | **yes** — `fixtures/dev-chain/anchors-2.json` |
| `0x0588960d73d71901` | Bitcoin | `varuint` block height | **yes** — `fixtures/dev-chain/anchors-1.json` |
| `0x06869a0d73d71b45` | Litecoin | `varuint` block height | no — from the reference client |
| `0x30fe8087b5c7ead7` | Ethereum | `varuint` block height | no — from the reference client |

**The last column is not decoration, and this table was wrong in version 1.1.** It gave
`0x30fe8087b5c7ead7` as Litecoin and invented `0x05c4f616b08f5c31` for Ethereum, so an
implementer following the document would have labelled a real Ethereum attestation "Litecoin" and
reported a real Litecoin one as unrecognised. Found by review, in the one section 1.1 exists to
make implementable at all. **Only the first two rows are checkable against anything this project
holds**; the other two are transcribed from the reference client and nothing here can catch an
error in them, which is why they are marked rather than presented as equal.

An unrecognised tag MUST be reported and MUST NOT be refused — the list is open by design.

A verifier MUST check that the header's file-hash op byte is `0x08` — **`0x67` (keccak256) also
yields 32 bytes**, so a proof whose op byte is `0x67` and whose digest happens to equal
`attestedHash` is an attestation to a different function's output — and that the declared 32-byte
digest equals `attestedHash` and hence the independently recomputed `entryHash`.

A verifier SHOULD walk the timestamp tree and report which attestations it carries. **A *pending*
attestation is an ordinary state**, because a proof is upgraded hours after submission once the
public record commits; reporting it as a failure would be wrong. An unrecognised op or tag SHOULD
be reported and MUST NOT be refused — the format is extensible and a real client accepts ops this
table does not list.

A verifier that reads a Bitcoin attestation from the file has **not** confirmed it against the
blockchain unless it queried one, and MUST say which it did. Since 1.15 a query alone is not a
confirmation either: §10.4.1 says what is.

#### 10.4.1 What a confirmation is (1.15)

**1.15 added this subsection, and why.** Until 1.15 a `confirmed` `opentimestamps` row was counted
once the checks above held. Those checks compare the proof's declared digest with `attestedHash`
and the recomputed entry hash; they do not read the attestations, so a proof holding only a pending
calendar attestation, only an unrecognised tag, or a Bitcoin attestation naming a block that does
not exist was counted exactly as an honest proof was (§13.20). The proof's
bytes and the row's `state` are both the publisher's to write, and §10.2 forbids counting the
publisher's word.

**What the local checks show.** The checks above, and the walk, establish that the file is a
detached proof, that it commits to the SHA-256 digest that is the recomputed entry hash, and which
attestations it carries — for a Bitcoin attestation, the block height it names. They establish
nothing about any block: not that a block at that height exists, not that the walk's result is in
it, not that it is in the chain anyone accepts, and not how deep it is.

**What a confirmation is.** An `opentimestamps` anchor whose `state` is `confirmed` is an
**external confirmation** of the entry its bundle names — and §10.2 counts it as one — when, and only
when, the verifier has itself established all of the following:

1. the checks above hold;
2. the walk, with every op executed from the declared digest, reaches a Bitcoin attestation
   (`0x0588960d73d71901`) naming height *H*, and the value it computes there is *M*;
3. the header of the block at height *H* was obtained from a source **the reader chose** — never the
   publisher, the bundle, the proof or this document — and the Merkle root it commits is *M*;
4. that block is in the chain the reader accepts, at the depth the reader requires.

**This document defines no source of block headers and no way for a reader to supply one**, so a
verifier built from it alone cannot establish 3 or 4, and counts **no** `opentimestamps` anchor. It
MUST still report its count of `opentimestamps` confirmations, per kind (§10.2) — `0` — and MUST NOT
present any other outcome below as a confirmation. A Litecoin or Ethereum attestation is reported
and confirms nothing here: this document defines a confirmation against Bitcoin alone.

**Every `opentimestamps` row gets exactly one outcome**, decided in this order:

| Outcome | When | Class |
|---|---|---|
| **unavailable** | the row carries no proof | availability |
| **failed** | `attestedHash` is not the entry hash (§10.2), the proof is not base64, it is not readable as a detached proof, its file-hash op is not `0x08`, or its declared digest is not `attestedHash` | integrity |
| **incomplete** | the proof declares a major version or a file-hash op this verifier does not implement; **or** the walk stopped at an unrecognised op before reading any Bitcoin attestation, so what lies past it is unknown; **or** it stopped there at a bound of the verifier's (1.28, §10.4.2) | capability |
| **confirmed** | 1–4 above held. **Unreachable by a verifier built from this document alone** | counted |
| **unverified** | the checks above held and the walk read at least one Bitcoin attestation; no block was checked | note |
| **contradiction** | the checks above held, the walk was read to its end, it carries no Bitcoin attestation, and the row's `state` is `confirmed` | note: **publisher obligation** |
| **pending** | the checks above held, the walk was read to its end, it carries no Bitcoin attestation, and the row's `state` is not `confirmed` | note |

A walk that an unrecognised op stopped is reported as a capability limit of the verifier, as above,
whichever outcome the row reaches; the attestations read before the op are kept. A Bitcoin
attestation whose payload is not a readable `varuint` names no height, and is reported and treated as
an attestation this verifier does not recognise.

**A contradiction is a publisher obligation, never integrity.** A publisher that marks an
`opentimestamps` row `confirmed` is stating that its proof has been upgraded to a Bitcoin
attestation, and a proof that carries none — only pending, only another chain's, only an
unrecognised tag — contradicts that. It is reported, and it is not an integrity failure: the
arithmetic the checks above require holds, an unrecognised tag MUST NOT be refused, and the only
thing setting the row apart from an honest pending one is the label §10.2 gives no weight. **An
unverified row is not one whose block was checked**, and a verifier MUST say, of every unverified
row, that the height it names was read from the file and no block was checked — whatever the height
is: a height no block has reached yet is one more thing nothing here could see.

**Integrity and anchor confidence are two answers.** None of these outcomes but **failed** is a
finding against the log, and a run whose `opentimestamps` count is `0` is not a run that failed. A
verifier MUST NOT make the verdict on sound artifacts depend on how many anchors it could count.

#### 10.4.2 What one proof may hold (1.28)

An attestation can be eleven bytes with its fork, and a proof may carry any number of them; the ops on one
path may be any number too. **A verifier MAY bound the attestations it reads of one proof, and the ops it
follows on one path.** The walk stops at such a bound exactly as it stops at an unrecognised op (§10.4.1):
**capability**, whichever outcome the row reaches; the attestations read before it are kept, so a proof
whose Bitcoin attestation came first is **unverified**, and one that had shown none is **incomplete**. It is
never integrity: what was not read is not evidence. The header's checks are made first, so a proof of
another digest is still **failed**. Of such bounds:

- each MUST be counted from the bytes, and MUST be one proof's own, for §10.3.10's reasons;
- there SHOULD be room for 256 attestations, and for 100 ops on one path. The two proofs of
  `fixtures/dev-chain/` carry two attestations and one, and the longer path is 77 ops.

*(Informative. This document's reference verifier reads 1,024 attestations and follows 128 ops on one path.
It had the second bound before 1.28, and reported a proof past it as **failed**: an accusation resting on a
limit of its own, which this section forbids.)*

### 10.5 The drand Quicknet beacon (1.24)

**The one input of a ranking that is not Scorch's.** A `draw_snapshot` commits a round of drand's
Quicknet chain (§6.2i) and a `draw_reschedule` may name a later one (§6.2o). The round's **beacon**
is the value that network produces for it: a signature, whose SHA-256 is the round's
**randomness**. §6.2v ranks with that randomness, so a verifier needs the beacon of one round, and
must know it is that round's and nobody's invention. This section is how.

**It is not an attestation of anything Scorch wrote**, and it is in §10 because, like one, it is
evidence from outside the publisher that a verifier checks under a key the publisher does not
hold. No entry is anchored by it; §10.1–§10.4 do not apply to it.

**The chain, pinned.** `documentVersion` 1 of a snapshot and of a reschedule names one chain
(§6.2i), and these are its parameters, as drand publishes them:

| Parameter | Value |
|---|---|
| chain hash | `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` |
| scheme | `bls-unchained-g1-rfc9380` |
| group public key | `83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a` — 96 bytes, a compressed point of G2 |
| genesis time | `1692803367`, Unix seconds |
| period | `3` seconds: round *n* is scheduled at 1692803367 + 3 × (*n* − 1); round 0 is never produced |
| genesis seed | `f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e` |
| beacon id | `quicknet` |

The chain hash is `SHA256( u32(period) || i64(genesis time) || group public key || genesis seed ||
utf8("quicknet") )` — `i64` an 8-byte big-endian signed integer — so the key is bound to the hash a
snapshot's chain is named by. **A verifier MUST hold the key itself and MUST NOT take it, or any
chain parameter, from a beacon record, from the publisher, or from whoever supplied the record**: a
beacon verifies under whatever key it is checked against. It SHOULD recompute the chain hash from
the parameters it holds.

**The beacon of round *n*.** A 48-byte value `σ`, the compressed encoding of a point of G1:

```
m          = SHA256( u64(n) )                 // the scheme is "unchained": no earlier signature enters
σ verifies when  e( H(m), PK ) = e( σ, g2 )   // BLS signature verification, signatures in G1
randomness = SHA256( σ )                      // over the 48 bytes of σ
```

`PK` is the group public key, `g2` the generator of G2, `e` the optimal ate pairing of BLS12-381,
and `H` the hash-to-curve suite `BLS12381G1_XMD:SHA-256_SSWU_RO_` with the domain separation tag
`BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_` — 43 bytes of ASCII.

**This is the one place this document leans on arithmetic it does not restate**, as §10.3 leans on
ASN.1 and X.509. The curve, the point encoding, hash-to-curve and the verification equation are
those of three public specifications, and a verifier is implemented from this section and from
them: RFC 9380 (hash-to-curve; the suite's parameters, `expand_message_xmd`, the simplified SWU map
and the isogeny); the IETF CFRG draft *BLS Signatures*, `draft-irtf-cfrg-bls-signature`
(`KeyValidate` and `CoreVerify`, in its minimal-signature-size variant: signatures in G1, keys in
G2); and the CFRG draft *Pairing-Friendly Curves*, `draft-irtf-cfrg-pairing-friendly-curves`
(BLS12-381, its compressed point serialization, subgroup membership and the pairing). The checks a
verifier MUST make, in this order, and the first that fails decides:

1. **The record's form** (below). Otherwise: **malformed**.
2. **`σ` decodes to a point of G1**: exactly 48 bytes, the compression bit set, an `x` below the
   field prime, on the curve, in the prime-order subgroup, and not the identity. Otherwise:
   **malformed**. **One point has one accepted encoding**, and a verifier MUST refuse every other —
   the uncompressed form, an unreduced `x`, an identity with spare bits set — because the
   randomness is the hash of the signature's bytes, and a second accepted encoding of one valid
   signature would be a second randomness for one round.
3. **The pairing equation holds.** Otherwise: **failed** — the value is a point and is not the
   chain's signature on round *n*.
4. **A stated `randomness` is `SHA256(σ)`.** Otherwise: **failed**.

Then the record is **verified**, and the round's randomness is the value the verifier **derived**
in step 4's computation. **A verifier never ranks with a randomness it was handed**: the member is
compared and never used.

**BLS signatures are unique** — one key, one message, one signature — so for each round exactly one
48-byte value verifies and exactly one randomness follows. Whoever relays a round can withhold it
and cannot substitute it.

**The record.** A JSON object, as drand's HTTP API serves one round, with these members and no
other:

| Member | Type | Rule |
|---|---|---|
| `round` | integer | `1 ≤ round ≤ 2^53−1`, a JSON integer — not a string, not a float |
| `signature` | string | exactly 96 lowercase hex characters: `σ` |
| `randomness` | string, optional | exactly 64 lowercase hex characters |

A member missing, of the wrong type or length, in upper-case hex (§0), or not in this table —
`previous_signature`, which a chained scheme carries and this one never does, included — makes the
record **malformed**. The member order, the whitespace and the bytes of a record are not specified
and not hashed. A record that states a chain or a scheme other than Quicknet's — in an envelope a
later revision may define; this one defines none — is **unsupported**, capability, and is not parsed
further.

**Where a record comes from.** Not from Scorch, and this document defines no route of the
publisher's that serves one. drand's relays serve round *n* of this chain at
`/{chain hash}/public/{n}`; any source the operator chooses is as good as any other, because the
record is checked and never trusted. A verifier MAY be given records as files. *(The reference
verifier reads `beacon-<anything>.json` from a directory and `--beacon FILE`; it reads the round
from the record, never from the file's name, and it fetches nothing from drand itself.)*

**What a verified beacon establishes, and what it does not.** It establishes that the value is
Quicknet's for that round, so that its hash is that round's randomness. It does not establish
**when** the round was produced — only when it was scheduled; that the publisher committed to the
round before it existed (§10.3.7 says what can show that); or anything beyond drand's own trust
model — the round's value is a threshold signature, and a threshold of the network's operators
acting together could produce it early. Those are limits to state, not checks to fake (§11.19).

**Vectors.** §13.29 gives four rounds of this chain, 33,477,412, 33,478,517, 33,479,619 and
33,480,720, each recorded from drand's public API and each verifying under the key above.

---

## 11. What verification proves, and what it does not

A verifier MUST state these limits in its output. They are not disclaimers; they are the accurate
description of what the arithmetic covers, and overstating any of them is forbidden.

**A verifier MAY print a short report in place of its full one (1.33)**, for a run over an origin
that asked no question of its own: no card, proof, holder, metadata, artwork, timestamp root,
beacon, rank or entry. Since 1.36 it MAY also print one for a run that asked only about a card's own
documents (§6.2s, §9.2, §9.3), entry references (§6.2w), rank statements (§6.2v) or beacon records
(§10.5). A short report MUST give the full report's verdict and exit code. It MUST
count every integrity, capability and availability finding, by kind, and give at least the first of
each. It MUST also count the notes that report a departure from this document which is no finding
against the record — a publisher obligation not met, or a published digest that is not that of the
bytes received — and give at least the first; where there is one, it MUST NOT say that everything it
checked came out right. Unless nothing was verified, it MUST say that the record is not shown to be
complete, or true when it was written (limits 1, 3 and 12); that the publisher could have replaced
the whole of it (limit 1); that no pack or giveaway was shown to be fair (limits 19 and 20); and
that these are not all the limits. **Of the pull rates (1.34)** it MUST say, where it says that a percentage or a limit of
§9.9 came out right, that the count left, the group each card is in, and whether packs follow the rates are not
shown (limit 21); and, where the publisher publishes no document, or none for a rostered series, that those
percentages were not checked. It MUST say how to get the full report, and the same program MUST
be able to give it. Whatever else this document requires a verifier to say, state or report, its
full report says; a short report MUST NOT contradict it, or claim more than it.

**Where the run asked about a card or a giveaway (1.36)**, a short report MUST also give, before its
verdict:

- **the outcome of everything supplied**: each document, reference, statement and beacon record, by
  itself or with the one it was checked with. It MUST NOT give a better outcome than the full report
  does. One that failed, or that could not be checked, MUST be said there to have failed, or not to
  have been checked, whatever the verdict is;
- **that a card's number was not checked**, where its entry is at format 6, a bound roster before that entry
  names its edition, and no supply evidence was supplied for it.

A run refused for what it was asked, before anything was read, owes its usage error and no outcome.

Where the verdict is VERIFIED and any of these outcomes is not a plain yes, it MUST say that the verdict
is not the answer, or that part of what was asked could not be checked. A failure of a rank statement
or a beacon record is that one's own, and it MUST NOT say that the record failed for it (§6.2v). It MUST
NOT repeat an entry reference, or the public identifier made from one (§6.2j). Of a card, it MUST say
that its owner is not shown, and that the card may have been taken back with no entry yet saying so
(limit 18). Of a giveaway, it MUST say that no winner is named and that a place is not a prize, and, where
it looked up a reference, that it does not show whose the entry is or why one is absent; where it was
given a rank statement or a beacon record, that it does not show that the set was fixed before the round's
value was known (limit 19). Of these, a run in which nothing was verified owes none.

1. **The chain proves the PUBLISHED LEAF SETS have not been altered since publication.** It does
   not prove *supply* has not been altered, and the difference is not pedantry: limit 3 concedes
   that nothing establishes every issued card is in the log, so cards can be issued that never
   enter a leaf set — and then supply changed while every root and every link stayed intact. It
   says nothing about whether the first publication was truthful. A chain computed end to end by
   one party can be regenerated from genesis with different contents; the chain only stops that
   being done *quietly*, and only once somebody outside has recorded a head.
2. **A reproducing inclusion proof shows that this card, with these six values — seven at leaf
   format 4, its `leafNonce` among them, and five at leaf format 5, with no `issuedAt` — was in the
   set that entry's root covers.** At a format-5 whole-ledger entry that set is the privacy-cohorted
   listing (limit 16), so the proof shows the card was **listed** there, not that it was held then.
   It does not show that the entry is the one published on the day
   claimed, and it does not show the set was complete. **Neither `leafIndex` nor `treeSize` is
   pinned by the arithmetic** — the root pins the tree — so *"your card is #4 of 900"* states a
   position and a count that the proof does not establish, even though §8 step 3 checks the count
   against what the publisher committed to.
3. **Completeness is not established anywhere.** For a capped edition the cap is committed inside
   every card's `metadataContentHash`, so it is fixed at issuance and cannot be restated later.
   **That does not prove the cap was never exceeded** — nothing in the arithmetic establishes that
   every issued card is in the log. It is also, today, not a check anyone outside can run at all:
   the cap lives inside a hash, no published artifact carries the metadata object it digests
   (§2.2), and nothing requires every card of one edition to carry the same
   `metadataContentHash`. **`card_issuance` entries do not change this.** One entry per issuance
   episode (§6.2d) shows the issuances the publisher logged; nothing in the arithmetic shows a card
   issued without one, and the publisher's statement that its database cannot issue a card without
   writing its entry is an assurance about a database no outsider can inspect (§6.2d).
   **Entry format 6 changes part of this, and only part (1.23).** For an edition a `supply_roster`
   names, the cap is published — in the roster's document, beside the card the edition is and the
   content hashes every card of the edition must carry (§6.2q), **and a card is rostered once, so
   the cap is that card's and not one of several** — and a card's holder can show, from evidence only they hold, that
   their entry is the one issuance of one of the edition's slots that has not been superseded
   (§6.2s). **It is still not completeness**: limit 18 says exactly what that does and does not
   establish, and for an entry at formats 1–5, or an edition in no roster, every sentence above
   stands as written.
4. **For an open edition there is no cap to verify.** The log commits to how many existed that
   day — at a format-5 whole-ledger entry, how many were listed, which lags live supply on purpose
   (limit 16) — which prevents supply being restated downwards later. That is not the count ever issued:
   cards leave the ledger, so a daily leaf count and cumulative issuance diverge. **Nor is a count
   of `card_issuance` entries a count of serials** (1.17): a serial issued again is a second
   episode under the same identity (§3.1), so the entries count episodes, not serials — and,
   by limit 3, only the episodes the publisher logged. **At entry format 6 they do not count
   numbered cards either** (1.23): every `card_issuance` there carries a `supplyTag`, an open
   edition's card a cover tag that looks like any other, so nothing published says how many of the
   entries are a rostered edition's (§6.2d).
5. **The house-holdings check is a disclosure, not a proof.** Publishing internal holder ids and
   the entry salt lets anyone recompute the commitments and confirm no chase serial sits in one of
   *those* accounts. Nothing in the log commits to that set being complete. **No published
   artifact carries the holder ids**, so today the check cannot be run at all. At a format-5
   whole-ledger entry it runs over the listing (limit 16): it finds what those accounts hold among
   the listed cards, and a disclosed account's card awaiting its removal cohort, under a vacancy
   value, is not found, though `companyCards` still counts it (§6.2b).
6. **At `formatVersion` 2, 3, 4 and 5 the holder commitment links nothing; at version 1 it
   linked everything. Other published values still group cards, and a verifier MUST say so.** A
   verifier MUST report which commitment regime applies, per entry, because the two regimes say
   opposite things to a reader.
   - **v2, v3, and a format-4 or format-5 `card_issuance`:** the commitment is per card, so no two
     leaves share one and it groups nothing. What remains is confirmation, not linkage — see limit
     7. **Formats 3, 4 and 5 changed the entry (§6.2b; §6.2c–§6.2e) — and 5 the leaf, by a nonce
     beside the commitment (§6.2m) — and did not touch the commitment (§4), so they inherit v2's
     answer unchanged** — which is why this is two regimes across five formats, and why a reader
     must not infer from "five formats" that there are five answers here.
   - **But `issuedAt` is published in the clear, one per card per issuance episode, in every leaf of
     leaf formats 1–4, and nothing in the format requires it to differ between cards.** Measured from the publisher's source: it
     stamps a card's issue time once per issuing transaction, and issues every card of one pack in
     one transaction. So the cards of one pack — one buyer's — carry an **identical `issuedAt`** in
     every leaf set they appear in for as long as that episode's holdings last, and at formats 4 and
     5 they are also committed by **consecutive** `card_issuance` entries — at format 5 with their
     `issuedAt` in leaves the public is not served (limit 15). A unit issued again carries the
     later episode's instant (§3.1), shared with whatever that later transaction issued, and not the
     earlier one's. **A stranger can therefore group cards by the
     transaction that issued them**, and one public *"this card is mine"* names its holder as the
     holder, at issue, of every card sharing its `issuedAt`. That is narrower than v1's linkage —
     it groups one issuance, not a holding across issuances — and it is not nothing. *(Until 1.7 this item said the per-card commitment left
     "nothing to group". The commitment does not group; the issue time does, and the sentence had
     not looked at it.)*
   - **A format-5 whole-ledger entry removes both (1.19).** Its leaves, at leaf format 5, carry no
     `issuedAt`, and its listing gains and loses cards only in cohorts spanning at least three
     customer accounts (§6.2n; limit 16), so neither a leaf nor the entry a card is first listed in
     groups a pack's cards. **What still shows** is the `card_issuance` entries: public and whole,
     they show that cards were issued at those `seq`s, when, and how many in a row — not which, while
     their documents are sealed (limit 15). Every leaf set published at formats 1–3 keeps its
     instants for ever (§9.2): this bullet is about entries written from then on.
   - **v1 (historical entries only):** the commitment was per holder per entry, so every card an
     account held carried one value. `(editionId, serialNo)` is published in the clear and cards
     cannot move, so groups matched across entries by **overlap** and a holder's entire history
     was recoverable — including cards never made public, and holders who opted into nothing.
     **A published leaf set is permanent, so this remains true of every v1 entry for ever.**
7. **A published salt is safe against guessing only if the id keyed into the commitment is
   unpredictable, and nothing published lets a reader check that.** §4 constrains the *format* of a holder id and not its
   entropy; a sequential, time-ordered or email-derived UUID satisfies it and makes the
   commitments enumerable once the salt is published — which it always is. What is certain is the
   other direction: **a published salt is not safe against confirming.** Anyone already holding a
   candidate holder id can hash it and learn exactly which cards it holds, which is inherent to a
   scheme where outsiders must be able to recompute commitments.
8. **Nothing here is signed by Scorch.** There is no publisher key, no detached signature and no
   manifest. The authenticity of every artifact rests on TLS to one origin and the DNS behind it.
   External anchors partially cover an anchored `entryHash` and cover nothing else — not leaf
   sets, not proofs, not the metadata a card's identity depends on. In §11.5's own threat model,
   where the operator is the adversary, this is the assumption the whole result depends on.
   **Nothing in entry format 6 is signed either (1.23)**: a roster, a tag and a supersession are
   entries in the same unsigned chain, and a supply result is about the run a verifier was given
   (§6.2u).
9. **The log is not append-only and consistency proofs do not exist.** Re-salting rebuilds every
   leaf daily (§5), so a card present on day 5 and absent on day 6 is *visible* by diffing two
   published leaf sets — but nothing in the log explains the absence, distinguishes a revocation
   from a fusion, or commits to the two documents describing one continuous ledger. **Nor does it
   explain a return** (1.17): a serial absent for a while and then present again under a later
   `issuedAt`, beside a later `card_issuance` of it, is a later issuance episode (§3.1) — not a
   finding. The two episodes are correlatable by their repeated public `(editionId, serialNo)`,
   but the log defines no dedicated episode-ending marker or episode-to-episode link: nothing in it
   commits that the earlier episode ended, or how. **At a format-5 whole-ledger entry (1.19) the diff
   is between two listings**, which change only in cohorts (§6.2n): a card absent from one listing
   and present in the next entered in a cohort, at a time that is not its issuance's, and one present
   and then absent left in a cohort, at a time that is not its leaving's. **At entry format 6 (1.23)
   a `card_supersession` does commit that one generation of a slot ended and which commitment
   follows it** (§6.2r) — to whoever holds that slot's evidence. To everyone else it names no slot
   and cannot be told from a cover, and every carrier has its fixed number of them, so the public log still does not explain an absence or a return, still commits no link between
   two episodes that a stranger can follow, and still has no consistency proof.
10. **The leaf-set digest and the ETag are self-certifying.** Neither appears in any preimage and
    neither is anchored; both come from the origin that produced the document. They detect
    transport corruption and nothing more.
11. **What "externally confirmed" rests on depends on the anchor's kind, and the two kinds do not
    meet one rule.** An **RFC 3161** anchor is counted, since 1.13, only when the verifier itself
    has verified the token's signature, a signer certified to timestamp, and a chain to a trust root
    **the reader supplied** — none is built in, and none is taken from the token, the bundle or the
    reader's operating system — with times that agree with the row and the entry (§10.3). With no
    root supplied, none is counted. Even counted, it shows only that an authority the reader chose
    to trust signed that digest at that time: revocation is not checked, and the trust is the
    reader's, not the arithmetic's. An **OpenTimestamps** anchor is counted, since 1.15, only when
    the verifier itself has established its Bitcoin attestation against the header of the block it
    names, obtained from a source the reader chose, in the chain the reader accepts (§10.4.1) — and
    this document defines no such source, so a verifier built from it counts **none**. What it can
    show locally is that the proof commits to the recomputed entry hash and which attestations it
    carries, including the block height a Bitcoin one names; that height is read from the file, and
    nothing here shows that the block exists, that the commitment is in it, or that it is final.
    1.14 counted the local checks, which rest on a digest and a `state` the publisher writes. Since
    limit 1 rests the whole not-quietly guarantee on external observation, a verifier MUST report
    exactly which of these it performed, per kind.
12. **A verifier cannot tell the whole log from a truncated one.** Given entries 1..N there is no
    signed head and no committed total, so entries N+1.. may exist and have been withheld. §9.1's
    `headSeq` — like 1.15's `count` before it — is a publisher-written number and catches an
    accident, not a decision: a walk shows the log through the head its first page pinned, and
    nothing about any entry beyond it (1.16). External anchoring narrows tampering, not withholding.
    **This is the limit every supply result of entry format 6 is conditional on (1.23)**: *not
    superseded* means no supersession in the entries the verifier was given, and a supersession the
    publisher wrote and withheld is exactly an entry N+1. §6.2u makes every such result name its
    head and call it `supplied`, and states what a later revision must add before one may be called
    anything else.

13. **The per-tier statistics are the one committed number nobody outside can check — and at
    format 3 that includes the COARSENING DECISION itself.** Every other value in an entry is
    either recomputable from the leaves or checkable against them; `distinctHolders` and
    `topHolderCards` are neither, they are frozen inside the preimage, and they rest on the
    publisher's word — a verifier MUST say so rather than print them beside values that are
    checked. At format 3 two things sharpen this. A tier published EXACT asserts it had at least
    k customer holders, and nothing published can confirm that: the exact counts are in no
    committed structure (§6.2b) and the customer/company split rests on the publisher's own
    account flags — and at a format-5 whole-ledger entry (1.19), which applies format 3's rules to
    the listing, the holder counts cover the listing as attributed (§6.2b, §6.2n): no withheld
    addition or removal moves them.
    And `companyCards` is the one member that ESCAPES this limit once the §4
    disclosure is published — it becomes recomputable from the leaf set plus the published
    verification ids and salt — so a verifier should treat it as checkable-later rather than
    never, and say which. **At a format-5 whole-ledger entry it is recomputable with one
    exception** (§6.2b): it counts the listed cards attributed to disclosed accounts, and a
    disclosed account's card awaiting its removal cohort carries a vacancy value, so it is counted
    there and found by no disclosed id; the difference shows that the publisher's own disclosed
    holdings changed, and no customer's. **This limit is about the whole-ledger entries.** A
    `card_issuance` commits no statistics — its `tierStats: []` means "not applicable", never "zero cards"
    (§6.2d) — and a verifier MUST NOT print one as a statistic of any kind.

14. **A draw entry's commitment shows what was committed, not that it was true.** A document whose
    SHA-256 is a `draw_open`'s slot shows that the publisher committed, at that entry, to that
    Official Rules content hash and those terms, and cannot now restate them without the change
    being visible. It does not show that any Rules text a reader holds has that hash, or that the
    Rules say those terms — no published artifact carries the Rules document — and it says nothing
    about who entered, how a draw was run, or who won. That the publisher writes one `draw_open`
    per opening, in the transaction that opens it, is an assurance about its database (§6.2f).
    **The same holds of a close and a snapshot, with less in reach (1.9).** A bound close or
    snapshot document shows that the publisher committed, at that entry, to that count and that
    entry-set digest — and a snapshot, to that drand round — and cannot restate any of them without
    the change being visible. **Since 1.11 a verifier that obtains a set's published identifiers
    whole recomputes the digest** (§9.7), and a match shows that the published list is exactly the
    committed set; a verifier that did not obtain it whole has recomputed nothing beyond the empty
    set. **Since 1.14 a close's set is sealed** (§6.2h): its digest is over identifiers no artifact
    publishes, so nobody outside recomputes a non-empty close's digest, or can tell it from any other
    32 bytes; a close's count and digest are committed and shown unrestated, and nothing more. Only
    the snapshot's set — the set a draw is ranked over — is recomputed. **Since 1.37 a
    close's document states no count** (`documentVersion` 2, §6.2h), so a verifier cannot say how
    many digital entries were committed, or whether there were any; it says that the count was not
    shown. The publisher can prove the number to somebody it gives everything §6.2y's digest covers,
    and nothing published proves it. *(At version 1 the close's count was public, and its difference
    from the snapshot's is the live mail-in entries less the digital entries cancelled between the
    two. Whether to publish it was an open question of the publisher's until version 2.)* **What is left is a guess:**
    the snapshot's count is public, and so is every card the log records, and somebody who
    sets one beside the other may estimate how many entries came with no card. That names no entry, and
    no artifact does.
    **A match shows nothing about membership:** an identifier is a pseudonym that names no
    person and no source (§6.2j), and nothing shows that the close held every digital entry and no
    mail-in one, that the snapshot's set is complete or its entries eligible, that a cancelled grant
    was left out, or that the reconciliation between them was honest — those are the publisher's
    classifications, in its database (§9.7). §6.4's fourth pass shows that the chain holds one close and one snapshot per open,
    in order; it does not show when either was taken. **A snapshot's round is committed, not shown
    honoured:** nothing here shows that the round's beacon did not yet exist when the snapshot was
    committed — `publishedAt` is the publisher's clock — or that any draw used that round, and
    nothing here commits a draw's randomness itself, its ranking, alternates or winners (§6.2i).
    *(1.24: a ranking is recomputed, never committed, and limit 19 says what that shows;
    alternates and winners remain in no artifact.)*
    **A void, likewise (1.12).** A bound `draw_void` document shows that the publisher committed, at
    that entry, to voiding the snapshot it names, committed to that round, from that state, for that
    reason, and cannot restate any of them unseen; C13 shows that the snapshot it names is its
    promotion's and that the round is the one that snapshot committed, and §6.4's fourth pass that
    the chain holds one void per open, after its snapshot. **It does not show that the voiding
    preceded the round.** The one comparison with the round is the publisher's own `publishedAt`
    against the round's schedule, and a pass shows only that the publisher's clock and the round
    agree; only an external attestation of the entry made before the round's scheduled instant
    can show more. **Since 1.13, §10.3.7 says when one does, for a snapshot and a void alike**: a
    confirmed RFC 3161 anchor of the entry — so under a trust root the reader supplied — whose token
    states its accuracy and whose `genTime` plus that accuracy is before the round's scheduled
    instant. Without a root, without an accuracy, or with an interval that reaches the round, an
    anchor shows nothing about the round, and never the contrary. Nor does it show that the reason
    is true, that the promotion was not drawn privately, or anything about what the voiding meant
    for an entrant, a payment or a prize.
    **A reschedule, likewise, with two propositions out of reach (1.20).** A bound `draw_reschedule`
    document shows that the publisher committed, at that entry, to replacing round
    `supersededRound` by round `drandRound` for the promotion whose snapshot it names, and cannot
    restate either unseen; C15 shows that the snapshot is the promotion's and froze at least one
    entry, that the round replaced was the round in force, and that the publisher's clock puts the
    entry before its new round; §6.4's fourth pass shows it follows the snapshot and that no void
    stands beside it. **It does not show that the round replaced lacked a qualifying attestation by
    its deadline, or that the decision to replace it was made without knowing that round's
    outcome** — the deadline's margin, the attestation and the refusal of a late one are the
    publisher's database's, and nothing published carries them (§6.2o). A confirmed anchor of the
    reschedule before its new round (§10.3.7) shows the new round was named before its value could
    be known, and nothing about the round replaced. Any number of reschedules is consistent with an
    honest log, and none is evidence of a cancellation, an abandonment or a cap.
    And like every entry, a draw entry sits in a chain only the publisher writes until an external
    anchor covers a head after it (limit 1).

15. **A format-5 `card_issuance` shows its card only once its leaf is published, and what hides
    the card until then is a nonce nothing published lets a reader check (1.18).** Its entry is
    published whole and checked like any entry — its hash recomputed from its own members, its
    links and its order — from the moment it is written. Its root is the hash of a leaf that ends
    with a 32-byte `leafNonce` the entry does not publish (§6.2m), so until the leaf set or the proof
    is published the entry says nothing about which card it commits, to anyone, its holder included,
    and a verifier MUST NOT report that card as checked. Once the leaf is published, the root
    recomputed with the nonce shows the card is the one the entry committed, which could not be
    changed afterwards without the change being visible (limit 1). **What keeps the card hidden
    before then is the nonce's unpredictability, and that is the publisher's obligation alone**: a
    nonce derived from anything public or guessable, reused, or served early — in §9.1's walk above
    all — reopens the guessing a holder could do against a format-4 root,
    and nothing published can tell a fresh random nonce from a predictable one; the one
    such failure a verifier can see — a nonce served on the entry itself — is malformed, integrity
    (§6.2m). An issuance whose disclosure never opens
    keeps its entry verifiable for ever and its card hidden for ever. **Since 1.19 a
    `card_issuance`'s leaf set and proof are not owed to the public** (§9.2, §9.3): a pack's are
    sealed, and its holder holds them. A verifier that asks the origin for one and is answered `404`
    reports sealed issuance evidence — a note, not availability, and never a check of the card. The
    holder's copy is checked like any published one, against the public walk, by anyone they hand it
    to, with nothing asked of a document endpoint; a copy that does not reproduce the root the entry
    published is an integrity failure. Hiding the card hides neither that a card was issued at that
    `seq`, nor when, nor — through consecutive entries — how many cards one issuance wrote (limit 6).

16. **A format-5 whole-ledger entry commits a privacy-cohorted listing, not the live ledger, and the
    cohorting is the publisher's to do and nobody's to check (1.19).** Its leaf set (§6.2n) gains a
    card only when the cards waiting to enter span at least three distinct customer accounts that
    count, and loses one only when the cards waiting to leave do — accounts the publisher discloses,
    and accounts whose waiting cards are all single-card Recipe outputs or welcome cards, do not
    count towards the three. So it may **lag** the publisher's live holdings, for as long as no
    cohort forms: a card held may not be listed yet, and a card that has left its holder may still be
    listed. Such a card's `holderCommitment` is a **vacancy value** — 32 random bytes — so its former
    holder's id does not reproduce it, and nobody's does (§4). So **listing presence is not current
    ownership, absence is not non-ownership, and a commitment that does not reproduce from your id
    says nothing about who holds the card.** A commitment that does reproduce shows your account held
    the card when the entry was written, as at every format since 2. **Only cards that visibly move
    vote**: an account counts towards a floor only through a pack card that enters, or leaves, the
    listing when the cohort is released, so holder changes on cards that stay listed cannot pad a
    cohort (§13.24's L10); and an entering card votes only if no earlier listing named it, so a
    re-entry, which anyone can subtract, is no cover (§13.24's L11). `leafCount` is the listing's
    size, not live supply. Nothing published lets a reader tell a vacancy value from a commitment,
    check that a cohort really spanned three customer accounts, that it was released neither earlier
    nor later than the rule allows, or that the vacancy values were random; those are publisher
    obligations, as the coarsening (limit 13) and the nonce (limit 15) are. **The statistics move
    with the listing**: they count each listed card under its public attribution — a card awaiting
    removal under the account it was attributed to, until its cohort is released — so no withheld
    addition or removal moves them; a holder change on a card that stays listed may, and is no
    membership change. Nothing published lets a reader check that either. **Three
    accounts is a floor, not anonymity**: a cohort's members can subtract their own cards, and
    cooperating accounts can isolate another's; the floor removes the direct channel of one pack
    published as its own delta, and no more.

17. **A metadata hash that reproduces shows what was committed, not that it is true (1.22).** A
    **match** (§2.2) shows that the 32 bytes a leaf carries commit to exactly the object supplied —
    every member of it, at version 2 its `cardCode`, `family`, `parallelOfCardCode` and
    `seriesSlug` among them — and that none of those values can be restated later without the
    hash changing. **It shows nothing about whether any of them is true.** A `cardCode` is not
    shown unique, or to belong to one card; a `family` or a `seriesSlug` is not shown to name
    anything that exists; and **a `parallelOfCardCode` is not shown to name a card at all** — not
    one in the log, not one ever issued, not one whose own object says anything in return. Two
    objects that share a value are not thereby shown related. These are the issuer's statements
    about its catalogue; the schema checks their type and that a string is not empty, on
    purpose nothing else (§2.2), and no published artifact carries a catalogue to hold them to.
    **Nor is the object itself published**: no artifact carries one (§2.2, §12), so the object
    compared is whatever the operator supplied, a match says nothing about what any page
    displays, and a card for which no object was supplied has had no metadata checked. **A
    mismatch** is about the pair and does not say which side is wrong; **an unsupported or
    malformed object was not compared**, and a verifier MUST NOT report its card's metadata as
    checked, or as failed against the log. **Version 1 is untouched by all of this**: a
    version-1 object commits no identity member, a verifier MUST NOT infer one for it, and a
    version-1 card's hash opens to a version-1 object or to nothing.

18. **A supply result shows that one entry is the one unsuperseded issuance of one numbered card in
    the run the verifier was given — and not who holds it, not that every card has such evidence,
    and not that the run is the log (1.23).** Stated in full, because each half is easy to
    overstate:
    - **What *not superseded* establishes** (§6.2s). That the card's `card_issuance` carries the
      opening tag of one generation of one slot; that the slot is serial `n` of an edition whose cap
      `C ≥ n`, whose card — a series and a card code — and whose content hashes a roster committed
      before the card was issued, **that card being under no other edition of the run**; that each
      earlier generation of the slot was superseded, in order, before the next was issued; that no
      other entry of the run carries that tag or a second supersession on its path; and that no
      supersession of this generation is in the run. From which: **against one complete scan, no two
      entries are both the unsuperseded issuance of one slot, and a card of cap `C` has at most
      `C` entries that can read *not superseded***, however many times its units were lawfully
      issued again and under whatever bytes its metadata was written (§6.2p's invariant) — on the
      assumption that SHA-256 is collision-resistant.
    - **Which card that is, is the roster's word until the card's own record is compared.** A row
      names its card in the clear, and a stranger sees that no card is named twice. Whether the
      name is the one the card's metadata object states, only someone given that object can see
      (§6.2q): a verifier compares the two when it is supplied, makes a difference a conflict, and
      otherwise says that nothing was compared. **A roster that named one card under two names
      would pass every stranger's check**, and be found by the first holder to supply their object.
    - **It is not current ownership.** The evidence is a document. Anyone holding a copy presents
      it equally, a copy is the same issuance and not a second card, and nothing in it
      authenticates an account or a person (§6.2s). §4's commitment says an account held a card
      **when an entry was written**; nothing in this format says who holds it now.
    - **It is not "not revoked", and not "not released".** A holding can end with no entry
      written, and its unit can be released to be issued again with its supersession still waiting
      for a carrier (§6.2r) — for less than §6.2r's bound while the publisher keeps its carrier
      schedule, which nothing a verifier reads shows. *Not superseded* then stays true of the log
      and says nothing of the holding. What it cannot do is stand beside a second one: the next
      generation has no issuance until that supersession is in the log, before it.
    - **A supersession is not shown lawful**, and neither is its absence shown honest: the
      publisher can supersede a card whose holder did nothing, and what the format gives that
      holder is that they can see it, in an entry that cannot be withdrawn unseen. It gives nobody
      else a way to tell.
    - **It covers the cards whose evidence was presented, and no others.** Nothing in the
      arithmetic shows that every numbered card the publisher issued has evidence that verifies,
      was logged at format 6, or was logged at all (limit 3). A card issued outside the roster has
      no evidence that verifies, and what that protects is each holder — who can demand theirs and
      check it — not a count. **Nobody outside can count the numbered cards issued**: an opening tag
      and a cover tag are indistinguishable by design (§6.2d), so the public scan of §6.2t shows
      that no tag was spent twice, that an edition — and its card, and its metadata object — is rostered once,
      that each card *shown* to the verifier is inside its roster, and that each `card_supersession`
      is a carrier's companion — and never how many slots are in use, **nor how many supersessions
      there have been**: one of that type follows every carrier, and a cover and a supersession are
      indistinguishable by design too (§6.2r).
    - **It is about a run, and the run's head is supplied** (§6.2u; limits 8 and 12). A verifier
      cannot tell the whole log from a truncated one, or one log from another shown to someone
      else, so *not superseded* is *"as of this head, in the entries I was given"*. No signed head,
      witness or consistency proof exists in this document, and a verifier MUST NOT describe a head
      as current or a result as final.
    - **The roster shows what was committed, not that it is true** (limit 17's sentence, of a
      different document). It fixes the caps and the slot count so they cannot be restated unseen.
      It does not show they are the caps a customer was told, that the slot tree is well made, or
      that the edition's metadata states the same card and the same cap — the last a verifier checks
      only when it is given the metadata object (§6.2q).
    - **The privacy of it rests partly on where entries stand, which anyone can check, and
      partly on conduct nobody outside can inspect.** That a `card_supersession` appears only as a
      carrier's companion, one after an issuance and twelve after a whole-ledger entry, each
      stamped with its carrier's `publishedAt`, salted with 32 bytes and carrying nothing more, is
      §6.2t's rule 5, and with it the number, the moments and the envelopes of those entries are the
      carriers' and say nothing of any release. That an opening secret and a closing tag are
      random, unshared and kept back, that a cover tag, a cover and a companion's salt are random,
      that no carrier was written because a supersession was waiting, that the carrier schedule was
      fixed in advance and kept blind to the queue, that real supersessions stand at random places
      among the companions of one transaction — a whole-ledger entry's twelve, or a pack's one per
      card — and that a supersession was in the log before its unit was offered again, are
      the publisher's obligations (§6.2p, §6.2r),
      as the nonce's are (limit 15). What the format does not hide even when they are met is listed
      in §6.2p: that issuances happened, when, and how many in a row; which cards are rostered;
      to each holder, when their own card was superseded; and to a holder who knows when their
      unit began to wait, a lower bound on how many waited ahead of it, which names no card
      (§6.2p's residual limit 9).

19. **A recomputed ranking shows an order, and an inclusion answer shows membership of one set —
    neither shows a draw, a winner, a person or a right (1.24).** Stated in full, because each half
    is easy to overstate:
    - **What a recomputed ranking establishes** (§6.2v). That the order printed is the one order
      this document's construction gives the identifiers of the committed frozen set, under that
      set's committed digest and the randomness of the round in force, which verified as drand
      Quicknet's for that round (§10.5). From which: **any statement that an identifier holds a
      rank can be checked by anyone**, and no second order of that promotion on that round exists
      to be preferred. It rests on SHA-256 and on the unforgeability of the network's threshold
      signature.
    - **It is not a result.** No artifact this document defines says that a draw was run, that
      the publisher used this order, which rank was selected for which prize, or how many prizes a
      promotion awards. A verifier that prints rank 1 has not named a winner, and MUST NOT.
    - **Selection is not arithmetic.** Whether an entry's holder is eligible, was reached, declined,
      forfeited or had already won, and whether a rank was lawfully passed over for the next, are
      the Sponsor's determinations. Nothing here recomputes one, and a recomputed ranking is not
      evidence for or against any of them; they need attributable evidence of the publisher's
      conduct, which no published artifact carries.
    - **That the set and the round were fixed first is the anchor's to show, not the ranking's.**
      The arithmetic is the same whether the snapshot was written before its round or after.
      §10.3.7 says when a confirmed RFC 3161 anchor shows the entry naming the round in force
      existed before that round; without one, nothing a verifier read shows it, and `publishedAt`
      is the publisher's clock (§11.14). For a rescheduled promotion nothing shows the superseded
      round's value was unknown when it was replaced (§6.2o).
    - **The beacon is drand's, with drand's trust model** (§10.5). A verified beacon is the
      network's value for its round and says when the round was scheduled, not when it was
      produced; a threshold of the network's operators acting together could produce a value
      early. Nobody else can, and a relay can withhold a round and never substitute one.
    - **What *included* establishes** (§6.2w). That the identifier is a member of the frozen set a
      snapshot committed, in the run the verifier was given — a set it obtained whole and recomputed
      to the committed digest. **Not who made the entry, and not that whoever holds the reference
      did**: a reference is a string, and a copy of it is the same entry. Not that the entry was
      lawful, that its entrant is eligible, that it holds any rank, or that it confers any right.
    - **What *not included* and *not frozen* establish.** That the identifier is not in that set, or
      that the run holds no frozen set for the promotion yet. Neither is a reason and neither is a
      finding: nothing published says whether an absent entry was never received, was not accepted
      or was taken out, and nothing may (§6.2h). **Receipt is not acceptance and acceptance is not
      inclusion**; a verifier reaches the last and is silent on the first two.
    - **Membership shows nothing about the set's making** (limit 14). That every lawful entry is in
      it and no other is the publisher's reconciliation, in its database; a recomputed digest shows
      the published list is the committed set, and nothing more.
    - **What stays private, and what does not.** Nothing in a ranking or an inclusion answer names
      an entry's route, an account, an instant or a person, and a verifier reads no close to give
      one (§6.2w). **What a reference's holder can do is inherent in a pseudonym anyone can
      recompute**: whoever holds an entry's reference — the entrant, and anyone the entrant or the
      publisher let see it — can find that entry in the published set and, once its round's beacon
      exists, compute its rank. And **anyone can compute the rank of every identifier**: should the
      publisher ever say which identifier, or which rank, took a prize, the identifiers ranked
      above it are known to have been passed, and for what cause is not. Whether to publish that is the
      publisher's decision, outside this document.
    - **It is about a run, and the run's head is supplied** (limits 8 and 12). A later entry the
      verifier was not given may reschedule or void the promotion. A ranking and an inclusion
      answer are *"as of this head, in the entries I was given"*.

20. **A `pack_commitments` entry shows that a pack's result was committed by the time the entry was
    written, and nothing about how that result was reached (1.32).**
    - **What it gives.** Once a holder can show their pack's value under an entry, and the chain
      from that entry is attested from outside (§10), the result they hold is the one the publisher
      had committed by that attestation's time, unchanged since.
    - **Not the order of events.** The entry is written after the pack's randomness is public.
      Nothing published shows that the pack was bound to that randomness before it was known. That
      is the publisher's statement, and only an outside attestation made of each pack before its
      randomness could show more. The publisher makes none.
    - **Not fairness.** Nothing this document defines lets a stranger redo a pack's draw: the list
      of cards a pack was drawn from is not published.
    - **Not completeness.** Nothing shows that every pack is under an entry, and the number of packs
      under one is hidden on purpose (§6.2x).
    - **Not yet checkable by a holder.** No document this revision defines carries a pack's value or
      its path to the root. The revision that defines one must bind it to this construction (§6.2x).

21. **A recalculated pull rate shows that a percentage follows from the publisher's own count, and nothing about a
    pack (1.34).**
    - **What it gives** (§9.9). That the percentages stated are the ones the stated counts make; that every edition a
      roster sealed for the series is in one group and one only; and that each group's cards, left and out together,
      are exactly as many as the sealed limits of its editions. So the publisher cannot show more or fewer numbered
      cards than it sealed, or leave a numbered card out of its numbers, without that being seen by anyone who looks
      at the time.
    - **Not that the count left is true.** How many of a group's cards are left, and how many are out, is the
      publisher's statement. The log does not show it, by design (limit 18). It can also be right and late: the
      publisher may count a pack's cards as left until it has finished with that pack, and a card that comes back is
      left again.
    - **Not which group a card is in.** A roster names a series and a card code, and no group. An edition put in the
      wrong group, with its cards, makes both groups' sums come out right. A card's own metadata object states its
      rarity (§2.2), and only someone given that object sees it.
    - **Not that packs follow the rates.** Nothing here looks at a pack. A percentage says what share of the cards
      left is in a group, and not how a card is drawn (limit 20).
    - **No other rate.** A pool of one group has no percentage to recalculate, and a rate the publisher shows for
      cards with no limit, or for each pack or box, is in no document this revision defines.
    - **Only now.** The document is replaced and not kept, and nothing commits it. A verifier can say what it was
      given and when the publisher dated it, and two readers may be given different ones.

---

## 12. Conformance

A conforming verifier MUST be able to:

| | Requirement | Serviceable today? |
|---|---|---|
| **C1** | recompute every entry hash from its published fields and compare (§6.3) | yes — §9.1 serves the whole run |
| **C2** | verify the chain from `seq 1`, reporting a fragment as a fragment and an empty run as unverified (§6.4) | yes |
| **C3** | recompute the Merkle root of every published leaf set — and of every issuance leaf set a holder supplies (§9.2) — and bind it to the chain per §7.3 | **partly — every leaf set the public is owed is served and binds to the run; a `card_issuance`'s is held by the card's holder (§9.2)** |
| **C4** | verify an inclusion proof end to end, including step 6 of §8 | **partly — §9.1 serves what step 6 needs, but no `daily_root` on the live site covers a card yet, and a pack's card has a proof only once its pack is certified (§9.3) — since 1.19, held by its holder** |
| **C5** | recompute a holder commitment from a disclosed holder id and the published salt (§4) | **no — no artifact carries holder ids** |
| **C6** | recompute a metadata content hash from a metadata object, at metadata `formatVersion` 1 or 2, and compare it with the committed value named for it (§2.2) | **no — no artifact carries metadata** *(1.22 defines version 2, so what is missing is the publication of an object, at either version, and no longer the format: a verifier checks an object its operator supplies)* |
| **C7** | check an attested digest against the independently recomputed entry hash for each anchor (§10) | **no — every anchor bundle served is empty: no entry carries an outside attestation yet** |
| **C8** | report a salt reused across entries (§4) | yes |
| **C9** | distinguish capability, availability and integrity failure, and never render one as another (§0.3, §0.5, §8.2, §9.5) | yes |
| **C10** | state the limits of §11 in its full report, and in a short report what §11 requires of one | yes |
| **C11** | check the committed document of every supported entry whose type commits one against its 32-byte slot and its type's rules (§6.2f, §6.2h, §6.2i, §9.6) | **partly — §9.6 serves the document of the log's one `supply_roster`; no draw entry has been written** |
| **C12** | recompute the entry-set digest of every supported snapshot from its published entry set, every page, and compare it with the bound commitment document — and, since 1.14, report every supported close's set as sealed, never as obtained or recomputed (§6.2g, §6.2h, §6.2j, §9.7) | **no — §9.7 is open, and no `draw_snapshot` has been written to hold a set to** |
| **C13** | check every supported void's bound document against the chain: the snapshot it names is its promotion's, the round is the one that snapshot committed, and its `publishedAt` is before that round by the publisher's clock (§6.2k) | **no — no `draw_void` has been written** |
| **C14** | count a `confirmed` RFC 3161 anchor as an external confirmation only once its token's structure, signature, signer and times hold and its signer chains to a trust root the reader supplied, and report what each anchor shows about its entry's round (§10.3) | **no — §9.4 serves bundles and the reader supplies the roots, but no bundle served holds an `rfc3161` row** |
| **C15** | check every supported reschedule's bound document against the chain: the snapshot it names is its promotion's and froze at least one entry, the round it supersedes is the round in force before it, and its `publishedAt` is before the round it names by the publisher's clock (§6.2o) | **no — no `draw_reschedule` has been written on the live site** (the publisher's code serves one's document — §9.6. Supported is not available: a run checks a reschedule's document only where it obtained one, and one not obtained is availability, never integrity) |
| **C16** | run the supply scan over the run: bind every supported `supply_roster`'s document, and report every edition named by more than one roster, every card and every metadata hash rostered for two editions, every `supplyTag` carried by more than one format-6 `card_issuance` or `card_supersession`, every leaf shown to it that lies outside its edition's roster, and — of a whole run — every carrier without all of its companions, every `card_supersession` that is not one, and every companion whose `publishedAt`, salt length or member set is not §6.2r's — and say whether the scan was complete (§6.2q, §6.2r, §6.2t) | yes — the run and its one roster's document are served |
| **C17** | give every supply evidence document it is handed exactly one of §6.2s's outcomes, by §6.2s's order of questions, with the card its roster row names, whether a metadata object was compared with that row, and the head the outcome is relative to and that head's status (§6.2q, §6.2s, §6.2u) | **no — supply evidence is given to the card's holder and to nobody else (§6.2s)**; a verifier checks evidence its operator supplies, against a run it obtained |
| **C18** | give the promotion of every supported snapshot exactly one of §6.2v's outcomes for its ranking — recomputed from the set it recomputed, the bound document's digest and a verified beacon of the round in force, and only where the run establishes that round — verify every beacon record it is handed, report beside every recomputed ranking what an anchor shows about the entry naming its round, and give every rank statement its outcome (§6.2o, §6.2v, §10.3.7, §10.5) | **no — no `draw_snapshot` has been written, so there is nothing to rank**; the beacon is drand's and is served by drand |
| **C19** | give every inclusion query exactly one of §6.2w's outcomes, by §6.2w's order of questions, from a set it recomputed whole, sending nothing derived from the reference to any origin, and naming no code key (§6.2j, §6.2w) | **no — as C18's**; an entrant's reference is theirs (§6.2w). A verifier answers a query its operator supplies, against a run it obtained |
| **C20** | recalculate every percentage of the publisher's pull rates document, and hold each series' editions and counts to the limits its rosters sealed, by §9.9's order of questions, taking every name from the document; and report a document, or a series, not published as not checked (§9.9) | yes — the live site has served it since 2027-01-01 (below) |

The last column is what the live site served on 2026-12-31, and for C20 on 2027-01-01 (below, *Measured on the live site*
and *Measured again*).

**No verifier can be fully conforming against Scorch today**, and the reason is what the log does not
hold yet — no draw entry, and no outside attestation of any entry — plus two undefined disclosure
artifacts, holder ids and card metadata. That is stated here rather than only in §9.1
because a conformance section that lists twenty MUSTs and omits which are reachable is the kind of
document this specification exists not to be. *(1.7 said "one unserved endpoint" and "ten MUSTs";
1.8 adds §9.6 and C11; 1.11 adds §9.7 and C12; 1.12 adds C13; 1.13 adds C14; 1.14 narrows C12 to
the snapshot, the close's set being sealed; 1.15 adds no requirement, and gives C7's
`opentimestamps` rows their outcomes; 1.16 adds none either, and carries the run C1, C2 and C8 read
in pages; 1.17 adds none, and says what a serial's repeated issuance episodes mean; 1.18 adds none
either, and gives a format-5 `card_issuance`'s card a leaf that only its disclosure publishes;
1.19 adds none, and reads C3 and C4 over a holder's sealed issuance evidence as over a published
document, with a `404` for one reported sealed; 1.20 adds C15, a reschedule's references; 1.21
adds none, and says once, for every string, that no text is normalised before it is hashed; 1.22
adds none, and gives C6 a second metadata schema and the four outcomes of a comparison; 1.23 adds
C16 and C17, the supply scan and a holder's supply evidence, and a `supply_roster`'s document to
C11 — and said "fifteen MUSTs" until then; 1.24 adds C18 and C19, a draw's ranking and an entrant's
inclusion, over artifacts 1.9 to 1.20 defined and one beacon of drand's — it said "seventeen MUSTs"
until then, and it adds a third thing no artifact gives a reader: an entrant's reference, §6.2w; 1.25
adds none, moves one outcome of C3 and puts a limit on a key C14 reads; 1.26 adds none, moves another
outcome of C3, and says what C14 reports of an anchor a run's bound left unjudged; 1.27 adds none, and
says it of an anchor that holds more than a verifier reads; 1.28 adds none, and says it of any document,
and of an OpenTimestamps proof; 1.29 adds none, and says it of a document that nests deeper than a verifier
reads; 1.34 adds C20, the numbers behind the pull rates, and said "nineteen MUSTs" until then; 1.37 adds none, and gives
a close's document a second version, which C11 binds and C12 reports sealed, as before.)*

**What was read from the publisher's source.** The publisher's code is not public, so nobody outside can
repeat these. Each was read, at some time between October and December 2026, by whoever wrote the part of
this document it is about. None is a measurement of the live site, and none is a rule for a verifier.

| Read from the publisher's source | Section | Consequence |
|---|---|---|
| a not-found proof carries `entry` (an integer) and no `proofFormatVersion` | §8.1 | read both shapes; a conformance note, never a finding |
| its database holds one edition row per series and card code, a series' slug is unique and frozen once the series has an edition, and an edition's metadata must state both | §6.2q, §6.2t | a roster row names its card by `seriesSlug` and `cardCode`, compared exactly. **Nothing in this format read that database**, which is why the rule is the format's |
| no rule gives a series' slug a shape; the one read was `genesis` | §6.2q | a slug outside a row's alphabet cannot be rostered under `documentVersion` 1, and a revision changes that, never a verifier |
| it returns numbered units to sale a pack at a time | §6.2r, §6.2t's rule 5 | written when units are released, one pack's supersessions would be one burst. §6.2r's companion rule is the answer to that shape |
| its whole-ledger cadence is daily | §6.2r's carrier schedule | a period of at most 24 hours is asked for, and no shorter one |
| its largest pack is twelve cards. Its Genesis series sells a pack of 4 with no numbered card, one of 8 with one, and a Collector Box of 12 with three. Base cards are uncapped, and there are 1,430 numbered units in all | §6.2r's twelve | twelve companions on a whole-ledger entry hold the units of any one pack it sells, were every card of it numbered |
| its ranking construction is one module, whose version-1 name and steps §6.2v states in this document's terms. It refuses an empty or repeated identifier, a commitment that is not `sha256:` and 64 lowercase hex, and more than 2^24 entries, the last as a limit of that implementation | §6.2v | run over §13.29's inputs afterwards, it gave every ranking there |
| it ranks the snapshot's frozen members, refuses to draw unless the stored commitment is the snapshot document's `entrySetHash`, and draws on the promotion's current round | §6.2v's `E`, `D` and the round in force | every input of a ranking is a member this document already publishes or a round the chain names |
| it records a ranking and every selection in its database only: no entry type, document or route carries a ranking, a rank, a selection, a prize or a winner's identifier | §6.2v, §11.19 | there is no published result to bind. C18 recomputes the order, and a rank statement is the operator's. A verifier cannot say how many ranks take a prize, and MUST NOT name a winner |
| the qualification margin and the reschedule lead are published nowhere, nor is a round's attestation disposition | §6.2o, §11.14 | whether a superseded round lacked a timely attestation, and whether a reschedule came at or after that round's deadline, are not checkable by anyone outside: never a finding, and never a pass |
| its map gives byte 10 to `pack_commitments` and to no other type. Its writer of that type was built, at entry format 4, and switched off | §6.2c, §6.2x | read on 2026-12-31. The writer was switched on later: *Measured again on the live site, 2027-01-02*, below |

**What the publisher owes, and nothing published can show.** This document states these as obligations, and a
verifier MUST NOT claim to have checked them beyond what §6.2s's order and §6.2t's five rules reach:

- **For a capped series** (§6.2p to §6.2r): a rostered edition's cards are issued at format 6 only; an edition
  is rostered before any card of it is committed; a roster row states what its metadata object states; secrets,
  cover tags, covers and companions' salts are random and kept; every carrier is written with all of its
  companions in one transaction, and none is written because a supersession is waiting; waiting supersessions
  are served oldest first; a carrier schedule of at most 24 hours is fixed in advance, kept and blind to the
  queue; and a supersession is in the log before its unit is offered again.
- **A test of its own placement** (§6.2r): that, under an injected generator, the supersessions one transaction
  takes are assigned to distinct places of the group uniformly, and that nothing enters the arrangement but the
  group's size and how many were taken.
- **For packs** (§6.2x): each pack is under exactly one `pack_commitments`, the first after its result; values
  are ordered by their bytes; nonces and padding are unpredictable and kept; an entry is written in each daily
  run whether or not a pack was resolved. That a pack is committed before its randomness is public is the
  publisher's own statement, and a verifier's output MUST NOT say more than §11's limit 20 does.
- **For a close** (§6.2h, §6.2y): it is at `documentVersion` 2 whatever the number of its entries; its nonce is 32
  unpredictable bytes used for no other close, kept with the close's members and never published.
- **For a draw** (§6.2v, §6.2w): a frozen set is never changed to resolve an error, there is no reroll and no
  replacement chosen by an operator, and every entrant, one with no account included, is given what they need to
  check their own inclusion.

The publisher's encoder has not been run over §13.27 or §13.28, so neither has a publisher witness. Of §13.35, its
database gives PT01's three values, their places and its root, and the entry hashes of PL01 and PL02. That is a second construction and not an
independent one: one session wrote §6.2x and that database code.

**Measured on the live site, 2026-12-31.** From `https://scorchpacks.com`, by anonymous HTTPS requests at
00:37 UTC, and by this repository's verifier over the whole run a few minutes later, which reproduced every
entry and ended VERIFIED. Where an earlier section dates a fact about the publisher to a revision of this
document, this table is the later one.

| Measured on the live site | Section | Consequence |
|---|---|---|
| §9.1 serves the walk, `entriesFormatVersion` 2, `headSeq` 40: nine `card_issuance`, one `supply_roster`, two `daily_root` and twenty-eight `card_supersession` | §9.1 | C1, C2, C8 and C16 run against the live origin |
| `card_issuance` is at entry format 5 at `seq` 1 to 5 and at format 6 after the `supply_roster` at `seq` 6; `daily_root` is at format 5; `card_supersession` is at format 6 | §0.3, §6.2n, §6.2r | the versions of §0.3's table |
| both `daily_root` leaf sets are served, at leaf format 5, and hold no leaf | §9.2, §11.16 | the public listing was empty when measured; both bind (C3). A `card_issuance`'s leaf set answers `404`: sealed, never a finding |
| the two `daily_root` entries were written at 09:26 UTC on 2026-12-29 and 2026-12-30, each with twelve companions | §6.2r | the shape a daily schedule gives. Two entries do not show that one was fixed in advance or is kept |
| the `supply_roster`'s document is served, `documentVersion` 1, with 58 editions whose caps add up to 1,430 | §6.2q, §9.6 | bound to its slot (C11). It shows the caps the publisher committed to, and not how many were issued (§11.18) |
| §9.7 answers `404` with §9.5's body for every `seq` asked: the log holds no draw entry | §9.7 | C12, C13, C15, C18 and C19 have nothing to run on |
| §9.4 serves a bundle for every entry, and every bundle's `anchors` is empty | §9.4, §10 | no outside party has attested any entry yet, so nothing but the publisher's own word dates one or shows a head was not rewritten (§11.1, §11.12) |

**Not measured on the live site.** Three facts were read from the publisher's source instead, the same day.
Its whole-ledger writer writes at
most one scheduled entry a day, from the first `supply_roster` on: a clock starts it four times a day, and a start
that finds the day's entry already written writes nothing. It gives a card's holder, signed in, that card's issuance
leaf set and supply evidence. And a giveaway's page shows a signed-in entrant their own public entry identifiers.
None was tried against the live site, which had held no giveaway.

**Measured again on the live site, 2027-01-01.** From the same address, in the same way, from 22:20 UTC, minutes after a
new version of the publisher's website went live. This repository's verifier ran over the whole run and over §9.9's
document, and ended VERIFIED. It supersedes the counts in the table above. The rest of that table still holds.

| Measured again | Section | Consequence |
|---|---|---|
| §9.9's document is served, `pullRatesFormatVersion` 1: one series, two pools, four groups, 58 editions, and no card counted as out | §9.9 | **C20 ran against the live origin for the first time, and the limits and the percentages held.** The day before, the address had answered `404` and there was nothing to check. It shows nothing about a pack (§11.21) |
| `headSeq` 68: ten `card_issuance`, one `supply_roster`, four `daily_root` and fifty-three `card_supersession` | §9.1 | C1, C2, C8 and C16, as before |
| all four `daily_root` leaf sets are served and hold no leaf; the four entries were written at 09:25 or 09:26 UTC on four days running | §9.2, §6.2r, §11.16 | the public listing was still empty (C3). Four entries do not show that a schedule was fixed in advance or is kept |
| the log holds no draw entry and no `pack_commitments` | §6.2h, §6.2x | C12, C13, C15, C18 and C19 still have nothing to run on, and no pack is under an entry |
| every bundle's `anchors` is empty | §9.4, §10 | as before: no outside party has attested any entry |

**Measured again on the live site, 2027-01-02.** From the same address, in the same way, from 12:30 UTC, minutes after
the publisher's writer of `pack_commitments` wrote its first entry there. This repository's verifier ran over the whole
run and over §9.9's document, and ended VERIFIED. It supersedes the counts in the two tables above, and every sentence
and row above that says this writer is switched off, or that the log holds no `pack_commitments`. The rest still holds.

| Measured again | Section | Consequence |
|---|---|---|
| the log holds one `pack_commitments`: `seq` 84, at entry format 4, `leafCount` 256, `publishedAt` 12:26 UTC that day | §6.2x, §0.3 | **C1, C2 and C8 ran over an entry of this type on the live origin for the first time: its hash and its link held, and its salt is no other entry's.** It shows nothing about any pack, and nothing published says how many packs are under it, or whether any is (§11.20) |
| it stands after that day's `daily_root`, `seq` 71, and the twelve companions of it | §6.2x | no finding. §6.2x has the publisher write the entry before the day's `daily_root`, and asks nothing of a verifier about it. One entry does not show that one is written each day |
| §9.2 and §9.6 answer `404` for `seq` 84 | §6.2x, §9.2, §9.6 | nothing under its root is published, as §6.2x says |
| `headSeq` 84: eleven `card_issuance`, one `supply_roster`, five `daily_root`, sixty-six `card_supersession` and the `pack_commitments` | §9.1 | C1, C2, C8 and C16, as before |
| all five `daily_root` leaf sets are served and hold no leaf; the five entries were written at 09:25 or 09:26 UTC on five days running | §9.2, §6.2r, §11.16 | as before (C3) |
| §9.9's document is served, and its limits and percentages held | §9.9 | C20, as before |
| the log holds no draw entry, and every bundle's `anchors` is empty | §6.2h, §9.4, §10 | as before |

**Not measured on the live site.** The entry came after that day's `daily_root` because the writer was switched on
between two of the day's runs. That was read from the log of the publisher's own job.

**How the counts are kept.** A verifier's per-requirement report is a statement about the record,
so it is held to the same classes as everything else, and every artifact is counted **once**:

- **C1** partitions every element of the run: hash recomputed and reproduced; recomputed and not
  reproduced (integrity); not recomputed because malformed (integrity); not recomputed because
  unsupported (capability). It MUST NOT read as *"every entry"* while either "not recomputed"
  count is non-zero.
- **C2** covers every element of the run, the unsupported and refused ones included (§6.4), and
  names every comparison that did not run and the member that stopped it. A comparison that did
  not run is not one that held. Since 1.9 that includes §6.4's fourth pass: a draw lifecycle rule
  that did not run is listed beside the sequence, link and order comparisons that did not.
- **C3** gives every leaf set one outcome: bound; a binding that failed or a root that did not
  reproduce (integrity); a binding left incomplete because the chain's entry is not supported
  (capability for an unsupported entry; for a malformed one, the chain's own finding is the
  integrity one); a document in a `leafSetFormatVersion` or `leafFormatVersion` this verifier does
  not implement (capability) — **but one in such a `leafFormatVersion` beside a supported entry is
  malformed, and one beside any other entry whose `entryHash` or `publishedAt` is not that entry's has
  failed its binding, and both are counted with those that failed (integrity; 1.25 and 1.26, §7.2)**; nothing to bind against
  (availability). **Since 1.19 a supported
  `card_issuance` whose leaf set an origin answered `404` is counted apart, as sealed** — no outcome
  above, not exercised for that card, never a finding — and a leaf set a holder supplied is given the
  outcome its checks reach, as a published one is.
- **C4** gives every proof document exactly one of §8.2's classes, integrity first, and reports
  the `answered` ones apart from the rest: an answer is neither a pass nor a failure.
- **C6** (1.22) gives every metadata object supplied exactly one of §2.2's classes — **recomputed**,
  **malformed** (integrity, the object's own) or **unsupported** (capability) — and every pairing
  of a recomputed object with a committed value exactly one of **match** or **mismatch**
  (integrity, of the pairing). It reports each count apart, and for every recomputed object the
  schema version it was held to. A recomputed object with no committed value named for it was
  hashed and not compared, and is reported so. **An object that was not recomputed was not
  checked**: C6 MUST NOT read as checked on the strength of unsupported objects — a run whose
  every object was unsupported exercised nothing — and it never covers a card for which no object
  was supplied.
- **C8** compares the salts of the **supported** entries (§0.5), whatever their type and whether
  or not their hash reproduced — the publisher's salts are unique across the whole log, not per
  type — and excludes every unsupported or malformed entry, counted as excluded, by class: a member
  named `salt` on an entry this verifier cannot read is not a salt it can name (§0.4). It MUST say
  how many salts it compared, not how many entries the run held. A repeat is a **publisher
  obligation** finding (§4): not an integrity failure, because the arithmetic holds, and not a
  capability one. A supported `draw_open`'s salt is compared like any other: the publisher draws
  every entry's salt fresh, whatever its type.
- **C11** gives every supported entry whose type commits a document, and every commitment document
  offered, exactly one of §6.2f's outcomes: bound; failed or malformed (integrity); unsupported — a
  `documentVersion` this verifier does not implement, or a document offered for an entry it does not
  support (capability; for an entry it refused, nothing is compared and the chain's finding is the
  integrity one); unavailable — not obtained, or nothing to bind against (availability). **An entry
  whose document was not obtained is not one whose commitment held**, and C11 MUST NOT read as
  checked on the strength of entry hashes alone. Since 1.9 every supported draw entry owes one —
  a `draw_open`, a `draw_digital_close` and a `draw_snapshot` alike — and since 1.12 a `draw_void`.
  **Since 1.23 a supported `supply_roster` owes one too**, bound by the same questions with §6.2q's
  step 6, and a roster whose document was not obtained is not one whose supply is committed to
  anything a reader can see.
- **C12** (1.11) gives every supported `draw_digital_close` and `draw_snapshot`, and every entry set
  offered, exactly one of §9.7's outcomes: **recomputed** — every page obtained and conforming, bound
  to its entry, and the digest recomputed from the identifiers is the bound document's; failed
  (integrity) — a page that breaks §9.7, a set naming another entry, pages that misstate the
  commitment, a recomputed digest that is not the committed one, or a set offered for an entry whose
  type commits none; unsupported (capability) — a page `documentVersion` this verifier does not
  implement, or a set offered for an entry it does not support (for an entry it refused, or one whose
  document C11 could not bind or read, nothing is compared and that finding is the one that counts);
  unavailable (availability) — a page not obtained, or no bound document to hold the set to; and,
  since 1.14, **sealed** — a supported close whose set the verifier does not hold, which is owed by
  nothing, recomputes nothing and is no finding (§9.7). A close's set the verifier does hold is given
  the outcome its walk and recomputation reach, as a snapshot's is, and when it is recomputed the
  report carries §9.7's publisher obligation note; but beside a bound document at version 2 one page of
  it is **failed** (integrity), and no walk or recomputation is asked (1.37). **A set not obtained whole is not one whose digest
  was recomputed, and a sealed set is neither**: C12 MUST NOT read as checked on the strength of a
  bound document, of the digest a page states, or of a sealed close, and it reports how many closes
  it counted sealed apart from every other outcome.
- **C13** (1.12) gives every supported `draw_void` exactly one of §6.2k's outcomes: **held** — its
  document bound, and all three of §6.2k's checks ran and held; failed (integrity) — its clock at or
  after the round, a named entry that is not a snapshot or is another open's, or a round that is not
  the snapshot's; incomplete — a check that could not run for capability, or because another
  finding is the one that counts (its own document did not bind, the named element was refused, the
  snapshot's document did not bind, or §6.4 already refused the void's open); unavailable
  (availability) — its document not obtained, the snapshot it names not in the run, or the
  snapshot's document not obtained. **A void whose checks did not all run is not one whose
  references held**, and C13 MUST NOT read as checked on the strength of a bound document alone —
  nor, ever, as showing that a voiding preceded its round (§6.2k, §11.14).
- **C15** (1.20) gives every supported `draw_reschedule` exactly one of §6.2o's outcomes: **held** —
  its document bound, and all four of §6.2o's checks ran and held; failed (integrity) — its clock at
  or after its new round, a named entry that is not a snapshot or is another open's, a snapshot that
  froze no entry, or a superseded round that is not the round in force; incomplete — a check that
  could not run for capability, or because another finding is the one that counts; unavailable
  (availability) — its document, the snapshot it names, or a document it is compared with not
  obtained. **A reschedule whose checks did not all run is not one whose references held**, and C15
  MUST NOT read as checked on the strength of a bound document alone — nor, ever, as showing that
  the round superseded lacked a timely attestation or that the reschedule was outcome-independent
  (§6.2o, §11.14). It never counts reschedules against a limit.
- **C14** (1.13) gives every `rfc3161` anchor exactly one of §10.3.1's outcomes: **confirmed** —
  all twelve checks held and its signer chains to a trust root the reader supplied, the only outcome
  counted; **untrusted** — checks 1–11 held and no path reaches a supplied root (a note, never a
  failure); failed (integrity); incomplete (capability); unavailable (availability) — no proof, or no
  signer certificate in the material; and **not asked** — a row the publisher does not mark
  `confirmed`, reported and never judged. Its count of external confirmations is of `rfc3161`
  anchors only, and MUST NOT read as checked on the strength of a `confirmed` state, a matching
  imprint or a verifying signature alone. For every anchor marked `confirmed` of an entry whose
  bound document names a round, it reports §10.3.7's answer — **established**, or not and why — and
  an answer that is not established is never a finding.
- **C7's `opentimestamps` rows** (1.15) each get exactly one of §10.4.1's outcomes: **confirmed**,
  the only one counted and unreachable by a verifier built from this document alone; **unverified** —
  a Bitcoin attestation read from the file, no block checked; **pending**; **contradiction** — marked
  `confirmed` with no Bitcoin attestation, a publisher obligation note; failed (integrity);
  incomplete (capability); and unavailable (availability). Its count of external confirmations is of
  `opentimestamps` anchors only, reported beside the `rfc3161` count and never added to it, and MUST
  NOT read as confirmed on the strength of a `confirmed` state, a matching digest or a Bitcoin
  attestation read from the file. **C7 is the digest check it always was:** none of these outcomes
  but failed makes it fail, and a count of `0` never does.

- **C16** (1.23) reports the supply scan of the run once: whether the run was **whole** and whether
  the scan was **complete** (§6.2t), and if not, why; every `supply_roster` with the outcome of its
  document; and each finding of rules 2, 3, 4 and 5 as one integrity finding — an edition, or a
  card or a metadata hash stated for two editions, with the entries of every roster concerned; a `supplyTag`, with the `seq` of every entry that carries
  it; a leaf, with the document it is in and the rule it breaks; a carrier without all of its
  companions, a `card_supersession` that is not one, or a companion whose `publishedAt`, salt length
  or member set breaks §6.2r's envelope, with its `seq`. **Rule 5 is asked of a whole run only,
  and of any other C16 says it was not checked** — never that it was kept. It says how many format-6
  `card_issuance` and `card_supersession` elements it scanned, **and MUST NOT present the second
  number as a number of supersessions**: one follows every issuance and twelve every whole-ledger
  entry, and a cover is not told from a supersession (§6.2r). **Nor does it report the carrier
  schedule as kept**: nothing it reads shows that (§6.2r). **A scan that was not complete is
  not one that found nothing**: C16 MUST NOT read *"no repeat"*, *"one roster"* or *"one card"* for
  it, and it MUST NOT read, complete or not, as a count of numbered cards or as a cap kept (§11.18).
  A run with no format-6 entry has nothing to scan, and C16 says so — a note, never a pass.
- **C17** (1.23) gives every supply evidence document exactly one of §6.2s's eight outcomes —
  **not superseded**, **superseded**, **issued**, **conflict** (integrity), **failed** (integrity,
  with its reason), **malformed** (integrity, the document's own), **incomplete** (capability, or
  the finding that counts) and **unavailable** (availability) — and reports each count apart. With
  each of the first three, and with *conflict* — whose evidence opens — it reports the slot, the
  generation, the issuance's `seq`, and the head the outcome is relative to with its status (§6.2u);
  with each of the first three, **the card the roster's row names — its `seriesSlug`, `cardCode` and
  `editionCap` — and whether a metadata object supplied for the card was compared with that row:
  *agrees*, or *not compared*** (§6.2q, §6.2s); with a *conflict* whose reason is `roster-record`,
  each member that differs; with *superseded*, the `seq` it is superseded from. Two documents that name one issuance are reported as that one issuance, and C17 counts
  **issuances** apart from **documents**. It lists every bound format-6 `card_issuance` leaf for
  which no evidence was supplied as **not checked**. **C17 MUST NOT read as checked on the strength
  of *issued* outcomes** — nothing was said of uniqueness or standing — **nor, ever, as showing who
  holds a card, that a holding was not revoked, that its unit was not released, that the roster's
  row is the card's own record where none was compared, or that the head is the log's** (§11.18).
- **C18** (1.24) gives the promotion of every supported `draw_snapshot` exactly one of §6.2v's six
  outcomes — **recomputed**, **failed** (integrity, a supplied beacon record's), **incomplete**
  (the run's own finding, or capability), **no beacon**, **void** and **empty** — and reports each
  count apart. With **recomputed** it reports the open's and the snapshot's `seq`, the round in
  force and the entry that names it, the number of ranks, the order, the head the run ends at, and
  §10.3.7's answer for the naming entry — established, or not and why. It gives every beacon record
  supplied one of §10.5's outcomes, the verified ones it did not rank with among them, and every
  rank statement one of **agrees**, **differs** (integrity, the statement's) and **not compared**.
  **C18 MUST NOT read as checked on the strength of a verified beacon, of a round in force, or of
  outcomes that ranked nothing**: a run in which no ranking was recomputed exercised nothing, and a
  run with no beacon is a note, never a pass and never a finding. **Nor, ever, as showing that a
  draw was run, who won, that any rank was lawfully passed, or — where §10.3.7's answer is not
  *established* — that the set and the round were fixed before the round's value existed**
  (§11.19).
- **C19** (1.24) gives every inclusion query exactly one of §6.2w's six outcomes — **included**,
  **not included**, **not frozen**, **malformed** (usage, the query's), **incomplete** and
  **unavailable** — and reports each count apart, and the number of distinct entries the
  well-formed references name apart from the number of references. With **included** and **not
  included** it reports the public entry identifier, the snapshot's `seq` and `entryCount`, the
  head, and a void of the promotion where the run holds one; it never reports a code key. **C19
  MUST NOT read as checked unless a query reached a set recomputed whole**, and it MUST NOT read,
  ever, as showing who an entrant is, that an entry was or was not received or accepted, why an
  entry is absent, or that an included entry has a right to anything (§11.19). A run with no query
  has nothing to answer, and C19 says so — a note, never a pass.
- **C20** (1.34) gives the pull rates document exactly one of §9.9's outcomes — **read**, **not published** (or, in a
  folder, not given), **unsupported** (capability), **malformed** (integrity) and **unavailable** — and, of one that
  was read, each series one outcome for its limits (**held**, **failed**, **not compared**, **unavailable**) and one
  for its percentages (**match**, **failed**, **none to check**). It names every series a roster of the run holds and
  the document does not. **C20 MUST NOT read as checked unless a percentage was recalculated or a series' limits were
  compared** (they held, or failed), and it MUST NOT read, ever, as showing how many cards are left or how a pack is
  drawn (§11's limit 21).

A verifier MUST accept artifacts from a local directory as well as from an origin, so the checks
above can be run today against downloaded material. **That is also how a holder's sealed issuance
evidence is checked (1.19)**: the holder's leaf set or proof, beside the pages of the public walk
(§9.1), is one directory, and every check above runs on it with nothing asked of a document endpoint
— the binding is to the entry the walk carries, which was published whole at issuance (§13.24's L02).
**A holder's supply evidence is checked the same way (1.23)**: the evidence, the card's leaf set or
proof, the roster's document and the walk are one directory (§13.28's G04).
**A draw's ranking and an entrant's inclusion are checked the same way (1.24)**: the walk, the
snapshot's document and its set's pages are one directory, with the round's beacon record beside
them (§13.29's A01); an inclusion query and a rank statement are the operator's, and are in no file.
**The pull rates are checked the same way (1.34)**: the document saved as `pull-rates.json`, before the walk and
every roster's document beside it (§9.9).

---

## 13. Test vectors

**These did not exist in version 1.0, deliberately.** Shipping vectors alongside a first
specification lets an implementer tune until they match, which reproduces in a smaller form the
failure the clean-room rule exists to prevent. Every value in §13.1–§13.7 was produced
**independently by three implementations** — two written from 1.0 in isolation, one by this
document's author — and is included only where all three agreed byte-for-byte. Where they
disagreed, the prose above was fixed instead. **§13.9–§13.12 were not made that way**, and §13.9
says how they were.

### 13.1 Canonical JSON (§1)

**Every output below is given twice: once as legible text, and once as the exact UTF-8 bytes.**
The byte string is normative. The text column renders a character that is not printable — a C0
control, `U+007F`, `U+2028` — as `\uXXXX`, which is a *rendering convention of this table* and
sometimes also the correct output; the bytes tell you which. Version 1.1 shipped this table with
the characters themselves pasted in, so the vector for the escape rule taught the opposite of the
rule, three of them were invisible, and this document became a file `git` treats as binary.

| Input | Output (rendered) | Output (UTF-8 bytes) |
|---|---|---|
| `{}` | `{}` | `7b7d` |
| `{z:[3,2,1], a:{n:null}}` | `{"a":{"n":null},"z":[3,2,1]}` | `7b2261223a7b226e223a6e756c6c7d2c227a223a5b332c322c315d7d` |
| a string of `U+0000 U+0008 U+0009 U+000A U+000B U+000C U+000D U+001F " \` | `{"k":"\u0000\b\t\n\u000b\f\r\u001f\"\\"}` | `7b226b223a225c75303030305c625c745c6e5c75303030625c665c725c75303031665c225c5c227d` |
| a string of `U+00E9 U+6F22 U+1F600 U+007F U+2028 /` | `{"k":"é漢😀\u007f\u2028/"}` | `7b226b223a22c3a9e6bca2f09f98807fe280a82f227d` |
| keys `U+00E9, Z, a, U+1F600, U+FFFD` | `{"Z":2,"a":3,"é":1,"😀":4,"�":5}` | `7b225a223a322c2261223a332c22c3a9223a312c22f09f9880223a342c22efbfbd223a357d` |

**Row three is the escape rule.** `U+0000`, `U+000B` and `U+001F` have no short escape, so they
become `\u0000`, `\u000b` and `\u001f` — lowercase, four digits. The five that do have one —
`\b \t \n \f \r` — must use it. Both columns say so and the bytes settle it.

**Row four is the rule that nothing above ASCII is escaped**, and it is what separates a
conforming serializer from three standard-library defaults. `U+00E9`, `U+6F22` and `U+1F600` are
emitted as literal UTF-8; `U+007F` is emitted as the single byte `7f`; `U+2028` as `e2 80 a8`;
`/` as `2f`. **None of the last three is escaped**, which is where Python's `ensure_ascii` and
Go's `SetEscapeHTML` both diverge.

**Row five is the key ordering.** `U+1F600` sorts **before** `U+FFFD`, because UTF-16 code-unit
order puts the surrogate `D83D` below `FFFD`. UTF-8 byte order would reverse them.

### 13.2 Metadata content hash (§2.2)

```
{"editionCap":null,"flavorText":"A fixture. Runs hot, means nothing.","formatVersion":1,
 "name":"Rehearsal Ember Grunt","rarity":"common","seriesLabel":"Rehearsal Series Zero"}
  -> sha256:350cde23dd59aa35fb4b7015a4e165b83811455aa75d317f4090323c3d0b324c

{"artist":"artist","editionCap":5,"flavorText":"flavour","formatVersion":1,"lore":"lore",
 "name":"Test Card","rarity":"chase","seriesLabel":"series"}
  -> sha256:f7a5bf32d654ff56d241c96cfdaa438e1d930e5f7ba7ac86fb227a9fad09db44
```

The first is a real Scorch edition, so the platform is a fourth independent witness to it.

### 13.3 Holder commitment (§4)

`holderId = 0198f0c1-2a3b-7c4d-8e5f-6a7b8c9d0e1f`

| Salt (raw bytes) | Commitment |
|---|---|
| `000102…1f` (32 bytes) | `a581e4c806e7811fda82d6a69408346a17717c8cc2a4b7621a6b9d06a8049f6e` |
| `000102…0f` (16 bytes) | `810fa8b41d822e72ea9ca2a3c70446fe242b5036e65bd193edc4a42a4169364f` |

**This vector alone settles §0.1's hex-versus-bytes trap**, which was the ambiguity most likely to
make an honest chain read as forged. An implementation feeding the 64-character hex text instead
of the 32 bytes cannot reproduce it.

### 13.4 Leaf encoding and leaf hash (§3.2, §5.1)

```
editionId          399ce242-4d3e-817c-8461-327f3f706db6
serialNo           1
issuedAt           1785542400000
artworkContentHash sha256:abab…ab   (32 bytes of 0xab)
metadataContentHash     cdcd…cd     (32 bytes of 0xcd, BARE — both spellings must agree)
holderCommitment        efef…ef     (32 bytes of 0xef)

encodeLeaf ->
00000001 00000024 33393963653234322d346433652d383137632d383436312d333237663366373036646236
0000000000000001 0000019fba9ed800
00000020 abab…ab 00000020 cdcd…cd 00000020 efef…ef

leafHash -> d79601e847d4edad2aabfa722324d2350a3b937447f897bd627b771dfaad595c
```

### 13.5 Merkle roots (§5.1)

Over leaf hashes `H[i] = the byte (i+1) repeated 32 times`:

| n | `merkleRoot` |
|---|---|
| 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (= `SHA256("")`) |
| 1 | `0101010101010101010101010101010101010101010101010101010101010101` — the leaf hash itself, unwrapped |
| 2 | `b331da6ec49d4547d9942a6727e5123f69bed5a0b97ac171cfbfd6201431fcfa` |
| 3 | `30a02c023aa9f351be86615ceedfd51bc34d9a2a003174b4132ea26e5c2d0417` |
| 4 | `c3e6c58c4802de670cf839d693e04ffc7c0e91c32ea81586e0dcb9433a9a2c30` |
| 5 | `6ff0c6808a81ea1b1baaf8ea3bba84644330f485b1b48f097bfde8b76fc02e7c` |
| 7 | `17a416baf2f29bc1292680b445580b8051faccd249c97ff911da8a3e0343284f` |
| 8 | `c44d7201ea1a82e72bed0ab8104c3b45c1395ac348bd4aa9cc1c8d2ae5d673e4` |

`n = 3` is the case that separates RFC 6962 from Bitcoin's duplicate-the-odd-node tree, and
`n = 1` the case that separates it from a tree that wraps a single leaf in a node.

### 13.6 Audit paths (§5.2)

| n, i | path |
|---|---|
| 3, 0 | `0202…02`, `0303…03` |
| 3, 1 | `0101…01`, `0303…03` |
| 3, 2 | `b331da6ec49d4547d9942a6727e5123f69bed5a0b97ac171cfbfd6201431fcfa` |
| 5, 3 | `0303…03`, `b331da…fcfa`, `0505…05` |
| 7, 6 | `1c6837796d5cc9ba332d6fb7d52665c61658332880844e2d6e85e3c8eb0b6630`, `c3e6c58c…2c30` |

### 13.7 Entry hashes (§6.3)

Common fields: `merkleRoot = 1111…11`, `salt = 2222…22` (32 bytes), `publishedAt =
1787260664590`, `formatVersion = 1`.

| Entry | `entryHash` |
|---|---|
| `seq 1`, `prevEntryHash null`, `leafCount 3`, daily | `528fe9110758ff1476553d8bac371446169fd798de6f71d8ed90882c4dfa06f9` |
| as above but `leafCount 0`, `merkleRoot = SHA256("")` | `5bfbc354238f1dc7ed053145eb74b92c2f4fc6df6773aae3157b64795c57c7cb` |
| `seq 5`, `prevEntryHash 3333…33`, `leafCount 3`, correction of `seq 3`, reason `omitted a card é😀` | `08cc0e8e5a10cabdebeb821d255e9899e5b5d3578c88289c383597c87a37a353` |

The third pins the UTF-8 **byte** length prefix on `correctionReason`: the reason is 17
characters and **21 bytes**, and an implementation prefixing the character count — or the
UTF-16 code-unit count, which is 18 — produces a different hash.

### 13.8 Live artifacts

`fixtures/dev-chain/` in this repository carries two real entries, their leaf sets, four anchor
bundles and four proof documents from Scorch's dev chain. Its `README.md` states which
conformance items they do and do not exercise — in particular, both RFC 3161 rows carry no
certificate chain and no revocation material, so a green run over them says nothing about that
capture path.

### 13.9 Where §13.9–§13.12 come from — read before using them

**They do NOT carry §13.1–§13.7's provenance.** Every value from here on was assembled by this
document's author from this document's prose, with nothing but a standard SHA-256 and big-endian
packing, in a session that had also read the publisher's source; and every entry hash in §13.9 and
§13.10, the format-4 commitment, leaf and 168-byte preimage, and V04's two leaf-set documents and
its proof body byte for byte were then reproduced by **the publisher's own encoder**.
That is two constructions, one of them the publisher's. **It is not yet three
independent implementations.** A value here that a clean-room implementation cannot reproduce from
the prose above is a candidate defect in this document — one of three candidates, as
`CLEANROOM.md` puts it — and not automatically a defect in the implementation.

Two of them are positive controls on that construction rather than new values: §13.7's first row
(V01 below), and the format-3 vector the publisher's encoder produced on 2026-08-22 and
`tests/test_format_version_three.py` pins. Both were reproduced before any new value was trusted.

**And a warning:** vectors handed over beside a specification let an
implementer tune until the numbers match. Implement from the prose; then run these.

The machine-readable copies are in `fixtures/spec-1.7/`: one directory per vector, each a
directory of published-shape documents a verifier can be pointed at, and `MANIFEST.json`, which
gives every file's SHA-256, every expected class, and every preimage below as an ordered list of
labelled byte segments, so each byte can be checked against the prose by hand.

**A key that manifest leaves out of an `expect` block is NOT SPECIFIED by that vector — never zero,
never false, never empty (1.25).** Every key it lists is asserted. So
`publisherConformanceNotes`, which four vectors state and the rest omit, says nothing about the rest:
V06, V12b and V12c are read over the same published shapes as V04 and draw notes of their own, and a
harness that takes the omission for *none* fails them wrongly. **The same rule holds for the
manifests of 1.18, 1.19 and 1.23**, which state none either. Every other manifest carries it as its own
`omissionRule`; these four have it from here, because their files are kept as they were published.

**Entry hashes at formats 2 and 3** (fields as §9.1 publishes them; `correctsSeq` 0,
`correctionReason` "", `entryType` `daily_root` throughout):

| | Fields | Preimage | `entryHash` |
|---|---|---|---|
| format 2 | `seq` 1, `prevEntryHash` null, `merkleRoot` 1111…11, `leafCount` 3, `salt` 2222…22 (32 bytes), `publishedAt` 1787260664590, `tierStats` `[{common,2,2,1},{rare,1,1,1}]` | 226 bytes | `bd73fb74ae92c40fd3b54ea28df6736c61e0e9adad943976c2e2d9f398a40ca6` |
| format 3 | as above, `leafCount` 12, `tierStats` `[{common,9,4,5,2},{chase,3,0,0,1}]` — the second tier coarsened to the sentinel pair | 243 bytes | `63f0dc1020b4105e4b225c5dd6321ac1920f019307f6e835bfaeb4b9c2568e66` |
| format 3, the publisher's | `seq` 7, `prevEntryHash` cdcd…cd, `merkleRoot` abab…ab, `leafCount` 12, `salt` 0505…05 (**20** bytes), `publishedAt` 1788321906789, the same two tiers | 231 bytes | `f0407d52a50a19431193971869a6403477b8e71c7d1e94b16b32d5a7feaf0eaa` |
| format 3, zero leaves | `seq` 1, `prevEntryHash` null, `merkleRoot` `SHA256("")`, `leafCount` 0, `salt` 101112…2f (32 bytes, 0x10 to 0x2f), `publishedAt` 1791936000000, `tierStats` `[]` | 160 bytes | `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34` |

The tier tuples are written `{tier, cards, distinctHolders, topHolderCards[, companyCards]}`. The
last row is the predecessor of the format-4 entry below. **`chase` is not a tier name since 1.10**
(§6.2a): the bytes and hashes above are unchanged and still reproduce, and a 1.10 verifier reports
the second line's order as not checked; §13.15 restates V03 accordingly.

### 13.10 Entry format 4: one `card_issuance`, every byte

**The card, and the one input only the publisher and the card's holder hold — `verificationId`:**

```
editionId            399ce242-4d3e-817c-8461-327f3f706db6
serialNo             7
issuedAt             1792022400121           2026-10-15T00:00:00.121Z
artworkContentHash   sha256:abab…ab           32 bytes of 0xab
metadataContentHash  sha256:cdcd…cd           32 bytes of 0xcd
verificationId       0198f0c1-2a3b-7c4d-8e5f-6a7b8c9d0e1f
salt (of the entry)  a0a1a2…bebf              32 bytes, 0xa0 to 0xbf
```

**Its holder commitment** (§4, v2, keyed with the issuance entry's own salt):

```
73636f7263683a686f6c6465723a7632                                       "scorch:holder:v2"
00000024 30313938663063312d326133622d376334642d386535662d366137623863396430653166   lp(verificationId)
00000024 33393963653234322d346433652d383137632d383436312d333237663366373036646236   lp(editionId)
0000000000000007                                                       u64(serialNo)
00000020 a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf   lp(salt)

holderCommitment -> 3c21887f9084f0b3f27fbc25e754684b1f93831c4e67ef8e7412d259a1cf0815
```

**Its leaf, at LEAF format 3** (§3.2; 168 bytes):

```
00000003                                                                    u32(3), not 4
00000024 33393963653234322d346433652d383137632d383436312d333237663366373036646236   lp(editionId)
0000000000000007                                                            u64(serialNo)
000001a13cdbcc79                                                            u64(issuedAt)
00000020 abababababababababababababababababababababababababababababababab   lp(artwork)
00000020 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd   lp(metadata)
00000020 3c21887f9084f0b3f27fbc25e754684b1f93831c4e67ef8e7412d259a1cf0815   lp(holderCommitment)

leafHash = SHA256(0x00 || leaf) -> 5ba0a160417777f4fc608d4c0ab1f955109d661c436b84da2612d52ab039b646
```

which is also the root of the one-leaf tree, and therefore the entry's `merkleRoot`.

**The entry** — `seq` 2, after the zero-leaf format-3 entry of §13.9 — published as:

```
seq 2   prevEntryHash d77ed731…fe34   merkleRoot 5ba0a160…b646   leafCount 1
salt a0a1…bebf   publishedAt 1792022400123 (2026-10-15T00:00:00.123Z)   formatVersion 4
entryType card_issuance   correctsSeq 0   correctionReason ""   tierStats []   drawOpenSeq 0
```

**Its preimage** (§6.3; 168 bytes):

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34   prevEntryHash
5ba0a160417777f4fc608d4c0ab1f955109d661c436b84da2612d52ab039b646   merkleRoot
0000000000000002                                                   u64(seq)
000001a13cdbcc7b                                                   u64(publishedAt)
0000000000000001                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
05                                                                 u8(entryType): card_issuance
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf   salt
00000000                                                           u32(tierCount)
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 2914e3679fc2800217a3d79a5fd905f81c50e64258c702dec38ecb0f6f6b4803
```

**The three likeliest mistakes, each producing a WRONG value** — included so an implementation
that makes one of them can tell which:

| Mistake | What it computes |
|---|---|
| the format-4 fields hashed without the `u64(drawOpenSeq)` tail (format 3's layout) | `7ef8a50239f292b0f31d2619caf7aae81d1ec6ce174da4a07d53445abe745372` |
| `card_issuance` hashed as byte 0, the way a two-type implementation maps "not a correction" | `672689d8f0bb0bfd7057a926f680cc6bac9111483fff601f858518de2b66c827` |
| the leaf encoded with `u32(4)` — the entry format instead of the leaf format | leaf hash `e79ddad888dd2a78ec4fa5f2ba920ab29c38b9149fe631f5103707a75a7977e7`, which is never the entry's `merkleRoot` |

### 13.11 The documents around it

**The leaf set at `seq` 2**, as §9.2 serves it — 710 bytes, SCJ, no trailing newline:

```
{"entryHash":"2914e3679fc2800217a3d79a5fd905f81c50e64258c702dec38ecb0f6f6b4803","leafCount":1,"
leafFormatVersion":3,"leafSetFormatVersion":1,"leaves":[{"artworkContentHash":"sha256:ababababa
bababababababababababababababababababababababababababab","editionId":"399ce242-4d3e-817c-8461-3
27f3f706db6","holderCommitment":"3c21887f9084f0b3f27fbc25e754684b1f93831c4e67ef8e7412d259a1cf08
15","issuedAt":1792022400121,"metadataContentHash":"sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd
cdcdcdcdcdcdcdcdcdcdcdcdcdcd","serialNo":7}],"merkleRoot":"5ba0a160417777f4fc608d4c0ab1f955109d
661c436b84da2612d52ab039b646","publishedAt":1792022400123,"salt":"a0a1a2a3a4a5a6a7a8a9aaabacada
eafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf","seq":2}

SHA-256 of those bytes -> 1ea422044789b347543a02b8bb58a5d4bd6c93efaa275747ec264981127b8cf8
```

*(Broken every 95 characters for this page; the document is one line of 710 bytes. The exact
bytes are `fixtures/spec-1.7/v04-format4-card-issuance/leaf-set-2.json`, and
`tests/test_spec_vectors_1_7.py` rejoins the lines above and compares them with it — the first
draft of this block was hand-wrapped, and it caught two characters too many.)*

**The proof for the card against `seq` 2**, as the publisher serves it today —
`fixtures/spec-1.7/v04-format4-card-issuance/proof-card.json`. It is not SCJ and is not hashed;
what matters in it: `leafFormatVersion` **3** beside `entry.formatVersion` **4**; **no
`drawOpenSeq`** in `entry`; `treeSize` 1, `leafIndex` 0, `auditPath` `[]`; `leafHash` equal to
`entry.merkleRoot`; and `leafSetSha256` equal to the digest above.

### 13.12 Classification vectors

Each row is a directory under `fixtures/spec-1.7/`. "Problems" is the length of §6.4's `problems`
for the chain — the number that shows whether one defect stayed one — and the class column is §0.5
for entries, §7.3 for leaf sets and §8.2 for proofs. *Informative:* the last column is the verdict
the reference verifier's rule gives — FAILED on any integrity finding, else INCOMPLETE on any
capability finding, else VERIFIED; this document defines the findings, not the verdict words.

| Vector | The case | Expected | Problems | Verdict |
|---|---|---|---|---|
| **V01** | format 1, §13.7's first row | entry supported, reproduces | 0 | VERIFIED |
| **V02** | format 2, §13.9 | entry supported, reproduces | 0 | VERIFIED |
| **V03** | format 3, §13.9 | **1.7:** entry supported, reproduces. **1.10:** the same, and its second tier, `chase`, is outside the ladder, so that line's order is not checked — a capability limit (§13.15) | 0 | 1.7: VERIFIED; 1.10: INCOMPLETE |
| **V04** | format 3 → **format-4 `card_issuance`**, both leaf sets and the card's proof, **`drawOpenSeq` absent** as the publisher serves it | both entries reproduce (the second under v4, with `drawOpenSeq` taken as 0); both leaf sets bound, the second at leaf format 3; proof **verified**; two publisher conformance notes | 0 | VERIFIED |
| **V05** | as V04 with **`drawOpenSeq: 0` present** — the conforming shape | identical hashes; no conformance note | 0 | VERIFIED |
| **V06** | as V04's chain, the format-4 head's stored `entryHash` altered | entry 2: does not reproduce **under the v4 preimage** | 1 | FAILED |
| **V07a** | `card_issuance` with `leafCount` 2 | entry 2 malformed (§6.2d) | 1 | FAILED |
| **V07b** | `card_issuance` without `tierStats` | entry 2 malformed | 1 | FAILED |
| **V07c** | `card_issuance` with a populated `tierStats` | entry 2 malformed | 1 | FAILED |
| **V07d** | `card_issuance` with `drawOpenSeq` 1 | entry 2 malformed (§6.2e) | 1 | FAILED |
| **V07e** | `card_issuance` with `drawOpenSeq` null | entry 2 malformed (§6.2e) | 1 | FAILED |
| **V08** | format 3 → **format 5** (readable envelope, unknown members) → format 3 | **1.7:** entry 2 unsupported format; every sequence, link and order comparison runs over it and holds; nothing else of it interpreted. **1.18:** format 5 is defined and open, so entry 2 is an unsupported **type** — `example_future_type` is not registered there — and everything else is as 1.7 says (§13.23) | 0 | INCOMPLETE |
| **V09a** | format 3 → format 4 with an **unregistered** type → format 3 | entry 2 unsupported type (format 4 is open) | 0 | INCOMPLETE |
| **V09b** | format 3 → an **honest `draw_open`** → format 3 | **1.7:** entry 2 unsupported type: registered, not implemented; its hash reproduces under the publisher's encoder (manifest), and a 1.7 verifier does not compute it. **1.8:** entry 2 supported and reproducing under the v4 preimage; no commitment document in the directory, so its commitment is *unavailable* (§13.13) | 0 | INCOMPLETE |
| **V09c** | format 3 → V04's `card_issuance` **relabelled `formatVersion` 3** | entry 2 malformed: `card_issuance` cannot occur at the closed format 3 | 1 | FAILED |
| **V10a** | format 3 → format 3 with an **uppercase `merkleRoot`** → format 3 | entry 2 malformed; **no** sequence gap, **no** link mismatch | 1 | FAILED |
| **V10b** | as V10a, the **`entryHash`** uppercase instead | entry 2 malformed; the link from entry 3 to entry 2 **not run**, and listed | 1 | FAILED |
| **V11a** | a **zero-leaf** leaf set declaring `leafFormatVersion` 2 for a format-3 entry | root `SHA256("")` binds; **`leafFormatVersion` does not** | 0 | FAILED |
| **V11b** | V04's one-leaf leaf set, `leafFormatVersion` 3, against the format-4 entry | bound — 3 against 4 is the contract | 0 | VERIFIED |
| **V11c** | a leaf set bound to V08's **format-5** entry, its `merkleRoot`, `salt`, `leafCount` and `leafFormatVersion` all unlike that entry's members of those names | internal root reproduces; `entryHash` and `publishedAt` compared and equal; **nothing else compared**; binding incomplete. **1.18:** the same, the entry an unsupported type rather than format | 0 | INCOMPLETE |
| **V11d** | as V11c, the leaf set's `publishedAt` 1 ms later | binding fails on `publishedAt`, an envelope member. **1.18:** the same | 0 | FAILED |
| **V12a** | V04's proof, alone with the chain | verified | 0 | VERIFIED |
| **V12b** | a proof whose `entry` has `publishedAt` 1 ms later and a recomputed `entryHash` — self-consistent | steps 1–5 hold; **step 6 fails** on `entryHash` and `publishedAt` | 0 | FAILED |
| **V12c** | V04's proof declaring **`leafFormatVersion` 4** | malformed at step 1 | 0 | FAILED |
| **V12d** | a proof whose `entry` is V08's format-5 entry | unsupported; the five envelope members compared, equal; no step of §8 run. **1.18:** the same, the entry an unsupported type rather than format | 0 | INCOMPLETE |
| **V12e** | as V12d, the proof's `prevEntryHash` different | failed: an envelope disagreement is integrity although no step could run. **1.18:** the same | 0 | FAILED |

**What they catch, which is what they are for.** A verifier built from 1.6 alone reports every
format-4 vector as an unsupported format — right for 1.6, and not a pass. One that adds format 4
while keeping 1.6's §3.2 and §8 step 1 refuses the honest proofs of V04, V05 and V12a and accepts
the dishonest one in V12c. One that keeps 1.6's §6.1 reports V09c as capability. One that drops a
refused entry from the run reports three problems in V10a and V10b. One that binds a leaf set on
1.6's five fields binds V11a; one that compares only `entryHash` against an unsupported chain
entry misses V11d; and one that refuses a proof for an unsupported entry without comparing its
envelope reports V12e as incomplete.

### 13.13 Draw commitments (1.8)

**Where they come from.** Every document below was serialized, and every entry hash computed, by
**the publisher's own code**: its SCJ serializer over the
object its `draw_open` writer builds, its terms shape check, and its entry encoder; its own chain
check accepts D07's four-entry run. The tampered documents and the edited entries of D04a and D04b
have no publisher witness as honest records, by their nature. One construction, the publisher's,
cross-checked by this repository's encoder — **not** the independent-implementer exercise of
§13.1–§13.7. The machine-readable copies are in `fixtures/spec-1.8/`, with `MANIFEST.json`.

**A positive control first.** §13.12's V09b carries an honest `draw_open` whose hash SPEC 1.7
recorded from the publisher's encoder without computing it: `fa076df8…0f64`. A 1.8 verifier
computes it, under the v4 preimage, and must reach that value.

**The document of D01** — 308 bytes, one line:

```
{"commitment":"draw_open","documentVersion":1,"rulesContentHash":"sha256:2a2f1590eedf074d5b94b0f746b48e42a63a088c3e08a39093b1f4bef9eaf037","terms":{"entriesCloseAtMs":1792627200000,"mailReceiptDeadlineAtMs":1793232000000,"prizeArvCents":"12999","prizeDescription":"One sealed display box — Café edition"}}

SHA-256 of those bytes -> 1d7f1df0a6c170f69a820b3ff3eb40f8bdc9676706b6e00b6c184b7b1c1a9e28
```

*(The em dash and the `é` are literal UTF-8, as §1 requires; the line is not broken in the file.)*

**Its entry** — `seq` 2, after §13.9's zero-leaf format-3 entry — and **its preimage** (168 bytes):

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34   prevEntryHash
1d7f1df0a6c170f69a820b3ff3eb40f8bdc9676706b6e00b6c184b7b1c1a9e28   merkleRoot: SHA256(D)
0000000000000002                                                   u64(seq)
000001a13cdbcc7b                                                   u64(publishedAt)
0000000000000000                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
02                                                                 u8(entryType): draw_open
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f   salt
00000000                                                           u32(tierCount)
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 7f9dcb4313b6cc311c4b4e6f6c53f589d5ce3e546db7d95dece6636afd01d08c
```

Each row is a directory under `fixtures/spec-1.8/`, holding `entries.json` and the commitment
documents offered, named `commitment-<seq>.json` (§9.6). "Problems" is §6.4's count, as in §13.12;
"Commitment" is §6.2f's outcome for each `seq` it names.

| Vector | The case | Commitment | Problems | Verdict |
|---|---|---|---|---|
| **D01** | an honest `draw_open` and its document | 2 bound | 0 | VERIFIED |
| **D02** | the document with one byte changed — `12999` to `12998`, still JSON and still SCJ | 2 failed at the digest; nothing in it read | 0 | FAILED |
| **D03** | a committed document without `rulesContentHash`, its digest in the slot | 2 malformed: the digest holds, the document breaks §6.2f | 0 | FAILED |
| **D04a** | D01's entry publishing `drawOpenSeq` 1, its stored hash unchanged | none owed: entry 2 malformed; the document offered is not compared | 1 | FAILED |
| **D04b** | D01's entry without `drawOpenSeq` | none owed: entry 2 malformed — required, not derived (§6.2e) | 1 | FAILED |
| **D05** | a self-consistent `draw_open` whose slot is the digest of other terms, beside D01's document | 2 failed at the digest; the entry itself reproduces | 0 | FAILED |
| **D06** | D01 without its document | 2 unavailable — availability, never integrity | 0 | INCOMPLETE |
| **D07** | D01, then an honest `draw_digital_close` and `draw_snapshot` naming it, and a document offered for the close | **1.8:** 2 bound; 3 not compared (capability); entries 3 and 4 unsupported types — INCOMPLETE. **1.9:** entries 3 and 4 supported and reproducing; 3 failed at the digest — the document offered is another open's; 4 unavailable (§13.14) | 0 | 1.8: INCOMPLETE; 1.9: FAILED |
| **D08** | a committed document whose members are in insertion order, not SCJ's | 2 malformed: not the SCJ bytes of what it says | 0 | FAILED |
| **D09** | a committed document declaring `documentVersion` 2 | 2 unsupported — capability | 0 | INCOMPLETE |

**What these catch.** A verifier that reads a missing document as a broken commitment fails D06. One
that reads the document before comparing its digest reports D02 twice, or as malformed. One that
compares a document against an unsupported entry's slot accuses D07's close — to a 1.8 verifier;
to a 1.9 verifier the close is supported, and the same document is rightly a failed binding. One that derives
`drawOpenSeq` passes D04b. One that accepts any JSON spelling of the content passes D08. One that
treats an unknown `documentVersion` as a defect fails D09, and one that treats it as a pass verifies
it. And one that still checks a `card_issuance` exactly as 1.7 did is unchanged: §13.12's V04, V05
and V12a verify as before, and no format-4 `card_issuance` owes a document.

### 13.14 The close, the snapshot and the entry-set digest (1.9)

**Where they come from.** Every entry hash was computed by **the publisher's own entry encoder**,
and rebuilt by this repository's from the prose; the
publisher's SCJ serializer reproduces every honest document's bytes; its own chain check accepts
every run below but E09a, which it refuses for §6.4's reason, and E09b, which it accepts and §6.4's
fourth pass refuses. **The publisher has no writer and no document builder for either type**, so
what the documents SAY is this revision's contract, not a measurement of the publisher — the
opposite of §13.13, whose documents the publisher's own writer built. Every entry-set digest was
computed from §6.2g's prose twice, in Python and in an independent JavaScript implementation, and
the two agree. Entries 1 and 2 and the `draw_open` document are §13.13's D01, byte for byte. The
machine-readable copies are in `fixtures/spec-1.9/`, with `MANIFEST.json`, whose `supersedes`
block restates D07 for a 1.9 verifier. The rounds the snapshot documents name are illustrative
Quicknet round numbers; no beacon was fetched or checked for any of them, and none needs to be.

**The entry-set digest (§6.2g).** The empty set of a close of the open at `seq` 2 — 41 bytes:

```
73636f7263683a647261772d656e7472792d7365743a7631                   "scorch:draw-entry-set:v1"
03                                                                 u8(entryType): draw_digital_close
0000000000000002                                                   u64(drawOpenSeq)
0000000000000000                                                   u64(n)

entrySetHash -> sha256:44b1a8107ca5358201b303ed881eff084443261b9e2fa0dbf195006f6256d816
```

| Vector | The set | Bytes hashed | `entrySetHash` |
|---|---|---|---|
| ES-empty-close | none, `draw_digital_close`, `drawOpenSeq` 2 | 41 | `sha256:44b1a8107ca5358201b303ed881eff084443261b9e2fa0dbf195006f6256d816` |
| ES-empty-snapshot | none, `draw_snapshot`, `drawOpenSeq` 2 | 41 | `sha256:c61cdce263baf4a39b744ee6ab6c899d79bd2180df23232708aa478af21ce0d1` |
| ES-E01-close | E01's three digital entries (manifest `identifiers.close`) | 161 | `sha256:69789d6128a107700cf36800283f43359290c4a3746da92559694e5481f1211c` |
| ES-E01-snapshot | those three and one mail-in entry (`identifiers.snapshot`) | 201 | `sha256:c705165a56c64075e479258699d8e8b226fe9558d65ae350df1b92f5ef446c61` |
| ES-utf8-order | `U+FF61`, then `U+1F600`, `draw_snapshot`, `drawOpenSeq` 2 | 56 | `sha256:167a74344d64e95b2a2e0a1b47d9e3bb9d37d7ac030d55f9bbfc2ded242f174e` |
| ES-prefix-and-case | `A`, `a`, `ab`, `b`, `draw_snapshot`, `drawOpenSeq` 2 | 62 | `sha256:6d56590c955b477e3782ba921938bb9268af275ad1c3122451cf00ab12f7f8f4` |

**ES-utf8-order is the one to run first.** `U+FF61` is `ef bd a1` in UTF-8 and `U+1F600` is
`f0 9f 98 80`, so byte order puts `U+FF61` first; in UTF-16 `U+1F600` is `d83d de00`, so SCJ's key
order — and JavaScript's default sort — puts it first. The list in the other order has no digest
(§6.2g rule 2). ES-prefix-and-case puts a proper prefix first and upper case before lower, which no
locale-aware collation does.

**E01's close document** — 159 bytes, one line:

```
{"commitment":"draw_digital_close","documentVersion":1,"entryCount":3,"entrySetHash":"sha256:69789d6128a107700cf36800283f43359290c4a3746da92559694e5481f1211c"}

SHA-256 of those bytes -> f9bf4b47e368c5dfd439454dc5eec5a0ced4c0d10bd0c996728468cab62c2ce0
```

and its snapshot document, 176 bytes, which names drand Quicknet round 33477412 — scheduled at
Unix time 1692803367 + 3 × 33477411 = 1793235600, 2026-10-29T01:00:00Z, an hour after the
snapshot entry's `publishedAt`, which nothing here compares — and whose SHA-256 is
`b506c894e8ca8fe5b27cf77caf9250f30047c5b0a992de00f4ea81c5b9631e07`:

```
{"commitment":"draw_snapshot","documentVersion":1,"drandRound":33477412,"entryCount":4,"entrySetHash":"sha256:c705165a56c64075e479258699d8e8b226fe9558d65ae350df1b92f5ef446c61"}
```

**The close's entry** — `seq` 3, after D01's open — and **its preimage** (168 bytes):

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
7f9dcb4313b6cc311c4b4e6f6c53f589d5ce3e546db7d95dece6636afd01d08c   prevEntryHash
f9bf4b47e368c5dfd439454dc5eec5a0ced4c0d10bd0c996728468cab62c2ce0   merkleRoot: SHA256(D)
0000000000000003                                                   u64(seq)
000001a160e851c8                                                   u64(publishedAt)
0000000000000000                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
03                                                                 u8(entryType): draw_digital_close
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f   salt
00000000                                                           u32(tierCount)
0000000000000002                                                   u64(drawOpenSeq)

entryHash -> 7627e1e277bce4161b80713a1869be89e3f7988c585a263aa7ceb196d3562428
```

The snapshot that follows it, `seq` 4, hashes to
`10d96706b6337ba768b5439585b6bb5929aced6018b9ab8f6fab4597b936f1b5`.

Each row is a directory under `fixtures/spec-1.9/`, laid out as §13.13's. Every run is D01's two
entries and then two draw entries, `seq` 3 and 4; "Commitment" names only the outcomes that are not
**bound**, and "Problems" is §6.4's integrity count.

| Vector | The case | Commitment | Problems | Verdict |
|---|---|---|---|---|
| **E01** | an honest open, close and snapshot, every document offered | 2, 3 and 4 bound | 0 | 1.9: VERIFIED; 1.11: INCOMPLETE |
| **E02** | E01 without the close's document | 3 unavailable — availability, never integrity | 0 | INCOMPLETE |
| **E03** | the snapshot's document with one byte changed — `entryCount` 4 to 5, still SCJ | 4 failed at the digest; nothing in it read | 0 | FAILED |
| **E04** | a committed snapshot document whose members are not in SCJ's order | 4 malformed: not the SCJ bytes of what it says | 0 | FAILED |
| **E05** | a snapshot whose slot commits the close's honest document | 4 malformed: its `commitment` names another type | 0 | FAILED |
| **E06** | a committed snapshot document declaring `documentVersion` 2 | 4 unsupported — capability | 0 | INCOMPLETE |
| **E07a** | a committed close document whose `entryCount` is the string `"3"` | 3 malformed | 0 | FAILED |
| **E07b** | a committed close document whose `entrySetHash` is uppercase hex | 3 malformed | 0 | FAILED |
| **E08a** | an honest close of **no** digital entries, and a snapshot of one mail-in entry | all bound; the close's empty-set digest recomputed and holding | 0 | 1.9: VERIFIED; 1.11: INCOMPLETE |
| **E08b** | a committed close document stating `entryCount` 0 with a three-entry set's digest | 3 malformed at §6.2f's step 6 | 0 | FAILED |
| **E09a** | a snapshot whose `drawOpenSeq` names the `daily_root` at `seq` 1 | all bound | 1 | FAILED |
| **E09b** | the open's snapshot at `seq` 3 and its close at `seq` 4 | all bound | 1 | FAILED |
| **E10a** | a committed snapshot document without `drandRound` — E01's four other members, exactly | 4 malformed: the round is required | 0 | FAILED |
| **E10b** | a committed snapshot document whose `drandRound` is the string `"33477412"` | 4 malformed | 0 | FAILED |
| **E10c** | a committed snapshot document whose `drandRound` is `0` | 4 malformed: round 0 is never produced | 0 | FAILED |
| **E10d** | a committed snapshot document whose `drandRound` is `true` | 4 malformed | 0 | FAILED |
| **E10e** | a committed snapshot document whose `drandRound` is 2<sup>53</sup> | 4 malformed: outside §1's range | 0 | FAILED |
| **E11a** | E01 with the snapshot's document naming round 33477413, the next one, its slot unchanged | 4 failed at the digest; nothing in it read | 0 | FAILED |
| **E11b** | a snapshot committed to round 33477413 instead: its document, slot and entry hash rebuilt | all bound | 0 | 1.9: VERIFIED; 1.11: INCOMPLETE |
| **E12** | a committed close document carrying E01's snapshot's `drandRound` | 3 malformed: a close commits no round | 0 | FAILED |

**What these catch.** A verifier that still treats a close or a snapshot as unsupported reports E01
and E08a as INCOMPLETE and misses every failure from E03 to E09b. One that reads a missing document
as a broken commitment fails E02; one that reads before the digest reports E03 as malformed or twice.
One that accepts any document whose digest holds binds E05, a close's document in a snapshot's slot,
and passes E04. One that treats an unknown `documentVersion` as a defect fails E06. One that coerces
types passes E07a and E07b. One that never checks the empty set passes E08b — and one that thinks it
can check a NON-empty set here has a list no directory of these holds. One that does not read `drawOpenSeq` against
the chain passes E09a, and one that checks only what the publisher's own chain check does passes
E09b. **The round:** one that implements the snapshot without it binds E10a — whose bytes are what
E01's snapshot document would be without the member — one that coerces it passes E10b and E10d,
and one without its range passes E10c and E10e. E11a and E11b are one document under two slots:
naming another round is other bytes, so against E01's slot it is a failed digest, and only as
another entry is it a commitment, which is the only way a restated round can appear. One that
gives the close a round fails E01, whose close document has none, or passes E12. **And nothing
about a `draw_open` or a `card_issuance` moved:** every vector of §13.12 and §13.13 but D07 says
what it said, and E01's open is D01's.

**Read by a 1.11 verifier, every row above also reports two sets not obtained.** 1.11 makes every
supported close and snapshot owe its published entry set (§9.7, C12), and no directory here holds one
— 1.9 defined none, and E01's illustrative identifiers are not §6.2j's form, so no conforming page
could carry them. So both sets are availability beside whatever the row found, and the three rows
that verified read INCOMPLETE: a run that recomputed neither digest is not a pass. The other
verdicts stand. `fixtures/spec-1.11/MANIFEST.json`'s `supersedes` block restates all twenty; no byte
here changed. **Read by a 1.14 verifier, the close's set reads sealed instead** (§6.2h, §9.7): owed
by nothing, so only the snapshot's is not obtained; every verdict still stands, and
`fixtures/spec-1.14/MANIFEST.json`'s `supersedes` block restates all twenty again (§13.19).

### 13.15 The Genesis rarity ladder (1.10)

**Where they come from.** One synthetic ledger — sixteen cards over all six tiers, five holders, one
of them a disclosed company account, its rows deliberately listed out of tier order — was run
through **the publisher's own publish path**, read-only:
its leaf builder, its tier-statistics builder and coarsening, its tree, its entry encoder, its
leaf-set and entries-document encoders, and its proof builder, served as its proof route serves
it. Every leaf hash, holder commitment, the root, the tier statistics and each preimage below were
rebuilt from this document's prose with nothing but SHA-256 and big-endian integers, and agree byte
for byte. The publisher's statistics builder put the tiers in the ladder's order on its own; its
entry encoder checks neither the order nor the names, so R02's and R03's arrays were handed to it
as given. Holders, editions, hashes and salt are synthetic; nothing here measures a published
chain. The machine-readable copies are in `fixtures/spec-1.10/`, with `MANIFEST.json`, which
carries the whole ledger, every leaf, the three preimages as labelled segments, and a `supersedes`
block restating §13.12's V03 for a 1.10 verifier.

**R01's tier tail** — the bytes after `u32(len(salt)) || salt` in its 412-byte preimage, whose
`merkleRoot` is `c69a4b1127a1201cd40c2fe9d206715abe17ca19258fa4ed17efee9312af30f8`, `leafCount`
16, `publishedAt` 1792382400321 and salt `606162…7f` (32 bytes, 0x60 to 0x7f):

```
00000006                                                           u32(tierCount)
00000006 636f6d6d6f6e         0000000000000005 0000000000000004 0000000000000002 0000000000000000   common    5  4  2  0
00000008 756e636f6d6d6f6e     0000000000000004 0000000000000004 0000000000000001 0000000000000001   uncommon  4  4  1  1
00000004 72617265             0000000000000003 0000000000000000 0000000000000000 0000000000000001   rare      3  0  0  1
00000004 65706963             0000000000000002 0000000000000000 0000000000000000 0000000000000000   epic      2  0  0  0
00000006 6c6567656e64         0000000000000001 0000000000000000 0000000000000000 0000000000000000   legend    1  0  0  0
00000008 69676e6974696f6e     0000000000000001 0000000000000000 0000000000000000 0000000000000000   ignition  1  0  0  0

entryHash -> 543c8149d7d0aa79e3847af99373e731e4bbc81b84b77ed7ace885622df6a36c
```

Each line is `lp(utf8(tier))`, then `cards`, `distinctHolders`, `topHolderCards` and
`companyCards`. Four tiers are held by fewer than three customer accounts and carry §6.2b's
sentinel pair; `uncommon` has three customers and the company account, so its exact count is the
total, 4. With `epic` and `legend` exchanged the same entry hashes to
`103e132db2dcc31163b9405bf3063a27fbc23260529d00cf8479785776ebd1b7` (412 bytes); with `ignition`
renamed `mythic`, to `73ebb84476e8a25e98b7d7fe5f2307e3b6d6bcffccd2635d45aeae3e19205575` (410
bytes).

Each row is a directory under `fixtures/spec-1.10/`, holding `entries.json` and, for R01, the
leaf set and two inclusion proofs as the publisher serves them. "Problems" is §6.4's integrity
count.

| Vector | The case | Expected | Problems | Verdict |
|---|---|---|---|---|
| **R01** | the publisher's daily root over all six tiers, its leaf set, and proofs for an `epic` card (leaf 12 of 16) and the `ignition` card (leaf 15) | entry supported, reproduces, every §6.2a rule run; leaf set bound; both proofs verified and bound | 0 | VERIFIED |
| **R02** | R01's statistics with `epic` and `legend` exchanged, hashed as published | entry 1 malformed: `epic` follows `legend` | 1 | FAILED |
| **R03** | R01's statistics with `ignition` renamed `mythic` | entry supported, reproduces; that line's order not checked — a capability limit | 0 | INCOMPLETE |

**And one 1.7 row reads differently.** §13.12's V03 is a format-3 daily root whose second tier is
`chase`. Its bytes are unchanged and its hash still reproduces; to a 1.10 verifier `chase` is
outside the ladder, so the order of that line is not checked, and the verdict moves from VERIFIED
to INCOMPLETE. §13.9's two `chase` hash vectors keep their class and their hashes.

**What these catch.** A verifier still holding 1.9's enum reports R01 as INCOMPLETE, leaves both
proofs unbound, and cannot refuse R02 — which was exactly the defect: an honest current daily root,
and every card proof against it, unverifiable. One that sorts the tiers alphabetically refuses R01.
One that maps the retired names onto the new ones passes V03, over an order the publisher never
wrote. One that treats an unknown name as integrity fails R03 and accuses a chain a later revision
may read; one that skips the line silently verifies R03, over a rule that did not run. **And
nothing else moved:** every vector of §13.12 but V03, and every vector of §13.13 and §13.14, says
what it said, because none of them publishes a tier.

### 13.16 The published entry set (1.11)

**Where they come from.** Every value was produced by **the publisher's own code**,
read-only and with no database — its public-identifier
function, its entry-set digest and the two document builders, its entry encoder, its entries
document, and its entry-set page builder, walked as its route serves it: no cursor first, then each
page's `nextAfter`. Every adversarial page is an honest page with the one change its row names,
re-serialized as the route serializes. **Independently**, every public identifier, digest, document,
slot and entry hash was rebuilt from this document's prose in Python with `hashlib`, `struct` and
`uuid` alone, and agrees byte for byte. Entries 1 and 2 and the open's document are §13.14's E01,
byte for byte. The code keys are synthetic. The machine-readable copies are in
`fixtures/spec-1.11/`, with `MANIFEST.json`, whose `supersedes` block restates every §13.14
vector for a 1.11 verifier.

**Public entry identifiers (§6.2j).**

| Code key | Public entry identifier |
|---|---|
| `0192f0a0-1234-7abc-8def-0000000000d1` | `ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc` |
| `0192f0a0-1234-7abc-8def-0000000000d2` | `9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781` |
| `0192f0a0-1234-7abc-8def-0000000000d3` | `6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5` |
| `0192f0a0-1234-7abc-8def-0000000000a1` | `9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071` |
| `0192f0a0-1234-7abc-8def-0000000000ee` | `e00f638d4d01a15bc8e2171dc79d198fde048bc19c055bba43c887d75ec1dec2` |

The first three are the promotion's digital entries, the fourth its one mail-in entry, and the fifth
an entry of no set here. **Their byte order is not their keys' order** — the digest decides it: the
close's set is `6d5b…`, `9874…`, `ebfe…`, and the snapshot's puts the mail-in `9a09…` third.

**The entry-set digest over them (§6.2g),** `drawOpenSeq` 2:

| Vector | The set | Bytes hashed | `entrySetHash` |
|---|---|---|---|
| ES-public-close | the three digital entries, `draw_digital_close` | 245 | `sha256:3aeb1bb3f7848fbde1ab5136eacd0958d1153f392c8bb7bd21d16dc001f8715e` |
| ES-public-snapshot | those three and the mail-in entry, `draw_snapshot` | 313 | `sha256:84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71` |
| ES-public-one | the mail-in entry alone, `draw_snapshot` | 109 | `sha256:6bd561c903946c497617c1f823568c4bbab14efaca5006ef0aef923fa391f1d9` |
| ES-publisher-five | the five identifiers the publisher's own page test builds, `draw_snapshot` | 381 | `sha256:5ddf0dff98c248d07a1f9a7ff7406038289de406e512e1288729838c2e6eca80` |

Each identifier is 64 bytes behind a `u32` length of `00000040`, so a set of `n` hashes `41 + 68n`
bytes.

**The honest documents.** The close's, 159 bytes, whose SHA-256 is
`36418d36d50b57970bf49712675c1bad5ee748b97393430d26ce994ca05f27cd`:

```
{"commitment":"draw_digital_close","documentVersion":1,"entryCount":3,"entrySetHash":"sha256:3aeb1bb3f7848fbde1ab5136eacd0958d1153f392c8bb7bd21d16dc001f8715e"}
```

and the snapshot's, 176 bytes, naming §13.14's round 33477412, whose SHA-256 is
`7f73e6e8f14be2994398ae429a297b9e93cf6df0beb6fa7e9c3630281d6c5b3b`:

```
{"commitment":"draw_snapshot","documentVersion":1,"drandRound":33477412,"entryCount":4,"entrySetHash":"sha256:84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71"}
```

The close's entry, `seq` 3, hashes to
`504ee4eb7e0cc5cf9c7eb96213f4f24f6fd9ab5a4dadc6357d4e3cf045723634`, and the snapshot's, `seq` 4, to
`eb178380ce08c8cd7a5f2d4f3a3aa6bffdcbf5b8282a923e6d95dbbc0fdd47c9` — §13.14's preimage layout with
those slots.

**A page.** The first page of the snapshot's set at `limit` 2, exactly as the publisher serves it:

```
{"documentVersion":1,"commitment":"draw_snapshot","seq":4,"drawOpenSeq":2,"entryCount":4,"entrySetHash":"sha256:84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71","after":null,"limit":2,"entries":["6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5","9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781"],"nextAfter":"9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781"}
```

Its second answers `after=9874…`, holds `9a09…` and `ebfe…` — two, its limit — and its `nextAfter`
is `null`: a full page can be the last.

Each row is a directory under `fixtures/spec-1.11/`: `entries.json`, the three commitment
documents, and the entry-set pages saved as `entry-set-<seq>-<page>.json`, page 1 first — a name the
reference verifier reads, because a saved page answers the walk's Nth request only if the order it
was fetched in survives. Every run is E01's first two entries and a close and a snapshot of the sets
above at `seq` 3 and 4, all three documents bound, and no chain problem; "Entry set" names only the
outcomes that are not **recomputed**.

| Vector | The case | Entry set | Verdict |
|---|---|---|---|
| **S01** | the close's set in one page at the default limit, the snapshot's in two at limit 2 | 3 and 4 recomputed | VERIFIED |
| **S02** | a close of no digital entries — one empty page — and a snapshot of the one mail-in entry | 3 and 4 recomputed | VERIFIED |
| **S03** | S01's sets in three pages of one and in pages of three and one | 3 and 4 recomputed | VERIFIED |
| **S04** | S01 without the snapshot's second page | 4 unavailable: a page not obtained | INCOMPLETE |
| **S05** | S01 with no page of either set — the artifact not published | 3 and 4 unavailable | INCOMPLETE |
| **S06** | the snapshot's first page served again as its second | 4 failed: page 2 does not answer the cursor | FAILED |
| **S07** | the snapshot's second page begins with the first page's last identifier | 4 failed: a duplicate across the boundary | FAILED |
| **S08** | the close's first two identifiers exchanged | 3 failed: out of order | FAILED |
| **S09** | one of the close's identifiers in upper case | 3 failed: malformed | FAILED |
| **S10** | the snapshot's first page claiming to be its last | 4 failed: two identifiers under a count of four | FAILED |
| **S11** | a fourth identifier in the close's three-entry set | 3 failed: beyond the count | FAILED |
| **S12** | the close's set with one identifier replaced by another entry's, still three and in order | 3 failed: the recomputed digest is not the committed one | FAILED |
| **S13** | the snapshot's second page stating `entryCount` 5 | 4 failed: the count changed mid-walk | FAILED |
| **S14** | the snapshot's second page stating another set's digest | 4 failed: the digest changed mid-walk | FAILED |
| **S15** | the snapshot's first page empty, naming a next page | 4 failed: a continuation is full | FAILED |
| **S16** | the snapshot's second page answering the cursor and restarting the set | 4 failed: out of order across pages | FAILED |
| **S17** | the snapshot's pages declaring `documentVersion` 2 | 4 unsupported — capability | INCOMPLETE |
| **S18** | the close's page stating another set's digest beside the honest identifiers | 3 failed: the pages misstate the commitment | FAILED |
| **S19** | the close's page naming `draw_snapshot` | 3 failed: another type | FAILED |
| **S20** | S01, and a page offered as the set of the `daily_root` at `seq` 1 | 1 failed: a type that commits no set | FAILED |

**What these catch.** A verifier that trusts the digest a page states passes S12 — every page rule
holds there, and the page states the committed digest — and fails S18, whose identifiers are honest.
One that recomputes over the pages it did obtain passes S04 or S10 over half a set. One that reads a
missing set as an empty one, or as a broken one, fails S05. One that follows `nextAfter` without
asking whether the page answered the request accepts S06's loop; one that checks order within a page
and not across pages passes S07 and S16; one that sorts or merges passes S07 and S08; one that
case-folds passes S09. One that does not hold the walk to its stated count passes S11; one that lets
the count or digest change between pages passes S13 and S14; one that accepts an empty page with a
continuation (S15) can be held on an endless walk by a hostile origin, each empty page naming a later
cursor. One that treats an unknown page version as a
defect fails S17. **And nothing before moved:** every byte of §13.1–§13.15 is unchanged; §13.14's
twenty runs report their two sets as not obtained, as the paragraph after its table says.

**Read by a 1.14 verifier** (§13.19): S05's close's set is sealed, not unavailable — its verdict, with
the snapshot's set still not obtained, stays INCOMPLETE; and every other row, which offers the close's
set, is walked and recomputed exactly as above, so each row whose close's set recomputes — S01–S04,
S06, S07, S10, S13–S17 and S20 — also carries §9.7's publisher obligation note for its close, as
every §13.17 row does. No verdict here moves. *(These are 1.11's closes, digested over
public identifiers; a 1.14 publisher digests a close over sealed ones and publishes neither.)*

### 13.17 The voiding (1.12)

**Where they come from — the order is the point.** Every value below was built from this
document's prose alone — §6.3's preimage, §6.2k's document, §6.2g's digest and §9.7's page — with
SHA-256, big-endian integers and a JSON writer, by a script that read neither this repository's
verifier nor the publisher's code; and every expectation was written from §6.2f, §6.2k, §6.4, §9.6,
§9.7 and §12. The base run is §13.16's S01, byte for byte: entries 1 to 4, the open's, close's and
snapshot's documents, and both entry sets, every one bound and recomputed. **Only then**, with the
verifier implemented from this document, **the publisher's own code**
was run over the same bytes, read-only, as a witness: its entry encoder
reproduces every entry hash below; its void document builder rebuilds every document whose members
§6.2k admits, byte for byte, and refuses every `reason` and `voidedFrom` §6.2k makes malformed; and
its chain check in code asks §6.4's questions of a void and none of C13's, which its database asks —
a half of the publisher this exercise did not run. `fixtures/spec-1.12/MANIFEST.json` keeps what the
publisher said apart from what is expected. One construction from the prose and a witness: **not**
the independent-implementer exercise of §13.1–§13.7.

**W01's void document** — 147 bytes, one line, whose SHA-256 is
`4849072477039b78bf8cdb9b8fb2277aae657c6face555fea908bd382b6795e1`:

```
{"commitment":"draw_void","documentVersion":1,"drandRound":33477412,"reason":"prize_unavailable","snapshotSeq":4,"voidedFrom":"snapshot_committed"}
```

It voids S01's snapshot at `seq` 4, which committed round 33477412, scheduled at 1793235600000 ms
(2026-10-29T01:00:00Z, §13.14). **Its entry** — `seq` 5, after that snapshot — published at
1793233800321 ms, half an hour before the round by the publisher's clock, and **its preimage** (168
bytes):

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
eb178380ce08c8cd7a5f2d4f3a3aa6bffdcbf5b8282a923e6d95dbbc0fdd47c9   prevEntryHash: S01's snapshot
4849072477039b78bf8cdb9b8fb2277aae657c6face555fea908bd382b6795e1   merkleRoot: SHA256(D)
0000000000000005                                                   u64(seq)
000001a185104c81                                                   u64(publishedAt)
0000000000000000                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
06                                                                 u8(entryType): draw_void
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf   salt
00000000                                                           u32(tierCount)
0000000000000002                                                   u64(drawOpenSeq)

entryHash -> 0870e10203b8456a50ec75f7c2c2628da03588a557a16b5eed8afa325995ada7
```

**W02's document**, at both of §6.2k's positive boundaries — a 40-character reason and the other
state — 166 bytes, whose SHA-256 is
`afcc90459e6ecb111b0c0f0bebd20ca6d70c341ad594303644a78d91c20b7a81`; its entry is published at
1793235599999 ms, one millisecond before the round:

```
{"commitment":"draw_void","documentVersion":1,"drandRound":33477412,"reason":"snapshot_attestation_unavailable_in_time","snapshotSeq":4,"voidedFrom":"awaiting_round"}
```

Each row is a directory under `fixtures/spec-1.12/`, laid out as §13.16's: `entries.json`, the
commitment documents offered and the entry-set pages offered. Unless the row says otherwise the run
is S01's four entries and a void at `seq` 5, every document and set of S01 is bound and recomputed,
and "a self-consistent" entry is one whose stored hash is its §6.3 hash. "Found" is the one finding
that decides the row; "C13" is §6.2k's outcome for each supported void.

| Vector | The case | Found | C13 | Verdict |
|---|---|---|---|---|
| **W01** | an honest void, its document offered | nothing | 5 held | VERIFIED |
| **W02** | a void from `awaiting_round`, its reason exactly 40 characters, published 1 ms before its round | nothing | 5 held | VERIFIED |
| **W03** | W01 without the void's document — what the publisher's route serves today (§9.6) | 5's document unavailable | 5 unavailable | INCOMPLETE |
| **W04** | W01, the void's stored `entryHash` altered | entry 5 does not reproduce under the v4 preimage | 5 held | FAILED |
| **W05** | W01's void beside a document restating its reason | 5 failed at the digest; nothing in it read | 5 incomplete: C11's finding counts | FAILED |
| **W06** | a self-consistent void whose slot is that restated document's digest, beside W01's document | 5 failed at the digest; the entry reproduces | 5 incomplete: C11's finding counts | FAILED |
| **W07** | a self-consistent void whose document names `seq` 3, the close | C13: seq 3 is not a snapshot | 5 failed | FAILED |
| **W08** | two promotions — open 2, close 3, open 4, close 5, snapshots 6 and 7 — and open 4's void at `seq` 8 naming snapshot 6, open 2's | C13: another open's snapshot; every lifecycle rule holds | 8 failed | FAILED |
| **W09** | a self-consistent void whose document names round 33477413 | C13: its snapshot committed 33477412 | 5 failed | FAILED |
| **W10** | a self-consistent void whose `drawOpenSeq` is 3, the close | §6.4: follows an entry that is not a `draw_open` | 5 incomplete: the open comparison not run | FAILED |
| **W11** | a void at `seq` 4 and its open's snapshot after it at 5; the void's document withheld | §6.4: a void before its open's snapshot | 4 unavailable | FAILED |
| **W12** | an open, its close and a void, no snapshot anywhere; the void's document withheld | §6.4: a void without its open's snapshot | 4 unavailable | FAILED |
| **W13** | W01, then a second void of the same open at `seq` 6, its document offered | §6.4: a second void of one open, at 6 | 5 and 6 held | FAILED |
| **W14a** | a committed void document whose `reason` is `Prize unavailable` | 5 malformed: not a slug | 5 incomplete: C11's finding counts | FAILED |
| **W14b** | … whose `reason` is 41 characters | 5 malformed: not a slug | 5 incomplete: C11's finding counts | FAILED |
| **W14c** | … whose `reason` is `prize_unavailable_` | 5 malformed: not a slug | 5 incomplete: C11's finding counts | FAILED |
| **W14d** | … whose `reason` is empty | 5 malformed: not a slug | 5 incomplete: C11's finding counts | FAILED |
| **W15** | … whose `voidedFrom` is `drawn` | 5 malformed | 5 incomplete: C11's finding counts | FAILED |
| **W16a** | … declaring `documentVersion` 2 | 5 unsupported — capability | 5 incomplete: capability | INCOMPLETE |
| **W16b** | … whose `documentVersion` is the string `"1"` | 5 malformed: the frozen envelope | 5 incomplete: C11's finding counts | FAILED |
| **W17** | W01's void relabelled `formatVersion` 3 | entry 5 malformed: format 3 is closed | none owed | FAILED |
| **W18a** | W01's void publishing `leafCount` 1 | entry 5 malformed | none owed | FAILED |
| **W18b** | W01's void publishing a populated `tierStats` | entry 5 malformed | none owed | FAILED |
| **W19a** | W01's void without `drawOpenSeq` | entry 5 malformed: required | none owed | FAILED |
| **W19b** | W01's void publishing `drawOpenSeq` 0 | entry 5 malformed | none owed | FAILED |
| **W20** | a self-consistent void whose `prevEntryHash` is not the snapshot's `entryHash` | §6.4: a link mismatch at 5 | 5 held | FAILED |
| **W21** | a self-consistent void published exactly at its round's scheduled instant | C13: the publisher's clock | 5 failed | FAILED |
| **W22** | a self-consistent void whose slot commits the snapshot's honest document, offered | 5 malformed: `commitment` names another type | 5 incomplete: C11's finding counts | FAILED |
| **W23** | W01, and a page offered as the entry set of the void | a set offered for a type that commits none | 5 held | FAILED |
| **W24a** | a committed void document naming `snapshotSeq` 2, its open | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **W24b** | a committed void document naming `snapshotSeq` 5, itself | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **W25** | W01 with `seq` 5 a format-4 entry of the unregistered type `draw_result`, and a document offered for it | entry 5 an unsupported type — capability; the document not compared | none owed | INCOMPLETE |
| **W26** | W01 with the snapshot at `seq` 4 publishing `leafCount` 1 | entry 4 malformed; whether the void follows a snapshot, not run | 5 incomplete: the snapshot named was refused | FAILED |
| **W27** | W01 without the snapshot's document | 4's document unavailable; its set has nothing to be held to | 5 unavailable: the round not compared | INCOMPLETE |

**What these catch.** A verifier that still treats byte 6 as unregistered reports W01 as
INCOMPLETE and cannot tell W04 from it. One that hashes the void under
another byte, or without the format-4 tail, fails W01. One that reads a missing void document as a
broken one fails W03, today's publisher. One that binds a void's document and stops there passes
W07, W08, W09 and W21; one that checks only the snapshot's type passes W08; one that never compares
the round passes W09; and one that compares the opens again after §6.4 refused the void's reports
W10 twice. One that lets an equal
instant pass passes W21 — and one that reports W02's pass as proof that the voiding preceded its
round overclaims, because W02 is exactly what a dishonest clock would also write. One that accepts
any string as a reason passes W14a–W14d. One that skips step 6 passes W24a and
W24b, and one that checks the lifecycle from the documents instead of the chain cannot see W11 and
W12, whose documents are withheld. One that drops a refused snapshot from the run reports more than
W26's one problem. One that treats a name after `draw_void` as integrity fails W25, which a
later revision may register. **And nothing earlier moved:** no vector of §13.12–§13.16 carries byte
6, so every one says what it said.

### 13.18 RFC 3161 confirmation (1.13)

**Where they come from — the order is the point.** This section's rules (§10.3) were written first,
from RFC 3161, RFC 5652, RFC 5280, RFC 2634 and RFC 5035 and from the publisher's published bundle
(§10.2), and every expectation below was written from them, never by running a verifier. The bytes
come from implementations this repository's verifier shares no code with: every certificate was
built by `cryptography`, from keys derived from fixed labels, RSA certification authorities, fixed
serials and fixed dates, under an organisation that says it certifies nothing; every token's CMS
`SignedData` — its signed attributes, its ESS attribute and its signature — is OpenSSL's
(`openssl cms -sign`), over a `TSTInfo` written from RFC 3161 §2.4.2; and **T12's every byte is
OpenSSL's own timestamp authority's** (`openssl ts -reply`). The forgeries OpenSSL will not make —
T23's signature by another key, T24's content altered after signing, T26's certificate swapped under
its ESS attribute — are its output, edited. The three trust roots the vectors supply are in
`fixtures/spec-1.13/roots/`; no private key is in this repository. **OpenSSL's `ts -verify` was then
run over every token as a witness**, kept in `MANIFEST.json`'s `opensslWitness` apart from `expect`.
It agrees wherever it asks the question this section asks, and it asks fewer: it accepts T39's and
T40's out-of-range accuracy, T44's SHA-1 signature, T45's critical extension and T47's trailing zero,
all of which this document refuses; it cannot read T43's valid RSASSA-PSS signature and calls it a
signature failure — §0.3's inversion, in a mature implementation; and it knows nothing of
`confirmedAt`, `publishedAt` or a round. **The publisher's own verifier was then run over every token too** —
read-only, kept in `publisherWitness`. It reads
the token alone, never the bundle's `certificateChain`, `attestedHash` or `confirmedAt` nor the
entry's `publishedAt`, so it verifies T33, T35, T36, T37 and T37b, whose faults are in the row, and
refuses T07 and T42, whose certificates are in the bundle. Where it asks this section's question it
agrees, except that it accepts T45's critical extension and T47's trailing zero and calls T46's
version 2 malformed; and its answer for every row of T60 and T67 is §10.3.7's. No expectation was
changed because of either witness. And **1.12's reference verifier** was run over every vector before a line
of this revision's verifier
was written: the last column is what it said.

**The runs.** A row marked *one* is W01's entry 1 alone — §13.9's zero-leaf format-3 `daily_root`,
`seq` 1, published at 1791936000000 ms (2026-10-14T00:00:00Z) — and an anchor bundle for it, every
token stamping that entry's hash. A row marked *W01* is §13.17's W01, byte for byte, and a bundle for
the entry the row names. **The roots** are the files supplied as trust roots: **A**,
`root-a.pem`, the root every honest token chains to; **B**, `root-b-self-made.pem`, another root
entirely; **—**, none. Unless the row says otherwise, the token is TSA A's — ECDSA P-256 under root
A, `ecdsa-with-SHA256`, ESS v2 — its `genTime` is `20261014000500.2509Z` with an accuracy of one
second, and the row's `confirmedAt` is 1791936300250: the `genTime` truncated, where rounding would
give …251. "Check" is the one §10.3.1 check that decided the anchor.

| Vector | The case | Run | Roots | Anchor (C14) | Check | Verdict | 1.12 said |
|---|---|---|---|---|---|---|---|
| **T01** | an honest token | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T02** | T01, no root supplied | one | — | untrusted: no root supplied | 12 | VERIFIED | VERIFIED, counted |
| **T03** | T01, only root B supplied | one | B | untrusted | 12 | VERIFIED | VERIFIED, counted |
| **T04** | TSA B, under self-made root B, which the token carries | one | A | untrusted | 12 | VERIFIED | VERIFIED, counted |
| **T05** | a TSA under a root whose subject is root A's and whose key is not, which the token carries | one | A | untrusted | 12 | VERIFIED | VERIFIED, counted |
| **T06** | TSA A2 — RSA 2048, `sha256WithRSAEncryption` — under intermediate A1, both in the token | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T07** | T06 with A1 only in the bundle's `certificateChain` | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T08** | T06 with A1 nowhere | one | A | untrusted: no issuer found | 12 | VERIFIED | VERIFIED, counted |
| **T09** | a TSA issued by a certificate root A made with `cA` FALSE | one | A | untrusted | 12 | VERIFIED | VERIFIED, counted |
| **T10** | an ECDSA P-384 TSA, `ecdsa-with-SHA384` | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T11** | TSA A2 with SHA-512, `sha512WithRSAEncryption` | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T12** | **OpenSSL's TSA**: TSA A2 and A1, ESS v1 (SHA-1), accuracy 1.5001 s, `genTime` its own clock's | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T20** | a bare `TSTInfo`, no CMS | one | A | failed: not a `TimeStampToken` | 2 | FAILED | VERIFIED, counted |
| **T21** | `SignedData` with the `TSTInfo` and no `SignerInfo` — 1.12's own test token | one | A | failed: not exactly one signer | 2 | FAILED | VERIFIED, counted |
| **T22** | a T06-shaped token, its signature's last eight bytes zeroed | one | A | failed: the signature | 6 | FAILED | VERIFIED, counted |
| **T23** | T01's signed attributes re-signed by a key no certificate names | one | A | failed: the signature | 6 | FAILED | VERIFIED, counted |
| **T24** | T01 with `TSTInfo.serialNumber` incremented after signing | one | A | failed: the content | 7 | FAILED | VERIFIED, counted |
| **T25** | no ESS attribute (`openssl cms -sign` without `-cades`) | one | A | failed: malformed | 2 | FAILED | VERIFIED, counted |
| **T26** | signed as TSA A′ — TSA A's key, no extended key usage — then given TSA A's certificate and `sid` | one | A | failed: the binding | 8 | FAILED | VERIFIED, counted |
| **T27** | a signer with no extended key usage | one | A | failed: the purpose | 9 | FAILED | VERIFIED, counted |
| **T28** | a signer whose `timeStamping` is not marked critical | one | A | failed: the purpose | 9 | FAILED | VERIFIED, counted |
| **T29** | a signer whose extended key usage adds `serverAuth` | one | A | failed: the purpose | 9 | FAILED | VERIFIED, counted |
| **T30** | a signer whose key usage is `keyCertSign` alone | one | A | failed: the purpose | 9 | FAILED | VERIFIED, counted |
| **T31** | a signer whose certificate expired before `genTime` | one | A | failed: the validity | 9 | FAILED | VERIFIED, counted |
| **T32** | a token over `00…01` | one | A | failed: the imprint | 3 | FAILED | FAILED |
| **T33** | T01's token, `attestedHash` `00`×32 | one | A | failed: not the entry | 3 | FAILED | FAILED |
| **T34** | a SHA-512 imprint | one | A | failed: the imprint's algorithm | 3 | FAILED | FAILED |
| **T35** | T01's token, `confirmedAt` 1791936300251 | one | A | failed: `confirmedAt` | 10 | FAILED | VERIFIED, counted |
| **T36** | T01's token, `confirmedAt` null | one | A | failed: `confirmedAt` | 10 | FAILED | VERIFIED, counted |
| **T37** | `genTime` `20261013235958Z`, accuracy 1 s: *G* + *A* is a second before `publishedAt` | one | A | failed: before its entry | 11 | FAILED | FAILED, **still counted** |
| **T37b** | `genTime` `20261013235958.9Z`, no accuracy: *G* + 1 s is before `publishedAt` | one | A | failed: before its entry | 11 | FAILED | FAILED, still counted |
| **T38** | `genTime` `20261013235959.5Z`, no accuracy: *G* is before `publishedAt`, *G* + 1 s is not | one | A | confirmed | — | VERIFIED | **FAILED** |
| **T38b** | W01's entry 2, published at …00.123Z, stamped `20261015000000Z` with no accuracy | W01 | A | confirmed | — | VERIFIED | **FAILED** |
| **T39** | accuracy `{ seconds 1, millis 0 }` | one | A | failed: malformed | 2 | FAILED | VERIFIED, counted |
| **T40** | accuracy `{ millis 1000 }` | one | A | failed: malformed | 2 | FAILED | VERIFIED, counted |
| **T41** | no certificate in the token (`-nocerts`) and no `certificateChain` | one | A | unavailable: no signer certificate | 5 | INCOMPLETE | VERIFIED, counted |
| **T42** | T41's token, TSA A's certificate in the bundle's `certificateChain` | one | A | confirmed | — | VERIFIED | VERIFIED, counted |
| **T43** | TSA A2 signing with RSASSA-PSS | one | A | incomplete: the algorithm | 4 | INCOMPLETE | VERIFIED, counted |
| **T44** | a SHA-1 `digestAlgorithm`, `ecdsa-with-SHA1` | one | A | incomplete: the algorithm | 4 | INCOMPLETE | VERIFIED, counted |
| **T45** | a `TSTInfo` extension marked critical | one | A | incomplete: the extension | 2 | INCOMPLETE | VERIFIED, counted |
| **T46** | `TSTInfo.version` 2 | one | A | incomplete: the version | 2 | INCOMPLETE | VERIFIED, counted |
| **T47** | `genTime` `20261014000500.250Z`, a fraction ending in `0` | one | A | failed: malformed | 2 | FAILED | VERIFIED, counted |
| **T48** | T01's row, and a `failed` row whose token's signature is zeroed | one | A | confirmed; the `failed` row not asked | — | VERIFIED | VERIFIED, one counted |

**What an anchor shows about a round** (§10.3.7). **T60** is W01 with a bundle for entry 4, its
snapshot, which committed round 33477412, scheduled at 1793235600000 ms — 2026-10-29T01:00:00Z, *T*
below. The bundle holds seven confirmed rows from TSA A, one per case; **T61** is T60 with no root
supplied, where every row is untrusted and none establishes anything. **T67** is W01 with a bundle
for entry 5, its void, which names the same round.

| Vector | Row | `genTime` | Accuracy | *G* + *A* against *T* | §10.3.7 |
|---|---|---|---|---|---|
| T60 | narrow | `20261029001000Z` | 1 s | 00:10:01, before | **established** |
| T60 | no accuracy | `20261029001000Z` | — | no bound | no accuracy |
| T60 | broad | `20261029001000Z` | 3600 s | 01:10:00, after | reaches the round |
| T60 | equal | `20261029005959Z` | 1 s | 01:00:00, **equal** | reaches the round |
| T60 | micros | `20261029005959.999Z` | 999 µs | 00:59:59.999999, before | **established** |
| T60 | all three | `20261029005958Z` | 1 s 999 ms 999 µs | 00:59:59.999999, before | **established** |
| T60 | after | `20261029010005Z` | 1 s | 01:00:06, after | reaches the round |
| T61 | every row | as T60 | as T60 | — | not confirmed |
| T67 | the void | `20261029004000Z` | 500 ms | 00:40:00.5, before | **established** |

Every one of these is VERIFIED: an anchor that does not show the round is not a finding. **1.12
counted all seven of T60's rows** and said nothing about the round — it has no rule that could.

**What these catch.** A verifier that counts an anchor on its imprint — 1.12 — counts T04, T05 and
T20–T31. One that verifies the signature and trusts the token's own certificates passes T04 and T05;
one that trusts the operating system's store, or treats a carried root as a root, has no T02; one
that finds a root by its name and not its key passes T05; one that does not hold an intermediate to
`cA` passes T09. One that verifies the signature and never compares `messageDigest` passes T24, and
one that ignores the ESS attribute passes T26 — exactly the substitution it prevents. One that
accepts any signer passes T27–T30, and one that ignores the signer's validity passes T31. One that
rounds `confirmedAt` fails T01. One that reads an absent accuracy as zero establishes T60's *no
accuracy* row, and one that lets equality pass establishes its *equal* row. One that compares
`genTime` with `publishedAt` and ignores the second RFC 3161 allows fails T38 and T38b, honest
tokens. One that reads PSS, SHA-1, an unknown critical extension or a future version as integrity
fails T43–T46, which may be perfectly good, and one that judges a `failed` row fails T48. **And
nothing earlier moved:** no vector of §13.12–§13.17 carries an `rfc3161` anchor, so every one says
what it said; the dev chain's two FreeTSA rows are untrusted under every root this repository holds,
which is what they are.

### 13.19 The sealed close (1.14)

**Where they come from — the order is the point.** Every value below was built from this
document's prose alone — §6.2l's sealed identifier, §6.2g's digest, §6.2h's document, §6.3's
preimage and §9.7's page — in Python with `hashlib`, `struct`, `json` and `uuid`, by a script that
imports neither this repository's verifier nor the publisher's code, and which first rebuilt §13.16's
S01 entry hashes and its close's public digest as a positive control. Every expectation was written
from §6.2f, §6.2g, §6.2h, §9.7 and §12's C11–C12 before the verifier could read a sealed close; 1.13's
verifier, unchanged, was then run over every directory and read P01 and P02 — honest — as
INCOMPLETE (`baseline`). The publisher was read only
afterwards, as a witness: its golden sealed identifier, which §6.2l prints and the construction
here reproduces, and its route's answer for a close (`publisherWitness`); no expectation came from
it. The base run is §13.16's S01 — entries 1 and 2, the open's and the snapshot's documents and the
snapshot's two pages, byte for byte — with the close re-digested over its members' sealed
identifiers, so its slot and entry hash and the snapshot's entry hash are rebuilt; P02 is S02 without
the close's page. The entry ids are §13.16's synthetic ones. The machine-readable copies are in
`fixtures/spec-1.14/`, with `MANIFEST.json`, whose `supersedes` block restates every §13.14 vector
and §13.16's S05 for a 1.14 verifier.

**Sealed close identifiers (§6.2l).**

| Entry id | Sealed close identifier |
|---|---|
| `0192f0a0-1234-7abc-8def-0000000000d1` | `68e8a23150e2c4072e3593e3fe52a9824c5c48cd929b4d2715cd0aec8957102d` |
| `0192f0a0-1234-7abc-8def-0000000000d2` | `28daae3bbbe7b50476ea6ec6c5c649791a8c74ebf612414768d6344b0faa8fd3` |
| `0192f0a0-1234-7abc-8def-0000000000d3` | `8dddae592447f61a762a7a51cce3269f20de1075a62acbaa6e592f7ff273c9ce` |
| `0192f0a0-1234-7abc-8def-0000000000a1` | `cad331c8ed703dee981016ff168d2644ca74fa47bc0603473832671e3be1697d` |

The first three are the promotion's digital entries — the close's members, `28da…`, `68e8…`,
`8ddd…` in byte order — and the fourth its mail-in entry, which is in no close and whose sealed
identifier is used only by P10. **No sealed identifier equals any public one** (§13.16's table): the
two names of one entry share nothing a reader can test.

**The entry-set digest over them (§6.2g),** `drawOpenSeq` 2:

| Vector | The set | Bytes hashed | `entrySetHash` |
|---|---|---|---|
| ES-sealed-close | the three digital entries' sealed identifiers, `draw_digital_close` | 245 | `sha256:7e9fc4226db07b1215fb70bd2a4828417c0bed6ee90f45bf30bb5cda2d312d25` |
| ES-sealed-snapshot-wrong | all four entries' sealed identifiers, `draw_snapshot` — what no honest snapshot commits | 313 | `sha256:d816e8386cceec6717ff13d67271a691e1cf861ef483c9b0f7411c07176934fe` |

**The honest sealed close's document**, 159 bytes — §13.16's close, with the sealed digest — whose
SHA-256 is `83fb8a496f4c0ea271015a365b495d5221a13eb155fa9d7874dc5c484d431203`:

```
{"commitment":"draw_digital_close","documentVersion":1,"entryCount":3,"entrySetHash":"sha256:7e9fc4226db07b1215fb70bd2a4828417c0bed6ee90f45bf30bb5cda2d312d25"}
```

The close's entry, `seq` 3, hashes to
`2b77d1ba100d69a8ba2870f67e417fe4d65952406211091aad020b6128b8a45a`, and the snapshot's, `seq` 4 —
§13.16's document and pages, its `prevEntryHash` the new close's — to
`c50bbd6a116cb3e94fe4534fe1107074f709043e7ed6098328bbcb651ac845b3`.

Each row is a directory under `fixtures/spec-1.14/`, laid out as §13.16's. Every run is entries 1 and
2 and a close and a snapshot at `seq` 3 and 4, with no chain problem; "Commitment" and "Entry set"
name only the outcomes that are not **bound** and not, for the snapshot, **recomputed**.

| Vector | The case | Commitment | Entry set | Verdict |
|---|---|---|---|---|
| **P01** | a sealed close of three digital entries, its set not offered; the snapshot's set offered whole | all bound | 3 sealed — no finding | VERIFIED |
| **P02** | a sealed close of no digital entries, its set not offered; a snapshot of the one mail-in entry | all bound; the close's empty-set digest recomputed and holding | 3 sealed — no finding | VERIFIED |
| **P03** | P01 without the close's document | 3 unavailable — availability | 3 sealed | INCOMPLETE |
| **P04** | P01 without the snapshot's set | all bound | 3 sealed; 4 unavailable — availability | INCOMPLETE |
| **P05** | the close's document with `entryCount` 3 changed to 4, still SCJ, its slot unchanged | 3 failed at the digest; nothing in it read | 3 sealed | FAILED |
| **P06** | a close document whose `entrySetHash` is upper-case hex, its slot and entry rebuilt | 3 malformed | 3 sealed | FAILED |
| **P07** | a close document stating `entryCount` 0 beside the three-entry sealed digest, rebuilt | 3 malformed at §6.2f's step 6 | 3 sealed | FAILED |
| **P08** | P01, and a close's set offered: the three public identifiers beside the sealed digest | all bound | 3 failed: the recomputed digest is not the committed one | FAILED |
| **P09** | P01, and a close's set offered: the three sealed identifiers | all bound | 3 recomputed, with a publisher obligation note | VERIFIED |
| **P10** | a snapshot digested over its members' sealed identifiers, its pages the public ones, rebuilt | all bound | 3 sealed; 4 failed: the recomputed digest is not the committed one | FAILED |

**What these catch.** A 1.11–1.13 verifier reads P01 and P02 as INCOMPLETE — every promotion, however honest,
short of VERIFIED. One that "fixes" that by skipping C12 for every draw
entry passes P04, a snapshot whose set nobody obtained, and P10, a snapshot whose published list is
not its committed set. One that reads a sealed close as excusing its document passes P03; one that
reads a sealed digest as unchecked passes P06 and P07. One that trusts whatever close set it is handed
passes P08, and one that treats a published close set as integrity fails P09, whose arithmetic holds —
and one that says nothing about it lets a breach of §6.2h pass unremarked. **And nothing earlier
moved but this:** every §13.14 run reports its close's set sealed instead of not obtained, and
§13.16's S05 likewise; every other §13.16 row, and every §13.17 row, offers its close's set, which is
walked and recomputed as before and, where it recomputes, carries the publisher obligation note. No
verdict of §13.12–§13.18 changes, and no byte of any earlier vector.

### 13.20 OpenTimestamps confirmation (1.15)

**Built from §10.4's grammar alone**, by a script using only `hashlib` that imports neither this
repository's verifier nor the publisher. Every vector is `fixtures/dev-chain/` with one change: the
`opentimestamps` row of `anchors-1.json` — entry 1's, `attestedHash`
`1859e8ce712a485e9bf627dce2519e3d0dbf1f423d573450f7ffe35af6507005` — given the proof below as its
base64 `proof` and the `state` the table names (`confirmedAt` `null` where it is `pending`). Every
proof opens with the 31 bytes of magic, `varuint` `1`, the op `0x08` and those 32 digest bytes, so its
digest check holds and only what follows differs. `anchors-2.json` is unchanged in every vector, and
its row, `pending` with a pending-only proof, reads **pending** throughout.

**O02's proof**, 121 bytes, SHA-256 `3e9d25a9fcfad10f654ce8a391bf399f635329fee0dd21a425dd08f6c3ce01a9`:

```
004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401081859e8ce712a485e9bf627dce2519e
3d0dbf1f423d573450f7ffe35af65070050083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e6274632e6361
6c656e6461722e6f70656e74696d657374616d70732e6f7267
```

**O03's proof**, 78 bytes, SHA-256 `470acb32f9dc9e34bad5255ce79c3691cd9e70ff5303cb8d05d6d02be1d92203`:

```
004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401081859e8ce712a485e9bf627dce2519e
3d0dbf1f423d573450f7ffe35af650700500112233445566778803010203
```

**O05's proof**, 84 bytes, SHA-256 `e49da39fb2b7a4235e263b5e28e3d904b5271425bae24645d87770d6682e86b6`:

```
004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401081859e8ce712a485e9bf627dce2519e
3d0dbf1f423d573450f7ffe35af6507005000588960d73d7190109808080808080808040
```

**O06's proof**, 123 bytes, SHA-256 `9e02be5b12d79f28e1a7a75717a5d2d5df682b088b67f413af929461ccf7c128`:

```
004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401081859e8ce712a485e9bf627dce2519e
3d0dbf1f423d573450f7ffe35af6507005ff0083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e6274632e63
616c656e6461722e6f70656e74696d657374616d70732e6f726799
```

**O07's proof**, 78 bytes, SHA-256 `85b92602b2a413255ee45f71a757775b3fc0099941d2b6b75ffc6abed86e38c9`:

```
004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e8929401081859e8ce712a485e9bf627dce2519e
3d0dbf1f423d573450f7ffe35af65070050006869a0d73d71b450380897a
```

O02 is a single pending attestation of `https://alice.btc.calendar.opentimestamps.org`; O03 a single
attestation under the tag `1122334455667788`, three bytes of payload; O05 a single Bitcoin
attestation naming height 2⁶² (`4611686018427387904`); O06 a fork whose first branch is O02's
attestation and whose last item is the op `0x99`, which no table lists; O07 a single Litecoin
attestation naming height `2000000`.

| Vector | entry 1's `opentimestamps` row | Outcome | Counted | 1.14 counted | Verdict |
|---|---|---|---|---|---|
| **O01** | the dev chain as committed: `confirmed`, a pending attestation and a Bitcoin one naming height `963361` | unverified | 0 | 1 | VERIFIED |
| **O02** | `confirmed`, O02's proof | contradiction — a publisher obligation note | 0 | 1 | VERIFIED |
| **O03** | `confirmed`, O03's proof | contradiction | 0 | 1 | VERIFIED |
| **O04** | `pending`, O02's proof | pending | 0 | 0 | VERIFIED |
| **O05** | `confirmed`, O05's proof | unverified — the height read from the file, no block checked | 0 | 1 | VERIFIED |
| **O06** | `confirmed`, O06's proof | incomplete — capability, the walk stopped before any Bitcoin attestation | 0 | 1 | INCOMPLETE |
| **O07** | `confirmed`, O07's proof | contradiction — Litecoin confirms nothing here | 0 | 1 | VERIFIED |

The `rfc3161` rows of both bundles read **untrusted** with no root supplied and **confirmed** under
FreeTSA's root (§13.18) in every vector, so C14 and its count are the same as for the dev chain
alone. "1.14 counted" is SPEC 1.14's reference verifier, unchanged, run over these directories before any line
of 1.15's was written.

**What these catch.** A 1.14 verifier counts six of the seven: every one that says `confirmed`,
whatever its proof carries. One that "fixes" that by counting a row whose proof carries a Bitcoin
attestation still counts O01 and O05 — the second naming a block no chain has reached — and has
confirmed nothing in either. One that answers by refusing what it cannot confirm fails O02, O03 and
O07 as integrity, where the arithmetic holds and §10.4 forbids refusing an unrecognised tag, or fails
O06, a limit of the reader's. One that reads the contradiction as pending stays silent where a
publisher's label states what its own proof does not show. **And no verdict moves but by these
rows:** every vector of §13.9–§13.19 holds as before, a sound run with an OpenTimestamps count of
`0` is VERIFIED, and no byte of any earlier vector changed.

### 13.21 The paged walk (1.16)

**Where they come from.** Every value below was built from this document's prose alone — §6.3's
format-3 preimage, §5.1's empty root and §9.1's page — with SHA-256 and big-endian integers, by a
script that imports neither this repository's verifier nor the publisher's code; the publisher serves
no walk to measure (§9.1). The walks are §9.1's page table applied to that log, page by page, by an
origin written from §9.1 alone (`tests/test_spec_1_16_entries_walk.py`), each hostile row the honest
walk with the one change it names.

**The log G(*n*).** *n* entries; entry *k*, for 1 ≤ *k* ≤ *n*, is a `daily_root` at entry format 3
with no leaves:

| Member | Value |
|---|---|
| `seq` | *k* |
| `prevEntryHash` | `null` at *k* = 1; entry *k* − 1's `entryHash` after it |
| `merkleRoot` | `emptyRoot()` (§5.1): `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `leafCount` | `0` |
| `salt` | hex(SHA256(utf8("scorch:spec-1.16:salt") ‖ u64(*k*))) — 32 bytes |
| `publishedAt` | 1790000000000 + 60000 × *k* |
| `formatVersion` | `3` |
| `entryType` | `daily_root` |
| `correctsSeq`, `correctionReason` | `0` and `""` |
| `tierStats` | `[]` |

Every preimage is 160 bytes: §6.3's format-3 layout with a 32-byte salt and no tier. The log is
prefix-closed — G(*n*)'s first *m* entries are G(*m*) — which is what lets one log stand for a log
that grows.

| Entry | `entryHash` |
|---|---|
| 1 | `4180fa4300ad1ddf1f42d745d5c38c732f7c37c0bc17cce0e959a7f465c38bca` |
| 2 | `15f1a406fb78ffe9ed7a0ab18a15bcae7f8abc8e4d125d9572779f8726f68430` |
| 4,000 | `61f5c3aa348cea9dcdc981cba1d9c46f1f7b0a94d29b58f37feecd618af6fc25` |
| 4,001 | `d8f79a1b04c1309fb859d4bc05664682f3dabaf303c6f4fece944ccf04729488` |
| 5,000 | `d5038e2becd9f756201ecd8aa2250e90066cd144664bba7a76fa417492f37e4f` |

**A walk, request by request.** G(5) at `limit` 2 — every request, and every page's members but its
elements, which are G's entries at the `seq`s named:

| Request | `headSeq` | `after` | `limit` | `entries` | `nextAfter` |
|---|---|---|---|---|---|
| `GET /api/transparency/entries?limit=2` | `5` | `null` | `2` | `seq` 1, 2 | `2` |
| `GET /api/transparency/entries?headSeq=5&after=2&limit=2` | `5` | `2` | `2` | `seq` 3, 4 | `4` |
| `GET /api/transparency/entries?headSeq=5&after=4&limit=2` | `5` | `4` | `2` | `seq` 5 | `null` |

The empty log's one page, exactly, as the publisher should write it — the members in §9.1's order and
no whitespace:

```
{"entriesFormatVersion":2,"headSeq":0,"after":null,"limit":1000,"entries":[],"nextAfter":null}
```

**Vectors.** Each row is a walk against an origin written from §9.1, and — for the honest ones — the
same pages saved as `entries-<page>.json`, page 1 first, a name the reference verifier reads for the
reason §13.16 gives. "Walk" names the walk's outcome; every complete walk's run is G's entries 1
through its head, and verifies with no chain problem. A verdict is the run's with nothing else
offered — or, from the origin, with an empty leaf set (§7) and an empty anchor bundle (§9.4) honestly
served for every entry a verifier asks about.

| Vector | The case | Walk | Verdict |
|---|---|---|---|
| **K01** | the empty log: one page, `headSeq` 0 | complete, no entry | NOTHING VERIFIED — §6.4's empty run |
| **K02** | G(1), one page | complete | VERIFIED |
| **K03** | G(5) at `limit` 5: one full page, which is the last | complete | VERIFIED |
| **K04** | G(6) at `limit` 5: a full page, then a page of one | complete | VERIFIED |
| **K05** | G(5) at `limit` 2: pages of 2, 2 and 1 — the walk above | complete | VERIFIED |
| **K06** | G(6) at `limit` 2: three full pages, the third ending the walk | complete | VERIFIED |
| **K07** | G(4,001) at the default limit: four pages of 1,000, then a page of one | complete | VERIFIED |
| **K08** | G(5,000) at the default limit: five full pages | complete | VERIFIED |
| **K09** | growth: K05's first page pins 5, and the log is G(8) before the second request | complete: entries 1–5; 6–8 not read | VERIFIED |
| **K10** | K05, page 2 beginning at `seq` 4 | failed: rule 4, a gap at the boundary | FAILED |
| **K11** | K05, page 2 beginning at `seq` 2 | failed: rule 4, a duplicate across the boundary | FAILED |
| **K12** | K05, page 1's two entries exchanged | failed: rule 4, out of order | FAILED |
| **K13** | K05, page 2 stating `headSeq` 8 — a server reading its head again | failed: rule 3, the head moved | FAILED |
| **K14** | K05, page 1 served again as page 2 | failed: rule 1, it does not answer the cursor | FAILED |
| **K15** | K05, page 1 claiming to be the last | failed: rule 7, two entries under a head of 5 | FAILED |
| **K16** | K05, page 2 empty, its `nextAfter` `null` | failed: rule 7 | FAILED |
| **K17** | K05, page 2 empty and naming a next page | failed: rule 6, refused at the first empty page | FAILED |
| **K18** | K06, the third page naming a next page, `nextAfter` 6 | failed: rule 6, a continuation at the head | FAILED |
| **K19** | K05, page 1's `nextAfter` 1, not its last `seq` | failed: rule 6, the cursor regresses | FAILED |
| **K20** | K05, page 1 stating `headSeq` 1 beside its two entries | failed: rule 5, an entry beyond the head | FAILED |
| **K21** | K05, page 1 holding three entries under its `limit` of 2 | failed: rule 2 | FAILED |
| **K22** | K05, page 1 with one paging member malformed — `headSeq` `"5"`, `5.0`, `true`, `-1` or 2<sup>53</sup>; `after` `0`; `limit` `0` or `1001`; `nextAfter` `0` or `2.5`; a member missing or one added | failed: malformed | FAILED |
| **K23** | K05, page 2's first element with `seq` `"3"`, a string | failed: rule 4 | FAILED |
| **K24** | K05, page 2 not obtained — a `404`, a `503`, a bare `500`, a `400`, a transport failure | unavailable | NOTHING VERIFIED |
| **K25** | K05, page 2 beyond the reader's 8 MiB bound | unavailable | NOTHING VERIFIED |
| **K26** | K05, page 2 answered with a version-1 document | failed: rule 3 | FAILED |
| **K27** | K05, every page declaring `entriesFormatVersion` 3 | capability | NOTHING VERIFIED |
| **K28** | G(5), the reader's bound on the run 4 | unavailable: not walked | NOTHING VERIFIED |
| **K29** | the single document of G(4,001), refused `503` past 4,000 entries as the publisher served it before the walk | unavailable: no run | NOTHING VERIFIED |
| **K30** | the single document of G(4,000), from the same origin | the single document: the whole run, with the note | VERIFIED |

**What these catch.** A verifier that follows `nextAfter` without asking whether the page answered
the request accepts K14's loop; one that checks order within a page and not across one passes K10 and
K11; one that sorts or merges passes K11 and K12. One that lets the head move passes K13, and has
verified a different prefix from the one it pinned. One that trusts the last page's word passes K15
and K16 — a prefix read as the whole log. One that accepts an empty page that continues (K17) can be
held on an endless walk by a hostile origin, each empty page naming a later cursor. One that reads
growth as tampering fails K09, and one that follows the log as it grows never finishes. **And one that
reads one document, as 1.15 did, obtains nothing of K07 or K08**: the publisher refuses its document
past 4,000 entries (K29, beside K30), and a page is not a document. Every byte of §13.1–§13.20 is
unchanged.

**Read by a 1.15 verifier** — the reference verifier of 1.15, unchanged, run against these origins over K05,
K07, K08, K29 and K30: it makes one request, and
answers a page with *"declares entriesFormatVersion 2 and this verifier implements 1"* —
capability, NOTHING VERIFIED, as it would any row whose first answer is a page; K29 is the `503`,
NOTHING VERIFIED; and K30 is VERIFIED, as above. No 1.15 verifier obtains a run of any log past 4,000 entries,
whichever way the publisher serves it. A 1.16 verifier obtains
K07's and K08's, and verifies every entry of each.

### 13.22 Issuance episodes (1.17)

**Where they come from.** Every value below was built from this document's prose alone — §3.2's leaf,
§4's v2 commitment, §5.1, §6.3's format-3 and format-4 preimages and §7's leaf set — with SHA-256 and
big-endian integers, by a script that imports neither this repository's verifier nor the publisher's
code. **Its positive control:** the same script reproduces §13.9's zero-leaf entry, §13.10's
`card_issuance` and §13.11's leaf set and proof, byte for byte, before any new value was trusted. The
publisher is no witness here: when 1.17 was written it wrote no second episode of any serial.

**The serial and its two episodes.** Episode A is §13.10's card, unchanged: `editionId`
`399ce242-4d3e-817c-8461-327f3f706db6`, `serialNo` 7, `issuedAt` 1792022400121, committed by
`card_issuance` `seq` 2. Episode B is the same serial issued again, after the unit left the ledger,
to a different holder: the same `editionId`, `serialNo` and content hashes, and

```
issuedAt             1793232000456           2026-10-29T00:00:00.456Z — not episode A's
verificationId       0199a2b3-c4d5-7e6f-8a9b-0c1d2e3f4a5b
salt (of the entry)  c0c1c2…dedf              32 bytes, 0xc0 to 0xdf

holderCommitment  -> a97da3a8ab95e74958e9eebca1722f24a49b4a8ad68178cd4d63cba50df628a7
```

**Its leaf, at leaf format 3** (168 bytes):

```
00000003                                                                    u32(3)
00000024 33393963653234322d346433652d383137632d383436312d333237663366373036646236   lp(editionId)
0000000000000007                                                            u64(serialNo): A's
000001a184f4d5c8                                                            u64(issuedAt): B's
00000020 abababababababababababababababababababababababababababababababab   lp(artwork)
00000020 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd   lp(metadata)
00000020 a97da3a8ab95e74958e9eebca1722f24a49b4a8ad68178cd4d63cba50df628a7   lp(holderCommitment)

leafHash -> 47b4da3011205e0410c587933f0b766f8d22b2c2ff45f25c02e5955933ae2fe8
```

**Its entry**, `seq` 3, after episode A's — `publishedAt` 1793232000458, `formatVersion` 4,
`card_issuance`, `leafCount` 1, `tierStats` `[]`, `drawOpenSeq` 0 — and its preimage (168 bytes):

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
2914e3679fc2800217a3d79a5fd905f81c50e64258c702dec38ecb0f6f6b4803   prevEntryHash: episode A's entry
47b4da3011205e0410c587933f0b766f8d22b2c2ff45f25c02e5955933ae2fe8   merkleRoot: episode B's leaf hash
0000000000000003                                                   u64(seq)
000001a184f4d5ca                                                   u64(publishedAt)
0000000000000001                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
05                                                                 u8(entryType): card_issuance
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf   salt
00000000                                                           u32(tierCount)
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 4861b923d1538460fae7745f46a7824036effdea07feccc0a683ba17a6fe0513
```

Its leaf set is §13.11's document with episode B's values — 710 bytes, SHA-256
`82330e57b9b5973ec512a1ac192d4f8e3a98b4265fd2ea684ec852add867cf29` — and its proof is §13.11's shape:
`treeSize` 1, `leafIndex` 0, `auditPath` `[]`, `leafHash` equal to the entry's `merkleRoot`.

**I03's whole-ledger entry**, `seq` 4 after them, holds **both** episodes' leaves in one leaf set —
the case §3.5 refuses. A `daily_root` at entry format 3: salt `e0e1…feff` (32 bytes, 0xe0 to 0xff),
`publishedAt` 1793318400000, `leafCount` 2, `tierStats` `[{common, 2, 0, 0, 0}]` — one tier,
coarsened to the sentinel pair (§6.2b). Each leaf's commitment is §4's v2 under this entry's salt,
with its own episode's `verificationId`; the two leaves sort equal (§3.3), and are listed A then B:

| Leaf | `issuedAt` | `holderCommitment` | leaf hash |
|---|---|---|---|
| 0 | 1792022400121 (A) | `79368a7d173e35b40cb251619a17135a33d314f0db2dfc5575a7117058735096` | `dd4ad528592423eed1ddee7902fba4de1c8fd10bd14a2f32930d4a56552e175d` |
| 1 | 1793232000456 (B) | `411a7d0eb20e4233e554a85d71df71a30162ef4963bdfcbc1a45d6ff895519e7` | `ee086a98fb628d874408bfa26dd3d0a24b26e6aebaf3b2fb78b8ad479a70045a` |

Root `b4bac495f06254f53e04c46759e51b74c118c3743f2451e096e7a6294f3c218d`; preimage 202 bytes;
`entryHash` `392e53bdb69dbdad11a4b3ff69f1a383a3bac56a824854cdc6e8880176a0e8a0`. The entry is honest arithmetic
over a dishonest set: its hash reproduces, and its root binds.

**Vectors.** Each row is a directory under `fixtures/spec-1.17/`, read as §13.12's are; its
`MANIFEST.json` gives every file's SHA-256 and every expectation. Entries 1 and 2 throughout are
§13.10's chain, as the publisher serves it — `drawOpenSeq` absent — and entry 3 likewise, so every
run carries §13.12's publisher conformance notes and nothing else beyond what the row names.

| Vector | The case | Expected | Verdict |
|---|---|---|---|
| **I01** | episodes A and B: entries 1–3, both `card_issuance` leaf sets and both proofs | every entry reproduces; both leaf sets bound; both proofs verified; no finding of any class names the serial's recurrence or its two `issuedAt` values | VERIFIED |
| **I02** | I01's chain, with episode A's leaf set and proof only | the leaf set and the proof are §13.11's — `fixtures/spec-1.7/v04-format4-card-issuance/`'s `leaf-set-2.json` and `proof-card.json` — byte for byte, and are classified exactly as there: bound, and verified; entries 1 and 2 are §13.10's, member for member | VERIFIED |
| **I03** | I01's chain and I03's entry 4, with its leaf set of both episodes' leaves | every entry reproduces and the root binds; **one** integrity finding — §3.5's duplicate, naming the serial and indices 0 and 1 | FAILED |
| **I04a** | I01's chain; episode A's leaf set with its `issuedAt` restated as episode B's, nothing recomputed | the leaf set's recomputed root, `ab63df09e01e6aa792bee9310a1c1b8aee9d929026f27b9dca04702ca96aba12`, is neither its own `merkleRoot` nor entry 2's: integrity | FAILED |
| **I04b** | I01's chain and episode A's honest leaf set; episode A's proof with `leaf.issuedAt` restated the same way, its `leafHash` kept | the proof **failed** (§8.2): step 2's recomputed leaf hash is not its `leafHash`, and step 4's path does not reach entry 2's root | FAILED |

**What these catch.** A verifier that compares serials across entries — refusing a second
`card_issuance` of one serial, or an `issuedAt` that differs from an earlier episode's — fails I01,
an honest log; one that applies §3.5 to the whole run rather than per leaf set does too. One that
re-derives an earlier entry's documents from a later state, or rewrites them, fails I02's byte
comparison. One that keys §3.5 on `(editionId, serialNo, issuedAt)`, reading two episodes as two
cards, passes I03. And one that takes a leaf's `issuedAt` from anywhere but the committed bytes
passes I04a or I04b. Every byte of §13.1–§13.21 is unchanged.

### 13.23 The nonce-bearing issuance (1.18)

**Where they come from.** Every value below was built — §3.2's leaf at leaf formats 3 and 4, §4's
v2 commitment, §5.1, §6.3's format-3, format-4 and format-5 preimages, §7's leaf set, §8's proof and
§9.1's page — with SHA-256 and big-endian integers, by a script that imports neither this
repository's verifier nor the publisher's code. **Not from this document's prose alone**, as
§13.21's and §13.22's were: the script was written, in the session that wrote 1.18, from the design
this revision records, before 1.18's text of §3.2, §6.2m and §6.3 existed. So the prose is checked against the
vectors here, not the vectors derived from it: every new
preimage is listed in `fixtures/spec-1.18/MANIFEST.json` segment by segment, labelled, for a reader
to hold each byte to the prose by hand, and the suite hashes each one again and asks this
repository's encoders for the same bytes. **Its positive
control:** the same script reproduces §13.9's zero-leaf entry; §13.10's `card_issuance` — its
commitment, its leaf, its entry, and the three wrong values of §13.10's mistakes table; §13.11's
leaf set, byte for byte, and the file it names; and §13.22's episode B — before any new value was
trusted. The publisher is no witness: when 1.18 was written it wrote no entry at format 5. **The nonces are
random**, drawn once from a cryptographically secure generator. W's
and P1's are below, with their leaves, as a disclosure publishes them; Q1's, Q2's and R1's are in
no file of this repository, because their issuances are never disclosed here — what the publisher
of a pack that never certifies holds, nobody else does.

**§13.10's card, issued at entry format 5.** Chain A is §13.9's zero-leaf entry and then the card
of §13.10 — its `editionId`, `serialNo`, `issuedAt`, content hashes and `verificationId` — issued at
format 5, under a salt of its own and with a nonce:

```
salt (of the entry)  303132…4e4f              32 bytes, 0x30 to 0x4f
leafNonce            66edb585c35c570af1f4ebfd92e6a0d46d825ff493ef6407b4c970bdc2491b69   random

holderCommitment -> a7cf340ba78e051d77327012d819369f53f7cf2f06a801f19d93be21d7758a65
```

**Its leaf, at LEAF format 4** (§3.2; 204 bytes):

```
00000004                                                                    u32(4)
00000024 33393963653234322d346433652d383137632d383436312d333237663366373036646236   lp(editionId)
0000000000000007                                                            u64(serialNo)
000001a13cdbcc79                                                            u64(issuedAt)
00000020 abababababababababababababababababababababababababababababababab   lp(artwork)
00000020 cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd   lp(metadata)
00000020 a7cf340ba78e051d77327012d819369f53f7cf2f06a801f19d93be21d7758a65   lp(holderCommitment)
00000020 66edb585c35c570af1f4ebfd92e6a0d46d825ff493ef6407b4c970bdc2491b69   lp(leafNonce)

leafHash = SHA256(0x00 || leaf) -> 5a20e070507128e50aad3b9bbc5b106b0b2c827c272097baefea4af1b7b4115a
```

**Its entry**, `seq` 2 — `publishedAt` 1792022400123, `formatVersion` **5**, `card_issuance`,
`leafCount` 1, `tierStats` `[]`, `drawOpenSeq` 0 — and its preimage (168 bytes), which is §13.10's
but for the root, the salt and the version word:

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34   prevEntryHash
5a20e070507128e50aad3b9bbc5b106b0b2c827c272097baefea4af1b7b4115a   merkleRoot: the leaf hash above
0000000000000002                                                   u64(seq)
000001a13cdbcc7b                                                   u64(publishedAt)
0000000000000001                                                   u64(leafCount)
00000005                                                           u32(formatVersion): 5, not 4
05                                                                 u8(entryType): card_issuance
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f   salt
00000000                                                           u32(tierCount)
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 530a14f40239b81dcb401e71b66909e8faab2a3fa23d3ced43522445ce014868
```

**The likeliest mistakes, each producing a WRONG value:**

| Mistake | What it computes |
|---|---|
| the same members hashed with `u32(4)` — read as format 4 | `a7ebb3126946984e912c0ef3bbee1970b944e641f78fab18437e2440b4f18d56` |
| the nonce encoded as its 64 hex characters, `u32(64)` and the text (236 bytes) | leaf hash `7bf1ddff7ed206a1fe260a69740ca4e0d028d37658f0b04a1d4bae4568446239` |
| the nonce's 32 bytes without their length prefix (200 bytes) | leaf hash `f34d4caa152fad6789229eb88cebabe7caa148612c34c1cd73caaf9a8e747ed8` |
| the leaf encoded at leaf format 3, its nonce left out — the card as format 4 would commit it | leaf hash `080aa1eae02ec610eee8cc01879de10014adb7e8dae8a1fdc8aa197f9fea29ba` (N04c) |

None of the three leaf hashes is the entry's `merkleRoot`. Its leaf set is §13.11's document with
W's values, `leafFormatVersion` 4 and the leaf's `leafNonce` — 789 bytes, SHA-256
`5d8006cbe3787f78adef86449c93b404f2172cae6a874fef97db732006314f02` — and its proof is §13.11's
shape, `leafFormatVersion` 4, the nonce in `leaf`.

**Chain L.** §13.9's entry; §13.10's format-4 `card_issuance` as the publisher serves it now —
V05's, `drawOpenSeq` present; then four format-5 issuances: pack Q's two cards at `seq` 3 and 4 (one
holder, one transaction, one `issuedAt`), pack P's one card at `seq` 5, and — in N09's later walk
only — pack R's one card at `seq` 6. Every salt is a run of 32 consecutive bytes, from the value
named:

| `seq` | format | card | salt from | `entryHash` | `merkleRoot` |
|---|---|---|---|---|---|
| 1 | 3 | — | `0x10` | `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 2 | 4 | §13.10's | `0xa0` | `2914e3679fc2800217a3d79a5fd905f81c50e64258c702dec38ecb0f6f6b4803` | `5ba0a160417777f4fc608d4c0ab1f955109d661c436b84da2612d52ab039b646` |
| 3 | 5 | Q1 | `0x50` | `1522f6f069cc67dd67fa7e1e7fc6ea10ea15ffd14a86552ca2e2d0ee828d3a66` | `70f1e73d14eac1138b211bb71f542d62ee3b5068acc545580726b22748a82e6a` |
| 4 | 5 | Q2 | `0x70` | `d4347a7b276891fdd8fca1a5cd880e324fee33c7e052e42936beee67f1aa5a0d` | `e30c8783bd418862ae7c66a928a953022750fedf2ab6c1100a128a016dfcdf4d` |
| 5 | 5 | P1 | `0x90` | `0ca01c70cda3fe6497a8bb2e24f9aef2922e85b5c347c00963598e231b3cc7a2` | `f941e5ec826c23f0e9e8f0770a6c686382bf7cec5d72b520dd42c822e91dadb3` |
| 6 | 5 | R1 | `0xc0` | `d3b6a846f0f1b7bf3768575efd3afb9212ec4e049d56c8b1a5df33b75b7b6cbe` | `7e41a4276cd366668deadcd33fff23361a34b7ec676f6de849f75a80438e8864` |

P1 is disclosed in N09 and N10: edition `6b1d3c5e-7f90-4a2b-8c4d-5e6f708192a3`, `serialNo` 5,
`issuedAt` 1793491200200, content hashes `e2…e2` and `f2…f2`, `holderCommitment`
`670fef12185be940f5a1cadced604cd6812862b8599849e3dbdc79f86d4e5aa0` and `leafNonce`
`eaecf51ae3105d0c2b238af4fdc5ec5051dd463f797c46a84c834cd4ec337f0e`; `MANIFEST.json` lists its leaf,
segment by segment, and Q1's preimage.

**The attack leaf format 4 closes, against chain L.** `tests/test_spec_1_18_issuance_nonce.py` runs it with
nothing but a holder's own `verificationId`, the public
walk, the edition-and-serial universe `MANIFEST.json` names — three editions, §13.10's and two
more, serials 0 to 63 each — and an `issuedAt` from 10 ms before an entry's `publishedAt` to that
instant, a window holding every issuance here: widening it changes the search's cost, not its
result. For every candidate card it computes §4's commitment under the entry's published salt,
encodes the candidate leaf with this repository's own encoder at the leaf format §0.3 gives the
entry, and compares its hash with the entry's root. Against §13.10's format-4 entry it recovers
§13.10's card: the positive control, and the attack in one line. Against the format-5 entries it
recovers no card of Q's in N02 or in N09 — with P1's nonce public there — and none of P's in N02,
with every nonce a reader could derive from what is public tried as well. Given P1's disclosed
leaf, P's holder verifies their card (N10). And with the nonce taken out of leaf format 4 — the one
change that matters — the same search, over issuances the test writes itself, recovers every card
again: the nonce, and nothing else, is what closes the attack.

**Vectors.** Each row is a directory under `fixtures/spec-1.18/`, read as §13.12's are; its
`MANIFEST.json` gives every file's SHA-256, every expectation, and what SPEC 1.17's verifier,
unchanged, reported for it (the last column).

| Vector | The case | Expected | Verdict | 1.17 |
|---|---|---|---|---|
| **N01** | chain A: a format-5 `card_issuance`, its leaf set and its proof | every entry reproduces, the second under the v5 preimage; the leaf set bound at leaf format 4; the proof verified | VERIFIED | INCOMPLETE |
| **N02** | chain L's walk to `seq` 5, three pages of two, and nothing else — the feed the moment packs Q and P were issued | every entry reproduces; C3 and C4 not exercised; no file holds Q1's, Q2's or P1's nonce; the attack recovers no card | VERIFIED | INCOMPLETE |
| **N03a** | chain A; the leaf set with its nonce's last bit flipped, nothing recomputed | the recomputed root is neither the document's nor the entry's: integrity | FAILED | INCOMPLETE |
| **N03b** | chain A; the proof with its leaf's nonce's last bit flipped, its `leafHash` kept | the proof **failed** (§8.2): step 2's leaf hash, and step 4's path | FAILED | INCOMPLETE |
| **N04a** | chain A; the leaf set at leaf format 4 with no `leafNonce` | the leaf set malformed (§7.2) | FAILED | INCOMPLETE |
| **N04b** | chain A; the proof at leaf format 4 with no `leafNonce` | the proof malformed (§8.2) | FAILED | INCOMPLETE |
| **N04c** | chain A; the card served as a leaf-format-3 leaf set, its nonce dropped and the entry's root kept | the root does not reproduce, and `leafFormatVersion` 3 is not §0.3's 4: integrity | FAILED | FAILED |
| **N05** | N02's walk with §13.10's leaf set and proof — V05's, byte for byte | the format-4 issuance bound at leaf format 3 and verified, exactly as §13.12 has it | VERIFIED | INCOMPLETE |
| **N06a** | chain L; `seq` 2 rewritten (its salt) and rehashed, the format-5 entry after it untouched | **one** problem: the link at `seq` 3 | FAILED | FAILED |
| **N06b** | chain L; `seq` 3's `publishedAt` moved 1 ms later, its stored hash kept | **one** problem: `seq` 3 does not reproduce under the v5 preimage | FAILED | INCOMPLETE |
| **N06c** | chain L; `seq` 2 rewritten and rehashed, `seq` 3's `prevEntryHash` restated to it, `seq` 3's hash kept | **one** problem: `seq` 3 does not reproduce under the v5 preimage | FAILED | INCOMPLETE |
| **N07a** | chain L; `seq` 4's `entryType` restated as `draw_snapshot`, registered at format 5 and not implemented there | `seq` 4 an unsupported type: capability, and never a pass (§0.5's stated cost) | INCOMPLETE | INCOMPLETE |
| **N07b** | chain L; `seq` 4's `formatVersion` restated as 4, its stored hash kept | **one** problem: `seq` 4 does not reproduce under the v4 preimage | FAILED | FAILED |
| **N08a** | §13.14's E01, its `draw_snapshot` restated as a format-5 `card_issuance`, and its document not offered | **one** problem: `seq` 4 does not reproduce under the v5 preimage — where the honest E01 reads INCOMPLETE | FAILED | INCOMPLETE |
| **N08b** | chain L; `seq` 1, a `daily_root`, restated as a one-leaf format-5 `card_issuance`, its stored hash kept | **one** problem: `seq` 1 does not reproduce under the v5 preimage | FAILED | INCOMPLETE |
| **N09** | chain L's later walk, to `seq` 6; §13.10's leaf set and proof, and P1's; Q's never, R's not yet | every entry reproduces; both leaf sets bound and both proofs verified; the attack recovers neither of Q's cards | VERIFIED | INCOMPLETE |
| **N10** | N02's walk, **byte for byte**, and P1's leaf set and proof | P1 bound and verified against the root N02 published | VERIFIED | INCOMPLETE |
| **N11** | N02's walk with P1's real `leafNonce` served as a member of its entry at `seq` 5, nothing else changed — pages 1 and 2 N02's byte for byte | **one** problem: `seq` 5 malformed (§6.2m), though every hash and link would reproduce; the attack recovers P1 from this walk | FAILED | INCOMPLETE |

**What these catch.** A verifier that reads format 5 as format 4 — or takes the leaf encoder from
anything but §0.3's row — refuses N01 and N10, honest logs. One that drops the nonce, reads it as
text, or leaves it out of a leaf-format-4 leaf fails N01 or passes N04a, N04b or N04c. One that
takes an entry's type, format or links from anything but its own recomputed hash passes N06, N07b
or N08. And one that will not report a format-5 entry as checked until its leaf set is in hand
reads N02 and N09 as something other than the honest logs they are, while one that reports the card
as checked from the entry alone says what N02 cannot show. One that treats a `leafNonce` on the
entry as §6.1's unread member, or as a note, passes N11 — the walk from which the card is
recovered. Every byte of §13.1–§13.22 is
unchanged, and five of §13.12's rows say how a 1.18 verifier reads them.

**And the verifier before this revision** (the last column): SPEC 1.17's reads every honest
vector here INCOMPLETE — format 5 is a format it does not define, and leaf format 4 one it does not
implement, both capability — and never FAILED; it reads FAILED only where an element it can read
was changed (N04c, N06a, N07b). A newer committed format is not an accusation, which is what §0.3
exists to ensure.

### 13.24 The privacy-cohorted listing and sealed issuance evidence (1.19)

**Where they come from.** Every value below was built — §3.2's leaf at leaf formats 3, 4 and 5,
§4's v2 commitment, §5.1's tree and §5.2's paths, §6.2n's rule, §6.3's format-3 and format-5
preimages, §7's leaf set, §8's proof and §9.1's page — with SHA-256 and big-endian integers, by a
script that imports neither this repository's verifier nor the publisher's code, and was written
from the design this revision records before 1.19's text of §3.2, §6.2n and §9.2 existed. **Its positive
control:** the same script reproduces §13.9's
zero-leaf entry; §13.23's W — its commitment, its leaf hash and its entry hash; N01's leaf set and
walk page, byte for byte; and an audit path, recomputed by §5.3, for every leaf of every tree of up
to seven leaves — before any new value was trusted. `fixtures/spec-1.19/MANIFEST.json` lists B1's
leaf and entry 9's preimage segment by segment, labelled, and the rule's every step for every
listing (`listingTrace`). **The nonces and the vacancy values are random**, drawn once from a
cryptographically secure generator. The publisher is no witness: when 1.19 was written it wrote no
whole-ledger entry at format 5. **After a first independent review** the
same script, with the same random values, re-expressed §6.2n's rule over public attributions and
rebuilt every vector: L01–L07 came out byte for byte as before — their statistics never depended on
the defect — and chain D, L08 and L09, are new. **After a second** it counted the cohorts
over card identities that visibly enter or leave, and rebuilt every vector again: L01–L07 unchanged
once more; chain D revised (a restored card, a re-added one); chain P, L10, new. **Last,** only fresh
additions vote: every earlier vector came out byte for byte the same (chain D's re-entry
at 20 was withheld already, and now K casts no vote for it), and chain R, L11, is new.

**Chain C** is §13.9's zero-leaf entry, then six issuances and six listings. Four customer accounts:
A buys a pack of two cards, A1 and A2, in one transaction, under one `issuedAt`; B buys a pack of
one, B1; D is granted a welcome card, D1; C buys a pack of one, C1; and A's Recipe consumes A2 and
issues A3. B1 and C1 then leave the ledger. Every `card_issuance` is at entry format 5.

| `seq` | entry | what the rule does (§6.2n) | listing after it |
|---|---|---|---|
| 1 | §13.9's `daily_root`, format 3 | — | — |
| 2, 3 | A1, A2 issued (pack A) | — | — |
| 4 | `daily_root`, format 5 | pending A1, A2; qualifying: A — one account | **empty** |
| 5, 6 | B1 issued (pack B); D1 granted (welcome) | — | — |
| 7 | `daily_root`, format 5 | pending A1, A2, B1, D1; qualifying: A, B — D's only card is a welcome card, so D does not count | **empty** |
| 8 | C1 issued (pack C) | — | — |
| 9 | `daily_root`, format 5 | qualifying: A, B, C — **all five enter**, D1 with them | A1, A2, B1, C1, D1 |
| 10 | A3 issued (Recipe output); A2 consumed | — | — |
| 11 | `daily_root`, format 5 | pending addition A3, a Recipe output — no account qualifies; pending removal A2 — one account | A1, **A2 vacant**, B1, C1, D1 |
| 12 | `correction` of 11, format 5 | the same rule, the same answer, a fresh salt and a fresh vacancy value | A1, **A2 vacant**, B1, C1, D1 |
| 13 | `daily_root`, format 5; B1 and C1 have left | pending removals A2, B1, C1; qualifying: A, B, C — **all three leave**; A3 still waits | A1, D1 |

| `seq` | format | type | `entryHash` | `merkleRoot` |
|---|---|---|---|---|
| 1 | 3 | `daily_root` | `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 2 | 5 | `card_issuance` | `ab04061132fd437a584f34d9988a1037752b06ffb8a5c763191986124c82e18f` | `f7a30acd8165a00328e2447203aee1e8ed2c4ec248d68171c072de8ca22e8986` |
| 3 | 5 | `card_issuance` | `0094a1b71a73d8e234722417b60928f22f078461ea09ac92916018dd4ac3c883` | `ca637a164027f9fa0471e6717e340a3aa743c2b3e78f909a29bdfd8f133c4f03` |
| 4 | 5 | `daily_root` | `7951504995b8c992e221a5f08b370fc3fc117acd6869f997ecd16a47c8a639e3` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 5 | 5 | `card_issuance` | `bde76805d64b2e11d5a8f6bf2edc228fbe712f7bc77643ab84595b2b8aad0adf` | `d20ca75d7c7d71873b429d24ec9784992c940ded876d1fb0c0997de3115f7e8e` |
| 6 | 5 | `card_issuance` | `97973ea095922a7ae97893dc0c18f62eaffac9b8d288f6c223d723873a66b3b0` | `ad32596e2067ea1f401b4ce3b226177ab50b64fe43f41512f03fa199f8dfaed2` |
| 7 | 5 | `daily_root` | `f99e01a284cac9e11f4632bb04ff1db8ef6419d61cc68354f8f66517f2c80f26` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 8 | 5 | `card_issuance` | `1e127d536478a79b866bccabb11bca54efd65c82429056ef0f7a5ad1bd69dee2` | `f9aceaf618901c8c7f6d7b9769b69acf912a797ebde1877b5a43c8df5aabdd33` |
| 9 | 5 | `daily_root` | `1cd77f15ec5b20ebd242bb6b34db92d65de19a9fc7d178f227152db1d01b5e75` | `aae328d475bb844ef8bfbf6d517bdcb13f8c0c172b2f549175e19536d7b2e763` |
| 10 | 5 | `card_issuance` | `da775066cb2a7074fac12bf023828b47bccbff894e404d8938a04ef3243f7c89` | `6892b671b6953833eacee571ca83d61ea7355769769a5200def7c3d57e03f91e` |
| 11 | 5 | `daily_root` | `11147745916774ddad459affc27cc120e64ca56a23b607006f1819b3745cf81f` | `5f0fe411a2d60cf960e12000239b3cc9c0ca3549558949459c9a027f1fecdd07` |
| 12 | 5 | `correction` | `e681381144e8908c12f0f660ba8e8528b484dd102a6ba2abf31051c8fc4e5593` | `1582015a49dfcbb2a30e182671ab604c281d4307fba4c83f55ab69fecfc327a9` |
| 13 | 5 | `daily_root` | `5131b154f3df10838fc2c8adf069a94962ae16698a436593f86fce351bebbda7` | `b87650ea907ceaac1a9c3224c5287f080cea5de963e40fe6e9486a609c8f317a` |

**B1's leaf in listing 9, at LEAF format 5** (§3.2; 160 bytes) — B's commitment under entry 9's salt,
`c1c2…e0`:

```
00000005                                                                    u32(5)
00000024 31613262336334642d303030332d346130302d383030302d303030303030303030303061   lp(editionId)
0000000000000003                                                            u64(serialNo)
                                                                            (no u64(issuedAt))
00000020 a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3   lp(artwork)
00000020 b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3   lp(metadata)
00000020 ea0445643f14c15abbc8889355ca2ff53359204d7a9a5258a0baf4aaa4a8010a   lp(holderCommitment)

leafHash = SHA256(0x00 || leaf) -> 4aca2acf1a3feda2ad76aca69e3c8eadde35dd5abed62cc83ca1b1eeee1aa3ba
```

**Entry 9's preimage**, a format-5 `daily_root` — `publishedAt` 1794528000000, `leafCount` 5, two
tier lines, `drawOpenSeq` 0:

```
73636f7263683a656e7472793a7631                                     "scorch:entry:v1"
1e127d536478a79b866bccabb11bca54efd65c82429056ef0f7a5ad1bd69dee2   prevEntryHash
aae328d475bb844ef8bfbf6d517bdcb13f8c0c172b2f549175e19536d7b2e763   merkleRoot
0000000000000009                                                   u64(seq)
000001a1d2343800                                                   u64(publishedAt)
0000000000000005                                                   u64(leafCount)
00000005                                                           u32(formatVersion)
00                                                                 u8(entryType): daily_root
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020 c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0   lp(salt)
00000002                                                           u32(tierCount)
00000006 636f6d6d6f6e                                              "common"
0000000000000003 0000000000000003 0000000000000001 0000000000000000    cards 3, holders 3, top 1, company 0
00000004 72617265                                                  "rare"
0000000000000002 0000000000000000 0000000000000000 0000000000000000    cards 2, below k: 0, 0; company 0
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 1cd77f15ec5b20ebd242bb6b34db92d65de19a9fc7d178f227152db1d01b5e75
```

**The likeliest mistakes, each producing a WRONG value:**

| Mistake | What it computes |
|---|---|
| B1's leaf with `u64(issuedAt)` kept, under `u32(5)` | leaf hash `6381f98050af51076d7c867a56626762674f9781e25f300b4cea274a06f83b80` |
| entry 9's members hashed as format 3 — `u32(3)`, no `drawOpenSeq` | `9aefef2d65715d872777eba0fb9870091d285af923c5c55d2c433a80ed96ec1f` (L07) |

**The vacancy value.** A2's leaf in listings 11 and 12 carries
`34fba186a6e12388fed36639ce3a2289a432b466225a0f810a19f62fd3de148a` and
`f6b722657446c68e9b8b285d89467389a397bae0bb72301850da0e59fd9e450a`; A's v2 commitment to A2 under
those entries' salts would have been `73d15b7a…20341f5` and `79ab34c9…270d5845` (`MANIFEST.json`'s
`vacancies`). A recomputing their commitments over listing 11 reproduces A1's and not A2's: what A
holds, and nothing that says A holds A2. Nothing in either listing marks A2's leaf as vacant.

**Chain D: withheld membership changes, a restored card and a re-added one.**
Chain C to `seq` 9, byte for byte — listing 9 publishes
`common` exact: 3 cards (A1, B1, D1), 3 accounts, the largest holding 1 — and then:

| `seq` | entry | what the rule does (§6.2n) | listing after it | `common`, `rare` |
|---|---|---|---|---|
| 10 | E1 issued (pack E) | — | — | — |
| 11 | `daily_root`; B's one-card pack has been reversed | true removal B1 (B) — one account, withheld; true addition E1 (E) — withheld | A1, A2, **B1 vacant, still B's**, C1, D1 | 3, 3, 1; 2, 0, 0 — **unchanged** |
| 12 | B1 issued again, to A | — | — | — |
| 13 | `daily_root` | B1 is eligible again: **its removal is cancelled and it rides along**, under A, voting for nothing; E1 withheld | as 11, B1 A's | 3, 0, 0; 2, 0, 0 — a rider's holder change, no membership change |
| 14 | `daily_root`; A2 and C1 have left | true removals A2 (A), C1 (C) — two accounts, withheld; E1 withheld | as 13, **A2 and C1 vacant** | unchanged |
| 15, 16 | G1 (pack G, rare) and J1 (pack J, common) issued | — | — | — |
| 17 | `daily_root` | true additions E1, G1, J1 — **E, G, J count: admitted**; A2 and C1 still withheld, still A's and C's | + E1, G1, J1 | 5, 4, 2; 3, 3, 1 — moves **with** the listing |
| 18 | `daily_root`; E1 has left | true removals A2, C1, E1 — **A, C, E count: released** | A1, B1, D1, G1, J1 | 4, 3, 2; 1, 0, 0 — moves **with** the listing |
| 19 | C1 issued again, to K | — | — | — |
| 20 | `daily_root` | C1 left the listing at 18, so it is a true addition — and a **re-entry**: K votes for nothing, withheld | unchanged | unchanged |

| `seq` | format | type | `entryHash` | `merkleRoot` |
|---|---|---|---|---|
| 10 | 5 | `card_issuance` | `f3806af4582147a9445ca37689db312e7eea05b4377b36a60d6539c7fa759471` | `02ed1d83ce4154ac2a04ff1bca3783783484571d6c66b96743e8ec04c19f95d3` |
| 11 | 5 | `daily_root` | `5efb6bad3e2e9463d5876e549666337e2bbb259b07710cf0b511821d90eddf4b` | `09166de1f1c73d8b56c0372eaf18b03a06cd884b009a25339698ad305356a688` |
| 12 | 5 | `card_issuance` | `f7f559f00bf04f34e354b46fdeba0d51e9396a018ca87fdeb97b3bbdf4d0db27` | `ea455522890aeb194755976385e88deaffa7f459bddad31aaec529e5618b0a31` |
| 13 | 5 | `daily_root` | `cbd3835038136ad795bf505e7cabbcb1554c9bde66b5bfd9beba869bda8af7f5` | `70139bc88d25e47bef009fecc67362741e226997ea5c1540bf0349d5a85793ac` |
| 14 | 5 | `daily_root` | `cc0531ac7759ee9502f95720d8b09d19326978c1d5b75593ceba82e820ef9501` | `0f682f1b0f0e4b4aa281dca01c4d5dadf6f2bccf54b3dbd18f92fc5b6a055119` |
| 15 | 5 | `card_issuance` | `80877479faa32c5e94f98845929d1124f72d2b5124b58173e5a76e52db067aa2` | `31e1590042fc905497b1ab77543c043ca8a7a0d24271c3cbf54990f328756cbf` |
| 16 | 5 | `card_issuance` | `50da3fd1dc3a2355fe80a1dba767a33a0690855efc62b8e0af3c7c99b55d0757` | `8de90dff68839267351d5bfb1e593e7d229cd2010fe56853c38de6a6fc837630` |
| 17 | 5 | `daily_root` | `002452b62730d3d85783085a07345b8b171fee7954a53d7e2d3aa612e0fc61fb` | `879c8daead980746cf69071913ef4867d783859d6f986712c75ebc76b58a0cee` |
| 18 | 5 | `daily_root` | `b527c4c9643450192457fff6f20c15e388ad33ba79564e05fad96442628e942e` | `f9be48d42029937e7bf47869b4ca32bdbff8d7da71e2d9784608bedf0143a4de` |
| 19 | 5 | `card_issuance` | `a6964fc24c5a736680fefc95e54b4484810296c3947e383af2916bf966e7315e` | `b81cb9e99891f37a4f38162dc27718969f12de9a25f6fdb2706415e310a376ca` |
| 20 | 5 | `daily_root` | `2f1995025a67a438ae809311c6c5a46ce061fdf852c4eec407c9d701ac174c21` | `147cc65f6f349f5db03ae81fef840c748c02f7ca2e1049456e6128545f6514a0` |

**The defect a review found, pinned.** Statistics computed from live holders would publish entry 11's
`common` line as 3 cards and the sentinel pair, `0, 0`: B1's vacancy dropped from the holder count,
telling every reader that a removal was being withheld, on which day and in which tier. Entry 11's
members with those statistics hash to
`04cc8fdf8168a8074acf21fe970cd9036743a536b9ee3ed3906cf86bb59737ea`, which is not its `entryHash`. At 17
the same reading would leave G alone in `rare` and publish the sentinel where §6.2n publishes
`3, 3, 1` (A2 and C1 still A's and C's). `MANIFEST.json` gives, per listing, `liveHolderTierStats`
beside `tierStats`.

**Chain P: holder changes do not pad a cohort.** §13.9's entry, then
five cards of five packs — X (B's), Y (D's), Q1 and Q2 (C's one pack), Z (E's) — listed together at
7; X and Y leave B and D at 8 (withheld, vacant), and are issued again to A and G (9, 10); C's pack Q
is reversed and E buys a two-card pack R (11, 12). At 13:

- **Counted over attributions** — the first correction's rule — X and Y vote twice: B and D for removal beside C,
  and A and G for addition beside E. Three and three: the listing would change by exactly −{Q1, Q2}
  and +{R1, R2}, **C's pack leaving alone and E's entering alone**, while six accounts appeared to
  vote. With the public `card_issuance` runs, E's fresh pack would be reconstructible.
- **Counted over identities** — §6.2n — X and Y are in the listing before and after: they ride along
  under A and G and vote for nothing. Only C counts for removal and only E for addition: both
  withheld. Q1 and Q2 stay listed, vacant and C's; R1 and R2 wait.

| `seq` | format | type | `entryHash` | `merkleRoot` |
|---|---|---|---|---|
| 7 | 5 | `daily_root` | `3c214bdd998b1ff37d82441cdd5b3cee08bb5dcf0c06009df8044d616aa0c416` | `684dbe290b1292b1b3d7f7fe1d281be87023e73f32956d508af2c25da84d35ce` |
| 8 | 5 | `daily_root` | `ab2f3dd445df812dc179947709c0165af6373ab236a876c75a0a347a18796e1a` | `74e3396b2e96777a448edb3968bda3a880ea707e7e6175d807fc4de3b0f9abc9` |
| 13 | 5 | `daily_root` | `a69e3d5640c0a97e885012abc5a347d0e4d900655b92bd0493ff7de781a5cf99` | `506e2acf27842250581fa4564a59be6b255fcb29738e96421d04bb95fd24e4dd` |

`MANIFEST.json`'s `r1Counting`, per listing of every chain, gives what the attribution counting would
release from the same previous listing and holdings, and the change a reader would see.

**Chain R: re-entries are no cover.** §13.9's entry; three fresh pack cards, S1
(A's), T1 (B's) and U1 (D's), listed together at 5 and removed together at 6. Then S1 and T1 are
issued again, to A and B; C buys a fresh two-card pack W; D is granted a welcome card V1, and M
receives a Recipe output O1. At 13 five accounts have true additions:

- **Counting every true addition** — the second correction's rule — A, B and C vote, and S1, T1, W1, W2, V1 and O1
  enter. But S1 and T1 are in listing 5, which every reader has: subtracting them, and the welcome
  card and the Recipe output, leaves exactly W1 and W2 — **C's pack, alone**.
- **Counting fresh additions** — §6.2n step 5 — only C votes: A's and B's additions are re-entries,
  and D's and M's are not pack cards. Withheld; listing 13 is empty, as 6 was.

E and G then buy fresh packs, X1 and Y1. At 16 C, E and G vote, and all eight enter together, S1 and
T1 riding along: the fresh cards are covered by three fresh accounts, not by recognisable ones.

| `seq` | format | type | `entryHash` | `merkleRoot` |
|---|---|---|---|---|
| 5 | 5 | `daily_root` | `526e0f9ac5eae18790fcf15e790bba2f5fd727624a04eb4ac781bc6477523767` | `fe03b6c6dddf381cdf9eff891e95dd6e618e5505bfe122c19f7c02002ace9b48` |
| 6 | 5 | `daily_root` | `c1fd897564811e6e4ec8aea1ef74e95f553793022941fd3b506c153ede97c41d` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 13 | 5 | `daily_root` | `a4fee7d380d968ab603ba36c31c589f8bb57792ec8395ab2a032e1904888c329` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| 16 | 5 | `daily_root` | `b32f48854e811af0b6d855a046e8707c99b908ba2554fc8f63b187c2a8aef570` | `60574a60f7c497931df1614abf4b1955d3e680b3feee776a9508b9dc1230d570` |

`MANIFEST.json`'s `r2Counting`, per listing, gives what counting every true addition would release;
the suite reads freshness from the chain's published leaf sets, not from the manifest's labels.

**Vectors.** Each row is a directory under `fixtures/spec-1.19/`, read as §13.12's are; its
`MANIFEST.json` gives every file's SHA-256, every expectation, and what SPEC 1.18's verifier,
unchanged, reported for it (the last column). Every directory holds chain C's walk,
or for L08 and L09 chain D's, for L10 chain P's, or for L11 chain R's, in pages of five.

| Vector | The case | Expected | Verdict | 1.18 |
|---|---|---|---|---|
| **L01** | the walk; the six listings' leaf sets and the genesis's; B1's proof against listing 9 and A2's against listing 11; **no `card_issuance` document** | every entry reproduces, the listings under the v5 preimage; every leaf set bound, at leaf format 5; both proofs verified, A2's vacant leaf included; the six issuances' cards not checked, and no finding about them | VERIFIED | INCOMPLETE |
| **L02** | the walk, byte for byte L01's, and holder A's sealed issuance evidence: A1's leaf set and A2's proof | both bound and verified against the entries the walk published at issuance — no document endpoint asked | VERIFIED | INCOMPLETE |
| **L03a** | L02 with A1's leaf set's `serialNo` moved by one, nothing recomputed | the root reproduces neither the document's nor the entry's: integrity | FAILED | FAILED |
| **L03b** | L02 with A2's proof's `issuedAt` moved 1 ms, its `leafHash` kept | the proof **failed** (§8.2): step 2's leaf hash and step 4's path | FAILED | FAILED |
| **L04** | listing 9 with each card's issuance instant added to its leaf as `issuedAt`; the root unchanged, since leaf format 5 does not hash it | the leaf set malformed (§7.2) — though its root would reproduce | FAILED | INCOMPLETE |
| **L05** | listing 9 served at leaf format 3, `issuedAt` in every leaf and the root recomputed at leaf format 3 | the root does not reproduce the entry's, and `leafFormatVersion` 3 is not §0.3's 5: integrity | FAILED | INCOMPLETE |
| **L06** | the walk with entry 4's `drawOpenSeq` removed, its stored hash kept | **one** problem: entry 4 malformed (§6.2n) | FAILED | INCOMPLETE |
| **L07** | the walk with entry 9's `formatVersion` restated as 3 and its `drawOpenSeq` dropped, its stored hash kept | **one** problem: entry 9 does not reproduce under the v3 preimage | FAILED | FAILED |
| **L08** | chain D's walk; the genesis's and every listing's leaf set — 4, 7 and 9 L01's, byte for byte; A2's proof against listing 14, where it is vacant and A's | every entry reproduces; every leaf set bound at leaf format 5; the proof verified; no withheld change moves a line, and 17 and 18 move with their cohorts | VERIFIED | INCOMPLETE |
| **L10** | chain P's walk and its listings' leaf sets | every entry reproduces; every leaf set bound; listing 13's membership is listing 8's | VERIFIED | INCOMPLETE |
| **L11** | chain R's walk and its listings' leaf sets | every entry reproduces; every leaf set bound; listing 13 is empty and listing 16 holds all eight cards | VERIFIED | INCOMPLETE |
| **L09** | L08's walk, byte for byte, with two holders' sealed evidence for one serial: A's leaf set for B1's second episode (`seq` 12) and B's proof for its first (`seq` 5) | both bound and verified, each against its own entry | VERIFIED | INCOMPLETE |

**What these catch.** A verifier that reads a format-5 `daily_root` as an unsupported type, or
takes its leaf encoder from anything but §0.3's row, refuses L01 and L02, honest logs. One that
encodes `issuedAt` at leaf format 5 fails L01. One that leaves an `issuedAt` member on a listing leaf
unread passes L04 — a document that verifies and publishes every pack's instant. One that binds a
leaf set to the entry's `formatVersion` rather than the table, or reads an absent `drawOpenSeq` on a
format-5 listing as `0`, passes L05 or L06. One that requires a `card_issuance`'s documents from the
origin reads L01 as something other than the honest log it is; one that will not check a holder's
copy without them being published cannot read L02; and one that checks a holder's copy any less
strictly than a published one passes L03a or L03b. And one that reports A2 as held by anyone, or
listing 9 as the cards held when it was written, says what §6.2n forbids. **No verifier can catch the
statistics defect from a log** — the holder counts are never checkable (§11's limit 13) — so L08 pins
it for publishers and implementers: a publisher computing statistics from live holdings writes
another entry 11 and 17 than L08's; one counting holder changes towards a cohort writes another
listing 13 than L10's — C's pack gone and E's present; and one counting re-entries writes another
listing 13 than L11's — C's pack beside two cards anyone can subtract. Every byte of §13.1–§13.23
is unchanged.

**And the verifier before this revision** (the last column): SPEC 1.18's reads every honest vector
here INCOMPLETE — a format-5 `daily_root` or `correction` is a type it does not implement there,
capability — and never FAILED; it reads FAILED only where an element it can read was changed: a
holder's copy of a format-5 issuance it does implement (L03a, L03b), and an entry restated to format
3 (L07). L04, L05 and L06 change only what it cannot read, so it reads them INCOMPLETE, and L08 to
L11 honest, so INCOMPLETE. A newer committed type is not an accusation.

### 13.25 The reschedule (1.20)

**Where they come from — the order is the point.** Every value below was built from this
document's prose alone — §6.3's preimage, §6.2o's document, §6.2g's empty-set digest and §9.7's
page — with SHA-256, big-endian integers and a JSON writer, by a script that read neither this
repository's verifier nor the publisher's code; and every expectation was written from §6.2f, §6.2o,
§6.4, §9.6, §9.7 and §12. The base run is §13.16's S01, byte for byte: entries 1 to 4, the open's,
close's and snapshot's documents, and both entry sets, every one bound and recomputed; Q10 reuses
§13.17's W08, Q19 W11's snapshot, and Q22 W01's void. **Only then**, with the verifier implemented
from this document, **the publisher's own pure code** —
its entry encoder, its chain check and its reschedule document builder, run read-only, without its
database — and its database's SQL document format string and preimage, transcribed, were run
over the same bytes as a witness: its encoder reproduces every entry hash below, its SQL preimage
gives the same hash for every reschedule it could have written, its builder and its SQL format
string rebuild every document whose members §6.2o admits byte for byte and refuse `drandRound` at or
below `supersededRound` and integers out of range; and its chain check in code asks §6.4's
questions of a reschedule but not whether one follows a void, and none of C15's, which its database
asks — a half of the publisher this exercise did not run. `fixtures/spec-1.20/MANIFEST.json` keeps
what the publisher said apart from what is expected, and records beside both what SPEC 1.19's
verifier, unchanged, says of each directory (`baseline`): an unsupported type wherever a supported
reschedule stands, never hashed and never a pass. One construction from the prose and a witness:
**not** the independent-implementer exercise of §13.1–§13.7, and **not** bytes the publisher's
database wrote — no representative reschedule written by its database is published or was obtained
(§12).

**The rounds.** S01's snapshot committed round 33477412, scheduled at 1793235600000 ms (§13.14).
The first reschedule is published at 1793235312345 ms — after that round's deadline, had the margin
been the publisher's 300 seconds, which nothing here checks — and names round 33478517, scheduled at
1793238915000 ms; the second names 33479619 (1793242221000 ms) and the third 33480720
(1793245524000 ms), each the first round at least an hour past its reschedule's `publishedAt`,
as the publisher's lead was when measured. Those choices make the vectors look like the publisher's;
none of them is a rule a verifier checks (§6.2o).

**Q01's reschedule document** — 117 bytes, one line, whose SHA-256 is
`5168b106f2d06c80442f287a97b62e9b8dc6730c2e0b384044bfef905ae79e91`:

```
{"commitment":"draw_reschedule","documentVersion":1,"drandRound":33478517,"snapshotSeq":4,"supersededRound":33477412}
```

**Its entry** — `seq` 5, after the snapshot — and **its preimage** (168 bytes), a void's but for
the type byte:

```
73636f7263683a656e7472793a7631                                     utf8("scorch:entry:v1")
eb178380ce08c8cd7a5f2d4f3a3aa6bffdcbf5b8282a923e6d95dbbc0fdd47c9   prevEntryHash
5168b106f2d06c80442f287a97b62e9b8dc6730c2e0b384044bfef905ae79e91   merkleRoot: SHA256(D)
0000000000000005                                                   u64(seq)
000001a185275ed9                                                   u64(publishedAt)
0000000000000000                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
07                                                                 u8(entryType) draw_reschedule
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf   salt (raw bytes)
00000000                                                           u32(tierCount)
0000000000000002                                                   u64(drawOpenSeq)

entryHash -> a5dd872f4334b04cbc26a29a23667264142bb8c157ab5aa0c71912947288580d
```

**Q02's second document**, superseding the round the first named — 117 bytes, SHA-256
`6be99176f5eed687e790b8cef98b02d4e1a7fd03e9cb0ec9e63eef605655d841`:

```
{"commitment":"draw_reschedule","documentVersion":1,"drandRound":33479619,"snapshotSeq":4,"supersededRound":33478517}
```

Each row is a directory under `fixtures/spec-1.20/`, laid out as §13.16's: `entries.json`, the
commitment documents offered and the entry-set pages offered. Unless the row says otherwise the run
is S01's four entries and a reschedule at `seq` 5, every document and set of S01 is bound and
recomputed, and "a self-consistent" entry is one whose stored hash is its §6.3 hash. "Found" is the
one finding that decides the row; "C15" is §6.2o's outcome for each supported reschedule.

| Vector | The case | Found | C15 | Verdict |
|---|---|---|---|---|
| **Q01** | An honest open, close, snapshot and a first reschedule, every document and entry set offered | nothing | 5 held | VERIFIED |
| **Q02** | Two reschedules of one promotion: the second supersedes the round the first named | nothing; the round in force is 33479619 | 5 and 6 held | VERIFIED |
| **Q03** | Q02 without either reschedule's document — what a shut publication switch gives (§9.6) | 5's and 6's documents unavailable | 5 and 6 unavailable | INCOMPLETE |
| **Q04** | Q01, the reschedule's stored entryHash altered | entry 5 does not reproduce under the v4 preimage | 5 held | FAILED |
| **Q05** | Q01's reschedule beside a document restating its new round | 5 failed at the digest; nothing in it read | 5 incomplete: C11's finding counts | FAILED |
| **Q06** | A self-consistent first reschedule whose supersededRound is not the snapshot's round | C15: round 33477413 was never in force | 5 failed | FAILED |
| **Q07** | Q01, then a second reschedule superseding the snapshot's round again, for another new round | C15: 6 supersedes 33477412, and 5's round 33478517 is in force | 5 held, 6 failed | FAILED |
| **Q08** | Q01, then a second entry committing the first reschedule's document byte for byte | C15: the replay supersedes 33477412, and 5's round is in force | 5 held, 6 failed | FAILED |
| **Q09** | A self-consistent reschedule whose document names seq 3, the close | C15: seq 3 is not a snapshot | 5 failed | FAILED |
| **Q10** | Two promotions — open 2, close 3, open 4, close 5, snapshots 6 and 7 — and open 4's reschedule at seq 8 naming snapshot 6, open 2's | C15: another open's snapshot; every lifecycle rule holds | 8 failed | FAILED |
| **Q11** | A self-consistent reschedule published exactly at its new round's scheduled instant | C15: the publisher's clock, at the new round's instant | 5 failed | FAILED |
| **Q12** | A committed reschedule document whose drandRound equals its supersededRound | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **Q13** | A committed reschedule document whose drandRound precedes its supersededRound | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **Q14a** | A committed reschedule document naming snapshotSeq 2, its open | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **Q14b** | A committed reschedule document naming snapshotSeq 5, itself | 5 malformed at step 6 | 5 incomplete: C11's finding counts | FAILED |
| **Q15a** | A committed reschedule document whose drandRound is the string "33478517" | 5 malformed: not an integer | 5 incomplete: C11's finding counts | FAILED |
| **Q15b** | A committed reschedule document whose drandRound is spelled 33478517.0 | 5 malformed: not an integer | 5 incomplete: C11's finding counts | FAILED |
| **Q15c** | A committed reschedule document carrying a sixth member, reason | 5 malformed: a member not defined | 5 incomplete: C11's finding counts | FAILED |
| **Q15d** | A committed reschedule document without supersededRound | 5 malformed: a member absent | 5 incomplete: C11's finding counts | FAILED |
| **Q15e** | A committed reschedule document whose members are out of SCJ's order | 5 malformed: not its SCJ serialization | 5 incomplete: C11's finding counts | FAILED |
| **Q15f** | A committed reschedule document whose snapshotSeq is 0 | 5 malformed: out of range | 5 incomplete: C11's finding counts | FAILED |
| **Q15g** | A committed reschedule document whose drandRound is 2^53 | 5 malformed: out of range | 5 incomplete: C11's finding counts | FAILED |
| **Q16a** | A committed reschedule document declaring documentVersion 2 | 5 unsupported — capability | 5 incomplete: capability | INCOMPLETE |
| **Q16b** | A self-consistent reschedule whose slot commits W01's honest void document, offered | 5 malformed: `commitment` names another type | 5 incomplete: C11's finding counts | FAILED |
| **Q17a** | A reschedule at entry format 5, where the type is registered and not implemented, its document offered | entry 5 an unsupported type — capability; the document not compared | none owed | INCOMPLETE |
| **Q17b** | Q01's reschedule relabelled formatVersion 3, where formats are closed | entry 5 malformed: format 3 is closed | none owed | FAILED |
| **Q17c** | Q01's reschedule relabelled formatVersion 6, a format this document does not define | entry 5 an unsupported format — capability | none owed | INCOMPLETE |
| **Q17d** | A format-4 entry of the unregistered type draw_reroll, committing Q01's document, which is offered | entry 5 an unsupported type — capability; never hashed, under any byte | none owed | INCOMPLETE |
| **Q18a** | Q01's reschedule publishing leafCount 1 | entry 5 malformed | none owed | FAILED |
| **Q18b** | Q01's reschedule without drawOpenSeq | entry 5 malformed: required | none owed | FAILED |
| **Q18c** | Q01's reschedule publishing drawOpenSeq 0 | entry 5 malformed | none owed | FAILED |
| **Q18d** | Q01's reschedule publishing its merkleRoot in upper-case hex | entry 5 malformed: upper-case hex | none owed | FAILED |
| **Q18e** | Q01's reschedule publishing a populated tierStats | entry 5 malformed | none owed | FAILED |
| **Q19** | A reschedule at seq 4 and its open's snapshot after it at 5; the reschedule's document withheld | §6.4: a reschedule before its open's snapshot | 4 unavailable | FAILED |
| **Q20** | An open, its close and a reschedule, no snapshot anywhere; the reschedule's document withheld | §6.4: a reschedule without its open's snapshot | 4 unavailable | FAILED |
| **Q21** | Q01, then a void of the same open at seq 6, before the snapshot's round by the publisher's clock | §6.4: a void after its open's reschedule, at 6 | 5 held | FAILED |
| **Q22** | W01's honest void at seq 5, then a reschedule of the same open at seq 6 | §6.4: a reschedule after its open's void, at 6 | 6 held | FAILED |
| **Q23** | A snapshot that froze no entry, its empty set offered, and a reschedule of its round | C15: the snapshot froze no entry | 5 failed | FAILED |
| **Q24** | Q01 without the snapshot's document | 4's document unavailable; its set has nothing to be held to | 5 unavailable: nothing to compare | INCOMPLETE |
| **Q25** | Q01, an entry of the unregistered type draw_result at seq 6, and a reschedule at 7 superseding the round seq 5 named | entry 6 an unsupported type — capability | 5 held, 7 incomplete: its predecessor unknown | INCOMPLETE |
| **Q26** | A self-consistent reschedule whose prevEntryHash is not the snapshot's entryHash | §6.4: a link mismatch at 5 | 5 held | FAILED |
| **Q27** | A self-consistent reschedule whose drawOpenSeq is 3, the close | §6.4: follows an entry that is not a `draw_open` | 5 incomplete: the open comparison not run | FAILED |
| **Q28** | Q01, and a page offered as the entry set of the reschedule | a set offered for a type that commits none | 5 held | FAILED |
| **Q29** | Three reschedules of one promotion, each superseding the round the one before named | nothing; the round in force is 33480720 — no cap | 5, 6 and 7 held | VERIFIED |

**What these catch.** A verifier that still treats byte 7 as unregistered reports Q01 as
INCOMPLETE and cannot tell Q04 from it — SPEC 1.19's own answer, `baseline`. One that hashes a
reschedule under another byte, or without the format-4 tail, fails Q01; one that hashes an
unregistered name at all passes nothing it should not, and Q17d shows the next byte is still not
read. One that reads a missing reschedule document as a broken one fails Q03, today's publisher.
One that binds a reschedule's document and stops there passes Q06–Q11 and Q23; one that compares
the superseded round with the snapshot's alone passes Q07 and Q08 and fails Q02 and Q29, an honest
chain; one that caps the number of reschedules fails Q29. One that lets an equal instant pass passes
Q11 — and one that reports Q01's pass as proof that round 33477412 lacked an attestation, or that the
reschedule was made without knowing its outcome, overclaims (§6.2o's propositions 3 and 4). One
that skips step 6 passes Q12–Q14b. One that reads the lifecycle from documents cannot see Q19 and
Q20, whose documents are withheld; one that asks only one direction of the void rule passes Q21 or
Q22 — the publisher's own chain check passes Q22. One that guesses a predecessor across an element
it cannot read reports Q25 as held or as failed. **And nothing earlier moved:** no vector of
§13.1–§13.24 carries byte 7, so every one says what it said.

### 13.26 The Unicode form of hashed text (1.21)

The machine-readable half is `fixtures/spec-1.21/vectors.json`, which holds every value below and
is **pure ASCII**: each character above `U+007E` is a JSON `\uXXXX` escape, so no editor, checkout
or transport can change a form in it. Nothing in this section is pasted text either. Every string
is given as its code points and its bytes, because a table that showed two spellings of one name
as they render would show the same thing twice.

**Where the values come from.** This document's prose — §0's `utf8` and `lp`, §1, §2.2 and §6.2g —
with `hashlib`, `struct` and `json`, by a script that imports neither this repository's verifier
nor the publisher's code, and that wrote each SCJ document out by hand rather than serializing
it. Its positive controls are §13.1's fourth row, §13.2's first hash and §13.14's ES-utf8-order
digest, each of which it reproduces. **The publisher is a witness, afterwards**: its pure
serializer and its entry-set encoder, run without its database,
give every byte and digest below (§12).

**Strings.** `utf8(s)` and `lp(utf8(s))` for fourteen strings. The last column is what a
**publisher** does with the string in card metadata since 1.21 (§1 rule 9). **It is not a
verifier's verdict on anything**: a verifier computes the two byte columns, for every row alike.

| | Code points | What it is | `utf8(s)` | `lp(utf8(s))` | A publisher, in card metadata |
|---|---|---|---|---|---|
| **UT01** | `U+004A U+006F U+0073 U+00E9` | `Jos` and the precomposed letter | `4a6f73c3a9` | `000000054a6f73c3a9` | issued |
| **UT02** | `U+004A U+006F U+0073 U+0065 U+0301` | `Jose` and a combining acute: UT01's name | `4a6f7365cc81` | `000000064a6f7365cc81` | **refused**: not NFC |
| **UT03** | `U+00C5` | A with ring, precomposed | `c385` | `00000002c385` | issued |
| **UT04** | `U+0041 U+030A` | `A` and a combining ring: UT03's letter | `41cc8a` | `0000000341cc8a` | **refused**: not NFC |
| **UT05** | `U+212B` | ANGSTROM SIGN, a singleton: UT03's letter | `e284ab` | `00000003e284ab` | **refused**: not NFC |
| **UT06** | `U+D55C` | a Hangul syllable, precomposed | `ed959c` | `00000003ed959c` | issued |
| **UT07** | `U+1112 U+1161 U+11AB` | three conjoining jamo: UT06's syllable | `e18492e185a1e186ab` | `00000009e18492e185a1e186ab` | **refused**: not NFC |
| **UT08** | `U+0071 U+0323 U+0307` | `q`, dot below, dot above: canonical order | `71cca3cc87` | `0000000571cca3cc87` | issued |
| **UT09** | `U+0071 U+0307 U+0323` | `q`, dot above, dot below: UT08's marks reversed | `71cc87cca3` | `0000000571cc87cca3` | **refused**: not NFC |
| **UT10** | `U+0069 U+0073 U+006E U+2019 U+0074` | `isn`, a curly apostrophe, `t` | `69736ee2809974` | `0000000769736ee2809974` | issued |
| **UT11** | `U+0069 U+0073 U+006E U+0027 U+0074` | `isn`, a straight apostrophe, `t` | `69736e2774` | `0000000569736e2774` | issued |
| **UT12** | `U+FB01 U+006E U+2026 U+00A0 U+0078 U+00B2` | ligature fi, `n`, ellipsis, no-break space, `x`, superscript two | `efac816ee280a6c2a078c2b2` | `0000000cefac816ee280a6c2a078c2b2` | issued |
| **UT13** | `U+105D2 U+0307` | a Todhri letter and a combining dot above | `f0909792cc87` | `00000006f0909792cc87` | **depends on the Unicode version** |
| **UT14** | `U+105C9` | the Todhri letter UT13 composes to, from Unicode 16.0 | `f0909789` | `00000004f0909789` | issued |

**Canonically equivalent, and different bytes:** UT01 = UT02; UT03 = UT04 = UT05; UT06 = UT07; UT08 = UT09; UT14 = UT13.
Each group is one text to Unicode — NFC maps every member to the group's first, under a
Unicode version that knows the characters — and no two
members share a byte string, so no two share a hash of any kind. **Not equivalent at all:** UT10
and UT11. A curly and a straight apostrophe are two characters; no normalisation form maps either
to the other, and they are not offered to a publisher as a choice of form.

**UT12 is why the form is NFC and not NFKC.** Its four compatibility characters are NFC as they
stand. NFKC would rewrite the string to `fin... x2` — `66 69 6e 2e 2e 2e 20 78 32` — which is
other text, and a publisher issuing in NFKC would have changed what its author wrote.

**UT13 is why the hash is not over a normalised form.** Unicode 16.0 assigned `U+105D2`, and the
letter `U+105C9` that it composes to with `U+0307`. A library carrying 16.0 or later says UT13 is
not NFC and that its NFC form is UT14; a library carrying 15.1 or earlier knows neither character
and leaves UT13 as it is. Both are correct. Its bytes, `f0 90 97 92 cc 87`, are the same to
everyone.

**Card metadata** (§2.2), at metadata `formatVersion` 1. Each object is
`{"editionCap":null,"formatVersion":1,"name":<s>,"rarity":"common"}`, with `name` the string
named — or, for UM10–UM12, `name` `Vector Card` and a `flavorText` of the string named, which SCJ
puts second. **A verifier computes every row.** The last column is the publisher's.

| | String | In | `metadataContentHash` | A publisher (1.21) |
|---|---|---|---|---|
| **UM01** | UT01 | `name` | `sha256:cec1b1a56a4fe67924cbe7df2cbfe09cb4265f5d3369944a170298a5a99e9643` | issues it |
| **UM02** | UT02 | `name` | `sha256:ebb5c36eaaf46ad16d62db97d1b723eec279f4b59df62ab10f88a1d1e508c89a` | **refuses it** |
| **UM03** | UT03 | `name` | `sha256:db7b3742dc2bee9a6bacd40e93c9ab0fd1b3d652e514d234263d0c8f793cc821` | issues it |
| **UM04** | UT04 | `name` | `sha256:31e6a36bbbe1fb8082cbef349858c63b6774649c464df09e49ba71db45bd437f` | **refuses it** |
| **UM05** | UT05 | `name` | `sha256:58507d9215f932ad71c2fb3d260a124bcf95e6c8d2e9172ef7c3dc3311e3484a` | **refuses it** |
| **UM06** | UT06 | `name` | `sha256:9567c351ae60b194d77a5f7b2c49c8ea3c55844028439cd15794a235c463978e` | issues it |
| **UM07** | UT07 | `name` | `sha256:c28471889abf367aeef525bf923b74719439e6ca97fc993c9546464be087781c` | **refuses it** |
| **UM08** | UT08 | `name` | `sha256:601f7b65ae64e6b3f40441169d7f0e3be5acc3d82533b1803ddce11ebd5d6652` | issues it |
| **UM09** | UT09 | `name` | `sha256:4c5c2b85f8b8e6d486e5a5c600887394001fb70f2a3510bf8f794d5ce9efe0a5` | **refuses it** |
| **UM10** | UT10 | `flavorText` | `sha256:022d7142c805bf09151eda3182b2bfda76c84ccc800bac36acc2acbe45391f40` | issues it |
| **UM11** | UT11 | `flavorText` | `sha256:fa617acabc96fe9dc0ba581905162157c4482b466e03fad30469a2729d5a1e3f` | issues it |
| **UM12** | UT12 | `flavorText` | `sha256:63be636ebf15ada64b19f566d90a0a711ba07df28dc3a29be6cc241a6f2e6440` | issues it |
| **UM13** | UT13 | `name` | `sha256:076788d34d2ebfb57f786bf254296de213e3f44fa8c94b7799ef36f2372a6bad` | **depends on the Unicode version** |
| **UM14** | UT14 | `name` | `sha256:be93c151636ceede887c8ac9e546af85765d90379dfe2475337cedf952675ff0` | issues it |

UM01's SCJ bytes are `7b2265646974696f6e436170223a6e756c6c2c22666f726d617456657273696f6e223a312c226e616d65223a224a6f73c3a9222c22726172697479223a22636f6d6d6f6e227d`
and UM02's are `7b2265646974696f6e436170223a6e756c6c2c22666f726d617456657273696f6e223a312c226e616d65223a224a6f7365cc81222c22726172697479223a22636f6d6d6f6e227d`:
the same but for `c3 a9` against `65 cc 81`. **Fourteen objects, fourteen digests.** UM02 is not a
defective UM01. It is another card, which a publisher following 1.21 does not issue, and which a
verifier handed it hashes to exactly the value above.

**As an object key (§1 rule 2).** `{UT01: 2, UT02: 1}` serializes as
`7b224a6f7365cc81223a312c224a6f73c3a9223a327d`
— SHA-256 `311ed318e352845b02a76bf3dec6fb995c85f6aca07f95b8438c5e77c267f01e` —
with UT02's member first: `U+0065` sorts before `U+00E9`. Two keys that render alike are two
members.

**Outside SCJ: the entry-set digest (§6.2g)**, `draw_snapshot`, `drawOpenSeq` 2. The identifiers are
the strings named, in the order hashed.

| | Identifiers | Preimage | `entrySetHash` |
|---|---|---|---|
| **US01** | UT01 | `73636f7263683a647261772d656e7472792d7365743a76310400000000000000020000000000000001000000054a6f73c3a9` | `sha256:e5307a15b4437c4bc71686c254bea33194889d5e7724ae2e8ab9618cd3826810` |
| **US02** | UT02 | `73636f7263683a647261772d656e7472792d7365743a76310400000000000000020000000000000001000000064a6f7365cc81` | `sha256:149cb7605a79cd5dc8907cd12bfdd9aa91db7b1d3e437f7fc8d6a7d7a4b48453` |
| **US03** | UT02, UT01 | `73636f7263683a647261772d656e7472792d7365743a76310400000000000000020000000000000002000000064a6f7365cc81000000054a6f73c3a9` | `sha256:beace186373a9d8384ccad348ccab506fac394dc8b65d30c4ef112911ee2029b` |

US03 holds both spellings of one name as two entries, UT02 first because `65` sorts before `c3`. A
verifier that normalised its identifiers would find one identifier twice and refuse an honest
set (§6.2g rule 3); one that hashed US02's set as US01's would have verified a set nobody
committed.

**The unpaired surrogate.** `U+D800` alone — which JSON spells `"\ud800"`, and an ordinary
parser may hand over — has no UTF-8 encoding, so there are no bytes to give. SCJ rejects it (§1
rule 8); an entry-set identifier holding one is refused (§6.2g rule 1); an entry whose
`correctionReason` or tier name holds one has no preimage and is malformed (§6.3). A verifier
MUST report it and MUST NOT raise out of the run for it (§8.2).

**What these catch.** A verifier that normalises to NFC before hashing reproduces UM01's digest
for UM02, US01's for US02, and refuses US03 — it passes every vector of §13.1–§13.25, none of which
holds two spellings of one text, and fails here. One that normalises to NFD does the converse.
One that normalises to NFKC also fails to reproduce UM12's digest. One that refuses, or flags,
text that is not NFC rejects UM02, UM04, UM05, UM07 and UM09, which are records like any other — and
answers UM13 one way this year and another way next. One that folds a curly apostrophe to a
straight one gives UM10 the digest of UM11. **And nothing earlier moved:** no vector of
§13.1–§13.25 changes, and none of them depended on a form.

### 13.27 Card metadata `formatVersion` 2 (1.22)

The machine-readable half is `fixtures/spec-1.22/vectors.json`, which holds every value below and
more of each object than a table has room for. Like §13.26's file it is **pure ASCII**: every
character above `U+007E` is a JSON `\uXXXX` escape.

**Where the values come from.** This document's prose alone — §0's `utf8`, §1 and §2.2 — with
`hashlib` and `json`, by a script that imports neither this repository's verifier nor any
publisher code, in a session that read no publisher source. Each SCJ document was written out by
hand, as text, and never produced by a serializer. Its positive controls, each reproduced before
a new value was trusted: §13.1's fourth row, §13.2's two hashes, and §13.26's UM01 and UM02.
**Two witnesses, afterwards, neither of them the publisher**: this repository's SCJ serializer,
which has no version gate, and a separate construction in another language — sorted keys and the
language's own string writer — each give every byte and digest of the fifteen recomputed rows.
**That is one author and no publisher**, which is less than §13.9 claims for its vectors, and
much less than §13.1–§13.7's three implementations. A value here that a clean-room implementation
cannot reproduce from the prose is a candidate defect in this document — one of three (§13.9).

**Recomputed: version 2.** Ten objects that satisfy §2.2's version-2 schema. Seven are given as
their SCJ text, which is ASCII and is exactly the bytes hashed:

```
MA01  {"cardCode":"VEC-001","editionCap":null,"family":null,"formatVersion":2,"name":"Vector Card","parallelOfCardCode":null,"rarity":"common","seriesSlug":"vector-series"}
MA02  {"cardCode":"VEC-002","editionCap":50,"family":"vector-family","formatVersion":2,"name":"Vector Card Two","parallelOfCardCode":null,"rarity":"rare","seriesSlug":"vector-series"}
MA03  {"artist":"A. Fixture","cardCode":"VEC-002-P","editionCap":5,"family":"vector-family","flavorText":"A fixture. Means nothing.","formatVersion":2,"lore":"Built for a test vector.","name":"Vector Card Two (Parallel)","parallelOfCardCode":"VEC-002","rarity":"rare","seriesLabel":"Vector Series","seriesSlug":"vector-series"}
MA04  {"cardCode":"VEC-004","editionCap":null,"family":null,"formatVersion":2,"name":"Vector Card Four","parallelOfCardCode":"VEC-999","rarity":"common","seriesSlug":"vector-series"}
MA05  {"cardCode":"VEC-005","editionCap":null,"family":null,"formatVersion":2,"name":"Vector Card Five","parallelOfCardCode":"VEC-005","rarity":"common","seriesSlug":"vector-series"}
MA06  {"cardCode":" ","editionCap":null,"family":" ","formatVersion":2,"name":"Vector Card","parallelOfCardCode":" ","rarity":"common","seriesSlug":" "}
MA07  {"cardCode":"VEC-007","editionCap":null,"family":null,"flavorText":"","formatVersion":2,"name":"","parallelOfCardCode":null,"rarity":"","seriesSlug":"vector-series"}
```

MA03 is one line of 321 bytes. MA08, MA09 and MA10 hold characters a page cannot be trusted to
carry, so they are given as their members and their bytes, never as pasted text:

- **MA08**: `{"cardCode":"VEC-008","editionCap":null,"family":F,"formatVersion":2,"name":"Vector Card Eight","parallelOfCardCode":null,"rarity":"common","seriesSlug":"vector-series"}`
  with `F` the string `U+004A U+006F U+0073 U+00E9` — §13.26's UT01, NFC.
- **MA09**: MA08, with `F` the string `U+004A U+006F U+0073 U+0065 U+0301` — UT02, the same name
  and not NFC.
- **MA10**: `{"cardCode":C,"editionCap":null,"family":null,"formatVersion":2,"name":"Vector Card Ten","parallelOfCardCode":null,"rarity":"common","seriesSlug":S}`
  with `C` the five code points `U+0056 U+0022 U+0031 U+005C U+000A` and `S` the five
  `U+0073 U+002F U+007F U+00E9 U+1F600`.

| | What it shows | SCJ bytes | `metadataContentHash` |
|---|---|---|---|
| **MA01** | the smallest version-2 object: both nullable identity members `null`, written `null` | 166 | `sha256:97d94fadd9852b0f92da2e42c5355763b81b9fe806e16d5f5df9f15c62781c98` |
| **MA02** | a `family` that is a string; a capped edition | 177 | `sha256:41fe294e010b2cd137e0a8a983d6d128fede6831f91e92b48a69e17430f830b4` |
| **MA03** | all twelve members, in SCJ's order | 321 | `sha256:564fdaab8051cdee79ef384f0796c4bce9af2d70d472d78e8635b26fe5b3610e` |
| **MA04** | no relation is checked: `family` is `null` beside a `parallelOfCardCode`, and no object here carries `VEC-999` | 176 | `sha256:089d8c62cf05380c0142295e05c766765517534fd15e1ecf9f0b08de8b8b2554` |
| **MA05** | `parallelOfCardCode` equal to the object's own `cardCode`: no rule compares them | 176 | `sha256:ec700b7985c363e5b93b4cd90560dbba1d35923618289ec68f705b048260cbac` |
| **MA06** | each identity string is one `U+0020`: non-empty, and nothing is trimmed | 146 | `sha256:d4bb83d851ffc9ca49c67f76f1096f29b760500fc502ebfd6f15036e70124b54` |
| **MA07** | `name`, `rarity` and `flavorText` empty: the non-empty rule is the identity members' alone | 165 | `sha256:bddd2c24eba19b59c8fb5c5a6f1e5b8934dcb362813bbc4d02102159f7ad0081` |
| **MA08** | an identity string above ASCII, NFC, as literal UTF-8 | 175 | `sha256:9ffe583449f6746c347eaa0848630dee8419915cdffd7a8181677f90bda9551b` |
| **MA09** | MA08 in another form: hashed as received, another digest; **a publisher following 1.21 does not issue it**, and a verifier neither refuses nor converts it | 176 | `sha256:684e2869a555b12982ca8d58180146f52fd11dd792198daa280204ba5a03e007` |
| **MA10** | §1 rule 7 in the identity members: three escapes in `cardCode`, none in `seriesSlug` | 167 | `sha256:8e560908d0908e463a4546d397a5bf5d83741b5146b0c9141fbb81684bf85d1c` |

MA01's bytes are
`7b2263617264436f6465223a225645432d303031222c2265646974696f6e436170223a6e756c6c2c2266616d696c79223a6e756c6c2c22666f726d617456657273696f6e223a322c226e616d65223a22566563746f722043617264222c22706172616c6c656c4f6643617264436f6465223a6e756c6c2c22726172697479223a22636f6d6d6f6e222c22736572696573536c7567223a22766563746f722d736572696573227d`.
MA08's are
`7b2263617264436f6465223a225645432d303038222c2265646974696f6e436170223a6e756c6c2c2266616d696c79223a224a6f73c3a9222c22666f726d617456657273696f6e223a322c226e616d65223a22566563746f722043617264204569676874222c22706172616c6c656c4f6643617264436f6465223a6e756c6c2c22726172697479223a22636f6d6d6f6e222c22736572696573536c7567223a22766563746f722d736572696573227d`
and MA09's are
`7b2263617264436f6465223a225645432d303038222c2265646974696f6e436170223a6e756c6c2c2266616d696c79223a224a6f7365cc81222c22666f726d617456657273696f6e223a322c226e616d65223a22566563746f722043617264204569676874222c22706172616c6c656c4f6643617264436f6465223a6e756c6c2c22726172697479223a22636f6d6d6f6e222c22736572696573536c7567223a22766563746f722d736572696573227d`:
the same but for `c3 a9` against `65 cc 81`, one byte longer. MA10's are
`7b2263617264436f6465223a22565c22315c5c5c6e222c2265646974696f6e436170223a6e756c6c2c2266616d696c79223a6e756c6c2c22666f726d617456657273696f6e223a322c226e616d65223a22566563746f7220436172642054656e222c22706172616c6c656c4f6643617264436f6465223a6e756c6c2c22726172697479223a22636f6d6d6f6e222c22736572696573536c7567223a22732f7fc3a9f09f9880227d`:
`cardCode`'s value is written `56 5c 22 31 5c 5c 5c 6e` — `V`, `\"`, `1`, `\\`, `\n` — and
`seriesSlug`'s `73 2f 7f c3 a9 f0 9f 98 80`, with `/`, `U+007F` and both characters above ASCII
as themselves.

**Recomputed: version 1, as ever.** Five version-1 objects. The first three are vectors this
document already printed, and each digest is the one it printed:

| | The object | SCJ bytes | `metadataContentHash` |
|---|---|---|---|
| **MB01** | §13.2's first object | 175 | `sha256:350cde23dd59aa35fb4b7015a4e165b83811455aa75d317f4090323c3d0b324c` |
| **MB02** | §13.2's second object | 148 | `sha256:f7a5bf32d654ff56d241c96cfdaa438e1d930e5f7ba7ac86fb227a9fad09db44` |
| **MB03** | §13.26's UM01 | 70 | `sha256:cec1b1a56a4fe67924cbe7df2cbfe09cb4265f5d3369944a170298a5a99e9643` |
| **MB04** | `{"editionCap":null,"formatVersion":1,"name":"Vector Card","rarity":"common"}` — MA01's `name`, `rarity` and `editionCap`, and no identity member: none is required of version 1 | 76 | `sha256:7c4d8e751f27f1d3a213662c232bb5b9d486095e3c345686e8296095ed644279` |
| **MB05** | `{"editionCap":null,"flavorText":"","formatVersion":1,"name":"","rarity":""}` — empty strings, permitted at version 1 as they were | 75 | `sha256:d27a803fd91ee54a8b0375aaab841171d8006f6826ab3f82a6e8da7935531eba` |

**Malformed.** Twenty-eight objects a verifier refuses, with no hash computed for any — step 2,
4 or 5 of §2.2's order. Each is integrity, the object's own, and **none is unsupported**. Each is
given as a change to a row above; `vectors.json` holds every object whole.

| | The object | Step | Refused because |
|---|---|---|---|
| **MR01** | MA01 without `cardCode` | 4 | a required identity member is absent. **Malformed version-2 metadata, not an unsupported version** |
| **MR02** | MA01 without `family` | 4 | absent is not `null`: `family` is required and nullable |
| **MR03** | MA01 without `parallelOfCardCode` | 4 | absent is not `null` |
| **MR04** | MA01 without `seriesSlug` | 4 | a required identity member is absent |
| **MR05** | MB04 with `formatVersion` `2` | 4 | a version-1 body under a version-2 number: all four identity members absent. Not read as version 1; nothing defaulted |
| **MR06** | MA01 with `cardCode` `null` | 4 | only `family` and `parallelOfCardCode` are nullable |
| **MR07** | MA01 with `cardCode` the number `7` | 4 | not a string, and not converted to `"7"` |
| **MR08** | MA02 with `family` `false` | 4 | a string or `null`; `false` is neither, and is not read as `null` |
| **MR09** | MA03 with `parallelOfCardCode` `["VEC-002"]` | 4 | an array, not a string |
| **MR10** | MA01 with `seriesSlug` `null` | 4 | not nullable |
| **MR11** | MA01 with `cardCode` `""` | 4 | an identity string is not empty |
| **MR12** | MA02 with `family` `""` | 4 | `""` is not a spelling of `null` |
| **MR13** | MA03 with `parallelOfCardCode` `""` | 4 | an identity string is not empty |
| **MR14** | MA01 with `seriesSlug` `""` | 4 | an identity string is not empty |
| **MR15** | MA01 with a thirteenth member, `mintStatus` | 4 | a member version 2 does not define |
| **MR16** | MA01 with `seriesslug` in place of `seriesSlug` | 4 | names are compared exactly: one member unknown, one absent |
| **MR17** | MA01 without `editionCap` | 4 | version 1's rules for its members hold at version 2 |
| **MR18** | MA01 with `editionCap` `0` | 4 | `0` is invalid outright, at both versions |
| **MR19** | MA01 with `lore` `null` | 4 | an optional text member is omitted, never `null` |
| **MR20** | MA01 with `cardCode` `VEC-` and `U+D800` | 5 | the schema is satisfied and the string has no UTF-8 encoding (§1 rule 8): no bytes, so no hash. Never escaped, replaced or dropped |
| **MR21** | MA02 with `family` `U+DFFF` alone | 5 | one code unit, so not empty; and no bytes |
| **MR22** | MB04 with `cardCode` `"VEC-001"` | 4 | **version 1 is closed, as it was**: an identity member is an unknown member there |
| **MR23** | MA01 with `formatVersion` `1` | 4 | a version-2 body under a version-1 number: four unknown members. A verifier does not drop them to make it hash |
| **MR24** | MA01 without `formatVersion` | 2 | no version, so no schema; not read as 1 or as 2 |
| **MR25** | MA01 with `formatVersion` `"2"` | 2 | a string |
| **MR26** | MA01 with `formatVersion` `0` | 2 | not a version: versions start at 1 |
| **MR27** | MA01 with `formatVersion` `true` | 2 | a boolean is not an integer |
| **MR28** | MB04 with `formatVersion` `2.5` | 2 | not an integer |

MR22 and MR23 are held to **version 1's** schema, because that is the version they declare. MR05
and MR23 are the same pair of mistakes from both sides — a body of one version under the number of
the other — and neither is repaired: MR05 would hash to MB04's digest if its number were quietly
read as `1`, and MR23 to MB04's if its four members were quietly dropped.

**Unsupported.** Three objects whose `formatVersion` this document does not define — step 3.
Capability, no hash, **and no schema rule applied**:

| | The object | Why it is not malformed |
|---|---|---|
| **MU01** | MA01 with `formatVersion` `3` | the object may be perfectly intact; this document cannot read it |
| **MU02** | `{"formatVersion":3,"title":"Vector Card"}` | it lacks every other member versions 1 and 2 require, and carries one neither defines. Those are versions 1 and 2's rules, and this is neither |
| **MU03** | MA02 with `family` `""` and `formatVersion` `9007199254740991` | the non-empty rule is version 2's. A verifier that applied it here would call a record it cannot read broken |

**Compared with a committed value** (§2.2). The committed value is given by the row whose digest
it is, and spelt prefixed unless the row says bare.

| | The object | The committed value | Outcome |
|---|---|---|---|
| **MH01** | MA01 | MA01's | **match** |
| **MH02** | MA01 | MA01's, bare (§2.1) | **match** |
| **MH03** | MA01 | MA02's | **mismatch** |
| **MH04** | MA01 | MA01's with its last hex digit changed | **mismatch** |
| **MH05** | MB04 | MA01's | **mismatch**: a version-1 object does not open a version-2 commitment, and gains no identity member to make it |
| **MH06** | MA09 | MA08's | **mismatch**: two forms are two objects, and MA09 is not normalised into MA08 |
| **MH07** | MB01 | MB01's, as §13.2 prints it | **match**: version 1 is compared as it always was |
| **MH08** | MU01 | MA01's | **unsupported**: nothing recomputed, so neither a match nor a mismatch |
| **MH09** | MR01 | MA01's | **malformed**: refused before any hash |
| **MH10** | MR05 | MB04's | **malformed** — and not a match, which a reader that fell back to version 1 would report |

MH04's committed value is `sha256:97d94fadd9852b0f92da2e42c5355763b81b9fe806e16d5f5df9f15c62781c90`
— MA01's digest ends `1c98`. **Ten rows, four outcomes, and none stands in for another.**

**What these catch.** A verifier that reads `formatVersion` 2 as unsupported — every verifier
built from 1.21 — computes none of MA01–MA10: honest, and no longer what this document asks. One
that hashes whatever it is handed prints a digest for MR01–MR19 and MR22–MR27, and for
MU01–MU03, and so reports a card checked over a schema it did not apply. One that reads a missing
identity member as an unknown version turns MR01–MR05 into capability and never refuses a
version-2 object for what it lacks. One that judges the schema before the version refuses MU02
and MU03 as broken. One that reads an absent member as `null` hashes MR02 and MR03; one that
reads `""` as `null` hashes MR12 and MR13; one with no non-empty rule hashes MR11–MR14. One that
carries the non-empty rule over to `name`, or back to version 1, refuses MA07 or MB05. One that
trims refuses MA06. One that invents a relation refuses MA04 or MA05. One that normalises gives
MA09 the digest of MA08 and reports MH06 a match. One that repairs a version reports MH10 a
match. **And nothing earlier moved:** no vector of §13.1–§13.26 changes, and MB01–MB03 are three
of them, recomputed.

### 13.28 The capped supply (1.23)

The machine-readable half is `fixtures/spec-1.23/`: one directory per case, holding the documents a
verifier is handed — the walk as `entries.json`, a roster's document as `commitment-<seq>.json`, a
card's leaf set or proof, supply evidence as `supply-evidence-<label>.json`, and in three cases a
card's metadata object as `metadata-<seq>.json` — and `MANIFEST.json`, which holds every value below,
every segment of every preimage, and each case's expectation. All of it is ASCII.

**Where the values come from.** `fixtures/spec-1.23/generate.py`, which is in the repository and
rebuilds every file byte for byte (`--check`). It is written from this document's prose — §2.2, §3.2,
§4, §5, §6.2d, §6.2p–§6.2u and §6.3 — with `hashlib` and `struct`, and imports neither this
repository's verifier nor any publisher code. **Every expectation is written by hand in its case
table**; nothing in it evaluates a case, so no expectation is an implementation's output. **Every
secret, tag, cover, salt and nonce in these vectors is the SHA-256 of a label**, so that they can be
rebuilt — which is what a publisher's must never be (§6.2p). Its positive controls, each reproduced
before any new value was written:

- section 13.9 entry hash (format 3, zero leaves): `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34`
- section 13.24 holder commitment (v2): `e0e1c3f0171cc96b13fa9350973756fb11f80b8ae43ed0d4d5c862a1dc264a1a`
- section 13.24 leaf hash (leaf format 4): `f7a30acd8165a00328e2447203aee1e8ed2c4ec248d68171c072de8ca22e8986`
- section 13.24 entry hash (format 5 card_issuance): `ab04061132fd437a584f34d9988a1037752b06ffb8a5c763191986124c82e18f`
- section 13.24 entry hash (format 5 daily_root, two tier lines): `1cd77f15ec5b20ebd242bb6b34db92d65de19a9fc7d178f227152db1d01b5e75`
- section 13.24 listing root (five leaves, leaf format 5): `aae328d475bb844ef8bfbf6d517bdcb13f8c0c172b2f549175e19536d7b2e763`
- sections 5.2 and 5.3 agree for every index of every tree size from 1 to 9

**One author at a time, no publisher, and no implementation yet.** That is less than §13.9 claims
for its vectors. These vectors were written twice. The first draft's fifty-six were checked by its
author's private evaluator, by a cold reader's, and then by an independent reviewer's reference
checker, which agreed with all fifty-six and found the two defects the present text corrects: one
card rostered twice under two metadata objects, and a pack's numbered cards counted by its supersessions.
**Every file here was rebuilt for the corrections** — a roster row
gained two members and every carrier a companion, so every `seq` after 2 and every hash moved — and
the session that made them ran a private evaluator of its own over all of these, written from the
corrected prose, kept out of the repository so that an implementer cannot read it, and
mutation-tested twenty-six ways; it agrees with every expectation. That is spec-against-code by one
hand again, not independence. **A second independent review then found two defects in the
correction** — no carrier was owed when nothing was sold, so a released unit could wait for ever,
and nothing held a supersession's `publishedAt` or salt to a cover's — and **every file here was
rebuilt again** for the carrier schedule and the companion envelope: a whole-ledger entry gained
eleven companions, every companion its carrier's moment, so every `seq` after a listing and every
hash after entry 3 moved, and eight cases were added. The session that made that correction ran a
private reference checker of its own, written from the corrected prose and kept out of the
repository, over all seventy-six; it agrees with every expectation, and each of its rule-5
mutations — one companion on a whole-ledger entry, a block of any length up to twelve, a format-5
issuance taken for a carrier, and no check of the moment, the salt or the members — is caught by
at least one case. That is one hand again, and **no independent check has been made of these
bytes**. A value here that a clean-room implementation cannot reproduce from the prose is a
candidate defect in this document — one of three (§13.9).

**The cast.** Two rostered editions, and eight that are in no roster of chain C:

| | `editionId` | The card: `seriesSlug`, `cardCode` | Cap | `metadataContentHash` | `artworkContentHash` |
|---|---|---|---|---|---|
| **E1** | `1a2b3c4d-00e1-4a00-8000-00000000000a` | `vector-series`, `VEC-E1` | 3 | `sha256:dce008e55295df1263d81e49a3d97b2025dc71e15da50937e992adc784cac403` | `sha256:a181df41878e8ab76906af7ac365d9627e3d192b6737fdd9a0fb97ab63db830d` |
| **E2** | `1a2b3c4d-00e2-4a00-8000-00000000000a` | `vector-series`, `VEC-E2` | 2 | `sha256:ea1f9f2e84cf9ed1f3b4a6907025c42d3fe5fa58da1e61fae132aa30d3dd1b67` | `sha256:cdaf3f3ccb6388daef574aad734ddb76631ac4ccd9def18308418e2ad68315f6` |
| **E0** | `1a2b3c4d-00e0-4a00-8000-00000000000a` | `vector-series`, `VEC-E0` | open — `editionCap` `null` | `sha256:fa4e7956b7f2135f94852c01d8f940b657fca61843b35d9665958da60fd55a04` | `sha256:d2e38b35fa552b853f5495b5abc4e396d9776b5cdee93a4d01848fbaaa440cfc` |
| **E9** | `1a2b3c4d-00e9-4a00-8000-00000000000a` | `vector-series`, `VEC-E9` | 4, in no roster of chain C | `sha256:4154d86727a57891c61d8fe61a5d393104122ec65cb6f6587cdd80a210d9fd44` | `sha256:3f092ad4a9b2aeaa6279dde922d7829274f5b6fc5dac6bef0de30519019ba86d` |
| **E7** | `1a2b3c4d-00e7-4a00-8000-00000000000a` | `vector-series`, `VEC-E2` | 2 — **E2's metadata object**, byte for byte, under another `editionId` | `sha256:ea1f9f2e84cf9ed1f3b4a6907025c42d3fe5fa58da1e61fae132aa30d3dd1b67` | `sha256:cbb70791651c85fad7e3d67a80466e70a01bbbaa23b16a617dbd58f5c8e978e7` |
| **E8** | `1a2b3c4d-00e8-4a00-8000-00000000000a` | `vector-series`, `VEC-E2` | 2 — **E2's card** under other bytes: E2's object and `"flavorText":""` | `sha256:9c9d9f52eb30c8562638448c590457d68b4a68579b98fc6ae152c84f3d390a44` | `sha256:414e31c75cf0c886c5413c58b3c9ee6ab791b79632cd7abab5ee5aa48976ddb5` |
| **E4** | `1a2b3c4d-00e4-4a00-8000-00000000000a` | `vector-series`, `VEC-E2` | 1 — **E2's card** under other bytes: E2's object with a cap of 1 | `sha256:1c718d51c839db61687bb7fd67451c4b0e572f39486f4d835fd35ffa7abd08bc` | `sha256:472253ea788a2eab71fd9e647b171a198f82eba1201df7480270c4aa1ebb3434` |
| **E5** | `1a2b3c4d-00e5-4a00-8000-00000000000a` | `other-series`, `VEC-E2` | 2 — E2's card code in **another series**: another card | `sha256:14d122ab4042bb40e1daa429a3b8de97f4767e831f9d52fb333513618b66c2d6` | `sha256:0cd8ececfce672cc034ad452eed83bc040c31cebf5fb8d30ae2d9e4649b45f6e` |
| **E6** | `1a2b3c4d-00e6-4a00-8000-00000000000a` | `vector-series`, `VEC-E6` | 1 — another card code under **E2's artwork**: another card | `sha256:f2ea3fb84be9673cc121ce66bf53f347a0e5920c3565dc771ad5dd0145b25570` | `sha256:cdaf3f3ccb6388daef574aad734ddb76631ac4ccd9def18308418e2ad68315f6` |
| **EQ** | `1a2b3c4d-00ec-4a00-8000-00000000000a` | `vector-series`, `VEC-EC` | 12, in no roster of chain C — **chain Q's** one edition (G11, G12) | `sha256:ce40a824bb2f316664aa6bcb6cce01fca68b4a3ad2fcc6d97f3531f3070f2888` | `sha256:9786f66b826e07011c6e2cb99f1645ead03e5c06ebb97aaf1d21ea5349777393` |

Each `metadataContentHash` is §2.2's hash of a version-2 metadata object `MANIFEST.json` gives whole;
E2's is `{"cardCode":"VEC-E2","editionCap":2,"family":null,"formatVersion":2,"name":"Vector Edition Two","parallelOfCardCode":null,"rarity":"rare","seriesSlug":"vector-series"}`. E8's is the same object with one member more — `{"cardCode":"VEC-E2","editionCap":2,"family":null,"flavorText":"","formatVersion":2,"name":"Vector Edition Two","parallelOfCardCode":null,"rarity":"rare","seriesSlug":"vector-series"}` — and that is the whole of the
difference between two hashes that name one card. Each `artworkContentHash` is 32 labelled bytes: no
artwork exists.

**One generation's values** — generation 1 of serial 2 of E2, the card chain C issues at entry 9.
Its opening secret is `809fecfb90b69eea06df80801a9b9169e64e4b1283e37b1bd6c4d7c25f8d6fa3` and its closing tag `d5e3ea2c8007340617fc236f82975e9b4e27c0811ebe2fb82b20a96b9de3a8a4`.

The opening tag, 57 bytes hashed:

| Segment | Bytes | Hex |
|---|---|---|
| `utf8("scorch:supply:open-tag:v1")` | 25 | `73636f7263683a737570706c793a6f70656e2d7461673a7631` |
| `openingSecret` | 32 | `809fecfb90b69eea06df80801a9b9169e64e4b1283e37b1bd6c4d7c25f8d6fa3` |

`openingTag` = `51838cd2a2ce7ec69fe9f964868bdcf5129a4fa3c01112e829019cbb02e18fc8`. The opening commitment, 60 bytes hashed:

| Segment | Bytes | Hex |
|---|---|---|
| `utf8("scorch:supply:open-commit:v1")` | 28 | `73636f7263683a737570706c793a6f70656e2d636f6d6d69743a7631` |
| `openingSecret` | 32 | `809fecfb90b69eea06df80801a9b9169e64e4b1283e37b1bd6c4d7c25f8d6fa3` |

`openingCommitment` = `eb070ba3afd1bb253c368d029303277b0a7b1745a5fefe93e4f41e437aa0b4a7`. The generation commitment, 147 bytes hashed:

| Segment | Bytes | Hex |
|---|---|---|
| `utf8("scorch:supply:generation:v1")` | 27 | `73636f7263683a737570706c793a67656e65726174696f6e3a7631` |
| `lp(utf8(editionId))` | 40 | `0000002431613262336334642d303065322d346130302d383030302d303030303030303030303061` |
| `u64(serialNo)` | 8 | `0000000000000002` |
| `u64(generation)` | 8 | `0000000000000001` |
| `openingCommitment` | 32 | `eb070ba3afd1bb253c368d029303277b0a7b1745a5fefe93e4f41e437aa0b4a7` |
| `closingTag` | 32 | `d5e3ea2c8007340617fc236f82975e9b4e27c0811ebe2fb82b20a96b9de3a8a4` |

`generationCommitment` = `fa47541925606cf1d59102ab4a3e653c803f5699a88b1bbec1d093db36cfe1ac`.

**The slot tree.** Five slots — E1's three, then E2's two — so E2's serial 2 is at index 3 + 2 - 1 = 4:

| Index | Slot | Generation-1 commitment `G(i)` | `leafHash(G(i))` |
|---|---|---|---|
| 0 | E1 serial 1 | `94d82dc721a8a545617507f0cfd47ae225dab94a594d3c44edf3725353f3105a` | `e59349247f6cb6101ac0016c707c995a9641847f262eb5bdae7801eca07fda5a` |
| 1 | E1 serial 2 | `d4a50ec2d1e754456c3be326c74888943535d04d37fec11107a8a3132dadf3bc` | `3a85fd447fb7bd914b449d09a7e30701aa8e09366376cbf9afddeefd06d77d94` |
| 2 | E1 serial 3 | `faff56d98d51f095f5309344f40f5937db6fc2776f9d04ec4cff2b0fb5a3e7fa` | `565309ebc227547d5032d37e5f474a475014119088a8b8c3ba60ec1e00d82990` |
| 3 | E2 serial 1 | `ea51026f96fb197670b5f2d1648c85962bafd9d1792738096fa466fe22742316` | `f37cfff059d74c4901a95ea475f21c2cd8b64eb28d9b22422240f1919d17d31d` |
| 4 | E2 serial 2 | `fa47541925606cf1d59102ab4a3e653c803f5699a88b1bbec1d093db36cfe1ac` | `510444e8c62f0fe79abbf8588268e43c7b40233531e187f2ff74b453d55ff6f4` |

`slotRoot` = `486260d6deb1b88ab8ff06d04addf7b387a70e38fa981285c817237e352e4e59`, `slotCount` = 5. §5.2's audit paths, closest sibling first:

- index 4: `f7c42aab6fef340de70363412be1b0ab1eaec43efb6ad2d6a73ac0e054dbf68e`
- index 2: `f37cfff059d74c4901a95ea475f21c2cd8b64eb28d9b22422240f1919d17d31d`, `dc23d192627728a94b354b735ed0d8296f5165858561950beb9ba0ae00f86fb0`, `510444e8c62f0fe79abbf8588268e43c7b40233531e187f2ff74b453d55ff6f4`
- index 3: `565309ebc227547d5032d37e5f474a475014119088a8b8c3ba60ec1e00d82990`, `dc23d192627728a94b354b735ed0d8296f5165858561950beb9ba0ae00f86fb0`, `510444e8c62f0fe79abbf8588268e43c7b40233531e187f2ff74b453d55ff6f4`

Index 4's path is one hash long and index 2's is three: a five-leaf tree is not balanced, and a path
checked at the wrong index or under another `slotCount` does not reach the root (§5.3).

**The roster document**, 771 bytes, one line:

```
{"commitment":"supply_roster","documentVersion":1,"editions":[{"artworkContentHash":"sha256:a181df41878e8ab76906af7ac365d9627e3d192b6737fdd9a0fb97ab63db830d","cardCode":"VEC-E1","editionCap":3,"editionId":"1a2b3c4d-00e1-4a00-8000-00000000000a","metadataContentHash":"sha256:dce008e55295df1263d81e49a3d97b2025dc71e15da50937e992adc784cac403","seriesSlug":"vector-series"},{"artworkContentHash":"sha256:cdaf3f3ccb6388daef574aad734ddb76631ac4ccd9def18308418e2ad68315f6","cardCode":"VEC-E2","editionCap":2,"editionId":"1a2b3c4d-00e2-4a00-8000-00000000000a","metadataContentHash":"sha256:ea1f9f2e84cf9ed1f3b4a6907025c42d3fe5fa58da1e61fae132aa30d3dd1b67","seriesSlug":"vector-series"}],"slotCount":5,"slotRoot":"486260d6deb1b88ab8ff06d04addf7b387a70e38fa981285c817237e352e4e59"}
```

`SHA256(D)` = `1d507947a6de598569ac1f65b8095bba90f55534b25a12b4dd6908688490eb1b`, which is entry 2's `merkleRoot`. Each row names its card: E1 is `VEC-E1` of `vector-series`, and E2 is `VEC-E2` of it.

**Four format-6 preimages, 204 bytes each.** Entry 9 of chain C, a `card_issuance`, segment by segment:

| Segment | Bytes | Hex |
|---|---|---|
| `utf8("scorch:entry:v1")` | 15 | `73636f7263683a656e7472793a7631` |
| `prevEntryHash` | 32 | `368874b7132c8007cce78ffd8a9f69a6c04b6d0187e9ce27e45c7cce5f891516` |
| `merkleRoot` | 32 | `b451ca71d0c6b41f298eac1c73fbddb3a70a937b048c0dc649baffd680502ed9` |
| `u64(seq)` | 8 | `0000000000000009` |
| `u64(publishedAt)` | 8 | `000001a252f35728` |
| `u64(leafCount)` | 8 | `0000000000000001` |
| `u32(formatVersion)` | 4 | `00000006` |
| `u8(entryType)` | 1 | `05` |
| `u64(correctsSeq)` | 8 | `0000000000000000` |
| `lp(utf8(correctionReason))` | 4 | `00000000` |
| `lp(salt)` | 36 | `00000020c16e5a455393ddfd486cc26f54124d076218820f021dd86ead8632f61598639e` |
| `u32(tierCount)` | 4 | `00000000` |
| `u64(drawOpenSeq)` | 8 | `0000000000000000` |
| `lp(bytes32(supplyTag))` | 36 | `0000002051838cd2a2ce7ec69fe9f964868bdcf5129a4fa3c01112e829019cbb02e18fc8` |

`entryHash` = `62fa3ece675d84a71811694480eca05c3650414872dad9811d7f2e0ac34290ae`. Its `merkleRoot` is the hash of its card's leaf-format-4 leaf (204 bytes, as at format 5), and its `supplyTag` is the opening tag above.

Entry 2, the `supply_roster`; entry 10, a `card_supersession` that supersedes; and entry 4, a `card_supersession` that is a cover — in the segments that differ in kind:

| Segment | Entry 2, `supply_roster` | Entry 10, a supersession | Entry 4, a cover |
|---|---|---|---|
| `prevEntryHash` | `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34` | `62fa3ece675d84a71811694480eca05c3650414872dad9811d7f2e0ac34290ae` | `3b2ed9e23bb57aaac1fb65df2fd1547d591d0a10724cc31cf6370f8782834d98` |
| `merkleRoot` | `1d507947a6de598569ac1f65b8095bba90f55534b25a12b4dd6908688490eb1b` | `3ea4045b4c984f06d227f537ee4701be3415f461998c18de25760350a671faa7` | `48e6385af6bc053e8b673137c68c9a26327d83ed5682cdce0e6457616c41e6bb` |
| `u64(seq)` | `0000000000000002` | `000000000000000a` | `0000000000000004` |
| `u64(publishedAt)` | `000001a252f33bd0` | `000001a252f35728` | `000001a252f33fb8` |
| `u64(leafCount)` | `0000000000000000` | `0000000000000000` | `0000000000000000` |
| `u32(formatVersion)` | `00000006` | `00000006` | `00000006` |
| `u8(entryType)` | `08` | `09` | `09` |
| `lp(salt)` | `000000201832dc8e103e3b65c3befd46dfec965205001b1f5ce8c9e7a5653f6cbdc0939d` | `000000200dd2b396c31ca8ed017c160c38a30f64b6cc791071d3777dfa30e9999fef4912` | `00000020995a29893664dc908d7a76bec6e20e5eec88278f6630a17c7de9df16ceac9172` |
| `u32(tierCount)` | `00000000` | `00000000` | `00000000` |
| `u64(drawOpenSeq)` | `0000000000000000` | `0000000000000000` | `0000000000000000` |
| `lp(bytes32(supplyTag))` | `000000200000000000000000000000000000000000000000000000000000000000000000` | `0000002057ffe0893999829dccc73193ec7b18f772c0d8d13be95eac9dfb0b0263d5631d` | `00000020a90c74aafd5e94efe8edad61f465f840725f8d8d568ad182030d25ec516e6e5a` |
| **`entryHash`** | `1386b6e1cdd67b56a73f131d5c410655881db40032515eeac4a55062c5fd88c7` | `0da49adcc31759028f7884dc475c6cd40f7decafc579a51a15d3821d946e870f` | `bdd3b61fa48b2e99559cbd5419baa6f9b1e4fe36a1a427c19a0fcc6e43cfffbe` |

Entry 2's `merkleRoot` is the document digest above and its tag is 32 zero bytes. Entry 10's
`merkleRoot` is the generation commitment of generation 2 of E1's serial 3, and its `supplyTag` is
the closing tag of that slot's generation 1. Entry 4's two values are 32 labelled bytes each, which
supersede nothing and commit nothing. **The last two columns differ in no segment's length, type
byte or form**: that entry 10 is a supersession and entry 4 is not is in no byte of either. Nor in
the moment: each one's `u64(publishedAt)` is its carrier's — entry 10's is entry 9's, and entry 4's
entry 3's — and each salt is 32 bytes (§6.2r's envelope).

**Chain C**, twenty-nine entries, which most cases below are cut from or added to. The third column is what the publisher knows; the walk carries the other four:

| `seq` | Format | What it is | `supplyTag` | `entryHash` |
|---|---|---|---|---|
| 1 | 3 | §13.9's zero-leaf format-3 `daily_root` | — | `d77ed731d8f4ea966cb186adf80aa22ae5420d460c3775af1df32d20cd69fe34` |
| 2 | 6 | `supply_roster`: E1 cap 3, E2 cap 2 | `0000000000000000000000000000000000000000000000000000000000000000` | `1386b6e1cdd67b56a73f131d5c410655881db40032515eeac4a55062c5fd88c7` |
| 3 | 6 | `card_issuance`: E1 serial 3, generation 1 — pack P1 | `7910bc632ada452443de5808d144d6914ef7b38353b5d5857525fa346c478f52` | `3b2ed9e23bb57aaac1fb65df2fd1547d591d0a10724cc31cf6370f8782834d98` |
| 4 | 6 | `card_supersession`: a cover | `a90c74aafd5e94efe8edad61f465f840725f8d8d568ad182030d25ec516e6e5a` | `bdd3b61fa48b2e99559cbd5419baa6f9b1e4fe36a1a427c19a0fcc6e43cfffbe` |
| 5 | 6 | `card_issuance`: E2 serial 1, generation 1 — pack P1 | `0e041b7ed5f3211a52cfdce4edffcd0d0d303fa247e66be0cd831691392a9269` | `9885f9763f13ff57748ea7dabff09ac8d3c78079b545a54dbaa726cf19cc0517` |
| 6 | 6 | `card_supersession`: a cover | `75a3baa84842651d1d11a8feb88d509d9bd82c4710ce0f52f88da15228f453b9` | `59ff1af69feff4ee11b548e5c72c10d36f75b6eb2a22b62429fc79483c536f5c` |
| 7 | 6 | `card_issuance`: E0 serial 41, a cover tag — pack P1 | `b65efdd00540cbd516d44f468ea2e9ece4a43a40aa890d95e23143fb0ed8c4d4` | `f35bd36e67f75a4e428ef23ad9decb5d28d55824cb63b9b192489ccbd2913d10` |
| 8 | 6 | `card_supersession`: a cover | `3742337c2ad4acd6793aab72d04522610991de19a9f5ec558ef233d335db7b6e` | `368874b7132c8007cce78ffd8a9f69a6c04b6d0187e9ce27e45c7cce5f891516` |
| 9 | 6 | `card_issuance`: E2 serial 2, generation 1 — **the serial equal to the cap** | `51838cd2a2ce7ec69fe9f964868bdcf5129a4fa3c01112e829019cbb02e18fc8` | `62fa3ece675d84a71811694480eca05c3650414872dad9811d7f2e0ac34290ae` |
| 10 | 6 | `card_supersession`: **ends generation 1 of E1 serial 3, commits generation 2** | `57ffe0893999829dccc73193ec7b18f772c0d8d13be95eac9dfb0b0263d5631d` | `0da49adcc31759028f7884dc475c6cd40f7decafc579a51a15d3821d946e870f` |
| 11 | 6 | `card_issuance`: E1 serial 3, generation 2 | `6793f2ecc9ca28d9036afa11ccecf30c1b6613bde543659492deb65904ffa2ce` | `eabd5e76b98b840778cdc2b766c82746ce659fcdcd911ab33620567cad6d6650` |
| 12 | 6 | `card_supersession`: a cover | `db5d806108a9a42d2706ee5e27fac8f91b0c9334da395ecc137210fcb401d14b` | `eefb25114b24af7f37d77aa5949230dbba225f4aaeb6b8a811b4e70c5d8417de` |
| 13 | 6 | `card_issuance`: E0 serial 42, a cover tag | `34d086092dee88a4471d1e84d9754eed5b9e29369531b32eb29f90b21b243dbf` | `891d2bab51655bf448729139942cf5d33e3a7347d8fe61e6ba1a0ed98611c83b` |
| 14 | 6 | `card_supersession`: **ends generation 2 of E1 serial 3, commits generation 3** | `7b1331f1158c60501a78333390b7f0e3a8d0d2ec02e0fb51b593d4c70a99071b` | `97e2f9eb901b883f4c5133b5e28a8455dd3da73e7168e72f3ebcaca781fc9c44` |
| 15 | 6 | `card_issuance`: E1 serial 3, generation 3 | `a49576aa22b3514c2bd9f130ada7916baedbcc07a42cd62fd33c5f7a1f8ae43c` | `bc50a6b584c10b03ce1bc863a73abb750a297f6ae91f2e34590f7c7ebea44525` |
| 16 | 6 | `card_supersession`: a cover | `fa0b738ed82c63432527d896e4d70f4cba168e1e23b2196999ada71699db2da7` | `6f6574e1147772c32835136153237435f42408ef897d2d22684049cb75d99591` |
| 17 | 5 | format-5 `daily_root`: a listing of E1 serial 3, E2 serial 1 and E2 serial 2 | — | `652f868023ba1e6b7afeb4b7249d748d5dacd6002ff0263c6e21b387f1ae40e2` |
| 18 | 6 | `card_supersession`: a cover, the listing's first companion | `5941e93b0ab7bdce5fe530deb16d35a8fafdcfee655d0de43e8c2e2ab7535111` | `92985a8025540436b15b8e8fd75d47b1c3d6c53a4e8f281a000c0bca37d70640` |
| 19 | 6 | `card_supersession`: a cover, the listing's second | `281cbbd96e2a66a9587a87fca3a9a59b19c77565a9711af2f14688d9183fec56` | `40aa0a99380b1bb3517a2727174315ba6935b28ef816f42a0c50a6189942481d` |
| 20 | 6 | `card_supersession`: a cover, the listing's third | `3de98284eba310b4290dfbcb9b03f06255b171c22f029c7cd010e0f5310ccd9e` | `90a0685a1798c9c62545a7c912aff3f6a93215bb631a31782e7d3f69f64b08f9` |
| 21 | 6 | `card_supersession`: a cover, the listing's fourth | `245ce237b55e05cd1d48af62707adec047256777c4e9a522699082d4fa0151ac` | `9efab2057c063ea0b7c000e14260da6d72610fd93b36a1cc6b27cbf3ff716b2a` |
| 22 | 6 | `card_supersession`: a cover, the listing's fifth | `fb229c22fb352f2fa7c133a5d7ffb0f0ed3a4fe4995f694f7fac85a8c2aa0508` | `c993f777bcdb2595cf6c76f8089fd1f28ce1c0f64bc862121152c747ffe17d89` |
| 23 | 6 | `card_supersession`: a cover, the listing's sixth | `712165bea7d13f56beb0b5ded4648f13f15fcd7aa09f91eac7672cf5f9a4038e` | `d88dc14c002589d60cffcb3b8472095cbfa3c13b9383fd4bb2d4cab10bb40521` |
| 24 | 6 | `card_supersession`: a cover, the listing's seventh | `1567168b54736b63b4064d9c9a2d6ceea0c143eeab7c6bbe3db0e34a1e51814d` | `83a81721930eba7523a7ab4fbb45724bdb421d447c08d28f59c1574266961dcd` |
| 25 | 6 | `card_supersession`: a cover, the listing's eighth | `d32ce5b06b98cab81ade1b5308dc16790bb599f0819fbe87510cbb31f20214f2` | `0ce40b274e3eeb07e8fdae4308a9c21cf7df2cb34ac008b795bdebb8b0e44715` |
| 26 | 6 | `card_supersession`: a cover, the listing's ninth | `0ebf4c206671f9743159d326fd95dc53394709487ea0671af0ce0fff95bfc1ba` | `a1ec74f1a43833594e0c365bfc6cc5623ed25d38c239e5fb64645643679c963a` |
| 27 | 6 | `card_supersession`: a cover, the listing's tenth | `6226b6d14c761979cca636ae836a47c86c0d5f53a3c438ee4687b2f33a112f49` | `2f4180ae7ac0decbab9df72b1c46aa364e383e97127096c58a6b407317f88940` |
| 28 | 6 | `card_supersession`: a cover, the listing's eleventh | `597a6960d961a65650c2d04dd0d4d4aa8d12ed15df9df29965d93daa8b146075` | `5993862d2efe9b1fd013794d325d8f596e904e6da9c4358ce45144c1d6f4e44a` |
| 29 | 6 | `card_supersession`: a cover, the listing's twelfth | `37539ed7aeed71651370873950b8d75ff359487d5d058fea6253b33b5842a137` | `970f818a54a293afcdc3b80ec57cc4b3b15b19c73ee6606575e5cbe7ffb92b04` |

Entries 3, 5 and 7 are one pack, issued together to one account: three issuances with one `issuedAt`
in their leaves, as a pack's cards are (§11's limit 6), each followed by its companion. **Every
carrier after the roster is followed by its companions — each of the seven issuances, at entries 3,
5, 7, 9, 11, 13 and 15, by one, and the listing at entry 17 by twelve, entries 18 to 29 — and no
`card_supersession` stands anywhere else** (§6.2r). Every companion carries its carrier's
`publishedAt` — entry 4 entry 3's, entry 10 entry 9's, all twelve of entries 18 to 29 entry 17's —
and a 32-byte salt. Two of the nineteen companions supersede; seventeen are covers. **Nothing in the table's last two
columns says which of the issuances is a numbered card, which three are one serial, which
companions are real, or which issuance either supersession ends.** Entry 10 ends a generation issued
at entry 3 and rides entry 9, another customer's card; entry 14 ends the one issued at entry 11 and
rides entry 13.

**Evidence of a third generation** — entry 15's, `supply-evidence-15.json` in G01:

```
{"closingTag":"972e98a6adf745f8672d81c9469d6af156a921d20ce5e5d0f53ce14de2344caa","issuanceSeq":15,"openingSecret":"a6263774bf428a55204de56c259699d1221d56c23cdb2a6d6a0483728bba7000","predecessors":[{"openingCommitment":"d14f96e91f542f2a9b24d61fa853b014e34d8727296818521222bdbb988837ee","supersessionSeq":10},{"openingCommitment":"18366bcea78e337569f119a3c03ff859825b97337ebdcb55a01bc43d283c3f08","supersessionSeq":14}],"rosterSeq":2,"slotAuditPath":["f37cfff059d74c4901a95ea475f21c2cd8b64eb28d9b22422240f1919d17d31d","dc23d192627728a94b354b735ed0d8296f5165858561950beb9ba0ae00f86fb0","510444e8c62f0fe79abbf8588268e43c7b40233531e187f2ff74b453d55ff6f4"],"supplyEvidenceFormatVersion":1}
```

Two predecessors, so generation 3. The card's leaf at entry 15 names E1 serial 3, slot index 2. §6.2s's question 8 recomputes:

| `j` | `oc_j` | `ct_j` | `G_j` | held to |
|---|---|---|---|---|
| 1 | `d14f96e91f542f2a9b24d61fa853b014e34d8727296818521222bdbb988837ee` — `predecessors[0]` | `57ffe0893999829dccc73193ec7b18f772c0d8d13be95eac9dfb0b0263d5631d` — entry 10's `supplyTag` | `faff56d98d51f095f5309344f40f5937db6fc2776f9d04ec4cff2b0fb5a3e7fa` | `slotRoot`, at index 2 of 5, by the audit path |
| 2 | `18366bcea78e337569f119a3c03ff859825b97337ebdcb55a01bc43d283c3f08` — `predecessors[1]` | `7b1331f1158c60501a78333390b7f0e3a8d0d2ec02e0fb51b593d4c70a99071b` — entry 14's `supplyTag` | `3ea4045b4c984f06d227f537ee4701be3415f461998c18de25760350a671faa7` | entry 10's `merkleRoot` |
| 3 | `fd3f1ccc3e9bfb143f41255bd4dbe68f75598b008ae7bd1d2b5bec0dd137c46c` — from `openingSecret` | `972e98a6adf745f8672d81c9469d6af156a921d20ce5e5d0f53ce14de2344caa` — `closingTag` | `80da44d26755c84cbc216ede32fff0d44c711b05cca203fd0951fc4e245e59d3` | entry 14's `merkleRoot` |

and entry 15's `supplyTag` is the opening tag of `openingSecret`, `a49576aa22b3514c2bd9f130ada7916baedbcc07a42cd62fd33c5f7a1f8ae43c`. No value in this document is the `supplyTag` of entry 3 or of entry 11, the two earlier issuances of the same card. The row the roster gives E1 names the card: `VEC-E1` of `vector-series`, cap 3 — which a verifier reports with the outcome (§6.2s).

**The cases.** `MANIFEST.json` gives each one's files, digests and whole expectation; the outcome
names there are §6.2s's with an underscore (`not_superseded`). *Scan* is §6.2t's: complete with no
finding (**clean**), complete with findings, or **not complete**. Rule 5 is checked in every case
whose run is whole, and finds nothing but in X30b, X32, X33, X33b, X34, X35, X36 and X37. The last column is informative, as
§13.12's is.

| | The case | Scan | Evidence, by the entry it names | Verdict |
|---|---|---|---|---|
| **G01** | chain C whole: a roster, a pack of three, a serial equal to its cap, one serial issued at generations 1, 2 and 3 with a supersession before each later one, a listing, and every carrier's companions after it | **clean** | entry 3: **superseded** at 10; entry 5: **not superseded**; entry 9: **not superseded**; entry 11: **superseded** at 14; entry 15: **not superseded** | VERIFIED |
| **G02** | chain C through entry 9 only: the evidence G01 reads superseded reads not superseded as of this head, which is why a result names its head | **clean** | entry 3: **not superseded**; entry 5: **not superseded**; entry 9: **not superseded** | VERIFIED |
| **G03** | what a stranger holds: the walk, the roster's document and the listing's leaf set - no issuance document and no supply evidence | **clean** | none supplied | VERIFIED |
| **G04** | holder A hands over one card of pack P1 - entry 5's leaf set and its supply evidence - and nothing of entries 3 and 7, issued with it | **clean** | entry 5: **not superseded** | VERIFIED |
| **G05** | entry 9's supply evidence in two files, byte for byte the same: one issuance, shown twice | **clean** | entry 9: **not superseded**; entry 9: **not superseded** | VERIFIED |
| **G06** | one serial superseded eight times and issued at generation 9 - past the ceiling of eight an earlier design had - with generations 3 to 8 superseded and never issued | **clean** | entry 3: **superseded** at 6; entry 7: **superseded** at 10; entry 23: **not superseded** | VERIFIED |
| **G07** | entry 9's card supplied as a section 8 proof, whose entry carries supplyTag, in place of a leaf set | **clean** | entry 9: **not superseded** | VERIFIED |
| **G08** | a pack of three numbered cards that never certified is unwound and its units released; the three supersessions are the companions of another customer's pack, and one unit is issued again | **clean** | entry 3: **superseded** at 10; entry 5: **superseded** at 12; entry 7: **superseded** at 14; entry 15: **not superseded** | VERIFIED |
| **G09** | G08's three packs with nothing unwound: the same carriers at the same positions, every companion a cover, and nothing in the walk to tell the two apart | **clean** | entry 3: **not superseded**; entry 5: **not superseded**; entry 7: **not superseded**; entry 15: **not superseded** | VERIFIED |
| **G10** | chain C, then a second roster naming two more cards: one with E2's card code in another series, and one with a card code of its own under E2's artwork - neither is E2's card | **clean** | entry 9: **not superseded**, record *agrees*; entry 31: **not superseded**, record *agrees*; entry 33: **not superseded**, record *not compared* | VERIFIED |
| **G11** | a pack of twelve numbered cards, never certified, unwound after day 1 of the carrier schedule; nothing is sold, day 2's scheduled entry is missed and not made up, and day 3's twelve companions carry all twelve supersessions; then one unit is issued again | **clean** | entry 3: **superseded** at 47; entry 25: **superseded** at 46; entry 53: **not superseded** | VERIFIED |
| **G12** | G11's schedule with nothing released: the same entries at the same moments, every companion a cover, and nothing in the walk to tell the two apart | **clean** | entry 3: **not superseded**; entry 25: **not superseded** | VERIFIED |
| **X01** | entry 9's leaf is serial 3 of an edition whose cap is 2, with an unissued slot's tag and that slot's evidence | complete: roster range rule, `serial`: leaf-set-9.json | entry 9: **failed** (`slot`) | FAILED |
| **X02** | entry 9's leaf names an edition in no roster; the evidence offered for it is an unissued slot's | **clean** | entry 9: **failed** (`slot`) | FAILED |
| **X03a** | entry 9's leaf is serial 2 of the capped edition under another metadataContentHash; its evidence is the slot's own | complete: roster range rule, `metadataContentHash`: leaf-set-9.json | entry 9: **failed** (`slot`) | FAILED |
| **X03b** | the same, with another artworkContentHash | complete: roster range rule, `artworkContentHash`: leaf-set-9.json | entry 9: **failed** (`slot`) | FAILED |
| **X04** | entry 9 carries a tag that is not its slot's opening tag; the entry hashes and links, and the slot's own evidence does not open it | **clean** | entry 9: **failed** (`opening-tag`) | FAILED |
| **X05** | two evidence documents for entry 9: the slot's own, and one whose opening secret is another 32 bytes | **clean** | entry 9: **not superseded**; entry 9: **failed** (`slot-commitment`) | FAILED |
| **X06** | chain C, and an entry 30 that issues serial 2 again under entry 9's opening tag: two credentials for one serial and one generation, on two entries | complete: one `supplyTag` on entries 9 and 30 | entry 9: **conflict** (`opening-tag-repeated`); entry 30: **conflict** (`opening-tag-repeated`) | FAILED |
| **X07** | chain C, and an entry 30 that reuses the opening tag of entry 3, whose generation entry 10 superseded | complete: one `supplyTag` on entries 3 and 30 | entry 3: **conflict** (`opening-tag-repeated`); entry 30: **failed** (`superseded-before-issue`); entry 15: **not superseded** | FAILED |
| **X08** | chain C, then a second supersession under the closing tag entry 10 carries, committing a different generation 2, and an issuance under it: a competing extension | complete: one `supplyTag` on entries 10 and 31 | entry 3: **conflict** (`closing-tag-repeated`); entry 5: **not superseded**; entry 11: **conflict** (`closing-tag-repeated`); entry 15: **conflict** (`closing-tag-repeated`); entry 32: **conflict** (`closing-tag-repeated`) | FAILED |
| **X09** | chain C, then a supersession whose supplyTag is entry 9's opening tag: one value in both typed places | complete: one `supplyTag` on entries 9 and 31 | entry 9: **conflict** (`opening-tag-repeated`) | FAILED |
| **X10** | generation 2 of a serial issued with no supersession of generation 1 in the log; its evidence names no predecessor | **clean** | entry 3: **not superseded**; entry 5: **failed** (`slot-commitment`) | FAILED |
| **X11** | generation 2 issued after a supersession whose supplyTag is not the closing tag the slot committed, though it commits the slot's generation 2: a forged extension | **clean** | entry 3: **not superseded**; entry 5: **failed** (`slot-commitment`) | FAILED |
| **X12** | the slot's closing tag appears in the log - as the supplyTag of a card_issuance, not of a supersession - and generation 2's evidence names that entry as its predecessor | **clean** | entry 3: **not superseded**; entry 7: **failed** (`predecessor-entry`) | FAILED |
| **X13** | the slot's closing tag appears as a supersession's merkleRoot, under another supplyTag | **clean** | entry 3: **not superseded**; entry 5: **failed** (`slot-commitment`) | FAILED |
| **X14** | generation 2 issued at entry 5 and its predecessor's supersession written at entry 6, as that issuance's own companion | **clean** | entry 3: **superseded** at 6; entry 5: **failed** (`order`) | FAILED |
| **X15** | chain C's generation 3, its two predecessors listed newest first | **clean** | entry 15: **failed** (`order`) | FAILED |
| **X16** | chain C's generation 3 presented with one predecessor - entry 10 - as though it were generation 2 | **clean** | entry 15: **failed** (`predecessor-commitment`) | FAILED |
| **X17** | a slot's generation 1 superseded at entry 4 and issued at entry 5 | **clean** | entry 5: **failed** (`superseded-before-issue`) | FAILED |
| **X18** | entry 5's evidence presented for entry 3, the card issued beside it | **clean** | entry 3: **failed** (`slot-commitment`) | FAILED |
| **X19** | a card of a rostered edition issued at entry 2, and the roster written at entry 3 | **clean** | entry 2: **failed** (`order`) | FAILED |
| **X20** | chain C, then a second roster at entry 30 naming one of the two editions again | complete: E2 in the rosters at entries 2 and 30 | entry 5: **conflict** (`edition-rostered-twice`); entry 9: **conflict** (`edition-rostered-twice`); entry 15: **not superseded** | FAILED |
| **X20b** | chain C, then a second roster at entry 30 naming another editionId under the metadata hash one of the two editions already has: the same card, byte for byte, rostered twice under two ids | complete: one `metadataContentHash` for two editions, in the rosters at entries 2 and 30; one card, `VEC-E2` of `vector-series`, for two editions, in the rosters at entries 2 and 30 | entry 5: **conflict** (`edition-rostered-twice`); entry 9: **conflict** (`edition-rostered-twice`); entry 15: **not superseded** | FAILED |
| **X20c** | one roster document naming two editionIds under one metadata hash | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X20d** | chain C, then a second roster at entry 30 naming another editionId for E2's series and card code under a metadata object that differs by one empty flavorText: every hash differs, and the card is the same | complete: one card, `VEC-E2` of `vector-series`, for two editions, in the rosters at entries 2 and 30 | entry 5: **conflict** (`card-rostered-twice`); entry 9: **conflict** (`card-rostered-twice`); entry 15: **not superseded**; entry 31: **conflict** (`card-rostered-twice`) | FAILED |
| **X20e** | chain C, then a second roster at entry 30 naming another editionId for E2's series and card code under a metadata object that states a cap of 1 | complete: one card, `VEC-E2` of `vector-series`, for two editions, in the rosters at entries 2 and 30 | entry 9: **conflict** (`card-rostered-twice`) | FAILED |
| **X20f** | X20b's twin, its row stating a card code its metadata object does not: the card rule finds nothing, and the metadata hash is still under two editionIds | complete: one `metadataContentHash` for two editions, in the rosters at entries 2 and 30 | entry 9: **conflict** (`edition-rostered-twice`) | FAILED |
| **X20g** | one roster document naming two editionIds for one series and card code, under two metadata hashes | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X20h** | a roster row whose cardCode is vec-e2: a spelling outside the row's alphabet, which has one spelling of a card | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X20i** | a roster row whose seriesSlug is 'Vector Series' | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X20j** | a roster row stating card code VEC-E3 for an edition whose metadata object states VEC-E2; the holder supplies the object | **clean** | entry 3: **conflict** (`roster-record`: `cardCode`); entry 5: **not superseded**, record *not compared* | FAILED |
| **X21** | the committed roster document states slotCount 6 over caps of 3 and 2 | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X22** | the committed roster document lists its two editions in descending order | **not complete**: the roster's document at entry 2 is **malformed** | entry 3: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X23** | chain C with no roster document: the public scan cannot say an edition is rostered once, and no evidence can be held to a slot | **not complete**: the roster's document at entry 2 is **unavailable** | entry 9: **unavailable** | INCOMPLETE |
| **X24** | the document offered for the roster states a cap of 3 where the committed one states 2 | **not complete**: the roster's document at entry 2 is **failed** | entry 9: **incomplete** — the roster's own finding is the one that counts | FAILED |
| **X25** | chain C, then a second roster of another edition whose document is not offered | **not complete**: the roster's document at entry 30 is **unavailable** | entry 9: **issued**; entry 3: **issued** | INCOMPLETE |
| **X25b** | X06's repeated opening tag, and a second roster whose document is not offered: the scan is not complete, and the repeat it did find still decides | **not complete**: one `supplyTag` on entries 9 and 30; the roster's document at entry 32 is **unavailable** | entry 9: **conflict** (`opening-tag-repeated`); entry 30: **conflict** (`opening-tag-repeated`); entry 5: **issued** | FAILED |
| **X26** | chain C from entry 2: every entry the evidence names is here and the run is not a log from genesis | **not complete**: a fragment | entry 9: **issued** | INCOMPLETE |
| **X27** | chain C, then an element at entry format 7 | **not complete**: entry 30 is **unsupported format** | entry 9: **issued** | INCOMPLETE |
| **X27b** | entry 10's supplyTag edited to entry 9's opening tag, its hash left as published: the entry does not reproduce, so it carries no tag and supersedes nothing | **not complete**: entry 10 is **hash** | entry 9: **issued**; entry 3: **issued** | FAILED |
| **X28a** | entry 9's evidence with a member the document does not define | **clean** | the document: **malformed** | FAILED |
| **X28b** | its openingSecret in upper-case hex | **clean** | the document: **malformed** | FAILED |
| **X28c** | its closingTag absent | **clean** | the document: **malformed** | FAILED |
| **X28d** | its supplyEvidenceFormatVersion 2, and a member version 1 does not define beside it | **clean** | entry 9: **incomplete** — capability: supply evidence format 2 is not implemented | INCOMPLETE |
| **X28e** | its closingTag named twice, the first value another slot's | **clean** | the document: **malformed** | FAILED |
| **X28f** | an element of its slotAuditPath 31 bytes long | **clean** | the document: **malformed** | FAILED |
| **X29a** | a format-6 card_issuance with no supplyTag member | **not complete**: entry 11 is **malformed** | entry 9: **issued** | FAILED |
| **X29b** | a format-6 card_issuance whose supplyTag is upper-case hex | **not complete**: entry 11 is **malformed** | entry 9: **issued** | FAILED |
| **X29c** | the supply_roster carrying a supplyTag that is not 32 zero bytes, its hash recomputed | **not complete**: entry 2 is **malformed** | entry 9: **incomplete** — the roster entry's own finding is the one that counts | FAILED |
| **X29d** | a card_supersession with leafCount 1, its hash recomputed | **not complete**: entry 10 is **malformed** | entry 9: **issued** | FAILED |
| **X29e** | the issuance at entry 11 restated as entry format 5, its hash left as published: a 1.22 member set, and a hash that is format 6's | **not complete**: entry 11 is **hash** | entry 9: **issued** | FAILED |
| **X29f** | entry 9 served in the walk with its leafNonce (section 6.2m's prohibition, at format 6) | **not complete**: entry 9 is **malformed** | entry 9: **incomplete** — the issuance entry's own finding is the one that counts | FAILED |
| **X29g** | a supply_roster at entry format 5, where the type is not registered | **not complete**: entry 2 is **unsupported type** | none supplied | INCOMPLETE |
| **X29h** | a daily_root at entry format 6: registered there, and implemented by nothing | **not complete**: entry 17 is **unsupported type** | none supplied | INCOMPLETE |
| **X29i** | a card_supersession published without drawOpenSeq | **not complete**: entry 10 is **malformed** | entry 9: **issued** | FAILED |
| **X30** | after the roster, a card of a rostered edition issued at entry format 5, which carries no supply tag | complete: roster range rule, `format`: leaf-set-3.json | none supplied | FAILED |
| **X30b** | after the roster, an open-edition card issued at entry format 5 and a card_supersession after it; then another at format 5, and a format-6 issuance with its companion | complete: rule 5, `supersession-not-a-companion`: entry 4 | none supplied | FAILED |
| **X31** | chain C with a listing that holds serial 3 of the edition whose cap is 2 | complete: roster range rule, `serial`: leaf-set-17.json | none supplied | FAILED |
| **X32** | G08's unwound pack, its three supersessions written together when the units were released, as entries of their own: the walk shows a burst of three, which is how many numbered cards a pack nobody was shown had held | complete: rule 5, `supersession-not-a-companion`: entries 9, 10 and 11 | entry 3: **superseded** at 9; entry 12: **not superseded** | FAILED |
| **X33** | a format-6 card_issuance followed by another issuance: a carrier whose companion was not written | complete: rule 5, `carrier-without-companion` (none of one): entry 3 | entry 3: **not superseded** | FAILED |
| **X33b** | chain C's listing written with eleven companions, then a card issued: a whole-ledger carrier one companion short | complete: rule 5, `carrier-without-companion` (eleven of twelve): entry 17 | entry 9: **not superseded** | FAILED |
| **X34** | chain C with entry 10 - a real supersession - stamped one millisecond after its carrier, its hash recomputed: the moment it was written, not its carrier's | complete: rule 5, `companion-published-at`: entry 10 | entry 3: **superseded** at 10; entry 9: **not superseded** | FAILED |
| **X35** | chain C with entry 14 - a real supersession - salted with 16 bytes, its hash recomputed: lawful on any other entry, and a companion's is 32 | complete: rule 5, `companion-salt`: entry 14 | entry 11: **superseded** at 14 | FAILED |
| **X36** | chain C through entry 10, then a card_supersession stamped with entry 9's moment: an issuance carries one companion, and this is a second | complete: rule 5, `supersession-not-a-companion`: entry 11 | entry 3: **superseded** at 10 | FAILED |
| **X37** | chain C with entry 4, a cover, served with a member the format does not define - kind, whose value is cover - its hash unchanged, since the member is not hashed | complete: rule 5, `companion-member` (`kind`): entry 4 | entry 9: **not superseded** | FAILED |

**Every result above is relative to the head of its own run, and every head's status is `supplied`**
(§6.2u): `MANIFEST.json` gives each head's `seq` and `entryHash`. G01 and G02 are one chain at two
heads — entry 3's evidence reads *superseded at 10* against the first and *not superseded* against
the second, and both are right. G02's run ends at a carrier, whose companion is beyond its head.

**One card, one cap — the eight cases an independent review of the first draft asked for** (§6.2q;
`MANIFEST.json`'s `reviewFinding` is `B1` on each). The same card under byte-identical metadata, in a
second roster (X20b) and in one (X20c); the same card under metadata that differs by one empty
`flavorText` — the review's own counterexample, in which every rule of the first draft held and one
card had its cap twice (X20d) — and by its cap (X20e); the same card in two rosters (X20d, X20e) and
twice in one (X20g); the same card code in another series, which is another card, and another card
under the same artwork, which is another card too (G10); a second spelling of a card code or of a
series slug, which a roster row cannot hold (X20h, X20i); and a row that names a card its own
metadata object does not, which the public scan cannot see and the holder's object shows (X20j, and
X20f, where such a row is found by its metadata hash).

**A pack's contents and the supersessions — the three traces** (§6.2r; `reviewFinding` `B2`). X32 is
the leak: a pack of three numbered cards that never certified is unwound, and its three
supersessions are written together as entries of their own, which is what the first draft told a
publisher to do. Its evidence outcomes are all right, and its scan has three findings, because the
walk now shows a burst of three to everyone. G08 is the same pack, unwound and released the same
way, written as this revision requires: the three supersessions are the companions of three
issuances of another customer's pack, and one of the units is issued again at generation 2. G09 is
G08's three packs with nothing unwound. **Entry for entry G08 and G09 have the same `seq`,
`entryType`, `formatVersion`, `leafCount` and `publishedAt`**; they differ in values that are random
to anyone without the evidence, and in the case G08 models nobody outside the publisher has it. X33
is a carrier written without its companion.

**Where in a pack's companions a supersession stands** (§6.2r; `reviewFinding` `R3-1`). G08's
carrier pack is one transaction of three issuances, 9, 11 and 13, and its group is their three
companions, 10, 12 and 14. Three wait, so all three places are real, and G08's arrangement — the
supersession of entry 3 at 10, of 5 at 12, of 7 at 14 — is one of the six a uniform draw makes
equally likely: **the bytes are a lawful outcome of the corrected rule, as they were of the old
one**, and no vector moved. What changed is what a holder may infer. G08 issues entry 3's unit
again at entry 15, whose evidence names entry 10. Had it issued entry 7's unit instead, that
evidence would have named entry 14 — and under the text this correction replaces, which filled a
pack's companions first, in queue order, entry 14 standing third would have told that buyer that
entries 10 and 12 were real supersessions waiting ahead of it: in the case G08 models, how many
numbered cards a pack nobody was shown had held. Under §6.2r the places are drawn at random within
the group, and where one real supersession stands says nothing of where any other stands, or of
how many there are. No fixture can show that a placement was drawn at random — every arrangement is
lawful — so this is §6.2r's text and §12's publisher test, not a vector. G11's twelve, at places
drawn at random among day 3's twelve, are the same rule on a whole-ledger entry.

**A release with nothing sold, and every companion by one rule — the eight cases a second
independent review asked for** (§6.2r, §6.2t's rule 5; `reviewFinding` `R2-1` and `R2-2`). **G11** is
chain Q: one pack of twelve numbered cards — every serial of EQ, whose cap is 12 — issued to one
account and never certified, so never listed; then the carrier schedule, a `daily_root` at 00:05 UTC
each day, with nothing sold between: day 1's entry is written with twelve covers; the pack is
unwound and its twelve units released; day 2's instant is **missed, and not made up**; day 3's entry
is written at its instant, and its twelve companions are the twelve supersessions, at places drawn
at random; and a buyer then takes serial 1 at generation 2. Twelve waiting with no sale is §6.2r's
bound — the ceiling of 12/12, one period — and the one instant missed adds one. **G12** is G11's schedule with nothing
released: the same entries at the same moments, every companion a cover, and — entry for entry —
the same `seq`, `entryType`, `formatVersion`, `leafCount`, `publishedAt` and salt length. It is
also the schedule with an empty queue. **X33b** is a whole-ledger entry one companion short. **X34**
is the review's counterexample, a real supersession stamped one millisecond after its carrier;
**X35** one salted with 16 bytes, which any other entry may be; **X36** a second companion after an
issuance; **X37** a cover served with a member the format does not define, which is not hashed and
so reproduces. **X30b** is the vector the review found missing: a format-5 `card_issuance` after the
roster that is not the run's last element, followed by a `card_supersession` — which stands after no
carrier. Each defect case moves no evidence outcome; each is a rule-5 finding, integrity.

**The carrier schedule, as traces.** What bounds a released unit's wait is time passing, and no file
of these vectors can test that; G11 and G12 show its public shape, and the rest is §6.2r's
arithmetic, stated here so that it is checked against the text and not taken on trust. Each trace
assumes the schedule is kept, `P` = 24 hours, and nobody but the publisher holds a closing tag:

| Trace | What waits | When each is written | What the walk shows |
|---|---|---|---|
| one capped card released, nothing sold | 1 | the next scheduled entry: less than a day | that entry's twelve companions, as on every day |
| a Genesis Collector Box never certified and unwound — three numbered cards | 3 | the next transactions that issue cards, one per card issued, or the next scheduled entry, all three, whichever comes first — at places drawn at random among the companions of the transaction that takes them | one companion per card issued and twelve per scheduled entry, as on every day; nothing about the pack, its buyer or its three |
| twelve numbered units released, nothing sold (G11) | 12 | the next scheduled entry kept — day 3's, day 2's having been missed | as G12, where nothing was released |
| thirteen waiting, nothing sold | 13 | twelve at the next scheduled entry, the thirteenth at the one after: less than two days | as on any two days |
| nothing waiting (G12) | 0 | — | twelve covers at every scheduled entry, one after every card issued |
| cards sold steadily while twelve wait | 12 | each transaction takes as many of the oldest as it issues cards, at random places among its companions; any left go at the next scheduled entry | one companion per card issued, as when nothing waits |
| an instant missed, and the writer back at 14:37 (G11) | as before | at the next instant, 00:05; **not** at 14:37 | a scheduled entry missing from one day, as after any outage. An entry written at 14:37 because twelve waited would say that they did, and no rule here would find it: the schedule is the publisher's obligation (§6.2r) |
| a unit sought for a pack while its supersession waits | 1 | as above | nothing: the unit is in its waiting state and no pack draws it, so no buyer is given evidence that cannot verify — X14 is what happens otherwise |

And for the readers of the walk: **a former holder** watching for their closing tag finds it among
some carrier's companions — at a random place among the companions of the transaction that wrote
it, a whole-ledger entry's twelve or a pack's one per card, which says nothing of the others there —
and learns that their card's unit had been released by then, and nothing of where it went; **a
former holder who also knows when their unit began to wait** learns, from the moments, that every
companion written in between, before the transaction carrying theirs, was a real supersession
ahead of it — a count of units from every pack together, which names none (§6.2p's residual limit
9); **the holder of a later generation** finds each predecessor's supersession, and nothing of the
companions beside it; **a holder who discloses** their evidence discloses the same, and no more, of
the companions beside theirs, and **two holders who compare** learn what each would alone; **the
buyer of a pack that never certified** holds no closing tag and finds nothing; and **the
listing** is written at the scheduled entries as it always was, its cohorts released by §6.2n's rule
at whichever entry they qualify — the schedule fixes when whole-ledger entries are written, not what
they list (§6.2n's lag and floor are unchanged).

**Read against the twenty vector classes this revision was first asked for.** `MANIFEST.json` maps
each case to them (`workPackageVectors`). In their order: a valid first issuance (G01, G07); a serial
equal to its cap (G01's entry 9); a serial above it (X01, and X31 in a public listing); a wrong
edition or content hash (X02, X03a, X03b, X20c, X21, X22, X24); two credentials for one serial and
generation (G05 — a copy — X05, X06, X20, X20b); a duplicate opening tag (X06, X07, X09, X25b); a
duplicate closing tag (X08, X09); a forged opening tag (X04, X05); a lawful re-issue (G01's entries
11 and 15); a re-issue without its transition (X10–X13, X19); an incorrectly ordered predecessor
(X14, X15, X17); a re-issue while the earlier issuance stands (X10, X11); a skipped generation
(X16); history after a re-issue (G01's entry 3); an exhausted block and its extension (G06 — there
is no block, and generation 9 is issued); a forged or competing extension (X11, X08); unwitnessed
evidence (every case: G01, G02); an incomplete supplied log (G02, X23, X25, X25b, X26, X27, X27b);
and a disclosure that must not reveal a pack's siblings (G03, G04, X18). Beyond the twenty: X28a–X28f
are the evidence document's own rules, X29a–X29i the entries', X30 a rostered card issued at a
format that carries no tag, and X30b, X33b and X34–X37 rule 5's positions and envelope. A released
unit's wait with nothing sold is G11, and the schedule with nothing waiting G12.

**A metadata object against a roster row** (§6.2q). `MANIFEST.json`'s `rosterRecordComparisons`:

| | The object | The roster row | Outcome |
|---|---|---|---|
| **Y01** | version 2, `VEC-E2` of `vector-series`, `editionCap` `2` | `VEC-E2` of `vector-series`, `editionCap` 2, `metadataContentHash` `sha256:ea1f9f2e84cf9ed1...` | **agrees** — the object's hash is the row's metadataContentHash, and both name card VEC-E2 of vector-series with a cap of 2 |
| **Y02** | version 2, `VEC-E2` of `vector-series`, `editionCap` `2` | `VEC-E2` of `vector-series`, `editionCap` 3, `metadataContentHash` `sha256:ea1f9f2e84cf9ed1...` | **differs** in `editionCap` — the same object against a row stating a cap of 3: integrity, the roster's |
| **Y03** | version 2, `VEC-E0` of `vector-series`, `editionCap` `null` | `VEC-E2` of `vector-series`, `editionCap` 2, `metadataContentHash` `sha256:ea1f9f2e84cf9ed1...` | **not compared** — the object does not open the row's hash, so the row says nothing about it |
| **Y04** | version 2, `VEC-E2` of `vector-series`, `editionCap` `2` | `VEC-E3` of `vector-series`, `editionCap` 2, `metadataContentHash` `sha256:ea1f9f2e84cf9ed1...` | **differs** in `cardCode` — the same object against a row naming card code VEC-E3: integrity, the roster's (X20j) |
| **Y05** | version 2, `VEC-E2` of `vector-series`, `editionCap` `2` | `VEC-E2` of `other-series`, `editionCap` 2, `metadataContentHash` `sha256:ea1f9f2e84cf9ed1...` | **differs** in `seriesSlug` — the same object against a row naming another series: integrity, the roster's |
| **Y06** | version 1, `editionCap` `2` | `VEC-E2` of `vector-series`, `editionCap` 2, `metadataContentHash` `sha256:80c3799846564b2c...` | **differs** in `formatVersion` — a version-1 object opens the row's hash: it names no card at all, so the row names one the card's own record does not - integrity, the roster's |

**Read by a 1.22 verifier.** `fixtures/spec-1.23/WITNESS-1.22.json` records what the SPEC 1.22
verifier, its package unchanged, reported for each directory. For 75 of the 76 it is **INCOMPLETE**
with no integrity finding: each format-6 element is an unsupported format — capability — and a roster's
document, a supply evidence document or a metadata object is one it cannot bind or does not
recognise. The one exception is X29e, where it reports **FAILED**, rightly: that entry is restated as
format 5, which 1.22 reads, and its hash does not reproduce under the v5 preimage. **So no honest
format-6 log reads as forged to a verifier built from 1.22, and none reads as verified.** And nothing
earlier moved: no file under any other `fixtures/` directory changes, and every vector of
§13.1–§13.27 is what it was.

**What these catch.** A verifier that hashes format 6 without its last field, or with the tag's 64
characters, reproduces none of the entry hashes. One that derives the opening tag and the opening
commitment under one domain reproduces neither. One that leaves the generation number out of the
commitment — or always writes 1 — fails G01's entries 11 and 15, G06 and G08, and with any number
accepts X16. One that takes the slot index from the evidence, or does not hold the audit path to it,
accepts X05, X10, X11, X13 and X18. One that does not hold the card's leaf to the roster's row
accepts X01, X03a and X03b. One that does not compare the entry's tag with the secret accepts X04.
One that looks for a closing tag anywhere, rather than on a `card_supersession`, accepts X12 and
reads entry 3 there as superseded. One that does not order the chain accepts X14, X15 and X19, and
one that does not ask whether a generation was superseded before it was issued accepts X17 and X07's
entry 19. One that scans opening tags and closing tags apart misses X09; one that does not scan
misses X06–X09. One that asks whether the scan was complete before it asks about a repeat it saw
reads X25b's two conflicts as *issued*, and one that reads a tag off an entry whose hash does not
reproduce finds a repeat in X27b that is not there. One that allows an edition two rosters accepts
X20. **One that takes an `editionId`, or a metadata hash, for the card accepts X20d and X20e**, where
one card is rostered under two of each, and reads X20d's three issuances of a card whose cap is 2
as *not superseded*; one that holds a card to its metadata hash and nothing else also misses X20g; and one
that drops the metadata rule because the card rule exists misses X20f. One that takes a card code
for the card without its series refuses G10, and so does one that makes a rule of artwork. One that
folds case, trims or normalises a roster row's two strings accepts X20h or X20i, and one that does
not compare a supplied metadata object with its row reads X20j's entry 3 as *not superseded* for a
card the object does not name. **One that does not ask where a `card_supersession` stands reads X32
as clean**, and one that asks only that no supersession is out of place, and not that every carrier
has one, reads X33 so; one that takes only issuances for carriers finds a supersession out of place
after every listing, in G01 first. **One that gives a whole-ledger entry one companion** finds eleven
out of place after G01's listing, and one that lets any carrier have up to twelve reads X33b, X36
and X32 as clean; one that takes a format-5 issuance for a carrier reads X30b as clean and finds a
carrier without its companion there instead. One that checks where a companion stands and not how
it is written reads X34, X35 and X37 as clean — each the channel by which a companion that is real
would say so. One that counts `card_supersession` entries as supersessions
reports eight in G09, where there are none. One that reports *not superseded* from a scan that was
not complete does so in X25, X26, X27 and X29a–X29i, where the right answer is *issued*, *incomplete*
or *unavailable*. One that counts documents as cards reports two in G05. One that reads a `supplyTag`
as proof a card is numbered says so of entry 7. One that reads a missing roster document, a malformed
one and a restated one alike merges X23, X21 and X24. One that keeps the first of two members named
alike checks, in X28e, evidence nobody wrote. And one that calls any of this ownership has left this
document.

### 13.29 The draw's ranking and entrant inclusion (1.24)

**Where they come from — the order is the point.** Every value below was built from this
document's prose alone — §6.3's preimage, §6.2f–§6.2k's and §6.2o's documents, §6.2g's digest,
§6.2j's and §6.2l's identifiers, §9.7's page and §6.2v's ranking — with SHA-256, big-endian integers
and a JSON writer, by `fixtures/spec-1.24/generate.py`, which imports neither this repository's
verifier nor its Quicknet engine nor the publisher's code, and which first rebuilds §13.19's P01
byte for byte as a positive control; `--check` rebuilds every file and compares. Every outcome was
written from §6.2v, §6.2w, §10.5 and §12, never by running a verifier. **The four beacons are not
ours**: they are rounds of drand's Quicknet chain, recorded from drand's public HTTP API on
2026-12-11 from four relays that agreed (`fixtures/spec-1.24/README.md`); the generator checks only
that each `randomness` is `SHA256` of its `signature`, and that the signatures are Quicknet's is
§10.5's check. **Only then**, with the verifier implemented from this document, **the publisher's
own ranking module** — its seed derivation, its stream and
its shuffle, run read-only, without its database — was run over the same identifiers, digests and
randomness as a witness, and gave every order below (`MANIFEST.json`'s `publisherWitness`, kept
apart from `expect`). One construction from the prose and a witness: **not** the
independent-implementer exercise of §13.1–§13.7, and **not** a draw the publisher ran — it has run
none (§12). **Every code key is synthetic**, in the reserved shape §13.16's are; no entrant exists
behind any of them.

**The base run** is §13.19's P01, byte for byte: a daily root, an open at `seq` 2, a sealed close
of three at `seq` 3, and at `seq` 4 a snapshot of four entries committing round 33477412, its set
published in two pages. Its `entrySetHash` is
`sha256:84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71`, and its four identifiers, in §6.2g's order, are `E[0]` to `E[3]`:

```
E[0]  6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5
E[1]  9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781
E[2]  9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071
E[3]  ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc
```

**The beacons** — chain `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`:

| Round | Scheduled at (ms) | `signature` (48 bytes) | `randomness` = `SHA256(signature)` |
|---|---|---|---|
| 33477412 | 1793235600000 | `861a2d212c3c9c89fc3adff7fdd1d82edde9ce9296a8bc91401497f8a0382c6ee198654959c2cbec6cb5d724c7820f7b` | `6c21b3a727df356f96c6edb607947e4e75b0b5fbf632c03122b13c1f32a82b1a` |
| 33478517 | 1793238915000 | `ab3255a0381b3cfbc581032db1bdeba2879520eb42c062ffb0bc6c6f8569dcae17cd43141f711b40a5dfb9b6314be2ca` | `6322c4c853a522fd599b81632ed1f6c5df01244725cff8b624059beefd47f51d` |
| 33479619 | 1793242221000 | `938adc064fc59e1473706746b6bc25813fad3de601a8c7c5c63e8711f2cbf97e38ecf521e2557488501dc139e448bff2` | `6756a1fcafbb0a30abd20ef7585fc8c60646b3fc75a0270690f3e0b1ee4c0c51` |
| 33480720 | 1793245524000 | `95f117839eb7a1ca002ff5581c270c41ec5b906d5b1d27ca48f898911ca954578705a60fc33121c6b55945848d367bbe` | `14593744810cb8f4a07026c5c478d24744d49a1683dae77430a2e421237e6eda` |

**A01's seed** — 112 bytes hashed, and its SHA-256:

```
73636f7263683a647261772d63616e6469646174652d72616e6b696e673a6472616e642d717569636b6e65743a7631   utf8("scorch:draw-candidate-ranking:drand-quicknet:v1")
00                                                                                               0x00
84027660b28b8bfc193ab304ae3229cc3f4a07c945368f61d2a5e810431b0a71                                 D: the 32 bytes of the snapshot's entrySetHash
6c21b3a727df356f96c6edb607947e4e75b0b5fbf632c03122b13c1f32a82b1a                                 R: the 32 bytes of the round's randomness

seed = ebe326b7a8446e3dcaea9275c2571f6b9af8e39de2be1c990a5917bd8f9f1696
```

**Its stream.** Block 0 is the SHA-256 of 61 bytes — the tag, `00`, the seed and `00000000`:

```
block(0) = f96636f6e124f54ed6f6fcea307def4dee75f3a4efc47bf45c773510812d8616
block(1) = 23bc0153c969333526ace246e7ae55668b7764abed3951364ec256804e077921
```

read as words, block 0 gives `4184225526`, `3777295694`, `3606510826`, `813559629`, `4000707492`, `4022631412`, `1551316240`, `2167244310`. The ranking takes four words and discards none:

| Step `r` | `n = N - r` | word | `uniform(n)` | `j` | `P` after the exchange |
|---|---|---|---|---|---|
| 0 | 4 | 4184225526 | 2 | 2 | `[2, 1, 0, 3]` |
| 1 | 3 | 3777295694 | 2 | 3 | `[2, 3, 0, 1]` |
| 2 | 2 | 3606510826 | 0 | 2 | `[2, 3, 0, 1]` |
| 3 | 1 | 813559629 | 0 | 3 | `[2, 3, 0, 1]` |

so the positions are `[2, 3, 0, 1]` and **A01's ranking** is:

```
rank 1  9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071
rank 2  ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc
rank 3  6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5
rank 4  9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781
```

The last step is `uniform(1)`: it takes the fourth word and exchanges `P[3]` with itself (§6.2v's
rule 4).

**The same set under another round, and under another digest.** A02 is A01's promotion after one
reschedule, so its ranking is over the same four identifiers and the same `D`, with round
33478517's randomness: seed `8256ac4d4e30676d15bcb599e93f41606f992354d06272a93e8aee5eddb703cd`, and another order — the two agree at rank 2 and nowhere else, as
two unrelated orders of four entries often will —

```
rank 1  6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5
rank 2  ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc
rank 3  9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781
rank 4  9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071
```

And A01's identifiers and randomness under another snapshot's digest,
`sha256:8a9393f21738790c19b6df4c7cae6148792a38877821c79e940d2e690d2b6185` — not a run, a control that `D` is in the seed — give seed
`39346a6e780b42e6b44686752e146d3505bb809091f269ad5e4ea7697681cb1f` and:

```
rank 1  ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc
rank 2  9874b197eba00e97d48d05b52c63a4dd7652d2c2f667ed18031d94d6ba92e781
rank 3  6d5bede36d465be1aa6681ca8829e114dbe449a467c6f33bd0f51ab3b5c92ab5
rank 4  9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071
```

**`uniform`, at its boundaries** — words scripted, not hashed, so the rejection step is exercised
where a real stream reaches it less than once in a billion choices of a small `n`:

| `n` | `limit` | words offered, in order | discarded | `uniform(n)` |
|---|---|---|---|---|
| 1 | 4294967296 | 4294967295 | 0 | 0 |
| 2 | 4294967296 | 4294967295 | 0 | 1 |
| 3 | 4294967295 | 4294967294 | 0 | 2 |
| 3 | 4294967295 | 4294967295, 5 | 1 | 2 |
| 6 | 4294967292 | 4294967292, 4294967293, 4294967294, 4294967295, 4294967291 | 4 | 5 |
| 2147483649 | 2147483649 | 2147483649, 2147483648 | 1 | 2147483648 |
| 4294967296 | 4294967296 | 4294967295 | 0 | 4294967295 |

**The positions, from scripted words** — step 4 alone, for `N` positions:

| `N` | words offered, in order | words taken | discarded | positions, rank 1 first |
|---|---|---|---|---|
| 1 | 7 | 1 | 0 | `[0]` |
| 3 | 4294967295, 0, 5, 7 | 4 | 1 | `[0, 2, 1]` |
| 5 | 2, 2, 2, 2, 2 | 5 | 0 | `[2, 3, 4, 1, 0]` |
| 4 | 0, 0, 0, 0 | 4 | 0 | `[0, 1, 2, 3]` |
| 4 | 3, 2, 1, 0 | 4 | 0 | `[3, 0, 1, 2]` |

The second row is the one a reducing implementation gets wrong: the first word, 4294967295, is at
`limit` for `n = 3` and is discarded; the second chooses.

**A04's forty entries** take 40 words, discard 0 and read 5 blocks; `MANIFEST.json` gives the
forty positions and the order.

**The vectors.** One directory each under `fixtures/spec-1.24/`: `entries.json`, the commitment
documents offered (`commitment-<seq>.json`), the snapshot's pages (`entry-set-<seq>-<page>.json`)
and the beacon records offered (`beacon-<round>.json`). A vector's inclusion queries and rank
statements are the operator's and are in no file a verifier is handed: `MANIFEST.json` lists them
under `queries`. "Verdict" is the run's; C18 and C19 are §12's statuses.

| Vector | What it holds | C18's outcome for the promotion | C19's outcomes | Verdict |
|---|---|---|---|---|
| **A01** | SPEC 1.14's P01, byte for byte, and its round's beacon: the ranking of four entries | recomputed, round 33477412, 4 rank(s) | — | VERIFIED |
| **A02** | A reschedule supersedes the snapshot's round: the ranking is the round in force's, and the superseded round's beacon ranks nothing | recomputed, round 33478517, 4 rank(s) | — | VERIFIED |
| **A03** | Two reschedules: the ranking is on the round the second names | recomputed, round 33479619, 4 rank(s) | — | VERIFIED |
| **A04** | Forty entries published in three pages: a ranking that reads five stream blocks | recomputed, round 33480720, 40 rank(s) | — | VERIFIED |
| **A05** | Two promotions whose snapshots commit the same round: two rankings, from one beacon | recomputed, round 33477412, 4 rank(s); recomputed, round 33477412, 5 rank(s) | included, not included, included | VERIFIED |
| **A06** | A frozen set of one entry: one rank, and one word of the stream taken for it | recomputed, round 33477412, 1 rank(s) | — | VERIFIED |
| **A07** | A voided promotion and its round's beacon: no ranking; its frozen set still holds its entries | void | included | VERIFIED |
| **A08** | A snapshot that froze no entry: nothing to rank, and no reference is included | empty | not included | VERIFIED |
| **A09** | The round in force has no beacon here; the superseded round's beacon is supplied | no beacon | — | VERIFIED |
| **A10** | Rank statements an operator supplies, each agreeing with the recomputed ranking | recomputed, round 33477412, 4 rank(s) — statements: agrees, agrees, agrees | — | VERIFIED |
| **B01** | A record naming the round in force and carrying another round's genuine signature | failed | — | FAILED |
| **B02** | The round's genuine signature beside another value as its randomness | failed | — | FAILED |
| **B03** | The round's signature with its last hex digit changed | failed | — | FAILED |
| **B04a** | A malformed beacon record: signature in upper-case hex | failed | — | FAILED |
| **B04b** | A malformed beacon record: round spelled as a string | no beacon | — | FAILED |
| **B04c** | A malformed beacon record: a member drand's unchained scheme does not define | failed | — | FAILED |
| **B04d** | A malformed beacon record: randomness of 31 bytes | failed | — | FAILED |
| **B05** | One identifier of the published set changed: the set is not the committed one | incomplete | incomplete, incomplete | FAILED |
| **B06** | The snapshot's set was not obtained | incomplete | unavailable | INCOMPLETE |
| **B07** | A snapshot document restated to name another round, and that round's genuine beacon | incomplete | incomplete | FAILED |
| **B08** | A second snapshot of one open, with another set and another round | incomplete; incomplete | incomplete | FAILED |
| **B09** | Rank statements that are not what the ranking gives | recomputed, round 33477412, 4 rank(s) — statements: differs, differs, differs | — | FAILED |
| **B10** | An element this document cannot read follows the snapshot | incomplete | included | INCOMPLETE |
| **B11** | A page that carries entry ids beside the public identifiers | incomplete | incomplete | FAILED |
| **B12** | The snapshot's commitment document was not obtained | incomplete | unavailable | INCOMPLETE |
| **B13** | A reschedule whose document was not obtained, and both rounds' beacons | incomplete | included | INCOMPLETE |
| **H01** | Four references to three entries of the frozen set, by public identifier and by entry id | no beacon | included, included, included, included | VERIFIED |
| **H02** | A well-formed reference to an entry that is not in the frozen set | *(not specified)* | not included, not included | VERIFIED |
| **H03** | A promotion with an open and a close and no snapshot yet | *(not specified)* | not frozen | VERIFIED |
| **H04** | References that have neither accepted form | *(not specified)* | malformed, malformed, malformed, malformed, malformed, malformed, malformed | USAGE ERROR |
| **H05** | Queries that name a snapshot, a close and a daily root as the promotion | *(not specified)* | malformed, malformed, malformed | USAGE ERROR |
| **H06** | A query naming a seq beyond the run's head | *(not specified)* | unavailable | INCOMPLETE |
| **H07** | Inclusion in a promotion whose round was superseded twice | *(not specified)* | included | VERIFIED |
| **H08** | No snapshot in the run, and an element after the open that cannot be read | *(not specified)* | incomplete | INCOMPLETE |

*(H01's title is `MANIFEST.json`'s, written before 1.30: its "entry id" is the code key of §6.2w.)*

**What each group is for.**

- **A01–A06** are honest runs with the beacon of the round in force: four entries; the same four
  after one reschedule and after two; forty entries across three pages and five stream blocks; two
  promotions on one round, each with its own digest and so its own order — the first of them A01's
  order exactly, because nothing else enters; and a set of one.
- **A07–A09** are honest runs that rank nothing, each for its own reason, none a finding: a void
  promotion, an empty snapshot, and a promotion whose round in force has no beacon here while its
  superseded round's does.
- **A10 and B09** are rank statements: three that agree — one given as a code key in upper case —
  and three that differ, one for each way a statement can.
- **B01–B04d** are beacon records that are not the round's: another round's genuine signature
  under this round's number, the genuine signature beside another randomness, a signature with one
  digit changed, and four malformed records. Each is the record's own integrity finding; none
  accuses the chain; no ranking is reported.
- **B05–B08 and B10–B13** are runs that do not establish the round in force or the frozen set: a
  set with one identifier changed, a set not obtained, a snapshot document restated to name another
  round with that round's genuine beacon beside it, a second snapshot of one open, an unread
  element after the snapshot, a page carrying entry ids, a snapshot document not obtained, and a
  reschedule whose document was not obtained with both rounds' beacons beside it. **None is
  ranked**, whatever beacon is there.
- **H01–H08**, and the queries on A05, A07, A08, B05–B08 and B10–B13, are inclusion: by public
  identifier and by code key in either case; an entry received and accepted and not in the frozen
  set; a promotion not yet frozen; seven malformed references, an email address among them; a
  `seq` that names no promotion, and one beyond the run; a rescheduled and a void promotion; another
  promotion's entry; and a run in which no snapshot was read and an element after the open could
  not be.

**What these vectors catch.** An implementation that feeds `D` or `R` as hex text, length-prefixes
the tag, or leaves out the `0x00` reproduces no seed here. One that renames the stream's tag, reads
its words little-endian or restarts the stream at each rank agrees with nothing from the first
word. One that reads one block and wraps agrees at A01, A02, A03, A05 and A06 and fails A04. One
that reduces `u mod n` without rejecting agrees with every hashed vector — none of them discards a
word — and fails the scripted rows, which is why they are there. One that reuses a discarded word,
or skips the word `uniform(1)` takes, fails the scripted rows' word counts. One that sorts the
ranks, ranks in the order the pages were read after shuffling them, or ranks entry ids instead of
public identifiers has another `E`. **One that ranks on the snapshot's round whatever follows it
ranks A02, A03 and A09 on a superseded round**, and one that ranks the part of a run it could read
ranks B10 and B13. One that ranks a void or an empty promotion invents a result for A07 and A08. One
that takes a record's `randomness` instead of deriving it ranks B02 with another round's value, and
one that does not verify the signature ranks B01 and B03. One that reads a restated snapshot
document ranks B07 on a round nobody committed. One that answers inclusion from the pages it was
given, without recomputing the set, reports B05's forged identifier *included*; one that holds a
set to the count and digest its pages state reports B12's entry *included* with no commitment
behind it. One that reads *not frozen* as *not included*, or the reverse, merges H02 and H03, and
one that says *not frozen* of a run it could not read whole says it of H08. One that folds case,
drops a trailing character or reads a UUID without its hyphens includes three of H04's seven, and
one that accepts an email address has built the lookup §6.2w forbids. One that counts references as entries reports four in H01, where
there are three. One that prints a code key it was handed has told its reader which entry the identifier names.
And one that calls rank 1 a winner, or an included reference an entrant, has left this document.

### 13.30 An unimplemented leaf format, and an RSA exponent (1.25)

No new file: each case is a vector above with the change its row names, so it can be made by hand,
and `tests/test_spec_1_25_precedence_and_cost.py` makes and runs every one. The outcomes were written
from §7.2, §8.2 and §10.3 before the verifier was changed, but for LF09 and RE06 to RE08, which reviews
of it found. "Problems" is §6.4's integrity count; the
last two columns are the verdicts of this repository's verifier at 1.24 and at 1.25.

**A leaf format no version of this document defines** (§7.2). 6 stands for any such number.

| Case | What is read | Expected of the leaf set or proof | Problems | 1.24 | 1.25 |
|---|---|---|---|---|---|
| **LF01** | V04, its second leaf set declaring `leafFormatVersion` 6; entry 2 is a supported `card_issuance`, whose leaves are leaf format 3 | malformed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF02** | V11c, its leaf set declaring 6; entry 2 is of an unsupported type | capability | 0 | INCOMPLETE | INCOMPLETE |
| **LF03** | LF01, the leaf set's `seq` 9, which the run does not hold | capability | 0 | INCOMPLETE | INCOMPLETE |
| **LF04** | LF01, the leaf set declaring `leafSetFormatVersion` 2 as well | capability: nothing else is asked | 0 | INCOMPLETE | INCOMPLETE |
| **LF05** | V09b with LF01's leaf set beside it; entry 2 is a supported `draw_open`, which commits no leaves | malformed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF06** | V10a with LF01's leaf set beside it; entry 2 is malformed | capability; the chain's finding is the integrity one | 1 | FAILED | FAILED |
| **LF07** | LF01, the leaf set's `seq` the string `"2"` | malformed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF08** | V12a, its proof declaring 6 | malformed (§8.2's question 5) | 0 | FAILED | FAILED |
| **LF09** | V04, its second leaf set declaring `leafSetFormatVersion` 2 and carrying no `seq` | capability: nothing else is asked, nor required | 0 | FAILED | INCOMPLETE |

*(1.26 reads LF06's document otherwise, with the same verdict: its `entryHash` is not entry 2's, which is
now compared. §13.31 restates it as LF12, and nothing else here moved.)*

**An RSA key at and past the limit** (§10.3.4, §10.3.6). Each is an honest token of a test authority but
for the exponent of one key; each key is a real one, whose signatures verify. The tokens of RE06
to RE08 are honest throughout, and what is added to them needs no private key to make.

| Case | The key | Expected of the anchor | Decided by check |
|---|---|---|---|
| **RE01** | the signer's, its exponent 256 bits long | confirmed | - |
| **RE02** | the signer's, its exponent 257 bits long | capability | 5 |
| **RE03** | an intermediate issuer's, its exponent 257 bits long | capability | 12 |
| **RE04** | the trust root's, its exponent 257 bits long | capability | 12 |
| **RE05** | RE02 with no byte of its signature right | capability: the key is refused before the signature is checked | 5 |
| **RE06** | an intermediate issuer's, ordinary, with sixteen certificates in that issuer's name before its own, each of a 16384-bit key with a 256-bit exponent | confirmed | - |
| **RE07** | RE06's issuer's, with one certificate before its own that carries that issuer's name and key but names an issuer nobody is, and seventeen in nobody's name, their keys as RE06's | confirmed | - |
| **RE08** | RE06's issuer's, read by one who also trusts a root of a 16384-bit key with a 256-bit exponent, with seventeen certificates before its own that carry that issuer's name and key and name that root as their issuer | confirmed | - |

**What these cases catch.** A verifier that lets the parse decide alone passes LF02 to LF04 and reads LF01 and
LF05 as INCOMPLETE; one that lets the table decide alone, and takes a missing or unsupported entry for
a wrong leaf format, accuses LF02 and LF03. One that looks for the entry before it knows the
document's own version reads a `seq` out of LF04 that it cannot know is one, and one that asks for this
version's members first accuses LF09. One that bounds only its search confirms RE02, after as long as
the certificate's author liked; one that charges for checks it never runs loses RE06, and one that
follows one issuer to dear keys before it has tried the next ordinary one loses RE07, and RE08 if it
excepts the reader's own roots.

### 13.31 A leaf set's envelope, and a dear trust root (1.26)

No new file, as in §13.30: each case is a vector with the change its row names, and
`tests/test_spec_1_26_envelope_and_run_work.py` makes and runs every one. The outcomes were worked
out from §7.2, §7.3 and §10.3.6 by the session that changed the verifier, and the "1.25" column was run on
the untouched tree. "Problems" is §6.4's integrity count, and 6
stands for any leaf format no version of this document defines. In every LF case the leaf set declares 6.

| Case | What is read | Expected of the leaf set | Problems | 1.25 | 1.26 |
|---|---|---|---|---|---|
| **LF10** | LF02 — V11c's, beside an entry of an unsupported type — its `entryHash` that of V04's entry 2 | failed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF11** | LF02, its `publishedAt` one more | failed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF12** | LF06, as it is: V10a, whose entry 2 is malformed, with V04's leaf set, which names another `entryHash` | failed: one integrity finding | 1 | FAILED | FAILED |
| **LF13** | LF12, its `entryHash` that of V10a's entry 2 | capability; the chain's finding is the integrity one | 1 | FAILED | FAILED |
| **LF14** | LF10, its `seq` 9, which the run does not hold | capability: there is nothing to compare | 0 | INCOMPLETE | INCOMPLETE |
| **LF15** | LF02, its `leafCount` 2 over its one leaf | malformed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF16** | LF02, its `salt` in uppercase | malformed: one integrity finding | 0 | INCOMPLETE | FAILED |
| **LF17** | LF02, its one leaf the number 7 | capability: no leaf is read | 0 | INCOMPLETE | INCOMPLETE |

**A dear trust root behind a dear key** (§10.3.6). Each token is honest throughout, as RE06's is, and
what is added to it needs no private key to make. Dear is any key a verifier puts off; the
certificates' sizes are the ones the test uses.

| Case | The path, from the trust root down | What is added | Expected of the anchor |
|---|---|---|---|
| **RE09** | a root and an intermediate, each of a 3072-bit key with a 200-bit exponent, and the signer | after them, 1,100 certificates in the root's name, each of a 3072-bit key with exponent 65537 | confirmed |
| **RE10** | a root and an intermediate of ordinary keys, an intermediate of RE09's dear key, and the signer, read by one who also trusts a root of a 16384-bit key with a 256-bit exponent | before them, seventeen certificates that carry the ordinary intermediate's name and key and name that second root as their issuer | confirmed |

**What these cases catch.** A verifier that takes an unimplemented leaf format for a reason to read nothing
passes LF13, LF14 and LF17 and reads LF10, LF11, LF15 and LF16 as INCOMPLETE; one that reads the leaves as
though it knew their format accuses LF17. One that puts a dear root off at every turn loses RE09, and one
that tries it at once out of what every other path shares loses RE10.

### 13.32 An anchor that holds more than a verifier reads (1.27)

No new file, as in §13.31: each case is made by `tests/test_spec_1_27_what_an_anchor_holds.py` from an
honest token of a test authority whose root the reader supplies, with the change its row names. The outcomes
were worked out from §10.3.10 by the session that changed the verifier. The last two columns are what this
repository's verifier says of the anchor, and "1.26" was run on the untouched tree. Where a verifier sets no
such bound, or a higher one than the case reaches, "1.26" is the right answer.

| Case | What is read | Expected of the anchor, where the bound is 65,536 | 1.26 | 1.27 |
|---|---|---|---|---|
| **RV01** | the token, 70,000 two-byte `NULL`s after its certificates | capability, at check 2 | CONFIRMED | INCOMPLETE |
| **RV02** | the token, and a `certificateChain` of its certificates and 70,000 empty `SEQUENCE`s | capability, at check 5 | CONFIRMED | INCOMPLETE |
| **RV03** | RV01, its signature altered | capability, at check 2: the signature is not reached | FAILED | INCOMPLETE |
| **RV04** | the token, 9,000 `NULL`s after its certificates | confirmed: room for these is what §10.3.10 asks | CONFIRMED | CONFIRMED |
| **RV05** | the token, after RV01 in one bundle | confirmed: RV01 spends nothing of its | CONFIRMED | CONFIRMED |
| **RV06** | the token, its signer's `keyUsage` asserting `digitalSignature` and 80,000 bits after it | confirmed | CONFIRMED | CONFIRMED |

**What these cases catch.** A verifier that shares one bound among a run's anchors loses RV05; one that
reads a bound reached as malformed accuses RV01 and RV02; one whose bound is a few hundred, about what an
honest token holds, loses RV04; and one that refuses a `keyUsage` for its length loses RV06.

### 13.33 A document, and a proof, that hold more than a verifier reads (1.28)

No new file, as in §13.32: each case is made by `tests/test_spec_1_28_what_a_document_holds.py` from the
artifacts of `fixtures/dev-chain/`, or for JV05 of §13.28's G01, with the change its row names. The outcomes
were worked out from §9.8 and §10.4.2 by the session that changed the verifier. The last two columns are the
verdict this repository's verifier gives the run, and "1.27" was run on the untouched tree. Where a verifier
sets no such bound, or a higher one than the case reaches, "1.27" is the right answer.

**JSON.** A crowd is a member nothing reads, holding an array of that many empty arrays. For JV01 to
JV03, the entry's other copy of its leaf set, and the proofs and files that state its bytes' digest, are left
out: the crowd changes that digest.

| Case | What is read | Expected, where the bounds are 1,500,000 and 262,144 | 1.27 | 1.28 |
|---|---|---|---|---|
| **JV01** | the leaf set of entry 1, and a crowd of 1,500,000 | capability | VERIFIED | INCOMPLETE |
| **JV02** | JV01, its `merkleRoot` altered | capability: the root is not reached | FAILED | INCOMPLETE |
| **JV03** | the leaf set of entry 1, and a crowd of 1,000,000 | its binding holds: a leaf set needs such room | VERIFIED | VERIFIED |
| **JV04** | the run as one page of the walk, and a crowd of 270,000 in its last entry | capability: no run | VERIFIED | NOTHING VERIFIED |
| **JV05** | supply evidence, and a crowd of 270,000 | incomplete, and capability: its members are not reached | FAILED | INCOMPLETE |
| **JV06** | the anchor bundle of entry 1, and a crowd of 270,000 | capability | VERIFIED | INCOMPLETE |
| **JV07** | an inclusion proof, and a crowd of 270,000 | capability | VERIFIED | INCOMPLETE |
| **JV08** | the anchor bundle of entry 1, and a string of 2,000,000 commas, brackets and escaped quotation marks | its checks hold: none of those is a value | VERIFIED | VERIFIED |
| **JV09** | the anchor bundle of entry 2, after JV06 in one folder | its checks hold: JV06 spends nothing of its | VERIFIED | INCOMPLETE, for JV06 alone |

**OpenTimestamps.** Each is the `confirmed` row of `anchors-1.json`, its proof's tree rewritten as the row
says; "unknown" is an attestation of a tag nobody defined, with an empty payload.

| Case | The proof | Expected outcome, where the bounds are 1,024 and 128 | 1.27 | 1.28 |
|---|---|---|---|---|
| **OA01** | 1,024 unknown, then a Bitcoin attestation | incomplete, and capability | unverified | incomplete |
| **OA02** | a Bitcoin attestation, then 1,024 unknown | unverified, and capability: the first was read | unverified | unverified |
| **OA03** | 1,023 unknown, then a Bitcoin attestation | unverified, and no capability finding | unverified | unverified |
| **OA04** | 1,025 unknown | incomplete, and capability: not a contradiction, which needs the whole walk | contradiction | incomplete |
| **OA05** | OA01, for another digest | failed: the header is asked first | failed | failed |
| **OA06** | 128 ops, then a Bitcoin attestation | unverified, and no capability finding | unverified | unverified |
| **OA07** | 129 ops, then a Bitcoin attestation | incomplete, and capability | failed | incomplete |
| **OA08** | the row's own proof, after OA01 in one bundle | unverified: OA01 spends nothing of its | unverified | unverified |

**What these cases catch.** A verifier that counts commas and brackets without passing over strings loses
JV08; one whose bound is the same for a leaf set as for the rest, and small, loses JV03; one that shares a
bound among documents or proofs loses JV09 or OA08; one that reads a bound reached as malformed accuses
JV01, JV05 or OA07; and one that takes a stopped walk for a finished one calls OA04 a contradiction.

### 13.34 A document that nests deeper than a verifier reads (1.29)

No new file, as in §13.33: each case is made by `tests/test_spec_1_29_how_deep_a_document_nests.py` from the
artifacts of `fixtures/`, with the change its row names. The outcomes were worked out from §9.8 by the
session that changed the verifier. The last two columns are the verdict this repository's verifier gives the
run, and "1.28" was run on the untouched tree.

A nest is a member nothing reads, holding 200,000 arrays, each inside the one before, unless the row gives
another number; DN09's is 20,000, for a beacon record is held to 64 KB. DN01 to DN05 are served over HTTPS, and the rest are read in a folder. In DN06 the entry's
slot, and its hash, were made again over the changed document, so that it is the committed one.

| Case | What is read | Expected, where the bound is 256 levels | 1.28 | 1.29 |
|---|---|---|---|---|
| **DN01** | the leaf set of entry 1, and a nest | capability | FAILED | INCOMPLETE |
| **DN02** | the anchor bundle of entry 1, and a nest | capability | FAILED | INCOMPLETE |
| **DN03** | an inclusion proof, and a nest | capability | FAILED | INCOMPLETE |
| **DN04** | the run in one document, and a nest | capability: no run | FAILED | NOTHING VERIFIED |
| **DN05** | the run as one page of the walk, and a nest in its last entry | capability: no run | FAILED | NOTHING VERIFIED |
| **DN06** | §13.13's D01, its commitment document with a nest | unsupported, and capability | FAILED | INCOMPLETE |
| **DN07** | §13.16's S01, a page of its snapshot's set with a nest | capability: the set was not obtained | FAILED | INCOMPLETE |
| **DN08** | supply evidence, and a nest | incomplete, and capability | FAILED | INCOMPLETE |
| **DN09** | §13.29's A01, its beacon record with a nest | capability: no beacon, and nothing ranked | FAILED | INCOMPLETE |
| **DN10** | DN02's bundle, in a folder | capability | INCOMPLETE | INCOMPLETE |
| **DN11** | the anchor bundle of entry 1, and a nest of 255: 256 levels | its checks hold | VERIFIED | VERIFIED |
| **DN12** | the anchor bundle of entry 1, and a nest of 256: 257 levels | capability | VERIFIED | INCOMPLETE |
| **DN13** | the anchor bundle of entry 1, and a string of 2,000,000 commas, brackets and escaped quotation marks | its checks hold: none of those opens anything | VERIFIED | VERIFIED |
| **DN14** | the anchor bundle of entry 1, and 100,000 empty arrays side by side | its checks hold: they nest no deeper than the bundle does | VERIFIED | VERIFIED |
| **DN15** | DN06, its document altered after its entry was made | failed: the digest is asked first | FAILED | FAILED |

**What these cases catch.** A verifier that takes its parser's limit for bytes that are no JSON accuses DN01
to DN09; one that answers by where a document came from tells DN02 from DN10; one that counts brackets
without passing over strings loses DN13, and one that counts them without closing them DN14; one that leaves
the depth to its parser reads DN12 or not by the version of its language; and one that asks the depth before
the digest excuses DN15.

### 13.35 The pack line (1.32)

**Where they come from.** Every value below was built from this document's prose alone, §5.1's tree, §6.2x's
value and §6.3's preimage, with SHA-256 and big-endian integers, by a script that read neither this repository's
verifier nor the publisher's code. Its tree was checked against §13.5's roots first. Every expectation was
written from §0.5, §6.2c, §6.2x, §7.3 and §9.6 before any verifier could read the type. **There is no publisher
witness**: the publisher writes no `pack_commitments` (§12). One construction from the prose, and **not** the
independent-implementer exercise of §13.1–§13.7. *(That was so when these vectors were written. Since 2026-12-31 the
publisher's database reproduces PT01, PL01 and PL02, with its writer then built and switched off: §12 says what that
witness is and is not. No value below changed.)*

**PT01, the tree.** Three packs and 253 padding values. Nothing a verifier reads carries any of this: it is here
for the publisher, and for the revision that defines a pack's path (§6.2x). A pack's result here is a line of
ASCII; a real one is the publisher's document.

| Pack | Result (UTF-8, no newline) | `resultDigest` | `packNonce` | `packValue` | Index |
|---|---|---|---|---|---|
| one | `spec-1.32 vector: the result document of pack one` | `fc00c48661d6170bba49e9816d3f2508bebe0bf96113418408f6bced8929fbfe` | bytes `a0` to `bf` | `3f4b1a555d80de61e60f77bf70b73e6a58e3319a25a6c88d79b8b4820ac67246` | 63 |
| two | `spec-1.32 vector: the result document of pack two` | `56cb4f6a578e99e1fb72eaba18a00377dc7c0adca7afdf31b4639a2836ef94e8` | bytes `40` to `5f` | `bfb2e54832e647ae92ff00bd968d84a6b9e2d15616325c4fcad9f8435bd1c04c` | 180 |
| three | `spec-1.32 vector: the result document of pack three` | `4ea848b6613b63c6fc34771aadfe05f2e06b955783f4cc1ccbab8c7e5c9dc454` | bytes `10` to `2f` | `fb9cbb7ced470c1c66442328431ab5b686dfd33213dabeb063d59bf5d041341a` | 248 |

The padding of this vector, and of no real entry, is `pad(i) = SHA256(utf8("spec-1.32 vector padding") || u32(i))`
for `i` from 0 to 252: `pad(0)` is `c08b830b4432f2731b3cd3de81cf05a05181b19d00af066219598fb84993e1c4` and
`pad(252)` is `2eefc533246c8767f1da0b3534d07a4c238607f026a8176209e478cd599c530c`. The 256 values are ordered by
their bytes, ascending, which gives the indexes above, from 0: the first value is
`01330b97f266122c1edca0bdd39ad9877caea696a37ecf2b4bfecaeb894e9ada` and the last
`ffd26add575ed4ec4a0c64f66f3419c0892180bc125c832352261092a317e8af`. Their root is

```
merkleRoot -> 9cfcda2f84fce243d386b48addbcc2c7cc1bcf64c661db524a58663ee761c37e
```

Pack one's `leafHash(packValue)` is `fd08f0e21731f86e56cb97b8c736406ee9f40b9f64ddb0e0677e912963ac9b32`, and its
audit path (§5.2, closest sibling first, eight hashes for 256 values) is:

```
7c47366aa2f36dde6cf23f958c128efdbd7f93b69f92a702f0d2c833787c5340
be5a0e33332d5d7d6d32ad635a25d40a35b2a42a87efccd14a96ba32d1aa3899
e7165d9073d82436cd4e308dd69884c03c2e5765d565d1e35ebd905c654eda72
6e405f6c361a3d790fc23fa02c9bd5f9de6348714ac47bb908afc70d57599714
9c715c5971a91ca4043093a64f552355044671893dbe30ff3809bd855c31e6f6
cb42a3007bf7eccb903cc7ca34e603f941a6702de2afb046d4decd80d321fce9
7fd1148730855ad691c984bc27a0359c75523cdf5d54b5b5819ce0d6316ac2d8
608df675a7c57896cfc77806d215154ab7a13260a87c15e231bbd51d2fdfa8c8
```

§5.3's `verifyInclusion` holds for it with index 63 and tree size 256, and fails with index 62, with tree size
512, and with the nonce's first byte changed.

**PL01's entry** commits PT01's root: `seq` 1, the first entry of its run, `publishedAt` 1798707600000,
`leafCount` 256. **Its preimage** (168 bytes):

```
73636f7263683a656e7472793a7631                                     utf8("scorch:entry:v1")
0000000000000000000000000000000000000000000000000000000000000000   prevEntryHash: null at seq 1
9cfcda2f84fce243d386b48addbcc2c7cc1bcf64c661db524a58663ee761c37e   merkleRoot: PT01's root
0000000000000001                                                   u64(seq)
000001a2cb53da80                                                   u64(publishedAt)
0000000000000100                                                   u64(leafCount)
00000004                                                           u32(formatVersion)
0a                                                                 u8(entryType) pack_commitments
0000000000000000                                                   u64(correctsSeq)
00000000                                                           u32(len(correctionReason))
00000020                                                           u32(len(salt))
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf   salt (raw bytes)
00000000                                                           u32(tierCount)
0000000000000000                                                   u64(drawOpenSeq)

entryHash -> 26fcd86d8ec8083893a79b540effe48bc91022d37bc0e39a708c503afbbe8873
```

The same members hashed with byte `09` give `6ff862703d727af2c77a1b879166c21c09942659689706e7d6e24a832e2b7668`,
and with `u32(5)` give `d410923abea35487dcc2a6936640b9c9dc3107c60549bfc76c5d4681580f2290`. Neither is this
entry's hash.

**PL02's second entry** covers no pack: 512 padding values,
`SHA256(utf8("spec-1.32 vector padding, second line") || u32(i))` for `i` from 0 to 511, ordered by their bytes,
whose root is `388ec16bd15756666359268f13ef96a2fd20cbdef520d53dec4aa78e54207bd7`. `seq` 2, `prevEntryHash`
PL01's hash, `publishedAt` 1798794000000, `leafCount` 512, salt the bytes `e0` to `ff`:

```
entryHash -> 09ceee3ecd48ef1e12000f7e8a5a49a18cb63d40e260f59637ee0fb22df58db7
```

Each row is a directory under `fixtures/spec-1.32/`, laid out as §13.16's. Unless the row says otherwise the run
is PL01's one entry and nothing else is offered. Where a row changes a member, the stored `entryHash` is the
§6.3 hash of the members as published, so that the member is the only defect; the hash is given where the
layout has one.

| Vector | The case | Found | Verdict |
|---|---|---|---|
| **PL01** | An honest `pack_commitments`, the first entry of its run | nothing | VERIFIED |
| **PL02** | PL01, then a second at `seq` 2 with `leafCount` 512 | nothing; no finding that the second covers nothing, which nothing shows | VERIFIED |
| **PL03** | PL01 publishing `leafCount` 0 (`e237026a7bbd4ffd0afa9f6a1660acdd10cb05065b4a36739a5c9aa9ffbd12fe`) | entry 1 malformed | FAILED |
| **PL04a** | PL01 publishing `leafCount` 255 (`92909fce02e2eb6fdd3c435ef87011cfd064281171420b95dd6d909eee8f6245`) | entry 1 malformed: not a power of two | FAILED |
| **PL04b** | PL01 publishing `leafCount` 128 (`4b138bd197b62e64212b036b7b43038ac1fac0ea61dc94fe4be1c7003362e327`) | entry 1 malformed: below 256 | FAILED |
| **PL04c** | PL01 publishing `leafCount` 257 (`4b489a46d08cb57f97f3dc21a1b583adc18fc9a7cec5625f930487bf6d120ced`) | entry 1 malformed: not a power of two | FAILED |
| **PL04d** | PL01 publishing `leafCount` 2^31 (`a835fcc361385aa92876311e92adfa0fb919bae7c78b8684d0b69858a76f53cb`) | entry 1 malformed: above 2^30 | FAILED |
| **PL04e** | PL01 publishing `leafCount` 2^30 (`f146c19552bf7fba3a38a7f7f4c503c6940201e437776a1fd962e98e3de16f8b`) | nothing: the bound is inclusive | VERIFIED |
| **PL05** | PL01 publishing a populated `tierStats` | entry 1 malformed | FAILED |
| **PL06a** | PL01 publishing `drawOpenSeq` 1 (`2f43cd5d99eb03646360912ba37933855ecdd86e6e22995c9b45320cf436767c`) | entry 1 malformed | FAILED |
| **PL06b** | PL01 without `drawOpenSeq` | entry 1 malformed: required | FAILED |
| **PL07a** | PL02's second entry publishing `correctsSeq` 1 | entry 2 malformed | FAILED |
| **PL07b** | PL01 publishing a non-empty `correctionReason` | entry 1 malformed | FAILED |
| **PL08** | PL01 with a salt of 15 bytes | entry 1 malformed | FAILED |
| **PL09a** | PL01 relabelled `formatVersion` 5, where the type is registered and not implemented | entry 1 an unsupported type — capability; never hashed | INCOMPLETE |
| **PL09b** | PL01 relabelled `formatVersion` 6, with a `supplyTag` of 32 zero bytes | entry 1 an unsupported type — capability; never hashed | INCOMPLETE |
| **PL09c** | PL01 relabelled `formatVersion` 3, where formats are closed | entry 1 malformed: format 3 cannot carry the type | FAILED |
| **PL10** | PL01, its stored `entryHash` the hash under byte `09` | entry 1 does not reproduce under the v4 preimage | FAILED |
| **PL11a** | PL01, and a leaf-set document offered for `seq` 1 | the binding failed: the type has no leaf set; no member compared | FAILED |
| **PL11b** | PL01, and a commitment document offered for `seq` 1 | a document the format cannot carry | FAILED |
| **PL12** | PL01, then a format-4 entry of the unregistered type `pack_reveal` at `seq` 2 | entry 2 an unsupported type — capability; never hashed, under any byte | INCOMPLETE |
| **PL13** | A format-3 `daily_root`, a `pack_commitments` at `seq` 2, and a second format-3 `daily_root` at `seq` 3 listing the same cards, both leaf sets offered | nothing; the line is not a whole-ledger entry, and no card is reported as having left or arrived because of it | VERIFIED |

**What these catch.** A verifier that still treats byte 10 as unregistered reports PL01 as incomplete. One that
reads `leafCount` as a number of leaves asks for PL01's leaf set, reports it unavailable, or binds PL11a's. One
that takes `0` for every type without leaves refuses PL01, and one that takes any count accepts PL03 to PL04d.
One that hashes a registered type wherever it is registered passes PL09a. One that walks whole-ledger entries
by position and not by type loses PL13. PL12 shows the next byte is still not assigned.

### 13.36 The pull rates document (1.34)

**Where they come from.** The rosters and their entries were built from §1, §6.2q and §6.3 by a script that read
neither this repository's verifier nor the publisher's code. **Every percentage and every expectation was written by
hand** from §9.9, before any verifier could read the document; nothing in the script makes a percentage. (RT15's rates
are the one exception: they were copied from the evaluator below.) Two things then agreed with them. A private
evaluator, written from §9.9 by the same session and kept out of the repository, gives all sixty expectations and
every rate below. And the publisher's own rounding function gives every rate below, and the same strings as that
evaluator for 20,000 pools made at random. **Neither is independent**: one session wrote §9.9, both of these and the
publisher's route. Every series, group and count here is made up. *(RT17, PR29 and PR30 were added after the first review
of a verifier that implements §9.9, by the same session: the two directories by hand, and RT17 with the rates that review
gave. PR31 to PR43 were added after the second review, by hand, and PR04's outcome changed with §9.9's rule: it was
VERIFIED. No other value changed.)*

**The percentages.** The counts are what is left in each group of one pool, in the document's order.

| | Left | Rates | What it shows |
|---|---|---|---|
| **RT01** | 900, 300, 120 | `68.2%`, `22.7%`, `9.1%` | one decimal: the smallest is over 1% |
| **RT02** | 1, 1, 1 | `33.4%`, `33.3%`, `33.3%` | three equal remainders and equal counts: the first is given the unit |
| **RT03** | 1, 4, 1 | `16.7%`, `66.7%`, `16.6%` | three equal remainders, two units owed: the larger count first, then the earlier of the two equal ones |
| **RT04** | 749, 1 | `99.87%`, `0.13%` | two decimals: the smallest is under 1% |
| **RT05** | 99, 1 | `99.0%`, `1.0%` | exactly 1%: one decimal |
| **RT06** | 100, 1 | `99.01%`, `0.99%` | just under 1%: two |
| **RT07** | 999, 1 | `99.90%`, `0.10%` | exactly 0.1%: two, and the zeros are written |
| **RT08** | 1000, 1 | `99.900%`, `0.100%` | just under 0.1%: three |
| **RT09** | 7, 0, 0 | `100.0%`, `null`, `null` | one group left: all of the pool |
| **RT10** | 0, 0 | `null`, `null` | nothing left |
| **RT11** | 0, 3, 1 | `null`, `75.0%`, `25.0%` | a group with none left has no rate, and does not set the decimals |
| **RT12** | 9999999, 1 | `99.999990%`, `0.000010%` | exactly 0.00001%: six decimals by the rule |
| **RT13** | 30000000, 1 | `99.999997%`, `0.000003%` | six decimals because there are no more |
| **RT14** | 200000000, 1 | `>99.999999%`, `<0.000001%` | both exceptions |
| **RT15** | 100000000, 1 | `99.999999%`, `0.000001%` | the last count that is given a unit, and so needs no exception |
| **RT16** | 9007199254740990, 1 | `>99.999999%`, `<0.000001%` | products far past 2^53: exact integers, never floating point |
| **RT17** | 1, 1, 4 | `16.7%`, `16.6%`, `66.7%` | RT03's counts with the larger one last: it is still given its unit before either of the others |

RT01's three, each rounded alone, add up to 100 too; RT02's do not. RT09's one group has all of the pool, so it is
`100.0%` and not an exception.

**The rosters.** Every run but PR10's and PR11's begins with these two entries, `seq` 1 and 2, at `publishedAt`
1798790400000 and 1798794000000, or as its row says. Each `slotRoot` is a label and the root of no tree, which nothing a stranger
holds could show (§6.2q).

| Roster | Its rows: edition, series, limit | Document's digest | Entry hash |
|---|---|---|---|
| one, `seq` 1 | `0001` tidal 1,200; `0002` tidal 800; `0003` tidal 500; `0004` tidal 40 | `60634027076912bc8800c45bbb25101f6015d678d22f8ab81fb44501e9a1035b` | `fd6070f758e695a541b8101114d2f179d9826af1fd2861475cf012006465b823` |
| two, `seq` 2 | `0005` tidal 20; `0011` ember 5; `0012` ember 5; `0013` ember 5 | `a30001f385176525c6af1e430fa136a7bea95c3499d324c46cca0d0a1a8ded80` | `6d834c23648b6a92fb3ffbd4f730ffb79b8cb7cdd105786216a9bf68e6bc08f9` |
| PR42's and PR43's third, `seq` 3 at 1798797000000 | `0002` tidal 800, again | `bf282683840ca387ce735ca53b1ac8dc9f06d1f4e2adea42a8953fcc510c7b6b` | `b091e93de57610d0a4e8f22588c6b18e09a3b3d06c7ec19eb22986f69e5e2cb6` |
| PR10's | `0021` reef 749; `0022` reef 1 | `955f862e3659b095ca6d11dc81c7a3a9b8255c3740cd10285bc27ba117b09cde` | `7e36ff02fd479b9326fa469f6842d5d08bc13782ff1c2d6c305dbc72dbf9bdcd` |
| PR11's | `0031` vast 200,000,000; `0032` vast 1 | `c79cfdb9962a482e9a9b4b1d716ba162fe61dfe210ee296948a291f44339aae7` | `6dd43183a13505951e614a89abfc98d0c7541e6cb990356d1a4cd4ae3490041a` |

An edition is named by the second group of its `editionId`, `1a2b3c4d-<edition>-4a00-8000-000000000036`. PR01's
document has `asOf` 1798797600000 and two series: `ember`, named `Ember & Ash`, with one pool of Spark, Flame and
Blaze (4 left and 1 out each: `33.4%`, `33.3%`, `33.3%`); and `tidal`, named `Tidal`, with a pool of Silver (editions
0001 and 0002; 1,990 left, 10 out, `79.4%`) and Gold (0003 and 0005; 515 left, 5 out, `20.6%`) and a pool of Prism
alone (0004; 39 left, 1 out, `null`).

Each row is a directory under `fixtures/spec-1.34/`, laid out as §13.16's, with the document as `pull-rates.json`.
`MANIFEST.json` has every expectation in full.

| Vector | The case | Found | Verdict |
|---|---|---|---|
| **PR01** | Two series over two rosters, one of them with editions in both | nothing: every limit held, every percentage matches | VERIFIED |
| **PR02** | PR01's run and no pull-rates.json | nothing: not given, so not checked | VERIFIED |
| **PR03** | PR01's document without the series ember | ember: not published, a note | VERIFIED |
| **PR04** | A document read one millisecond before the second roster was sealed | tidal: 1 edition sealed since and not listed, availability; ember: not published, a note | INCOMPLETE |
| **PR05** | PR04's document, with asOf the second roster's publishedAt | tidal: 1 edition sealed and not listed; ember: not published, a note | FAILED |
| **PR06** | Every Gold card is out | nothing: every limit held, every percentage matches | VERIFIED |
| **PR07** | Every card of ember is out | ember: limits held, and no percentage to check | VERIFIED |
| **PR08** | Tidal names a group that has no edition yet | nothing: every limit held, every percentage matches | VERIFIED |
| **PR09** | PR01's document with its series, its editions and Silver's pool in another order | nothing: every limit held, every percentage matches | VERIFIED |
| **PR10** | One series whose smallest group is under 1% | nothing: every limit held, every percentage matches | VERIFIED |
| **PR11** | One card among 200,000,001 | nothing: every limit held, every percentage matches | VERIFIED |
| **PR12** | PR01 stating 20.7% for Gold | tidal: Gold states `20.7%`, and §9.9 gives `20.6%` | FAILED |
| **PR13** | PR01 with each of ember's three rounded alone | ember: Spark states `33.3%`, and §9.9 gives `33.4%` | FAILED |
| **PR14** | PR01 stating 100.0% for Prism, alone in its pool | tidal: Prism states `100.0%`, and §9.9 gives `null` | FAILED |
| **PR15** | PR01 stating null for Gold | tidal: Gold states `null`, and §9.9 gives `20.6%` | FAILED |
| **PR16** | PR06 stating 0.0% for Gold | tidal: Gold states `0.0%`, and §9.9 gives `null` | FAILED |
| **PR17** | PR01 counting five more Silver cards out | tidal: Silver counts 2,005 where 2,000 are sealed | FAILED |
| **PR18** | PR01 counting one Prism card fewer | tidal: Prism counts 39 where 40 are sealed | FAILED |
| **PR19** | PR01 without edition 0002 | tidal: 1 edition sealed and not listed | FAILED |
| **PR20a** | PR01 listing edition 0002 under Silver and under Gold | tidal: 1 edition listed more than once | FAILED |
| **PR20b** | PR01 listing edition 0002 twice under Silver | tidal: 1 edition listed more than once | FAILED |
| **PR21** | PR01 listing an edition of no roster | tidal: 1 edition listed and not sealed | FAILED |
| **PR22** | PR01 listing tidal's edition 0005 under ember's Spark | ember: 1 edition listed and not sealed; tidal: 1 edition sealed and not listed | FAILED |
| **PR23** | PR19 stating 20.7% for Gold | tidal: 1 edition sealed and not listed; tidal: Gold states `20.7%`, and §9.9 gives `20.6%` | FAILED |
| **PR24** | PR01 without the second roster's document | limits not compared, percentages match | INCOMPLETE |
| **PR25** | PR01 with a third series that no roster names | reef: no sealed row, availability | INCOMPLETE |
| **PR26** | PR01 over a run that begins at seq 2 | limits not compared, percentages match | INCOMPLETE |
| **PR27** | pullRatesFormatVersion 2, and a member version 1 does not define | a version not implemented: capability | INCOMPLETE |
| **PR28a** | pullRatesFormatVersion the string 1 | malformed: `pullRatesFormatVersion` | FAILED |
| **PR28b** | pullRatesFormatVersion 0 | malformed: `pullRatesFormatVersion` | FAILED |
| **PR28c** | PR03's document without asOf | malformed: `asOf` | FAILED |
| **PR28d** | series an empty array | malformed: `series` | FAILED |
| **PR28e** | a group with a sixth member, sold | malformed: `sold` | FAILED |
| **PR28f** | Silver with left -1 | malformed: `left` | FAILED |
| **PR28g** | Silver with left 1990.5 | malformed: `left` | FAILED |
| **PR28h** | Silver's name with a line break and more after it | malformed: `name` | FAILED |
| **PR28i** | Silver's name 41 characters long | malformed: `name` | FAILED |
| **PR28j** | Gold's name with a Cyrillic o, U+043E | malformed: `name` | FAILED |
| **PR28k** | Prism's pool names its group Gold | malformed: `name` | FAILED |
| **PR28l** | the series tidal twice | malformed: `seriesSlug` | FAILED |
| **PR28m** | ember named Tidal too | malformed: `name` | FAILED |
| **PR28n** | a pool whose groups is an empty array | malformed: `groups` | FAILED |
| **PR28o** | Gold with rate the number 20 | malformed: `rate` | FAILED |
| **PR28p** | Gold with an editionId in upper case | malformed: `editions` | FAILED |
| **PR28q** | a file that is no JSON | malformed | FAILED |
| **PR29** | PR01's document, with asOf one millisecond before the second roster was sealed | nothing: every limit held, every percentage matches | VERIFIED |
| **PR30** | PR01's document over a run that ends at the first roster | tidal: 1 edition listed and not sealed; ember: no row, availability | FAILED |
| **PR31** | PR01 without edition 0002 or its cards, every percentage right, and asOf one millisecond before the first roster | tidal: 1 edition sealed and not listed | FAILED |
| **PR32** | PR31's document with asOf 2^53-1 | tidal: 1 edition sealed and not listed | FAILED |
| **PR33** | PR31 listing nothing of the second roster | tidal: 1 edition sealed and not listed, and 1 sealed since and not listed, availability; ember: not published, a note | FAILED |
| **PR34** | PR33's document with asOf the first roster's publishedAt | tidal: 1 edition sealed and not listed, and 1 sealed since and not listed, availability; ember: not published, a note | FAILED |
| **PR35** | PR04's Tidal beside Ember, with asOf 0 | tidal: 1 edition sealed and not listed | FAILED |
| **PR36** | PR04's document with asOf 0 | tidal: 1 edition sealed since and not listed, availability; ember: not published, a note | INCOMPLETE |
| **PR37** | Tidal with one group and no edition, and asOf 0 | tidal: 5 editions sealed since and not listed, availability, and no percentage to check; ember: not published, a note | INCOMPLETE |
| **PR38** | PR03's document with asOf 0 | tidal: every limit held, every percentage matches; ember: not published, a note | VERIFIED |
| **PR39** | PR29's document listing edition 0005 twice | tidal: 1 edition listed more than once | FAILED |
| **PR40** | PR04's document counting five more Silver cards out | tidal: Silver counts 2,005 where 2,000 are sealed, and 1 edition sealed since and not listed, availability; ember: not published, a note | FAILED |
| **PR41** | PR30 with asOf 0 | tidal: 1 edition listed and not sealed; ember: no row, availability | FAILED |
| **PR42** | PR01's document over a run with a third roster, which names edition 0002 again | tidal: limits not compared, percentages match; the rosters' own finding (§6.2t's rule 2) | FAILED |
| **PR43** | PR42 with asOf one millisecond before the third roster | tidal: limits not compared, percentages match; the rosters' own finding (§6.2t's rule 2) | FAILED |

**What these catch.** A verifier with a list of tier names fails PR01. One that rounds each group alone fails PR01 and
passes PR13. One that calls an unpublished document a pass, or a failure, gets PR02 and PR03 wrong. One that ignores
`asOf` accuses PR04, and one that takes it on trust passes it. One that will not look past `asOf` at all accuses PR29,
whose run holds the very roster. **PR31 to PR41 are the ways a false date could hide something.** One that believes
`asOf` misses PR31, PR33 and PR35. One that dates each series by itself misses PR35. One that says a series lists every
edition because every edition it lists is sealed passes PR36, and PR37, which lists none. One that stops at an edition
sealed since misses PR39's and PR40's findings. PR38 is a note and no more: a publisher may leave a series out, and a
verifier says that it did. **PR30 is
what a publisher that does not wait brings on itself** (§9.9): the same files are what an old copy of the walk's first
page would give, and a verifier cannot tell the two apart. One that reads `rate` `null` as zero passes PR16, or fails
PR06. One that checks only the percentages passes PR17. One that compares sums before editions reports PR19 twice. One
that calls an edition unsealed when a roster's document is missing accuses PR24, and one that does it for a fragment
accuses PR26. One that prints a name as it came lets PR28h write its own verdict.

### 13.37 The close that states no count (1.37)

**Where they come from.** Every value below was built from this document's prose alone, §6.2y's digest, §6.2l's
identifiers, §6.2h's document and §6.3's preimage, by a script using only `hashlib`, `struct` and `json`, which read
neither this repository's verifier nor the publisher's code. It first rebuilt §13.19's sealed digest and the entry
hashes of its P01. Every expectation was written from §6.2f, §6.2h, §6.2y, §9.7 and §12 before any verifier could read
version 2. **There is no publisher witness** (§12).

**The digests (§6.2y),** over the sealed identifiers of the first three entry ids of §13.19's table, in the order of their
bytes. Nonce A is the 32 bytes `30` to `4f`, and nonce B the 32 bytes `b0` to `cf`. They are for these vectors and for no
real close.

| Vector | `drawOpenSeq` | Nonce | The set | Bytes hashed | `sealedEntrySetHash` |
|---|---|---|---|---|---|
| SE-three | 2 | A | the three | 279 | `sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe` |
| SE-three-B | 2 | B | the three | 279 | `sha256:4edb62d2093deb00a1d41d0b313889cf3109aeace9fe68f70202ffb421ed3b01` |
| SE-three-open-1 | 1 | A | the three | 279 | `sha256:f209c6359878815c5000824d1af62b4bc6aec0153d10c218904e200cd7b514ed` |
| SE-none | 2 | A | none | 75 | `sha256:689ecde8f8cca3b9ce44be11cdb2912d9ef019122c699538254608f6b11d556c` |
| SE-none-B | 2 | B | none | 75 | `sha256:7e58897a717151fdcb8810d219f12f61da158db66ace662b35693500ba32210c` |

SE-none's preimage, all 75 bytes:

```
73636f7263683a7365616c65642d656e7472792d7365743a7631               "scorch:sealed-entry-set:v1"
03                                                                 u8(entryType): draw_digital_close
0000000000000002                                                   u64(drawOpenSeq)
303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f   closeNonce: nonce A, raw
0000000000000000                                                   u64(n)
```

Two mistakes, over SE-three's inputs: the nonce hashed as 64 characters of hex gives
`bc31afd96d1195dc7552992ef4069291675ef4eec8a47d0bd35d9acf9ba611b7`, and the identifiers in descending order give
`a2101eb5d6bf1533830bb982af347d73366f2e54fd1e9fec488d92f5cc71cdfd`. Neither is a §6.2y digest.

**SC01's document,** 150 bytes, whose SHA-256 is `017e45e5557dc2a995070e6ef435138b665a123f112c5d93e43f742074de4d21`:

```
{"commitment":"draw_digital_close","documentVersion":2,"sealedEntrySetHash":"sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe"}
```

**SC01's run** is §13.19's P01 with this document at `seq` 3. Entries 1 and 2, the other two documents and the
snapshot's two pages are P01's byte for byte, and every other member of entries 3 and 4 is P01's too. **SC02's** is §13.19's
P02 in the same way, with SE-none-B's digest. Each row is a directory under `fixtures/spec-1.37/`, laid out as §13.16's. Where
a row changes a document, its slot and both entry hashes are rebuilt, so that the document is the only defect, unless
the row says otherwise.

| Vector | `seq` 3's `merkleRoot` | `seq` 3's `entryHash` | `seq` 4's `entryHash` |
|---|---|---|---|
| SC01 | `017e45e5557dc2a995070e6ef435138b665a123f112c5d93e43f742074de4d21` | `e0c0fadca7010d5e7ff76096d45782ce7d454fa3cd994334d8a8003b2594a2e7` | `420de24c1aec863c749280358643840b02979222d8026af591e56610305e73c0` |
| SC02 | `e51acc74c69b4c374621489cf03efc84f3d925c85fc3c4e603c899d05c81ef7a` | `45a9560ca0b00816cb09fbc898198e2464485694bead7552d1dec7ca88bed7af` | `6d1de59364de568983e30e3b23872d569efe193aeb05c14af5ca2e47b6418ee8` |
| SC05 | `0e6150f02c08dfe5f9733fea314d444d23b958d56d0d0dfca91706f2424205f0` | `83de32e400f2d3b858cfb3144dc4a5463317458be71c19de8608475e6b66214b` | `7f046f23c676c1d934c2b52d6327ea7f0a8fbbf3e7d5e273953298e79ae60121` |
| SC06 | `8c36ef48619d0869e64b7e52d36f8b9c7a839a9e4036cd1749e8ac480ea95da9` | `304e0348ef14bf141a6efa6c8c50f3c21677088aff7adcd256b5e6aefd87d46b` | `16adc8d9861422c75f9c03dd4cbf6ac354375b012aa882cf6b7c6b06333649e3` |
| SC07 | `c48092b786f38d2386d659252fe68d2a6f2bd9dcde805e3d97357ad06e39f2e2` | `56260a07ec3dc0c16b2a1097b4ba55bfacb1d3d20977d41f70f65312b98f3a23` | `fb99cd4debc76c3587e1791466415a3036c1a77e12792706a736ccfc7c29d3b9` |
| SC08 | `a7db8d7a55c0add1fe917f87a10cd87096fff5abccb85bc2e97b7f5c26d45d5e` | `31d0cad9768732dac6fa18afbc50f6bf639859a73e7040a49691327e92e9db61` | `d91210bb474d0586f1af2057bbdf57c4f01682dd24068bf59f6e78c75824a130` |
| SC09 | `318340440a8d5d399acf96f2ff729342da80eff5a64c99e51c5b0ac54123abc4` | `d73bf9e1722b25f9e7142f46c79f9c6f7ac806362d4f318ba5f7754f08969762` | `ab1189ac9572fdf7b1a7f16814a905219d5862aefdaddbd321a0a77bb29ea1c1` |
| SC10 | `3504490164bf579feaa25b99dc7eb74871bfa06c96482fa1884aa8f0a1b51270` | `5f2a0be604ecec5c3a833f46bb5ec631937aaa40aa4201ec5412fa0a2b26b8d6` | `6be038703ff33ed1ae73f8340f38ef3a046ec96d89d48480c64620e16f4bc5d7` |

"Commitment" and "Entry set" name only the outcomes that are not **bound** and not, for the snapshot, **recomputed**.
No run has a chain problem.

| Vector | The case | Commitment | Entry set | Verdict |
|---|---|---|---|---|
| **SC01** | an honest close at version 2, three entries; the snapshot's set offered whole | all bound; the close's count reported as not shown | 3 sealed, no finding | VERIFIED |
| **SC02** | an honest close at version 2 with no entries, and a snapshot of the one mail-in entry | as SC01's, and nothing says that the close was empty | 3 sealed, no finding | VERIFIED |
| **SC03** | SC01 without the close's document | 3 unavailable: availability | 3 sealed | INCOMPLETE |
| **SC04** | SC01, the document offered for 3 stating SE-three-B's digest, its slot and every entry unchanged | 3 failed at the digest; nothing in it read | 3 sealed | FAILED |
| **SC05** | a version-2 document that also states `entryCount` 3 | 3 malformed: a member version 2 does not have | 3 sealed | FAILED |
| **SC06** | a version-2 document with §13.19's `entrySetHash` in place of its own member | 3 malformed | 3 sealed | FAILED |
| **SC07** | SC01's digest in upper-case hex, after a lower-case `sha256:` | 3 malformed | 3 sealed | FAILED |
| **SC08** | SC01's members under `documentVersion` 1 | 3 malformed: version 1 has other members | 3 sealed | FAILED |
| **SC09** | SC01's members under `documentVersion` 3 | 3 unsupported: capability | 3 sealed | INCOMPLETE |
| **SC10** | SC01's members with `documentVersion` first | 3 malformed: not the SCJ bytes of what it says | 3 sealed | FAILED |
| **SC11** | SC01, and §13.19's P09 page offered for the close | all bound | 3 failed: the pages state a count and a digest the document does not | FAILED |
| **SC12** | SC01's close, then a snapshot whose document is at `documentVersion` 2 | 4 unsupported: capability | 3 sealed; 4 offered and not compared, C11's finding being the one that counts | INCOMPLETE |

SC12's snapshot document has 167 bytes, and is, with its SHA-256 and the hash of the entry at `seq` 4:

```
{"commitment":"draw_snapshot","documentVersion":2,"drandRound":33477412,"sealedEntrySetHash":"sha256:ebe1b1047f7fdf19cf06c3354e34dce72c5ffd6f89f63e5562e9e236d7e72cfe"}

SHA-256   -> 49a2394ad06be551db4a122af347b1822350c6333330f2b86182446c787f2eb1
entryHash -> 582091823a1d115cf1ab97e69ae7a2e66b1346e89d90d41d6c2e9c84a038fd54
```

**What these catch.** A 1.34 verifier reads SC01 and SC02 as INCOMPLETE. One that asks the empty-set rule of a version-2 close
has no count to ask it with, and one that invents `0` for the missing member refuses SC01. One that keeps version 1's
member list refuses SC01 or passes SC05 and SC06, and one that lets either version's members stand under the other passes
SC08. One that implements "version 2" for every draw document passes SC12, whose snapshot states no count. One that reports a
close's set as recomputed because its pages agree with each other passes SC11. **One that says "no entries" of SC02, or "0", has
told the reader what this version exists to keep back,** and something the publisher alone can know.
**No verdict of §13.1 to §13.36 changes, and no byte of any earlier vector.**
