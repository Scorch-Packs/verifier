"""drand Quicknet: what a round's beacon is, and the engine that checks one.

**The chain.** Quicknet is the drand chain with hash
``52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971``, scheme
``bls-unchained-g1-rfc9380``: a round every 3 seconds from genesis 1692803367,
each round's beacon a BLS signature by the League of Entropy's threshold group
key. The parameters below were measured from drand's own public repositories,
not from Scorch (see ``fixtures/quicknet/README.md`` for every source):

* chain info: drand/drand ``common/chain/info_test.go`` and drand/drand-client
  ``lib/defaults.ts`` — identical;
* the chain hash: SHA-256 over the chain info, by drand/drand
  ``common/chain/info.go`` ``Info.Hash`` — RECOMPUTED here at import, so the
  group key this module trusts is bound to the chain hash a reader is shown,
  and a substituted key cannot load;
* the scheme: drand/drand ``crypto/schemes.go`` ``NewPedersenBLSUnchainedG1``:
  signatures on G1 under DST ``BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_``,
  key on G2, message ``SHA-256(uint64be(round))`` ("unchained": no previous
  signature);
* randomness: drand/drand ``crypto/schemes.go`` ``RandomnessFromSignature``:
  ``SHA-256(signature)``, over the 48 compressed bytes;
* round time: drand/drand ``common/time.go`` ``TimeOfRound``: round 1 at
  genesis, round n at genesis + (n - 1) * period. Round 0 has no beacon.

**What VERIFIED establishes.** That the 48-byte signature is the valid BLS
signature on this round's message under Quicknet's group key, so that its
SHA-256 is Quicknet's randomness for the round. BLS signatures are unique (one
key, one message, one signature) and the encoding has one accepted form per
point (``encoding.py``), so for each round exactly one randomness value can
ever verify. The randomness this engine reports is the one it DERIVED; a
supplied value is only ever compared with it, never passed through.

**What it does not establish.** When the round was produced (only when it was
scheduled); that Scorch committed to the round before it existed (the binding
of a round to a pack is a later package's subject); or anything that rests on
drand's own trust model — a threshold of the network's operators colluding
could sign any round early. Those are limits to state, not checks to fake.

**Order of judgement**, which the taxonomy depends on (``taxonomy.py``):

1. the chain identity is read and gated — an unknown chain or scheme is
   UNSUPPORTED before anything scheme-specific is parsed, because another
   scheme's beacons are another shape and would be wrongly called malformed;
2. the beacon's members are parsed to their canonical forms — MALFORMED;
3. the signature is decoded to a G1 element — MALFORMED with the point reason;
4. the pairing equation — INTEGRITY_FAILURE if it fails;
5. the supplied randomness, if any, against SHA-256(signature) —
   INTEGRITY_FAILURE if it differs.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .bls import DST_G1_NUL, key_validate, pairing_check, signature_to_point
from .curve import G2Point
from .encoding import G1_COMPRESSED_BYTES
from .taxonomy import REASON_OUTCOME, Outcome, QuicknetInputError, Reason, quoted

SCHEME_ID = "bls-unchained-g1-rfc9380"
ROUND_MAX = 2**64 - 1
RANDOMNESS_BYTES = 32
CHAIN_HASH_BYTES = 32


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainInfo:
    """A drand chain's public parameters, as drand's ``/info`` endpoint publishes them."""

    public_key: bytes
    period: int
    genesis_time: int
    genesis_seed: bytes
    beacon_id: str
    scheme: str

    def __post_init__(self) -> None:
        """Types and ranges the chain hash's fixed-width encoding needs.

        A ChainInfo is built by code, never parsed from a beacon, so a wrong
        type here is a programming error and raises rather than becoming a
        verdict.
        """
        for name, kind in (("public_key", bytes), ("genesis_seed", bytes), ("beacon_id", str), ("scheme", str)):
            if not isinstance(getattr(self, name), kind):
                raise TypeError("ChainInfo.%s must be %s" % (name, kind.__name__))
        for name, low, high in (("period", 1, 2**32 - 1), ("genesis_time", -(2**63), 2**63 - 1)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise TypeError("ChainInfo.%s must be an integer in [%d, %d]" % (name, low, high))

    def chain_hash(self) -> bytes:
        """drand ``Info.Hash``: SHA-256 of

            uint32be(period seconds) || int64be(genesis_time) || public_key
            || genesis_seed || beacon_id (omitted when it is "default" or empty)

        The beacon ID is appended "to keep backward compatibility" only for
        non-default chains (drand ``common/beacon.go`` ``IsDefaultBeaconID``:
        "default" or empty) — Quicknet's is "quicknet", so it is included.
        """
        h = hashlib.sha256()
        h.update(struct.pack(">I", self.period))
        h.update(struct.pack(">q", self.genesis_time))
        h.update(self.public_key)
        h.update(self.genesis_seed)
        if self.beacon_id not in ("", "default"):
            h.update(self.beacon_id.encode("utf-8"))
        return h.digest()


QUICKNET = ChainInfo(
    public_key=bytes.fromhex(
        "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
        "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
        "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
    ),
    period=3,
    genesis_time=1692803367,
    genesis_seed=bytes.fromhex("f477d5c89f21a17c863a7f937c6a6d15859414d2be09cd448d4279af331c5d3e"),
    beacon_id="quicknet",
    scheme=SCHEME_ID,
)

#: The identity a Scorch artifact names. Pinned separately from the parameters
#: above, and the two are checked against each other at import.
QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"

if QUICKNET.chain_hash().hex() != QUICKNET_CHAIN_HASH:
    raise RuntimeError("the Quicknet parameters do not hash to the Quicknet chain hash")

#: The chains :func:`verify_beacon` will check. One, deliberately.
KNOWN_CHAINS: Dict[str, ChainInfo] = {QUICKNET_CHAIN_HASH: QUICKNET}


def round_message(round_number: int) -> bytes:
    """The signed message for an unchained round: SHA-256(uint64be(round))."""
    return hashlib.sha256(struct.pack(">Q", round_number)).digest()


def round_time(chain: ChainInfo, round_number: int) -> int:
    """The Unix time a round is SCHEDULED for. Round 1 is at genesis."""
    return chain.genesis_time + (round_number - 1) * chain.period


def derive_randomness(signature: bytes) -> bytes:
    """drand's randomness: SHA-256 of the signature's 48 compressed bytes."""
    return hashlib.sha256(signature).digest()


@lru_cache(maxsize=8)
def _validated_group_key(public_key: bytes) -> G2Point:
    """KeyValidate, once per key: the draft explicitly permits caching it."""
    return key_validate(public_key, "group public key")


# ---------------------------------------------------------------------------
# The result
# ---------------------------------------------------------------------------


class Step(str, Enum):
    """What the engine established, in the order it establishes it."""

    CHAIN = "chain"
    GROUP_KEY = "group-key"
    ROUND = "round"
    SIGNATURE_TEXT = "signature-text"
    RANDOMNESS_TEXT = "randomness-text"
    SIGNATURE_POINT = "signature-point"
    PAIRING = "pairing"
    RANDOMNESS = "randomness"


@dataclass(frozen=True)
class BeaconVerification:
    """The engine's answer. Transport-free and JSON-ready via :meth:`as_dict`.

    ``randomness`` is drand's randomness for the round, derived by this engine
    from a signature that passed the pairing check. It is present exactly when
    the signature verified: on VERIFIED, and on a ``randomness-mismatch``
    failure, where it is the value the supplied one should have been. It is
    None in every other case — including a well-formed signature that failed
    the pairing, whose SHA-256 is nobody's randomness. ``claimed_randomness``
    echoes a supplied value, which is never trusted for anything but the
    comparison.
    """

    outcome: Outcome
    reason: Optional[Reason]
    field: Optional[str]
    detail: str
    chain_hash: Optional[str]
    scheme: Optional[str]
    round: Optional[int]
    round_time: Optional[int]
    signature: Optional[str]
    randomness: Optional[str]
    claimed_randomness: Optional[str]
    established: Tuple[Step, ...]

    @property
    def verified(self) -> bool:
        return self.outcome is Outcome.VERIFIED

    def as_dict(self) -> Dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "reason": self.reason.value if self.reason else None,
            "field": self.field,
            "detail": self.detail,
            "chainHash": self.chain_hash,
            "scheme": self.scheme,
            "round": self.round,
            "roundTime": self.round_time,
            "signature": self.signature,
            "randomness": self.randomness,
            "claimedRandomness": self.claimed_randomness,
            "established": [s.value for s in self.established],
        }


class _Progress:
    """Accumulates what has been established, so a failure reports how far it got."""

    def __init__(self) -> None:
        self.values: Dict[str, Any] = {
            "chain_hash": None,
            "scheme": None,
            "round": None,
            "round_time": None,
            "signature": None,
            "randomness": None,
            "claimed_randomness": None,
        }
        self.steps: List[Step] = []

    def done(self, step: Step, **values: Any) -> None:
        self.steps.append(step)
        self.values.update(values)

    def result(self, reason: Optional[Reason], field: Optional[str], detail: str) -> BeaconVerification:
        outcome = Outcome.VERIFIED if reason is None else REASON_OUTCOME[reason]
        return BeaconVerification(
            outcome=outcome, reason=reason, field=field, detail=detail,
            established=tuple(self.steps), **self.values,
        )

    def failure(self, error: QuicknetInputError) -> BeaconVerification:
        return self.result(error.reason, error.field, error.message)


# ---------------------------------------------------------------------------
# Canonical text forms
# ---------------------------------------------------------------------------

_LOWER_HEX = re.compile(r"[0-9a-f]*")


def parse_hex(value: Any, field: str, byte_length: int) -> bytes:
    """Lowercase hex, no prefix, exactly ``byte_length`` bytes.

    Uppercase is refused rather than normalised, as everywhere in this
    repository (``SPEC.md`` §0, ``verifier/hashes.py``): one value, one text.
    """
    if not isinstance(value, str):
        raise QuicknetInputError(
            Reason.NOT_A_STRING, field, "%s must be a string, got %s" % (field, type(value).__name__)
        )
    if not _LOWER_HEX.fullmatch(value):
        if _LOWER_HEX.fullmatch(value.lower()):
            message = "%s is uppercase hex, which is refused rather than normalised" % field
        else:
            message = "%s is not lowercase hex" % field
        raise QuicknetInputError(Reason.NOT_LOWERCASE_HEX, field, message)
    if len(value) != 2 * byte_length:
        raise QuicknetInputError(
            Reason.WRONG_LENGTH,
            field,
            "%s must be %d hex characters (%d bytes), got %d"
            % (field, 2 * byte_length, byte_length, len(value)),
        )
    return bytes.fromhex(value)


def parse_round(value: Any, field: str = "round") -> int:
    """An integer in [1, 2^64 - 1]. Not a bool, not a float, not a string.

    drand rounds are uint64 and start at 1; round 0 is the genesis and has no
    beacon. A float such as 1.0 is refused even when integral: the canonical
    form of a round is a JSON integer, and a verifier that accepts two spellings
    of one round has two inputs to keep consistent instead of one.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise QuicknetInputError(
            Reason.NOT_AN_INTEGER, field, "%s must be an integer, got %s" % (field, type(value).__name__)
        )
    if not 1 <= value <= ROUND_MAX:
        # Never format an unbounded integer: CPython refuses int -> str past
        # 4300 digits, and a refusal message must not itself raise.
        shown = "%d" % value if abs(value).bit_length() <= 64 else "an integer of %d bits" % abs(value).bit_length()
        raise QuicknetInputError(
            Reason.OUT_OF_RANGE, field, "%s must be between 1 and 2^64 - 1, got %s" % (field, shown)
        )
    return value


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------


def _gate_chain(progress: _Progress, chain: ChainInfo) -> G2Point:
    """Step 1's last part, for every entry point: the scheme, then the group key.

    The key is validated here rather than beside the signature because a bad
    key is a fault in the chain's parameters, and is named before any beacon
    is judged against them. For Quicknet it cannot fail (the tests prove the
    pinned key valid); for :func:`verify_beacon_on_chain` it can.
    """
    if chain.scheme != SCHEME_ID:
        raise QuicknetInputError(
            Reason.UNSUPPORTED_SCHEME,
            "scheme",
            "scheme %s is not implemented; this engine verifies %s only" % (quoted(chain.scheme), SCHEME_ID),
        )
    progress.done(Step.CHAIN, chain_hash=chain.chain_hash().hex(), scheme=chain.scheme)
    group_key = _validated_group_key(chain.public_key)
    progress.done(Step.GROUP_KEY)
    return group_key


def _verify(
    progress: _Progress,
    chain: ChainInfo,
    group_key: G2Point,
    round_value: Any,
    signature_value: Any,
    randomness_value: Any,
) -> BeaconVerification:
    """Steps 2-5 of the module docstring, for a chain already gated by step 1."""
    try:
        round_number = parse_round(round_value)
        progress.done(Step.ROUND, round=round_number, round_time=round_time(chain, round_number))

        signature = parse_hex(signature_value, "signature", G1_COMPRESSED_BYTES)
        progress.done(Step.SIGNATURE_TEXT, signature=signature_value)

        claimed: Optional[bytes] = None
        if randomness_value is not None:
            claimed = parse_hex(randomness_value, "randomness", RANDOMNESS_BYTES)
            progress.done(Step.RANDOMNESS_TEXT, claimed_randomness=randomness_value)

        point = signature_to_point(signature, "signature")
        progress.done(Step.SIGNATURE_POINT)
    except QuicknetInputError as error:
        return progress.failure(error)

    if not pairing_check(group_key, round_message(round_number), point, DST_G1_NUL):
        return progress.result(
            Reason.SIGNATURE_DOES_NOT_VERIFY,
            "signature",
            "the signature is a valid G1 element but is not the chain's signature on round %d"
            % round_number,
        )
    randomness = derive_randomness(signature)
    progress.done(Step.PAIRING, randomness=randomness.hex())

    if claimed is not None and claimed != randomness:
        return progress.result(
            Reason.RANDOMNESS_MISMATCH,
            "randomness",
            "the signature verifies, but the supplied randomness is not SHA-256 of it; "
            "the round's randomness is %s" % randomness.hex(),
        )
    progress.done(Step.RANDOMNESS)
    return progress.result(
        None,
        None,
        "round %d verifies under the %s group key; randomness derived from the signature"
        % (round_number, chain.beacon_id or "chain"),
    )


def _resolve_chain(progress: _Progress, chain_hash: Any, scheme: Any) -> Tuple[ChainInfo, G2Point]:
    """Step 1 for the pinned-chain entry points. Raises with a reason."""
    if chain_hash is None:
        chain = QUICKNET
    else:
        parse_hex(chain_hash, "chain hash", CHAIN_HASH_BYTES)
        if chain_hash not in KNOWN_CHAINS:
            raise QuicknetInputError(
                Reason.UNSUPPORTED_CHAIN,
                "chain hash",
                "chain %s is not a chain this engine verifies (it verifies Quicknet, %s); "
                "nothing about this beacon's integrity follows" % (chain_hash, QUICKNET_CHAIN_HASH),
            )
        chain = KNOWN_CHAINS[chain_hash]
    if scheme is not None:
        if not isinstance(scheme, str):
            raise QuicknetInputError(
                Reason.NOT_A_STRING, "scheme", "scheme must be a string, got %s" % type(scheme).__name__
            )
        if scheme != chain.scheme:
            raise QuicknetInputError(
                Reason.UNSUPPORTED_SCHEME,
                "scheme",
                "scheme %s is not implemented; this engine verifies %s only" % (quoted(scheme), SCHEME_ID),
            )
    return chain, _gate_chain(progress, chain)


def verify_beacon(
    round_number: Any,
    signature: Any,
    randomness: Any = None,
    *,
    chain_hash: Any = None,
    scheme: Any = None,
) -> BeaconVerification:
    """Verify one Quicknet beacon given in its published form.

    ``round_number`` an integer; ``signature`` 96 lowercase hex characters;
    ``randomness`` (optional) 64 lowercase hex characters. ``chain_hash`` and
    ``scheme``, when given, must name Quicknet and its scheme — anything else is
    UNSUPPORTED. Never raises for bad input; every input yields a result.
    """
    progress = _Progress()
    try:
        chain, group_key = _resolve_chain(progress, chain_hash, scheme)
    except QuicknetInputError as error:
        return progress.failure(error)
    return _verify(progress, chain, group_key, round_number, signature, randomness)


#: The members of a beacon record: drand's v1 JSON (v2 omits ``randomness``).
_RECORD_REQUIRED = ("round", "signature")
_RECORD_OPTIONAL = ("randomness",)
#: How many undefined members a refusal names before it counts the rest.
_NAMED_MEMBERS = 3


def verify_beacon_record(record: Any, *, chain_hash: Any = None, scheme: Any = None) -> BeaconVerification:
    """Verify a beacon given as a parsed JSON object, e.g. drand's own API response.

    Members: ``round``, ``signature`` and optionally ``randomness``. Any other
    member is refused by name — in particular ``previous_signature``, which a
    chained scheme carries and an unchained Quicknet beacon never does.
    """
    progress = _Progress()
    try:
        chain, group_key = _resolve_chain(progress, chain_hash, scheme)
        if not isinstance(record, Mapping):
            raise QuicknetInputError(
                Reason.NOT_AN_OBJECT, "beacon", "a beacon record must be an object, got %s" % type(record).__name__
            )
        unknown = sorted(str(k) for k in record if k not in _RECORD_REQUIRED + _RECORD_OPTIONAL)
        if unknown:
            first = unknown[0]
            raise QuicknetInputError(
                Reason.UNKNOWN_MEMBER,
                # The result's `field` is the member's name, and a name nobody
                # defined is whatever the record's author wrote: as it
                # is when it is short and plain, and quoted when it is not.
                first if quoted(first) == "'%s'" % first else quoted(first),
                "beacon record has member(s) this scheme does not define: %s%s"
                % (
                    ", ".join(quoted(name) for name in unknown[:_NAMED_MEMBERS]),
                    "" if len(unknown) <= _NAMED_MEMBERS
                    else " and %d more" % (len(unknown) - _NAMED_MEMBERS),
                ),
            )
        for name in _RECORD_REQUIRED:
            if name not in record:
                raise QuicknetInputError(Reason.MISSING_MEMBER, name, "beacon record has no %s" % name)
    except QuicknetInputError as error:
        return progress.failure(error)
    return _verify(progress, chain, group_key, record["round"], record["signature"], record.get("randomness"))


def verify_beacon_on_chain(
    chain: ChainInfo, round_number: Any, signature: Any, randomness: Any = None
) -> BeaconVerification:
    """The same engine against chain parameters the CALLER has established.

    For chains other than Quicknet that use the same scheme — drand's test
    networks, in this repository's tests. **Never call this with parameters
    supplied by the party whose randomness is being checked:** a beacon
    verifies under whatever key it is checked against, and the whole value of
    this engine is that the key is pinned and bound to Quicknet's chain hash.
    """
    progress = _Progress()
    try:
        group_key = _gate_chain(progress, chain)
    except QuicknetInputError as error:
        return progress.failure(error)
    return _verify(progress, chain, group_key, round_number, signature, randomness)
