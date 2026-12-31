"""An independent verifier for drand Quicknet beacons. Standard library only.

Given a round number and a signature — and, optionally, a randomness value
someone claims for that round — this package decides whether the signature is
drand Quicknet's for that round and derives the round's randomness from it. It
is transport-free: it fetches nothing, and it trusts nothing it is handed
beyond the bytes being checked.

**Independent of Scorch's own code by construction.** Nothing here imports,
copies or calls Scorch code, and no value here came from Scorch: the chain
parameters were measured from drand's public repositories and are bound to the
chain hash at import; the cryptography is implemented from the public
standards, module by module, and checked against those standards' own test
vectors. (Scorch's website delegates the same check to a JavaScript library, so there was no
implementation of its own to copy even by accident.) ``README.md`` beside this file states the
boundary and the sources.

Module map, each named for what it implements:

    fields         GF(p), GF(p^2), GF(p^6), GF(p^12)   pairing-friendly-curves draft
    curve          G1 on E, G2 on E', subgroup checks   pairing-friendly-curves draft
    taxonomy       VERIFIED / MALFORMED / UNSUPPORTED / INTEGRITY_FAILURE
    encoding       compressed point (de)serialization   pairing-friendly-curves draft
    hash_to_curve  BLS12381G1_XMD:SHA-256_SSWU_RO_       RFC 9380
    pairing        the optimal ate pairing              pairing-friendly-curves draft
    bls            KeyValidate, CoreVerify (min-sig)    BLS signature draft
    beacon         Quicknet's parameters and the engine drand's public sources

The dependency order is the order above, and nothing imports upward.

**Not part of this package**:
pack reconstruction, fetching from drand or from Scorch, any user interface,
and the transparency log's format 4. The transparency-log verifier is the
separate package ``verifier``, written from ``SPEC.md``. **This package imports
nothing of it.** Since ``SPEC.md`` 1.24 the dependency runs one way: ``verifier``
calls :func:`verify_beacon_record` to check the one beacon a draw's ranking is
computed with (its §10.5), and derives that round's randomness from the result.
Until then the two shared nothing.
"""

from .beacon import (
    KNOWN_CHAINS,
    QUICKNET,
    QUICKNET_CHAIN_HASH,
    SCHEME_ID,
    BeaconVerification,
    ChainInfo,
    Step,
    derive_randomness,
    round_message,
    round_time,
    verify_beacon,
    verify_beacon_on_chain,
    verify_beacon_record,
)
from .bls import DST_G1_NUL
from .taxonomy import REASON_OUTCOME, Outcome, QuicknetInputError, Reason

__all__ = [
    "BeaconVerification",
    "ChainInfo",
    "DST_G1_NUL",
    "KNOWN_CHAINS",
    "Outcome",
    "QUICKNET",
    "QUICKNET_CHAIN_HASH",
    "QuicknetInputError",
    "REASON_OUTCOME",
    "Reason",
    "SCHEME_ID",
    "Step",
    "derive_randomness",
    "round_message",
    "round_time",
    "verify_beacon",
    "verify_beacon_on_chain",
    "verify_beacon_record",
]
