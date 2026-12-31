"""The four answers this engine gives, and the reasons behind the three that are not "yes".

    VERIFIED           The signature is the unique valid BLS signature on this
                       round under the chain's group key, and the randomness is
                       SHA-256 of it (and equals any value that was supplied).
    MALFORMED          The input is not a well-formed instance of what this
                       scheme publishes: a wrong type, a non-canonical hex
                       string, a byte string that is not the encoding of a
                       group element. Nothing cryptographic was tested.
    UNSUPPORTED        This build cannot check the input — another chain,
                       another scheme. Says NOTHING about whether it is intact.
    INTEGRITY_FAILURE  Well-formed and checkable, and the cryptography does not
                       hold: the pairing equation fails, or the supplied
                       randomness is not SHA-256 of the signature.

These are four different claims and none is ever rendered as another. The
house verifier names the worst version of that mistake — reporting "I cannot
read this" as "this record is inconsistent" — as the most damaging thing a
verifier can do (``SPEC.md`` §0.3), and the same holds here in both directions:

* A point that is not on the curve is MALFORMED with its own reason, never an
  integrity failure and never "wrong randomness". It was never a candidate
  signature, so no claim about drand's output can rest on it.
* A beacon from a chain this build does not know is UNSUPPORTED, and is not
  parsed far enough to be called malformed: another scheme's signatures are a
  different length, and judging them by this one's rules would report an
  honest record as broken.

Each :class:`Reason` belongs to exactly one :class:`Outcome`
(:data:`REASON_OUTCOME`). The tests assert that the mapping is total and that
no reason is shared, so a new reason cannot be added without being placed.
"""

from __future__ import annotations

from enum import Enum
from typing import Dict


class Outcome(str, Enum):
    VERIFIED = "verified"
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    INTEGRITY_FAILURE = "integrity-failure"


class Reason(str, Enum):
    # -- MALFORMED: the shape of the input --------------------------------
    NOT_AN_OBJECT = "not-an-object"
    MISSING_MEMBER = "missing-member"
    UNKNOWN_MEMBER = "unknown-member"
    NOT_AN_INTEGER = "not-an-integer"
    OUT_OF_RANGE = "out-of-range"
    NOT_A_STRING = "not-a-string"
    NOT_LOWERCASE_HEX = "not-lowercase-hex"
    WRONG_LENGTH = "wrong-length"
    # -- MALFORMED: bytes that do not encode an acceptable group element ---
    #: The three metadata bits are one of the combinations the encoding forbids
    #: (0x20, 0x60, 0xE0 after masking).
    POINT_FLAGS_INVALID = "point-flags-invalid"
    #: C_bit is 0. drand publishes compressed points only, and so does this
    #: engine accept only them.
    POINT_NOT_COMPRESSED = "point-not-compressed"
    #: I_bit is 1 but the remaining bits are not all zero.
    POINT_INFINITY_NONCANONICAL = "point-infinity-noncanonical"
    #: A coordinate, or a coefficient of one, is >= p.
    POINT_COORDINATE_NONCANONICAL = "point-coordinate-noncanonical"
    #: x is canonical, but x^3 + b has no square root: no point has this x.
    POINT_NOT_ON_CURVE = "point-not-on-curve"
    #: On the curve, but not in the prime-order subgroup.
    POINT_NOT_IN_SUBGROUP = "point-not-in-subgroup"
    #: The canonical encoding of the identity, refused by protocol rule (a
    #: signature or group key that is the identity is never legitimate).
    POINT_IS_IDENTITY = "point-is-identity"
    # -- UNSUPPORTED -------------------------------------------------------
    UNSUPPORTED_CHAIN = "unsupported-chain"
    UNSUPPORTED_SCHEME = "unsupported-scheme"
    # -- INTEGRITY_FAILURE -------------------------------------------------
    SIGNATURE_DOES_NOT_VERIFY = "signature-does-not-verify"
    RANDOMNESS_MISMATCH = "randomness-mismatch"


REASON_OUTCOME: Dict[Reason, Outcome] = {
    Reason.NOT_AN_OBJECT: Outcome.MALFORMED,
    Reason.MISSING_MEMBER: Outcome.MALFORMED,
    Reason.UNKNOWN_MEMBER: Outcome.MALFORMED,
    Reason.NOT_AN_INTEGER: Outcome.MALFORMED,
    Reason.OUT_OF_RANGE: Outcome.MALFORMED,
    Reason.NOT_A_STRING: Outcome.MALFORMED,
    Reason.NOT_LOWERCASE_HEX: Outcome.MALFORMED,
    Reason.WRONG_LENGTH: Outcome.MALFORMED,
    Reason.POINT_FLAGS_INVALID: Outcome.MALFORMED,
    Reason.POINT_NOT_COMPRESSED: Outcome.MALFORMED,
    Reason.POINT_INFINITY_NONCANONICAL: Outcome.MALFORMED,
    Reason.POINT_COORDINATE_NONCANONICAL: Outcome.MALFORMED,
    Reason.POINT_NOT_ON_CURVE: Outcome.MALFORMED,
    Reason.POINT_NOT_IN_SUBGROUP: Outcome.MALFORMED,
    Reason.POINT_IS_IDENTITY: Outcome.MALFORMED,
    Reason.UNSUPPORTED_CHAIN: Outcome.UNSUPPORTED,
    Reason.UNSUPPORTED_SCHEME: Outcome.UNSUPPORTED,
    Reason.SIGNATURE_DOES_NOT_VERIFY: Outcome.INTEGRITY_FAILURE,
    Reason.RANDOMNESS_MISMATCH: Outcome.INTEGRITY_FAILURE,
}


#: The most characters of a supplied value a message repeats.
MAX_QUOTED = 100


def quoted(text: str) -> str:
    """``text`` quoted for a message: cut at :data:`MAX_QUOTED` characters, saying
    so, with everything but printable ASCII and accented Latin letters written as
    an escape, so that a supplied value can neither fill a report nor print a line
    of its own in it.

    The rule is ``verifier.display.shown_text``'s, restated because this package
    imports nothing of ``verifier``; a test holds the two to one answer."""
    out = []
    previous = ""
    for char in text[:MAX_QUOTED]:
        code = ord(char)
        if char in "\\'":
            out.append("\\" + char)
        elif char == " " and previous == " ":
            out.append("\\x20")
        elif " " <= char <= "~" or (0xA1 <= code <= 0x24F and code != 0xAD):
            out.append(char)
        elif code <= 0xFF:
            out.append("\\x%02x" % code)
        elif code <= 0xFFFF:
            out.append("\\u%04x" % code)
        else:
            out.append("\\U%08x" % code)
        previous = char
    result = "'" + "".join(out) + "'"
    if len(text) > MAX_QUOTED:
        result += " (truncated, %d characters)" % len(text)
    return result


class QuicknetInputError(ValueError):
    """Raised inside the engine with the reason and the input it concerns.

    The public entry points catch it and return a result; it is part of the
    API only for callers using the lower layers (``encoding``, ``bls``)
    directly.
    """

    def __init__(self, reason: Reason, field: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.field = field
        self.message = message

    @property
    def outcome(self) -> Outcome:
        return REASON_OUTCOME[self.reason]
