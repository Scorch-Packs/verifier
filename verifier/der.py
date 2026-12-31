"""DER (X.690), read strictly — the encoding §10.3.2 requires of an RFC 3161 token.

Every byte an authority signs is DER, and so is every byte this module accepts:
definite lengths in their shortest form, tags in their shortest form, INTEGERs
in their shortest two's complement, BOOLEANs as 0x00 or 0xFF, and OBJECT
IDENTIFIERs whose arcs are base-128 with no padding. A reader that accepts a
second encoding of one value is a reader two signers can disagree with, and the
signature over the token is computed on the bytes, not the values.

This module reads; it never re-encodes. The bytes a signature covers are taken
from the input as received (``DerValue.encoded``), so nothing here can produce a
different byte string from the one that was signed.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from fractions import Fraction
from typing import List, Optional, Tuple

from .display import shown

CLASS_UNIVERSAL = 0
CLASS_APPLICATION = 1
CLASS_CONTEXT = 2
CLASS_PRIVATE = 3

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_SEQUENCE = 0x10
TAG_SET = 0x11
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18

#: Universal types DER requires to be primitive, and the two it requires to be
#: constructed. A SEQUENCE with the constructed bit clear is not a SEQUENCE.
_PRIMITIVE_ONLY = {
    TAG_BOOLEAN, TAG_INTEGER, TAG_BIT_STRING, TAG_OCTET_STRING, TAG_NULL, TAG_OID,
    TAG_UTF8_STRING, TAG_UTC_TIME, TAG_GENERALIZED_TIME,
}
_CONSTRUCTED_ONLY = {TAG_SEQUENCE, TAG_SET}

#: The most octets of one OBJECT IDENTIFIER arc written as a decimal number: 448
#: bits, well past the 128 of a UUID arc under 2.25. CPython refuses to write an
#: integer past 4300 digits in decimal, and building one octet by octet takes
#: time quadratic in its length.
MAX_DECIMAL_ARC_OCTETS = 64

#: The most octets of a whole OBJECT IDENTIFIER written arc by arc. An arc can be one
#: octet, and its text and its place in a list take fifty times that.
MAX_DOTTED_OID_OCTETS = 1024

#: The most digits of a GeneralizedTime's fraction read as a number.
MAX_FRACTION_DIGITS = 64

#: Deeper than any certificate or token nests. Bounds the recursion a hostile
#: input can ask for.
MAX_DEPTH = 64


#: §10.3.10 (1.27): the most DER values one reading takes. Each is an object of some two
#: hundred bytes and can be two bytes of input, so without a bound a download becomes a
#: hundred times its size in memory. A real authority's token, with its
#: certificates, is 165.
MAX_VALUES = 1 << 16


class DerError(ValueError):
    """The bytes are not DER, or not the DER shape a caller asked for."""


class TooManyValues(Exception):
    """A reading reached its bound. Not a :class:`DerError`: it says nothing against the
    bytes, which may be perfectly good DER, so nothing that reports malformed DER may
    catch it by accident."""


class Reading:
    """How many more DER values one reading may take (§10.3.10). A value carries the
    reading it came from, and its children are taken from the same one, however deep."""

    __slots__ = ("limit", "left")

    def __init__(self, limit: int = MAX_VALUES) -> None:
        self.limit = self.left = limit

    def take(self) -> None:
        if self.left <= 0:
            raise TooManyValues(
                "it holds more than %d DER values, the bound this verifier sets on what it reads "
                "of one anchor (§10.3.10)" % self.limit)
        self.left -= 1


@dataclass(frozen=True)
class DerValue:
    tag_class: int
    constructed: bool
    tag_number: int
    content: bytes
    #: The whole encoding, identifier and length octets included: the bytes a
    #: signature or a hash over this value is computed on.
    encoded: bytes = b""
    #: What its children count against; no part of the value.
    reading: Optional[Reading] = field(default=None, compare=False, repr=False)

    def is_universal(self, tag_number: int) -> bool:
        return self.tag_class == CLASS_UNIVERSAL and self.tag_number == tag_number

    def is_context(self, tag_number: int) -> bool:
        return self.tag_class == CLASS_CONTEXT and self.tag_number == tag_number

    def children(self) -> List["DerValue"]:
        if not self.constructed:
            raise DerError("a primitive value has no children")
        return der_sequence(self.content, self.reading)

    def describe(self) -> str:
        return "class=%d constructed=%s tag=%d len=%d" % (
            self.tag_class,
            self.constructed,
            self.tag_number,
            len(self.content),
        )


def read_der(data: bytes, offset: int = 0,
             reading: Optional[Reading] = None) -> Tuple[DerValue, int]:
    """Read one TLV at ``offset``; return it and the offset after it. It is counted
    against ``reading`` before it is read; without one it begins its own."""
    reading = Reading() if reading is None else reading
    reading.take()
    start = offset
    if offset >= len(data):
        raise DerError("ran off the end of the input while reading a tag")
    first = data[offset]
    offset += 1
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    if tag_number == 0x1F:
        tag_number = 0
        if offset >= len(data):
            raise DerError("ran off the end of a multi-byte tag")
        if data[offset] == 0x80:
            raise DerError("a multi-byte tag padded with a leading zero is not DER")
        while True:
            if offset >= len(data):
                raise DerError("ran off the end of a multi-byte tag")
            byte = data[offset]
            offset += 1
            tag_number = (tag_number << 7) | (byte & 0x7F)
            if tag_number > 1 << 32:
                raise DerError("implausible tag number")
            if not byte & 0x80:
                break
        if tag_number < 0x1F:
            raise DerError("tag %d in the multi-byte form is not DER" % tag_number)

    if offset >= len(data):
        raise DerError("ran off the end of the input while reading a length")
    length_byte = data[offset]
    offset += 1
    if length_byte == 0x80:
        raise DerError("indefinite length is BER, not DER")
    if length_byte == 0xFF:
        raise DerError("reserved length octet 0xff")
    if length_byte < 0x80:
        length = length_byte
    else:
        count = length_byte & 0x7F
        if count > 8:
            raise DerError("length field of %d bytes is implausible" % count)
        if offset + count > len(data):
            raise DerError("ran off the end of a long-form length")
        if data[offset] == 0:
            raise DerError("a long-form length with a leading zero byte is not DER")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
        if length < 0x80:
            raise DerError("a length of %d in the long form is not DER" % length)
    if offset + length > len(data):
        raise DerError(
            "declared length %d overruns the remaining %d bytes" % (length, len(data) - offset)
        )
    if tag_class == CLASS_UNIVERSAL:
        if tag_number in _PRIMITIVE_ONLY and constructed:
            raise DerError("universal tag %d must be primitive in DER" % tag_number)
        if tag_number in _CONSTRUCTED_ONLY and not constructed:
            raise DerError("universal tag %d must be constructed" % tag_number)
    end = offset + length
    return DerValue(tag_class, constructed, tag_number, data[offset:end], data[start:end],
                    reading), end


def read_exactly_one(data: bytes, what: str = "value",
                     reading: Optional[Reading] = None) -> DerValue:
    """The whole of ``data`` is one DER value, with nothing after it."""
    value, end = read_der(data, 0, reading)
    if end != len(data):
        raise DerError("%d byte(s) follow the %s" % (len(data) - end, what))
    return value


def der_sequence(data: bytes, reading: Optional[Reading] = None) -> List[DerValue]:
    reading = Reading() if reading is None else reading
    values: List[DerValue] = []
    offset = 0
    while offset < len(data):
        value, offset = read_der(data, offset, reading)
        values.append(value)
    return values


def expect(value: DerValue, tag_number: int, what: str) -> DerValue:
    if not value.is_universal(tag_number):
        raise DerError("%s is not the expected universal type %d (%s)" % (
            what, tag_number, value.describe()))
    return value


def decode_oid(content: bytes) -> str:
    """X.690 §8.19: base-128 arcs, the first being ``40 * a0 + a1``.

    The first subidentifier is base-128 like the rest, so under arc 2 it can take
    more than one byte — ``2.999`` is ``88 37``. Reading the first byte alone as
    ``a0 * 40 + a1`` turns that into ``3.16.55``.

    Past :data:`MAX_DOTTED_OID_OCTETS` the whole content is given in hex behind ``0x``: read
    and held to the same rules, and still one text per identifier, which no dotted one is.
    """
    if not content:
        raise DerError("an OBJECT IDENTIFIER cannot be empty")
    dotted = len(content) <= MAX_DOTTED_OID_OCTETS
    arcs: List[bytes] = []
    start = 0
    for index, byte in enumerate(content):
        if index == start and byte == 0x80:
            raise DerError("an OBJECT IDENTIFIER arc padded with a leading zero is not DER")
        if not byte & 0x80:
            if dotted:
                arcs.append(content[start:index + 1])
            start = index + 1
    if start != len(content):
        raise DerError("an OBJECT IDENTIFIER ended mid-arc")
    if not dotted:
        return "0x" + content.hex()
    if len(arcs[0]) > MAX_DECIMAL_ARC_OCTETS:
        head = "2." + _arc_text(arcs[0])
    else:
        first = _arc_value(arcs[0])
        head = "%d.%d" % ((0, first) if first < 40 else
                          (1, first - 40) if first < 80 else (2, first - 80))
    return ".".join([head] + [_arc_text(arc) for arc in arcs[1:]])


def _arc_value(octets: bytes) -> int:
    value = 0
    for byte in octets:
        value = (value << 7) | (byte & 0x7F)
    return value


def _arc_text(octets: bytes) -> str:
    """One arc: its number — or, past :data:`MAX_DECIMAL_ARC_OCTETS`, its octets
    in hex behind ``0x``. X.690 bounds no arc and DER allows one a megabyte long,
    so it is read, not refused; the spelling is still one per arc, so two
    identifiers are equal exactly when their texts are."""
    if len(octets) > MAX_DECIMAL_ARC_OCTETS:
        return "0x" + octets.hex()
    return "%d" % _arc_value(octets)


def oid_of(value: DerValue, what: str) -> str:
    expect(value, TAG_OID, what)
    return decode_oid(value.content)


def decode_integer(value: DerValue, what: str) -> int:
    expect(value, TAG_INTEGER, what)
    body = value.content
    if not body:
        raise DerError("%s is an empty INTEGER" % what)
    if len(body) > 1 and (
        (body[0] == 0x00 and body[1] < 0x80) or (body[0] == 0xFF and body[1] >= 0x80)
    ):
        raise DerError("%s is an INTEGER padded beyond its shortest form, which is not DER" % what)
    return int.from_bytes(body, "big", signed=True)


def decode_boolean(value: DerValue, what: str) -> bool:
    expect(value, TAG_BOOLEAN, what)
    if value.content == b"\xff":
        return True
    if value.content == b"\x00":
        return False
    raise DerError("%s is a BOOLEAN other than 0x00 or 0xff, which is not DER" % what)


def decode_bit_string(value: DerValue, what: str) -> Tuple[int, bytes]:
    """Return ``(unused bits, bytes)``. DER: unused bits are zero."""
    expect(value, TAG_BIT_STRING, what)
    body = value.content
    if not body:
        raise DerError("%s is an empty BIT STRING" % what)
    unused = body[0]
    if unused > 7 or (unused and len(body) == 1):
        raise DerError("%s declares %d unused bits" % (what, unused))
    if unused and body[-1] & ((1 << unused) - 1):
        raise DerError("%s has unused bits that are not zero, which is not DER" % what)
    return unused, body[1:]


def decode_null(value: DerValue, what: str) -> None:
    expect(value, TAG_NULL, what)
    if value.content:
        raise DerError("%s is a NULL with content" % what)


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------


def _calendar(year: int, month: int, day: int, hour: int, minute: int, second: int,
              what: str) -> int:
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise DerError("%s is not a valid time of day" % what)
    try:
        moment = datetime.datetime(year, month, day, hour, minute, second,
                                   tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise DerError("%s is not a valid date: %s" % (what, exc)) from exc
    return int(moment.timestamp())


def decode_generalized_time(value: DerValue, what: str) -> Fraction:
    """A DER GeneralizedTime, exactly, as seconds since the epoch.

    ``YYYYMMDDHHMMSS``, optionally ``.`` and one or more digits of which the
    last is not ``0``, then ``Z`` (X.690 §11.7; RFC 3161 §2.4.2 repeats it).
    A Fraction, never a float, because a comparison with a round's instant or
    with a millisecond must not round — and every fractional digit counts in one.
    RFC 3161 bounds their number nowhere, and a token can carry a million of
    them, which CPython will not read as one integer (``ValueError`` past 4300
    digits) and no reader needs as one: past :data:`MAX_FRACTION_DIGITS` the digits
    kept are exact and the rest, which end in a digit that is not 0, are one more
    digit ``1`` after them. The value is then above the digits kept and below the
    next value they could spell, exactly as the token's is, so it compares with
    any instant of that resolution or coarser — a microsecond's, at the finest
    §10.3.5 and §10.3.7 ask — as the token's own does.
    """
    expect(value, TAG_GENERALIZED_TIME, what)
    try:
        text = value.content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DerError("%s is not ASCII" % what) from exc
    if len(text) < 15 or not text.endswith("Z"):
        raise DerError("%s %s is not YYYYMMDDHHMMSS[.f]Z" % (what, shown(text)))
    body = text[:-1]
    fraction = Fraction(0)
    if len(body) > 14:
        if body[14] != "." or len(body) == 15:
            raise DerError("%s %s is not YYYYMMDDHHMMSS[.f]Z" % (what, shown(text)))
        digits = body[15:]
        if not digits.isdigit() or not digits.isascii():
            raise DerError("%s %s has a fraction that is not digits" % (what, shown(text)))
        if digits.endswith("0"):
            raise DerError(
                "%s %s ends its fraction with 0, which DER and RFC 3161 forbid"
                % (what, shown(text))
            )
        kept = digits[:MAX_FRACTION_DIGITS]
        if len(digits) > MAX_FRACTION_DIGITS:
            kept += "1"
        fraction = Fraction(int(kept), 10 ** len(kept))
        body = body[:14]
    if not body.isdigit() or not body.isascii():
        raise DerError("%s %s is not YYYYMMDDHHMMSS[.f]Z" % (what, shown(text)))
    seconds = _calendar(int(body[0:4]), int(body[4:6]), int(body[6:8]), int(body[8:10]),
                        int(body[10:12]), int(body[12:14]), what)
    return Fraction(seconds) + fraction


def decode_certificate_time(value: DerValue, what: str) -> int:
    """RFC 5280 §4.1.2.5: UTCTime ``YYMMDDHHMMSSZ`` (YY < 50 is 20YY) or
    GeneralizedTime ``YYYYMMDDHHMMSSZ``, whole seconds, in UTC."""
    if value.is_universal(TAG_UTC_TIME):
        try:
            text = value.content.decode("ascii")
        except UnicodeDecodeError as exc:
            raise DerError("%s is not ASCII" % what) from exc
        if len(text) != 13 or not text.endswith("Z") or not text[:12].isdigit():
            raise DerError("%s %s is not YYMMDDHHMMSSZ" % (what, shown(text)))
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        return _calendar(year, int(text[2:4]), int(text[4:6]), int(text[6:8]),
                         int(text[8:10]), int(text[10:12]), what)
    if value.is_universal(TAG_GENERALIZED_TIME):
        text = value.content.decode("ascii", "replace")
        if len(text) != 15:
            raise DerError("%s %s is not YYYYMMDDHHMMSSZ" % (what, shown(text)))
        instant = decode_generalized_time(value, what)
        return int(instant)
    raise DerError("%s is neither a UTCTime nor a GeneralizedTime" % what)


def optional_context(
    items: List[DerValue], index: int, tag_number: int
) -> Tuple[Optional[DerValue], int]:
    """Take ``items[index]`` if it is ``[tag_number]``; return it and the next index."""
    if index < len(items) and items[index].is_context(tag_number):
        return items[index], index + 1
    return None, index
