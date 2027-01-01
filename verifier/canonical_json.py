"""SPEC §1 — Canonical JSON (SCJ).

SCJ is a *writing* format. §1 is explicit that a verifier parsing a document
Scorch published MUST use an ordinary JSON parser and MUST NOT require the
received bytes to be SCJ-canonical in order to read them; where the received
bytes matter they are checked by digest instead. So this module exists to
*produce* bytes for hashing — card metadata (§2.2) — and, secondarily, as a
diagnostic that can tell a reader whether a document they received happens to be
canonical. It is never a gate on reading.

Two things a standard-library JSON writer gets wrong here, both called out by
the spec:

* ``ensure_ascii``. Python's ``json.dumps`` escapes every non-ASCII character by
  default, which produces different bytes and therefore a different hash. §1.7
  requires literal UTF-8 for everything at or above U+0080.
* Key order. §1.2 sorts by **UTF-16 code unit sequence** — JavaScript's ``<`` —
  which differs from Python's code-point order for supplementary-plane
  characters. No key in any Scorch artifact is non-ASCII, so this never bites
  today; it is implemented because it is normative.

Two rules of §1 are refusals rather than escapes, and both are 1.1 wording:

* **Unpaired surrogates are not valid input** (§1.8). Version 1.0 specified an
  escape for one; 1.1 removed it, because a string type in a UTF-8-native
  language cannot hold one, so the rule was unimplementable in exactly the
  languages the specification most wants. This serializer therefore *rejects*
  rather than escaping — see :func:`encode_string`.
* **No Unicode normalisation is applied** (§1.9). Strings are hashed as
  received: ``José`` written with ``U+00E9`` and with ``U+0065 U+0301`` are the
  same name to a human and produce different ``metadataContentHash`` values.
  Nothing in this module calls ``unicodedata.normalize``, deliberately.
"""

from __future__ import annotations

import itertools
import json
import math
import re
from typing import Any, Optional, Tuple

from .display import shown
from .report import CapabilityError

MAX_SAFE_INTEGER = (1 << 53) - 1


def beyond_read_range(value: int) -> bool:
    """SPEC §1 — is a PARSED integer outside ±(2^53-1)?

    "A verifier MUST therefore reject any parsed ``seq``, ``leafCount``,
    ``serialNo``, ``issuedAt``, ``publishedAt``, ``correctsSeq``, ``drawOpenSeq``,
    ``leafIndex`` or ``treeSize`` outside that range, as a **malformed document**,
    before using it." Python reads any integer exactly, so nothing here breaks when
    one is let through; a JavaScript verifier receives a different number, and the
    two then disagree about one document. Each parser asks
    this of the fields it reads, in its own error."""
    return not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER


#: What every refusal under :func:`beyond_read_range` says.
READ_RANGE_REFUSAL = (
    "%s is %s, outside +/-(2^53-1): §1 refuses a parsed integer beyond that range as malformed, "
    "before it is used"
)

#: The maximum nesting depth this serializer will follow. Not in the spec; a
#: guard against a hostile or cyclic input, reported as an error rather than a
#: stack overflow.
MAX_DEPTH = 64


class SCJError(ValueError):
    """The value cannot be represented in SCJ. Never silently coerced."""


#: The most digits of a JSON integer read as the number it is: CPython's own bound
#: on turning decimal text into an integer, past which ``json.loads`` raises.
MAX_INTEGER_DIGITS = 4300


class OversizedInteger(int):
    """A JSON integer of more than :data:`MAX_INTEGER_DIGITS` digits.

    Such a number is JSON, and §1 says what it is in a field a verifier reads:
    outside ±(2^53-1), malformed. ``json.loads`` raises ``ValueError`` on it
    instead, so the document holding one was reported as not JSON at all — not
    obtained, or not examined — where the same document with a shorter number
    beyond the range was refused as malformed. This stands in for it: an integer
    of its sign, wider than any field, with :attr:`decimal_digits` for a sentence.
    Its value is not the number's, and nothing may compute with it; every reader
    refuses an integer that wide first."""

    decimal_digits: int = 0


def _parse_integer(text: str) -> int:
    if len(text) <= MAX_INTEGER_DIGITS:
        try:
            return int(text)
        except ValueError:  # an interpreter told to hold a lower bound
            pass
    value = OversizedInteger((-1 if text[0] == "-" else 1) << 16384)
    value.decimal_digits = len(text.lstrip("-"))
    return value


#: §9.8 (1.28): the most JSON values read of one document. A value can be two bytes and
#: becomes an object of some two hundred, so without a bound a download becomes twenty-five
#: times its size in memory, and more as it is worked on. The largest document
#: held to this one is a full page of the walk (§9.1), some 51,000.
MAX_VALUES = 1 << 18

#: The same bound for the two documents that grow with the log: a leaf set (§7), and a run
#: held whole in one document (§9.1). The leaf with the most values for its bytes is seven in
#: 355 and a comma, so no leaf set of the 64 MB this verifier downloads holds 1,320,000.
MAX_VALUES_OF_THE_LARGEST = 1_500_000


#: §9.8 (1.29): the most levels of arrays and objects read of one document. The deepest this
#: specification defines has eight. Python's own parser stops at some 990 on 3.11, less what the
#: program is already using, and at some 9,990 later, so this is reached first on each.
MAX_NESTING = 256


class DocumentNotRead(CapabilityError):
    """A document past one of §9.8's bounds. Not a ``ValueError``: it says nothing against
    the bytes, which may be a perfectly good document, so nothing that reports what is not
    JSON may catch it by accident."""


class TooManyJsonValues(DocumentNotRead):
    """A document holds more JSON values than this verifier reads (§9.8)."""


class JSONDepthError(DocumentNotRead):
    """A document nests deeper than this verifier reads (§9.8). Until 1.29 this was a
    ``ValueError``, and was reported as bytes that are no JSON."""


#: In a document whose escapes are gone: a string, passed over whole; or what begins one more
#: value — a comma, or the opening of an array or object that is not empty.
_ONE_MORE = re.compile(rb'"[^"]*"|(,|[\[{](?![ \t\n\r]*[\]}]))')


def holds_more_values(raw: bytes, limit: int) -> bool:
    """Does this JSON document hold more than ``limit`` values? Asked of the bytes, before
    any value of it is made, and keeping nothing. A member's name is not a value."""
    if raw.count(b",") + raw.count(b"[") + raw.count(b"{") < limit:
        return False  # each value but the first follows one of these
    plain = raw.replace(b"\\\\", b"").replace(b'\\"', b"")
    values = 1
    for found in _ONE_MORE.finditer(plain):
        if found.group(1) is not None:
            values += 1
            if values > limit:
                return True
    return False


def require_few_values(raw: bytes, limit: int = MAX_VALUES, where: str = "") -> None:
    """§9.8's bound: :class:`TooManyJsonValues` past it."""
    if holds_more_values(raw, limit):
        raise TooManyJsonValues(
            "the document holds more than %d JSON values, the most this verifier reads of one of "
            "its kind (§9.8), so it was not read. That is a limit of this program and says "
            "nothing against the document, which may be perfectly good." % limit,
            where=where,
        )


#: In a document whose escapes are gone, of which only these bytes are kept: a string, passed
#: over whole; or a bracket.
_BRACKET = re.compile(rb'"[^"]*"|([\[{\]}])')
_NOT_BRACKETS = bytes(set(range(256)) - set(b'"[]{}'))

#: No JSON within the largest bound above has more of those: a value is one string or two
#: brackets, and may have a name. More is not JSON, which is the parser's to say, and at once.
_MOST_OF_THEM = 3 * MAX_VALUES_OF_THE_LARGEST


def nests_deeper(raw: bytes, limit: int) -> bool:
    """Do the arrays and objects of this JSON document nest more than ``limit`` levels deep?
    Asked of the bytes, before any value of it is made, and keeping nothing."""
    if raw.count(b"[") + raw.count(b"{") <= limit:
        return False
    plain = raw.replace(b"\\\\", b"").replace(b'\\"', b"").translate(None, _NOT_BRACKETS)
    level = 0
    for found in itertools.islice(_BRACKET.finditer(plain), _MOST_OF_THEM):
        bracket = found.group(1)
        if bracket is None:
            continue
        if bracket in b"[{":
            level += 1
            if level > limit:
                return True
        else:
            level -= 1
    return False


def _nests_too_deep(where: str) -> JSONDepthError:
    return JSONDepthError(
        "the document nests deeper than the %d levels this verifier follows (§9.8), so it was "
        "not read. That is a limit of this program and says nothing against the document, which "
        "may be perfectly good." % MAX_NESTING,
        where=where,
    )


def _parse(raw: bytes, limit: Optional[int], where: str, **knobs: Any) -> Any:
    """The one call of the ordinary parser, once the bytes are within §9.8's bounds. Its own
    limit is met only by a program already most of the way to it, and is no different."""
    if limit is not None:
        require_few_values(raw, limit, where)
    if nests_deeper(raw, MAX_NESTING):
        raise _nests_too_deep(where)
    text = raw.decode("utf-8")
    try:
        return json.loads(text, parse_int=_parse_integer, **knobs)
    except RecursionError:
        raise _nests_too_deep(where) from None


def read_json(raw: bytes, *, limit: Optional[int] = MAX_VALUES, where: str = "") -> Any:
    """§1's READING rule — an ordinary JSON parser over UTF-8 bytes — and the
    one place every received document is parsed.

    One that holds more than ``limit`` values, or nests deeper than :data:`MAX_NESTING`, is
    not parsed: :class:`DocumentNotRead`, a capability limit, where bytes that are no JSON
    raise a ``ValueError``. ``limit`` None is for a caller that has already held the bytes to
    a megabyte; there is no caller without the other bound.
    """
    return _parse(raw, limit, where)


class DuplicateAwareDict(dict):
    """A JSON object read by :func:`read_json_noting_duplicates`: an ordinary
    ``dict`` holding the LAST value of each member, as ``json.loads`` does, and
    :attr:`duplicates`, the names that appeared more than once in it.

    Two documents of entry format 6 refuse a member named twice — a ``supply_roster``'s
    committed document anywhere in it (§6.2q), and supply evidence in its object or
    an element of ``predecessors`` (§6.2s) — because "a reader that kept one of
    two values would check evidence nobody wrote". An ordinary parser keeps one
    silently, so these two are read with this, and every other document as
    before."""

    duplicates: Tuple[str, ...] = ()


def read_json_noting_duplicates(
    raw: bytes, *, limit: Optional[int] = MAX_VALUES, where: str = ""
) -> Tuple[Any, bool]:
    """§1's reading rule, as :func:`read_json`, keeping every member name that
    appears twice: returns ``(parsed, any_duplicate)``. Each object in ``parsed``
    is a :class:`DuplicateAwareDict` naming its own repeated members."""
    seen_any = []

    def hook(pairs):
        obj = DuplicateAwareDict()
        repeated = []
        for key, value in pairs:
            if key in obj and key not in repeated:
                repeated.append(key)
            obj[key] = value
        if repeated:
            obj.duplicates = tuple(repeated)
            seen_any.append(True)
        return obj

    parsed = _parse(raw, limit, where, object_pairs_hook=hook)
    return parsed, bool(seen_any)


class _Undefined:
    """Models JavaScript ``undefined``.

    SPEC §1.3 distinguishes an **absent** member (omitted entirely) from an
    explicit ``null`` (serialized as ``null``), and says the two hash
    differently. Python has one ``None``, so a caller that needs to express
    "absent" while still carrying the key uses this sentinel. Simply leaving the
    key out of the dict does the same thing and is the ordinary way.
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "UNDEFINED"


UNDEFINED = _Undefined()


def utf16_sort_key(text: str) -> bytes:
    """SPEC §1.2 — order by UTF-16 code unit sequence.

    Encoding to UTF-16 big-endian and comparing the resulting bytes *is*
    comparing the code unit sequence, because a big-endian code unit compares
    the same way as the 16-bit number it encodes. ``surrogatepass`` is used so a
    string containing a lone surrogate can still be ordered rather than raising.
    """
    if not isinstance(text, str):
        raise SCJError("object keys must be strings, got " + type(text).__name__)
    return text.encode("utf-16-be", "surrogatepass")


#: §1.7's escape table: every character below U+0020 — five by name, the rest in lowercase
#: hex, always four digits — and the two that delimit and escape.
_ESCAPES = {code: "\\u%04x" % code for code in range(0x20)}
_ESCAPES.update({
    0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\",
})
_ESCAPED = re.compile('[\x00-\x1f"\\\\]')
#: A valid pair, or a surrogate that is in none.
_SURROGATES = re.compile(r"[\ud800-\udbff][\udc00-\udfff]|[\ud800-\udfff]")


def encode_string(text: str) -> str:
    """SPEC §1.7 — the escape table, and nothing else escaped.

    Not escaped, deliberately: ``/``, U+007F (DEL), U+2028, U+2029, and every
    character at or above U+0080, which are emitted as literal UTF-8.

    SPEC §1.8: an unpaired surrogate is **not valid input** and is rejected. A
    Python ``str`` can hold one — ``surrogatepass`` and ``surrogateescape`` both
    produce them — so the check is real here rather than theoretical.

    Nothing is made of a character by itself: a list of them is some ninety bytes for
    each four of a string an unread member of a document may hold.
    """
    paired = False
    for found in _SURROGATES.finditer(text):
        # A Python string holds code points, so a *valid* surrogate pair is
        # normally already a single astral character. It can only appear as
        # two code points if a caller built it that way; treat that as the
        # pair it denotes in UTF-16. Anything unpaired is refused (§1.8):
        # version 1.0 escaped it, and 1.1 removed that escape because a
        # string type in a UTF-8-native language cannot hold one at all.
        if len(found.group()) == 1:
            raise SCJError(
                "U+%04X is an unpaired surrogate at index %d; SPEC §1.8 makes that "
                "invalid input, and it is refused rather than escaped"
                % (ord(found.group()), found.start())
            )
        paired = True
    if paired:
        text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    if _ESCAPED.search(text):
        text = text.translate(_ESCAPES)
    return '"' + text + '"'


def encode_number(value: Any) -> str:
    """SPEC §1.5 — finite integers only, shortest decimal form.

    A float is accepted only when its value is integral, and is rendered as the
    integer it denotes: JavaScript has no integer type, so ``-0`` and ``3`` reach
    a serializer as doubles, and §1.5's "negative zero renders as 0" only makes
    sense under that reading. A non-integral or non-finite number is rejected
    rather than rounded.
    """
    if isinstance(value, bool):
        raise SCJError("booleans are not numbers in SCJ")
    if isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise SCJError("non-finite numbers are not permitted in SCJ")
        if not value.is_integer():
            raise SCJError("non-integer numbers are not permitted in SCJ: %r" % (value,))
        number = int(value)  # int(-0.0) == 0, which is what §1.5 requires
    else:
        raise SCJError("not a number: %s" % shown(value))
    if abs(number) > MAX_SAFE_INTEGER:
        raise SCJError(
            "integer outside +/-(2**53 - 1) cannot be read back exactly by an "
            "IEEE-754 JSON parser: %s" % shown(number)
        )
    return str(number)


def _encode(value: Any, depth: int) -> str:
    if depth > MAX_DEPTH:
        raise SCJError("value nests deeper than %d levels" % MAX_DEPTH)
    if value is UNDEFINED:
        raise SCJError("undefined has no serialization; it is omitted by its container")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return encode_string(value)
    if isinstance(value, (int, float)):
        return encode_number(value)
    if isinstance(value, (list, tuple)):
        parts = []
        for element in value:
            if element is UNDEFINED:
                # JSON.stringify would render this as null; the spec does not
                # say, so refuse rather than pick silently. See the report.
                raise SCJError("undefined inside an array is not defined by SPEC §1")
            parts.append(_encode(element, depth + 1))
        return "[" + ",".join(parts) + "]"
    if isinstance(value, dict):
        keys = [k for k in value.keys() if value[k] is not UNDEFINED]
        keys.sort(key=utf16_sort_key)
        parts = []
        for key in keys:
            parts.append(encode_string(key) + ":" + _encode(value[key], depth + 1))
        return "{" + ",".join(parts) + "}"
    raise SCJError("no SCJ serialization for %s" % type(value).__name__)


def scj_dumps(value: Any) -> str:
    """Serialize to SCJ text. No whitespace, no BOM, no trailing newline."""
    return _encode(value, 0)


def scj_bytes(value: Any) -> bytes:
    """SPEC §1.8 — the serialized result as UTF-8 bytes, which is what is hashed."""
    return scj_dumps(value).encode("utf-8")


def is_canonical(raw: bytes, parsed: Any) -> bool:
    """Diagnostic only: do these received bytes happen to be SCJ-canonical?

    §1 forbids requiring this in order to *read* a document, so no caller may
    treat a False here as a failure. It is reported as an observation because a
    reader diffing bytes against a digest deserves to know which side is odd.
    """
    try:
        return scj_bytes(parsed) == raw
    except SCJError:
        return False
