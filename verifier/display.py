"""Untrusted text, made safe to show to a person.

Everything a publisher, a mirror or a token wrote is somebody else's text. Put
into a sentence as it came, it can end the line and print a verdict of its own,
drive the terminal that shows it, hide or reorder the words beside it, or be a
million characters long. None of that touches the arithmetic, and all of it
touches what a reader believes the arithmetic said.

Two layers, because each catches what the other cannot:

* :func:`shown` is for the place a value enters a sentence. It quotes the value,
  escapes what could act on the page, and cuts it at a fixed length, saying so —
  so a reader can tell the publisher's words from this program's, and the rest
  of the sentence survives.
* :func:`safe_line` is for the way out. :mod:`verifier.report` passes EVERY line
  through it, in text and in JSON, so a value some module forgot to quote still
  cannot break a line, move the cursor or grow without bound.

**An allow-list, not a list of bad characters.** A character is shown as itself
only when it is printable ASCII, an accented Latin letter or sign (U+00A1 to
U+024F, less the invisible soft hyphen) or — in this program's own sentences —
one of the few marks those use. Everything else is written as its escape:
control characters, line separators, invisible and direction-changing
characters, combining marks that draw over a neighbour, right-to-left letters
that reorder one, and whatever a later Unicode adds. A list of bad characters
would depend on the Unicode version of the Python running it, and two readers of
one record could be shown different text.

Nothing here is ever used to compare, hash or decide anything: a value is
escaped for the eye, after the arithmetic has read it as it came.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable

#: The most characters of one untrusted value a sentence shows. Long enough for a
#: prefixed content hash (71) or a UUID (36) whole.
MAX_SHOWN = 100

#: The most items of one untrusted list a sentence names before it says how many
#: more there were.
MAX_LISTED = 8

#: The most characters of one report line. Far above the longest sentence this
#: program writes, and there only so that nothing can be unbounded.
MAX_LINE = 12000

#: An integer wider than this is described, not written out. CPython refuses to
#: turn an integer past 4300 digits into decimal at all — ``ValueError``, from
#: inside whatever sentence was being written — and a number no format here can
#: hold tells a reader nothing by its digits. 192 bits is past every integer a
#: published document may carry and past a 20-octet certificate serial number.
MAX_INTEGER_BITS = 192

#: The marks outside ASCII and Latin that this program's OWN sentences use.
#: Untrusted text gets no exception for them.
_OWN_MARKS = frozenset("\u2014\u2013\u2026\u2264\u2265\u2016\u2192")


def _is_plain(char: str) -> bool:
    return " " <= char <= "~" or ("\u00a1" <= char <= "\u024f" and char != "\u00ad")


def _escape(char: str) -> str:
    code = ord(char)
    if code <= 0xFF:
        return "\\x%02x" % code
    if code <= 0xFFFF:
        return "\\u%04x" % code
    return "\\U%08x" % code


def shown_text(text: str, limit: int = MAX_SHOWN) -> str:
    """``text`` quoted, escaped and cut at ``limit`` characters.

    A backslash and a quote are escaped too, so no value can look as though its
    quotation ended early. A run of spaces keeps its first and has the rest
    escaped: padding is how a value would push words of its own to the start of a
    terminal's next line.
    """
    out = []
    previous = ""
    for char in text[:limit]:
        if char in "\\'":
            out.append("\\" + char)
        elif char == " " and previous == " ":
            out.append("\\x20")
        elif _is_plain(char):
            out.append(char)
        else:
            out.append(_escape(char))
        previous = char
    quoted = "'" + "".join(out) + "'"
    if len(text) > limit:
        return "%s (truncated, %d characters)" % (quoted, len(text))
    return quoted


#: The most characters of a path or an address a sentence shows.
MAX_PATH = 400


def shown_path(path: str) -> str:
    """A file's path or an address, for a sentence. One word of ordinary
    characters stays as it is, to be read and copied; anything else is quoted as
    any untrusted value is — a folder's name can hold a space, a line break and a
    whole false sentence. A long one keeps both ends, the last being the file's
    own name."""
    if all(_is_plain(char) and char not in " '" for char in path):
        if len(path) <= MAX_PATH:
            return path
    elif len(path) <= MAX_PATH:
        return shown_text(path, MAX_PATH)
    half = MAX_PATH // 2
    return "%s...%s (truncated, %d characters)" % (
        shown_text(path[:half], half), shown_text(path[-half:], half), len(path))


def cut(text: str, limit: int = MAX_SHOWN) -> str:
    """``text`` cut at ``limit``, saying so, and not quoted: for a value already
    held to an alphabet that can say nothing — an OBJECT IDENTIFIER's digits and
    dots, a validated timestamp — and only its length is still the author's."""
    if len(text) <= limit:
        return text
    return "%s... (truncated, %d characters)" % (text[:limit], len(text))


def shown_integer(value: int) -> str:
    """``value`` in decimal, or its size when it is too wide to be one."""
    digits = getattr(value, "decimal_digits", 0)
    if digits:
        # canonical_json.OversizedInteger: a stand-in, whose width is not the number's.
        return "%s integer of %d digits" % ("a negative" if value < 0 else "an", digits)
    bits = value.bit_length()
    if bits <= MAX_INTEGER_BITS:
        return "%d" % value
    return "%s integer of %d bits" % ("a negative" if value < 0 else "an", bits)


def shown(value: Any, limit: int = MAX_SHOWN) -> str:
    """One untrusted value, of whatever type a parser gave it, for a sentence.

    A container is counted and never opened: what is inside one is as untrusted,
    as long and as deep as the publisher liked.
    """
    if isinstance(value, str):
        return shown_text(value, limit)
    if value is None or isinstance(value, (bool, float)):
        return repr(value)
    if isinstance(value, int):
        return shown_integer(value)
    if isinstance(value, (bytes, bytearray)):
        return shown_bytes(bytes(value))
    if isinstance(value, dict):
        return "{}" if not value else "{... %d member(s)}" % len(value)
    if isinstance(value, (list, tuple)):
        return "[]" if not value else "[... %d item(s)]" % len(value)
    return "a value of type %s" % shown_text(type(value).__name__)


def shown_bytes(data: bytes, limit: int = 64) -> str:
    """Lowercase hex of ``data``, whole up to ``limit`` bytes — a SHA-512 — and
    cut there, saying so. Never quoted: it is only ever ``[0-9a-f]``."""
    if len(data) <= limit:
        return data.hex()
    return "%s... (truncated, %d bytes)" % (data[:limit].hex(), len(data))


def shown_list(
    items: Iterable[Any],
    render: Callable[[Any], str] = shown,
    separator: str = ", ",
    limit: int = MAX_LISTED,
) -> str:
    """The first ``limit`` items, each through ``render``, and how many more."""
    listed = list(items)
    text = separator.join(render(item) for item in listed[:limit])
    if len(listed) > limit:
        text += "%sand %d more" % (separator, len(listed) - limit)
    return text


def safe_line(text: Any, limit: int = MAX_LINE) -> str:
    """One line of a report: this program's sentence, whatever it quotes.

    The backstop behind :func:`shown`. It leaves the marks this program's own
    sentences use alone and escapes everything else :func:`shown_text` would, so
    the result is one line of visible characters. A line past ``limit`` keeps its
    beginning and its end — the end being where a finding says what it means —
    and says how much was left out between them.
    """
    line = text if isinstance(text, str) else str(text)
    total = len(line)
    if total > limit:
        half = limit // 2
        line = "%s [... %d characters left out ...] %s" % (
            line[:half], total - 2 * half, line[-half:],
        )
    if line.isascii() and line.isprintable():
        return line
    return "".join(
        char if _is_plain(char) or char in _OWN_MARKS else _escape(char) for char in line
    )


def safe_json(value: Any) -> Any:
    """``value`` with every string in it, and every member name, through
    :func:`safe_line`. The structure and the numbers are untouched, except that an
    integer too wide to be written in decimal becomes the sentence that says so:
    ``json.dumps`` would raise on it."""
    if isinstance(value, str):
        return safe_line(value)
    if isinstance(value, dict):
        return {safe_line(key): safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [safe_json(item) for item in value]
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value.bit_length() <= MAX_INTEGER_BITS else shown_integer(value)
    return value
