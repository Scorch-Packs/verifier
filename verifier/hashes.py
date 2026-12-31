"""SPEC §2 — content hashes, and the §0 byte primitives every preimage is built from.

Two spellings of a content hash exist (§2.1): ``sha256:<64 hex>`` — the form
Scorch publishes — and bare ``<64 hex>``. Both are accepted wherever a hash is
read, normalising by stripping a leading ``sha256:``; **no other prefix is
stripped**. Where a hash goes into a binary encoding it is the 32 raw bytes,
never the hex text and never the prefix.

Hex is lowercase everywhere (§0). Uppercase hex is invalid input and is rejected
rather than normalised, so this module never calls ``.lower()`` on anything it is
asked to validate.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, NamedTuple, Optional, Tuple

from .canonical_json import SCJError, scj_bytes
from .display import shown, shown_list
from .report import CapabilityError

SHA256_PREFIX = "sha256:"
DIGEST_BYTES = 32

#: ``\Z`` and never ``$``, which also matches before ONE trailing line feed: a
#: value with one appended passed, and with an odd count of hex digits ahead of
#: it the even-length check passed too, so ``bytes.fromhex`` later raised out of
#: the run instead of the field being refused. Every value pattern in
#: this package is anchored the same way, and ``tests/test_canonical_spellings.py``
#: holds them to it.
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]*\Z")

#: The metadata object of §2.2 carries its own ``formatVersion``, and since SPEC
#: 1.22 two values of it are defined, each selecting a closed schema. Any other
#: integer from 1 is a version this build does not implement: a capability
#: failure, because a later version could add or rename a member and the SCJ
#: bytes — and therefore the hash — would differ.
METADATA_FORMAT_VERSIONS = (1, 2)

#: §2.2 step 2: a version is an integer ``1 <= n <= 2^53-1``.
_MAX_SAFE_INTEGER = 2 ** 53 - 1

_METADATA_V1_REQUIRED = ("formatVersion", "name", "rarity", "editionCap")
_METADATA_OPTIONAL = ("flavorText", "lore", "artist", "seriesLabel")
#: Version 2's four identity members (1.22), all required. The first and last
#: are never null; the middle two may be an explicit null. Absent is neither.
_METADATA_IDENTITY = ("cardCode", "family", "parallelOfCardCode", "seriesSlug")
_METADATA_NULLABLE_IDENTITY = ("family", "parallelOfCardCode")

#: version -> (required members, optional members). Each schema is closed: its
#: member set is exactly these names, compared code point for code point.
_METADATA_SCHEMAS = {
    1: (_METADATA_V1_REQUIRED, _METADATA_OPTIONAL),
    2: (_METADATA_V1_REQUIRED + _METADATA_IDENTITY, _METADATA_OPTIONAL),
}


class HashFormatError(ValueError):
    """A hash, or a hashable object, is not in the form the spec defines."""


# ---------------------------------------------------------------------------
# SHA-256
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# SPEC §0 — fixed-width integers and length prefixes
#
# "Both MUST reject a value outside their range rather than truncating."
# ---------------------------------------------------------------------------


def _require_int(value: Any, field: str) -> int:
    # bool is a subclass of int in Python. True would encode as 1 and silently
    # produce a valid-looking preimage, so it is refused by type.
    if isinstance(value, bool) or not isinstance(value, int):
        raise HashFormatError("%s must be an integer, got %s" % (field, shown(value)))
    return value


def u8(value: int, field: str = "u8") -> bytes:
    number = _require_int(value, field)
    if not 0 <= number <= 0xFF:
        raise HashFormatError("%s does not fit in one byte: %s" % (field, shown(number)))
    return bytes([number])


def u32(value: int, field: str = "u32") -> bytes:
    number = _require_int(value, field)
    if not 0 <= number <= 0xFFFFFFFF:
        raise HashFormatError("%s outside the range of a u32: %s" % (field, shown(number)))
    return number.to_bytes(4, "big")


def u64(value: int, field: str = "u64") -> bytes:
    number = _require_int(value, field)
    if not 0 <= number <= 0xFFFFFFFFFFFFFFFF:
        raise HashFormatError("%s outside the range of a u64: %s" % (field, shown(number)))
    return number.to_bytes(8, "big")


def lp(data: bytes, field: str = "lp") -> bytes:
    """SPEC §0 — length-prefixed bytes: ``u32(len(b)) || b``.

    ``len`` is the length in **bytes**, never in characters or code points. A
    caller passing a ``str`` is a bug, and is refused rather than encoded with
    whatever default codec is in scope.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise HashFormatError("%s must be bytes, got %s" % (field, type(data).__name__))
    data = bytes(data)
    return u32(len(data), field + " length") + data


# ---------------------------------------------------------------------------
# SPEC §2.1 — prefixed and bare forms
# ---------------------------------------------------------------------------


def require_lower_hex(text: Any, field: str, byte_length: int | None = None) -> str:
    """Validate lowercase, even-length hex. Uppercase is invalid input (§0)."""
    if not isinstance(text, str):
        raise HashFormatError("%s must be a string, got %s" % (field, type(text).__name__))
    if len(text) % 2 != 0:
        raise HashFormatError("%s is not even-length hex: %s" % (field, shown(text)))
    if not _LOWER_HEX_RE.match(text):
        if text.lower() != text and _LOWER_HEX_RE.match(text.lower()):
            raise HashFormatError(
                "%s is uppercase hex, which SPEC §0 makes invalid input everywhere; "
                "it is rejected rather than normalised: %s" % (field, shown(text))
            )
        raise HashFormatError("%s is not hex: %s" % (field, shown(text)))
    if byte_length is not None and len(text) != byte_length * 2:
        raise HashFormatError(
            "%s must be %d bytes (%d hex characters), got %d hex characters"
            % (field, byte_length, byte_length * 2, len(text))
        )
    return text


def strip_hash_prefix(text: Any, field: str) -> str:
    """Strip a leading ``sha256:`` if present. Strip nothing else (§2.1)."""
    if not isinstance(text, str):
        raise HashFormatError("%s must be a string, got %s" % (field, type(text).__name__))
    if text.startswith(SHA256_PREFIX):
        return text[len(SHA256_PREFIX):]
    if ":" in text:
        raise HashFormatError(
            "%s carries a prefix that is not 'sha256:'; only that one may be "
            "stripped (§2.1): %s" % (field, shown(text))
        )
    return text


def normalize_content_hash(text: Any, field: str) -> str:
    """Accept either spelling, return bare lowercase hex of exactly 32 bytes.

    §2.1 permits both spellings for the two CONTENT hash fields only —
    ``artworkContentHash`` and ``metadataContentHash``. Every other hex field
    goes through :func:`require_bare_hash`.
    """
    bare = strip_hash_prefix(text, field)
    return require_lower_hex(bare, field, DIGEST_BYTES)


#: The ten hex fields §2.1 names as bare-only, plus ``attestedHash``, which the
#: same sentence covers without naming ("**Every other hex field is bare,
#: always**"). Written out so a reader can check the call sites against the
#: specification's own list rather than against this module's habits:
#:
#:     entryHash, prevEntryHash, merkleRoot, holderCommitment, salt, leafHash,
#:     every auditPath element, leafSetSha256, certificateChain.sha256,
#:     leafNonce
#:
#: ``leafNonce`` since 1.18: a leaf-format-4 leaf's 32-byte nonce (§3.2, §6.2m),
#: which is not a digest of anything and has one spelling.
BARE_ONLY_FIELDS = (
    "entryHash",
    "prevEntryHash",
    "merkleRoot",
    "holderCommitment",
    "salt",
    "leafHash",
    "auditPath",
    "leafSetSha256",
    "certificateChain.sha256",
    "leafNonce",
)


def require_bare_hex(text: Any, field: str, byte_length: int | None = None) -> str:
    """A hex field §2.1 says is bare-only, so a ``sha256:`` prefix is an error.

    §2.1 names ten of them — see :data:`BARE_ONLY_FIELDS` — and gives the
    reason: §6.4's link check is a plain string equality, so one prefixed
    ``prevEntryHash`` beside an unprefixed ``entryHash`` reports a link mismatch
    on a perfectly intact chain.

    ``byte_length`` is left open for ``salt``, which §6.1 fixes only at a
    **minimum** of 16 bytes. Every other bare-only field is 32 bytes — a digest,
    or since 1.18 a leaf's nonce — and goes through :func:`require_bare_hash`.

    **Two rounds of review found this rule reaching fewer fields than its own
    docstring named.** Round one wrote the refusal and called it from three
    places in ``chain.py``; round two measured a prefixed ``leafHash``, a
    prefixed ``holderCommitment`` and a prefixed leaf-set ``entryHash`` all
    being accepted. The same defect one layer up from where it was noticed. It
    is now called from every site that reads one of the fields above, and
    ``tests/test_bare_only_fields.py`` walks the list rather than sampling it.
    """
    if isinstance(text, str) and text.startswith(SHA256_PREFIX):
        raise HashFormatError(
            "%s carries a %r prefix. §2.1 allows that spelling only on artworkContentHash "
            "and metadataContentHash; every other hex field is bare, and a prefixed one is a "
            "malformed document." % (field, SHA256_PREFIX)
        )
    if isinstance(text, str) and ":" in text:
        raise HashFormatError(
            "%s carries a prefix, and §2.1 permits no prefix at all on this field: %s"
            % (field, shown(text))
        )
    return require_lower_hex(text, field, byte_length)


def require_bare_hash(text: Any, field: str) -> str:
    """:func:`require_bare_hex` for a field that is a 32-byte digest."""
    return require_bare_hex(text, field, DIGEST_BYTES)


def hash_to_bytes32(text: Any, field: str) -> bytes:
    """The 32 raw bytes a binary encoding uses (§2.1, §3.2).

    A malformed hash would encode as fewer bytes and silently change the leaf,
    which is exactly what §3.2 requires an encoder to refuse — so the length is
    checked, by :func:`normalize_content_hash`, which is handed ``DIGEST_BYTES``
    and refuses anything else before this function sees it.

    **There used to be a second length check here, guarded by a comment saying
    it was unreachable and kept "because §5.3 is explicit".** It was unreachable,
    and a guard that cannot fire is not a guard — it is a sentence claiming a
    check that no mutation could ever kill. §5.3's requirement is enforced where
    §5.3 puts it, on every tree operand, by ``merkle._require_digest`` and by
    ``merkle.verify_inclusion``; both of those can and do fire.
    """
    return bytes.fromhex(normalize_content_hash(text, field))


def prefixed(bare_hex: str) -> str:
    """The published spelling: ``sha256:`` followed by 64 hex characters."""
    return SHA256_PREFIX + bare_hex


# ---------------------------------------------------------------------------
# SPEC §2.2 — metadata content hash
#
# Two closed schemas since 1.22, selected by the object's OWN formatVersion, and
# one formula for both. The order in which §2.2's questions are asked decides
# what an object is called, so it is fixed and this section follows it step by
# step:
#
#   1. object      — not a JSON object                       -> malformed
#   2. version     — formatVersion absent, or not an integer
#                    1 <= n <= 2^53-1                          -> malformed
#   3. capability  — a version other than 1 or 2              -> unsupported,
#                    and NOTHING below is asked
#   4. schema      — the closed member set, every required
#                    member, every type, and at version 2 the
#                    non-empty rule                            -> malformed
#   5. bytes       — no SCJ serialization (§1 rules 5 and 8)  -> malformed
#   6. hash        — SHA256 of those bytes: recomputed
#
# Malformed is integrity, the supplied object's own; unsupported is capability.
# Neither is ever rendered as the other, and neither is a match or a mismatch.
# ---------------------------------------------------------------------------


class MetadataMalformed(HashFormatError):
    """§2.2 steps 1, 2, 4 and 5: the supplied object is refused, no hash computed.

    Integrity — the object's own defect, never the leaf's, the entry's or the
    chain's. ``members`` names the member (or members) refused, ``schema_version``
    the version whose schema was applied (``None`` at steps 1 and 2, where no
    schema was selected), and ``step`` the question that failed. A subclass of
    :class:`HashFormatError`, which is what every caller already handles a
    refused object as.
    """

    def __init__(
        self,
        message: str,
        members: Tuple[str, ...] = (),
        schema_version: Optional[int] = None,
        step: int = 4,
    ) -> None:
        super().__init__(message)
        self.members = tuple(members)
        self.schema_version = schema_version
        self.step = step


class MetadataUnsupported(CapabilityError):
    """§2.2 step 3: a ``formatVersion`` this build does not implement.

    Capability. No schema rule was applied to the object, so nothing about it is
    missing, ill-typed, empty or unknown — this program simply cannot say what
    that version requires.
    """

    def __init__(self, message: str, version: int) -> None:
        super().__init__(message, where="metadata")
        self.version = version


def _schema_text(version: Optional[int]) -> str:
    if version is None:
        return "no schema was selected"
    return "the metadata formatVersion %d schema was applied" % version


def metadata_schema_version(metadata: Any) -> int:
    """§2.2 steps 1–3: the schema version the object's own ``formatVersion`` selects.

    The version comes from the object and from nowhere else — not the entry's
    format, not the newest version defined, not whichever schema the object
    happens to fit (§0.3). A value that is not an integer from 1 is no version,
    and the object is malformed: never read as 1, or as 2, by default.

    ``2.0`` is not an integer here, as it was not at version 1 before 1.22: an
    ordinary JSON parser hands it back as a float, and this package has always
    refused a float ``formatVersion``. 1.22 does not move that.
    """
    if not isinstance(metadata, dict):
        raise MetadataMalformed(
            "card metadata must be a JSON object (§2.2 step 1); no schema was selected",
            members=(),
            schema_version=None,
            step=1,
        )
    if "formatVersion" not in metadata:
        raise MetadataMalformed(
            "card metadata has no formatVersion, so no schema can be selected (§2.2 step 2). "
            "It is not read as version 1 or as version 2 by default",
            members=("formatVersion",),
            schema_version=None,
            step=2,
        )
    version = metadata["formatVersion"]
    # bool is a subclass of int in Python: true is not version 1.
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or not 1 <= version <= _MAX_SAFE_INTEGER
    ):
        raise MetadataMalformed(
            "metadata formatVersion must be an integer from 1 to 2^53-1, got %s; that is "
            "no version, so no schema was selected (§2.2 step 2)" % shown(version),
            members=("formatVersion",),
            schema_version=None,
            step=2,
        )
    if version not in METADATA_FORMAT_VERSIONS:
        raise MetadataUnsupported(
            "card metadata declares formatVersion %d; this build does not implement card "
            "metadata format %d (it implements %s). The record may be perfectly intact — "
            "this verifier cannot reproduce its bytes, and applied no schema rule to it."
            % (version, version, " and ".join(str(v) for v in METADATA_FORMAT_VERSIONS)),
            version=version,
        )
    return version


def _require_text(metadata: Dict[str, Any], key: str, version: int) -> None:
    if not isinstance(metadata[key], str):
        raise MetadataMalformed(
            "metadata %s must be a string, got %s; %s (§2.2)"
            % (key, type(metadata[key]).__name__, _schema_text(version)),
            members=(key,),
            schema_version=version,
        )


def validate_metadata(metadata: Any) -> Dict[str, Any]:
    """§2.2 steps 1–4. Refuses rather than coerces; returns the object unchanged.

    Raises :class:`MetadataMalformed` (a :class:`HashFormatError`) for a refused
    object and :class:`MetadataUnsupported` (a :class:`CapabilityError`) for a
    version this build does not implement — and in that case no schema rule has
    been applied, so an object of an undefined version that lacks ``name`` is
    unsupported, not malformed (§13.27's MU02).

    ``editionCap`` is **required and nullable**, at both versions. An absent key,
    an explicit ``null`` and ``0`` are three different documents that hash
    differently; only explicit ``null`` is valid for an open edition, and ``0`` is
    invalid outright. Absence is an error here rather than a default.

    At version 2 the four identity members are required too. ``cardCode`` and
    ``seriesSlug`` are strings, ``family`` and ``parallelOfCardCode`` a string or
    an explicit ``null``, and a string in any of the four is not ``""``. That is
    all: no pattern, no length, and no relation between members or between
    objects — a verifier that added one would refuse an object the hash commits.
    Nothing is trimmed, so ``" "`` is non-empty. The non-empty rule is the
    identity members' alone; ``name``, ``rarity`` and the optional text members
    may be empty at either version.
    """
    version = metadata_schema_version(metadata)
    required, optional = _METADATA_SCHEMAS[version]

    # Closed member set. Compared exactly: `seriesslug` is not `seriesSlug`.
    unknown = sorted(set(metadata) - set(required) - set(optional))
    if unknown:
        raise MetadataMalformed(
            "card metadata carries keys the formatVersion %d schema does not define: %s. "
            "They would be hashed, so the object cannot be reconstructed with confidence; "
            "%s (§2.2)" % (version, shown_list(unknown), _schema_text(version)),
            members=tuple(unknown),
            schema_version=version,
        )

    missing = [key for key in required if key not in metadata]
    if missing:
        raise MetadataMalformed(
            "card metadata is missing the required key(s) %s; an absent key is not the same "
            "document as an explicit null, and is never defaulted; %s (§2.2)"
            % (", ".join(repr(key) for key in missing), _schema_text(version)),
            members=tuple(missing),
            schema_version=version,
        )

    for key in ("name", "rarity"):
        _require_text(metadata, key, version)

    cap = metadata["editionCap"]
    if cap is not None:
        if isinstance(cap, bool) or not isinstance(cap, int):
            raise MetadataMalformed(
                "editionCap must be a positive integer or null; %s (§2.2)"
                % _schema_text(version),
                members=("editionCap",),
                schema_version=version,
            )
        if cap <= 0:
            raise MetadataMalformed(
                "editionCap %s is invalid; 0 is invalid outright and only an explicit "
                "null means an open edition; %s (§2.2)" % (shown(cap), _schema_text(version)),
                members=("editionCap",),
                schema_version=version,
            )

    for key in optional:
        if key in metadata:
            if metadata[key] is None:
                raise MetadataMalformed(
                    "the optional text field %r is omitted when absent, never emitted "
                    "as null; null and absent hash differently; %s (§2.2)"
                    % (key, _schema_text(version)),
                    members=(key,),
                    schema_version=version,
                )
            _require_text(metadata, key, version)

    if version == 2:
        for key in _METADATA_IDENTITY:
            value = metadata[key]
            if value is None:
                if key in _METADATA_NULLABLE_IDENTITY:
                    continue
                raise MetadataMalformed(
                    "metadata %s may not be null: only family and parallelOfCardCode are "
                    "nullable; %s (§2.2)" % (key, _schema_text(version)),
                    members=(key,),
                    schema_version=version,
                )
            if not isinstance(value, str):
                raise MetadataMalformed(
                    "metadata %s must be a string%s, got %s, which is not converted; %s (§2.2)"
                    % (
                        key,
                        " or null" if key in _METADATA_NULLABLE_IDENTITY else "",
                        type(value).__name__,
                        _schema_text(version),
                    ),
                    members=(key,),
                    schema_version=version,
                )
            if value == "":
                raise MetadataMalformed(
                    "metadata %s is the empty string; an identity member that is a string "
                    "holds at least one code point, and \"\" is not a spelling of null; "
                    "%s (§2.2)" % (key, _schema_text(version)),
                    members=(key,),
                    schema_version=version,
                )
    return metadata


def metadata_scj_bytes(metadata: Any) -> bytes:
    """§2.2 steps 1–5: the exact bytes hashed.

    An object that passes :func:`validate_metadata` can still have no SCJ
    serialization: a string carrying an unpaired surrogate (§1.8), which a JSON
    ``\\ud800`` escape delivers, or an ``editionCap`` beyond ±(2^53−1) (§1.5) —
    an ``editionCap`` of 2^53 is a positive integer, satisfies step 4 and fails
    here. SCJ refuses both, and the refusal is raised as a malformed object
    naming the member: there are no bytes to hash, and none are made by
    escaping, replacing or dropping anything.
    """
    validated = validate_metadata(metadata)
    version = validated["formatVersion"]
    try:
        return scj_bytes(validated)
    except SCJError as exc:
        culprits = []
        for key in sorted(validated):
            try:
                scj_bytes(validated[key])
            except SCJError:
                culprits.append(key)
        raise MetadataMalformed(
            "card metadata has no SCJ serialization, so no metadataContentHash can be "
            "recomputed from it (member %s; %s): %s"
            % (", ".join(culprits) or "unknown", _schema_text(version), exc),
            members=tuple(culprits),
            schema_version=version,
            step=5,
        ) from exc


def metadata_content_hash(metadata: Any) -> str:
    """``"sha256:" || hex(SHA256(SCJ(metadata)))`` — the published spelling.

    The same formula at both versions (§2.2 step 6). The version is a member of
    the object, so it is inside the bytes, and no version-1 object shares bytes
    with a version-2 one.
    """
    return prefixed(sha256_hex(metadata_scj_bytes(metadata)))


#: §2.2's four outcomes for one object and one committed value, never merged.
MATCH = "match"
MISMATCH = "mismatch"
UNSUPPORTED = "unsupported"
MALFORMED = "malformed"


class MetadataComparison(NamedTuple):
    """One object held to one committed value (§2.2, §12's C6).

    ``outcome`` is exactly one of :data:`MATCH`, :data:`MISMATCH`,
    :data:`UNSUPPORTED` and :data:`MALFORMED`. ``recomputed`` is the
    recomputed hash in its published spelling, and ``None`` unless the object
    was recomputed — an object that was not recomputed was not compared, and is
    neither a match nor a mismatch. ``schema_version`` is the version whose
    schema was applied (for an unsupported object, the version it declares,
    to which no schema was applied). ``committed`` is the committed value, bare.
    """

    outcome: str
    committed: str
    recomputed: Optional[str]
    schema_version: Optional[int]
    reason: str


def compare_metadata(metadata: Any, committed: Any, field: str = "committed value") -> MetadataComparison:
    """Recompute ``metadata``'s hash and compare it with ``committed`` (§2.2).

    The committed value is checked FIRST: one that is not a content hash in
    §2.1's form — uppercase, another length, another prefix — is refused with
    :class:`HashFormatError` before anything is compared, because that is the
    value's defect and none of the four outcomes. Either of §2.1's spellings is
    accepted, and the two sides are compared as 32 bytes.

    A **mismatch** is a statement about the pair: the supplied object is not the
    object those 32 bytes commit. It does not say which side is wrong, and it is
    no finding about the leaf, the entry or the chain carrying the value. A
    **match** shows what was committed, not that it is true (§11.17).
    """
    bare_committed = normalize_content_hash(committed, field)
    try:
        digest = metadata_content_hash(metadata)
    except MetadataUnsupported as exc:
        return MetadataComparison(UNSUPPORTED, bare_committed, None, exc.version, exc.message)
    except HashFormatError as exc:
        version = getattr(exc, "schema_version", None)
        return MetadataComparison(MALFORMED, bare_committed, None, version, str(exc))
    version = metadata["formatVersion"]
    if bytes.fromhex(digest[len(SHA256_PREFIX):]) == bytes.fromhex(bare_committed):
        return MetadataComparison(
            MATCH,
            bare_committed,
            digest,
            version,
            "the object, held to the metadata formatVersion %d schema, hashes to the "
            "committed value" % version,
        )
    return MetadataComparison(
        MISMATCH,
        bare_committed,
        digest,
        version,
        "the object, held to the metadata formatVersion %d schema, hashes to %s, not to the "
        "committed value sha256:%s: it is not the object those 32 bytes commit (which side "
        "differs is not shown)" % (version, digest, bare_committed),
    )


# ---------------------------------------------------------------------------
# SPEC §2.3 — artwork content hash
# ---------------------------------------------------------------------------


def artwork_content_hash(artwork: bytes) -> str:
    """Hashed over the exact bytes served, never over a URL (§2.3)."""
    if not isinstance(artwork, (bytes, bytearray)):
        raise HashFormatError("artwork must be bytes")
    return prefixed(sha256_hex(bytes(artwork)))
