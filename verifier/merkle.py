"""SPEC §5 — the Merkle tree. RFC 6962, unmodified.

Two properties make it safe and both are things a naive implementation gets
wrong:

* **Domain separation.** Leaves are hashed with a ``0x00`` prefix and internal
  nodes with ``0x01``. Without it an attacker presents an internal node's
  preimage — two concatenated child hashes — as though it were a leaf, and
  produces a valid inclusion proof for data that was never in the tree.
* **Odd nodes are promoted, never duplicated.** Bitcoin's tree duplicates a lone
  final node, which makes two *different* leaf sets produce the *same* root
  (CVE-2012-2459). RFC 6962 splits at the largest power of two strictly below
  ``n`` and carries the remainder up unchanged, so the leaf count is
  structurally part of the root.
"""

from __future__ import annotations

from typing import List, Sequence

from .display import shown
from .hashes import sha256

DIGEST_BYTES = 32

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class MerkleError(ValueError):
    """A tree operation was given something that is not a 32-byte hash."""


def empty_root() -> bytes:
    """SPEC §5.1 — ``SHA256("")``, the hash of the empty byte string."""
    return sha256(b"")


def _require_digest(value: bytes, field: str) -> bytes:
    """SPEC §5.3 — every hash is required to be exactly 32 bytes.

    This is load-bearing and MUST NOT be dropped. ``nodeHash`` concatenates
    ``0x01 || left || right`` with no length prefix, so a 64-byte concatenation
    can be re-split at any point and still reproduce a genuine internal node —
    and therefore a genuine published root. Without the length check, a one-byte
    "leaf" that is the leaf hash of no card can be made to verify against a real
    root.
    """
    if not isinstance(value, (bytes, bytearray)):
        raise MerkleError("%s must be bytes, got %s" % (field, type(value).__name__))
    if len(value) != DIGEST_BYTES:
        raise MerkleError(
            "%s must be exactly %d bytes, got %d — a short hash is how a forged "
            "'leaf' is made to verify against a real root (§5.3)"
            % (field, DIGEST_BYTES, len(value))
        )
    return bytes(value)


def leaf_hash(encoded_leaf: bytes) -> bytes:
    """SPEC §5.1 — ``SHA256(0x00 || b)`` where ``b`` is ``encodeLeaf(...)``."""
    if not isinstance(encoded_leaf, (bytes, bytearray)):
        raise MerkleError("encoded leaf must be bytes")
    return sha256(LEAF_PREFIX + bytes(encoded_leaf))


def node_hash(left: bytes, right: bytes) -> bytes:
    """SPEC §5.1 — ``SHA256(0x01 || l || r)``, both children exactly 32 bytes."""
    return sha256(
        NODE_PREFIX + _require_digest(left, "left child") + _require_digest(right, "right child")
    )


def split_point(n: int) -> int:
    """SPEC §5.1 — the largest power of two strictly less than ``n``. n > 1."""
    if isinstance(n, bool) or not isinstance(n, int):
        raise MerkleError("split point needs an integer")
    if n <= 1:
        raise MerkleError("split point is only defined for n > 1, got %d" % n)
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root(hashes: Sequence[bytes]) -> bytes:
    """SPEC §5.1. Takes **leaf hashes**, never raw leaves.

    Handing this raw leaf bytes would reintroduce the domain-separation hole
    through the front door, so every element is length-checked on the way in.
    """
    if len(hashes) == 0:
        return empty_root()
    if len(hashes) == 1:
        return _require_digest(hashes[0], "leaf hash")
    k = split_point(len(hashes))
    return node_hash(merkle_root(hashes[0:k]), merkle_root(hashes[k:]))


def inclusion_proof(index: int, hashes: Sequence[bytes]) -> List[bytes]:
    """SPEC §5.2 — RFC 6962's ``PATH(m, D[n])``, **closest sibling first**."""
    if isinstance(index, bool) or not isinstance(index, int):
        raise MerkleError("index must be an integer")
    if not 0 <= index < len(hashes):
        raise MerkleError(
            "index %s is outside a tree of %d leaves" % (shown(index), len(hashes))
        )
    if len(hashes) == 1:
        return []
    k = split_point(len(hashes))
    if index < k:
        return inclusion_proof(index, hashes[0:k]) + [merkle_root(hashes[k:])]
    return inclusion_proof(index - k, hashes[k:]) + [merkle_root(hashes[0:k])]


def verify_inclusion(
    leaf: bytes,
    index: int,
    tree_size: int,
    path: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """SPEC §5.3, transcribed.

    ``treeSize`` bounds the walk; it does **not** uniquely pin the tree. Trees of
    different sizes can share a path shape at a given index, so a lied-about
    ``treeSize`` will often recompute the same answer. **The root is what pins
    the tree.**

    Returns a bool rather than raising: a failed proof is an answer, and the
    caller decides how to word it.
    """
    if isinstance(index, bool) or not isinstance(index, int):
        return False
    if isinstance(tree_size, bool) or not isinstance(tree_size, int):
        return False
    if index < 0 or tree_size <= 0 or index >= tree_size:
        return False
    if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != DIGEST_BYTES:
        return False
    if not isinstance(expected_root, (bytes, bytearray)) or len(expected_root) != DIGEST_BYTES:
        return False
    for sibling in path:
        if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != DIGEST_BYTES:
            return False

    fn = index
    sn = tree_size - 1
    r = bytes(leaf)

    for sibling in path:
        if sn == 0:
            # The path is longer than a tree of this size can justify.
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(sibling, r)
            while fn != 0 and fn % 2 == 0:
                fn //= 2
                sn //= 2
        else:
            r = node_hash(r, sibling)
        fn //= 2
        sn //= 2

    # sn > 0 means the path never reached the root. The comparison is a
    # full-length equality, never a prefix match (§5.3).
    return sn == 0 and r == bytes(expected_root)
