"""SPEC §5 — the RFC 6962 tree.

Three kinds of evidence here, deliberately layered:

1. **Structure restated with raw hashlib.** Small trees are computed in the test
   from §5.1's formulas directly (``SHA256(0x00 || b)``, ``SHA256(0x01 || l || r)``)
   rather than by calling the package. If the package and the restatement agree,
   two independent transcriptions of the prose agree.
2. **The RFC 6962 reference roots**, recalled from Certificate Transparency's own
   test data. These come from outside this project entirely, which is exactly
   what makes them worth having.
3. **Properties** — the forgery §5.3 exists to stop, and the CVE-2012-2459 shape
   §5 calls out — which no frozen digest could express.
"""

import hashlib
import unittest

from verifier.merkle import (
    MerkleError,
    empty_root,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    node_hash,
    split_point,
    verify_inclusion,
)


def raw_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def raw_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


#: The eight leaves of the CT reference test data.
CT_LEAVES = [
    b"",
    bytes.fromhex("00"),
    bytes.fromhex("10"),
    bytes.fromhex("2021"),
    bytes.fromhex("3031"),
    bytes.fromhex("40414243"),
    bytes.fromhex("5051525354555657"),
    bytes.fromhex("606162636465666768696a6b6c6d6e6f"),
]

#: Roots for the first n of those leaves, n = 0..8.
CT_ROOTS = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


class TestDefinitions(unittest.TestCase):
    def test_empty_root_is_sha256_of_the_empty_string(self):
        self.assertEqual(empty_root(), hashlib.sha256(b"").digest())
        self.assertEqual(empty_root().hex(), CT_ROOTS[0])

    def test_leaf_hash_is_domain_separated_with_zero(self):
        self.assertEqual(leaf_hash(b""), hashlib.sha256(b"\x00").digest())
        self.assertEqual(leaf_hash(b"").hex(), CT_ROOTS[1])

    def test_node_hash_is_domain_separated_with_one(self):
        left, right = raw_leaf(b"a"), raw_leaf(b"b")
        self.assertEqual(node_hash(left, right), hashlib.sha256(b"\x01" + left + right).digest())

    def test_domain_separation_means_a_node_is_never_a_leaf(self):
        # Without the prefixes, an internal node's preimage - two concatenated
        # child hashes - could be presented as a leaf.
        left, right = raw_leaf(b"a"), raw_leaf(b"b")
        self.assertNotEqual(node_hash(left, right), leaf_hash(left + right))

    def test_split_point_is_the_largest_power_of_two_strictly_below_n(self):
        self.assertEqual(split_point(2), 1)
        self.assertEqual(split_point(3), 2)
        self.assertEqual(split_point(4), 2)
        self.assertEqual(split_point(5), 4)
        self.assertEqual(split_point(8), 4)
        self.assertEqual(split_point(9), 8)
        for bad in (1, 0, -3):
            with self.assertRaises(MerkleError):
                split_point(bad)


class TestRootStructure(unittest.TestCase):
    def test_two_leaves_against_a_raw_restatement(self):
        hashes = [raw_leaf(b"a"), raw_leaf(b"b")]
        self.assertEqual(merkle_root(hashes), raw_node(hashes[0], hashes[1]))

    def test_three_leaves_promote_the_odd_node(self):
        hashes = [raw_leaf(b"a"), raw_leaf(b"b"), raw_leaf(b"c")]
        expected = raw_node(raw_node(hashes[0], hashes[1]), hashes[2])
        self.assertEqual(merkle_root(hashes), expected)

    def test_five_leaves_split_at_four(self):
        hashes = [raw_leaf(bytes([i])) for i in range(5)]
        left = raw_node(raw_node(hashes[0], hashes[1]), raw_node(hashes[2], hashes[3]))
        self.assertEqual(merkle_root(hashes), raw_node(left, hashes[4]))

    def test_a_lone_node_is_promoted_not_duplicated(self):
        # CVE-2012-2459: Bitcoin's tree duplicates a lone final node, which makes
        # two different leaf sets produce the same root. RFC 6962 must not.
        hashes = [raw_leaf(bytes([i])) for i in range(3)]
        self.assertNotEqual(merkle_root(hashes), merkle_root(hashes + [hashes[2]]))

    def test_the_root_is_a_function_of_order(self):
        hashes = [raw_leaf(b"a"), raw_leaf(b"b")]
        self.assertNotEqual(merkle_root(hashes), merkle_root(list(reversed(hashes))))

    def test_a_short_hash_cannot_enter_the_tree(self):
        with self.assertRaises(MerkleError):
            merkle_root([b"\x00" * 31])
        with self.assertRaises(MerkleError):
            node_hash(b"\x00" * 31, b"\x00" * 32)


class TestReferenceVectors(unittest.TestCase):
    """The RFC 6962 / Certificate Transparency reference roots."""

    def test_roots_for_zero_through_eight_leaves(self):
        for count, expected in enumerate(CT_ROOTS):
            hashes = [leaf_hash(data) for data in CT_LEAVES[:count]]
            self.assertEqual(merkle_root(hashes).hex(), expected, "n=%d" % count)


class TestInclusionProof(unittest.TestCase):
    def test_path_for_a_single_leaf_is_empty(self):
        hashes = [raw_leaf(b"a")]
        self.assertEqual(inclusion_proof(0, hashes), [])

    def test_path_for_two_leaves_is_the_sibling(self):
        hashes = [raw_leaf(b"a"), raw_leaf(b"b")]
        self.assertEqual(inclusion_proof(0, hashes), [hashes[1]])
        self.assertEqual(inclusion_proof(1, hashes), [hashes[0]])

    def test_closest_sibling_first_for_five_leaves(self):
        hashes = [raw_leaf(bytes([i])) for i in range(5)]
        # index 0 sits under ((0,1),(2,3)) with 4 promoted alongside.
        self.assertEqual(
            inclusion_proof(0, hashes),
            [hashes[1], raw_node(hashes[2], hashes[3]), hashes[4]],
        )

    def test_every_index_of_every_tree_up_to_nine_verifies(self):
        for size in range(1, 10):
            hashes = [raw_leaf(bytes([i])) for i in range(size)]
            root = merkle_root(hashes)
            for index in range(size):
                path = inclusion_proof(index, hashes)
                self.assertTrue(
                    verify_inclusion(hashes[index], index, size, path, root),
                    "size=%d index=%d" % (size, index),
                )

    def test_an_index_outside_the_tree_is_refused(self):
        hashes = [raw_leaf(b"a"), raw_leaf(b"b")]
        with self.assertRaises(MerkleError):
            inclusion_proof(2, hashes)


class TestVerifyInclusionRefusals(unittest.TestCase):
    def setUp(self):
        self.hashes = [raw_leaf(bytes([i])) for i in range(6)]
        self.root = merkle_root(self.hashes)
        self.path = inclusion_proof(2, self.hashes)

    def ok(self, **overrides):
        args = {
            "leaf": self.hashes[2],
            "index": 2,
            "tree_size": 6,
            "path": self.path,
            "expected_root": self.root,
        }
        args.update(overrides)
        return verify_inclusion(**args)

    def test_the_control_passes(self):
        self.assertTrue(self.ok())

    def test_a_wrong_index_fails(self):
        self.assertFalse(self.ok(index=3))

    def test_a_tampered_sibling_fails(self):
        tampered = list(self.path)
        tampered[0] = bytes(32)
        self.assertFalse(self.ok(path=tampered))

    def test_a_short_sibling_is_refused(self):
        # §5.3 - the length check is what stops a forged short "leaf".
        tampered = list(self.path)
        tampered[0] = tampered[0][:31]
        self.assertFalse(self.ok(path=tampered))

    def test_a_short_leaf_is_refused(self):
        self.assertFalse(self.ok(leaf=self.hashes[2][:31]))
        self.assertFalse(self.ok(leaf=b"\x01"))

    def test_a_sixty_four_byte_leaf_is_refused(self):
        # The concatenation of two child hashes must never be usable as a leaf.
        self.assertFalse(self.ok(leaf=self.hashes[0] + self.hashes[1]))

    def test_a_short_expected_root_is_refused(self):
        self.assertFalse(self.ok(expected_root=self.root[:16]))

    def test_the_root_comparison_is_full_length_not_a_prefix_match(self):
        # §5.3: "The comparison MUST be a full-length equality, not a prefix
        # match." A truncated expected_root is caught by the length check alone,
        # so it cannot show this. These two forgeries are the right length and
        # differ only outside a prefix, which is what a prefix comparison would
        # wave through.
        self.assertNotEqual(self.root[16:], bytes(16))
        self.assertFalse(self.ok(expected_root=self.root[:16] + bytes(16)))
        self.assertFalse(self.ok(expected_root=self.root[:31] + bytes([self.root[31] ^ 0xFF])))

    def test_a_zero_tree_size_is_refused(self):
        self.assertFalse(self.ok(tree_size=0))

    def test_an_index_at_or_beyond_the_tree_size_is_refused(self):
        self.assertFalse(self.ok(index=6, tree_size=6))
        self.assertFalse(self.ok(index=-1))

    def test_booleans_are_not_indices(self):
        self.assertFalse(self.ok(index=True))
        self.assertFalse(self.ok(tree_size=True))

    def test_a_path_longer_than_the_tree_can_justify_fails(self):
        self.assertFalse(self.ok(path=list(self.path) + [bytes(32)]))

    def test_a_truncated_path_fails(self):
        self.assertFalse(self.ok(path=list(self.path)[:-1]))


if __name__ == "__main__":
    unittest.main()
