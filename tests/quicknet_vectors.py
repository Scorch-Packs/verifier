"""Shared loaders and point builders for the ``test_quicknet_*`` modules.

Everything loaded here is public material from outside this project — see
``fixtures/quicknet/README.md`` for the source of every value. Nothing comes
from Scorch, and nothing is computed by the code under test: the builders below
use only the curve equation and the field modules' square roots, which the
field tests check independently.
"""

import json
import os
import random

from quicknet import curve, fields

FIXTURE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "fixtures", "quicknet")


def _load(name):
    with open(os.path.join(FIXTURE_DIR, name), encoding="utf-8") as fh:
        return json.load(fh)


VECTORS = _load("vectors.json")
RFC9380_G1_RO = _load("rfc9380-BLS12381G1_XMD-SHA-256_SSWU_RO_.json")
RFC9380_XMD_SHA256 = _load("rfc9380-expand_message_xmd_SHA256_38.json")

#: Fixed so that every run builds the same points and a failure reproduces.
SEED = 0x52DB9BA7


def rng(salt=0):
    return random.Random(SEED + salt)


#: Every search below succeeds on a draw with probability about 1/2 when the
#: arithmetic is right. The cap turns arithmetic that is wrong — a square root
#: that never fails, or never succeeds — into a failing test instead of a hung
#: one. (The first mutation run of this suite hung exactly that way.)
SEARCH_LIMIT = 256


def searched(what):
    return AssertionError("no %s in %d draws: the arithmetic under test is broken" % (what, SEARCH_LIMIT))


def random_point_on_e(r):
    """Some point of E(GF(p)) — almost surely NOT in G1 (the cofactor is ~2^126)."""
    for _ in range(SEARCH_LIMIT):
        x = r.randrange(fields.P)
        y = fields.fp_sqrt(curve.E1.rhs(x))
        if y is not None:
            return (x, y)
    raise searched("point of E")


def random_point_on_e2(r):
    """Some point of E'(GF(p^2)) — almost surely NOT in G2."""
    for _ in range(SEARCH_LIMIT):
        x = (r.randrange(fields.P), r.randrange(fields.P))
        y = fields.fp2_sqrt(curve.E2.rhs(x))
        if y is not None:
            return (x, y)
    raise searched("point of E'")


def x_not_on_e(r):
    """An x in GF(p) for which x^3 + 4 is not a square: no point of E has it."""
    for _ in range(SEARCH_LIMIT):
        x = r.randrange(fields.P)
        if fields.fp_sqrt(curve.E1.rhs(x)) is None:
            return x
    raise searched("x off E")


def x_not_on_e2(r):
    """An x in GF(p^2) for which x^3 + 4(u + 1) is not a square."""
    for _ in range(SEARCH_LIMIT):
        x = (r.randrange(fields.P), r.randrange(fields.P))
        if fields.fp2_sqrt(curve.E2.rhs(x)) is None:
            return x
    raise searched("x off E'")


def h(value):
    """Parse a vector's hex integer, which may be zero-padded."""
    return int(value, 16)
