"""The tracked dev-chain artifacts must still verify.

Every other test in this suite builds its own inputs, which is what makes them
precise: a hand-assembled chain can be made to fail in exactly one way. The
cost is that nothing pins the one input this repository actually carries --
``fixtures/dev-chain``, dumped from the Scorch dev chain and cited by the README
as the thing to run the verifier against. A change that quietly stopped
accepting it would leave the whole suite green.

So this goes through ``main`` rather than ``verify_artifacts``: the argument
parsing, the directory load and the rendered report are the path a reader takes,
and the verdict line is what they read. The fixtures are read where they sit; no
part of them is restated here.
"""

import contextlib
import io
import os
import unittest

from verifier.__main__ import main

DEV_CHAIN = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fixtures",
    "dev-chain",
)


class TestDevChainFixtures(unittest.TestCase):
    def test_the_tracked_dev_chain_still_verifies(self):
        self.assertTrue(
            os.path.isdir(DEV_CHAIN),
            "fixtures/dev-chain is tracked regression data and must be present",
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["--dir", DEV_CHAIN])
        output = buffer.getvalue()
        self.assertEqual(code, 0, output)
        self.assertIn("VERDICT: VERIFIED", output)


if __name__ == "__main__":
    unittest.main()
