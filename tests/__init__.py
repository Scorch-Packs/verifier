"""Marks ``tests`` as a package so ``python -m unittest discover`` finds it.

Without this file, discovery started at the repository root walks past
``tests/`` without importing anything — it ran zero tests and exited 0, which
is the worst possible failure mode for a test harness. The only invocation that
worked was ``discover -s tests``.

The suite's modules import the shared builders as ``from fixtures import ...``,
which resolves only when this directory is itself on ``sys.path`` — true under
``-s tests`` (discovery puts the start directory first) but not under root
discovery. Putting it there here keeps both invocations working and leaves every
test module's imports exactly as they were.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
