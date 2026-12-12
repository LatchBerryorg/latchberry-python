"""pytest wrapper around the built-in self-test (shared vectors, lease cache, webhooks)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from latchberry import selftest  # noqa: E402


def test_selftest_passes():
    assert selftest.run(verbose=True) == 0
