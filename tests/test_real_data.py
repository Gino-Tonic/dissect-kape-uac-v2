"""Opt-in smoke tests for the large local evidence corpus."""

import os
import unittest
from pathlib import Path

from archive_utils import output_name, validate_zip


@unittest.skipUnless(os.getenv("RUN_REAL_DATA_TESTS") == "1", "real corpus tests are opt-in")
class RealDataTests(unittest.TestCase):
    """Validate collection metadata using archives mounted at /test_data."""

    root = Path(os.getenv("TEST_DATA", "/test_data"))

    def test_kape_archive(self):
        """Validate the real KAPE archive and its Deflate64 inventory."""
        archive = self.root / "2026-10-27T155120_CASE001_KAPE.zip"
        files, total = validate_zip(archive, 1_000_000, 200 * 1024**3)
        self.assertGreater(len(files), 4_000)
        self.assertGreater(total, 0)
        self.assertEqual(output_name(archive, "unused"), "2026-10-27T155120_CASE001_KAPE")

    def test_uac_archive(self):
        """Check the extension-free output name for the real UAC archive."""
        archive = self.root / "uac-bytebender2-linux-20261030221231.tar.gz"
        self.assertEqual(output_name(archive, "unused"), "uac-bytebender2-linux-20261030221231")


if __name__ == "__main__":
    unittest.main()
