"""Tests for processing pipeline helpers."""

import json
import tempfile
import unittest
from pathlib import Path

from processing import collapse_collection_root, output_is_complete


class ProcessingTests(unittest.TestCase):
    """Exercise completion detection and collection layout handling."""

    def test_output_is_complete(self):
        """Require matching source metadata and a finished manifest."""
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            source = destination / "source.zip"
            source.touch()
            (destination / "source.json").write_text(json.dumps({"source_name": source.name}))
            (destination / "manifest.json").write_text(json.dumps({"finished_at": "now"}))
            self.assertTrue(output_is_complete(destination, source))

    def test_collapse_single_enclosing_directory(self):
        """Collapse one wrapper directory but preserve a KAPE C root."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrapper = root / "wrapper"
            wrapper.mkdir()
            self.assertEqual(collapse_collection_root(root), wrapper)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "C").mkdir()
            self.assertEqual(collapse_collection_root(root), root)


if __name__ == "__main__":
    unittest.main()
