"""Tests for archive validation, extraction, and detection."""

import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from archive_utils import detect, extract_tar, extract_zip, output_name, safe_host, valid_member


class ArchiveUtilsTests(unittest.TestCase):
    """Exercise archive helpers with small synthetic collections."""

    def test_safe_host_and_output_name(self):
        """Sanitize labels and strip supported archive suffixes."""
        self.assertEqual(safe_host(" case 01 "), "case_01")
        self.assertEqual(output_name(Path("host.tar.gz"), "unused"), "host")
        self.assertEqual(output_name(Path("host.ZIP"), "unused"), "host")

    def test_valid_member_rejects_traversal(self):
        """Reject absolute, parent-relative, and drive-qualified paths."""
        for name in ("../escape", "/absolute", "C:/Windows/file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                valid_member(name)

    def test_extract_zip_and_inventory(self):
        """Extract a validated ZIP and verify its resulting inventory."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "sample.zip"
            destination = root / "out"
            destination.mkdir()
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
                output.writestr("C/Windows/test.txt", b"test data")
            self.assertEqual(extract_zip(archive, destination, 10, 1024), (1, 9))
            self.assertEqual((destination / "C/Windows/test.txt").read_bytes(), b"test data")

    def test_tar_duplicate_is_rejected(self):
        """Reject duplicate TAR file destinations instead of overwriting."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "duplicate.tar"
            with tarfile.open(archive, "w") as output:
                for content in (b"one", b"two"):
                    info = tarfile.TarInfo("same.txt")
                    info.size = len(content)
                    output.addfile(info, io.BytesIO(content))
            with self.assertRaisesRegex(ValueError, "Duplicate TAR member"):
                extract_tar(archive, root / "out", 10, 1024)

    def test_detect_collections(self):
        """Detect representative KAPE ZIP and UAC TAR layouts."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            kape = root / "2026-01-01T010203_HOST_KAPE.zip"
            with zipfile.ZipFile(kape, "w") as output:
                output.writestr("C/Windows/test.txt", b"x")
            uac = root / "host.tar.gz"
            with tarfile.open(uac, "w:gz") as output:
                info = tarfile.TarInfo("[root]/var/log/test")
                info.size = 1
                output.addfile(info, io.BytesIO(b"x"))
            self.assertEqual(detect(kape), ("kape", "HOST"))
            self.assertEqual(detect(uac), ("uac", "host"))


if __name__ == "__main__":
    unittest.main()
