import hashlib
from pathlib import Path
import tempfile
import unittest
from worker import read_verified


class VerifiedReadTests(unittest.TestCase):
    def test_hash_and_limits(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "файл.exe"
            data = b"MZ" + b"example" * 10
            p.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            self.assertEqual(read_verified(p, digest, 100), (data, digest))
            with self.assertRaisesRegex(ValueError, "ml_size_limit"):
                read_verified(p, digest, 10)
            with self.assertRaisesRegex(ValueError, "file_hash_changed"):
                read_verified(p, "0" * 64, 100)
            p.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "file_hash_changed"):
                read_verified(p, digest, 100)

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a"
            p.write_bytes(b"MZ")
            link = Path(d) / "b"
            try:
                link.symlink_to(p)
            except OSError:
                self.skipTest("symlinks are unavailable")
            with self.assertRaisesRegex(ValueError, "link_reparse"):
                read_verified(link, hashlib.sha256(b"MZ").hexdigest(), 100)


if __name__ == "__main__":
    unittest.main()
