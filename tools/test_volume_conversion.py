"""The frozen independent reader exports a natively converted directory unchanged."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class VolumeConversionTests(unittest.TestCase):
    def test_converted_store_exports_with_the_unchanged_core_reader(self):
        root = Path(os.environ["CIPHERFS_VOLUME_CONVERSION_FIXTURE_PATH"])
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        descriptor = json.loads((root / "store/cipherfs-volume.json").read_bytes())
        self.assertEqual(descriptor["copies"], 1)
        self.assertEqual(descriptor["volumes"], [
            {"volume_id": descriptor["volume_id"], "detached": False}])
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "export"
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
                fixture / "recovery-key.txt").read_text().strip())
            completed = subprocess.run([
                sys.executable, str(Path(__file__).with_name("recover.py")),
                "export-store", str(root / "store"), str(output),
                "--trust-anchor", str(fixture / "init-info.json"),
            ], env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                        for path in (fixture / "plaintext").rglob("*") if path.is_file()}
            actual = {path.relative_to(output): path.read_bytes()
                      for path in output.rglob("*") if path.is_file()}
            self.assertEqual(actual, expected)
            for path in (fixture / "empty-directories.txt").read_text().splitlines():
                self.assertTrue((output / path).is_dir(), path)


if __name__ == "__main__":
    unittest.main()
