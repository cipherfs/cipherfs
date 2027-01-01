"""Compare the private ordering hint with actual signed publication witnesses."""
import json
import os
from pathlib import Path
import unittest

import recover
from test_recover import bytes_field, varint


@unittest.skipUnless(os.environ.get("CIPHERFS_VERSION_SOURCE_FIXTURE_PATH"),
                     "requires the actual native repeated-VersionId fixture")
class VersionSourceTests(unittest.TestCase):
    def test_comparison_and_provenance_are_independently_authenticated(self):
        root = Path(os.environ["CIPHERFS_VERSION_SOURCE_FIXTURE_PATH"])
        expected = json.loads((root / "expected.json").read_text())
        vault = recover.Vault(str(root / "vault"), password="pw")
        version = vault.version(bytes.fromhex(expected["repeated_version_id_hex"]))
        self.assertEqual(version.time_ms, expected["provenance_time_epoch_ms"])
        self.assertEqual(version.comparison_source[0], expected["comparison_time_epoch_ms"])
        vault.verify_carrier(version)
        shown = dict((path, current) for path, current, _ in vault.current_files())
        self.assertEqual(shown["key"].id.hex(), expected["expected_version_id_hex"])
        location = vault.rows.get("version_locations", version.id).message(10)
        # A sealed hint cannot invent an earlier time or a different source epoch.
        for epoch, time_ms in ((location.bytes(1), location.uint(4) - 1),
                               (bytes([1]) * 32, location.uint(4))):
            value = recover.Message(bytes_field(1, epoch) + bytes_field(2, location.bytes(2))
                + varint(3 << 3) + varint(location.uint(3))
                + varint(4 << 3) + varint(time_ms)
                + varint(5 << 3) + varint(location.uint(5)))
            with self.assertRaises(recover.FormatError):
                vault._check_comparison_source(version, value)


if __name__ == "__main__":
    unittest.main()
