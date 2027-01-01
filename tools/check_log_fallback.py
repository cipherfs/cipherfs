"""Check complete log replay after removing an ordinary checkpoint catalogue."""
import os
from pathlib import Path
import unittest

import recover


class LogFallback(unittest.TestCase):
    def test_every_file(self):
        root = Path(os.environ["CIPHERFS_LOG_FALLBACK"])
        store = recover.Store(str(root / "store"),
                              recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                              trust_anchor=recover.parse_init_info_trust_anchor(
                                  (root / "init-info.json").read_bytes()))
        self.assertEqual(store.admitted_anchors, [])
        self.assertEqual(store.partial_reasons, [])
        files = {path: store.read(version) for path, version, _ in store.current_files()}
        expected = {f"before/{index:03}": b"covered by checkpoint" for index in range(32)}
        expected["after"] = b"signed suffix"
        self.assertEqual(files, expected)


if __name__ == "__main__":
    unittest.main()
