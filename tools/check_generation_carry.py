"""Authenticate native compaction runs before and after each binary carry."""
import os
from pathlib import Path
import unittest

import recover


class GenerationCarryTests(unittest.TestCase):
    def test_interrupted_publication_preserves_previous_root(self):
        source = Path(os.environ["CIPHERFS_GENERATION_FIXTURE"])
        complete = {}

        def read(height, data):
            raw = (source / str(height) / "root").read_bytes()
            message = recover.Message(raw)
            vault_id = bytes([1]) * 16
            if message.has(4):
                candidate = recover.parse_signed_candidate(raw)
                self.assertEqual(candidate["height"], height)
                vault_id = candidate["vault_id"]
                compacted_pages = candidate["compacted_pages"]
            else:
                compacted_pages = [
                    (gen.uint(1), recover.decode_page_list(gen.bytes(2) if gen.has(2) else None))
                    for gen in message.repeated_messages(10)
                ]
            return recover.compacted_generations(
                compacted_pages, data, vault_id, lambda ep: ep, 1, height,
                expected_epoch=bytes([height]) * 32)

        expected = set()
        for height in range(1, 17):
            fresh = {}
            for path in (source / str(height)).iterdir():
                if path.name == "root":
                    continue
                wire = path.read_bytes()
                digest = recover.blake3_hash(wire)
                self.assertEqual(digest.hex(), path.name)
                fresh[recover._checkpoint_data_name(digest, len(wire), 1)] = wire
            self.assertGreaterEqual(len(fresh), 1)
            for missing in fresh:
                partial = complete | {key: wire for key, wire in fresh.items() if key != missing}
                with self.assertRaisesRegex(recover.FormatError, "missing"):
                    read(height, partial)
                if height > 1:
                    self.assertEqual(set(read(height - 1, partial)), expected)
            complete.update(fresh)
            expected.add((101 - height).to_bytes(8, "big") + bytes(24))
            got_complete = read(height, complete)
            self.assertEqual(set(got_complete), expected)
            for fid, entry_class in got_complete.values():
                self.assertEqual(len(fid), 16)
                self.assertIn(entry_class, (1, 2, 3))


if __name__ == "__main__":
    unittest.main()
