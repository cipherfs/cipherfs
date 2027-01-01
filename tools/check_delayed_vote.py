"""Verify the native delayed-vote fixture without any vote carrier positions."""
import os
from pathlib import Path
import unittest

import recover


class DelayedVoteArchive(unittest.TestCase):
    def test_complete_siblings_after_log_collection(self):
        root = Path(os.environ["CIPHERFS_DELAYED_VOTE_ARCHIVE"])
        a, b, c = [(root / name).read_bytes() for name in ("a", "b", "c")]
        # The test supplies the two certified electorates and the revocation
        # as cut facts. The only vote evidence consists of two archive records.
        def read(name, electorate, revokers):
            archive = recover.validate_protobuf_profile("AnchorArchive", (root / name).read_bytes())
            candidate = recover.parse_anchor_candidate(archive.bytes(1))
            votes = recover._decode_vote_proofs(archive, candidate)
            recover.verify_anchor_vote_set(candidate, sorted(electorate), votes)
            with self.assertRaisesRegex(recover.FormatError, "incomplete"):
                recover.verify_anchor_vote_set(candidate, sorted(electorate), votes[:-1])
            return dict(candidate, required_voters=frozenset(electorate),
                        revoked_voters=frozenset(revokers), revokers=revokers)

        x = read("x", {a, b, c}, {})
        y = read("y", {a, c}, {b: {a}})
        self.assertEqual(x["previous_anchor"], y["previous_anchor"])
        self.assertNotEqual(x["identity"], y["identity"])
        for paths in ([[x], [y]], [[y], [x]]):
            with self.assertRaisesRegex(recover.FormatError, "revokes") as error:
                recover.select_verified_chain(paths)
            for value in (x["identity"], y["identity"], a, b, c):
                self.assertIn(value.hex(), str(error.exception))
            for chosen in (x, y):
                self.assertEqual(recover.select_verified_chain(paths, chosen["identity"]), chosen["identity"])


if __name__ == "__main__":
    unittest.main()
