"""Read isolated sibling stores after their original signed histories merge."""
import os
from pathlib import Path
import unittest

import recover

CASES = ("dormancy", "revocation", "mixed", "dormancy-long", "revocation-long",
         "mixed-long", "late-revoke-long")


@unittest.skipUnless(os.environ.get("CIPHERFS_SIBLING_FIXTURES"), "needs sibling fixtures")
class SiblingTests(unittest.TestCase):
    def test_collected_siblings(self):
        root = Path(os.environ["CIPHERFS_SIBLING_FIXTURES"]) / "collection-long"
        for name in ("left", "right"):
            with self.subTest(selected=name):
                pin = (root / f"pin-{name}").read_bytes()
                store = recover.Store(
                    str(root / "collected"),
                    recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                    recovery_anchor=pin,
                    trust_anchor=recover.parse_init_info_trust_anchor((root / "init-info.json").read_bytes()))
                self.assertEqual(store.admitted_anchors[-1], pin)
                files = {path: store.read(version) for path, version, _ in store.current_files()}
                self.assertEqual(files["common"], b"common content")
                self.assertEqual(files["other"], b"other content")
                self.assertEqual(files[name], name.encode())
                if name == "right":
                    self.assertEqual(files["after-fork"], b"right H3")
                else:
                    for index in range(512):
                        self.assertEqual(files[f"left-page/{index:04}"], b"sealed log")

    def test_siblings(self):
        for case in CASES:
            root = Path(os.environ["CIPHERFS_SIBLING_FIXTURES"]) / case
            for label in ("left-only", "merged"):
                with self.subTest(case=case, label=label):
                    def read(selected=None):
                        return recover.Store(
                            str(root / label),
                            recover.parse_recovery_key((root / "recovery-key.txt").read_text()),
                            recovery_anchor=selected,
                            trust_anchor=recover.parse_init_info_trust_anchor((root / "init-info.json").read_bytes()))
                    if label == "merged":
                        for name in ("left", "right"):
                            with self.subTest(selected=name):
                                pin = (root / f"pin-{name}").read_bytes()
                                pinned = read(pin)
                                self.assertEqual(pinned.admitted_anchors[-1], pin)
                                files = {path: pinned.read(version)
                                         for path, version, _ in pinned.current_files()}
                                self.assertEqual(files[name], name.encode())
                                if case.endswith("-long") and name == "right":
                                    self.assertEqual(files["after-fork"], b"right H3")
                                    self.assertEqual(len(pinned.admitted_anchors), 3)
                                self.assertEqual(files["common"], b"common content")
                                self.assertEqual(files["other"], b"other content")
                    if label == "merged" and not case.startswith("dormancy"):
                        with self.assertRaisesRegex(recover.FormatError, "revokes"):
                            read()
                        (root / "python-merged").write_bytes(b"choice")
                        continue
                    store = read()
                    print("python", case, label, [h.hex() for h in store.admitted_anchors], flush=True)
                    extended = (case.endswith("-long") and label == "merged"
                                and store.admitted_anchors[-1] == (root / "pin-right").read_bytes())
                    self.assertEqual(len(store.admitted_anchors), 3 if extended else 2)
                    (root / f"python-{label}").write_bytes(store.admitted_anchors[-1])
        for case in CASES:
            root = Path(os.environ["CIPHERFS_SIBLING_FIXTURES"]) / case
            for label in ("left-only", "merged"):
                with self.subTest(comparison=case, label=label):
                    self.assertEqual((root / f"python-{label}").read_bytes(),
                                     (root / f"native-{label}").read_bytes())


if __name__ == "__main__":
    unittest.main()
