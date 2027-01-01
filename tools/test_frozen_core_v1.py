"""Read the core-v1 store without a native database or native decoder."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
import shutil
import struct
from blake3 import blake3

import recover


class FrozenCoreV1Tests(unittest.TestCase):
    def test_frozen_vault_readers_verify_their_own_vectors(self):
        core = Path(__file__).resolve().parents[1] / "tests/core"
        readers = sorted(core.glob("vector-vault*/*/recover.py"))
        self.assertTrue(readers)
        for reader in readers:
            with self.subTest(bundle=reader.parent.relative_to(core)):
                check = subprocess.run(
                    [sys.executable, "-B", "recover.py", "check-vectors", "format-vectors"],
                    cwd=reader.parent, capture_output=True, text=True,
                )
                self.assertEqual(check.returncode, 0, check.stderr)

    def test_authenticated_store_baseline_is_fully_pinned(self):
        source = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/authenticated-store-baseline"
        hashes_bytes = (source / "hashes.json").read_bytes()
        self.assertEqual(blake3(hashes_bytes).hexdigest(),
                         "5d184fc13f5c1603dee5c2fb776d62d65687c5821c550a37d1257efcd1df4c74")
        hashes = json.loads(hashes_bytes)
        self.assertEqual(set(hashes), {str(path.relative_to(source)) for path in source.rglob("*")
                                      if path.is_file() and path != source / "hashes.json"})
        for name, digest in hashes.items():
            self.assertEqual(blake3((source / name).read_bytes()).hexdigest(), digest, name)
        info = json.loads((source / "init-info.json").read_text())
        self.assertEqual((info["format"], info["version"]), ("cipherfs-init-info", 1))

    def test_frozen_checkpoint_contributions_open(self):
        source = Path(__file__).resolve().parents[1] / "tests/core/vector-vault-checkpoint-contributions"
        hashes_bytes = (source / "hashes.json").read_bytes()
        self.assertEqual(blake3(hashes_bytes).hexdigest(),
                         "ac18f80f9f5a43f6670ac705d2ae271f17964bc575f315c6262b5b7ca6a714ab")
        hashes = json.loads(hashes_bytes)
        self.assertEqual(set(hashes), {str(path.relative_to(source)) for path in source.rglob("*")
                                      if path.is_file() and path != source / "hashes.json"})
        for name, digest in hashes.items():
            self.assertEqual(blake3((source / name).read_bytes()).hexdigest(), digest, name)
        expected = json.loads((source / "expected.json").read_text())
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "vault"
            shutil.copytree(source / "vault", copied)
            vault = recover.Vault(str(copied), password="pw")
            self.assertGreaterEqual(len(list(vault.rows.rows("checkpoint_contributions"))),
                                    expected["minimum_contributions"])

    def test_frozen_pending_originals_open_without_publication(self):
        source = Path(__file__).resolve().parents[1] / "tests/core/vector-vault-pending"
        hashes_bytes = (source / "hashes.json").read_bytes()
        self.assertEqual(blake3(hashes_bytes).hexdigest(),
                         "97631cd79481f37d3aeb8e60db2b82f00ce89bc314b76251b79e0869c0d4b580")
        hashes = json.loads(hashes_bytes)
        self.assertEqual(set(hashes), {str(path.relative_to(source)) for path in source.rglob("*")
                                      if path.is_file() and path != source / "hashes.json"})
        for name, digest in hashes.items():
            self.assertEqual(blake3((source / name).read_bytes()).hexdigest(), digest, name)
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "vault"
            shutil.copytree(source, copied)
            vault = recover.Vault(str(copied), password="password")
            self.assertEqual(len(list(vault.database.table("pending"))), 2)
            self.assertEqual(len(list(vault.rows.rows("unpublished_versions"))), 2)
            self.assertEqual({path: vault.read(version) for path, version, _ in vault.current_files()},
                             {"first": b"first body", "second": b"second body"})

    def test_frozen_version_sources_and_bootstrap_open(self):
        source = Path(__file__).resolve().parents[1] / "tests/core/vector-vault-version-sources"
        hashes_bytes = (source / "hashes.json").read_bytes()
        self.assertEqual(blake3(hashes_bytes).hexdigest(),
                         "906ef1372361c9a1a89dfc738d0c7970d64a4182aac9513d8c53f29aecdef6b1")
        hashes = json.loads(hashes_bytes)
        self.assertEqual(set(hashes), {str(path.relative_to(source)) for path in source.rglob("*")
                                      if path.is_file() and path != source / "hashes.json"})
        for name, digest in hashes.items():
            self.assertEqual(blake3((source / name).read_bytes()).hexdigest(), digest, name)
        expected = json.loads((source / "expected.json").read_text())
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "vault"
            shutil.copytree(source / "vault", copied)
            vault = recover.Vault(str(copied), password="pw")
            self.assertEqual(len(list(vault.rows.rows("versions"))), 4)
            self.assertEqual(len(list(vault.database.table("bootstrap_sources"))), 2)
            self.assertEqual([(path, version.id.hex()) for path, version, _ in vault.current_files()],
                             [("key", expected["expected_version_id_hex"])])

    def test_frozen_recovery_decision_opens(self):
        source = Path(__file__).resolve().parents[1] / "tests/core/vector-vault-recovery-claim"
        hashes_bytes = (source / "hashes.json").read_bytes()
        self.assertEqual(blake3(hashes_bytes).hexdigest(),
                         "c8e677ae63046f222763cee3556e290e55e7185453ad9376986db271d375586e")
        hashes = json.loads(hashes_bytes)
        self.assertEqual(set(hashes), {str(path.relative_to(source)) for path in source.rglob("*")
                                      if path.is_file() and path != source / "hashes.json"})
        for name, digest in hashes.items():
            self.assertEqual(blake3((source / name).read_bytes()).hexdigest(), digest, name)
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "vault"
            shutil.copytree(source / "a", copied)
            vault = recover.Vault(str(copied), password="pw")
            decisions = list(vault.rows.rows("recovery_claims"))
            self.assertEqual(len(decisions), 1)
            self.assertEqual(decisions[0][1].uint(2), 3)

    def test_frozen_device_only_recovery_choice_survives_reopen(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/core/vector-vault"
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "a"
            shutil.copytree(fixture / "a", copied)
            vault = recover.Vault(str(copied), password="frozen vault password")
            choice = vault.rows.get("settings", b"recovery_auto_accept")
            self.assertIsNotNone(choice)
            self.assertEqual(choice.uint(1), 1)

    def test_frozen_local_original_table_inventory_after_reopen(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/core/vector-vault"
        expected_counts = {
            "identity": 1, "epoch_keys": 2, "pending": 0,
            "segments": 15, "unpublished": 1, "unpublished_versions": 2,
            "settings": 44, "unlock_sources": 2, "local_entries": 2,
            "unit_index": 254,
            "entries": 3, "versions": 0, "bootstrap_sources": 0,
            "authority_segments": 6, "segment_hashes": 15,
            "checkpoint_original_pool": 3, "store_credentials": 0,
            "recovery_claims": 0, "seen_frontier": 2,
            "local_value_pages": 2, "audit_outbox": 0,
            "open_staging_packs": 2, "open_staging_units": 252,
        }
        with tempfile.TemporaryDirectory() as temporary:
            copied = Path(temporary) / "a"
            shutil.copytree(fixture / "a", copied)
            vault = recover.Vault(str(copied), password="frozen vault password")
            for table, count in expected_counts.items():
                with self.subTest(table=table):
                    self.assertEqual(len(list(vault.database.table(table))), count)
            self.assertIsNotNone(vault.rows.get("identity", b"device"))
            self.assertIsNotNone(vault.rows.get("settings", b"recovery_auto_accept"))
            self.assertEqual(list(vault.rows.rows("checkpoint_contributions")), [])
            addresses = []
            table = "checkpoint_merged_originals"
            for stored, sealed in vault.database.table(
                    recover.CHECKPOINT_ORIGINAL_POOL, recover.CHECKPOINT_POOL_PREFIXES[table]):
                position = stored[1:]
                if sealed.startswith(recover.CHECKPOINT_POOL_GROUP):
                    addresses.extend(key for key, _ in vault.rows._pool_members(table, position, sealed))
                else:
                    addresses.append(position)
            self.assertEqual(len(addresses), 2)
            for address in addresses:
                self.assertTrue(recover.pooled_version_input(vault.rows, address))
            for table in ("epoch_keys", "unpublished_versions", "local_entries", "entries"):
                with self.subTest(sealed_table=table):
                    self.assertEqual(len(list(vault.rows.rows(table))), expected_counts[table])

    def test_missing_genesis_or_recovery_key_reports_partial(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        for removed_prefix in ("i", "r"):
            for reader, status in (("recover.py", 3), ("recover_stream.py", 3)):
                with self.subTest(prefix=removed_prefix, reader=reader), tempfile.TemporaryDirectory() as temporary:
                    store = Path(temporary) / "store"
                    shutil.copytree(fixture / "store", store)
                    for path in (store / removed_prefix).rglob("*"):
                        if path.is_file():
                            path.unlink()
                    output = Path(temporary) / "plaintext"
                    result = subprocess.run([
                        sys.executable, str(Path(__file__).with_name(reader)),
                        "export-store", str(store), str(output),
                        "--trust-anchor", str(fixture / "init-info.json"),
                    ], env=environment, capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, status, result.stderr)
                    report = json.loads((output / "missing.json").read_text())
                    self.assertTrue(report["partial_reasons"])
                    self.assertEqual([path.name for path in output.iterdir()], ["missing.json"])

    def test_missing_signed_history_exports_a_partial_view(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "store"
            shutil.copytree(fixture / "store", store)
            container = next(path for path in (store / "i").rglob("*")
                             if path.is_file() and not path.name.startswith(".open-"))
            original = container.read_bytes()
            entries = recover.container_segments(original, sealed=True)
            self.assertGreater(len(entries), 10)
            container.unlink()
            for subset in (entries[:15], entries[16:]):
                wire = ContainerStoreTests.container([entry[2] for entry in subset])
                name = ContainerStoreTests.container_name(subset[0][0], subset[0][1], subset[-1][1], wire)
                destination = store / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(wire)
            output = Path(temporary) / "plaintext"
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
            result = subprocess.run([sys.executable, str(Path(__file__).with_name("recover.py")),
                                     "export-store", str(store), str(output),
                                     "--trust-anchor", str(fixture / "init-info.json")],
                                    env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 3, result.stderr)
            self.assertTrue(output.is_dir())
            self.assertTrue(any(path.is_file() for path in output.rglob("*")))
            self.assertIn("partial recovery", result.stderr)
            report = json.loads((output / "missing.json").read_text())
            self.assertTrue(report["partial_reasons"])

    def test_verify_store_requires_exact_checkpoint_reachability(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        command = [sys.executable, str(Path(__file__).with_name("recover.py")), "verify-store"]
        trusted = ["--trust-anchor", str(fixture / "init-info.json")]
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "store"
            shutil.copytree(fixture / "store", store)
            baseline = subprocess.run(command + [str(store)] + trusted,
                                      env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            next(path for path in (store / "k").rglob("*") if path.is_file()).unlink()
            bad = subprocess.run(command + [str(store)] + trusted,
                                 env=environment, capture_output=True, text=True, check=False)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("checkpoint listing differs", bad.stderr)

    def test_discardable_store_objects_do_not_stop_export(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                    for path in (fixture / "plaintext").rglob("*") if path.is_file()}
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        for removed_prefix in ("c", "k"):
            with self.subTest(removed_prefix=removed_prefix), tempfile.TemporaryDirectory() as temporary:
                store = Path(temporary) / "store"
                shutil.copytree(fixture / "store", store)
                victim = next(path for path in (store / removed_prefix).rglob("*") if path.is_file())
                victim.unlink()
                (store / "c/future-object").write_bytes(b"future")
                (store / "i" / ".DS_Store").write_bytes(b"finder")
                for namespace in ("m", "f", "future"):
                    (store / namespace).mkdir()
                    (store / namespace / "discardable").write_bytes(b"ignored")
                output = Path(temporary) / "plaintext"
                completed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name("recover.py")),
                    "export-store", str(store), str(output), "--trust-anchor", str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertIn("ignored store object: c/future-object", completed.stderr)
                self.assertIn("ignored store object: i/.DS_Store", completed.stderr)
                for namespace in ("m", "f", "future"):
                    self.assertIn("ignored store object: %s/discardable" % namespace, completed.stderr)
                self.assertEqual({path.relative_to(output): path.read_bytes()
                                  for path in output.rglob("*") if path.is_file()}, expected)
                stream_output = Path(temporary) / "stream-plaintext"
                streamed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name("recover_stream.py")),
                    "export-store", str(store), str(stream_output),
                    "--trust-anchor", str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(streamed.returncode, 0, streamed.stderr)
                self.assertIn("ignored store object: c/future-object", streamed.stderr)
                self.assertEqual({path.relative_to(stream_output): path.read_bytes()
                                  for path in stream_output.rglob("*") if path.is_file()}, expected)

    def test_independent_store_export(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        before = {path.relative_to(fixture): path.read_bytes()
                  for path in fixture.rglob("*") if path.is_file()}
        manifest = json.loads((fixture / "hashes.json").read_text())
        self.assertEqual({path.as_posix() for path in before}, set(manifest) | {"hashes.json"})
        for path, expected in manifest.items():
            self.assertEqual(blake3((fixture / path).read_bytes()).hexdigest(), expected, path)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "plaintext"
            environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
                fixture / "recovery-key.txt").read_text().strip())
            completed = subprocess.run([
                sys.executable, str(Path(__file__).with_name("recover.py")),
                "export-store", str(fixture / "store"), str(output),
                "--trust-anchor", str(fixture / "init-info.json"),
            ], env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("core record kinds: 1,2,3,16,17,18,32,34,48,49,50,51,64,65", completed.stderr)
            self.assertRegex(completed.stderr, r"verified checkpoint manifests: [1-9][0-9]*, data objects: [1-9][0-9]*")
            expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                        for path in (fixture / "plaintext").rglob("*") if path.is_file()}
            actual = {path.relative_to(output): path.read_bytes()
                      for path in output.rglob("*") if path.is_file()}
            self.assertEqual(actual, expected)
            for path in (fixture / "empty-directories.txt").read_text().splitlines():
                self.assertTrue((output / path).is_dir(), path)
        self.assertEqual(before, {path.relative_to(fixture): path.read_bytes()
                         for path in fixture.rglob("*") if path.is_file()})

    def test_independent_export_after_anchored_container_deletion(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1-anchored"
        hashes_path = fixture / "hashes.json"
        self.assertEqual(blake3(hashes_path.read_bytes()).hexdigest(),
                         "a3c0873685e16f4f465debd8bc4f09ce74bb73227706c71f4b0e295d4b14dfb4")
        manifest = json.loads(hashes_path.read_bytes())
        self.assertEqual({path.relative_to(fixture).as_posix()
                          for path in fixture.rglob("*") if path.is_file()},
                         set(manifest) | {"hashes.json"})
        for path, expected in manifest.items():
            self.assertEqual(blake3((fixture / path).read_bytes()).hexdigest(), expected, path)
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "plaintext"
            completed = subprocess.run([
                sys.executable, str(Path(__file__).with_name("recover.py")),
                "export-store", str(fixture / "store"), str(output),
                "--trust-anchor", str(fixture / "init-info.json"),
            ], env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual({path.relative_to(output).as_posix(): path.read_bytes()
                              for path in output.rglob("*") if path.is_file()},
                             {"before": b"before",
                              "first-return": b"first offline write",
                              "second-return": b"second offline write"})

    def test_independent_export_reports_missing_checkpoint_chain(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1-anchored"
        source = fixture / "store"
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "store"
            output = Path(temporary) / "plaintext"
            shutil.copytree(source, store,
                            ignore=lambda path, _: {"c"} if Path(path) == source else set())
            completed = subprocess.run([
                sys.executable, str(Path(__file__).with_name("recover.py")),
                "export-store", str(store), str(output),
                "--trust-anchor", str(fixture / "init-info.json"),
            ], env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(completed.returncode, 3, completed.stderr)
            self.assertEqual({path.relative_to(output).as_posix()
                              for path in output.rglob("*") if path.is_file()},
                             {"missing.json"})
            self.assertEqual(json.loads((output / "missing.json").read_bytes()),
                             {"missing_paths": [], "partial_reasons": ["genesis missing"]})

    def test_independent_store_export_with_declared_path_widths(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                    for path in (fixture / "plaintext").rglob("*") if path.is_file()}
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(
            fixture / "recovery-key.txt").read_text().strip())
        for digits, chars in ((12, 0), (14, 2), (15, 1)):
            with self.subTest(sequence_shard_digits=digits, hash_shard_chars=chars), tempfile.TemporaryDirectory() as temporary:
                store = Path(temporary) / "store"
                shutil.copytree(fixture / "store", store)
                files = [path for path in store.rglob("*") if path.is_file()]
                for source in files:
                    parts = source.relative_to(store).parts
                    if parts[0] in ("i", "a", "c", "p") and len(parts) == 4:
                        sequence = parts[3].removeprefix(".open-")[:16]
                        relative = Path(parts[0], parts[1], sequence[:digits], parts[3])
                    elif parts[0] in ("k", "r") and len(parts) == 3:
                        relative = Path(parts[0], *([parts[2][3:3 + chars]] if chars else []), parts[2])
                    else:
                        continue
                    destination = store / relative
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    source.rename(destination)
                descriptor_path = store / "cipherfs-store.json"
                descriptor = json.loads(descriptor_path.read_text())
                descriptor["sequence_shard_chars"] = digits
                descriptor["hash_shard_chars"] = chars
                descriptor_path.write_text(json.dumps(descriptor, separators=(",", ":")) + "\n")
                output = Path(temporary) / "plaintext"
                completed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name("recover.py")),
                    "export-store", str(store), str(output),
                    "--trust-anchor", str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                actual = {path.relative_to(output): path.read_bytes()
                          for path in output.rglob("*") if path.is_file()}
                self.assertEqual(actual, expected)
                stream_output = Path(temporary) / "stream-plaintext"
                streamed = subprocess.run([
                    sys.executable, str(Path(__file__).with_name("recover_stream.py")),
                    "export-store", str(store), str(stream_output),
                    "--trust-anchor", str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(streamed.returncode, 0, streamed.stderr)
                streamed_files = {path.relative_to(stream_output): path.read_bytes()
                                  for path in stream_output.rglob("*") if path.is_file()}
                self.assertEqual(streamed_files, expected)


    def test_permanent_wide_store_exports_with_both_readers(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1-wide"
        self.assertEqual(blake3((fixture / "hashes.json").read_bytes()).hexdigest(),
                         "c781cca52f27980311ea153d8534b24bae992fe2a9c881b086ef10a624471e0f")
        descriptor = json.loads((fixture / "store/cipherfs-store.json").read_text())
        self.assertEqual((descriptor["sequence_shard_chars"], descriptor["hash_shard_chars"]), (12, 2))
        manifest = json.loads((fixture / "hashes.json").read_text())
        for name, expected_hash in manifest.items():
            self.assertEqual(blake3((fixture / name).read_bytes()).hexdigest(), expected_hash, name)
        expected = {p.relative_to(fixture / "plaintext"): p.read_bytes()
                    for p in (fixture / "plaintext").rglob("*") if p.is_file()}
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        for reader in ("recover.py", "recover_stream.py"):
            with self.subTest(reader=reader), tempfile.TemporaryDirectory() as temporary:
                output = Path(temporary) / "plaintext"
                result = subprocess.run([
                    sys.executable, str(Path(__file__).with_name(reader)),
                    "export-store", str(fixture / "store"), str(output),
                    "--trust-anchor", str(fixture / "init-info.json"),
                ], env=environment, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                actual = {p.relative_to(output): p.read_bytes() for p in output.rglob("*") if p.is_file()}
                self.assertEqual(actual, expected)


class ContainerStoreTests(unittest.TestCase):
    """The same store with its single-segment objects repacked into containers and tail files."""

    @staticmethod
    def segments(store):
        found = {}
        for path in sorted((store / "i").rglob("*")):
            if path.is_file():
                data = path.read_bytes()
                for device, seq, wire in recover.container_segments(data, sealed=False):
                    found.setdefault(device, {})[seq] = wire
        return found

    @staticmethod
    def container(wires):
        return recover.CONTAINER_HEADER + b"".join(struct.pack(">I", len(w)) + w for w in wires)

    @staticmethod
    def container_name(device, first, last, data):
        return "i/%s/%013x/%016x-%016x-b3-%s-%08x" % (
            recover.base32(device), first >> 12, first, last, recover.base32(blake3(data).digest()), len(data))

    @staticmethod
    def tail_name(device, first):
        return "i/%s/%013x/.open-%016x" % (recover.base32(device), first >> 12, first)

    def repack(self, root, store, sealed_share, torn=False, overlap=0):
        """Replace every single-segment object: the first part of each author's chain goes
        into a sealed container, the rest into a tail file, optionally ending in a torn entry."""
        by_device = self.segments(store)
        shutil.rmtree(store / "i")
        for device, chain in by_device.items():
            seqs = sorted(chain)
            self.assertEqual(seqs, list(range(1, len(seqs) + 1)))
            cut = max(1, int(len(seqs) * sealed_share))
            head, tail = seqs[:cut], seqs[cut - overlap:] if cut < len(seqs) else []
            data = self.container([chain[n] for n in head])
            path = store / self.container_name(device, head[0], head[-1], data)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            if tail:
                body = self.container([chain[n] for n in tail])
                if torn:
                    wire = chain[tail[-1]]
                    body += struct.pack(">I", len(wire)) + wire[: len(wire) // 2]
                path = store / self.tail_name(device, tail[0])
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)

    def export(self, store, fixture, output):
        environment = dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=(fixture / "recovery-key.txt").read_text().strip())
        return subprocess.run([
            sys.executable, str(Path(__file__).with_name("recover.py")),
            "export-store", str(store), str(output), "--trust-anchor", str(fixture / "init-info.json"),
        ], env=environment, capture_output=True, text=True, check=False)

    def test_containers_and_tails_export_the_same_files(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        expected = {path.relative_to(fixture / "plaintext"): path.read_bytes()
                    for path in (fixture / "plaintext").rglob("*") if path.is_file()}
        for options in ({"sealed_share": 0.5}, {"sealed_share": 0.5, "torn": True},
                        {"sealed_share": 1.0}, {"sealed_share": 0.5, "overlap": 1}):
            with tempfile.TemporaryDirectory() as temporary:
                store, output = Path(temporary) / "store", Path(temporary) / "plaintext"
                shutil.copytree(fixture / "store", store)
                self.repack(Path(temporary), store, **options)
                completed = self.export(store, fixture, output)
                self.assertEqual(completed.returncode, 0, "%s: %s" % (options, completed.stderr))
                actual = {path.relative_to(output): path.read_bytes()
                          for path in output.rglob("*") if path.is_file()}
                self.assertEqual(actual, expected, options)

    def test_zero_extended_tail_exports_complete_entries(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "store"
            shutil.copytree(fixture / "store", store)
            self.repack(Path(temporary), store, sealed_share=0.5)
            tail = next((store / "i").rglob(".open-*"))
            with tail.open("ab") as output:
                output.write(bytes(64))
            completed = self.export(store, fixture, Path(temporary) / "plaintext")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("zero-filled remainder", completed.stderr)

    def test_a_repeated_position_with_other_bytes_is_refused(self):
        fixture = Path(__file__).resolve().parents[1] / "tests/sync/fixtures/core-v1"
        with tempfile.TemporaryDirectory() as temporary:
            store = Path(temporary) / "store"
            shutil.copytree(fixture / "store", store)
            self.repack(Path(temporary), store, sealed_share=0.5, overlap=1)
            tails = [path for path in (store / "i").rglob(".open-*")]
            self.assertTrue(tails)
            data = bytearray(tails[0].read_bytes())
            data[len(recover.CONTAINER_HEADER) + 4 + 100] ^= 1  # inside the first, repeated entry
            tails[0].write_bytes(bytes(data))
            completed = self.export(store, fixture, Path(temporary) / "plaintext")
            self.assertNotEqual(completed.returncode, 0)

    def test_container_names_parse_and_bad_ones_do_not(self):
        device = bytes(range(32))
        name = "i/%s/%013x/%016x-%016x-b3-%s-%08x" % (
            recover.base32(device), 0, 5, 9, recover.base32(bytes(32)), 1000)
        category, identity = recover.parse_object_name(name)
        self.assertEqual((category, identity[:3]), ("segment-container", (device, 5, 9)))
        for bad in (name.replace("%016x-%016x" % (5, 9), "%016x-%016x" % (9, 5)),
                    name.replace("-000003e8", "-00000001"), name.replace("-000003e8", "-02000001"), name.replace("-000003e8", "-3e8"),
                    name.replace("%016x-%016x" % (5, 9), "%016x-%016x" % (5, 5 + 4096))):
            with self.assertRaises(recover.FormatError):
                recover.parse_object_name(bad)


if __name__ == "__main__":
    unittest.main()
