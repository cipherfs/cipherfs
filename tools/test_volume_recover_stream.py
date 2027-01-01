import json, os, struct
from pathlib import Path
import shutil, subprocess, sys, tempfile, unittest
tools=Path(__file__).resolve().parent
sys.path.insert(0,str(tools))
import recover
import recover_stream
import test_recover
from test_recover import bytes_field, uint_field
fixture=Path(os.environ.get("CIPHERFS_VOLUME_RECOVERY_FIXTURE_PATH",tools.parent/"tests/sync/fixtures/core-v1"))
adapter=tools/"recover_stream.py"
class VolumeExportTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory();self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name);self.disks=[self.root/("disk-%d"%n) for n in range(6)]
        for disk in self.disks:disk.mkdir()
        self.environment=dict(os.environ,CIPHERFS_RECOVERY_KEY_SECRET=(fixture/"recovery-key.txt").read_text().strip())
        self.store=recover.Store(str(fixture/"store"),recover.parse_recovery_key(self.environment["CIPHERFS_RECOVERY_KEY_SECRET"]))
        self.expected={str(path.relative_to(fixture/"plaintext")):path.read_bytes() for path in (fixture/"plaintext").rglob("*") if path.is_file()}
        self.object_manifest=next(name for name,wire in self.expected.items() if name.endswith("/keys.jsonl") and wire.startswith(b'{"file_id":'))
        self.object_directory=self.object_manifest.rsplit("/",1)[0]
        self.entries=list(self.store.current_files())+[(self.object_directory+"/"+recover.base32(version.file_id),version,1) for version in self.store.current_objects()]
        packs=sorted(str(path.relative_to(fixture/"store")) for path in (fixture/"store/p").rglob("*") if path.is_file())
        parent={pack:pack for pack in packs}
        def find(pack):
            while parent[pack]!=pack:pack=parent[pack]
            return pack
        for _,version,_ in self.entries:
            names=[location[0] for unit in version.content.units for location in self.store.cas.locations.get(unit.id,[])]
            for name in names[1:]:parent[find(name)]=find(names[0])
        groups={root:n for n,root in enumerate(sorted({find(pack) for pack in packs}))}
        for path in (fixture/"store").rglob("*"):
            if not path.is_file():continue
            relative=path.relative_to(fixture/"store");name=str(relative)
            targets=range(6) if relative.parts[0]!="p" else [(groups[find(name)]%3)*2,(groups[find(name)]%3)*2+1]
            for n in targets:
                target=self.disks[n]/relative;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,target)
        native=json.loads((fixture/"store/cipherfs-store.json").read_bytes());store_id=next((fixture/"store/s").iterdir()).name
        members=[{"volume_id":recover.base32(bytes([n+1])*16),"detached":False} for n in range(6)]
        for n,disk in enumerate(self.disks):
            descriptor=dict(format="cipherfs-volume",version=1,vault_id=native["vault_id"],store_id=store_id,volume_id=members[n]["volume_id"],volumes=members,copies=2,written_epoch_ms=1)
            (disk/"cipherfs-volume.json").write_text(json.dumps(descriptor))
        self.expected={str(path.relative_to(fixture/"plaintext")):path.read_bytes() for path in (fixture/"plaintext").rglob("*") if path.is_file()}
    def run_export(self,disks,target,union=False):
        args=[sys.executable,str(adapter),"export-store",str(disks[0]),str(target),"--trust-anchor",str(fixture/"init-info.json")]
        if union:
            for disk in disks[1:]:args.extend(["--volume",str(disk)])
        return subprocess.run(args,env=self.environment,capture_output=True,text=True)
    def files(self,target):
        return {str(path.relative_to(target)):path.read_bytes() for path in target.rglob("*") if path.is_file() and path.name!="missing.json"}
    def test_union_exports_all_frozen_plaintext_without_modifying_the_reader(self):
        target=self.root/"union";result=self.run_export(self.disks,target,True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(self.files(target),self.expected)
        self.assertFalse((target/"missing.json").exists())
    def test_repeated_volume_options_work_without_the_positional_store(self):
        target=self.root/"options-only"
        args=[sys.executable,str(adapter),"export-store",str(target),"--trust-anchor",str(fixture/"init-info.json")]
        for disk in self.disks:args.extend(["--volume",str(disk)])
        result=subprocess.run(args,env=self.environment,capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(self.files(target),self.expected)
    def test_explicit_forgotten_media_contributes_objects_without_rejoining_topology(self):
        for disk in self.disks[1:]:
            path=disk/"cipherfs-volume.json"
            descriptor=json.loads(path.read_text())
            descriptor["volumes"]=descriptor["volumes"][1:]
            descriptor["written_epoch_ms"]=2
            path.write_text(json.dumps(descriptor))
        target=self.root/"forgotten-media"
        result=self.run_export(self.disks,target,True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(self.files(target),self.expected)
        self.assertEqual(json.loads((self.disks[0]/"cipherfs-volume.json").read_text())["written_epoch_ms"],1)
    def test_a_corrupt_copy_is_passed_over_for_the_intact_one_on_another_volume(self):
        # Damage a live unit with one pack, in the copy that is tried first.
        relative,offset=next(
            self.store.cas.locations[unit.id][0][:2]
            for _,version,_ in self.entries for unit in version.content.units
            if len(self.store.cas.locations[unit.id])==1
            and (self.disks[0]/self.store.cas.locations[unit.id][0][0]).is_file())
        with (self.disks[0]/relative).open("r+b") as handle:
            handle.seek(offset);first=handle.read(1);handle.seek(offset);handle.write(bytes([first[0]^1]))
        target=self.root/"corrupt";result=self.run_export(self.disks,target,True)
        self.assertEqual(result.returncode,0,result.stderr)
        # Named once, however often the export reads the pack.
        self.assertEqual(result.stderr.splitlines().count("unreadable pack copy passed over: "+relative),1,result.stderr)
        self.assertEqual(self.files(target),self.expected)
        self.assertFalse((target/"missing.json").exists())
    def test_missing_or_invalid_pack_copies_export_intact_volume_subset(self):
        # Some frozen packs contain only obsolete content. Remove a pack
        # which is the sole source for a live unit, leaving other files intact.
        missing_by_pack = {}
        for name, version, _ in self.entries:
            for unit in version.content.units:
                packs = {location[0] for location in self.store.cas.locations.get(unit.id, ())}
                if len(packs) == 1:
                    relative = packs.pop()
                    missing_by_pack.setdefault(relative, set()).add(name)
        relative, missing = next(
            (relative, missing) for relative, missing in sorted(missing_by_pack.items())
            if 0 < len(missing) < len(self.entries)
        )
        copies=[disk/relative for disk in self.disks if (disk/relative).is_file()]
        originals=[path.read_bytes() for path in copies]
        self.assertGreaterEqual(len(copies),2)
        for damage in ("removed","invalid"):
            with self.subTest(damage=damage):
                for path,wire in zip(copies,originals):
                    if damage=="removed":path.unlink(missing_ok=True)
                    else:path.write_bytes(bytes(byte^1 for byte in wire))
                target=self.root/("damaged-"+damage)
                result=self.run_export(self.disks,target,True)
                self.assertEqual(result.returncode,3,result.stderr)
                report=json.loads((target/"missing.json").read_bytes())
                self.assertEqual(set(report["missing_paths"]), missing)
                actual={name:wire for name,wire in self.files(target).items() if not name.endswith("/keys.jsonl")}
                self.assertTrue(actual)
                self.assertTrue(all(self.expected[name]==wire for name,wire in actual.items()))
                for path,wire in zip(copies,originals):path.write_bytes(wire)
    def test_each_volume_exports_exactly_complete_files_and_names_every_other_path(self):
        for n,disk in enumerate(self.disks):
            with self.subTest(volume=n):
                complete=set()
                for path,version,_ in self.entries:
                    if all(any((disk/location[0]).is_file() for location in self.store.cas.locations.get(unit.id,[])) for unit in version.content.units):complete.add(path)
                target=self.root/("single-%d"%n);result=self.run_export([disk],target)
                missing={path for path,_,_ in self.entries}-complete
                self.assertEqual(result.returncode,3 if missing else 0,result.stderr)
                expected={path:self.expected[path] for path in complete}
                lines=[line for line in self.expected[self.object_manifest].splitlines(keepends=True) if self.object_directory+"/"+json.loads(line)["file_id"] in complete]
                if lines:expected[self.object_manifest]=b"".join(lines)
                self.assertEqual(self.files(target),expected)
                self.assertFalse(any("recover-partial" in path.name for path in target.rglob("*")))
                if missing:
                    report=json.loads((target/"missing.json").read_bytes());self.assertEqual(set(report["missing_paths"]),missing)
                    self.assertEqual(report["missing_files_count"],len(missing))
    def test_missing_report_directory_collision_uses_next_name(self):
        from types import SimpleNamespace
        from unittest import mock
        import recover_stream
        directories = list(self.store.current_directories())
        self.assertTrue(directories)
        target = self.root / "report-directory-collision"
        arguments = SimpleNamespace(target=str(target), trust_anchor=str(fixture / "init-info.json"))
        with mock.patch.dict(os.environ, self.environment), mock.patch.object(
            recover.Store, "current_directories", return_value=[("missing.json", directories[0][1])]
        ):
            result = recover_stream.export_store(arguments, str(self.disks[0]), True)
        self.assertEqual(result, 3)
        self.assertTrue((target / "missing.json").is_dir())
        self.assertTrue((target / "missing-1.json").is_file())


class VolumeOrderTests(unittest.TestCase):
    """The order in which volumes are given changes neither files nor report.
    Scheme 3 stands for any content scheme number this reader does not open."""

    BODY = b"readable on one volume only"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def two_volumes(self, with_future):
        """Two roots of one signed store. `kept` has a scheme-1 copy, held by
        the second volume alone, and a scheme-3 copy, held by the first;
        `future`, when asked for, has only a scheme-3 copy, held by the second."""
        build = test_recover.Format1FreezeReviewTests
        vault_id, epoch_key, secret = bytes([0x61]) * 16, bytes([0x62]) * 32, bytes([0x63]) * 32
        epoch = recover.derive_key(recover.EPOCH_IDENTITY, epoch_key)
        next_key = bytes([0x68]) * 32
        next_epoch = recover.derive_key(recover.EPOCH_IDENTITY, next_key)
        recovery = recover.XWingPrivateKey(recover.derive_key(recover.RECOVERY_KX, secret))
        signer = recover.Ed25519PrivateKey.from_private_bytes(bytes([0x64]) * 32)
        device = signer.public_key().public_bytes_raw()
        genesis = build._sign_segment(signer, 1, vault_id, epoch, epoch_key, [
            (bytes_field(16, b""), 100),
            (bytes_field(17, build._member_record_wire(
                device, device, recovery.public, max_format=1, epoch=epoch)), 100),
        ], 100, carries_authority=True, nonce=bytes([1]) * 24)
        genesis_hash = recover.blake3_hash(genesis)

        # A rotation signed by the recovery key confirms the vault identity.
        chain = recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            b"\x0a\x48\x0a\x24\x08\x01\x12\x20" + epoch + b"\x12\x20" + epoch_key,
            recover.EPOCH_CHAIN.encode() + b"\0" + struct.pack(">I", 1)
            + recover.epoch_context(vault_id, next_epoch),
            bytes([4]) * 24, recover.derive_key(recover.EPOCH_CHAIN_KEY, next_key))
        rotation_signer = recover.Ed25519PrivateKey.from_private_bytes(
            recover.derive_key(recover.RECOVERY_SIGNING_KEY, secret))
        verifier = rotation_signer.public_key().public_bytes_raw()
        signature = rotation_signer.sign(recover.recovery_rotation_message(
            (vault_id, device, genesis_hash), recovery.public, verifier, next_epoch))
        rotation = bytes_field(32, (
            bytes_field(1, recover._digest_wire(next_epoch)) + bytes_field(2, recover._digest_wire(epoch))
            + bytes_field(4, uint_field(1, 1) + bytes_field(2, bytes([4]) * 24) + bytes_field(3, chain))
            + bytes_field(16, uint_field(1, recover.PUBLIC_KEY_X_WING) + bytes_field(2, recovery.public))
            + bytes_field(17, uint_field(1, 1) + bytes_field(2, verifier))
            + bytes_field(19, uint_field(1, 1) + bytes_field(2, signature))))

        def unit_identity(plaintext):
            return recover.keyed_hash(recover.unit_names(epoch_key, bytes(16)), plaintext)

        def pack(slot, scheme, unit_id, stored):
            identity = recover.blake3_hash(stored)
            unit = bytes_field(1, recover._digest_wire(unit_id)) + uint_field(3, len(stored))
            group = (uint_field(1, scheme) + bytes_field(2, recover._digest_wire(epoch))
                     + bytes_field(4, unit))
            locator = (uint_field(1, slot) + bytes_field(2, recover._digest_wire(identity))
                       + uint_field(3, len(stored)) + bytes_field(4, group))
            name = recover.sharded_object_name("p", device, slot, identity, len(stored), 13)
            return name, stored, bytes_field(2, locator)

        def version(name, object_key, unit_id, size):
            unit = bytes_field(1, recover._digest_wire(unit_id)) + uint_field(2, size)
            body = (uint_field(1, 1) + bytes_field(2, object_key) + bytes_field(4, name)
                    + bytes_field(16, bytes_field(17, unit)))
            return bytes_field(1, body)

        kept_id, future_body = unit_identity(self.BODY), b"only a newer reader opens this"
        future_id = unit_identity(future_body)
        nonce = bytes([2]) * 24
        sealed = nonce + recover._sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            self.BODY, recover.unit_aad(vault_id, bytes(16), epoch, kept_id), nonce,
            recover.unit_key(epoch_key, bytes(16), kept_id))
        opened = pack(1, 1, kept_id, sealed)
        unopened = pack(2, 3, kept_id, b"scheme 3 copy of kept")
        future = pack(3, 3, future_id, b"scheme 3 copy of future")
        records = [opened[2], unopened[2],
                   version(b"kept", bytes([0x65]) * 16, kept_id, len(self.BODY))]
        if with_future:
            records += [future[2], version(b"future", bytes([0x66]) * 16, future_id, len(future_body))]
        second = build._sign_segment(
            signer, 2, vault_id, epoch, epoch_key, [(rotation, 200)], 200,
            prev=genesis_hash, auth_prev=(device, 1, 1, genesis_hash), carries_authority=True,
            nonce=bytes([3]) * 24)
        second_hash = recover.blake3_hash(second)
        third = build._sign_segment(
            signer, 3, vault_id, epoch, epoch_key, [(record, 201) for record in records], 201,
            prev=second_hash, auth_prev=(device, 2, 2, second_hash), nonce=bytes([5]) * 24)
        container = recover.CONTAINER_HEADER + b"".join(
            struct.pack(">I", len(wire)) + wire for wire in (genesis, second, third))
        first = "%016x" % 1
        shared = {
            "cipherfs-store.json": json.dumps({
                "format": "cipherfs-store", "version": 1, "vault_id": recover.base32(vault_id),
                "name_encoding": "base32-crockford", "sequence_shard_chars": 13,
                "hash_shard_chars": 1}).encode(),
            "s/" + recover.base32(bytes([0x67]) * 16): b"",
            "i/%s/%s/%s-%016x-b3-%s-%08x" % (
                recover.base32(device), first[:13], first, 3,
                recover.base32(recover.blake3_hash(container)), len(container)): container,
        }
        name, wire = build._sign_recovery_envelope(
            signer, 1, vault_id, device, genesis_hash, next_epoch, recovery,
            {epoch: epoch_key, next_epoch: next_key})
        shared[name] = wire
        volumes = []
        for number, packs in enumerate(((unopened,), (opened, future) if with_future else (opened,))):
            volume = self.root / ("volume-%d" % number)
            for relative, content in dict(shared, **{item[0]: item[1] for item in packs}).items():
                path = volume / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            volumes.append(volume)
        return volumes, dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=recover.recovery_key_text(secret))

    def export(self, volumes, environment, label):
        target = self.root / label
        arguments = [sys.executable, "-B", str(adapter), "export-store", str(target)]
        for volume in volumes:
            arguments.extend(["--volume", str(volume)])
        result = subprocess.run(arguments, env=environment, capture_output=True, text=True)
        self.assertTrue(target.is_dir(), result.stderr)
        report = target / "missing.json"
        files = {str(path.relative_to(target)): path.read_bytes()
                 for path in target.rglob("*") if path.is_file() and path != report}
        return result.returncode, files, json.loads(report.read_bytes()) if report.exists() else None

    def check_both_orders(self, with_future, expected):
        volumes, environment = self.two_volumes(with_future)
        for label, order in (("forward", volumes), ("backward", volumes[::-1])):
            with self.subTest(order=label):
                self.assertEqual(self.export(order, environment, label), expected)

    def test_a_file_readable_on_one_volume_exports_cleanly_in_either_order(self):
        self.check_both_orders(False, (0, {"kept": self.BODY}, None))

    def test_an_unopened_scheme_is_reported_alike_in_either_order(self):
        self.check_both_orders(True, (3, {"kept": self.BODY}, {
            "missing_files_count": 1, "missing_paths": ["future"], "colliding_paths": [],
            "partial_reasons": recover.unsupported_scheme_reasons({3})}))

    def test_a_unit_read_from_a_later_volume_leaves_no_trace_of_earlier_failures(self):
        unit_id, stored = recover.blake3_hash(self.BODY), self.BODY
        known, future = (1, bytes(32), bytes(16)), (3, bytes(32), bytes(16))
        roots = [self.root / "damaged", self.root / "intact"]
        for root in roots:
            root.mkdir()
        (roots[0] / "unit.pack").write_bytes(bytes(len(stored)))
        (roots[1] / "unit.pack").write_bytes(stored)
        locations = {unit_id: [("future.pack", 0, len(stored), unit_id, len(stored), future),
                               ("unit.pack", 0, len(stored), unit_id, len(stored), known)]}
        for order in (roots, roots[::-1]):
            with self.subTest(first=order[0].name):
                cas = recover_stream.VolumeCas([str(root) for root in order], locations, 13)
                self.assertEqual(cas.get(unit_id, test_recover.named(unit_id)), stored)
                self.assertEqual(cas.unsupported_schemes, set())
                self.assertEqual(cas.unreadable_packs, set())

    def test_released_content_expires_only_when_absent_from_every_volume(self):
        from types import SimpleNamespace
        unit_id, stored = recover.blake3_hash(self.BODY), self.BODY
        roots = [self.root / "empty", self.root / "other"]
        for root in roots:
            root.mkdir()
        locations = {unit_id: [("unit.pack", 0, len(stored), unit_id, len(stored), (1, bytes(32), bytes(16)))]}
        version = SimpleNamespace(content=SimpleNamespace(units=[SimpleNamespace(id=unit_id)]))

        def outcomes():
            for order in (roots, roots[::-1]):
                store = recover.Store.__new__(recover.Store)
                store.released_paths = frozenset({"unit.pack"})
                store.cas = recover_stream.VolumeCas([str(root) for root in order], locations, 13,
                                                     store.released_paths)
                opened = store.cas.get(unit_id, test_recover.named(unit_id))
                yield opened, store.version_expired(version), store.cas.unreadable_packs

        self.assertEqual(list(outcomes()), [(None, True, set())] * 2)
        (roots[1] / "unit.pack").mkdir()
        self.assertEqual(list(outcomes()), [(None, False, {"unit.pack"})] * 2)
        (roots[1] / "unit.pack").rmdir()
        (roots[1] / "unit.pack").write_bytes(stored)
        self.assertEqual(list(outcomes()), [(stored, False, set())] * 2)


class VolumeSymlinkTests(unittest.TestCase):
    """Each link target occupies one unit. Different links can live on different volumes."""

    def test_link_targets_on_different_volumes_are_checked_in_either_order(self):
        entries = [("utf8", "inode/symlink", [b"caf\xc3\xa9"]),
                   ("invalid", "inode/symlink", [b"caf\xc3x"]),
                   ("kept", "text/plain", [b"ordinary"])]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            volumes = [root / "volume-0", root / "volume-1"]
            secret, _, _ = test_recover.write_content_store(volumes, entries)
            for label, order in (("forward", volumes), ("backward", volumes[::-1])):
                with self.subTest(order=label):
                    target = root / label
                    arguments = [sys.executable, "-B", str(adapter), "export-store", str(target)]
                    for volume in order:
                        arguments.extend(["--volume", str(volume)])
                    result = subprocess.run(arguments, capture_output=True, text=True, env=dict(
                        os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret))
                    self.assertEqual(result.returncode, 3, result.stderr)
                    report = json.loads((target / "missing.json").read_bytes())
                    self.assertEqual(report["partial_reasons"], [
                        "symlink target for 'invalid' is not valid UTF-8"])
                    self.assertEqual({path.name: path.read_bytes() for path in target.iterdir()
                                      if path.name != "missing.json"},
                                     {"utf8": "caf\xe9".encode(), "kept": b"ordinary"})
                    self.assertIn("symlink materialized as regular file: utf8\n", result.stderr)


class UnreadablePackReportTests(unittest.TestCase):
    """Both commands name the same unreadable packs for the same damage."""

    def report(self, script, arguments, target, secret):
        result = subprocess.run(
            [sys.executable, "-B", str(tools / script), "export-store", *map(str, arguments)],
            capture_output=True, text=True, env=dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret))
        self.assertTrue((target / "missing.json").is_file(), result.stderr)
        report = json.loads((target / "missing.json").read_bytes())
        return result.returncode, report["missing_paths"], report["partial_reasons"]

    def test_damage_is_reported_alike_by_both_commands_in_either_volume_order(self):
        damages = {
            "flipped": lambda path: path.write_bytes(bytes(byte ^ 1 for byte in path.read_bytes())),
            "truncated": lambda path: path.write_bytes(path.read_bytes()[:-1]),
            "removed": lambda path: path.unlink(),
        }
        # Both units of `damaged` are lost; an export names the pack that
        # stopped it and does not read on.
        entries = [("damaged", "text/plain", [b"first unit", b"second unit"]),
                   ("kept", "text/plain", [b"ordinary"])]
        for damage, apply in damages.items():
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                single, volumes = root / "single", [root / "volume-0", root / "volume-1"]
                for roots in ([single], volumes):
                    secret, packs, _ = test_recover.write_content_store(roots, entries)
                    for unit in entries[0][2]:
                        for path in [each / packs[unit] for each in roots if (each / packs[unit]).is_file()]:
                            apply(path)
                reasons = [] if damage == "removed" else ["unreadable pack range in " + packs[b"first unit"]]
                expected = (3, ["damaged"], reasons)
                runs = [("recover.py", [single]), ("recover_stream.py", [single]),
                        ("recover_stream.py", volumes), ("recover_stream.py", volumes[::-1])]
                for number, (script, roots) in enumerate(runs):
                    with self.subTest(damage=damage, script=script, roots=[each.name for each in roots]):
                        target = root / ("target-%d" % number)
                        arguments = [roots[0], target]
                        for volume in roots[1:]:
                            arguments.extend(["--volume", volume])
                        self.assertEqual(self.report(script, arguments, target, secret), expected)

    def test_a_pack_with_read_errors_does_not_stop_the_export(self):
        import builtins, contextlib, io
        from unittest import mock
        entries = [("damaged", "text/plain", [b"first unit"]), ("kept", "text/plain", [b"ordinary"])]
        plaintexts = {name: b"".join(units) for name, _, units in entries}
        real_open = builtins.open

        def export(command, target, secret, failing):
            def failing_open(path, *arguments, **options):
                if isinstance(path, (str, os.PathLike)) and os.path.realpath(path) == failing:
                    raise OSError(5, "Input/output error", str(path))
                return real_open(path, *arguments, **options)
            errors = io.StringIO()
            with mock.patch("builtins.open", failing_open), \
                    mock.patch.dict(os.environ, CIPHERFS_RECOVERY_KEY_SECRET=secret), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(errors):
                code = command()
            files = {path.name: path.read_bytes() for path in target.iterdir()} if target.is_dir() else {}
            report = files.pop("missing.json", None)
            return code, files, json.loads(report)["partial_reasons"] if report else [], errors.getvalue()

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            single, volumes = root / "single", [root / "volume-0", root / "volume-1"]
            secret, packs, _ = test_recover.write_content_store([single], entries)
            test_recover.write_content_store(volumes, entries)
            damaged = packs[b"first unit"]
            self.assertTrue((volumes[0] / damaged).is_file())
            reason = "unreadable pack range in " + damaged
            passed_over = "unreadable pack copy passed over: " + damaged + "\n"

            def single_export(target):
                return lambda: recover.main(["export-store", str(single), str(target)])

            def volume_export(target, order):
                arguments = ["recover_stream.py", "export-store", str(target)]
                for volume in order:
                    arguments += ["--volume", str(volume)]

                def command():
                    with mock.patch.object(sys, "argv", arguments):
                        return recover_stream.main()
                return command

            partial = (3, {"kept": plaintexts["kept"]}, [reason])
            with self.subTest(command="recover.py"):
                target = root / "single-export"
                *outcome, _ = export(single_export(target), target, secret, os.path.realpath(single / damaged))
                self.assertEqual(tuple(outcome), partial)
            failing = os.path.realpath(volumes[0] / damaged)
            for number, order in enumerate((volumes, volumes[::-1])):
                with self.subTest(copies="one", order=number):
                    target = root / ("lost-%d" % number)
                    *outcome, errors = export(volume_export(target, order), target, secret, failing)
                    self.assertEqual(tuple(outcome), partial, errors)
                    self.assertNotIn(passed_over, errors)
            (volumes[1] / damaged).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(single / damaged, volumes[1] / damaged)
            for number, order in enumerate((volumes, volumes[::-1])):
                with self.subTest(copies="two", order=number):
                    target = root / ("intact-%d" % number)
                    *outcome, errors = export(volume_export(target, order), target, secret, failing)
                    self.assertEqual(tuple(outcome), (0, plaintexts, []), errors)
                    # Only the failing volume, when tried first, is passed over.
                    self.assertEqual(errors.count(passed_over), 1 - number, errors)

    def test_pack_size_is_judged_where_packs_are_read(self):
        limit, body = recover.MAX_PACK_OBJECT_BYTES, b"stored unit"
        unit_id = recover.blake3_hash(body)
        with tempfile.TemporaryDirectory() as temporary:
            roots = [Path(temporary) / "oversized", Path(temporary) / "intact"]
            for root in roots:
                root.mkdir()
                (root / "unit.pack").write_bytes(body)
            # A sparse file: its bytes are never read, as its length is wrong.
            os.truncate(roots[0] / "unit.pack", limit + 1)

            def cas(length):
                return recover_stream.VolumeCas([str(root) for root in roots], {
                    unit_id: [("unit.pack", 0, len(body), unit_id, length, (1, bytes(32), bytes(16)))]}, 13)

            self.assertEqual(cas(len(body)).get(unit_id, test_recover.named(unit_id)), body)
            with self.assertRaisesRegex(recover.ResourceLimitError, "pack exceeds physical byte limit"):
                cas(limit + 1).get(unit_id, test_recover.named(unit_id))

    def test_expired_content_does_not_name_the_other_packs_of_its_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "directory.pack").mkdir()
            store, version = test_recover.Format1RethinkTests._released_unit_store(temporary, {
                bytes([2]) * 32: [("directory.pack", 5, 1, True)],
                bytes([1]) * 32: [("absent.pack", 5, 1, True)]})
            self.assertFalse(recover_stream.complete_content(store, version))
            self.assertTrue(store.version_expired(version))
            self.assertEqual(store.cas.unreadable_packs, set())


if __name__=="__main__":unittest.main()
