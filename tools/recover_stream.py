#!/usr/bin/env python3
"""Bounded store export using the unchanged independent recover.py parser."""
import argparse
import base64
import contextlib
import errno
import json
import os
import stat
import shutil
import tempfile
import sys

import recover


def write_content(store, version, destination):
    body = version.content
    descriptor, temporary = tempfile.mkstemp(prefix=".cipherfs-recover-", dir=os.path.dirname(destination))
    try:
        written_bytes = 0
        with os.fdopen(descriptor, "wb") as output:
            for unit in body.units:
                store.cas.packs.clear()
                plaintext = store.read_unit(body, unit)
                store.cas.packs.clear()
                recover.require(plaintext is not None, "content unit is missing")
                output.write(plaintext)
                written_bytes += len(plaintext)
            recover.require(written_bytes == body.size, "content size mismatch")
        if body.executable:
            os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        os.utime(temporary, ns=(body.mtime_ns,) * 2)
        os.link(temporary, destination)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def same_file_bytes(first, second):
    with open(first, "rb") as left, open(second, "rb") as right:
        while True:
            a, b = left.read(1024 * 1024), right.read(1024 * 1024)
            if a != b:
                return False
            if not a:
                return True


def check_volume_roots(roots):
    identity, layout, descriptors, ids = None, None, [], set()
    for root in roots:
        recover.require(os.path.isdir(root), "volume is unavailable: " + root)
        native = recover.read_store_descriptor(root)
        vault_id = recover.unbase32(native["vault_id"], 16)
        marker_directory = os.path.join(root, "s")
        recover.require(os.path.isdir(marker_directory), "volume must have one logical store marker")
        markers = sorted(os.listdir(marker_directory))
        recover.require(len(markers) == 1, "volume must have one logical store marker")
        marker_path = os.path.join(marker_directory, markers[0])
        recover.require(os.path.isfile(marker_path) and not os.path.islink(marker_path)
                        and os.stat(marker_path).st_size == 0,
                        "volume store marker must be an empty regular file")
        store_id = recover.unbase32(markers[0], 16)
        recover.require(store_id != bytes(16), "volume store identity must be nonzero")
        current = (vault_id, store_id)
        recover.require(identity is None or identity == current, "volumes belong to different logical stores")
        identity = current
        current_layout = (native["sequence_shard_chars"], native["hash_shard_chars"])
        recover.require(layout is None or layout == current_layout, "volumes declare different path layouts")
        layout = current_layout
        descriptor_path = os.path.join(root, "cipherfs-volume.json")
        if not os.path.isfile(descriptor_path):
            descriptors.append(None)
            continue
        with open(descriptor_path, "rb") as source:
            wire = source.read(65537)
        recover.require(len(wire) <= 65536, "volume descriptor exceeds 65536 bytes")
        def unique(pairs):
            result = {}
            for name, value in pairs:
                recover.require(name not in result, "duplicate volume descriptor member")
                result[name] = value
            return result
        descriptor = json.loads(wire, object_pairs_hook=unique)
        recover.require(set(descriptor) == {"format", "version", "vault_id", "store_id", "volume_id",
                                           "volumes", "copies", "written_epoch_ms"},
                        "invalid volume descriptor members")
        recover.require(descriptor.get("format") == "cipherfs-volume", "volume descriptor format is invalid")
        recover.require("version" in descriptor, "volume descriptor version is missing")
        recover.require(type(descriptor["version"]) is int and descriptor["version"] == 1, "volume descriptor version is not supported")
        recover.require((recover.unbase32(descriptor["vault_id"], 16),
                         recover.unbase32(descriptor["store_id"], 16)) == identity,
                        "volume descriptor identity differs")
        volume_id = recover.unbase32(descriptor["volume_id"], 16)
        recover.require(volume_id not in ids, "duplicate volume identity")
        ids.add(volume_id)
        members = descriptor["volumes"]
        recover.require(all(set(member) == {"volume_id", "detached"} for member in members),
                        "invalid volume member fields")
        member_ids = [recover.unbase32(member["volume_id"], 16) for member in members]
        recover.require(1 <= len(members) <= 64 and len(set(member_ids)) == len(members)
                        and volume_id in member_ids and all(type(member["detached"]) is bool for member in members)
                        and type(descriptor["copies"]) is int and 1 <= descriptor["copies"] <= sum(not member["detached"] for member in members)
                        and type(descriptor["written_epoch_ms"]) is int and descriptor["written_epoch_ms"] >= 0,
                        "invalid volume topology")
        descriptors.append(descriptor)
    present = [descriptor for descriptor in descriptors if descriptor is not None]
    if present:
        recover.require(len(present) == len(descriptors), "volume descriptor is missing")
        latest = max(present, key=lambda descriptor: descriptor["written_epoch_ms"])
        topology = lambda descriptor: (descriptor["copies"], sorted((member["volume_id"], member["detached"]) for member in descriptor["volumes"]))
        recover.require(all(descriptor["written_epoch_ms"] != latest["written_epoch_ms"] or topology(descriptor) == topology(latest) for descriptor in present),
                        "conflicting latest volume topology")
        # Explicitly supplied older disks can contribute verified objects.
        # Their own stale descriptors never expand the newest placement list.
    return bool(present), layout


@contextlib.contextmanager
def store_union(roots, sequence_shard_digits, hash_shard_chars):
    if len(roots) == 1:
        yield roots[0]
        return
    # Only metadata is projected into the ordinary directory parsed by the
    # frozen reader. Packs are not opened here: each unit is authenticated when
    # it is read from its original root, so a pack that cannot be read costs
    # only the files that need it.
    with tempfile.TemporaryDirectory(prefix="cipherfs-volume-recovery-") as temporary:
        for root in roots:
            for directory, children, files in os.walk(root, followlinks=False):
                recover.require(not any(os.path.islink(os.path.join(directory, child)) for child in children),
                                "store must not contain symbolic links")
                for filename in files:
                    source = os.path.join(directory, filename)
                    relative = os.path.relpath(source, root)
                    kind = relative.split(os.sep, 1)[0]
                    if relative != "cipherfs-store.json" and kind not in ("s", "i", "p", "r", "c", "k", "u"):
                        print("ignored store object: " + relative.replace(os.sep, "/"), file=sys.stderr)
                        continue
                    recover.require(not os.path.islink(source), "store must not contain symbolic links")
                    if kind == "p":
                        try:
                            category, _ = recover.parse_object_name(relative.replace(os.sep, "/"), sequence_shard_digits, hash_shard_chars)
                            recover.require(category == "pack", "invalid pack path")
                        except recover.FormatError:
                            print("ignored store object: " + relative.replace(os.sep, "/"), file=sys.stderr)
                        continue
                    destination = os.path.join(temporary, relative)
                    os.makedirs(os.path.dirname(destination), mode=0o700, exist_ok=True)
                    if os.path.exists(destination):
                        recover.require(same_file_bytes(source, destination), "conflicting immutable volume object: " + relative)
                        continue
                    try:
                        os.link(source, destination, follow_symlinks=False)
                    except OSError as error:
                        if error.errno not in (errno.EXDEV, errno.EPERM, errno.EOPNOTSUPP):
                            raise
                        with open(source, "rb") as input_file, open(destination, "xb") as output:
                            shutil.copyfileobj(input_file, output, 1024 * 1024)
        yield temporary


class VolumeCas(recover.StoreCas):
    """Use the frozen pack/unit verifier against each physical root."""
    def __init__(self, roots, locations, sequence_shard_digits, released_paths=frozenset(),
                 compacted_paths=frozenset()):
        super().__init__(roots[0], sequence_shard_digits)
        self.roots, self.locations = roots, locations
        self.released_paths = released_paths
        self.compacted_paths = compacted_paths


def complete_content(store, version):
    """Whether every unit can be read. Like recover.py's iter_content, this
    reads nothing of expired content and stops at the first unread unit, so
    both commands report the same unreadable packs and unopened schemes."""
    if store.version_expired(version):
        return False
    try:
        units = version.content.units
    except recover.MissingManifestPage:
        return False
    for unit in units:
        store.cas.packs.clear()
        plaintext = store.read_unit(version.content, unit)
        store.cas.packs.clear()
        if plaintext is None:
            return False
    return True


def export_store(arguments, root, allow_missing, volume_roots=None, sequence_shard_digits=13):
    anchor = None
    if arguments.trust_anchor:
        with open(arguments.trust_anchor, "rb") as source:
            anchor = recover.parse_init_info_trust_anchor(source.read(65537))
    key = recover.parse_recovery_key(recover.read_secret("CIPHERFS_RECOVERY_KEY_SECRET", "Recovery key: "))
    try:
        store = recover.Store(
            root, key, anchor,
            allow_pre_upgrade_snapshot=getattr(arguments, "allow_pre_upgrade_snapshot", False))
    except recover.RecoveryPartial as error:
        recover.require(not os.path.lexists(arguments.target), "the export target must not exist")
        os.makedirs(arguments.target, mode=0o700)
        with open(os.path.join(arguments.target, "missing.json"), "x", encoding="utf-8") as output:
            json.dump({"missing_files_count": 0, "missing_paths": [], "colliding_paths": [],
                       "partial_reasons": [str(error)]}, output, sort_keys=True)
            output.write("\n")
        print("partial recovery: " + str(error), file=sys.stderr)
        return 3
    partial_reasons = list(getattr(store, "partial_reasons", []))
    if volume_roots is not None:
        store.cas = VolumeCas(volume_roots, store.cas.locations, sequence_shard_digits,
                              store.cas.released_paths, store.cas.compacted_paths)
    files = list(store.current_files())
    directories = list(store.current_directories())
    objects = list(store.current_objects())
    files, directories, unsafe = recover.classify_export_layout(files, directories)
    partial_reasons.extend(unsafe)
    mapping = []
    object_directory = None
    if objects:
        occupied = [path for path, *_ in files] + [path for path, _ in directories]
        object_directory = recover.object_export_directory(occupied, arguments.target)
        for version in sorted(objects, key=lambda value: value.file_id):
            files.append((object_directory + "/" + recover.base32(version.file_id), version, 1))
            mapping.append({"file_id": recover.base32(version.file_id),
                            "key_base64": base64.b64encode(version.object_key).decode("ascii")})
    missing = []
    available = []
    for entry in files:
        path, version, _ = entry
        store.verify_carrier(version)
        if getattr(version.content, "is_symlink", False):
            try:
                recover.read_symlink_target(version, store.iter_content(version))
            except recover.InvalidSymlinkTarget as error:
                reason = recover.invalid_symlink_reason(path, error)
                partial_reasons.append(reason)
                print("partial recovery: " + reason, file=sys.stderr)
                continue
            except recover.MissingExportContent:
                # Reported below with every other incomplete file.
                pass
            finally:
                store.cas.packs.clear()
        if complete_content(store, version):
            available.append(entry)
        elif allow_missing:
            missing.append(path)
            if store.version_expired(version):
                print("content expired: %s" % path, file=sys.stderr)
        else:
            raise recover.FormatError("content expired" if store.version_expired(version)
                                      else "content unit is missing")
    files = available
    exported_objects = {recover.base32(version.file_id) for path, version, _ in files if object_directory is not None and path.startswith(object_directory + "/")}
    mapping = [entry for entry in mapping if entry["file_id"] in exported_objects]
    recover.check_export_layout([path for path, _, _ in files],
                                [path for path, _ in directories], allow_conflicts=True)
    recover.require(not os.path.lexists(arguments.target), "the export target must not exist")
    os.makedirs(arguments.target, mode=0o700)
    collisions = []
    written = 0
    known_directories = {}
    exported_objects = set()
    for path, version in directories:
        store.verify_carrier(version)
        recover.prepare_export_directory(arguments.target, path, path, known_directories,
                                         collisions, partial_reasons)
    for path, version, _ in files:
        store.verify_carrier(version)
        destination = os.path.join(arguments.target, *path.split("/"))
        if not recover.prepare_export_directory(arguments.target, path, path.rpartition("/")[0],
                                                known_directories, collisions, partial_reasons):
            continue
        try:
            write_content(store, version, destination)
            written += 1
            recover.note_materialized_symlink(path, version)
            if object_directory is not None and path.startswith(object_directory + "/"):
                exported_objects.add(path.rsplit("/", 1)[1])
        except OSError as error:
            if error.errno == errno.ENAMETOOLONG:
                partial_reasons.append(recover.export_long_path_reason(path))
            elif error.errno in (errno.EEXIST, errno.EISDIR, errno.ENOTDIR):
                collisions.append(path)
            else:
                raise
    if object_directory is not None and mapping:
        path = os.path.join(arguments.target, object_directory, "keys.jsonl")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            for entry in mapping:
                if entry["file_id"] not in exported_objects:
                    continue
                output.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
    # 9.1: name each pack and scheme that left a unit unread; a store without
    # a pack CAS has none.
    cas = getattr(store, "cas", None)
    partial_reasons.extend("unreadable pack range in " + path
                           for path in sorted(getattr(cas, "unreadable_packs", ())))
    partial_reasons.extend(recover.unsupported_scheme_reasons(getattr(cas, "unsupported_schemes", ())))
    if missing or collisions or partial_reasons:
        suffix = 0
        while True:
            name = "missing.json" if suffix == 0 else "missing-%d.json" % suffix
            try:
                descriptor = os.open(os.path.join(arguments.target, name),
                                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                suffix += 1
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump({"missing_files_count": len(missing), "missing_paths": sorted(missing),
                       "colliding_paths": sorted(collisions), "partial_reasons": partial_reasons},
                      output, sort_keys=True)
            output.write("\n")
        print("recovery report: " + name, file=sys.stderr)
    print("exported %d complete files to %s" % (written, arguments.target))
    # A partial export returns 3, as recover.py does; 1 means the export failed.
    return 3 if missing or collisions or partial_reasons else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["export-store"])
    parser.add_argument("store", nargs="?")
    parser.add_argument("target", nargs="?")
    parser.add_argument("--volume", action="append", default=[], help="Repeat to export the union of available volume roots")
    parser.add_argument("--trust-anchor")
    parser.add_argument("--allow-pre-upgrade-snapshot", action="store_true",
                        help="export the last verified pre-upgrade anchor snapshot (exits with code 3)")
    try:
        arguments = parser.parse_intermixed_args()
        if arguments.target is None and arguments.volume and arguments.store is not None:
            arguments.target, arguments.store = arguments.store, None
        if arguments.target is None or not arguments.store and not arguments.volume:
            parser.error("provide STORE TARGET, or TARGET with repeated --volume")
        roots = list(dict.fromkeys(os.path.realpath(path) for path in ([arguments.store] if arguments.store else []) + arguments.volume))
        recover.require(1 <= len(roots) <= 64, "provide between 1 and 64 volumes")
        is_volume, layout = check_volume_roots(roots)
        with store_union(roots, *layout) as root:
            return export_store(arguments, root, True,
                                roots if len(roots) > 1 else None, layout[0])
    except (recover.FormatError, OSError, ValueError, KeyError, TypeError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
