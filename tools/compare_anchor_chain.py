"""Read only a synthetic Directory store, then compare against native results."""
import json
import sys
from pathlib import Path
from unittest import mock

import blake3
import recover


def compare_indexes(store, expected, chain, data):
    _, shown, compacted = store.anchor_compaction
    shown_hash = blake3.blake3()
    for file, version in sorted(shown.items()):
        shown_hash.update(file)
        shown_hash.update(version)
    compacted_hash = blake3.blake3()
    for version in sorted(compacted):
        compacted_hash.update(version)
    pages = store.retained_manifest_sources[store.admitted_anchors[-1]]
    rows = dict(pages=len(pages), shown=len(shown), shown_hash=shown_hash.hexdigest(),
                compacted=len(compacted), compacted_hash=compacted_hash.hexdigest())
    if rows != expected["cold"][-1]["rows"]:
        raise ValueError(f"installed rows differ: {rows}")
    keys = {epoch: recover.derive_key(recover.INDEX_KEY, key)
            for epoch, key in store.epoch_keys.items()}
    selected = set()
    checked = []
    for candidate in chain:
        ref = recover.Message(candidate["retained_root"]).message(7)
        digest, size, name = recover._checkpoint_data_reference(ref.original, store.hash_shard_chars)
        if name not in data and candidate["height"] == 1:
            # No retirement exists in the initial synthetic snapshot.
            continue
        root, epoch, key = recover.open_predecessor_retained_root(
            store, candidate, data[name], digest, size, keys)
        _, leaves = recover.retained_page_list(
            root["selection_pages"], data, store.vault_id, epoch, key, store.hash_shard_chars)
        selections = recover.decode_selection_pages(recover.authenticated_retained_pages(
            leaves, data, store.vault_id, epoch, key, store.hash_shard_chars))
        checked.append(candidate["height"])
        for proposal, targets in selections:
            selected.update((proposal.hex(), target.hex()) for target in targets)
    if sorted(selected) != [tuple(pair) for pair in expected["selected"]]:
        raise ValueError("retirement selections differ")
    print(json.dumps(dict(installed=rows, retained_heights=checked, selections=len(selected))))


def compare(root):
    def open_store():
        return recover.Store(
            str(root / "store"),
            recover.parse_recovery_key((root / "fixture-recovery").read_text()),
            trust_anchor=recover.parse_init_info_trust_anchor((root / "fixture-init.json").read_bytes()),
        )

    snapshots = {}
    original = recover.open_anchored_checkpoint_snapshot

    def capture(store, candidate, votes, carriers, wire, data):
        result = original(store, candidate, votes, carriers, wire, data)
        snapshots[candidate["identity"]] = (result[4], data)
        return result

    with mock.patch.object(recover, "open_anchored_checkpoint_snapshot", capture):
        store = open_store()
    if store.partial_reasons:
        raise ValueError(store.partial_reasons)
    expected = json.loads((root / "release.json").read_bytes())
    if (len(store.admitted_anchors) != expected["height"]
            or store.admitted_anchors[-1].hex() != expected["hash"]):
        raise ValueError("cold anchor differs")
    compare_indexes(store, expected, *snapshots[store.admitted_anchors[-1]])
    visible = {}
    for path, version, contenders in store.current_files():
        if contenders != 1:
            raise ValueError("unexpected path conflict")
        visible[path] = version
    for version in store.current_objects():
        name = version.object_key.decode("ascii")
        if name in visible:
            raise ValueError("duplicate fixture key")
        visible[name] = version
    count = len(visible)
    store.cas.remember_pack_reads = False
    with (root / "expected.tsv").open() as rows:
        for line in rows:
            name, identity, digest = line.rstrip("\n").split("\t")
            version = visible.pop(name)
            store.verify_carrier(version)
            h = blake3.blake3()
            for chunk in store.iter_content(version):
                h.update(chunk)
            if version.id.hex() != identity or h.hexdigest() != digest:
                raise ValueError("cold version or body differs")
    if visible or store.cas.unreadable_packs:
        raise ValueError("extra entries or unreadable packs")
    print(json.dumps({"independent_entries": count, "height": expected["height"],
                      "compacted": len(store.anchor_compaction[2])}))
    if len(sys.argv) > 2 and sys.argv[2] == "--without-archive":
        # The same ordinary log, with no archive winner, must stay pending.
        with mock.patch.object(recover, "find_anchored_checkpoint", return_value=None) as lookup:
            pending = open_store()
        if (not lookup.called or len(pending.admitted_anchors) >= expected["height"]
                or not any("anchor vote carrier is missing" in r for r in pending.partial_reasons)
                or not any("anchor checkpoint is missing" in r for r in pending.partial_reasons)):
            raise ValueError(f"unresolved ordinary candidates were not reported: "
                             f"{pending.admitted_anchors=}, {pending.partial_reasons=}")
        print(json.dumps({"without_archive": "pending", "height": len(pending.admitted_anchors)}))


if __name__ == "__main__":
    compare(Path(sys.argv[1]))
