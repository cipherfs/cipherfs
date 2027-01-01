"""Prepare reproducible leaf replay cases for the native manifest test."""
import json
import os
from pathlib import Path
import random

import recover

SEED = 20261217


def inputs(root):
    vectors = Path(__file__).resolve().parents[1] / "tests/core/format-vectors/manifest.json"
    for index, check in enumerate(json.loads(vectors.read_bytes())["checks"]):
        for page in check.get("manifest_pages", []):
            if page["kind"] == "leaf":
                yield f"shared/{index}", bytes.fromhex(page["digest"]), bytes.fromhex(page["wire"])
    store = recover.Store(str(root / "store"),
                          recover.parse_recovery_key((root / "recovery-key.txt").read_text().strip()),
                          trust_anchor=recover.parse_init_info_trust_anchor((root / "init-info.json").read_bytes()))
    assert not store.partial_reasons
    files = {name: version for name, version, _ in store.current_files()}
    assert set(files) == {path.name for path in (root / "expected").iterdir()}
    for name in sorted(files):
        version = files[name]
        assert store.read(version) == (root / "expected" / name).read_bytes()
        digest = version.content._root
        if digest is None:
            continue
        kind, units = recover.MANIFEST_PAGES[digest]
        assert kind == "leaf", name
        wire = b"".join(recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units)
        yield f"v1/{name}", digest, wire


def replay(root, pages, roots=()):
    recover.MANIFEST_PAGES.clear()
    recover.PAGE_ORIGINS.clear()
    try:
        for page in roots:
            recover.register_manifest_page(6, page)
        for page in pages:
            recover.register_manifest_page(5, page)
        units = recover.resolve_manifest(root)
    except recover.MissingManifestPage:
        return "pending"
    except recover.FormatError:
        return "reject"
    return b"".join(u.id + u.plain_length.to_bytes(4, "big") for u in units).hex()


def cases(name, root, wire):
    assert recover.derive_key(recover.MANIFEST_LEAF, wire) == root
    units = [recover.Unit(m) for m in recover.Message(wire).repeated_messages(1)]
    fields = [recover._pb_bytes(1, recover._unit_wire(unit)) for unit in units]
    assert len(fields) >= 2 and b"".join(fields) == wire
    rng = random.Random(f"{SEED}/{name}")
    index = rng.randrange(len(units))
    other = (index + 1) % len(units)
    swapped = fields.copy()
    swapped[index], swapped[other] = swapped[other], swapped[index]
    changed = bytearray(wire)
    changed[wire.index(units[index].id) + rng.randrange(32)] ^= 1
    edits = {"original": [wire], "truncate": [wire[:-1]], "change": [bytes(changed)],
             "swap": [b"".join(swapped)], "repeat": [wire, wire], "missing": []}
    for label, delta in (("minus", -1), ("plus", 1)):
        revised = fields.copy()
        unit = units[index]
        unit.plain_length += delta
        revised[index] = recover._pb_bytes(1, recover._unit_wire(unit))
        unit.plain_length -= delta
        edits[label] = [b"".join(revised)]
    for label, pages in edits.items():
        # Keep the old reference, then also compare the decoded unit list of
        # a new version explicitly referencing a changed canonical leaf.
        references = [(label, root)]
        if label in ("swap", "change", "minus", "plus"):
            references.append((label + "-new-root", recover.derive_key(recover.MANIFEST_LEAF, pages[0])))
        for operation, reference in references:
            outcome = replay(reference, pages)
            yield dict(name=f"{name}/{operation}", root=reference.hex(),
                       pages=[page.hex() for page in pages], expected=outcome)


def tree_cases(name, digest, wire):
    # Extend one actual leaf into a two-level tree without changing the store.
    units = [recover.Unit(m) for m in recover.Message(wire).repeated_messages(1)]
    field = recover._pb_bytes(1, recover._unit_wire(units[0]))
    full = field * 4096
    first = recover.derive_key(recover.MANIFEST_LEAF, full)
    head, tail = [recover._pb_bytes(1, recover._digest_wire(d)) for d in (first, digest)]
    root = head + tail
    pages = [full, wire]
    ordered = [units[0]] * 4096 + units
    accepted = b"".join(u.id + u.plain_length.to_bytes(4, "big") for u in ordered).hex()
    for label, roots, leaves, expected in [
        ("original", [root], pages, accepted),
        ("reverse-delivery", [root], pages[::-1], accepted),
        ("repeat", [root, root], pages + [wire], accepted),
        ("missing-root", [], pages, "pending"),
        ("missing-first", [root], [wire], "pending"),
        ("missing-last", [root], [full], "pending"),
        ("truncate", [root[:-1]], pages, "reject"),
        ("change", [root[:-1] + bytes([root[-1] ^ 1])], pages, "pending"),
        ("swap", [tail + head], pages, "pending"),
        ("swap-new-root", [tail + head], pages, "reject"),
        ("minus", [head], pages, "reject"),
        ("plus", [head + head + tail], pages, "pending"),
    ]:
        reference = recover.derive_key(recover.MANIFEST_ROOT, roots[0] if label == "swap-new-root" else root)
        outcome = replay(reference, leaves, roots)
        assert outcome == expected, (name, label)
        yield dict(name=f"{name}/tree/{label}", root=reference.hex(),
                   roots=[r.hex() for r in roots], pages=[p.hex() for p in leaves], expected=outcome)


if __name__ == "__main__":
    originals = list(inputs(Path(os.environ["CIPHERFS_SMALL_VAULT_GENERATIONS_FIXTURE_PATH"])))
    rows = [case for original in originals for case in cases(*original)]
    for prefix in ("shared/", "v1/"):
        source = next(item for item in originals if item[0].startswith(prefix))
        rows.extend(tree_cases(*source))
    Path(os.environ["CIPHERFS_MANIFEST_CASES"]).write_text(json.dumps(rows), encoding="utf-8")
    for prefix in ("shared/", "v1/"):
        group = [row["expected"] for row in rows if row["name"].startswith(prefix)]
        assert group and "reject" in group and "pending" in group
        print(prefix, "seed", SEED, "cases", len(group), "reject", group.count("reject"),
              "pending", group.count("pending"))
