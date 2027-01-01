# Frozen core format

`core-v1/` is a store written by the native format 1 writer. The fixture is
refreshed while the format 1 baseline is under review. Once that baseline
is frozen, every later version must read the fixture without regeneration.
Its index is held in a sealed container and in open container tails
(`i/.../.open-*`), as a directory store writes it. Its checkpoint includes
the signed authority originals that support the cut. Its source devices were Full and
Partial, with binary raw keys, the 1024-byte key boundary, empty content, overwrite,
deletion, PATH/object separation, member revocation, an epoch change and a
recovery-key rotation. All credentials here are public synthetic test data.

The fixture contains only the encrypted store, its public initialization and
recovery inputs, expected plaintext and empty-directory names. No native
database or CAS is present. `hashes.json` authenticates the exact committed
input set during the native regression.

`frozen_core_v1.rs` joins from an empty directory, fetches content, checks
integrity, reopens and exports. `tools/test_frozen_core_v1.py` independently
exports the same store and compares every byte and object-key mapping.
Both are enforced by the repository's commit gate and full test entry point.

For a new fixture, first run `store_export_fixture` with an explicit output
directory, then use the `freeze_core_fixture` example to copy only the
permanent inputs into a new, absent destination. That example refuses to
replace an existing directory.

`core-v1-anchored/` records the compacted store from
`directory_store_second_member_return_fixture`. The fixture's executor
deletes the covered genesis container after confirming the anchor.
The snapshot keeps the sealed suffix containers above the admitted
frontier and excludes the temporary recovery reader's own open tail. The
native test joins with a recovery key, verifies the admitted checkpoint
and signed suffix, and reopens the vault. The independent reader exports
the same three files without a native database.
