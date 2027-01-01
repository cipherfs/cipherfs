# CipherFS local vault format

This document specifies the device-local vault directory layout, local unlock wraps, local row sealing, `metadata.redb` originals, local BLAKE3 labels and settings keys, and offline vault-directory export. Shared store bytes are specified in [FORMAT.md](FORMAT.md).

A vault description bundle includes `FORMAT.md`, `LOCAL-FORMAT.md`, `development/format-limits.md`, `cipherfs.proto`, `local_metadata.proto`, `format-vectors/`, `recover.py` and `recover_stream.py`. A shared store description bundle excludes this file and `local_metadata.proto`.

| Constant | Value |
| --- | --- |
| Database schema | `1` |
| Local value page prefix | `\0CFSVPAG` (leading byte `0x00`) |
| Argon2id default memory / iterations / parallelism | `65536` KiB / `3` / `4` |
| Argon2id maximum memory / iterations / parallelism | `262144` KiB / `10` / `16` |
| Argon2id output bytes / version | `32` / `0x13` (`19`) |

The plain `settings["schema"]` value is a `DatabaseSchema` message (`local_metadata.proto`). Its number selects the local database adapter. All `local_metadata.proto` row values follow the closed canonical protobuf wire profile of [FORMAT.md §2.1](FORMAT.md#21-protobuf-wire-profile) (preserving shared open messages verbatim inside their enclosing `bytes` fields). Local streaming protobuf scanners (`LocalProtobufWireKind` with `VARINT = 1`, `FIXED64 = 2`, `LENGTH_DELIMITED = 3`, `FIXED32 = 4`, and `LocalProtobufFrame` without proto2 group fields) reject deprecated proto2 group wire types (`3` and `4`), reserved field numbers `19000..=19999`, and non-minimal varints identically to shared decoding. Compatibility between incompatible local schemas is provided by offline conversion. Rebuildable local index tables and redb storage internals are implementation-defined and can be reconstructed from the preserved originals below.

---

## 1. Vault directory layout and local JSON descriptors

| Path | Content |
| --- | --- |
| `metadata.redb` | Local database: originals, keys and rebuildable indexes |
| `storage/` | Default Full-device volume in the store layout ([FORMAT.md §4](FORMAT.md#4-store-layout)) |
| `cache/` | Default cache volume. `cipherfs-cache.json` marks each volume (`p/` objects at store names and signed offsets); `cache-index.redb` holds disposable range and eviction metadata |
| `init-info.json` | Pretty-printed JSON with `format = "cipherfs-init-info"`, integer `version = 1`, and top-level `trust_anchor` and `stores` members |
| `FORMAT.md`, `LOCAL-FORMAT.md`, `development/format-limits.md`, `cipherfs.proto`, `local_metadata.proto`, `format-vectors/`, `recover.py`, `recover_stream.py` | Vault self-description bundle (absent when switched off at creation) |
| `.cipherfs-owner/` | Process discovery (`owner.json`), OS lock (`owner.lock`), protected bearer token (`local-api.token`), Unix socket (`local-api.sock`) |
| `staging/` | Packs being assembled and sealed packs awaiting placement. Units received without a locator are stored as `received-<lookup>/<scheme>-<key_epoch>-<subtree>` (lookup under `cipherfs received unit lookup v1` with `lookup_key`), with `unit` sealed in `received_units` |
| `checkpoint-publications/`, `checkpoint-imports/`, `checkpoint-bootstrap/` | Private checkpoint build, import scratch and bootstrap staging |
| `audit/spool/` | Device-local access-audit spool (specified by the separate access-audit specification outside the format-1 vault bundle) |

**JSON descriptor rules:** Bound reads to 65,536 bytes before parsing; recursively reject duplicate member names at every level; require JSON integer `version` (missing/boolean/float is corruption; integer `> 1` is unsupported). Shared descriptors (`cipherfs-store.json`, `init-info.json`) ignore unknown members; device-local descriptors (`cipherfs-cache.json`, `cipherfs-volume.json`) reject unknown members.

- `cipherfs-cache.json`: compact JSON with trailing LF and five fields in order: `format` (`"cipherfs-cache"`), `version` (`1`), `vault_id`, `device_id` (unprefixed 52-char base32), `volume_id` (random 16-byte ID).
- `cipherfs-volume.json`: compact JSON with trailing LF and fields in order: `format` (`"cipherfs-volume"`), `version` (`1`), `vault_id`, `store_id`, `volume_id`, `volumes` (1–64 `{volume_id, detached}`), `copies` (`1..=attached_count`), `written_epoch_ms`. Core store readers ignore it.

---

## 2. Local unlock sources and recovery keys

### 2.1 Recovery-critical tables

| Table | Sealed | Key -> value |
| --- | --- | --- |
| `identity` | yes | `"device"` -> `LocalDeviceIdentity` (includes `vault_id`, `trust_anchor`, `device_seed_secret`, `device_name`, and `genesis_key_epoch` so offline vault export locates the genesis master key `K_0` directly without scanning `authority_segments`) |
| `epoch_keys` | yes | epoch (32 bytes) -> `EpochKeyMaterial` (every row satisfies `derive_key("cipherfs epoch identity v1", key_secret) == key_epoch`) |
| `unlock_sources` | no | source identity (1–64 ASCII `[A-Za-z0-9_-]`) -> `LocalUnlockSource` (at most 64 KiB, at most 32 rows; last row cannot be removed) |

### 2.2 Sealing local rows

From the 32-byte local storage key `L`:
- `seal_key = derive_key("cipherfs local row key v1", L)`
- `lookup_key = derive_key("cipherfs local lookup v1", L)`

A sealed row value is an `AeadCiphertext` (algorithm 1, XChaCha20-Poly1305) under `seal_key` with AAD:
`"cipherfs local row v1" ‖ 0x00 ‖ u32be(1) ‖ u32be(len(table_name)) ‖ table_name ‖ u32be(len(row_key)) ‖ row_key`.

### 2.3 Password, recovery and symmetric unlock sources

Each `unlock_sources` row holds a `LocalUnlockSource` with exactly one `source` branch sealing `LocalUnlockSecrets { device_seed_secret, local_storage_key_secret }`:

1. **Password (`unlock_sources["password"]`):** `LocalPasswordUnlock { kdf, wrap }`. Validate `kdf.algorithm = 1` (Argon2id), `salt` length `8..=48`, `output_length_bytes = 32`, `version = 0x13`, `memory_kib` / `iterations` / `parallelism` within maxima above, and `wrap.algorithm = 1` with 24-byte nonce. Derive `KEK = Argon2id(UTF-8 password, salt, memory_kib KiB, iterations, parallelism, 32 bytes, version 0x13)` (RFC 9106, no secret/AD) and open `wrap` with AAD `"cipherfs local secrets v1" ‖ 0x00 ‖ u32be(1)`.
2. **Recovery (`unlock_sources["recovery"]`):** `LocalRecoveryUnlock { recipient_public_key, wrap }`. `recipient_public_key` is the X-Wing public key (`PublicKeyAlgorithm = 2`) from `derive_key("cipherfs recovery x-wing seed v1", R)`; `wrap` is a `SealedBox` ([FORMAT.md §5.1](FORMAT.md#51-x-wing-sealed-boxes)) with label `"cipherfs local secrets v1"` and empty `context_fields`. Removing the recovery source writes `LocalUnlockPolicy { recovery_disabled: true }` at `settings["unlock-policy/v1"]`.
3. **Symmetric (any non-reserved identity):** `AeadCiphertext` (algorithm 1, fresh 24-byte nonce, 16–4,096 B ciphertext) sealed under a nonzero external 32-byte key with AAD `"cipherfs local unlock source v1" ‖ 0x00 ‖ u32be(1) ‖ u32be(len(identity)) ‖ identity`.

After unlocking `LocalUnlockSecrets`, open `identity["device"]` (`LocalDeviceIdentity`) with `seal_key` and require `device_seed_secret` to match.

---

## 3. Local BLAKE3 labels and settings keys

### 3.1 Local labels

| Label | Use |
| --- | --- |
| `cipherfs local row key v1` | `derive_key`: local row seal key from `L` |
| `cipherfs local row v1` | AEAD AAD prefix of a sealed local row |
| `cipherfs local lookup v1` | `derive_key`: local lookup key from `L` |
| `cipherfs local secrets v1` | AAD / SealedBox context of password and recovery unlock wraps |
| `cipherfs local unlock source v1` | AEAD AAD prefix of a symmetric unlock source |
| `cipherfs version location fence v1` | Keyed lookup binding VersionId, FileId and member stamp |
| `cipherfs local policy authority sources v1` | `derive_key`: verified authority source commitment for local policy winner |
| `cipherfs local table generation v1` | `derive_key`: ordered active/staged/retired native table-name registry |
| `cipherfs local checkpoint shadow layout v1` | `derive_key`: ordered native source table names of a fenced checkpoint baseline |
| `cipherfs path lookup v1` | Lookup domain of `local_paths` keys |
| `cipherfs dir lookup v1` | Lookup domain of parent directory in `namespace`, `local_children`, `dirs`, `directory_paths` |
| `cipherfs child lookup v1` | Lookup domain of immediate child (`parent ‖ 0x00 ‖ name`) in `namespace`, `local_children`, `dirs` |
| `cipherfs received unit lookup v1` | Lookup domain naming `staging/` directory of a received unit |
| `cipherfs local entry version v1` | `derive_key`: local-only entry version identity (`entry_id ‖ u64be(revision)`) |
| `cipherfs local unit identity v1` | `derive_key`: device-local key naming local-only units (`local_key ‖ S`) |
| `cipherfs p2p store id v1` | Device-local peer store identity derivation |
| `cipherfs local value scan source v1` | Local value page scan lookup |
| `cipherfs local value replacement source v1` | Local value page replacement lookup |
| `cipherfs local value owner v1` | Local value page owner lookup |
| `cipherfs local value generation v1` | Local value page generation lookup |
| `cipherfs retention policy order winner v1` | Retention policy winner MAC lookup |
| `cipherfs retention policy authority source v1` | Retention authority source lookup |
| `cipherfs checkpoint input item v1` | Checkpoint input item lookup |
| `cipherfs checkpoint input state v1` | Checkpoint input state lookup |
| `cipherfs checkpoint input partition v1` | Checkpoint partition lookup |
| `cipherfs checkpoint import scratch v1` | Checkpoint import scratch lookup |

`lookup(domain, identity) = keyed_hash(lookup_key, u32be(len(domain)) ‖ domain ‖ identity)`.

### 3.2 Persistent settings keys

| Key | Purpose |
| --- | --- |
| `schema` | Plain `DatabaseSchema` |
| `unlock-policy/v1` | Plain `LocalUnlockPolicy` |
| `local-stores/v1` | Sealed `LocalStoreConfigList` |
| `local-content-policy/v1` | Sealed `LocalContentPolicy` |
| `local-only-patterns/v1` | Sealed local-only patterns |
| `local-sync-peers/v1` | Sealed peer routes |
| `retirement-observed-epoch-ms/v1` | Sealed retirement observation clock |
| `server-cache-policy/v1` | Sealed server cache policy |
| `wire-format-block/v1/` | Sealed `FormatBlock` prefix keyed by 32-byte `DeviceId` (blocks only that author's suffix) |
| `format-stop-required/v1` | Sealed vault-wide required format number (`u32`) from a verified `u/` notice or archived upgrade chain |
| `access-audit-policy/v1` | Sealed access-audit policy |
| `recovery-delivery-pending/v1` | Sealed verification key of an undelivered recovery rotation |

---

## 4. Offline conversion

Before a release writes an incompatible local schema or redb layout, it must provide and verify an interruption-safe offline conversion that works with all stores disconnected. Conversion preserves keys, device identity (including `genesis_key_epoch`), pending operations, unpublished signed originals, local-only entries and ciphertext, publication/return journals, seen frontiers, anchors, vote locks, fences and volume-forget journals. Verify conversion offline by reopening the vault and comparing the offline export, then reconnecting stores and verifying pending work publishes once.

---

## 5. Local originals, compact rows and paged values

Preserve the local tables below until safely published or explicitly released:

| Table | Sealed | Key -> value |
| --- | --- | --- |
| `identity`, `epoch_keys`, `unlock_sources` | see §2.1 | Core unlock & identity rows |
| `pending` | yes | pending id `u64be` -> `LocalPendingRecord { original_record, committed_epoch_ms }` (no `operation_id`; at most 31 MiB of signed envelopes) |
| `segments` | no | `device_id32 ‖ u64be(seq)` -> raw segment wire bytes |
| `unpublished` | no | `u64be(seq)` -> `Empty` |
| `return_journal` | yes | empty key -> phase marker; `u64be(seq) ‖ u32be(ordinal)` -> `LocalReturnJournalEntry` (no `operation_id`) |
| `unpublished_versions` | yes | `u64be(seq)` -> count; `u64be(seq) ‖ u32be(ordinal)` -> `LocalUnpublishedVersion` |
| `local_entries` | yes | `entry_id16` -> `LocalEntry` |
| `entries` | yes | `FileId16` -> selected original input (with explicit source or 16-byte segment handle) |
| `entry_sources` | yes | `segment_hash[0..16]` -> `device_id32 ‖ u64be(seq) ‖ segment_hash[16..32] ‖ key_epoch32` |
| `versions` | yes | `FileId16 ‖ VersionId32` -> retained noncurrent original input |
| `bootstrap_sources`, `authority_segments` | no | `device_id32 ‖ u64be(seq)` -> raw signed segment bytes |
| `segment_hashes` | no | `device_id32 ‖ u64be(seq)` -> 32-byte BLAKE3 hash |
| `index_events` | yes | `device_id32 ‖ u64be(seq) ‖ u32be(ordinal)` -> `IndexEvent` or `\0CFSEVOR` reference |
| `author_index` | no | `device_id32 ‖ u64be(seq) ‖ u32be(ordinal) ‖ kind1 ‖ target` -> empty hint |
| `checkpoint_original_pool` | yes | Scoped approved contributions and merged originals |
| `store_credentials`, `recovery_claims`, `seen_frontier`, `local_value_pages`, `audit_outbox`, `audit_cursor`, `audit_cache`, `anchors`, `anchor_head`, `anchor_locks`, `fences` | mixed | Local credentials, claim state, rollback floor, paged values, audit outbox/cache, admitted anchors, vote locks and writer pack fences |

**Compact reference markers (first byte `0x00`):**
- `\0CFSVPAG`: Paged value manifest (`LocalValueManifest`, AAD domain `<table_name>/paged-value`) referencing `local_value_pages` (`1,048,576`-byte chunks, up to 30,832 pages).
- `\0CFSPGRP`: Grouped inline rows in `checkpoint_original_pool` (at most 944 plaintext bytes, AAD domain `<logical table>/group`).
- `\0CFSADMR`: Compact admitted-entry reference containing `FileId16 ‖ digest32` (48 bytes; no `operation_id`).
- `\0CFSMADM`: Merged original eligibility byte (`0` or `1`) resolving the admitted entry at the same position.
- `\0CFSCREF` / `\0current-original/v1`: Merged original reference `FileId16 ‖ digest32` resolving a selected entry.
- `\0CFSEVOR`: Compact `LocalIndexEventReference` in `index_events`.

`LocalVolumeForgetIntent` at `settings["volume-forget/v1/" ‖ StoreId16]` (max 1 MiB) journals single-volume detachment/forgetting and is resumed on vault open. `LocalPackIdentity` stores the 80-byte `PackId80` (`owner32 ‖ u64be(slot) ‖ u32be(hash_alg) ‖ hash32 ‖ u32be(length)`).

---

## 6. Offline export

1. Open `metadata.redb` and verify `settings["schema"]` equals `1`.
2. Unlock via password (§2.3.1), recovery key (§2.3.2) or symmetric source (§2.3.3) to obtain `device_seed` and `L`; verify `identity["device"]` (`LocalDeviceIdentity`) and read `genesis_key_epoch`.
3. Derive `seal_key` and `lookup_key` (§2.2), load all `epoch_keys`, locate `K_0 = epoch_keys[genesis_key_epoch]`, and derive `K_obj` and `K_unit_root`.
4. Enumerate `namespace` (`parent_lookup32 ‖ child_lookup32 ‖ FileId16`), `OBJECT`-namespace `entries`, and `local_entries`. Verify every `VersionId` and `FileId` (including `entry_kind`) against the authenticated original record body and its carrier (signed segment in `segments` / Full volumes, or admitted checkpoint contribution).
5. Decrypt each unit from staging, cache or Full-storage packs ([FORMAT.md §5.4](FORMAT.md#54-content-units-and-content-schemes)), checking plaintext length and `unit_id`.
6. Write shared and local-only entries under the export path and symlink-safety rules of [FORMAT.md §8](FORMAT.md#8-exporting-from-a-store), preserving `mtime_epoch_ns` and `executable`.
