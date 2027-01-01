# Benchmarks and Storage Engine Evaluation

This document records real-world, end-to-end verified benchmarks of CipherFS on production workloads rather than synthetic microbenchmarks. Every measurement below includes full client-side encryption (`XChaCha20-Poly1305`), content addressing (`BLAKE3`), Zstandard compression evaluation, Ed25519 segment signing, local metadata transactions, and read-back verification.

---

## 1. Real-World Cloud Sync: 498 GB onto Google Drive

| Metric | Measured Result (Dec 2026 · macOS Partial Device → Google Drive) |
| --- | --- |
| **Dataset** | `498 GB` across `2,372 files` copied from an external SSD |
| **End-to-End Verified Upload** | `7 hours 14 minutes` (every file read back & verified until Google Drive confirmed every upload; local write+verify ~`40 MB/s`) |
| **Local Disk Footprint After Sync** | `~10 GB` (recently opened files remain cached; older blocks and upload staging clear automatically) |
| **Cold Re-Open (from Cloud)** | `~1 minute` for a `1 GB` file (`11–20 MB/s`, bounded by Google Drive) |
| **Warm Re-Open (Cached)** | `1.6 seconds` for a `155 MB` file |

---

## 2. Production Small-Object Scale: 136M Index Rows on 10 HDDs

### Test Environment and Methodology

- **Workload**: Continuous migration of sealed ~44 KB small-object volumes (~236,000–239,000 objects, ~10.5 GB payload per 100-volume batch) into a single CipherFS Full vault.
- **Hardware**: Single Linux amd64 host with **10 pooled HDDs** (`copies = 1`, dedicated per-disk writer threads) for encrypted packs and an **NVMe SSD** for the local metadata index (~136 million rows across 79 tables, ~15–16 million live objects).
- **Verification**: Every 100-volume batch runs `HEAD` checks on 100% of imported keys plus ~6,687 full byte-equal `GET` reads through the CipherFS S3 front door before marking the batch complete.

### Write-Path Optimization Progression (`redb`)

| Stage | Key Changes | Index Size | `native_write` (100 vols) | Sustained Write Rate | Full Batch (incl. S3 Verify) |
| --- | --- | :---: | :---: | :---: | :---: |
| **Baseline** | Single-object FFI writes | 4.7–5.8 GiB | `~1,240 s` | ~190 keys/s | `~1,540 s` |
| **`redb` v5** | Parallel chunk/encrypt batch API (`2,048` objects/sub-batch), per-HDD mirror threads | 35.8–38.4 GiB | `410.1 s` | **575.3 keys/s** | `481.6 s` |
| **`redb` + Route 3** | Direct published batch commit (no double-encode or `Pending` contention), reuse in-memory multi-part segments, single-pass `put_new_current_version` (4× → 1× `VersionIndex` writes; eliminate transient `Versions` & `Settings` write-then-delete) | 37.6 GiB | **`312.5 s`** | **743–758.7 keys/s** (+31.9%) | **`382.5 s`** (-99.1 s/batch) |
| **`redb` v6** (current default) | Configurable `CIPHERFS_REDB_CACHE_MIB` (`2048 MiB` on server; `8 MiB` default preserved for 512 MiB clients), `4,096` sub-batch (`192 MiB`), `write_generation` TOCTOU fast path, 16 chunk workers, 128-pack background mirror | 40.1–40.7 GiB | `374.9–387.3 s` | **617–686 keys/s** | `445.7–483.2 s` |

> At `758.7 keys/s` (~44 KB/object), CipherFS sustains **~33.4 MB/s** of authenticated ciphertext ingestion across 10 HDDs while maintaining full causal versioning, BLAKE3 content addressing, and Ed25519-signed index segments on a 15M+ object database.

---

## 3. Pluggable `KvBackend` Comparison: `redb` vs `LMDB` vs `Fjall`

`MetadataStore` abstracts all persistence behind a zero-overhead `KvBackend` / `KvDatabase` layer with lossless table-by-table conversion (`KvDatabase::copy_all`, verifying exact table sets and per-table row counts). We converted the live **136-million-row / 79-table** production database and benchmarked three engines head-to-head on the exact same 100-volume workload:

| Engine / Configuration | Type & Language | Lossless Conversion (`redb → target`) | Index Footprint | Sustained Write Rate | 100-Vol S3 Read Verify | Notes |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| **`redb` + Route 3 / v6** *(default)* | CoW B-tree (Pure Rust) | — | 37.6–40.7 GiB | **632–758.7 keys/s** | **`64.6 s`** | Fastest overall; zero C dependencies; zero `map_size` configuration |
| **`LMDB` (`heed 0.23`)** *(`--features lmdb-backend`)* | mmap B+tree (C) | `565.6 s` (135.97M rows; no unpack needed) | **29–30 GiB (-25%)** | **423.7 keys/s** (`558.3 s`, cold first batch with `BTreeMap` overlay) | `67.3 s` | Rock-solid steady throughput (zero compaction jitter); 25% smaller than `redb`; 6,687 byte-equal S3 GETs verified |
| **`Fjall` v3** *(best LSM, `fjall-backend`)* | LSM-Tree (Pure Rust) | `498.0 s` + `86.5 s` `VersionIndex` unpack | **24 GiB (-37%)** | **677.2 keys/s** burst<br>**191.7 keys/s** sustained (277 s avg) | — | 81 per-table Keyspaces + disabled ciphertext LZ4 + exact-key `VersionIndex`; smallest disk footprint |
| **`Fjall` v1 / v2 / v4** | LSM-Tree (Pure Rust) | `444–696 s` | 22–25 GiB | 68–145 keys/s | — | v1: single keyspace + LZ4; v2: unpacked `VersionIndex`; v4: extra persistent prefix keyspace added 77 SSTables & regressed |

---

## 4. Key Engineering Insights

1. **Why B-trees beat LSM-Trees on CipherFS when the index fits in RAM**:
   CipherFS writes are not blind appends—every file write performs ~10–15 cross-table lookups (namespace conflict checks, file state, version index, unit deduplication, directory counts) inside an atomic transaction. Under a 136M-row random-key workload:
   - **`redb`** keeps 79 independent shallow B-trees warm in the OS page cache + userspace page cache (`CIPHERFS_REDB_CACHE_MIB`) with zero compaction and zero SSTable fan-out.
   - **`Fjall 3.1`** accumulates 77–102 SSTables per multi-GiB keyspace (`Entries`, `VersionIndex`, `UnitIndex`, `Namespace`, `SourceIndex`) and lacks Prefix Bloom Filters; ~35,000 point/prefix lookups per 2,048-object batch become read-amplification bound once the block cache saturates.
2. **Backend-capability switching (`prefers_row_grouping()`)**:
   CipherFS groups adjacent `VersionIndex` rows into packed B-tree entries (`prefers_row_grouping() => true` on `redb` and `LMDB`) to minimize B-tree depth and page overhead, while automatically switching to exact 1-row-per-key lookups (`prefers_row_grouping() => false` on `Fjall`) so LSM-Tree Full-Key Bloom Filters apply cleanly.
3. **Client memory budget vs. server throughput**:
   `redb`'s userspace page cache defaults to **8 MiB** (`16 MiB` combined across metadata + CAS) to honor CipherFS's 512 MiB client memory profile. Servers and bulk-intake pipelines can raise it without recompiling via `CIPHERFS_REDB_CACHE_MIB` (for example `CIPHERFS_REDB_CACHE_MIB=2048`).

---

## 5. Choosing a Metadata Backend

| Scenario | Recommended Backend | Why |
| --- | :---: | --- |
| **General desktop, mobile, NAS & servers (index fits in RAM)** | **`redb`** *(default)* | Fastest sustained read/write, 100% pure Rust, zero configuration, battle-tested default |
| **Linux/macOS servers wanting ~25% smaller B+tree index** | **`LMDB`** (`--features lmdb-backend`) | Mature C mmap B+tree, no CoW fragmentation, steady throughput; requires 64-bit virtual `map_size` (`CIPHERFS_LMDB_MAP_SIZE_GIB`) |
| **Disk-constrained pure-Rust deployments wanting ~37% smaller index** | **`Fjall`** (`fjall-backend`) | Pure Rust LSM-Tree, smallest on-disk footprint, lossless `redb ↔ fjall` conversion |

See [Local database reference](development/database.md) and [Scale budget acceptance procedure](development/scale-budget.md) for schema details and verification procedures.
