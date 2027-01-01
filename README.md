# CipherFS

Client-side encrypted vault with multi-device interconnected sync, local serving and filesystem mounting

**Your data, yours alone.** · **Format 1 Frozen (2026-12-31)** · **Post-Quantum X-Wing + Ed25519 + XChaCha20-Poly1305** · **MIT**

[Website](https://cipherfs.com) · [Documentation](https://cipherfs.com/docs/) · [Format 1 Spec](docs/FORMAT.md) · [Benchmarks](docs/benchmarks.md) · [Roadmap](docs/roadmap.md)

![CipherFS End-to-End Encrypted Architecture](docs/assets/architecture-hero.svg)

Still keeping your files in plaintext on a cloud drive, an external disk, or a NAS? CipherFS **encrypts, compresses, and syncs in one go**: your files move across your computers, disks, NAS, S3, WebDAV, and cloud drives automatically, while every storage location sees nothing but authenticated ciphertext. Only your devices hold the keys.

---

## Why CipherFS

| Capability | What it gives you |
| --- | --- |
| **End-to-End Zero-Trust Crypto** | File names, directory trees, metadata, and content blocks are encrypted before leaving your device (`XChaCha20-Poly1305`, post-quantum `X-Wing` hybrid KEM, `Ed25519` signatures, `BLAKE3` content addressing). |
| **Automatic Transparent Compression** | Text, logs, code, and database dumps automatically compress with Zstandard (`ContentScheme = 2`) when saving ≥10%; incompressible photos, videos, and archives pass straight through (`ContentScheme = 1`) with zero tuning. |
| **Big Files & Millions of Small Files** | Large files split with FastCDC so only changed blocks upload; small files bundle automatically into ~6 MiB immutable packs; interrupted transfers resume cleanly. |
| **Heterogeneous Multi-Disk Pooling** | Pool up to **64 local disks of any size** under one logical `StoreId` with configurable per-file replicas (`copies = 2`, `3`, …), online `add`, `drain`, and `repair`—replacing file-level RAID 1/10 with single-disk independent survival. |
| **History, Trash & Conflict Safety** | Every write creates a causal version; accidental deletes wait in trash; concurrent edits on two devices keep both heads without overwriting either; optional anchored GC reclaims dead packs across all backends. |
| **Ransomware-Resistant Zero-Delete Writers** | Writing devices need read/write store credentials only—no delete right. Combined with bucket object lock and tamper-evident encrypted access audit logs, even a compromised server cannot erase history. |
| **Pluggable Local Storage Backends** | Zero-overhead `KvBackend` layer defaulting to pure-Rust `redb`, with lossless table-by-table conversion to optional `LMDB` (`--features lmdb-backend`) or pure-Rust `Fjall` LSM-Tree (`fjall-backend`). |
| **Decades-Long Offline Recovery** | Format 1 is **formally frozen (2026-12-31)**. Every vault and store carries `FORMAT.md`, `format-vectors/`, `recover.py`, and low-memory `recover_stream.py` so you can verify and export everything years later without installing CipherFS. |

---

## Pool Any Disks Without RAID Lock-In

![CipherFS Multi-Volume Disk Pooling and Failure Survival](docs/assets/multi-volume-resilience.svg)

CipherFS replaces **file-level RAID 1 / RAID 10** for personal NAS, media libraries, and archives: mix disks of different sizes, tolerate disk loss with `copies >= 2`, detect silent bit-rot on every read via BLAKE3 + AEAD, and even if more disks fail than `copies - 1`, every surviving disk still exports its complete files offline.

> **Honest boundary:** Multi-volume pooling uses whole-file replicas (not parity/erasure coding like RAID 5/6) and is not a kernel block device—keep traditional RAID/ZFS for OS boot drives, live relational databases, or VM random-overwrite images.

---

## Frozen Format 1 & Zero Vendor Lock-In

![CipherFS Format 1 Frozen and Four-Level Evolution Ladder](docs/assets/format1-longevity.svg)

Wire Format 1 and local database schema 1 were declared frozen on **2026-12-31 NZDT** ([FORMAT.md §10](docs/FORMAT.md#10-format-1-promise-and-evolution-ladder)). Existing authenticated store bytes retain their meaning permanently, while future additions climb a strict four-level evolution ladder without re-encrypting historical data.

---

## Install

```bash
brew install cipherfs/tap/cipherfs                                                            # macOS / Linux
scoop bucket add cipherfs https://github.com/cipherfs/scoop-bucket && scoop install cipherfs  # Windows
cargo install --git https://github.com/cipherfs/cipherfs                                      # from source
```

Prebuilt release archives are on [GitHub Releases](https://github.com/cipherfs/cipherfs/releases).

## Quick Start

```bash
# 1. Initialize a vault and put/list/read files
cipherfs vault init --path ~/vault
cipherfs file put --vault ~/vault --source ./notes.md --target docs/notes.md
cipherfs file list --vault ~/vault --long
cipherfs file get --vault ~/vault --source docs/notes.md --target ./notes-out.md

# 2. Pool multiple local disks of any size (copies = 2)
cipherfs store add volumes --vault ~/vault --dir /mnt/disk1/cfs --dir /mnt/disk2/cfs --dir /mnt/disk3/cfs --copies-count 2

# 3. Inspect machine-readable help or status (AFDATA JSON)
cipherfs help file list
cipherfs status --vault ~/vault --output json

# 4. Offline recovery years later without CipherFS installed
python3 recover_stream.py export-store /mnt/disk1/cfs ./restored-files
```

See [Use CipherFS](docs/usage.md) for device pairing, recovery keys, on-demand pinning, FUSE mounts, S3/WebDAV backends, and standalone recovery.

---

## A Real Run: 498 GB onto Google Drive

| Metric | Measured Result (Dec 2026 · macOS Partial Device → Google Drive) |
| --- | --- |
| **Dataset** | `498 GB` across `2,372 files` copied from an external SSD |
| **End-to-End Verified Upload** | `7 hours 14 minutes` (every file read back & verified until Google Drive confirmed every upload; local write+verify ~`40 MB/s`) |
| **Local Disk Footprint After Sync** | `~10 GB` (recently opened files stay cached; older blocks and Google Drive upload staging clear automatically) |
| **Cold Re-Open (from Cloud)** | `~1 minute` for a `1 GB` file (`11–20 MB/s`, bounded by Google Drive) |
| **Warm Re-Open (Cached)** | `1.6 seconds` for a `155 MB` file |

### Production Scale: 136M Index Rows on 10 HDDs (`redb` vs `LMDB` vs `Fjall`)

Measured on a live 15M+ object (~136M rows across 79 tables) vault writing ~44 KB small objects in 100-volume batches (~237,000 objects / ~10.5 GB per batch) with 100% S3 `HEAD` + ~6,687 byte-equal `GET` verification per batch:

| Engine | Type | Index Size | Sustained Write Rate | 100-Vol S3 Read Verify |
| --- | :---: | :---: | :---: | :---: |
| **`redb`** *(default)* | Pure-Rust CoW B-tree | 37.6–40.7 GiB | **632–758.7 keys/s** | `64.6 s` |
| **`LMDB` (`heed`)** *(optional)* | C mmap B+tree | **29–30 GiB (-25%)** | **423.7 keys/s** | `67.3 s` |
| **`Fjall` v3** *(optional)* | Pure-Rust LSM-Tree | **24 GiB (-37%)** | **191.7 keys/s** (677 k/s burst) | — |

See [Benchmarks and storage engine evaluation](docs/benchmarks.md) for the full optimization progression, conversion timings, and backend selection guide.

---

## Ecosystem & Language Bindings

- **CLI, FUSE mount, S3 front door, HTTP server & Rust core**: this repository (`cipherfs`)
- **C ABI (`cipherfs.h`)**: [`cipherfs-ffi`](https://github.com/cipherfs/cipherfs-ffi)
- **Python bindings (PyO3)**: [`cipherfs-python`](https://github.com/cipherfs/cipherfs-python)
- **Go bindings (cgo)**: [`cipherfs-go`](https://github.com/cipherfs/cipherfs-go)
- **Native desktop & mobile GUI**: planned on **Rune**, sharing the frozen Format 1 core ([Roadmap](docs/roadmap.md))

---

## Documentation

See the [Documentation index](docs/README.md) or jump straight in:

### Overview

- [Requirements](docs/requirements.md) — product requirements and explicit non-goals
- [Status and roadmap](docs/roadmap.md) — current implementation status by component
- [Technical commitments](docs/commitments.md) — security model, multi-volume stores and acceptance criteria
- [Benchmarks and storage engines](docs/benchmarks.md) — real-world Google Drive & 136M-row 10-HDD engine comparison

### Use and Operate

- [Use CipherFS](docs/usage.md) — everyday CLI usage, stores, export and recovery
- [Deployment and operations](docs/operations/README.md) — `cipherfs serve`, service setup and diagnostics
- [Credentials and sealing](docs/operations/credentials-sealing.md) — secret storage, sealing and key rotation
- [Access audit](docs/operations/access-audit.md) — tamper-evident audit log and verification
- [WebDAV stores](docs/operations/webdav.md) — connecting WebDAV storage backends
- [Peer connectivity and relays](docs/operations/relay-setup.md) — direct P2P and relay configuration

### Application Integration

- [Application integration](docs/integration/README.md) — integration overview and S3 front door
- [Application server API](docs/integration/server-api.md) — HTTP/REST API reference
- [Rust application integration](docs/integration/rust-api.md) — embedding `cipherfs` in Rust

### Architecture and Format 1 Specification

- [CipherFS Format 1 specification](docs/FORMAT.md) — frozen wire and store specification (with §10 evolution ladder)
- [Local vault format](docs/LOCAL-FORMAT.md) — frozen local metadata database schema 1
- [Format hard limits](docs/development/format-limits.md) — normative reader bounds and scale budgets
- [Architecture and format](docs/development/architecture.md) — system boundaries and component design
- [Algorithm registry](docs/development/algorithms.md) — cryptographic primitives and algorithm IDs
- [Local database reference](docs/development/database.md) — local `redb` tables and schema
- [Package and features](docs/development/features.md) — Cargo features and build profiles
- [Development and acceptance](docs/development/README.md) — building, testing and acceptance criteria
- [Format 1 acceptance checklist](docs/development/format-acceptance.md) — format conformance checklist
- [Scale budget acceptance procedure](docs/development/scale-budget.md) — scale and performance verification
- [Issues](docs/development/issues.md) — known issues and tracking
- [Architecture Decision Records (ADR)](docs/development/adr/README.md) — recorded architecture decisions

## License

MIT
