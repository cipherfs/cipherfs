# Status and roadmap

The [requirements](requirements.md) set the target; this page lists every part of CipherFS by component, with its status (`available`, `in progress`, `planned`, or `not planned`). The order is a commitment, dates are not.

Every entry starts with its name and status, then one plain sentence. The home page shows those two lines; everything after them is detail for developers.

<a id="core"></a>

## Core and storage

What the vault and its encrypted storage do, whichever way you reach them.

### End-to-end encryption & verified reads (available)

File names and contents stay encrypted on every store, and every read is cryptographically verified.

Client-side encryption (`XChaCha20-Poly1305`), post-quantum hybrid key encapsulation (`X-Wing`), `Ed25519` signed logs, `BLAKE3` content identities, and an encrypted `redb` local index. Shared wire format 1 and database schema 1 were declared frozen on 2026-12-31 with a four-level evolution ladder ([FORMAT.md §10](FORMAT.md#10-format-1-promise-and-evolution-ladder)).

### Automatic transparent compression (available)

Text, logs, code and database dumps compress automatically with Zstandard before encryption; incompressible media passes through untouched.

Each newly written unit is compressed once with `zstd` (`ContentScheme = 2`) and stored compressed only when that saves at least 10%, with zero configuration. Media, archives and already-compressed payloads use raw `ContentScheme = 1` with no overhead.

### Large and small files (available)

Large files split into blocks for incremental uploads, while small files bundle into multi-megabyte objects automatically.

Content-defined block splitting avoids re-uploading unchanged parts of large files; small-file bundling prevents stores from filling up with millions of tiny objects, with zero tuning required.

### Unified pack storage (available)

The writer seals each pack once, and devices and stores retain its name when they transfer or serve it.

Writes enter durable staging. Full devices count as holders after the pack reaches their configured replicas. Partial devices use a bounded sparse cache. A recovery key and surviving Full volumes can rebuild a lost vault directory.

### History, trash and conflict safety (available)

Every save is a version, deleted files wait in the trash, and concurrent edits keep both versions.

Stable `FileId` with a causal version DAG; shared history, trash, and conflict views; cancellable retirement with a shared retention policy (365 days and 30-day grace by default). Store reclamation is governed by the anchored policy below.

### Local disks, NAS, S3 and WebDAV (available)

Use local folders, external disks, NAS shares, S3-compatible buckets or WebDAV servers as stores.

Directory stores, S3-compatible object storage (with Range reads and runtime credential providers), and WebDAV servers all share the same encrypted object layout.

### Multi-volume disk pooling (available)

Combine up to 64 local disks of any size into one encrypted store with per-file replicas, drain, repair and single-disk survival—replacing file-level RAID 1/10.

Mix disks of different capacities under a single `StoreId` with configurable `copies` per file, online `add`, `drain` (migrate and verify before unplugging), and `repair` ([multi-volume stores](commitments.md#multi-volume-stores)). Whole-file placement means even if more disks fail than `copies - 1`, every surviving disk still exports its complete files independently instead of losing the whole pool.

### Storage reclamation and GC (available)

Jointly confirmed anchors finalize retirements, delete dead packs, compact history and reclaim space across local disks, S3, WebDAV and volume groups.

Configured reclaimers delete approved dead packs and repack eligible mixed packs after the local store delay and survivor confirmation. Cloud directories defer deletion until upload confirmation. Compacted checkpoints support both native bootstrap and independent offline recovery; covered sealed logs are pruned only after verifying their published archive.

### Tamper-proof access audit (available)

Record who, on which device and app, touched which file and when—stored encrypted and append-only.

Encrypted, signed per-device logs capture file and device access across CLI, HTTP, S3, and the desktop app; once published, entries cannot be altered or deleted ([audit](operations/access-audit.md)).

### Recover years later without this software (available)

Every vault and store ships with its own format spec and standalone Python decryptors, so you can export everything years later with your recovery key or password.

Even if CipherFS is no longer installed or a local database is lost, the store itself holds `FORMAT.md`, `format-vectors/`, `recover.py` and the low-memory multi-volume streaming reader `recover_stream.py` (including `--allow-pre-upgrade-snapshot`) to verify and export every file offline.

### People and subtree permissions (planned)

Group devices by person for one-click member revocation and delegate read-only subtrees.

Format 1 already enforces per-device `ReadOnly`, `ReadWrite` and `Admin` roles and freezes the `SubtreeId` key hierarchy (`K_epoch_sub`); Phase B adds person-level device grouping/revocation and per-subtree access delegation ([requirements](requirements.md)).

### Large-scale acceptance (in progress)

Benchmarking and 7-day production-like runs across multi-volume and multi-device setups.

Targeting 10 TB / 500,000 files, 100-device logs, and 7-day continuous dual-write observation ([scale acceptance](development/scale-budget.md)).

<a id="sync"></a>

## Sync

How devices pair, fetch on demand, and stay in sync.

### Multi-device and direct P2P sync (available)

Keep devices in sync automatically through any store or directly device-to-device without a cloud.

Immutable stores merge per-device signed index logs by causal dependency without global locks, and devices can also sync directly over local networks or peer-to-peer (`iroh-p2p`) with no cloud intermediary.

### Fetch on demand (available)

Browse the whole library without downloading everything; open any file to fetch it, or pin folders for offline use.

File listings sync eagerly while file bodies stay remote until opened, unless pinned (`pin` / `unpin`); interrupted transfers resume from checkpoints.

### Copy visibility and zero-delete writers (available)

See which devices and stores hold every file before wiping a disk; writing devices hold no delete right against ransomware.

Inspect where every file has a confirmed copy before retiring a device or store, while keeping store deletion restricted to jointly confirmed GC rather than individual writer credentials ([technical commitments](commitments.md)).

### Device pairing, revocation and recovery (available)

Pair devices directly, revoke lost ones, and join or reset passwords via the recovery key.

Ticket-and-SAS pairing, key-epoch rotation on revocation, and recovery claims with a configurable notice period.

<a id="apps-and-platforms"></a>

## Apps and platforms

Command-line tools and platform support across computers and phones.

### macOS CLI (available)

Full CLI support and local filesystem mounting via `fuse-t`.

Native macOS File Provider integration and Touch ID unlock remain planned; `fuse-t` stays available for mounted directories.

### Linux CLI (available)

Full CLI support, FUSE directory mounting and `systemd` service integration.

Works for both desktop local mounts and headless servers running `cipherfs serve` with `systemd` credentials.

### Windows CLI (available)

Full CLI support, sync, serving and plaintext export; native mounting is planned.

The whole test suite runs on Windows. Mounting through Windows Cloud Files, with files shown in Explorer and fetched when opened, is planned; until then reach the vault through the CLI, the S3 endpoint or export.

### Native desktop & mobile apps on Rune (planned)

Native desktop and mobile clients built on Rune, sharing the same frozen Format 1 vault core.

Planned graphical clients across macOS, Linux, Windows, iOS and Android built on Rune with system file-provider integration, biometric unlock and on-demand fetch.

<a id="servers-and-developers"></a>

## Servers and developers

Running CipherFS on servers and embedding it in applications.

### Server daemon and unattended unlock (available)

Run CipherFS as a server service with key-file, keychain or systemd unlock and idle key sealing.

`cipherfs serve` holds vaults under an OS file lease, supports environment, private file, `systemd` credential, native keychain, and bounded HTTPS unlock sources, enforces TLS outside loopback, and clears keys when idle ([Serve vaults](operations/README.md), [Credentials and sealing](operations/credentials-sealing.md)).

### S3 endpoint and HTTP API (available)

Expose an S3-compatible front door and local HTTP API with configurable write durability.

Applications read and write through standard S3 or the private HTTP API ([server API](integration/server-api.md)) without seeing vault keys, with exact-version receipts and local/store/multi-device write barriers.

### Per-volume I/O and performance stats (available)

Inspect read/write throughput, cache hits and per-volume latency via CLI or HTTP.

`GET /api/v1/diagnostics/performance` and `cipherfs stats` report cumulative and windowed counters across read/cache/cloud workers and individual volumes.

### Rust core library (available)

Embed the Rust crate directly in your own application with full sync and vault control.

Direct in-process access to `SyncedVault` and storage/sync primitives ([Rust API](integration/rust-api.md)).

### C, Python and Go bindings (available)

Call the CipherFS core directly from C, Python and Go without running a separate proxy.

Stable FFI and language bindings sharing the same local owner and vault primitives.
