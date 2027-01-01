# Local database reference

Shared views and job indexes are derived implementation state. Local keys, unpublished original inputs, idempotency receipts, signing locks and local-only entries are irreplaceable; preserve them as described in FORMAT.md section 5. These implementation tables and redb pages are not the core wire contract.

### redb file layout

The local database is a redb file in file format 3. All integers are little-endian.

- Header: bytes `[0, 9)` are `72 65 64 62 1a 0a a9 0d 0a`; byte 9 is the god byte (bit 0 selects the primary commit slot, bit 1 means recovery is required, bit 2 means two-phase commit); `u32le` page size at 12, region header pages at 16, region data pages at 20.
- Commit slots: slot 0 at byte 64, slot 1 at byte 192, 128 bytes each. Slot byte 0 is the file format version; byte 1 is non-zero when a user root exists; bytes `[8, 16)` hold the user root page number, followed by its checksum (16 bytes) and length (8 bytes).
- Page number `n` (`u64le`): order `o = n >> 59`, region `r = (n >> 20) & 0xFFFFF`, index `i = n & (0xFFFFF >> o)`. The page starts at `page_size + r × (header_pages + data_pages) × page_size + header_pages × page_size + i × (page_size << o)` and is `page_size << o` bytes long.
- B-tree page: byte 0 is the type (1 leaf, 2 branch), `u16le` count at 2. A leaf with `n` entries has `n` `u32le` key ends at 4, then `n` `u32le` value ends, then the keys (the first starts at `4 + 8n`), then the values (the first starts at the last key end); ends are offsets within the page. A branch with `k` keys has `k + 1` 16-byte child checksums at 8, then `k + 1` `u64le` child page numbers; a reader visits all children in order.
- The user root is a B-tree from table name (UTF-8) to a table definition: byte 0 table type, `u64le` length at 1, byte 9 non-zero when the table has a root, root page number `u64le` at 10. Every CipherFS table maps variable-length byte keys to variable-length byte values.

Read the primary slot of a database that CipherFS closed normally. If the process was interrupted, the other slot may hold the last complete commit. Checksums are XXH3-128 and need not be verified: every value a reader uses is authenticated by AEAD, a hash or a signature.

### Metadata tables

| Table | Sealed | Key → value |
| --- | --- | --- |
| `identity` | yes | `"device"` → `LocalDeviceIdentity` |
| `epoch_keys` | yes | epoch (32 bytes) → `EpochKeyMaterial` |
| `entries` | yes | FileId (16) → `LocalCurrentEntry` with the sole selected original input |
| `local_value_pages` | yes | keyed owner (32) ‖ keyed value generation (32) ‖ u32be page ordinal (4) → original logical value bytes, at most 1048576 plaintext bytes per page |
| `unit_index` | mixed | Unit hash32 → `LocalUnitIndex` with reference count, local cache presence, the first shared occurrence and one sealed pack range |
| `pending` | yes | pending identity u64be → `LocalPendingRecord`; at most 31 MiB of signed envelopes; count bounded by the 16-byte minimum operation identity |
| `return_journal` | yes | empty key → `LocalReturnJournalEntry` phase marker; own sequence u64be ‖ ordinal u32be → original retained for member return; created on first use ; own sequence ‖ ordinal ‖ `ff` → phase 5 marker listing fresh replay pack names pending confirmation |
| `compaction_journal` | yes | job identity → `LocalCompactionJournal` or `LocalTableGeneration`, explicit derived metadata copy/switch/cleanup progress |
| `packs` | yes | nonzero intern u64be → `LocalPackIdentity`, complete owner32/slot-u64be/hash32/length-u64be identity (80 bytes) |
| `pack_ids` | no | complete PackId (80) → `LocalPackInternRef`, nonzero uint64 local identity |
| `pack_encryptions` | yes | intern u64be ‖ group position u32be → `LocalUnitEncryption`; positions are dense from zero in first-installed order, at most `MAX_PACK_ENCRYPTION_GROUPS` per pack |
| `manifest_pages` | yes | page digest (32) → kind byte (1 leaf, 2 root) ‖ status byte (0 local, 1 carried by a queued or applied segment, checkpoint or retained state) ‖ canonical `ManifestLeaf` or `ManifestRoot` |
| `carried_manifest_pages` | no | page digest (32) → empty value; presence lets a writer omit a page from a new segment. Anchor compaction clears these rows for pages outside the retained checkpoint without deleting the corresponding `manifest_pages` values. |
| `pack_slots` | yes | owner32 ‖ slot u64be → `LocalPackSlot`, frozen identity/catalogue and exact admitted terminal source |
| `open_staging_packs` | yes | open filename → `LocalOpenStagingPack`, committed length, grouping and last append time |
| `open_staging_units` | yes | unit hash ‖ open filename → `LocalOpenStagingUnit`, committed byte range |
| `namespace` | yes | parent lookup (32) ‖ child lookup (32) ‖ FileId (16) → `LocalNamespaceEntry` (one contender) |
| `directories` | yes | `lookup("dir", parent)` ‖ child lookup → `ChildEntry` (directories only, descendant path count) |
| `versions` | yes | FileId (16) ‖ VersionId (32) → `LocalVersionInput` (noncurrent inputs only) |
| `trash` | yes | FileId → `TrashRow` |
| `segments` | no | device (32) ‖ `u64be` seq → raw segment wire bytes |
| `segment_meta` | no | device ‖ `u64be` seq → `SegmentMeta` |
| `segment_hashes` | no | device (32) ‖ seq (u64be) → exact immutable segment hash (32), retained after body/metadata collection |
| `entry_sources` | yes | authenticated compact current-entry receipts keyed by the first 16 bytes of the permanent segment hash |
| `seen_frontier` | no | device → `LocalFrontierEntry`; uint64 sequence/applied sequence, fixed64 total bytes, raw segment hash |
| `members` | yes | device → `MemberState` |
| `unpublished` | no | `u64be` seq → `Empty` |
| `unpublished_versions` | yes | own seq (u64be) → `Uint64Value` source count (including zero); own seq ‖ ordinal (u32be) → `LocalUnpublishedVersion` immutable original; mutable protection in a bound Settings row |
| `unpublished_protection` | no | VersionId (32) ‖ own seq (u64be) ‖ ordinal (u32be) → empty marker for an authenticated accepted own unpublished source |
| `store_marks` | no | store16 ‖ kind u8 ‖ device32 → `Uint64Value`; kind0 index offered, kind1 content confirmed |
| `settings` | mixed | `"schema"` → `DatabaseSchema` and `"unlock-policy/v1"` → `LocalUnlockPolicy` (plain); the anchor-table initialization marker and some other progress rows are plain, and remaining rows sealed |
| `pack_locators` | yes | Unit hash32 ‖ local intern u64be → immutable overflow `PackLocatorValue` |
| `store_packs` | yes | store16 ‖ local intern u64be → `Uint64Value` (exact confirmed pack length) |
| `sync_positions` | yes | device → `StoredSyncPosition` |
| `content_marks` | no | device → `Uint64Value` |
| `segment_versions` | no | device ‖ `u64be` seq → `VersionIdList` |
| `content_stores` | no | store → `Empty` |
| `retirements` | yes | RetirementId → `RetirementStateRow` |
| `retirement_due` | no | effect_epoch_ms (u64be) ‖ RetirementId (32) → empty deadline hint checked against the authenticated retirement proposal |
| `retirement_targets` | yes | target VersionId (32) ‖ RetirementId (32) → mandatory sealed `LocalRetirementTarget` rejection flag (≤128 physical bytes); authenticated proposal membership slots |
| `retirement_work` | yes | due_epoch_ms (u64be) ‖ RetirementId (32) ‖ phase (u8) [‖ target VersionId (32)] → `Uint64Value` next target ordinal |
| `retirement_evaluation` | yes | target VersionId (32) → `LocalRetirementEvaluation`; incomplete protection/source-page scratch state |
| `retirement_cancellations` | yes | RetirementId → `RetirementCancellationList` |
| `retired_versions` | yes | VersionId → `RetiredVersion` |
| `retention_policies` | yes | device ‖ `u64be` seq → `PolicyPublication` |
| `retention_policy_order` | yes | bytewise complement of (`u64be` time ‖ author32 ‖ `u64be` seq) → `LocalRetentionPolicyOrder{publication_hash32}` |
| `store_gc` | yes | store ‖ object name → `StoreGcObservation` |
| `index_events` | yes | device ‖ seq (u64be) ‖ ordinal (u32be) → original non-version, non-authority `IndexEvent` or a key-bound reference to an immutable pack catalogue. See FORMAT.md §5.2. |
| `authority_inputs` | yes | device ‖ seq (u64be) ‖ ordinal (u32be) → original authority/member-update `IndexEvent`; separate from locator/retirement inputs |
| `author_index` | no | device ‖ seq (u64be) ‖ ordinal (u32be) ‖ kind (u8) ‖ target → empty; contribution hints checked against original inputs. Each pack catalogue contributes one pack hint. Full source validation derives the distinct unit hashes from the authenticated catalogue and checks the sealed count. |
| `retirement_rejected` | yes | RetirementId (32) → optional canonical `VersionIdList` aggregate; incremental accepted outcomes update existing mandatory `retirement_targets` slots |
| `version_locations` | yes | VersionId (32) → `LocalVersionLocation` (owner, active/current/shared-held flags, exceptional replay provenance) |
| `version_children` | yes | parent VersionId (32) ‖ child VersionId (32) → `Uint64Value` original authored parent ordinal; one retained edge, including inactive inputs |
| `unit_refs` | no | unit hash (32) ‖ origin (u8) ‖ owner (32) ‖ ordinal (u32be) → empty for shared overflow and local-only occurrences. Origin 1 uses a shared VersionId, origin 2 uses a local FileId (16) followed by 16 zero bytes |
| `local_unit_refs` | no | local FileId (16) ‖ ordinal (u32be) ‖ unit hash (32) → empty reverse index of origin-2 occurrences |
| `directory_paths` | yes | directory lookup (32) → `StringValue` (canonical parent path, once per directory) |
| `bootstrap_sources` | no | device ‖ ordinary seq-u64be → raw complete original bootstrap carrier |
| `authority_segments` | no | device ‖ ordinary seq-u64be → raw permanent permission original or required atomic companion |
| `authority_map` | yes | device ‖ authority seq-u64be → canonical `AuthorityRef` (80-byte typical plaintext; 166–184B with key and sealing, before redb allocation) |
| `recovery_claims` | yes | device ‖ seq (u64be) ‖ claim hash → `LocalRecoveryClaim` (first-seen time, decision 1 pending / 2 accepted / 3 objected; zero invalid, optional paused activation reference); never synchronized |
| `unlock_sources` | no | source identity (UTF-8) → `LocalUnlockSource` (device-local rows below) |
| `store_credentials` | yes | StoreId (16) → `LocalCredentialReference` (device-local rows below) |
| `store_reclaimers` | yes | StoreId (16) → device-local reclaimer access setting |
| `local_entries` | yes | entry identity (16) → `LocalEntry` (device-local rows below) |
| `local_paths` | yes | `lookup("path", path)` → `LocalPathRef` |
| `local_children` | yes | `lookup("dir", parent) ‖ lookup("child", ·)` → `LocalChild` |
| `checkpoint_contributions` | yes | `author32 ‖ seq8be ‖ kind1 ‖ remaining input key` → sealed immutable `LocalCheckpointStagedInput`. Author-index contributions and per-unit locator ranges are derived from their Entries and pack catalogue originals. |
| `audit_outbox` | yes | `u64be` event sequence → `AuditEvent` |
| `audit_cursor` | yes | typed keys for cursor, pending attempts, prepared segments, retention observations/scans and spool manifests (11) |
| `audit_cache` | yes | snapshot identity → `LocalAuditQuerySnapshot` (11) |
| `anchors` | yes | height (u64be) → `LocalAnchorRow` with canonical `LocalAnchorArchive` and signer configuration |
| `anchor_head` | yes | `head` → `LocalAnchorHead` |
| `anchor_locks` | yes | previous anchor identity (32) → `LocalAnchorLock`; irreplaceable signing lock |
| `fences` | yes | candidate or anchor identity (32) ‖ canonical object identity → `Empty`; durable writer fence, one row per pack of every accepted plan of a signed candidate, of an admitted anchor and of an open candidate handed to a new writer; never removed before an executor confirms the object gone |
| `reclamation_plans` | yes | plan identity (32) → `LocalReclamationPlan`; the applied plan with its author and source position; created on first use |
| `reclamation_completions` | yes | plan identity (32) ‖ author (32) ‖ seq u64be ‖ ordinal u32be → `LocalReclamationCompletion`; stored with no other effect; created on first use |
| `anchor_plans` | yes | anchor identity (32) ‖ plan identity (32) → `LocalAnchorPlan`; the plans an admitted anchor listed with its verdict, written in the admission transaction; created on first use |
| `reclaim_tasks` | yes | plan identity (32) ‖ store identity (16) → `LocalReclaimTask`; the executor's ready time (set once), cursor over the names of the plan, phase and last refused delete; created on first use |

The return marker uses phase 1 after the original operations are durable, phase 2 after rebuilding, phase 3 after `MemberActive` is durable, and phase 4 after replay. Its `original_record` is empty for the admitted head or holds the 32-byte identity of a verified replacement anchor; operation rows use phase 0 and retain their replay, expiry and displaced-version facts.

The sealed Settings keys `anchor-candidate-event/v1/` and `anchor-vote-event/v1/` append the 32-byte candidate identity and 32-byte author. Their values name an original log position. These are lookup hints: reads authenticate the original event, its source index and applied position before using it. The sealed `anchor-vote-history/v1/` prefix preserves prior signed votes when an ordered lock replacement occurs. The sealed `reclamation-pending-fence/v1/` prefix appends the 32-byte candidate or anchor identity and the 32-byte plan identity; a fence waits there until the plan's pages are held, and its value is the 32-byte previous anchor followed by the canonical `k/` name of the plan's page root, empty while the plan record is not applied here. The sealed `open-candidate-handoff/v1` row marks a recovery join or a return that still owes the fences of the open candidates of the log, and the device only receives while it exists.

The sealed `anchor-candidate-sources-empty/v1` marker is initialized only for a
new empty source index. It changes from 1 to 0 in the same transaction as the
first candidate source and never changes back. A 1 permits an empty candidate
lookup only if no candidate hint exists; a missing marker on an older database
uses the complete index scan. The marker never authorizes an anchor or vote.

The sealed `anchor-auto-vote-cursor/v1/` key followed by a predecessor identity stores the last candidate identity attempted by the bounded automatic vote pass. It is a local scheduling hint and never authorizes a vote.

The sealed Settings key `anchor-admitted-epoch-ms/v1/` followed by the 32-byte candidate identity stores this device's admission time in Unix epoch milliseconds. It is written atomically with the anchor and head and starts the local retention waits.

Whether a pack is released is a single read. The sealed Settings key `released-pack/v1/` followed by the exact pack object name, a zero byte and the 32-byte anchor identity holds an empty value for every pack that an admitted anchor's accepted plan lists; `released-anchor/v1/` followed by an anchor identity marks an admitted anchor whose later fence rows are released as they are written. Both are written in the transactions that admit an anchor (the anchor archive insertion), that write a fence row of an admitted anchor and that resolve a pending fence, and removed when a verified return replaces the anchor. A reader asks `released-pack/v1/` for the name with a range of one row and never visits an anchor or a fence row. The sealed `reclaim-forgotten/v1/` key followed by a plan identity marks that this device removed the `store_packs` rows of a plan whose completion counts.

The sealed `anchor-retirement-selection/v1/` keys append an anchor identity and a retirement identity. The exact key stores the locally computed `RetiredVersion` deadlines; a one-byte suffix stores the cancellation flag, and each 32-byte target suffix stores an empty sealed value. A selection is meaningful only for its admitted anchor and is written in the same transaction as that anchor.

The sealed `anchor-conflict/v1/halt` key holds two independently verified anchor proofs and any sorted identities of signers whose authenticated log order runs backwards. The list may be empty; two valid conflicting proofs still stop reclamation. The sealed `anchor-conflict/v1/active` key is an atomic halt marker; malformed evidence or marker state never grants reclamation permission. The sealed `anchor-conflict-check-pending/v1` setting is `1` when newly admitted anchors or candidate/vote originals require a historical conflict check, and `0` only after all locally known historical successors have been checked at a stable frontier. An absent marker on a database with an anchor is treated as pending. While pending, implicit retirement processing cannot release bodies; incomplete checkpoint verification keeps the marker pending.

A reader of a vault directory needs `unlock_sources`, `identity`, `epoch_keys`, `namespace`, `directory_paths`, `entries`, `version_locations`, `versions`, `segment_meta`, `segments` and the `"schema"` row of `settings`, which must decode to schema 1. A missing, zero or malformed schema row is corruption; any other schema number is unsupported. Local projection messages are defined in `local_metadata.proto`. The selected input of an entry is inline in `entries`; noncurrent inputs are in `versions`, and `version_locations` locates either representation.

`LocalCurrentEntry.kind` distinguishes PATH files (1), PATH directories (2) and raw-key OBJECT entries (3), including tombstones. The current original input supplies its immutable namespace and key. OBJECT entries have an empty materialized path and no namespace or trash rows. Object CRUD uses the existing authenticated content units and publication receipts, with a default single-unit body limit of 16 MiB and no content analysis. Streamed original scans retain the namespace and bounded raw-key range/value in their semantic cursor and compare them with a fully decoded input. A path-complete flag distinguishes a validated empty OBJECT path from an unread field. Current-entry scans accept kind 3 only for authenticated OBJECT semantics; namespace integrity checks count only PATH owners.

Typed sealed values keep an ordinary AEAD frame up to `local_value_page_bytes=1048576`, except original-bearing `entries`, `versions`, `unpublished_versions`, `retirements`, `retirement_cancellations`, `retirement_rejected` and the optional `checkpoint_merged_originals` use `original_inline_max_bytes=65536`. Larger values use the exact eight-byte prefix `00 43 46 53 56 50 30 31` followed by an AEAD-sealed `LocalValueManifest`, with sealing table/AAD domain `<logical table>/paged-value` and the original logical row key. The manifest seals exact logical `length_bytes`, its complete BLAKE3 `content_hash` and ordered 32-byte page hashes. Page keys use `lookup("local-value-owner", table_utf8 ‖ 00 ‖ row_key)`, `lookup("local-value-generation", content_hash)` and a u32be ordinal. Their AAD is the ordinary `local_value_pages` table/key/algorithm binding. Thus neither plaintext names nor an unkeyed plaintext value digest enter page keys. Each page has 1048576 plaintext bytes except the final short page, and its digest/length must match the sealed manifest. Manifest count is exactly ceil(length/1048576), at most `floor((1048576-256)/34)=30832`; hashes are all 32 bytes. Ordinarily the logical length exceeds 1048576 and count is at least two. The explicit `single_page_source` boolean (field 4) permits exactly one page only for these seven original-bearing tables and only when 65536 < length ≤ 1048576. An unmarked short manifest, a marked long manifest or a marked non-original table is invalid. Small roots prevent repeated near-page-size inline source fences from starving a later source under the shared writer allowance. This bounds the root to one page and supports values far beyond the shared record limit without reducing legal content sizes. Full typed reads verify all page digests and the complete content hash before decoding original bytes, including unknown fields.

### Content tables

The CAS reader has the unit hash and a native database handle when it tests
ownership. The unit row supplies the bounded reference-count lookup, and the
authenticated occurrence index remains an independent release check. A pack
lookup can use a sealed inline or overflow range before the original pack
catalogue is locally available. The pack identity supplies its total length.
Cache presence records an observed filesystem state. A Full device rechecks
that observation with a resumable hash cursor.

| Table | Key → value |
| --- | --- |
| `unit_index` | Unit hash → durable retained occurrence count, observed cache presence, first shared occurrence and first authenticated pack range |
| `protect_count` | unit hash → `LocalProtectionCount` (nonzero local-only occurrence protection, transactional with the entry) |
| `retired_units` | unit hash → empty; durable stale-fetch fence after the last shared or local occurrence is released |
| `cache_discard` | unit hash → empty; pending release of an unowned ciphertext range or unlocated staging file |
| `reference_repair_counts` | unit hash → staged `LocalUnitIndex`, empty outside a reference repair copy |
| `reference_repair_protection` | unit hash → staged `LocalProtectionCount`, empty outside a reference repair copy |

A unit is addressed by its hash. Open staging packs use committed ranges from the local staging tables. Sealed packs in staging, cache and the Full volumes use authenticated shared locators. The cache keeps its disposable range and allocation index in `cache-index.redb`. A received unit awaiting its locator is kept in a staging directory named by a device-local keyed lookup of the unit, never by the unit itself.

### Sealed values and lookups

From the local storage key `L` (FORMAT.md section 6.1): `seal_key = derive_key("cipherfs local row key v1", L)` and `lookup_key = derive_key("cipherfs local lookup v1", L)`.

A sealed value is an `AeadCiphertext` with algorithm 1, opened with `seal_key` and AAD `"cipherfs local row v1" ‖ 0x00 ‖ u32be(1) ‖ u32be(len(table_name)) ‖ table_name ‖ u32be(len(row_key)) ‖ row_key`. The plaintext is the message named in the metadata table above.

`lookup(domain, identity) = keyed_hash(lookup_key, u64le(len(domain)) ‖ domain ‖ identity)`. Paths are canonical: relative, `/`-separated, no empty, `.` or `..` component, no NUL, in Unicode NFC, at most 12,288 bytes and 765 bytes per component. Writers normalize user input to NFC; readers reject a stored path that is not.

### Device-local rows

The rows below never leave the device: shared wire format 1 and its vectors do not contain or refer to them. Their messages are in `local_metadata.proto`.

Unlock sources. `unlock_sources` keys are 1–64 ASCII letters, digits, underscores or hyphens; values are `LocalUnlockSource`, at most 64 KiB, at most 32 rows, and the last row cannot be removed. Exactly one `source` branch is present. The `password` branch holds the KDF parameters and password wrap of FORMAT.md 6.1. The `recovery` branch holds the sealed box of FORMAT.md 6.2 and its X-Wing recipient public key. The `symmetric` branch (any other identity) seals `LocalUnlockSecrets` under a nonzero external 32-byte key with XChaCha20-Poly1305, a fresh 24-byte nonce, a 16–4096-byte ciphertext and AAD `"cipherfs local unlock source v1" ‖ 0x00 ‖ u32be(algorithm) ‖ u32be(len(identity)) ‖ identity`. Removing the recovery source stores `LocalUnlockPolicy { recovery_disabled: true }` at `settings["unlock-policy/v1"]`.

Credential references. `store_credentials` maps a StoreId to a sealed `LocalCredentialReference`: a configured source identity and an exact lookup name, never a secret.

`store_reclaimers` contains sealed local settings: a tag for same access or a tag followed by a credential reference. The rows are never synchronized and are removed when their store is removed. Older databases initialize this table once on open; an initialization marker makes a subsequently missing table a corruption error.

Local-only entries. A file or directory that matched the local-only rules when it was created (section 8) lives in `local_entries`, `local_paths` and `local_children`, with occurrences indexed by the key-only `unit_refs` and `local_unit_refs` rows. The sealed local entry supplies their authoritative content and order. `LocalEntry` holds the path, the kind (1 file, 2 directory), the canonical `ContentBody` bytes of a file's single version, a revision that grows with every change and the creation time. A file's units are ordinary units in `storage/`, counted once per occurrence in the content tables and never evicted while owned. Entry creation, replacement and removal own their reference deltas in the same metadata transaction. Staged writes publish ciphertext locations in that transaction without adding a second occurrence count. Local range writes stage new units and may reuse missing units without fetching them. Normal local mutation releases ownership without synchronously reclaiming pack extents; explicit maintenance or cache eviction handles that space. Shared entries replacing local-only entries also discard the known unowned cache addresses after the local removal commits, preserving referenced and staged units. That compatibility cleanup may commit cache locations separately; it performs point lookups and loose-file unlinks without enumerating or rewriting packs. A published entry arriving at the path of a local-only file replaces it; a local-only directory merges with a published one. The device's own patterns are the sealed `settings` row `local-only-patterns/v1`, a `LocalOnlyPatterns` message.

Local work state. A `volume-forget/v1/` intent holds typed `LocalStoreConfig` snapshots for its old and new volume groups. Sealed `settings` rows under prefixes such as `checkpoint-*`, `store-checkpoint-bootstrap/v1`, `anchor*`, `retirement-*`, `policy-candidate-*`, `source-clock/v1`, `proof-source-tip/v1`, `pending-publication*`, `remote-pack-ready/v1`, `reference-*`, `cache-discard-after-hash/v1` and `missing-reconcile-after-hash/v1`, and the `compaction_journal` rows, record resumable local jobs and scheduling hints. Policy candidate deadlines and version positions use empty markers checked against the sealed file cursor and active version. The local compaction marker queues a physical rewrite of the existing database. Their messages are named in `local_metadata.proto`; they grant no shared authority, and a recovery reader ignores them.

Allocation high-water marks for pack slots, pack interns, checkpoint fences and checkpoint publications use `LocalCounter.last_allocated` (`uint64`).

Local enum zero values are unspecified and invalid. Scan cursors that have not yet selected a current-entry, proposal-request or retirement-control kind leave that field absent; an explicitly encoded zero is rejected. Original-reference scans start at a nonzero fresh phase. Parser frame kinds are cursor-specific slots 1 through 9, separate from protobuf wire-type bits.

Ciphertext unit lengths in local pack rows are `uint32`; pack lengths and offsets remain `uint64`.

Audit retention object cursors use optional UTF-8 bytes. Checkpoint execution and own-activation ordinal cursors use optional four-byte big-endian values; absence differs from ordinal zero.
Member, retirement, child and policy-file sweep cursors use optional exact-length identity bytes.
Checkpoint input continuation keys are optional nonempty bytes.
Pack preflight and installation cursors are optional exact-length keys.
Execution and reference-repair cursors are optional exact-length keys.
Checkpoint merge, schedule and reference-reset cursors are optional exact-length keys.
Checkpoint import, paging and retirement continuation keys are optional nonempty bytes.
