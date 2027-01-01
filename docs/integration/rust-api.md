# Rust application integration

Use `cipherfs::sync::SyncedVault` for asynchronous object operations and background synchronization. Every device keeps the full shared index. Full is the default storage role: it fetches all unretired content in the background. Partial devices fetch pinned directories and cache other content on demand. Directory and S3 stores contain both encrypted indexes and content; connected peers are also content sources.

## Dependencies and enrollment

The single `cipherfs` package requires Rust 1.100; `iroh-p2p` pins exact `iroh 1.7.0`. See [feature selection](../development/features.md). Adjust paths for your checkout:

```toml
[dependencies]
cipherfs = { path = "../cipherfs", default-features = false, features = ["iroh-p2p"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "fs", "io-util"] }
```

Add `s3` to the Sync features to open S3-compatible stores. Core methods perform blocking database/filesystem I/O; call them through `spawn_blocking` in asynchronous applications. The streaming façade keeps its readers and writers on the caller's executor and runs Core work separately.

Create the first device with CLI `init` or `Vault::create_with_recovery_key`, and save the returned recovery secret plus independently trusted `InitInfo`. Enroll other devices through ticket/SAS pairing or recovery join. Creating two vaults independently, even with the same password, creates different vaults.

`SyncedVault::open(...).await` opens an enrolled device; `SyncedVault::new(core)` wraps an existing Core handle. `SyncedVault::create` is a convenience that does not return the recovery secret, so use the Core creation API when your application needs recovery setup. Low-level `PendingDevice`/`enroll_device` require an authenticated, approved request; the maintained `examples/sync/synced_vault.rs` demonstrates enrollment before a real two-node exchange.

<a id="local-owner-and-clients"></a>

## Local owner and clients

An independently opened local vault holds an exclusive OS lease acquired before database open. A competing Core open returns `Error::Owned(OwnerInfo)` when validated discovery is available, otherwise `Error::Locked`; `error.owner_info()` exposes the typed owner record. `read_owner(path)` performs read-only discovery, and `Vault::owner_info`, `publish_local_endpoint` and `clear_local_endpoint` expose publication. The record contains process/lease metadata and token pathname, never the token contents; clearing the endpoint does not release ownership.

`SyncedVault::open` and `cipherfs::api::Client::open` open locally. Share an existing handle within a process; the blocking facade and C/Python/Go bindings retain `Locked` (3) for another owner's lease. Web authentication and `cipherfs::serve::serve_local_owner` publish the private listener used by CLI clients. Applications can use `cipherfs::serve::local_api::LocalClient::discover`, `request` and `json` to reach it; discovery and transport errors do not reopen a live owner's database. Core discovery and filesystem work remain blocking operations.

Local requests use a protected file-backed Bearer credential and the active owner session; the response confirms the lease. Password changes still require the old password. Local recovery reset calls `Vault::reset_password_for_open_vault(&RecoveryKey, new_password)` to verify the current recovery authority and wrap while preserving identity/lease; Web then issues a fresh session. TCP reset still requires locking first. Logout/lock and successful password change drain work and close the local service. Authentication details are in the [Web README](../operations/README.md); requesting mounts from an existing owner remains the later mount-service step.

<a id="open-stores-and-start-synchronization"></a>

## Open stores and start synchronization

This example opens an existing device and its persisted store configuration. It deliberately treats an unopened configured store as an error; applications may instead report and retry those failures.

```rust
use std::path::PathBuf;
use cipherfs::core::Vault;
use cipherfs::sync::{configured_stores, BackgroundSyncOptions, SyncedVault};

type AppResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn run(path: PathBuf, password: String) -> AppResult<()> {
    let (vault, stores) = tokio::task::spawn_blocking(move || -> AppResult<_> {
        let core = Vault::open(&path, &password)?;
        let (stores, failed) = configured_stores(&core)?;
        if !failed.is_empty() {
            return Err(std::io::Error::other(format!(
                "{} configured stores could not be opened", failed.len()
            )).into());
        }
        Ok((SyncedVault::new(core), stores))
    }).await??;

    vault.enable_sync(BackgroundSyncOptions {
        stores,
        ..BackgroundSyncOptions::default()
    }).await?;

    let input = tokio::fs::File::open("/data/input.bin").await?;
    vault.put_from_reader("docs/input.bin", input).await?;
    let mut output = tokio::fs::File::create("/data/output.bin").await?;
    let written_bytes = vault.get_to_writer("docs/input.bin", &mut output).await?;
    println!("written_bytes={written_bytes}");

    vault.close().await?;
    Ok(())
}
```

`configured_stores` returns `(opened, failed)`; do not silently discard the second list. It is a standalone ENV convenience helper. For stores belonging to a `SyncedVault`, use `configured_background_stores().await`, or pass its `credential_context()` to `configured_stores_with_credential_context`. This keeps configuration, deferred retries and later content reads in the same revocable owner. `enable_sync` does not automatically open persisted stores: pass the opened `StoreTarget` values in `BackgroundSyncOptions.stores`.

For P2P, put enrolled peers' `NodeAddr` values in `BackgroundSyncOptions.peers` or call `add_sync_peer`; `sync_addr` supplies this device's address. The same listener serves incoming peers. `RelayConfig::no_relay()` is useful for directly reachable deployments/tests; default options use the default relay configuration. Options also specify bind port, polling and retry intervals. Port zero requests an available UDP port.

With relay mode enabled, public `node_addr`/`sync_addr` waits up to 15 seconds for Iroh to connect to a relay, then requires an advertised relay route. Timeout or owner/endpoint shutdown returns an error. Pairing uses the same readiness check before constructing its ticket, so a relay-enabled listener cannot publish a successful local-only ticket while the relay is still unavailable. With `RelayConfig::no_relay()`, the address is the bound direct-route snapshot and does not wait for `online()`. Address readiness has its own deadline, separate from foreground content TLS establishment.

Use `cipherfs::sync::node_addr_to_json(&address)` and `node_addr_from_json(&text)` for public peer JSON. Project `NodeAddr`/`RelayUrl` wrappers preserve the previous `node_id`/`info` layout, route ordering and canonical `ed25519-<base32>` identity. Relay construction retains the legacy domain trailing dot, while JSON decoding retains the supplied URL without adding that dot. JSON retains IPv6 scope but omits flowinfo; the existing pairing protobuf representation retains both. Iroh's `EndpointAddr` stays at the transport boundary, so vendor Serde is not the public format. `node_id_to_text`/`node_id_from_text` handle peer identity alone. These helpers require `iroh-p2p`.

Coordinate upgrades of peer runtimes: mixed `iroh-net 0.28.2` / `iroh 1.3.0` synchronization and pairing interoperability remains unverified. Preserved address JSON, Core identities and pairing-ticket encoding do not establish QUIC/TLS or relay interoperability.

Core IDs support strict `Display`/`FromStr` and string JSON: DeviceId is `ed25519-<value>`, VersionId/RetirementId/KeyEpoch are `b3-<value>`, and random 16-byte FileId/SubtreeId/StoreId/VaultId use unprefixed lower-case Crockford base32 (26 characters for 16 bytes, 52 for 32, 103 for 64). Inputs reject legacy hex and base58, upper case, wrong algorithm families, whitespace and invalid lengths/alphabet; fold user input with `cipherfs::core::normalize_id_input` first. `Vault::format_info()` reports the formats, ID text encoding and allowed/in-use algorithms; `StoreConfig.name_encoding` records a store's `ObjectNameEncoding`, and `cipherfs::sync::store_descriptor_status` reads a store's `cipherfs-store.json` without writing. Private recovery keys and pairing tickets retain their existing text. Current protobuf wire format is 1, database schema is 1; previous development formats, including base58 store configurations, are rejected explicitly, with future registered schema migrations separate from shared record identities.

Each peer and store has an independent loop; writes wake synchronization, failures retry with backoff, and a separate content task fills Full/pinned content. A catching-up Full device advertises incomplete content separately from its complete index. A write succeeds after local persistence, before remote replication completes.

A foreground cold content probe allows one second for completed authenticated TLS. Packet arrival, negotiated ALPN and route/discovery metadata do not count as authenticated progress. After TLS, vault authority is still checked separately with bounded stream idleness and the existing 120-second total proof deadline. Owned background peer synchronization uses up to two 15-second connection attempts, then retries with backoff; cancellation/shutdown stops and drains that owned work. A peer whose first TLS takes longer than one second can fail the initial foreground probe and become available to later reads after background synchronization. The foreground probe does not wait for that recovery and no longer extends its window on pre-TLS discovery progress.

<a id="runtime-s3-credentials"></a>

## Runtime S3 credentials

See [credentials and sealing](../operations/credentials-sealing.md) for named sources, persistent references
and independent unlock wraps. `DeviceKey::generate/from_seed` and `PendingDevice::new` now
return `Result`; page-lock failure never downgrades to unlocked memory. Retained native
vault keys and S3/WebDAV credentials are copied only after independent pages are locked,
and wiped before unlocking. Caller-owned temporary buffers remain the caller's responsibility.
Core exposes `open_sealed`, `seal` and password/key/recovery unseal; sources may be independently
added and removed, except the last source. SyncedVault accepts an idle `Duration`; unseal
requires a fresh explicit provider, old contexts remain revoked and synchronization must
be enabled again. The blocking facade and C/Python/Go bindings use optional milliseconds;
sealed operations have error code 32. Reconfigure their sources/credentials after unseal;
there is no silent ENV fallback.

`SyncedVault::new_with_credential_provider(Vault, Arc<dyn CredentialProvider>, LogicalArtifactLimits)`, `create_with_credential_provider` and `open_with_credential_provider` select an application provider and the owner's artifact budget. Default constructors explicitly use `EnvironmentCredentialProvider`, which reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optional `AWS_SESSION_TOKEN` afresh. A custom provider has no implicit ENV, profile-file or metadata-service fallback. Each S3 HTTP operation resolves a fresh guarded credential and constructs an independent signer; persistent transport templates contain anonymous credentials.

`CredentialProvider::s3_credentials(&CredentialRequest) -> CredentialResult<S3Credentials>` receives the complete `StoreLocation` and an optional `StoreId`. Configured operations use the known id; discovery may have no id. Matching uses the complete location, so a changed bucket, region, endpoint or prefix cannot borrow an old override. `S3Credentials::new` accepts guarded access/secret strings, an optional guarded session token and `expires_at_epoch_s: Option<u64>`; `from_secret_bytes` copies bounded borrowed byte slices into guards. Each component is nonempty ASCII graphic text, at most 65536 bytes; an absent token is allowed, a present empty token is invalid. Expiry uses absolute Unix seconds and is checked before accepting or signing with the value. The application supplies renewed credentials.

`set_s3_credentials(StoreId, S3Credentials).await` sets a transient override for a configured S3 store. `clear_s3_credentials(StoreId).await` reports removal; `clear_s3_credentials_all().await` counts removed owned entries, including entries for removed stores. Clearing retains the application provider, and `set_credential_provider(Arc<dyn CredentialProvider>)` replaces that provider without removing owned overrides. Only a missing owned entry falls through to the provider; invalid bindings and expired entries fail. These mutations wake exchange/content retries. Fixed credential failures map through the blocking facade and bindings to existing `Network` (8), `InvalidConfig` (18) or `Closed` (26) codes.

`CredentialContext` clones share one owner and permanent revocation. Context-aware `open_store_with_credential_context`, `configured_background_stores_with_credential_context`, `register_configured_stores_with_context` and `join_with_recovery_key_with_credential_context` reuse it across open, recovery and content phases. Standalone compatibility wrappers choose ENV once and delegate. Low-level callers own cancellation and draining: `CredentialContext::close` clears owned entries and revokes every shared clone but does not join workers. A transport's scoped cancellation leaves sibling transports and their shared context usable. `with_static_credentials_override` creates a temporary explicit-config scope under the same owner; drop that scope when finished, because calling its `close` revokes the whole owner. `S3ObjectStore::new_with_session_token` preserves legacy `S3Config` fields and accepts an optional borrowed token.

Providers must be bounded, noninteractive callbacks without strong owner/context cycles. They run outside credential/cache locks and, through the application adapters, outside the async executor. Close rejects new resolutions and discards results from stale generations; it cannot forcibly interrupt arbitrary provider code. Await the facade's close to cancel transports and drain admitted workers. Credentials do not enter Core store configuration, shared indexes, owner records or credential error/log payloads. Owned guards clear their buffers on drop; borrowed caller buffers, legacy `S3Config` clones and ordinary vendor/signature/HTTP allocations have no universal wiping guarantee.
Core `pin_directory` and `unpin_directory` serialize their policy updates across cloned vault handles; `set_local_content_policy` explicitly replaces the whole policy. Bulk content fetching tries alternate pack locations when an earlier pack is unavailable. A store content position advances only for the accepted original segment and its required content, using the complete segment identity rather than device/sequence alone.

## Local-only entries

Files and directories that match gitignore-syntax rules stay on the device that creates them. `VaultPolicy` carries the shared `local_only_patterns` and `local_only_rule_files` (empty by default; `Vault::publish_factory_policy` and every `init`/`create` of the CLI, `SyncedVault` and the blocking facade publish `VaultPolicy::factory()`). `set_vault_policy` rejects a pattern that does not parse. `Vault::set_local_only_patterns` and `local_only_patterns` hold this device's own patterns, never synchronized. Rules apply, from lowest priority, as policy patterns, device patterns, then the rule files named by the policy that exist in the entry's ancestor directories (the nearest wins; `!` negates; a parent directory that is ignored cannot be re-included). A rule file that is not held locally fails the creation with `ContentUnavailable` rather than publishing the entry unknowingly; one larger than 1 MiB is ignored.

The decision is made only when a file or directory is created; everything created below a local-only directory is local-only. `FileBrief`, `EntryInfo` and `FileInfo` carry `local_only`, and the HTTP, C ABI, Python and Go listings expose the same field. A local-only file has one version: a write replaces its content and releases the old body, and delete removes it; it has no history, trash entry or conflict heads and no `VersionId` outside this device. Its body is in the local CAS with locally counted references, is never evicted, and never enters a segment, snapshot, GC or retention view. Renaming or moving keeps the state. A published file or directory that arrives at the same path replaces a local-only file; directories merge. `Publish::Force` on `write_file_with`, `write_from_reader_with`, `prepare_write_with`, `create_file_with_publish` and `create_directory_with_publish` (the HTTP header `X-CipherFS-Publish: force`, and the `publish="force"`, `*_published` and `Published` forms of the Python, C and Go bindings) publishes a new matching entry anyway, like `git add -f`; it replaces a local-only file at the same path.

## Content types and attributes

`ContentType` says where a write takes the type from: `Given(type)` stores a declared lowercase `type/subtype`, `Detect` recognizes the file signature in the leading bytes (never the file name, never a guess at text; anything unrecognized is `application/octet-stream`). `cipherfs::api::Client::write_file`/`write_from_reader` and `SyncedVault::put`/`put_from_reader` require it; core `write_file_with`, `write_from_reader_with` and `prepare_write_with` take it with a `Publish`, while plain `write_file`, `write_from_reader`, `prepare_write`, range writes, handles and truncation detect, as a mount does. Every content write sets the derived `cipherfs.*` attributes from the leading 256 KiB and carries every other attribute over from the version it replaces. A streamed write of a JPEG with an EXIF thumbnail ends a content unit at the end of the thumbnail, so `read_range(path, offset, length)` over the `cipherfs.preview` range touches one small unit; `cipherfs::core::attributes::preview_of` and `image_dimensions` read the range and size from an attribute list, ignoring malformed values and a range beyond the file.

`attributes(path)`, `attribute(path, key)`, `set_attribute(path, key, value)` and `remove_attribute(path, key)` read and edit a file or directory. Keys contain a dot and are at most 255 bytes, the list totals at most 4096 bytes, and the `cipherfs` namespace is refused with `InvalidConfig`. Each change publishes a new version with the same content and path (like a move, no history or trash entry of its own); concurrent changes become conflict heads. A directory that exists only through its files gets an explicit entry; a local-only directory cannot carry attributes (`Unsupported`), a local-only file keeps them locally. `FileInfo`, `EntryInfo` and the listings of the HTTP, C, Python and Go APIs carry `content_type` and `attributes`; JSON values are base64 (`value_base64`), Python values `bytes`, Go values `[]byte`.

## Object methods and memory

| Method | Result and behavior |
| --- | --- |
| `put_from_reader(key, reader)` | `Result<()>`; `AsyncRead + Send + Unpin`, bounded buffers, commit after explicit EOF |
| `get_to_writer(key, writer)` | `Result<u64>`; authenticated selected file content streamed to `AsyncWrite`, byte count returned |
| `get_range_to_writer(key, offset_bytes, length_bytes, writer)` | `Result<u64>`; range clipped at EOF, only intersecting content units fetched |
| `put(key, &[u8])` | Borrows the input slice and delegates to streaming |
| `get(key)` / `get_range(key, offset_bytes, length_bytes)` | Return a Vec containing the complete requested result |
| `delete(key)` / `list(prefix)` | Publish a tombstone / return a Vec of shown files matching a literal key prefix |
| `list_page(prefix, limit, continuation)` | At most `limit` shown files in path order, matching the same literal prefix |
| `history(key)` / `history_page(key, limit, continuation)` | All reachable unretired versions / a bounded page, descending by `(time_ms, VersionId)` |

The adapter uses two-slot 64KiB channels. Writers may borrow caller-owned state and need neither Send nor Unpin. Reads keep their selected version despite concurrent writes or retirement, and flush on success. A missing unit, authentication error or sink error fails explicitly; a failed writer or HTTP stream may already have emitted an authenticated prefix. Discard that output or abort destination publication on failure. Buffered `get`/`get_range` return Err instead of a successful partial object. Use a temporary output file when your application requires atomic single-file publication.

Canceling an upload before EOF cannot publish partial content. After EOF, an admitted commit may finish and notify synchronization even if the caller stops waiting. `disable_sync` stops the service; `close` closes the whole façade and its clones, wakes blocked adapters and drains admitted work. Await `close` before reopening that device, and release Core handles/clones retained outside the facade: revoked handles still keep their database lease until dropped.

Body adapters bound payload buffers, not the entire application's memory. Byte Vec/Blob results cost O(object or requested range); Vec list/history/trash/conflict results cost O(returned entries). Page scans retain at most `limit + 1` result entries plus the row being decrypted; per-file heads, path contenders and one version's content-unit metadata have separate costs. History still retains visited VersionIds and pending parent IDs. Complete membership/index state and remote source fetch/cache windows also retain their own costs. The local 512MiB allocation regression and its exact scope are recorded in `docs/IMPLEMENTATION_AUDIT.md`.

Core `Vault::list_page(directory, limit, continuation.as_ref())` lists direct children, with directories before same-name files. `Vault::list_file_entries_page` and the async `SyncedVault::list_page` instead match a literal object-key prefix (leading slashes stripped); they include `docs2/a` for prefix `docs`. Core `Vault::file_history_page` and async `SyncedVault::history_page` preserve reachable cross-FileId parents from conflict resolution and traverse retired ancestors before excluding them from results.

Core also provides `list_entries_in_subtree_page`, `list_trash_page`, `retirements_page`, `conflicts_page` and `only_local_versions_page` with typed continuation values and the same limit/current-view contract. The private IPC `/api/v1/local/page` covers these views plus directory/files/history. Its signed opaque continuation binds the owner lease, current session, operation, limit and Core scope; echo it unchanged with the same scope/limit. A new owner or session invalidates it, unlike Core value continuations that can cross close/reopen. The IPC decoder limits each metadata response to 16MiB; a bounded item count does not bound individual heads/fields or complete device-list results.

`limit` must be `1..=MAX_PAGE_ENTRIES` (1024). Start with None, process `page.entries`, then pass `page.continuation` to the same method/scope until None. Core takes borrowed continuations; async methods take owned values. `EntryContinuation`/`HistoryContinuation` are cloneable, serializable values exported by Core and Sync, hold no Vault/DB handle, and work across close/reopen. Scopes include the vault and canonical directory or literal prefix; history also checks the canonical path and selected FileId, rejecting path reuse by another identity.

Pages are current views, not a snapshot spanning calls: edits/deletions/retirement can change subsequent entries, and insertions before the boundary are omitted. On a quiescent vault, concatenating pages equals the convenience result. HMAC indexes may require a complete row scan for every page, so bounded results do not guarantee constant scan time. C exposes `cipherfs_vault_write_stream`/`cipherfs_vault_read_stream` callbacks, Go exposes `WriteFrom`/`ReadTo`, Python exposes `write_from_reader`/`read_to_writer`, and Web downloads use HTTP streams. Byte/Blob and list convenience methods allocate complete results; C/Go/Python and ordinary TCP Web list/history routes retain those interfaces, while the private IPC client uses pages.

## Shared versions and plaintext export

Core provides `conflicts`, `read_head_to_writer`, `resolve_conflict`, `move_file_id`, `file_history`, trash/restore and retirement operations. All devices see shared retained versions. A subsequent write parents all known heads; retention defaults to 365-day candidates and a cancellable 30-day grace period. Full/Partial controls local storage rather than access rights.

Export is a blocking Core operation, run outside the async executor:

```rust
fn export(vault: &cipherfs::core::Vault) -> cipherfs::core::Result<cipherfs::core::ExportReport> {
    vault.export_plaintext("/data/new-export", cipherfs::core::ExportOptions {
        include_history: true,
        include_conflicts: true,
        ..Default::default()
    })
}
```

The two history options are independent. `include_local_only` (default false) adds local-only files and directories, which never left this device and are otherwise left out. Older non-head versions use original paths; additional heads use their FileId's materialized path. Files go under `.cipherfs-history/<path>/<time_ms>-<full-device-id>-<full-version-id>`, using complete canonical `ed25519-` and `b3-` identities. The report counts complete content files and lists target-relative missing destinations, including version filenames. Corruption/authentication/I/O errors abort rather than being listed as missing. mtime and owner executable are applied; explicit empty directories are created.

Complete offline export is guaranteed for a Full device that has finished content synchronization relative to its accepted index frontier and has an intact local cache, covering the selected current and unretired history/conflict content. It does not include changes the device has not yet accepted. A catching-up Full or Partial device can export locally available content offline and reports missing destinations; its role alone cannot guarantee completeness.

Export requires a nonexistent target, an existing parent without symlink components, and selected keys/archive paths losslessly representable by the native filesystem. File/directory shadows such as `a` and `a/b`, case/name/path collisions fail without renaming. Exclusive anchored publication is implemented for Linux/Android/Apple and Windows. On Windows the parent may not pass through a junction either, and names Windows cannot store unchanged (device names such as `CON`, trailing dots or spaces) fail. Other platforms return Unsupported. Selected versions and their content stay pinned during concurrent changes/retirement; body buffers stream, while selection metadata grows with the export.

## Device and capacity limits

Password, recovery-key and service-key wraps unlock independently; vaults can be sealed and unsealed, and retained native keys and credentials use locked pages with core dumps disabled. See [Credentials and sealing](../operations/credentials-sealing.md) for sources, interfaces and memory limits.

Recovery resets preserve DeviceId. Revocation and recovery rotation create new random key epochs; already disclosed secrets/content cannot be withdrawn. Recovery join can read/write immediately, but device management waits for an independent existing member's ratification. If every existing device is lost, the recovered device publishes a `recovery claim` and may activate it after the notice period (default 7 days) unless an earlier member objects.

Cold pairing/recovery proofs, snapshots and recovery envelopes use one local aggregate budget (`LogicalArtifactLimits`): 32MiB by default, configurable up to 512MiB. Each stored object remains subject to the store's physical object limit. The budget is chosen locally and never read from a peer or store. Long-history/million-file scale, subtree grants, mobile clients and desktop WebDAV registration remain outside current acceptance.

## Blocking facade and bindings

`Client` wraps one unlocked vault. File and directory calls go straight to `cipherfs::core` and wake the background synchronizer; `enable_sync` starts `cipherfs::sync` with every configured store and saved peer, like `cipherfs mount` does. One two-thread tokio runtime is created on first use and shared by every client in the process; callers block on their own threads and must not call from a runtime thread.

Reports (`VaultInfo`, `SyncStatus`, `DeviceInfo`, `StoreInfo`, `EntryInfo`) and arguments (`StoreLocation`, `Role`) are serde structs, so the C ABI in the `cipherfs-ffi` repository passes them as JSON without defining a second schema. Every error carries a stable `ErrorCode`; the numbers are part of the C ABI.
