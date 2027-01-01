# ADR 005: Algorithm-tagged persistence and byte-preserving identities

## Status

Accepted on 2026-10-13 and implemented in nine steps; current boundaries are in [Architecture](../architecture.md#persistence-and-public-identities). This accepted design extends ADR 004 from content algorithms to every persistent and authenticated structure.

Upload inventories, their `u/` names and record 15 have since been removed from the current unpublished format, without migration. Their descriptions below record the original decision; [FORMAT](../../FORMAT.md) specifies the current registry.

## Context

Positional encoding cannot skip new fields. Decoding and re-encoding also discards unknown fields that contribute to a record's identity. The [confirmed requirements](../../commitments.md#format-and-algorithm-upgrades) require protobuf, authentication of original bytes, algorithm tags, member capabilities and local schema versions. The project is unpublished: this transition rejects previous positional encodings and magic values. Readers retain support for protobuf format 1 and subsequent older formats; field numbers and meanings are never reused.

## Decision

1. Use proto3 package `cipherfs.v1` in `proto/cipherfs.proto`. Commit `src/wire/generated.rs`; `scripts/shared/run.sh cipherfs proto` generates it in a container using `prost-build` and pure Rust `protox`. Normal builds consume committed code; generation uses the official [compile_fds API](https://docs.rs/prost-build/0.14.4/prost_build/struct.Config.html#method.compile_fds), which does not invoke protoc. Put every proto comment above its declaration and reserve retired field numbers. Encode ordered maps as sorted repeated entries and reject duplicate keys.
2. `HashedBytes` and `SignedBytes` retain a body encoded exactly once by its author. Versions, retirement, enrollment, recovery approval and authority records preserve this body. Authenticate before decoding; never re-encode to verify identity. Database reopening, snapshots and forwarding copy the original bytes. Materialized member names, roles and capabilities do not mutate enrollment preimages. Inventory commitments have a separate body with proofs outside it. Pairing retains its existing keyed BLAKE3 MAC/SAS over transmitted original transcript bytes, without adding signatures.
3. `Digest`, `Signature` and `PublicKey` carry an algorithm and value. Preserve hash IDs Blake3=1, Sha256=2, Sha512=3 and AEAD IDs XChaCha20Poly1305=1, Aes256Gcm=2, ChaCha20Poly1305=3. Ed25519 signatures use 1; a separate public-key enum uses Ed25519=1 and X-Wing=3. Argon2id KDF uses 1. Text uses lower-case Crockford base32 (originally Bitcoin base58; see the [addendum](#addendum-2026-10-20-text-encoding-and-store-descriptor)) with strict canonical lengths: `b3`/`sha256` 32 bytes, `sha512` 64, Ed25519 public keys 32/signatures 64, X-Wing public keys 1,216. Random 16-byte identities are neither digests nor public keys.
4. Publish English and Chinese registries with numeric IDs, text names, active/deprecated status. Register public keys separately from signatures, and assign explicit chunking IDs to the existing FastCDC/Fixed strategies without changing existing hash/AEAD IDs. Reject unknown algorithms and algorithms unimplemented for the requested purpose. Time does not affect algorithm acceptance. Tags also cover local AEAD and X-Wing sealed boxes. Preserve existing derivation labels.
5. Each shared wire format selects exactly one algorithm per cryptographic purpose. Bootstrap authenticates the original Genesis segment against the independent TrustAnchor and checks its master-key binding. A rejected candidate must leave keys, members, authority and the frontier untouched.
6. Use segment magic `CFSSEGM\n`. The development snapshot container and upload inventory are removed without aliases. Follow magic with a big-endian `u32 format`; only format 1 is implemented initially. Headers identify epoch-hash, signature and AEAD algorithms and retain author, epoch, sequence and causal/authority bindings. Authenticate original header bytes, including magic, format, algorithm tags, nonce and authority, in both the signature and AEAD AAD. Bounded header parsing grants no authority. Preserve the existing 32MiB segment and proof limits. Recovery objects and configuration use their own protobuf types and envelopes.
7. Enrollment and recovery enrollment preimages bind `max_format >= 1`. Add an optional capability change to the existing self-authored `MemberUpdate`. Exclude revoked members. Empty-repository bootstrap writes local format 1; normal writes select the minimum of actual local support and all active members' latest advertisements. Stale local advertisements cannot select an unimplemented format. Reject higher formats before decryption, candidate-key staging or application, block that device's later segments, continue independent devices and return an explicit error. Do not advance the blocked frontier; dependent segments remain Deferred. Bootstrap cannot silently bypass this check.
8. Store metadata/CAS database values and `VaultConfig` as protobuf, with a settings `schema: u32`. Initialize schema only for an explicitly new database. Existing databases with missing schema, unsupported newer schema or unreadable data fail rather than rebuild. Perform sequential lower-schema migrations atomically and roll back failures. Preserve which tables are encrypted; tag local AEAD envelopes and configuration KDF.
9. Canonical names are `i/ed25519-<b32>/<seq:016x[0..13]>/<seq:016x>-b3-<b32>-<len:08x>`, `p/ed25519-<owner>/<slot:016x[0..13]>/<slot:016x>-b3-<b32>-<len:08x>`, `r/b3-<epoch-b32>-b3-<b32>-<len:08x>`. Random IDs use `v/<b32>` and `s/<b32>` with exactly 16 decoded bytes. Diagnose and ignore unknown-algorithm objects; they cannot authorize data or justify GC deletion.

## Future wire formats

The first wire-format upgrade will define activation. Each current writer caps its output at the minimum capability in its local view of unrevoked members and its own implemented maximum. A new cryptographic construction requires a new wire format and the applicable algorithm allocations. Retained authenticated originals preserve their byte identities.

## Alternatives

- Positional encoding with a new magic for every added field does not provide field evolution or preservation of unknown-field identities.
- Deterministic re-encoding still loses fields unknown to the reader and cannot replace authentication of original bytes.
- Build-time protoc adds a host tool dependency; container generation with pure Rust and committed output provides a reproducible alternative.

## Consequences and acceptance

Keeping an original body costs memory but permits authenticated forwarding of unknown fields. Materialized state must remain separate from authenticated records. Forward extension does not imply that old programs understand new semantics.

Each step passes `scripts/shared/run.sh test`, receives its own commit and only then permits the next step. Hosts use only `check`, `clippy` and `format`. Golden vectors under `tests/core/vectors/` contain public identifiers, signatures, ciphertext and synthetic metadata, never private keys, repository keys, credentials or user plaintext. Check exact bytes, identities and signatures; any one-byte mutation fails. Bodies with unknown fields remain byte-identical after import, reopening and snapshot export.

Real device fixtures advertising 1/2 must write format 1. Format 3 is rejected without advancing that device or its successors, while independent devices continue. Rejected bootstrap leaves no candidate keys. Remove direct and transitive positional-codec dependencies by removing the unused session dependency and using the already-locked endpoint library version with unchanged discovery and protocol behavior. Record actual runs in the implementation audit.

<a id="addendum-2026-10-20-text-encoding-and-store-descriptor"></a>

## Addendum 2026-10-20: text encoding and store descriptor

The text of IDs, digests, signatures and public keys changed from Bitcoin base58 to lower-case Crockford base32 (RFC 4648 bit order, no padding, zero unused bits, fixed lengths 26/52/103), so names stay distinct on case-insensitive file systems and cloud drives. The encoding is registered as object-name encoding `1` = `base32-crockford` in the [algorithm registry](../algorithms.md#object-name-encoding). Protobuf fields keep raw bytes; only `ArtifactTransportRoot.logical_object_name` carries the new text. Every store root holds a fixed-name `cipherfs-store.json` declaring vault, encoding and wire format; Directory, S3 and WebDAV stores share one layout in which object names are relative paths. Development vaults and stores written with base58 are refused with an explicit error. Recovery-key text is unchanged.
