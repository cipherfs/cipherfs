# CipherFS store format

This document specifies the bytes stored in a CipherFS store and the rules needed to verify and export a vault's files from a store and a recovery key, without this software. Device-local database tables, password unlock wraps and vault directory files are specified separately in `LOCAL-FORMAT.md` (distributed only with the local vault self-description bundle, not with the shared store self-description bundle).

A shared store description bundle contains this file, `development/format-limits.md`, `cipherfs.proto`, `format-vectors/`, `recover.py` and `recover_stream.py`. A local vault description bundle adds `LOCAL-FORMAT.md` and `local_metadata.proto`; `LOCAL-FORMAT.md` is never part of a shared store description bundle. Pairing, peer transport and independent access-audit schemas are outside the store format-1 promise.

## Overview, glossary and reader tiers

A **vault** is an encrypted file library identified by a random 16-byte **VaultId** and anchored at a single signed **genesis segment** (`TrustAnchor`). A **store** (directory, S3 or WebDAV) holds immutable ciphertext objects identified by a random 16-byte **StoreId**. Each **device** has a permanent 32-byte **DeviceId** (with a distinct key pair per vault) and appends encrypted, signed **segments** (`i/`) carrying **records** (file versions, pack locators, membership/policy controls, synchronization positions, retirement and finality records). File content is split into plaintext **units**, grouped and encrypted into immutable **packs** (`p/`).

A **cut** is a complete map of `(DeviceId -> SegmentRef)` across all authors; an **author list** is the delta of positions strictly past a **base anchor's** cut. A **checkpoint** (`c/` manifest plus `k/` pages) summarizes all still-active records up to a cut so readers do not need compacted history. A **finality anchor** is a canonical `AnchorCandidate` certified by votes from every active writing member; it freezes a cut, its checkpoint, compacted version identities, head/retired/released bitmaps, and accepted store **reclamation plans**. A **Full** device keeps all live content; a **Partial** device fetches content on demand. A **dormant** member is closed at an exact position by an anchor until it publishes a return segment.

**Reader tiers:**
- **Log reader:** replays an uncompacted store from genesis, verifying segments, membership, anchor candidates/votes (to restore cuts) and packs without reading checkpoint shards.
- **Full store reader:** implements the complete store format, including anchored checkpoints, `CFSPAGE\n` trees, bitmaps, archives and reclamation plans (section 8).

Conventions: `‖` is concatenation; `u8`/`u32be`/`u64be` are big-endian unsigned integers; the only little-endian values are the `u16` lanes of an LtHash state (section 6.4); byte ranges are `[start, end)`; strings are UTF-8 without a terminator; hex values are lower case. "Message" means a protobuf message declared in `cipherfs.proto`. An instant is named `<event>_epoch_ms` and a duration `<name>_ms`, both unsigned 64-bit milliseconds; only a file modification time is `mtime_epoch_ns`, signed nanoseconds, so host timestamps keep their precision. A field holding a key epoch identity is named `key_epoch` or ends in `_key_epoch`.

---

## 1. Constants, version numbers and magic registry

| Name | Value |
| --- | --- |
| Wire format | `1` |
| Store descriptor version | `1` |
| Segment magic | `CFSSEGM\n` |
| Segment header bytes | `144` |
| Container magic | `CFSSCTR\n` |
| Container header bytes | `12` |
| Checkpoint manifest magic | `CFSCMAN\n` |
| Unified page magic | `CFSPAGE\n` |
| Page header bytes (version 1) | `44` |
| Recovery object magic | `CFSRCVR\n` |
| Stop notice magic | `CFSSTOP\n` |
| Stop notice bytes (format 1) | `184` (`000000b8`) |
| Maximum segment bytes | `33554416` |
| Maximum segment container bytes | `33554432` |
| Maximum segments per container | `4096` |
| Maximum checkpoint manifest bytes | `33554432` |
| Maximum recovery object bytes | `33554432` |
| Maximum page bytes | `8388608` |
| Maximum pack object bytes | `33554432` |
| Maximum descriptor bytes | `65536` |
| Maximum object name bytes | `256` |
| Maximum unit plaintext bytes | `16777216` |
| Maximum path bytes | `12288` |
| Maximum path component bytes | `765` |
| Directory-store path budget characters | `192` |
| Lifetime vault authors maximum | `98304` |
| FastCDC default minimum / average / maximum bytes | `1048576` / `4194304` / `8388608` (writer only) |
| ID text alphabet | `0123456789abcdefghjkmnpqrstvwxyz` |
| Recovery key alphabet | `0123456789ABCDEFGHJKMNPQRSTVWXYZ` |

### 1.1 Version numbers and format table

Three numbers are independent. The **software release** (such as `0.1.0`) names a program and appears in no stored object. **Format N** names a vault-wide generation, the rules and layouts every member agreed to write under; `MemberRecord.max_format`, `MemberUpdate.max_format`, `AnchorCandidate.upgrade_to_format` and `CFSSTOP\n`'s `required_format` name it. Each independently read object carries one `u32be` number immediately after its 8-byte magic, of one of two kinds:

- **Format generation** (the signed objects `CFSSEGM\n`, `CFSCMAN\n`, `CFSRCVR\n`, and `AnchorCandidate.format`): the generation the object was authored under. Every such object authored under Format N carries `N`, whether or not its own byte layout changed, so a reader meets a number it does not implement at the first object whose meaning it cannot know. A change that keeps every byte layout but changes what a reader must conclude from the bytes, such as a voting rule, is still a new generation.
- **Layout version** (`CFSPAGE\n`, `CFSSCTR\n`, `cipherfs-store.json`): increments **only** when that object's own byte layout changes. A page kind referenced from manifests, anchor candidates or plans changes only together with a new generation (section 10, level 4) and keeps its version under later generations while its layout is unchanged; `CFSSCTR\n` and the descriptor may change for one store alone (level 3).

| Object or descriptor | Kind of number | Format-1 value | Higher value |
| --- | --- | --- | --- |
| `CFSSEGM\n` (segment) | Format generation | `1` | Unsupported |
| `CFSCMAN\n` (checkpoint manifest) | Format generation | `1` | Unsupported |
| `CFSRCVR\n` (recovery object) | Format generation | `1` | Unsupported |
| `AnchorCandidate.format` | Format generation | `1` | Unsupported (peeked from field 1 before 3 MiB or closed-message validation) |
| `CFSSTOP\n` (format-1 stop notice) | Format generation of its readers | `1` (fixed forever: the notice is addressed to Format-1 programs) | Skip in `u/` without corrupt error |
| `CFSPAGE\n` (unified `k/` page) | Layout version | `1` | Unsupported |
| `CFSSCTR\n` (segment container) | Layout version | `1` | Unsupported |
| `cipherfs-store.json` `version` | Layout version | `1` | Unsupported |

A version above the implemented value is reported as **unsupported**, never corrupt. Corruption is reserved for broken framing, invalid encodings or failed authentication under the applicable format. A shared magic is `CFS`, four upper-case ASCII letters and LF (`0x0A`), so a transfer that rewrites line endings breaks it; magics identify kinds only and never embed version digits.

### 1.2 Magic registry

| Magic | Object | Carried in | Scope | Version from | Section |
| --- | --- | --- | --- | --- | --- |
| `CFSSEGM\n` | Signed index segment | `i/` container or P2P transfer | Format 1 | Prefix `[8, 12)` | 6.1 |
| `CFSSCTR\n` | Segment container | `i/` object or `.open-` tail | Format 1 | `[8, 12)` | 6.2 |
| `CFSCMAN\n` | Checkpoint manifest | `c/` object | Format 1 | Prefix `[8, 12)` | 6.4 |
| `CFSPAGE\n` | Unified encrypted page | `k/` object | Format 1 | `[8, 12)` | 6.4 |
| `CFSRCVR\n` | Signed recovery object | `r/` object | Format 1 | Prefix `[8, 12)` | 6.3 |
| `CFSSTOP\n` | Signed stop notice | `u/` object | Format 1, read by every later program | Prefix `[8, 12)` | 6.5, 10 |
| `CFSAUDT\n` | Access-audit segment | `a/` object | Outside format-1 promise | Prefix `[8, 12)` | Separate access-audit specification (outside bundle) |
| `CFSFRAG\n` | Peer transfer fragment | Pairing / peer transport | Outside format-1 promise | Transport | — |

Device-local row markers begin with NUL (`0x00`) and are specified in `LOCAL-FORMAT.md` (distributed only with the local vault description bundle). Every hard limit of format 1 and its derivation is listed in [format-limits.md](development/format-limits.md).

---

## 2. Encodings

Format 1 uses two structured encodings: protobuf messages under one unified wire profile (section 2.1) and explicit fixed-width binary headers and array pages (sections 6.1–6.5). Every section presents its bytes first, then reader and consensus rules, then writer policy; writer policies are not enforced by readers.

### 2.1 Protobuf wire profile

All shared messages are `proto3` messages in `package cipherfs.v1` (`cipherfs.proto`). Every shared message follows **one** wire profile:

1. **Field order, wire types and nesting:** field numbers are in `1..=536,870,911` excluding `19000..=19999`, and are non-decreasing; each known singular field or `oneof` group appears at most once (strictly increasing tags), and occurrences of a `repeated` field are contiguous. Only wire types `0`, `1`, `2` and `5` are permitted (deprecated proto2 group wire types `3` and `4` are rejected everywhere, including unknown fields of open messages). Message nesting depth is at most `64`. Every message in `cipherfs.proto` declares its fields (including `oneof` blocks) in strictly ascending field-number order so standard protobuf encoders (`prost`, Go, Python) naturally produce compliant bytes.
2. **Shortest encoding:** every tag varint, length varint and integer varint uses the minimum byte count (no overlong leading-zero continuation bytes). `uint32` varints fit `[0, 2^32 - 1]`; `uint64` fits `[0, 2^64 - 1]`; enum varints fit `[1, 2^31 - 1]`; `bool` is `0` or `1`; `sint64` uses minimal ZigZag encoding.
3. **Default scalar omission and packed repeats:** for a non-`repeated`, non-`optional`, non-`oneof` scalar, enum, `string` or `bytes` field, encoding the proto3 default value (`0`, `false`, `""`, empty bytes) on the wire is rejected. Fields declared `optional` or inside a `oneof` retain explicit presence even for zero/empty values. Every `repeated` scalar or enum field uses standard proto3 packed encoding: at most one non-empty length-delimited record (wire type `2`); unpacked scalar occurrences and split-packed records are rejected.
4. **Closed vs. open messages:**
   - **Closed messages** reject any unknown field number: `Digest`, `Signature`, `PublicKey`, `AeadCiphertext`, `KemCiphertext`, `SealedBox`, `SignedBytes`, `Empty`, `TrustAnchor`, `EpochKeyMaterial`, `EpochKeyBundle`, `SegmentRef`, `AuthorityRef`, `CheckpointManifestObject`, `PageReference`, `PageList`, `CompactedGeneration`, `BatchPart`, `SegmentAuthority`, `IndexRecord`, `SegmentPayload`, `RecoveryPayload`, `IndexRecordBody`, `UnitRef`, `ManifestLeaf`, `ManifestRoot`, `CheckpointContribution`, `CheckpointShardPayload`, `CheckpointSegmentInput`, `CheckpointShardReference`, `CheckpointCatalogueReference`, `CheckpointCatalogueEntry`, `CheckpointCataloguePayload`, `CheckpointAuthorKindCount`, `CheckpointAuthorCommitment`, `CheckpointAuthorRoot`, `CheckpointIndexSizeSummary`, `CheckpointManifest`, `AnchorPlanDecision`, `AnchorCandidate`, `AnchorVote`, `AnchorVoteProof`, `AnchorArchive`, `ReclamationPlan`, `ReclamationCompleted`.
   - **Open messages** preserve unknown fields verbatim inside their enclosing authenticated `bytes` carrier (`SegmentPayload.context`, `IndexRecord.body`, `IndexRecordBody.version`, `IndexRecordBody.retirement`, `SignedBytes.body`) while still enforcing non-decreasing tag order, valid field numbers/wire types (`0, 1, 2, 5`), nesting limit and minimal tag/length/varint framing on unknown fields: `SegmentContext`, `VersionBody`, `ContentBody`, `DirectoryBody`, `Attribute`, `PackLocator`, `PackUnitGroup`, `PackUnit`, `ContentSchemeSet`, `Genesis`, `MemberRecord`, `RecoveryEnrollmentBody`, `MemberUpdate`, `MemberDormant`, `MemberActive`, `DeviceKeyWrap`, `EpochKeys`, `EpochWrap`, `Revocation`, `RecoveryRatification`, `RecoveryClaim`, `RecoveryObjection`, `RecoveryClaimActivation`, `VaultPolicy`, `RetentionPolicy`, `RetirementBody`, `RetirementCancellation`, `DeviceSequence`, `PositionList`, `StorePosition`, `SyncPosition`, `CheckpointAttestation`.
5. **Open enum exceptions (`uint32` open positive 31-bit enums):** `PackUnitGroup.scheme` (section 5.4) and `RetirementBody.reason` (section 7.5; `1 = explicit`, `2 = policy`) are declared as `uint32` in `cipherfs.proto` and validated as open positive 31-bit enums accepting every integer from `1` to `2^31 - 1`, assigned or not. Their raw varint is checked before narrowing; `0`, negative, or `> 2^31 - 1` rejects the record (`Corrupted`). A reader keeps an unassigned `PackUnitGroup.scheme` unchanged and leaves its units unopened (section 5.4), and preserves an unassigned `RetirementBody.reason` verbatim and displays it as unknown without affecting retirement verdicts. Every decision-bearing enum (`AccessRole`, `StorageRole`, `NamespaceKind`, `AnchorPlanVerdict`, etc.) remains closed and accepts only its assigned nonzero values (or is omitted on the wire where the proto3 zero default is explicitly permitted, such as `CheckpointCatalogueReference.{first_kind, last_kind}` on an empty root catalogue).

**Open-field evolution principles (section 10):**
- **Permanent Format-1 wire validity:** Wire validity of open messages is permanently governed by the Format-1 profile above. Claiming an unassigned field number in a future compatible revision may only add interpretation and MUST never cause previously valid bytes to be rejected: if a historical open message contains a claimed field number with an unexpected wire type or repeated occurrence, newer readers preserve those occurrences as opaque unknown bytes. Never add a new branch to an existing required `oneof` in an open message without a format upgrade.
- **Known-field projection for consensus:** Consensus, authorization and comparison rules read **only** the projection of known fields. Unknown fields contribute to raw record/segment identity hashes and are preserved verbatim inside their enclosing authenticated `bytes` carrier, but never participate in equality checks or verdicts (for example, comparing `MemberRecord.readable_content_schemes` with `RecoveryEnrollmentBody.readable_content_schemes` compares `(field_present, schemes_list)` — including unknown scheme IDs — while ignoring any unknown fields on `ContentSchemeSet`).
- **Format-1 writer inheritance rule for successor versions and policies:** Segment relays and checkpoints preserve original `VersionBody` and policy bytes (including any unknown protobuf fields) verbatim forever.
  - When a Format-1 writer authors a **new** successor `VersionBody`, it re-encodes from known Format-1 protobuf fields, so unknown protobuf fields on `VersionBody` / `ContentBody` / `DirectoryBody` / `Attribute` are **not** copied into newly authored child `VersionBody` preimages. Extension metadata intended to carry across old Format-1 renames or moves uses `Attribute` entries, and what carries is each entry's `key` and `value`: **metadata-only successors** (rename, move, or attribute edits that leave content unchanged) keep the exact `key` and `value` bytes of **every** entry they do not edit, in the same order, and may drop an unknown field nested inside an `Attribute` entry like any other unknown field; **content-changing successors** drop all `cipherfs.*` `Attribute`s (which may describe the previous content, such as `cipherfs.preview` or `cipherfs.image.*`) while retaining the `key` and `value` of non-`cipherfs.*` user `Attribute`s. An extension that must survive an old writer's rename therefore puts its data in an entry's `value`, never in a new field of `Attribute`.
  - When a Format-1 writer publishes a successor `VaultPolicy` (64) or `RetentionPolicy` (65), it **inherits** any unknown fields (tags strictly greater than the highest known Format-1 field of that policy) from the current winning policy's authenticated `IndexRecordBody` verbatim in ascending tag order, so an older writer editing one known policy field does not silently erase a newer client's Level-1 policy extension. The original record itself stays byte for byte as long as section 6.4 retains it.
- **Private and experimental extension ranges:** Open message field numbers `20,000..=32,767` and open positive 31-bit registry numbers `65,536..=2^31 - 1` (`PackUnitGroup.scheme`, `RetirementBody.reason`) are permanently reserved for private or experimental extensions and are never allocated by this specification.

Typed cryptographic messages: `Digest` uses BLAKE3 = 1 (32 bytes); `PublicKey` uses Ed25519 = 1 (32 bytes) or X-Wing = 2 (1,216 bytes); `Signature` uses Ed25519 = 1 (64 bytes); `AeadCiphertext` uses XChaCha20-Poly1305 = 1 (24-byte nonce, ciphertext ‖ 16-byte tag); `KemCiphertext` uses X-Wing = 2 (1,120 bytes).

### 2.2 Text identities

Public text uses lower-case Crockford base32 (`base32-crockford`, section 3.1): alphabet `0123456789abcdefghjkmnpqrstvwxyz` (no `i`, `l`, `o`, `u`), 5 bits per character MSB-first (RFC 4648 bit order), no padding, no checksum, zero unused trailing bits. Lengths are fixed: 26 characters for 16 bytes, 52 for 32 bytes, 103 for 64 bytes, 1,946 for 1,216 bytes. Fixed-width text sorts identically to raw bytes.

- **Unprefixed names (opaque identities):** `VaultId`, `StoreId`, `FileId`, `SubtreeId` (16 bytes -> 26 chars) and **`DeviceId` (32 bytes -> 52 chars, no algorithm prefix)**.
- **Algorithm-prefixed values (hashes, keys, signatures):** `<text-id>-<base32>`, e.g. `b3-<52 chars>` (`VersionId`, `RetirementId`, `KeyEpoch`, object hashes), `ed25519-<52 chars>` (signing public keys), `ed25519-<103 chars>` (signatures), `x-wing-<1946 chars>` (recipient public keys).

Readers reject upper case, whitespace, aliases (`i`, `l`, `o`, `u`), wrong length and nonzero trailing bits. User interfaces fold input to lower case before parsing. Protobuf messages carry raw bytes, never base32 text.

### 2.3 Recovery key text

A recovery key is 32 secret bytes `R`. Its text is `R ‖ derive_key("cipherfs recovery key checksum v1", R)[0..2]` (34 bytes, 272 bits) followed by 3 zero bits, split MSB-first into 55 five-bit symbols from the upper-case recovery key alphabet in 5-character groups joined by `-`. Parsing ignores `-` and ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0D` only), performs ASCII-only case folding (`a..z -> A..Z`, rejecting any non-ASCII character), maps `I`/`L` to `1` and `O` to `0`, and requires the checksum and zero padding bits.

---

## 3. Algorithms, BLAKE3 labels and domain separation

### 3.1 Registry

| Family | Extensibility | ID | Text | Standard |
| --- | --- | --- | --- | --- |
| hash | Closed | `1` | `b3` | BLAKE3 (32-byte output, or 2,048-byte XOF where specified) |
| aead | Closed | `1` | `xchacha20poly1305` | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) |
| signature | Closed | `1` | `ed25519` | Pure Ed25519, RFC 8032 (no context) |
| public-key | Closed (`{1, 2}`) | `1` | `ed25519` | Ed25519 public key (32 bytes), RFC 8032 |
| public-key | Closed (`{1, 2}`) | `2` | `x-wing` | X-Wing recipient key (1,216 bytes); inline construction in §5.1 and bundled vectors are normative (`draft-connolly-cfrg-xwing-kem-11` cited for reference) |
| signer-id-type | Closed | `1` | — | 32-byte `DeviceId` equals the device's initial Ed25519 public key |
| chunking | Writer-only | `1` | `fastcdc-2020` | FastCDC (Xia et al., 2020) |
| chunking | Writer-only | `2` | `fixed` | Fixed-size boundaries |
| object-name-encoding | Closed | `1` | `base32-crockford` | Lower-case Crockford base32 (section 2.2) |
| content-scheme | **Open** (`1..=2^31-1`) | `1` | `xchacha20poly1305` | XChaCha20-Poly1305 of unit plaintext (section 5.4) |
| content-scheme | **Open** (`1..=2^31-1`) | `2` | `zstd-xchacha20poly1305` | XChaCha20-Poly1305 of one Zstandard frame of unit plaintext (RFC 8878; section 5.4) |

**XChaCha20-Poly1305 construction (inline normative specification):** Given a 32-byte key `K`, 24-byte nonce `N = N[0..16] ‖ N[16..24]`, AAD, and plaintext:
1. Initialize the 16-word ChaCha20 state (32-bit little-endian words): `s[0..4] = ("expa", "nd 3", "2-by", "te k")`, `s[4..12] = K`, `s[12..16] = N[0..16]`.
2. Apply 20 ChaCha20 rounds (10 double-rounds of column quarter-rounds `(0,4,8,12)`, `(1,5,9,13)`, `(2,6,10,14)`, `(3,7,11,15)` and diagonal quarter-rounds `(0,5,10,15)`, `(1,6,11,12)`, `(2,7,8,13)`, `(3,4,9,14)`) **without** adding the initial state back (`HChaCha20`).
3. Take `subkey = le32(s[0..4]) ‖ le32(s[12..16])` (32 bytes) and `subnonce = 0x00000000 ‖ N[16..24]` (12 bytes).
4. Run RFC 8439 `AEAD_CHACHA20_POLY1305(subkey, subnonce, AAD, plaintext)` (appending the 16-byte Poly1305 tag).

**Ed25519 strict verification:** Public keys `A` and signature points `R` must be canonical compressed Edwards points; neither may be small-order. The signature scalar `S` must satisfy `S < L`. Verification uses the cofactorless equation `[S]B = R + [k]A` (RFC 8032 §5.1.7), never `[8][S]B = [8]R + [8][k]A`. Check public keys at admission, including keys carried for later use.

**X-Wing strict validation:** Public keys are 1,216 bytes: the first 1,152 bytes decode in 3-byte groups `(a, b, c)` into 768 12-bit coefficients `a + 256*(b & 15)` and `(b >> 4) + 16*c`, each strictly `< 3329`; the next 32 bytes are the ML-KEM seed; the final 32 bytes are a canonical little-endian X25519 coordinate with high bit zero and value `< 2^255 - 19`, rejected if X25519 agreement with a clamped scalar yields all zeros. KEM ciphertexts are 1,120 bytes: 1,088-byte ML-KEM ciphertext plus 32-byte canonical X25519 coordinate checked by the same rule.

Format 1 uses no HKDF and compresses nothing except content units under content scheme 2.

### 3.2 BLAKE3 modes, framing rules and shared labels

**Label version rule:** The trailing `v1` on a label increments **only** when that specific cryptographic construction changes. Raising the wire format leaves unchanged constructions on their original `v1` label.

**Universal binary framing rules:**
1. Every length and element count framed in a hash preimage or AAD is `u32be`; sequences, timestamps and byte offsets stay `u64be`.
2. Every typed digest, key epoch identity or public key inside a binary preimage or AAD is prefixed with `u32be(algorithm_id)` (`1` for BLAKE3 / Ed25519, `2` for X-Wing). Opaque identities (`VaultId`, `StoreId`, `SubtreeId`, `DeviceId`) carry no algorithm prefix unless explicitly typed by `signer_id_type`.
3. Every ASCII domain label inside a binary AAD, `keyed_hash` input or detached signature message is immediately followed by one `0x00` byte.
4. Every AEAD AAD follows one of two forms with no exceptions:
   - **Self-describing containers with an explicit authenticated header** (`CFSSEGM\n`, `CFSCMAN\n`, `CFSAUDT\n` with `bytes[0, 120)` and `CFSPAGE\n` with `bytes[0, 76)`): the exact header bytes `[0, nonce_offset)` directly, which already carry `magic`, `format`/`version`, `VaultId16`, `key_epoch`, and `u32be(aead_alg)`;
   - **Headerless ciphertexts** (content units, epoch chain bundles, sealed boxes): `label ‖ 0x00 ‖ u32be(alg) ‖ fields` (where content units place `u32be(scheme)` in `alg` because the content scheme determines the AEAD).
5. Every detached signature signs `label ‖ 0x00 ‖ body` (no `domain` string field inside protobuf bodies).
6. Every unkeyed domain-separated hash or XOF uses BLAKE3's native `derive_key(label, material)` mode (32-byte output, or 2,048-byte XOF for `cipherfs contribution v1`).

| Label | Mode | Use |
| --- | --- | --- |
| `cipherfs index v1` | `derive_key` | Epoch index encryption key (5.3) |
| `cipherfs unit identity v1` | `derive_key` | `K_unit_root` from genesis epoch key `K_0` (5.4) |
| `cipherfs unit subtree v1` | `derive_key` | `K_unit(S)` from `K_unit_root ‖ S` (5.4) |
| `cipherfs epoch subtree v1` | `derive_key` | `K_epoch_sub(K, S)` from `K ‖ S` (5.4) |
| `cipherfs unit key v1` | `derive_key` | Per-unit content key from `K_epoch_sub` (5.4) |
| `cipherfs unit data v1` | AEAD AAD | Content unit ciphertext AAD (5.4) |
| `cipherfs manifest leaf v1` | `derive_key` | Digest of canonical `ManifestLeaf` (7.1) |
| `cipherfs manifest root v1` | `derive_key` | Digest of canonical `ManifestRoot` (7.1) |
| `cipherfs epoch identity v1` | `derive_key` | Key epoch identity from every 32-byte epoch key, including `K_0` (5.2) |
| `cipherfs epoch chain key v1` | `derive_key` | Wrapping key for `EpochKeys.previous_key_under_new` (5.2) |
| `cipherfs epoch chain v1` | AEAD AAD | AAD for `EpochKeys.previous_key_under_new` (5.2) |
| `cipherfs epoch member wrap v1` | SealedBox AAD | Context for per-member epoch wrap (5.2) |
| `cipherfs epoch recovery wrap v1` | SealedBox AAD | Context for recovery epoch wrap (5.2) |
| `cipherfs member admission bundle v1` | SealedBox AAD | Context for `MemberRecord.sealed_epoch_key_bundle` (7.3) |
| `cipherfs recovery bundle v1` | SealedBox AAD | Context for `CFSRCVR\n` `RecoveryPayload.sealed_keys` (6.3) |
| `cipherfs object identity v1` | `derive_key` | Stable `K_obj` from genesis epoch key `K_0` (5.5) |
| `cipherfs file id v1` | `keyed_hash` | Keyed-hash `FileId` domain (5.5) |
| `cipherfs device x-wing seed v1` | `derive_key` | Device X-Wing seed from device Ed25519 seed (5.2) |
| `cipherfs recovery x-wing seed v1` | `derive_key` | Recovery X-Wing seed from recovery key `R` (5.2) |
| `cipherfs recovery signing key v1` | `derive_key` | Recovery Ed25519 seed from recovery key `R` (5.2) |
| `cipherfs recovery key checksum v1` | `derive_key` | 2-byte checksum of recovery key text (2.3) |
| `cipherfs x-wing sealed box v1` | `derive_key` | Outer AEAD key of a `SealedBox` (5.1) |
| `cipherfs recovery enrollment v1` | Signature | Detached signature domain of `RecoveryEnrollmentBody` (7.3) |
| `cipherfs recovery rotation v1` | Signature | Detached signature domain of `EpochKeys.recovery_rotation` (7.3) |
| `cipherfs version id v1` | `derive_key` | `VersionId` of `VersionBody` bytes (5.5) |
| `cipherfs retirement id v1` | `derive_key` | `RetirementId` of `RetirementBody` bytes (7.5) |
| `cipherfs page nonce v1` | `keyed_hash` | Writer's deterministic page nonce derivation (6.4) |
| `cipherfs contribution v1` | `derive_key` XOF | 2,048-byte LtHash element of one checkpoint contribution (6.4) |
| `cipherfs checkpoint author root v1` | `derive_key` | Per-author commitment digest of `CheckpointAuthorCommitment` (6.4) |
| `cipherfs anchor candidate v1` | `derive_key` | Identity of canonical `AnchorCandidate` bytes (7.6) |
| `cipherfs anchor vote v1` | Signature | Detached signature domain of `AnchorVote` (7.6) |
| `cipherfs anchor configuration v1` | `derive_key` | Signer configuration digest (7.6) |
| `cipherfs reclamation plan v1` | `derive_key` | Identity of canonical `ReclamationPlan` bytes (7.6) |

---

## 4. Store layout

A store holds immutable objects under a single root (directory, S3 key prefix or WebDAV collection). Object names below show the default shard widths (`sequence_shard_chars = 13`, `hash_shard_chars = 1`); physical store paths rewrite shard directories to the widths in `cipherfs-store.json`.

| Object | Canonical name | Role |
| --- | --- | --- |
| Store marker (empty) | `s/<StoreId>` | Original |
| Segment container (6.2) | `i/<device>/<first:016x[0..13]>/<first:016x>-<last:016x>-b3-<hash>-<length:08x>` | Original |
| Open container tail (6.2), appendable directory stores only | `i/<device>/<first:016x[0..13]>/.open-<first:016x>` | Original |
| Pack | `p/<owner>/<slot:016x[0..13]>/<slot:016x>-b3-<hash>-<length:08x>` | Original |
| Checkpoint manifest (6.4) | `c/<publisher>/<pub_seq:016x[0..13]>/<pub_seq:016x>-b3-<hash>-<length:08x>` | Derived until anchored |
| Unified `k/` page (6.4) | `k/<h>/b3-<hash>-<length:08x>` | Derived until anchored |
| Recovery object (6.3) | `r/<h>/b3-<hash>-<length:08x>` | Original |
| Stop notice (6.5, 10) | `u/b3-<hash>-<length:08x>` (format 1: `length = 000000b8`) | Permanent barrier |
| Access-audit segment | `a/<device>/<seq:016x[0..13]>/<seq:016x>-b3-<hash>-<length:08x>` | Outside format-1 promise |

`<device>`, `<owner>` and `<publisher>` are unprefixed 52-character `DeviceId` strings. `<hash>` is the 52-character base32 BLAKE3 of the complete object bytes and `<length>` is their exact byte count in 8 lower-case hex digits (`:08x`). `<h>` is the first `hash_shard_chars` characters of `<hash>` (omitted, with no shard directory, when `hash_shard_chars = 0`). Every non-empty store MUST contain **exactly one** empty `s/<StoreId>` marker object whose `StoreId` is a 16-byte nonzero random identity; readers MUST reject any non-empty store with zero or two or more `s/` marker objects. The single-segment name `i/<device>/<seq:016x[0..13]>/<seq:016x>-b3-<hash>-<length:08x>` is used only in peer-to-peer transfer and is ignored if found in a store. There is no `v/` vault marker; `cipherfs-store.json` supplies `vault_id`.

A reader resuming after sequence `floor` lists from `floor - 4096` (clamped at 0) and skips containers with `last <= floor`; the 4,096-segment container cap bounds that look-behind. Names above 256 bytes, non-lower-case names, unknown prefixes, unreferenced filenames with unknown hash prefixes, `tmp/`, dotfiles other than `.open-<first:016x>`, and description files are ignored by store readers.

### 4.1 Store descriptor (`cipherfs-store.json`)

Every non-empty store contains `cipherfs-store.json` at its root (a JSON object of at most 65,536 bytes whose arrays and objects nest at most 127 deep, the descriptor object included; reject duplicate JSON member names at every level; require integer `version`; ignore unknown members). Canonical writer output is one compact JSON line with trailing LF and keys in exact order:

```json
{"format":"cipherfs-store","version":1,"vault_id":"<VaultId>","name_encoding":"base32-crockford","sequence_shard_chars":13,"hash_shard_chars":1}
```

`sequence_shard_chars` accepts `12..=15`; `hash_shard_chars` accepts `0..=2`. Values are fixed at creation and never modified. A store with objects and no descriptor, and a descriptor that is not such a JSON object, are `Corrupted`. An unknown `version`, unknown `name_encoding` or out-of-range shard width is reported as `Unsupported`. A directory store may also carry `cipherfs-volume.json` for multi-volume placement; core store readers ignore it (specified in `LOCAL-FORMAT.md` in the local vault description bundle).

---

## 5. Key chain and identities

### 5.1 X-Wing sealed boxes

Format 1 uses raw X-Wing (`PublicKeyAlgorithm = 2`): ML-KEM-768 (FIPS 203), X25519 (RFC 7748), SHAKE256 and SHA3-256 (FIPS 202). **Normative basis:** The inline construction in this specification and the bundled test vectors are normative; `draft-connolly-cfrg-xwing-kem-11` is cited for reference.

- **Key generation:** expand 32-byte seed with SHAKE256 to 96 bytes `d ‖ z ‖ sk_X`; generate ML-KEM-768 key pair from `(d, z)` and `pk_X = X25519(sk_X, 9)`. Public key `P = pk_M ‖ pk_X` (1,216 bytes).
- **Encapsulation / Decapsulation:** draw 64 random bytes `m ‖ ek_X`; encapsulate ML-KEM-768 with `m` to `(ct_M, ss_M)`; `ct_X = X25519(ek_X, 9)`, `ss_X = X25519(ek_X, pk_X)`. Ciphertext `T = ct_M ‖ ct_X` (1,120 bytes). Shared secret:
  `shared = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ hex(5c2e2f2f5e5c))`.
- **Outer AEAD:** A `SealedBox` holds `KemCiphertext(2, T)` (field 1) and `AeadCiphertext(1, nonce24, c)` (field 2):
  ```text
  key = derive_key("cipherfs x-wing sealed box v1", shared ‖ u32be(2) ‖ T ‖ P)
  aad = label ‖ 0x00 ‖ u32be(1) ‖ u32be(2) ‖ T ‖ P ‖ context_fields
  ```
  Use a fresh 24-byte random nonce and 16-byte authentication tag.

### 5.2 Device keys, recovery keys and epoch keys

- **Device keys:** Every device generates a distinct 32-byte Ed25519 seed **per vault** (never reused across vaults; in addition, the 80-byte signed prefix binds `VaultId16` into every outer signature and AAD). Its Ed25519 public key is its permanent 32-byte `DeviceId`. Its X-Wing seed is `derive_key("cipherfs device x-wing seed v1", device_seed)`.
- **Recovery keys:** From 32-byte secret `R`: X-Wing seed = `derive_key("cipherfs recovery x-wing seed v1", R)`; Ed25519 signing seed = `derive_key("cipherfs recovery signing key v1", R)`.
- **Epoch keys (no special zero epoch):** Every epoch key `K` — including the initial genesis key `K_0` — is a random 32-byte key identified by `key_epoch = derive_key("cipherfs epoch identity v1", K)`. The genesis segment header carries `epoch_0` directly; `K_0` has implicit generation `0`, no parents, empty exclusion set, no recovery keys, and opening time equal to the `committed_epoch_ms` of ordinal `0` (`Genesis {}`) in the genesis segment (unifying initial epoch opening time with the height-1 anchor time floor; dormancy observations still use the observed segment's `sealed_epoch_ms`).
- **Epoch wraps and chain contexts** (every epoch ID carries `u32be(1)`):

| Material | Construction | Plaintext |
| --- | --- | --- |
| Chain key | `derive_key("cipherfs epoch chain key v1", K_new)` | AEAD key of `previous_key_under_new` |
| Chain AAD | `"cipherfs epoch chain v1" ‖ 0x00 ‖ u32be(1) ‖ VaultId16 ‖ u32be(1) ‖ new_epoch32` | Canonical `EpochKeyBundle` |
| Member wrap context | `VaultId16 ‖ u32be(1) ‖ epoch32` under `"cipherfs epoch member wrap v1"` | Raw 32-byte epoch key |
| Recovery wrap context | `VaultId16 ‖ u32be(1) ‖ epoch32` under `"cipherfs epoch recovery wrap v1"` | Raw 32-byte epoch key |
| Admission bundle context | `VaultId16 ‖ u32be(1) ‖ enrollment_epoch32 ‖ admitted_device_id32` under `"cipherfs member admission bundle v1"` | Canonical `EpochKeyBundle` |

An `EpochKeys` record lists nonempty strictly ascending known `parents` (by typed `(algorithm, value)`; no parent may be an ancestor of another). Its derived **generation** is `max(parent.generation) + 1 >= 1`. `historical_key_epochs` lists strictly ascending decryption-only epoch IDs disjoint from `parents`, `epoch_0` and `self`; combined length `|parents| + |historical| <= 16,384`. Each canonical `EpochKeyBundle` entry encodes to exactly `74` bytes: `2` bytes outer repeated-field tag and length (`EpochKeyMaterial`), `38` bytes `Digest(1, 32 B)` (`2` bytes tag/length + `2` bytes `algorithm = 1` + `34` bytes `value`), and `34` bytes `key_secret` (`2` bytes tag/length + `32` bytes key). Ciphertext length of `previous_key_under_new` is therefore exactly `16 + 74 * (|parents| + |historical|)` bytes, decrypting to the canonical `EpochKeyBundle` of exactly those IDs in ascending typed `(algorithm, value)` order; every decrypted key must satisfy `derive_key("cipherfs epoch identity v1", key) == key_epoch`.

### 5.3 Index key

`index_key = derive_key("cipherfs index v1", K)` for epoch key `K`.

### 5.4 Content units and content schemes

From genesis epoch key `K_0` and `SubtreeId` `S` (16 zero bytes when omitted; explicit `S` is 16 bytes and never all zeros):

```text
unit_root = derive_key("cipherfs unit identity v1", K_0)
K_unit(S) = derive_key("cipherfs unit subtree v1", unit_root ‖ S)
unit_id   = keyed_hash(K_unit(S), plaintext)
```

For `ContentScheme` `scheme` (`1` = raw plaintext, `2` = one Zstandard frame):

```text
K_epoch_sub = derive_key("cipherfs epoch subtree v1", K ‖ S)
unit_key    = derive_key("cipherfs unit key v1", K_epoch_sub ‖ u32be(scheme) ‖ u32be(1) ‖ unit_id32)
unit_aad    = "cipherfs unit data v1" ‖ 0x00 ‖ u32be(scheme) ‖ VaultId16 ‖ S ‖ u32be(1) ‖ epoch32 ‖ u32be(1) ‖ unit_id32
```

Each stored unit range in a pack is `nonce24 ‖ ciphertext ‖ tag16` (40 bytes overhead). Scheme 1 requires stored length `plaintext_length + 40`; scheme 2 requires stored length strictly less than `plaintext_length + 40` and validates the single Zstandard frame before full allocation: magic `28 B5 2F FD`, `fhd & 0x1f == 0` (no dictionary, no checksum, no reserved bits), valid content size `1..=16 MiB` equal to `UnitRef.plaintext_length_bytes`, window `<= 16 MiB`, single frame with no trailing or skippable bytes, frame strictly shorter than content size.

Readers skip candidate locations whose scheme they do not open, whose epoch key they lack, or whose AEAD/frame/identity check fails; if every candidate fails and at least one eligible candidate used an unknown scheme, readers report `Unsupported` (newer reader required). **Physical read availability vs. index-only expiration:** Default version selection (`select_current`, section 7.1) is strictly index-only and deterministic across stores (never consulting local or store physical files). When actually opening unit bytes at read time, because unit plaintext is fully authenticated by `unit_id = keyed_hash(K_unit(S), plaintext)` and the AEAD AAD binding `(VaultId, SubtreeId, key_epoch, unit_id)`, readers MUST attempt any physically present pack regardless of whether it is marked in `released_bitmap_pages` or `compacted_packs` (for example, when one store has already repacked and released the pack while another store still holds the intact physical pack and has not yet synced the survivor). Readers report `ContentExpired` **only** when a unit's pack location set, leaving out every location in a pack listed in `compacted_packs` (section 7.1), is non-empty, **all** of its locations are marked in `released_bitmap_pages`, **and** all of them are confirmed physically missing (`NotFound`) in every store the reader reads from — never on I/O/read errors, a store it cannot reach, a copy that is present but fails its length or authentication check, unknown content schemes (`Unsupported`), or empty location sets. A unit whose only locations lie in compacted packs is unavailable, not expired, unless such a pack is physically present and authenticates. The writer and voter rules are unchanged: writers MUST NOT deduplicate new versions into a released or fenced pack, and reclamation voters MUST NOT accept a released or fenced pack as a `survivor_pack`.

Writer policy (not checked by readers): compress at Zstandard level 3, keep scheme 2 when frame `<= floor(9 * P / 10)` (skipping full compression for units `>= 64 KiB` when three 16 KiB start/middle/end samples keep `>= 95%`).

### 5.5 Stable identities (`FileId`, `VersionId`, `PackId80`)

- **`FileId` (16 bytes):**
  ```text
  K_obj  = derive_key("cipherfs object identity v1", K_0)
  FileId = keyed_hash(K_obj, "cipherfs file id v1" ‖ 0x00 ‖ u8(namespace) ‖ u8(entry_kind) ‖ object_key)[0..16]
  ```
  `namespace` is `1` (`PATH`) or `2` (`OBJECT`). `entry_kind` is `1` (`file`: `content` or `file_tombstone`) or `2` (`directory`: `directory` or `directory_tombstone`; forbidden for `OBJECT`). `object_key` is `VersionBody.object_key` directly: 16 random bytes for `PATH`, or the exact `1..=1,024`-byte caller key for `OBJECT`. Because `namespace` and `entry_kind` are bound directly into `FileId` and every `VersionBody` carries its own variant, an entry's namespace and file/directory class are cryptographically fixed on every single version.
- **`VersionId` (32 bytes):** `derive_key("cipherfs version id v1", VersionBody_bytes)`.
- **`PackId80` (80 bytes):** Shared fixed-width binary pack identity used in plan pages:
  `owner32 ‖ u64be(slot) ‖ u32be(hash_alg) ‖ hash32 ‖ u32be(length)` (`slot >= 1`, `hash_alg = 1` in format 1, `1 <= length <= 33,554,432`).

---

## 6. Containers

### 6.1 Universal signed-object prefix and segments (`CFSSEGM\n`)

Every signed store object (`CFSSEGM\n`, `CFSCMAN\n`, `CFSRCVR\n`, `CFSSTOP\n`, and out-of-promise `CFSAUDT\n`) begins with the same 80-byte prefix (binding `VaultId16` before decryption or payload parsing) and ends with the signature over `[0, len - sig_bytes)`:

| Bytes | Field | Format-1 value |
| --- | --- | --- |
| `[0, 8)` | `magic8` | Object magic |
| `[8, 12)` | `format` | `u32be(1)` |
| `[12, 28)` | `vault_id` | 16-byte `VaultId` |
| `[28, 32)` | `signer_id_type` | `u32be(1)` (`signer32` is the Ed25519 public key) |
| `[32, 64)` | `signer` | Permanent 32-byte `DeviceId` |
| `[64, 72)` | `sequence` | `u64be` (`>= 1`) |
| `[72, 76)` | `signature_algorithm` | `u32be(1)` (Ed25519, 64-byte trailing signature) |
| `[76, 80)` | `h` | `u32be` length of format-specific rest-of-header |

**Error classification, anti-shadowing and barrier safety:** If a store object passes its canonical name BLAKE3 and length check, has a known signed magic, and has `format > 1` or `signer_id_type > 1` or `signature_algorithm > 1`, readers report **`Unsupported`** (upgrade required), never `Corrupted` (except `u/` stop notices, which skip higher formats/algorithms per section 6.5). Only an object whose outer signature verifies under a supported algorithm and an authorized member may create a persistent local `FormatBlock`; an unverified unknown-algorithm object never locks a local database. A per-author `FormatBlock` blocks only that author's suffix — a single peer's higher-format segment does **not** halt local publication on other devices (only an own `FormatBlock`, a verified `u/` notice, or an admitted upgrade anchor stops local publication). In an untrusted store, an object that fails outer signature verification or carries an unverified unknown signature algorithm never occupies `(device, seq)` and never shadows another signature-valid container covering `(device, seq)`.

**Segment (`CFSSEGM\n`)** (`224..=33,554,416` bytes):
- `h = 40`: `[80, 84) = u32be(1)`, `[84, 116) = key_epoch32`, `[116, 120) = u32be(1)` (AEAD). A zero epoch-hash or AEAD algorithm is `Corrupted`; a value `> 1` is `Unsupported`. Readers verify `vault_id` (`[12, 28)`) against the expected vault before decrypting.
- `[120, 144) = nonce24`, `[144, len - 64) = ciphertext ‖ tag16` (key `index_key(key_epoch)`, AAD = `bytes[0, 120)`), `[len - 64, len) = signature64`.
- Plaintext is `SegmentPayload { bytes context = 1, repeated IndexRecord records = 2 }`.
- `context` decodes as open `SegmentContext`: `previous_hash` (absent iff `sequence == 1`), `sealed_epoch_ms` (`>= every record.committed_epoch_ms`), optional `batch { part, count }` (`2 <= count <= 2^32 - 1`, `1 <= part <= count`, `part <= sequence`, `sequence + count - part <= u64::MAX`; single-segment commits omit `batch`), `base_anchor` (`Digest`, absent iff the pinned genesis segment), `repeated SegmentRef author_list` (strictly ascending `device_id`, never own author, `<= 16,384` entries, every entry strictly past `base_anchor`'s cut), `authority { previous_authority, dependencies, bool carries_authority }`.
- **Three-class segment and atomic batch isolation:** Every `IndexRecordBody` tag belongs to one of three disjoint classes: **ordinary** (`1..=15 | 80..=111`), **authority** (`16..=79`), or **proof** (`112..=127`). Every non-empty segment MUST carry records of **one class only** (an empty segment is ordinary); `authority.carries_authority` MUST be `true` iff the segment is authority class; proof-class segments MUST NOT carry `BatchPart`; and every segment in a multi-segment atomic batch (`BatchPart`) MUST belong to the same class (all ordinary or all authority — mixing across batch parts is `Corrupted`).
- The author's own authority sequence is derived as `previous_authority.map_or(0, |p| p.authority_sequence) + u64(carries_authority)`. Every entry in `authority.dependencies` must lie within `author_list` and strictly past `base_anchor`'s authority tips. **Sparse authority chain parent union (transitive closure):** after reconstructing a segment's full authority context, every external author's tip (excluding the segment's own `authority_sequence`) MUST equal the per-author maximum union of `base_anchor.authority_tips` and the `authority_after` maps of `{previous_authority} ∪ authority.dependencies`; any missing or extra external tip rejects the segment.
- The segment's **complete past** is the per-author maximum of `base_anchor`'s cut, `author_list`, and `(author, sequence - 1, previous_hash)`.
- **Closed past:** The **parents** of a segment are its predecessor `(author, sequence - 1, previous_hash)` and every entry of its `author_list`. A segment is accepted only if, for every parent, its complete past covers the parent's complete past, and its permission tips cover the permission tips known after the parent; otherwise it is refused, and so is every later segment of its author. To **cover** a position or tip is to hold, for the same author, a higher sequence (for a tip, a higher authority sequence) or the identical reference. A segment's permission tips are `base_anchor`'s authority tips joined with `authority.dependencies` and `previous_authority`; the tips known after a segment are its permission tips, with its own reference in place of `previous_authority` when `carries_authority` is `true`.
  - **Exemption inside an admitted cut:** A parent at or below its author's position in the cut of an anchor the reader has admitted is not checked this way. Where the cut of any admitted anchor ends at the parent's sequence, the parent's hash MUST equal the hash in that cut; nothing else is required of it. A reader MUST NOT refuse the segment because of anything else it holds about that parent, including the parent's own bytes or another hash at that position, since a reader that started from a checkpoint holds none of it (section 6.4). The verdict therefore depends only on the segment, its parents past the cut and the admitted anchors.
  - A parent past the cut that the reader does not hold makes the segment wait, unless the complete past of a parent it does hold contains the identical reference: whoever accepted that parent held the other one, so a segment that covers the held parent's past covers it too. A device that joined from an enrollment proof holds such a parent without its past.
  - A refusal is not final while a later anchor may cover the parent: after admitting an anchor, a reader judges a segment it refused under this rule again. Until then a refused segment and a waiting one are alike absent from the reader's state, together with every later segment of their author.
- **Admission size check:** Every checkpoint contribution produced by the segment — its kind-3 descriptor (which for a proof segment carrying tags `112..=116` is `CheckpointSegmentInput { proof_source }` holding the complete signed segment) and each record contribution in kinds `1, 2, 4, 5` (44-byte key + `IndexRecord`) or kind `6` (32-byte key + `u8(1|2) ‖ page`) — must satisfy `n = encoded_len(CheckpointContribution { key, value }) <= 8,384,451` bytes (`8,388,608` B max `CFSPAGE\n` minus `116` B page frame overhead minus `4,036` B fixed admission headroom = `4,152` B reserved, minus `5` B outer `CheckpointShardPayload` field framing).
- **Future-clock segment guard (`SIGNING_CLOCK_TOLERANCE_MS = 300_000` ms / 5 minutes):** Live synchronizing nodes MUST defer admitting (`Wait`) any **unanchored** remote segment (not yet covered by an admitted anchor cut) whose `sealed_epoch_ms` or any record's `committed_epoch_ms` exceeds `local_now_ms + 300_000`, and MUST NOT merge it into their causal frontier or `author_list` until local wall clock catches up. This isolates a misconfigured future-clock device so remaining devices can still finalize anchors and revoke it cleanly before the future segment. Anchored segments covered by an admitted anchor cut are accepted regardless of local wall clock, and offline cold readers (`recover.py` / `recover_stream.py`) are strictly wall-clock-free (see section 7.6 for the matching voter signing tolerance).

### 6.2 Segment container (`CFSSCTR\n`)

Layout: `CFSSCTR\n ‖ u32be(1) ‖ repeated (u32be(seg_len) ‖ segment_bytes)`. Max `33,554,432` bytes and `4,096` consecutive segments of one author. Open appendable directory-store tails live at `.open-<first:016x>` and stop at the first torn/unauthenticated trailing entry (never resynchronizing; preserving complete signature-valid higher-format entries). At member return, an old tail is sealed verbatim and any torn entry strictly above the admitted closure is ignored.

### 6.3 Recovery object (`CFSRCVR\n`)

Stored at `r/<h>/b3-<hash>-<length:08x>`, max `33,554,432` bytes. Uses the 80-byte signed prefix (carrying `VaultId16` at `[12, 28)`) with `sequence = epoch_generation (>= 1)` and `h = 0`:

```text
prefix80 ‖ canonical RecoveryPayload ‖ signature64
```

`RecoveryPayload` holds `{ trust_anchor, key_epoch, recovery_public_key, sealed_keys }` (readers require `prefix.vault_id == trust_anchor.vault_id`). `sealed_keys` is a `SealedBox` (section 5.1) to `recovery_public_key` with label `"cipherfs recovery bundle v1"` and `context_fields = prefix80 ‖ u32be(1) ‖ key_epoch32`; its plaintext is a canonical `EpochKeyBundle` of all epoch keys the publisher held. Multiple `r/` objects with the same `(publisher, generation)` are permitted and are not a conflict.

**Reading order:** (1) Check framing and verify outer signature mathematically; (2) decode canonical `RecoveryPayload` and match `recovery_public_key` (and supplied `TrustAnchor`); (3) open `sealed_keys` and verify every key matches `derive_key("cipherfs epoch identity v1", key) == key_epoch`; (4) decrypt and replay `i/` or anchored checkpoint archives; (5) verify that the publisher, generation, `key_epoch` and `recovery_public_key` match the reconstructed authority view and that an effective `EpochKeys.recovery_rotation` binds the recovery key to this vault.

### 6.4 Unified `k/` pages (`CFSPAGE\n`), checkpoints (`CFSCMAN\n`) and anchor state

Every `k/` object uses one frame (max `8,388,608` bytes; `116` bytes frame overhead: `32` prefix + `44` header + `24` nonce + `16` tag):

```text
[0, 8)     "CFSPAGE\n"
[8, 12)    version     u32be(1)
[12, 28)   vault_id    VaultId16
[28, 32)   header_len  u32be(44)
[32, 76)   header44    u32be(epoch_hash_alg) ‖ key_epoch32 ‖ u32be(aead_alg) ‖ u32be(kind)
[76, 100)  nonce24
[100, len) ciphertext ‖ tag16   (XChaCha20-Poly1305 under index_key(key_epoch))
AAD = bytes[0, 76)
```

In format 1, `epoch_hash_alg` (`[32, 36)`) and `aead_alg` (`[68, 72)`) are both `1`; readers verify `vault_id` (`[12, 28)`) before decrypting and reject `0` as `Corrupted` and any value `> 1` as `Unsupported` (matching `CFSSEGM\n` and `CFSCMAN\n`). Writer nonce policy (not checked by readers): `keyed_hash(index_key, "cipherfs page nonce v1" ‖ 0x00 ‖ aad ‖ plaintext)[0..24]`. A binary **page reference** inside branch pages is the 40 bytes `PageRef40 = u32be(hash_alg) ‖ hash32 ‖ u32be(length)` (`hash_alg = 1` in format 1; `0` is `Corrupted`, `> 1` is `Unsupported`, `116 <= length <= 8,388,608`), identical to the payload of `SupersededObjectRef::Page`. Readers check `CFSPAGE\n` magic and `version` (`bytes[8..12]`) before enforcing version-1 size or header-length bounds so a higher page version always reports `Unsupported`.

| `kind` | Family | Plaintext layout and size bound |
| ---: | --- | --- |
| `1` | Checkpoint data (1–15) | Closed `CheckpointShardPayload` (page `<= 8 MiB`) |
| `2` | Checkpoint data (1–15) | Closed `CheckpointCataloguePayload` (page `<= 8 MiB`, `<= 128` entries, depth `<= 16`) |
| `16` | Page list (16–31) | Branch: `u8(level: 1..=3) ‖ u32be(count: 1..=8192) ‖ count × PageRef40` (plaintext `<= 1 MiB`) |
| `33` | Anchor state (32–47) | Compacted version data leaf (`CompactedData`): `u32be(hash_alg = 1) ‖ u32be(count: 1..=21399) ‖ count × (VersionId32 ‖ FileId16 ‖ u8(entry_class))` (`49` B/entry; `entry_class`: `1 = PATH file`, `2 = PATH directory`, `3 = OBJECT file`, any other value `Corrupted`; strictly ascending unique `VersionId32` within each generation and pairwise disjoint across Fenwick generations; nonfinal leaves full at `21,399` entries = `1,048,559` B `<= 1,048,576` B) |
| `34` | Anchor state (32–47) | Head bitmap chunk over `Entries` in catalogue order, up to `1,048,576` B/chunk |
| `35` | Anchor state (32–47) | Retired bitmap chunk over `Entries` in catalogue order, up to `1,048,576` B/chunk |
| `36` | Anchor state (32–47) | Released-pack bitmap chunk over `Locators` in catalogue order, up to `1,048,576` B/chunk |
| `37` | Anchor state (32–47) | Compacted pack data leaf (`CompactedPackData`): `u32be(count: 1..=13107) ‖ count × PackId80`, strictly ascending by `PackId80` (which already embeds `u32be(hash_alg)`; nonfinal leaves full at `13,107` entries = `1,048,564` B `<= 1 MiB`) |
| `48` | Archive streams (48–63) | Authority archive stream: `u32be`-length-prefixed signed `CFSSEGM\n` ordered strictly ascending by `(device_id, sequence)` (`<= 33,554,416` B/entry; nonfinal pages full `1,048,576` B) |
| `49` | Archive streams (48–63) | Anchor archive stream: `u32be`-length-prefixed canonical `AnchorArchive` (`<= 33,554,432` B/entry; nonfinal pages full `1,048,576` B) |
| `64` | Reclamation plans (64–79) | Dead-packs leaf: `store_id16 ‖ u32be(count >= 1) ‖ count × PackId80`, strictly ascending across the entire `PageList` (page `<= 8 MiB`) |
| `65` | Reclamation plans (64–79) | Repacked-packs leaf: `store_id16 ‖ u32be(count >= 1) ‖ entries`, each `source_pack80 ‖ u32be(unit_count: 1..=32768) ‖ unit_count × (u32be(1) ‖ unit_id32 ‖ survivor_pack80)` (page `<= 8 MiB`; `source_pack80` strictly ascending across the entire `PageList` and disjoint from `dead_packs`; one `source_pack80` never splits across leaves; `(u32be(1) ‖ unit_id32)` strictly ascending within each entry) |
| `66` | Reclamation plans (64–79) | Superseded-objects leaf: `store_id16 ‖ u32be(count >= 1) ‖ binary entries` strictly ascending by encoded entry bytes across the entire `PageList` (page `<= 8 MiB`): `u8(1)` manifest `publisher32 ‖ u64be(pub_seq) ‖ u32be(1) ‖ hash32 ‖ u32be(len)` (81 B); `u8(2)` page `u32be(1) ‖ hash32 ‖ u32be(len)` (41 B); `u8(3)` recovery `u32be(1) ‖ hash32 ‖ u32be(len)` (41 B) |

**Page `key_epoch` rule & cross-epoch reuse:** Newly sealed bitmaps (`34..36`), newly sealed compacted generations (`end_height == height`), and newly sealed archive tail/new pages (`48, 49` and their new `16` branches) use the `CFSCMAN\n` header's `key_epoch` (so two devices building the same cut under the same epoch produce identical `k/` names). Reused checkpoint shards and catalogue pages (`1, 2`), carried-forward `CompactedGeneration` trees (`end_height < height`), and carried-forward full `1 MiB` archive prefix leaves (`48, 49`) retain their original `key_epoch` without re-sealing (every page's `key_epoch` must be opened in the cut); reclamation plan pages (`64..66` and their `16` branches) carry a valid `key_epoch` opened at or before the plan carrier.

**Page lists (`PageList`):** Absent when empty; otherwise `{ count, top }`, where `PageList.count` counts **all leaf pages** in the list. A 1-page list points directly to the leaf; longer lists point to a `PageListBranch` (`PageKind = 16`) root at `level = depth` (the smallest `depth ∈ 1..=3` with `8,192^depth >= count`), where `level = 1` sits directly above the leaves and increases upward to `level = depth` at the root, every non-final branch at a level is full at `8,192` `PageRef40` entries, and leaves are read depth-first.

**Archive streams (`kinds 48, 49`):** Archive streams (`PageKind = 48` and `PageKind = 49`) concatenate their leaf plaintexts in page order into a single byte stream and read `u32be(len) ‖ entry_bytes` across leaf boundaries (every nonfinal leaf plaintext is full at `1,048,576` bytes). Entries in `authority_archive_pages` (`PageKind = 48`) are ordered strictly ascending by `(device_id, sequence)`.

**Bitmaps (`kinds 34, 35, 36`):** Over `N` items in strict catalogue order (`Entries` for 34/35, `Locators` for 36), store `ceil(N / 8)` bytes split into `1,048,576`-byte chunks (empty `PageList` if `N == 0`, zero low padding bits on the final byte). Bit `i` is `128 >> (i % 8)` in byte `floor(i / 8)`. `retired_bitmap_pages` (`PageKind = 35`) is retained as a verified index matching `compacted_versions`: bit `i` is `1` iff entry `i`'s `VersionId ∈ Compacted(A)` (so every duplicate source row of a compacted `VersionId` gets bit `1`). In `head_bitmap_pages` (`PageKind = 34`), when a `VersionId` appears at multiple source positions, **only** the canonical minimum `(committed_epoch_ms, device_id, seq, ordinal)` source row gets bit `1` (any duplicate non-minimum row gets bit `0`).

**Checkpoint contributions and logical keys:**
- Kinds 1 (`Entries`), 2 (`Locators`), 4 (`Positions`), 5 (`Retirements`): uniform 44-byte key `author32 ‖ u64be(seq) ‖ u32be(ordinal)`, value = canonical closed `IndexRecord { body, committed_epoch_ms }`. Every kind `1/2/4/5` contribution MUST match a compact (non-`proof_source`) kind-3 descriptor at `(author, seq)` with `ordinal < descriptor.record_count`.
- Kind 3 (`SegmentDescriptors`): 40-byte key `author32 ‖ u64be(seq)`, value = canonical `CheckpointSegmentInput` in one of two mutually exclusive raw forms. The **compact descriptor** (fields `1..=6`, copying the exact `SegmentContext` bytes) describes a segment without tags `112..=116`. **`proof_source` alone** (field `16`, the exact signed segment) carries a proof segment (section 6.1) that lies strictly past `base_anchor`'s cut, or that lies inside that cut and whose proof the survival rule below still retains; a `proof_source` descriptor MUST NOT have any kind `1/2/4/5` record contributions. A proof segment inside the cut whose proof is used up has no descriptor: it holds no record that leaves a contribution.
- Kind 6 (`ManifestPages`, outside author commitments): 32-byte key `page_digest32`, value = `u8(1=leaf, 2=root) ‖ canonical page bytes`.

**Author commitment and LtHash:** For each contribution `(kind, key, value)` in kinds `1..=5`, its 2,048-byte LtHash element (1,024 little-endian `u16` lanes summed mod 65,536) is the 2,048-byte BLAKE3 `derive_key` XOF:
`derive_key_xof("cipherfs contribution v1", VaultId16 ‖ u32be(1) ‖ genesis_hash32 ‖ u32be(kind) ‖ u32be(len(key)) ‖ key ‖ u32be(len(value)) ‖ value)`.
Each author has **one** 2,048-byte `lthash` across kinds `1..=5` in `CheckpointAuthorCommitment { vault_id, base_anchor, author_device_id, kind_counts[1..=5], lthash }`, hashed with `derive_key("cipherfs checkpoint author root v1", canonical_bytes)`.

**Catalogue and writer page-cutting policy:** Catalogue leaf entries (`CheckpointShardReference`) are ordered by `(kind, first_input_key)` with disjoint key ranges; branches (`CheckpointCatalogueReference`) are ordered by `(first_kind, first_key)`. **Writer policy (not checked by readers):** after filling a shard to its minimum target size, cut at a content-defined boundary determined from the contribution key hash, forcing a cut before the 8 MiB page limit so insertions or removals shift only neighboring shards and unchanged shards keep identical `k/` names.

**Checkpoint active-record survival rule (deterministic from signed content only):** Every record strictly past `base_anchor`'s cut is included. Inside `base_anchor`'s cut, a record is omitted iff:

| Kind / record | Omitted inside `base_anchor`'s cut when |
| --- | --- |
| `Entries` (`IndexRecordBody.version`, kind 1) | Bit set in `base_anchor`'s `retired_bitmap_pages` (equivalently, `VersionId` in `base_anchor`'s `compacted_versions`; every surviving pre-base `Entries` version is uncompacted) |
| `Locators` (`PackLocator`, kind 2) | `PackId80` is in `base_anchor`'s `compacted_packs` (released pack with zero live referencing units at `base_anchor`; retained otherwise so slow stores can verify survivors before repacking) |
| `SegmentDescriptors` (kind 3) | No retained record contribution references `(author, seq)` (including descriptors whose only records were pruned `Entries`, `Locators`, `Positions`, or `Retirements`, and not a retained proof carrier below) |
| `Positions` (`SyncPosition`, kind 4) | Same author has a later `SyncPosition` inside the checkpoint cut |
| `Retirements` (`IndexRecordBody.retirement`, `RetirementCancellation`, kind 5) | A `IndexRecordBody.retirement` whose proposal is not pending at `base_anchor`, and a `RetirementCancellation` that does not causally follow a retained `IndexRecordBody.retirement` of the proposal it names. Section 7.5 assigns every submission of one body to a proposal; a proposal is pending while it lies inside the cut and no anchor up to `base_anchor` has judged it. A cancellation that names no pending proposal is thereby omitted whether that proposal was judged or was never inside the cut: a reader that started from a checkpoint cannot tell the two apart |
| `ManifestPages` (kind 6) | No retained `IndexRecordBody.version` in `Entries` reaches that page |
| `ReclamationPlan`, `ReclamationCompleted` (kind 3 `proof_source`) | Pre-base `proof_source` carriers are retained **only** for `ReclamationPlan`s **accepted** at an anchor height `<= base_anchor` that lack a counting `ReclamationCompleted` inside `base_anchor`'s cut. Rejected plans, unselected plans (`> 512`), and stale-`previous_anchor` plans do not retain `proof_source` past `base_anchor` |
| `CheckpointAttestation`, `AnchorCandidate`, `AnchorVote` | Always omitted inside `base_anchor`'s cut (adopted anchors/votes live in `anchor_archive_pages`) |
| `authority_archive_pages` (`kind = 48`) | **Exact bidirectional membership:** carries **exactly** the set of segments in the cut with `carries_authority = true` (including all parts of any multi-segment authority batch, each of which also has `carries_authority = true`) plus every segment named by a `MemberDormant.last_position` inside the archive — no missing required segments, no unreferenced ordinary segments, and never local cached attestations |

**Trust model & anchor inputs:** A cold reader starting at an admitted anchor cannot independently prove that omitted pre-base records met the omission condition; it relies on the unanimous required-signer votes certifying the anchor (the same trust basis as `compacted_versions` and `compacted_packs`). Signers evaluating an anchor candidate MUST read only the base anchor's retained contributions plus segments strictly past the base cut; extra locally retained historical originals never participate in voting or classification. Every surviving `Entries` version inside the base cut is accepted directly without backward ancestry re-derivation, using `head_bitmap_pages` for all un-superseded file heads, `retired_bitmap_pages` for retired versions, and `released_bitmap_pages` / `compacted_packs` for released and compacted packs. Every surviving version resolves all its manifest pages from `ManifestPages` (there is no missing-page exception). **More history never changes the verdict:** a reader that still holds originals from inside the base cut judges a checkpoint by the same projection as a reader that starts from it. It requires the exact original of a proof segment only strictly past the base cut and for a `ReclamationPlan` accepted at an anchor height `<= base_anchor` that has no `ReclamationCompleted` inside the base cut; a proof segment inside the base cut whose proof is used up needs no descriptor.

**Checkpoint manifest (`CFSCMAN\n`) and `CheckpointIndexSizeSummary`:** Uses the 144-byte signed epoch-encrypted header (80-byte signed prefix carrying `VaultId16` at `[12, 28)` with `sequence = publication_seq` and `h = 40`, `[80, 120)` 40-byte epoch header `u32be(1) ‖ key_epoch32 ‖ u32be(1)`, `[120, 144)` `nonce24`, `[144, len - 64)` `ciphertext ‖ tag16` under `index_key(key_epoch)` with AAD = `bytes[0, 120)`, and trailing `[len - 64, len)` `signature64`; max 32 MiB), decrypting to closed `CheckpointManifest`. Its `index_size_summary` commits to five exact quantities: (1) `catalogue_and_shard_length_bytes`: sum of physical byte lengths of distinct `k/` pages across the catalogue tree and contribution shards (kinds `1..=6`); (2) `archive_length_bytes`: sum of physical byte lengths of distinct `k/` pages (including `PageKind = 16` branches) in `authority_archive_pages` and `anchor_archive_pages`; (3) `original_record_body_length_bytes`: sum of `len(IndexRecord.body)` across retained contributions in kinds `1, 2, 4, 5`; (4) `original_record_count`: total count of retained contributions in kinds `1, 2, 4, 5`; (5) `unit_reference_count`: count of retained `Entries` (kind `1`) versions carrying inline `ContentBody.unit` (`1` each) plus `sum(len(ManifestLeaf.units))` across all distinct retained `ManifestLeaf` entries in `ManifestPages` (kind `6`). When choosing among multiple unanchored manifests, readers rank by the sum of sequence numbers of the complete `cut` (then manifest hash).

### 6.5 Stop notice (`CFSSTOP\n`) and sealing manifest (`M_seal`)

Stored at `u/b3-<hash>-<length:08x>`. Format-1 stop notices are permanently fixed at `format = 1`, `h = 40`, and `184` bytes (`000000b8`), using the 80-byte signed prefix (`VaultId16` at `[12, 28)`, `sequence = anchor_height >= 1`):

```text
[0, 80)     prefix80   magic="CFSSTOP\n", format=1, vault_id16, signer_id_type=1, signer32, sequence=anchor_height (>=1), sig_alg=1, h=40
[80, 84)    candidate_hash_alg  u32be(1) (0 is Corrupted; > 1 is Unsupported/skip in u/)
[84, 116)   candidate_hash32    AnchorCandidate identity at anchor_height
[116, 120)  required_format     u32be (>= 2; < 2 is Corrupted)
[120, 184)  signature64         Ed25519 signature over bytes[0, 120)
```

**Anchor-as-decision, `u/`-as-pointer:** A cross-format upgrade to Format `N >= 2` is authorized **exclusively** by an admitted Format-1 anchor `A_h` whose `AnchorCandidate.upgrade_to_format == N` (section 7.6). Live devices that admit `A_h` with `upgrade_to_format = N >= 2` stop publishing Format-1 segments and hold the upgrade guardrail from that admission on, by whichever path the anchor arrived (its own vote, synchronization, or a checkpoint installed on join), without waiting for any `u/` notice and without a further local write that an interruption could lose. The stop ends the writing of new records, not the delivery of the device's own vote: a device that admits `A_h` by its own vote still seals and uploads its log up to and including the segment that carries that vote, and commits nothing after it; otherwise the vote that completes the approval would reach no other device. The decision is read from the verified chain wherever it is needed; a device or reader never depends on a second record of it. An exporting reader (section 8) stops as soon as its verified chain holds an anchor with `upgrade_to_format = N >= 2`, with or without a notice. A device that joins a store, or closes a gap in its log, and meets a `c/` manifest whose base anchor its log cannot certify verifies that manifest's `authority_archive_pages` and `anchor_archive_pages` alone; when the archived chain extends its admitted chain and ends in an anchor with `upgrade_to_format = N >= 2`, it stops in the same way, with or without a notice. An archive that does not verify, or whose chain leaves out an anchor the device can adopt, decides nothing. A 184-byte Format-1 `CFSSTOP\n` notice in `u/` serves as a pointer for cold readers and late-waking devices that hold the archive but not the anchor's log; it takes effect **iff**:
1. `vault_id16 == store.vault_id`,
2. `anchor_height` is within the verified Format-1 anchor chain (giving admitted anchor `A_h`),
3. `candidate_hash32 == hash(A_h)`,
4. `A_h.upgrade_to_format == required_format` (with `required_format >= 2`), and
5. `signer32 ∈ required_signers(A_h)`.

**Forward compatibility and anti-poisoning in `u/`:** When listing `u/`, readers ignore non-canonical names, unknown hash prefixes or files failing `<hash>`/`<length>`, and **skip without error** any `CFSSTOP\n` whose prefix declares `format > 1`, `signer_id_type > 1`, `signature_algorithm > 1` or `candidate_hash_alg > 1` (allowing future post-quantum notices to coexist in `u/` alongside the permanent 184-byte Format-1 notice). A Format-1 `CFSSTOP\n` notice is **never** acted upon from mathematical Ed25519 signature validity alone: readers and synchronizing devices evaluate `u/` only **after** advancing and verifying the readable Format-1 anchor chain (and before publishing any new local segments). Any `u/` notice pointing to an ordinary anchor (`A_h.upgrade_to_format == 0`), carrying a mismatched `required_format`, signed by a non-`required_signers(A_h)` key, mismatching `candidate_hash32`, or referencing an `anchor_height` above the highest verified Format-1 anchor MUST be silently skipped — never aborting synchronization and never writing a local `FormatBlock`.

**Sealing Format-1 manifest (`M_seal`) and archive-only stop-notice verification path:** Because `A_h.checkpoint` (`M_h`) has `base_anchor = A_(h-1)`, `M_h.anchor_archive_pages` reaches only `A_(h-1)` (and is empty at `h = 1`). After `A_h` (with `upgrade_to_format = N >= 2`) is finalized, a `STORAGE_ROLE_FULL` member publishes a **sealing Format-1 manifest `M_seal`** (`CFSCMAN\n` with `base_anchor = hash(A_h)` and `cut = A_h.cut`), so `M_seal.anchor_archive_pages` contains the complete verified chain `A_1 .. A_h` together with all of `A_h`'s votes (even when `h = 1`). The cut is exactly `A_h.cut`: Format-1 segments past it, including the candidate carriers and votes that certified `A_h`, are not part of `M_seal`, so every Full member seals the same pages and the guardrail (section 10) names one manifest content. A Format-1 manifest with `base_anchor = hash(A_h)` and any other cut is not `M_seal` for the guardrail, although its archives still prove `A_h` to a reader. Format-1 readers implement a **dedicated archive-only stop-notice verification path** requiring **only**:
- `cipherfs-store.json` and `s/<StoreId>`,
- the Format-1 `CFSSTOP\n` notice in `u/`,
- covering Format-1 `r/` recovery object(s) opening every `key_epoch` required for the objects below plus genesis `epoch_0`,
- `M_seal` (`c/`),
- `M_seal.authority_archive_pages` (all `PageKind = 48` leaves and `PageKind = 16` branches), and
- `M_seal.anchor_archive_pages` (all `PageKind = 49` leaves and `PageKind = 16` branches).

This path requires **no** `i/` segments, **no** `p/` packs, and **no** `catalogue_root` data shards (`PageKind = 1, 2`), so an old store can reclaim all ordinary Format-1 data while remaining independently verifiable as upgraded (see the per-store upgrade guardrail in section 10).

Devices must preserve local writes outside `A_h.cut`, including writes accepted after voting and before publication stops. The pre-upgrade snapshot exports only the admitted cut.

### 6.6 Layered error classification (`Corrupted` / `Unsupported` / `Skip` / `Wait`)

| Layer / input | `Corrupted` | `Unsupported` | `Skip` | `Wait` |
| --- | --- | --- | --- | --- |
| `cipherfs-store.json` & `s/` | Missing descriptor on non-empty store, `> 65,536` B, duplicate JSON keys, non-integer or `0` `version`, invalid `vault_id`, `0` or `>= 2` `s/` markers | `version > 1`, unknown `name_encoding`, `sequence_shard_chars ∉ 12..=15`, `hash_shard_chars ∉ 0..=2` | Unknown extra JSON members, `cipherfs-volume.json` | — |
| Store object names & transfer | Referenced/fetched object fails `<hash>` or `<length>` | — | Listing ignores `> 256` B, non-lowercase, unknown prefix, unknown hash prefix, `tmp/`, non-`.open-` dotfiles, description files | Incomplete or not-yet-visible store object ("not arrived") |
| Signed headers (`CFSSEGM\n`, `CFSCMAN\n`, `CFSRCVR\n`) & `CFSPAGE\n` / `CFSSCTR\n` | `version == 0`, `format == 0`, any algorithm ID `== 0`, bad `header_len`/framing, failed Ed25519/AEAD, torn entry | `format > 1`, `version > 1`, `signer_id_type > 1`, `signature_algorithm > 1`, `hash_alg > 1`, `aead_alg > 1`, `public_key_alg > 2` (`1 = Ed25519`, `2 = X-Wing` are active), unregistered `PageKind` | Unverified or unknown-algorithm `i/` sibling never occupies `(device, seq)` or shadows a valid container | — |
| `AnchorCandidate` field 1 (`format`) peek | `format == 0`, or (when `format == 1`) `> 3 MiB` / closed-profile violation / explicit `upgrade_to_format ∈ {0, 1}` | `format > 1` (peeked before 3 MiB or closed-message validation) | — | — |
| Closed protobuf messages & closed enums | Unknown field, non-canonical wire profile, invalid closed enum | Never overrides an outer `Unsupported` version/algorithm check | — | — |
| Open enums (`PackUnitGroup.scheme`, `RetirementBody.reason`) | `0`, negative, or `> 2^31 - 1` | `PackUnitGroup.scheme >= 3` only when **every** candidate unit copy fails and at least one eligible copy used an unknown scheme | Unopened `scheme >= 3` copy when another readable copy exists; `reason >= 3` preserved verbatim and displayed as unknown | — |
| `u/` `CFSSTOP\n` | Valid Format-1 framing with `required_format < 2` or `candidate_hash_alg == 0` (rejected without poisoning) | Verified authorized upgrade notice (`A_h.upgrade_to_format == required_format >= 2`, `candidate_hash32 == hash(A_h)`, `signer ∈ required_signers(A_h)`) | Non-canonical name, `format/alg > 1`, ordinary anchor (`upgrade_to_format == 0`), mismatched `required_format` or `candidate_hash32`, non-voter signer, or height above verified Format-1 chain | — |
| Live sync & voting | — | — | — | Unanchored remote segment with `sealed_epoch_ms` or `committed_epoch_ms > local_now_ms + 300_000`; candidate cut/time `> local_now_ms + 300_000`; missing plan pages or classification inputs (defer voting, never vote `REJECTED`) |

---

## 7. Records and consensus rules

Only the 26 tags below are assigned in `IndexRecordBody`; any unassigned tag rejects the segment.

| Tag | Message | Authority chain (`16..=79`) | Checkpoint representation |
| ---: | --- | :---: | --- |
| `1` | `VersionBody` (bytes) | No (Ordinary) | Kind 1 (`Entries`, 44 B key) |
| `2` | `PackLocator` | No (Ordinary) | Kind 2 (`Locators`, 44 B key) |
| `3, 4` | `ManifestLeaf`, `ManifestRoot` | No (Ordinary) | Kind 6 (`ManifestPages`, 32 B digest key) |
| `16` | `Genesis` | **Yes** | `authority_archive_pages` |
| `17` | `MemberRecord` | **Yes** | `authority_archive_pages` |
| `18` | `MemberUpdate` | **Yes** | `authority_archive_pages` |
| `19` | `MemberDormant` | **Yes** | `authority_archive_pages` |
| `20` | `MemberActive` | **Yes** | `authority_archive_pages` |
| `32` | `EpochKeys` | **Yes** | `authority_archive_pages` |
| `33` | `EpochWrap` | **Yes** | `authority_archive_pages` |
| `34` | `Revocation` | **Yes** | `authority_archive_pages` |
| `48` | `RecoveryRatification` | **Yes** | `authority_archive_pages` |
| `49` | `RecoveryClaim` | **Yes** | `authority_archive_pages` |
| `50` | `RecoveryObjection` | **Yes** | `authority_archive_pages` |
| `51` | `RecoveryClaimActivation` | **Yes** | `authority_archive_pages` |
| `64` | `VaultPolicy` | **Yes** | `authority_archive_pages` |
| `65` | `RetentionPolicy` | **Yes** | `authority_archive_pages` |
| `80, 81` | `RetirementBody` (bytes), `RetirementCancellation` | No (Ordinary) | Kind 5 (`Retirements`, 44 B key) |
| `96` | `SyncPosition` | No (Ordinary) | Kind 4 (`Positions`, 44 B key) |
| `112..116` | `CheckpointAttestation`, `AnchorCandidate`, `AnchorVote`, `ReclamationPlan`, `ReclamationCompleted` | No (**Proof**, `112..=127`) | Kind 3 (`proof_source` above base) / `anchor_archive_pages` |

### 7.1 Versions, attributes, symlinks and shown-version selection

- **Paths and keys:** `PATH` keys are 16 random bytes; `path` is nonempty UTF-8 (`<= 12,288` B), `/`-separated, no NUL, no empty/`.`/`..` component, each component `<= 765` B. `PATH` identity is exact raw UTF-8 byte equality: Unicode normalization aliases (NFC vs. NFD), case-insensitivity collisions, and file-vs-directory prefix collisions (`a` vs. `a/b`) are export/mount-layer concerns only and MUST NOT alter `FileId`, silently drop entries, or overwrite an existing exported target (section 8). `OBJECT` keys are `1..=1,024` bytes, `path` is empty, and `directory` / `directory_tombstone` are forbidden.
- **Lineage, compacted parents & head replacement:** A version lists at most 16,384 unique non-self `parents`. Because every entry in `compacted_versions` (`PageKind = 33`) preserves exact `(VersionId32, FileId16, entry_class)` (`1 = PATH file`, `2 = PATH directory`, `3 = OBJECT file`), lineage validation is **100% identical** whether a parent is live in `Entries` or compacted in `compacted_versions`: every parent must exist (live or compacted) with the exact same `(namespace_kind, entry_kind)` as the child; updates and tombstones require at least one `own_parent` with `parent.file_id == child.file_id` (so a cross-file `PATH` merge may also cite foreign-`FileId` parents of the same `(PATH, entry_kind)` only alongside at least one `own_parent`); for `OBJECT`, all parents must share `child.file_id`. **Head replacement:** applying a valid version `V` removes **only** the `VersionId`s explicitly signed in `V.parents` from a file's head set — readers MUST NEVER rebase or substitute a compacted parent with the currently shown version (`shown`). For example, if a file has heads `{a, b}` descended from a compacted parent `p`, a valid late-arriving branch `c` citing only `p` joins the head set as `{a, b, c}`.
- **Content manifests:** `ContentBody.content` uses `empty` (0 units), `unit` (1 unit), or `content_root` (`>= 2` units: digest of 1 `ManifestLeaf` holding `2..=4,096` units, or `ManifestRoot` of `2..=65,536` leaf digests with every nonfinal leaf holding `4,096` units and the final leaf holding `1..=4,096` units). Leaf digest = `derive_key("cipherfs manifest leaf v1", canonical_bytes)`; root digest = `derive_key("cipherfs manifest root v1", canonical_bytes)`. Plaintext sum must not overflow `u64`. Manifest page resolution follows the causal past, base anchor retained pages, or same-author forward re-send rule.
- **Attributes, `content_type` & `mtime_epoch_ns`:** `mtime_epoch_ns` is a signed 64-bit nanosecond timestamp (writers clamp out-of-range host timestamps to `[i64::MIN, i64::MAX]`). `content_type` defaults to `application/octet-stream`; explicit values are lowercase `type/subtype` (`<= 255` B, exactly one `/`, no parameters) where both `type` and `subtype` start with ASCII `[a-z0-9]` and continue with `[a-z0-9!#$&-^_.+]`. Attributes are sorted by unique UTF-8 keys (`1..=255` B containing at least one `.`); readers accept up to `65,536` key+value bytes (writer default `4,096` B). Reserved `cipherfs` keys: `cipherfs.image.width`, `cipherfs.image.height`, `cipherfs.preview` (`<offset>,<length>,<content-type>`). Format-1 writer inheritance when authoring a new successor version follows section 2.1.
- **Symbolic links (`ContentBody.is_symlink = 6`):** Represented as a file version (`VersionBody.content`) with `ContentBody.is_symlink = true`. Index replay enforces structurally: `namespace_kind == PATH`, `content_type` omitted, and `content` is a single inline `UnitRef` (`1..=12,288` B; `empty` and `content_root` are forbidden). At export/mount time, after decrypting the single unit, readers validate that the target is valid UTF-8 with no NUL byte (`1..=12,288` B) and enforce traversal-safe handling (section 8).
- **Shown-version selection (`select_current`):** Duplicate occurrences of one `VersionId` take the canonical minimum `(committed_epoch_ms, device_id, seq, ordinal)` source (in `head_bitmap_pages`, only that canonical minimum source row gets bit `1`; in `retired_bitmap_pages`, every source row whose `VersionId ∈ Compacted(A)` gets bit `1`). Among heads of one `FileId` (or shown live entries at one path), apply these steps in order: (1) **pool by index expiration** — if at least one candidate is not index-expired, discard every index-expired candidate, whatever its causal position; if every candidate is index-expired, keep them all; (2) within that pool keep only causally maximal candidates — discard candidate `x` iff the pool holds another candidate `y` with `x ≺ y` (same author with higher `(seq, ordinal)`, or a later segment whose complete past covers `x`'s `(author, seq)`); (3) live (`content`/`directory`) beats tombstone; (4) higher `committed_epoch_ms`; (5) lexicographically greater `VersionId`. **Deterministic index-only expiration** is judged per content unit: a candidate is index-expired iff it has content and at least one of its units has a non-empty pack location set whose every location lies in a pack marked in `released_bitmap_pages`. A location in a pack listed in the admitted anchor's `compacted_packs` is no location for this rule: checkpoints omit those locators (section 6.4), so a reader that still holds one judges as a reader that starts from the checkpoint does. A unit with no location at all does not expire its version, a unit with one unreleased location is not expired however many released ones it has, and a tombstone or directory is never index-expired. Local and store physical files are never consulted. The rule only chooses what is shown: an index-expired head stays in the head set and in `head_bitmap_pages`, so an earlier readable version can be shown while a causally later expired one remains a conflict head. Physical read availability at open time is evaluated separately under section 5.4 (attempting physically present packs regardless of release status and reporting `ContentExpired` only when all candidate packs are released AND `NotFound`).
- **Merged presentation of one `FileId`:** The selection above chooses among whole versions. A file whose heads changed different things shows both changes, so its path and its content may come from different heads. Steps in parentheses are those of the selection above:
  1. Let `w` be the version that steps (1)–(5) select among the file's heads, and `M` every live (`content`/`directory`) candidate left after step (1), causally maximal or not. If `w` is a tombstone or `M` has fewer than two members, the file shows `w` at `w.path`.
  2. The *ancestor set* of a version is the version itself and every version reachable from it along signed `parents` through versions of the same `FileId`. The walk neither enters nor passes a parent of another `FileId`, nor a version listed in the admitted anchor's `compacted_versions`, whether or not the reader still holds it; without an admitted anchor nothing is compacted. Let `C` be the intersection of the ancestor sets of the members of `M`. If `C` is empty, the file shows `w` at `w.path`.
  3. The *base* `B` is, among the members of `C` that are not a signed parent of another member of `C`, the one with the greatest `(committed_epoch_ms, VersionId)`, using the canonical minimum source time as step (4) does. When a version between two members of `C` is compacted, nothing orders those two any more, so with a skewed clock the older one can become `B`; every reader still chooses the same one.
  4. The *content version* is the one that steps (2)–(5) select among the members of `M` whose content differs from `B`'s, or `w` if none differs. The *path* is the `path` of the version that steps (2)–(5) select among the members of `M` whose `path` differs from `B`'s byte for byte, or the content version's `path` if none differs.
  5. The file shows the content version at that path. The selection among files at one path groups files by this path and takes each file's content version as its candidate, with that version's canonical source position, `committed_epoch_ms`, `VersionId` and index expiration. A file moved a moment ago with older content therefore competes at its new path with the older time.

  Tombstones and candidates discarded in step (1) take no part in the merge. The rule is the same for files, explicit directories and `OBJECT` entries; an `OBJECT` always has the empty path, so only its content merges. Merging changes only what is shown: every head stays in the head set and in `head_bitmap_pages`, and no retirement, compaction or reclamation verdict reads the merged result.
- **Content comparison:** Two versions have the same content iff they carry the same `VersionBody` branch and these values are equal, an absent field counting as its Format-1 default. For `content`: `mtime_epoch_ns`, `executable`, `subtree_id` (absent: the root), `content_type` (absent: `application/octet-stream`), `is_symlink` (absent: `false`), the ordered `(key, value)` list of `attributes`, and the content reference (`empty`, `unit` with its `unit_id` and `plaintext_length_bytes`, or `content_root`). For `directory`: the ordered `(key, value)` list of `attributes`. This list is closed: a later revision that assigns a field number in `ContentBody`, `DirectoryBody`, `Attribute` or `UnitRef` does not extend it, so programs of every age give the same answer for the same bytes. Comparing `content_root` needs no manifest page.
- **Conflict-ancestor protection:** An unresolved multi-head conflict (`>= 2` live non-tombstone heads of the same `FileId` at an anchor cut) protects all of its uncompacted same-`FileId` ancestors from retirement at that anchor (section 7.5), so three-way merged presentation stays stable until the conflict is resolved. Once the conflict resolves to a single head, earlier ancestors become eligible for retirement normally.

### 7.2 Single-record pack publication (`PackLocator`)

A `PackLocator` is the sole, complete, immutable publication of one pack `(author, slot, hash, length_bytes)` by its owner (`author`). `slot` is nonzero and `(author, slot)` MUST be unique across **`live Locators ∪ compacted_packs`** (the first 40 bytes of `PackId80` are `owner32 ‖ u64be(slot)`). `length_bytes` is `1..=33,554,432`. The record body is at most `3,145,728` bytes (3 MiB), holds `1..=32,768` units across `>= 1` nonempty `PackUnitGroup`s, each `unit_id` appears at most once in the pack, and the `(offset_bytes, ciphertext_length_bytes)` ranges partition `[0, length_bytes)` exactly without gaps or overlap. Cancelling an unpublished local staging slot never emits a shared record.

### 7.3 Membership, epochs, revocation, dormancy and recovery claims

- **Lifetime author bound:** At most `98,304` admitted devices over a vault's lifetime (counted in canonical authority order: topological order breaking ties by `(committed_epoch_ms, device_id, seq, ordinal)`). Admissions inside an admitted anchor's cut are never displaced. Writer rule: refuse new admissions at `16,384` unrevoked members.
- **Genesis (`16`):** Unique `seq = 1`, `Genesis {}` at ordinal 0, one self-`MemberRecord` for the author whose `enrollment_key_epoch` equals the header `key_epoch` (`epoch_0`) and whose `sealed_epoch_key_bundle` seals the 1-entry `EpochKeyBundle` carrying `K_0` (inner `AeadCiphertext.ciphertext` length `90` bytes).
- **Admission (`17`), ratification (`48`) & management authority lineage:** Admin admits another device (`added_by_device_id == author`, `recovery_proof` absent); recovery self-admission in `seq = 1` sets `added_by_device_id == device_id == author` with `recovery_proof` signed by the current recovery verification key over `"cipherfs recovery enrollment v1" ‖ 0x00 ‖ RecoveryEnrollmentBody` matching all admission fields. Per section 2.1, comparing `MemberRecord.readable_content_schemes` against `RecoveryEnrollmentBody.readable_content_schemes` compares `(field_present, schemes_list)` (including unassigned scheme IDs `>= 3`) while ignoring any unknown fields on `ContentSchemeSet`. Both `MemberRecord` and `MemberUpdate` carry optional `readable_content_schemes` (strictly ascending `1..=2^31-1` including `1` and `2`; absent at admission defaults to `{1, 2}`, absent in update means unchanged). An admin-admitted member inherits its sponsor's lineage immediately; a recovery self-admitted member starts **provisional** (ordinary writes allowed if `access_role != READ_ONLY`, no management authority) until either an independent Admin with management authority authors `RecoveryRatification { introduction }` (referencing the exact `seq = 1` segment, causally after it, under a segment header `key_epoch` whose recovery verification key verifies `recovery_proof`, and whose own authority lineage does not pass through the target device or any of its descendants: `independent_of`) or the member activates a `RecoveryClaimActivation` (`51`). A device holds **management authority** at an event iff it has `ACCESS_ROLE_ADMIN` and an unbroken authorized causal lineage back to genesis (via admin sponsors, valid `RecoveryRatification`, or effective `RecoveryClaimActivation`) with every carrier segment signed under an authorized epoch opened in its causal past. An unratified, unactivated recovery self-admission becomes stale and is voided if an independent recovery rotation establishes a different recovery verification key.
- **Unified cut-projected `MembershipView` & permission boundaries:** At any cut `C`, a member's `storage_role` (`STORAGE_ROLE_FULL` checkpoint publish permission), `max_format`, and `readable_content_schemes` are all evaluated from the single cut-projected `MembershipView` after applying all effective `MemberUpdate` (`18`) records within `C` (updates outside `C` never apply retroactively). The three permission classes are distinct:
  1. **Read** a segment or content unit: requires only holding its `key_epoch` key (via `EpochKeys`/`EpochWrap` or `CFSRCVR\n`).
  2. **Write** content and sign anchors: requires an admitted, unrevoked, non-dormant (`active(C)`) member with `access_role ∈ {READ_WRITE, ADMIN}` (`ACCESS_ROLE_READ_ONLY` cannot author content writes or vote on anchors, though it IS included in `active(C)` for `max_format` and `readable_content_schemes` intersections; provisional recovery members may write ordinary data/positions if `access_role != READ_ONLY`, but lack management authority).
  3. **Publish** checkpoints (`CFSCMAN\n`): requires an authorized member whose cut-projected `storage_role == STORAGE_ROLE_FULL` at the manifest cut.
- **Epochs (`32`, `33`) and revocation (`34`):** A segment may open **at most one** `EpochKeys`. `EpochKeys` is authorized for Admins with management authority (and for established `ReadWrite` members with unbroken authority lineage when the segment carries no `Revocation` and does not change recovery keys). If `(recovery_public_key, recovery_verification_public_key)` differs from all parents (including initial recovery setup), both keys must be present, the author must hold management authority, and `recovery_rotation` must verify under the new `recovery_verification_public_key` over:
  `"cipherfs recovery rotation v1" ‖ 0x00 ‖ VaultId16 ‖ u32be(1) ‖ genesis_device_id32 ‖ u32be(1) ‖ genesis_hash32 ‖ u32be(2) ‖ recovery_pk1216 ‖ u32be(1) ‖ recovery_verify_pk32 ‖ u32be(1) ‖ key_epoch32` (where the `u32be(1)` preceding `genesis_device_id32` is `signer_id_type = 1`).
  An invalid rotation signature leaves the rotation (and the opening, if its recovery keys differ from all parents) ineffective.
  `Revocation { device_id }` requires management authority, `device_id != author`, and an effective `EpochKeys` in the same segment. Its cutoff `accepted_through_sequence` is `device_id`'s sequence in the segment's complete past (`0` if absent). The revocation is effective only if it preserves the revoker's own admission lineage (`target != genesis_device_id || through >= 1`, and walking the revoker's sponsor / ratification / enrollment-epoch lineage never crosses any segment authored by `target` at `seq > through`) and does not retroactively cut off an earlier-ordered winning revocation authored by `target` at `seq > through`; multiple effective revocations of the same device take the minimum cutoff. Every epoch's derived exclusion set is:
  `excluded(E) = union(excluded(p) for p in E.parents) ∪ {d | effective Revocation(d) in the same segment}`.
  Readers reject an `EpochKeys` or `EpochWrap` whose `wraps` include any device in `excluded(E)` or duplicate/unsorted `device_id`s. `EpochWrap { key_epoch, wraps }` requires management authority and an already-opened `key_epoch` in the causal past.
- **Authority fixed-point closure:** Authority evaluation iterates revocations, admissions, ratifications, claim activations and stale-recovery expiration to a fixed point. If concurrent mutual revocations/admissions cycle without reaching a fixed point, readers evaluate non-genesis admissions incrementally in canonical authority order (topological order breaking ties by `(committed_epoch_ms, device_id, seq, ordinal)`); whenever adding an admission induces a cycle, void the latest admitted member participating in the cycle (or the newly added member) and repeat until the closure converges uniquely.
- **Dormancy (`19`) and return (`20`):** `MemberDormant` names `last_position` (the member is `last_position.device_id`), `last_position_epoch_ms`, `observed_epoch_ms` and `offline_member_max_ms` (matching causal `VaultPolicy`). Self-dormancy names the carrier's immediate predecessor without a time check; third-party dormancy requires management authority and either `observed_epoch_ms >= last_position_epoch_ms + offline_member_max_ms` (overflow rejects) or store evidence of a dependent segment above a prior closure. `MemberActive {}` appears at ordinal 0 of a returning member's segment linked to its closed position; its admitted anchor is the segment's `base_anchor`.
- **Recovery claims (`48..=51`):** `RecoveryClaim {}` (49), `RecoveryObjection` (50) and `RecoveryClaimActivation` (51) **must not appear in a multi-segment batch** (both readers reject the segment). A segment may carry **at most one** `RecoveryClaim {}` (more than one is ignored). A claim by an unratified recovery-admitted member is ignored if that member already has an unobjected prior claim in its causal past or if `committed_epoch_ms + recovery_notice_ms` overflows `u64`. Electorate consists of members with established write/rotation authority admitted causally before the claim. An activation by the claimant causally after the claim at `committed_epoch_ms >= deadline` takes effect (earliest `(seq, ordinal)` wins) **unless** any eligible member authored a `RecoveryObjection` referencing the claim segment causally after the claim and **not causally preceded by any valid activation of that claim** (`!activation.precedes(objection)`). A concurrent objection delivered later still invalidates the activation and its management descendants; an objection authored after observing a valid activation has no effect.

### 7.4 Policies (`64`, `65`)

Both `VaultPolicy` (64) and `RetentionPolicy` (65) require management authority, advance the sparse authority chain (`carries_authority = true`), and use the **exact same winner rule**: causally latest wins; among concurrent policies, largest `committed_epoch_ms`, then largest BLAKE3 of the original record body. Writers publishing a successor policy inherit unknown fields from the current winning policy verbatim (section 2.1). All durations are bounded by `100 * 365` days; `VaultPolicy.recovery_notice_ms` and `offline_member_max_ms` are at least 1 day (defaults: rotation 0, recovery notice 7 days, offline max 90 days; `RetentionPolicy` defaults: version max age 365 days, trash max age 365 days, min versions 1, grace 30 days, local margin 1 day, store GC delay 7 days). `VaultPolicy` reader bounds: `<= 1,024` non-comment, non-ASCII-whitespace-only (`' \t\r\n'`) patterns (`1..=4,096` B, no CR/LF/NUL), `<= 64` single-component rule-file names (writer defaults: `<= 256` patterns `<= 1,024` B, `<= 8` rule-file names). `MemberRecord` `name` and `owner_label` reader bound is `<= 1,024` B (writer default `256` B).

### 7.5 Single-shot retirement (`80`, `81`)

- `RetirementBody` requires `device_id == segment author`, `pending_since_epoch_ms == IndexRecord.committed_epoch_ms`, and `reason` (`uint32`) in `1..=2^31 - 1` (open positive 31-bit enum: `1 = EXPLICIT`, `2 = POLICY`; `0`, negative, or `> 2^31 - 1` rejects the record/segment as `Corrupted`; unknown positive values are preserved verbatim and displayed as unknown without affecting retirement decisions). Duplicate `targets` are deduplicated as a set.
- **Stateless single-shot judgment formula:** Let `g` be the height of the first admitted anchor whose cut covers the proposal's `(author, seq)`, and let `D = finalized(g).saturating_add(grace_ms)` (using the `RetentionPolicy` in the proposal's causal past). The proposal is evaluated at anchor height `h` **iff**:
  ```text
  h > g  ∧  finalized(h) >= D  ∧  (h - 1 == g  ∨  finalized(h - 1) < D)
  ```
  (Even zero grace requires a successor anchor `h > g`.) At that sole decision anchor `h`, if no `RetirementCancellation` causally follows the proposal inside `A_h`'s cut, every target that is an active version in `A_h`'s cut, **not** a head of its file in that cut, and **not** an uncompacted same-`FileId` ancestor of an unresolved multi-head conflict (`>= 2` live non-tombstone heads of that `FileId` in `A_h`'s cut) is marked in `retired_bitmap_pages`. Any target that was a head, conflict-protected ancestor, invalid, or cancelled at `h` is **never reconsidered** by later anchors `h' > h`.
- **Scope after pruning:** Single-shot evaluation scopes over pending proposals retained from `base_anchor` plus proposals strictly past `base_anchor`'s cut. A settled proposal is pruned once a `base_anchor` at or after its decision anchor is applied (section 6.4).
- **Resubmission:** A proposal is the earliest submission of its `RetirementBody` together with every later submission of the identical body inside the cut of its decision anchor `A_h`; those later submissions are never judged. The identical body submitted past `A_h`'s cut is a new proposal: it starts a fresh full grace period from the first anchor covering the new position and honors only cancellations causally after that new position. This holds whatever the outcome at `h` and whether or not a device still holds the earlier submission, so a device that holds the whole log and one that joined after the pruning judge alike.

### 7.6 Synchronization positions (`96`), finality (`112..=114`) and reclamation (`115`, `116`)

- **`SyncPosition` (`96`):** `content` and each `StorePosition.positions` encode `PositionList { rest_at_base, entries }` (strictly ascending `device_id`).
  - **Deterministic reader expansion:** When `rest_at_base = true`, every unlisted author defaults directly to `cut[author].seq` of the carrier segment's `SegmentContext.base_anchor` (or `0` if absent from that cut; when `base_anchor == genesis_hash`, the genesis author defaults to `1` and all other authors default to `0`). When `rest_at_base = false`, every unlisted author defaults to `0`.
  - **Writer anti-ping-pong folding (policy, not enforced by readers):** For held content up to sequence `s` of author `a` relative to `base_cut[a]` of the `SegmentContext.base_anchor` selected when sealing the segment: if `s < base_cut[a]`, fold to the last known version-bearing segment sequence in `[1, s]` (or `0` if none); if `s >= base_cut[a]`, fold to the last version-bearing segment sequence in `(base_cut[a], s]`, or to `base_cut[a]` if `(base_cut[a], s]` contains no version-bearing segment. Writers encode relative to the sealing `base_anchor`, pick the shorter of `rest_at_base = true` / `false`, and may under-report if needed to fit the admission limit.
- **`CheckpointAttestation` (`112`):** Streamlined open message `{ Digest manifest_hash = 1; }` (`38` bytes canonical), validated in two layers:
  1. **Segment-level decoding:** validates only that `manifest_hash` is a valid 32-byte BLAKE3 `Digest` (`algorithm = 1`, `32` bytes), without consulting any external anchor or manifest.
  2. **Attestation acceptance (when paired with a target `CFSCMAN\n`):** requires `blake3(manifest_wire) == attestation.manifest_hash`, the carrier segment's author is an authorized member at the carrier position, `manifest.cut` contains that author with `cut[author].seq < carrier.seq`, and every other author's `SegmentRef` in `manifest.cut` is covered by the carrier segment's complete causal past.
- **`genesis_hash` baseline table:** `genesis_hash` denotes three distinct baselines depending on context:

  | Context | Baseline represented by `genesis_hash` |
  | --- | --- |
  | Segment / height-1 `AnchorCandidate` delta decoding (`author_list`, `authority_tips`) & checkpoint pruning | Empty cut, empty tips (height-1 `AnchorCandidate` lists the full cut and full `authority_tips` explicitly; genesis segment remains retained) |
  | Predecessor coverage & initial voter set (`height = 1`) | Pinned `(genesis_device_id, seq = 1, genesis_hash)`; `previous_signers = {genesis_device_id}`, `active(prev) = {genesis_device_id}` |
  | `SyncPosition` with `rest_at_base = true` | `genesis_device_id -> 1`, all other authors `-> 0` (the genesis segment itself omits `base_anchor` and has empty baseline) |

- **`AnchorCandidate` (`113`, `<= 3 MiB`):** Format-`N` candidates appear only in Format-`N` segments; before enforcing the 3 MiB Format-1 size cap or closed-message validation, readers MUST peek field 1 (`format`) and report `Unsupported` if `format > 1` (`0` is `Corrupted`). Valid Format-1 fields: `format = 1`, `previous_anchor` (`genesis_hash` at `height = 1`, and MUST NOT reference a predecessor anchor whose `upgrade_to_format >= 2`), `height` (`previous_height + 1`), `checkpoint` (`CFSCMAN\n` published by an authorized member whose cut-projected `storage_role == STORAGE_ROLE_FULL` at the cut, with `base_anchor == previous_anchor` and `cut` equal to the candidate's restored cut), `author_list`, `authority_tips` (delta strictly past `previous_anchor`'s tips, or full tips at `height = 1` per the baseline table above), `configuration_digest = derive_key("cipherfs anchor configuration v1", VaultId16 ‖ u32be(signer_count) ‖ ordered_device_ids)` (`ordered_device_ids`: unprefixed 32 B each), `finalized_epoch_ms` (`>= max(previous_finalized_epoch_ms, max_cut_committed_epoch_ms)`, where at `height = 1`, `previous_finalized_epoch_ms` is the `committed_epoch_ms` of ordinal `0` (`Genesis {}`) in the genesis segment — matching initial epoch `K_0` opening time; dormancy observations still use the observed segment's `sealed_epoch_ms`), inline `repeated CompactedGeneration compacted_versions = 10`, `head_bitmap_pages = 11`, `retired_bitmap_pages = 12`, `released_bitmap_pages = 13`, `repeated CompactedGeneration compacted_packs = 14` (omitted when empty), up to `512` selected `plans = 15`, and `upgrade_to_format = 16` (`uint32`, non-optional: omitted (`0`) for normal anchors -> `0` wire bytes; explicit `0` or `1` on the wire -> `Corrupted`; `N >= 2` -> unanimous upgrade approval to Format `N`, requiring active recovery authority in the cut, EVERY `d ∈ active(C)` at the cut — admitted, not revoked, not dormant, **including `ACCESS_ROLE_READ_ONLY`** — to have cut-projected `max_format >= N`, and no predecessor anchor already upgraded). An anchor with `upgrade_to_format >= 2` is **terminal** for Format 1: no Format-1 `AnchorCandidate` may build on `previous_anchor` with `upgrade_to_format >= 2`, and live devices reaching an admitted `A_h` with `upgrade_to_format = N >= 2` stop Format-1 publication from the admitted chain itself and activate the upgrade guardrail without waiting for `u/` (section 6.5, 10).
  - **Live voter clock guard (`SIGNING_CLOCK_TOLERANCE_MS = 300_000` ms):** A live voting node MUST refuse to sign (`Wait` / defer voting) any `AnchorCandidate` whose `finalized_epoch_ms` or whose cut contains any segment `sealed_epoch_ms` or record `committed_epoch_ms` exceeding `local_now_ms + 300_000`. Already-admitted anchors are accepted regardless of local wall clock, and offline cold readers (`recover.py` / `recover_stream.py`) are wall-clock-free.
  - **Signer sets:** At any cut `C`, a member is `active(C)` iff admitted, not revoked, and not dormant at `C`, and `writer(C)` iff `access_role ∈ {READ_WRITE, ADMIN}`. The successor configuration committed in `configuration_digest` is `next_signers = sorted { d | active(C) ∧ writer(C) }` (nonempty). The required voter set certifying the anchor is `required_signers = sorted( (previous_signers ∩ active(C)) ∪ (next_signers \ active(prev)) )` (at `height = 1`, `previous_signers = {genesis_device_id}` and `active(prev) = {genesis_device_id}`). At least one carrier of the candidate must be authored by a member in `required_signers` holding established write/rotation authority.
  - **`compacted_versions` (`repeated CompactedGeneration` + `PageKind = 33`):** Equals the exact cumulative set of retired versions with their file and class metadata: `Compacted(A) = Compacted(A_prev) ∪ { (VersionId(e), FileId(e), entry_class(e)) | e ∈ Entries(A) ∧ retired_bitmap_A[e] == 1 }` (unretired versions never enter `compacted_versions`). Stored as an ordered `repeated CompactedGeneration { uint64 end_height = 1; PageList pages = 2; }` of Fenwick binary-carry generations (at most `64` entries), where each generation's `pages` holds `PageKind = 33` data leaves (`u32be(1) ‖ u32be(count: 1..=21399) ‖ count × (VersionId32 ‖ FileId16 ‖ u8(entry_class))`, `49` B/entry, `entry_class ∈ {1 = PATH file, 2 = PATH directory, 3 = OBJECT file}`, strictly ascending unique `VersionId32` across the generation with every nonfinal leaf full at `21,399` entries = `1,048,559` B `<= 1,048,576` B). Across generations, `last_end < end <= height`, `height - end < (end & -end)` (where `end & -end = 2^{ctz(end)}`), and `VersionId`s are pairwise disjoint. When `height` advances, every prefix generation with `prev_end <= (height & (height - 1))` is carried forward verbatim (reusing its `PageList` and original `key_epoch` with zero re-sealing), while trailing generations violating `height - prev_end < (prev_end & -prev_end)` merge with any newly retired entries into one generation at `end_height = height` under the manifest's `key_epoch`.
  - **`head_bitmap_pages` (`PageKind = 34`) & `retired_bitmap_pages` (`PageKind = 35`):** In `head_bitmap_pages`, bit `i` over `Entries` in catalogue order is `1` iff entry `i` is an un-superseded head of its `FileId` in the anchor's cut — **all** un-superseded conflict heads of every active `FileId` are marked `1` (not only one shown winner per file); if a `VersionId` occurs at multiple source positions, **only** the canonical minimum `(committed_epoch_ms, device_id, seq, ordinal)` source row gets bit `1`. In `retired_bitmap_pages`, **every** entry row whose `VersionId ∈ Compacted(A)` gets bit `1` (including duplicate source rows).
  - **`released_bitmap_pages` (`PageKind = 36`):** Bit `i` over `Locators` in catalogue order is `1` iff that locator's `PackId80` appears in `dead_packs` or `repacked_packs` (`source_pack80`) of any `ReclamationPlan` accepted by an admitted anchor up to and including this `AnchorCandidate`'s accepted `plans`.
  - **`compacted_packs` (`repeated CompactedGeneration` + `PageKind = 37`):** Pure signed-content entry condition: a pack `P` in `Locators(A)` enters `CompactedPacks(A)` iff `P` is marked `1` in `A.released_bitmap_pages` **and** zero unretired live `Entries` at `A` (including their `ManifestPages`) reference any `unit_id` of `P`. Thus `CompactedPacks(A) = CompactedPacks(A_prev) ∪ { PackId80(P) | P ∈ Locators(A) ∧ released_bitmap_A[P] == 1 ∧ live_units_at(A, P) == ∅ }`. Stored with the exact same `repeated CompactedGeneration` structure and Fenwick binary-carry reuse/merge rule (`<= 64` generations, `last_end < end <= height`, `height - end < (end & -end)`, pairwise disjoint across generations), with `PageKind = 37` (`CompactedPackData`) leaves (`u32be(count: 1..=13107) ‖ count × PackId80`, strictly ascending by `PackId80` across the generation, nonfinal leaves full at `13,107` entries = `1,048,564` B `<= 1 MiB`). Checkpoints with `base_anchor` omit `PackLocator` records (and unreferenced segment descriptors) for packs in `base_anchor.compacted_packs` (section 6.4); `(author, slot)` uniqueness is enforced across `live Locators ∪ compacted_packs` (the first 40 bytes of `PackId80` are `owner32 ‖ u64be(slot)`).
  - **Anchor chain fork-selection rule:** Compare verified anchor paths at their **first divergence height** (starting from height `1`):
    1. If no operator branch selection is provided, check sibling revocations across diverging branches; if an unrevoked/revocation conflict requires operator intervention, report a revocation fork for manual selection.
    2. **Cross-vote disqualification:** Discard any diverging branch `B` if any member of `B`'s `required_signers` at the divergence height also signed a descendant anchor (or successor vote) on a different sibling branch `B' != B`. If no valid branch remains (or an operator-selected branch is disqualified), reject.
    3. **Branch selection:** If an operator selected a valid branch containing a target anchor, follow that branch; otherwise select the surviving branch maximizing `(sum_of_cut_sequences, candidate_id)` at the divergence height, where `sum_of_cut_sequences` is the exact sum of `seq` across the branch's complete restored cut computed in wide/arbitrary-precision integer arithmetic (never overflowing `u64`), breaking ties by greatest `candidate_id` digest. Continue to the next divergence height until one chain remains.
- **`AnchorVote` (`114`, `<= 1,024` B):** signs `"cipherfs anchor vote v1" ‖ 0x00 ‖ VaultId16 ‖ u32be(1) ‖ previous_anchor32 ‖ u32be(1) ‖ candidate32 ‖ u8(survivors_verified)`. Accepted plans require at least one vote with `survivors_verified = true` from a required signer other than the plan's author (or the author when sole signer). Inside `AnchorArchive`, each `AnchorVoteProof` stores only `{ author_device_id, signature, survivors_verified }`.
- **`ReclamationPlan` (`115`) & `ReclamationCompleted` (`116`):** `ReclamationPlan` carries `previous_anchor`, `store_id`, inline `dead_packs`, `repacked_packs`, `superseded_objects`, `delete_count`, `delete_bytes`, `not_before_epoch_ms`; its identity is `derive_key("cipherfs reclamation plan v1", canonical_ReclamationPlan_bytes)`. Every plan leaf (`kinds 64..66`) begins with `store_id16`, which must equal `plan.store_id`.
  - **Three deterministic plan orderings:**
    1. **Deduplication & round-robin selection (up to `512`):** If the same `plan_id` appears multiple times in the window, keep its canonical minimum `(device_id, seq, ordinal)` source. Group distinct plans by author, sort each author's plans by ascending `plan_id`, and pick up to `512` plans round-robin across authors starting at the first author with `device_id >= previous_anchor` (wrapping around).
    2. **Evaluation order:** Judge the selected plans in causal-topological order across their canonical sources, breaking ties by ascending `(committed_epoch_ms, plan_id)`.
    3. **Wire encoding order:** Emit the resulting `AnchorPlanDecision` entries in `AnchorCandidate.plans` sorted strictly ascending by `plan` (`plan_id`).
  - **Deterministic voter verdict (`ACCEPTED` vs `REJECTED`):** Evaluated in the order above, a selected plan is `ACCEPTED` iff (1) `plan.previous_anchor == candidate.previous_anchor`; (2) all pages in `kinds 64..=66` are valid, belong to `plan.store_id`, and match `delete_count` and `delete_bytes` exactly; (3) no entry in `superseded_objects` is retained by `candidate` or protected by the per-store cross-format upgrade guardrail (section 10), and every entry is a recovery object that `candidate` supersedes, an object of the checkpoint of the anchor before `previous_anchor` that `previous_anchor` does not retain, or a spent plan page; (4) across **all** earlier accepted plans in `candidate` vault-wide (regardless of `store_id`), `all_deletes ∩ all_survivors == ∅`, AND within the same `store_id`, `deletes ∩ deletes == ∅` (cross-store plans MAY delete the same source pack or share the same survivor pack; physical verification and `ReclamationCompleted` receipts remain per-store); (5) every pack in `dead_packs` has zero live units at `candidate` or is already in `previous_anchor`'s `compacted_packs` (slow-store lag `dead_packs` verification, needing no pruned `PackLocator` unit list); and (6) every entry in `repacked_packs` moves all live units of the source pack into an authorized, non-released, non-deleted `survivor_pack80` and cumulative survivor bytes across accepted plans stay within the `8 GiB` per-anchor budget. A pack is released only by a plan that an admitted anchor up to `previous_anchor` accepted; a plan of a candidate that was not admitted releases nothing, whichever devices voted for it. A device that admits an anchor without holding the pages of a plan that the anchor accepted takes what the plan released from the anchor's `released_bitmap_pages` and `compacted_packs`, which the same votes certify; it does not wait for the pages. A spent plan page is an object that opens under `index_key(key_epoch)` of its own header as `PageKind` `64`, `65` or `66`, or as a `PageListBranch` (`16`) whose descendants are all such pages, and that no plan in force reaches. A plan is in force when an admitted anchor up to `previous_anchor` accepted it and no counting `ReclamationCompleted` for it lies inside the cut of `previous_anchor`, or when `candidate` lists it, whatever its verdict. A voter judges a listed plan page from its bytes, never from holding the plan that owned it. Otherwise the plan is `REJECTED`; if a voter lacks plan pages (those of the plan, a listed one, or those of a plan in force) or classification inputs, it defers voting (`Wait`) rather than voting `REJECTED`. `ReclamationCompleted { Digest plan }` counts once an admitted anchor accepted `plan`.

---

## 8. Exporting from a store

1. Read `cipherfs-store.json` (`version = 1`), extract `vault_id` and shard widths, and require **exactly one** empty `s/<StoreId>` marker (16-byte nonzero random ID; reject 0 or `>= 2` markers). Collect candidate Format-1 `CFSSTOP\n` notices (`184` B) from `u/` (skipping notices with `format > 1`, `signer_id_type > 1`, `signature_algorithm > 1`, `candidate_hash_alg > 1`, or unknown object-name hash prefixes); do **not** act on any `u/` notice until Step 4 authenticates its signer against the admitted anchor chain.
2. List `r/` (`r/<h>/b3-<hash>-<length:08x>`): follow the 5-step `CFSRCVR\n` reading order (section 6.3) to collect `EpochKeyBundle` keys; alternate with opening `EpochKeys.recovery_wrap` while replaying authority segments until no new epoch keys can be opened. **Reader error precedence:** if encountering `format > 1` or an unknown algorithm ID `> 1` in `r/`, `c/`, or `i/` prevents opening any Format-1 recovery envelope or genesis segment, report **`Unsupported`** (never `"epoch keys missing"` or `Corrupted`).
3. Locate genesis (either in `i/` or as the unique `seq = 1` entry carrying `Genesis {}` at ordinal 0 in `authority_archive_pages`, since `(device_id, sequence)` ordering may place members with `device_id < genesis_device_id` before it), match optional `TrustAnchor`, and read `epoch_0` from the genesis segment header `[84, 116)` to obtain `K_0` (deriving `K_obj` and `K_unit_root`).
4. Verify segments (`i/` containers and `.open-` tails, never letting an unverified or unknown-algorithm sibling shadow a signature-valid container), batches (by author and `seq - part + 1` along `previous_hash`), authority, policies, and the anchor chain (using `anchor_archive_pages` and the latest admitted anchor's checkpoint shards and `head_bitmap_pages`, `retired_bitmap_pages`, `released_bitmap_pages`, `compacted_versions`, `compacted_packs`). Resolve forks per the exact first-divergence fork-selection rule in section 7.6 (wide-integer cut-sequence sum, cross-vote disqualification, and operator selection for revocation forks). Report `Unsupported`, creating no export file, rather than silently exporting a stale pre-upgrade snapshot, in each of these cases: (a) an admitted anchor carries `upgrade_to_format = N >= 2`; (b) the single link-verified successor of the admitted chain carries it and waits only for its checkpoint, since every required signer already voted; (c) a `c/` manifest's verified `anchor_archive_pages` chain continues the admitted chain (or stands alone when no anchor could be admitted from the log) and holds such an anchor — no `u/` notice is needed, because the anchor is the decision; (d) the **dedicated archive-only stop-notice verification path** (section 6.5) verifies a Format-1 `u/` notice against `M_seal` (`M_seal.authority_archive_pages` + `M_seal.anchor_archive_pages` + covering `r/` recovery object(s), without needing `i/`, `p/`, or `catalogue_root` data shards) where `candidate_hash32 == hash(A_h)`, `A_h.upgrade_to_format == required_format (>= 2)`, and `signer ∈ required_signers(A_h)`. An archived chain that diverges from the admitted chain decides nothing without such a notice. Any `u/` notice pointing to an ordinary anchor (`upgrade_to_format == 0`), mismatching `required_format` or `candidate_hash32`, signed by a non-voter, or exceeding the highest verified Format-1 height MUST be silently skipped.
5. Load **all** unretired surviving `Entries` from the admitted anchor's checkpoint (excluding entries newly marked in `retired_bitmap_pages`, which belong to `compacted_versions`) as the valid active ancestor set, initialize each active `FileId`'s head set (including all un-superseded conflict heads) from `head_bitmap_pages`, and apply suffix segments (ignoring duplicate versions already in `compacted_versions`, validating compacted parents using their exact `(VersionId32, FileId16, entry_class)` in `compacted_versions`, and removing **only** explicitly signed `parents` from head sets). Compute `FileId` (including `entry_kind`), select the shown version per `FileId` using deterministic index-only expiration, merge its heads into one content version and one path, group files by that merged path and select the shown file per path (all in section 7.1), decrypt units (section 5.4), and verify lengths and `unit_id`. Do **not** refuse a physically present pack that authenticates via AEAD and `unit_id` solely because it is marked in `released_bitmap_pages` or `compacted_packs`; report `ContentExpired` only under the condition of section 5.4.
6. Confirm vault identity via an effective `EpochKeys.recovery_rotation` binding both keys derived from the recovery key (reporting current vs. historical vs. unconfirmed).
7. Export PATH files at exact stored paths, explicit directories as empty directories, and OBJECT entries under `objects/<FileId>` with `keys.jsonl` (picking `objects-1`, etc. on collision). Create every destination exclusively (`O_CREAT | O_EXCL`); host-filesystem collisions caused by Unicode normalization (NFC/NFD), case-insensitivity, or file-vs-directory prefixes (`a` vs. `a/b`) MUST NOT alter `FileId`, silently drop entries, or overwrite an existing exported target (recording unexported collisions in the partial-export report). **Symlink validation & safety:** for `ContentBody.is_symlink = true`, validate at export/mount time that the decrypted target is valid UTF-8 with no NUL byte and length `1..=12,288` bytes; an offline exporter (`recover.py`) must **never** follow an exported symlink entry when creating or writing subsequent PATH files (either export symlinks in a final pass after validating/reporting escaping targets, or materialize them as regular files with a diagnostic warning so directory traversal outside the target root is impossible). **Pre-upgrade snapshot escape hatch:** `recover.py export-store` and `recover_stream.py export-store` accept `--allow-pre-upgrade-snapshot`; when explicitly passed on a store whose verified Format-1 chain approved `upgrade_to_format = N >= 2` at height `h` and still holds readable data up to `A_h`, the exporter writes the `A_h` snapshot, prints `"warning: store upgraded to format N at anchor height h; exported pre-upgrade snapshot"` to `stderr`, records it in `partial_reasons`, and exits with status `3`. Any partial export exits with status `3`.

---

## 9. Test vectors

`format-vectors/` (embedded in every self-description bundle) holds `manifest.json` (carrying `"format_revision": 1`) and the files its checks name:

- golden binary, protobuf and crypto vectors, including the three raw X-Wing Appendix C KATs, canonical X25519 encodings, shared-schema `protobuf-profile` positive/negative cases, strict cofactorless `ed25519-strict` point/signature rejection cases, one Ed25519 signature over original bytes, and a `VersionBody` whose unknown field its `VersionId` covers;
- identity, checkpoint and consensus vectors, including `shown-presentation` cases for index expiration, shown-version selection, merged presentation and contention at one path (section 7.1), and `closed-past` cases for whether a segment is accepted, refused or waits (section 6.1);
- `walkthrough.md` and `walkthrough.bin`, one small synthetic history to follow by hand: physical object names, keys, segments, the first finality cut, the head bitmap, the merged presentation of two heads, a compaction and the exported plaintext bytes.

`recover.py check-vectors format-vectors` recomputes and verifies every bundled vector offline. Larger external blind-audit test stores are generated separately by the test suite and are distinct from the bundled `format-vectors/` artifacts.

---

## 10. Format-1 promise and evolution ladder

The owner declared wire format 1 frozen on 2026-12-31 NZDT at main commit `5f04e77b249cb0f1c74de8adc300bd4065cfe4fe`. Existing authenticated store originals retain their bytes and meanings permanently. Every future change follows one of four levels, ordered by what an old Format-1 reader sees:

| Level | Mechanism | What an old Format-1 program sees | Retention after compaction |
| --- | --- | --- | --- |
| 1. Open protobuf field | Add a non-semantic-breaking field to an open message (`SegmentContext`, `VersionBody`, `ContentBody`, etc.), governed by section 2.1's open-field evolution principles (permanent Format-1 wire validity, known-field projection for consensus, never adding branches to an existing required `oneof`, Format-1 writer inheritance for metadata-only vs. content-changing successors and policies, and private-use field range `20,000..=32,767`) | Works unchanged; unknown fields skipped on projection and preserved verbatim in authenticated `bytes` carriers | Preserved inside `CheckpointSegmentInput.context` and `IndexRecord.body` even after original segments are reclaimed |
| 2. Open registry ID | Allocate a new `ContentScheme` (`3..=65,535` specification; `65,536..=2^31 - 1` private/experimental) or `RetirementReason` (`3..=65,535` specification; `65,536..=2^31 - 1` private/experimental); writers enable a new `ContentScheme` only when it is in the intersection of `readable_content_schemes` across **all `active(C)` members** at the admitted anchor cut (**including `ACCESS_ROLE_READ_ONLY`**, excluding revoked and dormant members) | Sync continues; `RetirementReason` is preserved and displayed as unknown; locator stays valid and reader opens another copy if readable, else reports `Unsupported` | Versions, manifests and `unit_id`s keep their bytes; locators and retirements carry the open enum values unchanged |
| 3. Per-store local framing version | Increment `u32be(version)` on **store-local framing only** (`cipherfs-store.json`, `CFSSCTR\n`), scoped strictly to that single store. Any object referenced by manifests, anchor candidates, or reclamation plans (`CFSCMAN\n`, `CFSPAGE\n` kinds used in checkpoints/anchors/plans, `CFSSEGM\n`, `CFSRCVR\n`) ONLY changes version together with the Format table (Level 4) | Authenticated framing reports `Unsupported` on that store/container; never reports `Corrupted` | Unchanged earlier objects keep their exact bytes |
| 4. Wire format activation | Finalize a terminal Format-1 anchor `A_h` with `AnchorCandidate.upgrade_to_format = N >= 2` (unanimous approval with every `d ∈ active(C)` — **including `ACCESS_ROLE_READ_ONLY`** — advertising cut-projected `max_format >= N`), publish sealing manifest `M_seal` (`base_anchor = hash(A_h)`, `cut = A_h.cut`) and a permanent 184-byte Format-1 `CFSSTOP\n` notice in `u/`, then raise `format` on Format-`N` signed objects (`CFSSEGM\n`, `CFSCMAN\n`, `CFSRCVR\n`, and Format-`N` `AnchorCandidate`s carried in Format-`N` segments) | Live devices that admit `A_h` stop publishing from the admitted chain itself, without waiting for `u/`; exporting readers that verify `A_h` report `Unsupported` with or without a notice; cold/late readers authenticate `CFSSTOP\n` via `M_seal` + archive-only path (or authenticated higher-format segment) and stop publishing while keeping prior data readable; skips higher-format `u/` notices without corruption | Format-1 originals, `M_seal`, its archives, covering `r/` objects and Format-1 `CFSSTOP\n` notices remain permanently verifiable |

**Per-store cross-format upgrade guardrail (`Format N -> Format N+1` at boundary anchor `A_h`):** Whenever a vault upgrades across formats at boundary anchor `A_h` (`upgrade_to_format = N+1`), the upgrade guardrail on **each store independently** consists of:
1. the Format-`N` `CFSSTOP\n` notice in `u/` pointing to `A_h`,
2. the sealing Format-`N` manifest `M_seal` (`CFSCMAN\n` with `base_anchor = hash(A_h)` and `cut = A_h.cut`),
3. all `k/` pages of `M_seal.authority_archive_pages` (`PageKind = 48` leaves and `PageKind = 16` branches),
4. all `k/` pages of `M_seal.anchor_archive_pages` (`PageKind = 49` leaves and `PageKind = 16` branches, containing `A_1 .. A_h` and all of `A_h`'s votes even at `h = 1`), and
5. at least one Format-`N` `CFSRCVR\n` recovery object on that store proven to open **every** `key_epoch` needed to decrypt those objects plus genesis `epoch_0`.

Voters and reclaimers MUST verify on that specific store that every listed guardrail object and covering `CFSRCVR\n` epoch coverage exist before accepting any reclamation plan that removes prior boundary evidence (never silently skipping missing objects). While that `CFSSTOP\n` notice exists in `u/`, later reclamation plans MUST NOT delete any guardrail object via `superseded_objects` (ordinary data shards `catalogue_root`, `i/` segments and `p/` packs may still be reclaimed under normal rules), ensuring that late-waking Format-`N` devices and standalone readers can always verify the stop notice via the dedicated archive-only path (section 6.5).

**Sync order and anti-poisoning in `u/`:** Synchronizing devices MUST advance and verify the readable Format-1 `i/`/`c/` anchor chain **before** checking `u/` stop notices (and before publishing any new local segments). Any `u/` notice pointing to an ordinary anchor (`upgrade_to_format == 0`), whose `required_format != A_h.upgrade_to_format`, whose `height` exceeds the highest verified Format-1 anchor, whose `candidate_hash` does not match `A_h`, or whose signer is not in `required_signers(A_h)` MUST be silently skipped — never aborting synchronization and never writing a local `FormatBlock`.

**Reader error precedence:** When encountering `format > 1` or an unknown algorithm ID `> 1` in `r/`, `c/`, or `i/` prevents a Format-1 reader from opening any Format-1 recovery envelope or genesis segment, the reader MUST report **`Unsupported`** (program upgrade required), never `"epoch keys missing"` or `Corrupted`.

**Future signing-key and hash agility:** Because `DeviceId` is an unprefixed permanent name and `signer_id_type` / `signature_algorithm` live in the 80-byte signed prefix, Format 2+ can introduce signed key succession or post-quantum signatures without renaming `DeviceId`s or `i/`/`p/`/`c/` directories. Because every binary digest in Format 1 (including `PackId80`, `PageRef40`, `CompactedData`, `SupersededObjectRef` and `CFSSTOP\n`) carries `u32be(hash_alg)` and plan `superseded_objects` uses binary references instead of base32 strings, Format 2+ can migrate addressing hashes or `ObjectNameEncoding` without breaking cross-generation repacking, page-list trees or reclamation.
