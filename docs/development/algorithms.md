# Algorithm registry

This registry defines stable algorithm IDs and textual identifiers. IDs belong to one family; signature and public-key IDs are separate. An ID or text name is never reassigned. Zero is unspecified and cannot select an algorithm (`0` is rejected as `Corrupted`).

**Per-family Format-1 ID sets and error classification:** Unknown algorithm IDs are checked per family so active multi-algorithm families (specifically `PublicKeyAlgorithm = 2` for X-Wing) are never conflated with unsupported IDs:
- `hash`: `{1}` (`0` -> `Corrupted`, `> 1` -> `Unsupported`)
- `aead`: `{1}` (`0` -> `Corrupted`, `> 1` -> `Unsupported`)
- `signature`: `{1}` (`0` -> `Corrupted`, `> 1` -> `Unsupported`)
- `public-key`: `{1, 2}` (`0` -> `Corrupted`, `> 2` -> `Unsupported`; `2` = X-Wing is active in Format 1)
- `signer-id-type`: `{1}` (`0` -> `Corrupted`, `> 1` -> `Unsupported`)
- `object-name-encoding`: `{1}` (`0` -> `Corrupted`, `> 1` or unknown `name_encoding` in `cipherfs-store.json` -> `Unsupported`)
- `content-scheme` (open): `1..=2^31 - 1` (`1, 2` active; `0`, negative, or `>= 2^31` -> `Corrupted`; `>= 3` preserved unopened, reporting `Unsupported` only if no readable copy exists)

Outer object headers (`CFSSEGM\n`, `CFSCMAN\n`, `CFSRCVR\n`, `CFSPAGE\n`, `CFSSCTR\n`, `cipherfs-store.json`) and `AnchorCandidate` field 1 (`format`) are checked **before** closed protobuf profile validation so `format > 1` or unknown outer algorithm IDs always report `Unsupported` (never `Corrupted`); when that prevents a Format-1 reader from opening any Format-1 recovery envelope or genesis segment, `Unsupported` takes precedence over `"epoch keys missing"` or `Corrupted`. Inside a Format-1 closed protobuf message (`Digest`, `Signature`, `PublicKey`, `AeadCiphertext`, `KemCiphertext`), the closed-enum wire profile enforces that family's Format-1 enum set (`Corrupted` for invalid closed enums under Format 1; new cryptographic families are introduced via Format 2+ headers). Registration permits representation; execution also requires support for the requested scope.

All current entries are `active`.

## Hash (closed)

| ID | Algorithm | Text ID | Value bytes | Status | Current scope |
| --- | --- | --- | ---: | --- | --- |
| 1 | BLAKE3 | `b3` | 32 | active | Content hashes, XOF contributions and protocol identities |

## AEAD (closed)

| ID | Algorithm | Text ID | Nonce bytes | Tag bytes | Status | Current scope |
| --- | --- | --- | ---: | ---: | --- | --- |
| 1 | XChaCha20-Poly1305 | `xchacha20poly1305` | 24 | 16 | active | Content, local protection, index segments/pages and key wrapping |

Every epoch-encrypted store container carries explicit `u32be(aead_alg)`: `CFSSEGM\n`, `CFSCMAN\n`, and `CFSAUDT\n` at `[116, 120)` of their 120-byte AAD header (`80 B` prefix + `40 B` epoch header), and `CFSPAGE\n` (version 1) at `[68, 72)` of its 76-byte AAD header (`32 B` prefix including `VaultId16` + `44 B` page header `u32be(epoch_hash_alg) ‖ key_epoch32 ‖ u32be(aead_alg) ‖ u32be(kind)`). Readers reject `aead_alg == 0` as `Corrupted` and `aead_alg > 1` as `Unsupported`.

## Signature (closed)

| ID | Algorithm | Text ID | Value bytes | Status | Current scope |
| --- | --- | --- | ---: | --- | --- |
| 1 | Ed25519 (pure, cofactorless `[S]B = R + [k]A`) | `ed25519` | 64 | active | Device and recovery-authority signatures |

## Public key (closed)

| ID | Algorithm | Text ID | Value bytes | Status | Current scope |
| --- | --- | --- | ---: | --- | --- |
| 1 | Ed25519 | `ed25519` | 32 | active | Signing public key and initial Format-1 device verification key |
| 2 | X-Wing revision 11 | `x-wing` | 1,216 | active | Sealed-box recipients (inline construction in [FORMAT.md §5.1](../FORMAT.md#51-x-wing-sealed-boxes) and bundled vectors are normative; `draft-connolly-cfrg-xwing-kem-11` is cited for reference) |

## Signer identity type (closed)

| ID | Meaning | Status | Current scope |
| --- | --- | --- | --- |
| 1 | Permanent 32-byte `DeviceId` equals the device's initial Ed25519 public key | active | 80-byte signed object prefix `[28, 32)` |

## KDF (closed, device-local)

| ID | Algorithm | Text ID | Status | Current scope |
| --- | --- | --- | --- | --- |
| 1 | Argon2id | `argon2id` | active | Password-derived wrapping keys; `memory_kib`, `iterations`, `parallelism`, `output_length_bytes`, `version` (`0x13`) and `salt` (8–48 B) are explicit in `local_metadata.proto` |

## Chunking (writer-only)

| ID | Algorithm | Text ID | Status | Current scope |
| --- | --- | --- | --- | --- |
| 1 | FastCDC 2020 | `fastcdc-2020` | active | Content writer with min/average/max size parameters |
| 2 | Fixed boundaries | `fixed` | active | Content writer with a chunk-size parameter |

Readers follow stored unit boundaries.

<a id="content-scheme"></a>

## Content scheme (open: `1..=2^31 - 1`)

| ID | Scheme | Text ID | Stored range | Status | Current scope |
| --- | --- | --- | --- | --- | --- |
| 1 | XChaCha20-Poly1305 of the unit plaintext | `xchacha20poly1305` | Plaintext + 40 B | active | Units that do not compress, and every unit an older writer sealed |
| 2 | XChaCha20-Poly1305 of one Zstandard frame of the unit plaintext | `zstd-xchacha20poly1305` | Frame + 40 B, strictly shorter than scheme 1 | active | Units whose frame is at most 90% of the plaintext |

`PackUnitGroup.scheme` is one of the two open positive 31-bit enums in Format 1 (alongside display-only `RetirementBody.reason` in [FORMAT.md §7.5](../FORMAT.md#75-single-shot-retirement-80-81)). Readers keep any unassigned `scheme` number in `1..=2^31 - 1` unchanged, leave its copies unopened, and report `Unsupported` only if no readable copy exists. Writers enable a newly allocated scheme only when it is in the intersection of `readable_content_schemes` across **all `active(C)` members** at the admitted anchor cut (**including `ACCESS_ROLE_READ_ONLY` members**, and excluding revoked and dormant members).

<a id="object-name-encoding"></a>

## Object name encoding (closed)

| ID | Encoding | Text ID | Status | Current scope |
| --- | --- | --- | --- | --- |
| 1 | Lower-case Crockford base32 | `base32-crockford` | active | Text of every ID, digest, signature, public key and store object name |

A store declares its encoding in `cipherfs-store.json`; `StoreConfig.name_encoding` stores the numeric ID in `local_metadata.proto`.

## Canonical text and validation

- **Opaque identities (unprefixed base32):** `VaultId`, `StoreId`, `FileId`, `SubtreeId` (16 bytes -> 26 chars) and `DeviceId` (32 bytes -> 52 chars, no algorithm prefix).
- **Typed values (`<text-id>-<base32>`):** `b3-` for digests (`VersionId`, `RetirementId`, `KeyEpoch`, object hashes), `ed25519-` for signing public keys and signatures, `x-wing-` for X-Wing recipient keys.

Parsing is strict: reject upper case, whitespace, aliases (`i`, `l`, `o`, `u`), unknown prefixes, wrong lengths and nonzero trailing bits. User interfaces fold input to lower case before parsing.
