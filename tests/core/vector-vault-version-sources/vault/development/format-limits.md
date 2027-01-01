# CipherFS format-1 limits

This document records every hard limit of CipherFS format 1, how each derived bound follows from a small set of base parameters, which bounds every reader must enforce versus which policies govern writers only, the real-encoder byte measurements pinned by `core::index::limit_measurements`, and long-term steady-state storage growth. Section references refer to [FORMAT.md](../FORMAT.md).

---

## 1. Master Table 1 — Base parameters to derived bounds

Format 1 chooses six base parameters; every secondary structural bound is derived from them.

### Base parameters

| Base parameter | Value | Role | Basis |
| --- | ---: | --- | --- |
| Object ceiling | `32 MiB` (`33,554,432 B`) | Hard maximum size of any single store object (`CFSSCTR\n`, `CFSCMAN\n`, `CFSRCVR\n`, `p/` pack) | [FORMAT.md](../FORMAT.md) §1, §4 |
| Unified page ceiling (`CFSPAGE\n`) | `8 MiB` (`8,388,608 B`) | Hard maximum size of any `k/` object; fixed `116 B` frame overhead (`32 B` prefix including `VaultId16` + `44 B` header + `24 B` nonce + `16 B` tag), leaving `8,388,492 B` max plaintext | [FORMAT.md](../FORMAT.md) §1, §6.4 |
| Anchor-state & archive page plaintext | `1 MiB` (`1,048,576 B`) | Plaintext ceiling for `PageKind` `16`, `33..=37`, `48`, `49` (`1,048,692 B` sealed `CFSPAGE\n`) | [FORMAT.md](../FORMAT.md) §6.4 |
| Original-record reserve | `3 MiB` (`3,145,728 B`) | Size ceiling for closed records retained as one original (`PackLocator`, `AnchorCandidate`) | [FORMAT.md](../FORMAT.md) §7.2, §7.6 |
| Active / listed authors | `16,384` | Maximum delta entries per signed segment (`author_list`, `authority.dependencies`), per `AnchorCandidate`, per version `parents`, and combined `EpochKeys` parent + historical keys | [FORMAT.md](../FORMAT.md) §5.2, §6.1, §7.1, §7.6 |
| Lifetime vault authors | `98,304` | Maximum admitted devices over a vault's entire lifetime (`6 × 16,384`) | [FORMAT.md](../FORMAT.md) §1, §7.3 |

### Derived bounds

| Derived bound | Value | Derivation from base parameters | Basis |
| --- | ---: | --- | --- |
| Maximum segment (`CFSSEGM\n`) | `33,554,416 B` (`min 224 B`) | `32 MiB` container ceiling − `12 B` `CFSSCTR\n` header − `4 B` entry length prefix (`MAX_SEGMENT_BYTES`). Minimum = `144 B` header (`80 B` prefix + `40 B` rest + `24 B` nonce) + `16 B` AEAD tag + `64 B` Ed25519 signature. | §1, §6.1, §6.2 |
| Segments per container (`CFSSCTR\n`) | `4,096` | Caps resume look-behind (`floor - 4,096`) across `32 MiB` containers. | §1, §4, §6.2 |
| Checkpoint manifest plaintext (`CFSCMAN\n`) | `33,554,208 B` | `32 MiB` (`MANIFEST_MAX_BYTES`) − `144 B` header − `16 B` tag − `64 B` signature. | §6.4 |
| Lifetime author capacity of `CFSCMAN\n` | `144,612` (`limit 98,304`) | Worst-case `232 B`/author (`85 B` cut + `96 B` authority tip + `51 B` author root) + `<= 4,320 B` fixed overhead: `floor((33,554,432 − 4,320) / 232) = 144,612`; format cap `98,304` (`6 × 16,384`) leaves `46,308` authors of headroom. | §6.4, §7.3 |
| Recovery object (`CFSRCVR\n`) capacity | `32 MiB` (`~453,000` epochs) | `80 B` prefix + canonical `RecoveryPayload` + `64 B` signature; `EpochKeyBundle` adds `74 B`/epoch (`2 B` repeated-field tag/len + `38 B` `Digest(1, 32 B)` + `34 B` `key_secret`) inside `SealedBox` (`~2.7 KB` fixed). | §5.2, §6.3 |
| Checkpoint contribution admission (`CONTRIBUTION_ADMISSION_MAX_BYTES`) | `8,384,451 B` | Largest `n` fitting one `8 MiB` `CFSPAGE\n` shard (`PageKind = 1`) with `116 B` frame overhead, `ADMISSION_HEADROOM_BYTES = 4,036 B` reserved (`4,152 B` total), and `1 + varint_len(n) = 5 B` outer `CheckpointShardPayload` field framing: `116 + 4,036 + 5 + 8,384,451 = 8,388,608 B`. | §6.1, §6.4 |
| Checkpoint catalogue capacity (`PageKind = 2`) | `128^16 = 2^112` shards | `8 MiB` page ceiling, `CATALOGUE_FANOUT_MAX_COUNT = 128` entries/page, `CATALOGUE_DEPTH_MAX_COUNT = 16`, `CATALOGUE_REFERENCE_MAX_BYTES = 256 B`. | §6.4 |
| `PageList` branch (`PageKind = 16`) & list capacity | `8,192` children/branch; `8,192^3 ≈ 5.5 × 10^11` pages/list | `1 B` level (`1..=3`) + `4 B` count + `8,192 × 40 B` `PageRef40` = `327,685 B <= 1 MiB`. Depth `1..=3` addresses up to `549,755,813,888` pages per `PageList`. | §6.4 |
| Compacted version leaf (`PageKind = 33`) | `21,399` entries/leaf (`1,048,559 B`) | `floor((1,048,576 − 8) / 49) = 21,399` (`4 B` `hash_alg` + `4 B` `count` + `21,399 × 49 B` `(VersionId32 ‖ FileId16 ‖ u8(entry_class))` = `1,048,559 B <= 1 MiB`). At most `64` inline `CompactedGeneration` entries over `u64` heights. | §6.4, §7.6 |
| Compacted pack leaf (`PageKind = 37`) | `13,107` `PackId80`/leaf (`1,048,564 B`) | `floor((1,048,576 − 4) / 80) = 13,107` (`4 B` `count` + `13,107 × 80 B = 1,048,564 B <= 1 MiB`; `PackId80` embeds `u32be(hash_alg)`). Same `<= 64` inline `CompactedGeneration` entries. | §5.5, §6.4, §7.6 |
| Bitmap chunk (`PageKind = 34, 35, 36`) | `1,048,576 B` (`8,388,608` items/chunk) | Exact `1 MiB` plaintext chunk ceiling over `Entries` (`34` head, `35` retired) or `Locators` (`36` released). | §6.4, §7.6 |
| Plan verdicts per anchor (`CANDIDATE_MAX_PLANS`) | `512` | Derived from `3 MiB` `AnchorCandidate` reserve. **Estimate** (`WORST_CANDIDATE_BYTES`): `10,000 B` fixed allowance (including up to `128` inline `CompactedGeneration`s and 3 bitmap `PageList`s) + `16,384 × 181 B` (`85 B` frontier + `96 B` tip at `u64::MAX`) + `512 × 76 B` verdicts = `3,014,416 B` canonical. **Measured** sample: `3,013,238 B` canonical / `3,013,244 B` record. Both are below `3 MiB` (`3,145,728 B`). `upgrade_to_format` (field `16`) adds `0 B` for normal anchors, `3 B` for `2..=127`, and `7 B` at `u32::MAX`. | §7.6 |
| Complete anchor (`ANCHOR_MAX_BYTES`) | `6 MiB` (`6,291,456 B`) | `2 × 3 MiB` reserve. Covers `3,014,416 B` worst-case candidate + `16,384 × 108 B` archived `AnchorVoteProof` fields (`1,769,472 B`) ≈ `4.78 MB <= 6 MiB`. | §6.4, §7.6 |
| Archive stream entry (`PageKind = 48, 49`) | `33,554,416 B` (authority) / `32 MiB` (anchor) | Nonfinal stream pages are full `1,048,576 B`; length-prefixed entries accommodate any legal signed `CFSSEGM\n` (`48`) or `AnchorArchive` (`49`, well above `6 MiB`). | §6.4 |
| Reclamation plan leaves (`PageKind = 64, 65, 66`) | `8 MiB` page (`8,388,492 B` plaintext) | Prefix `store_id16 ‖ u32be(count)` (`20 B`). Dead packs (`64`): up to `104,855` `PackId80`/leaf. Repacked packs (`65`): up to `32,768` units/source (`116 + 20 + 84 + 32,768 × 116 = 3,801,308 B <= 8 MiB`, never splits one source across leaves). Superseded objects (`66`): `81 B` manifest, `41 B` page/recovery. | §6.4, §7.6 |
| Accepted survivor bytes per anchor | `8 GiB` | Shared ceiling across all accepted plans in one anchor (counting each final survivor range at its locator length). Bounds per-anchor verification work alongside `512` verdicts. | §7.6 |
| Unit plaintext & stored range | `16 MiB` (`16,777,216 B`); stored `+ 40 B` (scheme 1) or `< plaintext + 40 B` (scheme 2) | `16 MiB` plaintext + `24 B` nonce + `16 B` tag = `16,777,256 B <= 32 MiB` pack ceiling. Scheme 2 requires one Zstandard frame (content size `1..=16 MiB`, window `<= 16 MiB`, strictly shorter than plaintext). | §1, §5.4 |
| Units in one pack (`MAX_PACK_UNITS`) | `32,768` | Keeps a 1-group `PackLocator` (`1,570,895 B` at `1,024 B` units, slot `2^40`) and a `32,768`-group root-subtree `PackLocator` (`2,883,227 B`) inside the `3 MiB` reserve; explicit-subtree groups hit the `3 MiB` byte limit first (`3,473,051 B`). | §7.2 |
| Units in one file (`MAX_FILE_UNITS`) | `2^28 = 268,435,456` | `4,096` units/`ManifestLeaf` (`184,320 B`) × `65,536` leaves/`ManifestRoot` (`2,490,368 B`). `ManifestRoot` as shard element (`2,490,413 B`) fits well inside `8 MiB` `CFSPAGE\n`. Yields `>= 256 TiB` at `1 MiB` chunks and `4 PiB` at `16 MiB` chunks. | §7.1 |
| Path, component, object key, content type, attributes | `12,288 B` path, `765 B` component, `1,024 B` `OBJECT` key, `255 B` `content_type`, `65,536 B` attributes reader limit (`4,096 B` writer default; `1..=255 B` key with `.`) | `765 B` holds 255 UTF-16 code units in UTF-8; `1,024 B` matches S3 key limits. Combined with `16,384` parents and `4,096 B` writer attributes, caps canonical `VersionBody` record at `645,870 B` counting known Format-1 fields only (well under `CONTRIBUTION_ADMISSION_MAX_BYTES`). | §1, §7.1 |
| Epoch chain bundle (`EpochKeys`) | `<= 16,384` (`|parents| + |historical|`) | `previous_key_under_new` ciphertext = `16 + 74 × (|parents| + |historical|)` B (`<= 1,212,432 B`), fitting easily inside a segment. | §5.2 |
| Stop notice (`CFSSTOP\n`) | `184 B` (`000000b8`) | Fixed Format-1 layout: `80 B` signed prefix (`h = 40`, embedding `vault_id16`) + `4 B` `candidate_hash_alg` + `32 B` `candidate_hash` + `4 B` `required_format` + `64 B` Ed25519 signature. | §1, §6.5 |
| Protobuf nesting depth & descriptor / object names | Depth `<= 64`; descriptor `<= 65,536 B`; object name `<= 256 B`; `BatchPart` `1..=2^32 - 1` | Unified wire profile (§2.1), JSON descriptor read ceiling (§4.1), portable filesystem/S3 object name limit (§4), `u32` batch indexing (§6.1). | §1, §2.1, §4, §6.1 |

### Canonical `VersionBody` upper bound (`645,870 B`)

The canonical worst-case writer-default `VersionBody` record uses a `12,288 B` `PATH`, `16,384` parents (`38 B` each), maximum `mtime_epoch_ns` varint (`i64::MAX`), `executable = true`, explicit 16-byte `subtree`, `255 B` `content_type`, one inline `16 MiB` `UnitRef`, and `4,096 B` of attributes maximized for protobuf framing (`1` one-byte key `"."` + `255` two-byte keys + `832` three-byte keys with 1-byte values, one 2-byte value = `1,088` entries spending `4,096 B` payload + `6,528 B` framing = `10,624 B` wire bytes). Pinned by `format_version_record_canonical_upper_bound` at exactly `645,870 B` (`IndexRecordBody` record bytes, including the field tag and length). This is a known-field bound: it does not count unknown fields preserved in the open `VersionBody`, `ContentBody` and `Attribute` messages ([FORMAT.md](../FORMAT.md) §2.1).

---

## 2. Master Table 2 — Reader-enforced shared limits vs writer-only policies

### 2.1 Reader-enforced shared limits

Every Format-1 reader (native implementation and standalone `recover.py`) MUST enforce all limits below identically.

| Limit | Enforced bound | Failure behavior | Basis |
| --- | --- | --- | --- |
| Object & descriptor versions / algorithm IDs | Format-1 version `1`; known algorithm IDs (`hash = 1`, `aead = 1`, `sig = 1`, `pk = 1, 2`, `signer_id_type = 1`, `PageKind` registered); `CFSSTOP\n` `format = 1` | Version or algorithm ID `> 1` reports **`Unsupported`** (never `Corrupted`; in `u/`, higher-version/algorithm `CFSSTOP\n` is silently skipped). Zero algorithm ID, bad framing, or failed authentication reports **`Corrupted`**. Unverified/unknown-algorithm `i/` siblings never shadow signature-valid containers. | §1.1, §6.1, §6.4, §6.5, §10 |
| Protobuf wire profile | Ascending tags, no duplicate singular/`oneof`, contiguous `repeated`, wire types `{0,1,2,5}` only (reject `3,4`), depth `<= 64`, minimal varints, default scalar omission, packed scalar repeats, closed vs open message rules | Reject record / segment / checkpoint / envelope as **`Corrupted`**. | §2.1 |
| Store descriptor & `s/` marker | `cipherfs-store.json` `<= 65,536 B`, no duplicate keys, integer `version = 1`, `sequence_shard_chars ∈ 12..=15`, `hash_shard_chars ∈ 0..=2`; **exactly one** empty `s/<StoreId>` in non-empty store | Unknown `version`/`name_encoding`/shard width -> **`Unsupported`**; missing descriptor, duplicate JSON keys, or `0` / `>= 2` `s/` markers -> reject store (`Corrupted`). | §4, §4.1 |
| Object name | `<= 256 B`, lowercase canonical encoding, matching BLAKE3 `<hash>` and `<length:08x>` | Non-canonical / oversized / unknown-prefix store names ignored during listing; mismatched `<hash>` or `<length>` rejects the object as `Corrupted`. | §4 |
| `CFSSEGM\n` & `CFSSCTR\n` | Segment `224..=33,554,416 B`; container `<= 32 MiB`, `<= 4,096` segments; `BatchPart` `2 <= count <= 2^32 - 1` and `1 <= part <= count`; strict 3-class segment & batch isolation (`ordinary`, `authority`, `proof`) | Reject segment or container as `Corrupted` (`.open-` tails stop at first torn/unauthenticated entry without resyncing). | §6.1, §6.2 |
| `SegmentContext` author/authority deltas | `author_list <= 16,384` (strictly ascending, past `base_anchor`, excluding self); `authority.dependencies` within `author_list` and past `base_anchor.authority_tips`; exact sparse authority transitive-closure parent union | Reject segment as `Corrupted`. | §6.1 |
| Checkpoint contribution admission | Every contribution in kinds `1..=6` (including kind-3 `proof_source` for tags `112..=116`) `<= 8,384,451 B` | Reject segment at admission (`Corrupted`). | §6.1 |
| Open enums (`PackUnitGroup.scheme` & `RetirementBody.reason`) | `1..=2^31 - 1` (`1, 2` assigned in each) | `0`, negative, or `>= 2^31` rejects the record and its segment (`Corrupted`). Unassigned `scheme` `3..=2^31 - 1` is preserved with unit copies unopened (reports **`Unsupported`** only if all candidate copies fail and at least one eligible copy used an unknown scheme); unassigned `reason` `3..=2^31 - 1` is preserved verbatim and displayed as unknown. | §2.1, §5.4, §7.5 |
| Content unit plaintext, stored range & Zstd frame | Plaintext `1..=16 MiB`; scheme 1 stored `= plaintext + 40 B`; scheme 2 stored `< plaintext + 40 B`, single Zstd frame (`28 B5 2F FD`, `fhd & 0x1f == 0`, content size `= plaintext`, window `<= 16 MiB`, no trailing/skippable bytes) | Checked before AEAD open (and after for frame); failure drops only that candidate copy. | §5.4 |
| Pack object & `PackLocator` | Pack `1..=32 MiB`; locator body `<= 3 MiB`; `1..=32,768` unique `unit_id`s partitioning `[0, length_bytes)` exactly; `(author, slot)` unique across `live Locators ∪ compacted_packs` | Reject pack or `PackLocator` and its segment (`Corrupted`). | §7.2 |
| `VersionBody`, manifests, paths, attributes, symlinks | Path `<= 12,288 B` (`<= 765 B`/component); `OBJECT` key `1..=1,024 B`; `parents <= 16,384`; `content_type <= 255 B`; attributes `<= 65,536 B` (key `1..=255 B` with `.`); `is_symlink = true` requires `PATH`, no `content_type`, single inline `UnitRef` (`1..=12,288 B`); standalone single-leaf `ManifestLeaf` `2..=4,096` units; `ManifestRoot` `2..=65,536` leaves (every non-final leaf `4,096` units, final leaf `1..=4,096` units); total size fits `u64` | Reject record and its segment (`Corrupted`). Decrypted symlink target UTF-8/no-NUL validation is enforced at export/mount time. | §7.1, §8 |
| Membership, epochs, policies, labels | Lifetime authors `<= 98,304`; `EpochKeys` `|parents| + |historical| <= 16,384` and ciphertext `= 16 + 74 × count`; `MemberRecord` `name` & `owner_label` `<= 1,024 B` (`owner_label >= 1 B`); `VaultPolicy` `<= 1,024` patterns (`1..=4,096 B`, ASCII whitespace `' \t\r\n'`), `<= 64` rule-file names; policy durations `<= 100 × 365` days (`recovery_notice_ms`, `offline_member_max_ms >= 1` day); claims (`49..=51`) forbidden in multi-segment batches | Admissions past `98,304` voided in canonical authority order; malformed records/batches reject the record/segment (`Corrupted`). | §5.2, §7.3, §7.4 |
| `CFSRCVR\n` recovery object | `<= 32 MiB`, `sequence >= 1`, `h = 0`, canonical `RecoveryPayload` | Oversized/malformed object rejected (`Corrupted`); `format > 1` or unknown algorithm ID reports **`Unsupported`** when no Format-1 envelope opens. | §6.3, §8, §10 |
| `CFSCMAN\n` & `CFSPAGE\n` checkpoints | Manifest `<= 32 MiB`; `CFSPAGE\n` `<= 8 MiB` (`header_len = 44`); catalogue fanout `<= 128`, depth `<= 16`, ref `<= 256 B`; `CheckpointAuthorCommitment` single `2,048 B` LtHash across kinds `1..=5`; exact `authority_archive_pages` bidirectional membership | Reject checkpoint (fall back to signed log for unanchored checkpoint; leave anchor unverified). | §6.4 |
| `AnchorCandidate`, `AnchorVote`, `AnchorArchive` | Peek field 1 `format` first (`> 1` -> **`Unsupported`**, `0` -> `Corrupted`); Format-1 candidate `<= 3 MiB`, `author_list <= 16,384`, `authority_tips <= 16,384`, `plans <= 512`, accepted survivors `<= 8 GiB`, `upgrade_to_format` omitted (`0`) or `>= 2` (terminal, requires all `active(C)` `max_format >= N`; explicit `0`/`1` -> `Corrupted`); `AnchorVote <= 1,024 B`; `AnchorArchive <= 6 MiB` (archive stream entry `<= 32 MiB`) | Reject malformed candidate, vote, or archive (`Corrupted`); `format > 1` reports **`Unsupported`**. | §6.4, §7.6 |
| Anchor-state & reclamation `PageList`s | `PageList` branch (`16`): `1..=8,192` `PageRef40`s, depth `1..=3`, plaintext `<= 1 MiB`. Inline `CompactedGeneration`: `<= 64` Fenwick generations. `CompactedData` (`33`): `1..=21,399` 49-byte `(VersionId32 ‖ FileId16 ‖ u8(entry_class))` entries (`entry_class ∈ {1, 2, 3}`, `<= 1 MiB`, nonfinal full at `21,399` = `1,048,559 B`). `CompactedPackData` (`37`): `1..=13,107` `PackId80`s (`<= 1 MiB`, nonfinal full). Bitmaps (`34..=36`): `<= 1 MiB`/chunk. Archives (`48, 49`): nonfinal full `1 MiB`, entries `<= 33,554,416 B` / `32 MiB`. Plan leaves (`64..=66`): `<= 8 MiB`, `repacked` `1..=32,768` units/source, strictly ascending across list. | Reject anchor candidate / reclamation plan (`Corrupted`). | §6.4, §7.6 |
| `CFSSTOP\n` stop notice (`u/`) | Fixed `184 B` (`format = 1`, `h = 40`, `required_format >= 2`), authenticated against verified Format-1 anchor `A_h` requiring `candidate_hash32 == hash(A_h)`, `A_h.upgrade_to_format == required_format`, and `signer ∈ required_signers(A_h)` | Notices pointing to ordinary anchors (`upgrade_to_format == 0`), mismatched `required_format` or `candidate_hash32`, non-voters, or heights above the verified Format-1 chain are **silently skipped** (anti-poisoning). Verified authorized upgrade notice (or reaching `A_h` with `upgrade_to_format >= 2`) stops publishing and reports **`Unsupported`**. | §6.5, §8, §10 |
| Live future-clock guard (`SIGNING_CLOCK_TOLERANCE_MS`) | `300,000 ms` (5 minutes) ahead of `local_now_ms` | Live synchronizing nodes defer (`Wait`) unanchored remote segments exceeding `local_now_ms + 300,000 ms` (never merging them into frontier/`author_list`), and live voters defer signing candidates whose `finalized_epoch_ms` or cut times exceed `local_now_ms + 300,000 ms`. Anchored cuts and offline cold readers (`recover.py`) are wall-clock-free. | §6.1, §7.6 |

### 2.2 Writer-only & local implementation policies

Readers MUST NOT enforce any policy below; implementations may tune them freely without changing Format 1.

| Policy | Current value | Notes | Basis |
| --- | --- | --- | --- |
| Deterministic `CFSPAGE\n` nonce | `keyed_hash(index_key, "cipherfs page nonce v1" ‖ 0x00 ‖ aad ‖ plaintext)[0..24]` | Makes identical pages converge to identical `k/` names across devices; readers authenticate any stored 24-byte nonce. | §6.4 |
| Content-defined shard cutting | `SHARD_CDC_MIN_BYTES = 256 KiB`, `SHARD_CDC_MASK = 0x3ff` (1 in 1,024 keys past min), hard cut before `8 MiB` | Localizes shard rewrites on insert/remove so unchanged shards keep identical `k/` names; readers accept any valid shard boundary. | §6.4 |
| File chunking | FastCDC `1 MiB` min / `4 MiB` avg / `8 MiB` max (or fixed) | Readers read whatever `UnitRef` sequence is stored. | §1, §3.1 |
| Pack target sizes & staging budget | Regular packs `4 MiB` min / `6 MiB` target / `8 MiB` max; `PACK_LENGTH_UPPER_BOUND_BYTES = 20 MiB + 40 B`; `MAX_TOTAL_OPEN_PACK_BYTES = 128 MiB` | Readers accept any valid pack `1..=32 MiB`. | §5.4, §7.2 |
| Compression heuristic (scheme 2) | Zstandard level 3; keep when frame `<= floor(9 × P / 10)`; for units `>= 64 KiB`, sample three `16 KiB` windows and skip full attempt when samples keep `>= 95%` | Readers accept any valid single-frame scheme-2 copy shorter than plaintext. | §5.4 |
| Unrevoked member admission cap | `16,384` unrevoked members; writer holds back foreign segments at `16,384 − 1,024` listed authors | Protects anchor quorum (`<= 16,384` voters). Readers allow temporary post-partition merges above `16,384` (anchoring resumes after revocations). | §7.3 |
| `SyncPosition` anti-ping-pong folding | Fold `[1, s]` when `s < base_cut[a]`; fold `(base_cut[a], s]` or `base_cut[a]` when `s >= base_cut[a]`; pick shorter `rest_at_base` at seal time | Prevents ping-pong re-emission on vote/position segments while keeping cold/warm expansion 100% deterministic. | §7.6 |
| `readable_content_schemes` activation | Enable scheme `>= 3` only when present in the intersection across all `active(C)` members at the admitted anchor cut (including `ACCESS_ROLE_READ_ONLY`, excluding revoked/dormant) | Writer rollout gate; readers open any scheme they implement and skip/report `Unsupported` otherwise. | §10 |
| Anchor proposal cadence & per-plan budget | `24 h` default (`8 GiB/day`, `512 verdicts/day`) or `1 h` application profile (`192 GiB/day`, `12,288 verdicts/day`); `4 GiB` survivor planning budget per plan | Local configuration; only the `8 GiB` and `512` per-anchor ceilings are shared format rules. | §7.6 |
| Writer-default metadata caps | Attributes `<= 4,096 B`; `VaultPolicy` `<= 256` patterns (`<= 1,024 B`), `<= 8` rule-file names; `MemberRecord` `name` & `owner_label` `<= 256 B` | Readers accept the larger shared bounds (`65,536 B` attributes; `1,024 × 4,096 B` / `64` rule files; `1,024 B` member labels). | §7.1, §7.4 |
| Atomic batch segment payload budget | `31 MiB` payload per segment before splitting into `BatchPart`s | Local split point within `33,554,416 B` `MAX_SEGMENT_BYTES`. | §6.1 |
| Local authority proof & sync budgets | Authority proof default `33,554,416 B` (configurable up to `512 MiB`, `LogicalArtifactLimits` default `1,048,575` entries / `recover.py` `1,048,576`); re-send scan pass `64` segments; cloud upload backlog `4 GiB` | Local resource limits (exceeding reports a local resource error, not format corruption). | Implementation |

---

## 3. Measured real-encoder Format-1 sizes

All byte counts below were measured with the real Format-1 encoders and are pinned by `core::index::limit_measurements::format_limit_measurements_hold`, `author_list_and_lifetime_measurements_hold`, and `format_version_record_canonical_upper_bound`. Any wire-encoding change breaks those tests immediately.

### Pack locators, versions and manifest pages

| Message / object | Measured size | Notes |
| --- | ---: | --- |
| `PackLocator` — 1 group, `32,768 × 41 B` units, slot `1` | `1,507,010 B` msg / `1,507,014 B` record | Fits `3 MiB` reserve |
| `PackLocator` — 1 group, `32,768 × 600 B` units, slot `2^40` | `1,569,431 B` msg / `1,569,435 B` record | Fits `3 MiB` reserve |
| `PackLocator` — 1 group, `32,768 × 1,024 B` units, slot `2^40` | `1,570,891 B` msg / `1,570,895 B` record | Full `32 MiB` pack; fits `3 MiB` reserve |
| `PackLocator` — `32,768` groups (epochs), root subtree, `41 B` units | `2,883,222 B` msg / `2,883,227 B` record | Fits `3 MiB` reserve (`3,145,728 B`) |
| `PackLocator` — `32,768` groups (epoch + explicit subtree), `41 B` units | `3,473,046 B` msg / `3,473,051 B` record | Exceeds `3 MiB` reserve; writer seals earlier |
| `VersionBody` — small 1-unit file, new file (`0` parents) | `104 B` preimage / `106 B` record | `docs/note.txt`, `text/plain`, `1,000 B` unit |
| `VersionBody` — small 1-unit file, `1` parent | `142 B` preimage / `145 B` record | `+38 B` per parent digest |
| `VersionBody` — content root, `1` parent | `137 B` preimage / `140 B` record | Independent of file size |
| `VersionBody` — rename with content root, `1` parent | `140 B` preimage / `143 B` record | Rename references existing content root (`O(1)`) |
| `VersionBody` — largest practical (`12,288 B` path, `255 B` type, `1,427` attrs), `16,384` parents | `645,017 B` preimage / `645,021 B` record | Theoretical canonical upper bound over known fields (4 KiB writer attrs): **`645,870 B`** |
| `ManifestLeaf` (`4,096` units of `16 MiB`) | `184,320 B` canonical / `184,324 B` record | `184,363 B` as shard element |
| `ManifestRoot` (`65,536` leaf digests) | `2,490,368 B` canonical / `2,490,373 B` record | `2,490,413 B` as shard element (`< 8 MiB` page) |

### Anchors, checkpoints and author lists

| Message / object | Measured size | Notes |
| --- | ---: | --- |
| Anchor per author at seq `2^20` | `78 B` frontier / `82 B` authority tip | Repeated-field element bytes |
| Anchor per author at seq `2^32` | `80 B` frontier / `86 B` authority tip | Repeated-field element bytes |
| Anchor per author at `u64::MAX` | `85 B` frontier / `96 B` authority tip | Worst-case `181 B`/author |
| `AnchorCandidate` largest measured sample (`16,384` authors at `u64::MAX`, 128 inline generations and 3 bitmap lists, `512` verdicts, `upgrade_to_format = u32::MAX`) | `3,013,238 B` canonical / `3,013,244 B` record | Below the `WORST_CANDIDATE_BYTES` estimate (`3,014,416 B` covering 128 `CompactedGeneration`s); fits the `3 MiB` (`3,145,728 B`) reserve with `132,484 B` spare |
| `AnchorPlanDecision` | `76 B` | Repeated-field element bytes |
| `AnchorVote` / archived `AnchorVoteProof` | `148 B` vote / `106 B` proof (`108 B` as field) | Well under `1,024 B` vote ceiling |
| `CheckpointAttestation` (`{ Digest manifest_hash = 1; }`) | `38 B` message / `41 B` record (field `112`) | Constant `O(1)`, independent of author count |
| `CheckpointAuthorCommitment` max (single `2,048 B` LtHash across kinds `1..=5`) | `2,216 B` | Hashed into `CheckpointAuthorRoot`, never stored as object |
| `SegmentContext.author_list` (`10` / `250` / `1,000` active at seq `2^20`) | `702 B` / `19,422 B` / `77,922 B` | `9` / `249` / `999` other active authors |
| `SegmentContext.author_list` (`10` active + `1,000` revoked) | `702 B` post-anchor vs `78,702 B` complete | Revoked/dormant/idle authors drop out after an anchor |
| `CheckpointManifest` per lifetime author & capacity | `232 B`/author (`85 B` cut + `96 B` tip + `51 B` root) | Fixed overhead `<= 4,320 B`; holds `144,612` authors (`> 98,304` limit) |

---

## 4. Long-term steady-state growth

The table below separates state that grows permanently with vault history from state that is pruned inside `base_anchor` ([FORMAT.md](../FORMAT.md) §6.4) so steady-state checkpoints scale with live data rather than churn.

| Component | Long-term growth rate | Pruning / compaction mechanism |
| --- | --- | --- |
| Deleted files whose sole head is a tombstone | **`~140–190 B` per deleted file** (remains in `Entries`) | A sole tombstone head is still a head of its `FileId` and is never retired into `compacted_versions`, so it stays in `Entries` (keeping deletion state permanent across sync and checkpoints). |
| Compacted retired `Entries` (`compacted_versions`, `PageKind = 33`) | **`49 B` per retired `VersionId`** (`21,399` entries / `1,048,559 B` per leaf; `~49 MB` per `1,000,000` retired versions) | Once retired at `base_anchor`, the original `VersionBody` and unreachable `ManifestPages` are pruned from checkpoints; only the `49 B` `(VersionId32 ‖ FileId16 ‖ u8(entry_class))` record remains in Fenwick binary-carry generations (`<= 64` generations), keeping lineage validation 100% identical to live parents. |
| Compacted dead `Locators` (`compacted_packs`, `PageKind = 37`) | **`80 B` per dead pack `PackId80`** (`13,107` packs / `1,048,564 B` per leaf; `~8 MB` per `100,000` dead packs) | Once released with zero live referencing units at `base_anchor`, the `PackLocator` (up to `1.57 MB` for a full `32,768`-unit small-file pack — a **`~20,000×` reduction**) and unreferenced `SegmentDescriptors` are pruned from checkpoints; only the `80 B` `PackId80` remains in Fenwick generations to preserve `(author, slot)` uniqueness and slow-store `dead_packs` verification. |
| Decided retirements (`IndexRecordBody.retirement`, `RetirementCancellation`) | **`0 B` steady-state** (pruned inside `base_anchor`) | Single-shot retirement (§7.5) marks `retired_bitmap_pages` directly with no persistent per-pair retirement-selection list. Decided proposals with no remaining selected targets are pruned from `Retirements`. |
| Superseded `SyncPosition`s, completed `ReclamationPlan`/`ReclamationCompleted`, pre-base `CheckpointAttestation`/`AnchorCandidate`/`AnchorVote` | **`0 B` steady-state** (pruned inside `base_anchor`) | Omitted inside `base_anchor`'s cut per [FORMAT.md](../FORMAT.md) §6.4. |
| Active bitmaps (`PageKind = 34, 35, 36`) | **`1 bit` per surviving uncompacted item** (`1 MiB` chunk = `8,388,608` items) | Scales strictly with surviving `Entries` (`34` head, `35` retired) and surviving `Locators` (`36` released); shrinks as retired versions and dead packs are pruned. |
| `authority_archive_pages` (`PageKind = 48`) | Grows only with authority segments (`16..=79`) and ordinary segments named by `MemberDormant.last_position` | Exact bidirectional membership (§6.4); ordinary data traffic never enters `authority_archive_pages`. |
| `anchor_archive_pages` (`PageKind = 49`) | One `AnchorArchive` per anchor height (`AnchorCandidate` + `108 B`/voter `AnchorVoteProof`) | Scales with anchor cadence and active voter count (~`3.2 KB`/anchor at 10 active authors ≈ `1.2 MB`/year daily; ~`74 KB`/anchor at 250 active authors ≈ `27 MB`/year daily). |
| Checkpoint shards (`PageKind = 1, 2`) | Proportional to live uncompacted entries & locators; per-anchor delta proportional to mutated keys | CDC shard cutting and deterministic page nonces let unchanged shards keep identical `k/` names across anchors. |
| Cross-format upgrade guardrail (`u/` `CFSSTOP\n`, sealing `M_seal` + archives, covering `CFSRCVR\n`) | One sealing boundary snapshot per cross-format upgrade (`Format N -> Format N+1`) | Permanently retained on each store while its `CFSSTOP\n` exists in `u/` (`M_seal` with `base_anchor = hash(A_h)`, its `authority_archive_pages` and `anchor_archive_pages` including `PageKind = 16` branches, plus at least one covering `CFSRCVR\n` opening all required epochs including `epoch_0`; §6.5, §10); ordinary `i/`, `p/`, and `catalogue_root` data shards are still reclaimed normally. |
