//! Bounded checkpoint shards (`PageKind::Shard = 1`) and portable LtHash-2048-16
//! contribution commitments (`FORMAT.md §6.4`).

use super::{KeyEpoch, VaultId, VersionId};
use crate::core::format::{
    labels,
    page_frame::{self, PageKind},
};
use crate::core::wire::generated as pb;
use crate::core::{Error, Result};
use prost::Message;
use zeroize::Zeroizing;

/// Fixed number of bytes in the LtHash-2048-16 state (1,024 little-endian `u16` lanes).
pub const COMMITMENT_STATE_BYTES: usize = 2_048;
/// Hard format limit of one `CFSPAGE\n` shard, including frame and AEAD tag (8 MiB).
pub const SHARD_MAX_BYTES: usize = page_frame::PAGE_MAX_BYTES;
/// Fixed admission headroom matching `FORMAT.md §6.1` (`8,384,451` B inside 8 MiB `CFSPAGE\n`).
const ADMISSION_HEADROOM_BYTES: usize = 4_036;
const FIXED_OVERHEAD_BYTES: usize = page_frame::OVERHEAD_BYTES;
/// Largest encoded contribution that segment admission accepts (`8,384,451` B).
pub const CONTRIBUTION_ADMISSION_MAX_BYTES: usize =
    contribution_admission_max_bytes(SHARD_MAX_BYTES, ADMISSION_HEADROOM_BYTES);

/// Writer-only content-defined shard cutting minimum target (256 KiB).
pub const SHARD_CDC_MIN_BYTES: usize = 256 * 1024;
/// Writer-only content-defined shard cutting mask (1 in 1,024 keys past minimum).
pub const SHARD_CDC_MASK: u32 = 0x3ff;

const HASH_ALG_BLAKE3: u32 = 1;

/// Compute the maximum encoded `CheckpointContribution` size fitting inside a shard
/// with `headroom_bytes` reserved.
pub const fn contribution_admission_max_bytes(shard_bytes: usize, headroom_bytes: usize) -> usize {
    const fn varint_len(mut value: usize) -> usize {
        let mut length = 1;
        while value >= 0x80 {
            value >>= 7;
            length += 1;
        }
        length
    }
    let room = shard_bytes - FIXED_OVERHEAD_BYTES - headroom_bytes;
    let mut bytes = room - 1 - varint_len(room);
    while 1 + varint_len(bytes + 1) + bytes < room {
        bytes += 1;
    }
    bytes
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Closed Format-1 checkpoint contribution kind registry (`FORMAT.md §6.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
pub enum ContributionKind {
    /// Immutable original `VersionRecord` inputs (44 B key).
    Entries = 1,
    /// Immutable original `PackLocator` inputs (44 B key).
    Locators = 2,
    /// Segment descriptors (`40 B` key, or `proof_source` alone for tags `112..=116`).
    SegmentDescriptors = 3,
    /// Immutable original `SyncPosition` inputs (44 B key).
    Positions = 4,
    /// Immutable original `RetirementRecord` and `RetirementCancellation` inputs (44 B key).
    Retirements = 5,
    /// Content-manifest pages (`32 B` digest key), outside author commitments.
    ManifestPages = 6,
}

impl ContributionKind {
    /// Exact required logical key width in bytes for this contribution kind.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Entries | Self::Locators | Self::Positions | Self::Retirements => 44,
            Self::SegmentDescriptors => 40,
            Self::ManifestPages => 32,
        }
    }

    /// Whether this kind is part of per-author LtHash commitments (kinds 1..=5).
    pub const fn is_author_scoped(self) -> bool {
        !matches!(self, Self::ManifestPages)
    }
}

impl TryFrom<u32> for ContributionKind {
    type Error = Error;
    fn try_from(value: u32) -> Result<Self> {
        match value {
            1 => Ok(Self::Entries),
            2 => Ok(Self::Locators),
            3 => Ok(Self::SegmentDescriptors),
            4 => Ok(Self::Positions),
            5 => Ok(Self::Retirements),
            6 => Ok(Self::ManifestPages),
            _ => Err(invalid("Unknown checkpoint contribution kind")),
        }
    }
}

/// One immutable logical input. Original value bytes are never re-encoded here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contribution {
    key: Vec<u8>,
    value: Vec<u8>,
    commit_time_ms: u64,
}

impl Contribution {
    /// Project one version from an already signature-verified original segment.
    pub(in crate::core) fn from_version(segment: &super::Segment, ordinal: u32) -> Result<Self> {
        segment.validate_record_bodies()?;
        Self::from_verified_version(segment, ordinal)
    }

    pub(in crate::core) fn from_verified_version(
        segment: &super::Segment,
        ordinal: u32,
    ) -> Result<Self> {
        let index = ordinal as usize;
        let Some(super::IndexRecord::Version(_)) = segment.records.get(index) else {
            return Err(invalid(
                "Checkpoint entry source is not an original version",
            ));
        };
        let commit = segment.record_commit(index)?;
        let mut key = Vec::with_capacity(44);
        key.extend_from_slice(&segment.device.0);
        key.extend_from_slice(&segment.seq.to_be_bytes());
        key.extend_from_slice(&ordinal.to_be_bytes());
        let input = Self::original_record_input(segment, ordinal)?;
        Self::new(key, input, commit.commit_time_ms)
    }

    /// Canonical `IndexRecord { body, committed_epoch_ms }` bytes.
    pub(in crate::core) fn original_record_input(
        segment: &super::Segment,
        ordinal: u32,
    ) -> Result<Vec<u8>> {
        let index = ordinal as usize;
        let commit = segment.record_commit(index)?;
        let input = pb::IndexRecord {
            body: segment.record_body(index)?.body().to_vec(),
            committed_epoch_ms: commit.commit_time_ms,
        };
        Ok(input.encode_to_vec())
    }

    /// Encoded length of the checkpoint contribution of one original record.
    pub(in crate::core) fn original_record_contribution_encoded_len(
        segment: &super::Segment,
        ordinal: u32,
        key_bytes: usize,
    ) -> Result<usize> {
        let body_bytes = segment.record_body(ordinal as usize)?.body().len();
        let commit = segment.record_commit(ordinal as usize)?;
        let time_bytes = if commit.commit_time_ms == 0 {
            0
        } else {
            1 + prost::encoding::encoded_len_varint(commit.commit_time_ms)
        };
        let value_bytes = Self::bytes_field_len(body_bytes) + time_bytes;
        Ok(Self::encoded_len_for(key_bytes, value_bytes))
    }

    /// Encoded length of any contribution with this key and value length.
    pub(in crate::core) fn encoded_len_for_lengths(key_bytes: usize, value_bytes: usize) -> usize {
        Self::encoded_len_for(key_bytes, value_bytes)
    }

    /// Retain an immutable canonical input and its original signed commit time.
    pub fn new(key: Vec<u8>, value: Vec<u8>, commit_time_ms: u64) -> Result<Self> {
        if key.is_empty()
            || value.is_empty()
            || key
                .len()
                .checked_add(value.len())
                .is_none_or(|n| n > SHARD_MAX_BYTES)
        {
            return Err(invalid("Checkpoint contribution is empty or too large"));
        }
        Ok(Self {
            key,
            value,
            commit_time_ms,
        })
    }

    /// Fixed-width logical key (44 B record, 40 B segment descriptor, 32 B manifest page).
    pub fn key(&self) -> &[u8] {
        &self.key
    }
    /// Exact canonical value bytes.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
    /// Original immutable signed commit (or sealing) time, 0 for manifest pages.
    pub fn commit_time_ms(&self) -> u64 {
        self.commit_time_ms
    }

    /// A manifest page as a contribution: 32-byte digest key, `u8(1|2) ‖ canonical_bytes`.
    pub(in crate::core) fn manifest_page(
        page: &crate::core::index::manifest::ManifestPage,
    ) -> Result<Self> {
        let kind = if page.is_root() { 2 } else { 1 };
        Self::new(
            page.digest()?.to_vec(),
            [&[kind][..], &page.canonical_bytes()?].concat(),
            0,
        )
    }

    /// The page this contribution carries, checked against its digest key.
    pub(in crate::core) fn page(&self) -> Result<crate::core::index::manifest::ManifestPage> {
        use crate::core::index::manifest::ManifestPage;
        let page = match self.value.split_first() {
            Some((1, bytes)) => ManifestPage::decode_leaf(bytes)?,
            Some((2, bytes)) => ManifestPage::decode_root(bytes)?,
            _ => return Err(invalid("Invalid checkpoint manifest page")),
        };
        if self.commit_time_ms != 0 || page.digest()?.as_slice() != self.key.as_slice() {
            return Err(invalid("Checkpoint manifest page differs from its key"));
        }
        Ok(page)
    }

    /// The version identity and content root of a manifest-backed original.
    pub(in crate::core) fn manifest_version(&self) -> Result<Option<(VersionId, [u8; 32])>> {
        let record = self.record_input()?;
        let body: pb::IndexRecordBody = crate::core::wire::decode_message(&record.body)?;
        let Some(pb::index_record_body::Kind::Version(wire)) = body.kind else {
            return Ok(None);
        };
        let version = crate::core::wire::records::decode_version_preimage(&wire)?;
        let Some(pb::version_body::Version::Content(content)) = version.version else {
            return Ok(None);
        };
        Ok(
            match crate::core::index::manifest::content_ref_from_proto(content.content.as_ref())? {
                crate::core::index::manifest::ContentRef::Root(root) => {
                    let id = VersionId(blake3::derive_key(labels::VERSION_ID, &wire));
                    Some((id, root))
                }
                _ => None,
            },
        )
    }

    pub(in crate::core) fn record_input(&self) -> Result<pb::IndexRecord> {
        let original: pb::IndexRecord = crate::core::wire::decode_message(&self.value)?;
        if original.encode_to_vec() != self.value {
            return Err(invalid("Noncanonical checkpoint record input"));
        }
        Ok(original)
    }

    fn to_proto(&self) -> pb::CheckpointContribution {
        pb::CheckpointContribution {
            key: self.key.clone(),
            value: self.value.clone(),
        }
    }

    pub(in crate::core) fn encoded_len(&self) -> usize {
        Self::encoded_len_for(self.key.len(), self.value.len())
    }

    fn bytes_field_len(bytes: usize) -> usize {
        if bytes == 0 {
            0
        } else {
            1 + prost::length_delimiter_len(bytes) + bytes
        }
    }

    fn encoded_len_for(key_bytes: usize, value_bytes: usize) -> usize {
        Self::bytes_field_len(key_bytes) + Self::bytes_field_len(value_bytes)
    }
}

/// Portable additive LtHash-2048-16 state bound to one vault and genesis hash.
/// Format 1 sums all author-scoped contributions across kinds `1..=5` into a
/// single 2,048-byte LtHash per author (`FORMAT.md §6.4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LtHashState {
    vault_id: VaultId,
    genesis_hash: [u8; 32],
    state: [u8; COMMITMENT_STATE_BYTES],
}

impl LtHashState {
    /// Create an empty (all-zero) LtHash-2048-16 state for `vault_id` and `genesis_hash`.
    pub fn empty(vault_id: VaultId, genesis_hash: [u8; 32]) -> Self {
        Self {
            vault_id,
            genesis_hash,
            state: [0; COMMITMENT_STATE_BYTES],
        }
    }

    /// Reconstruct an LtHash-2048-16 state from raw state bytes bound to `vault_id` and `genesis_hash`.
    pub fn from_state(
        vault_id: VaultId,
        genesis_hash: [u8; 32],
        state: [u8; COMMITMENT_STATE_BYTES],
    ) -> Self {
        Self {
            vault_id,
            genesis_hash,
            state,
        }
    }

    /// Raw 2,048-byte LtHash-2048-16 state.
    pub fn state(&self) -> &[u8; COMMITMENT_STATE_BYTES] {
        &self.state
    }

    /// 2,048-byte BLAKE3 `derive_key` XOF element for `(kind, key, value)`:
    /// `derive_key_xof("cipherfs contribution v1", VaultId16 ‖ u32be(1) ‖ genesis_hash32 ‖ u32be(kind) ‖ u32be(len(key)) ‖ key ‖ u32be(len(value)) ‖ value)`.
    pub fn element(
        &self,
        kind: ContributionKind,
        value: &Contribution,
    ) -> [u8; COMMITMENT_STATE_BYTES] {
        let mut hasher = blake3::Hasher::new_derive_key(labels::CONTRIBUTION);
        hasher.update(&self.vault_id.0);
        hasher.update(&HASH_ALG_BLAKE3.to_be_bytes());
        hasher.update(&self.genesis_hash);
        hasher.update(&(kind as u32).to_be_bytes());
        hasher.update(&crate::core::helpers::length_u32be(value.key.len()));
        hasher.update(&value.key);
        hasher.update(&crate::core::helpers::length_u32be(value.value.len()));
        hasher.update(&value.value);
        let mut output = [0; COMMITMENT_STATE_BYTES];
        hasher.finalize_xof().fill(&mut output);
        output
    }

    /// Add one contribution's LtHash element into this state.
    pub fn insert(&mut self, kind: ContributionKind, value: &Contribution) {
        self.apply(&self.element(kind, value), false);
    }

    /// Subtract one contribution's LtHash element from this state.
    pub fn remove(&mut self, kind: ContributionKind, value: &Contribution) {
        self.apply(&self.element(kind, value), true);
    }

    /// Add another LtHash state from the same vault and genesis domain into this state.
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        if self.vault_id != other.vault_id || self.genesis_hash != other.genesis_hash {
            return Err(invalid(
                "Cannot merge LtHash states across different vaults",
            ));
        }
        self.apply(&other.state, false);
        Ok(())
    }

    fn apply(&mut self, input: &[u8; COMMITMENT_STATE_BYTES], subtract: bool) {
        for (target, element) in self.state.chunks_exact_mut(2).zip(input.chunks_exact(2)) {
            let current = u16::from_le_bytes([target[0], target[1]]);
            let amount = u16::from_le_bytes([element[0], element[1]]);
            let result = if subtract {
                current.wrapping_sub(amount)
            } else {
                current.wrapping_add(amount)
            };
            target.copy_from_slice(&result.to_le_bytes());
        }
    }
}

/// Captured bounds and writer-only content-defined cutting thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardLimits {
    /// Maximum complete physical shard size in bytes (`<= 8 MiB`).
    pub shard_max_bytes: usize,
    /// Writer-only minimum payload bytes before cutting on a key-hash boundary.
    pub cdc_min_bytes: usize,
    /// Writer-only bitmask applied to the first 32 bits of `blake3(key)` for cutting.
    pub cdc_mask: u32,
}

impl Default for ShardLimits {
    fn default() -> Self {
        Self {
            shard_max_bytes: SHARD_MAX_BYTES,
            cdc_min_bytes: SHARD_CDC_MIN_BYTES,
            cdc_mask: SHARD_CDC_MASK,
        }
    }
}

impl ShardLimits {
    pub(in crate::core) fn validate(self) -> Result<()> {
        if self.shard_max_bytes <= FIXED_OVERHEAD_BYTES || self.shard_max_bytes > SHARD_MAX_BYTES {
            return Err(invalid("Checkpoint shard limits are out of range"));
        }
        Ok(())
    }
}

/// Index keys a checkpoint reader holds, by epoch.
pub trait IndexKeyring {
    /// Index key of `epoch`.
    fn index_key(&self, epoch: KeyEpoch) -> Option<Zeroizing<[u8; 32]>>;
}

impl IndexKeyring for [u8; 32] {
    fn index_key(&self, _: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        Some(Zeroizing::new(*self))
    }
}

impl IndexKeyring for Zeroizing<[u8; 32]> {
    fn index_key(&self, _: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        Some(Zeroizing::new(**self))
    }
}

impl<K: std::ops::Deref<Target = [u8; 32]>> IndexKeyring
    for std::collections::BTreeMap<KeyEpoch, K>
{
    fn index_key(&self, epoch: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        self.get(&epoch).map(|key| Zeroizing::new(**key))
    }
}

/// Index keys looked up by epoch through a fallible accessor.
pub(in crate::core) struct EpochKeys<F>(pub F);

impl<F, K> IndexKeyring for EpochKeys<F>
where
    F: Fn(KeyEpoch) -> Result<K>,
    K: Into<Zeroizing<[u8; 32]>>,
{
    fn index_key(&self, epoch: KeyEpoch) -> Option<Zeroizing<[u8; 32]>> {
        (self.0)(epoch).ok().map(Into::into)
    }
}

fn original_commit_time(
    kind: ContributionKind,
    position: &[u8],
    value: &[u8],
    keys: &(impl IndexKeyring + ?Sized),
) -> Result<u64> {
    if kind == ContributionKind::ManifestPages {
        return Ok(0);
    }
    if kind == ContributionKind::SegmentDescriptors {
        let source = super::checkpoint_inputs::expand_segment_input(position, value, &|epoch| {
            keys.index_key(epoch)
        })?;
        let context: pb::SegmentContext = crate::core::wire::decode_message(&source.context)?;
        return Ok(context.sealed_epoch_ms);
    }
    let record: pb::IndexRecord = crate::core::wire::decode_message(value)?;
    Ok(record.committed_epoch_ms)
}

#[cfg(test)]
pub(in crate::core) fn test_contribution(
    key: Vec<u8>,
    body: Vec<u8>,
    time_ms: u64,
) -> Result<Contribution> {
    let input = pb::IndexRecord {
        body,
        committed_epoch_ms: time_ms,
    };
    Contribution::new(key, input.encode_to_vec(), time_ms)
}

fn checked_inputs(kind: ContributionKind, inputs: &[Contribution]) -> Result<()> {
    if inputs.is_empty() {
        return Err(invalid("Checkpoint shard must be nonempty"));
    }
    let expected_key_len = kind.key_len();
    let mut previous = None;
    for input in inputs {
        if input.key().len() != expected_key_len
            || previous.is_some_and(|key: &[u8]| key >= input.key())
        {
            return Err(invalid(
                "Checkpoint shard keys must have fixed width and be strictly ascending",
            ));
        }
        previous = Some(input.key());
    }
    Ok(())
}

/// One completed physical shard (`PageKind::Shard = 1`) and its range metadata.
#[derive(Debug)]
pub struct SealedShard {
    /// Contribution kind carried by every entry in this shard.
    pub kind: ContributionKind,
    /// Key epoch under which this shard is sealed.
    pub epoch: KeyEpoch,
    /// Smallest logical contribution key in this shard.
    pub first_key: Vec<u8>,
    /// Largest logical contribution key in this shard.
    pub last_key: Vec<u8>,
    /// Number of contributions sealed in this shard.
    pub count: u64,
    /// Complete sealed `CFSPAGE\n` shard bytes.
    pub bytes: Vec<u8>,
}

/// Streaming writer for one `ContributionKind` using content-defined key-hash cutting.
pub struct ShardWriter<'a> {
    vault: VaultId,
    kind: ContributionKind,
    epoch: KeyEpoch,
    keys: &'a dyn IndexKeyring,
    limits: ShardLimits,
    inputs: Vec<Contribution>,
    input_length_bytes: usize,
    previous_key: Option<Vec<u8>>,
}

impl<'a> ShardWriter<'a> {
    /// Create a streaming shard writer for `kind` sealed under `epoch` within `limits`.
    pub fn new(
        vault: VaultId,
        kind: ContributionKind,
        epoch: KeyEpoch,
        keys: &'a dyn IndexKeyring,
        limits: ShardLimits,
    ) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            vault,
            kind,
            epoch,
            keys,
            limits,
            inputs: Vec::new(),
            input_length_bytes: 0,
            previous_key: None,
        })
    }

    fn fits(&self, input_length_bytes: usize) -> Result<bool> {
        let total = FIXED_OVERHEAD_BYTES
            .checked_add(input_length_bytes)
            .ok_or_else(|| invalid("Checkpoint shard size overflow"))?;
        Ok(total <= self.limits.shard_max_bytes)
    }

    fn is_cdc_boundary(&self, key: &[u8]) -> bool {
        if self.input_length_bytes < self.limits.cdc_min_bytes {
            return false;
        }
        let hash = blake3::hash(key);
        let word = u32::from_be_bytes([
            hash.as_bytes()[0],
            hash.as_bytes()[1],
            hash.as_bytes()[2],
            hash.as_bytes()[3],
        ]);
        (word & self.limits.cdc_mask) == 0
    }

    fn flush_current(&mut self) -> Result<SealedShard> {
        let bytes = seal_shard(
            self.vault,
            self.kind,
            self.epoch,
            self.keys,
            &self.inputs,
            self.limits,
        )?;
        let first_key = self
            .inputs
            .first()
            .ok_or_else(|| invalid("Empty shard flush"))?
            .key()
            .to_vec();
        let last_key = self
            .inputs
            .last()
            .ok_or_else(|| invalid("Empty shard flush"))?
            .key()
            .to_vec();
        let count = self.inputs.len() as u64;
        self.inputs.clear();
        self.input_length_bytes = 0;
        Ok(SealedShard {
            kind: self.kind,
            epoch: self.epoch,
            first_key,
            last_key,
            count,
            bytes,
        })
    }

    /// Add one contribution in strictly ascending key order. May emit 0, 1, or 2
    /// completed shards (forced cut before adding + CDC cut after adding).
    pub fn push(&mut self, input: Contribution) -> Result<Vec<SealedShard>> {
        if input.key().len() != self.kind.key_len()
            || self
                .previous_key
                .as_ref()
                .is_some_and(|key| key.as_slice() >= input.key())
        {
            return Err(invalid(
                "Streaming checkpoint input is out of order or wrong key width",
            ));
        }
        let n = input.encoded_len();
        let length = 1 + prost::encoding::encoded_len_varint(n as u64) + n;
        if !self.fits(length)? {
            return Err(invalid("Checkpoint input cannot fit in one shard"));
        }
        let mut emitted = Vec::new();
        let next = self
            .input_length_bytes
            .checked_add(length)
            .ok_or_else(|| invalid("Checkpoint shard size overflow"))?;
        if !self.inputs.is_empty() && !self.fits(next)? {
            emitted.push(self.flush_current()?);
        }
        let key_copy = input.key.clone();
        self.previous_key = Some(key_copy.clone());
        self.input_length_bytes += length;
        self.inputs.push(input);
        if self.is_cdc_boundary(&key_copy) {
            emitted.push(self.flush_current()?);
        }
        Ok(emitted)
    }

    /// Flush any remaining inputs as the final shard.
    pub fn finish(mut self) -> Result<Option<SealedShard>> {
        if self.inputs.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.flush_current()?))
    }
}

/// Seal one bounded `PageKind::Shard` (`1`) container with deterministic keyed nonce.
pub fn seal_shard(
    vault: VaultId,
    kind: ContributionKind,
    epoch: KeyEpoch,
    keys: &(impl IndexKeyring + ?Sized),
    inputs: &[Contribution],
    limits: ShardLimits,
) -> Result<Vec<u8>> {
    seal_shard_using_nonce(vault, kind, epoch, keys, inputs, limits, None)
}

pub(in crate::core) fn seal_shard_with_nonce(
    vault: VaultId,
    kind: ContributionKind,
    epoch: KeyEpoch,
    keys: &(impl IndexKeyring + ?Sized),
    inputs: &[Contribution],
    limits: ShardLimits,
    nonce: [u8; 24],
) -> Result<Vec<u8>> {
    seal_shard_using_nonce(vault, kind, epoch, keys, inputs, limits, Some(nonce))
}

fn seal_shard_using_nonce(
    vault: VaultId,
    kind: ContributionKind,
    epoch: KeyEpoch,
    keys: &(impl IndexKeyring + ?Sized),
    inputs: &[Contribution],
    limits: ShardLimits,
    nonce: Option<[u8; 24]>,
) -> Result<Vec<u8>> {
    limits.validate()?;
    let index_key = keys
        .index_key(epoch)
        .ok_or_else(|| Error::not_found("Checkpoint shard epoch key is unavailable"))?;
    let max_plaintext = limits
        .shard_max_bytes
        .checked_sub(FIXED_OVERHEAD_BYTES)
        .ok_or_else(|| invalid("Checkpoint shard limit too small"))?;
    checked_inputs(kind, inputs)?;
    let mut length = 0usize;
    for input in inputs {
        if original_commit_time(kind, input.key(), input.value(), keys)? != input.commit_time_ms() {
            return Err(invalid(
                "Checkpoint contribution commit time differs from its original",
            ));
        }
        let n = input.encoded_len();
        length = length
            .checked_add(1 + prost::encoding::encoded_len_varint(n as u64) + n)
            .ok_or_else(|| invalid("Checkpoint shard length overflow"))?;
        if length > max_plaintext {
            return Err(invalid("Checkpoint inputs exceed configured shard limit"));
        }
    }
    let payload = pb::CheckpointShardPayload {
        contributions: inputs.iter().map(Contribution::to_proto).collect(),
    };
    if payload.encoded_len() > max_plaintext {
        return Err(invalid("Checkpoint payload exceeds configured shard limit"));
    }
    let plaintext = Zeroizing::new(payload.encode_to_vec());
    let bytes =
        page_frame::seal_kind(vault, epoch, PageKind::Shard, &index_key, &plaintext, nonce)?;
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::shard(&bytes, "seal", plaintext.len(), 0);
    Ok(bytes)
}

/// Authenticate and open one `PageKind::Shard` (`1`) container.
pub fn open_shard(
    vault: VaultId,
    kind: ContributionKind,
    keys: &(impl IndexKeyring + ?Sized),
    bytes: &[u8],
    limits: ShardLimits,
) -> Result<(KeyEpoch, Vec<Contribution>)> {
    limits.validate()?;
    let header = page_frame::peek_header(bytes)?;
    if bytes.len() > limits.shard_max_bytes {
        return Err(invalid("Invalid checkpoint shard container length"));
    }
    let index_key = keys
        .index_key(header.key_epoch)
        .ok_or_else(|| Error::not_found("Checkpoint shard epoch key is unavailable"))?;
    let opened = page_frame::open_kind(vault, PageKind::Shard, bytes, &index_key)?;
    let payload: pb::CheckpointShardPayload = crate::core::wire::decode_message(&opened.plaintext)?;
    if payload.encode_to_vec() != *opened.plaintext {
        return Err(invalid("Noncanonical checkpoint shard payload"));
    }
    let inputs = payload
        .contributions
        .into_iter()
        .map(|p| {
            let time = original_commit_time(kind, &p.key, &p.value, keys)?;
            Contribution::new(p.key, p.value, time)
        })
        .collect::<Result<Vec<_>>>()?;
    checked_inputs(kind, &inputs)?;
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::shard(bytes, "verify", 0, inputs.len());
    Ok((header.key_epoch, inputs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_limit_matches_format_one_spec() -> Result<()> {
        assert_eq!(CONTRIBUTION_ADMISSION_MAX_BYTES, 8_384_451);
        let vault = VaultId([1; 16]);
        let epoch = KeyEpoch([5; 32]);
        let key = [4; 32];
        let limits = ShardLimits::default();
        let input = test_contribution(vec![1; 44], vec![3; 128], 1_000)?;
        let wire = seal_shard(
            vault,
            ContributionKind::Entries,
            epoch,
            &key,
            &[input.clone()],
            limits,
        )?;
        let (opened_epoch, opened) =
            open_shard(vault, ContributionKind::Entries, &key, &wire, limits)?;
        assert_eq!(opened_epoch, epoch);
        assert_eq!(opened, vec![input]);
        Ok(())
    }

    #[test]
    fn lthash_uses_derive_key_xof_and_wraps_lanes_independently() -> Result<()> {
        let a = Contribution::new(vec![1; 44], vec![3; 128], 1_000)?;
        let mut root = LtHashState::empty(VaultId([1; 16]), [2; 32]);
        let element = root.element(ContributionKind::Entries, &a);
        root.state.fill(255);
        root.insert(ContributionKind::Entries, &a);
        for (lane, value) in root.state.chunks_exact(2).zip(element.chunks_exact(2)) {
            assert_eq!(
                u16::from_le_bytes([lane[0], lane[1]]),
                u16::MAX.wrapping_add(u16::from_le_bytes([value[0], value[1]]))
            );
        }
        root.remove(ContributionKind::Entries, &a);
        assert_eq!(root.state, [255; COMMITMENT_STATE_BYTES]);
        assert_ne!(
            element,
            LtHashState::empty(VaultId([9; 16]), [2; 32]).element(ContributionKind::Entries, &a)
        );
        assert_ne!(
            element,
            LtHashState::empty(VaultId([1; 16]), [9; 32]).element(ContributionKind::Entries, &a)
        );
        assert_ne!(
            element,
            LtHashState::empty(VaultId([1; 16]), [2; 32]).element(ContributionKind::Locators, &a)
        );
        Ok(())
    }
}
