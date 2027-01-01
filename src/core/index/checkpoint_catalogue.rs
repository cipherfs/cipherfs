//! Streaming recursive checkpoint catalogues (`PageKind::Catalogue = 2`, `FORMAT.md §6.4`).

use super::checkpoint::{ContributionKind, IndexKeyring, SHARD_MAX_BYTES, ShardLimits, open_shard};
use super::{KeyEpoch, ObjectName, VaultId};
use crate::core::format::page_frame::{self, PageKind};
use crate::core::wire::{generated as pb, index as values, required};
use crate::core::{Error, Result};
use prost::Message;
use zeroize::Zeroizing;

mod build_cursor;
pub use build_cursor::CATALOGUE_BUILD_CURSOR_MAX_BYTES;

/// Maximum format fanout of one catalogue page (`FORMAT.md §6.4`).
pub const CATALOGUE_FANOUT_MAX_COUNT: usize = 128;
/// Hard tree depth limit (`FORMAT.md §6.4`).
pub const CATALOGUE_DEPTH_MAX_COUNT: u32 = 16;
/// Largest complete canonical leaf reference.
pub const CATALOGUE_REFERENCE_MAX_BYTES: usize = 256;
const HEADER_OVERHEAD_BYTES: usize = page_frame::OVERHEAD_BYTES;
/// Maximum local cursor bytes, independent of catalogue length.
pub const CATALOGUE_CURSOR_MAX_BYTES: usize =
    (CATALOGUE_DEPTH_MAX_COUNT as usize + 1) * 512 + CATALOGUE_REFERENCE_MAX_BYTES + 1_024;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Configured resource limits, all bounded by format maxima.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogueLimits {
    /// Maximum complete encrypted page bytes (`<= 8 MiB`).
    pub page_max_bytes: usize,
    /// Maximum children in a page (`2..=128`).
    pub fanout_max_count: usize,
    /// Maximum number of directory pages on a root-to-leaf path (`1..=16`).
    pub depth_max_count: u32,
}

impl Default for CatalogueLimits {
    fn default() -> Self {
        Self {
            page_max_bytes: SHARD_MAX_BYTES,
            fanout_max_count: CATALOGUE_FANOUT_MAX_COUNT,
            depth_max_count: CATALOGUE_DEPTH_MAX_COUNT,
        }
    }
}

impl CatalogueLimits {
    fn validate(self) -> Result<()> {
        if self.page_max_bytes <= HEADER_OVERHEAD_BYTES
            || self.page_max_bytes > SHARD_MAX_BYTES
            || !(2..=CATALOGUE_FANOUT_MAX_COUNT).contains(&self.fanout_max_count)
            || self.depth_max_count == 0
            || self.depth_max_count > CATALOGUE_DEPTH_MAX_COUNT
        {
            return Err(invalid("Checkpoint catalogue limits are out of range"));
        }
        Ok(())
    }
}

/// Complete immutable shard leaf reference ordered by `(kind, first_input_key)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardReference {
    kind: ContributionKind,
    name: ObjectName,
    first: Vec<u8>,
    last: Vec<u8>,
    count: u64,
}

impl ShardReference {
    /// Construct and validate a shard reference from its kind, object name, inclusive key bounds, and count.
    pub fn new(
        kind: ContributionKind,
        name: ObjectName,
        first: Vec<u8>,
        last: Vec<u8>,
        count: u64,
    ) -> Result<Self> {
        let result = Self {
            kind,
            name,
            first,
            last,
            count,
        };
        result.validate()?;
        Ok(result)
    }

    /// Encode this shard reference into its canonical protobuf bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.to_proto()?.encode_to_vec())
    }

    /// Decode and verify a shard reference from canonical protobuf bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CATALOGUE_REFERENCE_MAX_BYTES {
            return Err(invalid("Checkpoint shard reference is too large"));
        }
        let value: pb::CheckpointShardReference = crate::core::wire::decode_message(bytes)?;
        let result = Self::from_proto(&value)?;
        if result.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical checkpoint shard reference"));
        }
        Ok(result)
    }

    /// Verify physical bytes and derive the shard reference.
    pub fn from_shard(
        vault: VaultId,
        kind: ContributionKind,
        keys: &(impl IndexKeyring + ?Sized),
        bytes: &[u8],
        limits: ShardLimits,
    ) -> Result<Self> {
        let (_, inputs) = open_shard(vault, kind, keys, bytes, limits)?;
        let result = Self {
            kind,
            name: ObjectName::checkpoint_data(bytes)?,
            first: inputs
                .first()
                .ok_or_else(|| invalid("Empty checkpoint shard"))?
                .key()
                .to_vec(),
            last: inputs
                .last()
                .ok_or_else(|| invalid("Empty checkpoint shard"))?
                .key()
                .to_vec(),
            count: inputs.len() as u64,
        };
        result.validate()?;
        Ok(result)
    }

    /// Contribution kind carried by the referenced shard.
    pub fn kind(&self) -> ContributionKind {
        self.kind
    }

    /// Content-addressed `k/` object name of the referenced shard.
    pub fn name(&self) -> ObjectName {
        self.name
    }

    /// Number of contributions contained in the referenced shard.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Inclusive `(first_key, last_key)` byte bounds of contributions in this shard.
    pub fn input_bounds(&self) -> (&[u8], &[u8]) {
        (&self.first, &self.last)
    }

    /// Verify fetched bytes against this reference.
    pub fn verify_shard(
        &self,
        vault: VaultId,
        keys: &(impl IndexKeyring + ?Sized),
        bytes: &[u8],
        limits: ShardLimits,
    ) -> Result<(KeyEpoch, Vec<super::checkpoint::Contribution>)> {
        if !self.name.matches_payload(bytes) {
            return Err(invalid("Checkpoint shard differs from its physical name"));
        }
        let (epoch, inputs) = open_shard(vault, self.kind, keys, bytes, limits)?;
        let first = inputs
            .first()
            .ok_or_else(|| invalid("Empty checkpoint shard"))?
            .key();
        let last = inputs
            .last()
            .ok_or_else(|| invalid("Empty checkpoint shard"))?
            .key();
        if inputs.len() as u64 != self.count || first != self.first || last != self.last {
            return Err(invalid(
                "Checkpoint shard reference differs from its opened inputs",
            ));
        }
        Ok((epoch, inputs))
    }

    fn validate(&self) -> Result<()> {
        values::page_ref_to_proto(&self.name)?;
        let width = self.kind.key_len();
        if self.count == 0
            || self.first.len() != width
            || self.last.len() != width
            || self.first > self.last
        {
            return Err(invalid("Invalid checkpoint shard input bounds"));
        }
        Ok(())
    }

    /// Inclusive lower bound `(kind, first_key)` in catalogue order.
    pub fn first_bound(&self) -> (ContributionKind, &[u8]) {
        (self.kind, &self.first)
    }

    /// Inclusive upper bound `(kind, last_key)` in catalogue order.
    pub fn last_bound(&self) -> (ContributionKind, &[u8]) {
        (self.kind, &self.last)
    }

    fn to_proto(&self) -> Result<pb::CheckpointShardReference> {
        self.validate()?;
        Ok(pb::CheckpointShardReference {
            kind: self.kind as i32,
            page: Some(values::page_ref_to_proto(&self.name)?),
            first_input_key: self.first.clone(),
            last_input_key: self.last.clone(),
            contribution_count: self.count,
        })
    }

    fn from_proto(p: &pb::CheckpointShardReference) -> Result<Self> {
        let kind = ContributionKind::try_from(
            u32::try_from(p.kind).map_err(|_| invalid("Unknown checkpoint contribution kind"))?,
        )?;
        let result = Self {
            kind,
            name: values::page_ref_from_proto(required(p.page.as_ref(), "checkpoint shard page")?)?,
            first: p.first_input_key.clone(),
            last: p.last_input_key.clone(),
            count: p.contribution_count,
        };
        result.validate()?;
        Ok(result)
    }
}

/// Authenticated reference to one catalogue page (`PageKind::Catalogue = 2`) and its range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogueReference {
    name: ObjectName,
    level: u32,
    first: Option<(ContributionKind, Vec<u8>)>,
    last: Option<(ContributionKind, Vec<u8>)>,
}

impl CatalogueReference {
    /// Content-addressed `k/` object name of this catalogue page.
    pub fn name(&self) -> ObjectName {
        self.name
    }

    /// Tree level of this catalogue page (`0` for leaf directory pages).
    pub fn level(&self) -> u32 {
        self.level
    }

    /// Whether this catalogue page covers zero shards.
    pub fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// Inclusive lower bound `(kind, first_key)` of this subtree, if nonempty.
    pub fn first_bound(&self) -> Option<(ContributionKind, &[u8])> {
        self.first.as_ref().map(|(k, b)| (*k, b.as_slice()))
    }

    /// Inclusive upper bound `(kind, last_key)` of this subtree, if nonempty.
    pub fn last_bound(&self) -> Option<(ContributionKind, &[u8])> {
        self.last.as_ref().map(|(k, b)| (*k, b.as_slice()))
    }

    /// Encode this catalogue reference into its canonical protobuf bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        Ok(self.to_proto()?.encode_to_vec())
    }

    /// Decode and verify a catalogue reference from canonical protobuf bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CATALOGUE_REFERENCE_MAX_BYTES {
            return Err(invalid("Checkpoint catalogue reference is too large"));
        }
        let p: pb::CheckpointCatalogueReference = crate::core::wire::decode_message(bytes)?;
        let result = Self::from_proto(&p)?;
        if result.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical checkpoint catalogue reference"));
        }
        Ok(result)
    }

    /// Authenticate and validate fetched catalogue page bytes against this reference.
    pub fn verify_page(
        &self,
        vault: VaultId,
        keys: &(impl IndexKeyring + ?Sized),
        bytes: &[u8],
        limits: CatalogueLimits,
    ) -> Result<()> {
        limits.validate()?;
        open_page(vault, self, keys, bytes, limits).map(|_| ())
    }

    fn validate(&self) -> Result<()> {
        values::page_ref_to_proto(&self.name)?;
        if self.level >= CATALOGUE_DEPTH_MAX_COUNT {
            return Err(invalid("Checkpoint catalogue depth exceeds limit"));
        }
        match (&self.first, &self.last) {
            (None, None) => {
                if self.level != 0 {
                    return Err(invalid("Nonzero-level empty catalogue page"));
                }
            }
            (Some((fk, fb)), Some((lk, lb))) => {
                if fb.len() != fk.key_len()
                    || lb.len() != lk.key_len()
                    || (*fk, fb.as_slice()) > (*lk, lb.as_slice())
                {
                    return Err(invalid("Invalid checkpoint catalogue range"));
                }
            }
            _ => return Err(invalid("Half-empty checkpoint catalogue range")),
        }
        Ok(())
    }

    pub(in crate::core) fn to_proto(&self) -> Result<pb::CheckpointCatalogueReference> {
        self.validate()?;
        let (first_kind, first_key) = match &self.first {
            Some((k, b)) => (*k as i32, b.clone()),
            None => (0, Vec::new()),
        };
        let (last_kind, last_key) = match &self.last {
            Some((k, b)) => (*k as i32, b.clone()),
            None => (0, Vec::new()),
        };
        Ok(pb::CheckpointCatalogueReference {
            page: Some(values::page_ref_to_proto(&self.name)?),
            level: self.level,
            first_kind,
            first_key,
            last_kind,
            last_key,
        })
    }

    pub(in crate::core) fn from_proto(p: &pb::CheckpointCatalogueReference) -> Result<Self> {
        let first = if p.first_kind == 0 && p.first_key.is_empty() {
            None
        } else {
            let k = ContributionKind::try_from(
                u32::try_from(p.first_kind)
                    .map_err(|_| invalid("Unknown checkpoint first_kind"))?,
            )?;
            Some((k, p.first_key.clone()))
        };
        let last = if p.last_kind == 0 && p.last_key.is_empty() {
            None
        } else {
            let k = ContributionKind::try_from(
                u32::try_from(p.last_kind).map_err(|_| invalid("Unknown checkpoint last_kind"))?,
            )?;
            Some((k, p.last_key.clone()))
        };
        let result = Self {
            name: values::page_ref_from_proto(required(
                p.page.as_ref(),
                "checkpoint catalogue page",
            )?)?,
            level: p.level,
            first,
            last,
        };
        result.validate()?;
        Ok(result)
    }
}

#[derive(Clone)]
enum Entry {
    Shard(ShardReference),
    Child(CatalogueReference),
}

impl Entry {
    fn bounds(&self) -> Option<((ContributionKind, Vec<u8>), (ContributionKind, Vec<u8>))> {
        match self {
            Self::Shard(s) => Some(((s.kind, s.first.clone()), (s.kind, s.last.clone()))),
            Self::Child(c) => Some((c.first.clone()?, c.last.clone()?)),
        }
    }

    fn to_proto(&self) -> Result<pb::CheckpointCatalogueEntry> {
        use pb::checkpoint_catalogue_entry::Kind;
        Ok(pb::CheckpointCatalogueEntry {
            kind: Some(match self {
                Self::Shard(s) => Kind::Shard(s.to_proto()?),
                Self::Child(c) => Kind::Child(c.to_proto()?),
            }),
        })
    }
}

fn validate_entries(entries: &[Entry], level: u32, limits: CatalogueLimits) -> Result<()> {
    if entries.len() > limits.fanout_max_count
        || level >= limits.depth_max_count
        || (level != 0 && entries.is_empty())
    {
        return Err(invalid(
            "Checkpoint catalogue depth or fanout exceeds its limit",
        ));
    }
    let mut previous: Option<(ContributionKind, Vec<u8>)> = None;
    for entry in entries {
        match entry {
            Entry::Shard(s) if level == 0 => s.validate()?,
            Entry::Child(c) if level != 0 && c.level == level - 1 && !c.is_empty() => {
                c.validate()?
            }
            _ => {
                return Err(invalid(
                    "Checkpoint catalogue has mixed or invalid child levels",
                ));
            }
        }
        let (first, last) = entry
            .bounds()
            .ok_or_else(|| invalid("Empty child inside catalogue page"))?;
        if previous.as_ref().is_some_and(|prev| prev >= &first) {
            return Err(invalid(
                "Checkpoint catalogue ranges overlap or are unordered",
            ));
        }
        previous = Some(last);
    }
    Ok(())
}

fn seal_page(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    level: u32,
    entries: &[Entry],
    limits: CatalogueLimits,
) -> Result<(CatalogueReference, Vec<u8>)> {
    validate_entries(entries, level, limits)?;
    let payload = pb::CheckpointCataloguePayload {
        level,
        entries: entries.iter().map(Entry::to_proto).collect::<Result<_>>()?,
    };
    if HEADER_OVERHEAD_BYTES + payload.encoded_len() > limits.page_max_bytes {
        return Err(invalid("Checkpoint catalogue page exceeds its byte limit"));
    }
    let plaintext = Zeroizing::new(payload.encode_to_vec());
    let bytes = page_frame::seal_kind(vault, epoch, PageKind::Catalogue, key, &plaintext, None)?;
    let first = entries.first().and_then(|e| e.bounds().map(|(f, _)| f));
    let last = entries.last().and_then(|e| e.bounds().map(|(_, l)| l));
    let reference = CatalogueReference {
        name: ObjectName::checkpoint_data(&bytes)?,
        level,
        first,
        last,
    };
    reference.validate()?;
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::record(
        reference.name(),
        "seal",
        "catalogue",
        plaintext.len(),
        0,
    );
    Ok((reference, bytes))
}

fn open_page(
    vault: VaultId,
    reference: &CatalogueReference,
    keys: &(impl IndexKeyring + ?Sized),
    bytes: &[u8],
    limits: CatalogueLimits,
) -> Result<Vec<Entry>> {
    reference.validate()?;
    let header = page_frame::peek_header(bytes)?;
    if bytes.len() > limits.page_max_bytes || !reference.name.matches_payload(bytes) {
        return Err(invalid("Invalid checkpoint catalogue container"));
    }
    let key = keys
        .index_key(header.key_epoch)
        .ok_or_else(|| Error::not_found("Checkpoint catalogue epoch key is unavailable"))?;
    let opened = page_frame::open_kind(vault, PageKind::Catalogue, bytes, &key)?;
    let payload: pb::CheckpointCataloguePayload =
        crate::core::wire::decode_message(&opened.plaintext)?;
    if payload.encode_to_vec() != *opened.plaintext || payload.level != reference.level {
        return Err(invalid("Noncanonical checkpoint catalogue or wrong level"));
    }
    let mut entries = Vec::new();
    for value in payload.entries {
        use pb::checkpoint_catalogue_entry::Kind;
        entries.push(match required(value.kind, "checkpoint catalogue entry")? {
            Kind::Shard(s) => Entry::Shard(ShardReference::from_proto(&s)?),
            Kind::Child(c) => Entry::Child(CatalogueReference::from_proto(&c)?),
        });
    }
    validate_entries(&entries, payload.level, limits)?;
    let first = entries.first().and_then(|e| e.bounds().map(|(f, _)| f));
    let last = entries.last().and_then(|e| e.bounds().map(|(_, l)| l));
    if first != reference.first || last != reference.last {
        return Err(invalid("Checkpoint catalogue subtree range differs"));
    }
    #[cfg(feature = "work-metrics")]
    crate::core::work_metrics::checkpoint::record(
        reference.name(),
        "verify",
        "catalogue",
        0,
        entries.len(),
    );
    Ok(entries)
}

/// Incremental B-tree builder emitting immutable `PageKind::Catalogue` (2) pages immediately.
pub struct CatalogueBuilder<'a> {
    vault: VaultId,
    epoch: KeyEpoch,
    key: &'a [u8; 32],
    limits: CatalogueLimits,
    leaves: Vec<Entry>,
    levels: Vec<Vec<CatalogueReference>>,
    previous: Option<ShardReference>,
    failed: bool,
    processed_leaf_count: u64,
}

impl<'a> CatalogueBuilder<'a> {
    /// Create a new incremental catalogue builder sealed under `epoch` within `limits`.
    pub fn new(
        vault: VaultId,
        epoch: KeyEpoch,
        key: &'a [u8; 32],
        limits: CatalogueLimits,
    ) -> Result<Self> {
        limits.validate()?;
        Ok(Self {
            vault,
            epoch,
            key,
            limits,
            leaves: Vec::new(),
            levels: Vec::new(),
            previous: None,
            failed: false,
            processed_leaf_count: 0,
        })
    }

    /// Append one shard reference in strictly ascending catalogue order, emitting full pages to `sink`.
    pub fn push(
        &mut self,
        shard: ShardReference,
        sink: &mut impl FnMut(ObjectName, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.push_with_reference(shard, &mut |reference, bytes| sink(reference.name(), bytes))
    }

    /// Append one shard reference in strictly ascending catalogue order, emitting full pages with their [`CatalogueReference`] to `sink`.
    pub fn push_with_reference(
        &mut self,
        shard: ShardReference,
        sink: &mut impl FnMut(&CatalogueReference, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.failed {
            return Err(invalid("Checkpoint catalogue builder previously failed"));
        }
        shard.validate()?;
        validate_successor(self.previous.as_ref(), &shard)?;
        let count = self
            .processed_leaf_count
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint catalogue build leaf count overflow"))?;
        if !self.fits(0, &[Entry::Shard(shard.clone())])? {
            return Err(invalid(
                "Checkpoint shard reference exceeds catalogue page limit",
            ));
        }
        let mut candidate = self.leaves.clone();
        candidate.push(Entry::Shard(shard.clone()));
        if !self.fits(0, &candidate)? {
            if let Err(error) = self.flush_leaves(sink) {
                self.failed = true;
                return Err(error);
            }
        }
        self.leaves.push(Entry::Shard(shard.clone()));
        self.previous = Some(shard);
        self.processed_leaf_count = count;
        Ok(())
    }

    fn fits(&self, level: u32, entries: &[Entry]) -> Result<bool> {
        if entries.len() > self.limits.fanout_max_count {
            return Ok(false);
        }
        let payload = pb::CheckpointCataloguePayload {
            level,
            entries: entries.iter().map(Entry::to_proto).collect::<Result<_>>()?,
        };
        Ok(HEADER_OVERHEAD_BYTES + payload.encoded_len() <= self.limits.page_max_bytes)
    }

    fn emit(
        &self,
        level: u32,
        entries: &[Entry],
        sink: &mut impl FnMut(&CatalogueReference, &[u8]) -> Result<()>,
    ) -> Result<CatalogueReference> {
        let (reference, bytes) = seal_page(
            self.vault,
            self.epoch,
            self.key,
            level,
            entries,
            self.limits,
        )?;
        sink(&reference, &bytes)?;
        Ok(reference)
    }

    fn add_child(
        &mut self,
        reference: CatalogueReference,
        sink: &mut impl FnMut(&CatalogueReference, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let level = reference.level as usize;
        if level >= self.limits.depth_max_count as usize {
            return Err(invalid("Checkpoint catalogue depth exhausted"));
        }
        while self.levels.len() <= level {
            self.levels.push(Vec::new());
        }
        let mut entries = self.levels[level]
            .iter()
            .cloned()
            .map(Entry::Child)
            .collect::<Vec<_>>();
        entries.push(Entry::Child(reference.clone()));
        if !self.fits(reference.level + 1, &entries)? {
            if self.levels[level].is_empty() {
                return Err(invalid("Checkpoint child cannot fit in a branch"));
            }
            let previous = self.levels[level]
                .iter()
                .cloned()
                .map(Entry::Child)
                .collect::<Vec<_>>();
            let parent = self.emit(reference.level + 1, &previous, sink)?;
            self.levels[level].clear();
            self.add_child(parent, sink)?;
        }
        self.levels[level].push(reference);
        Ok(())
    }

    fn flush_leaves(
        &mut self,
        sink: &mut impl FnMut(&CatalogueReference, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let leaf = self.emit(0, &self.leaves, sink)?;
        self.leaves.clear();
        self.add_child(leaf, sink)
    }

    /// Flush all buffered pages to `sink` and return the root [`CatalogueReference`].
    pub fn finish(
        self,
        sink: &mut impl FnMut(ObjectName, &[u8]) -> Result<()>,
    ) -> Result<CatalogueReference> {
        self.finish_with_reference(&mut |reference, bytes| sink(reference.name(), bytes))
    }

    /// Flush all buffered pages with their [`CatalogueReference`] to `sink` and return the root reference.
    pub fn finish_with_reference(
        mut self,
        sink: &mut impl FnMut(&CatalogueReference, &[u8]) -> Result<()>,
    ) -> Result<CatalogueReference> {
        if self.failed {
            return Err(invalid("Checkpoint catalogue builder previously failed"));
        }
        if !self.leaves.is_empty() || self.levels.is_empty() {
            self.flush_leaves(sink)?;
        }
        loop {
            let level = self
                .levels
                .iter()
                .position(|values| !values.is_empty())
                .ok_or_else(|| invalid("Checkpoint catalogue root is missing"))?;
            if self.levels[level].len() == 1
                && self.levels.iter().skip(level + 1).all(Vec::is_empty)
            {
                return self.levels[level]
                    .pop()
                    .ok_or_else(|| invalid("Checkpoint root disappeared"));
            }
            let entries = self.levels[level]
                .iter()
                .cloned()
                .map(Entry::Child)
                .collect::<Vec<_>>();
            let parent = self.emit(level as u32 + 1, &entries, sink)?;
            self.levels[level].clear();
            self.add_child(parent, sink)?;
        }
    }
}

pub(in crate::core) fn validate_successor(
    previous: Option<&ShardReference>,
    next: &ShardReference,
) -> Result<()> {
    let Some(previous) = previous else {
        return Ok(());
    };
    if previous.last_bound() >= next.first_bound() {
        return Err(invalid(
            "Checkpoint catalogue shard ranges overlap or are unordered",
        ));
    }
    Ok(())
}

struct Frame {
    reference: CatalogueReference,
    entries: Vec<Entry>,
    next: usize,
}

/// Bounded depth-first traversal of a checkpoint catalogue tree.
pub struct CatalogueWalker {
    vault: VaultId,
    root: CatalogueReference,
    limits: CatalogueLimits,
    frames: Vec<Frame>,
    previous: Option<ShardReference>,
    started: bool,
    complete: bool,
    processed_leaf_count: u64,
}

impl CatalogueWalker {
    pub(in crate::core) fn from_verified_prefix(
        vault: VaultId,
        root: CatalogueReference,
        limits: CatalogueLimits,
        previous: Option<ShardReference>,
        processed_leaf_count: u64,
    ) -> Result<Self> {
        if previous.is_some() != (processed_leaf_count != 0) {
            return Err(invalid("Checkpoint subtree prefix count differs"));
        }
        if let (Some(reference), Some(root_first)) = (&previous, root.first_bound()) {
            reference.validate()?;
            if reference.last_bound() >= root_first {
                return Err(invalid("Checkpoint subtree overlaps its verified prefix"));
            }
        }
        let mut result = Self::new(vault, root, limits)?;
        result.previous = previous;
        result.processed_leaf_count = processed_leaf_count;
        Ok(result)
    }

    /// Start a depth-first catalogue traversal from `root` within `limits`.
    pub fn new(vault: VaultId, root: CatalogueReference, limits: CatalogueLimits) -> Result<Self> {
        limits.validate()?;
        root.validate()?;
        if root.level >= limits.depth_max_count {
            return Err(invalid("Checkpoint root exceeds configured depth"));
        }
        Ok(Self {
            vault,
            root,
            limits,
            frames: Vec::new(),
            previous: None,
            started: false,
            complete: false,
            processed_leaf_count: 0,
        })
    }

    /// Number of leaf shard references yielded so far.
    pub fn processed_leaf_count(&self) -> u64 {
        self.processed_leaf_count
    }

    /// Serialize the current traversal position into a bounded local cursor.
    pub fn save_cursor(&self) -> Result<Vec<u8>> {
        use crate::core::wire::metadata_generated as local;
        let cursor = local::LocalCheckpointCatalogueCursor {
            vault_id: self.vault.0.to_vec(),
            root: self.root.canonical_bytes()?,
            page_max_bytes: self.limits.page_max_bytes as u64,
            fanout_max_count: self.limits.fanout_max_count as u32,
            depth_max_count: self.limits.depth_max_count,
            frames: self
                .frames
                .iter()
                .map(|frame| {
                    Ok(local::LocalCheckpointCatalogueFrame {
                        reference: frame.reference.canonical_bytes()?,
                        next_entry: frame.next as u32,
                    })
                })
                .collect::<Result<_>>()?,
            previous: self
                .previous
                .as_ref()
                .map(ShardReference::canonical_bytes)
                .transpose()?,
            started: self.started,
            complete: self.complete,
            processed_leaf_count: self.processed_leaf_count,
        };
        let bytes = cursor.encode_to_vec();
        if bytes.len() > CATALOGUE_CURSOR_MAX_BYTES {
            return Err(invalid("Checkpoint catalogue cursor exceeds its bound"));
        }
        Ok(bytes)
    }

    /// Restore a traversal from a previously saved cursor, re-verifying the open path.
    pub fn resume(
        vault: VaultId,
        root: CatalogueReference,
        limits: CatalogueLimits,
        cursor: &[u8],
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        keys: &(impl IndexKeyring + ?Sized),
    ) -> Result<Self> {
        use crate::core::wire::metadata_generated as local;
        if cursor.len() > CATALOGUE_CURSOR_MAX_BYTES {
            return Err(invalid("Checkpoint catalogue cursor exceeds its bound"));
        }
        let saved: local::LocalCheckpointCatalogueCursor =
            crate::core::wire::decode_message(cursor)?;
        let mut result = Self::new(vault, root, limits)?;
        if saved.encode_to_vec() != cursor
            || saved.vault_id != vault.0
            || saved.root != result.root.canonical_bytes()?
            || saved.page_max_bytes != limits.page_max_bytes as u64
            || saved.fanout_max_count != limits.fanout_max_count as u32
            || saved.depth_max_count != limits.depth_max_count
            || saved.frames.len() > limits.depth_max_count as usize
            || saved.previous.is_some() != (saved.processed_leaf_count != 0)
            || (!saved.started
                && (saved.complete || !saved.frames.is_empty() || saved.previous.is_some()))
            || (saved.started && saved.complete != saved.frames.is_empty())
        {
            return Err(invalid(
                "Checkpoint catalogue cursor binding or shape differs",
            ));
        }
        result.previous = saved
            .previous
            .as_deref()
            .map(ShardReference::from_canonical_bytes)
            .transpose()?;
        if let Some(previous) = &result.previous {
            let (Some(first), Some(last)) = (result.root.first_bound(), result.root.last_bound())
            else {
                return Err(invalid(
                    "Checkpoint cursor previous leaf lies outside empty root",
                ));
            };
            if previous.first_bound() < first || previous.last_bound() > last {
                return Err(invalid("Checkpoint cursor previous leaf lies outside root"));
            }
        }
        for saved_frame in &saved.frames {
            let reference = CatalogueReference::from_canonical_bytes(&saved_frame.reference)?;
            if let Some(parent) = result.frames.last() {
                let child = parent
                    .next
                    .checked_sub(1)
                    .and_then(|i| parent.entries.get(i));
                if !matches!(child, Some(Entry::Child(expected)) if *expected == reference) {
                    return Err(invalid("Checkpoint cursor path differs from parent edge"));
                }
            } else if reference != result.root {
                return Err(invalid("Checkpoint cursor path does not start at root"));
            }
            let mut frame = result.load(&reference, fetch, keys)?;
            frame.next = saved_frame.next_entry as usize;
            if frame.next > frame.entries.len() {
                return Err(invalid("Checkpoint cursor page position is out of range"));
            }
            result.frames.push(frame);
        }
        if let Some(frame) = result
            .frames
            .last()
            .filter(|f| f.reference.level == 0 && f.next != 0)
        {
            if !matches!(frame.entries.get(frame.next - 1), Some(Entry::Shard(leaf)) if Some(leaf) == result.previous.as_ref())
            {
                return Err(invalid("Checkpoint cursor previous leaf differs from page"));
            }
        }
        result.started = saved.started;
        result.complete = saved.complete;
        result.processed_leaf_count = saved.processed_leaf_count;
        Ok(result)
    }

    /// Whether every leaf shard in the catalogue has been yielded.
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    fn load(
        &self,
        reference: &CatalogueReference,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        keys: &(impl IndexKeyring + ?Sized),
    ) -> Result<Frame> {
        if self
            .frames
            .iter()
            .any(|frame| frame.reference.name == reference.name)
        {
            return Err(invalid("Checkpoint catalogue cycle"));
        }
        let bytes = fetch(&reference.name)?
            .ok_or_else(|| Error::not_found("Checkpoint catalogue page is unavailable"))?;
        let entries = open_page(self.vault, reference, keys, &bytes, self.limits)?;
        Ok(Frame {
            reference: reference.clone(),
            entries,
            next: 0,
        })
    }

    /// Advance the traversal and return the next verified [`ShardReference`], or `None` when complete.
    pub fn next(
        &mut self,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        keys: &(impl IndexKeyring + ?Sized),
    ) -> Result<Option<ShardReference>> {
        if self.complete {
            return Ok(None);
        }
        if !self.started {
            let frame = self.load(&self.root, fetch, keys)?;
            self.frames.push(frame);
            self.started = true;
        }
        loop {
            let Some(frame) = self.frames.last() else {
                self.complete = true;
                return Ok(None);
            };
            let Some(entry) = frame.entries.get(frame.next).cloned() else {
                self.frames.pop();
                continue;
            };
            match entry {
                Entry::Shard(shard) => {
                    validate_successor(self.previous.as_ref(), &shard)?;
                    let count = self
                        .processed_leaf_count
                        .checked_add(1)
                        .ok_or_else(|| invalid("Checkpoint catalogue leaf count overflow"))?;
                    self.frames
                        .last_mut()
                        .ok_or_else(|| invalid("Checkpoint traversal lost its frame"))?
                        .next += 1;
                    self.previous = Some(shard.clone());
                    self.processed_leaf_count = count;
                    return Ok(Some(shard));
                }
                Entry::Child(child) => {
                    let next = self.load(&child, fetch, keys)?;
                    self.frames
                        .last_mut()
                        .ok_or_else(|| invalid("Checkpoint traversal lost its parent"))?
                        .next += 1;
                    self.frames.push(next);
                }
            }
        }
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn newer_catalogue_page_version_is_unsupported() -> Result<()> {
        let mut bytes = [0; HEADER_OVERHEAD_BYTES];
        bytes[..8].copy_from_slice(page_frame::PAGE_MAGIC);
        bytes[8..12].copy_from_slice(&2u32.to_be_bytes());
        let reference = CatalogueReference {
            name: ObjectName::checkpoint_data(&bytes)?,
            level: 0,
            first: None,
            last: None,
        };
        assert!(matches!(
            reference.verify_page(
                VaultId([0; 16]),
                &[0; 32],
                &bytes,
                CatalogueLimits::default()
            ),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }
}
