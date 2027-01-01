//! Durable encrypted input sorting and author aggregation under a fixed source cut.

use super::*;
use crate::core::index::checkpoint::{Contribution, ContributionKind};
use crate::core::index::checkpoint_inputs::AuthorCommitment;
use crate::core::index::checkpoint_manifest::{AuthorRoot, IndexSizeSummary};
use crate::core::index::{SegmentRef, segment};
use crate::core::owner::private::FileIdentity;
use crate::core::storage::RedbFileBuilder as _;
use crate::core::storage::local_crypto::LocalCrypto;
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
mod output;
mod verify;
pub use output::CheckpointShardBuildProgress;
pub(super) use verify::{check, check_owner};

type Definition = TableDefinition<'static, &'static [u8], &'static [u8]>;
const DATA: Definition = TableDefinition::new("inputs");
const META: Definition = TableDefinition::new("state");
const PARTS: Definition = TableDefinition::new("partitions");
const PREFIX: &[u8] = b"checkpoint-input-build/v1/";
const DATA_DOMAIN: &str = crate::core::format::labels::CHECKPOINT_INPUT_ITEM;
const META_DOMAIN: &str = crate::core::format::labels::CHECKPOINT_INPUT_STATE;
const PART_DOMAIN: &str = crate::core::format::labels::CHECKPOINT_INPUT_PARTITION;
const KEY_MAX_BYTES: usize = 160;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn db_error(error: impl std::fmt::Display) -> Error {
    invalid(&format!("Checkpoint input database: {error}"))
}
fn registration_key(p: CheckpointPublicationReservation) -> Vec<u8> {
    [PREFIX, p.publisher.0.as_slice(), &p.sequence.to_be_bytes()].concat()
}
fn context(p: CheckpointPublicationReservation) -> Vec<u8> {
    [
        p.vault.0.as_slice(),
        p.publisher.0.as_slice(),
        &p.sequence.to_be_bytes(),
    ]
    .concat()
}
fn aad(context: &[u8], key: &[u8]) -> Vec<u8> {
    [context, key].concat()
}
fn author_key(author: DeviceId) -> Vec<u8> {
    [b"a/", author.0.as_slice()].concat()
}
fn reference(bytes: &[u8]) -> Result<SegmentRef> {
    let p = crate::core::wire::decode_message(bytes)?;
    let value = crate::core::wire::index::segment_ref_from_proto(&p)?;
    if value.seq == 0 || p.encode_to_vec() != bytes {
        return Err(invalid("Invalid checkpoint input source reference"));
    }
    Ok(value)
}
fn reference_bytes(value: SegmentRef) -> Vec<u8> {
    crate::core::wire::index::segment_ref_to_proto(&value).encode_to_vec()
}

/// Captured work bounds and immutable partition layout for an input build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointInputBuildOptions {
    /// Positive original input generation duration in milliseconds.
    pub generation_span_ms: u64,
    /// Number of high routing bits, zero through128.
    pub prefix_bits: u32,
    /// At most this many projections per transaction,1..4096.
    pub step_max_count: usize,
    /// Encoded input budget per transaction,16 KiB..8 MiB.
    pub step_max_bytes: usize,
    /// Private sorting-store cache,1..64 MiB.
    pub database_cache_bytes: usize,
}
impl Default for CheckpointInputBuildOptions {
    fn default() -> Self {
        Self {
            generation_span_ms: u64::MAX,
            prefix_bits: 0,
            step_max_count: 128,
            step_max_bytes: SHARD_MAX_BYTES,
            database_cache_bytes: 16 * 1024 * 1024,
        }
    }
}
impl CheckpointInputBuildOptions {
    fn validate(self) -> Result<()> {
        if self.generation_span_ms == 0
            || self.prefix_bits > 128
            || !(1..=4096).contains(&self.step_max_count)
            || !(16 * 1024..=SHARD_MAX_BYTES).contains(&self.step_max_bytes)
            || !(1024 * 1024..=64 * 1024 * 1024).contains(&self.database_cache_bytes)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint input build bounds are out of range".into(),
            ));
        }
        Ok(())
    }
    fn to_proto(self) -> Result<pb::LocalCheckpointInputOptions> {
        self.validate()?;
        Ok(pb::LocalCheckpointInputOptions {
            generation_span_ms: self.generation_span_ms,
            prefix_bits: self.prefix_bits,
            step_max_count: self.step_max_count as u32,
            step_max_bytes: self.step_max_bytes as u64,
            database_cache_bytes: self.database_cache_bytes as u64,
        })
    }
    fn from_proto(p: &pb::LocalCheckpointInputOptions) -> Result<Self> {
        let result = Self {
            generation_span_ms: p.generation_span_ms,
            prefix_bits: p.prefix_bits,
            step_max_count: p.step_max_count as usize,
            step_max_bytes: usize::try_from(p.step_max_bytes)
                .map_err(|_| invalid("Checkpoint input byte bound overflow"))?,
            database_cache_bytes: usize::try_from(p.database_cache_bytes)
                .map_err(|_| invalid("Checkpoint input cache bound overflow"))?,
        };
        result.validate()?;
        Ok(result)
    }
}

/// Committed private input progress, without any shared-state admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointInputBuildProgress {
    /// Fully consumed originals, including one awaiting its final acknowledgement.
    pub source_count: u64,
    /// Exact unique immutable input count.
    pub contribution_count: u64,
    /// Number of nonempty sorted partitions.
    pub partition_count: u64,
    /// Every captured original and its acknowledgement are complete.
    pub complete: bool,
    /// Maximum immutable signed input time observed in the captured cut.
    pub max_input_time_epoch_ms: u64,
}

/// Exact nonempty partition summary, available after input construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointInputPartition {
    /// Closed contribution kind.
    pub kind: ContributionKind,
    /// Immutable original input generation.
    pub generation: u64,
    /// Captured routing bit count.
    pub prefix_bits: u32,
    /// Minimal normalized high-bit-first routing prefix.
    pub prefix: Vec<u8>,
    /// Exact immutable input count.
    pub contribution_count: u64,
    /// Smallest original logical key.
    pub first_key: Vec<u8>,
    /// Largest original logical key.
    pub last_key: Vec<u8>,
}

struct InputDatabase {
    database: redb::Database,
    identity: FileIdentity,
}
pub(in crate::core::vault) struct InputBuildLease {
    database: Arc<InputDatabase>,
    session: std::sync::Weak<()>,
}

/// Bounded sorting session. Its lease is revoked by Vault seal/close. Resume
/// reads committed cursors and aggregates without replaying the consumed prefix.
pub struct CheckpointInputBuildSession {
    vault: Vault,
    publication: CheckpointPublicationReservation,
    database: std::sync::Weak<InputDatabase>,
    _lease: Arc<()>,
    identity: Vec<u8>,
    options: CheckpointInputBuildOptions,
    cut: CheckpointSourceCut,
    base_frontier: Vec<SegmentRef>,
    cached_source: Option<CheckpointSource>,
}

struct Registration(Vec<u8>);
impl WireValue for Registration {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        parse_identity(&self.0)?;
        Ok(pb::LocalCheckpointInputRegistration {
            identity: self.0.clone(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > segment::MAX_SEGMENT_BYTES {
            return Err(invalid("Checkpoint input registration exceeds its bound"));
        }
        let p: pb::LocalCheckpointInputRegistration = crate::core::wire::decode_message(bytes)?;
        let result = Self(p.identity);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint input registration"));
        }
        Ok(result)
    }
}
fn parse_identity(bytes: &[u8]) -> Result<pb::LocalCheckpointInputIdentity> {
    if bytes.len() > segment::MAX_SEGMENT_BYTES - 128 {
        return Err(invalid("Checkpoint input identity exceeds its bound"));
    }
    let p: pb::LocalCheckpointInputIdentity = crate::core::wire::decode_message(bytes)?;
    CheckpointInputBuildOptions::from_proto(crate::core::wire::required(
        p.options.as_ref(),
        "input build options",
    )?)?;
    if p.encode_to_vec() != bytes
        || p.vault_id.len() != 16
        || p.publisher.len() != 32
        || p.key_epoch.len() != 32
        || p.base_anchor.len() != 32
        || p.base_anchor == [0; 32]
        || p.publication_sequence == 0
        || p.version != 1
        || p.frontier.is_empty()
    {
        return Err(invalid("Invalid checkpoint input identity"));
    }
    let mut previous = None;
    let mut total = 0u64;
    for bytes in &p.frontier {
        let tip = reference(bytes)?;
        if previous.is_some_and(|v| v >= tip.device) {
            return Err(invalid("Checkpoint input cut is not author ordered"));
        }
        previous = Some(tip.device);
        total = total
            .checked_add(tip.seq)
            .ok_or_else(|| invalid("Checkpoint input source count overflow"))?;
    }
    Ok(p)
}
fn encode_identity(
    p: CheckpointPublicationReservation,
    cut: &CheckpointSourceCut,
    options: CheckpointInputBuildOptions,
) -> Result<Vec<u8>> {
    let bytes = pb::LocalCheckpointInputIdentity {
        options: Some(options.to_proto()?),
        vault_id: p.vault.0.to_vec(),
        publisher: p.publisher.0.to_vec(),
        publication_sequence: p.sequence,
        base_anchor: cut.base_anchor.to_vec(),
        frontier: cut.frontier.iter().copied().map(reference_bytes).collect(),
        version: 1,
        key_epoch: p.epoch.0.to_vec(),
    }
    .encode_to_vec();
    parse_identity(&bytes)?;
    Ok(bytes)
}
const RETIREMENT_PREFIX: &[u8] = b"checkpoint-input-build-retirement/v1/";
const RETIREMENT_PENDING: u32 = 1;
const RETIREMENT_REMOVED: u32 = 2;

fn retirement_key(p: CheckpointPublicationReservation) -> Vec<u8> {
    [
        RETIREMENT_PREFIX,
        p.publisher.0.as_slice(),
        &p.sequence.to_be_bytes(),
    ]
    .concat()
}

fn retirement(tx: &impl TxRead, p: CheckpointPublicationReservation) -> Result<Option<u32>> {
    match tx.get_sealed(Table::CompactionJournal, &retirement_key(p))? {
        phase @ (None | Some(RETIREMENT_PENDING | RETIREMENT_REMOVED)) => Ok(phase),
        _ => Err(invalid("Invalid checkpoint input build retirement phase")),
    }
}

pub(super) fn retired(tx: &impl TxRead, p: CheckpointPublicationReservation) -> Result<bool> {
    Ok(retirement(tx, p)?.is_some())
}

pub(super) fn schedule_retirement(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    p: CheckpointPublicationReservation,
) -> Result<()> {
    if tx.get_raw(Table::Settings, &registration_key(p))?.is_some() && retirement(tx, p)?.is_none()
    {
        tx.put_sealed(
            Table::CompactionJournal,
            &retirement_key(p),
            &RETIREMENT_PENDING,
        )?;
    }
    Ok(())
}

fn missing(error: &Error) -> bool {
    matches!(error, Error::Io(error) if error.kind() == std::io::ErrorKind::NotFound)
}

pub(super) fn reclaim_retired(inner: &mut VaultInner, path: &std::path::Path) -> Result<()> {
    let tx = inner.db.read()?;
    let mut pending = Vec::new();
    tx.visit_raw(
        Table::CompactionJournal,
        RETIREMENT_PREFIX,
        Some(&crate::core::helpers::prefix_end(RETIREMENT_PREFIX)),
        |key, _| {
            let p = publication_for_row(inner, &tx, key, RETIREMENT_PREFIX, 0)?;
            if retirement(&tx, p)? == Some(RETIREMENT_PENDING) {
                pending.push(p);
            }
            Ok(())
        },
    )?;
    drop(tx);

    for p in pending {
        let tx = inner.db.write()?;
        inner.checkpoint_inputs.remove(&p.sequence);
        let parent = spool(path, p, false)?;
        match parent.child("input-build", false) {
            Ok(scope) => {
                let identity = scope.identity()?;
                match scope.open_file("inputs.redb", false) {
                    Ok(file) => {
                        scope.verify_file("inputs.redb", FileIdentity::of(&file)?)?;
                        drop(file);
                        scope.remove("inputs.redb")?;
                    }
                    Err(error) if missing(&error) => {}
                    Err(error) => return Err(error),
                }
                scope.sync()?;
                drop(scope);
                parent.remove_empty_child("input-build", identity)?;
            }
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
        parent.sync()?;
        tx.put_sealed(
            Table::CompactionJournal,
            &retirement_key(p),
            &RETIREMENT_REMOVED,
        )?;
        tx.commit()?;
    }
    Ok(())
}

fn directory(
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    create: bool,
) -> Result<PrivateDirectory> {
    let parent = spool(path, p, create)?;
    let result = parent.child("input-build", create)?;
    if create {
        parent.sync()?;
    }
    Ok(result)
}
fn read_value(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    domain: &str,
    context: &[u8],
    key: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(row) = table.get(key).map_err(db_error)? else {
        return Ok(None);
    };
    if row.value().len() > SHARD_MAX_BYTES + 4096 && key != b"identity" {
        return Err(invalid("Checkpoint input row exceeds its bound"));
    }
    Ok(Some(crypto.open(
        domain,
        &aad(context, key),
        row.value(),
    )?))
}
fn put_value(
    table: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    domain: &str,
    context: &[u8],
    key: &[u8],
    value: &[u8],
) -> Result<()> {
    let sealed = crypto.seal(domain, &aad(context, key), value)?;
    table.insert(key, sealed.as_slice()).map_err(db_error)?;
    Ok(())
}
fn record_sizes(progress: &pb::LocalCheckpointInputProgress) -> IndexSizeSummary {
    IndexSizeSummary {
        original_record_body_length_bytes: progress.original_record_body_length_bytes,
        original_record_count: progress.original_record_count,
        unit_reference_count: progress.unit_reference_count,
        ..Default::default()
    }
}

fn state(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    context: &[u8],
) -> Result<pb::LocalCheckpointInputProgress> {
    let bytes = read_value(table, crypto, META_DOMAIN, context, b"progress")?
        .ok_or_else(|| invalid("Checkpoint input progress is absent"))?;
    let p: pb::LocalCheckpointInputProgress = crate::core::wire::decode_message(&bytes)?;
    if p.encode_to_vec() != *bytes
        || (p.cursor.is_some() && p.pending_ack.is_some())
        || (p.complete && (p.cursor.is_some() || p.pending_ack.is_some()))
        || p.cursor.as_ref().is_some_and(|v| v.len() > 256)
        || p.pending_ack.as_ref().is_some_and(|v| v.len() > 128)
    {
        return Err(invalid("Invalid checkpoint input progress"));
    }
    if let Some(bytes) = &p.pending_ack {
        reference(bytes)?;
    }
    Ok(p)
}
fn load_aggregate(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    ctx: &[u8],
    vault: VaultId,
    base: [u8; 32],
    genesis: [u8; 32],
    author: DeviceId,
) -> Result<AuthorCommitment> {
    match read_value(table, crypto, META_DOMAIN, ctx, &author_key(author))? {
        Some(bytes) => {
            let result = AuthorCommitment::from_canonical_bytes_in_domain(&bytes, genesis)?;
            let p: crate::core::wire::generated::CheckpointAuthorCommitment =
                crate::core::wire::decode_message(&bytes)?;
            let decoded_base = crate::core::wire::index::digest_from_proto(
                crate::core::wire::required(p.base_anchor.as_ref(), "checkpoint author base")?,
            )?;
            if p.vault_id != vault.0
                || decoded_base != base
                || result.author_root()?.author != author
            {
                return Err(invalid("Checkpoint author aggregate context differs"));
            }
            Ok(result)
        }
        _ => AuthorCommitment::empty_in_domain(vault, base, genesis, author),
    }
}
fn partition_key(
    _options: CheckpointInputBuildOptions,
    kind: ContributionKind,
    _value: &Contribution,
) -> Result<Vec<u8>> {
    Ok([
        &(kind as u32).to_be_bytes()[..],
        &0u64.to_be_bytes(),
        &[0u8; 16],
    ]
    .concat())
}
fn partition_summary(
    key: &[u8],
    value: &[u8],
    options: CheckpointInputBuildOptions,
) -> Result<CheckpointInputPartition> {
    if key.len() != 28 {
        return Err(invalid("Checkpoint input partition key length differs"));
    }
    let p: pb::LocalCheckpointInputPartition = crate::core::wire::decode_message(value)?;
    if p.encode_to_vec() != value
        || p.contribution_count == 0
        || p.first_key.is_empty()
        || p.first_key > p.last_key
        || p.first_key.len() > KEY_MAX_BYTES
        || p.last_key.len() > KEY_MAX_BYTES
    {
        return Err(invalid("Invalid checkpoint input partition summary"));
    }
    let n = (options.prefix_bits as usize).div_ceil(8);
    let prefix = key[12..12 + n].to_vec();
    if key[12 + n..].iter().any(|v| *v != 0)
        || (options.prefix_bits % 8 != 0
            && prefix
                .last()
                .is_some_and(|v| v & (0xff >> (options.prefix_bits % 8)) != 0))
    {
        return Err(invalid("Checkpoint partition prefix is not normalized"));
    }
    Ok(CheckpointInputPartition {
        kind: ContributionKind::try_from(u32::from_be_bytes(
            crate::core::helpers::try_bytes_into(&key[..4])?,
        ))?,
        generation: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[4..12])?),
        prefix_bits: options.prefix_bits,
        prefix,
        contribution_count: p.contribution_count,
        first_key: p.first_key,
        last_key: p.last_key,
    })
}

fn summary_key(
    p: &CheckpointInputPartition,
    options: CheckpointInputBuildOptions,
) -> Result<Vec<u8>> {
    let n = (options.prefix_bits as usize).div_ceil(8);
    if p.prefix_bits != options.prefix_bits
        || p.prefix.len() != n
        || (options.prefix_bits % 8 != 0
            && p.prefix
                .last()
                .is_some_and(|v| v & (0xff >> (options.prefix_bits % 8)) != 0))
    {
        return Err(invalid(
            "Checkpoint input partition differs from its captured layout",
        ));
    }
    let mut prefix = [0u8; 16];
    prefix[..n].copy_from_slice(&p.prefix);
    Ok([
        &(p.kind as u32).to_be_bytes()[..],
        &p.generation.to_be_bytes(),
        &prefix,
    ]
    .concat())
}
pub(super) fn prefix_end(prefix: &[u8]) -> Result<Vec<u8>> {
    let mut result = prefix.to_vec();
    for i in (0..result.len()).rev() {
        if result[i] != 255 {
            result[i] += 1;
            result.truncate(i + 1);
            return Ok(result);
        }
    }
    Err(invalid("Checkpoint input prefix has no finite upper bound"))
}
/// Count one more input in its partition and widen its key range.
fn count_in_partition(
    parts: &mut redb::Table<'_, &'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    ctx: &[u8],
    partition: &[u8],
    key: &[u8],
) -> Result<()> {
    let existing = read_value(parts, crypto, PART_DOMAIN, ctx, partition)?;
    let mut part = if let Some(bytes) = existing {
        crate::core::wire::decode_message::<pb::LocalCheckpointInputPartition>(&bytes)?
    } else {
        pb::LocalCheckpointInputPartition {
            contribution_count: 0,
            first_key: key.to_vec(),
            last_key: key.to_vec(),
        }
    };
    part.contribution_count = part
        .contribution_count
        .checked_add(1)
        .ok_or_else(|| invalid("Checkpoint partition count overflow"))?;
    if key < part.first_key.as_slice() {
        part.first_key = key.to_vec();
    }
    if key > part.last_key.as_slice() {
        part.last_key = key.to_vec();
    }
    put_value(
        parts,
        crypto,
        PART_DOMAIN,
        ctx,
        partition,
        &part.encode_to_vec(),
    )
}

fn decode_input(
    key: &[u8],
    sealed: &[u8],
    crypto: &LocalCrypto,
    ctx: &[u8],
    options: CheckpointInputBuildOptions,
) -> Result<(ContributionKind, Contribution)> {
    // A page key is its 32-byte digest; every other key begins with a 40-byte source.
    if !(60..=28 + KEY_MAX_BYTES).contains(&key.len()) || sealed.len() > SHARD_MAX_BYTES + 4096 {
        return Err(invalid(
            "Checkpoint sorted input exceeds its key or value bound",
        ));
    }
    let kind = ContributionKind::try_from(u32::from_be_bytes(
        crate::core::helpers::try_bytes_into(&key[..4])?,
    ))?;
    if (kind == ContributionKind::ManifestPages) != (key.len() == 60) {
        return Err(invalid(
            "Checkpoint sorted input exceeds its key or value bound",
        ));
    }
    let bytes = crypto.open(DATA_DOMAIN, &aad(ctx, key), sealed)?;
    let p: pb::LocalCheckpointContribution = crate::core::wire::decode_message(&bytes)?;
    if p.encode_to_vec() != *bytes || p.key != key[28..] {
        return Err(invalid("Checkpoint sorted input preimage differs"));
    }
    let value = Contribution::new(p.key, p.value, p.committed_epoch_ms)?;
    if kind == ContributionKind::ManifestPages {
        value.page()?;
    }
    if partition_key(options, kind, &value)? != key[..28] {
        return Err(invalid("Checkpoint sorted input routing differs"));
    }
    Ok((kind, value))
}

fn summary(
    database: &InputDatabase,
    crypto: &LocalCrypto,
    ctx: &[u8],
) -> Result<CheckpointInputBuildProgress> {
    let read = database.database.begin_read().map_err(db_error)?;
    let meta = read.open_table(META).map_err(db_error)?;
    let p = state(&meta, crypto, ctx)?;
    let partition_count = read
        .open_table(PARTS)
        .map_err(db_error)?
        .len()
        .map_err(db_error)?;
    Ok(CheckpointInputBuildProgress {
        source_count: p.source_count,
        contribution_count: p.contribution_count,
        partition_count,
        complete: p.complete,
        max_input_time_epoch_ms: p.max_input_time_epoch_ms,
    })
}
fn registered(
    tx: &impl TxRead,
    p: CheckpointPublicationReservation,
    identity: &[u8],
) -> Result<()> {
    let registration = tx
        .get_sealed::<Registration>(Table::Settings, &registration_key(p))?
        .ok_or_else(|| invalid("Checkpoint input build is not registered"))?;
    if registration.0 != identity {
        return Err(invalid("Checkpoint input build identity changed"));
    }
    sources::require_consumer(tx, p, &registration_key(p))?;
    let cut = sources::cut_for(tx, p)?;
    let options = CheckpointInputBuildOptions::from_proto(crate::core::wire::required(
        parse_identity(identity)?.options.as_ref(),
        "input options",
    )?)?;
    if encode_identity(p, &cut, options)? != identity {
        return Err(invalid(
            "Checkpoint input build differs from its source cut",
        ));
    }
    Ok(())
}
fn open_database(
    inner: &VaultInner,
    path: &std::path::Path,
    p: CheckpointPublicationReservation,
    options: CheckpointInputBuildOptions,
    create: bool,
) -> Result<Arc<InputDatabase>> {
    let scope = directory(path, p, create)?;
    if let Some(cached) = inner.checkpoint_inputs.get(&p.sequence) {
        scope.verify_file("inputs.redb", cached.database.identity)?;
        return Ok(Arc::clone(&cached.database));
    }
    let file = scope.open_file("inputs.redb", create)?;
    let identity = FileIdentity::of(&file)?;
    let mut builder = redb::Database::builder();
    builder.set_cache_size(options.database_cache_bytes);
    let database = builder.create_on_file(file).map_err(db_error)?;
    scope.verify_file("inputs.redb", identity)?;
    Ok(Arc::new(InputDatabase { database, identity }))
}

impl Vault {
    /// Capture a fixed source cut and start a bounded encrypted input build.
    pub fn start_checkpoint_input_build(
        &self,
        publication: CheckpointPublicationReservation,
        options: CheckpointInputBuildOptions,
    ) -> Result<CheckpointInputBuildSession> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.start_input_build_body(publication, options)
        })
    }
    /// Restore a registered build with its original captured bounds and cut.
    pub fn resume_checkpoint_input_build(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointInputBuildSession> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.resume_input_build_body(publication)
        })
    }

    /// Capture a source cut and reserve exclusive input consumption. Sorting,
    /// author aggregates and per-record progress share one encrypted temporary store.
    fn start_input_build_body(
        &self,
        publication: CheckpointPublicationReservation,
        options: CheckpointInputBuildOptions,
    ) -> Result<CheckpointInputBuildSession> {
        options.validate()?;
        self.start_checkpoint_source_scan(publication)?;
        let mut inner = self.lock_inner()?;
        check_reservation(&inner, publication)?;
        if retired(&inner.db.read()?, publication)? {
            return Err(Error::InvalidConfig(
                "Published checkpoint input build has been retired".into(),
            ));
        }
        inner
            .checkpoint_inputs
            .retain(|_, lease| lease.session.strong_count() != 0);
        let tx = inner.db.write()?;
        let existing =
            tx.get_sealed::<Registration>(Table::Settings, &registration_key(publication))?;
        if existing.is_none() && publication.epoch != inner.current_epoch {
            return Err(Error::InvalidConfig(
                "Checkpoint input capture requires a publication in the current key epoch".into(),
            ));
        }
        let cut = sources::claim(&tx, publication, &registration_key(publication))?;
        let base_frontier = sources::base_pruning_frontier(&tx, cut.base_anchor)?;
        let identity = encode_identity(publication, &cut, options)?;
        if existing.as_ref().is_some_and(|row| row.0 != identity) {
            return Err(invalid("Checkpoint input build options or cut changed"));
        }
        let database = open_database(&inner, &self.path, publication, options, existing.is_none())?;
        let ctx = context(publication);
        let write = database.database.begin_write().map_err(db_error)?;
        {
            let mut meta = write.open_table(META).map_err(db_error)?;
            let data = write.open_table(DATA).map_err(db_error)?;
            let parts = write.open_table(PARTS).map_err(db_error)?;
            match read_value(&meta, tx.crypto(), META_DOMAIN, &ctx, b"identity")? {
                Some(bytes) => {
                    if *bytes != identity {
                        return Err(invalid(
                            "Private checkpoint input database identity differs",
                        ));
                    }
                    let p = state(&meta, tx.crypto(), &ctx)?;
                    if existing.is_none()
                        && (p.contribution_count != 0
                            || p.cursor.is_some()
                            || p.pending_ack.is_some()
                            || p.complete)
                    {
                        return Err(invalid(
                            "Unregistered checkpoint input database contains progress",
                        ));
                    }
                }
                _ => {
                    if existing.is_some()
                        || !meta.is_empty().map_err(db_error)?
                        || !data.is_empty().map_err(db_error)?
                        || !parts.is_empty().map_err(db_error)?
                    {
                        return Err(invalid("Checkpoint input database lost its identity"));
                    }
                    put_value(
                        &mut meta,
                        tx.crypto(),
                        META_DOMAIN,
                        &ctx,
                        b"identity",
                        &identity,
                    )?;
                    put_value(
                        &mut meta,
                        tx.crypto(),
                        META_DOMAIN,
                        &ctx,
                        b"progress",
                        &pb::LocalCheckpointInputProgress::default().encode_to_vec(),
                    )?;
                }
            }
        }
        write.commit().map_err(db_error)?;
        directory(&self.path, publication, false)?.sync()?;
        tx.put_sealed(
            Table::Settings,
            &registration_key(publication),
            &Registration(identity.clone()),
        )?;
        tx.commit()?;
        let lease = inner
            .checkpoint_inputs
            .get(&publication.sequence)
            .and_then(|v| v.session.upgrade())
            .unwrap_or_else(|| Arc::new(()));
        inner.checkpoint_inputs.insert(
            publication.sequence,
            InputBuildLease {
                database: Arc::clone(&database),
                session: Arc::downgrade(&lease),
            },
        );
        Ok(CheckpointInputBuildSession {
            vault: self.clone(),
            publication,
            database: Arc::downgrade(&database),
            _lease: lease,
            identity,
            options,
            cut,
            base_frontier,
            cached_source: None,
        })
    }
    /// Restore the original captured options, source cut and committed private input state.
    fn resume_input_build_body(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointInputBuildSession> {
        let options = {
            let inner = self.lock_inner()?;
            check_reservation(&inner, publication)?;
            let row = inner
                .db
                .read()?
                .get_sealed::<Registration>(Table::Settings, &registration_key(publication))?
                .ok_or_else(|| Error::not_found("Checkpoint input build is unavailable"))?;
            CheckpointInputBuildOptions::from_proto(crate::core::wire::required(
                parse_identity(&row.0)?.options.as_ref(),
                "input options",
            )?)?
        };
        self.start_checkpoint_input_build(publication, options)
    }
}

impl CheckpointInputBuildSession {
    /// Sign and durably prepare the exact completed native input/output claim.
    /// This does not approve authors or admit the checkpoint into active state.
    pub fn prepare_manifest(
        &self,
        limits: crate::core::index::checkpoint_manifest::ManifestLimits,
    ) -> Result<PreparedCheckpointManifest> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                let inner = self.vault.lock_inner()?;
                self.database(&inner.db.read()?)?;
                manifest::prepare(&inner, &self.vault.path, self.publication, limits)
            })
    }

    /// Observe committed progress without consuming an input.
    pub fn progress(&self) -> Result<CheckpointInputBuildProgress> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                self.progress_body()
            })
    }
    /// Consume one captured byte/count budget, or finish one pending acknowledgement.
    pub fn step(&mut self) -> Result<CheckpointInputBuildProgress> {
        let vault = self.vault.clone();
        vault.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.step_body()
        })
    }
    /// Return complete exact author roots in captured cut order.
    pub fn author_roots(&self) -> Result<Vec<AuthorRoot>> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                self.author_roots_body()
            })
    }
    /// Enumerate complete nonempty partitions in kind/generation/prefix order.
    pub fn partitions(
        &self,
        after: Option<&CheckpointInputPartition>,
        limit: usize,
    ) -> Result<Vec<CheckpointInputPartition>> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                self.partitions_body(after, limit)
            })
    }
    /// Read a sorted page, bounded by the captured byte budget and requested count.
    pub fn read_partition(
        &self,
        partition: &CheckpointInputPartition,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Contribution>> {
        self.vault
            .audited(crate::core::audit::AuditOperation::SyncPublish, || {
                self.read_partition_body(partition, after, limit)
            })
    }

    fn database(&self, tx: &impl TxRead) -> Result<Arc<InputDatabase>> {
        registered(tx, self.publication, &self.identity)?;
        let db = self
            .database
            .upgrade()
            .ok_or_else(|| Error::Locked("Checkpoint input session was closed or sealed".into()))?;
        directory(&self.vault.path, self.publication, false)?
            .verify_file("inputs.redb", db.identity)?;
        Ok(db)
    }
    /// Read committed progress without opening a writer or consuming an original.
    fn progress_body(&self) -> Result<CheckpointInputBuildProgress> {
        let inner = self.vault.lock_inner()?;
        let tx = inner.db.read()?;
        let db = self.database(&tx)?;
        summary(&db, tx.crypto(), &context(self.publication))
    }
    /// Consume at most the captured count/byte budget. A completed original is
    /// acknowledged only after its inputs, aggregate and pending-ack state commit.
    fn step_body(&mut self) -> Result<CheckpointInputBuildProgress> {
        let vault = self.vault.clone();
        let inner = vault.lock_inner()?;
        let main = inner.db.read()?;
        let db = self.database(&main)?;
        let ctx = context(self.publication);
        let mut progress = {
            let read = db.database.begin_read().map_err(db_error)?;
            state(
                &read.open_table(META).map_err(db_error)?,
                main.crypto(),
                &ctx,
            )?
        };
        if progress.complete {
            return summary(&db, main.crypto(), &ctx);
        }
        if let Some(bytes) = &progress.pending_ack {
            let pending = reference(bytes)?;
            drop(main);
            let tx = inner.db.write()?;
            let changed = sources::acknowledge_in(
                &inner,
                &tx,
                self.publication,
                pending,
                Some(&registration_key(self.publication)),
            )?;
            if changed {
                tx.commit()?;
            } else {
                drop(tx);
            }
            #[cfg(test)]
            if std::env::var("CIPHERFS_CHECKPOINT_INPUT_EXIT_PHASE").as_deref()
                == Ok("after-primary-ack")
            {
                std::process::exit(71);
            }
            let main = inner.db.read()?;
            let write = db.database.begin_write().map_err(db_error)?;
            progress.pending_ack = None;
            {
                let mut meta = write.open_table(META).map_err(db_error)?;
                put_value(
                    &mut meta,
                    main.crypto(),
                    META_DOMAIN,
                    &ctx,
                    b"progress",
                    &progress.encode_to_vec(),
                )?;
            }
            write.commit().map_err(db_error)?;
            self.cached_source = None;
            return summary(&db, main.crypto(), &ctx);
        }
        let next = sources::reference_for(&main, self.publication)?;
        let Some(next) = next else {
            if progress.cursor.is_some() {
                return Err(invalid(
                    "Checkpoint source disappeared before projection completed",
                ));
            }
            let write = db.database.begin_write().map_err(db_error)?;
            {
                let mut meta = write.open_table(META).map_err(db_error)?;
                let data = write.open_table(DATA).map_err(db_error)?;
                let mut total_sources = 0u64;
                let mut total_inputs = 0u64;
                let mut historical = 0u64;
                for tip in &self.cut.frontier {
                    total_sources = total_sources
                        .checked_add(tip.seq)
                        .ok_or_else(|| invalid("Checkpoint source total overflow"))?;
                    let aggregate = load_aggregate(
                        &meta,
                        main.crypto(),
                        &ctx,
                        self.publication.vault,
                        self.cut.base_anchor,
                        inner.trust_anchor.genesis_hash,
                        tip.device,
                    )?;
                    let compacted =
                        sources::compacted_descriptor_count(&self.base_frontier, tip.device);
                    let descriptors = aggregate.kind_count(ContributionKind::SegmentDescriptors);
                    let extra = tip
                        .seq
                        .checked_sub(compacted)
                        .and_then(|current| descriptors.checked_sub(current))
                        .filter(|extra| *extra <= compacted)
                        .ok_or_else(|| invalid("Checkpoint author descriptor coverage differs"))?;
                    historical = historical
                        .checked_add(extra)
                        .ok_or_else(|| invalid("Checkpoint descriptor count overflow"))?;
                    total_inputs = total_inputs
                        .checked_add(aggregate.author_root()?.contribution_count)
                        .ok_or_else(|| invalid("Checkpoint aggregate total overflow"))?;
                }
                if progress.source_count != total_sources
                    || progress.historical_descriptor_count != historical
                    || progress.contribution_count != total_inputs
                    || Some(data.len().map_err(db_error)?)
                        != total_inputs.checked_add(progress.manifest_page_count)
                {
                    return Err(invalid("Checkpoint input completion counts differ"));
                }
                progress.complete = true;
                put_value(
                    &mut meta,
                    main.crypto(),
                    META_DOMAIN,
                    &ctx,
                    b"progress",
                    &progress.encode_to_vec(),
                )?;
            }
            write.commit().map_err(db_error)?;
            return summary(&db, main.crypto(), &ctx);
        };
        if self
            .cached_source
            .as_ref()
            .is_none_or(|v| v.reference() != next)
        {
            self.cached_source = sources::next_for(&inner, &main, self.publication)?;
        }
        let source = self
            .cached_source
            .as_ref()
            .ok_or_else(|| invalid("Checkpoint original source is unavailable"))?;
        if source.reference() != next {
            return Err(invalid("Checkpoint original source changed"));
        }
        progress.source_count = sources::source_prefix(&self.cut, next, false)?;
        let mut inputs = if let Some(bytes) = &progress.cursor {
            source.resume_contributions(bytes)?
        } else {
            source.contributions()
        };
        let write = db.database.begin_write().map_err(db_error)?;
        {
            let mut meta = write.open_table(META).map_err(db_error)?;
            let mut data = write.open_table(DATA).map_err(db_error)?;
            let mut parts = write.open_table(PARTS).map_err(db_error)?;
            let mut aggregate = load_aggregate(
                &meta,
                main.crypto(),
                &ctx,
                self.publication.vault,
                self.cut.base_anchor,
                inner.trust_anchor.genesis_hash,
                next.device,
            )?;
            let mut sizes = record_sizes(&progress);
            let filter = sources::PreBaseFilter::new(&main, &self.cut)?;
            let compacted = sources::compacted_descriptor_count(&self.base_frontier, next.device);
            let mut count = 0usize;
            let mut size_bytes = 0usize;
            while count < self.options.step_max_count {
                let before = inputs.save_cursor()?;
                let Some(item) = inputs.next() else {
                    progress.cursor = None;
                    progress.pending_ack = Some(reference_bytes(next));
                    progress.source_count = progress
                        .source_count
                        .checked_add(1)
                        .ok_or_else(|| invalid("Checkpoint source count overflow"))?;
                    break;
                };
                let item = item?;
                // Inside `base_anchor`'s cut (`seq <= base_seq`), apply the
                // deterministic `FORMAT.md §6.4` survival rules.
                let historical =
                    item.kind == ContributionKind::SegmentDescriptors && next.seq <= compacted;
                if historical && !filter.retain_descriptor(&main, source)? {
                    progress.cursor = Some(inputs.save_cursor()?);
                    count += 1;
                    continue;
                }
                if item.kind != ContributionKind::SegmentDescriptors
                    && !filter.retain_record(
                        &main,
                        next.device,
                        next.seq,
                        item.kind,
                        &item.contribution,
                    )?
                {
                    progress.cursor = Some(inputs.save_cursor()?);
                    count += 1;
                    continue;
                }
                if item.kind != ContributionKind::SegmentDescriptors
                    && next.seq <= compacted
                    && !source.has_descriptor()
                {
                    return Err(invalid(
                        "Historical checkpoint source has no descriptor to join",
                    ));
                }
                let contribution = if historical {
                    filter.project_descriptor(&main, next.device, next.seq, item.contribution)?
                } else {
                    item.contribution
                };
                let p = pb::LocalCheckpointContribution {
                    key: contribution.key().to_vec(),
                    value: contribution.value().to_vec(),
                    committed_epoch_ms: contribution.commit_time_ms(),
                };
                let encoded = Zeroizing::new(p.encode_to_vec());
                if encoded.len() > self.options.step_max_bytes {
                    return Err(invalid(
                        "Checkpoint input exceeds the captured transaction budget",
                    ));
                }
                if size_bytes
                    .checked_add(encoded.len())
                    .is_none_or(|v| v > self.options.step_max_bytes)
                {
                    progress.cursor = Some(before);
                    break;
                }
                let partition = partition_key(self.options, item.kind, &contribution)?;
                let key = [partition.as_slice(), contribution.key()].concat();
                if key.len() > 28 + KEY_MAX_BYTES
                    || data.get(key.as_slice()).map_err(db_error)?.is_some()
                {
                    return Err(invalid(
                        "Checkpoint input key is oversized or already consumed",
                    ));
                }
                put_value(&mut data, main.crypto(), DATA_DOMAIN, &ctx, &key, &encoded)?;
                count_in_partition(&mut parts, main.crypto(), &ctx, &partition, &p.key)?;
                sizes.add_original(item.kind, &contribution)?;
                aggregate.insert(item.kind, &contribution)?;
                if historical {
                    progress.historical_descriptor_count = progress
                        .historical_descriptor_count
                        .checked_add(1)
                        .ok_or_else(|| invalid("Checkpoint descriptor count overflow"))?;
                }
                // Every surviving `Entries` version resolves all of its manifest
                // pages from `ManifestPages` with no missing-page exemption (`FORMAT.md §6.4`).
                if item.kind == ContributionKind::Entries
                    && let Some((_, root)) = contribution.manifest_version()?
                {
                    let held = crate::core::storage::manifest_pages::TxPages(&main);
                    for page in crate::core::index::manifest::pages_of(&root, &held)? {
                        let page = Contribution::manifest_page(&page)?;
                        let partition =
                            partition_key(self.options, ContributionKind::ManifestPages, &page)?;
                        let key = [partition.as_slice(), page.key()].concat();
                        if data.get(key.as_slice()).map_err(db_error)?.is_some() {
                            continue;
                        }
                        let encoded = Zeroizing::new(
                            pb::LocalCheckpointContribution {
                                key: page.key().to_vec(),
                                value: page.value().to_vec(),
                                committed_epoch_ms: 0,
                            }
                            .encode_to_vec(),
                        );
                        put_value(&mut data, main.crypto(), DATA_DOMAIN, &ctx, &key, &encoded)?;
                        count_in_partition(
                            &mut parts,
                            main.crypto(),
                            &ctx,
                            &partition,
                            page.key(),
                        )?;
                        sizes.add_original(ContributionKind::ManifestPages, &page)?;
                        progress.manifest_page_count = progress
                            .manifest_page_count
                            .checked_add(1)
                            .ok_or_else(|| invalid("Checkpoint page count overflow"))?;
                        size_bytes += encoded.len();
                    }
                }
                progress.max_input_time_epoch_ms = progress
                    .max_input_time_epoch_ms
                    .max(contribution.commit_time_ms());
                progress.contribution_count = progress
                    .contribution_count
                    .checked_add(1)
                    .ok_or_else(|| invalid("Checkpoint input count overflow"))?;
                progress.cursor = Some(inputs.save_cursor()?);
                count += 1;
                size_bytes += encoded.len();
            }
            progress.original_record_body_length_bytes = sizes.original_record_body_length_bytes;
            progress.original_record_count = sizes.original_record_count;
            progress.unit_reference_count = sizes.unit_reference_count;
            put_value(
                &mut meta,
                main.crypto(),
                META_DOMAIN,
                &ctx,
                &author_key(next.device),
                &aggregate.canonical_bytes()?,
            )?;
            put_value(
                &mut meta,
                main.crypto(),
                META_DOMAIN,
                &ctx,
                b"progress",
                &progress.encode_to_vec(),
            )?;
        }
        write.commit().map_err(db_error)?;
        summary(&db, main.crypto(), &ctx)
    }
    /// Complete exact author roots in the captured cut's author order.
    fn author_roots_body(&self) -> Result<Vec<AuthorRoot>> {
        let inner = self.vault.lock_inner()?;
        let main = inner.db.read()?;
        let db = self.database(&main)?;
        let read = db.database.begin_read().map_err(db_error)?;
        let meta = read.open_table(META).map_err(db_error)?;
        let ctx = context(self.publication);
        if !state(&meta, main.crypto(), &ctx)?.complete {
            return Err(invalid("Checkpoint input build is incomplete"));
        }
        self.cut
            .frontier
            .iter()
            .map(|tip| {
                load_aggregate(
                    &meta,
                    main.crypto(),
                    &ctx,
                    self.publication.vault,
                    self.cut.base_anchor,
                    inner.trust_anchor.genesis_hash,
                    tip.device,
                )?
                .author_root()
            })
            .collect()
    }
    /// Enumerate complete nonempty partitions in kind/generation/prefix order.
    fn partitions_body(
        &self,
        after: Option<&CheckpointInputPartition>,
        limit: usize,
    ) -> Result<Vec<CheckpointInputPartition>> {
        if !(1..=4096).contains(&limit) {
            return Err(Error::InvalidConfig(
                "Checkpoint partition page count is out of range".into(),
            ));
        }
        let inner = self.vault.lock_inner()?;
        let main = inner.db.read()?;
        let db = self.database(&main)?;
        let read = db.database.begin_read().map_err(db_error)?;
        let ctx = context(self.publication);
        if !state(
            &read.open_table(META).map_err(db_error)?,
            main.crypto(),
            &ctx,
        )?
        .complete
        {
            return Err(invalid("Checkpoint input build is incomplete"));
        }
        let parts = read.open_table(PARTS).map_err(db_error)?;
        let start = after
            .map(|p| summary_key(p, self.options))
            .transpose()?
            .unwrap_or_default();
        let mut result = Vec::new();
        for row in parts.range(start.as_slice()..).map_err(db_error)? {
            let (key, value) = row.map_err(db_error)?;
            if after.is_some() && key.value() == start {
                continue;
            }
            let opened = main
                .crypto()
                .open(PART_DOMAIN, &aad(&ctx, key.value()), value.value())?;
            result.push(partition_summary(key.value(), &opened, self.options)?);
            if result.len() == limit {
                break;
            }
        }
        Ok(result)
    }
    /// Read a bounded sorted page of exact immutable inputs. The logical key is
    /// an exclusive continuation; the captured byte limit also bounds each page.
    fn read_partition_body(
        &self,
        partition: &CheckpointInputPartition,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Contribution>> {
        if !(1..=4096).contains(&limit) || after.is_some_and(|v| v.len() > KEY_MAX_BYTES) {
            return Err(Error::InvalidConfig(
                "Checkpoint input page bounds are out of range".into(),
            ));
        }
        let inner = self.vault.lock_inner()?;
        let main = inner.db.read()?;
        let db = self.database(&main)?;
        let read = db.database.begin_read().map_err(db_error)?;
        let ctx = context(self.publication);
        if !state(
            &read.open_table(META).map_err(db_error)?,
            main.crypto(),
            &ctx,
        )?
        .complete
        {
            return Err(invalid("Checkpoint input build is incomplete"));
        }
        let prefix = summary_key(partition, self.options)?;
        let parts = read.open_table(PARTS).map_err(db_error)?;
        let stored = read_value(&parts, main.crypto(), PART_DOMAIN, &ctx, &prefix)?
            .ok_or_else(|| invalid("Checkpoint input partition is unavailable"))?;
        if partition_summary(&prefix, &stored, self.options)? != *partition {
            return Err(invalid("Checkpoint input partition summary changed"));
        }
        let start = [prefix.as_slice(), after.unwrap_or_default()].concat();
        let end = prefix_end(&prefix)?;
        let data = read.open_table(DATA).map_err(db_error)?;
        let mut result = Vec::new();
        let mut size_bytes = 0usize;
        for row in data
            .range(start.as_slice()..end.as_slice())
            .map_err(db_error)?
        {
            let (key, value) = row.map_err(db_error)?;
            if after.is_some_and(|v| &key.value()[28..] <= v) {
                continue;
            }
            let (kind, input) = decode_input(
                key.value(),
                value.value(),
                main.crypto(),
                &ctx,
                self.options,
            )?;
            if kind != partition.kind {
                return Err(invalid("Checkpoint input page kind differs"));
            }
            let input_bytes = input
                .key()
                .len()
                .checked_add(input.value().len())
                .ok_or_else(|| invalid("Checkpoint input page size overflow"))?;
            if size_bytes
                .checked_add(input_bytes)
                .is_none_or(|v| v > self.options.step_max_bytes)
            {
                break;
            }
            size_bytes += input_bytes;
            result.push(input);
            if result.len() == limit {
                break;
            }
        }
        Ok(result)
    }
}

/// Build a publication claim only from the exact complete native construction.
pub(super) fn draft_manifest(
    inner: &VaultInner,
    main: &impl TxRead,
    path: &std::path::Path,
    publication: CheckpointPublicationReservation,
) -> Result<crate::core::index::checkpoint_manifest::Manifest> {
    use crate::core::index::checkpoint_manifest::Manifest;
    use crate::core::index::finality::retained_state::{ArchiveKind, build_archive_pages};
    let registration = main
        .get_sealed::<Registration>(Table::Settings, &registration_key(publication))?
        .ok_or_else(|| invalid("Checkpoint input registration is missing"))?;
    registered(main, publication, &registration.0)?;
    let identity = parse_identity(&registration.0)?;
    let options = CheckpointInputBuildOptions::from_proto(crate::core::wire::required(
        identity.options.as_ref(),
        "input options",
    )?)?;
    let cut = sources::cut_for(main, publication)?;
    let db = open_database(inner, path, publication, options, false)?;
    output::check(inner, publication, &db, main, options)?;
    let ctx = context(publication);
    let read = db.database.begin_read().map_err(db_error)?;
    let meta = read.open_table(META).map_err(db_error)?;
    let progress = state(&meta, main.crypto(), &ctx)?;
    let output = output::load(&meta, main.crypto(), &ctx)?
        .ok_or_else(|| invalid("Checkpoint shard output is unavailable"))?;
    let catalog_root =
        output::root(&output)?.ok_or_else(|| invalid("Checkpoint shard output is incomplete"))?;
    if !progress.complete {
        return Err(invalid("Checkpoint inputs are incomplete"));
    }
    let mut roots = Vec::new();
    let mut authority_tips = Vec::new();
    for tip in &cut.frontier {
        roots.push(
            load_aggregate(
                &meta,
                main.crypto(),
                &ctx,
                inner.vault_id,
                cut.base_anchor,
                inner.trust_anchor.genesis_hash,
                tip.device,
            )?
            .author_root()?,
        );
        if sources::is_omitted_base_tip(main, cut.base_anchor, *tip)? {
            // The base anchor names the permission tip of its own frontier.
            authority_tips.extend(
                crate::core::storage::anchor_archive::cut_for_anchor(main, cut.base_anchor)?
                    .authority_tips
                    .iter()
                    .filter(|known| known.device == tip.device),
            );
            continue;
        }
        let permission = crate::core::storage::source_clocks::authority_context(main, *tip)?;
        if permission.sequence != 0 {
            let reference = crate::core::storage::authority_archive::at_counter(
                main,
                tip.device,
                permission.sequence,
            )?;
            if reference.segment_seq > tip.seq
                || main.segment_hash(&reference.device, reference.segment_seq)?
                    != Some(reference.hash)
            {
                return Err(invalid(
                    "Checkpoint permission tip is outside its source cut",
                ));
            }
            authority_tips.push(reference);
        }
    }
    let epoch = publication.epoch;
    let key = inner
        .index_keys
        .get(&epoch)
        .ok_or_else(|| invalid("Checkpoint archive index key is missing"))?;
    let mut authority_originals = Vec::new();
    let base = crate::core::storage::anchor_archive::frontier_for_anchor(main, cut.base_anchor)?;
    crate::core::storage::authority_archive::visit_anchor_sources(
        main,
        &cut.frontier,
        &base,
        |device, seq| inner.archived_original_at(main, device, seq),
        |bytes| {
            authority_originals.push(bytes.to_vec());
            Ok(())
        },
    )?;
    let authority_archive_pages = build_archive_pages(
        inner.vault_id,
        epoch,
        key,
        ArchiveKind::Authority,
        authority_originals.into_iter().map(Ok),
        |name, bytes| super::bootstrap::retain(path, name, &bytes),
    )?;
    let anchors = crate::core::storage::anchor_archive::portable_chain(main, cut.base_anchor)?;
    let anchor_archive_pages = build_archive_pages(
        inner.vault_id,
        epoch,
        key,
        ArchiveKind::Anchors,
        anchors.into_iter().map(Ok),
        |name, bytes| super::bootstrap::retain(path, name, &bytes),
    )?;
    let mut manifest = Manifest {
        vault_id: inner.vault_id,
        publisher: publication.publisher,
        publication_seq: publication.sequence,
        base_anchor: cut.base_anchor,
        frontier: cut.frontier,
        authority_tips,
        catalog_root,
        author_roots: roots,
        authority_archive_pages,
        anchor_archive_pages,
        index_size_summary: IndexSizeSummary::default(),
    };
    let directory = super::spool(path, publication, false)?;
    manifest.index_size_summary = IndexSizeSummary {
        catalogue_and_shard_length_bytes: super::manifest::catalogue_and_shard_length(
            &manifest,
            &mut |name| super::read_file(&directory, *name).map(Some),
            &inner.index_keys,
        )?,
        archive_length_bytes: super::manifest::object_lengths(super::manifest::local_archives(
            inner, path, &manifest, false,
        )?)?,
        ..record_sizes(&progress)
    };
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_input_build_process_exit_child() -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_CHECKPOINT_INPUT_EXIT_ROOT") else {
            return Ok(());
        };
        let vault = Vault::open(path, "pw")?;
        let publication = vault.checkpoint_publication_reservation(1)?;
        let mut build = vault.resume_checkpoint_input_build(publication)?;
        let phase = std::env::var("CIPHERFS_CHECKPOINT_INPUT_EXIT_PHASE").unwrap_or_default();
        if phase == "after-input" {
            build.step()?;
            std::process::exit(71);
        }
        loop {
            let p = build.step()?;
            if phase == "before-ack" && p.source_count == 1 {
                std::process::exit(71);
            }
            if p.complete {
                return Err(invalid("Child did not reach its process-exit boundary"));
            }
        }
    }

    #[test]
    fn checkpoint_input_build_process_exits_preserve_atomic_consumption_and_ack_retry() -> Result<()>
    {
        for phase in ["after-input", "before-ack", "after-primary-ack"] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            for n in 0..3 {
                vault.write_file(&format!("file-{n}"), b"original")?;
            }
            let publication = vault.reserve_checkpoint_publication()?;
            let build = vault.start_checkpoint_input_build(
                publication,
                CheckpointInputBuildOptions {
                    step_max_count: 1,
                    ..Default::default()
                },
            )?;
            drop(build);
            vault.close()?;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "core::vault::checkpoint_publication::inputs::tests::checkpoint_input_build_process_exit_child", "--nocapture"])
                .env("CIPHERFS_CHECKPOINT_INPUT_EXIT_ROOT", root.path())
                .env("CIPHERFS_CHECKPOINT_INPUT_EXIT_PHASE", phase).output()?;
            assert_eq!(
                child.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let vault = Vault::open(root.path(), "pw")?;
            let mut build = vault.resume_checkpoint_input_build(publication)?;
            vault.fsck(true)?;
            for round in 0..64 {
                if build.step()?.complete {
                    break;
                }
                assert!(round < 63);
            }
            let progress = build.progress()?;
            assert!(progress.complete);
            assert_eq!(progress.source_count, 2);
            assert_eq!(progress.contribution_count, 5);
            assert_eq!(build.author_roots()?[0].contribution_count, 5);
            vault.fsck(true)?;
        }
        Ok(())
    }

    #[test]
    fn checkpoint_input_output_process_exit_child() -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_CHECKPOINT_OUTPUT_EXIT_ROOT") else {
            return Ok(());
        };
        let vault = Vault::open(path, "pw")?;
        let publication = vault.checkpoint_publication_reservation(1)?;
        let build = vault.resume_checkpoint_input_build(publication)?;
        for _ in 0..64 {
            if build
                .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
                .root
                .is_some()
            {
                return Err(invalid("Output child missed its exit boundary"));
            }
        }
        Err(invalid("Output child exceeded its step bound"))
    }

    #[test]
    fn checkpoint_input_output_process_exits_retry_preparation_append_and_root() -> Result<()> {
        for phase in [
            "after-shard-preparation",
            "after-pending-shard",
            "after-catalogue-append",
            "after-catalogue-root",
        ] {
            let root = tempfile::tempdir()?;
            let vault = Vault::create(root.path(), "pw")?;
            vault.write_file("original", b"immutable original")?;
            let publication = vault.reserve_checkpoint_publication()?;
            let mut build = vault.start_checkpoint_input_build(
                publication,
                CheckpointInputBuildOptions::default(),
            )?;
            for round in 0..64 {
                if build.step()?.complete {
                    break;
                }
                assert!(round < 63);
            }
            let expected_count = build.progress()?.contribution_count;
            drop(build);
            vault.close()?;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "core::vault::checkpoint_publication::inputs::tests::checkpoint_input_output_process_exit_child", "--nocapture"])
                .env("CIPHERFS_CHECKPOINT_OUTPUT_EXIT_ROOT", root.path())
                .env("CIPHERFS_CHECKPOINT_OUTPUT_EXIT_PHASE", phase).output()?;
            assert_eq!(
                child.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let vault = Vault::open(root.path(), "pw")?;
            let build = vault.resume_checkpoint_input_build(publication)?;
            vault.fsck(true)?;
            let mut completed = None;
            for round in 0..64 {
                let p =
                    build.build_shards_step(ShardLimits::default(), CatalogueLimits::default())?;
                vault.fsck(true)?;
                if let Some(root) = p.root {
                    assert_eq!(p.contribution_count, expected_count);
                    completed = Some(root);
                    break;
                }
                assert!(round < 63);
            }
            let completed = completed.unwrap();
            assert_eq!(
                build
                    .build_shards_step(ShardLimits::default(), CatalogueLimits::default())?
                    .root,
                Some(completed)
            );
        }
        Ok(())
    }

    #[test]
    fn checkpoint_input_sessions_close_with_vault_and_old_epoch_cannot_capture_new_data()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "pw")?;
        let pending = PendingDevice::new("peer")?;
        let request = pending.request()?;
        vault.enroll_device(&request)?;
        let old = vault.reserve_checkpoint_publication()?;
        vault.revoke_device(request.device)?;
        vault.write_file("new-epoch", b"private new epoch input")?;
        assert!(
            vault
                .start_checkpoint_input_build(old, CheckpointInputBuildOptions::default())
                .is_err()
        );
        let publication = vault.reserve_checkpoint_publication()?;
        let mut build = vault
            .start_checkpoint_input_build(publication, CheckpointInputBuildOptions::default())?;
        build.step()?;
        vault.close()?;
        assert!(build.progress().is_err());
        drop(build);
        let reopened = Vault::open(root.path(), "pw")?;
        let mut resumed = reopened.resume_checkpoint_input_build(publication)?;
        for round in 0..64 {
            if resumed.step()?.complete {
                break;
            }
            assert!(round < 63);
        }
        assert!(resumed.progress()?.complete);
        reopened.fsck(true)?;
        Ok(())
    }

    #[test]
    fn native_checkpoint_input_build_resumes_sorted_partitions_and_exact_author_roots() -> Result<()>
    {
        let root = tempfile::tempdir()?;
        let mut vault = Vault::create(root.path(), "pw")?;
        for n in 0..9 {
            vault.write_file(&format!("input-{n}"), format!("original-{n}").as_bytes())?;
        }
        let reservation = vault.reserve_pack_slot()?;
        let mut payload = Vec::new();
        let mut ranges = Vec::new();
        for n in 0..9 {
            for hash in vault.content_units(&format!("input-{n}"))? {
                let bytes = vault.get_cached_ciphertext(&hash)?.unwrap();
                ranges.push((hash, payload.len() as u64, bytes.len() as u64));
                payload.extend_from_slice(&bytes);
            }
        }
        let pack = crate::core::index::PackId::new(
            vault.device_id()?,
            reservation.slot(),
            *blake3::hash(&payload).as_bytes(),
            payload.len() as u64,
        )?;
        let locator = crate::core::index::PackLocator::single(
            ObjectName::pack_slot(pack),
            crate::core::index::UnitEncryption::TEST,
            ranges,
        );
        let prepared = vault.prepare_pack_slot(
            reservation,
            pack.hash(),
            pack.length_bytes(),
            crate::core::storage::checkpoint_pack::locator_root(pack, &locator)?,
        )?;
        vault.publish_pack_slot(prepared, vec![locator])?;
        vault.publish_sync_position()?;
        let publication = vault.reserve_checkpoint_publication()?;
        let options = CheckpointInputBuildOptions {
            step_max_count: 2,
            ..Default::default()
        };
        let mut build = vault.start_checkpoint_input_build(publication, options)?;
        let cut = vault.start_checkpoint_source_scan(publication)?;
        let first = vault
            .next_checkpoint_source(publication)?
            .unwrap()
            .reference();
        assert!(
            vault
                .acknowledge_checkpoint_source(publication, first)
                .is_err()
        );
        vault.write_file("later", b"outside this build")?;
        assert!(build.author_roots().is_err());
        let mut rounds = 0;
        loop {
            let progress = build.step()?;
            vault.fsck(false)?;
            rounds += 1;
            drop(build);
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            build = vault.resume_checkpoint_input_build(publication)?;
            assert_eq!(build.progress()?, progress);
            if progress.complete {
                break;
            }
            assert!(rounds < 100);
        }
        let mut expected = crate::core::index::checkpoint_inputs::AuthorCommitment::empty(
            vault.vault_id()?,
            cut.base_anchor,
            vault.device_id()?,
        )?;
        // The reference producer independently reads the captured original prefix.
        for tip in &cut.frontier {
            for seq in 1..=tip.seq {
                let bytes = vault.export_segments_since(&[])?.into_iter().find(|(name, _)| {
                    matches!(name, ObjectName::Segment { device, seq: found, .. } if *device == tip.device && *found == seq)
                }).unwrap().1;
                let source = {
                    let inner = vault.lock_inner()?;
                    let header = segment::verify_signature(&bytes)?;
                    inner.decode_index_segment(&bytes, &inner.index_keys[&header.epoch])?
                };
                for value in crate::core::index::checkpoint_inputs::OriginalContributions::new(
                    &source,
                    segment::segment_hash(&bytes),
                    bytes.len() as u64,
                )
                .with_original_source(&bytes)
                {
                    let value = value?;
                    expected.insert(value.kind, &value.contribution)?;
                }
            }
        }
        assert_eq!(expected.kind_count(ContributionKind::Entries), 9);
        assert_eq!(expected.kind_count(ContributionKind::Locators), 1);
        assert!(expected.kind_count(ContributionKind::SegmentDescriptors) >= 1);
        assert!(expected.kind_count(ContributionKind::Positions) >= 1);
        assert_eq!(build.author_roots()?, vec![expected.author_root()?]);
        let partitions = build.partitions(None, 64)?;
        let mut count = 0;
        for partition in partitions {
            let mut after = None;
            let mut seen = 0;
            loop {
                let page = build.read_partition(&partition, after.as_deref(), 3)?;
                if page.is_empty() {
                    break;
                }
                for pair in page.windows(2) {
                    assert!(pair[0].key() < pair[1].key());
                }
                if let Some(prior) = after.as_deref() {
                    assert!(prior < page[0].key());
                }
                after = page.last().map(|v| v.key().to_vec());
                seen += page.len() as u64;
            }
            assert_eq!(seen, partition.contribution_count);
            count += seen;
        }
        assert_eq!(count, build.progress()?.contribution_count);
        let shard_limits = ShardLimits {
            shard_max_bytes: 4096,
            ..Default::default()
        };
        let catalogue_limits = CatalogueLimits {
            page_max_bytes: 8192,
            fanout_max_count: 2,
            ..Default::default()
        };
        let mut physical = None;
        for round in 0..128 {
            let progress = build.build_shards_step(shard_limits, catalogue_limits)?;
            vault.fsck(true)?;
            drop(build);
            vault.close()?;
            vault = Vault::open(root.path(), "pw")?;
            build = vault.resume_checkpoint_input_build(publication)?;
            if let Some(root) = progress.root {
                physical = Some(root);
                break;
            }
            assert!(round < 127);
        }
        let physical = physical.unwrap();
        assert_eq!(
            build
                .build_shards_step(shard_limits, catalogue_limits)?
                .root,
            Some(physical.clone())
        );
        assert!(
            build
                .build_shards_step(ShardLimits::default(), catalogue_limits)
                .is_err()
        );
        assert!(
            vault
                .finish_checkpoint_catalogue_build(publication)
                .is_err()
        );
        let key = {
            let inner = vault.lock_inner()?;
            **inner.index_keys.get(&publication.key_epoch()).unwrap()
        };
        let mut walker = crate::core::index::checkpoint_catalogue::CatalogueWalker::new(
            vault.vault_id()?,
            physical,
            catalogue_limits,
        )?;
        let mut actual =
            AuthorCommitment::empty(vault.vault_id()?, cut.base_anchor, vault.device_id()?)?;
        let mut total = 0u64;
        let mut physical_inputs = Vec::new();
        while let Some(reference) = walker.next(
            &mut |name| vault.prepared_checkpoint_data(publication, *name).map(Some),
            &key,
        )? {
            let bytes = vault.prepared_checkpoint_data(publication, reference.name())?;
            let (_, inputs) = crate::core::index::checkpoint::open_shard(
                vault.vault_id()?,
                reference.kind(),
                &key,
                &bytes,
                shard_limits,
            )?;
            for input in inputs {
                total += 1;
                actual.insert(reference.kind(), &input)?;
                physical_inputs.push((reference.kind(), input));
            }
        }
        assert_eq!(total, count);
        assert_eq!(actual.author_root()?, expected.author_root()?);
        // Consume the physical set without recovering any ordinary container.
        // All originals and derived hints must agree before materialization.
        {
            use crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor;
            let inner = vault.lock_inner()?;
            let mut sources = std::collections::BTreeMap::new();
            for (kind, input) in &physical_inputs {
                if *kind == ContributionKind::SegmentDescriptors {
                    let source = CheckpointSourceDescriptor::decode(
                        input,
                        &inner.trust_anchor,
                        &|epoch| {
                            inner
                                .index_keys
                                .get(&epoch)
                                .map(|key| zeroize::Zeroizing::new(**key))
                        },
                        |hash| {
                            crate::core::storage::anchor_archive::cut_for_anchor(
                                &inner.db.read()?,
                                hash,
                            )
                        },
                    )?;
                    let reference = source.reference();
                    assert!(
                        sources
                            .insert((reference.device, reference.seq), source)
                            .is_none()
                    );
                }
            }
            let mut originals = std::collections::BTreeMap::new();
            for (kind, input) in &physical_inputs {
                if *kind == ContributionKind::SegmentDescriptors {
                    continue;
                }
                let device = DeviceId(crate::core::helpers::try_bytes_into(&input.key()[..32])?);
                let seq =
                    u64::from_be_bytes(crate::core::helpers::try_bytes_into(&input.key()[32..40])?);
                let source = &sources[&(device, seq)];
                let record = source.record_with_file(
                    *kind,
                    input,
                    inner.db.read()?.crypto().version_file(),
                    &crate::core::storage::manifest_pages::StorePages(&inner.db),
                )?;
                assert!(
                    originals
                        .insert((device, seq, record.ordinal()), record)
                        .is_none()
                );
            }
            let normalized_range_count: usize = originals
                .values()
                .map(|record| match record.record() {
                    IndexRecord::PackLocator(locator) => locator.units().len(),
                    _ => 0,
                })
                .sum();
            assert_eq!(normalized_range_count, 9);
        }
        let manifest_limits = crate::core::index::checkpoint_manifest::ManifestLimits::default();
        let prepared = build.prepare_manifest(manifest_limits)?;
        let opened = crate::core::index::checkpoint_manifest::open_manifest(
            prepared.bytes(),
            &key,
            manifest_limits,
        )?;
        assert_eq!(opened.name, prepared.name());
        assert_eq!(opened.manifest.frontier, cut.frontier);
        assert_eq!(opened.manifest.base_anchor, cut.base_anchor);
        assert_eq!(opened.manifest.author_roots, build.author_roots()?);
        assert_eq!(opened.manifest.authority_tips.len(), 1);
        assert_eq!(opened.manifest.authority_tips[0].authority_seq, 1);
        assert!(
            build
                .prepare_manifest(crate::core::index::checkpoint_manifest::ManifestLimits {
                    manifest_max_bytes: 1,
                })
                .is_err()
        );
        drop(build);
        vault.close()?;
        vault = Vault::open(root.path(), "pw")?;
        build = vault.resume_checkpoint_input_build(publication)?;
        assert_eq!(build.prepare_manifest(manifest_limits)?, prepared);
        assert_eq!(vault.prepared_checkpoint_manifest(publication)?, prepared);

        assert_eq!(vault.read_file("later")?, b"outside this build");
        drop(build);
        vault.fsck(true)?;
        Ok(())
    }
}
