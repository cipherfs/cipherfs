//! Durable bounded catalogue deliveries for checkpoint publication and import.

use super::*;
use crate::core::index::checkpoint_catalogue::{
    CATALOGUE_CURSOR_MAX_BYTES, CATALOGUE_REFERENCE_MAX_BYTES, CatalogueLimits, CatalogueReference,
    CatalogueWalker, ShardReference,
};
use crate::core::wire::metadata_generated as pb;
use prost::Message;

const JOB_PREFIX: &[u8] = b"checkpoint-catalogue-job/v1/";
const BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;
const BATCH_MAX_COUNT: usize = 4_096;

/// Opaque device-local retry journal identity. It carries no shared authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointCatalogueJobId([u8; 16]);
impl CheckpointCatalogueJobId {
    /// Persist this handle alongside the consuming publication or import job.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
    /// Restore a previously persisted handle; the sealed row must still exist.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
    fn key(self) -> Vec<u8> {
        [JOB_PREFIX, self.0.as_slice()].concat()
    }
}

/// Captured traversal and delivery bounds, retained for the whole job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointCatalogueJobOptions {
    /// Authenticated directory page resource limits.
    pub catalogue: CatalogueLimits,
    /// Maximum canonical reference bytes per durable delivery, 16 KiB..8 MiB.
    pub batch_max_bytes: usize,
    /// Maximum references per durable delivery, 1..4096.
    pub batch_max_count: usize,
}
impl Default for CheckpointCatalogueJobOptions {
    fn default() -> Self {
        Self {
            catalogue: CatalogueLimits::default(),
            batch_max_bytes: 1024 * 1024,
            batch_max_count: 128,
        }
    }
}
impl CheckpointCatalogueJobOptions {
    fn validate(self) -> Result<()> {
        if !(CATALOGUE_REFERENCE_MAX_BYTES..=BATCH_MAX_BYTES).contains(&self.batch_max_bytes)
            || !(1..=BATCH_MAX_COUNT).contains(&self.batch_max_count)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint catalogue batch bounds are out of range".into(),
            ));
        }
        Ok(())
    }
}

/// A committed delivery, replayed until explicitly acknowledged. References
/// authenticate physical layout only; author approval and source checks follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointCatalogueBatch {
    /// Delivery number within this local job, starting at one.
    pub sequence: u64,
    /// At most the captured byte and count budgets, in catalogue order.
    pub references: Vec<ShardReference>,
    /// All physical directory pages have been successfully exhausted.
    pub complete: bool,
}
impl CheckpointCatalogueBatch {
    fn from_proto(value: &pb::LocalCheckpointCatalogueBatch) -> Result<Self> {
        Ok(Self {
            sequence: value.sequence,
            references: value
                .references
                .iter()
                .map(|body| ShardReference::from_canonical_bytes(body))
                .collect::<Result<_>>()?,
            complete: value.complete,
        })
    }
}

struct Job(pb::LocalCheckpointCatalogueJob);
impl Job {
    fn cursor(&self) -> Result<pb::LocalCheckpointCatalogueCursor> {
        if self.0.cursor.len() > CATALOGUE_CURSOR_MAX_BYTES {
            return Err(Error::Corrupted(
                "Checkpoint job cursor exceeds its bound".into(),
            ));
        }
        let cursor: pb::LocalCheckpointCatalogueCursor =
            crate::core::wire::decode_message(&self.0.cursor)?;
        if cursor.encode_to_vec() != self.0.cursor {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint job cursor".into(),
            ));
        }
        Ok(cursor)
    }
    fn options(
        &self,
        cursor: &pb::LocalCheckpointCatalogueCursor,
    ) -> Result<CheckpointCatalogueJobOptions> {
        let options = CheckpointCatalogueJobOptions {
            catalogue: CatalogueLimits {
                page_max_bytes: usize::try_from(cursor.page_max_bytes)
                    .map_err(|_| Error::Corrupted("Checkpoint page budget overflow".into()))?,
                fanout_max_count: cursor.fanout_max_count as usize,
                depth_max_count: cursor.depth_max_count,
            },
            batch_max_bytes: usize::try_from(self.0.batch_max_bytes)
                .map_err(|_| Error::Corrupted("Checkpoint batch budget overflow".into()))?,
            batch_max_count: self.0.batch_max_count as usize,
        };
        options.validate()?;
        Ok(options)
    }
    fn validate(&self) -> Result<()> {
        let cursor = self.cursor()?;
        let options = self.options(&cursor)?;
        let vault = VaultId(crate::core::helpers::try_bytes_into(&cursor.vault_id)?);
        let root = CatalogueReference::from_canonical_bytes(&cursor.root)?;
        CatalogueWalker::new(vault, root, options.catalogue)?;
        if self.0.next_batch_sequence == 0 {
            return Err(Error::Corrupted(
                "Checkpoint delivery sequence is zero".into(),
            ));
        }
        if let Some(batch) = &self.0.pending {
            let size_bytes: usize = batch.references.iter().map(Vec::len).sum();
            if batch.sequence != self.0.next_batch_sequence
                || batch.references.len() > options.batch_max_count
                || size_bytes > options.batch_max_bytes
                || batch.complete != cursor.complete
                || (batch.references.is_empty() && !batch.complete)
            {
                return Err(Error::Corrupted(
                    "Checkpoint pending delivery shape differs".into(),
                ));
            }
            CheckpointCatalogueBatch::from_proto(batch)?;
        }
        Ok(())
    }
}
impl WireValue for Job {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > BATCH_MAX_BYTES + CATALOGUE_CURSOR_MAX_BYTES + BATCH_MAX_COUNT * 8 + 128 {
            return Err(Error::Corrupted("Checkpoint job exceeds its bound".into()));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint catalogue job".into(),
            ));
        }
        Ok(result)
    }
}

fn read_job(tx: &impl TxRead, id: CheckpointCatalogueJobId, vault: VaultId) -> Result<Job> {
    let job = tx
        .get_sealed::<Job>(Table::Settings, &id.key())?
        .ok_or_else(|| Error::not_found("Checkpoint catalogue job is unavailable"))?;
    if job.cursor()?.vault_id != vault.0 {
        return Err(Error::Corrupted(
            "Checkpoint catalogue job vault differs".into(),
        ));
    }
    Ok(job)
}

impl Vault {
    /// Commit a local traversal journal before fetching any remote page. This
    /// neither installs a checkpoint nor changes ordinary publication sequences.
    pub fn start_checkpoint_catalogue_job(
        &self,
        root: CatalogueReference,
        options: CheckpointCatalogueJobOptions,
    ) -> Result<CheckpointCatalogueJobId> {
        options.validate()?;
        let inner = self.lock_inner()?;
        let cursor =
            CatalogueWalker::new(inner.vault_id, root, options.catalogue)?.save_cursor()?;
        let mut identity = [0; 16];
        crate::core::crypto::fill_random(&mut identity)?;
        let id = CheckpointCatalogueJobId(identity);
        let tx = inner.db.write()?;
        if tx.get_sealed::<Job>(Table::Settings, &id.key())?.is_some() {
            return Err(Error::Other("Checkpoint job identity collision".into()));
        }
        tx.put_sealed(
            Table::Settings,
            &id.key(),
            &Job(pb::LocalCheckpointCatalogueJob {
                cursor,
                batch_max_bytes: options.batch_max_bytes as u64,
                batch_max_count: options.batch_max_count as u32,
                next_batch_sequence: 1,
                pending: None,
            }),
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Fetch a bounded physical-layout delivery and commit it before returning.
    /// Fetch callbacks run without the vault mutex or a database writer. Failed
    /// fetches leave progress unchanged; pending deliveries require no refetch.
    pub fn checkpoint_catalogue_job_next(
        &self,
        id: CheckpointCatalogueJobId,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<CheckpointCatalogueBatch>> {
        let mut job = {
            let inner = self.lock_inner()?;
            read_job(&inner.db.read()?, id, inner.vault_id)?
        };
        if let Some(pending) = &job.0.pending {
            return Ok(Some(CheckpointCatalogueBatch::from_proto(pending)?));
        }
        let saved = job.cursor()?;
        if saved.complete {
            return Ok(None);
        }
        let before = job.encode_wire()?;
        let options = job.options(&saved)?;
        let root = CatalogueReference::from_canonical_bytes(&saved.root)?;
        let vault = VaultId(crate::core::helpers::try_bytes_into(&saved.vault_id)?);
        let key_for = |epoch: KeyEpoch| {
            let inner = self.lock_inner()?;
            inner
                .index_keys
                .get(&epoch)
                .map(|key| **key)
                .ok_or_else(|| Error::not_found("Checkpoint catalogue epoch is unavailable"))
        };
        let keys = crate::core::index::checkpoint::EpochKeys(&key_for);
        let mut walker =
            CatalogueWalker::resume(vault, root, options.catalogue, &job.0.cursor, fetch, &keys)?;
        let mut references = Vec::new();
        let mut size_bytes = 0;
        // Reserve the format maximum before visiting the next leaf. This avoids
        // advancing past a leaf which cannot fit in the durable delivery.
        while references.len() < options.batch_max_count
            && size_bytes + CATALOGUE_REFERENCE_MAX_BYTES <= options.batch_max_bytes
        {
            let Some(reference) = walker.next(fetch, &keys)? else {
                break;
            };
            let body = reference.canonical_bytes()?;
            size_bytes += body.len();
            references.push(body);
        }
        job.0.cursor = walker.save_cursor()?;
        let pending = pb::LocalCheckpointCatalogueBatch {
            sequence: job.0.next_batch_sequence,
            references,
            complete: walker.is_complete(),
        };
        let delivery = CheckpointCatalogueBatch::from_proto(&pending)?;
        job.0.pending = Some(pending);
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        if read_job(&tx, id, inner.vault_id)?.encode_wire()? != before {
            return Err(Error::Other(
                "Checkpoint catalogue job advanced concurrently; retry".into(),
            ));
        }
        tx.put_sealed(Table::Settings, &id.key(), &job)?;
        tx.commit()?;
        Ok(Some(delivery))
    }

    /// Acknowledge only after the consumer's idempotent effects are durable.
    /// Old acknowledgements are harmless; a future delivery cannot be skipped.
    /// This is delivery progress, not author approval or checkpoint admission.
    pub fn acknowledge_checkpoint_catalogue_batch(
        &self,
        id: CheckpointCatalogueJobId,
        sequence: u64,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let mut job = read_job(&tx, id, inner.vault_id)?;
        if sequence != 0 && sequence < job.0.next_batch_sequence {
            return Ok(());
        }
        if sequence == 0
            || job
                .0
                .pending
                .as_ref()
                .is_none_or(|pending| pending.sequence != sequence)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint batch acknowledgement differs".into(),
            ));
        }
        job.0.next_batch_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| Error::Corrupted("Checkpoint delivery sequence overflow".into()))?;
        job.0.pending = None;
        tx.put_sealed(Table::Settings, &id.key(), &job)?;
        tx.commit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::checkpoint::{ContributionKind, ShardLimits, seal_shard};
    use crate::core::index::checkpoint_catalogue::{
        CatalogueBuilder, CatalogueLimits, ShardReference,
    };

    #[test]
    fn checkpoint_catalogue_job_replays_committed_batches_after_reopen() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        let before = vault.local_frontier()?;
        let (vault_id, epoch, key) = {
            let inner = vault.lock_inner()?;
            (
                inner.vault_id,
                inner.current_epoch,
                Zeroizing::new(**inner.index_keys.get(&inner.current_epoch).unwrap()),
            )
        };
        let limits = CatalogueLimits {
            fanout_max_count: 2,
            ..Default::default()
        };
        let mut objects = BTreeMap::new();
        let mut sink = |name, bytes: &[u8]| {
            objects.insert(name, bytes.to_vec());
            Ok(())
        };
        let mut builder = CatalogueBuilder::new(vault_id, epoch, &key, limits)?;
        let mut expected = Vec::new();
        for page in 0u64..7 {
            let mut input_key = vec![0; 44];
            input_key[32..40].copy_from_slice(&(page + 1).to_be_bytes());
            let input =
                crate::core::index::checkpoint::test_contribution(input_key, vec![42; 32], 1_000)?;
            let bytes = seal_shard(
                vault_id,
                ContributionKind::Entries,
                epoch,
                &key,
                &[input],
                ShardLimits::default(),
            )?;
            let reference = ShardReference::from_shard(
                vault_id,
                ContributionKind::Entries,
                &key,
                &bytes,
                ShardLimits::default(),
            )?;
            builder.push(reference.clone(), &mut sink)?;
            expected.push(reference);
        }
        let root = builder.finish(&mut sink)?;
        let job = vault.start_checkpoint_catalogue_job(
            root,
            CheckpointCatalogueJobOptions {
                catalogue: limits,
                batch_max_count: 2,
                batch_max_bytes: 32 * 1024,
            },
        )?;
        assert!(
            vault
                .checkpoint_catalogue_job_next(job, &mut |_| Ok(None))
                .is_err()
        );
        let mut actual = Vec::new();
        let mut vault = vault;
        while let Some(batch) =
            vault.checkpoint_catalogue_job_next(job, &mut |name| Ok(objects.get(name).cloned()))?
        {
            assert!(batch.references.len() <= 2);
            actual.extend(batch.references.clone());
            vault.close()?;
            vault = Vault::open(directory.path(), "pw")?;
            let replay = vault
                .checkpoint_catalogue_job_next(job, &mut |_| {
                    panic!("Pending delivery must not refetch")
                })?
                .unwrap();
            assert_eq!(replay, batch);
            vault.acknowledge_checkpoint_catalogue_batch(job, batch.sequence)?;
            // A repeated acknowledgement must never consume the following batch.
            vault.acknowledge_checkpoint_catalogue_batch(job, batch.sequence)?;
        }
        assert_eq!(actual, expected);
        assert_eq!(vault.local_frontier()?, before);
        vault.close()?;
        let reopened = Vault::open(directory.path(), "pw")?;
        assert!(
            reopened
                .checkpoint_catalogue_job_next(job, &mut |_| panic!(
                    "Completed job must not fetch"
                ))?
                .is_none()
        );
        reopened.fsck(false)?;
        Ok(())
    }
}
