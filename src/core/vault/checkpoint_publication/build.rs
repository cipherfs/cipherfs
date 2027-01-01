//! Durable incremental catalogue production scoped by publication reservation.

use super::*;
use crate::core::index::checkpoint_catalogue::{
    CATALOGUE_BUILD_CURSOR_MAX_BYTES, CatalogueBuilder,
};

const BUILD_PREFIX: &[u8] = b"checkpoint-catalogue-build/v1/";

/// Durable progress of physical catalogue production. Source completeness,
/// per-author approval and checkpoint admission remain separate requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointCatalogueBuildProgress {
    /// Shards durably appended, including references in already emitted pages.
    pub processed_leaf_count: u64,
    /// Last appended reference, for resuming the caller's ordered input stream.
    pub last_shard: Option<ShardReference>,
    /// Exact immutable root after every final-path page and this state commit.
    pub root: Option<CatalogueReference>,
}

fn build_key(publication: CheckpointPublicationReservation) -> Vec<u8> {
    [
        BUILD_PREFIX,
        publication.publisher.0.as_slice(),
        &publication.sequence.to_be_bytes(),
    ]
    .concat()
}

struct Build(pb::LocalCheckpointCatalogueBuild);
impl Build {
    fn cursor(&self) -> Result<pb::LocalCheckpointCatalogueBuildCursor> {
        if self.0.cursor.len() > CATALOGUE_BUILD_CURSOR_MAX_BYTES {
            return Err(Error::Corrupted(
                "Checkpoint catalogue build cursor exceeds its bound".into(),
            ));
        }
        let cursor: pb::LocalCheckpointCatalogueBuildCursor =
            crate::core::wire::decode_message(&self.0.cursor)?;
        if cursor.encode_to_vec() != self.0.cursor {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint catalogue build cursor".into(),
            ));
        }
        Ok(cursor)
    }
    fn limits(&self) -> Result<CatalogueLimits> {
        let cursor = self.cursor()?;
        Ok(CatalogueLimits {
            page_max_bytes: usize::try_from(cursor.page_max_bytes)
                .map_err(|_| Error::Corrupted("Checkpoint build page budget overflow".into()))?,
            fanout_max_count: cursor.fanout_max_count as usize,
            depth_max_count: cursor.depth_max_count,
        })
    }
    fn restore<'a>(
        &self,
        inner: &'a VaultInner,
        publication: CheckpointPublicationReservation,
    ) -> Result<CatalogueBuilder<'a>> {
        let key = inner
            .index_keys
            .get(&publication.epoch)
            .ok_or_else(|| Error::not_found("Checkpoint build epoch is unavailable"))?;
        let limits = self.limits()?;
        let builder = CatalogueBuilder::resume(
            inner.vault_id,
            publication.epoch,
            key,
            limits,
            &self.0.cursor,
        )?;
        if self
            .root()?
            .as_ref()
            .is_some_and(|root| root.level() >= limits.depth_max_count)
        {
            return Err(Error::Corrupted(
                "Checkpoint completed root context differs".into(),
            ));
        }
        Ok(builder)
    }
    fn root(&self) -> Result<Option<CatalogueReference>> {
        self.0
            .completed_root
            .as_deref()
            .map(CatalogueReference::from_canonical_bytes)
            .transpose()
    }
    fn progress(
        &self,
        inner: &VaultInner,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointCatalogueBuildProgress> {
        let builder = self.restore(inner, publication)?;
        Ok(CheckpointCatalogueBuildProgress {
            processed_leaf_count: builder.processed_leaf_count(),
            last_shard: builder.last_shard().cloned(),
            root: self.root()?,
        })
    }
}
impl WireValue for Build {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.cursor()?;
        self.root()?;
        if self
            .0
            .consumer
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 128)
        {
            return Err(Error::Corrupted(
                "Invalid checkpoint catalogue consumer".into(),
            ));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CATALOGUE_BUILD_CURSOR_MAX_BYTES + 4_096 {
            return Err(Error::Corrupted(
                "Checkpoint catalogue build row exceeds its bound".into(),
            ));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(Error::Corrupted(
                "Noncanonical checkpoint catalogue build row".into(),
            ));
        }
        Ok(result)
    }
}

fn load(inner: &VaultInner, publication: CheckpointPublicationReservation) -> Result<Build> {
    check_reservation(inner, publication)?;
    inner
        .db
        .read()?
        .get_sealed::<Build>(Table::Settings, &build_key(publication))?
        .ok_or_else(|| Error::not_found("Checkpoint catalogue build is unavailable"))
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead, path: &std::path::Path) -> Result<()> {
    use crate::core::index::checkpoint_catalogue::CatalogueWalker;
    tx.visit_raw(
        Table::Settings,
        BUILD_PREFIX,
        Some(&crate::core::helpers::prefix_end(BUILD_PREFIX)),
        |row_key, sealed| {
            let build: Build = tx.open_sealed(Table::Settings, row_key, sealed)?;
            let publication = publication_for_row(inner, tx, row_key, BUILD_PREFIX, 0)?;
            if let Some(owner) = &build.0.consumer {
                inputs::check_owner(tx, publication, owner)?;
            }
            let builder = build.restore(inner, publication)?;
            let cursor = build.cursor()?;
            let check_shard = |reference: &ShardReference| -> Result<()> {
                let prepared = tx
                    .get_sealed::<PreparedObject>(
                        Table::Settings,
                        &publication.prepared_key(reference.name())?,
                    )?
                    .ok_or_else(|| {
                        Error::Corrupted("Checkpoint build shard preparation is missing".into())
                    })?;
                if prepared.0.kind != 1 || prepared.0.reference != reference.canonical_bytes()? {
                    return Err(Error::Corrupted(
                        "Checkpoint build shard preparation differs".into(),
                    ));
                }
                Ok(())
            };
            let mut previous = None;
            let mut processed_leaf_count = 0u64;
            let mut check_tree = |root: CatalogueReference| -> Result<()> {
                let mut walker = CatalogueWalker::from_verified_prefix(
                    inner.vault_id,
                    root,
                    build.limits()?,
                    previous.clone(),
                    processed_leaf_count,
                )?;
                while let Some(reference) = walker.next(
                    &mut |object| {
                        let prepared = tx
                            .get_sealed::<PreparedObject>(
                                Table::Settings,
                                &publication.prepared_key(*object)?,
                            )?
                            .ok_or_else(|| {
                                Error::Corrupted(
                                    "Checkpoint build directory preparation is missing".into(),
                                )
                            })?;
                        if prepared.0.kind != 2 || prepared.object()? != *object {
                            return Err(Error::Corrupted(
                                "Checkpoint build directory preparation differs".into(),
                            ));
                        }
                        Ok(Some(read_file(&spool(path, publication, false)?, *object)?))
                    },
                    &inner.index_keys,
                )? {
                    check_shard(&reference)?;
                    processed_leaf_count =
                        processed_leaf_count.checked_add(1).ok_or_else(|| {
                            Error::Corrupted("Checkpoint build verified leaf count overflow".into())
                        })?;
                    previous = Some(reference);
                }
                Ok(())
            };
            if let Some(root) = build.root()? {
                check_tree(root)?;
            } else {
                for level in cursor.levels.iter().rev() {
                    for body in &level.children {
                        check_tree(CatalogueReference::from_canonical_bytes(body)?)?;
                    }
                }
                for body in &cursor.leaves {
                    let reference = ShardReference::from_canonical_bytes(body)?;
                    crate::core::index::checkpoint_catalogue::validate_successor(
                        previous.as_ref(),
                        &reference,
                    )?;
                    check_shard(&reference)?;
                    processed_leaf_count =
                        processed_leaf_count.checked_add(1).ok_or_else(|| {
                            Error::Corrupted("Checkpoint build verified leaf count overflow".into())
                        })?;
                    previous = Some(reference);
                }
            }
            if processed_leaf_count != builder.processed_leaf_count()
                || previous.as_ref() != builder.last_shard()
            {
                return Err(Error::Corrupted(
                    "Checkpoint build frontier differs from its verified prefix".into(),
                ));
            }
            Ok(())
        },
    )
}

impl Vault {
    /// Commit the bounded incremental build frontier before accepting a shard.
    /// Retrying an existing build preserves its original limits and progress.
    pub fn start_checkpoint_catalogue_build(
        &self,
        publication: CheckpointPublicationReservation,
        limits: CatalogueLimits,
    ) -> Result<CheckpointCatalogueBuildProgress> {
        let inner = self.lock_inner()?;
        start_in(&inner, publication, limits)
    }

    /// Point-read the sealed incomplete build frontier or completed root.
    /// No emitted prefix or unrelated publication is scanned.
    pub fn checkpoint_catalogue_build_progress(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CheckpointCatalogueBuildProgress> {
        let inner = self.lock_inner()?;
        progress_in(&inner, publication)
    }

    /// Append one already prepared exact shard. Emitted pages become durable
    /// before the updated build frontier commits. Retrying the last append is
    /// idempotent, including after its response was lost across process exit.
    pub fn append_checkpoint_catalogue_shard(
        &self,
        publication: CheckpointPublicationReservation,
        reference: ShardReference,
    ) -> Result<CheckpointCatalogueBuildProgress> {
        let inner = self.lock_inner()?;
        append_in(&inner, &self.path, publication, reference, None)
    }

    /// Durably emit the final path, then commit its exact root. Repeated finish
    /// calls return that same root without generating new ciphertext. This is
    /// physical catalogue completion only, without source or finality admission.
    pub fn finish_checkpoint_catalogue_build(
        &self,
        publication: CheckpointPublicationReservation,
    ) -> Result<CatalogueReference> {
        let inner = self.lock_inner()?;
        finish_in(&inner, &self.path, publication, None)
    }
}

pub(super) fn start_in(
    inner: &VaultInner,
    publication: CheckpointPublicationReservation,
    limits: CatalogueLimits,
) -> Result<CheckpointCatalogueBuildProgress> {
    require_publisher(inner)?;
    check_reservation(inner, publication)?;
    if let Some(build) = inner
        .db
        .read()?
        .get_sealed::<Build>(Table::Settings, &build_key(publication))?
    {
        if build.limits()? != limits {
            return Err(Error::InvalidConfig(
                "Checkpoint build limits cannot change during resume".into(),
            ));
        }
        return build.progress(inner, publication);
    }
    let key = inner
        .index_keys
        .get(&publication.epoch)
        .ok_or_else(|| Error::not_found("Checkpoint build epoch is unavailable"))?;
    let builder = CatalogueBuilder::new(inner.vault_id, publication.epoch, key, limits)?;
    let build = Build(pb::LocalCheckpointCatalogueBuild {
        cursor: builder.save_cursor()?,
        completed_root: None,
        consumer: None,
    });
    let progress = build.progress(inner, publication)?;
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &build_key(publication), &build)?;
    tx.commit()?;
    Ok(progress)
}

pub(super) fn progress_in(
    inner: &VaultInner,
    publication: CheckpointPublicationReservation,
) -> Result<CheckpointCatalogueBuildProgress> {
    load(inner, publication)?.progress(inner, publication)
}

pub(super) fn append_in(
    inner: &VaultInner,
    path: &std::path::Path,
    publication: CheckpointPublicationReservation,
    reference: ShardReference,
    consumer: Option<&[u8]>,
) -> Result<CheckpointCatalogueBuildProgress> {
    require_publisher(inner)?;
    let mut build = load(inner, publication)?;
    require_consumer(&build, consumer)?;
    let mut builder = build.restore(inner, publication)?;
    if builder.last_shard() == Some(&reference) {
        return build.progress(inner, publication);
    }
    if build.root()?.is_some() {
        return Err(Error::InvalidConfig(
            "Checkpoint catalogue build is already complete".into(),
        ));
    }
    let prepared = inner
        .db
        .read()?
        .get_sealed::<PreparedObject>(
            Table::Settings,
            &publication.prepared_key(reference.name())?,
        )?
        .ok_or_else(|| {
            Error::not_found("Checkpoint shard must be durably prepared before append")
        })?;
    if prepared.0.kind != 1 || prepared.0.reference != reference.canonical_bytes()? {
        return Err(Error::Corrupted(
            "Checkpoint appended shard differs from its prepared context".into(),
        ));
    }
    let limits = build.limits()?;
    builder.push_with_reference(reference, &mut |page, bytes| {
        prepare_data(
            inner,
            path,
            publication,
            &CheckpointDataPreparation::Catalogue {
                reference: page.clone(),
                limits,
            },
            bytes,
        )
        .map(drop)
    })?;
    build.0.cursor = builder.save_cursor()?;
    let progress = build.progress(inner, publication)?;
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &build_key(publication), &build)?;
    tx.commit()?;
    Ok(progress)
}

pub(super) fn finish_in(
    inner: &VaultInner,
    path: &std::path::Path,
    publication: CheckpointPublicationReservation,
    consumer: Option<&[u8]>,
) -> Result<CatalogueReference> {
    require_publisher(inner)?;
    let mut build = load(inner, publication)?;
    require_consumer(&build, consumer)?;
    let builder = build.restore(inner, publication)?;
    if let Some(root) = build.root()? {
        return Ok(root);
    }
    let limits = build.limits()?;
    let root = builder.finish_with_reference(&mut |page, bytes| {
        prepare_data(
            inner,
            path,
            publication,
            &CheckpointDataPreparation::Catalogue {
                reference: page.clone(),
                limits,
            },
            bytes,
        )
        .map(drop)
    })?;
    build.0.completed_root = Some(root.canonical_bytes()?);
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &build_key(publication), &build)?;
    tx.commit()?;
    Ok(root)
}

fn require_consumer(build: &Build, consumer: Option<&[u8]>) -> Result<()> {
    if build.0.consumer.as_deref() != consumer {
        return Err(Error::InvalidConfig(
            "Checkpoint catalogue belongs to a different consumer".into(),
        ));
    }
    Ok(())
}
pub(super) fn claim_in(
    inner: &VaultInner,
    publication: CheckpointPublicationReservation,
    limits: CatalogueLimits,
    consumer: &[u8],
) -> Result<()> {
    start_in(inner, publication, limits)?;
    let mut build = load(inner, publication)?;
    if build.0.consumer.as_deref() == Some(consumer) {
        return Ok(());
    }
    if consumer.is_empty()
        || consumer.len() > 128
        || build.0.consumer.is_some()
        || build.restore(inner, publication)?.processed_leaf_count() != 0
        || build.root()?.is_some()
    {
        return Err(Error::InvalidConfig(
            "Checkpoint catalogue cannot be claimed after use".into(),
        ));
    }
    build.0.consumer = Some(consumer.to_vec());
    let tx = inner.db.write()?;
    tx.put_sealed(Table::Settings, &build_key(publication), &build)?;
    tx.commit()
}

pub(super) fn limits_in(
    inner: &VaultInner,
    publication: CheckpointPublicationReservation,
) -> Result<CatalogueLimits> {
    load(inner, publication)?.limits()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::checkpoint::{ContributionKind, seal_shard};
    use crate::core::index::checkpoint_catalogue::CatalogueWalker;

    fn exit_child(root: &std::path::Path, phase: &str) -> Result<()> {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "core::vault::checkpoint_publication::build::tests::checkpoint_catalogue_build_process_exit_child", "--nocapture"])
            .env("CIPHERFS_CHECKPOINT_BUILD_EXIT_ROOT", root)
            .env("CIPHERFS_CHECKPOINT_BUILD_EXIT_PHASE", phase)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(71),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn checkpoint_catalogue_build_process_exit_child() -> Result<()> {
        let Some(root) = std::env::var_os("CIPHERFS_CHECKPOINT_BUILD_EXIT_ROOT") else {
            return Ok(());
        };
        let root = PathBuf::from(root);
        let vault = Vault::open(&root, "pw")?;
        let publication = vault.checkpoint_publication_reservation(1)?;
        match std::env::var("CIPHERFS_CHECKPOINT_BUILD_EXIT_PHASE").as_deref() {
            Ok("append") => {
                let reference = ShardReference::from_canonical_bytes(&std::fs::read(
                    root.join("retry-shard-reference.pb"),
                )?)?;
                vault.append_checkpoint_catalogue_shard(publication, reference)?;
            }
            Ok("finish") => {
                vault.finish_checkpoint_catalogue_build(publication)?;
            }
            _ => {
                return Err(Error::Other(
                    "Missing checkpoint process-exit test phase".into(),
                ));
            }
        }
        // Intentionally bypass every Rust destructor, including Vault::close.
        std::process::exit(71)
    }

    #[test]
    fn checkpoint_catalogue_native_build_resumes_each_preparation_and_append() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path(), "pw")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        let own = vault.device_id()?;
        let mut contributions = Vec::new();
        for number in 0..15 {
            vault.write_file(&format!("file-{number}"), b"authenticated native input")?;
            let source = vault
                .local_frontier()?
                .into_iter()
                .find(|r| r.device == own)
                .unwrap();
            contributions.push(vault.checkpoint_version_contribution(source, 0)?);
        }
        let frontier = vault.local_frontier()?;
        let publication = vault.reserve_checkpoint_publication()?;
        let (vault_id, epoch, key, genesis) = {
            let inner = vault.lock_inner()?;
            (
                inner.vault_id,
                inner.current_epoch,
                Zeroizing::new(**inner.index_keys.get(&inner.current_epoch).unwrap()),
                inner.trust_anchor.genesis_hash,
            )
        };
        let limits = CatalogueLimits {
            fanout_max_count: 2,
            ..Default::default()
        };
        assert_eq!(
            vault
                .start_checkpoint_catalogue_build(publication, limits)?
                .processed_leaf_count,
            0
        );
        let mut expected = Vec::new();
        let mut vault = vault;
        for (page, contribution) in contributions.iter().enumerate() {
            let bytes = seal_shard(
                vault_id,
                ContributionKind::Entries,
                epoch,
                &key,
                std::slice::from_ref(contribution),
                ShardLimits::default(),
            )?;
            let reference = ShardReference::from_shard(
                vault_id,
                ContributionKind::Entries,
                &key,
                &bytes,
                ShardLimits::default(),
            )?;
            vault.prepare_checkpoint_data(
                publication,
                &CheckpointDataPreparation::Shard {
                    base_anchor: genesis,
                    reference: Box::new(reference.clone()),
                    limits: ShardLimits::default(),
                },
                &bytes,
            )?;
            // A prepared but unappended source must not advance the build.
            vault.close()?;
            vault = Vault::open(directory.path(), "pw")?;
            assert_eq!(
                vault
                    .checkpoint_catalogue_build_progress(publication)?
                    .processed_leaf_count,
                page as u64
            );
            let progress = if page == 2 || page == 8 {
                std::fs::write(
                    directory.path().join("retry-shard-reference.pb"),
                    reference.canonical_bytes()?,
                )?;
                vault.close()?;
                exit_child(directory.path(), "append")?;
                vault = Vault::open(directory.path(), "pw")?;
                vault.checkpoint_catalogue_build_progress(publication)?
            } else {
                vault.append_checkpoint_catalogue_shard(publication, reference.clone())?
            };
            assert_eq!(progress.processed_leaf_count, page as u64 + 1);
            assert_eq!(progress.last_shard, Some(reference.clone()));
            assert!(progress.root.is_none());
            // Restore after the progress commit, then retry the lost response.
            vault.close()?;
            vault = Vault::open(directory.path(), "pw")?;
            assert_eq!(
                vault.append_checkpoint_catalogue_shard(publication, reference.clone())?,
                progress
            );
            assert_eq!(
                vault.start_checkpoint_catalogue_build(publication, limits)?,
                progress
            );
            if page == 8 {
                vault.fsck(true)?;
            }
            expected.push(reference);
        }
        vault.close()?;
        exit_child(directory.path(), "finish")?;
        let vault = Vault::open(directory.path(), "pw")?;
        let root = vault
            .checkpoint_catalogue_build_progress(publication)?
            .root
            .ok_or_else(|| Error::Other("Completed root did not survive process exit".into()))?;
        assert_eq!(vault.finish_checkpoint_catalogue_build(publication)?, root);
        assert!(root.level() >= 3);
        let root_bytes = vault.prepared_checkpoint_data(publication, root.name())?;
        vault.close()?;
        let vault = Vault::open(directory.path(), "pw")?;
        assert_eq!(vault.finish_checkpoint_catalogue_build(publication)?, root);
        assert_eq!(
            vault.prepared_checkpoint_data(publication, root.name())?,
            root_bytes
        );
        let progress = vault.checkpoint_catalogue_build_progress(publication)?;
        assert_eq!(progress.processed_leaf_count, 15);
        assert_eq!(progress.root, Some(root.clone()));
        let mut walker = CatalogueWalker::new(vault_id, root, limits)?;
        let mut actual = Vec::new();
        while let Some(reference) = walker.next(
            &mut |name| Ok(Some(vault.prepared_checkpoint_data(publication, *name)?)),
            &key,
        )? {
            let bytes = vault.prepared_checkpoint_data(publication, reference.name())?;
            reference.verify_shard(vault_id, &key, &bytes, ShardLimits::default())?;
            actual.push(reference);
        }
        assert_eq!(actual, expected);
        assert_eq!(vault.local_frontier()?, frontier);
        for number in 0..15 {
            assert_eq!(
                vault.read_file(&format!("file-{number}"))?,
                b"authenticated native input"
            );
        }
        let empty = vault.reserve_checkpoint_publication()?;
        vault.start_checkpoint_catalogue_build(empty, limits)?;
        let empty_root = vault.finish_checkpoint_catalogue_build(empty)?;
        let progress = vault.checkpoint_catalogue_build_progress(empty)?;
        assert_eq!(progress.processed_leaf_count, 0);
        assert!(progress.last_shard.is_none());
        assert_eq!(progress.root, Some(empty_root.clone()));
        let mut empty_walker = CatalogueWalker::new(vault_id, empty_root, limits)?;
        assert!(
            empty_walker
                .next(
                    &mut |name| Ok(Some(vault.prepared_checkpoint_data(empty, *name)?)),
                    &key
                )?
                .is_none()
        );
        vault.fsck(true)?;
        Ok(())
    }
}
