use super::*;

pub(super) struct Authority {
    pub(super) events: Vec<crate::core::index::membership::AuthorityEvent>,
    pub(super) at_cut: MembershipView,
    pub(super) permissions: BTreeMap<(DeviceId, u64), (SegmentRef, Contribution)>,
    pub(super) archive: Option<Arc<super::VerifiedArchivedHead>>,
    companions: BTreeMap<(DeviceId, u64), (SegmentRef, Contribution)>,
}

pub(super) fn shape(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    m: &Manifest,
    p: &pb::LocalCheckpointImportProgress,
) -> Result<()> {
    if write
        .open_table(META)
        .map_err(db_error)?
        .len()
        .map_err(db_error)?
        != m.frontier.len() as u64 + 3
    {
        return Err(invalid(
            "Checkpoint import author metadata cardinality differs",
        ));
    }
    if p.author_index as usize > m.frontier.len() {
        return Err(invalid("Checkpoint import author cursor exceeds F"));
    }
    if p.phase >= IMPORT_RECONSTRUCTING {
        let physical = super::physical_record_sizes(write, crypto, name)?;
        let claimed = m.index_size_summary;
        if physical.original_record_count != claimed.original_record_count
            || physical.original_record_body_length_bytes
                != claimed.original_record_body_length_bytes
            || physical.unit_reference_count != claimed.unit_reference_count
            || p.physical_graph_length_bytes != claimed.catalogue_and_shard_length_bytes
        {
            return Err(invalid("Checkpoint saved physical size counters differ"));
        }
    }
    let mut total = 0u64;
    for tip in &m.frontier {
        total = total
            .checked_add(tip.seq)
            .ok_or_else(|| invalid("Checkpoint source count overflow"))?;
        let a = author(
            &write.open_table(META).map_err(db_error)?,
            crypto,
            name,
            tip.device,
        )?;
        if a.next_sequence
            > tip
                .seq
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint source sequence overflow"))?
        {
            return Err(invalid("Replay author cursor exceeds F"));
        }
        if p.phase >= IMPORT_RECONSTRUCTING
            && a.physical
            && AuthorCommitment::from_canonical_bytes(&a.physical_aggregate)?.author_root()?
                != *m
                    .author_roots
                    .iter()
                    .find(|r| r.author == tip.device)
                    .ok_or_else(|| invalid("Import author root absent"))?
        {
            return Err(invalid("Import selected physical author root differs"));
        }
        if p.phase >= IMPORT_SOURCES
            && !a.physical
            && (!a.complete
                || a.next_sequence != tip.seq + 1
                || a.previous_hash.as_deref() != Some(tip.hash.as_slice()))
        {
            return Err(invalid("Unapproved author is not completely reconstructed"));
        }
    }
    if p.checked_source_count > total
        || (p.phase >= IMPORT_ORIGINALS && p.checked_source_count != total)
        || (p.phase == IMPORT_VERIFIED
            && !matches_record_summary(p, m, page_units(write, crypto, name)?))
        || (p.phase > IMPORT_PHYSICAL
            && p.physical_graph_length_bytes
                != m.index_size_summary.catalogue_and_shard_length_bytes)
    {
        return Err(invalid(
            "Checkpoint import verified phase lacks complete closure",
        ));
    }
    Ok(())
}

pub(super) fn check_data(
    inner: &VaultInner,
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    m: &Manifest,
    p: &pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let data = write.open_table(DATA).map_err(db_error)?;
    let mut group = None;
    let mut aggregate = None;
    let check_aggregate = |group: (u8, DeviceId), aggregate: &AuthorCommitment| -> Result<()> {
        let a = author(
            &write.open_table(META).map_err(db_error)?,
            crypto,
            name,
            group.1,
        )?;
        let expected = if group.0 == 0 {
            &a.physical_aggregate
        } else {
            &a.reconstructed_aggregate
        };
        if aggregate.canonical_bytes()?.as_slice() != expected.as_slice() {
            return Err(invalid(
                "Checkpoint import data differs from its sealed complete author aggregate",
            ));
        }
        Ok(())
    };
    for row in data.iter().map_err(db_error)? {
        let (key, _) = row.map_err(db_error)?;
        let bytes = get(&data, crypto, name, DATA, key.value())?
            .ok_or_else(|| invalid("Import row disappeared"))?;
        let item = decode_input(key.value(), &bytes)?;
        let (owner, _) = source_position(&item.contribution, m)?;
        let current = (key.value()[0], owner);
        if group != Some(current) {
            if let (Some(group), Some(value)) = (group, aggregate.as_ref()) {
                check_aggregate(group, value)?;
            }
            group = Some(current);
            aggregate = Some(AuthorCommitment::empty_in_domain(
                inner.vault_id,
                m.base_anchor,
                inner.trust_anchor.genesis_hash,
                owner,
            )?);
        }
        let contribution = item.contribution;
        aggregate
            .as_mut()
            .ok_or_else(|| invalid("Import aggregate missing"))?
            .insert(item.kind, &contribution)?;
    }
    if let (Some(group), Some(value)) = (group, aggregate.as_ref()) {
        check_aggregate(group, value)?;
    }
    drop(data);
    for table in [SEEN, VERIFIED] {
        let opened = write.open_table(table).map_err(db_error)?;
        use redb::TableHandle;
        for row in opened.iter().map_err(db_error)? {
            let (key, _) = row.map_err(db_error)?;
            if key.value().len() > 164 {
                return Err(invalid("Import index key exceeds bound"));
            }
            let bytes = get(&opened, crypto, name, table, key.value())?
                .ok_or_else(|| invalid("Import index marker missing"))?;
            if table.name() == SEEN.name() {
                let position = key.value();
                let valid_key = (position.len() == 45 && position[0] == 0)
                    || (position.len() == 41
                        && position[0] == ContributionKind::SegmentDescriptors as u8);
                if !bytes.is_empty() || !valid_key {
                    return Err(invalid("Invalid checkpoint physical position marker"));
                }
            } else if key.value().starts_with(b"r/") || key.value().starts_with(b"c/") {
                if !(42..=162).contains(&bytes.len()) {
                    return Err(invalid(
                        "Checkpoint original-position pointer exceeds its bound",
                    ));
                }
                let original = input_at(write, crypto, name, &bytes)?;
                if original.contribution.key().len() < 44 {
                    return Err(invalid(
                        "Checkpoint original-position marker names a source descriptor",
                    ));
                }
                let prefix = &key.value()[..2];
                if prefix == b"c/"
                    && (original.kind != ContributionKind::Entries
                        || original.contribution.manifest_version()?.is_none())
                {
                    return Err(invalid("Checkpoint compaction marker names a non-version"));
                }
                let expected = [prefix, &[bytes[0]], &original.contribution.key()[..44]].concat();
                if expected != key.value() {
                    return Err(invalid("Checkpoint original-position marker differs"));
                }
            } else {
                let input = input_at(write, crypto, name, key.value())?;
                if bytes.as_slice() != blake3::hash(&encode_input(&input.contribution)).as_bytes() {
                    return Err(invalid(
                        "Import checked hint marker differs from its exact input",
                    ));
                }
            }
        }
    }
    let tx = inner.db.read()?;
    let originals = write.open_table(ORIGINALS).map_err(db_error)?;
    let mut latest = Default::default();
    for row in originals.iter().map_err(db_error)? {
        let (key, _) = row.map_err(db_error)?;
        let bytes = get(&originals, crypto, name, ORIGINALS, key.value())?
            .ok_or_else(|| invalid("Import replay original missing"))?;
        // An original replaces an earlier position once its replay has begun.
        let current = p.current_source.as_deref().map(reference).transpose()?;
        if !p.projection_cursor.is_empty()
            || current.is_none_or(|at| {
                key.value() != crate::core::storage::metadata_store::segment_key(&at.device, at.seq)
            })
        {
            let source = super::super::approval::source(inner, &bytes)?;
            sources::note_original_positions(&mut latest, &source);
        }
    }
    let filter = sources::PreBaseFilter::with_positions(&tx, m.base_anchor, latest)?;
    for row in originals.iter().map_err(db_error)? {
        let (key, _) = row.map_err(db_error)?;
        let bytes = get(&originals, crypto, name, ORIGINALS, key.value())?
            .ok_or_else(|| invalid("Import replay original missing"))?;
        let decoded = super::super::approval::source(inner, &bytes)?;
        let position = SegmentRef {
            device: decoded.device,
            seq: decoded.seq,
            hash: crate::core::index::segment::segment_hash(&bytes),
        };
        if key.value()
            != crate::core::storage::metadata_store::segment_key(&position.device, position.seq)
        {
            return Err(invalid("Import replay original key differs"));
        }
        let source = CheckpointSource::from_verified_original(bytes.to_vec(), decoded);
        let current = p.current_source.as_deref().map(reference).transpose()? == Some(position);
        let mut inputs = source.contributions();
        let mut reached = false;
        loop {
            if current
                && (p.projection_cursor.is_empty() || inputs.save_cursor()? == p.projection_cursor)
            {
                reached = true;
                break;
            }
            let Some(item) = inputs.next() else {
                break;
            };
            let mut item = item?;
            if filter.is_pre_base(position.device, position.seq) {
                let keep = if item.kind == ContributionKind::SegmentDescriptors {
                    filter.retain_descriptor(&tx, &source)?
                } else {
                    filter.retain_record(
                        &tx,
                        position.device,
                        position.seq,
                        item.kind,
                        &item.contribution,
                    )?
                };
                if !keep {
                    continue;
                }
                if item.kind == ContributionKind::SegmentDescriptors {
                    item.contribution = filter.project_descriptor(
                        &tx,
                        position.device,
                        position.seq,
                        item.contribution,
                    )?;
                }
            }
            source_position(&item.contribution, m)?;
            let stored = input_at(
                write,
                crypto,
                name,
                &input_key(1, item.kind, item.contribution.key())?,
            )?;
            if stored != item {
                return Err(invalid(
                    "Import reconstructed input differs from its original signed source",
                ));
            }
        }
        if current && !reached {
            return Err(invalid(
                "Import projection bookmark is not reachable in its original",
            ));
        }
    }
    if let Some(bytes) = &p.pending_shard {
        let reference = ShardReference::from_canonical_bytes(bytes)?;
        let wire = get(
            &write.open_table(CURRENT).map_err(db_error)?,
            crypto,
            name,
            CURRENT,
            b"shard",
        )?
        .ok_or_else(|| invalid("Import cached shard missing"))?;
        let (_, inputs) =
            reference.verify_shard(inner.vault_id, &inner.index_keys, &wire, Default::default())?;
        if p.pending_index as usize > inputs.len() {
            return Err(invalid("Import cached shard index differs"));
        }
    }
    Ok(())
}
pub(super) fn authority_view(
    inner: &VaultInner,
    name: ObjectName,
    manifest: &Manifest,
) -> Result<Arc<Authority>> {
    cached_authority(
        inner,
        |cache| &mut cache.view,
        name,
        manifest,
        || verify_authority_view(inner, name, manifest),
    )
}

pub(super) fn verify_authority_view(
    inner: &VaultInner,
    name: ObjectName,
    manifest: &Manifest,
) -> Result<Authority> {
    let tx = inner.db.read()?;
    let archive = super::enrollment_archive_for_checkpoint(inner, &tx, name)?;
    let originals = if let Some(archive) = &archive {
        inner.authority_segments_for_archive(Some(archive))?
    } else {
        super::super::approval::authority_union(inner, &tx, &[], Default::default())?
    };
    let events_at = |originals: &[Vec<u8>]| {
        if let Some(archive) = &archive {
            super::super::super::devices::sparse_authority_with_known(
                &inner.trust_anchor,
                originals,
                &inner.epoch_keys,
                None,
                |source| archive.chain.source_cut(source),
                |position| archive.chain.covers(position),
                |carrier, reference| Ok(archive.known_dormancy_position(carrier, reference)),
            )
        } else {
            super::super::super::devices::verified_sparse_authority_at(
                &tx,
                &inner.trust_anchor,
                originals,
                &inner.epoch_keys,
            )
        }
    };
    let membership_at = |events: &[crate::core::index::membership::AuthorityEvent], cut| {
        archive.as_ref().map_or_else(
            || inner.rebuild_membership(events, cut),
            |archive| archive.chain.rebuild_membership(events, cut),
        )
    };
    let events = events_at(&originals)?;
    let current = membership_at(&events, None)?;
    let mut cut = Vec::new();
    let mut permissions = BTreeMap::new();
    let mut companions = BTreeMap::new();
    let mut tips = BTreeMap::new();
    for bytes in originals {
        let decoded = super::super::approval::source_with_archive(
            inner,
            &bytes,
            archive.as_ref().map(|archive| &archive.chain),
        )?;
        let reference = SegmentRef {
            device: decoded.device,
            seq: decoded.seq,
            hash: crate::core::index::segment::segment_hash(&bytes),
        };
        let included = manifest
            .frontier
            .iter()
            .any(|p| p.device == decoded.device && decoded.seq <= p.seq);
        let descriptor = crate::core::index::checkpoint_inputs::OriginalContributions::new(
            &decoded,
            reference.hash,
            bytes.len() as u64,
        )
        .with_original_source(&bytes)
        .next()
        .ok_or_else(|| invalid("Sparse source descriptor absent"))??
        .contribution;
        if authority::carries_authority(&decoded) {
            if included {
                tips.insert(
                    decoded.device,
                    AuthorityRef {
                        device: decoded.device,
                        authority_seq: decoded.causality.authority.sequence,
                        segment_seq: decoded.seq,
                        hash: reference.hash,
                    },
                );
            }
            permissions.insert((decoded.device, decoded.seq), (reference, descriptor));
        } else {
            companions.insert((decoded.device, decoded.seq), (reference, descriptor));
        }
        if included {
            cut.push(bytes);
        }
    }
    let cut_events = events_at(&cut)?;
    let at_cut = membership_at(&cut_events, Some(&manifest.frontier))?;
    let tip = manifest
        .frontier
        .iter()
        .find(|p| p.device == manifest.publisher)
        .ok_or_else(|| invalid("Checkpoint publisher absent from F"))?;
    if !current.is_authorized(&manifest.publisher, tip.seq)
        || !at_cut.is_authorized(&manifest.publisher, tip.seq)
        || at_cut
            .get(&manifest.publisher)
            .is_none_or(|m| m.role != Role::Full)
    {
        return Err(Error::PermissionDenied(
            "Checkpoint publisher is not Full at its independently verified cut".into(),
        ));
    }
    if tips.into_values().collect::<Vec<_>>() != manifest.authority_tips {
        return Err(invalid(
            "Checkpoint permission tips differ from independently rooted originals",
        ));
    }
    Ok(Authority {
        events,
        at_cut,
        permissions,
        archive,
        companions,
    })
}
pub(super) fn approved(
    inner: &VaultInner,
    name: ObjectName,
    manifest: &Manifest,
    author: DeviceId,
) -> Result<bool> {
    if author == manifest.publisher {
        return Ok(true);
    }
    let tx = inner.db.read()?;
    if super::staged_enrollment_checkpoint(&tx, name)?
        || super::published_archive_matches(&tx, name)?
    {
        return Ok(true);
    }
    let Some(proof) = super::super::approval::cached(inner, &tx, name, author)? else {
        return Ok(false);
    };
    let expected = manifest
        .author_roots
        .iter()
        .find(|p| p.author == author)
        .ok_or_else(|| invalid("Checkpoint author root absent"))?;
    if proof.author_root() != *expected {
        return Err(invalid(
            "Checkpoint approval differs from exact author root",
        ));
    }
    Ok(true)
}
pub(super) fn refresh(
    inner: &VaultInner,
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    m: &Manifest,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<(BTreeMap<DeviceId, u8>, bool)> {
    let mut modes = BTreeMap::new();
    let mut changed = false;
    for tip in &m.frontier {
        let mut a = author(
            &write.open_table(META).map_err(db_error)?,
            crypto,
            name,
            tip.device,
        )?;
        if a.physical && !approved(inner, name, m, tip.device)? {
            a.physical = false;
            a.complete = false;
            save_author(write, crypto, name, tip.device, &a)?;
            changed = true;
        }
        modes.insert(tip.device, origin(&a));
    }
    if changed && p.phase >= IMPORT_SOURCES {
        p.phase = IMPORT_RECONSTRUCTING;
        p.author_index = 0;
        p.next_sequence = 1;
        p.after_key = None;
        p.checked_source_count = 0;
        p.checked_record_count = 0;
        p.checked_record_body_length_bytes = 0;
        p.checked_unit_reference_count = 0;
    }
    Ok((modes, changed))
}
fn descriptor(
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    device: DeviceId,
    seq: u64,
) -> Result<CheckpointSourceDescriptor> {
    load_source(context, modes, device, seq).map(|v| v.0)
}

fn descriptor_input(
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    device: DeviceId,
    seq: u64,
) -> Result<ClassifiedContribution> {
    let mode = *modes
        .get(&device)
        .ok_or_else(|| invalid("Checkpoint causal parent author outside cut"))?;
    descriptor_input_at(
        context.inner,
        context.write,
        context.crypto,
        context.name,
        context.manifest,
        mode,
        (device, seq),
    )
}

pub(super) fn descriptor_input_at(
    inner: &VaultInner,
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    manifest: &Manifest,
    mode: u8,
    (device, seq): (DeviceId, u64),
) -> Result<ClassifiedContribution> {
    optional_descriptor_input_at(inner, write, crypto, name, manifest, mode, (device, seq))?
        .ok_or_else(|| invalid("Compacted source has no independently accepted original"))
}

pub(super) fn optional_descriptor_input_at(
    inner: &VaultInner,
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    manifest: &Manifest,
    mode: u8,
    (device, seq): (DeviceId, u64),
) -> Result<Option<ClassifiedContribution>> {
    let logical = crate::core::storage::metadata_store::segment_key(&device, seq);
    let key = input_key(mode, ContributionKind::SegmentDescriptors, &logical)?;
    let table = write.open_table(DATA).map_err(db_error)?;
    if let Some(bytes) = get(&table, crypto, name, DATA, &key)? {
        return decode_input(&key, &bytes).map(Some);
    }
    drop(table);
    if mode == 1 {
        let originals = write.open_table(ORIGINALS).map_err(db_error)?;
        if let Some(bytes) = get(&originals, crypto, name, ORIGINALS, &logical)? {
            let tx = inner.db.read()?;
            let archive = super::enrollment_archive_for_checkpoint(inner, &tx, name)?;
            drop(tx);
            let decoded = super::super::approval::source_with_archive(
                inner,
                &bytes,
                archive.as_ref().map(|archive| &archive.chain),
            )?;
            if decoded.device != device || decoded.seq != seq || decoded.vault_id != inner.vault_id
            {
                return Err(invalid("Reconstructed original position differs"));
            }
            let source = CheckpointSource::from_verified_original(bytes.to_vec(), decoded);
            return source
                .contribution_at(ContributionKind::SegmentDescriptors, &logical)
                .map(Some);
        }
    }

    // Locally established originals can still prove a historical stamp.
    // A missing descriptor at or beyond the base is always an omission.
    let tx = inner.db.read()?;
    let base = source_base_frontier(&tx, name, manifest.base_anchor)?;
    if seq == 0 || seq > sources::compacted_descriptor_count(&base, device) {
        return Err(invalid("Checkpoint normalized input is missing"));
    }
    let Some(hash) = tx.segment_hash(&device, seq)? else {
        // Cold enrollment (and later generations on a cold-enrolled device)
        // retains independently verified sparse authority originals in
        // `Table::BootstrapSources` / `Table::AuthoritySegments` alongside
        // their authenticated clocks without populating `Table::SegmentHashes`.
        if let Some(bytes) = tx
            .get_plain::<Vec<u8>>(Table::BootstrapSources, &logical)?
            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &logical)?)
        {
            let header = crate::core::index::segment::verify_signature(&bytes)?;
            let epoch = inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| invalid("Compacted authority original epoch is unavailable"))?;
            let source = inner.decode_index_segment(&bytes, epoch)?;
            if source.device != device || source.seq != seq || source.vault_id != inner.vault_id {
                return Err(invalid("Compacted authority original position differs"));
            }
            inner.validate_version_identities(&source.records)?;
            let source = CheckpointSource::from_verified_original(bytes, source);
            crate::core::storage::source_clocks::read(&tx, source.reference())?;
            return source
                .contribution_at(ContributionKind::SegmentDescriptors, &logical)
                .map(Some);
        }
        return Ok(None);
    };
    let previous = if seq == 1 {
        None
    } else {
        let prev = match tx.segment_hash(&device, seq - 1)? {
            Some(prev) => Some(prev),
            None => tx.segment_meta(&device, seq)?.and_then(|meta| meta.prev),
        };
        match prev {
            Some(prev) => Some(prev),
            None => return Ok(None),
        }
    };
    let cut = CheckpointSourceCut {
        base_anchor: manifest.base_anchor,
        frontier: manifest.frontier.clone(),
    };
    match sources::original_at(inner, &tx, &cut, SegmentRef { device, seq, hash }, previous) {
        Ok(source) => {
            match source.contribution_at(ContributionKind::SegmentDescriptors, &logical) {
                Ok(item) => Ok(Some(item)),
                Err(Error::NotFound(_)) => Ok(None),
                Err(error) => Err(error),
            }
        }
        Err(Error::NotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn load_source(
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    device: DeviceId,
    seq: u64,
) -> Result<(CheckpointSourceDescriptor, usize)> {
    let Context { inner, name, .. } = *context;
    let input = descriptor_input(context, modes, device, seq)?;
    Ok((
        CheckpointSourceDescriptor::decode(
            &input.contribution,
            &inner.trust_anchor,
            &|epoch| {
                inner
                    .index_keys
                    .get(&epoch)
                    .map(|key| zeroize::Zeroizing::new(**key))
            },
            |hash| source_base_cut(&inner.db.read()?, name, hash),
        )?,
        encode_input(&input.contribution).len(),
    ))
}
/// The complete cut of a descriptor's signed base: the staged enrollment
/// base, or an admitted anchor.
pub(super) fn source_base_cut(
    tx: &impl TxRead,
    name: ObjectName,
    hash: [u8; 32],
) -> Result<crate::core::index::BaseCut> {
    use crate::core::storage::anchor_archive;
    if super::staged_enrollment_checkpoint(tx, name)?
        && let Some(cut) = anchor_archive::read_staged_source_cut(tx, hash)?
    {
        return Ok(cut);
    }
    anchor_archive::cut_for_anchor(tx, hash)
}

pub(super) fn source_base_frontier(
    tx: &impl TxRead,
    name: ObjectName,
    hash: [u8; 32],
) -> Result<Vec<SegmentRef>> {
    use crate::core::storage::anchor_archive;
    if hash == tx.identity()?.trust_anchor.genesis_hash {
        return Ok(Vec::new());
    }
    if super::staged_enrollment_checkpoint(tx, name)?
        && let Some(cut) = anchor_archive::read_staged_source_frontier(tx, hash)?
    {
        return Ok(cut);
    }
    anchor_archive::frontier_for_anchor(tx, hash)
}

pub(super) fn base_frontier(context: &Context<'_>, auth: &Authority) -> Result<Vec<SegmentRef>> {
    let base = context.manifest.base_anchor;
    if base == context.inner.trust_anchor.genesis_hash {
        return Ok(Vec::new());
    }
    if let Some(archive) = &auth.archive {
        return Ok(archive.chain.proven_frontier(base)?.to_vec());
    }
    crate::core::storage::anchor_archive::frontier_for_anchor(&context.inner.db.read()?, base)
}

pub(super) fn sources_step(
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    auth: &Authority,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let Context {
        inner,
        write,
        crypto,
        name,
        manifest: m,
        options,
    } = *context;
    let base = base_frontier(context, auth)?;
    let certified = auth
        .archive
        .as_ref()
        .is_some_and(|archive| archive.proof.candidate.checkpoint == name)
        && super::staged_enrollment_checkpoint(&inner.db.read()?, name)?;
    let base_certified = m.base_anchor != inner.trust_anchor.genesis_hash
        && (certified
            || crate::core::storage::anchor_archive::candidate_for_identity(
                &inner.db.read()?,
                m.base_anchor,
            )
            .is_ok());
    let mut size = 0;
    for _ in 0..options.step_max_count {
        let Some(tip) = m.frontier.get(p.author_index as usize) else {
            p.phase = IMPORT_ORIGINALS;
            p.author_index = 0;
            p.next_sequence = 1;
            p.after_key = None;
            return Ok(());
        };
        if p.next_sequence > tip.seq {
            return Err(invalid("Checkpoint source verification cursor exceeds F"));
        }
        // Positions inside an already-admitted or archive-certified `base_anchor`
        // cut (`seq <= base_seq`) may omit descriptors per `FORMAT.md §6.4`;
        // physical source chain verification begins strictly past `base_anchor`.
        if base_certified {
            let compacted = sources::compacted_descriptor_count(&base, tip.device);
            if p.next_sequence <= compacted {
                if compacted > tip.seq {
                    return Err(invalid("Checkpoint cut ends before its verified base"));
                }
                let skipped = compacted - p.next_sequence + 1;
                p.checked_source_count = p
                    .checked_source_count
                    .checked_add(skipped)
                    .ok_or_else(|| invalid("Checkpoint checked source count overflow"))?;
                if compacted == tip.seq {
                    p.author_index += 1;
                    p.next_sequence = 1;
                    continue;
                }
                p.next_sequence = compacted + 1;
            }
        }
        let (source, row_size) = load_source(context, modes, tip.device, p.next_sequence)?;
        if size + row_size > options.step_max_bytes {
            if size == 0 {
                return Err(invalid("Checkpoint source exceeds selected input budget"));
            }
            return Ok(());
        }
        size += row_size;
        let reference = source.reference();
        if let Ok(index) = base.binary_search_by_key(&reference.device, |tip| tip.device) {
            let position = base[index];
            if position.seq == reference.seq && position.hash != reference.hash {
                return Err(invalid(
                    "Checkpoint source differs from its verified base position",
                ));
            }
        }
        if let Some(bytes) = source.proof_source() {
            let original = super::super::approval::source_with_archive(
                inner,
                bytes,
                auth.archive.as_ref().map(|archive| &archive.chain),
            )?;
            source.check_original(&original, reference.hash, bytes.len() as u64)?;
            for expected in crate::core::index::checkpoint_inputs::OriginalContributions::new(
                &original,
                reference.hash,
                bytes.len() as u64,
            )
            .with_original_source(bytes)
            {
                let expected = expected?;
                let actual = if expected.kind == ContributionKind::SegmentDescriptors {
                    descriptor_input(context, modes, reference.device, reference.seq)?
                } else {
                    complete_input_at(
                        write,
                        crypto,
                        name,
                        m.vault_id,
                        &input_key(
                            modes[&reference.device],
                            expected.kind,
                            expected.contribution.key(),
                        )?,
                        &|epoch| {
                            inner
                                .index_keys
                                .get(&epoch)
                                .map(|key| zeroize::Zeroizing::new(**key))
                        },
                    )?
                };
                if actual != expected {
                    return Err(invalid(
                        "Checkpoint proof carrier projections differ from signed originals",
                    ));
                }
            }
        }
        if inner
            .db
            .read()?
            .segment_hash(&reference.device, reference.seq)?
            .is_some_and(|known| known != reference.hash)
        {
            return Err(invalid(
                "Checkpoint source conflicts with an independently known permanent hash",
            ));
        }
        if p.next_sequence == tip.seq && reference != *tip {
            return Err(invalid(
                "Checkpoint complete source prefix differs from exact F",
            ));
        }
        let mut parents = source.dependencies().to_vec();
        let covered_parent = |parent: SegmentRef| {
            base_certified
                && parent.seq <= sources::compacted_descriptor_count(&base, parent.device)
        };
        let previous = source.previous_hash().map(|hash| SegmentRef {
            device: reference.device,
            seq: reference.seq - 1,
            hash,
        });
        if let Some(previous) = previous {
            parents.push(previous);
        }
        if !previous.is_some_and(covered_parent) {
            let prev_desc = previous
                .map(|p| descriptor(context, modes, p.device, p.seq))
                .transpose()?;
            let prev_carries =
                previous.is_some_and(|p| auth.permissions.contains_key(&(p.device, p.seq)));
            let curr_carries = auth
                .permissions
                .contains_key(&(reference.device, reference.seq));
            let open = prev_desc.and_then(|s| s.batch()).filter(|b| b.part < b.of);
            match (open, source.batch()) {
                (Some(a), Some(b))
                    if a.of == b.of
                        && a.part.checked_add(1) == Some(b.part)
                        && prev_carries == curr_carries => {}
                (None, Some(b)) if b.part == 1 => {}
                (None, None) => {}
                _ => {
                    return Err(invalid(
                        "Checkpoint ordinary atomic groups are not consecutive",
                    ));
                }
            }
        }
        if reference.seq == tip.seq && source.batch().is_some_and(|b| b.part != b.of) {
            return Err(invalid("Checkpoint cut ends inside an atomic group"));
        }
        let claimed = source.complete_past();
        let mut permission_tips = BTreeMap::new();
        let mut has_compacted_parent = false;
        for parent in parents {
            let cut = m
                .frontier
                .iter()
                .find(|p| p.device == parent.device)
                .ok_or_else(|| invalid("Checkpoint parent absent from cut"))?;
            if parent.seq > cut.seq {
                return Err(invalid("Checkpoint parent exceeds cut"));
            }
            let parent_source = if covered_parent(parent) {
                has_compacted_parent = true;
                if base.iter().any(|tip| {
                    tip.device == parent.device && tip.seq == parent.seq && *tip != parent
                }) {
                    return Err(invalid("Compacted parent differs from its base position"));
                }
                None
            } else {
                let parent_source = descriptor(context, modes, parent.device, parent.seq)?;
                if parent_source.reference() != parent {
                    return Err(invalid("Checkpoint parent permanent hash differs"));
                }
                for value in parent_source.complete_authority().after(
                    parent,
                    auth.permissions.contains_key(&(parent.device, parent.seq)),
                )? {
                    authority::merge(&mut permission_tips, value)?;
                }
                Some(parent_source)
            };
            // The complete past is the signed base cut joined with the lists; it
            // must cover every parent's past. Base positions were proved when the
            // descriptor was decoded against its admitted base.
            let past = parent_source
                .as_ref()
                .map_or(&[][..], |s| s.complete_past());
            if !crate::core::index::causality::covers_all(claimed, &[parent])?
                || !crate::core::index::causality::covers_all(claimed, past)?
            {
                return Err(invalid(
                    "Checkpoint complete causal past omits a parent's past",
                ));
            }
        }
        if has_compacted_parent {
            // Permission counters remain independently provable from the
            // complete signed sparse authority archive.
            for position in claimed.iter().filter(|p| !covered_parent(**p)) {
                if let Some((_, (reference, original))) = auth
                    .permissions
                    .range((position.device, 1)..=(position.device, position.seq))
                    .next_back()
                {
                    canonical::<public::CheckpointSegmentInput>(original.value())?;
                    let value = crate::core::index::checkpoint_inputs::expand_segment_input(
                        original.key(),
                        original.value(),
                        &|epoch| {
                            inner
                                .index_keys
                                .get(&epoch)
                                .map(|key| zeroize::Zeroizing::new(**key))
                        },
                    )?;
                    let seg_ctx: public::SegmentContext =
                        crate::core::wire::decode_message(&value.context)?;
                    let permission = match seg_ctx.authority.as_ref() {
                        Some(auth_pb) => SegmentAuthority::from_proto(auth_pb)?,
                        None => SegmentAuthority::default(),
                    };
                    authority::merge(
                        &mut permission_tips,
                        AuthorityRef {
                            device: reference.device,
                            segment_seq: reference.seq,
                            hash: reference.hash,
                            authority_seq: permission.sequence,
                        },
                    )?;
                }
            }
        }
        let prior = permission_tips.remove(&reference.device);
        let carries = auth
            .permissions
            .contains_key(&(reference.device, reference.seq));
        let complete = source.complete_authority();
        let covered = permission_tips.values().all(|tip| {
            complete
                .dependencies
                .binary_search_by_key(&tip.device, |known| known.device)
                .is_ok_and(|index| {
                    let known = complete.dependencies[index];
                    known.authority_seq > tip.authority_seq || known == *tip
                })
        });
        if !covered
            || (!has_compacted_parent && complete.previous != prior)
            || complete.sequence
                != complete
                    .previous
                    .map_or(0, |p| p.authority_seq)
                    .checked_add(u64::from(carries))
                    .ok_or_else(|| invalid("Import permission counter overflow"))?
        {
            return Err(invalid(
                "Checkpoint authority context differs from independently rooted parents",
            ));
        }
        if let Some((position, original)) = auth
            .permissions
            .get(&(reference.device, reference.seq))
            .or_else(|| auth.companions.get(&(reference.device, reference.seq)))
        {
            let data = descriptor_input(context, modes, reference.device, reference.seq)?;
            if *position != reference || data.contribution != *original {
                return Err(invalid(
                    "Checkpoint permission descriptor differs from its permanent signed original",
                ));
            }
        }
        bump(&mut p.checked_source_count)?;
        if reference.seq == tip.seq {
            p.author_index += 1;
            p.next_sequence = 1;
        } else {
            p.next_sequence += 1;
        }
    }
    Ok(())
}
/// Require this checkpoint's page for a retained version. A version already
/// compacted at the base may omit its pages.
fn reach_page(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    digest: &[u8; 32],
    compacted: bool,
) -> Result<()> {
    let value = get(
        &write.open_table(PAGES).map_err(db_error)?,
        crypto,
        name,
        PAGES,
        digest,
    )?;
    match value {
        Some(mut value) if value.len() == 8 => {
            value.push(1);
            put(write, crypto, name, PAGES, digest, &value)
        }
        Some(value) if value.len() == 9 && value[8] == 1 => Ok(()),
        None if compacted => Ok(()),
        None => Err(invalid("Checkpoint is missing a referenced manifest page")),
        _ => Err(invalid("Invalid checkpoint manifest page reachability row")),
    }
}

/// Leaf entries of the imported manifest pages, each page counted once. Every
/// imported page must be reached by a retained version.
fn page_units(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
) -> Result<u64> {
    let table = write.open_table(PAGES).map_err(db_error)?;
    let mut total = 0u64;
    for row in table.iter().map_err(db_error)? {
        let (key, _) = row.map_err(db_error)?;
        let value = get(&table, crypto, name, PAGES, key.value())?
            .ok_or_else(|| invalid("Imported manifest page count is missing"))?;
        if value.len() != 9 || value[8] != 1 {
            return Err(invalid(
                "Checkpoint carries a manifest page no retained version reaches",
            ));
        }
        total = crate::core::index::checkpoint_manifest::checked_size_sum(
            total,
            u64::from_be_bytes(crate::core::helpers::try_bytes_into(&value[..8])?),
        )?;
    }
    Ok(total)
}

/// Read the exact compaction decision made during checkpoint admission.
pub(super) fn omitted_manifest_original(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    mode: u8,
    item: &ClassifiedContribution,
) -> Result<bool> {
    if item.kind != ContributionKind::Entries {
        return Ok(false);
    }
    let key = [b"c/".as_slice(), &[mode], item.contribution.key()].concat();
    let Some(original) = get(
        &write.open_table(VERIFIED).map_err(db_error)?,
        crypto,
        name,
        VERIFIED,
        &key,
    )?
    else {
        return Ok(false);
    };
    if original.as_slice() != input_key(mode, item.kind, item.contribution.key())?
        || item.contribution.manifest_version()?.is_none()
    {
        return Err(invalid(
            "Checkpoint compaction marker differs from its original",
        ));
    }
    Ok(true)
}

pub(super) fn omitted_manifest_original_count(write: &redb::WriteTransaction) -> Result<u64> {
    let verified = write.open_table(VERIFIED).map_err(db_error)?;
    verified
        .range(b"c/".as_slice()..b"c0".as_slice())
        .map_err(db_error)?
        .try_fold(0u64, |count, row| {
            row.map_err(db_error)?;
            count
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint compaction marker count overflow"))
        })
}

/// Inline units counted per version, and leaf entries once per page.
fn matches_record_summary(
    p: &pb::LocalCheckpointImportProgress,
    manifest: &Manifest,
    page_units: u64,
) -> bool {
    let summary = manifest.index_size_summary;
    p.checked_record_count == summary.original_record_count
        && p.checked_record_body_length_bytes == summary.original_record_body_length_bytes
        && p.checked_unit_reference_count.checked_add(page_units)
            == Some(summary.unit_reference_count)
}

// Keys in one records step share a transaction, checkpoint and author modes.
// Reuse only a successfully authenticated descriptor, never an original body.
fn record_descriptor<'a>(
    last: &'a mut Option<(DeviceId, u64, CheckpointSourceDescriptor)>,
    context: &Context<'_>,
    modes: &BTreeMap<DeviceId, u8>,
    device: DeviceId,
    seq: u64,
) -> Result<&'a CheckpointSourceDescriptor> {
    if !matches!(last, Some((d, s, _)) if *d == device && *s == seq) {
        *last = Some((device, seq, descriptor(context, modes, device, seq)?));
    }
    last.as_ref()
        .map(|(_, _, source)| source)
        .ok_or_else(|| invalid("Verified record descriptor is missing"))
}

/// A physical checkpoint carries a descriptor strictly below its author's
/// base exactly for the positions that also have a carried record.
fn check_historical_descriptors(
    write: &redb::WriteTransaction,
    crypto: &LocalCrypto,
    name: ObjectName,
    modes: &BTreeMap<DeviceId, u8>,
    base: &[SegmentRef],
) -> Result<()> {
    let seen = write.open_table(SEEN).map_err(db_error)?;
    for row in seen.iter().map_err(db_error)? {
        let (key, _) = row.map_err(db_error)?;
        let key = key.value();
        let Some((&marker, rest)) = key.split_first() else {
            return Err(invalid("Invalid checkpoint physical position marker"));
        };
        let source = rest
            .get(..40)
            .ok_or_else(|| invalid("Invalid checkpoint physical position marker"))?;
        let author = DeviceId(crate::core::helpers::try_bytes_into(&source[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&source[32..])?);
        let is_historical = seq <= sources::compacted_descriptor_count(base, author);
        if marker == ContributionKind::SegmentDescriptors as u8 {
            let records = [&[0u8][..], source].concat();
            let has_record = seen
                .range(records.as_slice()..)
                .map_err(db_error)?
                .next()
                .transpose()
                .map_err(db_error)?
                .is_some_and(|(next, _)| next.value().starts_with(&records));
            if let Some(&mode) = modes.get(&author) {
                let dkey = input_key(mode, ContributionKind::SegmentDescriptors, source)?;
                let item = input_at(write, crypto, name, &dkey)?;
                let seg: crate::core::wire::generated::CheckpointSegmentInput =
                    crate::core::wire::decode_message(item.contribution.value())?;
                if !seg.proof_source.is_empty() && has_record {
                    return Err(invalid(
                        "Checkpoint proof_source descriptor must not carry records",
                    ));
                }
                if is_historical && seg.proof_source.is_empty() && !has_record {
                    return Err(invalid(
                        "Checkpoint historical descriptors differ from their records",
                    ));
                }
            } else if is_historical && !has_record {
                return Err(invalid(
                    "Checkpoint historical descriptors differ from their records",
                ));
            }
        } else if is_historical {
            let descriptor = [&[ContributionKind::SegmentDescriptors as u8][..], source].concat();
            if seen.get(descriptor.as_slice()).map_err(db_error)?.is_none() {
                return Err(invalid(
                    "Checkpoint historical descriptors differ from their records",
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn records_step(
    context: &Context<'_>,
    _path: &std::path::Path,
    modes: &BTreeMap<DeviceId, u8>,
    auth: &Authority,
    p: &mut pb::LocalCheckpointImportProgress,
) -> Result<()> {
    let Context {
        write,
        crypto,
        name,
        manifest: m,
        options,
        ..
    } = *context;
    let certified = auth
        .archive
        .as_ref()
        .is_some_and(|archive| archive.proof.candidate.checkpoint == name)
        && super::staged_enrollment_checkpoint(&context.inner.db.read()?, name)?;
    let base_certified = m.base_anchor != context.inner.trust_anchor.genesis_hash
        && (certified
            || crate::core::storage::anchor_archive::candidate_for_identity(
                &context.inner.db.read()?,
                m.base_anchor,
            )
            .is_ok());
    let base = base_frontier(context, auth)?;
    let mut last = None;
    let mut work = 0;
    let mut bytes = 0;
    while work < options.step_max_count {
        let Some(tip) = m.frontier.get(p.author_index as usize) else {
            if !matches_record_summary(p, m, page_units(write, crypto, name)?) {
                return Err(invalid(
                    "Checkpoint admitted originals differ from the index size summary",
                ));
            }
            check_historical_descriptors(write, crypto, name, modes, &base)?;
            p.phase = IMPORT_VERIFIED;
            return Ok(());
        };
        let mode = modes[&tip.device];
        let prefix = [&[mode], tip.device.0.as_slice()].concat();
        let Some(key) = next_key(
            write,
            DATA,
            &prefix,
            p.after_key.as_deref().unwrap_or_default(),
        )?
        else {
            p.author_index += 1;
            p.after_key = None;
            continue;
        };
        if !key.starts_with(&prefix) {
            return Err(invalid("Checkpoint normalization cursor author differs"));
        }
        let item = complete_input_at(write, crypto, name, m.vault_id, &key, &|epoch| {
            context
                .inner
                .index_keys
                .get(&epoch)
                .map(|key| zeroize::Zeroizing::new(**key))
        })?;
        let input_size = encode_input(&item.contribution).len();
        if input_size > options.step_max_bytes {
            return Err(invalid(
                "Checkpoint row exceeds selected normalization budget",
            ));
        }
        if work > 0 && bytes + input_size > options.step_max_bytes {
            return Ok(());
        }
        bytes += input_size;
        let (_, seq) = source_position(&item.contribution, m)?;
        if item.kind == ContributionKind::SegmentDescriptors {
            p.after_key = Some(key);
            work += 1;
            continue;
        }
        // The stamp was expanded from its carried descriptor above.
        // Every surviving pre-base `Entries` version is uncompacted and resolves
        // all of its manifest pages from `ManifestPages` (`FORMAT.md §6.4`).
        let anchored =
            base_certified && seq <= sources::compacted_descriptor_count(&base, tip.device);
        use crate::core::index::checkpoint_inputs::CheckpointOriginalRecord;
        let pages = crate::core::storage::manifest_pages::StorePages(&context.inner.db);
        let record = if anchored {
            let desc = input_at(
                write,
                crypto,
                name,
                &input_key(
                    mode,
                    ContributionKind::SegmentDescriptors,
                    &item.contribution.key()[..40],
                )?,
            )?;
            let raw_seg: crate::core::wire::generated::CheckpointSegmentInput =
                crate::core::wire::decode_message(desc.contribution.value())?;
            if !raw_seg.proof_source.is_empty() {
                return Err(invalid(
                    "Checkpoint proof_source descriptor must not carry records",
                ));
            }
            let expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
                desc.contribution.key(),
                desc.contribution.value(),
                &|epoch| {
                    context
                        .inner
                        .index_keys
                        .get(&epoch)
                        .map(|key| zeroize::Zeroizing::new(**key))
                },
            )?;
            CheckpointOriginalRecord::from_record_and_descriptor(
                item.kind,
                &item.contribution,
                &expanded,
                context.crypto.version_file(),
                &pages,
            )?
        } else {
            record_descriptor(&mut last, context, modes, tip.device, seq)?.record_with_file(
                item.kind,
                &item.contribution,
                context.crypto.version_file(),
                &pages,
            )?
        };
        let body_length = record.original().body().len();
        let position = [b"r/".as_slice(), &[mode], &item.contribution.key()[..44]].concat();
        let previous = get(
            &write.open_table(VERIFIED).map_err(db_error)?,
            crypto,
            name,
            VERIFIED,
            &position,
        )?;
        if let Some(previous) = previous {
            if previous.as_slice() != key {
                return Err(invalid(
                    "Checkpoint assigns multiple original records to one source ordinal",
                ));
            }
        } else {
            put(write, crypto, name, VERIFIED, &position, &key)?;
        }
        use crate::core::index::checkpoint_manifest::checked_size_sum;
        p.checked_record_body_length_bytes =
            checked_size_sum(p.checked_record_body_length_bytes, body_length as u64)?;
        // A single unit is inline; longer lists count through their pages,
        // each of which a retained version must reach.
        if let IndexRecord::Version(version) = record.record()
            && let VersionBody::Content(content) = &version.body
        {
            if content.units.len() == 1 {
                p.checked_unit_reference_count =
                    checked_size_sum(p.checked_unit_reference_count, 1)?;
            }
            for (digest, _) in crate::core::index::manifest::Manifest::build(&content.units)?.pages
            {
                reach_page(write, crypto, name, &digest, false)?;
            }
        }
        bump(&mut p.checked_record_count)?;
        p.after_key = Some(key);
        work += 1;
        if bytes >= options.step_max_bytes {
            break;
        }
    }
    Ok(())
}
