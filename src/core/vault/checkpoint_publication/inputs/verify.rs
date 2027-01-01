//! Read-only main-work checks and bounded encrypted input-store verification.

use super::*;

pub(in crate::core::vault::checkpoint_publication) fn check_owner(
    tx: &impl TxRead,
    publication: CheckpointPublicationReservation,
    owner: &[u8],
) -> Result<()> {
    if owner != registration_key(publication) {
        return Err(invalid("Unknown checkpoint source consumer"));
    }
    let row = tx
        .get_sealed::<Registration>(Table::Settings, owner)?
        .ok_or_else(|| invalid("Checkpoint source consumer registration is missing"))?;
    registered(tx, publication, &row.0)
}

fn verify_partition(
    parts: &impl ReadableTable<&'static [u8], &'static [u8]>,
    crypto: &LocalCrypto,
    ctx: &[u8],
    key: &[u8],
    count: u64,
    bounds: (&[u8], &[u8]),
    options: CheckpointInputBuildOptions,
) -> Result<()> {
    let bytes = read_value(parts, crypto, PART_DOMAIN, ctx, key)?
        .ok_or_else(|| invalid("Checkpoint input partition summary is absent"))?;
    let part = partition_summary(key, &bytes, options)?;
    if part.contribution_count != count || part.first_key != bounds.0 || part.last_key != bounds.1 {
        return Err(invalid(
            "Checkpoint partition summary differs from its actual inputs",
        ));
    }
    Ok(())
}

fn verify_data(
    db: &InputDatabase,
    main: &impl TxRead,
    ctx: &[u8],
    cut: &CheckpointSourceCut,
    options: CheckpointInputBuildOptions,
    progress: &pb::LocalCheckpointInputProgress,
    vault: VaultId,
) -> Result<()> {
    // Only aggregate states enter this anonymous scratch, sealed under the same
    // semantic author context. No plaintext original or object key is written.
    let file = tempfile::tempfile()?;
    let mut builder = redb::Database::builder();
    builder.set_cache_size(1024 * 1024);
    let scratch = builder.create_on_file(file).map_err(db_error)?;
    let write = scratch.begin_write().map_err(db_error)?;
    let mut sums = write.open_table(META).map_err(db_error)?;
    let read = db.database.begin_read().map_err(db_error)?;
    let data = read.open_table(DATA).map_err(db_error)?;
    let parts = read.open_table(PARTS).map_err(db_error)?;
    let meta = read.open_table(META).map_err(db_error)?;
    let mut active_author: Option<(DeviceId, AuthorCommitment)> = None;
    let mut active_partition: Option<(Vec<u8>, u64, Vec<u8>, Vec<u8>)> = None;
    let mut count = 0u64;
    let mut pages = 0u64;
    let mut groups = 0u64;
    let mut max_time = 0u64;
    let mut sizes = IndexSizeSummary::default();
    for row in data.iter().map_err(db_error)? {
        let (key, sealed) = row.map_err(db_error)?;
        let key = key.value();
        let (kind, input) = decode_input(key, sealed.value(), main.crypto(), ctx, options)?;
        max_time = max_time.max(input.commit_time_ms());
        sizes.add_original(kind, &input)?;
        if kind == ContributionKind::ManifestPages {
            // A page belongs to no author or source; its key is its digest.
            pages = pages
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint page count overflow"))?;
        } else {
            let author = DeviceId(crate::core::helpers::try_bytes_into(&input.key()[..32])?);
            let seq =
                u64::from_be_bytes(crate::core::helpers::try_bytes_into(&input.key()[32..40])?);
            let tip = cut
                .frontier
                .binary_search_by_key(&author, |v| v.device)
                .ok()
                .map(|i| cut.frontier[i]);
            if seq == 0
                || tip.is_none_or(|v| seq > v.seq)
                || main.segment_hash(&author, seq)?.is_none()
            {
                return Err(invalid(
                    "Checkpoint sorted input source is outside its permanent cut",
                ));
            }
            if active_author.as_ref().is_none_or(|v| v.0 != author) {
                if let Some((prior, aggregate)) = active_author.take() {
                    put_value(
                        &mut sums,
                        main.crypto(),
                        META_DOMAIN,
                        ctx,
                        &author_key(prior),
                        &aggregate.canonical_bytes()?,
                    )?;
                }
                active_author = Some((
                    author,
                    load_aggregate(
                        &sums,
                        main.crypto(),
                        ctx,
                        vault,
                        cut.base_anchor,
                        main.identity()?.trust_anchor.genesis_hash,
                        author,
                    )?,
                ));
            }
            active_author
                .as_mut()
                .ok_or_else(|| invalid("Checkpoint author accumulator is absent"))?
                .1
                .insert(kind, &input)?;
        }
        if active_partition.as_ref().is_none_or(|v| v.0 != key[..28]) {
            if let Some((prior, amount, first, last)) = active_partition.take() {
                verify_partition(
                    &parts,
                    main.crypto(),
                    ctx,
                    &prior,
                    amount,
                    (&first, &last),
                    options,
                )?;
                groups = groups
                    .checked_add(1)
                    .ok_or_else(|| invalid("Checkpoint partition total overflow"))?;
            }
            active_partition = Some((
                key[..28].to_vec(),
                0,
                input.key().to_vec(),
                input.key().to_vec(),
            ));
        }
        let part = active_partition
            .as_mut()
            .ok_or_else(|| invalid("Checkpoint partition accumulator is absent"))?;
        part.1 = part
            .1
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint partition input count overflow"))?;
        part.3 = input.key().to_vec();
        if kind != ContributionKind::ManifestPages {
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("Checkpoint total input count overflow"))?;
        }
    }
    if let Some((prior, aggregate)) = active_author {
        put_value(
            &mut sums,
            main.crypto(),
            META_DOMAIN,
            ctx,
            &author_key(prior),
            &aggregate.canonical_bytes()?,
        )?;
    }
    if let Some((prior, amount, first, last)) = active_partition {
        verify_partition(
            &parts,
            main.crypto(),
            ctx,
            &prior,
            amount,
            (&first, &last),
            options,
        )?;
        groups = groups
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint partition total overflow"))?;
    }
    if count != progress.contribution_count
        || pages != progress.manifest_page_count
        || max_time != progress.max_input_time_epoch_ms
        || groups != parts.len().map_err(db_error)?
        || sizes != record_sizes(progress)
    {
        return Err(invalid(
            "Checkpoint input cardinality differs from committed progress",
        ));
    }
    for row in sums.iter().map_err(db_error)? {
        let (key, computed) = row.map_err(db_error)?;
        let actual = read_value(&meta, main.crypto(), META_DOMAIN, ctx, key.value())?
            .ok_or_else(|| invalid("Checkpoint actual author aggregate is absent"))?;
        let computed = main
            .crypto()
            .open(META_DOMAIN, &aad(ctx, key.value()), computed.value())?;
        if *actual != *computed {
            return Err(invalid(
                "Checkpoint author aggregate differs from its stored originals",
            ));
        }
    }
    Ok(())
}

pub(in crate::core::vault::checkpoint_publication) fn check(
    inner: &VaultInner,
    main: &impl TxRead,
    path: &std::path::Path,
    verify_bytes: bool,
) -> Result<()> {
    main.visit_raw(
        Table::Settings,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |key, sealed| {
            let publication = publication_for_row(inner, main, key, PREFIX, 0)?;
            let registration: Registration = main.open_sealed(Table::Settings, key, sealed)?;
            registered(main, publication, &registration.0)?;
            if let Some(phase) = retirement(main, publication)? {
                if phase == RETIREMENT_REMOVED {
                    match directory(path, publication, false) {
                        Ok(_) => {
                            return Err(invalid("Retired checkpoint input directory reappeared"));
                        }
                        Err(error) if missing(&error) => {}
                        Err(error) => return Err(error),
                    }
                }
                return Ok(());
            }
            let identity = parse_identity(&registration.0)?;
            let options = CheckpointInputBuildOptions::from_proto(crate::core::wire::required(
                identity.options.as_ref(),
                "input options",
            )?)?;
            let cut = sources::cut_for(main, publication)?;
            let db = open_database(inner, path, publication, options, false)?;
            let ctx = context(publication);
            let read = db.database.begin_read().map_err(db_error)?;
            let meta = read.open_table(META).map_err(db_error)?;
            let stored = read_value(&meta, main.crypto(), META_DOMAIN, &ctx, b"identity")?
                .ok_or_else(|| invalid("Private checkpoint input identity is absent"))?;
            if *stored != registration.0 {
                return Err(invalid(
                    "Private checkpoint input identity differs from registration",
                ));
            }
            let p = state(&meta, main.crypto(), &ctx)?;
            let total_sources = cut.frontier.iter().try_fold(0u64, |v, tip| {
                v.checked_add(tip.seq)
                    .ok_or_else(|| invalid("Checkpoint cut total overflow"))
            })?;
            let current = sources::reference_for(main, publication)?;
            let expected_sources = if let Some(bytes) = &p.pending_ack {
                let pending = reference(bytes)?;
                if sources::last_acknowledged(main, publication)? != Some(pending)
                    && current != Some(pending)
                {
                    return Err(invalid(
                        "Checkpoint pending acknowledgement lost its source position",
                    ));
                }
                sources::source_prefix(&cut, pending, true)?
            } else if let Some(bytes) = &p.cursor {
                let cursor: pb::LocalCheckpointProjectionCursor =
                    crate::core::wire::decode_message(bytes)?;
                let at = reference(&cursor.source)?;
                if current != Some(at) || !cursor.emitted_source {
                    return Err(invalid(
                        "Checkpoint projection cursor differs from its source",
                    ));
                }
                let source = sources::next_for(inner, main, publication)?
                    .ok_or_else(|| invalid("Checkpoint current original is absent"))?;
                source.resume_contributions(bytes)?;
                sources::source_prefix(&cut, at, false)?
            } else {
                sources::last_acknowledged(main, publication)?
                    .map(|at| sources::source_prefix(&cut, at, true))
                    .transpose()?
                    .unwrap_or(0)
            };
            if p.source_count != expected_sources
                || (p.complete && (p.source_count != total_sources || current.is_some()))
            {
                return Err(invalid(
                    "Checkpoint source progress differs from its exact captured prefix",
                ));
            }
            let base = sources::base_pruning_frontier(main, cut.base_anchor)?;
            let boundary = if let Some(bytes) = &p.pending_ack {
                Some((reference(bytes)?, true))
            } else {
                current.map(|at| (at, p.cursor.is_some()))
            };
            let expected_for = |tip: SegmentRef| {
                let consumed = match boundary {
                    Some((at, _)) if tip.device > at.device => 0,
                    Some((at, include)) if tip.device == at.device => at.seq - u64::from(!include),
                    _ => tip.seq,
                };
                consumed.saturating_sub(sources::compacted_descriptor_count(&base, tip.device))
            };
            let expected_hashes = cut.frontier.iter().try_fold(0u64, |total, tip| {
                total
                    .checked_add(expected_for(*tip))
                    .ok_or_else(|| invalid("Checkpoint source hash total overflow"))
            })?;
            let mut input_total = 0u64;
            let mut hash_total = 0u64;
            for row in meta.iter().map_err(db_error)? {
                let (key, _) = row.map_err(db_error)?;
                let key = key.value();
                if key == b"identity" || key == b"progress" || key == b"output" {
                    continue;
                }
                if key.len() != 34 || !key.starts_with(b"a/") {
                    return Err(invalid("Unknown checkpoint private input state row"));
                }
                let author = DeviceId(crate::core::helpers::try_bytes_into(&key[2..])?);
                let tip = cut
                    .frontier
                    .binary_search_by_key(&author, |v| v.device)
                    .ok()
                    .map(|i| cut.frontier[i])
                    .ok_or_else(|| invalid("Checkpoint aggregate author is outside its cut"))?;
                let aggregate = load_aggregate(
                    &meta,
                    main.crypto(),
                    &ctx,
                    inner.vault_id,
                    cut.base_anchor,
                    inner.trust_anchor.genesis_hash,
                    author,
                )?;
                // Historical descriptors below the base add to the count,
                // at most one per position below it.
                let hashes = aggregate.kind_count(ContributionKind::SegmentDescriptors);
                if hashes.checked_sub(expected_for(tip)).is_none_or(|extra| {
                    extra > sources::compacted_descriptor_count(&base, tip.device)
                }) {
                    return Err(invalid("Checkpoint aggregate descriptor coverage differs"));
                }
                input_total = input_total
                    .checked_add(aggregate.author_root()?.contribution_count)
                    .ok_or_else(|| invalid("Checkpoint aggregate count overflow"))?;
                hash_total = hash_total
                    .checked_add(hashes)
                    .ok_or_else(|| invalid("Checkpoint source hash count overflow"))?;
            }
            if input_total != p.contribution_count
                || Some(hash_total) != expected_hashes.checked_add(p.historical_descriptor_count)
                || read
                    .open_table(DATA)
                    .map_err(db_error)?
                    .len()
                    .map_err(db_error)?
                    != input_total
                        .checked_add(p.manifest_page_count)
                        .ok_or_else(|| invalid("Checkpoint input total overflow"))?
            {
                return Err(invalid("Checkpoint private input totals disagree"));
            }
            output::check(inner, publication, &db, main, options)?;
            if verify_bytes {
                verify_data(&db, main, &ctx, &cut, options, &p, inner.vault_id)?;
            }
            Ok(())
        },
    )
}
