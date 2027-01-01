//! Reconstruct exact execution from the fenced primary baseline and verified prepared inputs,
//! without copying the private shadow database or pinning a persistent savepoint.
use super::*;
use crate::core::storage::{
    checkpoint_controls, checkpoint_members, checkpoint_pack, checkpoint_pack_installation,
    checkpoint_reset, checkpoint_sources, checkpoint_views, local_value_pages, source_clocks,
};
use std::collections::BTreeSet;

const DIRECT_VERIFIED_TABLES: [&str; 10] = [
    "checkpoint_original_pool",
    "checkpoint_original_inputs",
    "checkpoint_schedule_nodes",
    "checkpoint_schedule_edges",
    "checkpoint_schedule_ready",
    "checkpoint_schedule_order",
    "checkpoint_pack_publications",
    "checkpoint_pack_slots",
    "checkpoint_pack_hash_units",
    "checkpoint_pack_range_units",
];

const IMMUTABLE_SOURCE_TABLES: [Table; 7] = [
    Table::SeenFrontier,
    Table::SegmentMeta,
    Table::SegmentHashes,
    Table::Segments,
    Table::BootstrapSources,
    Table::AuthoritySegments,
    Table::AuthorityMap,
];

const IMMUTABLE_SOURCE_SETTINGS_PREFIXES: [&[u8]; 5] = [
    checkpoint_sources::PREFIX,
    b"source-clock/v1/",
    b"proof-source-tip/v1/",
    b"anchored-source-epoch/v1/",
    b"anchored-source-metadata/v1/",
];

pub(in super::super) fn check_data(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
    row: &Registration,
    shadow: &Shadow,
    state: &State,
) -> Result<()> {
    let actual = shadow.db.read()?;
    let p = read(&actual, state)?.ok_or_else(|| invalid("Original execution proof is missing"))?;
    if p.0.own_device != inner.device_id.0 {
        return Err(invalid("Execution own source identity differs"));
    }

    // 1. Independently verify all immutable prepared input/proof tables directly on `shadow.db`.
    check_counts(&actual, row, state)?;
    inputs::check_queue_count(&actual, state)?;
    inputs::check_data(path, inner, name, row, &shadow.db, state)?;
    merge::check_progress(&actual, state, true)?;
    for event in &shadow.execution.events {
        if actual
            .frontier(&event.device)?
            .is_none_or(|frontier| frontier.applied_seq < event.seq)
        {
            continue;
        }
        let original = originals::original(&actual, event.device, event.seq, event.ordinal)?;
        if original.source.hash != event.hash
            || original.record_body != event.record_body
            || original.time_ms != event.time_ms
            || !original.eligible
        {
            return Err(invalid(
                "Merged permission differs from independently rooted authority",
            ));
        }
    }
    schedule::check(&actual, shadow.own, state, true)?;
    packs::check_data(&actual, &shadow.execution.membership, state)?;
    source_clocks::check_anchored_originals(&actual)?;
    source_clocks::proof_frontiers(&actual)?;

    let primary = inner.db.read()?;
    let baseline_tables = crate::core::storage::cas::checkpoint_baseline_tables();
    if row.0.source_row_counts.len() != baseline_tables.len()
        || state.0.table_index as usize != baseline_tables.len()
        || !state.0.base_copied
        || state.0.after_key.is_some()
    {
        return Err(invalid(
            "Saved execution base is not the complete prepared generation",
        ));
    }
    for (index, table) in baseline_tables.iter().enumerate() {
        let count = if super::super::contribution_baseline(*table) {
            primary.row_count(Table::CheckpointContributions)?
        } else {
            primary
                .native()
                .open_table(*table)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?
        };
        if count != row.0.source_row_counts[index] {
            return Err(invalid("Fenced checkpoint baseline count changed"));
        }
    }
    check_untouched_source_tables(&primary, &actual)?;

    let primary_merged_pages = collect_merged_original_pages(&primary)?;
    let mut actual_merged_pages = collect_merged_original_pages(&actual)?;
    // Protection and historical projection replay read these baseline carriers.
    visit_referenced_pool_roots(&primary, &actual, |key, value| {
        originals::verify_replay_carrier(&primary, &actual, key, value)?;
        for page in local_value_pages::deletion_page_keys(
            &actual,
            Table::CheckpointMergedOriginals,
            key,
            value,
        )? {
            actual_merged_pages.remove(&page);
        }
        Ok(())
    })?;
    let contributions_count = actual.row_count(Table::CheckpointContributions)?;
    let merged_originals_count = originals::count(&actual)?;
    if merged_originals_count != p.0.original_count
        || state.0.scheduled_source_count != p.0.source_count
        || state.0.merged_original_record_count != p.0.original_count
    {
        return Err(invalid(
            "Saved execution base is not the complete prepared generation",
        ));
    }

    // 2. Construct a projection-only ephemeral oracle from `inner.db` + verified read-only facts.
    let policy_auth = execution_policy_authority(inner, name, &shadow.execution)?;
    let options = row.options()?;
    tracing::debug!(
        event_code = "checkpoint_execution_verification",
        phase = "build_database"
    );
    let oracle_file = tempfile::tempfile()?;
    let oracle_file_probe = oracle_file.try_clone()?;
    let oracle = MetadataStore::create_checkpoint_verifier(
        oracle_file,
        &inner.db,
        options.database_cache_bytes,
    )?;
    let replay_admission_count = {
        let tx = oracle.write_ephemeral()?;
        inputs::initialize(&tx)?;
        copy_baseline_without_pools(&primary, &tx, &baseline_tables, &primary_merged_pages)?;
        let replay_admission_count =
            crate::core::storage::event_originals::copy_replay_admissions(&primary, &tx)?;
        visit_referenced_pool_roots(&primary, &actual, |key, value| {
            for page in local_value_pages::deletion_page_keys(
                &actual,
                Table::CheckpointMergedOriginals,
                key,
                value,
            )? {
                let frame = actual
                    .get_raw_bounded(
                        Table::LocalValuePages,
                        &page,
                        local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
                    )?
                    .ok_or_else(|| invalid("Fenced referenced pool page is missing"))?;
                tx.put_raw(Table::LocalValuePages, &page, &frame)?;
            }
            tx.put_raw(Table::CheckpointMergedOriginals, key, value)
        })?;
        primary.visit_raw(Table::UnpublishedVersions, &[], None, |position, _| {
            if position.len() == 12 {
                crate::core::storage::unpublished::rebind_replayed_source(&primary, &tx, position)?;
            }
            Ok(())
        })?;
        if let Some(archived) =
            super::super::enrollment_archive_for_checkpoint(inner, &primary, name)?
        {
            archived.chain.verify_shadow_chain(&primary, &actual)?;
            archived.chain.install_checkpoint_chain(&tx, None)?;
        }
        copy_verified_source_state(&primary, &actual, &tx)?;

        tx.commit()?;
        replay_admission_count
    };

    let mut reset_p = {
        let tx = oracle.write_ephemeral()?;
        let progress = checkpoint_reset::Progress::fresh(&tx)?;
        tx.put_sealed(Table::Settings, checkpoint_reset::KEY, &progress)?;
        tx.commit()?;
        progress
    };
    while reset_p.0.phase != checkpoint_reset::COMPLETE {
        let tx = oracle.write_ephemeral()?;
        checkpoint_reset::step(
            &tx,
            &mut reset_p,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_reset::KEY, &reset_p)?;
        tx.commit()?;
    }

    let mut views_p = {
        let tx = oracle.write_ephemeral()?;
        let mut progress = checkpoint_views::Progress::fresh(&tx)?;
        checkpoint_views::step(
            &tx,
            &mut progress,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_views::KEY, &progress)?;
        tx.commit()?;
        progress
    };
    while !views_p.complete() {
        let tx = oracle.write_ephemeral()?;
        checkpoint_views::step(
            &tx,
            &mut views_p,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_views::KEY, &views_p)?;
        tx.commit()?;
    }

    if state.0.released_shared_reference_count != reset_p.0.released_shared_reference_count
        || state.0.cleared_projection_row_count != views_p.0.cleared_row_count
        || state.0.cleared_projection_page_count != views_p.0.cleared_page_count
    {
        return Err(invalid(
            "Prepared reset/view counters differ from baseline reconstruction",
        ));
    }

    let mut ctrl_p = {
        let mut tx = oracle.write_ephemeral()?;
        let mut progress = checkpoint_controls::Progress::fresh(&tx)?;
        tx.bind_checkpoint_policy_authority(&policy_auth);
        checkpoint_controls::step(
            &tx,
            &mut progress,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_controls::KEY, &progress)?;
        tx.commit()?;
        progress
    };
    while !ctrl_p.complete() {
        let tx = oracle.write_ephemeral()?;
        checkpoint_controls::step(
            &tx,
            &mut ctrl_p,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_controls::KEY, &ctrl_p)?;
        tx.commit()?;
    }

    {
        let tx = oracle.write_ephemeral()?;
        // Completed catalogue progress counts catalogues and units, independent of batch boundaries.
        let pack_p = checkpoint_pack_installation::install_all_from(&actual, &tx)?;
        tx.put_sealed(Table::Settings, checkpoint_pack_installation::KEY, &pack_p)?;
        tx.commit()?;
    }

    let mut mem_p = {
        let tx = oracle.write_ephemeral()?;
        let mut progress = checkpoint_members::Progress::fresh(&tx, &shadow.execution.membership)?;
        checkpoint_members::step(
            &tx,
            &shadow.execution.membership,
            &mut progress,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_members::KEY, &progress)?;
        tx.commit()?;
        progress
    };
    while !mem_p.complete() {
        let tx = oracle.write_ephemeral()?;
        checkpoint_members::step(
            &tx,
            &shadow.execution.membership,
            &mut mem_p,
            options.step_max_count,
            options.step_max_bytes,
        )?;
        tx.put_sealed(Table::Settings, checkpoint_members::KEY, &mem_p)?;
        tx.commit()?;
    }

    #[cfg(unix)]
    if tracing::enabled!(tracing::Level::DEBUG) {
        use std::os::unix::fs::MetadataExt;
        if let Ok(metadata) = oracle_file_probe.metadata() {
            tracing::debug!(
                event_code = "checkpoint_execution_verification",
                phase = "database_built",
                verifier_database_allocated_bytes = metadata.blocks() * 512
            );
        }
    }
    tracing::debug!(
        event_code = "checkpoint_execution_verification",
        phase = "replay"
    );
    let local_entry_count = oracle.read()?.row_count(Table::LocalEntries)?;
    if retirement_work::observed_time(&oracle.read()?, 0)? > p.0.evaluation_time_epoch_ms {
        return Err(invalid(
            "Execution local evaluation time precedes the frozen observation",
        ));
    }
    let mut expected = Progress(pb::LocalCheckpointExecution {
        phase: EXEC_ORIGINALS,
        base_savepoint_id: p.0.base_savepoint_id,
        authority_fingerprint: p.0.authority_fingerprint.clone(),
        source_count: p.0.source_count,
        original_count: p.0.original_count,
        own_device: p.0.own_device.clone(),
        evaluation_time_epoch_ms: p.0.evaluation_time_epoch_ms,
        local_entry_count,
        ..Default::default()
    });
    let mut base_state = State(pb::LocalCheckpointShadowProgress {
        phase: SHADOW_EXECUTING_ORIGINAL_EFFECTS,
        ..state.0.clone()
    });
    let overrides = Some(inputs::OmittedPoolCounts {
        contributions: contributions_count,
        merged_original_pages: actual_merged_pages.len() as u64,
    });
    {
        let tx = oracle.write_ephemeral()?;
        tx.put_sealed(Table::Settings, PROGRESS, &base_state)?;
        save_with_overrides(&tx, &mut base_state, &expected, overrides)?;
        tx.commit()?;
    }
    let read_own = |tx: &ReadTx<'_>| {
        tx.get_sealed_bounded::<unpublished::activation::Progress>(
            Table::Settings,
            OWN_KEY,
            unpublished::activation::MAX_BYTES,
        )
        .map(|value| value.map(|progress| progress.0))
    };
    let target_own = read_own(&actual)?;
    let replay_options = if p.complete() {
        // A closed shard has no pending byte cursor. Verify its logical
        // result with independent transaction grouping.
        CheckpointShadowOptions {
            step_max_count: 4096,
            ..options
        }
    } else {
        options
    };
    loop {
        if expected.0 == p.0 && read_own(&oracle.read()?)? == target_own {
            break;
        }
        if expected.complete() {
            return Err(invalid("Execution cursor did not match a replay prefix"));
        }
        let tx = oracle.write_ephemeral()?;
        if !run(
            &actual,
            &tx,
            &shadow.execution.membership,
            &shadow.archived_compacted,
            replay_options,
            &mut expected,
        )?
        .advanced
        {
            return Err(invalid("Execution replay did not advance"));
        }
        save_with_overrides(&tx, &mut base_state, &expected, overrides)?;
        tx.commit()?;
    }
    if expected.encode_wire()? != p.encode_wire()?
        || base_state.encode_wire()? != state.encode_wire()?
    {
        return Err(invalid(
            "Execution cursor differs from exact original-prefix reconstruction",
        ));
    }
    let replay = oracle.read()?;
    #[cfg(all(unix, feature = "work-metrics"))]
    if tracing::enabled!(tracing::Level::DEBUG) {
        use std::os::unix::fs::MetadataExt;
        if let Ok(metadata) = oracle_file_probe.metadata() {
            tracing::debug!(
                event_code = "checkpoint_execution_verification",
                phase = "replay_complete",
                verifier_database_allocated_bytes = metadata.blocks() * 512,
                verifier_spill_logical_bytes = metadata.len(),
                verifier_resident_limit_bytes = options.database_cache_bytes / 2,
            );
        }
        for table in [
            Table::Entries,
            Table::VersionIndex,
            Table::UnitIndex,
            Table::Versions,
        ] {
            let stats = replay
                .native()
                .open_table(table.definition())
                .ok()
                .and_then(|rows| rows.stats().ok());
            if let Some(stats) = stats {
                tracing::debug!(
                    event_code = "checkpoint_execution_verifier_table",
                    table = table.name(),
                    stored_bytes = stats.stored_bytes(),
                    metadata_bytes = stats.metadata_bytes(),
                    fragmented_bytes = stats.fragmented_bytes(),
                );
            }
        }
    }
    drop(oracle_file_probe);
    compare(
        &replay,
        &actual,
        &primary,
        &actual_merged_pages,
        replay_admission_count,
    )
}

fn check_untouched_source_tables(primary: &ReadTx<'_>, actual: &ReadTx<'_>) -> Result<()> {
    use crate::core::storage::metadata_store::{SegmentMeta, decode_segment_key};
    for table in [
        Table::SegmentMeta,
        Table::SegmentHashes,
        Table::EntrySources,
        Table::Segments,
        Table::BootstrapSources,
        Table::AuthoritySegments,
        Table::AuthorityMap,
    ] {
        let source = primary
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        let target = actual
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        for entry in source.iter().map_err(db_error)? {
            let (key, value) = entry.map_err(db_error)?;
            if target
                .get(key.value())
                .map_err(db_error)?
                .is_some_and(|copied| copied.value() == value.value())
            {
                continue;
            }
            if table == Table::SegmentMeta {
                let previous = SegmentMeta::decode_wire(value.value())?;
                let (device, seq) = decode_segment_key(key.value())?;
                let reference = SegmentRef {
                    device,
                    seq,
                    hash: previous.hash,
                };
                if let Some(expected) = actual.segment_meta(&device, seq)?
                    && checkpoint_sources::fills_anchored_length(
                        primary, reference, &previous, &expected,
                    )?
                    && checkpoint_sources::read_if_retained(actual, reference)?.is_some()
                {
                    continue;
                }
            }
            return Err(invalid(
                "Checkpoint shadow differs from its exact fenced baseline",
            ));
        }
    }
    Ok(())
}

pub(in super::super) fn collect_merged_original_pages(
    tx: &ReadTx<'_>,
) -> Result<BTreeSet<[u8; 68]>> {
    let mut pages = BTreeSet::new();
    if tx.table_exists(Table::CheckpointMergedOriginals)? {
        tx.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, value| {
            for page_key in local_value_pages::deletion_page_keys(
                tx,
                Table::CheckpointMergedOriginals,
                key,
                value,
            )? {
                pages.insert(page_key);
            }
            Ok(())
        })?;
    }
    Ok(pages)
}

fn visit_referenced_pool_roots(
    tx: &ReadTx<'_>,
    replay: &ReadTx<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    let mut visited = BTreeSet::new();
    let mut visit_position = |key: &[u8]| {
        if !visited.insert(key.to_vec()) {
            return Ok(());
        }
        let value = replay
            .get_raw_bounded(
                Table::CheckpointMergedOriginals,
                key,
                local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
            )?
            .ok_or_else(|| invalid("Fenced referenced pool root is missing"))?;
        visit(key, &value)
    };
    tx.visit_raw(Table::UnpublishedVersions, &[], None, |position, _| {
        if position.len() == 12 {
            let (table, key) = crate::core::storage::unpublished::original_address(tx, position)?;
            if table == Table::CheckpointMergedOriginals {
                visit_position(&key)?;
            }
        }
        Ok(())
    })?;
    tx.visit_raw(Table::Versions, &[], None, |key, _| {
        if key.len() == 48
            && let Some(position) =
                crate::core::storage::entry_store::history_pool_position(tx, key)?
        {
            visit_position(&position)?;
        }
        Ok(())
    })?;
    for archived in [false, true] {
        crate::core::storage::entry_store::visit_versions(tx, archived, |_, version| {
            let hint = crate::core::storage::source_index::version_hint_key(
                &version.device,
                version.seq,
                version.ordinal,
                &version.record.file,
                &version.record.id,
            );
            if tx.get_raw_prefix(Table::AuthorIndex, &hint, 0)?.is_none()
                && crate::core::storage::source_index::version_witness(
                    tx,
                    &version.device,
                    version.seq,
                    version.ordinal,
                    &version.record.file,
                    &version.record.id,
                )?
                .is_some()
            {
                visit_position(&hint[..44])?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn copy_baseline_without_pools(
    primary: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    tables: &[crate::core::storage::kv::TableDef<'static>],
    skip_pages: &BTreeSet<[u8; 68]>,
) -> Result<()> {
    let native = tx.coordinated_transaction()?;
    for table in tables {
        if table.name() == originals::ORIGINALS.name() {
            continue;
        }
        let source = primary.native().open_table(*table).map_err(db_error)?;
        let mut target = native.open_table(*table).map_err(db_error)?;
        let is_pages = table.name() == Table::LocalValuePages.name();
        for entry in source.iter().map_err(db_error)? {
            let (key, value) = entry.map_err(db_error)?;
            if is_pages && key.value().len() == 68 && skip_pages.contains(key.value()) {
                continue;
            }
            target
                .insert(key.value(), value.value())
                .map_err(db_error)?;
        }
    }
    Ok(())
}

fn copy_verified_source_state(
    primary: &ReadTx<'_>,
    actual: &ReadTx<'_>,
    tx: &WriteTx<'_>,
) -> Result<()> {
    let native = tx.coordinated_transaction()?;
    for table in IMMUTABLE_SOURCE_TABLES {
        let source = actual
            .native()
            .open_table(table.definition())
            .map_err(db_error)?;
        let mut target = native.open_table(table.definition()).map_err(db_error)?;
        for entry in source.iter().map_err(db_error)? {
            let (key, value) = entry.map_err(db_error)?;
            target
                .insert(key.value(), value.value())
                .map_err(db_error)?;
        }
    }
    let primary_settings = primary
        .native()
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    let actual_settings = actual
        .native()
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    let mut target_settings = native
        .open_table(Table::Settings.definition())
        .map_err(db_error)?;
    for prefix in IMMUTABLE_SOURCE_SETTINGS_PREFIXES {
        let end = crate::core::helpers::prefix_end(prefix);
        if prefix == checkpoint_sources::PREFIX {
            for entry in primary_settings
                .range(prefix..end.as_slice())
                .map_err(db_error)?
            {
                let (key, _) = entry.map_err(db_error)?;
                if actual_settings
                    .get(key.value())
                    .map_err(db_error)?
                    .is_none()
                {
                    let position = &key.value()[checkpoint_sources::PREFIX.len()..];
                    let (device, seq) =
                        crate::core::storage::metadata_store::decode_segment_key(position)?;
                    let hash = primary
                        .segment_hash(&device, seq)?
                        .ok_or_else(|| invalid("Frozen staged descriptor has no source hash"))?;
                    let reference = SegmentRef { device, seq, hash };
                    let (_, moved) =
                        crate::core::storage::checkpoint_contributions::descriptor_admission(
                            actual, position,
                        )?
                        .ok_or_else(|| {
                            invalid("Frozen staged descriptor disappeared from its pool")
                        })?;
                    if checkpoint_sources::input(primary, reference)? != moved {
                        return Err(invalid("Frozen staged descriptor changed during transfer"));
                    }
                    target_settings.remove(key.value()).map_err(db_error)?;
                }
            }
        }
        for entry in actual_settings
            .range(prefix..end.as_slice())
            .map_err(db_error)?
        {
            let (key, value) = entry.map_err(db_error)?;
            if prefix != checkpoint_sources::PREFIX
                && prefix != b"proof-source-tip/v1/"
                && let Some(old) = primary_settings.get(key.value()).map_err(db_error)?
                && old.value() != value.value()
            {
                return Err(invalid(
                    "Checkpoint shadow modified an immutable baseline clock setting",
                ));
            }
            target_settings
                .insert(key.value(), value.value())
                .map_err(db_error)?;
        }
    }
    for key in [
        IDENTITY,
        originals::PROGRESS,
        schedule::PROGRESS_KEY,
        checkpoint_pack::KEY,
    ] {
        let value = actual_settings
            .get(key)
            .map_err(db_error)?
            .ok_or_else(|| invalid("Verified prepared progress row is missing"))?;
        target_settings
            .insert(key, value.value())
            .map_err(db_error)?;
    }
    drop(target_settings);
    actual.visit_raw(Table::SegmentMeta, &[], None, |key, bytes| {
        let meta = crate::core::storage::metadata_store::SegmentMeta::decode_wire(bytes)?;
        let (device, seq) = crate::core::storage::metadata_store::decode_segment_key(key)?;
        let reference = SegmentRef {
            device,
            seq,
            hash: meta.hash,
        };
        if let Some((descriptor, _)) = checkpoint_sources::read_if_retained(actual, reference)? {
            crate::core::storage::entry_sources::retain(tx, reference, descriptor.key_epoch())?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Compare every native row against the reconstructed execution state.
/// Exact original/local ciphertext from `primary` survives; freshly sealed
/// derived rows compare by their authenticated canonical bytes.
fn compare(
    expected: &ReadTx<'_>,
    actual: &ReadTx<'_>,
    primary: &ReadTx<'_>,
    actual_merged_pages: &BTreeSet<[u8; 68]>,
    replay_admission_count: u64,
) -> Result<()> {
    let names = |tx: &ReadTx<'_>| -> Result<Vec<String>> {
        let mut names = tx.native().table_names()?;
        // Which published pages a live segment still carries is the
        // primary's own local note; staged roots never replace it.
        names.retain(|name| name != Table::CarriedPages.name());
        names.sort();
        Ok(names)
    };
    let registry = names(expected)?;
    if names(actual)? != registry {
        return Err(invalid("Execution native root registry differs"));
    }
    for name in registry {
        if DIRECT_VERIFIED_TABLES.contains(&name.as_str()) {
            let definition = crate::core::storage::kv::TableDef::new(&name);
            let left = expected.native().open_table(definition).map_err(db_error)?;
            if name == originals::ORIGINALS.name() {
                compare_replay_admissions(expected, actual, primary, replay_admission_count)?;
                let scope = Table::CheckpointMergedOriginals;
                expected.visit_raw(scope, &[], None, |key, value| {
                    let other = actual
                        .get_raw_bounded(scope, key, originals::ORIGINAL_MAX_BYTES + 128)?
                        .ok_or_else(|| invalid("Fenced unpublished pool root is missing"))?;
                    compare_row(expected, actual, scope.name(), None, key, value, &other)
                })?;
            } else if left.len().map_err(db_error)? != 0 {
                return Err(invalid("Oracle unexpectedly populated a skipped pool"));
            }
            continue;
        }
        if name == Table::VersionIndex.name() {
            compare_version_locations(expected, actual)?;
            continue;
        }
        let definition = crate::core::storage::kv::TableDef::new(&name);
        let left = expected.native().open_table(definition).map_err(db_error)?;
        let right = actual.native().open_table(definition).map_err(db_error)?;
        let base = match primary.native().open_table(definition) {
            Ok(table) => Some(table),
            Err(crate::core::storage::kv::KvTableError::TableDoesNotExist(_)) => None,
            Err(error) => return Err(db_error(error)),
        };
        if name == Table::LocalValuePages.name() {
            compare_local_value_pages(
                expected,
                actual,
                &left,
                &right,
                base.as_ref(),
                actual_merged_pages,
            )?;
            continue;
        }
        if left.len().map_err(db_error)? != right.len().map_err(db_error)? {
            return Err(invalid("Execution native row cardinality differs"));
        }
        let mut right_rows = right.iter().map_err(db_error)?;
        for item in left.iter().map_err(db_error)? {
            let (key, value) = item.map_err(db_error)?;
            let (actual_key, actual_value) = right_rows
                .next()
                .ok_or_else(|| invalid("Execution native suffix is missing"))?
                .map_err(db_error)?;
            if key.value() != actual_key.value() {
                return Err(invalid("Execution native key set differs"));
            }
            compare_row(
                expected,
                actual,
                &name,
                base.as_ref(),
                key.value(),
                value.value(),
                actual_value.value(),
            )?;
        }
    }
    Ok(())
}

fn compare_replay_admissions(
    expected: &ReadTx<'_>,
    actual: &ReadTx<'_>,
    primary: &ReadTx<'_>,
    count: u64,
) -> Result<()> {
    use crate::core::storage::checkpoint_contributions as pool;

    let scope = Table::CheckpointContributions;
    if expected.row_count(scope)? != count {
        return Err(invalid("Oracle event admission owner count changed"));
    }
    expected.visit_raw(scope, &[], None, |key, sealed| {
        let witness = pool::open(expected, key, sealed)?;
        for tx in [primary, actual] {
            let value = tx
                .get_raw_bounded(scope, key, pool::MAX_BYTES)?
                .ok_or_else(|| invalid("Oracle event admission owner is missing"))?;
            if pool::open(tx, key, &value)? != witness {
                return Err(invalid("Oracle event admission owner differs"));
            }
        }
        Ok(())
    })
}

/// Compare the exact logical projection reconstructed from verified input.
/// Local stamps belong to retirement cursors and can differ across independent builds.
fn compare_version_locations(expected: &ReadTx<'_>, actual: &ReadTx<'_>) -> Result<()> {
    use crate::core::storage::{entry_store, version_location_group};
    const PAGE_ROWS: usize = 512;
    let mut after: Option<[u8; 32]> = None;
    let mut compared = 0u64;
    loop {
        let cursor = after.as_ref().map(|key| key.as_slice());
        let left = entry_store::location_page(expected, cursor, PAGE_ROWS)?;
        let right = entry_store::location_page(actual, cursor, PAGE_ROWS)?;
        if left.len() != right.len()
            || left.iter().zip(&right).any(
                |((left_key, left_row, _), (right_key, right_row, _))| {
                    left_key != right_key || left_row != right_row
                },
            )
        {
            return Err(invalid(
                "Execution version location differs from semantic reconstruction",
            ));
        }
        compared += left.len() as u64;
        if left.len() < PAGE_ROWS {
            break;
        }
        after = left.last().map(|(key, _, _)| *key);
    }
    if compared != version_location_group::count(expected)?
        || compared != version_location_group::count(actual)?
    {
        return Err(invalid("Execution version location cardinality differs"));
    }
    Ok(())
}

fn compare_local_value_pages(
    expected: &ReadTx<'_>,
    actual: &ReadTx<'_>,
    left: &crate::core::storage::kv::KvReadTable<'_>,
    right: &crate::core::storage::kv::KvReadTable<'_>,
    base: Option<&crate::core::storage::kv::KvReadTable<'_>>,
    actual_merged_pages: &BTreeSet<[u8; 68]>,
) -> Result<()> {
    let expected_total = left
        .len()
        .map_err(db_error)?
        .checked_add(actual_merged_pages.len() as u64)
        .ok_or_else(|| invalid("Local value page count overflow"))?;
    if right.len().map_err(db_error)? != expected_total {
        return Err(invalid("Execution local value page cardinality differs"));
    }
    let mut left_rows = left.iter().map_err(db_error)?;
    let mut seen_merged = 0usize;
    for item in right.iter().map_err(db_error)? {
        let (actual_key, actual_value) = item.map_err(db_error)?;
        if actual_key.value().len() == 68 && actual_merged_pages.contains(actual_key.value()) {
            seen_merged += 1;
            continue;
        }
        let (key, value) = left_rows
            .next()
            .ok_or_else(|| invalid("Unexpected extra local value page in shadow"))?
            .map_err(db_error)?;
        if key.value() != actual_key.value() {
            return Err(invalid("Execution local value page key set differs"));
        }
        compare_row(
            expected,
            actual,
            Table::LocalValuePages.name(),
            base,
            key.value(),
            value.value(),
            actual_value.value(),
        )?;
    }
    if seen_merged != actual_merged_pages.len() || left_rows.next().is_some() {
        return Err(invalid("Merged original page coverage differs"));
    }
    Ok(())
}

fn compare_row(
    expected: &ReadTx<'_>,
    actual: &ReadTx<'_>,
    name: &str,
    base: Option<&crate::core::storage::kv::KvReadTable<'_>>,
    key: &[u8],
    expected_value: &[u8],
    actual_value: &[u8],
) -> Result<()> {
    if expected_value == actual_value {
        return Ok(());
    }
    if base
        .map(|base| base.get(key).map_err(db_error))
        .transpose()?
        .flatten()
        .is_some_and(|old| old.value() == expected_value)
    {
        return Err(invalid(
            "Execution changed an untouched original/local native row",
        ));
    }
    if name == Table::UnitIndex.name() {
        if !crate::core::storage::unit_index::equivalent(
            expected,
            actual,
            key,
            expected_value,
            actual_value,
        )? {
            return Err(invalid(
                "Execution unit differs from original semantic reconstruction",
            ));
        }
        return Ok(());
    }
    let logical = Table::ALL
        .into_iter()
        .chain([Table::CheckpointMergedOriginals])
        .find(|t| t.name() == name);
    let (a, b) = if let Some(table) = logical {
        (
            local_value_pages::read(expected, table, key, expected_value)?,
            local_value_pages::read(actual, table, key, actual_value)?,
        )
    } else {
        (
            expected.crypto().open(name, key, expected_value)?,
            actual.crypto().open(name, key, actual_value)?,
        )
    };
    if a != b {
        return Err(invalid(
            "Execution row differs from original semantic reconstruction",
        ));
    }
    Ok(())
}
