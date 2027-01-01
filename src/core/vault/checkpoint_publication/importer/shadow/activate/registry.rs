//! Fixed native roots; sealed values retain their original active table domain.
use crate::core::storage::kv::TableDef as TableDefinition;
use crate::core::storage::table_generation::{Replacement, TableSet};
pub(super) const ROOTS: [Replacement; 65] = [
    Replacement {
        active: TableDefinition::new("identity"),
        staged: TableDefinition::new("checkpoint_stage_identity"),
        retired: TableDefinition::new("checkpoint_retired_identity"),
    },
    Replacement {
        active: TableDefinition::new("epoch_keys"),
        staged: TableDefinition::new("checkpoint_stage_epoch_keys"),
        retired: TableDefinition::new("checkpoint_retired_epoch_keys"),
    },
    Replacement {
        active: TableDefinition::new("entries"),
        staged: TableDefinition::new("checkpoint_stage_entries"),
        retired: TableDefinition::new("checkpoint_retired_entries"),
    },
    Replacement {
        active: TableDefinition::new("local_value_pages"),
        staged: TableDefinition::new("checkpoint_stage_local_value_pages"),
        retired: TableDefinition::new("checkpoint_retired_local_value_pages"),
    },
    Replacement {
        active: TableDefinition::new("unit_index"),
        staged: TableDefinition::new("checkpoint_stage_unit_index"),
        retired: TableDefinition::new("checkpoint_retired_unit_index"),
    },
    Replacement {
        active: TableDefinition::new("pending"),
        staged: TableDefinition::new("checkpoint_stage_pending"),
        retired: TableDefinition::new("checkpoint_retired_pending"),
    },
    Replacement {
        active: TableDefinition::new("packs"),
        staged: TableDefinition::new("checkpoint_stage_packs"),
        retired: TableDefinition::new("checkpoint_retired_packs"),
    },
    Replacement {
        active: TableDefinition::new("pack_ids"),
        staged: TableDefinition::new("checkpoint_stage_pack_ids"),
        retired: TableDefinition::new("checkpoint_retired_pack_ids"),
    },
    Replacement {
        active: TableDefinition::new("pack_encryptions"),
        staged: TableDefinition::new("checkpoint_stage_pack_encryptions"),
        retired: TableDefinition::new("checkpoint_retired_pack_encryptions"),
    },
    Replacement {
        active: TableDefinition::new("pack_slots"),
        staged: TableDefinition::new("checkpoint_stage_pack_slots"),
        retired: TableDefinition::new("checkpoint_retired_pack_slots"),
    },
    Replacement {
        active: TableDefinition::new("namespace"),
        staged: TableDefinition::new("checkpoint_stage_namespace"),
        retired: TableDefinition::new("checkpoint_retired_namespace"),
    },
    Replacement {
        active: TableDefinition::new("directories"),
        staged: TableDefinition::new("checkpoint_stage_directories"),
        retired: TableDefinition::new("checkpoint_retired_directories"),
    },
    Replacement {
        active: TableDefinition::new("versions"),
        staged: TableDefinition::new("checkpoint_stage_versions"),
        retired: TableDefinition::new("checkpoint_retired_versions"),
    },
    Replacement {
        active: TableDefinition::new("trash"),
        staged: TableDefinition::new("checkpoint_stage_trash"),
        retired: TableDefinition::new("checkpoint_retired_trash"),
    },
    Replacement {
        active: TableDefinition::new("segments"),
        staged: TableDefinition::new("checkpoint_stage_segments"),
        retired: TableDefinition::new("checkpoint_retired_segments"),
    },
    Replacement {
        active: TableDefinition::new("segment_meta"),
        staged: TableDefinition::new("checkpoint_stage_segment_meta"),
        retired: TableDefinition::new("checkpoint_retired_segment_meta"),
    },
    Replacement {
        active: TableDefinition::new("segment_hashes"),
        staged: TableDefinition::new("checkpoint_stage_segment_hashes"),
        retired: TableDefinition::new("checkpoint_retired_segment_hashes"),
    },
    Replacement {
        active: TableDefinition::new("entry_sources"),
        staged: TableDefinition::new("checkpoint_stage_entry_sources"),
        retired: TableDefinition::new("checkpoint_retired_entry_sources"),
    },
    Replacement {
        active: TableDefinition::new("seen_frontier"),
        staged: TableDefinition::new("checkpoint_stage_seen_frontier"),
        retired: TableDefinition::new("checkpoint_retired_seen_frontier"),
    },
    Replacement {
        active: TableDefinition::new("members"),
        staged: TableDefinition::new("checkpoint_stage_members"),
        retired: TableDefinition::new("checkpoint_retired_members"),
    },
    Replacement {
        active: TableDefinition::new("unpublished"),
        staged: TableDefinition::new("checkpoint_stage_unpublished"),
        retired: TableDefinition::new("checkpoint_retired_unpublished"),
    },
    Replacement {
        active: TableDefinition::new("unpublished_versions"),
        staged: TableDefinition::new("checkpoint_stage_unpublished_versions"),
        retired: TableDefinition::new("checkpoint_retired_unpublished_versions"),
    },
    Replacement {
        active: TableDefinition::new("unpublished_protection"),
        staged: TableDefinition::new("checkpoint_stage_unpublished_protection"),
        retired: TableDefinition::new("checkpoint_retired_unpublished_protection"),
    },
    Replacement {
        active: TableDefinition::new("store_marks"),
        staged: TableDefinition::new("checkpoint_stage_store_marks"),
        retired: TableDefinition::new("checkpoint_retired_store_marks"),
    },
    Replacement {
        active: TableDefinition::new("settings"),
        staged: TableDefinition::new("checkpoint_stage_settings"),
        retired: TableDefinition::new("checkpoint_retired_settings"),
    },
    Replacement {
        active: TableDefinition::new("pack_locators"),
        staged: TableDefinition::new("checkpoint_stage_pack_locators"),
        retired: TableDefinition::new("checkpoint_retired_pack_locators"),
    },
    Replacement {
        active: TableDefinition::new("store_packs"),
        staged: TableDefinition::new("checkpoint_stage_store_packs"),
        retired: TableDefinition::new("checkpoint_retired_store_packs"),
    },
    Replacement {
        active: TableDefinition::new("sync_positions"),
        staged: TableDefinition::new("checkpoint_stage_sync_positions"),
        retired: TableDefinition::new("checkpoint_retired_sync_positions"),
    },
    Replacement {
        active: TableDefinition::new("content_marks"),
        staged: TableDefinition::new("checkpoint_stage_content_marks"),
        retired: TableDefinition::new("checkpoint_retired_content_marks"),
    },
    Replacement {
        active: TableDefinition::new("segment_versions"),
        staged: TableDefinition::new("checkpoint_stage_segment_versions"),
        retired: TableDefinition::new("checkpoint_retired_segment_versions"),
    },
    Replacement {
        active: TableDefinition::new("content_stores"),
        staged: TableDefinition::new("checkpoint_stage_content_stores"),
        retired: TableDefinition::new("checkpoint_retired_content_stores"),
    },
    Replacement {
        active: TableDefinition::new("retirements"),
        staged: TableDefinition::new("checkpoint_stage_retirements"),
        retired: TableDefinition::new("checkpoint_retired_retirements"),
    },
    Replacement {
        active: TableDefinition::new("retirement_due"),
        staged: TableDefinition::new("checkpoint_stage_retirement_due"),
        retired: TableDefinition::new("checkpoint_retired_retirement_due"),
    },
    Replacement {
        active: TableDefinition::new("retirement_targets"),
        staged: TableDefinition::new("checkpoint_stage_retirement_targets"),
        retired: TableDefinition::new("checkpoint_retired_retirement_targets"),
    },
    Replacement {
        active: TableDefinition::new("retirement_work"),
        staged: TableDefinition::new("checkpoint_stage_retirement_work"),
        retired: TableDefinition::new("checkpoint_retired_retirement_work"),
    },
    Replacement {
        active: TableDefinition::new("retirement_evaluation"),
        staged: TableDefinition::new("checkpoint_stage_retirement_evaluation"),
        retired: TableDefinition::new("checkpoint_retired_retirement_evaluation"),
    },
    Replacement {
        active: TableDefinition::new("retirement_cancellations"),
        staged: TableDefinition::new("checkpoint_stage_retirement_cancellations"),
        retired: TableDefinition::new("checkpoint_retired_retirement_cancellations"),
    },
    Replacement {
        active: TableDefinition::new("retired_versions"),
        staged: TableDefinition::new("checkpoint_stage_retired_versions"),
        retired: TableDefinition::new("checkpoint_retired_retired_versions"),
    },
    Replacement {
        active: TableDefinition::new("retention_policies"),
        staged: TableDefinition::new("checkpoint_stage_retention_policies"),
        retired: TableDefinition::new("checkpoint_retired_retention_policies"),
    },
    Replacement {
        active: TableDefinition::new("retention_policy_order"),
        staged: TableDefinition::new("checkpoint_stage_retention_policy_order"),
        retired: TableDefinition::new("checkpoint_retired_retention_policy_order"),
    },
    Replacement {
        active: TableDefinition::new("store_gc"),
        staged: TableDefinition::new("checkpoint_stage_store_gc"),
        retired: TableDefinition::new("checkpoint_retired_store_gc"),
    },
    Replacement {
        active: TableDefinition::new("index_events"),
        staged: TableDefinition::new("checkpoint_stage_index_events"),
        retired: TableDefinition::new("checkpoint_retired_index_events"),
    },
    Replacement {
        active: TableDefinition::new("authority_inputs"),
        staged: TableDefinition::new("checkpoint_stage_authority_inputs"),
        retired: TableDefinition::new("checkpoint_retired_authority_inputs"),
    },
    Replacement {
        active: TableDefinition::new("author_index"),
        staged: TableDefinition::new("checkpoint_stage_author_index"),
        retired: TableDefinition::new("checkpoint_retired_author_index"),
    },
    Replacement {
        active: TableDefinition::new("retirement_rejected"),
        staged: TableDefinition::new("checkpoint_stage_retirement_rejected"),
        retired: TableDefinition::new("checkpoint_retired_retirement_rejected"),
    },
    Replacement {
        active: TableDefinition::new("version_locations"),
        staged: TableDefinition::new("checkpoint_stage_version_locations"),
        retired: TableDefinition::new("checkpoint_retired_version_locations"),
    },
    Replacement {
        active: TableDefinition::new("version_children"),
        staged: TableDefinition::new("checkpoint_stage_version_children"),
        retired: TableDefinition::new("checkpoint_retired_version_children"),
    },
    Replacement {
        active: TableDefinition::new("unit_refs"),
        staged: TableDefinition::new("checkpoint_stage_unit_refs"),
        retired: TableDefinition::new("checkpoint_retired_unit_refs"),
    },
    Replacement {
        active: TableDefinition::new("local_unit_refs"),
        staged: TableDefinition::new("checkpoint_stage_local_unit_refs"),
        retired: TableDefinition::new("checkpoint_retired_local_unit_refs"),
    },
    Replacement {
        active: TableDefinition::new("directory_paths"),
        staged: TableDefinition::new("checkpoint_stage_directory_paths"),
        retired: TableDefinition::new("checkpoint_retired_directory_paths"),
    },
    Replacement {
        active: TableDefinition::new("bootstrap_sources"),
        staged: TableDefinition::new("checkpoint_stage_bootstrap_sources"),
        retired: TableDefinition::new("checkpoint_retired_bootstrap_sources"),
    },
    Replacement {
        active: TableDefinition::new("authority_segments"),
        staged: TableDefinition::new("checkpoint_stage_authority_segments"),
        retired: TableDefinition::new("checkpoint_retired_authority_segments"),
    },
    Replacement {
        active: TableDefinition::new("authority_map"),
        staged: TableDefinition::new("checkpoint_stage_authority_map"),
        retired: TableDefinition::new("checkpoint_retired_authority_map"),
    },
    Replacement {
        active: TableDefinition::new("recovery_claims"),
        staged: TableDefinition::new("checkpoint_stage_recovery_claims"),
        retired: TableDefinition::new("checkpoint_retired_recovery_claims"),
    },
    Replacement {
        active: TableDefinition::new("unlock_sources"),
        staged: TableDefinition::new("checkpoint_stage_unlock_sources"),
        retired: TableDefinition::new("checkpoint_retired_unlock_sources"),
    },
    Replacement {
        active: TableDefinition::new("store_credentials"),
        staged: TableDefinition::new("checkpoint_stage_store_credentials"),
        retired: TableDefinition::new("checkpoint_retired_store_credentials"),
    },
    Replacement {
        active: TableDefinition::new("local_entries"),
        staged: TableDefinition::new("checkpoint_stage_local_entries"),
        retired: TableDefinition::new("checkpoint_retired_local_entries"),
    },
    Replacement {
        active: TableDefinition::new("local_paths"),
        staged: TableDefinition::new("checkpoint_stage_local_paths"),
        retired: TableDefinition::new("checkpoint_retired_local_paths"),
    },
    Replacement {
        active: TableDefinition::new("local_children"),
        staged: TableDefinition::new("checkpoint_stage_local_children"),
        retired: TableDefinition::new("checkpoint_retired_local_children"),
    },
    Replacement {
        active: TableDefinition::new("protect_count"),
        staged: TableDefinition::new("checkpoint_stage_protect_count"),
        retired: TableDefinition::new("checkpoint_retired_protect_count"),
    },
    Replacement {
        active: TableDefinition::new("retired_units"),
        staged: TableDefinition::new("checkpoint_stage_retired_units"),
        retired: TableDefinition::new("checkpoint_retired_retired_units"),
    },
    Replacement {
        active: TableDefinition::new("cache_discard"),
        staged: TableDefinition::new("checkpoint_stage_cache_discard"),
        retired: TableDefinition::new("checkpoint_retired_cache_discard"),
    },
    Replacement {
        active: TableDefinition::new("reference_repair_counts"),
        staged: TableDefinition::new("checkpoint_stage_reference_repair_counts"),
        retired: TableDefinition::new("checkpoint_retired_reference_repair_counts"),
    },
    Replacement {
        active: TableDefinition::new("reference_repair_protection"),
        staged: TableDefinition::new("checkpoint_stage_reference_repair_protection"),
        retired: TableDefinition::new("checkpoint_retired_reference_repair_protection"),
    },
    Replacement {
        active: crate::core::storage::metadata_store::ORIGINAL_POOL,
        staged: TableDefinition::new("checkpoint_stage_checkpoint_original_pool"),
        retired: TableDefinition::new("checkpoint_retired_checkpoint_original_pool"),
    },
];
pub(super) const TABLES: TableSet<'static> = TableSet {
    journal_key: b"checkpoint-activation-tables/v1",
    replacements: &ROOTS,
};
