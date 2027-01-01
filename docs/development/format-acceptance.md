# Format 1 acceptance checklist

The shared Format-1 release promise is defined in [FORMAT.md §10](../FORMAT.md#10-format-1-promise-and-evolution-ladder) (with hard limits in [format-limits.md](format-limits.md): 98,304 lifetime authors, 16,384 list bound, 4 production schemas — `cipherfs.proto`, `local_metadata.proto`, `audit.proto`, `pairing.proto`; local vault state is specified in [LOCAL-FORMAT.md](../LOCAL-FORMAT.md)). *(Historical table references to `FORMAT.md §11` and five schemas belonged to the superseded November 2026 unpublished draft baseline.)* The frozen inputs are immutable; a test first checks their `hashes.json` digest and every file hash, then reads a copy.

| Promised input or retained state | Format section | Acceptance test |
| --- | --- | --- |
| Store descriptor and vault and store identity markers | 4, 4.1, 10 | `frozen_core_v1_store_only_join_and_reopen`; `test_verify_store_requires_exact_checkpoint_reachability` |
| Signed index containers and open tails | 6.1–6.2, 10 | `frozen_core_v1_store_only_join_and_reopen`; `test_containers_and_tails_export_the_same_files`; `test_zero_extended_tail_exports_complete_entries` |
| Packed content objects and locators | 5.4, 7.2, 10 | `frozen_core_v1_store_only_join_and_reopen`; `test_independent_store_export` |
| Recovery objects and cold join | 6.3, 8, 10 | `frozen_core_v1_store_only_join_and_reopen`; `test_independent_store_export` |
| Checkpoint manifests and referenced data | 6.4, 10 | `test_verify_store_requires_exact_checkpoint_reachability`; `frozen_checkpoint_bootstraps_without_covered_index_containers` |
| Non-default store path widths | 4.1, 10 | `frozen_wide_store_is_read_by_the_native_reader`; `test_permanent_wide_store_exports_with_both_readers` |
| Vault directory, local-only bytes, unpublished visibility, Partial role, unavailable volume configuration and paged storage | LOCAL-FORMAT §1, §5; §10 | `frozen_vault_reopens_offline_and_retains_local_state`; `frozen_vault_uses_redb_file_format_three` |
| Device-only recovery auto-accept choice | LOCAL-FORMAT §3.2, §5; §10 | `tools/test_frozen_core_v1.py::test_frozen_device_only_recovery_choice_survives_reopen` |
| Pending original bodies and unpublished source rows | LOCAL-FORMAT §5; §10 | `frozen_pending_originals_reopen_without_publication`; `tools/test_frozen_core_v1.py::test_frozen_pending_originals_open_without_publication` (separate digest-guarded `vector-vault-pending` input) |
| Retained noncurrent versions and bootstrap carriers | LOCAL-FORMAT §5; §10 | `frozen_version_sources_and_bootstrap_reopen`; `tools/test_frozen_core_v1.py::test_frozen_version_sources_and_bootstrap_open` (separate digest-guarded `vector-vault-version-sources` input) |
| Device-only recovery claim decision | LOCAL-FORMAT §5; §10 | `frozen_recovery_decision_reopens`; `tools/test_frozen_core_v1.py::test_frozen_recovery_decision_opens` (separate digest-guarded `vector-vault-recovery-claim` input) |
| Retained checkpoint contributions | LOCAL-FORMAT §5; §10 | `frozen_checkpoint_contributions_reopen`; `tools/test_frozen_core_v1.py::test_frozen_checkpoint_contributions_open` (separate digest-guarded `vector-vault-checkpoint-contributions` input) |
| Store credential references and removal | LOCAL-FORMAT §5 | `core::storage::local_policy::tests::credential_references_persist_separately_and_are_removed_atomically_with_stores` (sealed references; no runtime secret is stored) |
| Format 1 schema and record registry | 2, 7, 10 | `core_record_registry_matches_specification_proto_and_reader`; `committed_manifest_matches_the_production_key_chain` |
| Four production source schema allocations (`cipherfs`, `local_metadata`, `audit`, `pairing`) and handwritten transport/publication mirrors | 2, 7, 10 | `python3 scripts/instance/cipherfs/check_proto_allocations.py` from the repository root; `python3 scripts/instance/cipherfs/proto.py --check` also runs this descriptor gate after source reproducibility checks |
| Shared singular/oneof/scalar-width profile, including nested parent digests and signed payloads | 2.1 | `generated_typed_message_profiles_match_the_shared_corpus`; `tools/test_recover.py::ProtobufParserTests`; `tools/test_store_recover.py::CoreSegmentTests.test_signed_payload_rejects_duplicate_unused_known_fields`; shared `tests/core/format-vectors/protobuf-profile.json` |
| Authenticated malformed versions preserve the supported namespace and partial status | 2.1, 8 | `frozen_malformed_version_store_keeps_other_author_namespace_in_native_recovery`; `tools/test_store_recover.py::CoreSegmentTests.test_signed_malformed_version_store_keeps_partial_status_and_namespace` |
| Authenticated future payloads, durable author barriers and safe tail repair | 6.1–6.2, 6.5, 10 | `authenticated_future_payload_algorithm_is_not_torn_tail`; `unsupported_outer_signing_scheme_is_never_repairable_tail_residue`; `authenticated_future_payload_at_tail_is_preserved_by_append_repair`; `frozen_future_store_barrier_keeps_supported_prefix_and_other_author`; `core::vault::sync::format_tests::authenticated_format_rejection_persists_only_marker_and_survives_reopen` |
| Standalone recovery reader and released schema file sets | 4, 4.1 | `tools/test_recover.py::ProtobufParserTests.test_copied_reader_contains_its_own_protobuf_profiles`; `standalone_schemas_match_production_sources_without_inline_appendices`; `tests/sync/store_description.rs` |
| Pending volume-forget local journal, frozen phases and scalar bounds | LOCAL-FORMAT §5 | `volume_forget_journal_has_frozen_inputs_for_both_phases`; `volume_forget_journal_decodes_frozen_phases_and_rejects_overflow`; `malformed_or_mismatched_volume_forget_intents_fail_explicitly`; committed `tests/sync/fixtures/volume-forget-*-pending.hex` |
| Decoded Argon2 salt validity | LOCAL-FORMAT §2.3 | `argon2_salt_length_is_checked_by_the_vault_format`; `tools/test_recover.py::ProtobufParserTests.test_argon2_salt_length_has_explicit_bounds` |
| Claim activation and historical objection eligibility | 7.3, 10 | `tests/sync/store_authority_fixture.rs`; `tools/test_store_authority.py::StoreAuthorityTests`, `IneligibleObjectionTests` and `ClaimElectorateTests` |
| Complete atomic batches, malformed suffixes and declared-count bounds | 6.1, 7 | `signed_store_batch_directory_move_is_atomic_for_independent_readers`; `tools/test_store_recover.py::SignedAtomicStoreTests`, `AtomicBatchTests` and `MalformedBatchStoreTests` |
| Strict Ed25519 keys and signatures, admission and stored carriers | 3.1, 6.1 | `core::crypto::device_key::tests`; `tools/test_recover.py::StrictEd25519Tests`; shared `tests/core/ed25519-strict-vectors.json` |
| Anchor candidate identity and independent vote signature | 7.6 | `shared_anchor_vector_matches_native_codec_and_signature`; `tools/test_recover.py::AnchorWireTests`; shared `tests/core/anchor-vectors.json` |
| Drained-volume forgetting and interrupted topology publication | 4.1, LOCAL-FORMAT §1 | `tests/sync/volume_maintenance_test.rs`: `drained_volume_can_be_forgotten_without_reusing_its_identity`, `forgetting_resumes_across_descriptor_and_config_interruptions`, `repeated_disk_replacement_does_not_consume_a_lifetime_member_limit` |
| Short-tail reuse, handle overwrite and default manifest compaction | 5.4, 7.1 | `tests/core/handle_buffering.rs::f7_regression_*`; `reopening_a_short_tail_for_one_byte_appends_keeps_manifest_compact`; `staged_compaction_failure_keeps_committed_body_and_releases_pins`; `fragmented_default_growth_round_trips_through_store` and `tools/test_store_recover.py::CompactedStoreTests` |
| Partial recovery after removed or hash-invalid packs, including intact PATH and OBJECT files | 8, 10 | `tools/test_recover_stream.py::test_both_commands_salvage_the_same_incomplete_store`; `tools/test_volume_recover_stream.py::test_each_volume_exports_exactly_complete_files_and_names_every_other_path` |
| Descriptor bounds, duplicate members, strict version and wire-format types | 4.1, LOCAL-FORMAT §1 | `tools/test_recover.py::test_store_descriptor_bound_and_version_type`; `tools/test_recover.py::test_local_storage_descriptor_bounds_and_member_rules`; `tools/test_recover.py::test_stream_reader_checks_volume_descriptor_members_and_bound` |
| Exact logical paths and host filename aliases, including directory parents | 7.1, 8 | `tools/test_recover.py::test_directory_aliases_are_partial_in_both_readers`; `tools/test_recover.py::test_directory_alias_branch_is_deterministic_on_case_sensitive_hosts`; `tools/test_recover.py::test_case_alias_on_host_never_replaces_first_export`; `tools/test_recover.py::test_normalization_alias_on_host_never_replaces_first_export` |
| Report names and OBJECT mapping directory aliases | 8 | `tools/test_recover.py::test_stream_report_falls_back_after_user_file_and_late_collision`; `tools/test_recover.py::test_object_mapping_directory_avoids_host_aliases_in_both_readers`; `tools/test_volume_recover_stream.py::test_missing_report_directory_collision_uses_next_name` |
| Authenticated conflicts at one author/sequence | 6.1–6.2, 8 | `tools/test_recover.py::test_two_authenticated_container_segments_at_one_position_report_conflict`; `sync::engine::index_read::tests::two_authenticated_containers_at_one_position_are_a_conflict` |
| Pruning ownership and damaged identity rejection | 6.4, 10 | `sync::stores::tests::configured_prune_rejects_foreign_or_damaged_identity_without_writes`; `tests/sync/index_container.rs::prune_keeps_containers_whose_cover_does_not_verify` |
| Deferred write/import and bootstrap rejection | 7, 10 | `core::vault::pending::contract_tests`; `tools/test_recover.py::test_genuinely_signed_deferred_record_is_rejected`; `tools/test_recover.py::test_store_checkpoint_bootstrap_is_closed_canonical_and_bounded` |
| Changed cryptographic preimages and authenticated carrier bytes | 3, 5–7 | `tools/test_recover.py::test_checkpoint_maintenance_receipt_binds_name_generation_owner_and_counters`; `tools/test_recover.py::test_recovery_authenticates_original_body`; `sync::pairing::codec::tests::authenticated_body_still_requires_exact_nonces_domain_and_algorithm` |

The frozen local-vault inventory is checked table by table by `test_frozen_local_original_table_inventory_after_reopen` after a copy is reopened. Counts below describe the committed input, not a claim that empty states have preservation coverage. Behavioral assertions for local-only data, unpublished visibility, Partial role, unavailable volume configuration and paged bytes remain in `frozen_vault_reopens_offline_and_retains_local_state`; the recovery choice is decrypted and checked separately.

| Section 5.1 table | Frozen A rows | State represented |
| --- | ---: | --- |
| `config` | 1 | unlock policy |
| `secrets` | 1 | identity |
| `epoch_keys` | 1 | sealed master key |
| `pending` | 0 | unexercised |
| `segments` | 12 | signed local originals |
| `unpublished` | 1 | unpublished sequence |
| `unpublished_versions` | 2 | own source originals |
| `settings` | 41 | recovery auto-accept and local controls |
| `unlock_sources` | 2 | password and recovery sources |
| `local_entries` | 2 | local-only entries |
| `entries` | 3 | selected original inputs |
| `versions` | 0 | unexercised retained noncurrent original |
| `bootstrap_sources` | 0 | unexercised |
| `authority_segments` | 4 | permission carriers |
| `segment_hashes` | 12 | segment identities |
| `checkpoint_contributions` | 0 | unexercised |
| `store_credentials` | 0 | unexercised |
| `recovery_claims` | 0 | unexercised |
| `seen_frontier` | 2 | rollback frontier |
| `local_value_pages` | 4 | paged original bytes |
| `audit_outbox` | 0 | unexercised |
| `audit_cursor` | 0 | unexercised in frozen A; covered by the separate audit outbox input |
| `audit_cache` | 0 | unexercised in frozen A; covered by the reopen test above |

The separate `vector-vault-pending` input contains two pending records and two unpublished source rows, each checked by native and independent readers without publishing them. The `vector-vault-version-sources` input contains four retained version rows and two bootstrap carriers, with a checked current VersionId. The `vector-vault-recovery-claim` input preserves an objected device-local recovery decision. The `vector-vault-checkpoint-contributions` input preserves at least 109 retained contribution rows; its original source remains readable through the native vault and its rows decrypt through the independent reader. The separate `vector-vault-audit-outbox` schema-1 database preserves two sealed audit events and a nonempty cursor. The zero-row `store_credentials` table stores only references, covered by its dedicated persistence/removal test; there is no on-disk runtime credential secret to freeze.

The pending input was written by `core::vault::pending::tests::deferred_commit_survives_reopen_and_publishes_one_exact_segment` with `CIPHERFS_PENDING_SCHEMA_FIXTURE_PATH` set to a new staging directory. That generator copies the database, storage descriptor and pack before its own reopen and publication checks. `hashes.json` pins the resulting immutable bytes; do not run the generator over the committed fixture.

The version-source input was written by `core_version_source_order::repeated_version_id_uses_the_same_comparison_facts_across_own_sources_replay_and_reopen` with `CIPHERFS_VERSION_SOURCE_FIXTURE_PATH` set to a new staging directory. It copies the closed second-device vault and expected VersionId. Its `hashes.json` pins every copied file. The native acceptance test discards copied process ownership files before reopening the data, while the independent reader opens the same copied database directly.

The recovery-claim input was written by `core::vault::recovery_claims::tests::recovery_notice_reference_fixture` with `CIPHERFS_RECOVERY_NOTICE_FIXTURE_PATH` set to a new staging directory. The replacement pre-release input retains the participants' `a`, `b` and `r` vaults. The original device's `a` vault preserves its objection to a recovery claim. Its `hashes.json` pins every retained file. The native acceptance test recreates private process ownership files in its copy before opening the claim decision.

The audit-outbox input was written by `core::audit::spool::tests::crash_prepared_segment_reuses_exact_bytes_before_outbox_removal` with `CIPHERFS_AUDIT_OUTBOX_FIXTURE_PATH` set to a new staging directory. The database is copied after the two outbox events commit and before spool preparation removes them. Its `hashes.json` pins the database bytes. This is a local database input with a fixed test audit key, not a full vault directory.

The checkpoint-contributions input was written by `core::vault::checkpoint_publication::importer::shadow::retained_tests::checkpoint_retained_inputs_build_publish_and_reopen_next_generation_without_file_packets` with `CIPHERFS_RETAINED_CONTRIBUTION_FIXTURE_PATH` set to a new staging directory. The source vault is copied after retained contribution rows are committed. Its `hashes.json` pins the copied vault and the expected source reference; do not run the generator over the committed fixture.

The repacked-store fixture is generated by `core::vault::checkpoint_publication::finality::tests::plans::concurrent_repack_plans_keep_one_readable_survivor`. Set `CIPHERFS_REPACKED_STORE_FIXTURE_PATH` to an absent staging directory. The fixture contains the surviving pack, the store with its signed plan and anchor, and the exact names of the released pack and its survivor. The generator saves the released bytes outside the store. A fresh native vault joins from that store with the recovery key and exports the current files after the old pack has left. The fixture retains the original index log for the format-1 baseline. `tools/test_store_recover.py::RepackedStoreRecoveryTests` exports the kept file from the survivor and verifies read availability when the released pack's bytes reappear at its old path ([FORMAT.md](../FORMAT.md) §5.4): a read prefers the survivor over the released pack, falls back to the physically present released pack when no live replica remains, and returns no content once both are absent. The version is not reported expired in that last case, because the index does not mark the survivor released.

From the repository root, run `scripts/instance/cipherfs/regenerate-format-fixtures.sh`
to rehearse the freeze in the project container. It reports byte differences
against the checked-in inputs and separately compares the expected plaintext.
Native fixture writers generate fresh identities, encryption nonces and local
databases, so those fixtures are expected to differ on each generation. For
integration, add `--stage DIRECTORY` to retrieve the reviewed output and
`--refresh-approval` if the format changed the signed checkpoint proof. The
staged tree includes the trust and recovery inputs, expected exports, store
identity objects and a table of BLAKE3 digests for the Rust and Python
fixture pins. The command leaves tracked files untouched.
An existing stage is reused when its source revision, working tree inputs and
options match. Choose a new directory to intentionally generate new identities.

The offline conversion harness is
`converted_vault_preserves_offline_export_and_publishes_pending_once` in
`core_vector_vault`. Invoke it with `--ignored` inside the project container
and set `CIPHERFS_LOCAL_CONVERTER` to the converter executable. The executable
receives a source vault and an absent destination, followed by one password
line on standard input. The harness uses the pending, retained-contribution
and local-only fixtures. It compares the offline exports, identities, signed
originals and finality head, checks that a retained contribution is still
readable, and requires two pending records to seal as one signed segment
across the reopen.

Run the native tests with `cargo test --locked --all-features --test sync_frozen_core_v1` and `cargo test --locked --all-features --test core_vector_vault`. Run both independent readers with `python3 tools/test_frozen_core_v1.py`, `python3 tools/test_recover.py`, `python3 tools/test_recover_stream.py`, and `python3 tools/test_volume_recover_stream.py` in the pinned Python environment used by CI. Host alias tests exercise actual case and normalization collisions when the host aliases those spellings; the deterministic injected alias case also runs on Linux.
