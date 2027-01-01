# What recovery proves

This page lists, for each recovery situation, what the native reader (`cipherfs join --init-info`, `cipherfs full-storage rebuild`) and the independent reader (`recover.py export-store`, `recover_stream.py export-store`) do, and which of these guarantees hold:

- **Authentic**: every byte shown was signed by a member and opened under its AEAD key.
- **This vault**: the content belongs to the vault you meant, not to another vault with the same layout.
- **Latest**: the content is the newest state the vault reached.

[Usage](../usage.md#recover-access-or-rebuild-a-device) gives the short version for operators. Section numbers refer to [FORMAT.md](../FORMAT.md).

## Trust inputs

| Input | Native | Independent |
| --- | --- | --- |
| Recovery key | Required | Required (or a password or service key) |
| `init-info.json` (genesis trust anchor and store configuration) | Required; the store's genesis must match it | Optional (`--trust-anchor`); a mismatch stops before the target directory is created |
| Without `init-info.json` | Cannot run | The key's own signed recovery-key rotation binds the store to the key; without that rotation the report says `vault identity: unconfirmed` and the export is partial |

`init-info.json` holds only the genesis anchor and store configuration. No command saves a later anchor today.

## Results

| Situation | Native | Independent | Authentic | This vault | Latest |
| --- | --- | --- | :-: | :-: | :-: |
| Store and key, with the trust anchor | Joins | Exports, `vault identity: confirmed` | Yes | Yes | No |
| Store and key, no trust anchor | Cannot run | Exports; identity from the key's signed rotation | Yes | Yes, through the key | No |
| Wrong recovery key | Refused before anything is written | No content; the target holds only `missing.json`, exit status partial | — | — | — |
| Key superseded by a later rotation | Refused | Reports the key as historical and exports only the history sealed to it, partial | Yes | Yes | No |
| One volume of a multi-volume Full store missing | Rebuilds from the volumes given; every volume carries the whole log, so missing bodies read as unavailable and are counted by fsck | `recover_stream.py` exports the union of the volumes given and lists the rest in `missing.json`, partial | Yes | Yes | No |
| A hole inside an author's chain | Not covered by a native test | Partial: "signed history has a hole" or "segment dependencies missing" | Yes | Yes | No |
| A whole suffix removed (every chain cut at its tail) | Joins as complete | Exports as complete | Yes | Yes | **Lost, not reported** |
| Only the compaction proof left (checkpoint, retained state, anchors from genesis, signed suffix) | Verifies the anchor chain and checkpoint, then joins (§9.1) | Exports from the anchored snapshot; a missing retained root or selection page leaves the anchor pending and the export partial | Yes | Yes | No |
| Compaction proof and checkpoints both gone | Refused | "genesis missing", partial | — | — | — |
| An old snapshot of the store | Joins the older state | Exports it as complete and may still report the key as current | Yes | Yes | **Lost, not reported** |
| Store replaced by another vault's store | Refused: the genesis differs from `init-info.json` | With the trust anchor: refused. Without it: the key opens nothing, or forged envelopes sealed to the public key give `vault identity: unconfirmed` and a partial export | — | No | — |

A device that has already synchronized keeps its own floor: it records the highest frontier it has seen and its admitted anchors, and refuses to go back. A device recovered cold starts without either.

## The latest state

No reader can tell from the store alone that it is the newest state. A signature dates nothing, and a store cut cleanly at the tail of every chain, or rolled back whole, is indistinguishable from the vault at that earlier moment. The genesis anchor proves only which vault the store belongs to.

Saving the latest confirmed anchor and frontier together with `init-info.json` would give a floor: a reader could require that anchor in the verified chain and the store frontier at or above the saved one. That detects removal below the saved point, never after it, so it is a floor and not a proof of the latest state. If that file is lost, recovery falls back to the guarantees of the genesis anchor; if `init-info.json` is lost as well, only the independent reader runs, through the key's signed rotation. Neither reader implements the saved floor yet. Where the latest state matters, compare with a device that is still synchronized or with another copy of the store.

## Future-dated membership chains

Grace for a reclamation proposal starts at the finalization time of the first admitted anchor whose frontier covers it, never at the proposal's own time (§9). A signer checks the candidate's finalization time and every included commit time before proposing or taking a vote lock, and defers anything more than 300,000 ms ahead of its clock with the time to retry. The shared rule still requires a finalization time at or after every included commit.

So a chain stamped ahead of real time cannot enter any cut that honest signers will finalize until their clocks reach its stamp less the tolerance. Anchors keep advancing in two ways: wait until the clock catches up, as the error states; or propose a smaller causally closed cut that leaves that chain out. Revoking the author does not by itself remove a chain that later records depend on. The tolerance is local signing policy and can change without changing stored bytes.

## Evidence and gaps

| Situation | Tests |
| --- | --- |
| Trust anchor present, absent, mismatched | `test_reader_parity.py` `RecoveryBindingTests.test_both_readers_separate_current_historical_and_foreign`; `test_store_recover.py` `test_wrong_anchor_fails_before_creating_target`; `binding_tests.rs` `missing_or_foreign_evidence_and_a_forged_vault_refuse_the_key` |
| Wrong or superseded key | `test_store_recover.py` `test_wrong_recovery_key_reports_partial_result`, `DormantRotationRecoveryTests`; `binding_tests.rs` `later_setup_and_rotation_separate_old_backups_from_current_entitlement`; `store_log.rs` `store_log_requires_genesis_and_rejects_the_previous_recovery_key` |
| Missing volume | `test_volume_recover_stream.py` `test_each_volume_exports_exactly_complete_files_and_names_every_other_path`, `test_missing_or_invalid_pack_copies_export_intact_volume_subset` |
| Hole in a chain | `test_frozen_core_v1.py` `test_missing_signed_history_exports_a_partial_view` |
| Compaction proof only | `cross_generation_tests.rs` `small_vault_recovers_across_generations`; `reclaim_tests.rs` `directory_recovery_joins_after_anchored_envelope_deletion`; `test_frozen_core_v1.py` `test_independent_export_after_anchored_container_deletion`, `test_independent_export_reports_missing_checkpoint_chain` |
| Future-dated chain | `finality.rs` `future_author_blocks_a_normal_proposer`, `future_proposal_defers_without_a_vote_lock_until_clock_catches_up` |

Not tested: a hole inside a chain in the native reader; a pure tail removal in either reader; a snapshot older than the latest key rotation; a native rebuild with a volume actually missing; an end-to-end independent export of a forged store without the trust anchor; proposing a smaller cut automatically when a chain is future-dated.
