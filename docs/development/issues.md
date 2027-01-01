# Issues

Problems found during development, what caused them, what was decided and where they stand. Open issues come first.

## Open

### Covered index containers stay on stores that refuse deletion

When small index containers are merged into a larger one (see the resolved issue below), synchronization deletes the small ones it covers. A store whose credentials may not delete, such as S3 with the writer credentials that `cipherfs store check-permissions` expects, refuses; the small containers then stay as duplicates of the same signed segments. They are harmless to readers, but their number grows with write bursts. `cipherfs store prune-index --id <store> --vault <vault>` reports them, and with `--apply` deletes them, using credentials that may delete. Running it periodically, or as part of the planned storage reclamation ([roadmap](../roadmap.md)), is not automated yet.

## Resolved

### A small write reached other devices through an immutable store only after ten minutes

Found 2026-11-11 by the release gate; resolved the same day before release 0.1.0.

**Behaviour.** On a full-role device, a small write made through the HTTP API became visible to other devices through S3 only after about ten minutes. The write's content pack was uploaded and confirmed immediately; the index segment that names it stayed on the device. The test `saved_s3_only_restores_content_with_process_isolated_credentials` in `tests/serve/background_stores_api_test.rs`, which expects an independent observer to read the file within 3 seconds, failed every time. The same scenario with a Directory store passed.

**Cause.** With index segment containers, the store exchange cuts a device's unpublished segments into full containers and a remainder below the container target (`upload_device_containers` in `src/sync/engine/index_write.rs`). An immutable store (S3, WebDAV, cloud folder) received that remainder only under a publication barrier, after 10 minutes of quiet, or after 1 hour at most (30 seconds and 5 minutes on partial devices). Background exchanges after an HTTP write run without a barrier. Small containers were never merged, so the long wait was the only thing keeping small objects out of the store under [requirement 21](../requirements.md). Until the remainder reached the store, the latest writes existed only on the device that made them.

**Decision.** Small objects may exist for a while as long as they are merged and removed. Synchronization uploads the remainder promptly, merges small containers into larger ones, and deletes the covered small ones at once where the store permits. Where it does not, synchronization does not need the permission: the duplicates wait for `prune-index`. Cloud folders upload every file their provider sees, so they wait longer before a small container goes out.

**Resolution.**

- S3 and WebDAV receive the remainder after `RemotePackOptions::index_stub_quiet_ms` of quiet (10 seconds) or `index_stub_max_wait_ms` of continuous writes (1 minute). Cloud folders use `index_stub_cloud_folder_quiet_ms` (5 minutes) and `index_stub_cloud_folder_max_wait_ms` (30 minutes); their providers propagate in minutes anyway. A publication barrier still sends the remainder at once.
- Once the store confirms a small container's sequences, later rounds merge small containers of one author: an adjacent run that reaches the container target becomes one full container, and eight adjacent containers of one size tier (byte length within a factor of eight) become one container of the next tier. A segment is rewritten about once per tier on its way into a full container, and an author keeps at most seven unmerged small containers per tier. Each process looks up the containers an earlier process left, so merging and cleanup continue across restarts. Merging is best effort: a failure only postpones it and never fails the exchange.
- After the merged container is confirmed (on a cloud folder, uploaded by the provider), synchronization deletes the small containers it covers. Only index containers are deleted this way, and only ones this device's own merged container duplicates; the production profile's garbage-collection fence still blocks every other deletion. A refusal is logged once and the process stops asking.
- `cipherfs store prune-index` lists every sealed index container, and for each one covered by a wider container of the same author reads both, decodes them as sealed containers and compares every segment byte for byte. Only verified duplicates count, and only with `--apply` are they deleted. Through a running owner the command uses the owner's credentials; without one it uses the environment's.
- A reader that finds one sequence in several containers of the same author reads it from the widest one; the bytes are identical (FORMAT.md section 7.2).
- The S3 test passes again. `tests/sync/index_container.rs` covers prompt upload with merging and deletion keeping small containers bounded, a store that refuses deletion keeping covered containers until `prune-index` removes them, and `prune-index` keeping containers whose cover does not verify.
