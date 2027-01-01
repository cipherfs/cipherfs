//! What a file with several live heads shows when one device moved it and another
//! one edited it (`FORMAT.md §7.1`).
//!
//! `MergedPresentationTests` in `tools/test_store_recover.py` compares the stores
//! kept here with the independent reader.
use super::*;
use crate::core::vault::ExportOptions;
use std::path::PathBuf;

const ORIGINAL: &[u8] = b"original content";
const EDITED: &[u8] = b"edited content";

/// Two signers of one directory store that holds nothing yet.
fn devices(grace_ms: u64) -> std::result::Result<Reclaimed, AnyError> {
    let root = TempDir::new()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(TestClock(AtomicU64::new(now - 30 * 24 * HOUR_MS)));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let recovery = a.set_up_recovery_key()?;
    a.set_retention_policy(crate::core::index::RetentionPolicy {
        grace_ms,
        ..Default::default()
    })?;
    let pending = PendingDevice::new("second signer")?;
    let enrollment = a.enroll_device(&pending.request()?)?;
    let b = pending.complete(root.path().join("b"), "pw", &enrollment, Default::default())?;
    b.set_clock(clock.clone())?;
    std::fs::create_dir(root.path().join("store"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.path().join("store"),
        Default::default(),
    )?);
    for (vault, collects) in [(&a, true), (&b, false)] {
        vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
        crate::sync::register_store_content_source(vault, store.clone())?;
        crate::sync::engine::configure_test_store(vault, &store, collects)?;
    }
    Ok(Reclaimed {
        root,
        a,
        b,
        clock,
        store,
        recovery,
        body: Vec::new(),
        units: BTreeSet::new(),
        released: Vec::new(),
        released_bytes: Vec::new(),
    })
}

fn tick(fixture: &Reclaimed) {
    fixture.clock.0.fetch_add(1000, Ordering::SeqCst);
}

/// Every listed file with what reading it gives; `known` names a body.
fn shown(vault: &Vault, known: &[u8]) -> Result<BTreeMap<String, String>> {
    vault
        .list("")?
        .into_iter()
        .map(|entry| {
            let body = match vault.read_file(&entry.path) {
                Ok(body) if !known.is_empty() && body == known => "retired bytes".to_owned(),
                Ok(body) => String::from_utf8_lossy(&body).into_owned(),
                Err(error) => format!("unreadable: {error:?}"),
            };
            Ok((entry.path, body))
        })
        .collect()
}

fn tree(files: &[(&str, &[u8])]) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(path, body)| {
            (
                (*path).to_owned(),
                String::from_utf8_lossy(body).into_owned(),
            )
        })
        .collect()
}

/// Copy the store with what a reader needs, and the native export, to the
/// directory that `CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH` names.
fn keep(fixture: &Reclaimed, vault: &Vault, case: &str) -> TestResult {
    let Some(target) = std::env::var_os("CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH") else {
        return Ok(());
    };
    let target = PathBuf::from(target).join(case);
    std::fs::create_dir_all(&target)?;
    let target = target.canonicalize()?;
    let mut pending = vec![(fixture.store.root().to_path_buf(), target.join("store"))];
    while let Some((from, to)) = pending.pop() {
        std::fs::create_dir(&to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push((entry.path(), to.join(entry.file_name())));
            } else {
                std::fs::copy(entry.path(), to.join(entry.file_name()))?;
            }
        }
    }
    vault.export_plaintext(target.join("plaintext"), ExportOptions::default())?;
    std::fs::write(
        target.join("recovery-key.txt"),
        fixture.recovery.to_text().expose_secret(),
    )?;
    std::fs::write(
        target.join("init-info.json"),
        serde_json::to_vec(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": vault.init_info()?.trust_anchor,
            "stores": [],
        }))?,
    )?;
    Ok(())
}

/// One device moves a file and another one edits it, once with the move and once
/// with the edit as the later version.
#[test]
fn freeze_review_merged_presentation_fixture() -> TestResult {
    let fixture = devices(30 * 24 * HOUR_MS)?;
    let (a, b) = (&fixture.a, &fixture.b);
    a.write_file("move-is-later", ORIGINAL)?;
    a.write_file("edit-is-later", ORIGINAL)?;
    deliver(a, b)?;
    tick(&fixture);
    b.write_file("move-is-later", EDITED)?;
    a.move_file("edit-is-later", "edit-is-later-moved")?;
    tick(&fixture);
    a.move_file("move-is-later", "move-is-later-moved")?;
    b.write_file("edit-is-later", EDITED)?;
    for _ in 0..4 {
        fixture.round()?;
    }
    let expected = tree(&[
        ("edit-is-later-moved", EDITED),
        ("move-is-later-moved", EDITED),
    ]);
    for vault in [a, b] {
        assert_eq!(shown(vault, &[])?, expected);
    }
    keep(&fixture, a, "live-base")
}

/// The moved version is readable and the concurrent later edit has expired. Step
/// (1) of the selection drops the expired version, so it cannot give the content.
#[test]
fn freeze_review_merged_presentation_leaves_an_expired_edit_out() -> TestResult {
    let fixture = Reclaimed::new(Pack::BesideLive)?;
    let (a, b) = (&fixture.a, &fixture.b);
    a.move_file(PATH, "moved")?;
    let moved = a.current_path_version("moved")?;
    fixture.synchronize(a, Default::default())?;
    fixture.clock.0.fetch_add(HOUR_MS, Ordering::SeqCst);
    b.write_file(PATH, &fixture.body)?;
    let edited = b.current_path_version(PATH)?;
    deliver(b, a)?;
    deliver(a, b)?;
    fixture.forget_local_packs()?;
    let path = if a.exists("moved")? { "moved" } else { PATH };
    let head = a.head(path)?;
    assert_eq!(head.heads.len(), 2);
    let version = if head.version == moved {
        "the readable move"
    } else if head.version == edited {
        "the expired edit"
    } else {
        "another version"
    };
    let body = shown(a, &fixture.body)?.remove(path);
    assert_eq!(
        (path, version, body.as_deref()),
        ("moved", "the readable move", Some("current"))
    );
    Ok(())
}

/// Purging the history of a file with an unresolved move and edit retires their
/// common base. The anchor that decides the retirement takes the merge away: the
/// edit, which is the later head, is shown at its own path from then on. Devices
/// that kept running and one that starts from the checkpoint agree on it.
#[test]
fn freeze_review_merged_presentation_ends_when_the_base_is_compacted() -> TestResult {
    let fixture = devices(HOUR_MS)?;
    let (a, b) = (&fixture.a, &fixture.b);
    a.write_file("report", ORIGINAL)?;
    deliver(a, b)?;
    let base = a.current_path_version("report")?;
    tick(&fixture);
    a.move_file("report", "moved")?;
    let moved = a.current_path_version("moved")?;
    tick(&fixture);
    b.write_file("report", EDITED)?;
    let edited = b.current_path_version("report")?;
    assert_eq!(a.version_info(&moved)?.parents, [base]);
    assert_eq!(b.version_info(&edited)?.parents, [base]);
    // Segments and content reach the other device before the store has them.
    exchange(a, b);
    for vault in [a, b] {
        assert_eq!(shown(vault, &[])?, tree(&[("moved", EDITED)]), "before");
    }

    let compacted = |vault: &Vault, version: VersionId| -> Result<bool> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        match anchor_archive::head_header(&tx)? {
            Some(head) => anchor_archive::compacted_version(&tx, head.hash, version),
            None => Ok(false),
        }
    };
    // Format-1 protects ancestors of unresolved multi-head conflicts from retirement.
    // Even after grace elapses and an anchor finalizes, `base` stays uncompacted
    // and merged presentation (`moved`, EDITED) is preserved until the conflict resolves.
    let mut purged = false;
    let mut anchor_rounds = 0;
    while !(purged && a.finality_head()?.is_some() && b.finality_head()?.is_some()) {
        anchor_rounds += 1;
        assert!(anchor_rounds <= 32, "first anchor did not finalize");
        if !purged {
            purged = a.purge_version(&base).is_ok();
        }
        for vault in [a, b] {
            let options = StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            };
            fixture.synchronize(vault, options)?;
        }
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    // Advance past the grace deadline and run extra sync rounds: `base` stays protected.
    for _ in 0..4 {
        for vault in [a, b] {
            let options = StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            };
            fixture.synchronize(vault, options)?;
        }
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    assert!(a.finality_head()?.is_some());
    assert!(!compacted(a, base)? && !compacted(b, base)?);
    for vault in [a, b] {
        assert_eq!(shown(vault, &[])?, tree(&[("moved", EDITED)]), "protected");
    }
    // Once the conflict is resolved, the retirement of `base` takes effect on a later anchor.
    b.write_file("moved", EDITED)?;
    exchange(a, b);
    let mut rounds = 0;
    while !(compacted(a, base)? && compacted(b, base)?) {
        rounds += 1;
        let heights = [a.finality_head()?, b.finality_head()?].map(|head| head.map(|h| h.height));
        assert!(
            rounds <= 32,
            "no anchor compacted the base after conflict resolution: heights {heights:?}"
        );
        for vault in [a, b] {
            let options = StoreMaintenanceOptions {
                checkpoint_min_new_segments_count: 1,
                checkpoint_min_interval_ms: 0,
                ..Default::default()
            };
            fixture.synchronize(vault, options)?;
        }
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }
    let joined = fixture.cold_join(Pack::Alone)?;
    for (device, vault) in [("a", a), ("b", b), ("joined", &joined)] {
        assert_eq!(
            shown(vault, &[])?,
            tree(&[("moved", EDITED)]),
            "after resolution and compaction on {device}"
        );
    }
    keep(&fixture, &joined, "compacted-base")?;
    Ok(())
}

const TAG: (&str, &[u8]) = ("review.state", b"checked");

/// Every file with its bytes, as the native export writes it.
fn exported(
    fixture: &Reclaimed,
    device: &str,
    vault: &Vault,
) -> std::result::Result<BTreeMap<String, String>, AnyError> {
    let report = vault.fetch_missing_content()?;
    assert!(report.is_complete(), "{device}: {report:?}");
    let target = fixture.root.path().join(format!("export-{device}"));
    let report = vault.export_plaintext(&target, ExportOptions::default())?;
    assert!(report.missing_content.is_empty(), "{device}: {report:?}");
    std::fs::read_dir(target)?
        .map(|entry| {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let body = std::fs::read(entry.path())?;
            Ok((name, String::from_utf8_lossy(&body).into_owned()))
        })
        .collect()
}

/// What a device lists for each file beside its bytes.
fn listing(vault: &Vault) -> std::result::Result<serde_json::Value, AnyError> {
    let mut files = serde_json::Map::new();
    for entry in vault.list("")? {
        let info = vault.head(&entry.path)?;
        assert_eq!(info.conflict_count, info.heads.len() - 1);
        assert_eq!(info.attributes, entry.attributes);
        let mut heads: Vec<_> = info
            .heads
            .iter()
            .map(|head| hex::encode(head.version.0))
            .collect();
        heads.sort();
        files.insert(
            entry.path,
            serde_json::json!({
                "file_id": hex::encode(info.file.0),
                "version_id": hex::encode(info.version.0),
                "head_version_ids": heads,
                "attributes": info
                    .attributes
                    .iter()
                    .map(|attribute| (attribute.key.clone(), hex::encode(&attribute.value)))
                    .collect::<BTreeMap<_, _>>(),
            }),
        );
    }
    Ok(files.into())
}

/// Enroll a device from the checkpoint archive of the store.
fn enroll_from_archive(fixture: &Reclaimed) -> std::result::Result<Vault, AnyError> {
    let head = fixture.a.finality_head()?.ok_or("no anchor")?;
    let pending = PendingDevice::new("enrolled later")?;
    let enrollment = fixture.a.enroll_device(&pending.request()?)?;
    assert_eq!(enrollment.anchor_head, Some(head.hash()?));
    let selects = pending.enrollment_archive_carrier_filter(
        &enrollment,
        Default::default(),
        head.checkpoint,
        head.previous_anchor,
    )?;
    let mut carriers = Vec::new();
    crate::sync::archive_store::visit_suffix(
        fixture.store.as_ref(),
        &head.frontier,
        &mut |bytes| {
            if selects(bytes)?.is_some() {
                carriers.push(bytes.to_vec());
            }
            Ok(())
        },
    )?;
    let vault = pending.complete_from_archive_suffix(
        fixture.root.path().join("enrolled"),
        "pw",
        &enrollment,
        Default::default(),
        &carriers,
        &mut |name| match fixture.store.get(name) {
            Ok(Fetch::Found(bytes)) => Ok(Some(bytes)),
            Ok(Fetch::NotArrived) => Ok(None),
            Err(error) => Err(Error::Other(error.to_string())),
        },
    )?;
    vault.set_clock(fixture.clock.clone())?;
    vault.set_test_staging_capacity(1024 * 1024 * 1024)?;
    crate::sync::register_store_content_source(&vault, fixture.store.clone())?;
    let store = crate::sync::engine::configure_test_store(&vault, &fixture.store, false)?;
    vault.start_store_checkpoint_bootstrap(store, head.checkpoint)?;
    Ok(vault)
}

/// Whether the admitted anchor builds on one whose cut holds every segment up
/// to `through` and that compacted the versions in `gone`, so its checkpoint
/// carries the versions of that history without the compacted ones.
fn starts_after(vault: &Vault, through: &[(DeviceId, u64)], gone: &[VersionId]) -> Result<bool> {
    let anchors = vault.finality_anchors()?;
    let Some(head) = vault.finality_head()? else {
        return Ok(false);
    };
    for base in &anchors {
        if base.hash()? != head.previous_anchor {
            continue;
        }
        let covered = through.iter().all(|(device, seq)| {
            base.frontier
                .iter()
                .any(|tip| tip.device == *device && tip.seq >= *seq)
        });
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        for version in gone {
            if !anchor_archive::compacted_version(&tx, base.hash()?, *version)? {
                return Ok(false);
            }
        }
        return Ok(covered);
    }
    Ok(false)
}

/// What an anchor compacted in the two files that were moved and edited.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Compacted {
    Nothing,
    /// The common ancestor of the move and the edit.
    Base,
    /// The version between that ancestor and the edit, which is kept.
    PathToBase,
}

/// Conflicts that lie inside the base cut of an activated checkpoint. In two
/// files one device changed the path and the other the content, with either one
/// as the later version. In `contended` both changed the content, so nothing
/// combines and the later version is shown whole. `plain` has one head.
///
/// Devices with the whole log, one enrolled from the checkpoint archive and one
/// that recovered from the store must export and list the same. The reader lane
/// compares both bundled readers with them.
fn conflicts_in_a_checkpoint(compacted: Compacted, case: &str) -> TestResult {
    let fixture = devices(HOUR_MS)?;
    let (a, b) = (&fixture.a, &fixture.b);
    let mut bases = Vec::new();
    for path in ["edit-is-later", "move-is-later", "contended", "plain"] {
        a.write_file(path, ORIGINAL)?;
        if path.ends_with("is-later") {
            bases.push(a.current_path_version(path)?);
        }
    }
    deliver(a, b)?;
    tick(&fixture);
    a.move_file("edit-is-later", "edit-is-later-moved")?;
    let mut between = Vec::new();
    b.write_file("move-is-later", EDITED)?;
    between.push(b.current_path_version("move-is-later")?);
    b.set_attribute("move-is-later", TAG.0, TAG.1)?;
    b.write_file("contended", b"earlier content")?;
    tick(&fixture);
    b.write_file("edit-is-later", EDITED)?;
    between.push(b.current_path_version("edit-is-later")?);
    b.set_attribute("edit-is-later", TAG.0, TAG.1)?;
    a.move_file("move-is-later", "move-is-later-moved")?;
    a.write_file("contended", b"later content")?;
    exchange(a, b);
    let merged = tree(&[
        ("contended", b"later content"),
        ("edit-is-later-moved", EDITED),
        ("move-is-later-moved", EDITED),
        ("plain", ORIGINAL),
    ]);
    for vault in [a, b] {
        assert_eq!(shown(vault, &[])?, merged, "before any anchor");
    }
    let edits = [
        b.current_path_version("move-is-later-moved")?,
        b.current_path_version("edit-is-later-moved")?,
    ];
    for ((edit, between), base) in edits.iter().zip(&between).zip(bases.iter().rev()) {
        assert_eq!(b.version_info(edit)?.parents, [*between]);
        assert_eq!(b.version_info(between)?.parents, [*base]);
    }
    let history = frontier(a);
    assert_eq!(history, frontier(b));

    let round = |vaults: &[&Vault]| -> TestResult {
        for vault in vaults {
            fixture.synchronize(
                vault,
                StoreMaintenanceOptions {
                    checkpoint_min_new_segments_count: 1,
                    checkpoint_min_interval_ms: 0,
                    ..Default::default()
                },
            )?;
        }
        Ok(())
    };
    let gone = match compacted {
        Compacted::Nothing => Vec::new(),
        Compacted::Base => bases.clone(),
        Compacted::PathToBase => between.clone(),
    };
    let mut to_purge = gone.clone();
    let mut rounds = 0;
    // Format-1 protects ancestors of unresolved multi-head conflicts from retirement,
    // so `gone` (bases or path-to-base of unresolved conflicts) must remain uncompacted.
    while !(to_purge.is_empty()
        && a.finality_head()? == b.finality_head()?
        && starts_after(a, &history, &[])?
        && starts_after(b, &history, &[])?)
    {
        rounds += 1;
        assert!(rounds <= 64, "no checkpoint follows the conflicts");
        let mut waiting = Vec::new();
        for version in to_purge {
            match a.purge_version(&version) {
                Ok(_) => {}
                // Refused until the versions that cite it are published.
                Err(Error::InvalidConfig(_)) => waiting.push(version),
                Err(error) => return Err(error.into()),
            }
        }
        to_purge = waiting;
        round(&[a, b])?;
        fixture.clock.0.fetch_add(2 * HOUR_MS, Ordering::SeqCst);
    }

    // Because unresolved multi-head conflicts protect their ancestors, the merged
    // presentation is preserved even after purge proposals pass their grace deadline.
    let expected = merged;
    let enrolled = enroll_from_archive(&fixture)?;
    round(&[&enrolled])?;
    let recovered = fixture.cold_join(Pack::Alone)?;
    for (device, seq) in &history {
        assert!(b.holds_segment(device, *seq)?, "b keeps the whole log");
        for vault in [&enrolled, &recovered] {
            assert!(
                !vault.holds_segment(device, *seq)?,
                "a joined device starts from the checkpoint"
            );
        }
    }
    let listed = listing(a)?;
    assert_eq!(enrolled.finality_head()?, a.finality_head()?);
    assert_eq!(exported(&fixture, "just-enrolled", &enrolled)?, expected);
    assert_eq!(listing(&enrolled)?, listed);
    // The store gets the enrollment and what the new device published.
    for _ in 0..4 {
        round(&[a, &enrolled, b])?;
    }
    assert!(starts_after(a, &history, &[])?);
    for (device, vault) in [
        ("a", a),
        ("b", b),
        ("enrolled", &enrolled),
        ("recovered", &recovered),
    ] {
        assert_eq!(vault.finality_head()?, a.finality_head()?, "{device}");
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let head = anchor_archive::head_header(&tx)?.ok_or("no anchor")?;
            for version in bases.iter().chain(&between) {
                assert!(
                    !anchor_archive::compacted_version(&tx, head.hash, *version)?,
                    "{device}: unresolved multi-head conflict ancestor must stay protected"
                );
            }
        }
        assert_eq!(exported(&fixture, device, vault)?, expected, "{device}");
        assert_eq!(listing(vault)?, listed, "{device}");
        for path in expected.keys() {
            let info = vault.head(path)?;
            let heads = if path == "plain" { 1 } else { 2 };
            assert_eq!(info.heads.len(), heads, "{device}: {path}");
            let attributes: Vec<_> = info
                .attributes
                .iter()
                .map(|attribute| (attribute.key.as_str(), attribute.value.as_slice()))
                .collect();
            let tagged = path.contains("is-later") && expected[path].as_bytes() == EDITED;
            assert_eq!(
                attributes,
                if tagged { vec![TAG] } else { Vec::new() },
                "{device}: {path}"
            );
        }
    }
    keep(&fixture, a, case)?;
    if let Some(target) = std::env::var_os("CIPHERFS_MERGED_PRESENTATION_FIXTURE_PATH") {
        let hexes = |ids: &[VersionId]| ids.iter().map(|id| hex::encode(id.0)).collect::<Vec<_>>();
        std::fs::write(
            PathBuf::from(target).join(case).join("listing.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "files": listed,
                "merge_base_version_ids": hexes(&bases),
                "compacted_version_ids": hexes(&gone),
            }))?,
        )?;
    }
    Ok(())
}

/// The checkpoint still carries the common bases, so both changes are shown.
#[test]
fn freeze_review_merged_presentation_in_a_checkpoint_with_its_base() -> TestResult {
    conflicts_in_a_checkpoint(Compacted::Nothing, "checkpoint-live-base")
}

/// The checkpoint names the common bases as compacted, so nothing is merged.
#[test]
fn freeze_review_merged_presentation_in_a_checkpoint_without_its_base() -> TestResult {
    conflicts_in_a_checkpoint(Compacted::Base, "checkpoint-compacted-base")
}

/// The checkpoint carries the common bases, but not the versions that lead to
/// them from the edits, so nothing is merged either.
#[test]
fn freeze_review_merged_presentation_in_a_checkpoint_without_the_path_to_its_base() -> TestResult {
    conflicts_in_a_checkpoint(Compacted::PathToBase, "checkpoint-compacted-path")
}
