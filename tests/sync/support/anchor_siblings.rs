//! Merge two independently admitted siblings, preserving both store histories.
use super::*;
use cipherfs::core::storage::{StoreConfig, StoreLocation};
use cipherfs::core::vault::Clock;
use cipherfs::sync::StoreMaintenanceOptions;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

const DAY: u64 = 86_400_000;

fn merge(from: &Path, into: &Path, base: &Path) -> TestResult {
    fs::create_dir_all(into)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dest = into.join(entry.file_name());
        let old = base.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            merge(&entry.path(), &dest, &old)?;
        } else {
            let incoming = fs::read(entry.path())?;
            if dest.exists() {
                let local = fs::read(&dest)?;
                if incoming == local || fs::read(&old).is_ok_and(|v| v == incoming) {
                    continue;
                }
                assert_eq!(local, fs::read(&old)?, "divergent store name {dest:?}");
            }
            fs::write(dest, incoming)?;
        }
    }
    Ok(())
}

fn exercise(case: &str, revoke_a: bool, revoke_b: bool) -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_SIBLING_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temp.path().to_owned())
        .join(case);
    let (a, b) = verify_fork(&root, case, revoke_a, revoke_b)?;
    // Each device keeps reading its own branch while reclamation is paused.
    for (v, name) in [(&a, "left"), (&b, "right")] {
        assert!(v.finality_conflicting_signers()?.is_some());
        let content = v
            .read_file(name)
            .map_err(|error| format!("{case} online {name}: {error}"))?;
        assert_eq!(content, name.as_bytes());
    }
    Ok(())
}

/// Known gap: an original device keeps its own anchor after a fork and does
/// not read what the other branch wrote. How a device leaves the paused state
/// is still undecided; cold recovery with a chosen anchor reads both branches.
#[test]
#[ignore = "an original device cannot read the other branch after a fork"]
fn original_devices_read_the_other_branch() -> TestResult {
    let temp = tempfile::tempdir()?;
    for (case, left, right) in [
        ("dormancy", false, false),
        ("revocation", true, true),
        ("mixed", false, true),
        ("dormancy-long", false, false),
        ("revocation-long", true, true),
        ("mixed-long", false, true),
        ("late-revoke-long", false, false),
        ("collection-long", false, false),
    ] {
        let (a, b) = verify_fork(&temp.path().join(case), case, left, right)?;
        for (v, name) in [(&a, "right"), (&b, "left")] {
            let content = v
                .read_file(name)
                .map_err(|error| format!("{case} online {name}: {error}"))?;
            assert_eq!(content, name.as_bytes());
        }
    }
    Ok(())
}

#[test]
fn cold_selection_replay_and_online_reclamation_pause() -> TestResult {
    let temp = tempfile::tempdir()?;
    for (case, left, right) in [
        ("dormancy", false, false),
        ("revocation", true, true),
        ("mixed", false, true),
        ("dormancy-long", false, false),
        ("revocation-long", true, true),
        ("mixed-long", false, true),
        ("late-revoke-long", false, false),
    ] {
        verify_fork(&temp.path().join(case), case, left, right)?;
    }
    Ok(())
}

fn verify_fork(
    root: &Path,
    case: &str,
    revoke_a: bool,
    revoke_b: bool,
) -> Result<(Vault, Vault), Box<dyn std::error::Error>> {
    let path = root.join("store");
    fs::create_dir_all(&path)?;
    let (a, key) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
    write_recovery_inputs(root, &a, &key)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let clock = Arc::new(FixtureClock(AtomicU64::new(now)));
    a.set_clock(clock.clone())?;
    a.set_vault_policy(VaultPolicy {
        offline_member_max_ms: 2 * cipherfs::core::DAY_MS,
        key_epoch_rotation_ms: 0,
        ..a.vault_policy()?
    })?;
    let b = enroll(&a, &root.join("b"), "second full administrator")?;
    b.set_clock(clock.clone())?;
    let store = DirectoryObjectStore::open(&path, Default::default())?;
    let gc_case = case == "collection-long";
    let store = if gc_case {
        store.with_index_container_target_bytes(65_536)?
    } else {
        store
    };
    let id = configure_test_store(&a, &store, false)?;
    configure_test_store(&b, &store, false)?;
    let opts = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        ..Default::default()
    };
    let round = |v: &Vault, s: &DirectoryObjectStore| -> TestResult {
        v.flush_pending_records()?;
        VaultSyncEngine::new(v, s)
            .with_maintenance_options(opts)
            .synchronize()?;
        Ok(())
    };
    a.write_file("common", b"common content")?;
    b.write_file("other", b"other content")?;
    for _ in 0..5 {
        round(&a, &store)?;
        round(&b, &store)?;
    }
    clock.0.fetch_add(DAY + 1000, Ordering::SeqCst);
    for _ in 0..64 {
        round(&a, &store)?;
        round(&b, &store)?;
        if a.finality_head()?.is_some() && a.finality_head()? == b.finality_head()? {
            break;
        }
    }
    if a.finality_head()?.is_none() {
        for v in [&a, &b] {
            let candidates = v.finality_candidates()?;
            tracing::info!(
                "{case} H1 pending on {:?}: {} candidates, due {:?}, waiting {:?}",
                v.device_id(),
                candidates.len(),
                v.finality_proposal_due(1),
                v.finality_blocking_devices()
            );
            for cand in candidates.iter().take(3) {
                tracing::info!(
                    "vote {:?}",
                    v.sign_finality_candidate(&cand.canonical_bytes()?)
                        .map(drop)
                );
            }
        }
        return Err("no shared H1".into());
    }
    let parent = a.finality_head()?.ok_or("no shared H1")?;
    assert_eq!(Some(&parent), b.finality_head()?.as_ref());
    let base = root.join("base");
    let branch = root.join("branch");
    copy_closed_vault(&path, &base)?;
    copy_closed_vault(&base, &branch)?;
    let right = DirectoryObjectStore::open(&branch, Default::default())?;
    clock
        .0
        .fetch_add(3 * cipherfs::core::DAY_MS, Ordering::SeqCst);
    for (v, peer, s, revoke, name) in [
        (&a, &b, &store, revoke_a, "left"),
        (&b, &a, &right, revoke_b, "right"),
    ] {
        if gc_case && name == "left" {
            for index in 0..512 {
                v.write_file(&format!("left-page/{index:04}"), b"sealed log")?;
            }
        }
        v.write_file(name, name.as_bytes())?;
        if revoke {
            v.revoke_device(peer.device_id()?)?;
        } else {
            v.publish_member_dormant(peer.device_id()?)?;
        }
        for _ in 0..64 {
            round(v, s)?;
            if v.finality_head()?.is_some_and(|h| h.height == 2) {
                break;
            }
            if v.finality_candidates()?.is_empty()
                && let Some(p) = v.latest_checkpoint_publication()?
                && let Ok(m) = v.prepared_checkpoint_manifest(p)
            {
                v.publish_finality_candidate(m.name(), clock.now_ms())?;
            }
        }
        let h = v.finality_head()?.ok_or("lost shared H1")?;
        assert_eq!(h.height, 2, "{case} {name}");
        assert_eq!(h.previous_anchor, parent.hash()?);
        for _ in 0..3 {
            round(v, s)?;
        }
        assert_eq!(v.read_file(name)?, name.as_bytes());
        tracing::info!("{case} {name} H2 {:?}", h.hash()?);
    }
    assert_ne!(a.finality_head()?, b.finality_head()?);
    let first_right = b.finality_head()?.ok_or("right H2 missing")?;
    let longer = case.ends_with("-long");
    let late_revoke = case == "late-revoke-long";
    if longer {
        clock
            .0
            .fetch_add(2 * cipherfs::core::DAY_MS, Ordering::SeqCst);
        b.write_file("after-fork", b"right H3")?;
        b.flush_pending_records()?;
        if late_revoke {
            b.revoke_device(a.device_id()?)?;
        }
        for _ in 0..64 {
            round(&b, &right)?;
            if b.finality_head()?.is_some_and(|head| head.height == 3) {
                break;
            }
            if b.finality_candidates()?.is_empty()
                && let Some(publication) = b.latest_checkpoint_publication()?
                && let Ok(manifest) = b.prepared_checkpoint_manifest(publication)
            {
                b.publish_finality_candidate(manifest.name(), clock.now_ms())?;
            }
        }
        let h3 = b.finality_head()?.ok_or("missing H3")?;
        assert_eq!(h3.height, 3);
        assert_eq!(h3.previous_anchor, first_right.hash()?);
        for _ in 0..3 {
            round(&b, &right)?;
        }
        assert_eq!(b.read_file("after-fork")?, b"right H3");
    }
    let ah = a.finality_head()?.ok_or("missing left head")?;
    let bh = b.finality_head()?.ok_or("missing right head")?;
    for (name, head) in [("left", &ah), ("right", &bh)] {
        fs::write(root.join(format!("pin-{name}")), head.hash()?)?;
    }
    let a = if gc_case {
        a.close()?;
        copy_closed_vault(&root.join("a"), &root.join("before-merge"))?;
        Vault::open_with_clock(root.join("a"), "pw", clock.clone())?
    } else {
        a
    };
    drop(right);
    drop(store);
    let left = root.join("left-only");
    copy_closed_vault(&path, &left)?;
    // Stage only bytes read from explicitly selected and verified histories.
    let replay = root.join("replay");
    fs::create_dir(&replay)?;
    let cold_read = |source: &Path, label: &str, selected| -> TestResult {
        let cold_store = root.join(format!("cold-store-{label}"));
        copy_closed_vault(source, &cold_store)?;
        let mut init = a.init_info()?;
        init.stores = vec![StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: cold_store,
                cloud_folder: false,
            },
        )];
        let cold = cipherfs::sync::stores::join_with_recovery_anchor(
            root.join(format!("cold-{label}")),
            "pw",
            "cold sibling reader",
            &init,
            &key,
            cipherfs::sync::CredentialContext::environment_default(),
            Default::default(),
            StoreMaintenanceOptions::default(),
            selected,
        )
        .map_err(|error| format!("{case} cold {label}: {error}"))?;
        let head = cold.finality_head()?.ok_or("cold reader missing H2")?;
        let hash = head.hash()?;
        tracing::info!("native {case} {label} H{} {hash:02x?}", head.height);
        fs::write(root.join(format!("native-{label}")), hash)?;
        if let Some(expected) = selected {
            assert_eq!(hash, expected);
            let content = cold
                .read_file(label)
                .map_err(|error| format!("{case} cold {label} content: {error}"))?;
            assert_eq!(content, label.as_bytes());
            fs::write(replay.join(label), content)?;
            if longer && label == "right" {
                fs::write(replay.join("after-fork"), cold.read_file("after-fork")?)?;
            }
        }
        if longer && hash == bh.hash()? {
            assert_eq!(head.height, 3);
            assert_eq!(cold.read_file("after-fork")?, b"right H3");
        } else {
            assert_eq!(head.height, 2);
        }
        if label == "left-only" && a.finality_head()?.as_ref() != Some(&head) {
            return Err("left control chose a different anchor".into());
        }
        assert_eq!(cold.read_file("common")?, b"common content");
        assert_eq!(cold.read_file("other")?, b"other content");
        Ok(())
    };
    let control = cold_read(&left, "left-only", None);
    tracing::info!("native {case} control {control:?}");
    merge(&branch, &path, &base)?;
    let merged = root.join("merged");
    copy_closed_vault(&path, &merged)?;
    let result = cold_read(&merged, "merged", None);
    tracing::info!("native {case} merged {result:?}");
    control?;
    if revoke_a || revoke_b || late_revoke {
        let message = result
            .err()
            .ok_or("cross-revocation needs a choice")?
            .to_string();
        assert!(message.contains("Recovery fork"), "{message}");
        for hash in [ah.hash()?, first_right.hash()?] {
            assert!(message.contains(&hex::encode(hash)), "{message}");
        }
        fs::write(root.join("native-merged"), b"choice")?;
    } else {
        result?;
        let mut ranks = Vec::new();
        for head in [&ah, &first_right] {
            let weight: u128 = head.frontier.iter().map(|tip| u128::from(tip.seq)).sum();
            ranks.push((weight, head.hash()?));
        }
        let winner = ranks.into_iter().max().ok_or("no eligible siblings")?.1;
        let expected = if winner == first_right.hash()? {
            bh.hash()?
        } else {
            ah.hash()?
        };
        assert_eq!(fs::read(root.join("native-merged"))?, expected);
    }
    cold_read(&merged, "left", Some(ah.hash()?))?;
    cold_read(&merged, "right", Some(bh.hash()?))?;
    // Explicit replay in isolation must not change either admitted device.
    let destination = root.join("replayed-vault");
    let restored = Vault::create(&destination, "pw")?;
    for name in ["left", "right"] {
        restored.write_file(name, &fs::read(replay.join(name))?)?;
    }
    if longer {
        restored.write_file("after-fork", &fs::read(replay.join("after-fork"))?)?;
    }
    restored.close()?;
    let reopened = Vault::open(&destination, "pw")?;
    for name in ["left", "right"] {
        assert_eq!(reopened.read_file(name)?, name.as_bytes());
    }
    if longer {
        assert_eq!(reopened.read_file("after-fork")?, b"right H3");
    }
    tracing::info!("{case} replay verified after reopen");
    let store = DirectoryObjectStore::open(&path, Default::default())?;
    for _ in 0..64 {
        for (vault, accepted) in [(&a, &ah), (&b, &bh)] {
            if vault.finality_conflicting_signers()?.is_none()
                && let Err(error) = round(vault, &store)
                && vault.finality_conflicting_signers()?.is_none()
            {
                return Err(error);
            }
            assert_eq!(vault.finality_head()?.as_ref(), Some(accepted));
        }
        if a.finality_conflicting_signers()?.is_some()
            && b.finality_conflicting_signers()?.is_some()
        {
            break;
        }
    }
    for (vault, accepted) in [(&a, &ah), (&b, &bh)] {
        assert_eq!(vault.finality_head()?.as_ref(), Some(accepted));
        assert!(
            vault.finality_conflicting_signers()?.is_some(),
            "{case} {:?}",
            vault.device_id()?
        );
    }
    Ok((a, b))
}

#[test]
fn mutual_dormancy() -> TestResult {
    exercise("dormancy", false, false)
}

#[test]
fn mutual_revocation() -> TestResult {
    exercise("revocation", true, true)
}

#[test]
fn mixed_closure() -> TestResult {
    exercise("mixed", false, true)
}

#[test]
fn mutual_dormancy_different_heights() -> TestResult {
    exercise("dormancy-long", false, false)
}

#[test]
fn mutual_revocation_different_heights() -> TestResult {
    exercise("revocation-long", true, true)
}

#[test]
fn mixed_closure_different_heights() -> TestResult {
    exercise("mixed-long", false, true)
}

#[test]
fn revocation_after_dormancy() -> TestResult {
    exercise("late-revoke-long", false, false)
}

#[test]
fn collection_different_heights() -> TestResult {
    exercise("collection-long", false, false)
}
