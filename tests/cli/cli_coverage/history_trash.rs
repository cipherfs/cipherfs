//! Test Suite 04: the shared version history and trash.

use super::{TestVault, assert_failure, assert_output_contains, assert_success};

fn history_versions(vault: &TestVault, path: &str) -> Vec<String> {
    let output = vault.run(&["history", "--path", path]).unwrap();
    assert_success(&output).unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| {
            line.split_whitespace()
                .find(|word| word.parse::<cipherfs::core::VersionId>().is_ok())
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn history_lists_every_version_and_restores_one_as_a_new_version() {
    let vault = TestVault::new().unwrap();
    for content in ["first", "second"] {
        assert_success(
            &vault
                .run(&["write", "--path", "notes.txt", "--content", content])
                .unwrap(),
        )
        .unwrap();
    }
    let versions = history_versions(&vault, "notes.txt");
    assert_eq!(versions.len(), 2);
    let restored = vault
        .run(&["history", "--path", "notes.txt", "--restore", &versions[1]])
        .unwrap();
    assert_success(&restored).unwrap();
    let read = vault.run(&["read", "--path", "notes.txt"]).unwrap();
    assert_eq!(read.stdout, b"first");
    assert_eq!(history_versions(&vault, "notes.txt").len(), 3);
    assert_failure(
        &vault
            .run(&["history", "--path", "notes.txt", "--restore", "not-hex"])
            .unwrap(),
    )
    .unwrap();
}

#[test]
fn trash_collapses_directories_and_restores_a_prefix() {
    let vault = TestVault::new().unwrap();
    for path in ["docs/a.txt", "docs/deep/b.txt", "keep.txt"] {
        assert_success(
            &vault
                .run(&["write", "--path", path, "--content", path])
                .unwrap(),
        )
        .unwrap();
    }
    assert_success(&vault.run(&["delete", "--path", "docs"]).unwrap()).unwrap();
    let trash = vault.run(&["trash", "list"]).unwrap();
    assert_success(&trash).unwrap();
    assert_output_contains(&trash, "docs  2 file(s)").unwrap();
    let inside = vault.run(&["trash", "list", "--prefix", "docs"]).unwrap();
    assert_output_contains(&inside, "docs/a.txt").unwrap();
    assert_output_contains(&inside, "docs/deep").unwrap();
    let restored = vault
        .run(&["trash", "restore", "--prefix", "docs/deep"])
        .unwrap();
    assert_success(&restored).unwrap();
    assert_output_contains(&restored, "Restored 1 file(s)").unwrap();
    let read = vault.run(&["read", "--path", "docs/deep/b.txt"]).unwrap();
    assert_eq!(read.stdout, b"docs/deep/b.txt");
    assert!(
        vault
            .run(&["read", "--path", "docs/a.txt"])
            .unwrap()
            .stdout
            .is_empty()
    );
}

#[test]
fn pins_stay_local_and_a_role_change_is_published() {
    let vault = TestVault::new().unwrap();
    let frontier = || {
        cipherfs::core::Vault::open(&vault.path, &vault.password)
            .unwrap()
            .local_frontier()
            .unwrap()
    };
    let before = frontier();
    let output = vault.run(&["pin", "add", "--path", "docs"]).unwrap();
    assert_success(&output).unwrap();
    assert_eq!(before, frontier());
    let listed = vault.run(&["pin", "list"]).unwrap();
    assert_success(&listed).unwrap();
    assert_eq!(String::from_utf8(listed.stdout).unwrap().trim(), "docs");
    assert_success(&vault.run(&["role", "set", "partial"]).unwrap()).unwrap();
    assert_ne!(before, frontier());
    let shown = vault.run(&["role", "show"]).unwrap();
    assert_output_contains(&shown, "partial").unwrap();
    let devices = vault.run(&["devices", "list"]).unwrap();
    assert_output_contains(&devices, "partial").unwrap();
    assert_success(&vault.run(&["pin", "remove", "--path", "docs"]).unwrap()).unwrap();
    assert_failure(&vault.run(&["pin", "remove", "--path", "docs"]).unwrap()).unwrap();
}

#[test]
fn safe_to_remove_lists_only_local_versions_and_fails_while_any_exist() {
    let vault = TestVault::new().unwrap();
    let empty = vault.run(&["safe-to-remove"]).unwrap();
    assert_success(&empty).unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "notes.txt", "--content", "only here"])
            .unwrap(),
    )
    .unwrap();
    let blocked = vault.run(&["safe-to-remove"]).unwrap();
    assert_failure(&blocked).unwrap();
    assert_output_contains(&blocked, "notes.txt").unwrap();
}

#[test]
fn retention_purges_refuse_current_versions_and_pending_retirement_can_be_cancelled() {
    let vault = TestVault::new().unwrap();
    let show = vault.run(&["retention", "show"]).unwrap();
    assert_success(&show).unwrap();
    assert_output_contains(&show, "\"grace_ms\":2592000000").unwrap();
    assert_success(
        &vault
            .run(&[
                "retention",
                "set",
                "--version-max-age-days",
                "500",
                "--min-versions-per-file",
                "2",
            ])
            .unwrap(),
    )
    .unwrap();
    assert_output_contains(
        &vault.run(&["retention", "show"]).unwrap(),
        "\"version_max_age_ms\":43200000000",
    )
    .unwrap();
    for body in ["first", "second"] {
        assert_success(
            &vault
                .run(&["write", "--path", "notes", "--content", body])
                .unwrap(),
        )
        .unwrap();
    }
    let core = cipherfs::core::Vault::open(&vault.path, &vault.password).unwrap();
    core.flush_pending_records().unwrap();
    let own = core.device_id().unwrap();
    let seq = core
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    core.mark_published(seq).unwrap();
    let current = core.head("notes").unwrap().version.to_string();
    drop(core);
    assert_failure(
        &vault
            .run(&["history", "purge", "--version", &current])
            .unwrap(),
    )
    .unwrap();
    let purge = vault.run(&["history", "purge", "--path", "notes"]).unwrap();
    assert_success(&purge).unwrap();
    let id = String::from_utf8_lossy(&purge.stdout)
        .split_whitespace()
        .find_map(|s| s.strip_prefix("retirement_id="))
        .unwrap()
        .to_owned();
    assert_output_contains(
        &vault.run(&["retirements", "list"]).unwrap(),
        "state=Pending",
    )
    .unwrap();
    assert_success(&vault.run(&["retirements", "cancel", "--id", &id]).unwrap()).unwrap();
    assert_output_contains(
        &vault.run(&["retirements", "list"]).unwrap(),
        "state=Cancelled",
    )
    .unwrap();
    assert_success(&vault.run(&["delete", "--path", "notes"]).unwrap()).unwrap();
    let core = cipherfs::core::Vault::open(&vault.path, &vault.password).unwrap();
    core.flush_pending_records().unwrap();
    let seq = core
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    core.mark_published(seq).unwrap();
    drop(core);
    let trash = vault.run(&["trash", "purge", "--prefix", "notes"]).unwrap();
    assert_success(&trash).unwrap();
    assert_output_contains(&trash, "state=pending").unwrap();
}
