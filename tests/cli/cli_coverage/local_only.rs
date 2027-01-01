//! Local-only entries through the real CLI: factory policy, rules, listing and export.

use super::{TestVault, assert_failure, assert_output_contains, assert_success};
use serde_json::Value;

fn json(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap())
        .collect()
}

#[test]
fn init_publishes_the_factory_rules_and_policy_set_replaces_the_lists() {
    let vault = TestVault::new().unwrap();
    let shown = vault.run(&["policy", "show"]).unwrap();
    assert_success(&shown).unwrap();
    let policy = json(&shown);
    assert_eq!(
        strings(&policy["local_only_patterns"]),
        [
            ".DS_Store",
            "._*",
            "Thumbs.db",
            "desktop.ini",
            ".Spotlight-V100",
            ".Trashes",
            ".fseventsd",
            "$RECYCLE.BIN"
        ]
    );
    assert_eq!(
        strings(&policy["local_only_rule_files"]),
        [".cipherfs-local"]
    );
    assert_eq!(policy["recovery_notice_ms"], 7 * cipherfs::core::DAY_MS);
    // The day fields leave the lists alone.
    assert_success(
        &vault
            .run(&["policy", "set", "key-epoch-rotation-days", "30"])
            .unwrap(),
    )
    .unwrap();
    let kept = json(&vault.run(&["policy", "show"]).unwrap());
    assert_eq!(kept["local_only_patterns"], policy["local_only_patterns"]);
    // Replace, validate and clear.
    let set = vault
        .run(&[
            "policy",
            "set",
            "local-only-patterns",
            "*.o",
            "!keep.o",
            "target/",
        ])
        .unwrap();
    assert_success(&set).unwrap();
    assert_eq!(
        strings(&json(&set)["local_only_patterns"]),
        ["*.o", "!keep.o", "target/"]
    );
    assert_failure(
        &vault
            .run(&["policy", "set", "local-only-patterns", "{unclosed"])
            .unwrap(),
    )
    .unwrap();
    assert_failure(
        &vault
            .run(&["policy", "set", "local-only-rule-files", "nested/name"])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &vault
            .run(&[
                "policy",
                "set",
                "local-only-rule-files",
                ".ignore-here",
                ".other",
            ])
            .unwrap(),
    )
    .unwrap();
    let now = json(&vault.run(&["policy", "show"]).unwrap());
    assert_eq!(
        strings(&now["local_only_rule_files"]),
        [".ignore-here", ".other"]
    );
    assert_eq!(now["key_epoch_rotation_ms"], 30 * cipherfs::core::DAY_MS);
    let cleared = vault
        .run(&["policy", "set", "local-only-patterns"])
        .unwrap();
    assert_success(&cleared).unwrap();
    assert!(
        json(&cleared)["local_only_patterns"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // A day field needs exactly one number.
    assert_failure(
        &vault
            .run(&["policy", "set", "key-epoch-rotation-days"])
            .unwrap(),
    )
    .unwrap();
}

#[test]
fn matching_writes_are_marked_in_listings_and_device_patterns_apply() {
    let vault = TestVault::new().unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", ".DS_Store", "--content", "finder"])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "notes.txt", "--content", "shared"])
            .unwrap(),
    )
    .unwrap();
    let listing = vault.run(&["list"]).unwrap();
    assert_success(&listing).unwrap();
    assert_output_contains(&listing, ".DS_Store (local only)").unwrap();
    let stdout = String::from_utf8_lossy(&listing.stdout);
    assert!(stdout.contains("notes.txt") && !stdout.contains("notes.txt (local only)"));
    // This device's own patterns: shown, replaced and validated.
    let empty = vault.run(&["local-only", "show"]).unwrap();
    assert_success(&empty).unwrap();
    assert!(
        json(&empty)["local_only_patterns"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_success(&vault.run(&["local-only", "set", "*.scratch"]).unwrap()).unwrap();
    assert_failure(&vault.run(&["local-only", "set", "{unclosed"]).unwrap()).unwrap();
    let shown = vault.run(&["local-only", "show"]).unwrap();
    assert_eq!(strings(&json(&shown)["local_only_patterns"]), ["*.scratch"]);
    assert_success(
        &vault
            .run(&["write", "--path", "tmp.scratch", "--content", "x"])
            .unwrap(),
    )
    .unwrap();
    assert_output_contains(&vault.run(&["list"]).unwrap(), "tmp.scratch (local only)").unwrap();
    let read = vault.run(&["read", "--path", "tmp.scratch"]).unwrap();
    assert_success(&read).unwrap();
    assert_output_contains(&read, "x").unwrap();
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
#[test]
fn export_leaves_local_only_entries_out_unless_asked() {
    let vault = TestVault::new().unwrap();
    for (path, content) in [("notes.txt", "shared"), (".DS_Store", "local")] {
        assert_success(
            &vault
                .run(&["write", "--path", path, "--content", content])
                .unwrap(),
        )
        .unwrap();
    }
    let parent = tempfile::tempdir().unwrap();
    let parent_path = parent.path().canonicalize().unwrap();
    let plain = parent_path.join("plain");
    assert_success(
        &vault
            .run(&["export", "--target", plain.to_str().unwrap()])
            .unwrap(),
    )
    .unwrap();
    assert!(plain.join("notes.txt").exists() && !plain.join(".DS_Store").exists());
    let full = parent_path.join("full");
    assert_success(
        &vault
            .run(&[
                "export",
                "--target",
                full.to_str().unwrap(),
                "--include-local-only",
            ])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(std::fs::read(full.join(".DS_Store")).unwrap(), b"local");
}
