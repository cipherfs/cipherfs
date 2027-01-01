//! Commands without an integrated control plane must fail before claiming success.
//! Commands that were never implemented are not offered at all.

use super::{TestVault, assert_failure, assert_output_contains};

#[test]
fn unsupported_commands_never_report_success() {
    let vault = TestVault::new().unwrap();
    let mut commands: Vec<Vec<&str>> = Vec::new();
    if !cfg!(feature = "iroh-p2p") {
        commands.push(vec!["sync", "p2p", "--mode", "server"]);
        commands.push(vec!["sync", "connect", "--peer", "invalid-node-address"]);
    }
    if !cfg!(feature = "s3") {
        commands.push(vec!["sync", "s3", "--bucket", "test-bucket"]);
    }
    if !cfg!(feature = "fuse") {
        commands.push(vec!["mount", "--mount-point", "/unused/cipherfs-mount"]);
    }
    for command in commands {
        let output = vault.run(&command).unwrap();
        assert_failure(&output).unwrap_or_else(|error| panic!("{command:?}: {error}"));
        assert!(
            output.stdout.is_empty(),
            "{command:?} emitted a success result"
        );
        assert_output_contains(&output, "is not available").unwrap();
    }
}

#[test]
fn unimplemented_commands_are_not_offered() {
    let vault = TestVault::new().unwrap();
    for command in [
        vec!["remote", "list"],
        vec!["daemon", "--action", "start"],
        vec!["snapshot", "--action", "list"],
        vec!["pool", "list"],
        vec!["lock"],
        vec!["maintenance", "start"],
        vec!["maintenance", "stop"],
        vec!["maintenance", "check", "--repair"],
        vec!["open", "list"],
    ] {
        let output = vault.run(&command).unwrap();
        assert_failure(&output).unwrap_or_else(|error| panic!("{command:?}: {error}"));
        assert!(output.stdout.is_empty(), "{command:?} emitted output");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let error: serde_json::Value =
            serde_json::from_str(stderr.trim()).unwrap_or_else(|_| panic!("{command:?}: {stderr}"));
        assert_eq!(error["error"]["code"], "invalid_argument", "{command:?}");
        let message = error["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.starts_with("Unknown command") || message.starts_with("Unknown argument"),
            "{command:?}: {stderr}"
        );
    }
}

#[test]
fn sync_requires_its_actual_arguments() {
    let vault = TestVault::new().unwrap();
    for command in [
        vec!["sync", "p2p", "--mode", "client"],
        vec!["sync", "p2p", "--mode", "invalid"],
        vec!["sync", "s3"],
        vec!["sync", "connect", "--peer", "invalid-node-address"],
    ] {
        let output = vault.run(&command).unwrap();
        assert_failure(&output).unwrap();
        assert!(output.stdout.is_empty());
    }
}
