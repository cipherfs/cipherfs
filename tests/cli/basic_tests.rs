//! Basic CLI integration tests exercise the binary Cargo built for this run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn command(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cipherfs"));
    command.args(arguments);
    command.env("CIPHERFS_PASSWORD_SECRET", "test_password_12345");
    command.env("TOKIO_WORKER_THREADS", "2");
    command.stdin(Stdio::null());
    command
}

fn run(arguments: &[&str]) -> Output {
    let output = command(arguments).output().unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn run_in_vault(vault: &Path, arguments: &[&str]) -> Output {
    let mut arguments = arguments.to_vec();
    arguments.extend(["--vault", vault.to_str().unwrap()]);
    run(&arguments)
}

fn create_test_vault() -> TempDir {
    let vault = tempfile::tempdir().unwrap();
    run(&["init", "--path", vault.path().to_str().unwrap()]);
    vault
}

#[test]
fn test_init_vault() {
    let vault = create_test_vault();
    assert!(vault.path().join("metadata.redb").is_file());
    assert!(!vault.path().join("storage/chunks").exists());
}

#[test]
fn test_write_and_read_file() {
    let vault = create_test_vault();
    run_in_vault(
        vault.path(),
        &[
            "write",
            "--path",
            "/test.txt",
            "--content",
            "Hello, CipherFS!",
        ],
    );
    let output = run_in_vault(vault.path(), &["read", "--path", "/test.txt"]);
    assert_eq!(output.stdout, b"Hello, CipherFS!");
}

#[test]
fn test_list_files() {
    let vault = create_test_vault();
    for index in 1..=3 {
        run_in_vault(
            vault.path(),
            &[
                "write",
                "--path",
                &format!("/file{index}.txt"),
                "--content",
                "content",
            ],
        );
    }
    let output = run_in_vault(vault.path(), &["list", "--path", "/"]);
    let content = String::from_utf8(output.stdout).unwrap();
    for index in 1..=3 {
        assert!(content.contains(&format!("file{index}.txt")));
    }
}

#[test]
fn test_put_and_get() {
    let vault = create_test_vault();
    let source = vault.path().join("source.bin");
    let destination = vault.path().join("export.bin");
    let content = b"binary\0\xff content";
    fs::write(&source, content).unwrap();
    run_in_vault(
        vault.path(),
        &[
            "put",
            "--source",
            source.to_str().unwrap(),
            "--target",
            "/uploaded",
        ],
    );
    run_in_vault(
        vault.path(),
        &[
            "get",
            "--source",
            "/uploaded",
            "--target",
            destination.to_str().unwrap(),
        ],
    );
    assert_eq!(fs::read(destination).unwrap(), content);
}

#[test]
fn test_copy_file() {
    let vault = create_test_vault();
    run_in_vault(
        vault.path(),
        &["write", "--path", "/original", "--content", "copy content"],
    );
    run_in_vault(
        vault.path(),
        &["copy", "--source", "/original", "--target", "/copy"],
    );
    for path in ["/original", "/copy"] {
        assert_eq!(
            run_in_vault(vault.path(), &["read", "--path", path]).stdout,
            b"copy content"
        );
    }
}

#[test]
fn test_move_file() {
    let vault = create_test_vault();
    run_in_vault(
        vault.path(),
        &["write", "--path", "/old", "--content", "move content"],
    );
    run_in_vault(
        vault.path(),
        &["move", "--source", "/old", "--target", "/new"],
    );
    assert_eq!(
        run_in_vault(vault.path(), &["read", "--path", "/new"]).stdout,
        b"move content"
    );
    let output = command(&[
        "read",
        "--path",
        "/old",
        "--vault",
        vault.path().to_str().unwrap(),
    ])
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn test_delete_and_restore_from_trash() {
    let vault = create_test_vault();
    run_in_vault(
        vault.path(),
        &[
            "write",
            "--path",
            "/recover",
            "--content",
            "recover content",
        ],
    );
    run_in_vault(vault.path(), &["delete", "--path", "/recover"]);
    let deleted = run_in_vault(vault.path(), &["trash", "list"]);
    assert!(
        String::from_utf8(deleted.stdout)
            .unwrap()
            .contains("recover")
    );
    run_in_vault(vault.path(), &["trash", "restore", "--prefix", "/recover"]);
    assert_eq!(
        run_in_vault(vault.path(), &["read", "--path", "/recover"]).stdout,
        b"recover content"
    );
}

#[test]
fn test_status() {
    let vault = create_test_vault();
    let status = run_in_vault(vault.path(), &["status"]);
    assert!(
        String::from_utf8(status.stdout)
            .unwrap()
            .contains("Total: 0")
    );
}

#[test]
fn audit_cli_preserves_verified_file_pages_between_owners_and_cache_clear_invalidates_them() {
    use cipherfs::core::{Vault, audit::*};
    let directory = tempfile::tempdir().unwrap();
    let vault_path = directory.path().join("v");
    let vault = Vault::create(&vault_path, "test_password_12345").unwrap();
    vault
        .write_file("PRIVATE_CLI_PATH_CANARY", b"PRIVATE_CLI_BODY_CANARY")
        .unwrap();
    let info = vault.get_file_info("PRIVATE_CLI_PATH_CANARY").unwrap();
    let mut config = vault.audit_config().unwrap();
    config
        .mode_overrides
        .insert(AuditEntryPoint::Cli, AuditMode::Required);
    vault.set_audit_config(config).unwrap();
    vault.close().unwrap();
    for _ in 0..2 {
        assert_eq!(
            run_in_vault(&vault_path, &["read", "--path", "PRIVATE_CLI_PATH_CANARY"]).stdout,
            b"PRIVATE_CLI_BODY_CANARY"
        );
    }
    let output = run_in_vault(
        &vault_path,
        &[
            "audit",
            "file",
            &info.file.to_string(),
            "--limit-count",
            "1",
        ],
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    let page: AuditQueryPage = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].file_id, Some(info.file));
    let cursor = page
        .next
        .expect("two independent streamed reads have two finishes");
    let snapshot = cursor.snapshot_id.to_string();
    let offset = cursor.offset_count.to_string();
    let args = [
        "audit",
        "page",
        "--snapshot-id",
        &snapshot,
        "--offset-count",
        &offset,
        "--limit-count",
        "1",
    ];
    let next: AuditQueryPage =
        serde_json::from_slice(&run_in_vault(&vault_path, &args).stdout).unwrap();
    assert_eq!(next.events[0].version_id, Some(info.version));
    assert!(next.coverage.iter().all(|c| !c.remote_tail_confirmed));
    run_in_vault(&vault_path, &["audit", "clear-cache"]);
    let mut arguments = args.to_vec();
    arguments.extend(["--vault", vault_path.to_str().unwrap()]);
    assert!(!command(&arguments).output().unwrap().status.success());
}

#[test]
fn full_storage_cli_initializes_and_maintains_dedicated_volumes() {
    let root = tempfile::tempdir().unwrap();
    let vault = root.path().join("vault");
    let volumes: Vec<_> = (0..11)
        .map(|index| {
            let path = root.path().join(format!("disk-{index}"));
            fs::create_dir(&path).unwrap();
            path
        })
        .collect();
    let mut args = vec![
        "init",
        "--path",
        vault.to_str().unwrap(),
        "--no-format-files",
        "--copies-count",
        "1",
    ];
    for volume in &volumes[..10] {
        args.extend(["--full-storage-volume", volume.to_str().unwrap()]);
    }
    run(&args);
    run_in_vault(&vault, &["full-storage", "repair"]);
    run_in_vault(
        &vault,
        &[
            "full-storage",
            "add",
            "--volume",
            volumes[10].to_str().unwrap(),
        ],
    );
    run_in_vault(
        &vault,
        &[
            "full-storage",
            "drain",
            "--volume",
            volumes[0].to_str().unwrap(),
        ],
    );
    assert!(vault.join("metadata.redb").is_file());
    for volume in &volumes {
        assert!(fs::read_dir(volume).unwrap().next().is_some());
    }
}

#[test]
fn full_storage_cli_rejects_impossible_copies_before_creating_vault() {
    let root = tempfile::tempdir().unwrap();
    let volume = root.path().join("volume");
    fs::create_dir(&volume).unwrap();
    let vault = root.path().join("vault");
    let output = command(&[
        "init",
        "--path",
        vault.to_str().unwrap(),
        "--copies-count",
        "2",
        "--full-storage-volume",
        volume.to_str().unwrap(),
    ])
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert!(!vault.exists());
    assert!(fs::read_dir(volume).unwrap().next().is_none());
}

#[cfg(feature = "sync")]
#[test]
fn full_storage_cli_rebuilds_identity_with_one_volume_missing() {
    let root = tempfile::tempdir().unwrap();
    let vault = root.path().join("vault");
    let rebuilt = root.path().join("rebuilt");
    let key = root.path().join("recovery-key");
    let first = root.path().join("first");
    let second = root.path().join("second");
    for path in [&first, &second] {
        fs::create_dir(path).unwrap();
    }
    let initialized = run(&[
        "init",
        "--path",
        vault.to_str().unwrap(),
        "--no-format-files",
        "--recovery-key-path",
        key.to_str().unwrap(),
        "--full-storage-volume",
        first.to_str().unwrap(),
        "--full-storage-volume",
        second.to_str().unwrap(),
    ]);
    let secret = fs::read_to_string(&key).unwrap();
    assert!(!String::from_utf8_lossy(&initialized.stdout).contains(&secret));
    let original = cipherfs::core::Vault::open(&vault, "test_password_12345").unwrap();
    original
        .write_file("surviving.txt", b"held on the surviving volume")
        .unwrap();
    original.flush_remote_pack(true).unwrap();
    original.flush_pending_records().unwrap();
    original.flush_full_storage().unwrap();
    let (online, offline) = if first.join("p").exists() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    let original_id = original.device_id().unwrap();
    original.close().unwrap();
    let info = root.path().join("init-info.json");
    fs::copy(vault.join("init-info.json"), &info).unwrap();
    fs::remove_dir_all(&vault).unwrap();
    fs::rename(offline, root.path().join("offline")).unwrap();
    run(&[
        "full-storage",
        "rebuild",
        "--vault",
        rebuilt.to_str().unwrap(),
        "--init-info",
        info.to_str().unwrap(),
        "--recovery-key-path",
        key.to_str().unwrap(),
        "--volume",
        online.to_str().unwrap(),
    ]);
    let recovered = cipherfs::core::Vault::open(&rebuilt, "test_password_12345").unwrap();
    assert_ne!(recovered.device_id().unwrap(), original_id);
    assert_eq!(recovered.role().unwrap(), cipherfs::core::Role::Full);
    assert!(recovered.stores().unwrap().is_empty());
    assert_eq!(
        recovered.read_file("surviving.txt").unwrap(),
        b"held on the surviving volume"
    );
    recovered.close().unwrap();
}

#[cfg(feature = "serve")]
#[test]
fn full_storage_cli_initializes_the_layout_declared_in_serve_config() {
    let root = tempfile::tempdir().unwrap();
    let vault = root.path().join("vault");
    let disk = root.path().join("disk");
    let config = root.path().join("serve.json");
    fs::create_dir(&disk).unwrap();
    fs::write(
        &config,
        serde_json::json!({"vaults":[{
            "name":"test","vault_path":vault,
            "full_storage":{"volume_paths":[disk],"copies_count":1}
        }]})
        .to_string(),
    )
    .unwrap();
    run(&[
        "init",
        "--config",
        config.to_str().unwrap(),
        "--vault-name",
        "test",
        "--no-format-files",
    ]);
    assert!(disk.join("cipherfs-volume.json").is_file());
    assert!(!vault.join("storage/cipherfs-volume.json").exists());
}

#[test]
fn afdata_diagnostics_do_not_echo_untrusted_arguments() {
    let output = command(&["completion", "--shell", "user-input-canary"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let diagnostics = String::from_utf8(output.stderr).unwrap();
    assert!(!diagnostics.contains("user-input-canary"));
    assert!(diagnostics.contains("Unsupported shell type"));
}

#[test]
fn afdata_machine_help_version_and_argument_errors() {
    for (args, code) in [
        (&["help", "file", "list"][..], "help"),
        (&["file", "list", "--help"][..], "help"),
        (&["--version"][..], "version"),
    ] {
        let event: serde_json::Value = serde_json::from_slice(&run(args).stdout).unwrap();
        agent_first_data::validate_protocol_event(&event).unwrap();
        assert_eq!(event["result"]["code"], code);
        if code == "help" {
            assert_eq!(
                event["result"]["help"]["$schema"],
                agent_first_data::cli::CLI_HELP_SCHEMA
            );
            assert!(event.pointer("/result/help/notes/--vault").is_some());
        }
    }
    let invalid = command(&["vault", "pair", "accept", "secret-canary"])
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("secret-canary"));
    let error: serde_json::Value = serde_json::from_slice(&invalid.stderr).unwrap();
    agent_first_data::validate_protocol_event(&error).unwrap();
    assert_eq!(error["error"]["code"], "invalid_argument");
}

#[test]
fn afdata_vault_round_trip_keeps_secrets_and_raw_bytes_off_the_event_stream() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    fs::write(base.join("password"), "secret-canary").unwrap();
    let invoke = |args: &[&str]| {
        command(args)
            .current_dir(base)
            .env_remove("CIPHERFS_PASSWORD_SECRET")
            .args(["--password-secret-file", "password"])
            .output()
            .unwrap()
    };
    let refused = invoke(&["vault", "init", "--path", "vault", "--output", "json"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!base.join("vault").exists());
    fs::write(base.join("input"), b"\x00\xffdata\n").unwrap();
    for args in [
        &[
            "vault",
            "init",
            "--path",
            "vault",
            "--recovery-key-path",
            "key",
            "--no-format-files",
        ][..],
        &[
            "file", "put", "--vault", "vault", "--source", "input", "--target", "notes",
        ][..],
        &["file", "list", "--vault", "vault"][..],
    ] {
        let mut args = args.to_vec();
        args.extend(["--output", "json", "--output-to", "stdout"]);
        let output = invoke(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("secret-canary"));
        assert!(!text.contains(fs::read_to_string(base.join("key")).unwrap().trim()));
        let events: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        agent_first_data::validate_protocol_stream(&events).unwrap();
        if args[1] == "list" {
            assert_eq!(
                events.last().unwrap()["result"]["data"]["entries"][0]["path"],
                "notes"
            );
        }
    }
    let read = invoke(&["file", "read", "--vault", "vault", "--path", "notes"]);
    assert!(read.status.success());
    assert_eq!(read.stdout, b"\x00\xffdata\n");
}
