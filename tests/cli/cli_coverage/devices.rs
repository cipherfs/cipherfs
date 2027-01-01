//! Real CLI recovery enrollment, revocation, and new-device pairing lifecycle.
use super::{assert_failure, assert_success, cipherfs_bin, run_cipherfs_command};
use cipherfs::core::{RecoveryKey, Vault};
use std::process::Command;

#[test]
fn store_reclaimer_commands_work_without_a_running_owner() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "pw").unwrap();
    let id = cipherfs::core::StoreId([37; 16]);
    vault
        .add_store(cipherfs::core::storage::StoreConfig::new(
            id,
            cipherfs::core::storage::StoreLocation::Directory {
                path: root.path().join("unused-store"),
                cloud_folder: false,
            },
        ))
        .unwrap();
    vault.close().unwrap();
    let id_text = id.to_string();
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cipherfs"))
            .args(args)
            .env("CIPHERFS_PASSWORD_SECRET", "pw")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let vault_path = path.to_str().unwrap();
    let set = invoke(&[
        "store",
        "set-credentials",
        "--id",
        &id_text,
        "--vault",
        vault_path,
        "--role",
        "reclaimer",
    ]);
    assert_success(&set).unwrap();
    let show = invoke(&["store", "show", &id_text, "--vault", vault_path]);
    assert_success(&show).unwrap();
    assert!(String::from_utf8_lossy(&show.stdout).contains("Reclaimer access: same_access"));
    let status = invoke(&["status", "--vault", vault_path]);
    assert_success(&status).unwrap();
    assert!(String::from_utf8_lossy(&status.stdout).contains("reclaimer access: same_access"));
    let preview = invoke(&["store", "reclaim", "--id", &id_text, "--vault", vault_path]);
    assert_success(&preview).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(report["gc"]["deleted_packs"], 0);
    assert!(!root.path().join("unused-store").exists());
    let writer = invoke(&[
        "store",
        "set-credentials",
        "--id",
        &id_text,
        "--vault",
        vault_path,
        "--role",
        "writer",
    ]);
    assert_failure(&writer).unwrap();
    assert!(String::from_utf8_lossy(&writer.stderr).contains("store add"));
    let clear = invoke(&[
        "store",
        "set-credentials",
        "--id",
        &id_text,
        "--vault",
        vault_path,
        "--role",
        "reclaimer",
        "--clear",
    ]);
    assert_success(&clear).unwrap();
    let apply = invoke(&[
        "store", "reclaim", "--id", &id_text, "--vault", vault_path, "--apply",
    ]);
    assert_failure(&apply).unwrap();
    assert!(!root.path().join("unused-store").exists());
}

fn disclosed_key(bytes: &[u8]) -> String {
    let output = String::from_utf8_lossy(bytes);
    let keys: Vec<_> = output
        .lines()
        .map(str::trim)
        .filter(|line| RecoveryKey::parse(line).is_ok())
        .collect();
    assert_eq!(keys.len(), 1, "exactly one recovery secret is disclosed");
    keys[0].to_owned()
}

#[test]
fn step6_cli_recovery_join_rotation_and_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("a");
    let store = temp.path().join("objects");
    std::fs::create_dir(&store).unwrap();
    let init =
        run_cipherfs_command(&["init", "--path", path.to_str().unwrap()], Some("pw")).unwrap();
    assert_success(&init).unwrap();
    let old_key = disclosed_key(&init.stdout);
    let invoke = |args: &[&str]| {
        let output = run_cipherfs_command(args, Some("pw")).unwrap();
        assert_success(&output).unwrap();
        output
    };
    invoke(&[
        "store",
        "add",
        "directory",
        "--dir",
        store.to_str().unwrap(),
        "--vault",
        path.to_str().unwrap(),
    ]);
    {
        let vault = Vault::open(&path, "pw").unwrap();
        vault
            .write_file("hello", b"recovery reads content")
            .unwrap();
    }
    invoke(&[
        "sync",
        "directory",
        "--store-dir",
        store.to_str().unwrap(),
        "--vault",
        path.to_str().unwrap(),
    ]);
    let joined = temp.path().join("b");
    let join = |destination: &std::path::Path, key: &str| {
        Command::new(cipherfs_bin())
            .args([
                "join",
                "--path",
                destination.to_str().unwrap(),
                "--init-info",
                path.join("init-info.json").to_str().unwrap(),
                "--recovery-key",
            ])
            .env("CIPHERFS_PASSWORD_SECRET", "own-password")
            .env("CIPHERFS_RECOVERY_KEY_SECRET", key)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let joined_output = join(&joined, &old_key);
    assert_success(&joined_output).unwrap();
    assert!(
        String::from_utf8_lossy(&joined_output.stdout)
            .contains("device management awaits sync confirmation from an existing device")
    );
    let device = {
        let vault = Vault::open(&joined, "own-password").unwrap();
        assert_eq!(vault.head("hello").unwrap().size, 22);
        assert!(
            vault
                .list_devices()
                .unwrap()
                .iter()
                .any(|device| device.is_self && device.recovery_pending)
        );
        vault.device_id().unwrap()
    };
    invoke(&[
        "sync",
        "directory",
        "--store-dir",
        store.to_str().unwrap(),
        "--vault",
        path.to_str().unwrap(),
    ]);
    let rotation = invoke(&["recovery", "rotate", "--vault", path.to_str().unwrap()]);
    let new_key = disclosed_key(&rotation.stdout);
    assert_ne!(new_key, old_key);
    invoke(&[
        "sync",
        "directory",
        "--store-dir",
        store.to_str().unwrap(),
        "--vault",
        path.to_str().unwrap(),
    ]);
    let denied_path = temp.path().join("old-key-denied");
    assert_failure(&join(&denied_path, &old_key)).unwrap();
    assert!(!denied_path.exists());
    let revoked = invoke(&[
        "devices",
        "revoke",
        &device.to_string(),
        "--vault",
        path.to_str().unwrap(),
    ]);
    assert!(String::from_utf8_lossy(&revoked.stdout).contains("rotate store credentials"));
    assert!(
        !Vault::open(&path, "pw")
            .unwrap()
            .is_member(&device)
            .unwrap()
    );
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn step6_cli_show_ticket_waits_for_consent_and_cancel_creates_no_vault() {
    use cipherfs::sync::RelayConfig;
    use cipherfs::sync::pairing::{PairTicket, PairingAcceptance};
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let temp = tempfile::tempdir().unwrap();
    let a = std::sync::Arc::new(Vault::create(temp.path().join("a"), "pw").unwrap());
    for cancelled in [true, false] {
        let path = temp
            .path()
            .join(if cancelled { "cancelled" } else { "joined" });
        let mut child = Command::new(cipherfs_bin())
            .args([
                "pair",
                "show-ticket",
                "--path",
                path.to_str().unwrap(),
                "--direct",
            ])
            .env("CIPHERFS_PASSWORD_SECRET", "own-password")
            .env("TOKIO_WORKER_THREADS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let acceptance = PairingAcceptance::connect(
            a.clone(),
            PairTicket::parse(line.trim()).unwrap(),
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains(acceptance.sas()));
        assert!(!path.join("metadata.redb").exists());
        assert_eq!(a.members().unwrap().len(), 1);
        if cancelled {
            drop(acceptance);
        } else {
            let sas = acceptance.sas().to_owned();
            acceptance.confirm(&sas).await.unwrap();
        }
        let result = tokio::task::spawn_blocking(move || child.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.success(), !cancelled);
        assert_eq!(path.join("metadata.redb").exists(), !cancelled);
    }
}
