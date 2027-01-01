//! Raw-key object commands keep binary identifiers separate from file paths.

use super::{TestVault, assert_success};

#[test]
fn object_commands_round_trip_binary_keys_and_bytes_across_processes() {
    let fixture = TestVault::new().unwrap();
    let source = fixture.path.parent().unwrap().join("object-body.bin");
    let body = (0..70000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    std::fs::write(&source, &body).unwrap();
    let key = "YQAvYg==";
    let put = fixture
        .run(&[
            "object",
            "put",
            "--key-base64",
            key,
            "--source",
            source.to_str().unwrap(),
        ])
        .unwrap();
    assert_success(&put).unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&put.stdout).unwrap();
    let head = fixture
        .run(&["object", "head", "--key-base64", key])
        .unwrap();
    assert_success(&head).unwrap();
    let head: serde_json::Value = serde_json::from_slice(&head.stdout).unwrap();
    assert_eq!(head["key_base64"], key);
    assert_eq!(head["file_id"], receipt["file_id"]);
    assert_eq!(head["version_id"], receipt["version_id"]);
    assert_eq!(head["size_bytes"], body.len());
    assert_eq!(head["content_type"], "application/octet-stream");
    assert!(
        head["mtime_epoch_ns"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .is_ok()
    );
    let read = fixture
        .run(&["object", "get", "--key-base64", key])
        .unwrap();
    assert_success(&read).unwrap();
    assert_eq!(read.stdout, body);
    let list = fixture.run(&["object", "list"]).unwrap();
    assert_success(&list).unwrap();
    let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0], head);
    let files = fixture.run(&["list"]).unwrap();
    assert_success(&files).unwrap();
    assert!(!String::from_utf8_lossy(&files.stdout).contains(key));
    let put = fixture
        .run(&[
            "object",
            "put",
            "--key-base64",
            key,
            "--source",
            source.to_str().unwrap(),
        ])
        .unwrap();
    assert_success(&put).unwrap();
    let second: serde_json::Value = serde_json::from_slice(&put.stdout).unwrap();
    assert_eq!(second["file_id"], receipt["file_id"]);
    assert_ne!(second["version_id"], receipt["version_id"]);
    assert_success(
        &fixture
            .run(&["object", "delete", "--key-base64", key])
            .unwrap(),
    )
    .unwrap();
    let absent = fixture
        .run(&["object", "head", "--key-base64", key])
        .unwrap();
    assert!(!absent.status.success());
    assert!(absent.stdout.is_empty());
    let list = fixture.run(&["object", "list"]).unwrap();
    assert_success(&list).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&list.stdout).unwrap(),
        serde_json::json!([])
    );
}

#[test]
fn object_key_validation_precedes_vault_access_and_password_prompt() {
    for key in ["", "YQ", "YR==", "YQ==\n", "!!!!"] {
        let output = super::run_cipherfs_command(
            &[
                "object",
                "head",
                "--vault",
                "/not-a-cipherfs-vault",
                "--key-base64",
                key,
            ],
            None,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        // Argument errors are reported by code alone; argv is never echoed.
        let stderr = String::from_utf8_lossy(&output.stderr);
        let error: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
        assert_eq!(error["error"]["code"], "invalid_argument", "{stderr}");
        assert!(key.len() < 2 || !stderr.contains(key), "{stderr}");
    }
}

#[test]
fn object_stdin_handles_maximum_binary_key_and_an_empty_body() {
    use base64::Engine;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let fixture = TestVault::new().unwrap();
    let key = base64::engine::general_purpose::STANDARD.encode([0xff; 1024]);
    let mut child = Command::new(super::cipherfs_bin())
        .args([
            "object",
            "put",
            "--vault",
            &fixture.path_str(),
            "--key-base64",
            &key,
        ])
        .env("CIPHERFS_PASSWORD_SECRET", &fixture.password)
        .env("TOKIO_WORKER_THREADS", "2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"stdin\0body")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_success(&output).unwrap();
    let read = fixture
        .run(&["object", "get", "--key-base64", &key])
        .unwrap();
    assert_success(&read).unwrap();
    assert_eq!(read.stdout, b"stdin\0body");
    let empty = fixture
        .run(&["object", "put", "--key-base64", &key])
        .unwrap();
    assert_success(&empty).unwrap();
    let read = fixture
        .run(&["object", "get", "--key-base64", &key])
        .unwrap();
    assert_success(&read).unwrap();
    assert!(read.stdout.is_empty());
    let too_long = base64::engine::general_purpose::STANDARD.encode([0xff; 1025]);
    let invalid = fixture
        .run(&["object", "head", "--key-base64", &too_long])
        .unwrap();
    assert_eq!(invalid.status.code(), Some(1));
}
