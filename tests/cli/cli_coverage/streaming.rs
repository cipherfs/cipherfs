//! Real CLI streaming regressions across storage boundaries and failure paths.

use super::{TestVault, assert_failure, assert_success, cipherfs_bin};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::process::{Command, Output, Stdio};

fn vault_command(vault: &TestVault, arguments: &[&str]) -> Command {
    let mut command = Command::new(cipherfs_bin());
    command.args(arguments);
    command.args(["--vault", vault.path.to_str().unwrap()]);
    command.env("CIPHERFS_PASSWORD_SECRET", &vault.password);
    command.env("TOKIO_WORKER_THREADS", "2");
    command
}

fn import_stdin(vault: &TestVault, arguments: &[&str], content: &[u8]) -> Output {
    let mut child = vault_command(vault, arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(content).unwrap();
    child.wait_with_output().unwrap()
}

#[cfg(unix)]
#[test]
fn named_pipe_file_inputs_fail_without_waiting_for_a_writer() {
    use std::time::{Duration, Instant};

    let vault = TestVault::new().unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "/previous", "--content", "unchanged"])
            .unwrap(),
    )
    .unwrap();
    let fifo = vault.path.join("../input.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let fifo_argument = fifo.to_str().unwrap();
    let vault_argument = vault.path.to_str().unwrap();
    for arguments in [vec![
        "put",
        "--source",
        fifo_argument,
        "--target",
        "/previous",
        "--vault",
        vault_argument,
    ]] {
        let mut child = Command::new(cipherfs_bin())
            .args(arguments)
            .env("CIPHERFS_PASSWORD_SECRET", &vault.password)
            .env("TOKIO_WORKER_THREADS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("regular file input blocked while opening a named pipe");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let failed = child.wait_with_output().unwrap();
        assert_failure(&failed).unwrap();
        assert!(failed.stdout.is_empty());
    }
    let previous = vault.run(&["read", "--path", "/previous"]).unwrap();
    assert_success(&previous).unwrap();
    assert_eq!(previous.stdout, b"unchanged");
}

#[test]
fn import_export_boundaries_preserve_binary_bytes_and_previous_destination() {
    let vault = TestVault::new().unwrap();
    let source = vault.path.join("../source.bin");
    let destination = vault.path.join("../export.bin");
    for size_bytes in [0, 4096 - 1, 4096, 65536, 65536 + 1] {
        let bytes: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        fs::write(&source, &bytes).unwrap();
        assert_success(
            &vault
                .run(&[
                    "put",
                    "--source",
                    source.to_str().unwrap(),
                    "--target",
                    "/boundary.bin",
                ])
                .unwrap(),
        )
        .unwrap();
        fs::write(&destination, b"previous destination").unwrap();
        assert_success(
            &vault
                .run(&[
                    "get",
                    "--source",
                    "/boundary.bin",
                    "--target",
                    destination.to_str().unwrap(),
                ])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(fs::read(&destination).unwrap(), bytes);
        let raw = vault.run(&["read", "--path", "/boundary.bin"]).unwrap();
        assert_success(&raw).unwrap();
        assert_eq!(
            raw.stdout, bytes,
            "read must not transform binary bytes or add a newline"
        );
        let exported_stdout = vault
            .run(&["get", "--source", "/boundary.bin", "--target", "-"])
            .unwrap();
        assert_success(&exported_stdout).unwrap();
        assert_eq!(exported_stdout.stdout, bytes);
    }
    let previous = fs::read(&destination).unwrap();
    let output = vault
        .run(&[
            "get",
            "--source",
            "/missing",
            "--target",
            destination.to_str().unwrap(),
        ])
        .unwrap();
    assert_failure(&output).unwrap();
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&destination).unwrap(), previous);
    assert!(
        fs::read_dir(destination.parent().unwrap())
            .unwrap()
            .all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".cipherfs-export-")
            })
    );
}

#[test]
fn stdin_write_and_import_preserve_binary_content() {
    let vault = TestVault::new().unwrap();
    let bytes: Vec<_> = (0..65536 + 1).map(|index| (index % 251) as u8).collect();
    for command in [
        vec!["write", "--path", "/stdin.bin"],
        vec!["put", "--source", "-", "--target", "/stdin.bin"],
    ] {
        assert_success(&import_stdin(&vault, &command, &bytes)).unwrap();
        let output = vault.run(&["read", "--path", "/stdin.bin"]).unwrap();
        assert_success(&output).unwrap();
        assert_eq!(output.stdout, bytes);
    }
}

#[test]
fn corrupt_encrypted_content_never_overwrites_an_export_destination() {
    let vault = TestVault::new().unwrap();
    let source = vault.path.join("../source.bin");
    File::create(&source)
        .unwrap()
        .set_len((65536 + 1) as u64)
        .unwrap();
    assert_success(
        &vault
            .run(&[
                "put",
                "--source",
                source.to_str().unwrap(),
                "--target",
                "/corrupt.bin/",
            ])
            .unwrap(),
    )
    .unwrap();
    fn corrupt_packs(directory: &std::path::Path) -> usize {
        if !directory.is_dir() {
            return 0;
        }
        let mut corrupted = 0;
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                corrupted += corrupt_packs(&path);
            } else {
                let mut bytes = fs::read(&path).unwrap();
                bytes[0] ^= 1;
                fs::write(&path, bytes).unwrap();
                corrupted += 1;
            }
        }
        corrupted
    }
    let corrupted_objects =
        corrupt_packs(&vault.path.join("staging")) + corrupt_packs(&vault.path.join("storage/p"));
    assert!(corrupted_objects > 0);
    let destination = vault.path.join("../previous.bin");
    fs::write(&destination, b"keep previous plaintext").unwrap();
    let output = vault
        .run(&[
            "get",
            "--source",
            "/corrupt.bin/",
            "--target",
            destination.to_str().unwrap(),
        ])
        .unwrap();
    assert_failure(&output).unwrap();
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&destination).unwrap(), b"keep previous plaintext");
    let check = vault.run(&["maintenance", "check", "--deep"]).unwrap();
    assert_failure(&check).unwrap();
    assert!(!String::from_utf8_lossy(&check.stdout).contains("✅"));
}

#[cfg(unix)]
#[test]
fn export_refuses_symlinks_readonly_and_keeps_plaintext_private() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let vault = TestVault::new().unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "/file", "--content", "new plaintext"])
            .unwrap(),
    )
    .unwrap();
    let victim = vault.path.join("../victim");
    fs::write(&victim, b"previous plaintext").unwrap();
    let link = vault.path.join("../link");
    symlink(&victim, &link).unwrap();
    assert_failure(
        &vault
            .run(&[
                "get",
                "--source",
                "/file",
                "--target",
                link.to_str().unwrap(),
            ])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"previous plaintext");
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o400)).unwrap();
    assert_failure(
        &vault
            .run(&[
                "get",
                "--source",
                "/file",
                "--target",
                victim.to_str().unwrap(),
            ])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"previous plaintext");
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o640)).unwrap();
    assert_success(
        &vault
            .run(&[
                "get",
                "--source",
                "/file",
                "--target",
                victim.to_str().unwrap(),
            ])
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn raw_read_reports_failure_when_stdout_closes_after_a_prefix() {
    let vault = TestVault::new().unwrap();
    let source = vault.path.join("../source.bin");
    File::create(&source)
        .unwrap()
        .set_len(8 * 1024 * 1024)
        .unwrap();
    assert_success(
        &vault
            .run(&[
                "put",
                "--source",
                source.to_str().unwrap(),
                "--target",
                "/stdout-failure",
            ])
            .unwrap(),
    )
    .unwrap();
    let mut child = vault_command(&vault, &["read", "--path", "/stdout-failure"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdout.take().unwrap();
    let mut prefix = [1; 100];
    pipe.read_exact(&mut prefix).unwrap();
    assert_eq!(prefix, [0; 100]);
    drop(pipe);
    let output = child.wait_with_output().unwrap();
    assert_failure(&output).unwrap();
    assert!(!String::from_utf8_lossy(&output.stderr).contains("✅"));
}

#[test]
fn credential_canaries_do_not_appear_in_help_or_errors() {
    let canary = "cipherfs-credential-redaction-canary";
    for arguments in [
        vec!["sync", "s3-upload", "--help"],
        vec!["sync", "s3-download", "--help"],
        vec![
            "sync",
            "s3-upload",
            "--vault",
            "/unused",
            "--bucket",
            "test",
        ],
    ] {
        let output = Command::new(cipherfs_bin())
            .args(arguments)
            .env("AWS_ACCESS_KEY_ID", canary)
            .env("AWS_SECRET_ACCESS_KEY", canary)
            .env("CIPHERFS_PASSWORD_SECRET", canary)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains(canary));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(canary));
    }
}

#[cfg(target_os = "linux")]
fn run_and_measure_peak_memory(mut command: Command, log: &std::path::Path) -> (Output, u64) {
    command.stderr(File::create(log).unwrap());
    let mut child = command.spawn().unwrap();
    let status_path = format!("/proc/{}/status", child.id());
    let mut peak_memory_kib = 0;
    let status = loop {
        if let Ok(status) = fs::read_to_string(&status_path) {
            if let Some(line) = status.lines().find(|line| line.starts_with("VmHWM:")) {
                peak_memory_kib =
                    peak_memory_kib.max(line.split_whitespace().nth(1).unwrap().parse().unwrap());
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    (
        Output {
            status,
            stdout: Vec::new(),
            stderr: fs::read(log).unwrap(),
        },
        peak_memory_kib,
    )
}

#[cfg(target_os = "linux")]
#[test]
fn large_import_export_and_read_keep_content_memory_bounded() {
    const SIZE_BYTES: u64 = 320 * 1024 * 1024;
    const MAX_MEMORY_KIB: u64 = 256 * 1024;
    let vault = TestVault::new().unwrap();
    let source = vault.path.join("../large-source");
    let exported = vault.path.join("../large-export");
    let read_output = vault.path.join("../large-read");
    let log = vault.path.join("../memory-test.log");
    File::create(&source).unwrap().set_len(SIZE_BYTES).unwrap();
    let mut put = vault_command(
        &vault,
        &[
            "put",
            "--source",
            source.to_str().unwrap(),
            "--target",
            "/large",
        ],
    );
    put.stdout(Stdio::null());
    let mut get = vault_command(
        &vault,
        &[
            "get",
            "--source",
            "/large",
            "--target",
            exported.to_str().unwrap(),
        ],
    );
    get.stdout(Stdio::null());
    let mut read = vault_command(&vault, &["read", "--path", "/large"]);
    read.stdout(File::create(&read_output).unwrap());
    for (operation, command) in [("put", put), ("get", get), ("read", read)] {
        let (output, peak_memory_kib) = run_and_measure_peak_memory(command, &log);
        assert_success(&output).unwrap();
        assert!(peak_memory_kib > 0, "failed to observe {operation} memory");
        assert!(
            peak_memory_kib < MAX_MEMORY_KIB,
            "{operation} used {peak_memory_kib} KiB for a {SIZE_BYTES}-byte file"
        );
    }
    for path in [&exported, &read_output] {
        assert_eq!(fs::metadata(path).unwrap().len(), SIZE_BYTES);
        let mut input = File::open(path).unwrap();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let count = input.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            assert!(buffer[..count].iter().all(|&byte| byte == 0));
        }
    }
}

#[test]
fn raw_read_byte_ranges_preserve_binary_bytes_and_clip_at_eof() {
    let vault = TestVault::new().unwrap();
    let bytes: Vec<_> = (0..8193).map(|index| (index % 256) as u8).collect();
    let source = vault.path.join("../range-source.bin");
    fs::write(&source, &bytes).unwrap();
    assert_success(
        &vault
            .run(&[
                "put",
                "--source",
                source.to_str().unwrap(),
                "--target",
                "/binary-range",
            ])
            .unwrap(),
    )
    .unwrap();
    for (offset_bytes, length_bytes) in [(253usize, 11usize), (8190, 100), (9000, 10), (0, 0)] {
        let output = vault
            .run(&[
                "read",
                "--path",
                "/binary-range",
                "--offset-bytes",
                &offset_bytes.to_string(),
                "--length-bytes",
                &length_bytes.to_string(),
            ])
            .unwrap();
        assert_success(&output).unwrap();
        let start = offset_bytes.min(bytes.len());
        let end = offset_bytes.saturating_add(length_bytes).min(bytes.len());
        assert_eq!(output.stdout, bytes[start..end]);
    }
    let tail = vault
        .run(&["read", "--path", "/binary-range", "--offset-bytes", "8189"])
        .unwrap();
    assert_success(&tail).unwrap();
    assert_eq!(tail.stdout, bytes[8189..]);
}
