//! Actual FUSE sessions supplied by a separate owner process.
#![cfg(all(unix, feature = "fuse"))]

use cipherfs::core::Vault;
use cipherfs::serve::local_api::LocalClient;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const PASSWORD: &str = "synthetic-owner-mount-password";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Owner(Child);
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(vault: &Path, arguments: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(arguments)
        .arg("--vault")
        .arg(vault)
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .stdin(Stdio::null())
        .output()?)
}
fn success(operation: &str, output: std::process::Output) -> Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("{operation}: {}", String::from_utf8_lossy(&output.stderr)).into())
    }
}
async fn reopened(path: &Path) -> Result<Vault> {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(vault) = Vault::open(path, PASSWORD) {
            return Ok(vault);
        }
        if Instant::now() >= until {
            return Err("Owner lease did not drain".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a real FUSE driver and mount privileges"]
async fn owner_mounts_share_the_lease_and_lock_drains_the_filesystem() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let mount = root.path().join("mount");
    Vault::create(&path, PASSWORD)?.close()?;
    let mut owner = Owner(
        Command::new(env!("CARGO_BIN_EXE_cipherfs"))
            .args(["serve", "--vault"])
            .arg(&path)
            .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let stdout = owner.0.stdout.take().ok_or("Missing owner output")?;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ready = BufReader::new(stdout)
            .lines()
            .any(|line| line.is_ok_and(|line| line == "LOCAL_API_READY"));
        let _ = send.send(ready);
    });
    assert!(receive.recv_timeout(Duration::from_secs(30))?);
    let before = cipherfs::core::read_owner(&path)?.ok_or("Owner discovery missing")?;
    success(
        "mount through the running owner",
        command(
            &path,
            &[
                "mount",
                "--mount-point",
                mount.to_str().ok_or("Mount path")?,
            ],
        )?,
    )?;
    let after = cipherfs::core::read_owner(&path)?.ok_or("Owner discovery missing after mount")?;
    assert_eq!(before.process_id, after.process_id);
    assert_eq!(before.lease_id, after.lease_id);
    std::fs::write(
        mount.join("mounted.bin"),
        b"written through the owner mount",
    )?;
    assert_eq!(
        command(&path, &["get", "--source", "mounted.bin", "--target", "-"])?.stdout,
        b"written through the owner mount"
    );
    let client = LocalClient::discover(&path)?.ok_or("Owner endpoint missing")?;
    client
        .json("POST", "/vault/lock", None)
        .await
        .map_err(|error| format!("lock the running owner: {error}"))?;
    let vault = reopened(&path).await?;
    assert_eq!(
        vault.read_file("mounted.bin")?,
        b"written through the owner mount"
    );
    assert!(!mount.join("mounted.bin").exists());
    vault.close()?;
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = owner.0.try_wait()? {
            assert!(status.success());
            break;
        }
        assert!(
            Instant::now() < until,
            "Local owner did not exit after lock"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Without an existing owner the mount child itself publishes the local API.
    success(
        "start the background mount owner",
        command(
            &path,
            &[
                "mount",
                "--mount-point",
                mount.to_str().ok_or("Mount path")?,
                "--background",
            ],
        )?,
    )?;
    assert!(LocalClient::discover(&path)?.is_some());
    std::fs::write(mount.join("background.bin"), b"background owner")?;
    success(
        "list through the background owner",
        command(&path, &["list"])?,
    )?;
    success(
        "unmount the background owner",
        command(
            &path,
            &[
                "mount",
                "--mount-point",
                mount.to_str().ok_or("Mount path")?,
                "--unmount",
            ],
        )?,
    )?;
    let vault = reopened(&path).await?;
    assert_eq!(vault.read_file("background.bin")?, b"background owner");
    assert!(!mount.join("background.bin").exists());
    vault.close()?;
    Ok(())
}
