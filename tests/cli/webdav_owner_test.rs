#![cfg(all(feature = "webdav", any(unix, windows)))]
//! Real CLI process over the actual owner socket and authenticated DAV service.
use cipherfs::core::Vault;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "synthetic-cli-webdav-vault-password";
const WAIT: Duration = Duration::from_secs(90);
struct OwnedChild(Option<Child>);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cipherfs"));
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        command.env_remove(name);
    }
    command
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}
fn run(arguments: &[&str], private_input: Option<&[u8]>) -> TestResult<Vec<u8>> {
    let mut command = command();
    command.args(arguments);
    let mut child = OwnedChild(Some(command.spawn()?));
    if let Some(input) = private_input {
        child
            .0
            .as_mut()
            .ok_or("child missing")?
            .stdin
            .as_mut()
            .ok_or("stdin missing")?
            .write_all(input)?;
    }
    drop(child.0.as_mut().ok_or("child missing")?.stdin.take());
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.0.as_mut().ok_or("child missing")?.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err("owned CLI deadline expired".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut completed = child.0.take().ok_or("child missing")?;
    let mut output = Vec::new();
    completed
        .stdout
        .take()
        .ok_or("stdout missing")?
        .take(65537)
        .read_to_end(&mut output)?;
    let mut error = Vec::new();
    completed
        .stderr
        .take()
        .ok_or("stderr missing")?
        .take(65537)
        .read_to_end(&mut error)?;
    assert!(output.len() <= 65536 && error.len() <= 65536);
    assert!(status.success(), "real CLI operation failed");
    assert!(
        !output
            .windows(b"synthetic-webdav-password".len())
            .any(|window| window == b"synthetic-webdav-password")
    );
    assert!(
        !error
            .windows(b"synthetic-webdav-password".len())
            .any(|window| window == b"synthetic-webdav-password")
    );
    Ok(output)
}
fn ready_endpoint() -> TestResult<String> {
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(std::env::var_os(name).is_none());
    }
    let ready =
        std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH").ok_or("real DAV fixture missing")?;
    let mut bytes = Vec::new();
    std::fs::File::open(ready)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 4096);
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    Ok(format!("{}closure-cli/", ready.endpoint_url))
}
#[test]
fn same_owner_cli_add_and_sync_use_private_stdin_basic_credentials() -> TestResult {
    let endpoint = ready_endpoint()?;
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    vault.write_file("proof", b"actual CLI WebDAV payload")?;
    vault.close()?;
    let path_text = path.to_str().ok_or("path must be UTF-8")?;
    let mut owner_command = command();
    owner_command
        .args(["serve", "--vault", path_text])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut owner = OwnedChild(Some(owner_command.spawn()?));
    // Discovery is published while sealed; wait for authenticated readiness,
    // as the other real-owner fixtures do, before sending store operations.
    let stdout = owner
        .0
        .as_mut()
        .ok_or("owner missing")?
        .stdout
        .take()
        .ok_or("owner stdout missing")?;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ready = BufReader::new(stdout)
            .lines()
            .any(|line| line.is_ok_and(|line| line == "LOCAL_API_READY"));
        let _ = send.send(ready);
    });
    assert!(receive.recv_timeout(WAIT)?, "owner failed before readiness");
    let deadline = Instant::now() + WAIT;
    let lease = loop {
        if owner
            .0
            .as_mut()
            .ok_or("owner missing")?
            .try_wait()?
            .is_some()
        {
            return Err("actual owner exited before readiness".into());
        }
        if let Some(info) = cipherfs::core::read_owner(&path)? {
            if info.endpoint.is_some() {
                break info.lease_id;
            }
        }
        if Instant::now() >= deadline {
            return Err("actual owner readiness deadline expired".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    run(
        &[
            "store",
            "add",
            "webdav",
            "--vault",
            path_text,
            "--endpoint-url",
            &endpoint,
        ],
        Some(b"synthetic-webdav-user\nsynthetic-webdav-password\n"),
    )?;
    assert_eq!(
        cipherfs::core::read_owner(&path)?
            .ok_or("owner missing")?
            .lease_id,
        lease
    );
    let output = run(
        &[
            "sync",
            "webdav",
            "--vault",
            path_text,
            "--endpoint-url",
            &endpoint,
        ],
        None,
    )?;
    assert!(std::str::from_utf8(&output)?.contains("uploaded_segments_count"));
    // A real successful ACK is required; no EOF is accepted as closing success.
    let runtime = tokio::runtime::Runtime::new()?;
    let client =
        cipherfs::serve::local_api::LocalClient::discover(&path)?.ok_or("owner missing")?;
    runtime.block_on(client.json("POST", "/vault/lock", Some(serde_json::json!({}))))?;
    let reopened = Vault::open(Path::new(path_text), PASSWORD)?;
    assert_eq!(reopened.read_file("proof")?, b"actual CLI WebDAV payload");
    assert!(reopened.stores()?.iter().any(|store|matches!(&store.location,cipherfs::core::storage::StoreLocation::WebDav{endpoint_url} if endpoint_url==&endpoint)));
    reopened.close()?;
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = owner.0.as_mut().ok_or("owner missing")?.try_wait()? {
            assert!(status.success());
            break;
        }
        if Instant::now() >= deadline {
            return Err("owner did not drain".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    owner.0.take();
    Ok(())
}
