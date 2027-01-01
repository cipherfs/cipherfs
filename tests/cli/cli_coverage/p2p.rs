//! Independent CLI processes exchange authenticated files over real QUIC.
#![cfg(all(feature = "iroh-p2p", unix))]
#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use super::{TestVault, assert_failure, assert_success, cipherfs_bin};
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct Server {
    child: Option<Child>,
    peer: String,
}

impl Server {
    fn start(vault: &TestVault) -> Self {
        let mut child = Command::new(cipherfs_bin())
            .args([
                "sync",
                "p2p",
                "--vault",
                &vault.path_str(),
                "--mode",
                "server",
                "--direct",
                "--port",
                "0",
                "--timeout-s",
                "45",
            ])
            .env("CIPHERFS_PASSWORD_SECRET", &vault.password)
            .env("TOKIO_WORKER_THREADS", "2")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut server = Self {
            child: Some(child),
            peer: String::new(),
        };
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = sender.send(result);
        });
        let peer = receiver
            .recv_timeout(Duration::from_secs(45))
            .expect("CLI server did not publish its real address")
            .unwrap();
        let address: Value = serde_json::from_str(peer.trim()).unwrap();
        assert!(address["node_id"].is_string());
        let parsed = cipherfs::sync::node_addr_from_json(peer.trim()).unwrap();
        assert_eq!(
            address["node_id"],
            cipherfs::sync::node_id_to_text(&parsed.node_id)
        );
        assert_eq!(address["node_id"].as_str().map(str::len), Some(52));
        assert!(
            peer.len() < 16_384,
            "CLI address must remain a bounded record"
        );
        server.peer = loopback_only(address);
        server
    }

    fn stop(&mut self) {
        let child = self.child.as_mut().unwrap();
        // SAFETY: this PID belongs to our unreaped, owned child process.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "owned CLI server did not shut down cleanly"
                );
                self.child = None;
                return;
            }
            assert!(Instant::now() < deadline, "owned CLI server failed to stop");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Keep the published identity but dial it over IPv4 loopback only. Every
/// host interface (VPN, container bridges) would otherwise be a candidate
/// path, and path switching under load made this test depend on the host.
fn loopback_only(mut address: Value) -> String {
    let port = address["info"]["direct_addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str()?.parse::<std::net::SocketAddr>().ok())
        .find(std::net::SocketAddr::is_ipv4)
        .map(|socket| socket.port())
        .expect("CLI server publishes an IPv4 direct address");
    address["info"]["direct_addresses"] = serde_json::json!([format!("127.0.0.1:{port}")]);
    address.to_string()
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn put(vault: &TestVault, path: &str, data: &[u8]) {
    let source = vault.path.parent().unwrap().join("p2p-input.bin");
    fs::write(&source, data).unwrap();
    let output = vault
        .run(&[
            "put",
            "--source",
            source.to_str().unwrap(),
            "--target",
            path,
        ])
        .unwrap();
    assert_success(&output).unwrap();
}

fn read(vault: &TestVault, path: &str) -> Vec<u8> {
    let output = vault.run(&["read", "--path", path]).unwrap();
    assert_success(&output).unwrap();
    output.stdout
}

fn read_from_peer(vault: &TestVault, path: &str, peer: &str, range: Option<(u64, u64)>) -> Vec<u8> {
    let mut args = vec!["read", "--path", path, "--peer", peer];
    let offset_bytes;
    let length_bytes;
    if let Some((offset, length)) = range {
        offset_bytes = offset.to_string();
        length_bytes = length.to_string();
        args.extend([
            "--offset-bytes",
            &offset_bytes,
            "--length-bytes",
            &length_bytes,
        ]);
    }
    let output = vault.run(&args).unwrap();
    assert_success(&output).unwrap();
    output.stdout
}

fn synchronize(vault: &TestVault, peer: &str) -> Output {
    vault
        .run(&[
            "sync",
            "p2p",
            "--mode",
            "client",
            "--direct",
            "--peer",
            peer,
            "--timeout-s",
            "90",
        ])
        .unwrap()
}

fn success_json(output: &Output) -> Value {
    assert_success(output).unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

fn no_completed_event(output: &Output) {
    assert_failure(output).unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains("_completed"));
}

#[test]
fn saved_peer_is_automatically_used_for_partial_cli_reads() {
    let full = TestVault::new().unwrap();
    let partial = full.create_replica().unwrap();
    assert_success(&partial.run(&["role", "set", "partial"]).unwrap()).unwrap();
    let content: Vec<_> = (0..8193).map(|offset| (offset % 251) as u8).collect();
    put(&full, "remote", &content);
    let mut server = Server::start(&full);
    assert_success(&synchronize(&partial, &server.peer)).unwrap();
    let vault = cipherfs::core::Vault::open(&partial.path, &partial.password).unwrap();
    assert_eq!(vault.cached_content_bytes().unwrap(), 0);
    assert!(matches!(
        vault.read_file("remote"),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    vault.set_local_sync_peers(&[server.peer.clone()]).unwrap();
    drop(vault);
    assert_eq!(read(&partial, "remote"), content);
    server.stop();
}

#[test]
fn real_cli_p2p_clients_sync_all_thresholds_retry_and_reject_another_vault() {
    let a = TestVault::new().unwrap();
    let b = a.create_replica().unwrap();
    // A partial device fetches only what it reads; a full one would fetch
    // everything during the exchange.
    assert_success(&a.run(&["role", "set", "partial"]).unwrap()).unwrap();
    let sizes = [0, 4096 - 1, 4096, 65536, 65536 + 1, 8 * 1024 * 1024 + 19];
    for size_bytes in sizes {
        let data: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        put(&a, &format!("shared/file-{size_bytes}"), &data);
    }
    put(&b, "from-b", b"peer durable local changes");
    let binary_peer: Vec<_> = (0..8193).map(|index| (index % 256) as u8).collect();
    put(&b, "binary-peer", &binary_peer);
    assert_success(&a.run(&["mkdir", "--path", "shared/empty"]).unwrap()).unwrap();
    let mut server = Server::start(&b);
    let first = success_json(&synchronize(&a, &server.peer));
    assert_eq!(first["event"], "p2p_sync_completed");
    let report = &first["report"];
    assert!(report["uploaded_segments_count"].as_u64().unwrap() > 0);
    assert!(report["uploaded_size_bytes"].as_u64().unwrap() > 0);
    assert!(report["applied_segments_count"].as_u64().unwrap() > 0);
    let retry = success_json(&synchronize(&a, &server.peer));
    assert_eq!(retry["report"]["uploaded_segments_count"], 0);
    assert_eq!(retry["report"]["applied_segments_count"], 0);
    let unrelated = TestVault::with_password(&a.password).unwrap();
    put(&unrelated, "visible", b"independent master stays intact");
    no_completed_event(&synchronize(&unrelated, &server.peer));
    assert_eq!(
        read(&unrelated, "visible"),
        b"independent master stays intact"
    );
    no_completed_event(&synchronize(&a, "invalid peer JSON"));
    let public: Value = serde_json::from_str(&server.peer).unwrap();
    let device: cipherfs::core::DeviceId = public["node_id"].as_str().unwrap().parse().unwrap();
    let frontier = cipherfs::core::Vault::open(&a.path, &a.password)
        .unwrap()
        .local_frontier()
        .unwrap();
    for invalid in [
        device.to_hex(),
        format!("ed25519-{device}"),
        format!("x-wing-{device}"),
        "0OIl".into(),
    ] {
        let mut malformed = public.clone();
        malformed["node_id"] = Value::String(invalid);
        let peer = malformed.to_string();
        no_completed_event(&synchronize(&a, &peer));
        let read = a
            .run(&["read", "--path", "from-b", "--peer", &peer])
            .unwrap();
        assert_failure(&read).unwrap();
        assert!(read.stdout.is_empty());
        assert_eq!(
            cipherfs::core::Vault::open(&a.path, &a.password)
                .unwrap()
                .local_frontier()
                .unwrap(),
            frontier
        );
    }
    let missing = a.run(&["read", "--path", "from-b"]).unwrap();
    assert_failure(&missing).unwrap();
    assert!(missing.stdout.is_empty());
    assert_eq!(
        read_from_peer(&a, "from-b", &server.peer, None),
        b"peer durable local changes"
    );
    assert_eq!(
        read_from_peer(&a, "binary-peer", &server.peer, Some((253, 11))),
        binary_peer[253..264]
    );
    assert_eq!(
        read_from_peer(&a, "binary-peer", &server.peer, None),
        binary_peer
    );
    let invalid = a
        .run(&["read", "--path", "from-b", "--peer", "invalid peer JSON"])
        .unwrap();
    assert_failure(&invalid).unwrap();
    assert!(invalid.stdout.is_empty());
    server.stop();
    assert_eq!(read(&a, "from-b"), b"peer durable local changes");
    assert_eq!(read(&a, "binary-peer"), binary_peer);
    let mut server = Server::start(&a);
    for size_bytes in sizes {
        let expected: Vec<_> = (0..size_bytes).map(|index| (index % 251) as u8).collect();
        assert_eq!(
            read_from_peer(&b, &format!("shared/file-{size_bytes}"), &server.peer, None),
            expected
        );
    }
    server.stop();
    let listed = b.run(&["list"]).unwrap();
    assert_success(&listed).unwrap();
    // The empty directory reached the peer as a synchronized directory entry.
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert!(listed.contains("📁 shared"));
    assert!(listed.contains("📁 shared/empty"));
}
