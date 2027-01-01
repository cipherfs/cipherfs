//! Real macOS acceptance harness, with two disposable devices over loopback QUIC.
//! CIPHERFS_ACCEPTANCE_ROOT must name a new directory under a task-owned parent;
//! CIPHERFS_ACCEPTANCE_PASSWORD_SECRET supplies the disposable Vault password.
//! stdin: status | disconnect | budget <bytes> | stop. stdout: JSONL events.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(all(target_os = "macos", feature = "fuse-t"))]
mod acceptance {
    use cipherfs::core::{Vault, index::Role, vault::PendingDevice};
    use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
    use cipherfs::sync::{BackgroundSync, BackgroundSyncOptions, NodeAddr, RelayConfig};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use std::io::{self, BufRead, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
    const NEVER_READ: &str = "offline/never-read.txt";

    struct Fixture {
        path: &'static str,
        bytes: Vec<u8>,
    }

    fn fixtures() -> Vec<Fixture> {
        vec![
            Fixture {
                path: "pinned/guide.txt",
                bytes: b"Pinned guide for this disposable acceptance fixture.\n".repeat(1024),
            },
            Fixture {
                path: "documents/readme.txt",
                bytes: b"Finder acceptance: listing must not fetch this remote text body.\n"
                    .repeat(1024),
            },
            Fixture {
                path: "documents/notes.txt",
                bytes: b"A second remote text document for real Finder browsing.\n".repeat(2048),
            },
            Fixture {
                path: "media/preview.png",
                bytes: include_bytes!("fixtures/acceptance.png").to_vec(),
            },
            Fixture {
                path: "media/data.bin",
                bytes: (0..256 * 1024).map(|index| (index % 251) as u8).collect(),
            },
            Fixture {
                path: "recent/first.txt",
                bytes: b"First on-demand content; later it can be evicted.\n".repeat(2048),
            },
            Fixture {
                path: "recent/second.txt",
                bytes: b"Second on-demand content; a distinct cache unit.\n".repeat(2048),
            },
            Fixture {
                path: NEVER_READ,
                bytes: b"Never read this body before disconnecting the source.\n".repeat(2048),
            },
        ]
    }

    pub(super) fn emit(kind: &str, payload: Value) -> io::Result<()> {
        let mut event = serde_json::Map::new();
        event.insert("kind".into(), Value::String(kind.into()));
        event.insert(kind.into(), payload);
        event.insert("trace".into(), json!({}));
        let mut output = io::stdout().lock();
        serde_json::to_writer(&mut output, &event)?;
        output.write_all(b"\n")?;
        output.flush()
    }

    fn options() -> BackgroundSyncOptions {
        BackgroundSyncOptions {
            relay: RelayConfig::no_relay(),
            poll_interval: Duration::from_millis(100),
            retry_min_interval: Duration::from_millis(100),
            retry_max_interval: Duration::from_secs(1),
            ..BackgroundSyncOptions::default()
        }
    }

    async fn loopback_addr(sync: &BackgroundSync) -> Result<NodeAddr> {
        let addr = sync.node_addr().await?;
        if addr.direct_addresses().next().is_none() {
            return Err(io::Error::other("P2P endpoint has no direct address").into());
        }
        let direct_addresses = addr
            .direct_addresses()
            .map(|address| {
                let mut address = *address;
                address.set_ip(match address.ip() {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                });
                address
            })
            .collect::<BTreeSet<_>>();
        Ok(NodeAddr::new(addr.node_id).with_direct_addresses(direct_addresses))
    }

    fn status(
        vault: &Vault,
        fixture: &[Fixture],
        source_online: bool,
        phase: &str,
    ) -> Result<Value> {
        let mut files = Vec::new();
        let mut cached_files = Vec::new();
        let mut cached_unit_count = 0;
        for file in fixture {
            let units = vault.content_units(file.path)?;
            let mut cached_units = Vec::new();
            for unit in &units {
                if vault.get_cached_ciphertext(unit)?.is_some() {
                    cached_units.push(
                        cipherfs::core::crypto::Digest::new(
                            cipherfs::core::crypto::HashAlgorithm::Blake3,
                            unit,
                        )?
                        .to_string(),
                    );
                    cached_unit_count += 1;
                }
            }
            let cached = vault.is_content_cached(file.path)?;
            if cached {
                cached_files.push(file.path);
            }
            files.push(json!({"path": file.path, "content_cached": cached,
                "unit_count": units.len(), "cached_unit_count": cached_units.len(),
                "cached_unit_hashes": cached_units}));
        }
        let entries = vault
            .list_entries()?
            .into_iter()
            .map(|entry| entry.path)
            .collect::<BTreeSet<_>>();
        let finder_metadata_files = entries
            .iter()
            .filter(|path| path.rsplit('/').next() == Some(".DS_Store"))
            .collect::<Vec<_>>();
        Ok(
            json!({"event":"status", "level":"info", "message":"Partial device cache snapshot",
            "source_online":source_online, "phase":phase,
            "cached_content_bytes":vault.cached_content_bytes()?,
            "read_cache_max_bytes":vault.local_content_policy()?.read_cache_max_bytes,
            "cached_unit_count":cached_unit_count, "cached_files":cached_files,
            "files":files, "core_paths":entries, "finder_metadata_files":finder_metadata_files}),
        )
    }

    async fn command_loop(
        partial: &Vault,
        partial_sync: &BackgroundSync,
        source_sync: &mut Option<BackgroundSync>,
        fixture: &[Fixture],
    ) -> Result<()> {
        let (commands, mut receive) = tokio::sync::mpsc::channel(8);
        std::thread::Builder::new()
            .name("acceptance-stdin".into())
            .spawn(move || {
                for command in io::stdin().lock().lines() {
                    if commands.blocking_send(command).is_err() {
                        break;
                    }
                }
            })?;
        let mut phase = "finder";
        while let Some(command) = receive.recv().await {
            let command = command?;
            let words = command.split_whitespace().collect::<Vec<_>>();
            match words.as_slice() {
                ["status"] => emit(
                    "log",
                    status(partial, fixture, source_sync.is_some(), phase)?,
                )?,
                ["disconnect"] => {
                    if let Some(source) = source_sync.take() {
                        let start = Instant::now();
                        source.shutdown().await?;
                        emit(
                            "log",
                            json!({"event":"source_disconnected", "level":"info",
                            "message":"Source endpoint and its background tasks have shut down",
                            "duration_ms":start.elapsed().as_millis(), "source_online":false}),
                        )?;
                    }
                    emit("log", status(partial, fixture, false, phase)?)?;
                    let peers = partial_sync.status().await;
                    emit(
                        "log",
                        json!({"event":"offline_retry_status", "level":"info",
                        "message":"Partial device retains its configured peer and background retry",
                        "peer_count":peers.len(),
                        "is_syncing":peers.iter().any(|peer| peer.is_syncing),
                        "successful_sync_count":peers.iter().map(|peer| peer.successful_sync_count).sum::<u64>(),
                        "last_error":peers.iter().map(|peer| format!("{:?}", peer.last_error)).collect::<Vec<_>>()}),
                    )?;
                }
                ["budget", bytes] => {
                    let budget_bytes = bytes
                        .parse::<u64>()
                        .map_err(|_| io::Error::other("budget requires an integer byte count"))?;
                    let mut policy = partial.local_content_policy()?;
                    policy.read_cache_max_bytes = budget_bytes;
                    partial.set_local_content_policy(&policy)?;
                    phase = "eviction";
                    emit(
                        "log",
                        json!({"event":"budget_changed", "level":"info",
                        "message":"Finder measurement phase has ended; eviction budget changed",
                        "read_cache_max_bytes":budget_bytes, "phase":phase}),
                    )?;
                    emit(
                        "log",
                        status(partial, fixture, source_sync.is_some(), phase)?,
                    )?;
                }
                ["stop"] => return Ok(()),
                _ => {
                    return Err(io::Error::other(
                        "command must be status, disconnect, budget <bytes>, or stop",
                    )
                    .into());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn run() -> Result<()> {
        let root = PathBuf::from(
            std::env::var_os("CIPHERFS_ACCEPTANCE_ROOT")
                .ok_or_else(|| io::Error::other("CIPHERFS_ACCEPTANCE_ROOT is required"))?,
        );
        let password = std::env::var("CIPHERFS_ACCEPTANCE_PASSWORD_SECRET")
            .map_err(|_| io::Error::other("CIPHERFS_ACCEPTANCE_PASSWORD_SECRET is required"))?;
        if password.is_empty() {
            return Err(io::Error::other("fixture password must be nonempty").into());
        }
        if !root.is_absolute() || root.parent().is_none() {
            return Err(io::Error::other("fixture root must be an absolute new directory").into());
        }
        // create_dir refuses any existing root; this harness never opens user data.
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        let source = Arc::new(Vault::create(root.join("full"), &password)?);
        let pending = PendingDevice::new("native-acceptance-partial")?;
        let enrollment = source.enroll_device(&pending.request()?)?;
        let partial = Arc::new(pending.complete(
            root.join("partial"),
            &password,
            &enrollment,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?);
        drop(password);
        partial.set_role(Role::Partial)?;
        let fixture = fixtures();
        for file in &fixture {
            source.write_file(file.path, &file.bytes)?;
        }
        source.publish_sync_position()?;
        let fixture_ciphertext_bytes = source.cached_content_bytes()?;
        let finder_cache_budget_bytes = fixture_ciphertext_bytes
            .checked_add(64 * 1024)
            .ok_or_else(|| io::Error::other("fixture budget overflow"))?;
        let mut policy = partial.local_content_policy()?;
        policy.pinned_directories = vec!["pinned".into()];
        policy.read_cache_max_bytes = finder_cache_budget_bytes;
        partial.set_local_content_policy(&policy)?;
        let mut source_sync = Some(
            BackgroundSync::start(
                source.clone(),
                options(),
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .await?,
        );
        let partial_sync = BackgroundSync::start(
            partial.clone(),
            options(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await?;
        let full_sync = source_sync
            .as_ref()
            .ok_or_else(|| io::Error::other("source not started"))?;
        let full_addr = loopback_addr(full_sync).await?;
        let partial_addr = loopback_addr(&partial_sync).await?;
        let source_direct_addresses = full_addr
            .direct_addresses()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let partial_direct_addresses = partial_addr
            .direct_addresses()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        full_sync.add_peer(partial_addr.clone()).await?;
        partial_sync.add_peer(full_addr.clone()).await?;
        partial_sync.synchronize(full_addr).await?;
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if fixture
                    .iter()
                    .all(|file| partial.exists(file.path).unwrap_or(false))
                    && partial.is_content_cached("pinned/guide.txt")?
                {
                    return Ok::<_, cipherfs::core::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await??;
        full_sync.synchronize(partial_addr).await?;
        let mount_point = root.join("mount");
        std::fs::create_dir(&mount_point)?;
        let original_device_id = std::fs::metadata(&mount_point)?.dev();
        let mount = FuseMount::new(EncryptedFuse::with_shared_vault(partial.clone()))
            .backend(MountBackend::FuseT)
            .mount_point(&mount_point)?
            .mount()?
            .spawn()?;
        let observed_device_id = std::fs::metadata(&mount_point)?.dev();
        let run_result = async {
            if original_device_id == observed_device_id {
                return Err(io::Error::other("native mount did not change filesystem device").into());
            }
            let marker = mount_point.join(".metadata_never_index");
            if !std::fs::read(&marker)?.is_empty() || partial.exists(".metadata_never_index")? {
                return Err(io::Error::other("mounted marker must be empty and absent from Core").into());
            }
            let tm = std::process::Command::new("/usr/bin/tmutil").env("LC_ALL", "C")
                .arg("isexcluded").arg(&mount_point).output()?;
            let excluded = tm.status.success() && String::from_utf8_lossy(&tm.stdout).split_whitespace().next() == Some("[Excluded]");
            if !excluded { return Err(io::Error::other("Time Machine exclusion was not verified").into()); }
            emit("log", json!({"event":"ready", "level":"info", "message":"Native Partial mount is ready for Finder acceptance",
                "backend":"fuse-t", "mount_point":mount_point, "original_device_id":original_device_id,
                "mounted_device_id":observed_device_id, "marker_size_bytes":std::fs::metadata(marker)?.len(),
                "time_machine_excluded":excluded, "fixture_ciphertext_bytes":fixture_ciphertext_bytes,
                "source_direct_addresses":source_direct_addresses, "partial_direct_addresses":partial_direct_addresses,
                "fixture_plaintext_bytes":fixture.iter().map(|file| file.bytes.len() as u64).sum::<u64>(),
                "finder_cache_budget_bytes":finder_cache_budget_bytes,
                "finder_budget_exceeds_all_fixture_content":finder_cache_budget_bytes > fixture_ciphertext_bytes,
                "never_read_offline_path":Path::new(NEVER_READ), "pinned_directories":["pinned"],
                "commands":["status", "disconnect", "budget <bytes>", "stop"]}))?;
            emit("log", status(&partial, &fixture, true, "finder")?)?;
            command_loop(&partial, &partial_sync, &mut source_sync, &fixture).await
        }.await;
        let start = Instant::now();
        let stop_result = mount.shutdown_handle().shutdown();
        let join_result = mount.join();
        if let Some(sync) = source_sync.take() {
            sync.shutdown().await?;
        }
        partial_sync.shutdown().await?;
        stop_result?;
        join_result?;
        let final_device_id = std::fs::metadata(&mount_point)?.dev();
        if final_device_id != original_device_id {
            return Err(io::Error::other("mount worker exited but device is still mounted").into());
        }
        run_result?;
        emit(
            "result",
            json!({"code":"stopped", "mount_worker_joined":true,
            "background_workers_stopped":true, "unmounted_device_id":final_device_id,
            "duration_ms":start.elapsed().as_millis()}),
        )?;
        Ok(())
    }
}

#[cfg(all(target_os = "macos", feature = "fuse-t"))]
#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    if let Err(error) = acceptance::run().await {
        let _ = acceptance::emit(
            "error",
            serde_json::json!({"code":"acceptance_failed",
            "message":error.to_string(), "retryable":false}),
        );
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "macos", feature = "fuse-t")))]
fn main() {
    eprintln!("partial_mount_acceptance requires macOS with the fuse-t feature");
    std::process::exit(1);
}
