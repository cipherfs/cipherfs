//! Business operations over a continuously synchronized vault, without manual sync calls.
#![cfg(feature = "iroh-p2p")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use cipherfs::core::{ContentType, Vault, VaultWriteOptions, chunking::ChunkingStrategy};
use cipherfs::sync::{
    BackgroundSyncOptions, NodeAddr, P2pSyncError, RelayConfig, SyncedVault, SyncedVaultError,
};
use configured_store::configure_test_store;
use std::future::Future;
use std::io::{Cursor, Read};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::task::Poll;
use tokio::time::{Duration, sleep, timeout};

fn local_options(bind_port: u16) -> BackgroundSyncOptions {
    BackgroundSyncOptions {
        relay: RelayConfig::no_relay(),
        bind_port,
        poll_interval: Duration::from_millis(50),
        retry_min_interval: Duration::from_millis(50),
        retry_max_interval: Duration::from_millis(250),
        ..BackgroundSyncOptions::default()
    }
}

fn available_udp_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_file(vault: &SyncedVault, key: &str, expected_size_bytes: Option<u64>) {
    timeout(Duration::from_secs(60), async {
        loop {
            let entries = vault.list(key).await.unwrap();
            let observed = entries.iter().find(|entry| entry.path == key);
            if match expected_size_bytes {
                Some(size_bytes) => observed.is_some_and(|entry| entry.size_bytes == size_bytes),
                None => observed.is_none(),
            } {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("Background sync did not converge {key} to {expected_size_bytes:?}")
    });
}

async fn wait_for_released_udp_port(port: u16) -> UdpSocket {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
                return socket;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Closing or dropping SyncedVault must stop its worker and release its UDP port")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn business_io_replicates_index_fetches_ranges_and_shares_history() {
    let temp = tempfile::tempdir().unwrap();
    let first_core = Vault::create(temp.path().join("first"), "password").unwrap();
    first_core
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 64 * 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let second_core = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&first_core).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    temp.path().join("second"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    // Core clones are only observers of local cache and close state. All business
    // operations and all replication below go through the facade.
    let first_observer = first_core.clone();
    let second_observer = second_core.clone();
    let first = SyncedVault::new(first_core);
    let second = SyncedVault::new(second_core);
    // Range playback uses an on-demand reader, whose background task does not
    // fetch the remaining units before the cache assertions below.
    second
        .set_role(cipherfs::core::index::Role::Partial)
        .await
        .unwrap();
    assert_eq!(
        second.role().await.unwrap(),
        cipherfs::core::index::Role::Partial
    );
    first.enable_sync(local_options(0)).await.unwrap();
    second.enable_sync(local_options(0)).await.unwrap();
    second
        .add_sync_peer(first.sync_addr().await.unwrap())
        .await
        .unwrap();

    let video = (0..4 * 64 * 1024)
        .map(|index| (index / 4096) as u8)
        .collect::<Vec<_>>();
    first
        .put("video", &video, ContentType::Detect)
        .await
        .unwrap();
    wait_for_file(&second, "video", Some(video.len() as u64)).await;
    let ids = first_observer.content_units("video").unwrap();
    assert_eq!(ids.len(), 4);
    for id in &ids {
        assert!(second_observer.get_cached_ciphertext(id).unwrap().is_none());
    }
    assert_eq!(
        second.get_range("video", 64 * 1024 + 7, 12).await.unwrap(),
        video[64 * 1024 + 7..64 * 1024 + 19]
    );
    for (index, id) in ids.iter().enumerate() {
        assert_eq!(
            second_observer.get_cached_ciphertext(id).unwrap().is_some(),
            index == 1,
            "Range playback should cache only its selected unit"
        );
    }
    assert_eq!(
        second.get_range("video", 64 * 1024 + 20, 5).await.unwrap(),
        video[64 * 1024 + 20..64 * 1024 + 25]
    );
    assert_eq!(second.get("video").await.unwrap(), video);

    second
        .put(
            "from-second",
            b"two-way business write",
            ContentType::Detect,
        )
        .await
        .unwrap();
    wait_for_file(&first, "from-second", Some(22)).await;
    assert_eq!(
        first.get("from-second").await.unwrap(),
        b"two-way business write"
    );
    assert!(first.list("unrelated-prefix").await.unwrap().is_empty());

    let original = b"first revision retained on each client";
    let replacement = b"replacement revision";
    first
        .put("revision", original, ContentType::Detect)
        .await
        .unwrap();
    wait_for_file(&second, "revision", Some(original.len() as u64)).await;
    assert_eq!(second.get("revision").await.unwrap(), original);
    first
        .put("revision", replacement, ContentType::Detect)
        .await
        .unwrap();
    wait_for_file(&second, "revision", Some(replacement.len() as u64)).await;
    assert_eq!(second.get("revision").await.unwrap(), replacement);
    second.delete("revision").await.unwrap();
    wait_for_file(&first, "revision", None).await;
    assert!(first.get("revision").await.is_err());
    // History is shared: both devices list the same versions of the file.
    let first_history = first.history("revision").await.unwrap();
    let second_history = second.history("revision").await.unwrap();
    assert_eq!(first_history.len(), 3);
    assert_eq!(first_history, second_history);
    assert!(first_history[0].is_tombstone && first_history[0].is_current);
    let original_version = second_history
        .iter()
        .find(|version| version.size_bytes == original.len() as u64)
        .unwrap();
    assert_eq!(
        second
            .read_version(&original_version.version)
            .await
            .unwrap(),
        original
    );
    assert_eq!(first.list_trash("").await.unwrap()[0].path, "revision");
    second
        .restore_version(&original_version.version)
        .await
        .unwrap();
    wait_for_file(&first, "revision", Some(original.len() as u64)).await;
    assert_eq!(first.get("revision").await.unwrap(), original);
    assert_eq!(second.get("revision").await.unwrap(), original);
    assert!(first.list_trash("").await.unwrap().is_empty());
    assert_eq!(second.get("video").await.unwrap(), video);

    first.close().await.unwrap();
    second.close().await.unwrap();
    assert!(!first_observer.info().unlocked);
    assert!(!second_observer.info().unlocked);
    assert!(
        first
            .put("after-close", b"rejected", ContentType::Detect)
            .await
            .is_err()
    );
    assert!(second.get("video").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initially_offline_peer_is_retried_after_same_identity_and_port_restart() {
    let temp = tempfile::tempdir().unwrap();
    let remote_path = temp.path().join("remote");
    let remote_core = Vault::create(&remote_path, "password").unwrap();
    let local_core = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&remote_core).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    temp.path().join("local"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let port = available_udp_port();
    let remote = SyncedVault::new(remote_core);
    remote.enable_sync(local_options(port)).await.unwrap();
    let remote_id = remote.sync_addr().await.unwrap().node_id;
    let address = NodeAddr::new(remote_id)
        .with_direct_addresses([SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);
    remote.close().await.unwrap();
    drop(remote);

    // A real UDP listener observes the worker's first attempt while no QUIC peer
    // is online. This proves retry behavior without a guessed delay or a manual sync.
    let blackhole = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .unwrap();
    let local = SyncedVault::new(local_core);
    let mut options = local_options(0);
    options.peers.push(address);
    local.enable_sync(options).await.unwrap();
    local
        .put(
            "written-offline",
            b"durable offline write",
            ContentType::Detect,
        )
        .await
        .unwrap();
    let mut packet = [0; 2048];
    timeout(Duration::from_secs(10), blackhole.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    drop(blackhole);

    let reopened = Vault::open(&remote_path, "password").unwrap();
    let remote = SyncedVault::new(reopened);
    remote.enable_sync(local_options(port)).await.unwrap();
    assert_eq!(remote.sync_addr().await.unwrap().node_id, remote_id);
    wait_for_file(&remote, "written-offline", Some(21)).await;
    assert_eq!(
        remote.get("written-offline").await.unwrap(),
        b"durable offline write"
    );
    remote
        .put(
            "after-restart",
            b"fresh bidirectional source",
            ContentType::Detect,
        )
        .await
        .unwrap();
    wait_for_file(&local, "after-restart", Some(26)).await;
    assert_eq!(
        local.get("after-restart").await.unwrap(),
        b"fresh bidirectional source"
    );
    local.close().await.unwrap();
    remote.close().await.unwrap();
}

async fn observe_first_poll<F: Future>(
    operation: F,
    sender: tokio::sync::oneshot::Sender<bool>,
) -> F::Output {
    let mut operation = Box::pin(operation);
    let mut sender = Some(sender);
    std::future::poll_fn(|context| {
        let result = operation.as_mut().poll(context);
        if let Some(sender) = sender.take() {
            let _ = sender.send(matches!(&result, Poll::Pending));
        }
        result
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn local_business_io_yields_executor_and_close_or_drop_release_background_socket() {
    let temp = tempfile::tempdir().unwrap();
    let core = Vault::create(temp.path().join("explicit-close"), "password").unwrap();
    let writer = core.clone();
    let vault = SyncedVault::new(core);
    let data = vec![0x5c; 2 * 1024 * 1024];
    vault
        .put("large", &data, ContentType::Detect)
        .await
        .unwrap();
    let (entered_sender, entered_receiver) = tokio::sync::oneshot::channel();
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let writing = std::thread::spawn(move || {
        writer.write_from_reader(
            "held-namespace",
            GatedCoreReader {
                entered: Some(entered_sender),
                release: release_receiver,
                contents: Cursor::new(b"real namespace lock held by a streaming writer".to_vec()),
            },
        )
    });
    timeout(Duration::from_secs(5), entered_receiver)
        .await
        .unwrap()
        .unwrap();
    let putting_vault = vault.clone();
    let getting_vault = vault.clone();
    let (put_sender, put_receiver) = tokio::sync::oneshot::channel();
    let (get_sender, get_receiver) = tokio::sync::oneshot::channel();
    let putting = tokio::spawn(async move {
        observe_first_poll(
            putting_vault.put(
                "queued-put",
                b"queued durable contents",
                ContentType::Detect,
            ),
            put_sender,
        )
        .await
    });
    let getting =
        tokio::spawn(
            async move { observe_first_poll(getting_vault.get("large"), get_sender).await },
        );
    let (put_polled, get_polled) = tokio::join!(
        timeout(Duration::from_secs(5), put_receiver),
        timeout(Duration::from_secs(5), get_receiver)
    );
    assert!(
        put_polled.unwrap().unwrap(),
        "A write must yield while the real core lock is held"
    );
    assert!(
        get_polled.unwrap().unwrap(),
        "A read must yield while the real core lock is held"
    );
    // A separately scheduled async task must run while those public calls wait.
    // The reader has a watchdog only to make an executor-blocking regression fail,
    // never to guess when a worker has started or when it is safe to release it.
    tokio::spawn(async move {
        release_sender.send(()).unwrap();
    })
    .await
    .unwrap();
    tokio::task::spawn_blocking(move || writing.join().unwrap())
        .await
        .unwrap()
        .unwrap();
    putting.await.unwrap().unwrap();
    assert_eq!(getting.await.unwrap().unwrap(), data);
    assert_eq!(
        vault.get("queued-put").await.unwrap(),
        b"queued durable contents"
    );

    let close_port = available_udp_port();
    vault.enable_sync(local_options(close_port)).await.unwrap();
    assert!(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, close_port)).is_err());
    vault.close().await.unwrap();
    let rebound = wait_for_released_udp_port(close_port).await;
    assert!(vault.list("").await.is_err());
    drop(rebound);

    let core = Vault::create(temp.path().join("implicit-drop"), "password").unwrap();
    let dropped = SyncedVault::new(core);
    let drop_port = available_udp_port();
    dropped.enable_sync(local_options(drop_port)).await.unwrap();
    assert!(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, drop_port)).is_err());
    drop(dropped);
    let rebound = wait_for_released_udp_port(drop_port).await;
    drop(rebound);
}

#[tokio::test(flavor = "current_thread")]
async fn current_thread_runtime_serves_uncached_peer_ranges_and_full_body_without_blocking() {
    let temp = tempfile::tempdir().unwrap();
    let source_core = Vault::create(temp.path().join("source"), "password").unwrap();
    source_core
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 64 * 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let replica_core = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&source_core).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    temp.path().join("replica"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    // A partial device fetches only what it reads.
    replica_core
        .set_role(cipherfs::core::Role::Partial)
        .unwrap();
    let source_observer = source_core.clone();
    let replica_observer = replica_core.clone();
    let source = SyncedVault::new(source_core);
    let replica = SyncedVault::new(replica_core);
    source.enable_sync(local_options(0)).await.unwrap();
    replica.enable_sync(local_options(0)).await.unwrap();
    replica
        .add_sync_peer(source.sync_addr().await.unwrap())
        .await
        .unwrap();
    let body = (0..4 * 64 * 1024)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    source
        .put("stream", &body, ContentType::Detect)
        .await
        .unwrap();
    wait_for_file(&replica, "stream", Some(body.len() as u64)).await;
    let ids = source_observer.content_units("stream").unwrap();
    assert_eq!(ids.len(), 4);
    let entries = replica.list("stream").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "stream");
    assert_eq!(entries[0].size_bytes, body.len() as u64);
    for id in &ids {
        assert!(
            replica_observer
                .get_cached_ciphertext(id)
                .unwrap()
                .is_none()
        );
    }

    // Both serving nodes run on this sole executor. Successful uncached reads
    // require it to keep driving QUIC while the blocking core reader waits.
    assert_eq!(
        replica
            .get_range("stream", 64 * 1024 + 11, 25)
            .await
            .unwrap(),
        body[64 * 1024 + 11..64 * 1024 + 36]
    );
    replica.list("stream").await.unwrap();
    for (index, id) in ids.iter().enumerate() {
        assert_eq!(
            replica_observer
                .get_cached_ciphertext(id)
                .unwrap()
                .is_some(),
            index == 1,
            "Index queries and a range read must not fetch other units"
        );
    }
    assert_eq!(replica.get("stream").await.unwrap(), body);
    for id in &ids {
        assert!(
            replica_observer
                .get_cached_ciphertext(id)
                .unwrap()
                .is_some()
        );
    }
    replica.close().await.unwrap();
    source.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn enable_failures_disable_reenable_and_clone_close_preserve_local_data_and_release_owners() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("vault");
    // There is deliberately no external core clone: a closed facade clone must
    // not keep database ownership that prevents reopening this same vault.
    let vault = SyncedVault::create(&path, "password").await.unwrap();
    let clone = vault.clone();
    vault
        .put("file", b"original local bytes", ContentType::Detect)
        .await
        .unwrap();
    let port = available_udp_port();
    let mut invalid = local_options(port);
    invalid.poll_interval = Duration::ZERO;
    assert!(matches!(
        vault.enable_sync(invalid).await,
        Err(SyncedVaultError::Sync(P2pSyncError::Protocol(_)))
    ));
    let free = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
    drop(free);
    vault.enable_sync(local_options(port)).await.unwrap();
    assert!(matches!(
        clone.enable_sync(local_options(port)).await,
        Err(SyncedVaultError::SyncAlreadyEnabled)
    ));
    assert!(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_err());
    clone.disable_sync().await.unwrap();
    let free = wait_for_released_udp_port(port).await;
    drop(free);
    vault
        .put(
            "file",
            b"local write with synchronization disabled",
            ContentType::Detect,
        )
        .await
        .unwrap();
    assert_eq!(
        clone.get("file").await.unwrap(),
        b"local write with synchronization disabled"
    );
    assert!(matches!(
        vault.sync_addr().await,
        Err(SyncedVaultError::SyncNotEnabled)
    ));
    vault.enable_sync(local_options(port)).await.unwrap();
    clone.close().await.unwrap();
    assert!(matches!(
        vault.list("").await,
        Err(SyncedVaultError::Closed)
    ));
    assert!(matches!(
        clone.get("file").await,
        Err(SyncedVaultError::Closed)
    ));
    assert!(matches!(
        vault
            .put("after-close", b"rejected", ContentType::Detect)
            .await,
        Err(SyncedVaultError::Closed)
    ));
    let free = wait_for_released_udp_port(port).await;
    drop(free);
    let reopened = SyncedVault::open(&path, "password").await.unwrap();
    assert_eq!(
        reopened.get("file").await.unwrap(),
        b"local write with synchronization disabled"
    );
    // The closed objects remain alive throughout the new owner's read and close.
    assert!(matches!(
        clone.list("").await,
        Err(SyncedVaultError::Closed)
    ));
    reopened.close().await.unwrap();
}

struct GatedCoreReader {
    entered: Option<tokio::sync::oneshot::Sender<()>>,
    release: std::sync::mpsc::Receiver<()>,
    contents: Cursor<Vec<u8>>,
}

impl Read for GatedCoreReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if let Some(entered) = self.entered.take() {
            entered
                .send(())
                .map_err(|_| std::io::Error::other("Reader observer was dropped"))?;
            self.release
                .recv_timeout(Duration::from_secs(20))
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Core writer gate was not released",
                    )
                })?;
        }
        self.contents.read(output)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn canceled_close_waiter_still_locks_external_core_clone_and_releases_background_socket() {
    let temp = tempfile::tempdir().unwrap();
    let core = Vault::create(temp.path().join("vault"), "password").unwrap();
    let external_observer = core.clone();
    let writer = core.clone();
    let vault = SyncedVault::new(core);
    let clone = vault.clone();
    let port = available_udp_port();
    vault.enable_sync(local_options(port)).await.unwrap();
    let (entered_sender, entered_receiver) = tokio::sync::oneshot::channel();
    let (release_sender, release_receiver) = std::sync::mpsc::channel();
    let writing = std::thread::spawn(move || {
        writer.write_from_reader(
            "blocked-write",
            GatedCoreReader {
                entered: Some(entered_sender),
                release: release_receiver,
                contents: Cursor::new(b"the admitted write completes before shutdown".to_vec()),
            },
        )
    });
    timeout(Duration::from_secs(5), entered_receiver)
        .await
        .unwrap()
        .unwrap();

    let closer = vault.clone();
    let (polled_sender, polled_receiver) = tokio::sync::oneshot::channel();
    let waiter = tokio::spawn(async move {
        let mut closing = Box::pin(closer.close());
        let mut first_poll = Some(polled_sender);
        std::future::poll_fn(|context| {
            let result = closing.as_mut().poll(context);
            if let Some(sender) = first_poll.take() {
                let _ = sender.send(matches!(&result, Poll::Pending));
            }
            result
        })
        .await
    });
    assert!(
        timeout(Duration::from_secs(5), polled_receiver)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(matches!(
        clone.list("").await,
        Err(SyncedVaultError::Closed)
    ));
    assert!(
        !waiter.is_finished(),
        "Core close must still wait behind the admitted streaming writer"
    );
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    release_sender.send(()).unwrap();
    tokio::task::spawn_blocking(move || writing.join().unwrap())
        .await
        .unwrap()
        .unwrap();

    // No second close call rescues the operation: the original owned close job
    // must finish even though its caller has disappeared.
    timeout(Duration::from_secs(10), async {
        loop {
            let observer = external_observer.clone();
            let locked = tokio::task::spawn_blocking(move || !observer.info().unlocked)
                .await
                .unwrap();
            if locked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("Cancelled close must still lock all external core clones");
    assert!(external_observer.read_file("blocked-write").is_err());
    let free = wait_for_released_udp_port(port).await;
    drop(free);
    assert!(matches!(
        vault.get("blocked-write").await,
        Err(SyncedVaultError::Closed)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_segments_stay_unpublished_until_a_real_peer_receives_them() {
    let temp = tempfile::tempdir().unwrap();
    let source_core = Vault::create(temp.path().join("source"), "password").unwrap();
    let peer_path = temp.path().join("peer");
    let peer_core = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&source_core).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &peer_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let observer = source_core.clone();
    let source = SyncedVault::new(source_core);
    source
        .put("file", b"first", ContentType::Detect)
        .await
        .unwrap();
    source
        .put("file", b"current", ContentType::Detect)
        .await
        .unwrap();
    let own_device = observer.device_id().unwrap();
    let own_segments = observer.export_segments_since(&[]).unwrap();
    assert!(own_segments.iter().all(|(name, _)| matches!(
        name,
        cipherfs::core::index::ObjectName::Segment { device, .. } if *device == own_device
    )));
    let own_position = observer
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|position| position.device == own_device)
        .unwrap();
    assert_eq!(
        own_segments.len(),
        usize::try_from(own_position.seq).unwrap()
    );
    assert_eq!(observer.unpublished_count().unwrap(), own_segments.len());

    let port = available_udp_port();
    let peer = SyncedVault::new(peer_core);
    peer.enable_sync(local_options(port)).await.unwrap();
    let peer_id = peer.sync_addr().await.unwrap().node_id;
    peer.close().await.unwrap();
    drop(peer);
    let blackhole = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .unwrap();
    let mut options = local_options(0);
    options.peers.push(
        NodeAddr::new(peer_id)
            .with_direct_addresses([SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
    );
    source.enable_sync(options).await.unwrap();
    let mut packet = [0; 2048];
    timeout(Duration::from_secs(10), blackhole.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    // A dial attempt without a peer acknowledges nothing.
    assert_eq!(observer.unpublished_count().unwrap(), own_segments.len());
    assert_eq!(observer.export_segments_since(&[]).unwrap(), own_segments);
    drop(blackhole);
    let peer = SyncedVault::open(&peer_path, "password").await.unwrap();
    peer.enable_sync(local_options(port)).await.unwrap();
    assert_eq!(peer.sync_addr().await.unwrap().node_id, peer_id);
    wait_for_file(&peer, "file", Some(7)).await;
    timeout(Duration::from_secs(60), async {
        loop {
            let completed = source
                .sync_status()
                .await
                .unwrap()
                .iter()
                .any(|status| status.node_id == peer_id && status.successful_sync_count > 0);
            if completed && observer.unpublished_count().unwrap() == 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("A completed exchange acknowledges every pushed segment");
    assert_eq!(peer.get("file").await.unwrap(), b"current");
    assert_eq!(peer.history("file").await.unwrap().len(), 2);
    source.disable_sync().await.unwrap();
    assert_eq!(observer.unpublished_count().unwrap(), 0);
    // Content upload adds its signed pack authorization before publishing it.
    // The completed exchange must acknowledge that segment as well.
    let acknowledged_segments = observer.export_segments_since(&[]).unwrap();
    for (name, _) in &own_segments {
        assert!(
            acknowledged_segments
                .iter()
                .any(|(acknowledged, _)| acknowledged == name)
        );
    }
    let acknowledged_position = observer
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|position| position.device == own_device)
        .unwrap();
    source.close().await.unwrap();
    peer.close().await.unwrap();
    let received = Vault::open(&peer_path, "password").unwrap();
    assert_eq!(
        received
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>(),
        acknowledged_segments
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        received
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|position| position.device == own_device),
        Some(acknowledged_position)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_loops_and_the_content_task_replicate_without_peers() {
    use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits, StoreTarget};
    let temp = tempfile::tempdir().unwrap();
    let writer_core = Vault::create(temp.path().join("writer"), "password").unwrap();
    // Isolate background body fetching from the metadata freshness deadline.
    let mut publication = writer_core.write_options().unwrap();
    publication.remote_packs.pack_flush_max_age_ms = 100;
    publication.publisher.publish_window_ms = 0;
    writer_core.set_write_options(publication).unwrap();
    let reader_core = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&writer_core).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    temp.path().join("reader"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let reader_observer = reader_core.clone();
    let writer_observer = writer_core.clone();
    std::fs::create_dir(temp.path().join("store")).unwrap();
    let store = std::sync::Arc::new(
        DirectoryObjectStore::open(temp.path().join("store"), ObjectStoreLimits::default())
            .unwrap(),
    );
    configure_test_store(&writer_core, store.as_ref(), false).unwrap();
    let options = || BackgroundSyncOptions {
        stores: vec![StoreTarget {
            creation_layout: None,
            name: "shared folder".into(),
            store: store.clone(),
        }],
        ..local_options(0)
    };
    let writer = SyncedVault::new(writer_core);
    let reader = SyncedVault::new(reader_core);
    writer.enable_sync(options()).await.unwrap();
    reader.enable_sync(options()).await.unwrap();
    let body = (0..300_000)
        .map(|index| (index % 253) as u8)
        .collect::<Vec<_>>();
    writer.put("doc", &body, ContentType::Detect).await.unwrap();
    wait_for_file(&reader, "doc", Some(body.len() as u64)).await;
    // The full reader's content task fetches the body without a read.
    let units = writer_observer.content_units("doc").unwrap();
    timeout(Duration::from_secs(60), async {
        while !units.iter().all(|unit| {
            reader_observer
                .get_cached_ciphertext(unit)
                .unwrap()
                .is_some()
        }) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the content task did not fetch the new version");
    let status = reader.store_status().await.unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].name, "shared folder");
    assert!(status[0].successful_sync_count > 0);
    // Once the reader's caught-up position reaches the writer, the writer
    // holds nothing alone.
    timeout(Duration::from_secs(60), async {
        loop {
            let devices = writer.list_devices().await.unwrap();
            if devices.iter().any(|device| {
                !device.is_self && !device.catching_up && device.last_sync_ms.is_some()
            }) {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the reader's position did not reach the writer");
    assert!(writer.only_local_versions().await.unwrap().is_empty());
    assert_eq!(reader.get("doc").await.unwrap(), body);
    reader.close().await.unwrap();
    writer.close().await.unwrap();
}
