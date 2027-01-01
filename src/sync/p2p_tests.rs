//! Real QUIC exchanges between local nodes without relays.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::sync::RelayConfig;

#[path = "p2p_tests/format.rs"]
mod format;

#[path = "p2p_tests/slow_tls.rs"]
mod slow_tls;

#[path = "p2p_tests/authorization_tick.rs"]
mod authorization_tick;

#[path = "p2p_tests/blocked_core.rs"]
mod blocked_core;

fn direct_addr(node: &P2pSyncNode) -> NodeAddr {
    let address = node
        .node
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(std::net::SocketAddr::is_ipv4)
        .expect("fixture requires IPv4 socket");
    NodeAddr::new(node.node_id()).with_direct_addresses([std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        address.port(),
    ))])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_peer_serves_a_range_from_its_volume_with_an_empty_cache() {
    use cipherfs::core::{Role, chunking::ChunkingStrategy};

    let root = tempfile::tempdir().unwrap();
    let volume = root.path().join("volume");
    std::fs::create_dir(&volume).unwrap();
    let source = Arc::new(Vault::create(root.path().join("source"), "pw").unwrap());
    source
        .configure_full_storage(std::slice::from_ref(&volume), 1)
        .unwrap();
    let mut options = source.write_options().unwrap();
    options.chunking = ChunkingStrategy::Fixed {
        chunk_size_bytes: 64 * 1024,
    };
    source.set_write_options(options).unwrap();
    let first = vec![11; 64 * 1024];
    let mut body = first.clone();
    body.extend_from_slice(&[37; 4096]);
    source.write_file("body", &body).unwrap();
    let pack = source.flush_remote_pack(true).unwrap().unwrap();
    let hashes = source.content_units("body").unwrap();
    assert_eq!(hashes.len(), 2);
    assert_eq!(source.staged_bytes().unwrap(), 0);
    assert_eq!(source.cached_content_bytes().unwrap(), 0);
    assert!(volume.join(pack.locator.pack.to_string()).is_file());
    assert!(source.stores().unwrap().is_empty());

    let pending = cipherfs::core::vault::PendingDevice::new("partial reader").unwrap();
    let enrollment = source.enroll_device(&pending.request().unwrap()).unwrap();
    let reader = Arc::new(
        pending
            .complete(
                root.path().join("reader"),
                "pw",
                &enrollment,
                Default::default(),
            )
            .unwrap(),
    );
    reader.set_role(Role::Partial).unwrap();
    for (_, bytes) in source.export_segments_since(&[]).unwrap() {
        reader.import_segment(&bytes).unwrap();
    }
    assert!(!reader.is_content_cached("body").unwrap());
    let a = node(&source).await;
    let b = node(&reader).await;
    b.connect_content_peer(direct_addr(&a)).await.unwrap();
    let selected = reader.clone();
    let bytes = blocking(move || selected.read_range("body", 17, 31).unwrap()).await;
    assert_eq!(bytes, first[17..48]);
    assert!(reader.get_cached_ciphertext(&hashes[0]).unwrap().is_some());
    assert!(reader.get_cached_ciphertext(&hashes[1]).unwrap().is_none());
    assert_eq!(source.cached_content_bytes().unwrap(), 0);
    assert_eq!(source.staged_bytes().unwrap(), 0);
    b.shutdown().await.unwrap();
    a.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recovery_device_first_direct_quic_exchange_propagates_identity_and_content() {
    let directory = tempfile::tempdir().unwrap();
    let (a, recovery) = Vault::create_with_recovery_key(directory.path().join("a"), "pw").unwrap();
    a.write_file("from-a", b"before recovery").unwrap();
    let r = Arc::new(
        Vault::join_with_recovery_key(
            directory.path().join("r"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &recovery,
            &a.recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap(),
    );
    let a = Arc::new(a);
    assert!(r.is_member(&a.device_id().unwrap()).unwrap());
    assert!(!a.is_member(&r.device_id().unwrap()).unwrap());
    r.write_file("from-r", b"after recovery").unwrap();
    let (a_node, r_node) = (node(&a).await, node(&r).await);
    let result = r_node.synchronize(direct_addr(&a_node)).await;
    assert!(
        result.is_ok(),
        "first direct QUIC synchronization failed: {result:?}"
    );
    for vault in [&a, &r] {
        let vault = vault.clone();
        blocking(move || {
            assert_eq!(vault.read_file("from-a").unwrap(), b"before recovery");
            assert_eq!(vault.read_file("from-r").unwrap(), b"after recovery");
        })
        .await;
    }
    assert!(r.rotate_recovery_key().is_err());
    a_node.shutdown().await.unwrap();
    r_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_denies_new_connects_and_closes_existing_sessions() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let pending = cipherfs::core::vault::PendingDevice::new("b").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = Arc::new(
        pending
            .complete(
                directory.path().join("b"),
                "pw",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    let addr = b_node.node_addr().await.unwrap();
    a_node.synchronize(addr.clone()).await.unwrap();
    let link = a_node.link(addr.clone()).await.unwrap();
    let connection = link.store.connection.clone();
    a.revoke_device(b.device_id().unwrap()).unwrap();
    let before = (
        a.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
            .unwrap(),
        a.local_frontier().unwrap(),
    );
    rejected_raw_frame(
        &b_node,
        &a_node,
        &proof_frame(
            &b.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
        ),
    )
    .await;
    assert_eq!(
        (
            a.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
            a.local_frontier().unwrap()
        ),
        before
    );
    assert!(a_node.synchronize(addr.clone()).await.is_err());
    tokio::time::timeout(std::time::Duration::from_secs(3), connection.closed())
        .await
        .unwrap();
    assert!(a_node.connect_peer(addr).await.is_err());
    assert!(
        b_node
            .synchronize(a_node.node_addr().await.unwrap())
            .await
            .is_err()
    );
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
}

async fn node(vault: &Arc<Vault>) -> P2pSyncNode {
    let publishing = vault.clone();
    blocking(move || publishing.flush_pending_records().unwrap()).await;
    P2pSyncNode::bind(vault.clone(), RelayConfig::no_relay())
        .await
        .unwrap()
}

async fn blocking<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(operation).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreground_authority_with_progress_outlasts_idle_window() {
    use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
    use std::time::{Duration, Instant};
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let a_node = node(&a).await;
    let b_node = Arc::new(node(&b).await);
    let server = a_node.server.lock().unwrap().take().unwrap();
    server.abort();
    let _ = server.await;
    let endpoint = a_node.node.endpoint().clone();
    let state = a_node.state.clone();
    let limits = cipherfs::core::LogicalArtifactLimits::default();
    let transfer = TransferLimits {
        logical: limits,
        absolute_timeout: REQUEST_TIMEOUT,
    };
    let (received, request_received) = tokio::sync::oneshot::channel();
    let fixture = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        assert_eq!(
            read_array::<1>(&mut recv).await.unwrap()[0],
            AUTHORITY_PROOF
        );
        let bytes = peer_artifact::receive(&mut recv, ArtifactKind::AuthorityProof, transfer)
            .await
            .unwrap();
        let remote = DeviceId(*connection.remote_id().as_bytes());
        core_query(&state, move |vault| {
            let proof = peer_artifact::decode_proof(&bytes, limits)?;
            vault.admit_authority_proof(remote, &proof, limits)
        })
        .await
        .unwrap();
        received.send(connection.clone()).unwrap();
        // A rejected client closes the connection; still join the fixture
        // before asserting its foreground result below.
        let _transfer: Result<()> = async {
            let bytes = core_query(&state, move |vault| {
                let proof = vault.export_authority_proof(limits)?;
                peer_artifact::encode_proof(&proof, limits)
            })
            .await?;
            let mut frame = Vec::new();
            peer_artifact::send(&mut frame, ArtifactKind::AuthorityProof, &bytes, transfer).await?;
            write_all(&mut send, &[OK]).await?;
            for chunk in frame.chunks(frame.len().div_ceil(8)) {
                write_all(&mut send, chunk).await?;
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            finish(&mut send)
        }
        .await;
        connection.closed().await;
    });
    let client = b_node.clone();
    let address = direct_addr(&a_node);
    let mut worker = tokio::spawn(async move { client.connect_content_peer(address).await });
    let connection = request_received.await.unwrap();
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(15), &mut worker).await;
    let elapsed = started.elapsed();
    connection.close(0u32.into(), b"fixture cleanup");
    let result = match result {
        Ok(result) => Some(result.unwrap()),
        Err(_) => {
            let _ = worker.await;
            None
        }
    };
    fixture.await.unwrap();
    b_node.shutdown().await.unwrap();
    a_node.shutdown().await.unwrap();
    assert!(
        matches!(result, Some(Ok(()))),
        "progressing authority proof failed: {result:?}"
    );
    assert!(
        elapsed > Duration::from_secs(1),
        "fixture did not exceed the short idle window"
    );
}

/// An authenticated peer accepts a content request but never sends its status.
/// The encryption frame a fixture peer sends before a unit's size.
fn fixture_frame() -> [u8; ENCRYPTION_FRAME_BYTES] {
    encryption_frame(UnitEncryption {
        scheme: ContentScheme::CURRENT,
        epoch: KeyEpoch([1; 32]),
        subtree: SubtreeId::ROOT,
    })
}

async fn assert_unresponsive_content_fails_promptly(
    batch: bool,
    after_header: bool,
    fallback: bool,
    completion_delay: Option<std::time::Duration>,
) {
    use std::time::{Duration, Instant};
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    let server = a_node.server.lock().unwrap().take().unwrap();
    server.abort();
    let _ = server.await;
    let endpoint = a_node.node.endpoint().clone();
    let state = a_node.state.clone();
    let (received, request_received) = tokio::sync::oneshot::channel();
    let fixture = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        exchange_authority(&state, &connection, true).await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let opcode = read_array::<1>(&mut recv).await.unwrap()[0];
        assert_eq!(opcode, if batch { GET_UNITS } else { GET_UNIT });
        if batch {
            assert_eq!(
                u16::from_be_bytes(read_array::<2>(&mut recv).await.unwrap()),
                1
            );
        }
        let _ = read_array::<32>(&mut recv).await.unwrap();
        expect_eof(&mut recv).await.unwrap();
        if after_header {
            write_all(&mut send, &[OK]).await.unwrap();
            if batch {
                write_all(&mut send, &[OK]).await.unwrap();
            }
            write_all(&mut send, &fixture_frame()).await.unwrap();
            write_all(&mut send, &16u64.to_be_bytes()).await.unwrap();
            write_all(&mut send, &[0]).await.unwrap();
        }
        received.send(()).unwrap();
        connection.closed().await;
    });
    let connection = b_node.connect_peer(direct_addr(&a_node)).await.unwrap();
    assert!(connection.close_reason().is_none());
    let store = RemoteObjectStore {
        connection: connection.clone(),
        runtime: tokio::runtime::Handle::current(),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let source = Arc::new(PeerCiphertextSource {
        store,
        source_id: "fixture".into(),
        _connection_guard: None,
    });
    let reader = source.clone();
    use cipherfs::core::storage::CiphertextSource;
    struct Healthy;
    impl CiphertextSource for Healthy {
        fn fetch_ciphertext(&self, _hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
            Ok(Some(b"healthy fallback ciphertext".to_vec()))
        }
    }
    let cas =
        cipherfs::core::ContentAddressedStorage::create(directory.path().join("cache")).unwrap();
    cas.add_content_source(source.clone()).unwrap();
    cas.add_content_source(Arc::new(Healthy)).unwrap();
    let mut worker = spawn_core_worker(move || {
        if let Some(delay) = completion_delay {
            return reader
                .store
                .run(async {
                    first_content_response(async {
                        let (mut send, recv) = request(
                            &reader.store.connection,
                            if batch { GET_UNITS } else { GET_UNIT },
                        )
                        .await?;
                        if batch {
                            write_all(&mut send, &1u16.to_be_bytes()).await?;
                        }
                        write_all(&mut send, &[42; 32]).await?;
                        let deadline = tokio::time::Instant::now() + CONTENT_PROGRESS_TIMEOUT;
                        finish(&mut send)?;
                        // Model a stalled completion on the owned blocking worker,
                        // after the real peer has received its request.
                        std::thread::sleep(delay);
                        Ok((recv, deadline))
                    })
                    .await
                    .map(|_| ())
                })
                .map_err(content_source_error);
        }
        if fallback {
            let bytes = b"healthy fallback ciphertext";
            let hash = *blake3::hash(bytes).as_bytes();
            if batch {
                cas.prefetch_chunks(&[(hash, bytes.len() as u64)])?;
            }
            cas.get_chunk(&hash)
                .map(|found| assert_eq!(found.unwrap(), bytes))
        } else if batch {
            reader.fetch_units(&[[42; 32]]).map(|_| ())
        } else {
            reader.fetch_ciphertext(&[42; 32]).map(|_| ())
        }
    });
    request_received.await.unwrap();
    let started = Instant::now();
    let prompt = tokio::time::timeout(Duration::from_secs(2), &mut worker).await;
    let elapsed = started.elapsed();
    // Cleanup before assertions also makes the failing regression release its workers.
    connection.close(0u32.into(), b"fixture cleanup");
    let outcome = match prompt {
        Ok(result) => Some(result.unwrap()),
        Err(_) => {
            let _ = worker.await;
            None
        }
    };
    let second = Instant::now();
    assert!(matches!(
        blocking(move || source.fetch_ciphertext(&[42; 32])).await,
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    assert!(
        second.elapsed() < Duration::from_millis(100),
        "known unavailable source retried in the foreground"
    );
    fixture.await.unwrap();
    b_node.shutdown().await.unwrap();
    a_node.shutdown().await.unwrap();
    if fallback {
        assert!(
            matches!(outcome, Some(Ok(()))),
            "unresponsive peer blocked a healthy fallback for more than 2s: {elapsed:?}"
        );
    } else {
        assert!(
            matches!(
                outcome,
                Some(Err(cipherfs::core::Error::ContentUnavailable))
            ),
            "unresponsive authenticated source did not return ContentUnavailable within 2s; elapsed={elapsed:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresponsive_peer_single_content_read_fails_promptly() {
    assert_unresponsive_content_fails_promptly(false, false, false, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresponsive_peer_batch_content_read_fails_promptly() {
    assert_unresponsive_content_fails_promptly(true, false, false, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_content_read_without_body_progress_fails_promptly() {
    assert_unresponsive_content_fails_promptly(false, true, false, None).await;
    assert_unresponsive_content_fails_promptly(true, true, false, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresponsive_peer_does_not_block_healthy_content_fallback() {
    assert_unresponsive_content_fails_promptly(false, false, true, None).await;
    assert_unresponsive_content_fails_promptly(true, false, true, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_single_request_completion_does_not_restart_the_response_deadline() {
    assert_unresponsive_content_fails_promptly(
        false,
        false,
        false,
        Some(std::time::Duration::from_millis(1100)),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_batch_request_completion_does_not_restart_the_response_deadline() {
    assert_unresponsive_content_fails_promptly(
        true,
        false,
        false,
        Some(std::time::Duration::from_millis(1100)),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progressing_peer_content_transfer_outlasts_first_response_deadline() {
    use cipherfs::core::storage::CiphertextSource;
    use std::time::{Duration, Instant};
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    let server = a_node.server.lock().unwrap().take().unwrap();
    server.abort();
    let _ = server.await;
    let endpoint = a_node.node.endpoint().clone();
    let state = a_node.state.clone();
    let body = vec![71; 64 * 1024];
    let payload = body.clone();
    let hash = *blake3::hash(&body).as_bytes();
    let fixture = tokio::spawn(async move {
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        exchange_authority(&state, &connection, true).await.unwrap();
        for batch in [false, true] {
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            assert_eq!(
                read_array::<1>(&mut recv).await.unwrap()[0],
                if batch { GET_UNITS } else { GET_UNIT }
            );
            if batch {
                assert_eq!(
                    u16::from_be_bytes(read_array::<2>(&mut recv).await.unwrap()),
                    1
                );
            }
            assert_eq!(read_array::<32>(&mut recv).await.unwrap(), hash);
            expect_eof(&mut recv).await.unwrap();
            write_all(&mut send, &[OK]).await.unwrap();
            if batch {
                write_all(&mut send, &[OK]).await.unwrap();
            }
            write_all(&mut send, &fixture_frame()).await.unwrap();
            write_all(&mut send, &(payload.len() as u64).to_be_bytes())
                .await
                .unwrap();
            for part in payload.chunks(8192) {
                write_all(&mut send, part).await.unwrap();
                tokio::time::sleep(Duration::from_millis(180)).await;
            }
            finish(&mut send).unwrap();
        }
        connection.closed().await;
    });
    let connection = b_node.connect_peer(direct_addr(&a_node)).await.unwrap();
    let source = Arc::new(PeerCiphertextSource {
        store: RemoteObjectStore {
            connection: connection.clone(),
            runtime: tokio::runtime::Handle::current(),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
        source_id: "fixture".into(),
        _connection_guard: None,
    });
    for batch in [false, true] {
        let source = source.clone();
        let started = Instant::now();
        let read = blocking(move || {
            if batch {
                source
                    .fetch_units(&[hash])
                    .map(|mut units| units.remove(0).1)
            } else {
                source.fetch_ciphertext(&hash).map(|unit| unit.unwrap())
            }
        })
        .await
        .unwrap();
        assert_eq!(read, body);
        assert!(
            started.elapsed() > CONTENT_PROGRESS_TIMEOUT,
            "fixture did not exceed the short deadline"
        );
    }
    connection.close(0u32.into(), b"fixture complete");
    fixture.await.unwrap();
    b_node.shutdown().await.unwrap();
    a_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_existing_link_restores_content_source_after_replacement_fails() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    b.set_role(cipherfs::core::index::Role::Partial).unwrap();
    a.write_file("remote", b"healthy retained route").unwrap();
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    b_node.synchronize(direct_addr(&a_node)).await.unwrap();
    let retained = b_node
        .links
        .lock()
        .unwrap()
        .get(&a_node.node_id())
        .unwrap()
        .clone();
    let replacement = b_node.connect_peer(direct_addr(&a_node)).await.unwrap();
    let failed = Arc::new(PeerCiphertextSource {
        store: RemoteObjectStore {
            connection: replacement.clone(),
            runtime: tokio::runtime::Handle::current(),
            cancelled: Arc::new(AtomicBool::new(true)),
        },
        source_id: peer_source_id(a_node.node_id().as_bytes()),
        _connection_guard: None,
    });
    b.add_content_source(failed).unwrap();
    assert!(matches!(
        b.read_file("remote"),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    assert!(retained.store.connection.close_reason().is_none());
    b_node.synchronize(direct_addr(&a_node)).await.unwrap();
    assert_eq!(b.read_file("remote").unwrap(), b"healthy retained route");
    replacement.close(0u32.into(), b"fixture complete");
    b_node.shutdown().await.unwrap();
    a_node.shutdown().await.unwrap();
}

fn enroll(directory: &std::path::Path, name: &str, manager: &Vault) -> Arc<Vault> {
    let pending = cipherfs::core::vault::PendingDevice::new(name).unwrap();
    let bundle = manager.enroll_device(&pending.request().unwrap()).unwrap();
    Arc::new(
        pending
            .complete(
                directory.join(name),
                "pw",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    )
}

#[test]
fn peer_source_identity_uses_canonical_public_key_text() {
    assert_eq!(
        peer_source_id(&[0; 32]),
        "p2p:0000000000000000000000000000000000000000000000000000"
    );
}

fn add_fixed_listing_author(
    manager: &Vault,
    key: &cipherfs::core::crypto::DeviceKey,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::crypto::PublicKeyAlgorithm;
    use cipherfs::core::index::{Segment, segment};
    use cipherfs::core::wire::{SignedBytes, generated as pb, pairing_generated as pairing_pb};
    use prost::Message;

    let body = pairing_pb::EnrollmentRequestBody {
        device_id: key.device_id().0.to_vec(),
        key_exchange_public_key: Some(pb::PublicKey {
            algorithm: PublicKeyAlgorithm::XWing.id() as i32,
            value: key.kx_public().to_vec(),
        }),
        access_role: 1,
        storage_role: pb::StorageRole::Full as i32,
        name: format!("listing {}", key.device_id()),
        owner_label: None,
        max_format: cipherfs::core::wire::LOCAL_MAX_FORMAT,
        readable_content_schemes: None,
    }
    .encode_to_vec();
    let request = pairing_pb::EnrollmentRequest {
        request: Some(
            SignedBytes::sign_with_domain(
                crate::core::format::labels::DEVICE_ENROLLMENT,
                body,
                key,
            )?
            .to_protobuf(),
        ),
    }
    .encode_to_vec();
    let request = cipherfs::core::vault::EnrollmentRequest::decode_protobuf(&request)?;
    let bundle = manager.enroll_device(&request)?;
    let genesis_epoch = bundle.member.enrollment_epoch;
    let mut aad = Vec::new();
    aad.extend_from_slice(&bundle.init_info.trust_anchor.vault_id.0);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&bundle.member.enrollment_epoch.0);
    aad.extend_from_slice(&key.device_id().0);
    let epoch_keys = key.open_sealed(
        &bundle.member.sealed_epoch_key_bundle,
        crate::core::format::labels::MEMBER_ADMISSION_BUNDLE,
        &aad,
    )?;
    let epoch_keys = pb::EpochKeyBundle::decode(epoch_keys.as_slice())?;
    let master = epoch_keys
        .keys
        .iter()
        .find(|entry| {
            entry
                .key_epoch
                .as_ref()
                .is_some_and(|epoch| epoch.value.as_slice() == genesis_epoch.0)
        })
        .ok_or("Missing fixture epoch key")?;
    let index_key = segment::index_key(master.key_secret.as_slice().try_into()?);
    let mut previous = None;
    for seq in 1..=2 {
        let mut segment = Segment {
            causality: cipherfs::core::index::SegmentCausality {
                base: cipherfs::core::index::SourceBase::Anchor(
                    bundle.init_info.trust_anchor.genesis_hash,
                ),
                ..Default::default()
            },
            format: cipherfs::core::wire::LOCAL_MAX_FORMAT,
            vault_id: manager.vault_id()?,
            device: key.device_id(),
            seq,
            prev: previous,
            epoch: genesis_epoch,
            time_ms: 1,
            batch: None,
            records: Vec::new(),
            record_commits: Vec::new(),
            record_bodies: Vec::new(),
        };
        segment.prepare_record_bodies()?;
        let bytes = segment::encode(&segment, &index_key, key)?;
        assert_eq!(manager.import_segment(&bytes)?, ImportOutcome::Imported);
        previous = Some(segment::segment_hash(&bytes));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn canonical_peer_pages_and_requests_reject_unsupported_names()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use cipherfs::core::crypto::DeviceKey;

    let directory = tempfile::tempdir()?;
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw")?);
    // Two fixed Ed25519 keys; fixed-width base32 text orders like their bytes.
    let short = DeviceKey::from_seed(&std::array::from_fn(|index| index as u8))?;
    let long = DeviceKey::from_seed(&[1; 32])?;
    assert!(short.device_id() < long.device_id());
    assert!(short.device_id().to_string() < long.device_id().to_string());
    add_fixed_listing_author(&a, &short)?;
    add_fixed_listing_author(&a, &long)?;
    let pending = cipherfs::core::vault::PendingDevice::new("reader")?;
    let bundle = a.enroll_device(&pending.request()?)?;
    let b = Arc::new(pending.complete(
        directory.path().join("b"),
        "pw",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?);
    let a_node = P2pSyncNode::bind(a.clone(), RelayConfig::no_relay()).await?;
    let b_node = P2pSyncNode::bind(b, RelayConfig::no_relay()).await?;
    let connection = b_node.connect_peer(direct_addr(&a_node)).await?;
    let store = RemoteObjectStore {
        connection: connection.clone(),
        runtime: tokio::runtime::Handle::current(),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let expected: Vec<_> = a
        .list_segments(None, usize::MAX)?
        .into_iter()
        .map(|name| name.to_string())
        .collect();
    let mut actual = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let reader = store.clone();
        let cursor = after.clone();
        let page = spawn_core_worker(move || reader.list("i/", cursor.as_deref(), 1)).await??;
        assert!(page.entries.len() <= 1);
        for entry in page.entries {
            assert_eq!(
                ObjectName::parse_checked(&entry.name)?
                    .expected_content()
                    .map(|(_, len)| len),
                Some(entry.size_bytes)
            );
            actual.push(entry.name);
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(actual, expected);
    let prefix = ObjectName::device_segment_prefix(&short.device_id());
    let partial_prefix = prefix
        .strip_suffix('/')
        .ok_or("Missing fixture prefix suffix")?
        .to_owned();
    let reader = store.clone();
    let first = spawn_core_worker(move || reader.list(&partial_prefix, None, 1)).await??;
    assert_eq!(first.entries.len(), 1);
    assert!(first.entries[0].name.starts_with(&prefix));
    let cursor = ObjectName::segment_cursor_after(&short.device_id(), 1);
    let reader = store.clone();
    let last = spawn_core_worker(move || reader.list(&prefix, Some(&cursor), 1)).await??;
    assert_eq!(last.entries.len(), 1);
    assert!(matches!(
        ObjectName::parse_checked(&last.entries[0].name)?,
        ObjectName::Segment { seq: 2, .. }
    ));
    assert_eq!(last.next_after, None);

    let (name, bytes) = a
        .export_segments_since(&[])?
        .into_iter()
        .next()
        .ok_or("Missing fixture segment")?;
    let canonical = name.to_string();
    let before = a.local_frontier()?;
    for (requested, expected_status) in [
        (canonical.clone(), OK),
        (format!("i/ed25519-{}", &canonical[2..]), MISSING),
        (canonical.replace("b3-", "sha256-"), MISSING),
        (canonical.replace("b3-", "unknown-private-text."), MISSING),
    ] {
        let (mut send, mut recv) = request(&connection, GET).await?;
        write_string(&mut send, &requested).await?;
        finish(&mut send)?;
        assert_eq!(read_array::<1>(&mut recv).await?[0], expected_status);
        if expected_status == OK {
            assert_eq!(read_sized(&mut recv).await?, bytes);
        }
        expect_eof(&mut recv).await?;
        let (mut send, mut recv) = request(&connection, PUT).await?;
        write_string(&mut send, &requested).await?;
        write_all(&mut send, &(bytes.len() as u64).to_be_bytes()).await?;
        write_all(&mut send, &bytes).await?;
        finish(&mut send)?;
        assert_eq!(
            read_array::<1>(&mut recv).await?[0],
            if expected_status == OK {
                PRESENT
            } else {
                DENIED
            }
        );
        expect_eof(&mut recv).await?;
        assert_eq!(a.local_frontier()?, before);
    }
    a_node.shutdown().await?;
    b_node.shutdown().await?;
    Ok(())
}

async fn assert_bodies(vaults: &[&Arc<Vault>], bodies: &[(&str, &[u8])]) {
    for vault in vaults {
        let vault = (*vault).clone();
        let bodies = bodies
            .iter()
            .map(|(path, body)| (path.to_string(), body.to_vec()))
            .collect::<Vec<_>>();
        blocking(move || {
            for (path, body) in bodies {
                assert_eq!(vault.read_file(&path).unwrap(), body);
            }
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_approved_device_first_direct_quic_exchange_reaches_unknown_old_member() {
    let directory = tempfile::tempdir().unwrap();
    let a = Vault::create(directory.path().join("a"), "pw").unwrap();
    let b = enroll(directory.path(), "b", &a);
    let c = enroll(directory.path(), "c", &a);
    assert!(!b.is_member(&c.device_id().unwrap()).unwrap());
    b.write_file("from-b", b"old member body").unwrap();
    c.write_file("from-c", b"new member body").unwrap();
    let (b_node, c_node) = (node(&b).await, node(&c).await);
    let frontier = b.local_frontier().unwrap();
    c_node
        .connect_content_peer(direct_addr(&b_node))
        .await
        .unwrap();
    assert!(b.is_member(&c.device_id().unwrap()).unwrap());
    assert_eq!(b.local_frontier().unwrap(), frontier);
    assert!(!b.exists("from-c").unwrap());
    assert!(!c.exists("from-b").unwrap());
    c_node.synchronize(direct_addr(&b_node)).await.unwrap();
    assert_bodies(
        &[&b, &c],
        &[
            ("from-b", b"old member body"),
            ("from-c", b"new member body"),
        ],
    )
    .await;
    b_node.shutdown().await.unwrap();
    c_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independently_approved_unknown_peers_exchange_both_authority_branches_on_first_quic_connection()
 {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let (a_node, b_node) = (node(&a).await, node(&b).await);
    b_node.synchronize(direct_addr(&a_node)).await.unwrap();
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
    let c = enroll(directory.path(), "c", &a);
    let d = enroll(directory.path(), "d", &b);
    assert!(!c.is_member(&d.device_id().unwrap()).unwrap());
    assert!(!d.is_member(&c.device_id().unwrap()).unwrap());
    c.write_file("from-c", b"branch c").unwrap();
    d.write_file("from-d", b"branch d").unwrap();
    let (c_node, d_node) = (node(&c).await, node(&d).await);
    c_node.synchronize(direct_addr(&d_node)).await.unwrap();
    assert_bodies(
        &[&c, &d],
        &[("from-c", b"branch c"), ("from-d", b"branch d")],
    )
    .await;
    assert_eq!(c.members().unwrap().len(), 4);
    assert_eq!(d.members().unwrap().len(), 4);
    c_node.shutdown().await.unwrap();
    d_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrently_approved_old_epoch_peer_learns_repaired_current_keys_during_quic_handshake() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let w = enroll(directory.path(), "w", &a);
    let (a_node, b_node) = (node(&a).await, node(&b).await);
    b_node.synchronize(direct_addr(&a_node)).await.unwrap();
    a_node.shutdown().await.unwrap();
    let c = enroll(directory.path(), "c", &a);
    let epoch = b.revoke_device(w.device_id().unwrap()).unwrap();
    b.write_file("new-epoch", b"after concurrent revocation")
        .unwrap();
    c.write_file("old-epoch", b"offline approved").unwrap();
    assert!(!b.is_member(&c.device_id().unwrap()).unwrap());
    assert!(!c.has_epoch_key(epoch).unwrap());
    let c_node = node(&c).await;
    c_node.synchronize(direct_addr(&b_node)).await.unwrap();
    assert!(c.has_epoch_key(epoch).unwrap());
    assert!(!c.is_member(&w.device_id().unwrap()).unwrap());
    assert_bodies(
        &[&b, &c],
        &[
            ("new-epoch", b"after concurrent revocation"),
            ("old-epoch", b"offline approved"),
        ],
    )
    .await;
    b_node.shutdown().await.unwrap();
    c_node.shutdown().await.unwrap();
}

// Header, AEAD tag and device signature of the smallest possible segment.
const MIN_AUTHORITY_SEGMENT_BYTES: usize =
    cipherfs::core::index::segment::SEGMENT_HEADER_BYTES + 16 + 64;

/// Raw proof payload, without the sender's validation, for rejection tests.
fn proof_payload(declared_bytes: u64, count: u32, segments: &[&[u8]]) -> Vec<u8> {
    let mut payload = declared_bytes.to_be_bytes().to_vec();
    payload.extend_from_slice(&count.to_be_bytes());
    for bytes in segments {
        payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(bytes);
    }
    payload
}

/// Opcode and fragment framing around any payload, with valid fragment hashes.
fn fragment_frame(declared_bytes: u64, payload: &[u8]) -> Vec<u8> {
    const PART_SIZE_BYTES: usize = 1024 * 1024;
    let parts = payload.chunks(PART_SIZE_BYTES).collect::<Vec<_>>();
    let mut frame = vec![AUTHORITY_PROOF];
    frame.extend_from_slice(b"CFSFRAG\n");
    frame.push(crate::sync::peer_artifact::ArtifactKind::AuthorityProof as u8);
    frame.extend_from_slice(&declared_bytes.to_be_bytes());
    frame.extend_from_slice(&(parts.len() as u32).to_be_bytes());
    frame.extend_from_slice(&(PART_SIZE_BYTES as u32).to_be_bytes());
    frame.extend_from_slice(blake3::hash(payload).as_bytes());
    for part in parts {
        frame.extend_from_slice(&(part.len() as u32).to_be_bytes());
        frame.extend_from_slice(blake3::hash(part).as_bytes());
        frame.extend_from_slice(part);
    }
    frame
}

fn proof_frame(proof: &[Vec<u8>]) -> Vec<u8> {
    let segments = proof.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let payload = proof_payload(
        proof.iter().map(Vec::len).sum::<usize>() as u64,
        proof.len() as u32,
        &segments,
    );
    fragment_frame(payload.len() as u64, &payload)
}

async fn rejected_raw_frame(dialer: &P2pSyncNode, target: &P2pSyncNode, frame: &[u8]) {
    let connection = dialer
        .node
        .endpoint()
        .connect(direct_addr(target), P2P_PROTOCOL)
        .await
        .unwrap();
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    let _ = send.write_all(frame).await;
    let _ = send.finish();
    tokio::time::timeout(Duration::from_secs(3), connection.closed())
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_quic_proof_rejects_bad_frames_other_vaults_and_identity_impersonation_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    let stranger = Arc::new(Vault::create(directory.path().join("stranger"), "pw").unwrap());
    a.write_file("private", b"private body").unwrap();
    let (a_node, b_node, stranger_node) = (node(&a).await, node(&b).await, node(&stranger).await);
    let proof = b
        .export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
        .unwrap();
    let snapshot = || {
        (
            a.local_frontier().unwrap(),
            a.members().unwrap(),
            a.current_epoch().unwrap(),
            a.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
        )
    };
    let before = snapshot();
    let max_size_bytes = cipherfs::core::LogicalArtifactLimits::default().max_wire_size_bytes();
    let oversize = fragment_frame(max_size_bytes as u64 + 1, &[]);
    let segment = vec![0; MIN_AUTHORITY_SEGMENT_BYTES];
    let bad_count = proof_payload(MIN_AUTHORITY_SEGMENT_BYTES as u64, u32::MAX, &[&segment]);
    let bad_count = fragment_frame(bad_count.len() as u64, &bad_count);
    let mut bad_length = proof_payload(MIN_AUTHORITY_SEGMENT_BYTES as u64, 1, &[]);
    bad_length.extend_from_slice(&u32::MAX.to_be_bytes());
    bad_length.extend_from_slice(&segment);
    let bad_length = fragment_frame(bad_length.len() as u64, &bad_length);
    let empty = proof_payload(0, 0, &[]);
    let empty = fragment_frame(empty.len() as u64, &empty);
    let header_overflow = proof_payload(max_size_bytes as u64, 1, &[&segment]);
    let header_overflow = fragment_frame(header_overflow.len() as u64, &header_overflow);
    let mut truncated = proof_frame(&proof);
    truncated.pop();
    let mut tampered = proof.clone();
    *tampered[0].last_mut().unwrap() ^= 1;
    let mut trailing = proof_frame(&proof);
    trailing.push(0);
    for frame in [
        oversize,
        bad_count,
        bad_length,
        empty,
        header_overflow,
        truncated,
        proof_frame(&tampered),
        trailing,
        proof_frame(
            &stranger
                .export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())
                .unwrap(),
        ),
    ] {
        rejected_raw_frame(&b_node, &a_node, &frame).await;
        assert_eq!(snapshot(), before);
    }
    rejected_raw_frame(&stranger_node, &a_node, &proof_frame(&proof)).await;
    assert_eq!(snapshot(), before);
    for opcode in [LIST, GET, PUT, GET_UNIT, GET_UNITS, NOTIFY] {
        rejected_raw_frame(&b_node, &a_node, &[opcode]).await;
        rejected_raw_frame(&stranger_node, &a_node, &[opcode]).await;
        assert_eq!(snapshot(), before);
    }
    assert!(!b.exists("private").unwrap());
    assert!(!stranger.exists("private").unwrap());
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
    stranger_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_exchange_segments_both_ways_and_read_content_from_the_peer() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "password").unwrap());
    let b = Arc::new(
        {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        directory.path().join("b"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap(),
    );
    a.write_file("from-a", &vec![7u8; 300_000]).unwrap();
    b.write_file("from-b", b"written on b").unwrap();
    b.flush_pending_records().unwrap();
    let b_device = b.device_id().unwrap();
    let b_position = b
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|position| position.device == b_device)
        .unwrap();
    assert!(
        !a.local_frontier()
            .unwrap()
            .iter()
            .any(|position| position.device == b_device)
    );
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    assert_eq!(*a_node.node_id().as_bytes(), a.device_id().unwrap().0);
    let report = a_node
        .synchronize(b_node.node_addr().await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        a.local_frontier()
            .unwrap()
            .into_iter()
            .find(|position| position.device == b_device),
        Some(b_position)
    );
    assert!(report.uploaded_segments >= 1);
    let a_device = a.device_id().unwrap();
    assert_eq!(
        b.local_frontier()
            .unwrap()
            .into_iter()
            .find(|position| position.device == a_device),
        a.local_frontier()
            .unwrap()
            .into_iter()
            .find(|position| position.device == a_device)
    );
    for vault in [&a, &b] {
        let vault = vault.clone();
        blocking(move || {
            assert_eq!(vault.read_file("from-a").unwrap(), vec![7u8; 300_000]);
            assert_eq!(vault.read_file("from-b").unwrap(), b"written on b");
            assert_eq!(vault.members().unwrap().len(), 2);
        })
        .await;
    }
    // Reading b's content moved a's content position; once that position
    // is published, another exchange transfers nothing.
    let again = a_node
        .synchronize(b_node.node_addr().await.unwrap())
        .await
        .unwrap();
    assert_eq!(again.applied_segments, 0);
    let settled = a_node
        .synchronize(b_node.node_addr().await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        (settled.applied_segments, settled.uploaded_segments),
        (0, 0)
    );
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_of_another_vault_is_refused_and_learns_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "password").unwrap());
    let stranger = Arc::new(Vault::create(directory.path().join("s"), "password").unwrap());
    a.write_file("private", b"secret").unwrap();
    let a_node = node(&a).await;
    let stranger_node = node(&stranger).await;
    assert!(
        stranger_node
            .synchronize(a_node.node_addr().await.unwrap())
            .await
            .is_err()
    );
    let before = blocking({
        let a = a.clone();
        move || a.local_frontier().unwrap()
    })
    .await;
    assert!(
        a_node
            .synchronize(stranger_node.node_addr().await.unwrap())
            .await
            .is_err()
    );
    blocking(move || {
        assert!(!stranger.exists("private").unwrap());
        assert_eq!(stranger.members().unwrap().len(), 1);
        assert_eq!(a.local_frontier().unwrap(), before);
        assert_eq!(a.members().unwrap().len(), 1);
    })
    .await;
    a_node.shutdown().await.unwrap();
    stranger_node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn segments_relay_through_a_middle_device() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "password").unwrap());
    let b = Arc::new(
        {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        directory.path().join("b"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap(),
    );
    let c = Arc::new(
        {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        directory.path().join("c"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap(),
    );
    a.write_file("relayed", b"via b").unwrap();
    let (a_node, b_node, c_node) = (node(&a).await, node(&b).await, node(&c).await);
    a_node
        .synchronize(b_node.node_addr().await.unwrap())
        .await
        .unwrap();
    c_node
        .synchronize(b_node.node_addr().await.unwrap())
        .await
        .unwrap();
    blocking(move || {
        assert!(c.exists("relayed").unwrap());
        assert_eq!(c.members().unwrap().len(), 3);
    })
    .await;
    for node in [a_node, b_node, c_node] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_serves_many_units_in_one_batched_request() {
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "password").unwrap());
    let b = Arc::new(
        {
            let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        directory.path().join("b"),
                        "password",
                        &bundle,
                        cipherfs::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap(),
    );
    let mut hashes = Vec::new();
    for index in 0..5u8 {
        let path = format!("unit-{index}");
        a.write_file(&path, &vec![index; 70_000 + usize::from(index)])
            .unwrap();
        hashes.extend(a.content_units(&path).unwrap());
    }
    let (a_node, b_node) = (node(&a).await, node(&b).await);
    b_node
        .synchronize(a_node.node_addr().await.unwrap())
        .await
        .unwrap();
    let connection = b_node
        .connect_peer(a_node.node_addr().await.unwrap())
        .await
        .unwrap();
    let store = RemoteObjectStore {
        connection,
        runtime: tokio::runtime::Handle::current(),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut wanted = hashes.clone();
    wanted.push([9; 32]);
    let found = blocking(move || {
        let mut found = Vec::new();
        store
            .fetch_units_to(&wanted, &mut |hash, stated, bytes| {
                found.push((hash, stated, bytes.to_vec()));
                Ok(())
            })
            .unwrap();
        found
    })
    .await;
    assert_eq!(
        found.iter().map(|(hash, _, _)| *hash).collect::<Vec<_>>(),
        hashes
    );
    // Each unit comes with the encryption its holder opened it under.
    let held = a.peer_content_access(b.device_id().unwrap()).unwrap();
    for (hash, stated, bytes) in found {
        assert!(a.unit_opens_for_test(&hash, &bytes).unwrap());
        let (encryption, _) = held.fetch_unit(&hash).unwrap().unwrap();
        assert_eq!(stated, Some(encryption));
        assert_eq!(encryption.subtree, cipherfs::core::index::SubtreeId::ROOT);
    }
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
}

#[test]
fn a_served_unit_frames_its_scheme_epoch_and_subtree() {
    let encryption = UnitEncryption {
        scheme: ContentScheme::CURRENT,
        epoch: KeyEpoch(std::array::from_fn(|index| index as u8)),
        subtree: SubtreeId([0x5a; 16]),
    };
    let frame = encryption_frame(encryption);
    assert_eq!(frame[..4], ContentScheme::CURRENT.code().to_be_bytes());
    assert_eq!(frame[4..36], encryption.epoch.0);
    assert_eq!(frame[36..], encryption.subtree.0);
    assert_eq!(parse_encryption_frame(&frame).unwrap(), encryption);
    let mut unknown = frame;
    unknown[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        parse_encryption_frame(&unknown),
        Err(P2pSyncError::Protocol(_))
    ));
}

/// The status a peer gives one unit, or `None` if the connection ended.
async fn unit_status(connection: &Connection, opcode: u8, unit: [u8; 32]) -> Option<u8> {
    let asked = async {
        let (mut send, mut recv) = request(connection, opcode).await?;
        if opcode == GET_UNITS {
            write_all(&mut send, &1u16.to_be_bytes()).await?;
        }
        write_all(&mut send, &unit).await?;
        finish(&mut send)?;
        let status = read_array::<1>(&mut recv).await?[0];
        if opcode == GET_UNITS && status == OK {
            return Ok(read_array::<1>(&mut recv).await?[0]);
        }
        Ok::<_, P2pSyncError>(status)
    };
    tokio::time::timeout(Duration::from_secs(3), asked)
        .await
        .ok()
        .and_then(|status| status.ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unit_requests_are_answered_only_while_both_devices_are_members() {
    // A unit is named by its plaintext and a revoked device keeps the unit
    // key, so telling it which units are held would confirm guessed
    // plaintexts (format C6). Its open connection answers only DENIED.
    let directory = tempfile::tempdir().unwrap();
    let a = Arc::new(Vault::create(directory.path().join("a"), "pw").unwrap());
    let b = enroll(directory.path(), "b", &a);
    a.write_file("held", b"a unit some guess could name")
        .unwrap();
    let held = a.content_units("held").unwrap()[0];
    let absent = [0x6e; 32];
    let (a_node, b_node) = (node(&a).await, node(&b).await);
    b_node.synchronize(direct_addr(&a_node)).await.unwrap();
    let connection = b_node.connect_peer(direct_addr(&a_node)).await.unwrap();
    for opcode in [GET_UNIT, GET_UNITS] {
        assert_eq!(unit_status(&connection, opcode, held).await, Some(OK));
        assert_eq!(
            unit_status(&connection, opcode, absent).await,
            Some(MISSING)
        );
    }
    let revoking = a.clone();
    let b_device = b.device_id().unwrap();
    blocking(move || revoking.revoke_device(b_device).unwrap()).await;
    for opcode in [GET_UNIT, GET_UNITS] {
        for unit in [held, absent] {
            let status = unit_status(&connection, opcode, unit).await;
            assert!(
                matches!(status, None | Some(DENIED)),
                "opcode {opcode}: {status:?}"
            );
        }
    }
    assert!(b_node.connect_peer(direct_addr(&a_node)).await.is_err());
    a_node.shutdown().await.unwrap();
    b_node.shutdown().await.unwrap();
}
