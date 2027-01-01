//! Candidate real QUIC regression. Large artifacts contain real Core-signed
//! record metadata produced by public writes, never padding or forged lengths.
use super::*;
use crate::sync::pairing::{PairTicket, PairingAcceptance, PairingListener};
use cipherfs::core::LogicalArtifactLimits;
use cipherfs::core::vault::PendingDevice;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn direct(node: &P2pSyncNode) -> TestResult<NodeAddr> {
    let socket = node
        .node
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find(std::net::SocketAddr::is_ipv4)
        .ok_or("IPv4 fixture socket missing")?;
    Ok(
        NodeAddr::new(node.node_id()).with_direct_addresses([std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            socket.port(),
        ))]),
    )
}

fn large_owner(path: &std::path::Path) -> TestResult<(Arc<Vault>, Arc<Vault>)> {
    let owner = Vault::create(path.join("owner"), "pw")?;
    let pending = PendingDevice::new("existing-reader")?;
    let enrollment = owner.enroll_device(&pending.request()?)?;
    let reader = pending.complete(
        path.join("reader"),
        "pw",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    for index in 0..12288u64 {
        let path = format!(
            "real-records/{index:05}/{}",
            vec!["long-key-component".repeat(13); 15].join("/")
        );
        owner.write_file(&path, b"")?;
    }
    owner.write_file("live-body", b"real authenticated content")?;
    // A genuine membership change makes all previous causal segments necessary.
    let marker = PendingDevice::new("causal-proof-marker")?;
    owner.enroll_device(&marker.request()?)?;
    Ok((Arc::new(owner), Arc::new(reader)))
}

struct OwnedTask<T>(Option<tokio::task::JoinHandle<T>>);
impl<T> OwnedTask<T> {
    fn new(task: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(task))
    }
    async fn join(&mut self) -> TestResult<T> {
        let result = self.0.as_mut().ok_or("test task was already joined")?.await;
        self.0.take();
        Ok(result?)
    }
}
impl<T> Drop for OwnedTask<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_large_proof_and_sas_approval_cross_quic_with_core_authentication() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().to_path_buf();
    let (owner, reader) = tokio::task::spawn_blocking(move || large_owner(&path)).await??;
    let limits = LogicalArtifactLimits::new(256 * 1024 * 1024)?;
    let source = owner.clone();
    let proof_size_bytes = tokio::task::spawn_blocking(move || -> TestResult<_> {
        let proof = source.export_authority_proof(limits)?;
        let size_bytes = proof.iter().try_fold(0usize, |sum, bytes| {
            sum.checked_add(bytes.len()).ok_or("proof size overflow")
        })?;
        assert!(size_bytes > 0);
        for segment in &proof {
            cipherfs::core::index::segment::verify_signature(segment)?;
        }
        assert!(peer_artifact_encoded(&proof, limits)?.len() > 0);
        Ok(size_bytes)
    })
    .await??;
    assert!(proof_size_bytes > 0);

    let source_node =
        P2pSyncNode::bind_with_port(owner.clone(), RelayConfig::no_relay(), 0, limits).await?;
    let reader_node =
        P2pSyncNode::bind_with_port(reader.clone(), RelayConfig::no_relay(), 0, limits).await?;
    let default_node = P2pSyncNode::bind(reader.clone(), RelayConfig::no_relay()).await?;
    let result: TestResult = async {
        assert!(
            default_node
                .connect_peer(direct(&source_node)?)
                .await
                .is_ok()
        );
        reader_node
            .connect_content_peer(direct(&source_node)?)
            .await?;
        let report = reader_node.synchronize(direct(&source_node)?).await?;
        assert!(report.applied_segments > 0);
        assert_eq!(reader.head("live-body")?.size, 26);
        let reading = reader.clone();
        assert_eq!(
            tokio::task::spawn_blocking(move || reading.read_file("live-body")).await??,
            b"real authenticated content"
        );

        let listener =
            PairingListener::new("large-new-device", RelayConfig::no_relay(), limits).await?;
        let ticket = PairTicket::parse(listener.ticket_text()?.expose_secret())?;
        let mut incoming = OwnedTask::new(tokio::spawn(listener.incoming()));
        let acceptance =
            PairingAcceptance::connect(owner.clone(), ticket, RelayConfig::no_relay(), limits)
                .await?;
        let receiver = incoming.join().await??;
        assert_eq!(receiver.sas(), acceptance.sas());
        let sas = acceptance.sas().to_owned();
        let joined_path = root.path().join("large-paired");
        let mut completed = OwnedTask::new(tokio::spawn(async move {
            receiver.complete(joined_path, "own-password").await
        }));
        let device = acceptance.confirm(&sas).await?;
        let joined = completed.join().await??;
        assert_eq!(joined.device_id()?, device);
        assert!(owner.is_member(&device)?);
        for (_, segment) in owner.export_segments_since(&[])? {
            joined.import_segment(&segment)?;
        }
        assert_eq!(joined.head("live-body")?.size, 26);
        assert_eq!(joined.list_file_entries("")?.len(), 12289);
        joined.close()?;
        Ok(())
    }
    .await;
    let default_shutdown = default_node.shutdown().await;
    let reader_shutdown = reader_node.shutdown().await;
    let source_shutdown = source_node.shutdown().await;
    result?;
    default_shutdown?;
    reader_shutdown?;
    source_shutdown?;
    Ok(())
}

fn peer_artifact_encoded(
    proof: &[Vec<u8>],
    limits: LogicalArtifactLimits,
) -> cipherfs::core::Result<Vec<u8>> {
    crate::sync::peer_artifact::encode_proof(proof, limits)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_shutdown_cancels_partial_proof_and_drains_without_admitting_its_claims() -> TestResult
{
    let root = tempfile::tempdir()?;
    let owner = Arc::new(Vault::create(root.path().join("owner"), "pw")?);
    let pending = PendingDevice::new("reader")?;
    let enrollment = owner.enroll_device(&pending.request()?)?;
    let reader = Arc::new(pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?);
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
    let source_node =
        P2pSyncNode::bind_with_port(owner, RelayConfig::no_relay(), 0, limits).await?;
    let reader_node = Arc::new(
        P2pSyncNode::bind_with_port(reader.clone(), RelayConfig::no_relay(), 0, limits).await?,
    );
    let server = source_node
        .server
        .lock()
        .map_err(|_| "server lock poisoned")?
        .take()
        .ok_or("server missing")?;
    server.abort();
    let _ = server.await;
    let endpoint = source_node.node.endpoint().clone();
    let (header_sent, header_received) = tokio::sync::oneshot::channel();
    let mut fixture = OwnedTask::new(tokio::spawn(async move {
        let connection = endpoint
            .accept()
            .await
            .ok_or("fixture endpoint closed")?
            .await?;
        let (mut send, mut recv) = connection.accept_bi().await?;
        assert_eq!(read_array::<1>(&mut recv).await?[0], AUTHORITY_PROOF);
        let _original_request = crate::sync::peer_artifact::receive(
            &mut recv,
            crate::sync::peer_artifact::ArtifactKind::AuthorityProof,
            crate::sync::peer_artifact::TransferLimits {
                logical: limits,
                absolute_timeout: REQUEST_TIMEOUT,
            },
        )
        .await?;
        send.write_all(&[OK]).await?;
        let mut header = [0u8; 57];
        header[..8].copy_from_slice(b"CFSFRAG\n");
        header[8] = crate::sync::peer_artifact::ArtifactKind::AuthorityProof as u8;
        header[9..17].copy_from_slice(&(33 * 1024 * 1024u64).to_be_bytes());
        header[17..21].copy_from_slice(&33u32.to_be_bytes());
        header[21..25].copy_from_slice(&(1024 * 1024u32).to_be_bytes());
        send.write_all(&header).await?;
        header_sent
            .send(())
            .map_err(|_| "fixture signal receiver closed")?;
        connection.closed().await;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    }));
    let address = direct(&source_node)?;
    let dialer = reader_node.clone();
    let before = reader.local_frontier()?;
    let mut connecting = OwnedTask::new(tokio::spawn(async move {
        dialer.connect_content_peer(address).await
    }));
    let result: TestResult = async {
        tokio::time::timeout(Duration::from_secs(3), header_received).await??;
        tokio::time::timeout(Duration::from_secs(3), reader_node.shutdown()).await??;
        assert!(
            tokio::time::timeout(Duration::from_secs(3), connecting.join())
                .await??
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(3), fixture.join()).await???;
        assert_eq!(reader.local_frontier()?, before);
        Ok(())
    }
    .await;
    let reader_shutdown = reader_node.shutdown().await;
    let source_shutdown = source_node.shutdown().await;
    result?;
    reader_shutdown?;
    source_shutdown?;
    Ok(())
}

// A real authenticated peer may spend more than one idle window preparing the
// first response. Once that response starts, a stalled artifact is still rejected.
async fn preparation_wait_keeps_transfer_idle_bound(stalled: bool) -> TestResult {
    use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
    let root = tempfile::tempdir()?;
    let owner = Arc::new(Vault::create(root.path().join("owner"), "pw")?);
    let pending = PendingDevice::new("reader")?;
    let enrollment = owner.enroll_device(&pending.request()?)?;
    let reader = Arc::new(pending.complete(
        root.path().join("reader"),
        "pw",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?);
    owner.write_file("prepared-body", b"authenticated prepared artifact")?;
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
    let source_node =
        P2pSyncNode::bind_with_port(owner, RelayConfig::no_relay(), 0, limits).await?;
    let reader_node =
        Arc::new(P2pSyncNode::bind_with_port(reader, RelayConfig::no_relay(), 0, limits).await?);
    let server = source_node
        .server
        .lock()
        .map_err(|_| "server lock poisoned")?
        .take()
        .ok_or("server missing")?;
    server.abort();
    let _ = server.await;
    let endpoint = source_node.node.endpoint().clone();
    let state = source_node.state.clone();
    let (ready, ready_received) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let mut fixture = OwnedTask::new(tokio::spawn(async move {
        let connection = endpoint
            .accept()
            .await
            .ok_or("fixture endpoint closed")?
            .await?;
        let transfer = TransferLimits {
            logical: limits,
            absolute_timeout: REQUEST_TIMEOUT,
        };
        let (mut send, mut recv, kind, bytes) = {
            let (send, mut recv) = connection.accept_bi().await?;
            assert_eq!(read_array::<1>(&mut recv).await?[0], AUTHORITY_PROOF);
            let bytes =
                peer_artifact::receive(&mut recv, ArtifactKind::AuthorityProof, transfer).await?;
            let remote = DeviceId(*connection.remote_id().as_bytes());
            core_query(&state, move |vault| {
                let proof = peer_artifact::decode_proof(&bytes, limits)?;
                vault.admit_authority_proof(remote, &proof, limits)
            })
            .await?;
            core_query(&state, Vault::repair_member_epoch_keys).await?;
            let bytes = core_query(&state, move |vault| {
                let proof = vault.export_authority_proof(limits)?;
                peer_artifact::encode_proof(&proof, limits)
            })
            .await?;
            (send, recv, ArtifactKind::AuthorityProof, bytes)
        };
        // Hold the actual first response at the boundary after Core validation;
        // the large authenticated test above supplies the real CPU-heavy case.
        ready
            .send(())
            .map_err(|_| "fixture readiness receiver closed")?;
        tokio::select! {
            result = released => result.map_err(|_| "fixture release sender closed")?,
            _ = connection.closed() => return Err("client closed during Core preparation".into()),
        }
        write_all(&mut send, &[OK]).await?;
        if !stalled {
            peer_artifact::send(&mut send, kind, &bytes, transfer).await?;
            finish(&mut send)?;
        }
        // Keep both stream halves alive while intentionally withholding either
        // the proof header, so EOF cannot masquerade as idleness.
        connection.closed().await;
        let _ = &mut recv;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    }));
    let node = reader_node.clone();
    let address = direct(&source_node)?;
    let mut worker = OwnedTask::new(tokio::spawn(async move {
        node.connect_content_peer(address).await
    }));
    let result: TestResult = async {
        tokio::time::timeout(Duration::from_secs(5), ready_received).await??;
        assert!(tokio::time::timeout(
            CONTENT_PROGRESS_TIMEOUT + Duration::from_millis(100), worker.join(),
        ).await.is_err(), "Core preparation must not consume the transfer idle window");
        release.send(()).map_err(|_| "fixture release receiver closed")?;
        let result = tokio::time::timeout(Duration::from_secs(3), worker.join()).await??;
        if stalled {
            {
                assert!(matches!(result, Err(P2pSyncError::Core(cipherfs::core::Error::NetworkError(message)))
                    if message == "Peer artifact made no progress"));
            }
        } else {
            result?;
        }
        Ok(())
    }.await;
    let reader_shutdown = reader_node.shutdown().await;
    let source_shutdown = source_node.shutdown().await;
    let worker_cleanup = if worker.0.is_some() {
        tokio::time::timeout(Duration::from_secs(3), worker.join())
            .await
            .map(|_| ())
    } else {
        Ok(())
    };
    let fixture_cleanup = tokio::time::timeout(Duration::from_secs(3), fixture.join()).await;
    result?;
    reader_shutdown?;
    source_shutdown?;
    worker_cleanup?;
    fixture_cleanup???;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authority_preparation_uses_absolute_deadline_but_transfer_keeps_idle_bound() -> TestResult
{
    preparation_wait_keeps_transfer_idle_bound(false).await?;
    preparation_wait_keeps_transfer_idle_bound(true).await
}
