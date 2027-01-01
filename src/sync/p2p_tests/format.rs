//! Real authenticated QUIC capability, import-barrier and bootstrap-key evidence.

use super::super::*;
use super::direct_addr;
use cipherfs::core::{
    Error,
    crypto::{EncryptionAlgorithm, seal},
    index::{IndexRecord, KeyEpoch, ObjectIdentityKey, SegmentRef, segment},
    wire::generated as pb,
};
use prost::Message;
use std::collections::BTreeMap;
use std::sync::{Mutex as StdMutex, atomic::AtomicUsize};
use zeroize::{Zeroize, Zeroizing};

#[path = "../../../tests/sync/support/wire_format_helpers.rs"]
mod wire_helpers;
use wire_helpers::*;

const FIXTURE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Default)]
struct RequestLog {
    fetched: StdMutex<Vec<ObjectName>>,
    ordinary_count: AtomicUsize,
}

impl RequestLog {
    fn fetched(&self) -> TestResult<Vec<ObjectName>> {
        Ok(self
            .fetched
            .lock()
            .map_err(|_| Error::Corrupted("Fixture request log poisoned".into()))?
            .clone())
    }
}

enum PeerResponse {
    Objects {
        objects: BTreeMap<String, (ObjectName, Vec<u8>)>,
        authority_proof: Vec<Vec<u8>>,
    },
    AuthorityProof(Vec<Vec<u8>>),
}

struct FixturePeer {
    node: P2pSyncNode,
    worker: JoinHandle<Result<()>>,
    requests: Arc<RequestLog>,
}

impl FixturePeer {
    async fn bind(vault: Arc<Vault>, response: PeerResponse) -> TestResult<Self> {
        let node = P2pSyncNode::bind(vault, RelayConfig::no_relay()).await?;
        let server = node
            .server
            .lock()
            .map_err(|_| Error::Corrupted("Fixture server lock poisoned".into()))?
            .take()
            .ok_or_else(|| Error::Corrupted("Missing fixture server task".into()))?;
        server.abort();
        match server.await {
            Err(error) if error.is_cancelled() => {}
            Err(error) => return Err(error.into()),
            Ok(()) => {
                return Err(
                    Error::Corrupted("Fixture server stopped before replacement".into()).into(),
                );
            }
        }
        let endpoint = node.node.endpoint().clone();
        let state = node.state.clone();
        let requests = Arc::new(RequestLog::default());
        let log = requests.clone();
        let worker = tokio::spawn(async move {
            let incoming = tokio::time::timeout(FIXTURE_TIMEOUT, endpoint.accept())
                .await
                .map_err(|_| P2pSyncError::Network("fixture connection timed out"))?
                .ok_or(P2pSyncError::Network(
                    "fixture endpoint closed before connection",
                ))?;
            let connection = tokio::time::timeout(FIXTURE_TIMEOUT, async { incoming.await })
                .await
                .map_err(|_| P2pSyncError::Network("fixture handshake timed out"))?
                .map_err(|_| P2pSyncError::Network("fixture connection failed"))?;
            match response {
                PeerResponse::Objects {
                    objects,
                    authority_proof,
                } => {
                    let remote = tokio::time::timeout(
                        FIXTURE_TIMEOUT,
                        fixture_authority(&state, &connection, &authority_proof),
                    )
                    .await
                    .map_err(|_| P2pSyncError::Network("fixture authority timed out"))??;
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        authorize_connection(&state, &connection).await?;
                        log.ordinary_count.fetch_add(1, Ordering::SeqCst);
                        tokio::time::timeout(FIXTURE_TIMEOUT, async {
                            let opcode = read_array::<1>(&mut recv).await?[0];
                            match opcode {
                                LIST => fixture_list(&objects, &mut send, &mut recv).await,
                                GET => {
                                    let text = read_string(&mut recv).await?;
                                    expect_eof(&mut recv).await?;
                                    let name = ObjectName::parse_checked(&text)?;
                                    log.fetched
                                        .lock()
                                        .map_err(|_| {
                                            P2pSyncError::Network("fixture request log poisoned")
                                        })?
                                        .push(name);
                                    write_payload(
                                        &mut send,
                                        objects.get(&text).map(|(_, bytes)| bytes.clone()),
                                    )
                                    .await
                                }
                                PUT => serve_put(&state, remote, true, &mut send, &mut recv).await,
                                GET_UNIT => {
                                    let content = core_query(&state, move |vault| {
                                        vault.peer_content_access(remote)
                                    })
                                    .await?;
                                    serve_unit(&state, content, &mut send, &mut recv).await
                                }
                                GET_UNITS => {
                                    let content = core_query(&state, move |vault| {
                                        vault.peer_content_access(remote)
                                    })
                                    .await?;
                                    serve_units(&state, content, &mut send, &mut recv).await
                                }
                                NOTIFY => {
                                    expect_eof(&mut recv).await?;
                                    write_all(&mut send, &[OK]).await?;
                                    finish(&mut send)
                                }
                                _ => Err(P2pSyncError::Protocol("unexpected fixture request")),
                            }
                        })
                        .await
                        .map_err(|_| P2pSyncError::Network("fixture object request timed out"))??;
                    }
                }
                PeerResponse::AuthorityProof(proof) => {
                    tokio::time::timeout(
                        FIXTURE_TIMEOUT,
                        fixture_authority(&state, &connection, &proof),
                    )
                    .await
                    .map_err(|_| P2pSyncError::Network("fixture authority response timed out"))??;
                    // A rejected proof closes the route before ordinary LIST/GET begins.
                    if connection.accept_bi().await.is_ok() {
                        log.ordinary_count.fetch_add(1, Ordering::SeqCst);
                        return Err(P2pSyncError::Protocol(
                            "ordinary request followed rejected proof",
                        ));
                    }
                }
            }
            Ok(())
        });
        Ok(Self {
            node,
            worker,
            requests,
        })
    }

    async fn shutdown(self) -> TestResult {
        self.node.shutdown().await?;
        tokio::time::timeout(FIXTURE_TIMEOUT, self.worker).await???;
        Ok(())
    }
}

async fn fixture_authority(
    state: &State,
    connection: &Connection,
    proof: &[Vec<u8>],
) -> Result<DeviceId> {
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(|_| P2pSyncError::Network("fixture authority stream failed"))?;
    if read_array::<1>(&mut recv).await?[0] != AUTHORITY_PROOF {
        return Err(P2pSyncError::Protocol("fixture expected authority proof"));
    }
    use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
    let limits = cipherfs::core::LogicalArtifactLimits::default();
    let transfer = TransferLimits {
        logical: limits,
        absolute_timeout: REQUEST_TIMEOUT,
    };
    let received =
        peer_artifact::receive(&mut recv, ArtifactKind::AuthorityProof, transfer).await?;
    let remote = DeviceId(*connection.remote_id().as_bytes());
    core_query(state, move |vault| {
        let received = peer_artifact::decode_proof(&received, limits)?;
        vault.admit_authority_proof(remote, &received, limits)
    })
    .await?;
    authorize_connection(state, connection).await?;
    write_all(&mut send, &[OK]).await?;
    let bytes = peer_artifact::encode_proof(proof, limits)?;
    peer_artifact::send(&mut send, ArtifactKind::AuthorityProof, &bytes, transfer).await?;
    finish(&mut send)?;
    Ok(remote)
}

fn proof_by_position(proof: &[Vec<u8>]) -> TestResult<BTreeMap<(DeviceId, u64), Vec<u8>>> {
    let mut positions = BTreeMap::new();
    for bytes in proof {
        let header = segment::verify_signature(bytes)?;
        if let Some(previous) = positions.insert((header.device, header.seq), bytes.clone()) {
            assert!(
                previous == *bytes,
                "authority position changed its original bytes"
            );
        }
    }
    assert_eq!(
        positions.len(),
        proof.len(),
        "authority proof repeats a position"
    );
    Ok(positions)
}

async fn fixture_list(
    objects: &BTreeMap<String, (ObjectName, Vec<u8>)>,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let prefix = read_string(recv).await?;
    let after = match read_array::<1>(recv).await?[0] {
        0 => None,
        1 => Some(read_string(recv).await?),
        _ => return Err(P2pSyncError::Protocol("invalid fixture cursor tag")),
    };
    let page_size = u16::from_be_bytes(read_array::<2>(recv).await?) as usize;
    validate_page_size(page_size)?;
    expect_eof(recv).await?;
    let mut entries: Vec<_> = objects
        .iter()
        .filter(|(text, _)| {
            text.starts_with(prefix.as_str()) && after.as_ref().is_none_or(|after| *text > after)
        })
        .take(page_size + 1)
        .collect();
    let has_more = entries.len() > page_size;
    entries.truncate(page_size);
    write_all(send, &[OK]).await?;
    write_all(send, &(entries.len() as u16).to_be_bytes()).await?;
    for (text, (_, bytes)) in &entries {
        write_string(send, text).await?;
        write_all(send, &(bytes.len() as u64).to_be_bytes()).await?;
    }
    match entries.last().filter(|_| has_more) {
        Some((text, _)) => {
            write_all(send, &[1]).await?;
            write_string(send, text).await?;
        }
        None => write_all(send, &[0]).await?,
    }
    finish(send)
}

fn add_object(
    objects: &mut BTreeMap<String, (ObjectName, Vec<u8>)>,
    bytes: Vec<u8>,
) -> TestResult<ObjectName> {
    let header = segment::peek_header(&bytes)?;
    let name = ObjectName::Segment {
        device: header.device,
        seq: header.seq,
        hash: segment::segment_hash(&bytes),
        len: bytes.len() as u64,
    };
    assert!(name.matches_payload(&bytes));
    objects.insert(name.to_string(), (name, bytes));
    Ok(name)
}

struct CandidateSegment {
    epoch: KeyEpoch,
    supported: Vec<u8>,
    high: Vec<u8>,
}

fn candidate_segment(
    author: &Vault,
    reader: &Vault,
    original: &[u8],
) -> TestResult<CandidateSegment> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    let header = segment::peek_header(original)?;
    let index_key = index_key_for(author, header.epoch)?;
    let signer = key(author)?;
    let candidate = Zeroizing::new([29u8; 32]);
    let epoch = KeyEpoch::for_key(&candidate);
    let reader_id = reader.device_id()?;
    let mut aad = Vec::new();
    aad.extend_from_slice(&author.vault_id()?.0);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&epoch.0);
    let mut wraps = author
        .members()?
        .into_iter()
        .map(|member| {
            Ok((
                member.device,
                seal::seal(
                    &member.kx_pk,
                    candidate.as_slice(),
                    cipherfs::core::format::labels::EPOCH_MEMBER_WRAP,
                    &aad,
                )?,
            ))
        })
        .collect::<cipherfs::core::Result<Vec<_>>>()?;
    wraps.sort_by_key(|(device, _)| *device);
    let (_, wrapped) = wraps
        .iter()
        .find(|(device, _)| *device == reader_id)
        .ok_or_else(|| Error::Corrupted("Missing fixture key recipient".into()))?;
    // The candidate is a real sealed key to this reader, not an invalid framing shortcut.
    let opened = key(reader)?.open_sealed(
        wrapped,
        crate::core::format::labels::EPOCH_MEMBER_WRAP,
        &aad,
    )?;
    assert!(opened.as_slice() == candidate.as_slice());
    let nonce = [37u8; 24];
    let mut previous_aad = cipherfs::core::format::labels::EPOCH_CHAIN
        .as_bytes()
        .to_vec();
    previous_aad.push(0);
    previous_aad.extend_from_slice(&EncryptionAlgorithm::XChaCha20Poly1305.id().to_be_bytes());
    previous_aad.extend_from_slice(&author.vault_id()?.0);
    previous_aad.extend_from_slice(&1u32.to_be_bytes());
    previous_aad.extend_from_slice(&epoch.0);
    let genesis_epoch = genesis_epoch_of(author)?;
    let previous_key = epoch_key_for(author, genesis_epoch)?;
    let mut bundle = pb::EpochKeyBundle {
        keys: vec![pb::EpochKeyMaterial {
            key_epoch: Some(pb::Digest {
                algorithm: cipherfs::core::crypto::HashAlgorithm::Blake3.id() as i32,
                value: genesis_epoch.0.to_vec(),
            }),
            key_secret: previous_key.to_vec(),
        }],
    };
    let plaintext = Zeroizing::new(bundle.encode_to_vec());
    for entry in &mut bundle.keys {
        entry.key_secret.zeroize();
    }
    let chain_key = Zeroizing::new(blake3::derive_key(
        cipherfs::core::format::labels::EPOCH_CHAIN_KEY,
        candidate.as_slice(),
    ));
    let cipher = XChaCha20Poly1305::new_from_slice(chain_key.as_slice())
        .map_err(|_| Error::Corrupted("Fixture key length invalid".into()))?;
    let ciphertext = cipher
        .encrypt(
            <&XNonce>::try_from(&nonce[..])?,
            Payload {
                msg: &plaintext,
                aad: &previous_aad,
            },
        )
        .map_err(|_| Error::Corrupted("Fixture previous-key seal failed".into()))?;
    let previous = pb::AeadCiphertext {
        algorithm: EncryptionAlgorithm::XChaCha20Poly1305.id() as i32,
        nonce: nonce.to_vec(),
        ciphertext,
    }
    .encode_to_vec();
    let identity = ObjectIdentityKey::from_master(&*epoch_key_for(author, genesis_epoch)?)?;
    let mut decoded = segment::decode_with_identity_key(original, &index_key, &identity)?;
    decoded.records = vec![IndexRecord::EpochKeys {
        epoch,
        parents: vec![genesis_epoch],
        recovery_pk: None,
        recovery_verify_pk: None,
        wraps,
        recovery_wrap: Vec::new(),
        recovery_rotation: None,
        historical_key_epochs: vec![],
        prev_key_under_new: previous,
    }];
    decoded.record_bodies.clear();
    decoded.causality.authority.sequence = decoded
        .causality
        .authority
        .previous
        .map_or(0, |previous| previous.authority_seq)
        .checked_add(1)
        .ok_or_else(|| Error::Corrupted("Fixture permission counter overflow".into()))?;
    decoded.causality.raw_context.clear();
    decoded.prepare_record_bodies()?;
    let supported = segment::encode(&decoded, &index_key, &signer)?;
    let mut roundtrip = segment::decode(&supported, &index_key)?;
    roundtrip.causality.raw_context.clear();
    assert_eq!(roundtrip, decoded);
    // The full outer signature authenticates format 3. Its old AEAD AAD remains
    // intentionally unusable, so an AEAD error cannot satisfy the format assertion.
    let high = rewrite_header(author, &supported, 3, header.seq)?;
    assert!(matches!(
        segment::verify_signature(&high),
        Err(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        })
    ));
    Ok(CandidateSegment {
        epoch,
        supported,
        high,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_quic_max_one_and_max_two_still_emit_format_one() -> TestResult {
    let directory = tempfile::tempdir()?;
    let a_path = directory.path().join("a");
    let b_path = directory.path().join("b");
    let a = Arc::new(Vault::create(&a_path, "pw")?);
    let b = Arc::new(enroll(directory.path(), "b", &a, 2)?);
    let a_id = a.device_id()?;
    let b_id = b.device_id()?;
    a.write_file("from-one", b"format one author")?;
    b.write_file("from-two", b"advertised two actual one")?;
    let a_node = P2pSyncNode::bind(a.clone(), RelayConfig::no_relay()).await?;
    let b_node = P2pSyncNode::bind(b.clone(), RelayConfig::no_relay()).await?;
    let report =
        tokio::time::timeout(FIXTURE_TIMEOUT, a_node.synchronize(direct_addr(&b_node))).await??;
    assert!(report.applied_segments > 0);
    assert!(report.uploaded_segments > 0);
    tokio::time::timeout(FIXTURE_TIMEOUT, b_node.synchronize(direct_addr(&a_node))).await??;
    for vault in [&a, &b] {
        let members = vault.members()?;
        assert_eq!(
            members
                .iter()
                .find(|member| member.device == a_id)
                .map(|member| member.max_format),
            Some(1)
        );
        assert_eq!(
            members
                .iter()
                .find(|member| member.device == b_id)
                .map(|member| member.max_format),
            Some(2)
        );
        for (_, bytes) in vault.export_segments_since(&[])? {
            assert_eq!(segment::peek_header(&bytes)?.format, 1);
        }
        let reader = Arc::clone(vault);
        let bodies = spawn_core_worker(move || -> cipherfs::core::Result<_> {
            Ok((reader.read_file("from-one")?, reader.read_file("from-two")?))
        })
        .await??;
        assert_eq!(bodies.0, b"format one author");
        assert_eq!(bodies.1, b"advertised two actual one");
    }
    a_node.shutdown().await?;
    b_node.shutdown().await?;
    drop(a_node);
    drop(b_node);
    drop(a);
    drop(b);
    for path in [a_path, b_path] {
        let vault = Vault::open(path, "pw")?;
        assert_eq!(
            vault
                .members()?
                .into_iter()
                .find(|member| member.device == b_id)
                .map(|member| member.max_format),
            Some(2)
        );
        assert_eq!(vault.read_file("from-one")?, b"format one author");
        assert_eq!(vault.read_file("from-two")?, b"advertised two actual one");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_signed_format_three_stops_publication_and_preserves_readable_files() -> TestResult {
    let directory = tempfile::tempdir()?;
    let author = Arc::new(Vault::create(directory.path().join("author"), "pw")?);
    let independent = enroll(directory.path(), "independent", &author, 2)?;
    let dependent = enroll(directory.path(), "dependent", &author, 1)?;
    let reader_path = directory.path().join("reader");
    let reader = Arc::new(enroll(directory.path(), "reader", &author, 1)?);
    // An ordinary exchange would publish a signed position immediately.
    let mut options = reader.write_options()?;
    options.publisher.publish_window_ms = 0;
    reader.set_write_options(options)?;
    for vault in [&independent, &dependent, reader.as_ref()] {
        import_all(&author, vault)?;
    }
    let mut objects = BTreeMap::new();
    let store_id = peer_store_id(&author.device_id()?);
    for marker in [ObjectName::Store(store_id)] {
        objects.insert(marker.to_string(), (marker, Vec::new()));
    }
    author.write_file("already-synced", b"previously synchronized content")?;
    import_all(&author, &reader)?;
    reader.add_content_source(author.cached_ciphertext_source()?)?;
    assert_eq!(
        reader.read_file("already-synced")?,
        b"previously synchronized content"
    );
    reader.write_file("local", b"local content")?;
    author.write_file("valid-prefix", b"supported prefix before the barrier")?;
    author.flush_pending_records()?;
    for (_, bytes) in author.export_segments_since(&[])? {
        add_object(&mut objects, bytes)?;
    }
    // Pin the supported chain before the future-format position exists. Sending
    // the author's later format-one template would anchor a conflicting fork.
    let supported_proof =
        author.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?;
    author.write_file("unsupported", b"synthetic unaccepted body")?;
    let original = latest(&author)?;
    let header = segment::peek_header(&original)?;
    let candidate = candidate_segment(&author, &reader, &original)?;
    let high_name = add_object(&mut objects, candidate.high.clone())?;
    let successor = rewrite_header(&author, &candidate.supported, 1, header.seq + 1)?;
    let successor_name = add_object(&mut objects, successor.clone())?;
    independent.write_file("independent", b"supported peer progresses over QUIC")?;
    let independent_wire = latest(&independent)?;
    assert_eq!(segment::peek_header(&independent_wire)?.format, 1);
    add_object(&mut objects, independent_wire.clone())?;
    // This source supplies the already validated content; the index bytes travel through QUIC.
    reader.add_content_source(independent.cached_ciphertext_source()?)?;
    dependent.write_file("causal", b"must wait for rejected dependency")?;
    let causal = causal_segment(
        &dependent,
        &latest(&dependent)?,
        SegmentRef {
            device: header.device,
            seq: header.seq,
            hash: segment::segment_hash(&candidate.high),
        },
    )?;
    let causal_header = segment::peek_header(&causal)?;
    add_object(&mut objects, causal.clone())?;
    let before = reader.local_frontier()?;
    let proof = reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?;
    let mut expected_proof = proof_by_position(&proof)?;
    for (position, bytes) in proof_by_position(&supported_proof)? {
        if let Some(previous) = expected_proof.insert(position, bytes.clone()) {
            assert!(
                previous == bytes,
                "supported proof changed a known original input"
            );
        }
    }
    let members = reader.members()?;
    let epoch = reader.current_epoch()?;
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    let fixture = FixturePeer::bind(
        author.clone(),
        PeerResponse::Objects {
            objects,
            authority_proof: supported_proof,
        },
    )
    .await?;
    let node = P2pSyncNode::bind(reader.clone(), RelayConfig::no_relay()).await?;
    let result = tokio::time::timeout(
        FIXTURE_TIMEOUT,
        node.synchronize(direct_addr(&fixture.node)),
    )
    .await?;
    assert!(
        matches!(
            result,
            Err(P2pSyncError::Engine(SyncEngineError::Core(
                Error::UnsupportedFormat {
                    format: 3,
                    supported: 1
                }
            )))
        ),
        "unexpected QUIC outcome: {result:?}"
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Upgrade all devices")
    );
    let body_reader = reader.clone();
    let bodies = spawn_core_worker(move || -> cipherfs::core::Result<_> {
        Ok((
            body_reader.read_file("valid-prefix")?,
            body_reader.read_file("independent")?,
        ))
    })
    .await??;
    assert_eq!(bodies.0, b"supported prefix before the barrier");
    assert_eq!(bodies.1, b"supported peer progresses over QUIC");
    assert_eq!(
        reader.read_file("already-synced")?,
        b"previously synchronized content"
    );
    assert_eq!(reader.read_file("local")?, b"local content");
    // A single peer's higher-format segment blocks importing that peer's log at
    // `>= blocked_seq`, while allowing the local device to continue publishing
    // Format-1 segments (and revoke the peer if needed).
    assert!(reader.check_publication_format().is_ok());
    assert!(!reader.exists("unsupported")?);
    assert!(!reader.exists("causal")?);
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    assert_eq!(reader.current_epoch()?, epoch);
    assert_eq!(reader.members()?, members);
    let after = reader.local_frontier()?;
    let _ = before;
    let accepted_proof =
        reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?;
    let accepted_positions = proof_by_position(&accepted_proof)?;
    assert!(
        accepted_positions == expected_proof,
        "accepted authority originals differ"
    );
    assert!(
        accepted_positions
            .keys()
            .all(|(device, seq)| *device != header.device || *seq < header.seq)
    );
    assert!(!accepted_positions.contains_key(&(causal_header.device, causal_header.seq)));
    for rejected in [
        &original,
        &candidate.high,
        &candidate.supported,
        &successor,
        &causal,
    ] {
        assert!(!accepted_proof.iter().any(|bytes| bytes == rejected));
    }
    assert_eq!(
        after
            .iter()
            .find(|entry| entry.device == header.device)
            .map(|entry| entry.seq),
        Some(header.seq - 1)
    );
    assert_eq!(
        before
            .iter()
            .find(|entry| entry.device == causal_header.device),
        after
            .iter()
            .find(|entry| entry.device == causal_header.device)
    );
    assert!(reader.segment(&header.device, header.seq)?.is_none());
    assert!(reader.segment(&header.device, header.seq + 1)?.is_none());
    assert!(
        reader
            .segment(&causal_header.device, causal_header.seq)?
            .is_none()
    );
    let fetched = fixture.requests.fetched()?;
    assert_eq!(fetched.iter().filter(|name| **name == high_name).count(), 1);
    assert!(!fetched.contains(&successor_name));
    assert!(matches!(
        reader.import_segment(&causal)?,
        ImportOutcome::Deferred { .. }
    ));
    assert!(
        reader
            .check_format_block(&header.device, header.seq - 1)
            .is_ok()
    );
    node.shutdown().await?;
    drop(node);
    fixture.shutdown().await?;
    drop(reader);
    let reader = Vault::open(reader_path, "pw")?;
    assert!(reader.check_publication_format().is_ok());
    assert_eq!(reader.read_file("local")?, b"local content");
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    assert_eq!(reader.current_epoch()?, epoch);
    assert_eq!(reader.members()?, members);
    assert!(
        reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?
            == accepted_proof
    );
    for bytes in [&original, &candidate.supported, &successor] {
        assert!(matches!(
            reader.import_segment(bytes),
            Err(Error::UnsupportedFormat {
                format: 3,
                supported: 1
            })
        ));
    }
    assert_eq!(reader.local_frontier()?, after);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_quic_authority_proof_never_saves_candidate_key_or_marker() -> TestResult {
    let directory = tempfile::tempdir()?;
    let author = Arc::new(Vault::create(directory.path().join("author"), "pw")?);
    let reader_path = directory.path().join("reader");
    let reader = Arc::new(enroll(directory.path(), "reader", &author, 2)?);
    import_all(&author, &reader)?;
    let mut proof =
        author.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?;
    author.write_file("candidate", b"synthetic authority template")?;
    let original = latest(&author)?;
    let header = segment::peek_header(&original)?;
    let candidate = candidate_segment(&author, &reader, &original)?;
    proof.push(candidate.high);
    let before_frontier = reader.local_frontier()?;
    let before_members = reader.members()?;
    let before_epoch = reader.current_epoch()?;
    let before_proof =
        reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?;
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    let fixture = FixturePeer::bind(author.clone(), PeerResponse::AuthorityProof(proof)).await?;
    let requests = fixture.requests.clone();
    let node = P2pSyncNode::bind(reader.clone(), RelayConfig::no_relay()).await?;
    let result = tokio::time::timeout(
        FIXTURE_TIMEOUT,
        node.synchronize(direct_addr(&fixture.node)),
    )
    .await?;
    assert!(matches!(
        result,
        Err(P2pSyncError::Core(Error::UnsupportedFormat {
            format: 3,
            supported: 1
        }))
    ));
    assert_eq!(reader.local_frontier()?, before_frontier);
    assert_eq!(reader.members()?, before_members);
    assert_eq!(reader.current_epoch()?, before_epoch);
    assert_eq!(
        reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?,
        before_proof
    );
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    assert!(
        reader
            .check_format_block(&header.device, header.seq)
            .is_ok()
    );
    node.shutdown().await?;
    drop(node);
    fixture.shutdown().await?;
    assert_eq!(requests.ordinary_count.load(Ordering::SeqCst), 0);
    assert!(requests.fetched()?.is_empty());
    drop(reader);
    let reader = Vault::open(reader_path, "pw")?;
    assert_eq!(reader.local_frontier()?, before_frontier);
    assert_eq!(reader.members()?, before_members);
    assert_eq!(reader.current_epoch()?, before_epoch);
    assert_eq!(
        reader.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?,
        before_proof
    );
    assert!(!reader.has_epoch_key(candidate.epoch)?);
    assert!(
        reader
            .check_format_block(&header.device, header.seq)
            .is_ok()
    );
    Ok(())
}
