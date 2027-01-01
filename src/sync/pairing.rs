//! One-time Iroh pairing with mutual ticket-secret proofs and explicit SAS consent.
use crate::sync::NodeAddr;
use crate::sync::iroh_p2p::{IrohNode, RelayConfig};
use cipherfs::core::vault::PendingDevice;
use cipherfs::core::wire::pairing_generated as pb;
use cipherfs::core::{DeviceId, Error, Result, Vault};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

mod archive;
mod codec;

/// Separate enrollment protocol; ordinary object sync never accepts pairing frames.
pub const PAIR_PROTOCOL: &[u8] = b"cipherfs-pair/1";
const TIMEOUT: Duration = Duration::from_secs(60);
// The joining device authenticates and persists identity and every ordinary
// index segment before ACK. Give that remote work the same finite preparation
// allowance as authority exchanges.
const ACK_PREPARATION_TIMEOUT: Duration = Duration::from_secs(480);
const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Share once by text or QR. Debug hides the 128-bit one-time secret.
pub struct PairTicket {
    node_addr: NodeAddr,
    pairing_secret: Zeroizing<[u8; 16]>,
}
impl std::fmt::Debug for PairTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairTicket")
            .field("node_addr", &self.node_addr)
            .field("pairing_secret", &"***")
            .finish()
    }
}
impl PairTicket {
    /// Explicit user-facing disclosure; never log this value.
    pub fn to_text(&self) -> Result<agent_first_data::secret::SecretString> {
        let encoded = codec::encode_ticket(&self.node_addr, &self.pairing_secret);
        let text = agent_first_data::secret::SecretString::new(format!(
            "cfs-pair1:{}",
            hex::encode(&*encoded)
        ));
        if text.expose_secret().len() > 16 * 1024 {
            return Err(Error::InvalidConfig("Invalid pairing ticket".into()));
        }
        Ok(text)
    }
    /// Parse a bounded ticket without echoing input on failure.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 16 * 1024 {
            return Err(Error::InvalidConfig("Invalid pairing ticket".into()));
        }
        let encoded = Zeroizing::new(
            hex::decode(
                text.strip_prefix("cfs-pair1:")
                    .ok_or_else(|| Error::InvalidConfig("Invalid pairing ticket".into()))?,
            )
            .map_err(|_| Error::InvalidConfig("Invalid pairing ticket".into()))?,
        );
        let (node_addr, pairing_secret) = codec::decode_ticket(&encoded)
            .map_err(|_| Error::InvalidConfig("Invalid pairing ticket".into()))?;
        Ok(Self {
            node_addr,
            pairing_secret,
        })
    }
}

fn nonce() -> [u8; 32] {
    let mut bytes = [0; 32];
    cipherfs::core::crypto::fill_random_infallible(&mut bytes);
    bytes
}
fn proof(secret: &[u8; 16], tag: &[u8], transcript: &[u8]) -> [u8; 32] {
    let key = Zeroizing::new(blake3::derive_key("cipherfs pair ticket v1", secret));
    let mut hash = blake3::Hasher::new_keyed(&key);
    hash.update(tag);
    hash.update(transcript);
    *hash.finalize().as_bytes()
}
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (a, b)| d | a ^ b) == 0
}
fn sas(secret: &[u8; 16], transcript: &[u8]) -> String {
    let hash = proof(secret, b"sas", transcript);
    format!(
        "{:06}",
        u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 1_000_000
    )
}

async fn send(stream: &mut SendStream, value: &pb::PairFrame) -> Result<()> {
    let bytes = codec::encode_frame(value)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .map_err(|_| Error::NetworkError("Pairing write failed".into()))?;
    stream
        .write_all(&bytes)
        .await
        .map_err(|_| Error::NetworkError("Pairing write failed".into()))
}
async fn receive(stream: &mut RecvStream) -> Result<pb::PairFrame> {
    let mut size = [0; 4];
    stream
        .read_exact(&mut size)
        .await
        .map_err(|_| Error::NetworkError("Pairing connection ended".into()))?;
    let size = u32::from_be_bytes(size) as usize;
    codec::check_frame_length(size)?;
    let mut bytes = vec![0; size];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| Error::NetworkError("Pairing frame is incomplete".into()))?;
    codec::decode_frame(&bytes)
}
async fn timed<T>(future: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .map_err(|_| Error::NetworkError("Pairing timed out".into()))?
}

// One absolute wait for the entire ACK receive future. Partial frame progress
// cannot renew it. This timer does not cancel or drain a remote Core worker.
async fn ack_timeout<T>(
    wait_budget: Duration,
    future: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let deadline = tokio::time::Instant::now()
        .checked_add(wait_budget)
        .ok_or_else(|| Error::InvalidConfig("Pairing acknowledgement deadline overflow".into()))?;
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| Error::NetworkError("Pairing timed out".into()))?
}

// Observation does not change deadlines or preempt an admitted Core worker.
// Only local fixed labels are emitted; original errors still reach the caller.
struct PhaseObservation {
    role: &'static str,
    stage: &'static str,
    started: std::time::Instant,
    outcome: &'static str,
    error_code: &'static str,
}

fn phase_error_code(error: &Error) -> &'static str {
    match error {
        Error::NetworkError(message) => match message.as_str() {
            "Peer artifact read failed" => "wire_read_failed",
            "Peer artifact write failed" => "wire_write_failed",
            "Peer artifact is incomplete" => "wire_incomplete",
            "Peer artifact made no progress" => "wire_idle_timeout",
            "Peer artifact absolute deadline expired" => "wire_absolute_timeout",
            "Pairing timed out" => "pairing_timeout",
            _ => "network_failed",
        },
        Error::Corrupted(_) => "authentication_or_framing_rejected",
        Error::InvalidPassword => "consent_rejected",
        Error::Other(message) if message == "Pairing worker stopped" => "worker_stopped",
        _ => "core_rejected",
    }
}

impl Drop for PhaseObservation {
    fn drop(&mut self) {
        let duration_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::debug!(
            role = self.role,
            stage = self.stage,
            duration_ms,
            outcome = self.outcome,
            error_code = self.error_code,
            "Pairing phase finished"
        );
        // Retain the receiver's original failure when the sender returns first.
        // No ticket, SAS, path, peer identity, payload or error text is logged.
        #[cfg(test)]
        report_test_progress(&serde_json::json!({
            "kind": "progress",
            "progress": {
                "code": "pairing_artifact_phase_finished",
                "role": self.role,
                "stage": self.stage,
                "duration_ms": duration_ms,
                "outcome": self.outcome,
                "error_code": self.error_code
            },
            "trace": {}
        }));
    }
}

async fn observe_phase<T>(
    role: &'static str,
    stage: &'static str,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let mut observation = PhaseObservation {
        role,
        stage,
        started: std::time::Instant::now(),
        outcome: "cancelled",
        error_code: "operation_dropped",
    };
    let result = operation.await;
    match &result {
        Ok(_) => {
            observation.outcome = "completed";
            observation.error_code = "none";
        }
        Err(error) => {
            observation.outcome = "rejected";
            observation.error_code = phase_error_code(error);
        }
    }
    result
}

// Observe synchronous work on the admitted Core worker itself. Dropping its
// async waiter does not erase a later worker completion or rejection.
fn observe_blocking<T>(stage: &'static str, operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let mut observation = PhaseObservation {
        role: "joining",
        stage,
        started: std::time::Instant::now(),
        outcome: "cancelled",
        error_code: "operation_dropped",
    };
    let result = operation();
    match &result {
        Ok(_) => {
            observation.outcome = "completed";
            observation.error_code = "none";
        }
        Err(error) => {
            observation.outcome = "rejected";
            observation.error_code = phase_error_code(error);
        }
    }
    result
}

/// New-device endpoint. Consumed on its first attempt, so a ticket cannot be reused.
pub struct PairingListener {
    node: IrohNode,
    pending: Option<PendingDevice>,
    ticket: PairTicket,
    artifact_limits: cipherfs::core::LogicalArtifactLimits,
}
impl PairingListener {
    /// Create the new identity before displaying its ticket. The local artifact
    /// budgets bound the approval transfer; no ticket field can raise them.
    pub async fn new(
        name: impl Into<String>,
        relay: RelayConfig,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<Self> {
        Self::new_with_port(name, relay, 0, artifact_limits).await
    }

    /// Bind the one-time enrollment listener to a preapproved UDP port.
    /// Zero retains the operating system's automatic port selection.
    pub async fn new_with_port(
        name: impl Into<String>,
        relay: RelayConfig,
        port: u16,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<Self> {
        let pending = PendingDevice::new(name.into())?;
        let seed = pending.device_secret_seed();
        let node = IrohNode::new_with_protocol(&seed, relay, port, PAIR_PROTOCOL).await?;
        let mut secret = Zeroizing::new([0; 16]);
        cipherfs::core::crypto::fill_random(&mut *secret)?;
        let ticket = PairTicket {
            node_addr: node.node_addr().await?,
            pairing_secret: secret,
        };
        Ok(Self {
            node,
            pending: Some(pending),
            ticket,
            artifact_limits,
        })
    }
    /// Ticket text for the user to enter on the existing device.
    pub fn ticket_text(&self) -> Result<agent_first_data::secret::SecretString> {
        self.ticket.to_text()
    }
    /// Both parties prove the ticket secret. The joining UI can now show SAS.
    pub async fn incoming(self) -> Result<PairingReceiver> {
        timed(async move {
            let incoming = self
                .node
                .endpoint()
                .accept()
                .await
                .ok_or_else(|| Error::NetworkError("Pairing endpoint closed".into()))?;
            let connection = incoming
                .await
                .map_err(|_| Error::NetworkError("Pairing connect failed".into()))?;
            let existing = DeviceId(*connection.remote_id().as_bytes());
            let joining = DeviceId(*self.node.node_id().as_bytes());
            let (mut send_stream, mut recv_stream) = connection
                .accept_bi()
                .await
                .map_err(|_| Error::NetworkError("Pairing stream failed".into()))?;
            let received = receive(&mut recv_stream).await?;
            let challenge =
                codec::Challenge::verify(received, &self.ticket.pairing_secret, existing, joining)
                    .inspect_err(|_| connection.close(1u32.into(), b"ticket proof failed"))?;
            let request = self
                .pending
                .as_ref()
                .ok_or_else(|| Error::InvalidConfig("Pairing ticket was consumed".into()))?
                .request()?;
            let second = nonce();
            let transcript =
                codec::Transcript::new(existing, joining, challenge.nonce(), second, &request)?;
            send(
                &mut send_stream,
                &transcript.to_frame(&self.ticket.pairing_secret),
            )
            .await?;
            let sas = sas(&self.ticket.pairing_secret, transcript.body_bytes());
            Ok(PairingReceiver {
                listener: self,
                connection,
                send_stream,
                recv_stream,
                existing,
                transcript: Arc::new(transcript),
                sas,
            })
        })
        .await
    }
}

/// Joining-device half. Showing SAS does not approve the existing-device half.
pub struct PairingReceiver {
    listener: PairingListener,
    connection: Connection,
    send_stream: SendStream,
    recv_stream: RecvStream,
    existing: DeviceId,
    transcript: Arc<codec::Transcript>,
    sas: String,
}
impl PairingReceiver {
    /// Six digits to compare with the existing device.
    pub fn sas(&self) -> &str {
        &self.sas
    }
    /// Wait for explicit existing-device consent, then persist and import pushed logs.
    pub async fn complete(
        mut self,
        path: impl AsRef<std::path::Path>,
        password: &str,
    ) -> Result<Vault> {
        use crate::sync::peer_artifact::{self, TransferLimits};
        let path = path.as_ref().to_path_buf();
        let password_secret = agent_first_data::secret::SecretString::new(password);
        let limits = self.listener.artifact_limits;
        // Receive, validate, persist, then acknowledge. The 60s proof deadline
        // bounds preparation waiting plus the wire; it cannot cancel an
        // admitted synchronous Core commit or revoke consent.
        let approval = observe_phase(
            "joining",
            "receive_approval",
            timed(peer_artifact::receive_pair_approval(
                &mut self.recv_stream,
                TransferLimits {
                    logical: limits,
                    absolute_timeout: TIMEOUT,
                },
            )),
        )
        .await?;
        let transcript = self.transcript.clone();
        let secret = self.listener.ticket.pairing_secret.clone();
        let existing = self.existing;
        let pending = self
            .listener
            .pending
            .take()
            .ok_or_else(|| Error::InvalidConfig("Pairing ticket was consumed".into()))?;
        let vault = observe_phase("joining", "verify_persist", async {
            tokio::task::spawn_blocking(move || {
                let bundle = observe_blocking("decode_approval", || {
                    transcript.verify_approval_bytes(&approval, &secret, existing, limits)
                })?;
                complete_enrollment(
                    pending,
                    path,
                    password_secret.expose_secret(),
                    bundle,
                    limits,
                )
            })
            .await
            .map_err(|_| Error::Other("Pairing worker stopped".into()))?
        })
        .await?;
        observe_phase("joining", "send_ack", async {
            send(&mut self.send_stream, &codec::acknowledgement(true)).await?;
            self.send_stream
                .finish()
                .map_err(|_| Error::NetworkError("Pairing acknowledgement failed".into()))
        })
        .await?;
        let _ = tokio::time::timeout(TIMEOUT, self.send_stream.stopped()).await;
        self.listener.node.shutdown().await?;
        Ok(vault)
    }
}

pub(crate) fn complete_enrollment(
    pending: PendingDevice,
    path: std::path::PathBuf,
    password: &str,
    bundle: cipherfs::core::vault::EnrollmentBundle,
    limits: cipherfs::core::LogicalArtifactLimits,
) -> Result<Vault> {
    let vault = observe_blocking("complete_identity", || {
        let mut discovery_error = None;
        if let Some(head) = bundle.anchor_head {
            for config in &bundle.init_info.stores {
                let store = match crate::sync::stores::open_store_with_credential_context(
                    &config.location,
                    Some(config.id),
                    crate::sync::credentials::CredentialContext::environment_default(),
                ) {
                    Ok(store) => store,
                    Err(error) => {
                        discovery_error = Some(Error::Other(error.to_string()));
                        continue;
                    }
                };
                let vault_id = bundle.init_info.trust_anchor.vault_id;
                let identity = cipherfs::core::ObjectName::Store(config.id);
                match archive::matches_store(store.as_ref(), vault_id, identity) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(error) => {
                        discovery_error = Some(error);
                        continue;
                    }
                }
                let found = match archive::discover(store.as_ref(), &pending, &bundle, limits) {
                    Ok(found) => found,
                    Err(error) => {
                        discovery_error = Some(error);
                        continue;
                    }
                };
                if let Some(checkpoint) = found {
                    match std::fs::symlink_metadata(&path) {
                        Ok(_) => {
                            return Err(Error::AlreadyExists(
                                "Pairing destination already exists".into(),
                            ));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                    let parent = path
                        .parent()
                        .filter(|parent| !parent.as_os_str().is_empty())
                        .unwrap_or_else(|| std::path::Path::new("."));
                    std::fs::create_dir_all(parent)?;
                    super::index_space::check_join_space(parent, checkpoint.summary)?;
                    let staging = tempfile::Builder::new()
                        .prefix(".cipherfs-pairing-")
                        .tempdir_in(parent)?;
                    let staged_path = staging.path().join("vault");
                    let vault = pending.complete_from_archive_suffix(
                        &staged_path,
                        password,
                        &bundle,
                        limits,
                        &checkpoint.carriers,
                        &mut |name| super::archive_store::fetch(store.as_ref(), name),
                    )?;
                    let engine = crate::sync::VaultSyncEngine::new(&vault, store.as_ref())
                        .with_logical_artifact_limits(limits);
                    engine
                        .complete_paired_checkpoint(checkpoint.name, head)
                        .map_err(|error| Error::Other(error.to_string()))?;
                    engine
                        .synchronize()
                        .map_err(|error| Error::Other(error.to_string()))?;
                    vault.close()?;
                    super::index_tail::rename_index_tail(&staged_path, &path)?;
                    cipherfs::core::storage::sync_directory(parent)?;
                    let vault = Vault::open(&path, password)?;
                    crate::sync::register_store_content_source(&vault, store)?;
                    return Ok(vault);
                }
            }
        }
        pending.complete(path, password, &bundle, limits).map_err(|error| {
            if matches!(&error, Error::Corrupted(message) if message == "Source base is not an admitted anchor") {
                discovery_error.unwrap_or(error)
            } else {
                error
            }
        })
    })?;
    let import_segments = move || {
        let all = bundle.authority_segments;
        let mut segments: Vec<&Vec<u8>> = all.iter().collect();
        loop {
            let mut deferred = Vec::new();
            let mut made_progress = false;
            for bytes in segments {
                // A version naming a page no imported segment carries waits;
                // the first synchronization offers the author's later segments.
                match vault.import_segment_from_set_with_limits(bytes, &all, limits)? {
                    cipherfs::core::ImportOutcome::Imported
                    | cipherfs::core::ImportOutcome::Duplicate => {
                        made_progress = true;
                    }
                    cipherfs::core::ImportOutcome::Deferred { .. }
                    | cipherfs::core::ImportOutcome::Held => {
                        deferred.push(bytes);
                    }
                    cipherfs::core::ImportOutcome::Ignored => {}
                    cipherfs::core::ImportOutcome::Rejected(message) => {
                        return Err(Error::Corrupted(message));
                    }
                }
            }
            if deferred.is_empty() || !made_progress {
                return Ok(vault);
            }
            segments = deferred;
        }
    };
    observe_blocking("import_index_segments", import_segments)
}

/// Existing-device half. The UI must call `confirm` with the displayed SAS.
pub struct PairingAcceptance {
    node: IrohNode,
    connection: Connection,
    send_stream: SendStream,
    recv_stream: RecvStream,
    vault: Arc<Vault>,
    ticket: PairTicket,
    transcript: Arc<codec::Transcript>,
    sas: String,
    artifact_limits: cipherfs::core::LogicalArtifactLimits,
}
impl PairingAcceptance {
    /// Connect to the new device and verify both ticket-secret proofs. The local
    /// artifact budgets bound the approval; no ticket field can raise them.
    pub async fn connect(
        vault: Arc<Vault>,
        ticket: PairTicket,
        relay: RelayConfig,
        artifact_limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<Self> {
        timed(async move {
            let seed = vault.device_secret_seed()?;
            let node = IrohNode::new_with_protocol(&seed, relay, 0, PAIR_PROTOCOL).await?;
            let connection = node
                .endpoint()
                .connect(ticket.node_addr.clone(), PAIR_PROTOCOL)
                .await
                .map_err(|_| Error::NetworkError("Pairing connect failed".into()))?;
            let joining = DeviceId(*connection.remote_id().as_bytes());
            if joining.0 != *ticket.node_addr.node_id.as_bytes() {
                return Err(Error::Corrupted(
                    "Pairing endpoint identity mismatch".into(),
                ));
            }
            let existing = vault.device_id()?;
            let first_nonce = nonce();
            let challenge = codec::Challenge::new(existing, joining, first_nonce);
            let (mut send_stream, mut recv_stream) = connection
                .open_bi()
                .await
                .map_err(|_| Error::NetworkError("Pairing stream failed".into()))?;
            send(
                &mut send_stream,
                &challenge.to_frame(&ticket.pairing_secret),
            )
            .await?;
            let response = receive(&mut recv_stream).await?;
            let transcript = codec::Transcript::verify(
                response,
                &ticket.pairing_secret,
                existing,
                joining,
                first_nonce,
            )
            .inspect_err(|_| connection.close(1u32.into(), b"ticket proof failed"))?;
            let sas = sas(&ticket.pairing_secret, transcript.body_bytes());
            Ok(Self {
                node,
                connection,
                send_stream,
                recv_stream,
                vault,
                ticket,
                transcript: Arc::new(transcript),
                sas,
                artifact_limits,
            })
        })
        .await
    }
    /// Six digits shown before any Member is published.
    pub fn sas(&self) -> &str {
        &self.sas
    }
    /// Cancel without publishing a Member and finish the transport close.
    pub async fn cancel(self) -> Result<()> {
        self.connection.close(0u32.into(), b"pairing cancelled");
        self.node.shutdown().await
    }
    /// Explicit existing-device approval. A wrong SAS consumes and closes the attempt.
    pub async fn confirm(mut self, confirmed_sas: &str) -> Result<DeviceId> {
        if confirmed_sas != self.sas {
            self.connection.close(1u32.into(), b"SAS not confirmed");
            self.node.shutdown().await?;
            return Err(Error::InvalidPassword);
        }
        use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
        let limits = self.artifact_limits;
        let vault = self.vault.clone();
        let transcript = self.transcript.clone();
        let secret = self.ticket.pairing_secret.clone();
        let device = transcript.request().device;
        let approval = observe_phase("existing", "prepare_approval", async {
            tokio::task::spawn_blocking(move || {
                vault.enroll_device_with_artifact(transcript.request(), limits, |bundle| {
                    transcript.approval_bytes(&secret, &bundle, limits)
                })
            })
            .await
            .map_err(|_| Error::Other("Pairing worker stopped".into()))?
        })
        .await?;
        observe_phase("existing", "send_approval", async {
            timed(peer_artifact::send(
                &mut self.send_stream,
                ArtifactKind::PairApproval,
                &approval,
                TransferLimits {
                    logical: limits,
                    absolute_timeout: TIMEOUT,
                },
            ))
            .await?;
            self.send_stream
                .finish()
                .map_err(|_| Error::NetworkError("Pairing approval failed".into()))
        })
        .await?;
        let accepted = observe_phase("existing", "receive_ack", async {
            codec::accepted(
                ack_timeout(ACK_PREPARATION_TIMEOUT, receive(&mut self.recv_stream)).await?,
            )
        })
        .await?;
        if !accepted {
            return Err(Error::Corrupted("Joining device refused enrollment".into()));
        }
        self.node.shutdown().await?;
        Ok(device)
    }
}

impl Drop for PairingAcceptance {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"pairing session ended");
    }
}
impl Drop for PairingReceiver {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"pairing session ended");
    }
}

#[cfg(test)]
mod ack_budget_tests;

#[cfg(test)]
#[path = "pairing/relay_tests.rs"]
mod relay_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fixed_pairing_port_is_bound_and_advertised_without_a_relay() {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let listener = PairingListener::new_with_port(
            "fixed-port",
            RelayConfig::no_relay(),
            port,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let ticket = PairTicket::parse(listener.ticket_text().unwrap().expose_secret()).unwrap();
        assert!(ticket.node_addr.info.relay_url.is_none());
        assert!(
            ticket
                .node_addr
                .info
                .direct_addresses
                .iter()
                .any(|address| address.port() == port)
        );
        assert!(std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).is_err());
        drop(listener);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_iroh_pairing_requires_matching_sas_and_consumes_ticket() {
        let root = tempfile::tempdir().unwrap();
        let a = Arc::new(Vault::create(root.path().join("a"), "pw").unwrap());
        a.write_file("pushed", b"metadata is pushed").unwrap();
        let listener = PairingListener::new(
            "second",
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let text = listener.ticket_text().unwrap();
        let incoming = tokio::spawn(listener.incoming());
        let acceptance = PairingAcceptance::connect(
            a.clone(),
            PairTicket::parse(text.expose_secret()).unwrap(),
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let receiver = incoming.await.unwrap().unwrap();
        assert_eq!(receiver.sas(), acceptance.sas());
        let sas = acceptance.sas().to_owned();
        assert_eq!(a.members().unwrap().len(), 1);
        let path = root.path().join("b");
        let receiving = tokio::spawn(async move { receiver.complete(path, "own password").await });
        let device = acceptance.confirm(&sas).await.unwrap();
        let b = receiving.await.unwrap().unwrap();
        assert_eq!(b.device_id().unwrap(), device);
        assert!(a.is_member(&device).unwrap());
        for (_, segment) in a.export_segments_since(&[]).unwrap() {
            b.import_segment(&segment).unwrap();
        }
        assert_eq!(b.head("pushed").unwrap().size, 18);
        let replay = tokio::time::timeout(
            Duration::from_secs(3),
            PairingAcceptance::connect(
                a,
                PairTicket::parse(text.expose_secret()).unwrap(),
                RelayConfig::no_relay(),
                cipherfs::core::LogicalArtifactLimits::default(),
            ),
        )
        .await;
        assert!(!matches!(replay, Ok(Ok(_))));
        assert!(PairTicket::parse("invalid").is_err());
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_ticket_secret_never_enrolls() {
        let root = tempfile::tempdir().unwrap();
        let a = Arc::new(Vault::create(root.path().join("a"), "pw").unwrap());
        let listener = PairingListener::new(
            "second",
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let mut ticket =
            PairTicket::parse(listener.ticket_text().unwrap().expose_secret()).unwrap();
        ticket.pairing_secret[0] ^= 1;
        let incoming = tokio::spawn(listener.incoming());
        assert!(
            PairingAcceptance::connect(
                a.clone(),
                ticket,
                RelayConfig::no_relay(),
                cipherfs::core::LogicalArtifactLimits::default()
            )
            .await
            .is_err()
        );
        assert!(incoming.await.unwrap().is_err());
        assert_eq!(a.members().unwrap().len(), 1);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_sas_closes_the_attempt_before_member_publication() {
        let root = tempfile::tempdir().unwrap();
        let a = Arc::new(Vault::create(root.path().join("a"), "pw").unwrap());
        let listener = PairingListener::new(
            "second",
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let ticket = PairTicket::parse(listener.ticket_text().unwrap().expose_secret()).unwrap();
        let incoming = tokio::spawn(listener.incoming());
        let acceptance = PairingAcceptance::connect(
            a.clone(),
            ticket,
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let receiver = incoming.await.unwrap().unwrap();
        let wrong = if acceptance.sas() == "000000" {
            "000001"
        } else {
            "000000"
        };
        assert!(acceptance.confirm(wrong).await.is_err());
        assert!(
            receiver
                .complete(root.path().join("b"), "pw")
                .await
                .is_err()
        );
        assert_eq!(a.members().unwrap().len(), 1);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_existing_confirmation_never_publishes_member() {
        let root = tempfile::tempdir().unwrap();
        let a = Arc::new(Vault::create(root.path().join("a"), "pw").unwrap());
        let listener = PairingListener::new(
            "second",
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let ticket = PairTicket::parse(listener.ticket_text().unwrap().expose_secret()).unwrap();
        let incoming = tokio::spawn(listener.incoming());
        let acceptance = PairingAcceptance::connect(
            a.clone(),
            ticket,
            RelayConfig::no_relay(),
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .await
        .unwrap();
        let receiver = incoming.await.unwrap().unwrap();
        drop(acceptance);
        assert!(
            receiver
                .complete(root.path().join("cancelled"), "pw")
                .await
                .is_err()
        );
        assert!(!root.path().join("cancelled").exists());
        assert_eq!(a.members().unwrap().len(), 1);
    }
}

#[cfg(test)]
#[path = "pairing_artifact_tests.rs"]
mod artifact_tests;

/// Test builds report each phase on stderr, so a failing test keeps its stage
/// evidence without a global tracing subscriber.
#[cfg(test)]
#[allow(clippy::print_stderr)]
fn report_test_progress(event: &serde_json::Value) {
    eprintln!("{event}");
}
