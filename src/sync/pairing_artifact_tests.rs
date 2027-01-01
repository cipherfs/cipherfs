//! Real pairing transport rejection/cancellation and original carrier tests.
use super::*;
use crate::sync::peer_artifact::{self, ArtifactKind, TransferLimits};
use cipherfs::core::LogicalArtifactLimits;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct OwnedTask<T>(Option<tokio::task::JoinHandle<T>>);
impl<T> OwnedTask<T> {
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

async fn halves(
    owner: Arc<Vault>,
    limits: LogicalArtifactLimits,
) -> TestResult<(PairingAcceptance, PairingReceiver)> {
    let listener =
        PairingListener::new("transport-receiver", RelayConfig::no_relay(), limits).await?;
    let ticket = PairTicket::parse(listener.ticket_text()?.expose_secret())?;
    let mut incoming = OwnedTask(Some(tokio::spawn(listener.incoming())));
    let acceptance =
        PairingAcceptance::connect(owner, ticket, RelayConfig::no_relay(), limits).await?;
    let receiver = incoming.join().await??;
    assert_eq!(receiver.sas(), acceptance.sas());
    Ok((acceptance, receiver))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checked_transport_never_replaces_approval_mac_or_original_core_signature_validation()
-> TestResult {
    let root = tempfile::tempdir()?;
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
    for corrupt_mac in [false, true] {
        let owner = Arc::new(Vault::create(
            root.path().join(if corrupt_mac {
                "mac-owner"
            } else {
                "signature-owner"
            }),
            "pw",
        )?);
        let (mut acceptance, receiver) = halves(owner.clone(), limits).await?;
        let bundle = owner.enroll_device(acceptance.transcript.request())?;
        let mut bytes = acceptance.transcript.approval_bytes(
            &acceptance.ticket.pairing_secret,
            &bundle,
            limits,
        )?;
        if corrupt_mac {
            // Valid carrier/transport checksums; only the ticket-secret MAC differs.
            let wrong_secret = [0x8f; 16];
            bytes = acceptance
                .transcript
                .approval_bytes(&wrong_secret, &bundle, limits)?;
        } else {
            // Last byte belongs to an original signed authority segment.
            *bytes.last_mut().ok_or("empty approval")? ^= 1;
        }
        let path = root.path().join(if corrupt_mac {
            "bad-mac"
        } else {
            "bad-signature"
        });
        let completed_path = path.clone();
        let mut completed = OwnedTask(Some(tokio::spawn(async move {
            receiver.complete(completed_path, "pw").await
        })));
        let sent = peer_artifact::send(
            &mut acceptance.send_stream,
            ArtifactKind::PairApproval,
            &bytes,
            TransferLimits {
                logical: limits,
                absolute_timeout: TIMEOUT,
            },
        )
        .await;
        let finished = acceptance.send_stream.finish();
        let result = tokio::time::timeout(Duration::from_secs(5), completed.join()).await;
        let cancel = acceptance.cancel().await;
        sent?;
        finished?;
        cancel?;
        assert!(result??.is_err());
        assert!(!path.exists());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_partial_approval_closes_transport_without_member_or_partial_vault() -> TestResult
{
    let root = tempfile::tempdir()?;
    let owner = Arc::new(Vault::create(root.path().join("owner"), "pw")?);
    let limits = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
    let (mut acceptance, receiver) = halves(owner.clone(), limits).await?;
    let members_before = owner.members()?;
    let path = root.path().join("partial");
    let completed_path = path.clone();
    let mut completed = OwnedTask(Some(tokio::spawn(async move {
        receiver.complete(completed_path, "pw").await
    })));
    // Budget/count are legal but only a fragment prefix is sent.
    let size_bytes = 33 * 1024 * 1024u64;
    let mut header = [0u8; 57];
    header[..8].copy_from_slice(b"CFSFRAG\n");
    header[8] = ArtifactKind::PairApproval as u8;
    header[9..17].copy_from_slice(&size_bytes.to_be_bytes());
    header[17..21].copy_from_slice(&33u32.to_be_bytes());
    header[21..25].copy_from_slice(&(1024 * 1024u32).to_be_bytes());
    acceptance.send_stream.write_all(&header).await?;
    acceptance.cancel().await?;
    assert!(
        tokio::time::timeout(Duration::from_secs(3), completed.join())
            .await??
            .is_err()
    );
    assert_eq!(owner.members()?, members_before);
    assert!(!path.exists());
    Ok(())
}
