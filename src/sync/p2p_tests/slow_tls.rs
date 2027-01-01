//! Real first-TLS admission is withheld until the foreground budget ends.

use super::*;
use std::time::Instant;

struct OwnedFixture(Option<JoinHandle<()>>);

impl Drop for OwnedFixture {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

impl OwnedFixture {
    async fn join(&mut self) -> Result<()> {
        let task = self
            .0
            .as_mut()
            .ok_or(P2pSyncError::Network("fixture already joined"))?;
        tokio::time::timeout(Duration::from_secs(15), task)
            .await
            .map_err(|_| P2pSyncError::Network("fixture did not stop"))?
            .map_err(|_| P2pSyncError::Network("fixture stopped unexpectedly"))?;
        self.0.take();
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_first_tls_returns_promptly_then_owned_long_connect_recovers() -> Result<()> {
    let directory =
        tempfile::tempdir().map_err(|_| P2pSyncError::Network("fixture directory unavailable"))?;
    let a_path = directory.path().join("a");
    let b_path = directory.path().join("b");
    let a = Arc::new(Vault::create(&a_path, "pw")?);
    let b = enroll(directory.path(), "b", &a);
    a.write_file("remote", b"real ciphertext after gated TLS")?;
    let a_node = node(&a).await;
    let b_node = node(&b).await;
    let peer = direct_addr(&a_node);

    // Replace only this test's accept task. Holding Incoming does not authenticate TLS.
    let server = a_node.server.lock().unwrap().take().unwrap();
    server.abort();
    let _ = server.await;
    let endpoint = a_node.node.endpoint();
    let state = a_node.state.clone();
    let (arrived, mut arrival) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let mut fixture = OwnedFixture(Some(tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let _ = arrived.send(());
        if released.await.is_err() {
            incoming.refuse();
            return;
        }
        // Refuse the expired foreground attempt; the owned long path dials afresh.
        incoming.refuse();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(Ok(connection)) =
                tokio::time::timeout(CONNECT_ATTEMPT_TIMEOUT, async move { incoming.await }).await
            else {
                continue;
            };
            let guard = ConnectionGuard::new(connection.clone());
            let _ = serve_connection(state.clone(), connection, true).await;
            drop(guard);
        }
    })));
    let before = (
        b.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?,
        b.local_frontier()?,
    );
    let started = Instant::now();
    {
        let cold = b_node.connect_content_peer(peer.clone());
        tokio::pin!(cold);
        tokio::select! {
            biased;
            observed = tokio::time::timeout(Duration::from_secs(3), &mut arrival) => {
                observed.map_err(|_| P2pSyncError::Network("fixture arrival timed out"))?
                    .map_err(|_| P2pSyncError::Network("fixture arrival stopped"))?;
            }
            result = &mut cold => {
                assert!(result.is_err());
                return Err(P2pSyncError::Network("foreground ended before fixture arrival"));
            }
        }
        let result = tokio::time::timeout(Duration::from_secs(3), &mut cold)
            .await
            .map_err(|_| P2pSyncError::Network("foreground probe exceeded bound"))?;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(b_node.links.lock().unwrap().is_empty());
        assert_eq!(
            (
                b.export_authority_proof(cipherfs::core::LogicalArtifactLimits::default())?,
                b.local_frontier()?
            ),
            before
        );
    }
    release
        .send(())
        .map_err(|_| P2pSyncError::Network("fixture release stopped"))?;

    // This is the same node's real bounded native path, used by owned peer loops.
    let report = tokio::time::timeout(Duration::from_secs(35), b_node.synchronize(peer))
        .await
        .map_err(|_| P2pSyncError::Network("owned long connect timed out"))??;
    assert!(report.applied_segments > 0);
    assert_eq!(b_node.links.lock().unwrap().len(), 1);
    let reader = b.clone();
    let plaintext = blocking(move || reader.read_file("remote")).await?;
    assert_eq!(plaintext, b"real ciphertext after gated TLS");
    b_node.shutdown().await?;
    a_node.shutdown().await?;
    fixture.join().await?;
    drop(fixture);
    drop(b_node);
    drop(a_node);
    drop(b);
    drop(a);
    let reopened = Vault::open(&b_path, "pw")?;
    assert_eq!(
        reopened.read_file("remote")?,
        b"real ciphertext after gated TLS"
    );
    assert!(matches!(
        Vault::open(&b_path, "pw"),
        Err(cipherfs::core::Error::Owned(_)) | Err(cipherfs::core::Error::Locked(_))
    ));
    reopened.close()?;
    Ok(())
}
