//! Advertised relay routes are ready before one-shot pairing tickets are exposed.

use super::*;
use crate::sync::{P2pSyncError, P2pSyncNode};
use iroh_relay::server::{RelayConfig as RelayServerConfig, Server, ServerConfig};
use std::{future::Future, net::Ipv4Addr, task::Poll};

async fn local_relay() -> Result<(Server, RelayConfig)> {
    let mut config = ServerConfig::default();
    config.relay = Some(RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0)));
    let server = Server::spawn(config)
        .await
        .map_err(|_| Error::NetworkError("Local relay fixture could not start".into()))?;
    let address = server
        .http_addr()
        .ok_or_else(|| Error::NetworkError("Local relay fixture has no HTTP address".into()))?;
    let relay = RelayConfig::custom_relay(format!("http://{address}"));
    Ok((server, relay))
}

async fn stop_relay(server: Server) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), server.shutdown())
        .await
        .map_err(|_| Error::NetworkError("Local relay fixture did not stop".into()))?
        .map_err(|_| Error::NetworkError("Local relay fixture stopped unexpectedly".into()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_custom_relay_ticket_advertises_relay_and_completes_real_pairing() -> Result<()> {
    let (server, relay) = local_relay().await?;
    let expected = relay.custom_relays[0]
        .parse::<crate::sync::RelayUrl>()
        .map_err(|_| Error::InvalidConfig("Invalid local relay fixture address".into()))?;
    let root = tempfile::tempdir()?;
    let a = Arc::new(Vault::create(root.path().join("a"), "pw")?);
    a.write_file("pushed", b"metadata through a ready relay")?;
    let listener = PairingListener::new(
        "second",
        relay.clone(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await?;
    let text = listener.ticket_text()?;
    let mut ticket = PairTicket::parse(text.expose_secret())?;
    assert_eq!(ticket.node_addr.relay_url(), Some(&expected));
    // The exact ticket's relay route must work without any supplied direct route.
    ticket.node_addr.info.direct_addresses.clear();
    let (incoming, acceptance) = tokio::join!(
        listener.incoming(),
        PairingAcceptance::connect(
            a.clone(),
            ticket,
            relay,
            cipherfs::core::LogicalArtifactLimits::default()
        ),
    );
    let receiver = incoming?;
    let acceptance = acceptance?;
    assert_eq!(receiver.sas(), acceptance.sas());
    assert!(
        acceptance
            .connection
            .paths()
            .iter()
            .any(|path| path.is_relay())
    );
    assert!(server.metrics().server.send_packets_recv.get() > 0);
    assert!(server.metrics().server.send_packets_sent.get() > 0);
    let sas = acceptance.sas().to_owned();
    assert_eq!(a.members()?.len(), 1);
    let (joined, approved) = tokio::join!(
        receiver.complete(root.path().join("b"), "own password"),
        acceptance.confirm(&sas),
    );
    let b = joined?;
    let device = approved?;
    assert_eq!(b.device_id()?, device);
    assert!(a.is_member(&device)?);
    for (_, segment) in a.export_segments_since(&[])? {
        b.import_segment(&segment)?;
    }
    assert_eq!(b.head("pushed")?.size, 30);
    b.close()?;
    Arc::try_unwrap(a)
        .map_err(|_| Error::Other("Pairing fixture retained a vault owner".into()))?
        .close()?;
    stop_relay(server).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_relay_cannot_publish_a_successful_pairing_ticket() -> Result<()> {
    // An actual listening TCP socket with no HTTP handshake never becomes an online relay.
    let stalled = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let relay = RelayConfig::custom_relay(format!("http://{}", stalled.local_addr()?));
    // The address deadline is 15 seconds; binding comes first and may itself
    // take seconds (the Windows default-route lookup alone may take five).
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        PairingListener::new(
            "unavailable",
            relay,
            cipherfs::core::LogicalArtifactLimits::default(),
        ),
    )
    .await
    .map_err(|_| Error::NetworkError("Relay address readiness exceeded its bound".into()))?;
    assert!(matches!(
        result,
        Err(Error::NetworkError(message)) if message == "P2P relay address is not ready"
    ));
    drop(stalled);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owner_stop_cancels_an_address_wait_without_the_relay_deadline() -> Result<()> {
    let stalled = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let relay = RelayConfig::custom_relay(format!("http://{}", stalled.local_addr()?));
    let root = tempfile::tempdir()?;
    let vault = Arc::new(Vault::create(root.path().join("vault"), "pw")?);
    let node = P2pSyncNode::bind(vault.clone(), relay)
        .await
        .map_err(|_| Error::NetworkError("Address fixture node could not bind".into()))?;
    {
        let waiting = node.node_addr();
        tokio::pin!(waiting);
        // Poll the real wait once to prove shutdown interrupts an admitted pending request.
        std::future::poll_fn(|cx| match waiting.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(Ok(())),
            Poll::Ready(_) => Poll::Ready(Err(Error::NetworkError(
                "Relay address unexpectedly ready before shutdown".into(),
            ))),
        })
        .await?;
        tokio::time::timeout(Duration::from_secs(3), node.shutdown())
            .await
            .map_err(|_| Error::NetworkError("Address fixture node did not stop".into()))?
            .map_err(|_| Error::NetworkError("Address fixture node shutdown failed".into()))?;
        let result = tokio::time::timeout(Duration::from_secs(1), &mut waiting)
            .await
            .map_err(|_| Error::NetworkError("Address wait survived owner stop".into()))?;
        assert!(matches!(
            result,
            Err(P2pSyncError::Network("node is closed"))
        ));
    }
    drop(node);
    Arc::try_unwrap(vault)
        .map_err(|_| Error::Other("Address fixture retained a vault owner".into()))?
        .close()?;
    drop(stalled);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_relay_returns_direct_routes_without_waiting_for_online() -> Result<()> {
    let device = cipherfs::core::crypto::DeviceKey::generate()?;
    let node = IrohNode::new_with_secret(device.seed_bytes(), RelayConfig::no_relay(), 0).await?;
    let address = tokio::time::timeout(Duration::from_secs(1), node.node_addr())
        .await
        .map_err(|_| Error::NetworkError("Direct address waited for a relay".into()))??;
    assert!(address.relay_url().is_none());
    assert!(address.direct_addresses().next().is_some());
    node.shutdown().await?;
    assert!(node.node_addr().await.is_err());
    Ok(())
}
