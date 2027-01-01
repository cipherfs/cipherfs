//! Real P2P commands; one async runtime owns each endpoint and its shutdown.
#![cfg(feature = "iroh-p2p")]

use cipherfs::core::Vault;
use cipherfs::sync::{P2pSyncError, P2pSyncNode, RelayConfig, SyncReport};
use serde_json::{Value, json};
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn timeout_duration(timeout_seconds: u64) -> Result<Duration> {
    let duration = Duration::from_secs(timeout_seconds);
    if timeout_seconds == 0 || std::time::Instant::now().checked_add(duration).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "P2P timeout seconds must be a representable positive number",
        )
        .into());
    }
    Ok(duration)
}

async fn bind(vault_path: &Path, port: u16, direct: bool) -> Result<P2pSyncNode> {
    let password_secret = crate::resolve_password()?;
    let vault = Arc::new(Vault::open(vault_path, password_secret.expose_secret())?);
    let relay = if direct {
        RelayConfig::no_relay()
    } else {
        RelayConfig::default_relay()
    };
    Ok(P2pSyncNode::bind_with_port(
        vault,
        relay,
        port,
        crate::artifact_options::current().logical_limits(),
    )
    .await?)
}

async fn bounded<T>(
    duration: Duration,
    operation: impl Future<Output = std::result::Result<T, P2pSyncError>>,
) -> Result<T> {
    tokio::select! {
        result = tokio::time::timeout(duration, operation) => {
            match result {
                Ok(result) => Ok(result?),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "P2P operation timed out; committed records are kept, check and retry",
                ).into()),
            }
        }
        signal = tokio::signal::ctrl_c() => {
            signal?;
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "P2P operation interrupted; committed records are kept, check and retry",
            ).into())
        }
    }
}

async fn finish<T>(node: P2pSyncNode, result: Result<T>) -> Result<T> {
    // Always close the endpoint, including malformed input, cancellation and
    // timeout. A failed operation must not print a completed event.
    let shutdown = node.shutdown().await;
    let value = result?;
    shutdown?;
    Ok(value)
}

fn write_json(value: &Value) -> Result<()> {
    crate::reporting::data(value.clone());
    Ok(())
}

fn report_json(report: &SyncReport) -> Value {
    json!({
        "uploaded_segments_count": report.uploaded_segments,
        "uploaded_size_bytes": report.uploaded_size_bytes,
        "applied_segments_count": report.applied_segments,
        "pending_segments_count": report.pending_segments,
    })
}

pub async fn run(
    vault_path: &Path,
    peer: Option<String>,
    port: u16,
    direct: bool,
    timeout_seconds: u64,
) -> Result<()> {
    let duration = timeout_duration(timeout_seconds)?;
    let node = bind(vault_path, port, direct).await?;
    let result = async {
        match peer {
            Some(peer) => {
                let address = cipherfs::sync::node_addr_from_json(&peer).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "peer must be the NodeAddr JSON printed by server",
                    )
                })?;
                let report = bounded(duration, node.synchronize_and_wait(address)).await?;
                // Fetch what this device should hold while the peer is connected.
                let content = bounded(duration, node.fetch_content()).await?;
                Ok(Some((report, content)))
            }
            None => {
                // Install the signal handler before publishing readiness so an
                // immediate Ctrl-C always follows the owned shutdown path.
                #[cfg(unix)]
                let mut interrupt =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
                let address = bounded(duration, node.node_addr()).await?;
                // The first line is directly usable as the client's peer input.
                let address: Value =
                    serde_json::from_str(&cipherfs::sync::node_addr_to_json(&address)?)?;
                if crate::reporting::enabled() {
                    crate::reporting::progress(
                        json!({"message":"p2p_ready","node_address":address}),
                    );
                } else {
                    write_json(&address)?;
                }
                #[cfg(unix)]
                interrupt.recv().await.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "P2P stop signal channel is closed",
                    )
                })?;
                #[cfg(not(unix))]
                tokio::signal::ctrl_c().await?;
                Ok(None)
            }
        }
    }
    .await;
    if let Some((report, content)) = finish(node, result).await? {
        let mut report = report_json(&report);
        report["fetched_units_count"] = json!(content.fetched_units);
        report["missing_units_count"] = json!(content.missing_units);
        write_json(&json!({
            "event": "p2p_sync_completed",
            "report": report,
        }))?;
    }
    Ok(())
}
