//! One entry point for local owners and configured TCP/TLS daemons.

use cipherfs::serve::daemon::{Daemon, ListenerConfig, ServeConfig, TlsConfig, VaultConfig};
use std::{io::Write, net::SocketAddr, path::PathBuf};

pub(super) async fn run(
    vault: Option<PathBuf>,
    config: Option<PathBuf>,
    listen: Option<SocketAddr>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    options: cipherfs::core::LocalArtifactOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    if config.is_none() && listen.is_none() {
        let vault = vault.ok_or("Provide --vault or --config")?;
        cipherfs::serve::serve_local_owner_with_mount_service(
            vault,
            crate::resolve_password()?,
            options,
            mount_service(),
            || {
                report!("LOCAL_API_READY");
                std::io::stdout().flush()
            },
        )
        .await?;
        return Ok(());
    }
    let config = match config {
        Some(path) => ServeConfig::read(&path)?,
        None => ServeConfig::new(
            vec![VaultConfig {
                name: "default".into(),
                vault_path: absolute(vault.ok_or("Provide --vault")?)?,
                full_storage: None,
                unlock_source_ref: None,
                #[cfg(feature = "sync")]
                auto_unseal: None,
                #[cfg(feature = "sync")]
                credential_bindings: Vec::new(),
            }],
            vec![ListenerConfig {
                listen_address: listen.ok_or("Provide --listen-address")?,
                tls: match (certificate, key) {
                    (Some(certificate_path), Some(private_key_path)) => Some(TlsConfig {
                        certificate_path: absolute(certificate_path)?,
                        private_key_path: absolute(private_key_path)?,
                    }),
                    (None, None) => None,
                    _ => return Err("Provide both TLS certificate and private key".into()),
                },
            }],
        ),
    };
    let services = (0..config.vaults.len())
        .filter_map(|_| mount_service())
        .collect();
    let daemon = Daemon::start_with_mounts(config, options, services).await?;
    report!("LOCAL_API_READY");
    // Address metadata is bounded and contains no vault paths or credentials.
    for address in daemon.listener_addresses()? {
        report!("TCP_LISTENER_READY {address}");
    }
    #[cfg(feature = "s3-gateway")]
    if let Some(address) = daemon.s3_listener_address()? {
        report!("S3_LISTENER_READY {address}");
    }
    std::io::stdout().flush()?;
    let result = daemon.run(cipherfs::serve::wait_for_shutdown()).await;
    #[cfg(feature = "sync")]
    crate::reporting::data(
        serde_json::json!({"event":"serve_stopped","directory_delete_attempts_count":
            cipherfs::sync::object_store::directory_delete_attempts_count()}),
    );
    result?;
    Ok(())
}

fn absolute(path: PathBuf) -> std::io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

pub(super) fn mount_service()
-> Option<std::sync::Arc<dyn cipherfs::serve::owner_mount::OwnerMountService>> {
    #[cfg(all(feature = "fuse", feature = "serve"))]
    {
        Some(crate::mount_command::OwnerMounts::started())
    }
    #[cfg(not(all(feature = "fuse", feature = "serve")))]
    {
        None
    }
}
