//! Access-audit file/device views, explicit local policy and operational controls.
use cipherfs::core::{
    Vault,
    audit::{AuditConfig, AuditQuery, AuditQueryCursor, AuditResult},
};
use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Args)]
pub(crate) struct Filters {
    #[arg(long)]
    pub(crate) vault: PathBuf,
    #[arg(long)]
    from_epoch_ms: Option<u64>,
    #[arg(long)]
    through_epoch_ms: Option<u64>,
    /// Finite result name, such as succeeded, failed or denied
    #[arg(long)]
    result: Option<String>,
    #[arg(long, default_value_t = 100)]
    limit_count: usize,
}
#[derive(Subcommand)]
pub(crate) enum AuditAction {
    /// Verify all configured streams and show access to one stable FileId
    File {
        file_id: String,
        #[command(flatten)]
        filters: Filters,
    },
    /// Verify and show one DeviceId's retained audit stream
    Device {
        device_id: String,
        #[command(flatten)]
        filters: Filters,
    },
    /// Continue a short-lived locally verified snapshot
    Page {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        snapshot_id: String,
        #[arg(long)]
        offset_count: usize,
        #[arg(long, default_value_t = 100)]
        limit_count: usize,
    },
    /// Independently collect an eligible retained prefix; backend delete permission is required
    Cleanup {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        store_id: String,
        #[arg(long)]
        device_id: String,
        #[arg(long, default_value_t = 128)]
        limit_count: usize,
    },
    /// Effective entry modes, finite budgets, backlog, loss and publication marks
    Status {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Read this owner's device-local audit configuration
    Config {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Validate and persist a complete JSON, YAML or TOML configuration with a control event
    SetConfig {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        input_file_path: PathBuf,
    },
    /// Seal current events into immutable encrypted spool objects
    Flush {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Discard only the encrypted query cache
    ClearCache {
        #[arg(long)]
        vault: PathBuf,
    },
}
impl AuditAction {
    pub(crate) fn vault(&self) -> &Path {
        match self {
            Self::File { filters, .. } | Self::Device { filters, .. } => &filters.vault,
            Self::Cleanup { vault, .. }
            | Self::Page { vault, .. }
            | Self::Status { vault }
            | Self::Config { vault }
            | Self::SetConfig { vault, .. }
            | Self::Flush { vault }
            | Self::ClearCache { vault } => vault,
        }
    }
    pub(crate) fn query(&self) -> Result<Option<AuditQuery>> {
        let (file_id, device_id, f) = match self {
            Self::File { file_id, filters } => (
                Some(cipherfs::core::normalize_id_input(file_id).parse()?),
                None,
                filters,
            ),
            Self::Device { device_id, filters } => (
                None,
                Some(cipherfs::core::normalize_id_input(device_id).parse()?),
                filters,
            ),
            _ => return Ok(None),
        };
        let result: Option<AuditResult> = self_result(f.result.as_deref())?;
        let query = AuditQuery {
            file_id,
            device_id,
            from_epoch_ms: f.from_epoch_ms,
            through_epoch_ms: f.through_epoch_ms,
            result,
            limit_count: f.limit_count,
        };
        query.validate()?;
        Ok(Some(query))
    }
}
fn self_result(value: Option<&str>) -> Result<Option<AuditResult>> {
    value
        .map(|s| serde_json::from_value(serde_json::Value::String(s.into())))
        .transpose()
        .map_err(Into::into)
}
fn read_config(path: &Path) -> Result<AuditConfig> {
    let config: AuditConfig = cipherfs::configuration::read(path, "audit")?;
    config.validate()?;
    Ok(config)
}

pub(crate) fn execute(action: AuditAction) -> Result<()> {
    let query = action.query()?;
    let vault = Vault::open(action.vault(), crate::resolve_password()?.expose_secret())?;
    let value = if let Some(query) = query {
        #[cfg(feature = "sync")]
        {
            let credentials = crate::credential_owner::OwnedCredentials::environment_default();
            let stores = cipherfs::sync::configured_background_stores_with_credential_context(
                &vault,
                credentials.context(),
            )?;
            serde_json::to_value(cipherfs::sync::query_audit(&vault, &stores, query)?)?
        }
        #[cfg(not(feature = "sync"))]
        {
            if !vault.stores()?.is_empty() {
                return Err("Configured audit stores require sync support".into());
            }
            let objects = vault
                .local_audit_query_objects()?
                .into_iter()
                .map(|(_, b)| b)
                .collect();
            serde_json::to_value(vault.query_audit_objects(query, objects)?)?
        }
    } else {
        match action {
            AuditAction::Cleanup {
                store_id,
                device_id,
                limit_count,
                ..
            } => {
                #[cfg(feature = "sync")]
                {
                    let store_id = cipherfs::core::normalize_id_input(&store_id).parse()?;
                    let device_id = cipherfs::core::normalize_id_input(&device_id).parse()?;
                    let config = vault
                        .stores()?
                        .into_iter()
                        .find(|s| s.id == store_id)
                        .ok_or("Unknown audit cleanup store")?;
                    let credentials =
                        crate::credential_owner::OwnedCredentials::environment_default();
                    let store =
                        cipherfs::sync::stores::open_store_for_vault_with_credential_context(
                            &vault,
                            &config.location,
                            Some(config.id),
                            credentials.context(),
                        )?;
                    serde_json::to_value(cipherfs::sync::cleanup_audit(
                        &vault,
                        store.as_ref(),
                        store_id,
                        device_id,
                        limit_count,
                    )?)?
                }
                #[cfg(not(feature = "sync"))]
                {
                    let _ = (store_id, device_id, limit_count);
                    return Err("Audit cleanup requires sync support".into());
                }
            }
            AuditAction::Page {
                snapshot_id,
                offset_count,
                limit_count,
                ..
            } => serde_json::to_value(vault.query_audit_page(
                AuditQueryCursor {
                    snapshot_id: snapshot_id.parse()?,
                    offset_count,
                },
                limit_count,
            )?)?,
            AuditAction::Status { .. } => {
                let _ = vault.audit_status();
                serde_json::to_value(vault.audit_operational_status())?
            }
            AuditAction::Config { .. } => serde_json::to_value(vault.audit_config()?)?,
            AuditAction::SetConfig {
                input_file_path, ..
            } => {
                let config: AuditConfig = read_config(&input_file_path)?;
                vault.set_audit_config(config.clone())?;
                serde_json::to_value(config)?
            }
            AuditAction::Flush { .. } => {
                vault.flush_audit()?;
                serde_json::json!({"flushed":true})
            }
            AuditAction::ClearCache { .. } => {
                vault.clear_audit_query_cache()?;
                serde_json::json!({"cache_cleared":true})
            }
            AuditAction::File { .. } | AuditAction::Device { .. } => {
                return Err("Invalid audit query dispatch".into());
            }
        }
    };
    crate::reporting::data(serde_json::to_value(&value)?);
    vault.close()?;
    Ok(())
}

pub(crate) async fn local(
    action: &AuditAction,
    client: &cipherfs::client::LocalClient,
) -> Result<()> {
    let value = if let Some(query) = action.query()? {
        client
            .json(
                "POST",
                "/audit/query",
                Some(serde_json::json!({"op":"query","query":query})),
            )
            .await?
    } else {
        match action {
            AuditAction::Cleanup { store_id, device_id, limit_count, .. } => {
                let store_id: cipherfs::core::StoreId = cipherfs::core::normalize_id_input(store_id).parse()?;
                let device_id: cipherfs::core::DeviceId = cipherfs::core::normalize_id_input(device_id).parse()?;
                client.json("POST", "/audit/cleanup", Some(serde_json::json!({"store_id":store_id,"device_id":device_id,"limit_count":limit_count}))).await?
            }
            AuditAction::Page { snapshot_id, offset_count, limit_count, .. } => client.json("POST", "/audit/query", Some(serde_json::json!({"op":"page","cursor":{"snapshot_id":snapshot_id,"offset_count":offset_count},"limit_count":limit_count}))).await?,
            AuditAction::Status { .. } => client.json("GET", "/audit/status", None).await?,
            AuditAction::Config { .. } => client.json("GET", "/audit/config", None).await?,
            AuditAction::SetConfig { input_file_path, .. } => {
                let config: AuditConfig = read_config(input_file_path)?;
                client.json("PUT", "/audit/config", Some(serde_json::to_value(config)?)).await?
            }
            AuditAction::Flush { .. } => client.json("POST", "/audit/flush", None).await?,
            AuditAction::ClearCache { .. } => client.json("DELETE", "/audit/cache", None).await?,
            AuditAction::File { .. } | AuditAction::Device { .. } => return Err("Invalid audit query dispatch".into()),
        }
    };
    crate::reporting::data(serde_json::to_value(&value)?);
    Ok(())
}
