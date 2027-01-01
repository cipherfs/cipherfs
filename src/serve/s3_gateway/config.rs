//! S3 listener configuration contains identities and references, never secrets.
use crate::serve::daemon::TlsConfig;
use cipherfs::sync::credential_sources::CredentialReference;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "default_address")]
    pub listen_address: SocketAddr,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Exact HTTP authorities, including the port when used by clients.
    pub allowed_hosts: Vec<String>,
    /// Public bucket name to configured vault alias.
    pub buckets: BTreeMap<String, BucketConfig>,
    pub applications: Vec<ApplicationConfig>,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_spool_budget")]
    pub spool_budget_bytes: u64,
    #[serde(default = "default_uploads")]
    pub max_uploads_count: usize,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketConfig {
    pub vault: String,
    #[serde(default)]
    pub prefix: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationConfig {
    pub application_id: String,
    pub access_key_id: String,
    pub credential_ref: CredentialReference,
    pub buckets: BTreeSet<String>,
    #[serde(default)]
    pub read_only: bool,
}
fn default_address() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9000))
}
fn default_region() -> String {
    "us-east-1".into()
}
fn default_spool_budget() -> u64 {
    16 * 1024 * 1024 * 1024
}
fn default_uploads() -> usize {
    128
}
impl GatewayConfig {
    pub(in crate::serve) fn validate(
        &self,
        config: &crate::serve::daemon::ServeConfig,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.listen_address.ip().is_loopback() || self.tls.is_some(),
            "Non-loopback S3 listeners require TLS"
        );
        if let Some(tls) = &self.tls {
            anyhow::ensure!(
                tls.certificate_path.is_absolute() && tls.private_key_path.is_absolute(),
                "TLS file paths must be absolute"
            );
        }
        anyhow::ensure!(
            !self.allowed_hosts.is_empty() && self.allowed_hosts.len() <= 32,
            "Configure 1 to 32 S3 authorities"
        );
        for host in &self.allowed_hosts {
            let authority = host
                .parse::<http::uri::Authority>()
                .map_err(|_| anyhow::anyhow!("Invalid S3 authority"))?;
            anyhow::ensure!(
                authority.as_str() == host && !host.contains('@') && !host.contains('*'),
                "S3 authorities must be exact"
            );
        }
        anyhow::ensure!(
            !self.region.is_empty()
                && self.region.len() <= 64
                && self
                    .region
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "Invalid S3 region"
        );
        anyhow::ensure!(
            !self.buckets.is_empty() && self.buckets.len() <= 128,
            "Configure 1 to 128 S3 buckets"
        );
        for (bucket, target) in &self.buckets {
            anyhow::ensure!(
                s3s::path::check_bucket_name(bucket)
                    && config.vaults.iter().any(|v| v.name == target.vault),
                "Invalid S3 bucket mapping"
            );
            anyhow::ensure!(
                target.prefix.is_empty() || super::key(&target.prefix).is_ok(),
                "Invalid S3 bucket prefix"
            );
        }
        anyhow::ensure!(
            !self.applications.is_empty() && self.applications.len() <= 256,
            "Configure 1 to 256 S3 applications"
        );
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for app in &self.applications {
            anyhow::ensure!(
                valid_id(&app.application_id)
                    && valid_id(&app.access_key_id)
                    && ids.insert(&app.application_id)
                    && keys.insert(&app.access_key_id),
                "Invalid or duplicate S3 application identity"
            );
            app.credential_ref
                .validate()
                .map_err(|_| anyhow::anyhow!("Invalid S3 credential reference"))?;
            anyhow::ensure!(
                config
                    .secret_sources
                    .contains_key(&app.credential_ref.source),
                "Unknown S3 secret source"
            );
            anyhow::ensure!(
                !app.buckets.is_empty() && app.buckets.iter().all(|b| self.buckets.contains_key(b)),
                "Invalid S3 application buckets"
            );
        }
        anyhow::ensure!(
            (1..=1024).contains(&self.max_uploads_count) && self.spool_budget_bytes > 0,
            "Invalid S3 upload budget"
        );
        Ok(())
    }
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
