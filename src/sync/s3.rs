//! S3 configuration for `S3ObjectStore`, which stores immutable named objects
//! for [`crate::sync::VaultSyncEngine`].

use std::fmt;

#[derive(Clone)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub endpoint: Option<String>,
    /// Canonical relative S3 prefix without leading/trailing slash or dot components.
    pub prefix: Option<String>,
    pub use_tls: bool,
}

#[cfg(feature = "s3")]
impl S3Config {
    pub(in crate::sync) fn location(&self) -> cipherfs::core::storage::StoreLocation {
        cipherfs::core::storage::StoreLocation::S3 {
            bucket: self.bucket.clone(),
            region: self.region.clone(),
            endpoint: self.endpoint.clone(),
            prefix: self.prefix.clone(),
        }
    }
    pub(in crate::sync) fn from_location(
        location: &cipherfs::core::storage::StoreLocation,
    ) -> crate::sync::ObjectStoreResult<Self> {
        let cipherfs::core::storage::StoreLocation::S3 {
            bucket,
            region,
            endpoint,
            prefix,
        } = location
        else {
            return Err(crate::sync::ObjectStoreError::InvalidConfiguration(
                "S3 location is required",
            ));
        };
        Ok(Self {
            bucket: bucket.clone(),
            region: region.clone(),
            use_tls: !endpoint
                .as_ref()
                .is_some_and(|value| value.starts_with("http://")),
            endpoint: endpoint.clone(),
            prefix: prefix.clone(),
            ..Default::default()
        })
    }
    pub(in crate::sync) fn guarded_credentials(
        &self,
        session_token_secret: Option<&str>,
    ) -> crate::sync::credentials::CredentialResult<crate::sync::credentials::S3Credentials> {
        crate::sync::credentials::S3Credentials::from_secret_bytes(
            self.access_key.as_bytes(),
            self.secret_key.as_bytes(),
            session_token_secret.map(str::as_bytes),
            None,
        )
    }
}

impl fmt::Debug for S3Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_secret", &"***")
            .field("secret_key_secret", &"***")
            .field(
                "endpoint_url",
                &self.endpoint.as_ref().map(|_| "<configured>"),
            )
            .field("prefix", &self.prefix)
            .field("use_tls", &self.use_tls)
            .finish()
    }
}

impl Default for S3Config {
    fn default() -> Self {
        Self {
            bucket: String::new(),
            region: "us-east-1".to_owned(),
            access_key: String::new(),
            secret_key: String::new(),
            endpoint: None,
            prefix: None,
            use_tls: true,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn default_config_and_redacted_debug() {
        let config = S3Config {
            access_key: "private-access".to_owned(),
            secret_key: "private-secret".to_owned(),
            endpoint: Some("https://private-endpoint.example/".to_owned()),
            ..Default::default()
        };
        assert_eq!(config.region, "us-east-1");
        let debug = format!("{config:?}");
        assert!(!debug.contains("private-access"));
        assert!(!debug.contains("private-secret"));
        assert!(!debug.contains("private-endpoint"));
    }
}
