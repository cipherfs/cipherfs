//! Named secret sources. Configuration contains references, never secret values.
mod config;
mod keyring;
use crate::sync::credentials::{
    CredentialError, CredentialProvider, CredentialRequest, CredentialResult, S3Credentials,
};
use agent_first_data::secret::SecretString;
pub use config::{CredentialBindingConfig, SecretSourceConfig};
pub use keyring::KeyringSecretSource;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use zeroize::Zeroizing;

pub const MAX_SOURCE_SECRET_SIZE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretSourceError {
    Missing,
    Unavailable,
    Invalid,
}
impl fmt::Display for SecretSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "Secret source is missing",
            Self::Unavailable => "Secret source is unavailable",
            Self::Invalid => "Secret source is invalid",
        })
    }
}
impl std::error::Error for SecretSourceError {}
pub type SourceResult<T> = Result<T, SecretSourceError>;
impl From<SecretSourceError> for CredentialError {
    fn from(error: SecretSourceError) -> Self {
        match error {
            SecretSourceError::Missing => Self::Missing,
            SecretSourceError::Unavailable => Self::Unavailable,
            SecretSourceError::Invalid => Self::Invalid,
        }
    }
}

pub use cipherfs::core::storage::CredentialReference;
fn validate_source_id(value: &str) -> SourceResult<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(SecretSourceError::Invalid);
    }
    Ok(())
}
fn validate_name(value: &str) -> SourceResult<()> {
    if value.is_empty()
        || value.len() > 255
        || matches!(value, "." | "..")
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || b"/\\:*?\"<>|".contains(&byte))
    {
        return Err(SecretSourceError::Invalid);
    }
    Ok(())
}
fn bounded(bytes: Zeroizing<Vec<u8>>) -> SourceResult<Zeroizing<Vec<u8>>> {
    if bytes.is_empty() || bytes.len() > MAX_SOURCE_SECRET_SIZE_BYTES {
        Err(SecretSourceError::Invalid)
    } else {
        Ok(bytes)
    }
}

/// Synchronous resolvers run on admitted blocking workers. Errors are fixed
/// categories; secret buffers have no Debug/Serialize implementation.
/// Implementers must not retain a strong reference to the owning Vault, client
/// or CredentialContext, including references captured by callbacks.
pub trait SecretSource: Send + Sync {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>>;
}

pub struct FileSecretSource {
    directory_path: PathBuf,
}
impl FileSecretSource {
    pub fn new(directory_path: impl Into<PathBuf>) -> SourceResult<Self> {
        let directory_path = directory_path.into();
        if !directory_path.is_absolute()
            || directory_path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err(SecretSourceError::Invalid);
        }
        Ok(Self { directory_path })
    }
    pub fn directory_path(&self) -> &Path {
        &self.directory_path
    }
}
impl SecretSource for FileSecretSource {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        validate_name(name)?;
        let bytes = cipherfs::core::owner::read_credential_file(
            self.directory_path.join(name),
            MAX_SOURCE_SECRET_SIZE_BYTES as u64,
        )
        .map_err(|error| match error {
            cipherfs::core::Error::Io(ref failure)
                if failure.kind() == std::io::ErrorKind::NotFound =>
            {
                SecretSourceError::Missing
            }
            cipherfs::core::Error::PermissionDenied(_) | cipherfs::core::Error::Corrupted(_) => {
                SecretSourceError::Invalid
            }
            _ => SecretSourceError::Unavailable,
        })?;
        bounded(bytes)
    }
}

#[derive(Default)]
pub struct SystemdSecretSource;
impl SecretSource for SystemdSecretSource {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        let directory =
            std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(SecretSourceError::Missing)?;
        FileSecretSource::new(PathBuf::from(directory))?.read_secret(name)
    }
}

#[derive(Default)]
pub struct EnvironmentSecretSource;
impl SecretSource for EnvironmentSecretSource {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        if name.is_empty()
            || name.len() > 255
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(SecretSourceError::Invalid);
        }
        let secret = std::env::var_os(name).ok_or(SecretSourceError::Missing)?;
        bounded(Zeroizing::new(secret.into_encoded_bytes()))
    }
}

/// Exact HTTPS endpoint. Names become one encoded path segment, never a URL.
/// The token is resolved afresh from another explicitly configured source.
pub struct HttpsSecretSource {
    endpoint_url: reqwest::Url,
    bearer_source: Arc<dyn SecretSource>,
    bearer_name: String,
    certificate_pem: Option<Vec<u8>>,
}
impl HttpsSecretSource {
    pub fn new(
        endpoint_url: &str,
        bearer_source: Arc<dyn SecretSource>,
        bearer_name: String,
        certificate_pem: Option<Vec<u8>>,
    ) -> SourceResult<Self> {
        validate_name(&bearer_name)?;
        let endpoint_url =
            reqwest::Url::parse(endpoint_url).map_err(|_| SecretSourceError::Invalid)?;
        if endpoint_url.scheme() != "https"
            || endpoint_url.host_str().is_none()
            || !endpoint_url.username().is_empty()
            || endpoint_url.password().is_some()
            || endpoint_url.query().is_some()
            || endpoint_url.fragment().is_some()
        {
            return Err(SecretSourceError::Invalid);
        }
        if certificate_pem
            .as_ref()
            .is_some_and(|bytes| bytes.len() > 1024 * 1024)
        {
            return Err(SecretSourceError::Invalid);
        }
        Ok(Self {
            endpoint_url,
            bearer_source,
            bearer_name,
            certificate_pem,
        })
    }
}
impl SecretSource for HttpsSecretSource {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        validate_name(name)?;
        let token = self.bearer_source.read_secret(&self.bearer_name)?;
        let mut endpoint_url = self.endpoint_url.clone();
        endpoint_url
            .path_segments_mut()
            .map_err(|_| SecretSourceError::Invalid)?
            .pop_if_empty()
            .push(name);
        let certificate_pem = self.certificate_pem.clone();
        // Construct and drop reqwest's blocking runtime outside any caller's
        // Tokio context. The joined worker cannot outlive credential admission.
        std::thread::spawn(move || {
            let token = std::str::from_utf8(&token)
                .map_err(|_| SecretSourceError::Invalid)?
                .trim_end_matches(['\r', '\n']);
            if token.is_empty()
                || token.len() > 64 * 1024
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(SecretSourceError::Invalid);
            }
            let tls =
                crate::sync::tls::client_config(certificate_pem.as_deref()).map_err(|error| {
                    match error {
                        crate::sync::tls::TlsConfigError::InvalidCertificate => {
                            SecretSourceError::Invalid
                        }
                        crate::sync::tls::TlsConfigError::Rustls => SecretSourceError::Unavailable,
                    }
                })?;
            let client = reqwest::blocking::Client::builder()
                .tls_backend_preconfigured(tls)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(10))
                .connection_verbose(false)
                .build()
                .map_err(|_| SecretSourceError::Unavailable)?;
            let authorization_secret = Zeroizing::new(format!("Bearer {token}"));
            let mut authorization = reqwest::header::HeaderValue::from_str(&authorization_secret)
                .map_err(|_| SecretSourceError::Invalid)?;
            authorization.set_sensitive(true);
            let response = client
                .get(endpoint_url)
                .header(reqwest::header::AUTHORIZATION, authorization)
                .send()
                .map_err(|_| SecretSourceError::Unavailable)?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(SecretSourceError::Missing);
            }
            if !response.status().is_success() {
                return Err(SecretSourceError::Unavailable);
            }
            if response
                .content_length()
                .is_some_and(|length| length > MAX_SOURCE_SECRET_SIZE_BYTES as u64)
            {
                return Err(SecretSourceError::Invalid);
            }
            let mut bytes = Zeroizing::new(Vec::new());
            response
                .take(MAX_SOURCE_SECRET_SIZE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| SecretSourceError::Unavailable)?;
            bounded(bytes)
        })
        .join()
        .map_err(|_| SecretSourceError::Unavailable)?
    }
}

#[derive(Default)]
pub struct SecretSourceRegistry {
    sources: BTreeMap<String, Arc<dyn SecretSource>>,
}
impl SecretSourceRegistry {
    pub fn insert(&mut self, id: String, source: Arc<dyn SecretSource>) -> SourceResult<()> {
        validate_source_id(&id)?;
        if self.sources.contains_key(&id) {
            return Err(SecretSourceError::Invalid);
        }
        self.sources.insert(id, source);
        Ok(())
    }
    pub fn resolve(&self, reference: &CredentialReference) -> SourceResult<Zeroizing<Vec<u8>>> {
        reference
            .validate()
            .map_err(|_| SecretSourceError::Invalid)?;
        self.sources
            .get(&reference.source)
            .ok_or(SecretSourceError::Missing)?
            .read_secret(&reference.name)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3SecretRecord {
    access_key_secret: SecretString,
    secret_key_secret: SecretString,
    #[serde(default)]
    session_token_secret: Option<SecretString>,
    #[serde(default)]
    expires_at_epoch_s: Option<u64>,
}
fn s3_record(bytes: &[u8]) -> CredentialResult<S3Credentials> {
    let value: S3SecretRecord =
        serde_json::from_slice(bytes).map_err(|_| CredentialError::Invalid)?;
    S3Credentials::new(
        value.access_key_secret,
        value.secret_key_secret,
        value.session_token_secret,
        value.expires_at_epoch_s,
    )
}

struct ReferenceBinding {
    request: CredentialRequest,
    reference: CredentialReference,
}
/// An owner-scoped map of non-secret bindings. No owning Vault/Client is retained.
pub struct ReferencedCredentialProvider {
    sources: Arc<SecretSourceRegistry>,
    bindings: RwLock<Vec<ReferenceBinding>>,
}
impl ReferencedCredentialProvider {
    pub fn new(sources: Arc<SecretSourceRegistry>) -> Self {
        Self {
            sources,
            bindings: RwLock::new(Vec::new()),
        }
    }
    pub fn bind(
        &self,
        request: CredentialRequest,
        reference: CredentialReference,
    ) -> CredentialResult<()> {
        CredentialRequest::new(request.store_id, request.location.clone())?;
        reference
            .validate()
            .map_err(|_| SecretSourceError::Invalid)?;
        let mut bindings = self
            .bindings
            .write()
            .map_err(|_| CredentialError::Unavailable)?;
        bindings.retain(|binding| binding.request != request);
        bindings.push(ReferenceBinding { request, reference });
        Ok(())
    }
    pub fn unbind(&self, request: &CredentialRequest) -> CredentialResult<()> {
        self.bindings
            .write()
            .map_err(|_| CredentialError::Unavailable)?
            .retain(|binding| &binding.request != request);
        Ok(())
    }
}
impl CredentialProvider for ReferencedCredentialProvider {
    #[cfg(feature = "webdav")]
    fn webdav_credentials_for_reference(
        &self,
        _request: &crate::sync::webdav_credentials::WebDavCredentialRequest,
        reference: &CredentialReference,
    ) -> CredentialResult<crate::sync::webdav_credentials::WebDavCredentials> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WebDavSecretRecord {
            username_secret: SecretString,
            password_secret: SecretString,
            #[serde(default)]
            expires_at_epoch_s: Option<u64>,
        }
        let bytes = self.sources.resolve(reference)?;
        let record: WebDavSecretRecord =
            serde_json::from_slice(&bytes).map_err(|_| CredentialError::Invalid)?;
        crate::sync::webdav_credentials::WebDavCredentials::from_secret_bytes(
            record.username_secret.expose_secret().as_bytes(),
            record.password_secret.expose_secret().as_bytes(),
            record.expires_at_epoch_s,
        )
    }
    fn s3_credentials_for_reference(
        &self,
        request: &CredentialRequest,
        reference: &CredentialReference,
    ) -> CredentialResult<S3Credentials> {
        CredentialRequest::new(request.store_id, request.location.clone())?;
        let bytes = self.sources.resolve(reference)?;
        s3_record(&bytes)
    }
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        CredentialRequest::new(request.store_id, request.location.clone())?;
        let reference = {
            let bindings = self
                .bindings
                .read()
                .map_err(|_| CredentialError::Unavailable)?;
            let exact = bindings.iter().find(|binding| binding.request == *request);
            let binding = exact
                .or_else(|| {
                    bindings.iter().find(|binding| {
                        binding.request.store_id.is_none()
                            && binding.request.location == request.location
                    })
                })
                .ok_or(CredentialError::Missing)?;
            binding.reference.clone()
        };
        self.s3_credentials_for_reference(request, &reference)
    }
}

#[cfg(test)]
#[path = "credential_sources_tests.rs"]
mod tests;
