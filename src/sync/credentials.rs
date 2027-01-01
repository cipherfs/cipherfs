//! Runtime credentials never enter Core configuration or persistent metadata.
//! Client shutdown must cancel transports and drain admitted workers after
//! CredentialContext::close revokes admission and clears its owned memory map.

use agent_first_data::secret::SecretString;
use cipherfs::core::crypto::memory::LockedSecretText;
use cipherfs::core::{index::StoreId, storage::StoreLocation};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, Weak},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// An intentionally generous component bound, including temporary STS tokens.
pub const MAX_CREDENTIAL_COMPONENT_SIZE_BYTES: usize = 64 * 1024;

/// Fixed classifications; no provider message, URL or secret is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    Missing,
    Unavailable,
    Expired,
    Invalid,
    Cancelled,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "S3 credentials are missing",
            Self::Unavailable => "S3 credentials are unavailable",
            Self::Expired => "S3 credentials have expired",
            Self::Invalid => "S3 credentials are invalid",
            Self::Cancelled => "Credential context is closed",
        })
    }
}

impl std::error::Error for CredentialError {}

pub type CredentialResult<T> = std::result::Result<T, CredentialError>;

fn now_epoch_s() -> CredentialResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| CredentialError::Unavailable)
}

fn validate_component(value_secret: &str) -> CredentialResult<()> {
    if value_secret.is_empty()
        || value_secret.len() > MAX_CREDENTIAL_COMPONENT_SIZE_BYTES
        || !value_secret.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(CredentialError::Invalid);
    }
    Ok(())
}

/// Owned guarded strings. No Debug, Clone, Serialize or Deserialize.
/// Accessors borrow secrets only for the immediately admitted signing request.
pub struct S3Credentials {
    access_key_secret: LockedSecretText,
    secret_key_secret: LockedSecretText,
    session_token_secret: Option<LockedSecretText>,
    expires_at_epoch_s: Option<u64>,
}

impl S3Credentials {
    pub fn new(
        access_key_secret: SecretString,
        secret_key_secret: SecretString,
        session_token_secret: Option<SecretString>,
        expires_at_epoch_s: Option<u64>,
    ) -> CredentialResult<Self> {
        validate_component(access_key_secret.expose_secret())?;
        validate_component(secret_key_secret.expose_secret())?;
        if let Some(token) = &session_token_secret {
            validate_component(token.expose_secret())?;
        }
        let lock =
            |value: &str| LockedSecretText::new(value).map_err(|_| CredentialError::Unavailable);
        let credentials = Self {
            access_key_secret: lock(access_key_secret.expose_secret())?,
            secret_key_secret: lock(secret_key_secret.expose_secret())?,
            session_token_secret: session_token_secret
                .as_ref()
                .map(|value| lock(value.expose_secret()))
                .transpose()?,
            expires_at_epoch_s,
        };
        credentials.validate_at_epoch_s(now_epoch_s()?)?;
        Ok(credentials)
    }

    /// Copy bounded UTF-8 inputs into guards. Caller-owned inputs are unchanged.
    pub fn from_secret_bytes(
        access_key_secret: &[u8],
        secret_key_secret: &[u8],
        session_token_secret: Option<&[u8]>,
        expires_at_epoch_s: Option<u64>,
    ) -> CredentialResult<Self> {
        fn guarded(value_secret: &[u8]) -> CredentialResult<SecretString> {
            if value_secret.len() > MAX_CREDENTIAL_COMPONENT_SIZE_BYTES {
                return Err(CredentialError::Invalid);
            }
            let text_secret =
                std::str::from_utf8(value_secret).map_err(|_| CredentialError::Invalid)?;
            validate_component(text_secret)?;
            Ok(SecretString::new(text_secret))
        }
        Self::new(
            guarded(access_key_secret)?,
            guarded(secret_key_secret)?,
            session_token_secret.map(guarded).transpose()?,
            expires_at_epoch_s,
        )
    }

    pub fn access_key_secret(&self) -> &str {
        &self.access_key_secret
    }

    pub fn secret_key_secret(&self) -> &str {
        &self.secret_key_secret
    }

    pub fn session_token_secret(&self) -> Option<&str> {
        self.session_token_secret.as_deref()
    }

    pub fn expires_at_epoch_s(&self) -> Option<u64> {
        self.expires_at_epoch_s
    }

    pub fn validate_at_epoch_s(&self, time_epoch_s: u64) -> CredentialResult<()> {
        validate_component(self.access_key_secret())?;
        validate_component(self.secret_key_secret())?;
        if let Some(token_secret) = self.session_token_secret() {
            validate_component(token_secret)?;
        }
        if self
            .expires_at_epoch_s
            .is_some_and(|expiry| expiry <= time_epoch_s)
        {
            return Err(CredentialError::Expired);
        }
        Ok(())
    }

    fn duplicate(&self) -> CredentialResult<Self> {
        Self::from_secret_bytes(
            self.access_key_secret().as_bytes(),
            self.secret_key_secret().as_bytes(),
            self.session_token_secret().map(str::as_bytes),
            self.expires_at_epoch_s,
        )
    }
}

/// Exact Core metadata. No Debug: unvalidated endpoint URL text is not logged.
/// Complete S3 validation/normalization belongs to the existing store opener;
/// this module only rejects requests for other backend variants.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    pub store_id: Option<StoreId>,
    pub location: StoreLocation,
}

impl CredentialRequest {
    pub fn new(store_id: Option<StoreId>, location: StoreLocation) -> CredentialResult<Self> {
        let request = Self { store_id, location };
        request.require_s3()?;
        Ok(request)
    }

    fn require_s3(&self) -> CredentialResult<()> {
        if matches!(&self.location, StoreLocation::S3 { .. }) {
            Ok(())
        } else {
            Err(CredentialError::Invalid)
        }
    }
}

/// A bounded, noninteractive resolver. Never called under the Context mutex.
/// Custom implementations must not retain a strong owning Client/Vault or
/// CredentialContext reference; application keychains may outlive a client.
pub trait CredentialProvider: Send + Sync {
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials>;
    /// Resolve an explicitly persisted reference. Missing never selects another
    /// provider or the ambient environment. Implementations retain no Vault.
    fn s3_credentials_for_reference(
        &self,
        _request: &CredentialRequest,
        _reference: &cipherfs::core::storage::CredentialReference,
    ) -> CredentialResult<S3Credentials> {
        Err(CredentialError::Missing)
    }
    /// Additive optional resolver. Existing providers do not implicitly reuse S3 keys.
    #[cfg(feature = "webdav")]
    fn webdav_credentials(
        &self,
        _request: &crate::sync::webdav_credentials::WebDavCredentialRequest,
    ) -> CredentialResult<crate::sync::webdav_credentials::WebDavCredentials> {
        Err(CredentialError::Missing)
    }
    #[cfg(feature = "webdav")]
    fn webdav_credentials_for_reference(
        &self,
        _request: &crate::sync::webdav_credentials::WebDavCredentialRequest,
        _reference: &cipherfs::core::storage::CredentialReference,
    ) -> CredentialResult<crate::sync::webdav_credentials::WebDavCredentials> {
        Err(CredentialError::Missing)
    }
}

/// Read only the explicit AWS environment variables, fresh on every resolve.
/// No profile files, metadata service, alternate key or silent default chain.
#[derive(Default)]
pub struct EnvironmentCredentialProvider;

fn read_environment_secret(name: &str) -> CredentialResult<Option<SecretString>> {
    let Some(value_secret) = std::env::var_os(name) else {
        return Ok(None);
    };
    // Guard the owned platform-encoded copy, including invalid Unicode errors.
    let bytes_secret = Zeroizing::new(value_secret.into_encoded_bytes());
    let text_secret = std::str::from_utf8(&bytes_secret).map_err(|_| CredentialError::Invalid)?;
    validate_component(text_secret)?;
    Ok(Some(SecretString::new(text_secret)))
}

impl CredentialProvider for EnvironmentCredentialProvider {
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        request.require_s3()?;
        let access_key_secret =
            read_environment_secret("AWS_ACCESS_KEY_ID")?.ok_or(CredentialError::Missing)?;
        let secret_key_secret =
            read_environment_secret("AWS_SECRET_ACCESS_KEY")?.ok_or(CredentialError::Missing)?;
        S3Credentials::new(
            access_key_secret,
            secret_key_secret,
            read_environment_secret("AWS_SESSION_TOKEN")?,
            None,
        )
    }
}

/// Credentials given explicitly in an S3 configuration, bound to the complete location and optional
/// known store identity. A None binding is location-only, useful for discovery.
pub struct StaticCredentialProvider {
    binding: CredentialRequest,
    credentials: Mutex<Option<S3Credentials>>,
}

impl StaticCredentialProvider {
    pub fn new(binding: CredentialRequest, credentials: S3Credentials) -> CredentialResult<Self> {
        binding.require_s3()?;
        credentials.validate_at_epoch_s(now_epoch_s()?)?;
        Ok(Self {
            binding,
            credentials: Mutex::new(Some(credentials)),
        })
    }

    fn matches_binding(&self, request: &CredentialRequest) -> bool {
        request.location == self.binding.location
            && (self.binding.store_id.is_none() || request.store_id == self.binding.store_id)
    }

    fn clear_owned_on_close(&self) {
        let previous = {
            let mut credentials = match self.credentials.lock() {
                Ok(credentials) => credentials,
                Err(poisoned) => poisoned.into_inner(),
            };
            let previous = credentials.take();
            self.credentials.clear_poison();
            previous
        };
        drop(previous);
    }

    pub fn clear(&self) -> CredentialResult<bool> {
        let previous = self
            .credentials
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .take();
        let removed = previous.is_some();
        drop(previous);
        Ok(removed)
    }
}

impl CredentialProvider for StaticCredentialProvider {
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        request.require_s3()?;
        if !self.matches_binding(request) {
            return Err(CredentialError::Missing);
        }
        let credentials = self
            .credentials
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let credentials = credentials.as_ref().ok_or(CredentialError::Missing)?;
        credentials.validate_at_epoch_s(now_epoch_s()?)?;
        credentials.duplicate()
    }
}

struct MemoryEntry {
    location: StoreLocation,
    credentials: S3Credentials,
}

/// A nonpersistent map. StoreLocation lacks Hash/Ord, so the key is StoreId
/// and resolution verifies the complete Eq-bound location before copying.
#[derive(Default)]
pub struct MemoryCredentialProvider {
    entries: Mutex<BTreeMap<StoreId, MemoryEntry>>,
}

impl MemoryCredentialProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(
        &self,
        store_id: StoreId,
        location: StoreLocation,
        credentials: S3Credentials,
    ) -> CredentialResult<()> {
        let request = CredentialRequest::new(Some(store_id), location)?;
        credentials.validate_at_epoch_s(now_epoch_s()?)?;
        self.entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .insert(
                store_id,
                MemoryEntry {
                    location: request.location,
                    credentials,
                },
            );
        Ok(())
    }

    pub fn remove(&self, store_id: StoreId) -> CredentialResult<bool> {
        let previous = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .remove(&store_id);
        let removed = previous.is_some();
        drop(previous);
        Ok(removed)
    }

    pub fn clear(&self) -> CredentialResult<usize> {
        let previous = {
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            std::mem::take(&mut *entries)
        };
        let removed_count = previous.len();
        drop(previous);
        Ok(removed_count)
    }

    fn clear_owned_on_close(&self) {
        let mut entries = match self.entries.lock() {
            Ok(entries) => entries,
            Err(poisoned) => poisoned.into_inner(),
        };
        entries.clear();
        self.entries.clear_poison();
    }
}

impl CredentialProvider for MemoryCredentialProvider {
    fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        request.require_s3()?;
        let store_id = request.store_id.ok_or(CredentialError::Missing)?;
        let entries = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let entry = entries.get(&store_id).ok_or(CredentialError::Missing)?;
        // Never silently use another endpoint/prefix or fall back on this error.
        if entry.location != request.location {
            return Err(CredentialError::Invalid);
        }
        entry.credentials.validate_at_epoch_s(now_epoch_s()?)?;
        entry.credentials.duplicate()
    }
}

struct ContextState {
    provider: Option<Arc<dyn CredentialProvider>>,
    generation: u64,
    closed: bool,
    static_overrides: Vec<Weak<StaticCredentialProvider>>,
    #[cfg(feature = "webdav")]
    webdav_overrides: Vec<Weak<crate::sync::webdav_credentials::StaticWebDavCredentialProvider>>,
}

struct ContextInner {
    state: Mutex<ContextState>,
    owned_memory: MemoryCredentialProvider,
    #[cfg(feature = "webdav")]
    owned_webdav: crate::sync::webdav_credentials::WebDavMemoryCredentials,
    #[cfg(feature = "webdav")]
    closed_signal: tokio::sync::watch::Sender<bool>,
}

/// One owner lifecycle, shared by clones and all of its deferred transports.
/// No Vault, Client or transport reference is stored here. Each context owns
/// a private memory overlay; the optional application provider may be shared.
#[derive(Clone)]
pub struct CredentialContext {
    inner: Arc<ContextInner>,
    static_override: Option<Arc<StaticCredentialProvider>>,
    reference_override: Option<(
        CredentialRequest,
        cipherfs::core::storage::CredentialReference,
    )>,
    #[cfg(feature = "webdav")]
    webdav_override: Option<Arc<crate::sync::webdav_credentials::StaticWebDavCredentialProvider>>,
}

impl CredentialContext {
    /// Custom providers get no implicit ENV fallback. Explicit memory overrides
    /// only the configured StoreId+full location; Missing selects this provider.
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self {
            inner: Arc::new(ContextInner {
                state: Mutex::new(ContextState {
                    provider: Some(provider),
                    generation: 0,
                    closed: false,
                    static_overrides: Vec::new(),
                    #[cfg(feature = "webdav")]
                    webdav_overrides: Vec::new(),
                }),
                owned_memory: MemoryCredentialProvider::new(),
                #[cfg(feature = "webdav")]
                owned_webdav: crate::sync::webdav_credentials::WebDavMemoryCredentials::default(),
                #[cfg(feature = "webdav")]
                closed_signal: tokio::sync::watch::channel(false).0,
            }),
            static_override: None,
            reference_override: None,
            #[cfg(feature = "webdav")]
            webdav_override: None,
        }
    }

    pub fn environment_default() -> Self {
        Self::new(Arc::new(EnvironmentCredentialProvider))
    }

    /// An explicit operation scope sharing this owner's generation and revocation.
    /// It takes precedence over owner memory/application providers without changing
    /// them. A known identity must match exactly; discovery None may later resolve
    /// Some(identity) only at the same complete location. Mismatch/expiry never
    /// falls back. Drop this scope when the operation ends; close revokes every
    /// scope of this owner, including the original context itself.
    pub fn with_static_credentials_override(
        &self,
        binding: CredentialRequest,
        credentials: S3Credentials,
    ) -> CredentialResult<CredentialContext> {
        {
            let state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
        }
        // Validation and owned-buffer construction/drop happen outside state locks.
        let scoped = StaticCredentialProvider::new(binding, credentials).map(Arc::new);
        {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            let scoped = scoped.as_ref().map_err(|error| *error)?;
            // Weak bookkeeping is proportional to live operation scopes, not history.
            state
                .static_overrides
                .retain(|provider| provider.strong_count() != 0);
            state.static_overrides.push(Arc::downgrade(scoped));
        }
        Ok(Self {
            inner: self.inner.clone(),
            static_override: Some(scoped?),
            reference_override: self.reference_override.clone(),
            #[cfg(feature = "webdav")]
            webdav_override: self.webdav_override.clone(),
        })
    }

    pub fn set_provider(&self, provider: Arc<dyn CredentialProvider>) -> CredentialResult<()> {
        let previous = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            let generation = state
                .generation
                .checked_add(1)
                .ok_or(CredentialError::Unavailable)?;
            let previous = state.provider.replace(provider);
            state.generation = generation;
            previous
        };
        // A custom provider destructor is also application code, outside locks.
        drop(previous);
        Ok(())
    }

    /// Bind one operation to an external reference while sharing this owner's
    /// generation and revocation. No resolver is called while constructing it.
    pub fn with_credential_reference(
        &self,
        request: CredentialRequest,
        reference: cipherfs::core::storage::CredentialReference,
    ) -> CredentialResult<Self> {
        request.require_s3()?;
        reference.validate().map_err(|_| CredentialError::Invalid)?;
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        if state.closed {
            return Err(CredentialError::Cancelled);
        }
        drop(state);
        let mut scoped = self.clone();
        scoped.reference_override = Some((request, reference));
        Ok(scoped)
    }

    #[cfg(any(feature = "s3", test))]
    pub(in crate::sync) fn with_reclaimer_reference(
        &self,
        request: CredentialRequest,
        reference: cipherfs::core::storage::CredentialReference,
    ) -> CredentialResult<Self> {
        let mut scoped = self.with_credential_reference(request, reference)?;
        scoped.static_override = None;
        Ok(scoped)
    }

    pub fn set_s3_credentials(
        &self,
        store_id: StoreId,
        location: StoreLocation,
        credentials: S3Credentials,
    ) -> CredentialResult<()> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        if state.closed {
            return Err(CredentialError::Cancelled);
        }
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(CredentialError::Unavailable)?;
        self.inner
            .owned_memory
            .set(store_id, location, credentials)?;
        state.generation = generation;
        Ok(())
    }

    pub fn clear_s3_credentials(&self, store_id: StoreId) -> CredentialResult<bool> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        if state.closed {
            return Err(CredentialError::Cancelled);
        }
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(CredentialError::Unavailable)?;
        let removed = self.inner.owned_memory.remove(store_id)?;
        state.generation = generation;
        Ok(removed)
    }

    pub fn clear_s3_credentials_all(&self) -> CredentialResult<usize> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        if state.closed {
            return Err(CredentialError::Cancelled);
        }
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(CredentialError::Unavailable)?;
        let removed_count = self.inner.owned_memory.clear()?;
        state.generation = generation;
        Ok(removed_count)
    }

    /// Resolve without holding a context lock while provider code runs. Update
    /// and close race with admission, so recheck after any provider result.
    pub fn resolve(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
        let (generation, provider, static_override) = {
            let state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            (
                state.generation,
                state.provider.clone().ok_or(CredentialError::Cancelled)?,
                self.static_override.clone(),
            )
        };
        let resolved = request.require_s3().and_then(|()| {
            if let Some(scoped) = &static_override {
                if !scoped.matches_binding(request) {
                    return Err(CredentialError::Invalid);
                }
                return scoped.s3_credentials(request);
            }
            if let Some((binding, reference)) = &self.reference_override {
                if binding.location != request.location
                    || (binding.store_id.is_some() && binding.store_id != request.store_id)
                {
                    return Err(CredentialError::Invalid);
                }
                return provider.s3_credentials_for_reference(request, reference);
            }
            match self.inner.owned_memory.s3_credentials(request) {
                Err(CredentialError::Missing) => provider.s3_credentials(request),
                result => result,
            }
        });
        // Also recheck failures so closed calls cannot trigger retry/signing.
        {
            let state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            if state.generation != generation {
                return Err(CredentialError::Unavailable);
            }
        }
        let credentials = resolved?;
        credentials.validate_at_epoch_s(now_epoch_s()?)?;
        Ok(credentials)
    }

    pub fn is_closed(&self) -> bool {
        self.inner.state.lock().map_or(true, |state| state.closed)
    }

    /// Fast, permanent revocation. Clears owned credentials even if a lock was
    /// poisoned; never clears an application-owned fallback provider globally.
    /// Borrowed/in-flight results zeroize on their own drop. The client must
    /// cancel I/O and drain admitted workers before reporting full close.
    pub fn close(&self) {
        let (provider, static_overrides) = {
            let mut state = match self.inner.state.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.closed = true;
            let provider = state.provider.take();
            let static_overrides = std::mem::take(&mut state.static_overrides);
            self.inner.state.clear_poison();
            (provider, static_overrides)
        };
        self.inner.owned_memory.clear_owned_on_close();
        #[cfg(feature = "webdav")]
        {
            self.inner.closed_signal.send_replace(true);
            let overrides = {
                let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
                std::mem::take(&mut state.webdav_overrides)
            };
            self.inner.owned_webdav.close();
            for tracked in overrides {
                if let Some(scope) = tracked.upgrade() {
                    scope.clear_owned_on_close();
                }
            }
        }
        for tracked in static_overrides {
            if let Some(scoped) = tracked.upgrade() {
                scoped.clear_owned_on_close();
            }
        }
        // Application-provider destructors and owned scope buffers are outside
        // the state mutex; closing one scope permanently closes every shared clone.
        drop(provider);
    }
}

#[cfg(feature = "webdav")]
impl CredentialContext {
    pub(in crate::sync) fn closed_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.inner.closed_signal.subscribe()
    }
    /// Same-owner explicit operation scope. Drop ends the scope; close revokes the owner.
    pub fn with_static_webdav_credentials_override(
        &self,
        binding: crate::sync::webdav_credentials::WebDavCredentialRequest,
        credentials: crate::sync::webdav_credentials::WebDavCredentials,
    ) -> CredentialResult<Self> {
        let scope = Arc::new(
            crate::sync::webdav_credentials::StaticWebDavCredentialProvider::new(
                binding,
                credentials,
            )?,
        );
        {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            state
                .webdav_overrides
                .retain(|scope| scope.strong_count() != 0);
            state.webdav_overrides.push(Arc::downgrade(&scope));
        }
        Ok(Self {
            inner: self.inner.clone(),
            static_override: self.static_override.clone(),
            reference_override: self.reference_override.clone(),
            webdav_override: Some(scope),
        })
    }
    pub fn resolve_webdav(
        &self,
        request: &crate::sync::webdav_credentials::WebDavCredentialRequest,
    ) -> CredentialResult<crate::sync::webdav_credentials::WebDavCredentials> {
        self.resolve_webdav_for_role(request, None)
    }
    pub(super) fn resolve_webdav_for_role(
        &self,
        request: &crate::sync::webdav_credentials::WebDavCredentialRequest,
        reference: Option<&cipherfs::core::storage::CredentialReference>,
    ) -> CredentialResult<crate::sync::webdav_credentials::WebDavCredentials> {
        let (generation, provider) = {
            let state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            (
                state.generation,
                state.provider.clone().ok_or(CredentialError::Cancelled)?,
            )
        };
        let resolved = if let Some(reference) = reference {
            provider.webdav_credentials_for_reference(request, reference)
        } else if let Some(scope) = &self.webdav_override {
            scope.webdav_credentials(request)
        } else {
            match self.inner.owned_webdav.resolve(request) {
                Err(CredentialError::Missing) => provider.webdav_credentials(request),
                result => result,
            }
        };
        let state = self
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        if state.closed {
            return Err(CredentialError::Cancelled);
        }
        if state.generation != generation {
            return Err(CredentialError::Unavailable);
        }
        drop(state);
        let credentials = resolved?;
        credentials.validate()?;
        Ok(credentials)
    }
    pub fn set_webdav_credentials(
        &self,
        store_id: StoreId,
        location: crate::sync::webdav::WebDavLocation,
        credentials: crate::sync::webdav_credentials::WebDavCredentials,
    ) -> CredentialResult<()> {
        credentials.validate()?;
        let previous = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            let generation = state
                .generation
                .checked_add(1)
                .ok_or(CredentialError::Unavailable)?;
            let previous = self
                .inner
                .owned_webdav
                .insert(store_id, location, credentials)?;
            state.generation = generation;
            previous
        };
        drop(previous);
        Ok(())
    }
    pub fn clear_webdav_credentials(&self, store_id: StoreId) -> CredentialResult<bool> {
        let previous = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            let generation = state
                .generation
                .checked_add(1)
                .ok_or(CredentialError::Unavailable)?;
            let previous = self.inner.owned_webdav.remove(store_id)?;
            state.generation = generation;
            previous
        };
        let removed = previous.is_some();
        drop(previous);
        Ok(removed)
    }
    pub fn clear_webdav_credentials_all(&self) -> CredentialResult<usize> {
        let previous = {
            let mut state = self
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            if state.closed {
                return Err(CredentialError::Cancelled);
            }
            let generation = state
                .generation
                .checked_add(1)
                .ok_or(CredentialError::Unavailable)?;
            let previous = self.inner.owned_webdav.clear()?;
            state.generation = generation;
            previous
        };
        let removed_count = previous.len();
        drop(previous);
        Ok(removed_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::Command,
        sync::{
            Weak,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        thread::{self, JoinHandle},
        time::Duration,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const WAIT: Duration = Duration::from_secs(5);

    fn request(store_id: Option<StoreId>) -> CredentialRequest {
        CredentialRequest {
            store_id,
            location: StoreLocation::S3 {
                bucket: "public-fixture-bucket".into(),
                region: "public-fixture-region".into(),
                endpoint: Some("http://127.0.0.1:18080".into()),
                prefix: Some("vault-data".into()),
            },
        }
    }

    fn credentials() -> CredentialResult<S3Credentials> {
        S3Credentials::from_secret_bytes(
            b"synthetic-access",
            b"synthetic-secret",
            Some(b"synthetic-session"),
            None,
        )
    }

    #[test]
    fn reclaimer_reference_does_not_fall_back_to_writer_override() -> TestResult {
        let request = request(Some(StoreId([9; 16])));
        let context = CredentialContext::new(Arc::new(MemoryCredentialProvider::new()));
        let writer = context.with_static_credentials_override(request.clone(), credentials()?)?;
        assert!(writer.resolve(&request).is_ok());
        let reclaimer = writer.with_reclaimer_reference(
            request.clone(),
            cipherfs::core::storage::CredentialReference {
                source: "fixture".into(),
                name: "missing".into(),
            },
        )?;
        assert!(matches!(
            reclaimer.resolve(&request),
            Err(CredentialError::Missing)
        ));
        assert!(writer.resolve(&request).is_ok());
        Ok(())
    }

    #[test]
    fn inputs_are_bounded_guarded_and_errors_are_fixed() -> TestResult {
        for input_secret in [b"".as_slice(), b"bad\nvalue", b"bad value", &[0xff]] {
            assert!(matches!(
                S3Credentials::from_secret_bytes(input_secret, b"valid", None, None),
                Err(CredentialError::Invalid)
            ));
        }
        let oversized_secret = Zeroizing::new(vec![b'x'; MAX_CREDENTIAL_COMPONENT_SIZE_BYTES + 1]);
        assert!(matches!(
            S3Credentials::from_secret_bytes(b"valid", &oversized_secret, None, None),
            Err(CredentialError::Invalid)
        ));
        assert!(matches!(
            S3Credentials::from_secret_bytes(b"valid", b"valid", Some(b""), None),
            Err(CredentialError::Invalid)
        ));
        assert!(matches!(
            S3Credentials::from_secret_bytes(b"valid", b"valid", None, Some(1)),
            Err(CredentialError::Expired)
        ));
        let mut guarded = credentials()?;
        guarded.expires_at_epoch_s = Some(100);
        guarded.validate_at_epoch_s(99)?;
        assert!(matches!(
            guarded.validate_at_epoch_s(100),
            Err(CredentialError::Expired)
        ));
        for error in [
            CredentialError::Missing,
            CredentialError::Unavailable,
            CredentialError::Expired,
            CredentialError::Invalid,
            CredentialError::Cancelled,
        ] {
            let text = format!("{error}: {error:?}");
            assert!(!text.contains("synthetic-access"));
            assert!(!text.contains("synthetic-secret"));
            assert!(!text.contains("synthetic-session"));
        }
        Ok(())
    }

    #[test]
    fn memory_requires_both_identity_and_every_location_field() -> TestResult {
        let store_id = StoreId([1; 16]);
        let original = request(Some(store_id));
        let memory = MemoryCredentialProvider::new();
        memory.set(store_id, original.location.clone(), credentials()?)?;
        let resolved = memory.s3_credentials(&original)?;
        assert!(resolved.session_token_secret() == Some("synthetic-session"));
        assert!(matches!(
            memory.s3_credentials(&request(None)),
            Err(CredentialError::Missing)
        ));
        assert!(matches!(
            memory.s3_credentials(&request(Some(StoreId([2; 16])))),
            Err(CredentialError::Missing)
        ));
        for field in 0..4 {
            let mut changed = original.clone();
            if let StoreLocation::S3 {
                bucket,
                region,
                endpoint,
                prefix,
            } = &mut changed.location
            {
                match field {
                    0 => *bucket = "different-bucket".into(),
                    1 => *region = "different-region".into(),
                    2 => *endpoint = Some("http://127.0.0.1:18081".into()),
                    _ => *prefix = None,
                }
            }
            assert!(matches!(
                memory.s3_credentials(&changed),
                Err(CredentialError::Invalid)
            ));
        }
        assert!(memory.remove(store_id)?);
        assert!(matches!(
            memory.s3_credentials(&original),
            Err(CredentialError::Missing)
        ));
        memory.set(store_id, original.location.clone(), credentials()?)?;
        assert_eq!(memory.clear()?, 1);
        assert_eq!(memory.clear()?, 0);
        Ok(())
    }

    #[test]
    fn static_discovery_and_known_identity_bindings_are_explicit() -> TestResult {
        let store_id = StoreId([3; 16]);
        let discovered = StaticCredentialProvider::new(request(None), credentials()?)?;
        discovered.s3_credentials(&request(Some(store_id)))?;
        let bound = StaticCredentialProvider::new(request(Some(store_id)), credentials()?)?;
        assert!(matches!(
            bound.s3_credentials(&request(None)),
            Err(CredentialError::Missing)
        ));
        assert!(matches!(
            bound.s3_credentials(&request(Some(StoreId([4; 16])))),
            Err(CredentialError::Missing)
        ));
        bound.s3_credentials(&request(Some(store_id)))?;
        assert!(bound.clear()?);
        assert!(matches!(
            bound.s3_credentials(&request(Some(store_id))),
            Err(CredentialError::Missing)
        ));
        Ok(())
    }

    struct CountingProvider(AtomicUsize);
    impl CredentialProvider for CountingProvider {
        fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
            self.0.fetch_add(1, Ordering::SeqCst);
            credentials()
        }
    }

    struct RecordingProvider(Mutex<Vec<CredentialRequest>>);
    impl CredentialProvider for RecordingProvider {
        fn s3_credentials(&self, request: &CredentialRequest) -> CredentialResult<S3Credentials> {
            self.0
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .push(request.clone());
            credentials()
        }
    }

    #[test]
    fn custom_provider_receives_full_location_and_optional_identity() -> TestResult {
        let provider = Arc::new(RecordingProvider(Mutex::new(Vec::new())));
        let context = CredentialContext::new(provider.clone());
        let known = request(Some(StoreId([6; 16])));
        let discovered = request(None);
        context.resolve(&known)?;
        context.resolve(&discovered)?;
        let seen = provider
            .0
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        assert!(seen.as_slice() == [known, discovered]);
        Ok(())
    }

    #[test]
    fn context_clones_revoke_owned_memory_without_revoking_another_owner() -> TestResult {
        let provider = Arc::new(CountingProvider(AtomicUsize::new(0)));
        let context = CredentialContext::new(provider.clone());
        let sibling_owner = CredentialContext::new(provider.clone());
        let clone = context.clone();
        let store_id = StoreId([5; 16]);
        let query = request(Some(store_id));
        context.set_s3_credentials(store_id, query.location.clone(), credentials()?)?;
        clone.resolve(&query)?;
        assert_eq!(provider.0.load(Ordering::SeqCst), 0);
        let mut changed = query.clone();
        if let StoreLocation::S3 { prefix, .. } = &mut changed.location {
            *prefix = None;
        }
        assert!(matches!(
            clone.resolve(&changed),
            Err(CredentialError::Invalid)
        ));
        assert_eq!(provider.0.load(Ordering::SeqCst), 0);
        {
            let mut entries = context
                .inner
                .owned_memory
                .entries
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            let entry = entries
                .get_mut(&store_id)
                .ok_or("owned fixture entry missing")?;
            entry.credentials.expires_at_epoch_s = Some(0);
        }
        assert!(matches!(
            clone.resolve(&query),
            Err(CredentialError::Expired)
        ));
        assert_eq!(provider.0.load(Ordering::SeqCst), 0);
        context.close();
        assert!(clone.is_closed());
        assert!(
            context
                .inner
                .owned_memory
                .entries
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .is_empty()
        );
        assert!(matches!(
            clone.resolve(&query),
            Err(CredentialError::Cancelled)
        ));
        assert!(matches!(
            clone.set_s3_credentials(store_id, query.location.clone(), credentials()?),
            Err(CredentialError::Cancelled)
        ));
        assert!(matches!(
            clone.set_provider(provider.clone()),
            Err(CredentialError::Cancelled)
        ));
        assert_eq!(provider.0.load(Ordering::SeqCst), 0);
        sibling_owner.resolve(&query)?;
        assert_eq!(provider.0.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn static_scope_precedes_owner_memory_without_polluting_it() -> TestResult {
        let fallback = Arc::new(CountingProvider(AtomicUsize::new(0)));
        let owner = CredentialContext::new(fallback.clone());
        let store_id = StoreId([11; 16]);
        let binding = request(Some(store_id));
        let memory = S3Credentials::from_secret_bytes(
            b"memory-access",
            b"memory-secret",
            Some(b"memory-token"),
            None,
        )?;
        owner.set_s3_credentials(store_id, binding.location.clone(), memory)?;
        let generation = owner
            .inner
            .state
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .generation;
        let scope = owner.with_static_credentials_override(binding.clone(), credentials()?)?;
        let clone = scope.clone();
        assert!(Arc::ptr_eq(&owner.inner, &scope.inner));
        assert!(Arc::ptr_eq(
            scope.static_override.as_ref().ok_or("scope missing")?,
            clone
                .static_override
                .as_ref()
                .ok_or("clone scope missing")?,
        ));
        assert_eq!(
            owner
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .generation,
            generation
        );
        assert!(
            owner.resolve(&binding)?.secret_key_secret() == "memory-secret",
            "owner memory changed"
        );
        assert!(
            scope.resolve(&binding)?.secret_key_secret() == "synthetic-secret",
            "scope priority changed"
        );
        assert!(
            clone.resolve(&binding)?.session_token_secret() == Some("synthetic-session"),
            "scope clone changed"
        );
        assert_eq!(fallback.0.load(Ordering::SeqCst), 0);
        assert_eq!(scope.clear_s3_credentials_all()?, 1);
        assert!(
            scope.resolve(&binding)?.secret_key_secret() == "synthetic-secret",
            "scope priority changed"
        );
        owner.resolve(&binding)?;
        assert_eq!(fallback.0.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn static_scope_mismatch_expiry_and_discovery_never_fall_back() -> TestResult {
        let fallback = Arc::new(CountingProvider(AtomicUsize::new(0)));
        let owner = CredentialContext::new(fallback.clone());
        let store_id = StoreId([12; 16]);
        let binding = request(Some(store_id));
        let scope = owner.with_static_credentials_override(binding.clone(), credentials()?)?;
        for changed in [request(None), request(Some(StoreId([13; 16])))] {
            assert!(matches!(
                scope.resolve(&changed),
                Err(CredentialError::Invalid)
            ));
        }
        for field in 0..4 {
            let mut changed = binding.clone();
            if let StoreLocation::S3 {
                bucket,
                region,
                endpoint,
                prefix,
            } = &mut changed.location
            {
                match field {
                    0 => *bucket = "changed-bucket".into(),
                    1 => *region = "changed-region".into(),
                    2 => *endpoint = Some("http://127.0.0.1:18081".into()),
                    _ => *prefix = None,
                }
            }
            assert!(matches!(
                scope.resolve(&changed),
                Err(CredentialError::Invalid)
            ));
        }
        {
            let scoped = scope.static_override.as_ref().ok_or("scope missing")?;
            let mut secret = scoped
                .credentials
                .lock()
                .map_err(|_| CredentialError::Unavailable)?;
            secret
                .as_mut()
                .ok_or("scope credentials missing")?
                .expires_at_epoch_s = Some(0);
        }
        assert!(matches!(
            scope.resolve(&binding),
            Err(CredentialError::Expired)
        ));
        let discovery = owner.with_static_credentials_override(request(None), credentials()?)?;
        discovery.resolve(&request(None))?;
        discovery.resolve(&request(Some(store_id)))?;
        let mut changed = request(Some(store_id));
        if let StoreLocation::S3 { prefix, .. } = &mut changed.location {
            *prefix = None;
        }
        assert!(matches!(
            discovery.resolve(&changed),
            Err(CredentialError::Invalid)
        ));
        assert_eq!(fallback.0.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn static_scope_weak_tracking_prunes_and_last_clone_releases_secret_owner() -> TestResult {
        let owner = CredentialContext::new(Arc::new(CountingProvider(AtomicUsize::new(0))));
        for _ in 0..64 {
            let scope = owner.with_static_credentials_override(request(None), credentials()?)?;
            let provider = scope.static_override.as_ref().ok_or("scope missing")?;
            let tracked = Arc::downgrade(provider);
            let clone = scope.clone();
            drop(scope);
            assert!(tracked.upgrade().is_some());
            drop(clone);
            assert!(tracked.upgrade().is_none());
        }
        let scope = owner.with_static_credentials_override(request(None), credentials()?)?;
        assert_eq!(
            owner
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .static_overrides
                .len(),
            1
        );
        scope.resolve(&request(None))?;
        Ok(())
    }

    struct DropProbeProvider {
        context: Mutex<Option<Weak<ContextInner>>>,
        outside_state_mutex: Arc<std::sync::atomic::AtomicBool>,
    }
    impl CredentialProvider for DropProbeProvider {
        fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
            credentials()
        }
    }
    impl Drop for DropProbeProvider {
        fn drop(&mut self) {
            if let Some(inner) = self
                .context
                .lock()
                .ok()
                .and_then(|context| context.as_ref().and_then(Weak::upgrade))
            {
                let closed_without_state_lock = inner
                    .state
                    .try_lock()
                    .map(|state| state.closed)
                    .unwrap_or(false);
                self.outside_state_mutex
                    .store(closed_without_state_lock, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn closing_any_scope_clears_all_active_guards_and_drops_provider_outside_mutex() -> TestResult {
        let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let provider = Arc::new(DropProbeProvider {
            context: Mutex::new(None),
            outside_state_mutex: observed.clone(),
        });
        let owner = CredentialContext::new(provider.clone());
        *provider
            .context
            .lock()
            .map_err(|_| CredentialError::Unavailable)? = Some(Arc::downgrade(&owner.inner));
        drop(provider);
        let first = owner.with_static_credentials_override(request(None), credentials()?)?;
        let first_clone = first.clone();
        let second = owner
            .with_static_credentials_override(request(Some(StoreId([14; 16]))), credentials()?)?;
        first.close();
        assert!(owner.is_closed() && first_clone.is_closed() && second.is_closed());
        assert!(observed.load(Ordering::SeqCst));
        for scope in [&first, &first_clone, &second] {
            let scoped = scope.static_override.as_ref().ok_or("scope missing")?;
            assert!(
                scoped
                    .credentials
                    .lock()
                    .map_err(|_| CredentialError::Unavailable)?
                    .is_none()
            );
            assert!(matches!(
                scope.resolve(&request(None)),
                Err(CredentialError::Cancelled)
            ));
            assert!(matches!(
                scope.with_static_credentials_override(request(None), credentials()?),
                Err(CredentialError::Cancelled)
            ));
        }
        assert!(
            owner
                .inner
                .state
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .static_overrides
                .is_empty()
        );
        owner.close();
        Ok(())
    }

    #[test]
    fn static_scope_result_rechecks_shared_generation_after_guarded_resolution() -> TestResult {
        let owner = CredentialContext::new(Arc::new(CountingProvider(AtomicUsize::new(0))));
        let scope = owner.with_static_credentials_override(request(None), credentials()?)?;
        let scoped = scope
            .static_override
            .as_ref()
            .ok_or("scope missing")?
            .clone();
        let resolver = scope.clone();
        let baseline_count = Arc::strong_count(&scoped);
        let held = scoped
            .credentials
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let (send_result, result) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let resolved = resolver.resolve(&request(None));
            let _ = send_result.try_send(resolved);
        });
        // The snapshot's extra Arc exists only after owner generation admission.
        let deadline = std::time::Instant::now() + WAIT;
        while Arc::strong_count(&scoped) <= baseline_count && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        let admitted = Arc::strong_count(&scoped) > baseline_count;
        let state_was_free = owner.inner.state.try_lock().is_ok();
        let changed = if admitted && state_was_free {
            owner.set_provider(Arc::new(CountingProvider(AtomicUsize::new(0))))
        } else {
            Ok(())
        };
        drop(held);
        let resolved = result.recv_timeout(WAIT)?;
        worker.join().map_err(|_| "scope worker stopped")?;
        assert!(admitted && state_was_free);
        changed?;
        assert!(matches!(resolved, Err(CredentialError::Unavailable)));
        scope.resolve(&request(None))?;
        Ok(())
    }

    struct ReentrantProvider {
        context: Mutex<Option<Weak<ContextInner>>>,
        reentry_count: AtomicUsize,
    }
    impl CredentialProvider for ReentrantProvider {
        fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
            let inner = self
                .context
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .as_ref()
                .and_then(Weak::upgrade)
                .ok_or(CredentialError::Unavailable)?;
            // try_lock makes a regression fail immediately instead of hanging.
            let state = inner
                .state
                .try_lock()
                .map_err(|_| CredentialError::Unavailable)?;
            drop(state);
            CredentialContext {
                inner,
                static_override: None,
                reference_override: None,
                #[cfg(feature = "webdav")]
                webdav_override: None,
            }
            .clear_s3_credentials_all()?;
            self.reentry_count.fetch_add(1, Ordering::SeqCst);
            credentials()
        }
    }

    #[test]
    fn provider_reentry_runs_outside_context_mutex_and_invalidates_old_generation() -> TestResult {
        let provider = Arc::new(ReentrantProvider {
            context: Mutex::new(None),
            reentry_count: AtomicUsize::new(0),
        });
        let context = CredentialContext::new(provider.clone());
        *provider
            .context
            .lock()
            .map_err(|_| CredentialError::Unavailable)? = Some(Arc::downgrade(&context.inner));
        assert!(matches!(
            context.resolve(&request(None)),
            Err(CredentialError::Unavailable)
        ));
        assert_eq!(provider.reentry_count.load(Ordering::SeqCst), 1);
        Ok(())
    }

    struct BlockingProvider {
        entered: mpsc::SyncSender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }
    impl CredentialProvider for BlockingProvider {
        fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
            self.entered
                .try_send(())
                .map_err(|_| CredentialError::Unavailable)?;
            self.release
                .lock()
                .map_err(|_| CredentialError::Unavailable)?
                .recv_timeout(WAIT)
                .map_err(|_| CredentialError::Unavailable)?;
            credentials()
        }
    }

    struct Worker {
        release: mpsc::SyncSender<()>,
        task: Option<JoinHandle<CredentialResult<S3Credentials>>>,
    }
    impl Worker {
        fn finish(mut self) -> TestResult<CredentialResult<S3Credentials>> {
            self.release.try_send(())?;
            let task = self.task.take().ok_or("fixture worker missing")?;
            task.join().map_err(|_| "fixture worker stopped".into())
        }
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.release.try_send(());
            if let Some(task) = self.task.take() {
                let _ = task.join();
            }
        }
    }

    #[test]
    fn blocked_provider_result_is_discarded_after_replacement_or_revocation() -> TestResult {
        for close in [false, true] {
            let (entered, announced) = mpsc::sync_channel(1);
            let (release, blocked) = mpsc::sync_channel(1);
            let context = CredentialContext::new(Arc::new(BlockingProvider {
                entered,
                release: Mutex::new(blocked),
            }));
            let clone = context.clone();
            let worker = Worker {
                release,
                task: Some(thread::spawn(move || clone.resolve(&request(None)))),
            };
            announced.recv_timeout(WAIT)?;
            if close {
                context.close();
            } else {
                context.set_provider(Arc::new(CountingProvider(AtomicUsize::new(0))))?;
            }
            let result = worker.finish()?;
            assert!(
                matches!(result, Err(error) if error == if close { CredentialError::Cancelled } else { CredentialError::Unavailable })
            );
            if !close {
                context.resolve(&request(None))?;
            }
        }
        Ok(())
    }

    #[test]
    fn environment_child() -> TestResult {
        let Some(case) = std::env::var_os("CIPHERFS_CREDENTIALS_DRAFT_CHILD_CASE") else {
            return Ok(());
        };
        let result = EnvironmentCredentialProvider.s3_credentials(&request(None));
        match case.to_str() {
            Some("session") => {
                let resolved = result?;
                assert!(resolved.access_key_secret() == "synthetic-env-access");
                assert!(resolved.secret_key_secret() == "synthetic-env-secret");
                assert!(resolved.session_token_secret() == Some("synthetic-env-session"));
            }
            Some("missing") => assert!(matches!(result, Err(CredentialError::Missing))),
            Some("empty_token" | "nonunicode") => {
                assert!(matches!(result, Err(CredentialError::Invalid)))
            }
            _ => return Err("unknown environment fixture case".into()),
        }
        println!("CREDENTIALS_ENV_FIXTURE_COMPLETE");
        Ok(())
    }

    #[test]
    fn environment_resolution_uses_private_child_inputs_without_global_mutation() -> TestResult {
        for case in ["session", "missing", "empty_token"] {
            let mut child = Command::new(std::env::current_exe()?);
            child
                .args([
                    "--exact",
                    "sync::credentials::tests::environment_child",
                    "--nocapture",
                ])
                .env("CIPHERFS_CREDENTIALS_DRAFT_CHILD_CASE", case)
                .env_remove("AWS_ACCESS_KEY_ID")
                .env_remove("AWS_SECRET_ACCESS_KEY")
                .env_remove("AWS_SESSION_TOKEN");
            if case != "missing" {
                child
                    .env("AWS_ACCESS_KEY_ID", "synthetic-env-access")
                    .env("AWS_SECRET_ACCESS_KEY", "synthetic-env-secret")
                    .env(
                        "AWS_SESSION_TOKEN",
                        if case == "empty_token" {
                            ""
                        } else {
                            "synthetic-env-session"
                        },
                    );
            }
            let output = child.output()?;
            assert!(output.status.success());
            assert!(
                std::str::from_utf8(&output.stdout)?.contains("CREDENTIALS_ENV_FIXTURE_COMPLETE")
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let mut child = Command::new(std::env::current_exe()?);
            child
                .args([
                    "--exact",
                    "sync::credentials::tests::environment_child",
                    "--nocapture",
                ])
                .env("CIPHERFS_CREDENTIALS_DRAFT_CHILD_CASE", "nonunicode")
                .env(
                    "AWS_ACCESS_KEY_ID",
                    std::ffi::OsString::from_vec(vec![0xff]),
                )
                .env("AWS_SECRET_ACCESS_KEY", "synthetic-env-secret")
                .env_remove("AWS_SESSION_TOKEN");
            let output = child.output()?;
            assert!(output.status.success());
            assert!(
                std::str::from_utf8(&output.stdout)?.contains("CREDENTIALS_ENV_FIXTURE_COMPLETE")
            );
        }
        Ok(())
    }
}
