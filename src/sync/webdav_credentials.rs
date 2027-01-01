//! Guarded WebDAV Basic credentials, separate from S3 identities and signing.
use crate::sync::credentials::{
    CredentialError, CredentialProvider, CredentialRequest, CredentialResult,
    MAX_CREDENTIAL_COMPONENT_SIZE_BYTES, S3Credentials,
};
use crate::sync::webdav::WebDavLocation;
use cipherfs::core::StoreId;
use cipherfs::core::crypto::memory::LockedSecretText;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct WebDavCredentials {
    username_secret: LockedSecretText,
    password_secret: LockedSecretText,
    expires_at_epoch_s: Option<u64>,
}
impl WebDavCredentials {
    pub fn from_secret_bytes(
        username_secret: &[u8],
        password_secret: &[u8],
        expires_at_epoch_s: Option<u64>,
    ) -> CredentialResult<Self> {
        fn guarded(bytes_secret: &[u8]) -> CredentialResult<LockedSecretText> {
            if bytes_secret.is_empty() || bytes_secret.len() > MAX_CREDENTIAL_COMPONENT_SIZE_BYTES {
                return Err(CredentialError::Invalid);
            }
            let text_secret =
                std::str::from_utf8(bytes_secret).map_err(|_| CredentialError::Invalid)?;
            if text_secret.chars().any(char::is_control) {
                return Err(CredentialError::Invalid);
            }
            LockedSecretText::new(text_secret).map_err(|_| CredentialError::Unavailable)
        }
        let credentials = Self {
            username_secret: guarded(username_secret)?,
            password_secret: guarded(password_secret)?,
            expires_at_epoch_s,
        };
        credentials.validate()?;
        Ok(credentials)
    }
    pub fn username_secret(&self) -> &str {
        &self.username_secret
    }
    pub fn password_secret(&self) -> &str {
        &self.password_secret
    }
    pub fn expires_at_epoch_s(&self) -> Option<u64> {
        self.expires_at_epoch_s
    }
    pub(in crate::sync) fn validate(&self) -> CredentialResult<()> {
        if self.username_secret.is_empty()
            || self.password_secret.is_empty()
            || self.username_secret.contains(':')
        {
            return Err(CredentialError::Invalid);
        }
        let now_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CredentialError::Unavailable)?
            .as_secs();
        if self
            .expires_at_epoch_s
            .is_some_and(|expiry| expiry <= now_epoch_s)
        {
            return Err(CredentialError::Expired);
        }
        Ok(())
    }
    pub(in crate::sync) fn duplicate(&self) -> CredentialResult<Self> {
        Self::from_secret_bytes(
            self.username_secret.as_bytes(),
            self.password_secret.as_bytes(),
            self.expires_at_epoch_s,
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WebDavCredentialRequest {
    pub store_id: Option<StoreId>,
    pub location: WebDavLocation,
}
impl WebDavCredentialRequest {
    pub fn new(store_id: Option<StoreId>, location: WebDavLocation) -> Self {
        Self { store_id, location }
    }
}

/// Explicit application provider. No AWS or WebDAV environment fallback.
pub struct StaticWebDavCredentialProvider {
    binding: WebDavCredentialRequest,
    credentials: Mutex<Option<WebDavCredentials>>,
}
impl StaticWebDavCredentialProvider {
    pub fn new(
        binding: WebDavCredentialRequest,
        credentials: WebDavCredentials,
    ) -> CredentialResult<Self> {
        credentials.validate()?;
        Ok(Self {
            binding,
            credentials: Mutex::new(Some(credentials)),
        })
    }
    pub(in crate::sync) fn clear_owned_on_close(&self) {
        let previous = {
            let mut slot = self
                .credentials
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.take()
        };
        self.credentials.clear_poison();
        drop(previous);
    }
}
impl CredentialProvider for StaticWebDavCredentialProvider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        Err(CredentialError::Missing)
    }
    fn webdav_credentials(
        &self,
        request: &WebDavCredentialRequest,
    ) -> CredentialResult<WebDavCredentials> {
        if request.location != self.binding.location
            || self
                .binding
                .store_id
                .is_some_and(|id| Some(id) != request.store_id)
        {
            return Err(CredentialError::Invalid);
        }
        let slot = self
            .credentials
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let credentials = slot.as_ref().ok_or(CredentialError::Missing)?;
        credentials.validate()?;
        credentials.duplicate()
    }
}

pub(in crate::sync) struct MemoryEntry {
    location: WebDavLocation,
    credentials: WebDavCredentials,
}
#[derive(Default)]
pub(in crate::sync) struct WebDavMemoryCredentials {
    entries: Mutex<BTreeMap<StoreId, MemoryEntry>>,
}
impl WebDavMemoryCredentials {
    pub(in crate::sync) fn insert(
        &self,
        id: StoreId,
        location: WebDavLocation,
        credentials: WebDavCredentials,
    ) -> CredentialResult<Option<MemoryEntry>> {
        credentials.validate()?;
        Ok(self
            .entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .insert(
                id,
                MemoryEntry {
                    location,
                    credentials,
                },
            ))
    }
    pub(in crate::sync) fn remove(&self, id: StoreId) -> CredentialResult<Option<MemoryEntry>> {
        Ok(self
            .entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?
            .remove(&id))
    }
    pub(in crate::sync) fn clear(&self) -> CredentialResult<BTreeMap<StoreId, MemoryEntry>> {
        Ok(std::mem::take(
            &mut *self
                .entries
                .lock()
                .map_err(|_| CredentialError::Unavailable)?,
        ))
    }
    pub(in crate::sync) fn resolve(
        &self,
        request: &WebDavCredentialRequest,
    ) -> CredentialResult<WebDavCredentials> {
        let id = request.store_id.ok_or(CredentialError::Missing)?;
        let entries = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Unavailable)?;
        let entry = entries.get(&id).ok_or(CredentialError::Missing)?;
        if entry.location != request.location {
            return Err(CredentialError::Invalid);
        }
        entry.credentials.validate()?;
        entry.credentials.duplicate()
    }
    pub(in crate::sync) fn close(&self) {
        let previous = {
            let mut entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *entries)
        };
        self.entries.clear_poison();
        drop(previous);
    }
}
