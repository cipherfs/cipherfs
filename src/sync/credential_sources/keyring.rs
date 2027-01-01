//! Native OS keyrings. Locked stores fail without showing an unlock prompt.
use super::{SecretSource, SecretSourceError, SourceResult, bounded, validate_name};
use zeroize::Zeroizing;

pub struct KeyringSecretSource {
    service: String,
}
impl KeyringSecretSource {
    pub fn new(service: String) -> SourceResult<Self> {
        validate_name(&service)?;
        Ok(Self { service })
    }
    /// Provision explicitly during source registration, never during auto-unseal.
    pub fn set_secret(&self, name: &str, secret: Zeroizing<Vec<u8>>) -> SourceResult<()> {
        validate_name(name)?;
        let secret = bounded(secret)?;
        native_set(&self.service, name, &secret)
    }
}
impl SecretSource for KeyringSecretSource {
    fn read_secret(&self, name: &str) -> SourceResult<Zeroizing<Vec<u8>>> {
        validate_name(name)?;
        bounded(Zeroizing::new(native_get(&self.service, name)?))
    }
}

#[cfg(target_os = "linux")]
fn native_get(service: &str, name: &str) -> SourceResult<Vec<u8>> {
    use secret_service::{EncryptionType, blocking::SecretService};
    let connection =
        SecretService::connect(EncryptionType::Dh).map_err(|_| SecretSourceError::Unavailable)?;
    let found = connection
        .search_items(std::collections::HashMap::from([
            ("service", service),
            ("username", name),
        ]))
        .map_err(|_| SecretSourceError::Unavailable)?;
    if !found.locked.is_empty() {
        return Err(SecretSourceError::Unavailable);
    }
    match found.unlocked.as_slice() {
        [] => Err(SecretSourceError::Missing),
        [item] => item
            .get_secret()
            .map_err(|_| SecretSourceError::Unavailable),
        _ => Err(SecretSourceError::Invalid),
    }
}
#[cfg(target_os = "linux")]
fn native_set(service: &str, name: &str, secret: &[u8]) -> SourceResult<()> {
    use secret_service::{EncryptionType, blocking::SecretService};
    let connection =
        SecretService::connect(EncryptionType::Dh).map_err(|_| SecretSourceError::Unavailable)?;
    let collection = connection
        .get_default_collection()
        .map_err(|_| SecretSourceError::Unavailable)?;
    if collection
        .is_locked()
        .map_err(|_| SecretSourceError::Unavailable)?
    {
        return Err(SecretSourceError::Unavailable);
    }
    collection
        .create_item(
            "CipherFS credential",
            std::collections::HashMap::from([("service", service), ("username", name)]),
            secret,
            true,
            "application/octet-stream",
        )
        .map_err(|_| SecretSourceError::Unavailable)?;
    Ok(())
}

#[cfg(target_os = "macos")]
static KEYCHAIN_ACCESS: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn keyring_error(error: keyring_core::Error) -> SecretSourceError {
    match error {
        keyring_core::Error::NoEntry => SecretSourceError::Missing,
        _ => SecretSourceError::Unavailable,
    }
}
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn native_entry(service: &str, name: &str) -> SourceResult<keyring_core::Entry> {
    #[cfg(target_os = "macos")]
    use apple_native_keyring_store::keychain::Store;
    #[cfg(target_os = "windows")]
    use windows_native_keyring_store::Store;

    // Use the same per-platform store as keyring's v1 facade.
    static STORE: std::sync::OnceLock<
        keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>>,
    > = std::sync::OnceLock::new();
    let store = STORE
        .get_or_init(|| Store::new().map(|store| store as std::sync::Arc<_>))
        .as_ref()
        .map_err(|_| SecretSourceError::Unavailable)?;
    store.build(service, name, None).map_err(keyring_error)
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn native_get(service: &str, name: &str) -> SourceResult<Vec<u8>> {
    #[cfg(target_os = "macos")]
    let _access = KEYCHAIN_ACCESS
        .lock()
        .map_err(|_| SecretSourceError::Unavailable)?;
    #[cfg(target_os = "macos")]
    let _interaction = {
        use security_framework::os::macos::keychain::SecKeychain;
        if SecKeychain::user_interaction_allowed().map_err(|_| SecretSourceError::Unavailable)? {
            Some(
                SecKeychain::disable_user_interaction()
                    .map_err(|_| SecretSourceError::Unavailable)?,
            )
        } else {
            None
        }
    };
    native_entry(service, name)?
        .get_secret()
        .map_err(keyring_error)
}
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn native_set(service: &str, name: &str, secret: &[u8]) -> SourceResult<()> {
    #[cfg(target_os = "macos")]
    let _access = KEYCHAIN_ACCESS
        .lock()
        .map_err(|_| SecretSourceError::Unavailable)?;
    #[cfg(target_os = "macos")]
    let _interaction = {
        use security_framework::os::macos::keychain::SecKeychain;
        if SecKeychain::user_interaction_allowed().map_err(|_| SecretSourceError::Unavailable)? {
            Some(
                SecKeychain::disable_user_interaction()
                    .map_err(|_| SecretSourceError::Unavailable)?,
            )
        } else {
            None
        }
    };
    native_entry(service, name)?
        .set_secret(secret)
        .map_err(keyring_error)
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn native_get(_service: &str, _name: &str) -> SourceResult<Vec<u8>> {
    Err(SecretSourceError::Unavailable)
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn native_set(_service: &str, _name: &str, _secret: &[u8]) -> SourceResult<()> {
    Err(SecretSourceError::Unavailable)
}
