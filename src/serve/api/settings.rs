//! Readonly vault capabilities. Storage choices are automatic in the core.

use axum::Json;

pub use super::types::VaultCapabilities;

/// Report capabilities of this build rather than unapplied preferences.
pub async fn get_settings() -> Json<VaultCapabilities> {
    let sync_backends = [
        cfg!(feature = "sync").then_some("directory"),
        cfg!(feature = "s3").then_some("s3"),
        cfg!(feature = "webdav").then_some("webdav"),
        cfg!(feature = "iroh-p2p").then_some("p2p"),
    ]
    .into_iter()
    .flatten()
    .map(str::to_owned)
    .collect();
    Json(VaultCapabilities {
        client_encryption: "XChaCha20-Poly1305".into(),
        password_wrapping: "Argon2id".into(),
        automatic_storage_optimization: true,
        version_snapshots_supported: true,
        sync_backends,
    })
}
