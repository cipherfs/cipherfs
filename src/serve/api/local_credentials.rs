//! Bounded secret input only on the authenticated owner transport and session.
use crate::serve::{
    AppError, AppState, auth::uploads::SessionId, credentials::SessionCredentials,
    local_api::AuthenticatedLocal,
};
use agent_first_data::secret::SecretString;
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use cipherfs::core::StoreId;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_REQUEST_SIZE_BYTES: usize = 512 * 1024;
// No Debug/Serialize on commands or secret inputs. This is input only.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum CredentialCommand {
    SetS3 {
        store_id: StoreId,
        access_key_secret: SecretString,
        secret_key_secret: SecretString,
        session_token_secret: Option<SecretString>,
        expires_at_epoch_s: Option<u64>,
    },
    ClearS3 {
        store_id: StoreId,
    },
    ClearAll {},
    #[cfg(feature = "webdav")]
    AddWebdav {
        endpoint_url: String,
        #[serde(rename = "sequence_shard_digits")]
        sequence_shard_chars: Option<u64>,
        hash_shard_chars: Option<u64>,
        username_secret: SecretString,
        password_secret: SecretString,
        expires_at_epoch_s: Option<u64>,
    },
    #[cfg(feature = "webdav")]
    SetWebdav {
        store_id: StoreId,
        username_secret: SecretString,
        password_secret: SecretString,
        expires_at_epoch_s: Option<u64>,
    },
    #[cfg(feature = "webdav")]
    ClearWebdav {
        store_id: StoreId,
    },
    #[cfg(feature = "webdav")]
    ClearWebdavAll {},
}
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum CredentialReply {
    SetS3 {
        updated: bool,
    },
    ClearS3 {
        removed: bool,
    },
    ClearAll {
        removed_count: usize,
    },
    #[cfg(feature = "webdav")]
    AddWebdav {
        id: StoreId,
        init_info: cipherfs::core::vault::InitInfo,
        ignored_shard_options: bool,
    },
    #[cfg(feature = "webdav")]
    SetWebdav {
        updated: bool,
    },
    #[cfg(feature = "webdav")]
    ClearWebdav {
        removed: bool,
    },
    #[cfg(feature = "webdav")]
    ClearWebdavAll {
        removed_count: usize,
    },
}
enum CredentialApiError {
    App(AppError),
    InvalidBody,
}
impl From<AppError> for CredentialApiError {
    fn from(error: AppError) -> Self {
        Self::App(error)
    }
}
impl IntoResponse for CredentialApiError {
    fn into_response(self) -> Response {
        match self {
            Self::App(error) => error.into_response(),
            Self::InvalidBody => (
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                Json(
                    cipherfs::diagnostics::error(
                        "INVALID_CREDENTIAL_COMMAND",
                        "Invalid credential command",
                        false,
                    )
                    .into_value(),
                ),
            )
                .into_response(),
        }
    }
}

// Runs before Json extraction/body collection. TCP JWT alone cannot enter.
async fn admission(request: Request, next: Next) -> Result<Response, AppError> {
    if request.extensions().get::<AuthenticatedLocal>().is_none() {
        return Err(AppError::Forbidden(
            "Use the authenticated local owner transport".into(),
        ));
    }
    let session = request
        .extensions()
        .get::<SessionId>()
        .ok_or_else(|| AppError::Unauthorized("Local session required".into()))?;
    let credentials = request
        .extensions()
        .get::<Arc<SessionCredentials>>()
        .ok_or_else(|| AppError::Unauthorized("Credential session required".into()))?;
    if credentials.session_id != session.0 || credentials.context.is_closed() {
        return Err(AppError::Unauthorized(
            "Credential session expired or revoked".into(),
        ));
    }
    Ok(next.run(request).await)
}

pub(in crate::serve) fn register_routes(router: Router<AppState>) -> Router<AppState> {
    router.route(
        "/local/credentials",
        post(command)
            .layer(DefaultBodyLimit::max(MAX_REQUEST_SIZE_BYTES))
            .layer(middleware::from_fn(admission)),
    )
}
async fn command(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Extension(credentials): Extension<Arc<SessionCredentials>>,
    payload: Result<Json<CredentialCommand>, JsonRejection>,
) -> Result<Json<CredentialReply>, CredentialApiError> {
    let Json(command) = payload.map_err(|_| CredentialApiError::InvalidBody)?;
    let worker = state.clone();
    let reply = crate::serve::credentials::spawn_session_worker(
        move || -> Result<CredentialReply, AppError> {
            if worker.auth_session.blocking_lock().as_deref() != Some(session.0.as_str())
                || credentials.context.is_closed()
            {
                return Err(AppError::Unauthorized(
                    "Credential session expired or revoked".into(),
                ));
            }
            let vault = worker
                .vault
                .blocking_lock()
                .as_ref()
                .ok_or_else(|| AppError::Unauthorized("Vault is locked".into()))?
                .clone();
            match command {
                #[cfg(feature = "webdav")]
                CredentialCommand::AddWebdav {
                    endpoint_url,
                    sequence_shard_chars,
                    hash_shard_chars,
                    username_secret,
                    password_secret,
                    expires_at_epoch_s,
                } => {
                    cipherfs::core::storage::validate_webdav_endpoint(&endpoint_url)?;
                    let value = cipherfs::sync::WebDavCredentials::from_secret_bytes(
                        username_secret.expose_secret().as_bytes(),
                        password_secret.expose_secret().as_bytes(),
                        expires_at_epoch_s,
                    )
                    .map_err(crate::serve::credentials::credential_error)?;
                    let registration = cipherfs::sync::prepare_webdav_store_registration(
                        &vault,
                        credentials.context.clone(),
                        endpoint_url,
                        value,
                    )
                    .map_err(webdav_store_error)?;
                    credentials.track(&registration.transport())?;
                    let descriptor_existed = registration
                        .transport()
                        .read_descriptor()
                        .map_err(webdav_store_error)?
                        .is_some();
                    let creation_layout = if sequence_shard_chars.is_some()
                        || hash_shard_chars.is_some()
                    {
                        Some(
                            cipherfs::core::index::store_layout::StoreLayout::new(
                                sequence_shard_chars.unwrap_or(13),
                                hash_shard_chars.unwrap_or(1),
                            )
                            .ok_or_else(|| {
                                AppError::BadRequest(
                                    "Store shard widths are outside their supported ranges".into(),
                                )
                            })?,
                        )
                    } else {
                        None
                    };
                    let id = registration
                        .commit_with_layout(&vault, creation_layout)
                        .map_err(webdav_engine_error)?;
                    Ok(CredentialReply::AddWebdav {
                        id,
                        init_info: vault.init_info()?,
                        ignored_shard_options: descriptor_existed && creation_layout.is_some(),
                    })
                }
                #[cfg(feature = "webdav")]
                CredentialCommand::SetWebdav {
                    store_id,
                    username_secret,
                    password_secret,
                    expires_at_epoch_s,
                } => {
                    let location = cipherfs::sync::configured_webdav_location(&vault, store_id)?;
                    let value = cipherfs::sync::WebDavCredentials::from_secret_bytes(
                        username_secret.expose_secret().as_bytes(),
                        password_secret.expose_secret().as_bytes(),
                        expires_at_epoch_s,
                    )
                    .map_err(crate::serve::credentials::credential_error)?;
                    credentials
                        .context
                        .set_webdav_credentials(store_id, location, value)
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::SetWebdav { updated: true })
                }
                #[cfg(feature = "webdav")]
                CredentialCommand::ClearWebdav { store_id } => {
                    cipherfs::sync::configured_webdav_location(&vault, store_id)?;
                    let removed = credentials
                        .context
                        .clear_webdav_credentials(store_id)
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::ClearWebdav { removed })
                }
                #[cfg(feature = "webdav")]
                CredentialCommand::ClearWebdavAll {} => {
                    let removed_count = credentials
                        .context
                        .clear_webdav_credentials_all()
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::ClearWebdavAll { removed_count })
                }
                CredentialCommand::SetS3 {
                    store_id,
                    access_key_secret,
                    secret_key_secret,
                    session_token_secret,
                    expires_at_epoch_s,
                } => {
                    let location = cipherfs::sync::configured_s3_location(&vault, store_id)?;
                    cipherfs::sync::validate_store_location(&vault.info().path, &location)
                        .map_err(|_| AppError::BadRequest("Invalid S3 configuration".into()))?;
                    let value = cipherfs::sync::S3Credentials::new(
                        access_key_secret,
                        secret_key_secret,
                        session_token_secret,
                        expires_at_epoch_s,
                    )
                    .map_err(crate::serve::credentials::credential_error)?;
                    credentials
                        .context
                        .set_s3_credentials(store_id, location, value)
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::SetS3 { updated: true })
                }
                CredentialCommand::ClearS3 { store_id } => {
                    cipherfs::sync::configured_s3_location(&vault, store_id)?;
                    let removed = credentials
                        .context
                        .clear_s3_credentials(store_id)
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::ClearS3 { removed })
                }
                CredentialCommand::ClearAll {} => {
                    let removed_count = credentials
                        .context
                        .clear_s3_credentials_all()
                        .map_err(crate::serve::credentials::credential_error)?;
                    Ok(CredentialReply::ClearAll { removed_count })
                }
            }
        },
    )
    .await
    .map_err(|_| AppError::Internal("Credential worker failed".into()))??;
    let background = state.sync_state.lock().await.background.clone();
    if let Some(background) = background {
        background.notify_change();
    }
    Ok(Json(reply))
}

#[cfg(feature = "webdav")]
fn webdav_store_error(error: cipherfs::sync::ObjectStoreError) -> AppError {
    match error {
        cipherfs::sync::ObjectStoreError::Credential(error) => {
            crate::serve::credentials::credential_error(error)
        }
        cipherfs::sync::ObjectStoreError::InvalidConfiguration(_) => {
            AppError::BadRequest("Invalid WebDAV public collection URL".into())
        }
        cipherfs::sync::ObjectStoreError::HttpStatus {
            status_code: 401 | 403,
        } => AppError::Forbidden("WebDAV authentication failed".into()),
        _ => AppError::Internal("WebDAV object transfer failed".into()),
    }
}

#[cfg(feature = "webdav")]
fn webdav_engine_error(error: cipherfs::sync::SyncEngineError) -> AppError {
    match error {
        cipherfs::sync::SyncEngineError::Transport(error) => webdav_store_error(error),
        cipherfs::sync::SyncEngineError::ForeignStore => {
            AppError::Conflict("The store belongs to another vault".into())
        }
        cipherfs::sync::SyncEngineError::Core(error) => error.into(),
    }
}
