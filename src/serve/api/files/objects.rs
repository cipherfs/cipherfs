//! Binary object keys use canonical standard base64 in a percent-encoded segment.

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

fn key(value: &str) -> Result<Vec<u8>, AppError> {
    let max_bytes = cipherfs::core::index::MAX_OBJECT_KEY_BYTES;
    if value.is_empty() || value.len() > max_bytes.div_ceil(3) * 4 {
        return Err(AppError::BadRequest(
            "Expected a base64 key containing 1–1024 bytes".into(),
        ));
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| AppError::BadRequest("Invalid base64 object key".into()))?;
    if bytes.is_empty() || bytes.len() > max_bytes || STANDARD.encode(&bytes) != value {
        return Err(AppError::BadRequest(
            "Expected canonical standard base64 for 1–1024 key bytes".into(),
        ));
    }
    Ok(bytes)
}

fn receipt(value: cipherfs::core::WriteReceipt) -> serde_json::Value {
    json!({"file_id_hex": value.file.to_hex(), "version_id": value.version.to_string(), "local_only": value.local_only})
}

fn metadata(value: cipherfs::core::ObjectInfo) -> serde_json::Value {
    json!({"key_base64": STANDARD.encode(&value.key), "file_id_hex": value.file.to_hex(),
        "version_id": value.version.to_string(), "size_bytes": value.size_bytes,
        "content_type": value.content_type, "mtime_epoch_ns": value.mtime_ns.to_string(),
        "head_version_ids": value.heads.into_iter().map(|id| id.to_string()).collect::<Vec<_>>()})
}

pub async fn put_object(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(encoded): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<serde_json::Value>, AppError> {
    let key = key(&encoded)?;
    let active = ActiveUpload::admit(&state, session).await?;
    let (_, written) = upload_version_admitted(
        state,
        UploadTarget::Object(key),
        headers,
        body,
        &active,
        false,
    )
    .await?;
    Ok(Json(receipt(written)))
}

pub async fn get_object(
    State(state): State<AppState>,
    Extension(session): Extension<SessionId>,
    Path(encoded): Path<String>,
    headers: HeaderMap,
) -> Result<Response, FileApiError> {
    let key = key(&encoded)?;
    download_target(
        state,
        DownloadTarget::Object(key),
        headers,
        None,
        None,
        session,
    )
    .await
}

pub async fn head_object(
    State(state): State<AppState>,
    Path(encoded): Path<String>,
) -> Result<Response, AppError> {
    let key = key(&encoded)?;
    let info = blocking(state, move |vault| {
        vault.head_object(&key).map_err(core_error)
    })
    .await?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, info.size_bytes)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::ETAG, format!("\"{}\"", info.version))
        .body(Body::empty())
        .map_err(|_| AppError::Internal("Invalid object metadata".into()))
}

pub async fn list_objects(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, AppError> {
    let objects = blocking(state, |vault| vault.list_objects().map_err(core_error)).await?;
    Ok(Json(serde_json::Value::Array(
        objects.into_iter().map(metadata).collect(),
    )))
}

pub async fn delete_object(
    State(state): State<AppState>,
    Path(encoded): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let key = key(&encoded)?;
    let written = blocking(state, move |vault| {
        vault.delete_object(&key).map_err(core_error)
    })
    .await?;
    Ok(Json(receipt(written)))
}
