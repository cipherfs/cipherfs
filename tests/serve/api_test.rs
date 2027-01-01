//! # Web API Integration Tests
//!
//! Comprehensive tests for the CipherFS Web API

// Test code uses expect/unwrap intentionally - these are test assertions
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use axum::body::to_bytes;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use cipherfs::serve::api::sync::InternalSyncState;
use cipherfs::serve::{AppState, create_router};
use serde_json::Value;
use tower::ServiceExt;

/// Test application state setup
mod test_setup {
    use super::*;

    pub async fn create_test_app() -> (axum::Router, tempfile::TempDir) {
        use std::sync::Arc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let vault_path = temp_dir.path().join("test-vault");

        // Create the vault directory first
        std::fs::create_dir_all(&vault_path).unwrap();

        // Create test vault
        let vault = cipherfs::core::Vault::create(&vault_path, "test-password").unwrap();

        let state = AppState {
            vault_path: vault_path.clone(),
            vault: Arc::new(tokio::sync::Mutex::new(Some(vault))),
            auth_session: Arc::new(tokio::sync::Mutex::new(Some("test-session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            jwt_secret: agent_first_data::secret::SecretString::new("test-secret"),
            sync_state: Arc::new(tokio::sync::Mutex::new(InternalSyncState::new())),
        };

        (create_router(state), temp_dir)
    }
}

/// Helper function to make API requests (non-multipart)
async fn make_request(
    app: &axum::Router,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", test_token())
        .header("Content-Type", "application/octet-stream")
        .body(Body::from(body.unwrap_or_default()))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();

    let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);

    (status, json)
}

/// Helper function to make JSON API requests
async fn make_json_request(
    app: &axum::Router,
    method: Method,
    path: &str,
    json_body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("Authorization", test_token())
        .header("Content-Type", "application/json")
        .body(Body::from(json_body.unwrap_or(Value::Null).to_string()))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();

    let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);

    (status, json)
}

#[cfg(test)]
mod file_operations_tests {
    use super::*;

    #[tokio::test]
    async fn test_upload_and_download_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Upload a file
        let test_data = b"Hello, World!";
        let (status, _) = make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=test.txt",
            Some(test_data.to_vec()),
        )
        .await;

        assert_eq!(status, StatusCode::OK);

        // Download the file
        let (status, _) =
            make_request(&app, Method::GET, "/api/v1/files/file?path=test.txt", None).await;

        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_list_files() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Create some test files
        make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=file1.txt",
            Some(b"content1".to_vec()),
        )
        .await;

        make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=file2.txt",
            Some(b"content2".to_vec()),
        )
        .await;

        // List files - use root path
        let (status, json) = make_request(&app, Method::GET, "/api/v1/files", None).await;

        assert_eq!(status, StatusCode::OK);
        let entries = json["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .any(|entry| entry["name"] == "file1.txt" && entry["size_bytes"] == 8)
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry["name"] == "file2.txt" && entry["size_bytes"] == 8)
        );
    }

    #[tokio::test]
    async fn test_delete_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Create a file
        make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=to_delete.txt",
            Some(b"delete me".to_vec()),
        )
        .await;

        // Delete the file
        let (status, json) = make_json_request(
            &app,
            Method::DELETE,
            "/api/v1/files/file",
            Some(serde_json::json!({"path": "to_delete.txt"})),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["status"], "deleted");

        // Verify file is deleted
        let (status, _) = make_request(
            &app,
            Method::GET,
            "/api/v1/files/file?path=to_delete.txt",
            None,
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_copy_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Create source file
        make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=source.txt",
            Some(b"copy test".to_vec()),
        )
        .await;

        // Copy the file
        let copy_request = serde_json::json!({
            "from_path": "source.txt",
            "to_path": "copied.txt"
        });

        let request = Request::builder()
            .header("Authorization", test_token())
            .method(Method::POST)
            .uri("/api/v1/files/copy")
            .header("Content-Type", "application/json")
            .body(Body::from(copy_request.to_string()))
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // Verify both files exist
        assert_eq!(
            make_request(
                &app,
                Method::GET,
                "/api/v1/files/file?path=source.txt",
                None
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            make_request(
                &app,
                Method::GET,
                "/api/v1/files/file?path=copied.txt",
                None
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn test_move_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Create source file
        make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=move_source.txt",
            Some(b"move test".to_vec()),
        )
        .await;

        // Move the file using JSON request
        let move_request = serde_json::json!({
            "from_path": "move_source.txt",
            "to_path": "moved.txt"
        });

        let request = Request::builder()
            .header("Authorization", test_token())
            .method(Method::POST)
            .uri("/api/v1/files/move")
            .header("Content-Type", "application/json")
            .body(Body::from(move_request.to_string()))
            .unwrap();

        let response = app.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body_bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let json: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(json["status"], "moved");
        assert_eq!(
            make_request(
                &app,
                Method::GET,
                "/api/v1/files/file?path=move_source.txt",
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            make_request(&app, Method::GET, "/api/v1/files/file?path=moved.txt", None)
                .await
                .0,
            StatusCode::OK
        );
    }
}

#[cfg(test)]
mod vault_operations_tests {
    use super::*;

    #[tokio::test]
    async fn test_vault_status() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        let (status, json) = make_request(&app, Method::GET, "/api/v1/vault/status", None).await;

        assert_eq!(status, StatusCode::OK);
        assert!(json["unlocked"].as_bool().unwrap_or(false));
    }

    #[tokio::test]
    async fn test_vault_info() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        let (status, json) = make_request(&app, Method::GET, "/api/v1/vault/info", None).await;

        assert_eq!(status, StatusCode::OK);
        assert!(json["version"].is_string() || json["version"].is_number());
    }
}

#[cfg(test)]
mod error_handling_tests {
    use super::*;

    #[tokio::test]
    async fn test_get_nonexistent_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        let (status, _) = make_request(
            &app,
            Method::GET,
            "/api/v1/files/file?path=nonexistent.txt",
            None,
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_delete_nonexistent_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        let (status, _) = make_json_request(
            &app,
            Method::DELETE,
            "/api/v1/files/file",
            Some(serde_json::json!({"path": "nonexistent.txt"})),
        )
        .await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_empty_upload() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        let (status, _) = make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=empty.txt",
            Some(vec![]),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
    }
}

#[cfg(test)]
mod large_file_tests {
    use super::*;

    #[tokio::test]
    async fn test_upload_large_file() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // A stream larger than Axum's default JSON body limit.
        let large_data = vec![0u8; 5 * 1024 * 1024];

        let (status, _) = make_request(
            &app,
            Method::PUT,
            "/api/v1/files/file?path=large.bin",
            Some(large_data),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            make_request(&app, Method::GET, "/api/v1/files/file?path=large.bin", None)
                .await
                .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn test_multiple_file_uploads() {
        let (app, _temp_dir) = test_setup::create_test_app().await;

        // Upload 100 small files
        for i in 0..100 {
            let data = format!("File content {}", i);
            let (status, _) = make_request(
                &app,
                Method::PUT,
                &format!("/api/v1/files/file?path=file_{}.txt", i),
                Some(data.into_bytes()),
            )
            .await;

            assert_eq!(status, StatusCode::OK);
        }

        // Verify all files are accessible
        for i in 0..100 {
            let (status, _) = make_request(
                &app,
                Method::GET,
                &format!("/api/v1/files/file?path=file_{}.txt", i),
                None,
            )
            .await;

            assert_eq!(status, StatusCode::OK);
        }
    }
}

fn test_token() -> String {
    let token = cipherfs::serve::auth::jwt::encode(
        &cipherfs::serve::auth::jwt::JWTClaims {
            sub: "test-session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        "test-secret",
    )
    .unwrap();
    format!("Bearer {token}")
}
