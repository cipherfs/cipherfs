//! Private transport failure, authentication and lifetime regressions.

use super::*;
use http_body_util::BodyExt;
use std::time::{Duration, Instant};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

async fn state(root: &Path) -> TestResult<AppState> {
    let path = root.join("vault");
    let vault = Vault::create(&path, "synthetic-transport-test-password")?;
    vault.write_file("file", &vec![19; 1024 * 1024])?;
    let state = AppState::new(path);
    *state.vault.lock().await = Some(vault);
    *state.auth_session.lock().await = Some("synthetic-session".into());
    Ok(state)
}

async fn start_state(state: &AppState) -> TestResult {
    let slot = state.vault.lock().await;
    let server = start(state, slot.as_ref().ok_or("Missing vault")?)?;
    *state.local_api.upgrade()?.lock().await = Some(server);
    Ok(())
}

#[tokio::test]
async fn repeated_start_does_not_replace_a_published_owner_credential() -> TestResult {
    let root = tempfile::tempdir()?;
    let state = state(root.path()).await?;
    start_state(&state).await?;
    let path = state.vault_path.join(".cipherfs-owner/local-api.token");
    let before = cipherfs::core::owner::read_private_file(&path, 64)?;
    {
        let slot = state.vault.lock().await;
        assert!(start(&state, slot.as_ref().ok_or("Missing vault")?).is_err());
    }
    let after = cipherfs::core::owner::read_private_file(&path, 64)?;
    assert!(before.as_slice() == after.as_slice());
    let client = LocalClient::discover(&state.vault_path)?.ok_or("Missing client")?;
    assert_eq!(
        client.json("GET", "/vault/status", None).await?["unlocked"],
        true
    );
    let _ = crate::serve::auth::logout(axum::extract::State(state)).await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn listener_start_failure_removes_its_provisional_token() -> TestResult {
    let root = tempfile::tempdir()?;
    let state = state(root.path()).await?;
    let token = state.vault_path.join(".cipherfs-owner/local-api.token");
    let socket = state.vault_path.join(".cipherfs-owner/local-api.sock");
    fs::create_dir(&socket)?;
    let slot = state.vault.lock().await;
    let vault = slot.as_ref().ok_or("Missing vault")?;
    assert!(start(&state, vault).is_err());
    assert!(!token.exists());
    assert!(vault.owner_info()?.endpoint.is_none());
    assert!(matches!(
        Vault::open(&state.vault_path, "synthetic-transport-test-password"),
        Err(cipherfs::core::Error::Owned(_))
    ));
    drop(slot);
    fs::remove_dir(socket)?;
    let _ = crate::serve::auth::logout(axum::extract::State(state)).await?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn local_token_wraps_login_routes_and_live_connections_drain_on_close() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = tempfile::tempdir()?;
    let state = state(root.path()).await?;
    start_state(&state).await?;
    let socket = state.vault_path.join(".cipherfs-owner/local-api.sock");
    let mut untrusted = tokio::net::UnixStream::connect(&socket).await?;
    untrusted.write_all(b"POST /api/v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}").await?;
    let mut response = String::new();
    untrusted.read_to_string(&mut response).await?;
    assert!(response.starts_with("HTTP/1.1 401"));
    assert_eq!(
        state.auth_session.lock().await.as_deref(),
        Some("synthetic-session")
    );
    let mut admitted = tokio::net::UnixStream::connect(&socket).await?;
    let client = LocalClient::discover(&state.vault_path)?.ok_or("Missing client")?;
    let mut download = client
        .request("GET", "/files/file?path=file", LocalBody::empty(), None)
        .await?;
    assert!(download.body_mut().frame().await.is_some());
    let path = state.vault_path.clone();
    let _ = crate::serve::auth::logout(axum::extract::State(state)).await?;
    let mut byte = [0];
    let end = tokio::time::timeout(Duration::from_secs(5), admitted.read(&mut byte)).await?;
    assert!(matches!(end, Ok(0) | Err(_)));
    let mut body = download.into_body();
    let mut ended = false;
    while let Some(frame) = body.frame().await {
        if frame.is_err() {
            ended = true;
            break;
        }
    }
    assert!(ended);
    assert!(!socket.exists());
    assert!(!path.join(".cipherfs-owner/local-api.token").exists());
    drop(body);
    Vault::open(&path, "synthetic-transport-test-password")?.close()?;
    Ok(())
}

#[tokio::test]
async fn dropping_last_external_state_stops_the_listener_without_an_arc_cycle() -> TestResult {
    let root = tempfile::tempdir()?;
    let state = state(root.path()).await?;
    start_state(&state).await?;
    let path = state.vault_path.clone();
    drop(state);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Vault::open(&path, "synthetic-transport-test-password") {
            Ok(vault) => {
                vault.close()?;
                break;
            }
            Err(cipherfs::core::Error::Owned(_)) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await
            }
            Err(error) => return Err(error.into()),
        }
    }
    assert!(!path.join(".cipherfs-owner/local-api.token").exists());
    #[cfg(unix)]
    assert!(!path.join(".cipherfs-owner/local-api.sock").exists());
    Ok(())
}

#[tokio::test]
async fn ipc_slow_downloads_do_not_block_logout_or_password_change_acknowledgements() -> TestResult
{
    for change_password in [false, true] {
        let root = tempfile::tempdir()?;
        let state = state(root.path()).await?;
        start_state(&state).await?;
        let path = state.vault_path.clone();
        let client = LocalClient::discover(&path)?.ok_or("Missing client")?;
        let mut response = client
            .request("GET", "/files/file?path=file", LocalBody::empty(), None)
            .await?;
        assert!(response.body_mut().frame().await.is_some());
        // Keep the remainder unconsumed so the producer must use cancellation, not client progress.
        let (route, request) = if change_password {
            (
                "/auth/change-password",
                serde_json::json!({"old_password_secret":"synthetic-transport-test-password","new_password_secret":"synthetic-new-transport-password"}),
            )
        } else {
            ("/vault/lock", serde_json::json!({}))
        };
        let reply = tokio::time::timeout(
            Duration::from_secs(30),
            client.json("POST", route, Some(request)),
        )
        .await??;
        assert_eq!(
            reply["status"],
            if change_password {
                "password_changed"
            } else {
                "logged_out"
            }
        );
        let password = if change_password {
            "synthetic-new-transport-password"
        } else {
            "synthetic-transport-test-password"
        };
        if change_password {
            assert!(matches!(
                Vault::open(&path, "synthetic-transport-test-password"),
                Err(cipherfs::core::Error::InvalidPassword)
            ));
        }
        let reopened = Vault::open(&path, password)?;
        assert_eq!(reopened.read_to_writer("file", io::sink())?, 1024 * 1024);
        reopened.close()?;
        assert!(!path.join("owner.json").exists());
        assert!(!path.join(".cipherfs-owner/local-api.token").exists());
        drop(response);
    }
    Ok(())
}

#[tokio::test]
async fn owner_store_inventory_returns_an_explicit_empty_map() -> TestResult {
    let root = tempfile::tempdir()?;
    let state = state(root.path()).await?;
    #[cfg(feature = "sync")]
    state
        .local_api
        .credentials
        .install_fresh("synthetic-session".into())?;
    start_state(&state).await?;
    let client = LocalClient::discover(&state.vault_path)?.ok_or("Missing client")?;
    let result = client.json("GET", "/vault/store-objects", None).await?;
    assert_eq!(result["store_objects"], serde_json::json!({}));
    let _ = crate::serve::auth::logout(axum::extract::State(state)).await?;
    Ok(())
}
