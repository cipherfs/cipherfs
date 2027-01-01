#![cfg(feature = "webdav")]
use cipherfs::api::{
    Client, ContentType, CredentialError, Publish, StoreLocation, WebDavCredentials,
};
use std::{
    io::Read,
    time::{Duration, Instant},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn credentials() -> Result<WebDavCredentials, CredentialError> {
    WebDavCredentials::from_secret_bytes(
        b"synthetic-webdav-user",
        b"synthetic-webdav-password",
        None,
    )
}
#[test]
fn real_api_basic_override_clear_and_persistent_public_config() -> TestResult {
    for name in [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(std::env::var_os(name).is_none());
    }
    let path = std::env::var_os("CIPHERFS_WEBDAV_FIXTURE_READY_PATH")
        .ok_or("real WebDAV fixture missing")?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    assert!(bytes.len() <= 4096);
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let ready: Ready = serde_json::from_slice(&bytes)?;
    let endpoint_url = format!("{}closure-api/", ready.endpoint_url);
    let root = tempfile::tempdir()?;
    let vault_path = root.path().join("vault");
    let client = Client::create(&vault_path, "synthetic-password")?;
    let id = client.add_webdav_store(&endpoint_url, credentials()?)?;
    assert_eq!(
        client.stores()?[0].location,
        StoreLocation::WebDav {
            endpoint_url: endpoint_url.clone()
        }
    );
    client.write_file(
        "proof",
        b"actual API WebDAV sync payload",
        ContentType::Detect,
        Publish::Rules,
    )?;
    let started = client.enable_sync()?;
    assert_eq!(started.stores, vec!["webdav"]);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = client.sync_status()?;
        assert_eq!(status.stores.len(), 1);
        if status.stores[0].successful_sync_count > 0 {
            break;
        }
        if Instant::now() >= deadline {
            return Err("actual WebDAV exchange did not complete".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    client.disable_sync()?;
    assert!(client.clear_webdav_credentials(&id)?);
    assert!(!client.clear_webdav_credentials(&id)?);
    client.set_webdav_credentials(&id, credentials()?)?;
    assert_eq!(client.clear_webdav_credentials_all()?, 1);
    assert_eq!(client.clear_webdav_credentials_all()?, 0);
    client.set_webdav_credentials(&id, credentials()?)?;
    assert_eq!(
        client.read_file("proof")?,
        b"actual API WebDAV sync payload"
    );
    client.close()?;
    let reopened = Client::open(&vault_path, "synthetic-password")?;
    assert_eq!(
        reopened.stores()?[0].location,
        StoreLocation::WebDav { endpoint_url }
    );
    assert!(!reopened.clear_webdav_credentials(&id)?);
    reopened.close()?;
    Ok(())
}
