use cipherfs::core::{
    StoreId, Vault,
    storage::{StoreConfig, StoreLocation, validate_webdav_endpoint},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
#[test]
fn public_webdav_metadata_roundtrips_encrypted_settings_and_init_info() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "synthetic-password")?;
    let normalized = validate_webdav_endpoint("https://dav.example.invalid/collection")?;
    assert_eq!(normalized, "https://dav.example.invalid/collection/");
    let config = StoreConfig {
        creation_layout: None,
        name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
        credential_ref: None,
        id: StoreId([23; 16]),
        location: StoreLocation::WebDav {
            endpoint_url: normalized.clone(),
        },
    };
    vault.add_store(config.clone())?;
    assert_eq!(vault.stores()?, vec![config.clone()]);
    let public = serde_json::to_value(vault.init_info()?)?;
    assert_eq!(
        public["stores"][0]["location"],
        serde_json::json!({"kind":"webdav","endpoint_url":normalized})
    );
    vault.close()?;
    let reopened = Vault::open(path, "synthetic-password")?;
    assert_eq!(reopened.stores()?, vec![config]);
    reopened.close()?;
    Ok(())
}
#[test]
fn invalid_public_urls_fail_before_store_mutation() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "synthetic-password")?;
    for endpoint_url in [
        "https://user:private@dav.example.invalid/",
        "https://dav.example.invalid/?token=private",
        "https://dav.example.invalid/#private",
        "http://dav.example.invalid/",
        "file:///private",
        "https://dav.example.invalid/encoded%2fpath",
    ] {
        assert!(validate_webdav_endpoint(endpoint_url).is_err());
        assert!(
            vault
                .add_store(StoreConfig {
                    creation_layout: None,
                    name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                    credential_ref: None,
                    id: StoreId([24; 16]),
                    location: StoreLocation::WebDav {
                        endpoint_url: endpoint_url.into()
                    }
                })
                .is_err()
        );
        assert!(vault.stores()?.is_empty());
    }
    assert_eq!(
        validate_webdav_endpoint("http://127.0.0.1:18080/dav")?,
        "http://127.0.0.1:18080/dav/"
    );
    assert!(validate_webdav_endpoint("http://[::1]:18080/dav").is_ok());
    vault.close()?;
    Ok(())
}
