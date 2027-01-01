//! Public S3 entry-point regressions. HTTP adapter tests live in s3_client's loopback fixture.
#![allow(clippy::unwrap_used)]
#![cfg(feature = "s3")]

use cipherfs::sync::{ObjectStoreLimits, S3Config, S3ObjectStore};

#[test]
fn production_s3_transport_is_available_and_rejects_invalid_configuration() {
    let config = S3Config {
        bucket: "test-bucket".to_owned(),
        access_key: "fixture-key".to_owned(),
        secret_key: "fixture-secret".to_owned(),
        endpoint: Some("http://127.0.0.1:9000".to_owned()),
        use_tls: false,
        prefix: Some("vault".to_owned()),
        ..Default::default()
    };
    assert!(S3ObjectStore::new(&config, ObjectStoreLimits::default()).is_ok());
    let outside = S3Config {
        prefix: Some("vault/../other".to_owned()),
        ..config.clone()
    };
    assert!(S3ObjectStore::new(&outside, ObjectStoreLimits::default()).is_err());
    let inconsistent_tls = S3Config {
        use_tls: true,
        ..config
    };
    assert!(S3ObjectStore::new(&inconsistent_tls, ObjectStoreLimits::default()).is_err());
}
