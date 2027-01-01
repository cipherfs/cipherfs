//! The WebDAV layout is the directory store's: names are relative paths.
use super::*;
use cipherfs::core::index::DeviceId;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn every_typed_name_is_its_own_relative_path() -> TestResult {
    let hash = [0xff; 32];
    let device = DeviceId([0xff; 32]);
    let names = [
        ObjectName::Store(StoreId([0xff; 16])),
        ObjectName::Segment {
            device,
            seq: u64::MAX,
            hash,
            len: u64::MAX,
        },
        ObjectName::Pack {
            owner: cipherfs::core::index::DeviceId([7; 32]),
            slot: 1,
            hash,
            len: u64::MAX,
        },
        ObjectName::Recovery {
            hash,
            len: u64::MAX,
        },
    ];
    for name in names {
        let logical = name.to_string();
        assert_eq!(WebDavObjectStore::key(&logical)?, logical);
        assert!(logical.len() <= cipherfs::core::index::DIRECTORY_STORE_PATH_BUDGET_CHARS);
        let base = reqwest::Url::parse("https://example.invalid/dav/store/")?;
        let url = base.join(&logical)?;
        // No component needs percent-encoding, so the URL path is the name.
        assert_eq!(url.path(), format!("/dav/store/{logical}"));
    }
    Ok(())
}

#[test]
fn paths_outside_the_object_alphabet_are_rejected() {
    for invalid in [
        "",
        "P/00/b3-x-1",
        "p//x",
        "p/../x",
        "p/./x",
        "/p/x",
        "p/x/",
        ".hidden",
        "p/x y",
        "p/x%2fy",
        "p/é",
    ] {
        assert!(WebDavObjectStore::key(invalid).is_err(), "{invalid}");
    }
    assert!(WebDavObjectStore::key(&"x".repeat(257)).is_err());
    assert!(WebDavObjectStore::key("future/opaque-name").is_ok());
}
