//! The removed development snapshot namespace has no format-one interpretation.
use cipherfs::core::{ObjectName, crypto::DeviceKey};

#[test]
fn snapshot_namespace_is_not_a_current_object_name() -> cipherfs::core::Result<()> {
    let author = DeviceKey::from_seed(&[0x61; 32])?.device_id();
    let name = format!("n/{author}-b3-{}-1", "0".repeat(52));
    assert!(ObjectName::parse_checked(&name).is_err());
    Ok(())
}

#[test]
fn snapshot_serde_variant_is_not_a_current_object_name() {
    let json = format!(
        r#"{{"Snapshot":{{"device":"ed25519-{}","hash":"b3-{}","len":1}}}}"#,
        "0".repeat(52),
        "0".repeat(52),
    );
    assert!(serde_json::from_str::<ObjectName>(&json).is_err());
}
