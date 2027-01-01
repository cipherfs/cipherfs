//! Removed development formats are never accepted as shared authority.
use cipherfs::core::{crypto::DeviceKey, index, wire::HashedBytes};

#[test]
fn upload_inventory_namespace_is_not_a_current_object_name() {
    assert!(
        cipherfs::core::ObjectName::parse_checked(
            "u/b3-0000000000000000000000000000000000000000000000000000-1"
        )
        .is_err()
    );
}

#[test]
fn upload_authorization_variant_fifteen_is_not_a_current_record() -> cipherfs::core::Result<()> {
    let author = DeviceKey::from_seed(&[0x61; 32])?.device_id();
    // Complete former body: inventory_id16 and a typed BLAKE3 commitment.
    let mut body = vec![0x7a, 56, 0x0a, 16];
    body.extend_from_slice(&[0x11; 16]);
    body.extend_from_slice(&[0x12, 36, 0x08, 1, 0x12, 32]);
    body.extend_from_slice(&[0x22; 32]);
    assert!(index::decode_record_body(&HashedBytes::new(body), author).is_err());
    Ok(())
}
