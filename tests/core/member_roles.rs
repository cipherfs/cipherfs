use cipherfs::core::LogicalArtifactLimits;
use cipherfs::core::index::{AccessRole, Role};
use cipherfs::core::vault::{EnrollmentRequest, PendingDevice, Vault};

#[test]
fn member_owner_and_access_roles_are_bound_independently_of_content_roles() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    let initial = a.members().unwrap().into_iter().next().unwrap();
    assert_eq!(initial.access_role, AccessRole::Admin);
    assert_eq!(initial.owner_label, "default");
    for (number, (content_role, access_role)) in [Role::Full, Role::Partial]
        .into_iter()
        .flat_map(|content| {
            [
                AccessRole::ReadWrite,
                AccessRole::ReadOnly,
                AccessRole::Admin,
            ]
            .into_iter()
            .map(move |access| (content, access))
        })
        .enumerate()
    {
        let pending = PendingDevice::new(format!("member-{number}"))
            .unwrap()
            .with_role(content_role)
            .with_owner_label("owner/é")
            .with_access_role(access_role);
        let request = pending.request().unwrap();
        let decoded =
            EnrollmentRequest::decode_protobuf(&request.encode_protobuf().unwrap()).unwrap();
        assert_eq!(decoded.owner_label.as_deref(), Some("owner/é"));
        assert_eq!(decoded.access_role, access_role);
        let mut changed = request.clone();
        changed.owner_label = Some("another owner".into());
        assert!(changed.encode_protobuf().is_err());
        let mut changed = request.clone();
        changed.access_role = if access_role == AccessRole::Admin {
            AccessRole::ReadWrite
        } else {
            AccessRole::Admin
        };
        assert!(changed.encode_protobuf().is_err());
        let bundle = a.enroll_device(&request).unwrap();
        assert_eq!(bundle.member.owner_label, "owner/é");
        assert_eq!(bundle.member.role, content_role);
        assert_eq!(bundle.member.access_role, access_role);
        let b = pending
            .complete(
                root.path().join(format!("b-{number}")),
                "pw",
                &bundle,
                LogicalArtifactLimits::default(),
            )
            .unwrap();
        let admitted = b
            .members()
            .unwrap()
            .into_iter()
            .find(|m| m.device == request.device)
            .unwrap();
        assert_eq!(admitted, bundle.member);
        let write = b.write_file("role-controlled-write", b"format 1");
        assert_eq!(write.is_ok(), access_role != AccessRole::ReadOnly);
        let child = PendingDevice::new(format!("child-{number}")).unwrap();
        let enrollment = b.enroll_device(&child.request().unwrap());
        if access_role == AccessRole::Admin {
            let inherited = enrollment.unwrap();
            assert_eq!(inherited.member.owner_label, "owner/é");
            assert_eq!(inherited.member.access_role, AccessRole::Admin);
            let other = PendingDevice::new(format!("other-{number}"))
                .unwrap()
                .with_owner_label("other");
            let other = b.enroll_device(&other.request().unwrap()).unwrap();
            assert_eq!(other.member.access_role, AccessRole::ReadWrite);
        } else {
            assert!(enrollment.is_err());
            assert!(b.revoke_device(a.device_id().unwrap()).is_err());
            assert!(b.set_vault_policy(Default::default()).is_err());
            assert!(b.set_retention_policy(Default::default()).is_err());
        }
        if access_role == AccessRole::ReadOnly {
            let new_storage_role = match content_role {
                Role::Full => Role::Partial,
                Role::Partial => Role::Full,
            };
            b.set_role(new_storage_role).unwrap();
            assert_eq!(
                b.members()
                    .unwrap()
                    .into_iter()
                    .find(|m| m.device == request.device)
                    .unwrap()
                    .access_role,
                AccessRole::ReadOnly
            );
        }
    }
}

#[test]
fn invalid_owner_labels_fail_before_enrollment_or_publication() {
    for label in [String::new(), "x".repeat(257), "é".repeat(129)] {
        let pending = PendingDevice::new("invalid label")
            .unwrap()
            .with_owner_label(label);
        assert!(pending.request().is_err());
    }
}

#[test]
fn a_device_revocation_leaves_other_devices_with_the_same_label_active() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    let enroll = |name| {
        let pending = PendingDevice::new(name).unwrap().with_owner_label("same");
        vault
            .enroll_device(&pending.request().unwrap())
            .unwrap()
            .member
            .device
    };
    let first = enroll("first");
    let second = enroll("second");
    vault.revoke_device(first).unwrap();
    assert!(!vault.is_member(&first).unwrap());
    assert!(vault.is_member(&second).unwrap());
    vault.revoke_device(second).unwrap();
    assert!(!vault.is_member(&second).unwrap());
}

#[test]
fn changing_access_role_requires_a_fresh_admission() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    let pending = PendingDevice::new("device").unwrap();
    let admin = vault
        .enroll_device(&pending.request().unwrap())
        .unwrap()
        .member;
    assert_eq!(admin.access_role, AccessRole::Admin);

    let request = pending
        .with_access_role(AccessRole::ReadOnly)
        .request()
        .unwrap();
    assert!(vault.enroll_device(&request).is_err());
    vault.revoke_device(admin.device).unwrap();
    assert!(vault.enroll_device(&request).is_err());

    let replacement = PendingDevice::new("device")
        .unwrap()
        .with_access_role(AccessRole::ReadOnly);
    let replacement = vault
        .enroll_device(&replacement.request().unwrap())
        .unwrap()
        .member;
    assert_ne!(replacement.device, admin.device);
    assert_eq!(replacement.access_role, AccessRole::ReadOnly);
}
