//! Content types and open attributes: derived by every write, edited through
//! the attribute API, and synchronized like any other version.
#![allow(clippy::unwrap_used)]

mod common;
use cipherfs::core::attributes::{IMAGE_WIDTH, PREVIEW, get_attribute, image_dimensions};
use cipherfs::core::{Attribute, ContentType, EntryKind, Error, Publish, Vault};
use common::images::{jpeg_with_thumbnail, png_image};
use common::{device, exchange, second_device};

fn attribute(vault: &Vault, path: &str, key: &str) -> Option<Vec<u8>> {
    vault.attribute(path, key).unwrap()
}

#[test]
fn a_detected_type_comes_from_the_signature_and_never_from_the_name() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    let (jpeg, _) = jpeg_with_thumbnail(640, 480, false);
    let cases: [(&str, Vec<u8>, &str); 7] = [
        (
            "looks-like.png",
            b"only words".to_vec(),
            "application/octet-stream",
        ),
        (
            "notes.txt",
            b"%PDF-1.7 not really".to_vec(),
            "application/pdf",
        ),
        ("empty.jpg", Vec::new(), "application/octet-stream"),
        (
            "blob",
            vec![0x80, 0x81, 0xfe, 0xff, 0x00, 0x13],
            "application/octet-stream",
        ),
        ("photo.dat", jpeg, "image/jpeg"),
        ("pixel", png_image(3, 5), "image/png"),
        (
            "unicode",
            "你好".as_bytes().to_vec(),
            "application/octet-stream",
        ),
    ];
    for (path, bytes, expected) in cases {
        vault.write_file(path, &bytes).unwrap();
        assert_eq!(vault.get_file_info(path).unwrap().content_type, expected);
        assert_eq!(vault.get_entry_info(path).unwrap().content_type, expected);
        assert_eq!(vault.head(path).unwrap().content_type, expected);
    }
    // An empty file created through the handle path starts as a binary file and
    // takes its type from the first write.
    vault.create_file("fresh", true, false).unwrap();
    assert_eq!(
        vault.get_file_info("fresh").unwrap().content_type,
        "application/octet-stream"
    );
    vault.write_range("fresh", 0, &png_image(1, 1)).unwrap();
    assert_eq!(
        vault.get_file_info("fresh").unwrap().content_type,
        "image/png"
    );
    vault.truncate_file("fresh", 0).unwrap();
    assert_eq!(
        vault.get_file_info("fresh").unwrap().content_type,
        "application/octet-stream"
    );
}

#[test]
fn a_declared_type_is_stored_as_given() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    let (jpeg, _) = jpeg_with_thumbnail(64, 48, false);
    let given = |content_type: &str| ContentType::Given(content_type.to_owned());
    vault
        .write_file_with(
            "notes.md",
            b"# words",
            given("text/markdown"),
            Publish::Rules,
        )
        .unwrap();
    vault
        .write_file_with("photo", &jpeg, given("application/x-mine"), Publish::Rules)
        .unwrap();
    assert_eq!(
        vault.get_file_info("notes.md").unwrap().content_type,
        "text/markdown"
    );
    let photo = vault.get_file_info("photo").unwrap();
    assert_eq!(photo.content_type, "application/x-mine");
    // Derived attributes still come from the bytes.
    assert_eq!(image_dimensions(&photo.attributes), Some((64, 48)));
    assert!(matches!(
        vault.write_file_with("bad", b"x", given("Text/Plain"), Publish::Rules),
        Err(Error::InvalidConfig(_))
    ));
    assert!(vault.get_file_info("bad").is_err());
    // A later write through a mount detects again.
    vault.write_range("notes.md", 0, b"%PDF-").unwrap();
    assert_eq!(
        vault.get_file_info("notes.md").unwrap().content_type,
        "application/pdf"
    );
}

#[test]
fn images_carry_their_size_and_a_jpeg_its_embedded_preview() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    let (jpeg, thumbnail) = jpeg_with_thumbnail(640, 480, false);
    vault.write_file("photo.jpg", &jpeg).unwrap();
    vault.write_file("pixel.png", &png_image(3, 5)).unwrap();
    let photo = vault.get_file_info("photo.jpg").unwrap();
    assert_eq!(image_dimensions(&photo.attributes), Some((640, 480)));
    let preview =
        cipherfs::core::attributes::analysis::preview_of(&photo.attributes, photo.size).unwrap();
    assert_eq!(preview.content_type, "image/jpeg");
    // The preview is readable with a range read of its own.
    let bytes = vault
        .read_range("photo.jpg", preview.offset, preview.length)
        .unwrap();
    assert_eq!(bytes, thumbnail);
    let pixel = vault.get_file_info("pixel.png").unwrap();
    assert_eq!(image_dimensions(&pixel.attributes), Some((3, 5)));
    assert!(get_attribute(&pixel.attributes, PREVIEW).is_none());
    // Listings carry the same view.
    let entry = vault.get_entry_info("photo.jpg").unwrap();
    assert_eq!(entry.kind, EntryKind::File);
    assert_eq!(entry.attributes, photo.attributes);
    assert_eq!(vault.attributes("photo.jpg").unwrap(), photo.attributes);
}

#[test]
fn a_write_recomputes_derived_keys_and_keeps_the_others() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    let (jpeg, _) = jpeg_with_thumbnail(640, 480, false);
    vault.write_file("picture", &jpeg).unwrap();
    vault
        .set_attribute("picture", "org.example.tag", b"keep me")
        .unwrap();
    vault.write_file("picture", &png_image(7, 9)).unwrap();
    let after = vault.get_file_info("picture").unwrap();
    assert_eq!(after.content_type, "image/png");
    assert_eq!(image_dimensions(&after.attributes), Some((7, 9)));
    assert!(get_attribute(&after.attributes, PREVIEW).is_none());
    assert_eq!(
        get_attribute(&after.attributes, "org.example.tag"),
        Some(&b"keep me"[..])
    );
    vault.write_file("picture", b"now just text").unwrap();
    let after = vault.get_file_info("picture").unwrap();
    assert_eq!(after.content_type, "application/octet-stream");
    assert_eq!(
        after.attributes,
        [Attribute::new("org.example.tag", *b"keep me")]
    );
    // A patch that changes the leading bytes changes the derived values too.
    vault.write_range("picture", 0, &png_image(2, 2)).unwrap();
    let after = vault.get_file_info("picture").unwrap();
    assert_eq!(after.content_type, "image/png");
    assert_eq!(image_dimensions(&after.attributes), Some((2, 2)));
    assert_eq!(
        attribute(&vault, "picture", "org.example.tag").as_deref(),
        Some(&b"keep me"[..])
    );
    // A move and a copy keep the attributes.
    vault.move_file("picture", "moved/picture").unwrap();
    assert_eq!(
        attribute(&vault, "moved/picture", "org.example.tag").as_deref(),
        Some(&b"keep me"[..])
    );
    vault.copy_file("moved/picture", "copy").unwrap();
    assert_eq!(
        vault.get_file_info("copy").unwrap().attributes,
        vault.get_file_info("moved/picture").unwrap().attributes
    );
}

#[test]
fn attributes_are_set_read_listed_and_removed() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    vault.write_file("file", b"content").unwrap();
    let before = vault.local_frontier().unwrap();
    vault
        .set_attribute("file", "org.example.b", &[0, 255, 7])
        .unwrap();
    vault.set_attribute("file", "org.example.a", b"").unwrap();
    vault.set_attribute("file", "com.other.z", b"z").unwrap();
    vault.flush_pending_records().unwrap();
    assert_ne!(vault.local_frontier().unwrap(), before);
    let keys: Vec<_> = vault
        .attributes("file")
        .unwrap()
        .into_iter()
        .map(|attribute| attribute.key)
        .collect();
    assert_eq!(keys, ["com.other.z", "org.example.a", "org.example.b"]);
    assert_eq!(
        attribute(&vault, "file", "org.example.b"),
        Some(vec![0, 255, 7])
    );
    assert_eq!(attribute(&vault, "file", "org.example.a"), Some(Vec::new()));
    assert_eq!(attribute(&vault, "file", "org.example.none"), None);
    // The content, the path and the trash are untouched.
    assert_eq!(vault.read_file("file").unwrap(), b"content");
    assert!(vault.list_trash("").unwrap().is_empty());
    // Setting the same value again publishes nothing.
    let settled = vault.local_frontier().unwrap();
    vault
        .set_attribute("file", "org.example.b", &[0, 255, 7])
        .unwrap();
    assert!(!vault.remove_attribute("file", "org.example.none").unwrap());
    assert_eq!(vault.local_frontier().unwrap(), settled);
    assert!(vault.remove_attribute("file", "org.example.b").unwrap());
    assert_eq!(attribute(&vault, "file", "org.example.b"), None);
    assert_eq!(vault.attributes("file").unwrap().len(), 2);
}

#[test]
fn invalid_keys_reserved_names_and_oversized_lists_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    vault.write_file("file", b"content").unwrap();
    for key in ["", "nodot", &format!("a.{}", "k".repeat(254))] {
        assert!(matches!(
            vault.set_attribute("file", key, b"v"),
            Err(Error::InvalidConfig(_))
        ));
    }
    for key in ["cipherfs.image.width", "cipherfs.anything", "cipherfs.x.y"] {
        assert!(matches!(
            vault.set_attribute("file", key, b"v"),
            Err(Error::InvalidConfig(_))
        ));
        assert!(matches!(
            vault.remove_attribute("file", key),
            Err(Error::InvalidConfig(_))
        ));
    }
    vault
        .set_attribute("file", "org.example.big", &[1; 4000])
        .unwrap();
    assert!(matches!(
        vault.set_attribute("file", "org.example.more", &[1; 200]),
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        vault.set_attribute("missing", "org.example.a", b"v"),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        vault.attributes("missing"),
        Err(Error::NotFound(_))
    ));
    // The other keys survive a failed edit.
    assert_eq!(vault.attributes("file").unwrap().len(), 1);
}

#[test]
fn directory_attributes_use_an_explicit_entry_and_follow_renames() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("docs/inner/file", b"x").unwrap();
    // A directory that exists through its files has no attributes yet.
    assert!(a.attributes("docs").unwrap().is_empty());
    a.set_attribute("docs", "org.example.color", b"blue")
        .unwrap();
    a.create_directory("empty").unwrap();
    a.set_attribute("empty", "org.example.color", b"red")
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(
            attribute(vault, "docs", "org.example.color").unwrap(),
            b"blue"
        );
        let entry = vault.get_entry_info("empty").unwrap();
        assert_eq!(entry.kind, EntryKind::Directory);
        assert_eq!(
            entry.attributes,
            [Attribute::new("org.example.color", *b"red")]
        );
        assert!(entry.content_type.is_empty());
        let listed = vault.list("").unwrap();
        let docs = listed.iter().find(|entry| entry.path == "docs").unwrap();
        assert_eq!(docs.attributes.len(), 1);
    }
    b.set_attribute("docs", "org.example.color", b"green")
        .unwrap();
    a.rename_directory("empty", "renamed", false).unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(
            attribute(vault, "renamed", "org.example.color").unwrap(),
            b"red"
        );
        assert_eq!(
            attribute(vault, "docs", "org.example.color").unwrap(),
            b"green"
        );
        assert_eq!(vault.read_file("docs/inner/file").unwrap(), b"x");
    }
    assert!(a.remove_attribute("docs", "org.example.color").unwrap());
    assert!(a.attributes("docs").unwrap().is_empty());
    a.remove_empty_directory("renamed").unwrap();
    assert!(matches!(a.attributes("renamed"), Err(Error::NotFound(_))));
}

#[test]
fn attributes_synchronize_and_concurrent_edits_become_conflict_heads() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.write_file("file", b"shared").unwrap();
    exchange(&a, &b);
    a.set_attribute("file", "org.example.owner", b"alice")
        .unwrap();
    exchange(&a, &b);
    assert_eq!(
        attribute(&b, "file", "org.example.owner").unwrap(),
        b"alice"
    );
    assert_eq!(b.head("file").unwrap().conflict_count, 0);
    // Both devices edit without having seen the other's change.
    a.set_attribute("file", "org.example.owner", b"from a")
        .unwrap();
    b.set_attribute("file", "org.example.owner", b"from b")
        .unwrap();
    exchange(&a, &b);
    for vault in [&a, &b] {
        assert_eq!(vault.head("file").unwrap().conflict_count, 1);
        assert_eq!(vault.conflicts("").unwrap().len(), 1);
        assert_eq!(vault.read_file("file").unwrap(), b"shared");
    }
    let shown = a.head("file").unwrap().version;
    a.resolve_conflict("file", &shown).unwrap();
    exchange(&a, &b);
    assert_eq!(a.head("file").unwrap().conflict_count, 0);
    assert_eq!(
        attribute(&a, "file", "org.example.owner"),
        attribute(&b, "file", "org.example.owner")
    );
    // Content written elsewhere keeps the attribute from the replaced version.
    b.write_file("file", b"edited on b").unwrap();
    exchange(&a, &b);
    assert!(attribute(&a, "file", "org.example.owner").is_some());
}

#[test]
fn local_only_files_carry_attributes_that_stay_on_the_device() {
    let root = tempfile::tempdir().unwrap();
    let a = device(root.path(), "a");
    let b = second_device(root.path(), "b", &a);
    a.publish_factory_policy().unwrap();
    exchange(&a, &b);
    a.write_file("docs/.DS_Store", b"local only").unwrap();
    a.set_attribute("docs/.DS_Store", "org.example.note", b"mine")
        .unwrap();
    assert_eq!(
        attribute(&a, "docs/.DS_Store", "org.example.note").unwrap(),
        b"mine"
    );
    let entry = a.get_entry_info("docs/.DS_Store").unwrap();
    assert!(entry.local_only);
    assert_eq!(entry.attributes.len(), 1);
    a.create_directory("docs/._hidden").unwrap();
    assert!(matches!(
        a.set_attribute("docs/._hidden", "org.example.note", b"x"),
        Err(Error::Unsupported(_))
    ));
    exchange(&a, &b);
    assert!(matches!(
        b.attributes("docs/.DS_Store"),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn derived_keys_cannot_overflow_the_attribute_budget() {
    let root = tempfile::tempdir().unwrap();
    let vault = device(root.path(), "a");
    vault.write_file("picture", b"text").unwrap();
    // Leave less room than the derived image keys need.
    vault
        .set_attribute("picture", "org.example.big", &[7; 4040])
        .unwrap();
    vault.write_file("picture", &png_image(4, 4)).unwrap();
    let info = vault.get_file_info("picture").unwrap();
    assert_eq!(info.content_type, "image/png");
    assert!(get_attribute(&info.attributes, IMAGE_WIDTH).is_none());
    assert_eq!(info.attributes.len(), 1);
}
