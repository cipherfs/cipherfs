use super::*;
type TestResult = Result<(), Box<dyn std::error::Error>>;
const VALID: &[u8] = br#"<?xml version="1.0"?><x:multistatus xmlns:x="DAV:"><x:response><x:href>/dav/store/p/aa/1234</x:href><x:propstat><x:prop><x:resourcetype/><x:getcontentlength>17</x:getcontentlength></x:prop><x:status>HTTP/1.1 200 OK</x:status></x:propstat></x:response></x:multistatus>"#;

#[test]
fn strict_namespace_status_complete_xml_and_budget_are_required() -> TestResult {
    let mut entries = Vec::new();
    let mut input = VALID;
    parse(&mut input, 2, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size_bytes, Some(17));
    assert!(!entries[0].collection);
    for invalid in [
        String::from_utf8(VALID.to_vec())?.replace("DAV:", "OTHER:"),
        String::from_utf8(VALID.to_vec())?.replace("200 OK", "403 Forbidden"),
        String::from_utf8(VALID.to_vec())?.replace("</x:multistatus>", ""),
        "<!DOCTYPE r [<!ENTITY p SYSTEM 'file:///not-permitted'>]><x:multistatus xmlns:x='DAV:'/>"
            .to_owned(),
    ] {
        assert!(parse(&mut invalid.as_bytes(), 2, |_| Ok(())).is_err());
    }
    let mut input = VALID;
    assert!(parse(&mut input, 0, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn href_cannot_redirect_or_escape_and_collections_preserve_only_direct_children() -> TestResult {
    let base = reqwest::Url::parse("https://example.invalid/dav/store/p/aa/")?;
    assert_eq!(direct_child(&base, "/dav/store/p/aa/")?, "");
    assert_eq!(direct_child(&base, "/dav/store/p/aa/1234")?, "1234");
    // Percent-encoded names stay encoded; they are outside the object
    // alphabet, so listing ignores them instead of decoding a separator.
    assert_eq!(direct_child(&base, "/dav/store/p/aa/x%2Fy")?, "x%2Fy");
    assert!(!crate::sync::object_store::is_object_path("p/aa/x%2Fy"));
    for href in [
        "https://other.invalid/dav/store/p/aa/1234",
        "/dav/store/p/bb/1234",
        "/dav/store/p/aa/nested/1234",
        "/dav/store/p/aa/1234?token=unsupported",
    ] {
        assert!(direct_child(&base, href).is_err());
    }
    Ok(())
}

#[test]
fn extension_properties_are_bounded_and_cannot_supply_required_dav_fields() -> TestResult {
    let valid = String::from_utf8(VALID.to_vec())?;
    let extended = valid.replace("<x:resourcetype/>",
        "<z:permissions xmlns:z='urn:vendor'><z:nested>RW&amp;D</z:nested></z:permissions><x:getetag>opaque</x:getetag><x:resourcetype/>")
        .replace("</x:response>", "<x:responsedescription>Available</x:responsedescription></x:response>");
    let mut entries = Vec::new();
    parse(&mut extended.as_bytes(), 2, |entry| {
        entries.push(entry);
        Ok(())
    })?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size_bytes, Some(17));
    let spoofed = valid.replace(
        "<x:getcontentlength>17</x:getcontentlength>",
        "<z:getcontentlength xmlns:z='urn:vendor'>17</z:getcontentlength>",
    );
    assert!(parse(&mut spoofed.as_bytes(), 2, |_| Ok(())).is_err());
    let deep = valid.replace(
        "<x:resourcetype/>",
        &format!(
            "{}{}<x:resourcetype/>",
            "<x:extra>".repeat(33),
            "</x:extra>".repeat(33)
        ),
    );
    assert!(parse(&mut deep.as_bytes(), 2, |_| Ok(())).is_err());
    Ok(())
}
