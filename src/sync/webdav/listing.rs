//! Bounded Depth1 multistatus projection; no ETag, permission or GC authority.
use crate::sync::object_store::{ObjectStoreError, ObjectStoreResult};
use quick_xml::{
    NsReader,
    events::Event,
    name::{Namespace, ResolveResult},
};
use std::collections::BTreeSet;
use std::io::{BufReader, Read};

pub(super) struct DavEntry {
    pub(super) href: String,
    pub(super) size_bytes: Option<u64>,
    pub(super) collection: bool,
}
#[derive(Default)]
struct Properties {
    status: Option<u16>,
    size_bytes: Option<u64>,
    resource_type: bool,
    collection: bool,
}
#[derive(Default)]
struct Response {
    href: Option<String>,
    size_bytes: Option<u64>,
    resource_type: bool,
    collection: bool,
}
fn invalid() -> ObjectStoreError {
    ObjectStoreError::Transport("invalid or incomplete WebDAV multistatus")
}

pub(super) fn direct_child(base: &reqwest::Url, href: &str) -> ObjectStoreResult<String> {
    if href.len() > 4096 {
        return Err(invalid());
    }
    let url = base.join(href).map_err(|_| invalid())?;
    if url.origin() != base.origin()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ObjectStoreError::InvalidNamespace(
            "WebDAV href escapes its collection",
        ));
    }
    if url.path().trim_end_matches('/') == base.path().trim_end_matches('/') {
        return Ok(String::new());
    }
    let relative = url
        .path()
        .strip_prefix(base.path())
        .ok_or(ObjectStoreError::InvalidNamespace(
            "WebDAV href escapes its collection",
        ))?
        .trim_end_matches('/');
    // A percent-encoded name is returned as is; it is outside the object
    // alphabet, so the caller ignores it rather than decoding it.
    if relative.contains('/') {
        return Err(ObjectStoreError::InvalidNamespace(
            "WebDAV href is not a direct child",
        ));
    }
    Ok(relative.to_owned())
}

pub(super) fn parse(
    input: &mut dyn Read,
    max_entries_count: usize,
    mut consume: impl FnMut(DavEntry) -> ObjectStoreResult<()>,
) -> ObjectStoreResult<()> {
    let mut reader = NsReader::from_reader(BufReader::with_capacity(64 * 1024, input));
    reader.config_mut().expand_empty_elements = true;
    let mut buffer = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut response = Response::default();
    let mut properties = Properties::default();
    let mut text = String::new();
    let mut seen = BTreeSet::new();
    let mut root_seen = false;
    let mut ignored_depth = 0usize;
    loop {
        let (namespace, event) = reader
            .read_resolved_event_into(&mut buffer)
            .map_err(|_| invalid())?;
        // WebDAV permits servers to return extra properties. Ignore only those
        // bounded subtrees; structural DAV elements and required fields stay strict.
        if ignored_depth != 0 {
            match event {
                Event::Start(_) if ignored_depth < 32 => ignored_depth += 1,
                Event::End(_) => ignored_depth -= 1,
                Event::Text(_) | Event::CData(_) | Event::Comment(_) => {}
                Event::GeneralRef(value)
                    if value.resolve_char_ref().map_err(|_| invalid())?.is_some()
                        || matches!(value.as_ref(), "amp" | "lt" | "gt" | "apos" | "quot") => {}
                _ => return Err(invalid()),
            }
            buffer.clear();
            continue;
        }
        if let Event::Start(element) = &event {
            let name = element.local_name();
            let properties = path.last().is_some_and(|name| name == "prop");
            let resource_type = path.last().is_some_and(|name| name == "resourcetype");
            let known_property = namespace == ResolveResult::Bound(Namespace("DAV:"))
                && matches!(name.as_ref(), "resourcetype" | "getcontentlength");
            let description = namespace == ResolveResult::Bound(Namespace("DAV:"))
                && name.as_ref() == "responsedescription"
                && path.last().is_some_and(|name| {
                    matches!(name.as_str(), "multistatus" | "response" | "propstat")
                });
            if (properties && !known_property)
                || (resource_type
                    && !(namespace == ResolveResult::Bound(Namespace("DAV:"))
                        && name.as_ref() == "collection"))
                || description
            {
                ignored_depth = 1;
                buffer.clear();
                continue;
            }
        }
        match event {
            Event::Start(element) => {
                if namespace != ResolveResult::Bound(Namespace("DAV:")) {
                    return Err(invalid());
                }
                let name = element.local_name().as_ref().to_owned();
                let valid = match path
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice()
                {
                    [] => name == "multistatus" && !root_seen,
                    ["multistatus"] => name == "response",
                    ["multistatus", "response"] => {
                        matches!(name.as_str(), "href" | "propstat" | "status")
                    }
                    ["multistatus", "response", "propstat"] => {
                        matches!(name.as_str(), "prop" | "status")
                    }
                    ["multistatus", "response", "propstat", "prop"] => {
                        matches!(name.as_str(), "resourcetype" | "getcontentlength")
                    }
                    [
                        "multistatus",
                        "response",
                        "propstat",
                        "prop",
                        "resourcetype",
                    ] => name == "collection",
                    _ => false,
                };
                if !valid || path.len() >= 6 {
                    return Err(invalid());
                }
                match name.as_str() {
                    "multistatus" => root_seen = true,
                    "response" => response = Response::default(),
                    "propstat" => properties = Properties::default(),
                    "resourcetype" => properties.resource_type = true,
                    "collection" => properties.collection = true,
                    _ => {}
                }
                path.push(name);
                text.clear();
            }
            Event::Text(value) => {
                let decoded = value.xml11_content();
                append_text(&path, &mut text, &decoded)?;
            }
            Event::CData(value) => {
                let decoded = value.xml11_content();
                append_text(&path, &mut text, &decoded)?;
            }
            Event::GeneralRef(value) => {
                if let Some(character) = value.resolve_char_ref().map_err(|_| invalid())? {
                    let mut bytes = [0u8; 4];
                    append_text(&path, &mut text, character.encode_utf8(&mut bytes))?;
                    buffer.clear();
                    continue;
                }
                let character = match value.as_ref() {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "apos" => "'",
                    "quot" => "\"",
                    _ => return Err(invalid()),
                };
                append_text(&path, &mut text, character)?;
            }
            Event::End(element) => {
                if namespace != ResolveResult::Bound(Namespace("DAV:")) {
                    return Err(invalid());
                }
                let name = path.pop().ok_or_else(invalid)?;
                if element.local_name().as_ref() != name.as_str() {
                    return Err(invalid());
                }
                match name.as_str() {
                    "href" => {
                        if response.href.is_some() || text.trim().is_empty() {
                            return Err(invalid());
                        }
                        response.href = Some(text.trim().to_owned());
                    }
                    "getcontentlength" => {
                        if properties.size_bytes.is_some() {
                            return Err(invalid());
                        }
                        if !text.trim().is_empty() {
                            properties.size_bytes =
                                Some(text.trim().parse().map_err(|_| invalid())?);
                        }
                    }
                    "status" => {
                        let mut fields = text.split_whitespace();
                        if !fields.next().is_some_and(|version| {
                            matches!(version, "HTTP/1.1" | "HTTP/1.0" | "HTTP/2")
                        }) {
                            return Err(invalid());
                        }
                        let status: u16 = fields
                            .next()
                            .ok_or_else(invalid)?
                            .parse()
                            .map_err(|_| invalid())?;
                        if path.last().is_some_and(|name| name == "propstat") {
                            if properties.status.replace(status).is_some() {
                                return Err(invalid());
                            }
                        } else if status != 200 {
                            return Err(ObjectStoreError::HttpStatus {
                                status_code: status,
                            });
                        }
                    }
                    "propstat" => {
                        let status = properties.status.ok_or_else(invalid)?;
                        if status == 200 {
                            if properties.resource_type {
                                response.resource_type = true;
                                response.collection = properties.collection;
                            }
                            if let Some(size) = properties.size_bytes {
                                if response.size_bytes.replace(size).is_some() {
                                    return Err(invalid());
                                }
                            }
                        } else if !matches!(status, 404) {
                            return Err(ObjectStoreError::HttpStatus {
                                status_code: status,
                            });
                        }
                    }
                    "response" => {
                        let href = response.href.take().ok_or_else(invalid)?;
                        if !response.resource_type
                            || (!response.collection && response.size_bytes.is_none())
                        {
                            return Err(invalid());
                        }
                        if seen.len() >= max_entries_count || !seen.insert(href.clone()) {
                            return Err(ObjectStoreError::Transport(
                                "WebDAV listing entry budget exceeded or duplicate href",
                            ));
                        }
                        consume(DavEntry {
                            href,
                            size_bytes: response.size_bytes,
                            collection: response.collection,
                        })?;
                    }
                    _ => {}
                }
                text.clear();
            }
            Event::Eof => {
                if !root_seen || !path.is_empty() {
                    return Err(invalid());
                }
                return Ok(());
            }
            Event::Decl(_) | Event::Comment(_) => {}
            _ => return Err(invalid()),
        }
        buffer.clear();
    }
}

fn append_text(path: &[String], text: &mut String, decoded: &str) -> ObjectStoreResult<()> {
    if path
        .last()
        .is_some_and(|name| matches!(name.as_str(), "href" | "status" | "getcontentlength"))
    {
        if text
            .len()
            .checked_add(decoded.len())
            .is_none_or(|len| len > 4096)
        {
            return Err(invalid());
        }
        text.push_str(decoded);
    } else if !decoded.trim().is_empty() {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
