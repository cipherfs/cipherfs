//! The directory layout over a minimal in-memory WebDAV peer: names are
//! paths below the collection, parents are created on demand, and listings
//! walk only the named collections. The real Apache contract runs in the
//! container fixture.
use super::*;
use crate::sync::{CredentialProvider, CredentialRequest, CredentialResult, S3Credentials};
use cipherfs::core::Vault;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const ROOT: &str = "/dav/store/";

/// Collections map to `None`, files to their bytes.
type Tree = BTreeMap<String, Option<Vec<u8>>>;

struct Dav {
    tree: Arc<Mutex<Tree>>,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    endpoint_url: String,
}

impl Dav {
    fn start() -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let endpoint_url = format!("http://{}{ROOT}", listener.local_addr()?);
        let tree = Arc::new(Mutex::new(Tree::from([(ROOT.to_owned(), None)])));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (served_tree, served_requests) = (tree.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let (tree, requests) = (served_tree.clone(), served_requests.clone());
                std::thread::spawn(move || {
                    let _ = serve(stream, &tree, &requests);
                });
            }
        });
        Ok(Self {
            tree,
            requests,
            endpoint_url,
        })
    }

    fn store(&self) -> TestResult<(WebDavObjectStore, CredentialContext)> {
        let location = WebDavLocation::new(self.endpoint_url.clone())?;
        let context = CredentialContext::new(Arc::new(Provider {
            location: location.clone(),
        }));
        let store = WebDavObjectStore::new_with_credential_context(
            location,
            None,
            context.clone(),
            WebDavTransportLimits::default(),
        )?;
        Ok((store, context))
    }

    fn paths(&self) -> Vec<String> {
        self.tree
            .lock()
            .map(|tree| tree.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn count(&self, method: &str) -> usize {
        self.requests
            .lock()
            .map(|requests| requests.iter().filter(|(m, _)| m == method).count())
            .unwrap_or_default()
    }

    fn insert(&self, path: &str, body: Option<Vec<u8>>) {
        if let Ok(mut tree) = self.tree.lock() {
            tree.insert(format!("{ROOT}{path}"), body);
        }
    }
}

struct Provider {
    location: WebDavLocation,
}
impl CredentialProvider for Provider {
    fn s3_credentials(&self, _: &CredentialRequest) -> CredentialResult<S3Credentials> {
        Err(CredentialError::Missing)
    }
    fn webdav_credentials(
        &self,
        request: &WebDavCredentialRequest,
    ) -> CredentialResult<crate::sync::WebDavCredentials> {
        if request.location != self.location {
            return Err(CredentialError::Invalid);
        }
        crate::sync::WebDavCredentials::from_secret_bytes(b"layout-user", b"layout-password", None)
    }
}

fn parent(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/"),
        None => "/".into(),
    }
}

fn serve(
    stream: TcpStream,
    tree: &Mutex<Tree>,
    requests: &Mutex<Vec<(String, String)>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let mut fields = line.split_whitespace();
        let (method, path) = match (fields.next(), fields.next()) {
            (Some(method), Some(path)) => (method.to_owned(), path.to_owned()),
            _ => return Ok(()),
        };
        let mut headers = BTreeMap::new();
        loop {
            let mut header = String::new();
            reader.read_line(&mut header)?;
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let length: usize = headers
            .get("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        if let Ok(mut requests) = requests.lock() {
            requests.push((method.clone(), path.clone()));
        }
        let (status, extra, payload) = {
            let mut tree = tree.lock().map_err(|_| std::io::Error::other("poisoned"))?;
            respond(&mut tree, &method, &path, &headers, body)
        };
        let response = format!(
            "HTTP/1.1 {status} fixture\r\nContent-Length: {}\r\n{extra}\r\n",
            payload.len()
        );
        writer.write_all(response.as_bytes())?;
        if method != "HEAD" {
            writer.write_all(&payload)?;
        }
        writer.flush()?;
    }
}

fn respond(
    tree: &mut Tree,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> (u16, String, Vec<u8>) {
    match method {
        "MKCOL" => {
            if tree.contains_key(path) {
                (405, String::new(), Vec::new())
            } else if !matches!(tree.get(&parent(path)), Some(None)) {
                (409, String::new(), Vec::new())
            } else {
                tree.insert(path.to_owned(), None);
                (201, String::new(), Vec::new())
            }
        }
        "PUT" => {
            if !matches!(tree.get(&parent(path)), Some(None)) {
                return (409, String::new(), Vec::new());
            }
            if tree.contains_key(path) && headers.get("if-none-match").is_some() {
                return (412, String::new(), Vec::new());
            }
            let existed = tree.insert(path.to_owned(), Some(body)).is_some();
            (if existed { 204 } else { 201 }, String::new(), Vec::new())
        }
        "GET" | "HEAD" => match tree.get(path) {
            Some(Some(bytes)) => {
                if let Some(range) = headers
                    .get("range")
                    .and_then(|range| range.strip_prefix("bytes="))
                    .and_then(|range| range.split_once('-'))
                {
                    let (Ok(start), Ok(end)) = (range.0.parse::<usize>(), range.1.parse::<usize>())
                    else {
                        return (400, String::new(), Vec::new());
                    };
                    if end >= bytes.len() {
                        return (416, String::new(), Vec::new());
                    }
                    let extra = format!("Content-Range: bytes {start}-{end}/{}\r\n", bytes.len());
                    return (206, extra, bytes[start..=end].to_vec());
                }
                (200, String::new(), bytes.clone())
            }
            _ => (404, String::new(), Vec::new()),
        },
        "DELETE" => match tree.remove(path) {
            Some(_) => (204, String::new(), Vec::new()),
            None => (404, String::new(), Vec::new()),
        },
        "PROPFIND" => {
            if !matches!(tree.get(path), Some(None)) {
                return (404, String::new(), Vec::new());
            }
            let mut xml = String::from(r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">"#);
            for (child, value) in tree.iter() {
                let direct = child == path
                    || (child.starts_with(path)
                        && !child[path.len()..].trim_end_matches('/').contains('/'));
                if !direct {
                    continue;
                }
                let properties = match value {
                    None => "<D:resourcetype><D:collection/></D:resourcetype>".to_owned(),
                    Some(bytes) => format!(
                        "<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength>",
                        bytes.len()
                    ),
                };
                xml.push_str(&format!(
                    "<D:response><D:href>{child}</D:href><D:propstat><D:prop>{properties}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                ));
            }
            xml.push_str("</D:multistatus>");
            (207, String::new(), xml.into_bytes())
        }
        _ => (405, String::new(), Vec::new()),
    }
}

fn all_names(store: &WebDavObjectStore, prefix: &str, page_size: usize) -> TestResult<Vec<String>> {
    let mut names = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list(prefix, after.as_deref(), page_size)?;
        assert!(page.entries.len() <= page_size);
        names.extend(page.entries.into_iter().map(|entry| entry.name));
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(names),
        }
    }
}

#[test]
fn objects_are_relative_paths_with_parents_created_once() -> TestResult {
    let dav = Dav::start()?;
    let (store, context) = dav.store()?;
    let payloads: Vec<Vec<u8>> = (0u8..40)
        .map(|index| vec![index; 10 + usize::from(index)])
        .collect();
    let mut expected = Vec::new();
    for payload in &payloads {
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload).unwrap();
        assert_eq!(
            store.put(&name, &mut payload.as_slice())?,
            PutResult::Created
        );
        assert_eq!(
            store.put(&name, &mut payload.as_slice())?,
            PutResult::AlreadyPresent
        );
        assert_eq!(store.get(&name)?, Fetch::Found(payload.clone()));
        assert!(dav.paths().contains(&format!("{ROOT}{name}")));
        expected.push(name.to_string());
    }
    expected.sort();
    assert_eq!(all_names(&store, "p/", 7)?, expected);
    assert_eq!(all_names(&store, "", 1000)?, expected);
    // `p/`, `tmp/`, each owner and each owner/shard collection, exactly once.
    let owners: std::collections::BTreeSet<&str> = expected
        .iter()
        .filter_map(|name| name.split('/').nth(1))
        .collect();
    let slots: std::collections::BTreeSet<&str> = expected
        .iter()
        .filter_map(|name| name.rsplit_once('/').map(|(parent, _)| parent))
        .collect();
    assert_eq!(dav.count("MKCOL"), 2 + owners.len() + slots.len());
    // A prefix inside one shard lists only that collection's names.
    let first = &expected[0];
    let (shard, _) = first.rsplit_once('/').ok_or("pack name has a shard")?;
    let in_shard: Vec<String> = expected
        .iter()
        .filter(|name| name.starts_with(&format!("{shard}/")))
        .cloned()
        .collect();
    assert_eq!(all_names(&store, &format!("{shard}/"), 2)?, in_shard);
    assert_eq!(
        all_names(&store, &first[..first.len() - 1], 2)?,
        [first.clone()]
    );
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, &payloads[0]).unwrap();
    store.delete(&name)?;
    assert_eq!(store.get(&name)?, Fetch::NotArrived);
    assert_eq!(
        all_names(&store, "p/", 1000)?,
        expected[..]
            .iter()
            .filter(|n| **n != name.to_string())
            .cloned()
            .collect::<Vec<_>>()
    );
    context.close();
    Ok(())
}

#[test]
fn listing_ignores_other_case_hidden_temporary_and_descriptor_files() -> TestResult {
    let dav = Dav::start()?;
    let (store, context) = dav.store()?;
    let payload = b"listing payload";
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload).unwrap();
    store.put(&name, &mut payload.as_slice())?;
    let text = name.to_string();
    let (shard, file) = text.rsplit_once('/').ok_or("pack name has a shard")?;
    dav.insert(
        &format!("{shard}/{}", file.to_ascii_uppercase()),
        Some(b"x".to_vec()),
    );
    dav.insert(&format!("{shard}/.hidden"), Some(b"x".to_vec()));
    dav.insert("P/", None);
    dav.insert("P/X", Some(b"x".to_vec()));
    dav.insert(
        STORE_DESCRIPTOR_NAME,
        Some(
            cipherfs::core::format::StoreDescriptor::new(
                cipherfs::core::index::VaultId([4; 16]),
                Default::default(),
            )
            .to_bytes(),
        ),
    );
    assert_eq!(all_names(&store, "", 10)?, [text.clone()]);
    assert_eq!(all_names(&store, "p/", 10)?, [text.clone()]);
    assert!(all_names(&store, "P/", 10)?.is_empty());
    context.close();
    Ok(())
}

#[test]
fn descriptor_is_created_once_and_a_vault_synchronizes_through_the_layout() -> TestResult {
    let dav = Dav::start()?;
    let (store, context) = dav.store()?;
    assert_eq!(store.read_descriptor()?, None);
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path().join("vault"), "pw")?;
    vault.write_file("a.txt", b"over webdav")?;
    crate::sync::engine::configure_any_test_store(&vault, &store, false)?;
    crate::sync::VaultSyncEngine::new(&vault, &store)
        .with_publication_barrier(true)
        .synchronize()?;
    let descriptor =
        cipherfs::core::format::StoreDescriptor::new(vault.vault_id()?, Default::default())
            .to_bytes();
    assert_eq!(store.read_descriptor()?, Some(descriptor.clone()));
    assert_eq!(
        store.create_descriptor(b"other bytes")?,
        PutResult::AlreadyPresent
    );
    assert_eq!(store.read_descriptor()?, Some(descriptor));
    let names = all_names(&store, "", 1000)?;
    assert!(names.iter().any(|name| name.starts_with("s/")));
    assert!(names.iter().any(|name| name.starts_with("i/")));
    for name in &names {
        assert!(ObjectName::parse(name).is_some(), "{name}");
    }
    for path in dav.paths() {
        assert_eq!(path, path.to_ascii_lowercase());
    }
    context.close();
    Ok(())
}

#[test]
fn declared_layout_routes_webdav_objects_and_lists_names() -> TestResult {
    let dav = Dav::start()?;
    let (store, context) = dav.store()?;
    let layout = cipherfs::core::index::store_layout::StoreLayout::new(14, 2).unwrap();
    let descriptor = cipherfs::core::format::StoreDescriptor::new(
        cipherfs::core::index::VaultId([4; 16]),
        layout,
    );
    assert_eq!(
        store.create_descriptor(&descriptor.to_bytes())?,
        PutResult::Created
    );
    let payload = b"ciphertext";
    let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload)?;
    let path = layout.path_of(&name.to_string()).unwrap();
    assert_eq!(
        store.put(&name, &mut payload.as_slice())?,
        PutResult::Created
    );
    assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
    assert!(dav.paths().contains(&format!("{ROOT}{path}")));
    assert_eq!(all_names(&store, "p/", 1)?, [name.to_string()]);
    context.close();
    Ok(())
}
