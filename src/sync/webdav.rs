//! Strict immutable WebDAV transport; original Core objects remain unchanged.
//! The layout is the directory store's: each object name is a relative path
//! under the configured collection, whose parent collections are created on
//! demand, and `cipherfs-store.json` sits at the collection root.
use crate::sync::credentials::{CredentialContext, CredentialError};
use crate::sync::object_store::{
    Fetch, ObjectEntry, ObjectName, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, STORE_DESCRIPTOR_NAME, copy_fetched, is_object_path,
    read_payload, validate_page_size, verify_fetched,
};
use crate::sync::webdav_credentials::WebDavCredentialRequest;
use cipherfs::core::StoreId;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
mod listing;

const IDLE_TIMEOUT: Duration = Duration::from_secs(1);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_NAME_SIZE_BYTES: usize = 256;
/// Collection of conditional-create probes; listings ignore it, as directory
/// stores ignore their `tmp/`.
const TEMPORARY_COLLECTION: &str = "tmp/";
/// Upper bound on collections one listing walks (every pack shard is 1024).
const MAX_LISTING_COLLECTIONS_COUNT: usize = 65536;

#[derive(Clone, PartialEq, Eq)]
pub struct WebDavLocation {
    endpoint_url: String,
}
impl WebDavLocation {
    /// HTTPS, or HTTP on an explicit loopback IP for a local owned service.
    /// No URL-embedded credentials, query token or fragment may be persisted.
    pub fn new(endpoint_url: impl Into<String>) -> ObjectStoreResult<Self> {
        let endpoint_url = cipherfs::core::storage::validate_webdav_endpoint(&endpoint_url.into())
            .map_err(|_| config_error())?;
        Ok(Self { endpoint_url })
    }
    pub fn from_store_location(
        location: &cipherfs::core::storage::StoreLocation,
    ) -> ObjectStoreResult<Self> {
        match location {
            cipherfs::core::storage::StoreLocation::WebDav { endpoint_url } => {
                Self::new(endpoint_url.clone())
            }
            _ => Err(config_error()),
        }
    }
    pub fn store_location(&self) -> cipherfs::core::storage::StoreLocation {
        cipherfs::core::storage::StoreLocation::WebDav {
            endpoint_url: self.endpoint_url.clone(),
        }
    }
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }
}

#[derive(Clone, Copy)]
pub struct WebDavTransportLimits {
    pub objects: ObjectStoreLimits,
    pub max_listing_response_size_bytes: u64,
    pub max_listing_entries_count: usize,
}
impl Default for WebDavTransportLimits {
    fn default() -> Self {
        Self {
            objects: ObjectStoreLimits::default(),
            max_listing_response_size_bytes: 16 * 1024 * 1024,
            max_listing_entries_count: 32768,
        }
    }
}
impl WebDavTransportLimits {
    fn validate(self) -> ObjectStoreResult<Self> {
        self.objects.validate()?;
        if self.max_listing_response_size_bytes == 0
            || self.max_listing_response_size_bytes > 64 * 1024 * 1024
            || self.max_listing_entries_count == 0
            || self.max_listing_entries_count > 131072
        {
            return Err(config_error());
        }
        Ok(self)
    }
}
fn config_error() -> ObjectStoreError {
    ObjectStoreError::InvalidConfiguration("invalid WebDAV public location or local limits")
}
fn transport_error() -> ObjectStoreError {
    ObjectStoreError::Transport("WebDAV transport failed")
}
fn status(code: u16, allowed: &[u16]) -> ObjectStoreResult<()> {
    if allowed.contains(&code) {
        Ok(())
    } else {
        Err(ObjectStoreError::HttpStatus { status_code: code })
    }
}

fn runtime() -> ObjectStoreResult<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, std::io::Error>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(|_| transport_error())
}
fn block<T: Send>(future: impl std::future::Future<Output = T> + Send) -> ObjectStoreResult<T> {
    let runtime = runtime()?;
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| runtime.block_on(future)))
        }
        Ok(_) => std::thread::scope(|scope| {
            scope
                .spawn(|| runtime.block_on(future))
                .join()
                .map_err(|_| transport_error())
        }),
        Err(_) => Ok(runtime.block_on(future)),
    }
}

pub struct WebDavObjectStore {
    base: reqwest::Url,
    credential_request: WebDavCredentialRequest,
    credentials: CredentialContext,
    reclaimer_reference: Option<cipherfs::core::storage::CredentialReference>,
    client: reqwest::Client,
    limits: WebDavTransportLimits,
    available: AtomicBool,
    cancel: tokio::sync::watch::Sender<bool>,
    conditional_verified: Arc<AtomicBool>,
    range_verified: Arc<AtomicBool>,
    /// Collections known to exist, so parents are created once per process.
    collections: Arc<Mutex<BTreeSet<String>>>,
    layout_cache: Arc<Mutex<Option<cipherfs::core::index::store_layout::StoreLayout>>>,
}

struct HttpBody<'a> {
    response: reqwest::Response,
    source: &'a WebDavObjectStore,
    cancel: tokio::sync::watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    owner_closed: tokio::sync::watch::Receiver<bool>,
    buffered: Vec<u8>,
    offset_bytes: usize,
    remaining_bytes: u64,
    failed: bool,
}
impl Read for HttpBody<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.source.is_closed() {
            self.failed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "WebDAV transport cancelled",
            ));
        }
        while self.offset_bytes == self.buffered.len() {
            let result = block(async {
                tokio::select! {
                    biased;
                    _ = self.cancel.changed() => Err(()),
                    _ = self.owner_closed.changed() => Err(()),
                    result = tokio::time::timeout_at(self.deadline, tokio::time::timeout(IDLE_TIMEOUT, self.response.chunk())) => {
                        result.map_err(|_| ()).and_then(|r| r.map_err(|_| ())).and_then(|r| r.map_err(|_| ()))
                    }
                }
            });
            match result {
                Ok(Ok(Some(bytes)))
                    if !self.source.is_closed() && bytes.len() as u64 <= self.remaining_bytes =>
                {
                    self.remaining_bytes -= bytes.len() as u64;
                    self.buffered = bytes.to_vec();
                    self.offset_bytes = 0;
                }
                Ok(Ok(None)) if !self.source.is_closed() => {
                    self.source.available.store(true, Ordering::Release);
                    return Ok(0);
                }
                _ => {
                    self.failed = true;
                    self.source.available.store(false, Ordering::Release);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "WebDAV response failed or exceeded its local budget",
                    ));
                }
            }
        }
        let count = output.len().min(self.buffered.len() - self.offset_bytes);
        output[..count]
            .copy_from_slice(&self.buffered[self.offset_bytes..self.offset_bytes + count]);
        self.offset_bytes += count;
        Ok(count)
    }
}
impl HttpBody<'_> {
    fn checked<T>(&self, result: ObjectStoreResult<T>) -> ObjectStoreResult<T> {
        if self.failed {
            Err(transport_error())
        } else {
            result
        }
    }
    fn bounded_bytes(&mut self) -> ObjectStoreResult<Vec<u8>> {
        let mut bytes = Vec::new();
        let result = self.read_to_end(&mut bytes).map_err(ObjectStoreError::from);
        self.checked(result)?;
        Ok(bytes)
    }
}

impl WebDavObjectStore {
    /// Construction validates metadata before any provider call and performs no I/O.
    pub fn new_with_credential_context(
        location: WebDavLocation,
        store_id: Option<StoreId>,
        credentials: CredentialContext,
        limits: WebDavTransportLimits,
    ) -> ObjectStoreResult<Self> {
        let limits = limits.validate()?;
        let base = reqwest::Url::parse(location.endpoint_url()).map_err(|_| config_error())?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(
                crate::sync::tls::client_config(None).map_err(|_| transport_error())?,
            )
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| transport_error())?;
        Ok(Self {
            base,
            credential_request: WebDavCredentialRequest::new(store_id, location),
            credentials,
            reclaimer_reference: None,
            client,
            limits,
            available: AtomicBool::new(true),
            cancel: tokio::sync::watch::channel(false).0,
            conditional_verified: Arc::new(AtomicBool::new(false)),
            range_verified: Arc::new(AtomicBool::new(false)),
            collections: Arc::new(Mutex::new(BTreeSet::new())),
            layout_cache: Arc::new(Mutex::new(None)),
        })
    }
    fn url(&self, relative: &str) -> ObjectStoreResult<reqwest::Url> {
        self.base.join(relative).map_err(|_| config_error())
    }
    /// The relative path of an object: its canonical name, unchanged.
    fn key(name: &str) -> ObjectStoreResult<&str> {
        if !is_object_path(name) || name.len() > MAX_NAME_SIZE_BYTES {
            return Err(ObjectStoreError::InvalidNamespace(
                "invalid WebDAV object path",
            ));
        }
        Ok(name)
    }
    fn object_key(&self, name: &ObjectName) -> ObjectStoreResult<String> {
        let path = self
            .layout()?
            .path_of(&name.to_string())
            .ok_or(ObjectStoreError::Integrity)?;
        Self::key(&path)?;
        Ok(path)
    }
    fn response(
        &self,
        method: &str,
        url: reqwest::Url,
        body: Vec<u8>,
        headers: &[(&str, String)],
        max_body_size_bytes: u64,
        deadline: tokio::time::Instant,
    ) -> ObjectStoreResult<HttpBody<'_>> {
        self.response_with_client(
            method,
            url,
            body,
            headers,
            max_body_size_bytes,
            deadline,
            &self.client,
        )
    }
    fn response_with_client<'a>(
        &'a self,
        method: &str,
        url: reqwest::Url,
        body: Vec<u8>,
        headers: &[(&str, String)],
        max_body_size_bytes: u64,
        deadline: tokio::time::Instant,
        client: &reqwest::Client,
    ) -> ObjectStoreResult<HttpBody<'a>> {
        if self.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        let credentials = match self
            .credentials
            .resolve_webdav_for_role(&self.credential_request, self.reclaimer_reference.as_ref())
        {
            Ok(credentials) => credentials,
            Err(error) => {
                self.available.store(false, Ordering::Release);
                return Err(error.into());
            }
        };
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| config_error())?;
        let writing = matches!(method, reqwest::Method::PUT);
        let mut request = client
            .request(method, url)
            .basic_auth(
                credentials.username_secret(),
                Some(credentials.password_secret()),
            )
            .body(body);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        drop(credentials);
        if self.credentials.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        let mut cancel = self.cancel.subscribe();
        let mut owner_closed = self.credentials.closed_signal();
        if *cancel.borrow() || *owner_closed.borrow() || self.credentials.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        let first_response = if writing {
            TRANSFER_TIMEOUT
        } else {
            IDLE_TIMEOUT
        };
        let response = block(async {
            tokio::select! {
                biased;
                _ = cancel.changed() => Err(transport_error()),
                _ = owner_closed.changed() => Err(CredentialError::Cancelled.into()),
                result = tokio::time::timeout_at(deadline, tokio::time::timeout(first_response, request.send())) => {
                    result.map_err(|_| transport_error())?.map_err(|_| transport_error())?.map_err(|_| transport_error())
                }
            }
        }).and_then(|response| response);
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                self.available.store(false, Ordering::Release);
                return Err(error);
            }
        };
        if self.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        if matches!(response.status().as_u16(), 401 | 403) {
            self.available.store(false, Ordering::Release);
        }
        if response.status().is_success()
            && response
                .content_length()
                .is_some_and(|n| n > max_body_size_bytes)
        {
            self.available.store(false, Ordering::Release);
            return Err(transport_error());
        }
        Ok(HttpBody {
            response,
            source: self,
            cancel,
            deadline,
            owner_closed,
            buffered: Vec::new(),
            offset_bytes: 0,
            remaining_bytes: max_body_size_bytes,
            failed: false,
        })
    }
    fn mkcol(&self, relative: &str, deadline: tokio::time::Instant) -> ObjectStoreResult<()> {
        let response = self.response(
            "MKCOL",
            self.url(relative)?,
            Vec::new(),
            &[],
            65536,
            deadline,
        )?;
        status(response.response.status().as_u16(), &[201, 405])
    }
    /// Create the parent collections of `key` that are not known to exist,
    /// outermost first; Apache MKCOL is not recursive.
    fn ensure_parents(&self, key: &str, deadline: tokio::time::Instant) -> ObjectStoreResult<()> {
        let mut parent = String::new();
        let components: Vec<&str> = key.split('/').collect();
        for component in &components[..components.len().saturating_sub(1)] {
            parent.push_str(component);
            parent.push('/');
            let known = self
                .collections
                .lock()
                .map_err(|_| transport_error())?
                .contains(&parent);
            if !known {
                self.mkcol(&parent, deadline)?;
                self.collections
                    .lock()
                    .map_err(|_| transport_error())?
                    .insert(parent.clone());
            }
        }
        Ok(())
    }
    /// A 409 on PUT means a parent collection disappeared; forget the cache
    /// so the next attempt creates it again.
    fn forget_parents(&self, code: u16) {
        if code == 409 {
            if let Ok(mut collections) = self.collections.lock() {
                collections.clear();
            }
        }
    }
    fn head(
        &self,
        url: reqwest::Url,
        deadline: tokio::time::Instant,
    ) -> ObjectStoreResult<Option<u64>> {
        // HEAD's Content-Length describes the object, not a received body.
        let response = self.response(
            "HEAD",
            url,
            Vec::new(),
            &[],
            self.limits.objects.max_object_size_bytes,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 {
            return Ok(None);
        }
        status(code, &[200])?;
        let size_bytes = response
            .response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|n| n.to_str().ok())
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(transport_error)?;
        if size_bytes > self.limits.objects.max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: self.limits.objects.max_object_size_bytes,
            });
        }
        Ok(Some(size_bytes))
    }
    fn bytes(
        &self,
        url: reqwest::Url,
        max_size_bytes: u64,
        deadline: tokio::time::Instant,
    ) -> ObjectStoreResult<Vec<u8>> {
        let mut response = self.response("GET", url, Vec::new(), &[], max_size_bytes, deadline)?;
        status(response.response.status().as_u16(), &[200])?;
        response.bounded_bytes()
    }
    /// Check the actual service's conditional-create and range semantics using
    /// a unique owned probe; a nonconforming service never gets a real PUT.
    fn verify_conditional_create(&self, deadline: tokio::time::Instant) -> ObjectStoreResult<()> {
        if self.conditional_verified.load(Ordering::Acquire) {
            return Ok(());
        }
        self.ensure_parents(TEMPORARY_COLLECTION, deadline)?;
        let url = self.url(&format!("{TEMPORARY_COLLECTION}{}", uuid::Uuid::new_v4()))?;
        let first = self.response(
            "PUT",
            url.clone(),
            b"ABCD".to_vec(),
            &[("If-None-Match", "*".into())],
            65536,
            deadline,
        )?;
        status(first.response.status().as_u16(), &[201])?;
        let validation = (|| -> ObjectStoreResult<()> {
            let second = self.response(
                "PUT",
                url.clone(),
                b"DIFFERENT".to_vec(),
                &[("If-None-Match", "*".into())],
                65536,
                deadline,
            )?;
            if second.response.status().as_u16() != 412 {
                return Err(ObjectStoreError::Unsupported(
                    "WebDAV service does not enforce conditional creation",
                ));
            }
            if self.bytes(url.clone(), 4, deadline)? != b"ABCD" {
                return Err(ObjectStoreError::Integrity);
            }
            let mut range = self.response(
                "GET",
                url.clone(),
                Vec::new(),
                &[("Range", "bytes=1-2".into())],
                4,
                deadline,
            )?;
            if range.response.status().as_u16() == 206
                && content_range(&range.response) == Some((1, 2, 4))
                && range.bounded_bytes()? == b"BC"
            {
                self.range_verified.store(true, Ordering::Release);
            } else if range.response.status().as_u16() != 200 {
                return Err(transport_error());
            }
            Ok(())
        })();
        // Cleanup addresses only this task's unguessable owned probe path.
        let cleanup = self
            .response("DELETE", url, Vec::new(), &[], 65536, deadline)
            .and_then(|response| status(response.response.status().as_u16(), &[204, 404]));
        validation?;
        cleanup?;
        self.conditional_verified.store(true, Ordering::Release);
        Ok(())
    }
    fn existing_matches(
        &self,
        url: reqwest::Url,
        bytes: &[u8],
        deadline: tokio::time::Instant,
    ) -> ObjectStoreResult<PutResult> {
        if self.head(url.clone(), deadline)? != Some(bytes.len() as u64)
            || self.bytes(url, self.limits.objects.max_object_size_bytes, deadline)? != bytes
        {
            return Err(ObjectStoreError::Integrity);
        }
        Ok(PutResult::AlreadyPresent)
    }
}
fn content_range(response: &reqwest::Response) -> Option<(u64, u64, u64)> {
    let value = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)?
        .to_str()
        .ok()?
        .strip_prefix("bytes ")?;
    let (range, total) = value.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    Some((start.parse().ok()?, end.parse().ok()?, total.parse().ok()?))
}

impl ObjectStore for WebDavObjectStore {
    fn reclaimer_transport(
        &self,
        reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        reference.validate().map_err(|_| config_error())?;
        let mut transport = Self::new_with_credential_context(
            self.credential_request.location.clone(),
            self.credential_request.store_id,
            self.credentials.clone(),
            self.limits,
        )?;
        transport.reclaimer_reference = Some(reference.clone());
        Ok(Arc::new(transport))
    }
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        if let Some(layout) = *self.layout_cache.lock().map_err(|_| transport_error())? {
            return Ok(layout);
        }
        let Some(bytes) = self.read_descriptor()? else {
            return Ok(Default::default());
        };
        let layout = cipherfs::core::format::StoreDescriptor::parse(&bytes)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid store descriptor"))?
            .layout();
        *self.layout_cache.lock().map_err(|_| transport_error())? = Some(layout);
        Ok(layout)
    }
    // Remote effects can outlive cancellation. Keep the trait's conservative
    fn limits(&self) -> ObjectStoreLimits {
        self.limits.objects
    }
    fn content_available(&self) -> bool {
        self.available.load(Ordering::Acquire) && !self.is_closed()
    }
    fn is_closed(&self) -> bool {
        *self.cancel.borrow() || self.credentials.is_closed()
    }
    fn cancel_pending(&self) {
        self.cancel.send_replace(true);
    }
    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        Some(Arc::new(Self {
            base: self.base.clone(),
            credential_request: self.credential_request.clone(),
            credentials: self.credentials.clone(),
            reclaimer_reference: self.reclaimer_reference.clone(),
            client: self.client.clone(),
            limits: self.limits,
            available: AtomicBool::new(true),
            cancel: tokio::sync::watch::channel(false).0,
            conditional_verified: self.conditional_verified.clone(),
            range_verified: self.range_verified.clone(),
            collections: self.collections.clone(),
            layout_cache: self.layout_cache.clone(),
        }))
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        if self.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        let bytes = read_payload(name, payload, self.limits.objects)?;
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        self.verify_conditional_create(deadline)?;
        let name = self.object_key(name)?;
        let key = Self::key(&name)?;
        let url = self.url(key)?;
        self.ensure_parents(key, deadline)?;
        if self.head(url.clone(), deadline)?.is_some() {
            return self.existing_matches(url, &bytes, deadline);
        }
        let response = self.response(
            "PUT",
            url.clone(),
            bytes.clone(),
            &[("If-None-Match", "*".into())],
            65536,
            deadline,
        )?;
        match response.response.status().as_u16() {
            201 => Ok(PutResult::Created),
            412 => self.existing_matches(url, &bytes, deadline),
            code => {
                self.forget_parents(code);
                status(code, &[201])?;
                Err(transport_error())
            }
        }
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let mut response = self.response(
            "GET",
            self.url(&self.object_key(name)?)?,
            Vec::new(),
            &[],
            self.limits.objects.max_object_size_bytes,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 {
            return Ok(Fetch::NotArrived);
        }
        status(code, &[200])?;
        Ok(verify_fetched(name, response.bounded_bytes()?))
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let mut response = self.response(
            "GET",
            self.url(&self.object_key(name)?)?,
            Vec::new(),
            &[],
            self.limits.objects.max_object_size_bytes,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 {
            return Ok(false);
        }
        status(code, &[200])?;
        let copied = copy_fetched(name, &mut response, output, self.limits.objects);
        response.checked(copied)
    }
    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let url = self.url(&self.object_key(name)?)?;
        Ok(self.head(url, deadline)?.is_none())
    }
    fn supports_range(&self) -> bool {
        self.range_verified.load(Ordering::Acquire)
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        let Some(end_bytes) = offset_bytes.checked_add(length_bytes) else {
            return Ok(Fetch::NotArrived);
        };
        if length_bytes > self.limits.objects.max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: self.limits.objects.max_object_size_bytes,
            });
        }
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let url = self.url(&self.object_key(name)?)?;
        let Some(total_size_bytes) = self.head(url.clone(), deadline)? else {
            return Ok(Fetch::NotArrived);
        };
        if name
            .expected_content()
            .is_some_and(|(_, expected)| total_size_bytes != expected)
            || end_bytes > total_size_bytes
        {
            return Ok(Fetch::NotArrived);
        }
        if length_bytes == 0 {
            return Ok(Fetch::Found(Vec::new()));
        }
        if !self.supports_range() {
            let bytes = self.bytes(url, self.limits.objects.max_object_size_bytes, deadline)?;
            return match verify_fetched(name, bytes) {
                Fetch::Found(bytes) if end_bytes <= bytes.len() as u64 => Ok(Fetch::Found(
                    bytes[offset_bytes as usize..end_bytes as usize].to_vec(),
                )),
                _ => Ok(Fetch::NotArrived),
            };
        }
        let mut response = self.response(
            "GET",
            url,
            Vec::new(),
            &[("Range", format!("bytes={offset_bytes}-{}", end_bytes - 1))],
            length_bytes,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 || code == 416 {
            return Ok(Fetch::NotArrived);
        }
        status(code, &[206])?;
        if content_range(&response.response)
            != Some((offset_bytes, end_bytes - 1, total_size_bytes))
        {
            return Ok(Fetch::NotArrived);
        }
        let bytes = response.bounded_bytes()?;
        Ok(if bytes.len() as u64 == length_bytes {
            Fetch::Found(bytes)
        } else {
            Fetch::NotArrived
        })
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        validate_page_size(page_size)?;
        let layout = self.layout()?;
        let path_prefix = layout.path_prefix_of(prefix);
        let path_after =
            after.and_then(|value| crate::sync::object_store::path_cursor_after(layout, value));
        if prefix.len() > MAX_NAME_SIZE_BYTES
            || after.is_some_and(|value| value.len() > MAX_NAME_SIZE_BYTES)
        {
            return Err(ObjectStoreError::InvalidNamespace(
                "invalid WebDAV listing scope",
            ));
        }
        let empty = ObjectPage {
            entries: Vec::new(),
            next_after: None,
        };
        // Walk only below the deepest collection the prefix fully names.
        let base = path_prefix
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        if !base.is_empty() && !is_object_path(base) {
            return Ok(empty);
        }
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let selection = crate::sync::object_store::ListSelection {
            prefix: &path_prefix,
            after: path_after.as_deref(),
            name_prefix: prefix,
            name_after: after,
            layout,
            limit: page_size + 1,
        };
        let mut selected = BTreeMap::new();
        let mut pending = vec![base.to_owned()];
        let mut visited = 0usize;
        while let Some(directory) = pending.pop() {
            visited += 1;
            if visited > MAX_LISTING_COLLECTIONS_COUNT {
                return Err(ObjectStoreError::Transport(
                    "WebDAV listing collection budget exceeded",
                ));
            }
            let collection = if directory.is_empty() {
                self.base.clone()
            } else {
                self.url(&format!("{directory}/"))?
            };
            self.propfind(collection.clone(), deadline, |entry| {
                let child = listing::direct_child(&collection, &entry.href)?;
                if child.is_empty()
                    || (directory.is_empty()
                        && (format!("{child}/") == TEMPORARY_COLLECTION
                            || child == STORE_DESCRIPTOR_NAME))
                {
                    return Ok(());
                }
                let path = if directory.is_empty() {
                    child
                } else {
                    format!("{directory}/{child}")
                };
                // Names outside the object alphabet (another case, hidden
                // files, escapes) are not objects and are ignored.
                if !is_object_path(&path) {
                    return Ok(());
                }
                if entry.collection {
                    // Skip a collection whose names all precede the cursor.
                    if selection.may_descend(&format!("{path}/")) {
                        pending.push(path);
                    }
                    return Ok(());
                }
                if selection.selects(&path) {
                    let Some(name) = layout.name_of(&path) else {
                        return Ok(());
                    };
                    selected.insert(
                        path.clone(),
                        ObjectEntry {
                            name,
                            size_bytes: entry.size_bytes.ok_or_else(transport_error)?,
                        },
                    );
                    if selected.len() > page_size + 1 {
                        selected.pop_last();
                    }
                }
                Ok(())
            })?;
        }
        let has_more = selected.len() > page_size;
        if has_more {
            selected.pop_last();
        }
        let entries: Vec<_> = selected.into_values().collect();
        let next_after = if has_more {
            entries.last().map(|entry| entry.name.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            entries,
            next_after,
        })
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let response = self.response(
            "DELETE",
            self.url(&self.object_key(name)?)?,
            Vec::new(),
            &[],
            65536,
            deadline,
        )?;
        status(response.response.status().as_u16(), &[204, 404])
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let mut response = self.response(
            "GET",
            self.url(STORE_DESCRIPTOR_NAME)?,
            Vec::new(),
            &[],
            cipherfs::core::format::store_descriptor::MAX_STORE_DESCRIPTOR_BYTES as u64 + 1,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 {
            return Ok(None);
        }
        status(code, &[200])?;
        Ok(Some(response.bounded_bytes()?))
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        if self.is_closed() {
            return Err(CredentialError::Cancelled.into());
        }
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        self.verify_conditional_create(deadline)?;
        let response = self.response(
            "PUT",
            self.url(STORE_DESCRIPTOR_NAME)?,
            bytes.to_vec(),
            &[("If-None-Match", "*".into())],
            65536,
            deadline,
        )?;
        match response.response.status().as_u16() {
            201 => {
                let layout = cipherfs::core::format::StoreDescriptor::parse(bytes)
                    .map_err(|_| {
                        ObjectStoreError::InvalidConfiguration("invalid store descriptor")
                    })?
                    .layout();
                *self.layout_cache.lock().map_err(|_| transport_error())? = Some(layout);
                Ok(PutResult::Created)
            }
            412 => Ok(PutResult::AlreadyPresent),
            code => {
                status(code, &[201])?;
                Err(transport_error())
            }
        }
    }
}

impl WebDavObjectStore {
    fn propfind(
        &self,
        url: reqwest::Url,
        deadline: tokio::time::Instant,
        consume: impl FnMut(listing::DavEntry) -> ObjectStoreResult<()>,
    ) -> ObjectStoreResult<()> {
        let body = br#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getcontentlength/></D:prop></D:propfind>"#.to_vec();
        let mut response = self.response(
            "PROPFIND",
            url,
            body,
            &[
                ("Depth", "1".into()),
                ("Content-Type", "application/xml; charset=utf-8".into()),
            ],
            self.limits.max_listing_response_size_bytes,
            deadline,
        )?;
        let code = response.response.status().as_u16();
        if code == 404 {
            return Ok(());
        }
        status(code, &[207])?;
        let parsed = listing::parse(
            &mut response,
            self.limits.max_listing_entries_count,
            consume,
        );
        response.checked(parsed)
    }
}

#[cfg(test)]
#[path = "webdav/key_tests.rs"]
mod key_tests;

#[cfg(test)]
#[path = "webdav/layout_tests.rs"]
mod layout_tests;
