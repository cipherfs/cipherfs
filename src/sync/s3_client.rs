//! S3-compatible object store, compiled only with the `s3` feature.
//!
//! Plain PUT/GET/DELETE and ListObjectsV2 with StartAfter; no conditional
//! headers, ETags or read-after-write consistency are required. Object keys
//! are `<prefix>/<object name>`.

use crate::sync::credentials::{
    CredentialContext, CredentialError, CredentialRequest, S3Credentials, StaticCredentialProvider,
};
use crate::sync::object_store::{
    Fetch, ObjectEntry, ObjectName, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, copy_fetched, read_payload, validate_page_size, verify_fetched,
};
use crate::sync::s3::S3Config;
use cipherfs::core::StoreId;
use cipherfs::core::storage::StoreLocation;
use s3::Region;
use s3::command::Command;
use s3::creds::Credentials;
use s3::error::S3Error;
use s3::request::{Request, blocking::AttoRequest};
use s3::serde_types::ListBucketResult;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const MAX_LIST_RESPONSE_SIZE_BYTES: u64 = 1024 * 1024;
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(1);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);

// Keep this runtime alive: dropping a request never waits for a platform DNS
// resolver, and resolver work owns no Vault or caller output references.
fn network_runtime() -> ObjectStoreResult<&'static tokio::runtime::Runtime> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, std::io::Error>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(|_| ObjectStoreError::Transport("could not initialize HTTP runtime"))
}

fn block_network<T: Send>(
    operation: impl std::future::Future<Output = T> + Send,
) -> ObjectStoreResult<T> {
    let runtime = network_runtime()?;
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| runtime.block_on(operation)))
        }
        Ok(_) => std::thread::scope(|scope| {
            scope
                .spawn(|| runtime.block_on(operation))
                .join()
                .map_err(|_| ObjectStoreError::Transport("HTTP worker stopped"))
        }),
        Err(_) => Ok(runtime.block_on(operation)),
    }
}

/// Rejects oversized responses as they arrive, even without Content-Length.
struct BoundedPayload {
    payload: Vec<u8>,
    max_object_size_bytes: u64,
    exceeded: bool,
}

impl Write for BoundedPayload {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.max_object_size_bytes - self.payload.len() as u64 {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "object size limit exceeded",
            ));
        }
        self.payload.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct Bucket {
    // Anonymous metadata only: never install signing credentials here.
    inner: s3::Bucket,
    credential_request: CredentialRequest,
    credentials: CredentialContext,
    client: reqwest::Client,
    available: AtomicBool,
    cancel: tokio::sync::watch::Sender<bool>,
}

/// A synchronous Read facade over cancellable async HTTP. Every body chunk
/// resets the idle timer, while the original total transfer limit remains.
struct HttpBody<'a> {
    response: reqwest::Response,
    available: &'a AtomicBool,
    cancel: tokio::sync::watch::Receiver<bool>,
    deadline: tokio::time::Instant,
    buffered: Vec<u8>,
    offset_bytes: usize,
    transport_failed: bool,
}

impl Read for HttpBody<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        while self.offset_bytes == self.buffered.len() {
            if *self.cancel.borrow() {
                self.transport_failed = true;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "HTTP request cancelled",
                ));
            }
            let result = block_network(async {
                tokio::select! {
                    biased;
                    _ = self.cancel.changed() => Err(()),
                    result = tokio::time::timeout_at(self.deadline,
                        tokio::time::timeout(PROGRESS_TIMEOUT, self.response.chunk())) => {
                        result.map_err(|_| ()).and_then(|result| result.map_err(|_| ()))
                            .and_then(|result| result.map_err(|_| ()))
                    }
                }
            });
            match result {
                Ok(Ok(Some(bytes))) => {
                    self.buffered = bytes.to_vec();
                    self.offset_bytes = 0;
                }
                Ok(Ok(None)) => {
                    self.available.store(true, Ordering::Release);
                    return Ok(0);
                }
                _ => {
                    self.available.store(false, Ordering::Release);
                    self.transport_failed = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "HTTP source made no progress",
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
        if self.transport_failed {
            Err(ObjectStoreError::Transport("S3 source unavailable"))
        } else {
            result
        }
    }
}

impl Bucket {
    fn response<'a>(
        &'a self,
        anonymous_template: &s3::Bucket,
        key: &str,
        command: Command<'_>,
    ) -> ObjectStoreResult<HttpBody<'a>> {
        self.response_with_client(anonymous_template, key, command, &self.client)
    }
    fn response_with_client<'a>(
        &'a self,
        anonymous_template: &s3::Bucket,
        key: &str,
        command: Command<'_>,
        client: &reqwest::Client,
    ) -> ObjectStoreResult<HttpBody<'a>> {
        let mut cancel = self.cancel.subscribe();
        if *cancel.borrow() {
            return Err(ObjectStoreError::Transport("S3 request cancelled"));
        }
        // Resolve each HTTP request, including listing pages and retries.
        // No vendor signing Arc is installed in a persistent/scoped template.
        let outgoing = (|| -> ObjectStoreResult<_> {
            let credentials = self.credentials.resolve(&self.credential_request)?;
            let signing_bucket = independent_signer(anonymous_template, &credentials)?;
            let request =
                AttoRequest::new(&signing_bucket, key, command.clone()).map_err(transport_error)?;
            let url = request.url().map_err(transport_error)?;
            let headers = request.headers().map_err(transport_error)?;
            let method = reqwest::Method::from_bytes(command.http_verb().to_string().as_bytes())
                .map_err(|_| ObjectStoreError::Transport("invalid HTTP method"))?;
            let first_response_timeout =
                if matches!(method, reqwest::Method::PUT | reqwest::Method::POST) {
                    TRANSFER_TIMEOUT
                } else {
                    PROGRESS_TIMEOUT
                };
            let mut outgoing = client
                .request(method, url.as_str())
                .body(request.request_body().map_err(transport_error)?);
            for (name, value) in &headers {
                outgoing = outgoing.header(name.as_str(), value.as_bytes());
            }
            // Guard, signer and AttoRequest end before the network wait. The
            // outgoing signed HTTP headers retain request-local vendor copies.
            Ok((outgoing, first_response_timeout))
        })();
        let (outgoing, first_response_timeout) = match outgoing {
            Ok(outgoing) => outgoing,
            Err(error) => {
                self.available.store(false, Ordering::Release);
                return Err(error);
            }
        };
        if self.credentials.is_closed() {
            self.available.store(false, Ordering::Release);
            return Err(CredentialError::Cancelled.into());
        }
        if *cancel.borrow() {
            return Err(ObjectStoreError::Transport("S3 request cancelled"));
        }
        let deadline = tokio::time::Instant::now() + TRANSFER_TIMEOUT;
        let response = block_network(async {
            tokio::select! {
                biased;
                _ = cancel.changed() => Err(ObjectStoreError::Transport("S3 request cancelled")),
                result = tokio::time::timeout_at(deadline, tokio::time::timeout(first_response_timeout, outgoing.send())) => {
                    result.map_err(|_| ObjectStoreError::Transport("S3 request timed out"))?
                        .map_err(|_| ObjectStoreError::Transport("S3 response timed out"))?
                        .map_err(|_| ObjectStoreError::Transport("S3 request failed"))
                }
            }
        })?;
        let response = match response {
            Ok(response) => {
                if matches!(response.status().as_u16(), 401 | 403) {
                    self.available.store(false, Ordering::Release);
                } else if response.content_length() == Some(0) {
                    self.available.store(true, Ordering::Release);
                }
                response
            }
            Err(error) => {
                self.available.store(false, Ordering::Release);
                return Err(error);
            }
        };
        Ok(HttpBody {
            response,
            available: &self.available,
            cancel,
            deadline,
            buffered: Vec::new(),
            offset_bytes: 0,
            transport_failed: false,
        })
    }
}

// Fresh constructor creates an independent credentials Arc. Never clone a
// signed Bucket or call set_credentials on the persistent anonymous template.
fn independent_signer(
    template: &s3::Bucket,
    credentials: &S3Credentials,
) -> ObjectStoreResult<s3::Bucket> {
    let time_epoch_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CredentialError::Unavailable)?
        .as_secs();
    credentials.validate_at_epoch_s(time_epoch_s)?;
    // None required keys enable the vendor default chain; always pass Some.
    let vendor_credentials = Credentials::new(
        Some(credentials.access_key_secret()),
        Some(credentials.secret_key_secret()),
        None,
        credentials.session_token_secret(),
        None,
    )
    .map_err(|_| CredentialError::Invalid)?;
    let mut signer = *s3::Bucket::new(&template.name, template.region.clone(), vendor_credentials)
        .map_err(transport_error)?;
    signer.set_path_style();
    signer.extra_headers = template.extra_headers.clone();
    signer.extra_query = template.extra_query.clone();
    signer.set_request_timeout(template.request_timeout());
    Ok(signer)
}

/// Reject ambiguous prefixes instead of normalizing them into another namespace.
pub(in crate::sync) fn canonical_prefix(prefix: Option<&str>) -> ObjectStoreResult<String> {
    let prefix = prefix.unwrap_or("");
    if prefix.len() > 512 {
        return Err(ObjectStoreError::InvalidConfiguration(
            "S3 prefix exceeds 512 bytes",
        ));
    }
    if !prefix.is_empty() {
        validate_key(prefix)?;
    }
    Ok(prefix.to_owned())
}

fn validate_key(key: &str) -> ObjectStoreResult<()> {
    if key.is_empty()
        || key.len() > 1024
        || key.split('/').any(|segment| {
            segment.is_empty()
                || segment == "."
                || segment == ".."
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        return Err(ObjectStoreError::InvalidNamespace(
            "S3 key is not canonical",
        ));
    }
    Ok(())
}

pub(in crate::sync) fn scoped_prefix(config: &S3Config) -> ObjectStoreResult<String> {
    let prefix = canonical_prefix(config.prefix.as_deref())?;
    Ok(if prefix.is_empty() {
        prefix
    } else {
        format!("{prefix}/")
    })
}

fn transport_error(error: S3Error) -> ObjectStoreError {
    match error {
        S3Error::HttpFailWithBody(status_code, _) => ObjectStoreError::HttpStatus { status_code },
        // Provider strings may contain credentials or endpoint URLs; do not expose them.
        _ => ObjectStoreError::Transport("S3 request failed"),
    }
}

fn expect_status(status_code: u16, expected: &[u16]) -> ObjectStoreResult<()> {
    if expected.contains(&status_code) {
        Ok(())
    } else {
        Err(ObjectStoreError::HttpStatus { status_code })
    }
}

fn build_anonymous_bucket(config: &S3Config) -> ObjectStoreResult<s3::Bucket> {
    canonical_prefix(config.prefix.as_deref())?;
    if config.bucket.is_empty()
        || config.bucket.len() > 255
        || !config
            .bucket
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || config.region.is_empty()
    {
        return Err(ObjectStoreError::InvalidConfiguration(
            "S3 bucket and region are required",
        ));
    }
    let region = if let Some(endpoint) = &config.endpoint {
        let endpoint_url = reqwest::Url::parse(endpoint)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid S3 endpoint URL"))?;
        if !matches!(endpoint_url.scheme(), "http" | "https")
            || endpoint_url.host_str().is_none()
            || !endpoint_url.username().is_empty()
            || endpoint_url.password().is_some()
            || endpoint_url.query().is_some()
            || endpoint_url.fragment().is_some()
            || endpoint_url.path() != "/"
            || (config.use_tls && endpoint_url.scheme() != "https")
        {
            return Err(ObjectStoreError::InvalidConfiguration(
                "S3 endpoint must be an HTTP(S) origin consistent with use_tls",
            ));
        }
        Region::Custom {
            region: config.region.clone(),
            endpoint: endpoint.clone(),
        }
    } else {
        if !config.use_tls {
            return Err(ObjectStoreError::InvalidConfiguration(
                "an explicit HTTP endpoint is required when use_tls is false",
            ));
        }
        config
            .region
            .parse()
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid S3 region"))?
    };
    let anonymous = Credentials::anonymous()
        .map_err(|_| ObjectStoreError::Transport("could not initialize anonymous S3 template"))?;
    let mut bucket =
        *s3::Bucket::new(&config.bucket, region, anonymous).map_err(transport_error)?;
    bucket.set_path_style();
    Ok(bucket)
}

/// Validate complete public metadata before any application provider callback.
pub(in crate::sync) fn validate_s3_location(location: &StoreLocation) -> ObjectStoreResult<()> {
    build_anonymous_bucket(&S3Config::from_location(location)?).map(|_| ())
}

fn build_bucket(
    config: &S3Config,
    credential_request: CredentialRequest,
    credentials: CredentialContext,
) -> ObjectStoreResult<Bucket> {
    let inner = build_anonymous_bucket(config)?;
    // Initial availability chooses immediate open versus background deferral.
    // No value is retained; every actual HTTP operation resolves a fresh guard.
    drop(credentials.resolve(&credential_request)?);
    Ok(Bucket {
        inner,
        credential_request,
        credentials,
        client: reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config()?)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ObjectStoreError::Transport("could not initialize HTTP client"))?,
        available: AtomicBool::new(true),
        cancel: tokio::sync::watch::channel(false).0,
    })
}

fn download_bounded(
    bucket: &Bucket,
    signing_bucket: &s3::Bucket,
    key: &str,
    limits: ObjectStoreLimits,
) -> ObjectStoreResult<Option<Vec<u8>>> {
    let mut output = BoundedPayload {
        payload: Vec::new(),
        max_object_size_bytes: limits.max_object_size_bytes,
        exceeded: false,
    };
    let mut response = bucket.response(signing_bucket, key, Command::GetObject)?;
    let status_code = response.response.status().as_u16();
    if status_code == 404 {
        return Ok(None);
    }
    expect_status(status_code, &[200])?;
    let copy = std::io::copy(&mut response, &mut output).map_err(ObjectStoreError::from);
    if output.exceeded {
        return Err(ObjectStoreError::ObjectTooLarge {
            max_object_size_bytes: limits.max_object_size_bytes,
        });
    }
    response.checked(copy)?;
    Ok(Some(output.payload))
}

/// Immutable named objects in an S3-compatible bucket.
///
/// Schedule blocking network calls outside an async executor's core threads.
pub struct S3ObjectStore {
    bucket: Bucket,
    namespace: String,
    limits: ObjectStoreLimits,
    layout_cache: Arc<Mutex<Option<cipherfs::core::index::store_layout::StoreLayout>>>,
}

impl S3ObjectStore {
    /// Credentials from the config only; no ENV or vendor default-chain fallback.
    pub fn new(config: &S3Config, limits: ObjectStoreLimits) -> ObjectStoreResult<Self> {
        Self::new_with_session_token(config, None, limits)
    }

    /// Explicit transient session token. The caller owns its config and token
    /// input copies; only the adapter's new Rust copies are zeroizing guards.
    pub fn new_with_session_token(
        config: &S3Config,
        session_token_secret: Option<&str>,
        limits: ObjectStoreLimits,
    ) -> ObjectStoreResult<Self> {
        let limits = limits.validate()?;
        let namespace = scoped_prefix(config)?;
        drop(build_anonymous_bucket(config)?);
        if config.access_key.is_empty() || config.secret_key.is_empty() {
            return Err(ObjectStoreError::InvalidConfiguration(
                "S3 bucket, region, and credentials are required",
            ));
        }
        let request = CredentialRequest::new(None, config.location())?;
        let provider = StaticCredentialProvider::new(
            request.clone(),
            config.guarded_credentials(session_token_secret)?,
        )?;
        let credentials = CredentialContext::new(Arc::new(provider));
        let bucket = build_bucket(config, request, credentials)?;
        Ok(Self {
            bucket,
            namespace,
            limits,
            layout_cache: Arc::new(Mutex::new(None)),
        })
    }

    /// Use credentials from the config within the owner's existing
    /// revocation state. Dropping this temporary override never closes the owner.
    pub fn new_with_explicit_config_in_context(
        config: &S3Config,
        session_token_secret: Option<&str>,
        credentials: CredentialContext,
        limits: ObjectStoreLimits,
    ) -> ObjectStoreResult<Self> {
        let limits = limits.validate()?;
        let namespace = scoped_prefix(config)?;
        drop(build_anonymous_bucket(config)?);
        let request = CredentialRequest::new(None, config.location())?;
        let scope = credentials.with_static_credentials_override(
            request.clone(),
            config.guarded_credentials(session_token_secret)?,
        )?;
        let bucket = build_bucket(config, request, scope)?;
        Ok(Self {
            bucket,
            namespace,
            limits,
            layout_cache: Arc::new(Mutex::new(None)),
        })
    }

    /// Use the owner's existing context and complete identity/location binding.
    pub fn new_with_credential_context(
        location: &StoreLocation,
        store_id: Option<StoreId>,
        credentials: CredentialContext,
        limits: ObjectStoreLimits,
    ) -> ObjectStoreResult<Self> {
        let limits = limits.validate()?;
        let config = S3Config::from_location(location)?;
        let namespace = scoped_prefix(&config)?;
        let request = CredentialRequest::new(store_id, location.clone())?;
        let bucket = build_bucket(&config, request, credentials)?;
        Ok(Self {
            bucket,
            namespace,
            limits,
            layout_cache: Arc::new(Mutex::new(None)),
        })
    }

    fn key(&self, name: &str) -> String {
        format!("{}{name}", self.namespace)
    }

    fn object_key(&self, name: &ObjectName) -> ObjectStoreResult<String> {
        let path = self
            .layout()?
            .path_of(&name.to_string())
            .ok_or(ObjectStoreError::Integrity)?;
        Ok(self.key(&path))
    }

    /// Probe only a cryptographically random, confirmed absent key. No PUT or
    /// application-object DELETE is performed. A versioned service can still
    /// create a delete marker when an unrestricted account permits the probe.
    pub fn check_writer_permissions(
        &self,
    ) -> ObjectStoreResult<crate::sync::stores::WriterPermissionReport> {
        use rand::TryRng;
        let request = self.bucket.credential_request.clone();
        // Pin one admitted credential snapshot across all probe requests, while
        // retaining the owner's close/revocation generation and cancellation.
        let secret = self.bucket.credentials.resolve(&request)?;
        let scope = self
            .bucket
            .credentials
            .with_static_credentials_override(request.clone(), secret)?;
        let probe = Self::new_with_credential_context(
            &request.location,
            request.store_id,
            scope,
            self.limits,
        )?;
        let mut nonce = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| ObjectStoreError::Transport("Permission probe randomness unavailable"))?;
        let key = probe.key(&format!(".cipherfs-permissions/{}", hex::encode(nonce)));
        list_page_bounded(&probe.bucket, &probe.namespace, None, 1)?;
        let head = probe
            .bucket
            .response(&probe.bucket.inner, &key, Command::HeadObject)?;
        expect_status(head.response.status().as_u16(), &[404])?;
        drop(head);
        let response = probe
            .bucket
            .response(&probe.bucket.inner, &key, Command::DeleteObject)?;
        let status_code = response.response.status().as_u16();
        let delete_denied = match status_code {
            200 | 204 => false,
            403 => {
                let mut body = Vec::new();
                response
                    .take(64 * 1024 + 1)
                    .read_to_end(&mut body)
                    .map_err(|_| ObjectStoreError::Transport("Permission probe response failed"))?;
                #[derive(serde::Deserialize)]
                struct Failure {
                    #[serde(rename = "Code")]
                    code: String,
                }
                let denied = body.len() <= 64 * 1024
                    && quick_xml::de::from_reader::<_, Failure>(body.as_slice())
                        .is_ok_and(|failure| failure.code == "AccessDenied");
                if !denied {
                    return Err(ObjectStoreError::HttpStatus { status_code });
                }
                true
            }
            _ => return Err(ObjectStoreError::HttpStatus { status_code }),
        };
        // A revoked or expired identity must not be mistaken for delete denial.
        list_page_bounded(&probe.bucket, &probe.namespace, None, 1)?;
        Ok(crate::sync::stores::WriterPermissionReport { delete_denied })
    }
}

impl ObjectStore for S3ObjectStore {
    fn reclaimer_transport(
        &self,
        reference: &cipherfs::core::storage::CredentialReference,
    ) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
        let request = self.bucket.credential_request.clone();
        let credentials = self
            .bucket
            .credentials
            .with_reclaimer_reference(request.clone(), reference.clone())?;
        Ok(Arc::new(Self::new_with_credential_context(
            &request.location,
            request.store_id,
            credentials,
            self.limits,
        )?))
    }
    fn layout(&self) -> ObjectStoreResult<cipherfs::core::index::store_layout::StoreLayout> {
        if let Some(layout) = *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))?
        {
            return Ok(layout);
        }
        let Some(bytes) = self.read_descriptor()? else {
            return Ok(Default::default());
        };
        let layout = cipherfs::core::format::StoreDescriptor::parse(&bytes)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid store descriptor"))?
            .layout();
        *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))? =
            Some(layout);
        Ok(layout)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.limits
    }

    fn content_available(&self) -> bool {
        self.bucket.available.load(Ordering::Acquire)
            && !*self.bucket.cancel.borrow()
            && !self.bucket.credentials.is_closed()
    }

    fn is_closed(&self) -> bool {
        *self.bucket.cancel.borrow() || self.bucket.credentials.is_closed()
    }

    fn scoped_transport(&self) -> Option<Arc<dyn ObjectStore>> {
        Some(Arc::new(Self {
            bucket: Bucket {
                inner: self.bucket.inner.clone(),
                credential_request: self.bucket.credential_request.clone(),
                credentials: self.bucket.credentials.clone(),
                client: self.bucket.client.clone(),
                available: AtomicBool::new(true),
                cancel: tokio::sync::watch::channel(false).0,
            },
            namespace: self.namespace.clone(),
            limits: self.limits,
            layout_cache: self.layout_cache.clone(),
        }))
    }

    fn cancel_pending(&self) {
        self.bucket.cancel.send_replace(true);
    }

    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        // Names are content-addressed: writing the same name twice writes the
        // same bytes, so no conditional request is needed.
        let payload = read_payload(name, payload, self.limits)?;
        let response = self.bucket.response(
            &self.bucket.inner,
            &self.object_key(name)?,
            Command::PutObject {
                content: &payload,
                content_type: "application/octet-stream",
                custom_headers: None,
                multipart: None,
            },
        )?;
        let status_code = response.response.status().as_u16();
        expect_status(status_code, &[200, 201, 204])?;
        Ok(PutResult::Created)
    }

    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        Ok(
            match download_bounded(
                &self.bucket,
                &self.bucket.inner,
                &self.object_key(name)?,
                self.limits,
            )? {
                Some(payload) => verify_fetched(name, payload),
                None => Fetch::NotArrived,
            },
        )
    }

    fn get_range(
        &self,
        name: &ObjectName,
        offset_bytes: u64,
        length_bytes: u64,
    ) -> ObjectStoreResult<Fetch> {
        if length_bytes > self.limits.max_object_size_bytes {
            return Err(ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: self.limits.max_object_size_bytes,
            });
        }
        let expected = name.expected_content().map(|(_, len)| len);
        let Some(end) = offset_bytes.checked_add(length_bytes) else {
            return Ok(Fetch::NotArrived);
        };
        if length_bytes == 0 || expected.is_some_and(|len| end > len) {
            return Ok(Fetch::NotArrived);
        }
        // The SDK's collecting range API can retain a whole pack when a
        // server ignores Range. Use its signed request with a streaming body.
        let key = self.object_key(name)?;
        let mut response = self.bucket.response(
            &self.bucket.inner,
            &key,
            Command::GetObjectRange {
                start: offset_bytes,
                end: Some(end - 1),
            },
        )?;
        match response.response.status().as_u16() {
            206 => {
                let total = response.response.headers().iter().find_map(|(key, value)| {
                    key.as_str()
                        .eq_ignore_ascii_case("content-range")
                        .then(|| value.to_str().ok()?.rsplit_once('/'))
                        .flatten()
                        .and_then(|(_, total)| total.trim().parse::<u64>().ok())
                });
                if expected.is_some_and(|len| total.is_some_and(|total| total != len)) {
                    return Ok(Fetch::NotArrived);
                }
                let mut body = vec![0; length_bytes as usize];
                match response.read_exact(&mut body) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(Fetch::NotArrived);
                    }
                    Err(error) => return response.checked(Err(error.into())),
                }
                let trailing = response.read(&mut [0]);
                if response.checked(trailing.map_err(ObjectStoreError::from))? != 0 {
                    return Ok(Fetch::NotArrived);
                }
                Ok(Fetch::Found(body))
            }
            200 => {
                let mut file = tempfile::tempfile()?;
                let copied = copy_fetched(name, &mut response, &mut file, self.limits);
                if !response.checked(copied)? {
                    return Ok(Fetch::NotArrived);
                }
                file.seek(SeekFrom::Start(offset_bytes))?;
                let mut body = vec![0; length_bytes as usize];
                file.read_exact(&mut body)?;
                Ok(Fetch::Found(body))
            }
            404 | 416 => Ok(Fetch::NotArrived),
            status_code => Err(ObjectStoreError::HttpStatus { status_code }),
        }
    }

    fn confirms_absent(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        let key = self.object_key(name)?;
        let head = self
            .bucket
            .response(&self.bucket.inner, &key, Command::HeadObject)?;
        let status_code = head.response.status().as_u16();
        expect_status(status_code, &[200, 404])?;
        Ok(status_code == 404)
    }

    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        let key = self.object_key(name)?;
        let mut response = self
            .bucket
            .response(&self.bucket.inner, &key, Command::GetObject)?;
        let status_code = response.response.status().as_u16();
        if status_code == 404 {
            return Ok(false);
        }
        expect_status(status_code, &[200])?;
        let result = copy_fetched(name, &mut response, output, self.limits);
        response.checked(result)
    }

    fn supports_range(&self) -> bool {
        true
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
        let full_prefix = self.key(&path_prefix);
        let mut cursor = after
            .and_then(|name| crate::sync::object_store::path_cursor_after(layout, name))
            .map(|path| self.key(&path));
        let mut entries = Vec::with_capacity(page_size);
        loop {
            let result = list_page_bounded(
                &self.bucket,
                &full_prefix,
                cursor.clone(),
                page_size - entries.len(),
            )?;
            let mut last_physical = None;
            let mut previous_key = cursor.clone();
            for object in result.contents {
                if previous_key
                    .as_ref()
                    .is_some_and(|previous| object.key <= *previous)
                {
                    return Err(ObjectStoreError::Transport(
                        "S3 listing is not strictly ordered after the cursor",
                    ));
                }
                previous_key = Some(object.key.clone());
                let physical = object
                    .key
                    .strip_prefix(&self.namespace)
                    .filter(|path| path.starts_with(&path_prefix))
                    .ok_or(ObjectStoreError::InvalidNamespace(
                        "listed S3 key escapes its prefix",
                    ))?;
                last_physical = Some(object.key.clone());
                if let Some(name) = layout.name_of(physical) {
                    if name.starts_with(prefix)
                        && after.is_none_or(|after| name.as_str() > after)
                        && name != crate::sync::object_store::STORE_DESCRIPTOR_NAME
                    {
                        entries.push(ObjectEntry {
                            name,
                            size_bytes: object.size,
                        });
                    }
                }
            }
            if entries.len() == page_size || !result.is_truncated {
                let next_after = result
                    .is_truncated
                    .then(|| entries.last().map(|entry| entry.name.clone()))
                    .flatten();
                return Ok(ObjectPage {
                    entries,
                    next_after,
                });
            }
            cursor = Some(last_physical.ok_or(ObjectStoreError::Transport(
                "truncated S3 page contains no objects",
            ))?);
        }
    }

    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        let response = self.bucket.response(
            &self.bucket.inner,
            &self.object_key(name)?,
            Command::DeleteObject,
        )?;
        let status_code = response.response.status().as_u16();
        expect_status(status_code, &[200, 204, 404])
    }

    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        let bytes = download_bounded(
            &self.bucket,
            &self.bucket.inner,
            &self.key(crate::sync::object_store::STORE_DESCRIPTOR_NAME),
            ObjectStoreLimits {
                max_object_size_bytes:
                    cipherfs::core::format::store_descriptor::MAX_STORE_DESCRIPTOR_BYTES as u64 + 1,
            },
        )?;
        if let Some(descriptor) = bytes
            .as_deref()
            .and_then(|bytes| cipherfs::core::format::StoreDescriptor::parse(bytes).ok())
        {
            *self
                .layout_cache
                .lock()
                .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))? =
                Some(descriptor.layout());
        }
        Ok(bytes)
    }

    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        // S3 has no portable create-once. Automatic creation uses the
        // vault's default layout, and the caller reads back the winning bytes.
        if self.read_descriptor()?.is_some() {
            return Ok(PutResult::AlreadyPresent);
        }
        let response = self.bucket.response(
            &self.bucket.inner,
            &self.key(crate::sync::object_store::STORE_DESCRIPTOR_NAME),
            Command::PutObject {
                content: bytes,
                content_type: "application/json",
                custom_headers: None,
                multipart: None,
            },
        )?;
        expect_status(response.response.status().as_u16(), &[200, 201, 204])?;
        let layout = cipherfs::core::format::StoreDescriptor::parse(bytes)
            .map_err(|_| ObjectStoreError::InvalidConfiguration("invalid store descriptor"))?
            .layout();
        *self
            .layout_cache
            .lock()
            .map_err(|_| ObjectStoreError::Transport("store layout cache poisoned"))? =
            Some(layout);
        Ok(PutResult::Created)
    }
}

fn list_page_bounded(
    bucket: &Bucket,
    prefix: &str,
    start_after: Option<String>,
    page_size: usize,
) -> ObjectStoreResult<ListBucketResult> {
    // Bucket::list_page collects its whole response. The same ListObjectsV2 query via
    // public extra-query APIs preserves SigV4 and lets the writer bound the actual body.
    let mut listing_bucket = bucket.inner.clone();
    listing_bucket.add_query("list-type", "2");
    listing_bucket.add_query("prefix", prefix);
    listing_bucket.add_query("max-keys", &page_size.to_string());
    if let Some(start_after) = start_after {
        listing_bucket.add_query("start-after", &start_after);
    }
    let payload = download_bounded(
        bucket,
        &listing_bucket,
        "/",
        ObjectStoreLimits {
            max_object_size_bytes: MAX_LIST_RESPONSE_SIZE_BYTES,
        },
    )?
    .ok_or(ObjectStoreError::Transport("S3 bucket does not exist"))?;
    // The SDK defaults a missing IsTruncated to false. Require it explicitly so a malformed
    // response cannot falsely mark an incomplete enumeration as complete.
    #[derive(serde::Deserialize)]
    struct RequiredTruncation {
        #[serde(rename = "IsTruncated")]
        value: String,
    }
    let truncation: RequiredTruncation = quick_xml::de::from_reader(payload.as_slice())
        .map_err(|_| ObjectStoreError::Transport("S3 list XML lacks IsTruncated"))?;
    if !matches!(truncation.value.as_str(), "true" | "false") {
        return Err(ObjectStoreError::Transport(
            "invalid S3 list truncation flag",
        ));
    }
    let result: ListBucketResult = quick_xml::de::from_reader(payload.as_slice())
        .map_err(|_| ObjectStoreError::Transport("invalid S3 list XML"))?;
    if result.name != bucket.inner.name()
        || result.prefix.as_deref() != Some(prefix)
        || result.encoding_type.is_some()
        || result.contents.len() > page_size
        || result
            .common_prefixes
            .as_ref()
            .is_some_and(|values| !values.is_empty())
    {
        return Err(ObjectStoreError::Transport(
            "S3 list exceeds its requested page boundary",
        ));
    }
    Ok(result)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant};

    fn response(status_code: u16, body: &[u8], extra_headers: &str) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status_code} fixture\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
            body.len()
        ).into_bytes();
        response.extend_from_slice(body);
        response
    }

    /// Exercises the actual rust-s3 HTTP adapter against a deterministic loopback peer.
    fn fixture(
        responses: Vec<Vec<u8>>,
        max_object_size_bytes: u64,
    ) -> (S3ObjectStore, thread::JoinHandle<Vec<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(2))
                        }
                        Err(error) => {
                            panic!("fixture did not receive its expected request: {error}")
                        }
                    }
                };
                // BSD sockets inherit the listener's non-blocking mode.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                let header_end = loop {
                    let count = stream.read(&mut buffer).unwrap();
                    assert_ne!(count, 0, "request ended before its headers");
                    request.extend_from_slice(&buffer[..count]);
                    assert!(request.len() <= 64 * 1024);
                    if let Some(offset) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break offset + 4;
                    }
                };
                let header = std::str::from_utf8(&request[..header_end]).unwrap();
                let size_bytes: usize = header
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                while request.len() < header_end + size_bytes {
                    let count = stream.read(&mut buffer).unwrap();
                    assert_ne!(count, 0, "request body was truncated");
                    request.extend_from_slice(&buffer[..count]);
                    assert!(request.len() <= 64 * 1024);
                }
                requests.push(request);
                // Oversized/truncated-response tests may close the connection early.
                let _ = stream.write_all(&response);
            }
            requests
        });
        let config = S3Config {
            bucket: "test-bucket".to_owned(),
            access_key: "fixture-key".to_owned(),
            secret_key: "fixture-secret".to_owned(),
            endpoint: Some(format!("http://{address}")),
            prefix: Some("vault".to_owned()),
            use_tls: false,
            ..Default::default()
        };
        let mut store = S3ObjectStore::new(
            &config,
            ObjectStoreLimits {
                max_object_size_bytes,
            },
        )
        .unwrap();
        // Most loopback cases exercise object requests independently of
        // descriptor discovery; the dedicated layout case covers discovery.
        *store.layout_cache.lock().unwrap() = Some(Default::default());
        store
            .bucket
            .inner
            .set_request_timeout(Some(Duration::from_secs(2)));
        (store, server)
    }

    fn list_xml(prefix: &str, names: &[(&str, u64)], truncated: bool) -> Vec<u8> {
        let contents: String = names.iter().map(|(name, size_bytes)| format!(
            "<Contents><Key>vault/{name}</Key><LastModified>2026-10-04T00:00:00Z</LastModified><Size>{size_bytes}</Size></Contents>"
        )).collect();
        format!("<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>test-bucket</Name><Prefix>{prefix}</Prefix><IsTruncated>{truncated}</IsTruncated>{contents}</ListBucketResult>").into_bytes()
    }

    fn segment(payload: &[u8]) -> ObjectName {
        ObjectName::Segment {
            device: cipherfs::core::index::DeviceId([7; 32]),
            seq: 1,
            hash: *blake3::hash(payload).as_bytes(),
            len: payload.len() as u64,
        }
    }

    #[test]
    fn prefixes_have_strict_component_boundaries() {
        for invalid in [
            "/vault",
            "vault/",
            "vault//next",
            "vault/../next",
            "vault\\next",
            "vault%2fnext",
            ".",
            "..",
        ] {
            assert!(canonical_prefix(Some(invalid)).is_err());
        }
        let config = S3Config {
            prefix: Some("vault".to_owned()),
            ..Default::default()
        };
        assert_eq!(scoped_prefix(&config).unwrap(), "vault/");
    }

    #[test]
    fn http_failures_cannot_be_success() {
        for status_code in [301, 400, 403, 404, 409, 412, 500] {
            assert!(expect_status(status_code, &[200]).is_err());
        }
        assert!(expect_status(200, &[200]).is_ok());
    }

    #[test]
    fn writer_permission_probe_distinguishes_denied_allowed_and_invalid_authentication() {
        for (status, body, expected) in [
            (
                403,
                b"<Error><Code>AccessDenied</Code></Error>".as_slice(),
                Some(true),
            ),
            (204, b"".as_slice(), Some(false)),
            (
                403,
                b"<Error><Code>InvalidAccessKeyId</Code></Error>".as_slice(),
                None,
            ),
            (
                403,
                b"<Error><Code>ExpiredToken</Code></Error>".as_slice(),
                None,
            ),
            (403, b"<html>proxy denied</html>".as_slice(), None),
            (500, b"".as_slice(), None),
        ] {
            let mut responses = vec![
                response(200, &list_xml("vault/", &[], false), ""),
                response(404, b"", ""),
                response(status, body, ""),
            ];
            if expected.is_some() {
                responses.push(response(200, &list_xml("vault/", &[], false), ""));
            }
            let (store, server) = fixture(responses, 1024);
            let result = store.check_writer_permissions();
            match expected {
                Some(delete_denied) => assert_eq!(result.unwrap().delete_denied, delete_denied),
                None => assert!(result.is_err()),
            }
            let requests = server.join().unwrap();
            assert_eq!(requests.len(), if expected.is_some() { 4 } else { 3 });
            let head = String::from_utf8_lossy(&requests[1]);
            let delete = String::from_utf8_lossy(&requests[2]);
            let head_path = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            let delete_path = delete
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap();
            assert!(head.starts_with("HEAD "));
            assert!(delete.starts_with("DELETE "));
            assert_eq!(head_path, delete_path);
            assert!(head_path.contains("/vault/.cipherfs-permissions/"));
            assert_eq!(head_path.rsplit('/').next().unwrap().len(), 64);
            assert!(requests.iter().all(|request| !request.starts_with(b"PUT ")));
        }
    }

    #[test]
    fn reclaimer_permission_probe_uses_only_the_reclaimer_reference() {
        struct Provider;
        impl crate::sync::credentials::CredentialProvider for Provider {
            fn s3_credentials(
                &self,
                _: &CredentialRequest,
            ) -> crate::sync::credentials::CredentialResult<S3Credentials> {
                Err(crate::sync::credentials::CredentialError::Missing)
            }
            fn s3_credentials_for_reference(
                &self,
                _: &CredentialRequest,
                reference: &cipherfs::core::storage::CredentialReference,
            ) -> crate::sync::credentials::CredentialResult<S3Credentials> {
                assert_eq!(reference.name, "reclaimer");
                S3Credentials::from_secret_bytes(b"reclaimer-key", b"reclaimer-secret", None, None)
            }
        }
        for (status, body, denied) in [
            (204, b"".as_slice(), false),
            (
                403,
                b"<Error><Code>AccessDenied</Code></Error>".as_slice(),
                true,
            ),
        ] {
            let (fixture_store, server) = fixture(
                vec![
                    response(200, &list_xml("vault/", &[], false), ""),
                    response(404, b"", ""),
                    response(status, body, ""),
                    response(200, &list_xml("vault/", &[], false), ""),
                ],
                1024,
            );
            let id = StoreId([71; 16]);
            let location = fixture_store.bucket.credential_request.location.clone();
            let config = cipherfs::core::storage::StoreConfig::new(id, location.clone());
            let request = CredentialRequest::new(Some(id), location).unwrap();
            let credentials = CredentialContext::new(Arc::new(Provider))
                .with_static_credentials_override(
                    request,
                    S3Credentials::from_secret_bytes(b"writer-key", b"writer-secret", None, None)
                        .unwrap(),
                )
                .unwrap();
            let reference = cipherfs::core::storage::CredentialReference {
                source: "test".into(),
                name: "reclaimer".into(),
            };
            let report =
                crate::sync::check_store_reclaimer_permissions(&config, &reference, credentials)
                    .unwrap();
            assert_eq!(report.delete_denied, denied);
            let requests = server.join().unwrap();
            assert_eq!(requests.len(), 4);
            assert!(
                requests
                    .iter()
                    .all(|request| String::from_utf8_lossy(request).contains("reclaimer-key"))
            );
            assert!(
                requests
                    .iter()
                    .all(|request| !String::from_utf8_lossy(request).contains("writer-key"))
            );
            assert!(requests[2].starts_with(b"DELETE "));
        }
    }

    #[test]
    fn freeze_review_read_s3_confirms_absence_only_on_not_found() {
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"body").unwrap();
        for (status, expected) in [
            (404, Some(true)),
            (200, Some(false)),
            (403, None),
            (500, None),
        ] {
            let (store, server) = fixture(vec![response(status, b"", "")], 1024);
            assert_eq!(store.confirms_absent(&name).ok(), expected);
            assert!(server.join().unwrap()[0].starts_with(b"HEAD "));
        }
    }

    #[test]
    fn writer_permission_probe_never_deletes_an_existing_key_or_passes_a_revoked_identity() {
        for head_status in [200, 403, 500] {
            let (store, server) = fixture(
                vec![
                    response(200, &list_xml("vault/", &[], false), ""),
                    response(head_status, b"", ""),
                ],
                1024,
            );
            assert!(store.check_writer_permissions().is_err());
            assert_eq!(server.join().unwrap().len(), 2);
        }
        let (store, server) = fixture(
            vec![
                response(200, &list_xml("vault/", &[], false), ""),
                response(404, b"", ""),
                response(403, b"<Error><Code>AccessDenied</Code></Error>", ""),
                response(403, b"<Error><Code>ExpiredToken</Code></Error>", ""),
            ],
            1024,
        );
        assert!(store.check_writer_permissions().is_err());
        assert_eq!(server.join().unwrap().len(), 4);
    }

    #[test]
    fn downloads_that_do_not_match_their_name_are_not_arrived() {
        let payload = b"12345678";
        let name = segment(payload);
        for (status_code, body) in [
            (200, payload.as_slice()),
            (404, b"".as_slice()),
            (403, b"denied".as_slice()),
            (200, b"different".as_slice()),
            (200, b"1234".as_slice()),
        ] {
            let (store, server) = fixture(vec![response(status_code, body, "")], 8);
            let downloaded = store.get(&name);
            match (status_code, body) {
                (200, body) if body == payload => {
                    assert_eq!(downloaded.unwrap(), Fetch::Found(payload.to_vec()))
                }
                (403, _) => assert!(matches!(
                    downloaded,
                    Err(ObjectStoreError::HttpStatus { .. })
                )),
                (_, body) if body.len() > 8 => assert!(matches!(
                    downloaded,
                    Err(ObjectStoreError::ObjectTooLarge { .. })
                )),
                _ => assert_eq!(downloaded.unwrap(), Fetch::NotArrived),
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn streaming_range_reads_verify_ignored_ranges_and_partial_response_lengths() {
        let payload = b"0123456789abcdef";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload).unwrap();
        for (status_code, body, headers, found) in [
            (200, payload.as_slice(), "", true),
            (200, b"fedcba9876543210".as_slice(), "", false),
            (200, b"0123".as_slice(), "", false),
            (
                206,
                b"4567".as_slice(),
                "Content-Range: bytes 4-7/16\r\n",
                true,
            ),
            (
                206,
                b"4567".as_slice(),
                "Content-Range: bytes 4-7/17\r\n",
                false,
            ),
            (
                206,
                b"456".as_slice(),
                "Content-Range: bytes 4-7/16\r\n",
                false,
            ),
            (
                206,
                b"45678".as_slice(),
                "Content-Range: bytes 4-7/16\r\n",
                false,
            ),
            (404, b"".as_slice(), "", false),
        ] {
            let (store, server) = fixture(vec![response(status_code, body, headers)], 16);
            assert_eq!(
                store.get_range(&name, 4, 4).unwrap(),
                if found {
                    Fetch::Found(b"4567".to_vec())
                } else {
                    Fetch::NotArrived
                }
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn whole_object_streams_verify_hash_length_and_transport_limit() {
        let payload = b"0123456789abcdef";
        let name = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, payload).unwrap();
        for body in [payload.as_slice(), b"fedcba9876543210", b"0123"] {
            let (store, server) = fixture(vec![response(200, body, "")], 16);
            let mut file = tempfile::tempfile().unwrap();
            assert_eq!(
                store.get_to_writer(&name, &mut file).unwrap(),
                body == payload
            );
            server.join().unwrap();
        }
        let (store, server) = fixture(vec![response(200, payload, "")], 8);
        assert!(matches!(
            store.get_to_writer(&name, &mut tempfile::tempfile().unwrap()),
            Err(ObjectStoreError::ObjectTooLarge { .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn put_is_a_plain_put_without_conditional_headers() {
        let payload = b"ciphertext";
        let name = segment(payload);
        let (store, server) = fixture(vec![response(200, b"", "ETag: opaque\r\n")], 64);
        assert_eq!(
            store.put(&name, &mut Cursor::new(payload)).unwrap(),
            PutResult::Created
        );
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 1);
        let put = String::from_utf8(requests[0].clone()).unwrap();
        assert!(put.starts_with(&format!("PUT /test-bucket/vault/{name} ")));
        let lower = put.to_ascii_lowercase();
        assert!(!lower.contains("if-none-match"));
        assert!(!lower.contains("if-match"));
        assert!(put.ends_with("ciphertext"));
        assert!(matches!(
            store.put(&name, &mut Cursor::new(b"other bytes")),
            Err(ObjectStoreError::Integrity)
        ));
        let (store, server) = fixture(vec![response(204, b"", "")], 64);
        store.delete(&name).unwrap();
        let requests = server.join().unwrap();
        assert!(requests[0].starts_with(format!("DELETE /test-bucket/vault/{name} ").as_bytes()));
    }

    #[test]
    fn declared_layout_routes_s3_objects_and_returns_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = b"ciphertext";
        let name = segment(payload);
        let layout = cipherfs::core::index::store_layout::StoreLayout::new(14, 2).unwrap();
        let path = layout.path_of(&name.to_string()).unwrap();
        let descriptor = cipherfs::core::format::StoreDescriptor::new(
            cipherfs::core::index::VaultId([4; 16]),
            layout,
        );
        let (store, server) = fixture(
            vec![
                response(404, b"", ""),
                response(200, b"", ""),
                response(200, b"", ""),
                response(200, payload, ""),
                response(
                    200,
                    &list_xml("vault/i/", &[(&path, payload.len() as u64)], false),
                    "",
                ),
            ],
            64,
        );
        assert_eq!(
            store.create_descriptor(&descriptor.to_bytes())?,
            PutResult::Created
        );
        assert_eq!(
            store.put(&name, &mut Cursor::new(payload))?,
            PutResult::Created
        );
        assert_eq!(store.get(&name)?, Fetch::Found(payload.to_vec()));
        let page = store.list("i/", None, 1)?;
        assert_eq!(page.entries[0].name, name.to_string());
        let requests = server.join().map_err(|_| "S3 fixture worker panicked")?;
        assert!(requests[2].starts_with(format!("PUT /test-bucket/vault/{path} ").as_bytes()));
        assert!(requests[3].starts_with(format!("GET /test-bucket/vault/{path} ").as_bytes()));
        Ok(())
    }

    #[test]
    fn list_uses_v2_query_prefix_and_start_after() -> Result<(), Box<dyn std::error::Error>> {
        let first = ObjectName::Segment {
            device: cipherfs::core::index::DeviceId([1; 32]),
            seq: 1,
            hash: [3; 32],
            len: 3,
        }
        .to_string();
        let second = ObjectName::Segment {
            device: cipherfs::core::index::DeviceId([16; 32]),
            seq: 2,
            hash: [4; 32],
            len: 3,
        }
        .to_string();
        assert!(first < second);
        assert!(ObjectName::parse_checked(&first).is_ok());
        assert!(ObjectName::parse_checked(&second).is_ok());
        let prefix = "vault/i/";
        let (store, server) = fixture(
            vec![
                response(200, &list_xml(prefix, &[(&first, 3)], true), ""),
                response(200, &list_xml(prefix, &[(&second, 3)], false), ""),
            ],
            64,
        );
        let page = store.list("i/", None, 1)?;
        assert_eq!(page.entries[0].name, first);
        assert_eq!(page.next_after.as_deref(), Some(first.as_str()));
        let page = store.list("i/", page.next_after.as_deref(), 1)?;
        assert_eq!(page.entries[0].name, second);
        assert_eq!(page.next_after, None);
        let requests = server.join().map_err(|_| "S3 fixture worker panicked")?;
        for (index, request) in requests.iter().enumerate() {
            let request = std::str::from_utf8(request)?;
            let target = request
                .lines()
                .next()
                .ok_or("Missing fixture request line")?
                .split_whitespace()
                .nth(1)
                .ok_or("Missing fixture request target")?;
            let url = reqwest::Url::parse(&format!("http://fixture{target}"))?;
            let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(query.get("list-type").ok_or("Missing list type")?, "2");
            assert_eq!(query.get("prefix").ok_or("Missing list prefix")?, prefix);
            assert_eq!(query.get("max-keys").ok_or("Missing list page size")?, "1");
            if index == 1 {
                assert_eq!(
                    query.get("start-after").ok_or("Missing list cursor")?,
                    &format!("vault/{first}")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn nondefault_layout_cursors_match_directory_pages() -> Result<(), Box<dyn std::error::Error>> {
        use crate::sync::object_store::DirectoryObjectStore;
        let layout = cipherfs::core::index::store_layout::StoreLayout::new(12, 2).unwrap();
        let first = ObjectName::Segment {
            device: cipherfs::core::index::DeviceId([7; 32]),
            seq: 0x1000,
            hash: [3; 32],
            len: 3,
        }
        .to_string();
        let second = ObjectName::Segment {
            device: cipherfs::core::index::DeviceId([7; 32]),
            seq: 0x1001,
            hash: [4; 32],
            len: 3,
        }
        .to_string();
        let root = tempfile::tempdir()?;
        let directory = DirectoryObjectStore::open(root.path(), ObjectStoreLimits::default())?;
        let descriptor = cipherfs::core::format::StoreDescriptor::new(
            cipherfs::core::index::VaultId([4; 16]),
            layout,
        );
        directory.create_descriptor(&descriptor.to_bytes())?;
        for name in [&first, &second] {
            let path = layout.path_of(name).ok_or("invalid fixture name")?;
            let disk = root.path().join(path);
            std::fs::create_dir_all(disk.parent().ok_or("missing fixture parent")?)?;
            std::fs::write(disk, b"abc")?;
        }
        let segment_cursor =
            ObjectName::segment_cursor_after(&cipherfs::core::index::DeviceId([7; 32]), 0x1000);
        for cursor in [
            first.clone(),
            segment_cursor,
            first[..first.len() - 1].to_owned(),
        ] {
            let physical_after = crate::sync::object_store::path_cursor_after(layout, &cursor);
            let expected = directory.list("i/", Some(&cursor), 2)?;
            let physical: Vec<_> = [&first, &second]
                .into_iter()
                .filter(|name| {
                    physical_after.as_ref().is_none_or(|after| {
                        layout
                            .path_of(name)
                            .as_ref()
                            .is_some_and(|path| path > after)
                    })
                })
                .map(|name| (layout.path_of(name).unwrap(), 3))
                .collect();
            let names: Vec<_> = physical
                .iter()
                .map(|(path, size)| (path.as_str(), *size))
                .collect();
            let (store, server) = fixture(
                vec![response(200, &list_xml("vault/i/", &names, false), "")],
                64,
            );
            *store.layout_cache.lock().unwrap() = Some(layout);
            assert_eq!(store.list("i/", Some(&cursor), 2)?, expected);
            let requests = server.join().map_err(|_| "fixture worker panicked")?;
            let request = std::str::from_utf8(&requests[0])?;
            assert_eq!(request.contains("start-after="), physical_after.is_some());
        }
        Ok(())
    }

    #[test]
    fn descriptor_is_read_at_the_prefix_root_and_skipped_by_listing()
    -> Result<(), Box<dyn std::error::Error>> {
        let descriptor = b"{\"format\":\"cipherfs-store\"}\n";
        let pack = ObjectName::pack(cipherfs::core::index::DeviceId([7; 32]), 1, b"abc")
            .unwrap()
            .to_string();
        let (store, server) = fixture(
            vec![
                response(404, b"", ""),
                response(200, descriptor, ""),
                response(
                    200,
                    &list_xml("vault/", &[("cipherfs-store.json", 40)], true),
                    "",
                ),
                response(200, &list_xml("vault/", &[(&pack, 3)], false), ""),
            ],
            64,
        );
        assert_eq!(store.read_descriptor()?, None);
        assert_eq!(store.read_descriptor()?, Some(descriptor.to_vec()));
        // A physical page holding only the descriptor is skipped while the
        // logical page continues to the first object.
        let page = store.list("", None, 1)?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, pack);
        let requests = server.join().map_err(|_| "S3 fixture worker panicked")?;
        for request in &requests[..2] {
            let line = std::str::from_utf8(request)?
                .lines()
                .next()
                .ok_or("Missing fixture request line")?
                .to_owned();
            assert!(
                line.starts_with("GET /test-bucket/vault/cipherfs-store.json ")
                    || line.starts_with("GET /vault/cipherfs-store.json "),
                "{line}"
            );
        }
        Ok(())
    }

    #[test]
    fn list_rejects_incomplete_or_out_of_scope_responses() {
        let prefix = "vault/i/";
        let missing_flag =
            b"<ListBucketResult><Name>test-bucket</Name><Prefix>vault/i/</Prefix></ListBucketResult>"
                .to_vec();
        let empty_truncated = list_xml(prefix, &[], true);
        let outside = list_xml("vault/p/", &[("p/x", 3)], false);
        for body in [
            missing_flag,
            empty_truncated,
            outside,
            vec![b'x'; MAX_LIST_RESPONSE_SIZE_BYTES as usize + 1],
        ] {
            let (store, server) = fixture(vec![response(200, &body, "")], 64);
            assert!(store.list("i/", None, 1).is_err());
            server.join().unwrap();
        }
    }
}

fn tls_config() -> ObjectStoreResult<rustls::ClientConfig> {
    crate::sync::tls::client_config(None)
        .map_err(|_| ObjectStoreError::Transport("could not initialize TLS"))
}
