//! Phase-A real object traffic, abrupt writer exit and store-only recovery.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

#[path = "support/recovery_originals.rs"]
mod recovery_originals;

use cipherfs::core::{LogicalArtifactLimits, Role, Vault, vault::PendingDevice};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreError,
    ObjectStoreLimits, ObjectStoreResult, PutResult, VaultSyncEngine,
    register_store_content_source,
};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "../support/index_tails.rs"]
mod index_tails;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const COUNT: u32 = 10_000;
const PASSWORD: &str = "public-object-chain-fixture-password";

#[cfg_attr(target_os = "macos", allow(unsafe_code))]
fn client_peak_rss() -> TestResult<Option<u64>> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")?;
        let peak = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or("peak RSS missing")?
            .parse::<u64>()?
            * 1024;
        assert!(peak <= 512 * 1024 * 1024, "client peak RSS {peak} bytes");
        Ok(Some(peak))
    }
    #[cfg(target_os = "macos")]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        // SAFETY: getrusage writes to the valid output buffer on success.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the successful call initialized the output. Darwin uses bytes.
        let peak = u64::try_from(unsafe { usage.assume_init() }.ru_maxrss)?;
        assert!(peak <= 512 * 1024 * 1024, "client peak RSS {peak} bytes");
        Ok(Some(peak))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(None)
    }
}

fn phase(started: Instant, name: &str) {
    eprintln!(
        "{}",
        serde_json::json!({"phase":name,"elapsed_ms":started.elapsed().as_millis()})
    );
}

fn key(index: u32) -> Vec<u8> {
    let mut key = b"phase-a\0/".to_vec();
    key.extend_from_slice(&index.to_be_bytes());
    if index % 1024 == 0 {
        key.resize(1024, 0xff);
    }
    key
}

fn body(index: u32) -> Vec<u8> {
    let size = if index == 0 {
        0
    } else if index == 1 {
        16 * 1024 * 1024
    } else {
        96
    };
    (0..size)
        .map(|offset| ((offset as u32).wrapping_mul(17).wrapping_add(index) % 251) as u8)
        .collect()
}

/// A controlled partition between the client and its actual backing transport.
struct Partition {
    inner: Arc<dyn ObjectStore>,
    offline: AtomicBool,
    deletes: AtomicU64,
}
impl Partition {
    fn available(&self) -> ObjectStoreResult<()> {
        if self.offline.load(Ordering::SeqCst) {
            Err(ObjectStoreError::Transport("fixture partition"))
        } else {
            Ok(())
        }
    }
}
impl ObjectStore for Partition {
    fn index_container_target_bytes(&self) -> u64 {
        self.inner.index_container_target_bytes()
    }
    fn index_appendable(&self) -> bool {
        self.inner.index_appendable()
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<cipherfs::sync::IndexAppendReport> {
        self.available()?;
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<cipherfs::sync::IndexTail>> {
        self.available()?;
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &cipherfs::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.available()?;
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn content_available(&self) -> bool {
        !self.offline.load(Ordering::SeqCst) && self.inner.content_available()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.available()?;
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.available()?;
        self.inner.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.available()?;
        self.inner.get_to_writer(name, output)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, length: u64) -> ObjectStoreResult<Fetch> {
        self.available()?;
        self.inner.get_range(name, offset, length)
    }
    fn supports_range(&self) -> bool {
        self.inner.supports_range()
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.available()?;
        self.inner.list(prefix, after, size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        self.available()?;
        self.inner.delete(name)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.available()?;
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.available()?;
        self.inner.create_descriptor(bytes)
    }
}

struct Writer(Child);
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn object_writer_crash_child() -> TestResult {
    let Some(path) = std::env::var_os("CIPHERFS_OBJECT_WRITER_PATH") else {
        return Ok(());
    };
    let ack = std::env::var_os("CIPHERFS_OBJECT_WRITER_ACK_PATH").ok_or("ack path missing")?;
    let vault = Vault::open(path, PASSWORD)?;
    let mut receipts = Vec::with_capacity(COUNT as usize);
    for index in 0..COUNT {
        let receipt = vault.put_object(&key(index), &body(index))?;
        receipts.push(serde_json::json!({"file_id_hex":receipt.file.to_hex(),"version_id":receipt.version.to_string()}));
    }
    assert!(vault.unpublished_count()? > 0);
    let ack = PathBuf::from(ack);
    let temporary = ack.with_extension("partial");
    std::fs::write(
        &temporary,
        serde_json::to_vec(&serde_json::json!({
            "returned_count":COUNT,"client_peak_rss_bytes":client_peak_rss()?,"receipts":receipts
        }))?,
    )?;
    std::fs::rename(temporary, ack)?;
    // The parent kills this process without an orderly vault close.
    loop {
        std::thread::park();
    }
}

fn fixture(label: &str) -> TestResult<(tempfile::TempDir, PathBuf)> {
    let temporary = tempfile::tempdir()?;
    let root = std::env::var_os("CIPHERFS_OBJECT_CHAIN_FIXTURE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_owned())
        .join(label);
    std::fs::create_dir_all(root.parent().ok_or("fixture parent missing")?)?;
    std::fs::create_dir(&root)?;
    Ok((temporary, root.canonicalize()?))
}

fn isolated_case(name: &str) -> TestResult<bool> {
    if std::env::var("CIPHERFS_OBJECT_CHAIN_CHILD").as_deref() == Ok(name) {
        return Ok(false);
    }
    // Each backend owns its clients in a separate process. Peak RSS therefore
    // describes that chain even when Cargo runs both backends concurrently.
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("CIPHERFS_OBJECT_CHAIN_CHILD", name)
        .status()?;
    assert!(status.success(), "object chain {name} failed");
    Ok(true)
}

fn synchronize(vault: &Vault, store: &dyn ObjectStore) -> TestResult {
    configure_test_store(&vault, store, false)?;
    let engine = VaultSyncEngine::new(vault, store).with_publication_barrier(true);
    assert_eq!(engine.maintenance_options(), Default::default());
    // This acceptance fixture waits for a recoverable store snapshot.
    for _ in 0..8 {
        vault.flush_pending_records()?;
        engine.synchronize()?;
        if vault.pending_record_count()? == 0 {
            return Ok(());
        }
    }
    Err("Fixture publication did not settle".into())
}

fn list(store: &dyn ObjectStore, prefix: &str) -> TestResult<Vec<ObjectName>> {
    let (mut names, mut after) = (Vec::new(), None);
    loop {
        let page = store.list(prefix, after.as_deref(), 1000)?;
        for entry in page.entries {
            names.push(ObjectName::parse(&entry.name).ok_or("invalid listed object")?);
        }
        if page.next_after.is_none() {
            return Ok(names);
        }
        assert!(
            after
                .as_ref()
                .is_none_or(|old| Some(old) < page.next_after.as_ref())
        );
        after = page.next_after;
    }
}

fn bytes(store: &dyn ObjectStore, name: &ObjectName) -> TestResult<Vec<u8>> {
    match store.get(name)? {
        Fetch::Found(bytes) => Ok(bytes),
        Fetch::NotArrived => Err("published object missing".into()),
    }
}

fn verify(vault: &Vault, post_rotation: bool) -> TestResult {
    assert_eq!(vault.list_objects()?.len(), COUNT as usize);
    for index in 0..COUNT {
        let expected = if index == 0 && post_rotation {
            b"after revocation".to_vec()
        } else {
            body(index)
        };
        assert_eq!(vault.get_object(&key(index))?, expected, "object {index}");
    }
    Ok(())
}

fn exercise(root: &Path, backing: Arc<dyn ObjectStore>) -> TestResult {
    let started = Instant::now();
    let store = Arc::new(Partition {
        inner: backing,
        offline: AtomicBool::new(false),
        deletes: AtomicU64::new(0),
    });
    let a_path = root.join("a");
    let b_path = root.join("b");
    let (a, recovery) = Vault::create_with_recovery_key(&a_path, PASSWORD)?;
    let b_pending = PendingDevice::new("partial")?.with_role(Role::Partial);
    let b_bundle = a.enroll_device(&b_pending.request()?)?;
    let b = b_pending.complete(
        &b_path,
        PASSWORD,
        &b_bundle,
        LogicalArtifactLimits::default(),
    )?;
    let c_pending = PendingDevice::new("later revoked")?;
    let c_bundle = a.enroll_device(&c_pending.request()?)?;
    let c = c_pending.complete(
        root.join("c"),
        PASSWORD,
        &c_bundle,
        LogicalArtifactLimits::default(),
    )?;
    let revoked = c.device_id()?;
    c.close()?;
    a.close()?;
    let ack = root.join("returned-count.txt");
    let mut writer = Writer(
        Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "object_writer_crash_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_OBJECT_WRITER_PATH", &a_path)
            .env("CIPHERFS_OBJECT_WRITER_ACK_PATH", &ack)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(root.join("writer.log"))?)
            .spawn()?,
    );
    while !ack.exists() {
        assert!(
            writer.0.try_wait()?.is_none(),
            "writer exited before returning all receipts; see writer.log"
        );
        assert!(
            started.elapsed() < Duration::from_secs(360),
            "writer exceeded finite deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let returned: serde_json::Value = serde_json::from_slice(&std::fs::read(&ack)?)?;
    assert_eq!(returned["returned_count"], COUNT);
    writer.0.kill()?;
    assert!(!writer.0.wait()?.success());
    drop(writer);
    let a = Vault::open(&a_path, PASSWORD)?;
    let receipts = returned["receipts"]
        .as_array()
        .ok_or("writer receipts missing")?;
    assert_eq!(receipts.len(), COUNT as usize);
    for (index, receipt) in receipts.iter().enumerate() {
        let actual = a.head_object(&key(u32::try_from(index)?))?;
        assert_eq!(actual.file.to_hex(), receipt["file_id_hex"]);
        assert_eq!(actual.version.to_string(), receipt["version_id"]);
    }
    verify(&a, false)?;
    phase(started, "writer receipts survived process kill");
    synchronize(&a, store.as_ref())?;
    phase(started, "full device published");
    synchronize(&b, store.as_ref())?;
    register_store_content_source(&b, store.clone())?;
    store.offline.store(true, Ordering::SeqCst);
    assert!(
        b.get_object(&key(1)).is_err(),
        "cold Partial cannot fetch across a partition"
    );
    let offline = a.put_object(&key(COUNT - 1), &body(COUNT - 1))?;
    assert!(synchronize(&a, store.as_ref()).is_err());
    a.close()?;
    let a = Vault::open(&a_path, PASSWORD)?;
    assert_eq!(a.head_object(&key(COUNT - 1))?.version, offline.version);
    assert_eq!(a.get_object(&key(COUNT - 1))?, body(COUNT - 1));
    phase(started, "offline receipt survived reopen");
    store.offline.store(false, Ordering::SeqCst);
    synchronize(&a, store.as_ref())?;
    synchronize(&b, store.as_ref())?;
    assert_eq!(b.get_object(&key(1))?, body(1));
    b.close()?;
    let b = Vault::open(&b_path, PASSWORD)?;
    register_store_content_source(&b, store.clone())?;
    verify(&b, false)?;
    phase(started, "partial device reopened and read all objects");
    a.revoke_device(revoked)?;
    a.put_object(&key(0), b"after revocation")?;
    synchronize(&a, store.as_ref())?;
    synchronize(&b, store.as_ref())?;
    verify(&b, true)?;
    assert!(!b.is_member(&revoked)?);
    phase(started, "partial device read after revocation");
    let report = a.export_plaintext(root.join("plaintext"), Default::default())?;
    assert_eq!(report.files, u64::from(COUNT));
    assert!(report.missing_content.is_empty());
    let init = a.init_info()?;
    let mut objects = list(store.as_ref(), "r/")?
        .iter()
        .map(|name| bytes(store.as_ref(), name))
        .collect::<TestResult<Vec<_>>>()?;
    std::fs::write(
        root.join("recovery-key.txt"),
        format!("{}\n", recovery.to_text().expose_secret()),
    )?;
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"format":"cipherfs-init-info","version":1,"trust_anchor":init.trust_anchor,"stores":init.stores}),
        )?,
    )?;
    a.close()?;
    b.close()?;
    // All old owners are closed. Neither their metadata nor their CAS is a source.
    recovery_originals::append(store.as_ref(), &mut objects, None)?;
    let d = Vault::join_with_recovery_key(
        root.join("fresh"),
        PASSWORD,
        "store-only",
        &init,
        &recovery,
        &objects,
        LogicalArtifactLimits::default(),
    )?;
    d.set_role(Role::Partial)?;
    synchronize(&d, store.as_ref())?;
    register_store_content_source(&d, store.clone())?;
    verify(&d, true)?;
    phase(started, "new device read all objects from store only");
    d.close()?;
    let snapshot = root.join("store");
    std::fs::create_dir(&snapshot)?;
    std::fs::write(
        snapshot.join("cipherfs-store.json"),
        store.read_descriptor()?.ok_or("descriptor missing")?,
    )?;
    let names = list(store.as_ref(), "")?;
    for name in &names {
        let relative = name.to_string();
        assert!(
            matches!(
                relative.split('/').next(),
                Some("v" | "s" | "i" | "p" | "r")
            ),
            "unexpected production object {relative}"
        );
        let path = snapshot.join(relative);
        std::fs::create_dir_all(path.parent().ok_or("object parent missing")?)?;
        std::fs::write(path, bytes(store.as_ref(), name)?)?;
    }
    index_tails::copy_open_index_tails(store.as_ref(), &snapshot)?;
    assert_eq!(store.deletes.load(Ordering::SeqCst), 0);
    assert!(started.elapsed() < Duration::from_secs(15 * 60));
    println!(
        "{}",
        serde_json::json!({"objects_count":COUNT,"store_objects_count":names.len(),"elapsed_ms":started.elapsed().as_millis(),"delete_count":0,"client_peak_rss_bytes":client_peak_rss()?,"writer":{"returned_count":returned["returned_count"],"client_peak_rss_bytes":returned["client_peak_rss_bytes"]}})
    );
    Ok(())
}

#[test]
fn directory_ten_thousand_objects_survive_crash_partition_and_store_only_join() -> TestResult {
    if isolated_case("directory_ten_thousand_objects_survive_crash_partition_and_store_only_join")?
    {
        return Ok(());
    }
    let (_temporary, root) = fixture("directory")?;
    std::fs::create_dir(root.join("backend"))?;
    let store = Arc::new(DirectoryObjectStore::open(
        root.join("backend"),
        ObjectStoreLimits::default(),
    )?);
    exercise(&root, store)
}

#[cfg(feature = "s3")]
#[test]
fn s3_ten_thousand_objects_survive_crash_partition_and_store_only_join() -> TestResult {
    if isolated_case("s3_ten_thousand_objects_survive_crash_partition_and_store_only_join")? {
        return Ok(());
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        endpoint_url: String,
    }
    let path = std::env::var_os("CIPHERFS_S3_FIXTURE_READY_PATH")
        .ok_or("owning SigV4 fixture required")?;
    let ready: Ready = serde_json::from_slice(&std::fs::read(path)?)?;
    let port = ready
        .endpoint_url
        .strip_prefix("http://127.0.0.1:")
        .ok_or("loopback endpoint required")?
        .parse::<u16>()?;
    assert_ne!(port, 0);
    let config = cipherfs::sync::S3Config {
        bucket: "test-bucket".into(),
        region: "us-east-1".into(),
        endpoint: Some(ready.endpoint_url),
        access_key: "CIPHERFSTESTACCESS0001".into(),
        secret_key: "cipherfs-fixture-only-secret-0001".into(),
        prefix: Some(format!("vault/object-chain/{}", uuid::Uuid::new_v4())),
        use_tls: false,
        ..Default::default()
    };
    let store = Arc::new(cipherfs::sync::S3ObjectStore::new_with_session_token(
        &config,
        Some("cipherfs-fixture-only-session-0001"),
        ObjectStoreLimits::default(),
    )?);
    let (_temporary, root) = fixture("s3")?;
    exercise(&root, store)
}
