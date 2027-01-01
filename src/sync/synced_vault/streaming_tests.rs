#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::sync::synced_vault::MAX_CORE_OPERATIONS;
use cipherfs::core::{ContentType, VaultWriteOptions, chunking::ChunkingStrategy};
use std::{
    cell::RefCell,
    marker::PhantomPinned,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::ReadBuf,
    time::{Duration, sleep, timeout},
};

const UNIT_SIZE_BYTES: usize = 16 * 1024;

async fn client(path: &std::path::Path) -> SyncedVault {
    let client = SyncedVault::create(path, "password").await.unwrap();
    client
        .state
        .vault()
        .unwrap()
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: UNIT_SIZE_BYTES,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    client
}

async fn idle(client: &SyncedVault) {
    let permit = timeout(
        Duration::from_secs(5),
        client
            .state
            .operations
            .clone()
            .acquire_many_owned(MAX_CORE_OPERATIONS),
    )
    .await
    .expect("a streaming worker leaked its operation permit")
    .unwrap();
    drop(permit);
    let mut workers = client.state.active_workers.subscribe();
    timeout(
        Duration::from_secs(5),
        workers.wait_for(|count| *count == 0),
    )
    .await
    .expect("a streaming worker stayed active after releasing its operation permit")
    .unwrap();
}

async fn entered(marker: &AtomicBool) {
    timeout(Duration::from_secs(5), async {
        while !marker.load(Ordering::Acquire) {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("stream did not reach its pending user I/O");
}

struct PendingReader {
    remaining_bytes: usize,
    pending: Arc<AtomicBool>,
}

impl AsyncRead for PendingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.remaining_bytes == 0 {
            self.pending.store(true, Ordering::Release);
            return Poll::Pending;
        }
        let count = output.remaining().min(self.remaining_bytes);
        output.initialize_unfilled()[..count].fill(73);
        output.advance(count);
        self.remaining_bytes -= count;
        Poll::Ready(Ok(()))
    }
}

struct FailingReader(usize);

struct ReleasingReader {
    reader: PendingReader,
    release: Option<std::sync::mpsc::Sender<()>>,
}

impl AsyncRead for ReleasingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.reader).poll_read(context, output);
        if result.is_pending() {
            if let Some(release) = self.release.take() {
                release.send(()).unwrap();
            }
        }
        result
    }
}

impl AsyncRead for FailingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0 == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "source refused the remaining bytes",
            )));
        }
        let count = output.remaining().min(self.0);
        output.initialize_unfilled()[..count].fill(91);
        output.advance(count);
        self.0 -= count;
        Poll::Ready(Ok(()))
    }
}

struct PendingWriter(Arc<AtomicBool>);

impl AsyncWrite for PendingWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.0.store(true, Ordering::Release);
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct FailingWriter {
    remaining_bytes: usize,
    fail_flush: bool,
}

struct ReleasingWriter {
    writer: PendingWriter,
    release: Option<std::sync::mpsc::Sender<()>>,
}

impl AsyncWrite for ReleasingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.writer).poll_write(context, bytes);
        if let Some(release) = self.release.take() {
            release.send(()).unwrap();
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct FailingContentSource {
    vault: Arc<Vault>,
    available: Vec<[u8; 32]>,
    gate: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

struct CommitClock {
    calls: AtomicUsize,
    entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl cipherfs::core::Clock for CommitClock {
    fn now_ms(&self) -> u64 {
        // Full writes ask for their body time, then their segment time. The
        // second call is after explicit EOF, before the durable commit.
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
            self.entered
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        cipherfs::core::Clock::now_ms(&cipherfs::core::SystemClock)
    }
}

struct CommitRelease(Option<std::sync::mpsc::Sender<()>>);

impl CommitRelease {
    fn release(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

impl Drop for CommitRelease {
    fn drop(&mut self) {
        self.release();
    }
}

impl cipherfs::core::storage::CiphertextSource for FailingContentSource {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        if let Some(hash) = self
            .available
            .iter()
            .find(|candidate| candidate.as_slice() == hash)
        {
            return self.vault.get_cached_ciphertext(hash);
        }
        self.gate.lock().unwrap().recv().unwrap();
        Err(cipherfs::core::Error::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "content source refused the next unit",
        )))
    }

    fn fetch_units_to(
        &self,
        _: &[[u8; 32]],
        _: &mut dyn FnMut(
            [u8; 32],
            cipherfs::core::storage::StatedEncryption,
            &[u8],
        ) -> cipherfs::core::Result<()>,
    ) -> cipherfs::core::Result<()> {
        // Keep prefetch disabled so the test reaches the reader's fault.
        Ok(())
    }
    fn fetch_units(&self, _: &[[u8; 32]]) -> cipherfs::core::Result<Vec<([u8; 32], Vec<u8>)>> {
        // Exercise the per-unit read failure after output has begun.
        Ok(Vec::new())
    }
}

impl AsyncWrite for FailingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining_bytes == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination refused the remaining bytes",
            )));
        }
        let count = bytes.len().min(self.remaining_bytes).min(17);
        self.remaining_bytes -= count;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fail_flush {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "destination flush failed",
            )))
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// Pinning and !Send user writers are supported without moving them to a worker.
struct PinnedWriter {
    bytes: Rc<RefCell<Vec<u8>>>,
    _pin: PhantomPinned,
}

impl AsyncWrite for PinnedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = bytes.len().min(101);
        self.as_ref()
            .get_ref()
            .bytes
            .borrow_mut()
            .extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(flavor = "current_thread")]
async fn borrowed_streams_roundtrip_ranges_and_history_on_current_thread() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    let bytes = (0..19 * UNIT_SIZE_BYTES + 7)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    let mut source = bytes.as_slice();
    client
        .put_from_reader("file", &mut source, ContentType::Detect)
        .await
        .unwrap();
    assert!(source.is_empty());
    let mut result = Vec::new();
    assert_eq!(
        client.get_to_writer("file", &mut result).await.unwrap(),
        bytes.len() as u64
    );
    assert_eq!(result, bytes);
    for (offset, length) in [
        (0, 0),
        (0, 9),
        (UNIT_SIZE_BYTES as u64 - 4, 20),
        (bytes.len() as u64 - 2, 1000),
        (bytes.len() as u64, 9),
        (bytes.len() as u64 + 1, 9),
    ] {
        let mut result = Vec::new();
        let count = client
            .get_range_to_writer("file", offset, length, &mut result)
            .await
            .unwrap();
        let start = (offset as usize).min(bytes.len());
        let end = ((offset + length) as usize).min(bytes.len());
        assert_eq!(result, bytes[start..end]);
        assert_eq!(count, result.len() as u64);
        assert_eq!(
            client.get_range("file", offset, length).await.unwrap(),
            result
        );
    }
    assert!(matches!(
        client.get_range_to_writer("file", u64::MAX, 1, tokio::io::sink()).await,
        Err(SyncedVaultError::Core(cipherfs::core::Error::Io(error)))
            if error.kind() == io::ErrorKind::InvalidInput
    ));
    let pinned = Rc::new(RefCell::new(Vec::new()));
    client
        .get_to_writer(
            "file",
            PinnedWriter {
                bytes: pinned.clone(),
                _pin: PhantomPinned,
            },
        )
        .await
        .unwrap();
    assert_eq!(*pinned.borrow(), bytes);
    let original = client.history("file").await.unwrap()[0].version;
    client
        .put("file", b"replacement", ContentType::Detect)
        .await
        .unwrap();
    assert_eq!(client.get("file").await.unwrap(), b"replacement");
    assert_eq!(client.read_version(&original).await.unwrap(), bytes);
    assert_eq!(client.history("file").await.unwrap().len(), 2);
    client
        .put_from_reader("empty", &[][..], ContentType::Detect)
        .await
        .unwrap();
    assert_eq!(client.get("empty").await.unwrap(), b"");
    idle(&client).await;
    client.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn source_errors_release_temporary_refs_without_publishing_partial_versions() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    client
        .put("existing", b"old contents", ContentType::Detect)
        .await
        .unwrap();
    let before_bytes = client
        .state
        .vault()
        .unwrap()
        .cached_content_bytes()
        .unwrap();
    for key in ["existing", "new"] {
        let error = client
            .put_from_reader(key, FailingReader(256 * 1024), ContentType::Detect)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            SyncedVaultError::Core(cipherfs::core::Error::Io(error))
                if error.kind() == io::ErrorKind::PermissionDenied
                    && error.to_string() == "source refused the remaining bytes"
        ));
        idle(&client).await;
        assert_eq!(
            client
                .state
                .vault()
                .unwrap()
                .cached_content_bytes()
                .unwrap(),
            before_bytes
        );
    }
    assert_eq!(client.get("existing").await.unwrap(), b"old contents");
    assert_eq!(client.history("existing").await.unwrap().len(), 1);
    assert!(client.head("new").await.is_err());
    client.close().await.unwrap();
}

#[test]
fn worker_failure_wakes_a_pending_user_reader_or_writer() {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let client = client(directory.path()).await;
            let pending = Arc::new(AtomicBool::new(false));
            let (release, gate) = std::sync::mpsc::channel();
            let (started, worker_started) = tokio::sync::oneshot::channel();
            let gate_worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                gate.recv().unwrap();
            });
            worker_started.await.unwrap();
            let error = timeout(
                Duration::from_secs(5),
                client.put_from_reader(
                    "bad//path",
                    ReleasingReader {
                        reader: PendingReader {
                            remaining_bytes: 0,
                            pending: pending.clone(),
                        },
                        release: Some(release),
                    },
                    ContentType::Detect,
                ),
            )
            .await
            .expect("core rejection left the source Pending")
            .unwrap_err();
            gate_worker.await.unwrap();
            assert!(pending.load(Ordering::Acquire));
            assert!(matches!(error, SyncedVaultError::Core(_)));
            assert!(matches!(
                timeout(
                    Duration::from_secs(5),
                    client.get_to_writer("missing", PendingWriter(pending)),
                )
                .await
                .unwrap(),
                Err(SyncedVaultError::Core(cipherfs::core::Error::NotFound(_)))
            ));
            idle(&client).await;
            client.close().await.unwrap();
        });
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_sources_and_sinks_unblock_workers_and_release_admission() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    client
        .put("existing", b"old contents", ContentType::Detect)
        .await
        .unwrap();
    let before_bytes = client
        .state
        .vault()
        .unwrap()
        .cached_content_bytes()
        .unwrap();
    for key in ["existing", "new"] {
        let pending = Arc::new(AtomicBool::new(false));
        let uploader = client.clone();
        let reader = PendingReader {
            remaining_bytes: 256 * 1024,
            pending: pending.clone(),
        };
        let task = tokio::spawn(async move {
            uploader
                .put_from_reader(key, reader, ContentType::Detect)
                .await
        });
        entered(&pending).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        idle(&client).await;
        assert_eq!(
            client
                .state
                .vault()
                .unwrap()
                .cached_content_bytes()
                .unwrap(),
            before_bytes
        );
    }
    assert_eq!(client.get("existing").await.unwrap(), b"old contents");
    assert_eq!(client.history("existing").await.unwrap().len(), 1);
    assert!(client.head("new").await.is_err());
    client
        .put(
            "download",
            vec![8; 32 * UNIT_SIZE_BYTES],
            ContentType::Detect,
        )
        .await
        .unwrap();
    let pending = Arc::new(AtomicBool::new(false));
    let downloader = client.clone();
    let sink = PendingWriter(pending.clone());
    let task = tokio::spawn(async move { downloader.get_to_writer("download", sink).await });
    entered(&pending).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    idle(&client).await;
    assert_eq!(
        client.get("download").await.unwrap(),
        vec![8; 32 * UNIT_SIZE_BYTES]
    );
    client.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_after_explicit_eof_keeps_the_committing_worker_admitted() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    let (entered, at_commit) = tokio::sync::oneshot::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let mut release = CommitRelease(Some(release));
    client
        .state
        .vault()
        .unwrap()
        .set_clock(Arc::new(CommitClock {
            calls: AtomicUsize::new(0),
            entered: std::sync::Mutex::new(Some(entered)),
            release: std::sync::Mutex::new(gate),
        }))
        .unwrap();
    let uploader = client.clone();
    let task = tokio::spawn(async move {
        uploader
            .put_from_reader("file", &b"complete source"[..], ContentType::Detect)
            .await
    });
    timeout(Duration::from_secs(5), at_commit)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(*client.state.active_workers.borrow(), 1);
    assert_eq!(
        client.state.operations.available_permits(),
        MAX_CORE_OPERATIONS as usize - 1
    );
    release.release();
    idle(&client).await;
    assert_eq!(*client.state.active_workers.borrow(), 0);
    assert_eq!(client.get("file").await.unwrap(), b"complete source");
    client.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn sink_write_and_flush_errors_preserve_their_cause_and_drain_producers() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    client
        .put("file", vec![4; 32 * UNIT_SIZE_BYTES], ContentType::Detect)
        .await
        .unwrap();
    for fail_flush in [false, true] {
        let sink = FailingWriter {
            remaining_bytes: if fail_flush { usize::MAX } else { 8192 },
            fail_flush,
        };
        let error = timeout(Duration::from_secs(5), client.get_to_writer("file", sink))
            .await
            .expect("sink failure did not unblock its blocking producer")
            .unwrap_err();
        assert!(matches!(
            error,
            SyncedVaultError::Core(cipherfs::core::Error::Io(error))
                if if fail_flush {
                    error.kind() == io::ErrorKind::StorageFull
                        && error.to_string() == "destination flush failed"
                } else {
                    error.kind() == io::ErrorKind::PermissionDenied
                        && error.to_string() == "destination refused the remaining bytes"
                }
        ));
        idle(&client).await;
    }
    client.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn midstream_worker_failure_interrupts_a_pending_sink_without_double_joining() {
    let directory = tempfile::tempdir().unwrap();
    let local = client(&directory.path().join("local")).await;
    // Distinct units: equal plaintext would name a single unit.
    let body = [6u8, 7, 8]
        .iter()
        .flat_map(|byte| vec![*byte; UNIT_SIZE_BYTES])
        .collect::<Vec<_>>();
    local.put("file", body, ContentType::Detect).await.unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("stream-reader").unwrap();
    let bundle = local
        .enroll_device(pending.request().unwrap())
        .await
        .unwrap();
    let remote = SyncedVault::new(
        pending
            .complete(
                directory.path().join("remote"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    let vault = local.state.vault().unwrap();
    for (_, bytes) in vault.export_segments_since(&[]).unwrap() {
        remote
            .state
            .vault()
            .unwrap()
            .import_segment(&bytes)
            .unwrap();
    }
    assert_eq!(
        remote.head("file").await.unwrap().size,
        (3 * UNIT_SIZE_BYTES) as u64
    );
    let available = vault.content_units("file").unwrap()[..2].to_vec();
    let (release, gate) = std::sync::mpsc::channel();
    remote
        .state
        .vault()
        .unwrap()
        .add_content_source(Arc::new(FailingContentSource {
            vault,
            available,
            gate: std::sync::Mutex::new(gate),
        }))
        .unwrap();
    let pending = Arc::new(AtomicBool::new(false));
    let error = timeout(
        Duration::from_secs(5),
        remote.get_to_writer(
            "file",
            ReleasingWriter {
                writer: PendingWriter(pending.clone()),
                release: Some(release),
            },
        ),
    )
    .await
    .expect("worker failure left user output Pending")
    .unwrap_err();
    assert!(
        matches!(
            &error,
            SyncedVaultError::Core(cipherfs::core::Error::Io(error))
                if error.kind() == io::ErrorKind::PermissionDenied
                    && error.to_string() == "content source refused the next unit"
        ),
        "{error:?}"
    );
    assert!(pending.load(Ordering::Acquire));
    idle(&remote).await;
    remote.close().await.unwrap();
    local.close().await.unwrap();
}

async fn poll_until_stalled<F: Future>(future: Pin<&mut F>, pending: &AtomicBool) {
    let mut future = future;
    timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|context| {
            assert!(future.as_mut().poll(context).is_pending());
            if pending.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .expect("stream did not reach the retained, unpolled state");
}

#[tokio::test(flavor = "current_thread")]
async fn close_drains_a_retained_unpolled_upload_and_cancellation_safe_shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    client
        .put("file", b"old complete version", ContentType::Detect)
        .await
        .unwrap();
    let pending = Arc::new(AtomicBool::new(false));
    let reader = PendingReader {
        remaining_bytes: 256 * 1024,
        pending: pending.clone(),
    };
    let upload = client.put_from_reader("file", reader, ContentType::Detect);
    tokio::pin!(upload);
    poll_until_stalled(upload.as_mut(), &pending).await;
    assert_eq!(
        client.state.operations.available_permits(),
        MAX_CORE_OPERATIONS as usize - 1
    );
    // Poll close once so it starts its owned shutdown task, then cancel its
    // caller. Neither the retained upload nor that caller drives the worker.
    let mut close = Box::pin(client.close());
    std::future::poll_fn(|context| {
        assert!(close.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(close);
    timeout(Duration::from_secs(5), client.close())
        .await
        .expect("shutdown waited for an unpolled user reader")
        .unwrap();
    assert_eq!(
        client.state.operations.available_permits(),
        MAX_CORE_OPERATIONS as usize
    );
    let reopened = SyncedVault::open(directory.path(), "password")
        .await
        .unwrap();
    assert_eq!(reopened.get("file").await.unwrap(), b"old complete version");
    assert_eq!(reopened.history("file").await.unwrap().len(), 1);
    assert!(matches!(upload.await, Err(SyncedVaultError::Closed)));
    reopened.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn close_drains_a_retained_unpolled_download_and_reopens_immediately() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    client
        .put("file", vec![3; 32 * UNIT_SIZE_BYTES], ContentType::Detect)
        .await
        .unwrap();
    let pending = Arc::new(AtomicBool::new(false));
    let download = client.get_to_writer("file", PendingWriter(pending.clone()));
    tokio::pin!(download);
    poll_until_stalled(download.as_mut(), &pending).await;
    timeout(Duration::from_secs(5), client.close())
        .await
        .expect("shutdown waited for an unpolled user writer")
        .unwrap();
    assert_eq!(
        client.state.operations.available_permits(),
        MAX_CORE_OPERATIONS as usize
    );
    let reopened = SyncedVault::open(directory.path(), "password")
        .await
        .unwrap();
    assert_eq!(
        reopened.head("file").await.unwrap().size,
        (32 * UNIT_SIZE_BYTES) as u64
    );
    assert!(matches!(download.await, Err(SyncedVaultError::Closed)));
    reopened.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn close_ignores_a_retained_queued_admission_while_draining_all_workers() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    let keys = (0..MAX_CORE_OPERATIONS)
        .map(|index| format!("pending-{index}"))
        .collect::<Vec<_>>();
    let mut uploads = keys
        .iter()
        .map(|key| {
            Box::pin(client.put_from_reader(
                key,
                PendingReader {
                    remaining_bytes: 0,
                    pending: Arc::new(AtomicBool::new(false)),
                },
                ContentType::Detect,
            ))
        })
        .collect::<Vec<_>>();
    for upload in &mut uploads {
        std::future::poll_fn(|context| {
            assert!(upload.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert_eq!(
        *client.state.active_workers.borrow(),
        MAX_CORE_OPERATIONS as usize
    );
    assert_eq!(client.state.operations.available_permits(), 0);
    let pending = Arc::new(AtomicBool::new(false));
    let queued = client.put_from_reader(
        "queued",
        PendingReader {
            remaining_bytes: 0,
            pending: pending.clone(),
        },
        ContentType::Detect,
    );
    tokio::pin!(queued);
    std::future::poll_fn(|context| {
        assert!(queued.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(!pending.load(Ordering::Acquire));
    timeout(Duration::from_secs(10), client.close())
        .await
        .expect("a caller-owned queued acquisition prevented worker drain")
        .unwrap();
    assert_eq!(*client.state.active_workers.borrow(), 0);
    let reopened = SyncedVault::open(directory.path(), "password")
        .await
        .unwrap();
    assert!(reopened.list("").await.unwrap().is_empty());
    assert!(matches!(queued.await, Err(SyncedVaultError::Closed)));
    for upload in uploads {
        assert!(matches!(upload.await, Err(SyncedVaultError::Closed)));
    }
    assert_eq!(
        client.state.operations.available_permits(),
        MAX_CORE_OPERATIONS as usize
    );
    reopened.close().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn backpressured_full_and_range_reads_keep_their_captured_version() {
    let directory = tempfile::tempdir().unwrap();
    let client = client(directory.path()).await;
    let old_bytes = (0..32 * UNIT_SIZE_BYTES)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    for range in [
        None,
        Some((UNIT_SIZE_BYTES as u64 - 9, 3 * UNIT_SIZE_BYTES as u64 + 11)),
    ] {
        client
            .put("file", &old_bytes, ContentType::Detect)
            .await
            .unwrap();
        let old_version = client.history("file").await.unwrap()[0].version;
        let (sink, mut source) = tokio::io::duplex(1);
        let downloader = client.clone();
        let task = tokio::spawn(async move {
            match range {
                None => downloader.get_to_writer("file", sink).await,
                Some((offset, length)) => {
                    downloader
                        .get_range_to_writer("file", offset, length, sink)
                        .await
                }
            }
        });
        let mut result = vec![0];
        source.read_exact(&mut result).await.unwrap();
        client
            .put("file", b"new and much shorter version", ContentType::Detect)
            .await
            .unwrap();
        source.read_to_end(&mut result).await.unwrap();
        let count = task.await.unwrap().unwrap();
        let expected = match range {
            None => old_bytes.as_slice(),
            Some((offset, length)) => &old_bytes[offset as usize..(offset + length) as usize],
        };
        assert_eq!(result, expected);
        assert_eq!(count, expected.len() as u64);
        assert_eq!(client.read_version(&old_version).await.unwrap(), old_bytes);
        assert_eq!(
            client.get("file").await.unwrap(),
            b"new and much shorter version"
        );
    }
    idle(&client).await;
    client.close().await.unwrap();
}
