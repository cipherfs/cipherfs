//! Bounded bridges between borrowed async I/O and owned blocking core workers.

use super::{SyncedVault, SyncedVaultError, SyncedVaultResult};
use cipherfs::core::{ContentType, Publish, Vault};
use std::{future::Future, io};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::Handle,
    sync::{mpsc, watch},
    task::JoinHandle,
};

const BUFFER_SIZE_BYTES: usize = 64 * 1024;
const CHANNEL_SLOTS: usize = 2;

enum Input {
    Bytes(Vec<u8>),
    Eof,
    Failed(io::Error),
}

async fn closing(signal: &mut watch::Receiver<bool>) {
    while !*signal.borrow_and_update() {
        if signal.changed().await.is_err() {
            break;
        }
    }
}

fn io_error(error: io::Error) -> SyncedVaultError {
    SyncedVaultError::Core(cipherfs::core::Error::Io(error))
}

fn worker_result<T>(
    result: Result<SyncedVaultResult<T>, tokio::task::JoinError>,
) -> SyncedVaultResult<T> {
    result.map_err(|_| SyncedVaultError::WorkerStopped)?
}

struct InputReader {
    receiver: mpsc::Receiver<Input>,
    signal: watch::Receiver<bool>,
    runtime: Handle,
    current: io::Cursor<Vec<u8>>,
    eof: bool,
}

impl io::Read for InputReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() || self.eof {
            return Ok(0);
        }
        loop {
            let count = io::Read::read(&mut self.current, output)?;
            if count > 0 {
                return Ok(count);
            }
            // Observe shutdown in the worker itself: its caller may have kept
            // the future without polling or dropping it, retaining the sender.
            let input = self.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = closing(&mut self.signal) => None,
                    input = self.receiver.recv() => input,
                }
            });
            match input {
                Some(Input::Bytes(bytes)) => self.current = io::Cursor::new(bytes),
                Some(Input::Eof) => {
                    self.eof = true;
                    return Ok(0);
                }
                Some(Input::Failed(error)) => return Err(error),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Input stream stopped before explicit EOF",
                    ));
                }
            }
        }
    }
}

struct OutputWriter {
    sender: mpsc::Sender<Vec<u8>>,
    signal: watch::Receiver<bool>,
    runtime: Handle,
}

enum Completion {
    Running,
    Succeeded(u64),
    Failed,
}

impl Completion {
    fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    fn record(
        &mut self,
        result: Result<SyncedVaultResult<u64>, tokio::task::JoinError>,
    ) -> SyncedVaultResult<()> {
        *self = Self::Failed;
        *self = Self::Succeeded(worker_result(result)?);
        Ok(())
    }
}

impl io::Write for OutputWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for bytes in bytes.chunks(BUFFER_SIZE_BYTES) {
            let sent = self.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = closing(&mut self.signal) => false,
                    result = self.sender.send(bytes.to_vec()) => result.is_ok(),
                }
            });
            if !sent {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Output stream stopped",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum WriteTarget {
    Path(String),
    FileId(cipherfs::core::FileId),
}

impl SyncedVault {
    /// Stream a new version with bounded buffers, committing only after EOF.
    /// A source error or cancellation before EOF leaves the old version visible.
    /// The reader may borrow caller-owned data; it never enters the core worker.
    /// `content_type` is the declared type, or [`ContentType::Detect`] to
    /// recognize the file signature.
    pub async fn put_from_reader(
        &self,
        key: &str,
        reader: impl AsyncRead + Send + Unpin,
        content_type: ContentType,
    ) -> SyncedVaultResult<()> {
        self.put_from_reader_version(key, reader, content_type)
            .await
            .map(drop)
    }

    /// Stream one write and return the exact committed version, even if a later
    /// concurrent write replaces it before this future is polled again.
    pub async fn put_from_reader_version(
        &self,
        key: &str,
        reader: impl AsyncRead + Send + Unpin,
        content_type: ContentType,
    ) -> SyncedVaultResult<cipherfs::core::VersionId> {
        self.put_target_from_reader(WriteTarget::Path(key.to_owned()), reader, content_type)
            .await
    }

    /// Replace the selected file identity without maintaining its path mapping.
    /// The identity must exist; a concurrent move may require retrying.
    pub async fn put_file_id_from_reader(
        &self,
        file: cipherfs::core::FileId,
        reader: impl AsyncRead + Send + Unpin,
        content_type: ContentType,
    ) -> SyncedVaultResult<cipherfs::core::VersionId> {
        self.put_target_from_reader(WriteTarget::FileId(file), reader, content_type)
            .await
    }

    async fn put_target_from_reader(
        &self,
        target: WriteTarget,
        mut reader: impl AsyncRead + Send + Unpin,
        content_type: ContentType,
    ) -> SyncedVaultResult<cipherfs::core::VersionId> {
        let admission = self.admit_operation().await?;
        let state = self.state.clone();
        let (sender, receiver) = mpsc::channel(CHANNEL_SLOTS);
        let mut signal = state.closing.subscribe();
        let input = InputReader {
            receiver,
            signal: signal.clone(),
            runtime: Handle::current(),
            current: io::Cursor::new(Vec::new()),
            eof: false,
        };
        let mut worker = crate::sync::p2p::spawn_core_worker(move || {
            let _admission = admission;
            let input = input;
            let vault = state.vault()?;
            let version = match target {
                WriteTarget::Path(key) => {
                    vault.write_from_reader_version(&key, input, content_type, Publish::Rules)?
                }
                WriteTarget::FileId(file) => {
                    vault
                        .write_file_id_from_reader(&file, input, content_type)?
                        .version
                }
            };
            state.notify_change();
            Ok(version)
        });
        loop {
            let mut bytes = vec![0; BUFFER_SIZE_BYTES];
            let read = tokio::select! {
                biased;
                _ = closing(&mut signal) => return Err(SyncedVaultError::Closed),
                result = &mut worker => return worker_result(result),
                _ = sender.closed() => return worker_result(worker.await),
                result = reader.read(&mut bytes) => result,
            };
            let (input, done, source_error) = match read {
                Ok(0) => (Input::Eof, true, None),
                Ok(count) => {
                    bytes.truncate(count);
                    (Input::Bytes(bytes), false, None)
                }
                Err(error) => (
                    Input::Failed(io::Error::new(error.kind(), error.to_string())),
                    true,
                    Some(error),
                ),
            };
            tokio::select! {
                biased;
                _ = closing(&mut signal) => return Err(SyncedVaultError::Closed),
                result = &mut worker => {
                    return match source_error {
                        Some(error) => Err(io_error(error)),
                        None => worker_result(result),
                    };
                }
                result = sender.send(input) => {
                    if result.is_err() {
                        let result = worker_result(worker.await);
                        return match source_error {
                            Some(error) => Err(io_error(error)),
                            None => result,
                        };
                    }
                }
            }
            if done {
                drop(sender);
                let result = worker_result(worker.await);
                return match source_error {
                    Some(error) => Err(io_error(error)),
                    None => result,
                };
            }
        }
    }

    /// Stream one consistent object snapshot to a writer with bounded buffers.
    /// Each unit is authenticated before output; an error may leave partial output.
    /// The borrowed writer stays on the caller's executor and is flushed on success.
    pub async fn get_to_writer(
        &self,
        key: &str,
        writer: impl AsyncWrite,
    ) -> SyncedVaultResult<u64> {
        let key = key.to_owned();
        self.read_into(writer, move |vault, output| {
            vault.read_to_writer(&key, output)
        })
        .await
    }

    /// Stream a snapshot's byte range, clipped at EOF, fetching only intersecting units.
    pub async fn get_range_to_writer(
        &self,
        key: &str,
        offset_bytes: u64,
        length_bytes: u64,
        writer: impl AsyncWrite,
    ) -> SyncedVaultResult<u64> {
        let key = key.to_owned();
        self.read_into(writer, move |vault, output| {
            vault.read_range_to_writer(&key, offset_bytes, length_bytes, output)
        })
        .await
    }

    /// Stream the current content of a stable identity, including after a move.
    pub async fn get_file_id_to_writer(
        &self,
        file: cipherfs::core::FileId,
        writer: impl AsyncWrite,
    ) -> SyncedVaultResult<u64> {
        self.read_into(writer, move |vault, output| {
            vault.open_file_id_handle(&file)?.read_to_writer(output)
        })
        .await
    }

    /// Stream an authenticated byte range from a stable file identity.
    pub async fn get_file_id_range_to_writer(
        &self,
        file: cipherfs::core::FileId,
        offset_bytes: u64,
        length_bytes: u64,
        writer: impl AsyncWrite,
    ) -> SyncedVaultResult<u64> {
        self.read_into(writer, move |vault, output| {
            vault.open_file_id_handle(&file)?.read_range_to_writer(
                offset_bytes,
                length_bytes,
                output,
            )
        })
        .await
    }

    async fn read_into(
        &self,
        writer: impl AsyncWrite,
        operation: impl FnOnce(&Vault, OutputWriter) -> cipherfs::core::Result<u64> + Send + 'static,
    ) -> SyncedVaultResult<u64> {
        let admission = self.admit_operation().await?;
        let state = self.state.clone();
        let (sender, mut receiver) = mpsc::channel(CHANNEL_SLOTS);
        let mut signal = state.closing.subscribe();
        let output = OutputWriter {
            sender,
            signal: signal.clone(),
            runtime: Handle::current(),
        };
        let mut worker = crate::sync::p2p::spawn_core_worker(move || {
            let _admission = admission;
            let output = output;
            let vault = state.vault()?;
            Ok(operation(&vault, output)?)
        });
        let mut completed = Completion::Running;
        tokio::pin!(writer);
        loop {
            let bytes = tokio::select! {
                biased;
                _ = closing(&mut signal) => return Err(SyncedVaultError::Closed),
                result = &mut worker, if completed.is_running() => {
                    completed.record(result)?;
                    continue;
                }
                bytes = receiver.recv() => bytes,
            };
            let mut sink = writer.as_mut();
            let result = match bytes {
                Some(bytes) => {
                    sink_io(
                        sink.write_all(&bytes),
                        &mut worker,
                        &mut completed,
                        &mut signal,
                    )
                    .await
                }
                None => {
                    let result =
                        sink_io(sink.flush(), &mut worker, &mut completed, &mut signal).await;
                    if result.is_ok() {
                        return match completed {
                            Completion::Succeeded(count) => Ok(count),
                            Completion::Running => worker_result(worker.await),
                            Completion::Failed => Err(SyncedVaultError::WorkerStopped),
                        };
                    }
                    result
                }
            };
            if let Err(error) = result {
                // Dropping the receiver wakes a producer blocked on a full
                // channel. Its permit remains owned until it actually exits.
                drop(receiver);
                if completed.is_running() {
                    let _ = worker.await;
                }
                return Err(error);
            }
        }
    }
}

/// Keep one write/flush future alive across worker completion. Recreating a
/// partially completed write_all would duplicate bytes in the destination.
async fn sink_io(
    io: impl Future<Output = io::Result<()>>,
    worker: &mut JoinHandle<SyncedVaultResult<u64>>,
    completed: &mut Completion,
    signal: &mut watch::Receiver<bool>,
) -> SyncedVaultResult<()> {
    tokio::pin!(io);
    loop {
        tokio::select! {
            biased;
            _ = closing(signal) => return Err(SyncedVaultError::Closed),
            result = &mut *worker, if completed.is_running() => {
                completed.record(result)?;
            }
            result = &mut io => return result.map_err(io_error),
        }
    }
}

#[cfg(test)]
#[path = "streaming_tests.rs"]
mod tests;
