//! Drain full-file writes before key revocation without holding the Core mutex.
use cipherfs::core::{Error, Vault};
use std::{
    io::{self, Cursor, Read},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

struct GatedReader {
    entered: Option<mpsc::Sender<()>>,
    release: mpsc::Receiver<()>,
    body: Cursor<Vec<u8>>,
}

impl Read for GatedReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(entered) = self.entered.take() {
            entered
                .send(())
                .map_err(|_| io::Error::other("Reader observer closed"))?;
            self.release
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| io::Error::other("Writer gate was not released"))?;
        }
        self.body.read(bytes)
    }
}

struct CountingReader {
    reads: Arc<AtomicUsize>,
}

impl Read for CountingReader {
    fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(0)
    }
}

#[test]
fn drain_close_finishes_admitted_writer_and_refuses_late_input_before_consumption()
-> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "synthetic-close-password")?;
    std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let writer = vault.clone();
        let writing = scope.spawn(move || {
            writer.write_from_reader(
                "admitted",
                GatedReader {
                    entered: Some(entered_tx),
                    release: release_rx,
                    body: Cursor::new(b"admitted durable bytes".to_vec()),
                },
            )
        });
        entered_rx.recv_timeout(Duration::from_secs(5))?;
        let closer = vault.clone();
        let (closed_tx, closed_rx) = mpsc::channel();
        let closing = scope.spawn(move || {
            let result = closer.close_after_streaming_writes();
            closed_tx
                .send(result)
                .map_err(|_| io::Error::other("Close observer closed"))
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let reads = Arc::new(AtomicUsize::new(0));
            match vault.write_from_reader(
                "late",
                CountingReader {
                    reads: reads.clone(),
                },
            ) {
                Err(Error::Locked(_)) => {
                    assert_eq!(reads.load(Ordering::SeqCst), 0);
                    break;
                }
                Ok(()) => {}
                Err(error) => return Err(error.into()),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("Close did not revoke new write admission").into());
            }
            std::thread::yield_now();
        }
        assert!(matches!(
            closed_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(vault.info().unlocked);
        release_tx.send(())?;
        writing
            .join()
            .map_err(|_| io::Error::other("Writer panicked"))??;
        closed_rx.recv_timeout(Duration::from_secs(5))??;
        closing
            .join()
            .map_err(|_| io::Error::other("Closer panicked"))??;
        assert!(!vault.info().unlocked);
        Ok(())
    })?;
    drop(vault);
    let reopened = Vault::open(&path, "synthetic-close-password")?;
    assert_eq!(reopened.read_file("admitted")?, b"admitted durable bytes");
    reopened.close()?;
    Ok(())
}
