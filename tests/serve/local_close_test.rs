//! Real TCP downloads stay unread while IPC closes the owner and acknowledges it.

use axum::extract::State;
use cipherfs::core::{Error, Vault, VaultWriteOptions, chunking::ChunkingStrategy};
use cipherfs::serve::{AppState, create_router, local_api::LocalClient};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{io, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OLD_PASSWORD: &str = "synthetic-local-close-original-password";
const NEW_PASSWORD: &str = "synthetic-local-close-replacement-password";
const FILE_SIZE_BYTES: u64 = 128 * 1024 * 1024;
const PATTERN: u8 = 0x5a;
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEADER_SIZE_BYTES: usize = 16 * 1024;

struct PatternReader {
    remaining_bytes: u64,
}

impl io::Read for PatternReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = usize::try_from(self.remaining_bytes.min(output.len() as u64))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Fixture length overflow"))?;
        output[..count].fill(PATTERN);
        self.remaining_bytes -= count as u64;
        Ok(count)
    }
}

#[derive(Default)]
struct PatternChecker {
    checked_bytes: u64,
}

impl io::Write for PatternChecker {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if !input.iter().all(|byte| *byte == PATTERN) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Reopened body differs from fixture",
            ));
        }
        self.checked_bytes = self
            .checked_bytes
            .checked_add(input.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Fixture count overflow"))?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Headers {
    status: u16,
    content_length_bytes: u64,
}

async fn headers(stream: &mut TcpStream) -> TestResult<Headers> {
    // Reading one byte at a time deliberately never consumes the download body.
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == MAX_HEADER_SIZE_BYTES {
            return Err("TCP response headers exceed fixture bound".into());
        }
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        bytes.push(byte[0]);
    }
    let text = std::str::from_utf8(&bytes)?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("Missing TCP status")?
        .parse()?;
    let mut length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse()?);
            }
        }
    }
    Ok(Headers {
        status,
        content_length_bytes: length.ok_or("Missing bounded HTTP length")?,
    })
}

/// Every socket and server task belongs to this guard, including failure paths.
struct Fixture {
    unread_connections: Vec<TcpStream>,
    server: Option<JoinHandle<io::Result<()>>>,
    stop_server: Option<oneshot::Sender<()>>,
    state: AppState,
    address: std::net::SocketAddr,
    vault_path: PathBuf,
    // Keep the temporary directory last, after all runtime handles are released.
    root: Option<tempfile::TempDir>,
}

impl Fixture {
    async fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let vault_path = root.path().join("vault");
        let vault = Vault::create(&vault_path, OLD_PASSWORD)?;
        vault.set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 256 * 1024,
            },
            ..Default::default()
        })?;
        vault.write_from_reader(
            "stream",
            PatternReader {
                remaining_bytes: FILE_SIZE_BYTES,
            },
        )?;
        vault.close()?;
        let state = AppState::new(vault_path.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (stop_server, stopped) = oneshot::channel();
        let app = create_router(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            unread_connections: Vec::new(),
            server: Some(server),
            stop_server: Some(stop_server),
            state,
            address,
            vault_path,
            root: Some(root),
        })
    }

    async fn login(&self) -> TestResult<zeroize::Zeroizing<String>> {
        tokio::time::timeout(NETWORK_TIMEOUT, async {
            let stream = TcpStream::connect(self.address).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            let body = serde_json::to_vec(&json!({"password_secret":OLD_PASSWORD}))?;
            let request = hyper::Request::builder()
                .method("POST")
                .uri("/api/v1/auth/login")
                .header("host", "localhost")
                .header("connection", "close")
                .header("content-type", "application/json")
                .body(Full::new(axum::body::Bytes::from(body)))?;
            // Compression middleware may legitimately use chunked framing for JSON.
            // Hyper decodes it; both futures stay owned and joined inside this timeout.
            let drive = async {
                connection.await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let exchange = async {
                let response = sender.send_request(request).await?;
                assert_eq!(response.status(), hyper::StatusCode::OK);
                let mut incoming = response.into_body();
                let mut body = Vec::new();
                while let Some(frame) = incoming.frame().await {
                    if let Ok(data) = frame?.into_data() {
                        if data.len() > (64 * 1024_usize).saturating_sub(body.len()) {
                            return Err("Login response exceeds fixture bound".into());
                        }
                        body.extend_from_slice(&data);
                    }
                }
                let body: Value = serde_json::from_slice(&body)?;
                let token = body["token_secret"]
                    .as_str()
                    .ok_or("Login did not issue a session")?;
                Ok::<_, Box<dyn std::error::Error>>(zeroize::Zeroizing::new(token.to_owned()))
            };
            let (_, token) = tokio::try_join!(drive, exchange)?;
            Ok::<_, Box<dyn std::error::Error>>(token)
        })
        .await?
    }

    async fn hold_download(&mut self, token_secret: &str, range: Option<(u64, u64)>) -> TestResult {
        let address = self.address;
        let stream = tokio::time::timeout(NETWORK_TIMEOUT, async {
            let mut stream = TcpStream::connect(address).await?;
            let mut request = format!(
                "GET /api/v1/files/file?path=stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token_secret}\r\n"
            );
            if let Some((start, end)) = range {
                use std::fmt::Write as _;
                write!(request, "Range: bytes={start}-{end}\r\n")?;
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await?;
            let response = headers(&mut stream).await?;
            let expected = range.map_or(FILE_SIZE_BYTES, |(start, end)| end - start + 1);
            assert_eq!(response.status, if range.is_some() { 206 } else { 200 });
            assert_eq!(response.content_length_bytes, expected);
            let mut first_body_byte = [0];
            stream.read_exact(&mut first_body_byte).await?;
            assert_eq!(first_body_byte, [PATTERN]);
            // The admitted 128 MiB response remains unread, imposing real TCP backpressure.
            Ok::<_, Box<dyn std::error::Error>>(stream)
        }).await??;
        self.unread_connections.push(stream);
        Ok(())
    }

    fn assert_reopen(&self, password: &str) -> TestResult {
        // Exactly one attempt, while the slow TCP reader is still alive.
        let vault = Vault::open(&self.vault_path, password)?;
        let mut checker = PatternChecker::default();
        let read_bytes = vault.read_to_writer("stream", &mut checker)?;
        assert_eq!(read_bytes, FILE_SIZE_BYTES);
        assert_eq!(checker.checked_bytes, FILE_SIZE_BYTES);
        vault.close()?;
        Ok(())
    }

    async fn cleanup(&mut self) {
        // Failure cleanup closes sockets first; the assertions above never do this early.
        self.unread_connections.clear();
        let _ = tokio::time::timeout(
            CLOSE_TIMEOUT,
            cipherfs::serve::auth::logout(State(self.state.clone())),
        )
        .await;
        if let Some(stop) = self.stop_server.take() {
            let _ = stop.send(());
        }
        if let Some(mut server) = self.server.take() {
            if tokio::time::timeout(CLOSE_TIMEOUT, &mut server)
                .await
                .is_err()
            {
                server.abort();
                let _ = server.await;
            }
        }
        self.root.take();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.server.is_some() || self.stop_server.is_some() {
            // Both tests use a multithread runtime. Cleanup is joined, never detached.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                tokio::task::block_in_place(|| runtime.block_on(self.cleanup()));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_logout_acknowledges_and_releases_owner_while_tcp_download_stays_backpressured()
-> TestResult {
    let mut fixture = Fixture::new().await?;
    let token_secret = fixture.login().await?;
    fixture.hold_download(token_secret.as_str(), None).await?;
    let client = LocalClient::discover(&fixture.vault_path)?
        .ok_or("Login did not publish the local owner")?;
    let reply = tokio::time::timeout(
        CLOSE_TIMEOUT,
        client.json("POST", "/vault/lock", Some(json!({}))),
    )
    .await??;
    assert_eq!(reply["status"], "logged_out");
    assert_eq!(fixture.unread_connections.len(), 1);
    fixture.assert_reopen(OLD_PASSWORD)?;
    fixture.cleanup().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipc_password_change_acknowledges_and_releases_owner_while_tcp_range_stays_backpressured()
-> TestResult {
    let mut fixture = Fixture::new().await?;
    let token_secret = fixture.login().await?;
    fixture
        .hold_download(
            token_secret.as_str(),
            Some((64 * 1024, FILE_SIZE_BYTES - 64 * 1024 - 1)),
        )
        .await?;
    let client = LocalClient::discover(&fixture.vault_path)?
        .ok_or("Login did not publish the local owner")?;
    let reply = tokio::time::timeout(
        CLOSE_TIMEOUT,
        client.json(
            "POST",
            "/auth/change-password",
            Some(json!({
                "old_password_secret":OLD_PASSWORD,"new_password_secret":NEW_PASSWORD
            })),
        ),
    )
    .await??;
    assert_eq!(reply["status"], "password_changed");
    assert_eq!(fixture.unread_connections.len(), 1);
    assert!(matches!(
        Vault::open(&fixture.vault_path, OLD_PASSWORD),
        Err(Error::InvalidPassword)
    ));
    fixture.assert_reopen(NEW_PASSWORD)?;
    fixture.cleanup().await;
    Ok(())
}
