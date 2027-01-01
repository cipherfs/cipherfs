//! TCP connections never receive the private local-transport authentication marker.

use super::ListenerConfig;
use axum::{Router, body::Body};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::watch,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use tower::ServiceExt;

pub(super) struct Listener {
    listener: Arc<TcpListener>,
    tls: Option<TlsAcceptor>,
}

impl Listener {
    pub async fn bind(config: ListenerConfig) -> anyhow::Result<Self> {
        let tls = config
            .tls
            .map(|files| -> anyhow::Result<_> {
                let certs = CertificateDer::pem_file_iter(files.certificate_path)
                    .map_err(|_| anyhow::anyhow!("Unable to read TLS certificate"))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| anyhow::anyhow!("Invalid TLS certificate"))?;
                let key = PrivateKeyDer::from_pem_file(files.private_key_path)
                    .map_err(|_| anyhow::anyhow!("Unable to read TLS private key"))?;
                let server = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|_| anyhow::anyhow!("Invalid TLS identity"))?;
                Ok(TlsAcceptor::from(Arc::new(server)))
            })
            .transpose()?;
        let listener = TcpListener::bind(config.listen_address)
            .await
            .map_err(|_| anyhow::anyhow!("Unable to bind TCP listener"))?;
        Ok(Self {
            listener: Arc::new(listener),
            tls,
        })
    }

    pub fn address(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn serve(
        &self,
        router: Router,
        mut stop: watch::Receiver<bool>,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static + use<> {
        let listener = self.listener.clone();
        let tls = self.tls.clone();
        async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                    incoming = listener.accept(), if connections.len() < 1024 => {
                        let (stream, _) = incoming.map_err(|_| anyhow::anyhow!("TCP accept failed"))?;
                        let router = router.clone();
                        let tls = tls.clone();
                        let mut stop = stop.clone();
                        connections.spawn(async move {
                            if let Some(tls) = tls {
                                let accepted = tokio::select! {
                                    _ = stop.changed() => return,
                                    result = tokio::time::timeout(Duration::from_secs(10), tls.accept(stream)) => result,
                                };
                                if let Ok(Ok(stream)) = accepted { serve_connection(stream, router, stop).await; }
                            } else { serve_connection(stream, router, stop).await; }
                        });
                    }
                }
            }
            let drain = async { while connections.join_next().await.is_some() {} };
            if tokio::time::timeout(Duration::from_secs(10), drain)
                .await
                .is_err()
            {
                connections.abort_all();
                while connections.join_next().await.is_some() {}
            }
            Ok(())
        }
    }
}

async fn serve_connection<I: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: I,
    router: Router,
    mut stop: watch::Receiver<bool>,
) {
    let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
        router.clone().oneshot(request.map(Body::new))
    });
    let connection = http1::Builder::new().serve_connection(TokioIo::new(io), service);
    tokio::pin!(connection);
    tokio::select! {
        _ = &mut connection => {},
        _ = stop.changed() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}
