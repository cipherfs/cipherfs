//! TLS for the HTTP clients (S3, WebDAV, HTTPS credential source).
//!
//! Every client is built from an explicit aws-lc-rs rustls configuration,
//! which prefers the hybrid post-quantum X25519MLKEM768 key exchange, so no
//! client depends on a process-level `CryptoProvider` and the whole
//! workspace uses one TLS crypto backend. Server certificates are verified
//! against the bundled Mozilla roots plus any root the configuration names.

use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::sync::Arc;

/// Why a TLS client configuration could not be built.
#[derive(Debug)]
pub enum TlsConfigError {
    /// A configured root certificate is not a valid PEM certificate.
    InvalidCertificate,
    /// rustls rejected the provider, protocol versions or a root.
    Rustls,
}

impl std::fmt::Display for TlsConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidCertificate => "invalid TLS root certificate",
            Self::Rustls => "TLS configuration rejected",
        })
    }
}

impl std::error::Error for TlsConfigError {}

/// A client configuration with HTTP/1.1 ALPN, verified by the Mozilla roots
/// and the PEM certificates in `extra_roots_pem`.
pub fn client_config(
    extra_roots_pem: Option<&[u8]>,
) -> Result<rustls::ClientConfig, TlsConfigError> {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = extra_roots_pem {
        let mut added = 0usize;
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| TlsConfigError::InvalidCertificate)?;
            roots
                .add(certificate)
                .map_err(|_| TlsConfigError::InvalidCertificate)?;
            added += 1;
        }
        if added == 0 {
            return Err(TlsConfigError::InvalidCertificate);
        }
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| TlsConfigError::Rustls)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn builds_aws_lc_clients_and_rejects_bad_roots() {
        let config = client_config(None).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(matches!(
            client_config(Some(b"not a certificate")),
            Err(TlsConfigError::InvalidCertificate)
        ));
        reqwest::Client::builder()
            .tls_backend_preconfigured(config)
            .build()
            .unwrap();
        reqwest::blocking::Client::builder()
            .tls_backend_preconfigured(client_config(None).unwrap())
            .build()
            .unwrap();
    }
}
