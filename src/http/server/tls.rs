//! Optional native TLS configuration and PEM loader backed by `tokio-rustls` and `ring`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::TlsAcceptor;

use crate::constants::TLS_HANDSHAKE_TIMEOUT_SECS;

pub use tokio_rustls::rustls;
pub use tokio_rustls::rustls::ServerConfig;

/// Errors returned while loading TLS certificates, private keys, or building a [`TlsConfig`].
#[derive(Debug)]
pub enum TlsError {
    /// I/O error reading certificate or key files from disk.
    Io(std::io::Error),
    /// Invalid, missing, or malformed PEM certificate/private key data.
    Pem(String),
    /// Rejected `rustls` server configuration (e.g., key/certificate mismatch).
    Config(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "TLS I/O error: {err}"),
            Self::Pem(msg) => write!(f, "TLS PEM error: {msg}"),
            Self::Config(msg) => write!(f, "TLS configuration error: {msg}"),
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Pem(_) | Self::Config(_) => None,
        }
    }
}

impl From<std::io::Error> for TlsError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// TLS server configuration wrapping an immutable [`rustls::ServerConfig`] and a handshake timeout.
#[derive(Clone)]
pub struct TlsConfig {
    server_config: Arc<ServerConfig>,
    handshake_timeout: Duration,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish_non_exhaustive()
    }
}

impl From<Arc<ServerConfig>> for TlsConfig {
    fn from(server_config: Arc<ServerConfig>) -> Self {
        Self::from_server_config(server_config)
    }
}

impl TlsConfig {
    /// Load a PEM-encoded certificate chain and private key from files on disk.
    ///
    /// Uses `ring` as the crypto provider and advertises `http/1.1` (plus `h2` when Cargo feature
    /// `http2` is enabled) via ALPN.
    pub fn from_pem_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, TlsError> {
        let cert_pem = std::fs::read(cert_path)?;
        let key_pem = std::fs::read(key_path)?;
        Self::from_pem_bytes(&cert_pem, &key_pem)
    }

    /// Parse a PEM-encoded certificate chain and private key from in-memory slices.
    ///
    /// Supports PKCS#8, PKCS#1 (RSA), and SEC1 (EC) private keys, uses `ring`, and advertises
    /// `http/1.1` (plus `h2` when Cargo feature `http2` is enabled) via ALPN.
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsError> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| TlsError::Pem(format!("invalid certificate PEM: {err}")))?;
        if certs.is_empty() {
            return Err(TlsError::Pem(
                "no certificates found in certificate PEM".to_string(),
            ));
        }

        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|err| TlsError::Pem(format!("invalid or missing private key PEM: {err}")))?;

        #[allow(deprecated)] // User-selected `ring` provider avoids requiring a global default.
        let ring_provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(ring_provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| TlsError::Config(err.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| TlsError::Config(err.to_string()))?;
        #[cfg(feature = "http2")]
        {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        #[cfg(not(feature = "http2"))]
        {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }

        Ok(Self::from_server_config(Arc::new(config)))
    }

    /// Wrap a pre-built [`rustls::ServerConfig`].
    pub fn from_server_config(server_config: Arc<ServerConfig>) -> Self {
        Self {
            server_config,
            handshake_timeout: Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS as u64),
        }
    }

    /// Set the maximum duration allowed for completing the TLS handshake (`Duration::ZERO` disables).
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Update the maximum duration allowed for completing the TLS handshake (`Duration::ZERO` disables).
    pub fn set_handshake_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Return the configured TLS handshake timeout.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Return a shared handle to the underlying [`rustls::ServerConfig`].
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.server_config)
    }

    #[inline]
    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(&self.server_config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_invalid_pem_inputs_return_pem_error() {
        assert!(matches!(
            TlsConfig::from_pem_bytes(b"", b""),
            Err(TlsError::Pem(_))
        ));
        assert!(matches!(
            TlsConfig::from_pem_bytes(b"not a pem", b"not a key"),
            Err(TlsError::Pem(_))
        ));
    }
}
