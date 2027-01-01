//! TLS listener for the management console (Spec 16).

use crate::server::WebError;
use axum::extract::connect_info::Connected;
use axum::serve::{IncomingStream, Listener};
use detona_core::WebUiConfig;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HANDSHAKES: usize = 64;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(200);

/// Loads the console certificate for `bind_ip`. Plain HTTP (`None`) is only allowed on loopback.
///
/// # Errors
/// Returns [`WebError::TlsRequired`] off loopback without a certificate, or [`WebError::Tls`] if the
/// certificate or key cannot be used.
pub fn load_tls(cfg: &WebUiConfig, bind_ip: IpAddr) -> Result<Option<Arc<ServerConfig>>, WebError> {
    if !Path::new(&cfg.tls_cert_path).exists() {
        if bind_ip.is_loopback() {
            return Ok(None);
        }
        return Err(WebError::TlsRequired {
            ip: bind_ip,
            cert_path: cfg.tls_cert_path.clone(),
        });
    }
    let fail = |path: &str, err: &dyn std::fmt::Display| WebError::Tls(format!("{path}: {err}"));
    let certs = CertificateDer::pem_file_iter(&cfg.tls_cert_path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| fail(&cfg.tls_cert_path, &e))?;
    let key =
        PrivateKeyDer::from_pem_file(&cfg.tls_key_path).map_err(|e| fail(&cfg.tls_key_path, &e))?;
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key))
        .map(|config| Some(Arc::new(config)))
        .map_err(|e| fail(&cfg.tls_cert_path, &e))
}

/// Peer address of a console connection, with or without TLS.
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

impl Connected<IncomingStream<'_, TcpListener>> for ClientAddr {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl Connected<IncomingStream<'_, TlsListener>> for ClientAddr {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// Listener that completes handshakes off the accept path, so a stalled client blocks nobody else.
pub struct TlsListener {
    ready: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local_addr: SocketAddr,
    acceptor: tokio::task::JoinHandle<()>,
}

impl TlsListener {
    /// Starts accepting on `tcp` using `config`.
    ///
    /// # Errors
    /// Returns an error if the listener has no local address.
    pub fn new(tcp: TcpListener, config: Arc<ServerConfig>) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let (tx, ready) = mpsc::channel(MAX_HANDSHAKES);
        let tls = TlsAcceptor::from(config);
        let slots = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        let acceptor = tokio::spawn(async move {
            while let Ok(slot) = Arc::clone(&slots).acquire_owned().await {
                let (stream, peer) = match tcp.accept().await {
                    Ok(conn) => conn,
                    Err(_) => {
                        // Usually file descriptor exhaustion: wait instead of spinning.
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                };
                let (tls, tx) = (tls.clone(), tx.clone());
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await
                    {
                        let _ = tx.send((stream, peer)).await;
                    }
                });
            }
        });
        Ok(Self {
            ready,
            local_addr,
            acceptor,
        })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.acceptor.abort();
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(conn) => conn,
            // The accept task only ends with the listener itself.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}
