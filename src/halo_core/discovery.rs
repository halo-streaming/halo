use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::halo_protocol::discovery::{
    ClientMsg, DISCOVERY_ALPN, ServerMsg, read_server_msg, write_client_msg,
};

const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const REGISTER_KEEP_ALIVE: Duration = Duration::from_secs(20);
const REGISTER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

fn build_client_config(persistent: bool) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    // shortcut: skips TLS cert verification for self-signed discovery server, pin server cert/key before production
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![DISCOVERY_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    if persistent {
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(REGISTER_KEEP_ALIVE));
        transport.max_idle_timeout(Some(REGISTER_IDLE_TIMEOUT.try_into()?));
        cfg.transport_config(Arc::new(transport));
    }
    Ok(cfg)
}

async fn exchange_once(
    socket: &UdpSocket,
    server: SocketAddr,
    req: &ClientMsg,
) -> Result<ServerMsg> {
    let sock_clone = socket
        .try_clone()
        .context("failed to clone UDP socket for discovery")?;
    let runtime = quinn::default_runtime().context("no async runtime available")?;

    let mut endpoint =
        quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock_clone, runtime)
            .context("failed to create discovery QUIC endpoint")?;
    endpoint.set_default_client_config(build_client_config(false)?);

    let conn = tokio::time::timeout(DISCOVERY_TIMEOUT, endpoint.connect(server, "localhost")?)
        .await
        .with_context(|| format!("timed out connecting to discovery server {server}"))?
        .with_context(|| format!("failed to connect to discovery server {server}"))?;

    let (mut send, mut recv) = tokio::time::timeout(DISCOVERY_TIMEOUT, conn.open_bi())
        .await
        .context("timed out opening discovery bidi stream")?
        .context("failed to open discovery bidi stream")?;

    tokio::time::timeout(DISCOVERY_TIMEOUT, write_client_msg(&mut send, req))
        .await
        .context("timed out sending discovery request")??;
    send.finish().context("failed to finish request stream")?;

    let resp = tokio::time::timeout(DISCOVERY_TIMEOUT, read_server_msg(&mut recv))
        .await
        .context("timed out reading discovery response")??
        .context("discovery server closed stream before responding")?;

    conn.close(0u32.into(), b"ok");
    let _ = tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
    drop(endpoint);

    Ok(resp)
}

/// Query a `halo-discovery` QUIC server (`Probe`) using the provided bound UDP socket so
/// the discovered external `SocketAddr` reflects this exact socket's port/mapping.
pub async fn discover_external_addr(socket: &UdpSocket, server: SocketAddr) -> Result<SocketAddr> {
    match exchange_once(socket, server, &ClientMsg::Probe).await? {
        ServerMsg::ProbeOk(observed) => {
            tracing::info!(%server, %observed, "discovered external address");
            Ok(observed)
        }
        other => anyhow::bail!("unexpected response to Probe: {other:?}"),
    }
}

/// Ask `halo-discovery` for a registered publisher's `moq_addr` (`ConnectRequest`) using
/// the subscriber's bound UDP socket so the publisher receives our exact external `SocketAddr`.
pub async fn request_peer_connect(
    socket: &UdpSocket,
    server: SocketAddr,
    target_node_id: [u8; 32],
) -> Result<SocketAddr> {
    match exchange_once(
        socket,
        server,
        &ClientMsg::ConnectRequest { target_node_id },
    )
    .await?
    {
        ServerMsg::ConnectOk(moq_addr) => {
            tracing::info!(%server, %moq_addr, "rendezvous resolved publisher address");
            Ok(moq_addr)
        }
        ServerMsg::NotFound => {
            anyhow::bail!("publisher not registered on discovery server {server}")
        }
        other => anyhow::bail!("unexpected response to ConnectRequest: {other:?}"),
    }
}

/// Active publisher control connection to `halo-discovery`.
///
/// Dropping this handle closes the QUIC connection and unregisters the publisher.
pub struct PublisherRegistration {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    _send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl PublisherRegistration {
    /// Wait for the next `IncomingPeer(sub_addr)` notification pushed by `halo-discovery`.
    /// Returns `Ok(None)` if the control stream closes cleanly.
    pub async fn next_incoming_peer(&mut self) -> Result<Option<SocketAddr>> {
        match read_server_msg(&mut self.recv).await? {
            Some(ServerMsg::IncomingPeer(addr)) => Ok(Some(addr)),
            None => Ok(None),
            Some(other) => anyhow::bail!("unexpected server message on Register stream: {other:?}"),
        }
    }
}

impl Drop for PublisherRegistration {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"bye");
    }
}

/// Open a persistent QUIC control connection (on an ephemeral UDP socket) and register
/// this publisher's `(node_id, moq_addr)` with `halo-discovery`.
pub async fn register_publisher(
    server: SocketAddr,
    node_id: [u8; 32],
    moq_addr: SocketAddr,
) -> Result<PublisherRegistration> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).context("failed to bind ephemeral discovery socket")?;
    let runtime = quinn::default_runtime().context("no async runtime available")?;

    let mut endpoint =
        quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
            .context("failed to create publisher registration QUIC endpoint")?;
    endpoint.set_default_client_config(build_client_config(true)?);

    let conn = tokio::time::timeout(DISCOVERY_TIMEOUT, endpoint.connect(server, "localhost")?)
        .await
        .with_context(|| format!("timed out connecting to discovery server {server}"))?
        .with_context(|| format!("failed to connect to discovery server {server}"))?;

    let (mut send, mut recv) = tokio::time::timeout(DISCOVERY_TIMEOUT, conn.open_bi())
        .await
        .context("timed out opening registration bidi stream")?
        .context("failed to open registration bidi stream")?;

    let req = ClientMsg::Register { node_id, moq_addr };
    tokio::time::timeout(DISCOVERY_TIMEOUT, write_client_msg(&mut send, &req))
        .await
        .context("timed out sending Register message")??;

    match tokio::time::timeout(DISCOVERY_TIMEOUT, read_server_msg(&mut recv))
        .await
        .context("timed out waiting for RegisterOk")??
    {
        Some(ServerMsg::RegisterOk) => {
            tracing::info!(%server, %moq_addr, "registered publisher with discovery server");
            Ok(PublisherRegistration {
                _endpoint: endpoint,
                conn,
                _send: send,
                recv,
            })
        }
        other => anyhow::bail!("unexpected response to Register: {other:?}"),
    }
}

#[derive(Debug)]
struct SkipServerVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
