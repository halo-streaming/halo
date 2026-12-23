//! MoQ stream subscriber.

use anyhow::{Context, Result};
use moq_native_ietf::{quic, tls};
use moq_transport::{serve, session::Subscriber};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;
use tokio::io::AsyncWrite;
use tracing::{Level, event};
use url::Url;

use crate::halo_core::thief_socket::{DEFAULT_PUNCH_COUNT, DEFAULT_PUNCH_INTERVAL};
use crate::halo_protocol::node::{DEFAULT_PORT, Ticket};

const PUNCH_WAIT_TIMEOUT: Duration = Duration::from_millis(300);

/// Connects to a MoQ publisher over raw QUIC, subscribes to its announced stream,
/// and writes the received fragmented MP4 bytes into `output`.
///
/// The future runs until the stream or session ends. Callers that want interactive
/// cancellation (such as Ctrl+C in a CLI or a stop button in a GUI) should cancel
/// or `tokio::select!` this future.
///
/// # Examples
/// ```no_run
/// # async fn run(ticket: &str) -> anyhow::Result<()> {
/// let addr = halo::parse_ticket(ticket)?;
/// halo::subscribe(addr, tokio::io::stdout()).await
/// # }
/// ```
pub async fn subscribe<W>(addr: SocketAddr, output: W) -> Result<()>
where
    W: AsyncWrite + Send + Unpin + 'static,
{
    subscribe_inner(addr, None, output, None).await
}

/// Connect to a MoQ publisher using a decoded [`Ticket`], optionally coordinating
/// simultaneous firewall hole-punching through a `halo-discovery` rendezvous server.
pub async fn subscribe_with_discovery<O>(
    ticket: &Ticket,
    my_node_id: [u8; 32],
    output: O,
    discovery: Option<SocketAddr>,
) -> Result<()>
where
    O: AsyncWrite + Send + Unpin + 'static,
{
    let fallback_addr = SocketAddr::new(ticket.ip, DEFAULT_PORT);
    subscribe_inner(
        fallback_addr,
        Some((ticket.node_id, my_node_id)),
        output,
        discovery,
    )
    .await
}

async fn subscribe_inner<O>(
    fallback_addr: SocketAddr,
    ids: Option<([u8; 32], [u8; 32])>,
    output: O,
    discovery: Option<SocketAddr>,
) -> Result<()>
where
    O: AsyncWrite + Send + Unpin + 'static,
{
    // The TLS config we load disables verification entirely.
    // This way, self-signed certs are valid. We'll take care of TLS later.
    let tls = tls::Args {
        disable_verify: true,
        ..Default::default()
    }
    .load()?;

    // Bind an ephemeral UDP socket matching the discovery server's (or fallback target's) IP family.
    let use_ipv4 = discovery.map_or(fallback_addr.is_ipv4(), |s| s.is_ipv4());
    let bind: SocketAddr = if use_ipv4 {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let socket = UdpSocket::bind(bind).context("UDP bind failed")?;

    let (target_addr, punch_node_id) = match (discovery, ids) {
        (Some(server), Some((target_node_id, my_node_id))) => {
            let resolved =
                crate::halo_core::discovery::request_peer_connect(&socket, server, target_node_id)
                    .await?;
            (resolved, Some(my_node_id))
        }
        _ => (fallback_addr, None),
    };

    let (thief_wrapper, mut thief) = crate::halo_core::thief_socket::thief_socket_pair();
    let quic_config =
        quic::Config::with_socket(socket, None, tls).with_socket_wrapper(thief_wrapper);
    let endpoint = quic::Endpoint::new(quic_config).context("QUIC endpoint creation failed")?;

    // If rendezvous was used, punch our firewall in parallel with the publisher before dialing QUIC.
    let punch_task = if let Some(my_node_id) = punch_node_id {
        let sender = thief.sender();
        let task = tokio::spawn(async move {
            sender
                .punch_burst(
                    target_addr,
                    my_node_id,
                    DEFAULT_PUNCH_COUNT,
                    DEFAULT_PUNCH_INTERVAL,
                )
                .await;
        });

        // Give the publisher's return HALO_PUNCH a brief window to arrive so the first QUIC Initial lands cleanly.
        match tokio::time::timeout(PUNCH_WAIT_TIMEOUT, thief.recv_punch()).await {
            Ok(Some(punch)) => {
                tracing::info!(from = %punch.from, "received return HALO_PUNCH; starting QUIC handshake");
            }
            Ok(None) | Err(_) => {
                tracing::debug!(
                    "no return HALO_PUNCH within {PUNCH_WAIT_TIMEOUT:?}; proceeding with QUIC handshake"
                );
            }
        }
        Some(task)
    } else {
        None
    };

    // moqt:// is for raw QUIC, https:// would be for WebTransport
    let url = Url::parse(&format!("moqt://{target_addr}"))?;
    event!(Level::INFO, "connecting to {url}");

    let connect_res = endpoint.client.connect(&url, None).await;
    if let Some(task) = punch_task {
        task.abort();
    }
    let (session, cid, transport) = connect_res.context("failed to connect")?;
    event!(Level::INFO, "connected, cid={cid}");

    let (session, subscriber) = Subscriber::connect(session, transport)
        .await
        .context("MoQ setup failed")?;

    let receive = async move {
        // The publisher announces its namespace right after setup. Wait for it, accept it,
        // and subscribe to that namespace.
        let mut announces = subscriber.clone();
        let mut announced =
            tokio::time::timeout(Duration::from_secs(10), announces.published_namespace())
                .await
                .context("timed out waiting for the publisher to announce a stream")?
                .context("connection closed before the publisher announced a stream")?;
        announced.ok().context("failed to accept the announce")?;

        let namespace = announced.info.namespace.clone();
        tracing::info!(%namespace, "publisher announced stream; receiving");

        let tracks = serve::Tracks::new(namespace);
        let mut media = moq_sub::media::Media::new(subscriber, tracks, output, false).await?;
        let res = media.run().await.context("media error");
        drop(announced); // held until here so the announce stays accepted
        res
    };

    let punch_loop = async move {
        while let Some(punch) = thief.recv_punch().await {
            tracing::info!(from = %punch.from, has_node_id = punch.node_id.is_some(), "received HALO_PUNCH");
        }
        std::future::pending::<Result<()>>().await
    };

    tokio::select! {
        res = session.run() => res.context("session error"),
        res = receive => res,
        res = punch_loop => res,
    }
}
