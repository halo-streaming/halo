use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::mpsc;

use crate::halo_protocol::punch::{PunchPacket, encode_punch, parse_punch};

const PUNCH_CHANNEL_CAPACITY: usize = 64;
pub const DEFAULT_PUNCH_COUNT: usize = 8;
pub const DEFAULT_PUNCH_INTERVAL: Duration = Duration::from_millis(150);

/// Mini-MagicSock wrapping Quinn's `AsyncUdpSocket`.
///
/// - `poll_recv`: steals incoming `HALO_PUNCH` datagrams onto a bounded channel and forwards
///   all other datagrams (QUIC/MoQ) untouched to Quinn.
/// - `ThiefHandle::punch_peer`: sends `HALO_PUNCH` datagrams out of the exact same
///   UDP socket to open stateful IPv6 firewalls.
pub struct ThiefSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    punch_tx: mpsc::Sender<PunchPacket>,
}

impl fmt::Debug for ThiefSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThiefSocket")
            .field("inner", &self.inner)
            .finish()
    }
}

/// Cloneable handle to send `HALO_PUNCH` datagrams out of a [`ThiefSocket`].
#[derive(Clone)]
pub struct ThiefSender {
    socket: Arc<OnceLock<Arc<dyn AsyncUdpSocket>>>,
}

/// Control handle paired with a [`ThiefSocket`] to send `HALO_PUNCH` packets and
/// receive intercepted punches.
pub struct ThiefHandle {
    sender: ThiefSender,
    punch_rx: mpsc::Receiver<PunchPacket>,
}

/// Create a `(socket_wrapper_fn, ThiefHandle)` pair ready for
/// `moq_native_ietf::quic::Config::with_socket_wrapper`.
pub fn thief_socket_pair() -> (
    impl Fn(Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> + Send + Sync + 'static,
    ThiefHandle,
) {
    let (punch_tx, punch_rx) = mpsc::channel(PUNCH_CHANNEL_CAPACITY);
    let socket = Arc::new(OnceLock::new());
    let slot = socket.clone();

    let wrapper = move |inner: Arc<dyn AsyncUdpSocket>| -> Arc<dyn AsyncUdpSocket> {
        let _ = slot.set(inner.clone());
        Arc::new(ThiefSocket {
            inner,
            punch_tx: punch_tx.clone(),
        })
    };

    (
        wrapper,
        ThiefHandle {
            sender: ThiefSender { socket },
            punch_rx,
        },
    )
}

impl ThiefSender {
    /// Send a `HALO_PUNCH` datagram to `target` from the same UDP socket Quinn uses.
    pub async fn punch_peer(&self, target: SocketAddr, node_id: [u8; 32]) -> Result<()> {
        let sock = self
            .socket
            .get()
            .ok_or_else(|| anyhow::anyhow!("ThiefSocket is not attached to a QUIC endpoint yet"))?
            .clone();
        let payload = encode_punch(&node_id);
        let transmit = Transmit {
            destination: target,
            ecn: None,
            contents: &payload,
            segment_size: None,
            src_ip: None,
        };
        let mut poller = sock.clone().create_io_poller();
        loop {
            match sock.try_send(&transmit) {
                Ok(()) => {
                    tracing::debug!(%target, "sent HALO_PUNCH");
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Send a burst of `HALO_PUNCH` packets to `target` to open stateful firewalls.
    pub async fn punch_burst(
        &self,
        target: SocketAddr,
        node_id: [u8; 32],
        count: usize,
        interval: Duration,
    ) {
        for i in 0..count {
            if let Err(err) = self.punch_peer(target, node_id).await {
                tracing::warn!(%target, attempt = i + 1, "failed to send HALO_PUNCH: {err:#}");
                return;
            }
            if i + 1 < count {
                tokio::time::sleep(interval).await;
            }
        }
    }
}

impl ThiefHandle {
    /// Clone a sender handle for spawning concurrent hole-punch bursts.
    pub fn sender(&self) -> ThiefSender {
        self.sender.clone()
    }

    /// Send a `HALO_PUNCH` datagram to `target` from the same UDP socket Quinn uses.
    pub async fn punch_peer(&self, target: SocketAddr, node_id: [u8; 32]) -> Result<()> {
        self.sender.punch_peer(target, node_id).await
    }

    /// Receive the next intercepted `HALO_PUNCH` datagram.
    pub async fn recv_punch(&mut self) -> Option<PunchPacket> {
        self.punch_rx.recv().await
    }
}

impl AsyncUdpSocket for ThiefSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let n = match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };

            let mut write_idx = 0;
            for i in 0..n {
                let mut m = meta[i];
                if m.len == 0 {
                    continue;
                }

                let stride = m.stride.max(1);
                if m.len <= stride {
                    // Single datagram (common path)
                    if let Some(punch) = parse_punch(m.addr, &bufs[i][..m.len]) {
                        tracing::debug!(from = %punch.from, "intercepted HALO_PUNCH");
                        if let Err(mpsc::error::TrySendError::Full(_)) =
                            self.punch_tx.try_send(punch)
                        {
                            tracing::debug!(from = %m.addr, "dropped HALO_PUNCH: channel full");
                        }
                        continue;
                    }
                } else {
                    // UDP GRO coalesced multiple segments into bufs[i][..m.len]
                    let mut kept = 0usize;
                    let mut offset = 0usize;
                    while offset < m.len {
                        let end = (offset + stride).min(m.len);
                        if let Some(punch) = parse_punch(m.addr, &bufs[i][offset..end]) {
                            tracing::debug!(from = %punch.from, "intercepted HALO_PUNCH");
                            if let Err(mpsc::error::TrySendError::Full(_)) =
                                self.punch_tx.try_send(punch)
                            {
                                tracing::debug!(from = %m.addr, "dropped HALO_PUNCH: channel full");
                            }
                        } else {
                            if kept != offset {
                                bufs[i].copy_within(offset..end, kept);
                            }
                            kept += end - offset;
                        }
                        offset = end;
                    }
                    if kept == 0 {
                        continue;
                    }
                    m.len = kept;
                }

                if write_idx != i {
                    let (head, tail) = bufs.split_at_mut(i);
                    head[write_idx][..m.len].copy_from_slice(&tail[0][..m.len]);
                }
                meta[write_idx] = m;
                write_idx += 1;
            }

            if write_idx > 0 {
                return Poll::Ready(Ok(write_idx));
            }
            // All datagrams in this batch were HALO_PUNCH; poll again so we never return Ok(0) to Quinn.
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[tokio::test]
    async fn punch_peer_fails_before_endpoint_attached() {
        let (_wrapper, thief) = thief_socket_pair();
        let target: SocketAddr = "[::1]:4443".parse().unwrap();
        assert!(thief.punch_peer(target, [1u8; 32]).await.is_err());
    }

    #[tokio::test]
    async fn punch_burst_sends_and_thief_intercepts_punches() {
        let std_sock = UdpSocket::bind("[::1]:0").unwrap();
        let quic_addr = std_sock.local_addr().unwrap();
        let runtime = quinn::default_runtime().unwrap();
        let inner = runtime.wrap_udp_socket(std_sock).unwrap();

        let (wrapper, mut thief) = thief_socket_pair();
        let wrapped = wrapper(inner);
        let _endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            wrapped,
            runtime,
        )
        .unwrap();

        let peer = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let my_id = [0xAA; 32];
        let peer_id = [0xBB; 32];

        // Outbound burst via cloneable ThiefSender
        let sender = thief.sender();
        sender
            .punch_burst(peer_addr, my_id, 3, Duration::from_millis(10))
            .await;

        let mut buf = [0u8; 64];
        for _ in 0..3 {
            let (n, from) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .expect("timed out waiting for HALO_PUNCH")
                .unwrap();
            assert_eq!(from, quic_addr);
            assert_eq!(
                parse_punch(from, &buf[..n]),
                Some(PunchPacket {
                    from: quic_addr,
                    node_id: Some(my_id),
                })
            );
        }

        // Inbound punch stolen before Quinn sees it
        peer.send_to(&encode_punch(&peer_id), quic_addr)
            .await
            .unwrap();
        let stolen = tokio::time::timeout(Duration::from_secs(1), thief.recv_punch())
            .await
            .expect("timed out waiting for intercepted HALO_PUNCH")
            .expect("punch channel closed");
        assert_eq!(stolen.from, peer_addr);
        assert_eq!(stolen.node_id, Some(peer_id));
    }
}
