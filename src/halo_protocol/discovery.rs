use anyhow::{Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const DISCOVERY_ALPN: &[u8] = b"halo-discovery/2";
pub const DEFAULT_DISCOVERY_PORT: u16 = 4444;

const TAG_PROBE: u8 = 0x01;
const TAG_REGISTER: u8 = 0x02;
const TAG_CONNECT_REQUEST: u8 = 0x03;

const TAG_PROBE_OK: u8 = 0x81;
const TAG_REGISTER_OK: u8 = 0x82;
const TAG_INCOMING_PEER: u8 = 0x83;
const TAG_CONNECT_OK: u8 = 0x84;
const TAG_NOT_FOUND: u8 = 0x85;

/// Messages sent from a HALO node (publisher or subscriber) to `halo-discovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMsg {
    /// STUN-style probe: asks the server for our externally observed `SocketAddr`.
    Probe,
    /// Registers an active publisher on a persistent control stream.
    Register {
        node_id: [u8; 32],
        moq_addr: SocketAddr,
    },
    /// Asks the server for a publisher's `moq_addr` and triggers an `IncomingPeer` push.
    ConnectRequest { target_node_id: [u8; 32] },
}

/// Messages sent from `halo-discovery` to a HALO node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMsg {
    ProbeOk(SocketAddr),
    RegisterOk,
    IncomingPeer(SocketAddr),
    ConnectOk(SocketAddr),
    NotFound,
}

/// Encode an observed external SocketAddr:
/// `[ip_version: 1B (4 or 6)][ip_bytes: 4B or 16B][port: 2B BE]`.
pub fn encode_observed_addr(addr: SocketAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(19);
    push_addr(&mut buf, addr);
    buf
}

fn push_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr {
        SocketAddr::V6(v6) => {
            buf.push(6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        SocketAddr::V4(v4) => {
            buf.push(4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
    }
}

/// Decode an observed external SocketAddr sent by the discovery server.
pub fn decode_observed_addr(bytes: &[u8]) -> Result<SocketAddr> {
    anyhow::ensure!(!bytes.is_empty(), "empty discovery response");
    match bytes[0] {
        6 => {
            anyhow::ensure!(bytes.len() == 19, "invalid IPv6 discovery response length");
            let octets: [u8; 16] = bytes[1..17]
                .try_into()
                .context("failed to read IPv6 address")?;
            let port = u16::from_be_bytes([bytes[17], bytes[18]]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        4 => {
            anyhow::ensure!(bytes.len() == 7, "invalid IPv4 discovery response length");
            let octets: [u8; 4] = bytes[1..5]
                .try_into()
                .context("failed to read IPv4 address")?;
            let port = u16::from_be_bytes([bytes[5], bytes[6]]);
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        v => anyhow::bail!("unsupported IP version in discovery response: {v}"),
    }
}

async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<SocketAddr> {
    let mut buf = [0u8; 19];
    r.read_exact(&mut buf[..1])
        .await
        .context("failed to read IP version")?;
    let len = match buf[0] {
        4 => 7,
        6 => 19,
        v => anyhow::bail!("unsupported IP version in discovery message: {v}"),
    };
    r.read_exact(&mut buf[1..len])
        .await
        .context("failed to read socket address bytes")?;
    decode_observed_addr(&buf[..len])
}

/// Write a tagged [`ClientMsg`] to a QUIC stream.
pub async fn write_client_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &ClientMsg) -> Result<()> {
    let mut buf = Vec::with_capacity(52);
    match *msg {
        ClientMsg::Probe => buf.push(TAG_PROBE),
        ClientMsg::Register { node_id, moq_addr } => {
            buf.push(TAG_REGISTER);
            buf.extend_from_slice(&node_id);
            push_addr(&mut buf, moq_addr);
        }
        ClientMsg::ConnectRequest { target_node_id } => {
            buf.push(TAG_CONNECT_REQUEST);
            buf.extend_from_slice(&target_node_id);
        }
    }
    w.write_all(&buf)
        .await
        .context("failed to write discovery client message")?;
    Ok(())
}

/// Read a tagged [`ClientMsg`] from a QUIC stream.
pub async fn read_client_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<ClientMsg> {
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag)
        .await
        .context("failed to read client message tag")?;
    match tag[0] {
        TAG_PROBE => Ok(ClientMsg::Probe),
        TAG_REGISTER => {
            let mut node_id = [0u8; 32];
            r.read_exact(&mut node_id)
                .await
                .context("failed to read Register node_id")?;
            let moq_addr = read_addr(r).await.context("failed to read Register addr")?;
            Ok(ClientMsg::Register { node_id, moq_addr })
        }
        TAG_CONNECT_REQUEST => {
            let mut target_node_id = [0u8; 32];
            r.read_exact(&mut target_node_id)
                .await
                .context("failed to read ConnectRequest target_node_id")?;
            Ok(ClientMsg::ConnectRequest { target_node_id })
        }
        other => anyhow::bail!("unknown discovery client message tag: 0x{other:02x}"),
    }
}

/// Write a tagged [`ServerMsg`] to a QUIC stream.
pub async fn write_server_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &ServerMsg) -> Result<()> {
    let mut buf = Vec::with_capacity(20);
    match *msg {
        ServerMsg::ProbeOk(addr) => {
            buf.push(TAG_PROBE_OK);
            push_addr(&mut buf, addr);
        }
        ServerMsg::RegisterOk => buf.push(TAG_REGISTER_OK),
        ServerMsg::IncomingPeer(addr) => {
            buf.push(TAG_INCOMING_PEER);
            push_addr(&mut buf, addr);
        }
        ServerMsg::ConnectOk(addr) => {
            buf.push(TAG_CONNECT_OK);
            push_addr(&mut buf, addr);
        }
        ServerMsg::NotFound => buf.push(TAG_NOT_FOUND),
    }
    w.write_all(&buf)
        .await
        .context("failed to write discovery server message")?;
    Ok(())
}

/// Read the next tagged [`ServerMsg`] from a QUIC stream.
///
/// Returns `Ok(None)` if the stream ended cleanly before the next message tag.
pub async fn read_server_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<ServerMsg>> {
    let mut tag = [0u8; 1];
    if r.read(&mut tag)
        .await
        .context("failed to read server message tag")?
        == 0
    {
        return Ok(None);
    }
    let msg = match tag[0] {
        TAG_PROBE_OK => ServerMsg::ProbeOk(read_addr(r).await?),
        TAG_REGISTER_OK => ServerMsg::RegisterOk,
        TAG_INCOMING_PEER => ServerMsg::IncomingPeer(read_addr(r).await?),
        TAG_CONNECT_OK => ServerMsg::ConnectOk(read_addr(r).await?),
        TAG_NOT_FOUND => ServerMsg::NotFound,
        other => anyhow::bail!("unknown discovery server message tag: 0x{other:02x}"),
    };
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn observed_addr_round_trip() {
        let v6 = SocketAddr::new(IpAddr::V6("2a01:cb00::42".parse().unwrap()), 51234);
        assert_eq!(decode_observed_addr(&encode_observed_addr(v6)).unwrap(), v6);

        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 4443);
        assert_eq!(decode_observed_addr(&encode_observed_addr(v4)).unwrap(), v4);
    }

    #[tokio::test]
    async fn client_msgs_round_trip_in_sequence() {
        let v6 = SocketAddr::new(IpAddr::V6("2a01:cb00::42".parse().unwrap()), 4443);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 5555);
        let msgs = [
            ClientMsg::Probe,
            ClientMsg::Register {
                node_id: [0x11; 32],
                moq_addr: v6,
            },
            ClientMsg::Register {
                node_id: [0x22; 32],
                moq_addr: v4,
            },
            ClientMsg::ConnectRequest {
                target_node_id: [0x33; 32],
            },
        ];

        let mut wire = Vec::new();
        for msg in &msgs {
            write_client_msg(&mut wire, msg).await.unwrap();
        }

        let mut cursor = Cursor::new(wire);
        for expected in msgs {
            assert_eq!(read_client_msg(&mut cursor).await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn server_msgs_round_trip_and_clean_eof() {
        let v6 = SocketAddr::new(IpAddr::V6("2a01:cb00::99".parse().unwrap()), 51000);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 4443);
        let msgs = [
            ServerMsg::RegisterOk,
            ServerMsg::IncomingPeer(v6),
            ServerMsg::IncomingPeer(v4),
            ServerMsg::ProbeOk(v6),
            ServerMsg::ConnectOk(v4),
            ServerMsg::NotFound,
        ];

        let mut wire = Vec::new();
        for msg in &msgs {
            write_server_msg(&mut wire, msg).await.unwrap();
        }

        let mut cursor = Cursor::new(wire);
        for expected in msgs {
            assert_eq!(read_server_msg(&mut cursor).await.unwrap(), Some(expected));
        }
        assert_eq!(read_server_msg(&mut cursor).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_unknown_tags_and_truncated_frames() {
        let mut bad_client = Cursor::new(vec![0xff]);
        assert!(read_client_msg(&mut bad_client).await.is_err());

        let mut bad_server = Cursor::new(vec![0x7f]);
        assert!(read_server_msg(&mut bad_server).await.is_err());

        // Truncated IncomingPeer (tag + IPv6 version byte, missing address bytes)
        let mut truncated = Cursor::new(vec![TAG_INCOMING_PEER, 6, 0x20, 0x01]);
        assert!(read_server_msg(&mut truncated).await.is_err());
    }
}
