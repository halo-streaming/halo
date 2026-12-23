//! MoQ stream publisher.

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use local_ip_address::list_afinet_netifas;
use mp4::ReadBox;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Notify, broadcast, mpsc, watch};

use moq_native_ietf::{quic, tls};
use moq_transport::{
    coding::TrackNamespace,
    serve,
    session::{Publisher as MoqPublisher, Transport, transport::Session as TransportSession},
};

use crate::halo_core::discovery::PublisherRegistration;
use crate::halo_core::thief_socket::{DEFAULT_PUNCH_COUNT, DEFAULT_PUNCH_INTERVAL};
use crate::halo_protocol::node::{DEFAULT_PORT, encode_ticket};

const MAX_CHAT_MESSAGE_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub sender_id: String,
    pub author: String,
    pub content: String,
}

pub struct AudioInput {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: mpsc::Receiver<Vec<i16>>,
}

fn detect_publisher_ip() -> Result<IpAddr> {
    if let Ok(ip) = detect_publisher_ipv6() {
        return Ok(IpAddr::V6(ip));
    }

    let destinations = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)];

    let mut errors = Vec::new();
    for destination in destinations {
        let bind = match destination {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        match UdpSocket::bind(bind).and_then(|socket| {
            socket.connect(destination)?;
            socket.local_addr()
        }) {
            Ok(address) => return Ok(address.ip()),
            Err(error) => errors.push(format!("{destination}: {error}")),
        }
    }

    anyhow::bail!(
        "impossible de détecter une adresse IPv6 ou IPv4 utilisable : {}",
        errors.join("; ")
    )
}

// fMP4 (moof + mdat) fragment
// Every subscriber starts video playback at a keyframe (I-frame)
#[derive(Clone)]
struct Fragment {
    data: Bytes,
    keyframe: bool,
}

// We have to convert the mp4 file to fMP4 (fragmented mp4) to serve it over MoQ.
// At first the fmp4 contains "ftyp" and "moov" segments which are file type identifier
// and initialization metadata, respectively.
// Then it is consisting only of "moof" (fragment metadata) and "mdat" (fragment media data).
// The first subscriber will get the ftyp and moov so it can understand how to decode the fMP4,
// however by default the next ones will not get it. So we need a shared state between ffmpeg
// and every subscriber to share the init segment to all subscribers.
struct Hub {
    /// "ftyp" + "moov" set once ffmpeg has produced them
    init: watch::Sender<Option<Bytes>>,
    /// Live fragments in order. "broadcast" distributes each fragment
    /// to independent subscribers
    live: broadcast::Sender<Fragment>,
    /// Signaled when the first subscriber has connected (ffmpeg starts then).
    first_peer: Notify,
}

/// Bound MoQ video publisher ready to serve subscribers.
///
/// Create with [`Publisher::bind`], share [`Publisher::ticket`] with subscribers,
/// and await [`Publisher::run`].
pub struct Publisher {
    source: VideoSource,
    ticket: String,
    server: quic::Server,
    node_id: [u8; 32],
    thief: crate::halo_core::thief_socket::ThiefHandle,
    registration: Option<PublisherRegistration>,
    chat_listener: std::net::TcpListener,
    chat_tx: broadcast::Sender<ChatMessage>,
    _cert_dir: tempfile::TempDir,
}

enum VideoSource {
    File(PathBuf),
    Camera(PathBuf),
}

impl VideoSource {
    fn description(&self) -> String {
        match self {
            Self::File(path) => format!("file: {}", path.display()),
            Self::Camera(path) => format!("camera: {}", path.display()),
        }
    }
}

impl Publisher {
    /// Validates `file`, binds the IPv6 QUIC endpoint on [`DEFAULT_PORT`],
    /// and generates the join ticket for `node_id`.
    ///
    /// Must be called inside a Tokio runtime.
    pub fn bind(file: impl AsRef<Path>, node_id: [u8; 32]) -> Result<Self> {
        let path = file.as_ref();
        anyhow::ensure!(path.is_file(), "video file not found: {}", path.display());
        Self::bind_source(VideoSource::File(path.to_path_buf()), node_id)
    }

    /// Binds a Linux V4L2 camera or video capture device.
    ///
    /// `device` is usually a path such as `/dev/video0`. The system FFmpeg
    /// installation must include the `v4l2` input device.
    ///
    /// Must be called inside a Tokio runtime.
    pub fn bind_camera(device: impl AsRef<Path>, node_id: [u8; 32]) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let path = device.as_ref();
            anyhow::ensure!(path.exists(), "video device not found: {}", path.display());
            Self::bind_source(VideoSource::Camera(path.to_path_buf()), node_id)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (device, node_id);
            anyhow::bail!("camera streaming is currently supported on Linux only");
        }
    }

    pub async fn bind_with_discovery(
        file: impl AsRef<Path>,
        node_id: [u8; 32],
        discovery: Option<SocketAddr>,
    ) -> Result<Self> {
        let path = file.as_ref();
        anyhow::ensure!(path.is_file(), "video file not found: {}", path.display());
        if discovery.is_none() {
            return Self::bind_source(VideoSource::File(path.to_path_buf()), node_id);
        }
        let bind = match discovery {
            Some(server) if server.is_ipv4() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT)
            }
            _ => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_PORT),
        };
        Self::bind_with(path, node_id, bind, None, discovery).await
    }

    pub async fn bind_camera_with_discovery(
        device: impl AsRef<Path>,
        node_id: [u8; 32],
        discovery: Option<SocketAddr>,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let path = device.as_ref();
            anyhow::ensure!(path.exists(), "video device not found: {}", path.display());
            Self::bind_source_with_discovery(
                VideoSource::Camera(path.to_path_buf()),
                node_id,
                discovery,
            )
            .await
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (device, node_id, discovery);
            anyhow::bail!("camera streaming is currently supported on Linux only");
        }
    }

    fn bind_source(source: VideoSource, node_id: [u8; 32]) -> Result<Self> {
        let ip = match std::env::var("HALO_PUBLISHER_IP") {
            Ok(value) => value
                .parse::<IpAddr>()
                .with_context(|| format!("HALO_PUBLISHER_IP invalide : {value}"))?,
            Err(std::env::VarError::NotPresent) => detect_publisher_ip()?,
            Err(error) => return Err(error).context("impossible de lire HALO_PUBLISHER_IP"),
        };
        let bind = match ip {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_PORT),
        };
        let socket = UdpSocket::bind(bind)
            .with_context(|| format!("failed to bind UDP socket to {bind}"))?;
        Self::bind_source_on_socket(source, node_id, ip, bind, socket, None)
    }

    async fn bind_with(
        path: &Path,
        node_id: [u8; 32],
        bind: SocketAddr,
        advertise_ip: Option<IpAddr>,
        discovery: Option<SocketAddr>,
    ) -> Result<Self> {
        anyhow::ensure!(path.is_file(), "video file not found: {}", path.display());
        Self::bind_source_with_config(
            VideoSource::File(path.to_path_buf()),
            node_id,
            bind,
            advertise_ip,
            discovery,
        )
        .await
    }

    async fn bind_source_with_discovery(
        source: VideoSource,
        node_id: [u8; 32],
        discovery: Option<SocketAddr>,
    ) -> Result<Self> {
        if discovery.is_none() {
            return Self::bind_source(source, node_id);
        }
        let bind = match discovery {
            Some(server) if server.is_ipv4() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT)
            }
            _ => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_PORT),
        };
        Self::bind_source_with_config(source, node_id, bind, None, discovery).await
    }

    async fn bind_source_with_config(
        source: VideoSource,
        node_id: [u8; 32],
        bind: SocketAddr,
        advertise_ip: Option<IpAddr>,
        discovery: Option<SocketAddr>,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(bind)
            .with_context(|| format!("failed to bind UDP socket to {bind}"))?;
        let observed = match discovery {
            Some(server) => {
                Some(crate::halo_core::discovery::discover_external_addr(&socket, server).await?)
            }
            None => None,
        };
        let ip = match (advertise_ip, observed) {
            (Some(ip), _) => ip,
            (None, Some(address)) => address.ip(),
            (None, None) => match std::env::var("HALO_PUBLISHER_IP") {
                Ok(value) => value
                    .parse::<IpAddr>()
                    .with_context(|| format!("HALO_PUBLISHER_IP invalide : {value}"))?,
                Err(std::env::VarError::NotPresent) => detect_publisher_ip()?,
                Err(error) => return Err(error).context("impossible de lire HALO_PUBLISHER_IP"),
            },
        };
        let mut publisher = Self::bind_source_on_socket(source, node_id, ip, bind, socket, None)?;
        if let (Some(server), Some(address)) = (discovery, observed) {
            publisher.registration = Some(
                crate::halo_core::discovery::register_publisher(server, node_id, address).await?,
            );
        }
        Ok(publisher)
    }

    fn bind_source_on_socket(
        source: VideoSource,
        node_id: [u8; 32],
        ip: IpAddr,
        bind: SocketAddr,
        socket: UdpSocket,
        registration: Option<PublisherRegistration>,
    ) -> Result<Self> {
        let dir = tempfile::tempdir().context("failed to create temp dir for certificate")?;
        let (cert, key) = write_self_signed(dir.path())?;

        // Configure TLS arguments (no verification)
        let mut tls_args = tls::Args {
            disable_verify: true,
            ..Default::default()
        };
        tls_args.cert.push(cert);
        tls_args.key.push(key);
        let tls = tls_args.load()?;

        let (thief_wrapper, thief) = crate::halo_core::thief_socket::thief_socket_pair();
        let quic_config =
            quic::Config::with_socket(socket, None, tls).with_socket_wrapper(thief_wrapper);
        let endpoint = quic::Endpoint::new(quic_config)?;
        let server = endpoint.server.context("TLS config missing")?;
        let chat_listener = std::net::TcpListener::bind(bind)
            .context("failed to bind chat TCP listener on the HALO port")?;
        chat_listener
            .set_nonblocking(true)
            .context("failed to configure chat listener")?;
        let (chat_tx, _) = broadcast::channel(128);

        let ticket = encode_ticket(&node_id, ip);

        tracing::info!(
            listen = %server.local_addr()?,
            source = %source.description(),
            ticket = %ticket,
            "publisher ready, waiting for subscribers"
        );

        Ok(Self {
            source,
            ticket,
            server,
            node_id,
            thief,
            registration,
            chat_listener,
            chat_tx,
            _cert_dir: dir,
        })
    }

    /// Returns the z-base32 join ticket subscribers use to connect to this publisher.
    pub fn ticket(&self) -> &str {
        &self.ticket
    }

    /// Returns the local socket address the QUIC server is listening on.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.server.local_addr()
    }

    /// Send a `HALO_PUNCH` UDP datagram from this publisher's QUIC socket to open a firewall pinhole.
    pub async fn punch_peer(&self, target: SocketAddr) -> Result<()> {
        self.thief.punch_peer(target, self.node_id).await
    }

    pub fn thief_mut(&mut self) -> &mut crate::halo_core::thief_socket::ThiefHandle {
        &mut self.thief
    }

    pub fn chat_sender(&self) -> broadcast::Sender<ChatMessage> {
        self.chat_tx.clone()
    }

    pub fn subscribe_chat(&self) -> broadcast::Receiver<ChatMessage> {
        self.chat_tx.subscribe()
    }

    /// Accepts subscribers and streams the configured source via `ffmpeg` until stopped or an error occurs.
    ///
    /// Callers handle cancellation (e.g., Ctrl+C) by dropping or `tokio::select!`-ing this future.
    pub async fn run(self) -> Result<()> {
        self.run_with_audio(None).await
    }

    /// Accepts subscribers and publishes video with optional live microphone PCM audio.
    ///
    /// Audio samples must be interleaved signed 16-bit PCM at the provided sample rate
    /// and channel count. When provided, FFmpeg reads them from stdin and encodes AAC.
    pub async fn run_with_audio(self, audio: Option<AudioInput>) -> Result<()> {
        let (init, _) = watch::channel(None);
        let (live, _) = broadcast::channel(1024);
        let hub = Arc::new(Hub {
            init,
            live,
            first_peer: Notify::new(),
        });

        let Self {
            source,
            server,
            node_id,
            mut thief,
            registration,
            chat_listener,
            chat_tx,
            _cert_dir,
            ..
        } = self;
        let chat_listener = TcpListener::from_std(chat_listener)?;
        let punch_sender = thief.sender();
        let punch_loop = async {
            while let Some(punch) = thief.recv_punch().await {
                tracing::info!(from = %punch.from, has_node_id = punch.node_id.is_some(), "received HALO_PUNCH");
            }
            std::future::pending::<Result<()>>().await
        };

        let rendezvous_loop = async move {
            if let Some(mut reg) = registration {
                // shortcut: no auto-reconnect if halo-discovery disconnects mid-stream; existing MoQ viewers stay connected
                loop {
                    match reg.next_incoming_peer().await {
                        Ok(Some(sub_addr)) => {
                            tracing::info!(peer = %sub_addr, "rendezvous announced incoming peer; punching firewall");
                            let sender = punch_sender.clone();
                            tokio::spawn(async move {
                                sender
                                    .punch_burst(
                                        sub_addr,
                                        node_id,
                                        DEFAULT_PUNCH_COUNT,
                                        DEFAULT_PUNCH_INTERVAL,
                                    )
                                    .await;
                            });
                        }
                        Ok(None) => {
                            tracing::warn!(
                                "discovery control stream closed; continuing without rendezvous"
                            );
                            break;
                        }
                        Err(err) => {
                            tracing::warn!(
                                "discovery control stream error: {err:#}; continuing without rendezvous"
                            );
                            break;
                        }
                    }
                }
            }
            std::future::pending::<Result<()>>().await
        };

        let result = tokio::select! {
            res = accept_loop(server, hub.clone()) => res,
            res = run_chat(chat_listener, chat_tx) => res,
            res = run_ffmpeg(&source, hub, audio) => res,
            res = punch_loop => res,
            res = rendezvous_loop => res,
        };
        drop(_cert_dir);
        result
    }
}

async fn run_chat(listener: TcpListener, chat_tx: broadcast::Sender<ChatMessage>) -> Result<()> {
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .context("failed to accept chat client")?;
        let chat_tx = chat_tx.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_chat_peer(stream, chat_tx).await {
                tracing::warn!("chat client disconnected: {error:#}");
            }
        });
    }
}

async fn serve_chat_peer(stream: TcpStream, chat_tx: broadcast::Sender<ChatMessage>) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut outgoing = chat_tx.subscribe();

    loop {
        tokio::select! {
            result = reader.read_u32() => {
                let message_len = match result {
                    Ok(message_len) => message_len as usize,
                    Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(error) => return Err(error).context("failed to read chat message size"),
                };
                anyhow::ensure!(
                    message_len > 0 && message_len <= MAX_CHAT_MESSAGE_BYTES,
                    "chat message exceeds the size limit"
                );
                let mut incoming = vec![0; message_len];
                reader.read_exact(&mut incoming).await.context("failed to read chat message body")?;
                let message: ChatMessage = serde_json::from_slice(&incoming).context("invalid chat message")?;
                anyhow::ensure!(
                    !message.sender_id.is_empty() && message.sender_id.len() <= 64,
                    "invalid chat sender id"
                );
                anyhow::ensure!(
                    !message.author.is_empty() && message.author.len() <= 64,
                    "invalid chat author"
                );
                anyhow::ensure!(
                    !message.content.trim().is_empty() && message.content.len() <= 2048,
                    "invalid chat content"
                );
                chat_tx.send(message).context("no connected chat clients")?;
            }
            result = outgoing.recv() => {
                match result {
                    Ok(message) => {
                        let encoded = serde_json::to_vec(&message).context("failed to encode chat message")?;
                        anyhow::ensure!(encoded.len() <= MAX_CHAT_MESSAGE_BYTES, "chat message exceeds the size limit");
                        writer.write_u32(encoded.len() as u32).await.context("failed to send chat message size")?;
                        writer.write_all(&encoded).await.context("failed to send chat message")?;
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        anyhow::bail!("chat client missed {missed} messages");
                    }
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

/// Accept new subscriber connections.
async fn accept_loop(mut server: quic::Server, hub: Arc<Hub>) -> Result<()> {
    // Hardcoded = not good!
    let name = String::from("shrek");
    while let Some((session, info)) = server.accept().await {
        let quic::ConnInfo {
            id,
            transport,
            remote_address,
            ..
        } = info;
        let hub = hub.clone();
        let name = name.clone();
        tokio::spawn(async move {
            tracing::info!(peer=%remote_address, cid=%id, "subscriber connected");
            if let Err(err) = serve_peer(session, transport, hub, name).await {
                tracing::warn!(peer=%remote_address, "subscriber session ended: {err:#}");
            }
        });
    }
    Ok(())
}

/// Serve one subscriber with its own broadcast so it always gets the init segment (ftyp + moov).
async fn serve_peer(
    session: TransportSession,
    transport: Transport,
    hub: Arc<Hub>,
    name: String,
) -> Result<()> {
    let (session, mut publisher) = MoqPublisher::accept(session, transport)
        .await
        .context("MoQ setup failed")?;

    hub.first_peer.notify_one();

    // Join the live feed before waiting for the init segment, so no keyframe is missed.
    let live = hub.live.subscribe();

    let (writer, _requests, reader) =
        serve::Tracks::new(TrackNamespace::from_utf8_path(&name)).produce();
    let media = moq_pub::Media::new(writer, None)?;

    tokio::select! {
        res = session.run() => res.context("session error")?,
        res = publisher.publish_namespace(reader) => res.context("PUBLISH_NAMESPACE error")?,
        res = feed_peer(media, hub, live) => res?,
    }
    Ok(())
}

// wait for the init segment to be populated in the shared state (hub)
async fn wait_for_init(hub: &Hub) -> Result<Bytes> {
    let mut rx = hub.init.subscribe();
    let init = rx
        .wait_for(|init| init.is_some())
        .await
        .context("video source stopped")?
        .clone();
    init.context("missing init segment")
}

/// Feed one subscriber's "Media".
/// Feeds init segment (with codec info, etc. to understand the coming data)
/// Then live fragments starting from a keyframe.
async fn feed_peer(
    mut media: moq_pub::Media,
    hub: Arc<Hub>,
    mut live: broadcast::Receiver<Fragment>,
) -> Result<()> {
    let mut init = wait_for_init(&hub).await?;
    media
        .parse(&mut init)
        .context("failed to publish the init segment")?;

    let mut started = false;
    loop {
        match live.recv().await {
            Ok(mut fragment) => {
                started |= fragment.keyframe;
                if started {
                    media
                        .parse(&mut fragment.data)
                        .context("failed to publish a fragment")?;
                }
            }
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                anyhow::bail!("subscriber too slow: dropped after missing {missed} fragments")
            }
            Err(broadcast::error::RecvError::Closed) => anyhow::bail!("video source stopped"),
        }
    }
}

/// Turn the video source into fragmented MP4 with ffmpeg and hand it to the hub.
/// moq-pub expects a single H.264 video track in low-latency fMP4 (one fragment per
/// frame) and doesn't handle EOF yet, so we re-encode to that shape and loop the input.
async fn run_ffmpeg(source: &VideoSource, hub: Arc<Hub>, audio: Option<AudioInput>) -> Result<()> {
    hub.first_peer.notified().await;
    tracing::info!("starting ffmpeg");

    let mut command = Command::new("ffmpeg");
    command.args(["-hide_banner", "-loglevel", "error"]);
    let audio_input = audio.as_ref().map(|_| 0);
    let video_input = if let Some(audio) = &audio {
        command.args([
            "-thread_queue_size",
            "8",
            "-f",
            "s16le",
            "-ar",
            &audio.sample_rate.to_string(),
            "-ac",
            &audio.channels.to_string(),
            "-i",
            "pipe:0",
        ]);
        1
    } else {
        0
    };
    match source {
        VideoSource::File(path) => {
            command.args(["-re", "-stream_loop", "-1", "-i"]);
            command.arg(path);
        }
        VideoSource::Camera(device) => {
            #[cfg(target_os = "linux")]
            {
                command.args([
                    "-fflags",
                    "nobuffer",
                    "-flags",
                    "low_delay",
                    "-thread_queue_size",
                    "1",
                    "-probesize",
                    "32",
                    "-analyzeduration",
                    "0",
                    "-f",
                    "v4l2",
                    "-framerate",
                    "30",
                    "-video_size",
                    "640x480",
                    "-i",
                ]);
                command.arg(device);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = device;
                anyhow::bail!("camera streaming is currently supported on Linux only");
            }
        }
    }

    let video_map = format!("{video_input}:v:0");
    let audio_map = audio_input
        .map(|index| format!("{index}:a:0"))
        .unwrap_or_else(|| format!("{video_input}:a:0?"));
    let encoder_preset = if matches!(source, VideoSource::Camera(_)) {
        "ultrafast"
    } else {
        "veryfast"
    };

    let mut child = command
        .args([
            "-map",
            &video_map,
            "-map",
            &audio_map,
            // Video track flags
            "-c:v",
            "libx264", // codec = H.264
            "-profile:v",
            "main",
            "-preset",
            encoder_preset,
            "-tune",
            "zerolatency",
            "-bf",
            "0",
            "-pix_fmt",
            "yuv420p", // pixel format
            "-g",
            "48", // GOP (group of pictures) size. always begins with an I-frame (keyframe)
            "-keyint_min",
            "48", // minimum interval between I-frames
            "-sc_threshold",
            "0",
            // Audio track flags
            // the moq-pub crate supports only the AAC codec
            "-c:a",
            "aac", // codec
            "-b:a",
            "128k", // bitrate (128kbps)
            "-ar",
            "48000", // sampling frequency
            "-ac",
            "2", // number of audio channels (2 = stereo)
            "-f",
            "mp4",
            "-movflags",
            "empty_moov+separate_moof+omit_tfhd_offset",
            "-frag_duration",
            "1000",
            "-flush_packets",
            "1",
            "-",
        ])
        .stdin(if audio.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("failed to start ffmpeg (is it installed and on PATH?)")?;

    let audio_task = if let Some(mut audio) = audio {
        let mut stdin = child
            .stdin
            .take()
            .context("ffmpeg audio stdin unavailable")?;
        Some(tokio::spawn(async move {
            while let Some(samples) = audio.samples.recv().await {
                let mut bytes = Vec::with_capacity(samples.len() * 2);
                for sample in samples {
                    bytes.extend_from_slice(&sample.to_le_bytes());
                }
                stdin
                    .write_all(&bytes)
                    .await
                    .context("failed to write microphone audio to ffmpeg")?;
            }
            Ok::<(), anyhow::Error>(())
        }))
    } else {
        None
    };

    let mut stdout = child.stdout.take().context("ffmpeg stdout unavailable")?;
    let mut buf = BytesMut::new();
    let mut init = BytesMut::new();
    let mut pending_moof: Option<(Bytes, bool)> = None;

    let mut video_track: Option<u32> = None;

    loop {
        // We read the raw output from ffmpeg stdout: it outputs raw boxes (binary)
        let n = stdout
            .read_buf(&mut buf)
            .await
            .context("failed to read from ffmpeg")?;
        if n == 0 {
            break;
        }

        // MP4 boxes are also called "atoms"
        while let Some(atom) = next_box(&mut buf)? {
            // The 4 bytes after the 4 "size" bytes represent the type of box (ftyp, moov, moof, mdat)
            let kind: [u8; 4] = atom[4..8].try_into()?;
            match &kind {
                b"ftyp" => init.extend_from_slice(&atom),
                b"moov" => {
                    init.extend_from_slice(&atom);
                    video_track = Some(find_video_track(&atom)?);
                    hub.init.send_replace(Some(init.split().freeze()));
                    tracing::info!("init segment ready");
                }
                b"moof" => {
                    let video = video_track.context("moof recieved before moov")?;
                    let keyframe = is_video_keyframe(&atom, video)?;
                    pending_moof = Some((atom, keyframe));
                }
                b"mdat" => {
                    if let Some((moof, keyframe)) = pending_moof.take() {
                        let mut data = BytesMut::with_capacity(moof.len() + atom.len());
                        data.extend_from_slice(&moof);
                        data.extend_from_slice(&atom);
                        // An error only means nobody is subscribed right now.
                        let _ = hub.live.send(Fragment {
                            data: data.freeze(),
                            keyframe,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(audio_task) = audio_task {
        audio_task.abort();
    }
    let status = child.wait().await?;
    anyhow::bail!("ffmpeg exited unexpectedly: {status}")
}

// Find the track id of the H.264 (avc1) track (there is one video and one audio track, so this is to know which is which)
fn find_video_track(moov_box: &[u8]) -> Result<u32> {
    let mut reader = Cursor::new(moov_box);
    let header = mp4::BoxHeader::read(&mut reader)?;
    let moov = mp4::MoovBox::read_box(&mut reader, header.size)?;
    moov.traks
        .iter()
        .find(|trak| trak.mdia.minf.stbl.stsd.avc1.is_some()) // is it AVC? (advanced video coding) => video track
        .map(|trak| trak.tkhd.track_id) // fetch its track id
        .context("ffmpeg output has no H.264 video track")
}

// MP4 files are structured as a sequence of "boxes".
// As the output from ffmpeg is raw bytes, this function cuts this stream into boxes.
fn next_box(buf: &mut BytesMut) -> Result<Option<Bytes>> {
    // The mp4 box header is 8 bytes long (size + type)
    if buf.len() < 8 {
        return Ok(None);
    }
    // First 4 bytes of the box represent the total size of the box
    // Size is encoded as a big endian integer
    let size = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    anyhow::ensure!(size >= 8, "unsupported MP4 box size {size}");
    if buf.len() < size {
        // The buffer doesn't contain the whole box yet
        return Ok(None);
    }
    // We return the box as immutable bytes and chop it off "buf" so it only contains the next stuff.
    Ok(Some(buf.split_to(size).freeze()))
}

// In H.264 some frames can be decoded on their own (I-frames, or "keyframes")
// Some are dependent on other frames to be decoded (P/B-frames).
// The subscriber needs to join on a keyframe to be able to understand the stream
fn is_video_keyframe(moof_box: &[u8], video_track: u32) -> Result<bool> {
    let mut reader = Cursor::new(moof_box);
    let header = mp4::BoxHeader::read(&mut reader)?;
    let moof = mp4::MoofBox::read_box(&mut reader, header.size)?;

    // Each moof box can contain multiple tracks "traf" (for example one audio and one video)
    for traf in &moof.trafs {
        if traf.tfhd.track_id != video_track {
            continue;
        }
        let default_flags = traf.tfhd.default_sample_flags.unwrap_or_default();
        let Some(trun) = &traf.trun else {
            return Ok(false);
        };

        for i in 0..trun.sample_count {
            // Flags can be specified at either "trun" or "tfhd" level.
            let mut flags = match trun.sample_flags.get(i as usize) {
                Some(f) => *f,
                None => default_flags, // if there are none we fall back on tfhd flags
            };
            // if the "first_sample_flags" field is present it takes precedence over flags for the first sample
            if i == 0
                && let Some(first_flags) = trun.first_sample_flags
            {
                flags = first_flags;
            }

            // extract bits 24-25 = sample_depends_on
            let depends_on_none = (flags >> 24) & 0x3 == 0x2;
            // bit 16 = sample_is_non_sync_sample
            let non_sync = (flags >> 16) & 0x1 == 0x1;
            if depends_on_none && !non_sync {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Write a throwaway self-signed certificate + key (PEM) into "dir".
fn write_self_signed(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let certified = rcgen::generate_simple_self_signed(names)
        .context("failed to generate self-signed certificate")?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, certified.cert.pem())?;
    std::fs::write(&key, certified.signing_key.serialize_pem())?;
    Ok((cert, key))
}

fn is_global_unicast(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

fn is_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn pick_ipv6(addrs: impl IntoIterator<Item = IpAddr>) -> Option<Ipv6Addr> {
    let mut ula = None;
    for addr in addrs {
        let IpAddr::V6(ip) = addr else {
            continue;
        };
        if is_global_unicast(ip) {
            return Some(ip);
        }
        if ula.is_none() && is_unique_local(ip) {
            ula = Some(ip);
        }
    }
    ula
}

/// Find a routable non-loopback IPv6 address for the join ticket.
///
/// Avoids `local_ip_address::local_ipv6()`, which fails on Linux when the default IPv6 route
/// has no `RTA_PREFSRC` because its `RTM_GETADDR` fallback checks `IFA_LOCAL` instead of `IFA_ADDRESS`.
fn detect_publisher_ipv6() -> Result<Ipv6Addr> {
    // UDP connect sends no packets; it asks the kernel for RFC 6724 source address selection.
    if let Ok(sock) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        let probe = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
            80,
        );
        if sock.connect(probe).is_ok()
            && let Ok(SocketAddr::V6(local)) = sock.local_addr()
        {
            let ip = *local.ip();
            if is_global_unicast(ip) || is_unique_local(ip) {
                return Ok(ip);
            }
        }
    }

    let ifas = list_afinet_netifas().context("failed to list network interfaces")?;
    pick_ipv6(ifas.into_iter().filter(|(name, _)| name != "lo").map(|(_, ip)| ip)).context(
        "failed to find a routable IPv6 address (global or ULA); loopback and link-local (fe80::) cannot be used in a ticket",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    #[test]
    fn pick_ipv6_prefers_global_and_ignores_loopback_and_link_local() {
        let addrs = [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V6("fd12:3456:789a::1".parse().unwrap()),
            IpAddr::V6("2a01:cb00:1234::42".parse().unwrap()),
        ];
        assert_eq!(
            pick_ipv6(addrs),
            Some("2a01:cb00:1234::42".parse().unwrap())
        );

        let ula_only = [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("fd12:3456:789a::1".parse().unwrap()),
        ];
        assert_eq!(
            pick_ipv6(ula_only),
            Some("fd12:3456:789a::1".parse().unwrap())
        );

        let unusable = [
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("::ffff:192.0.2.1".parse().unwrap()),
        ];
        assert_eq!(pick_ipv6(unusable), None);
    }

    #[tokio::test]
    #[ignore = "requires vid/test.mp4 and ffmpeg"]
    async fn publish_and_subscribe_streams_fmp4_and_intercepts_punch() {
        let video = Path::new(env!("CARGO_MANIFEST_DIR")).join("vid/test.mp4");
        let pub_node_id = [42u8; 32];
        let mut publisher = Publisher::bind_with(
            &video,
            pub_node_id,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            None,
        )
        .await
        .unwrap();

        let decoded = crate::decode_ticket(publisher.ticket()).unwrap();
        assert_eq!(decoded.node_id, pub_node_id);
        assert_eq!(decoded.ip, IpAddr::V6(Ipv6Addr::LOCALHOST));

        let addr = publisher.server.local_addr().unwrap();

        // Fire a HALO_PUNCH UDP packet from a peer socket and verify ThiefSocket steals it
        // AND verify punch_peer sends a HALO_PUNCH back from the publisher's QUIC socket.
        let peer_sock = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let peer_addr = peer_sock.local_addr().unwrap();
        let peer_node_id = [7u8; 32];

        publisher.punch_peer(peer_addr).await.unwrap();
        let mut recv_buf = [0u8; 128];
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(2), peer_sock.recv_from(&mut recv_buf))
                .await
                .expect("timed out waiting for outbound HALO_PUNCH")
                .unwrap();
        assert_eq!(from, addr);
        assert_eq!(
            crate::parse_punch(from, &recv_buf[..n]),
            Some(crate::PunchPacket {
                from: addr,
                node_id: Some(pub_node_id),
            })
        );

        peer_sock
            .send_to(&crate::encode_punch(&peer_node_id), addr)
            .await
            .unwrap();

        // Take a punch assertion channel by polling before moving publisher into run(),
        // or inspect after spawning — drive the QUIC endpoint by starting subscriber too.
        let (mut reader, writer) = tokio::io::duplex(64 * 1024);
        let sub_task = tokio::spawn(crate::subscribe(addr, writer));

        let stolen =
            tokio::time::timeout(Duration::from_secs(5), publisher.thief_mut().recv_punch())
                .await
                .expect("timed out waiting for stolen HALO_PUNCH")
                .expect("punch channel closed");
        assert_eq!(stolen.from, peer_addr);
        assert_eq!(stolen.node_id, Some(peer_node_id));

        let pub_task = tokio::spawn(publisher.run());

        let mut header = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut header))
            .await
            .expect("timed out waiting for fMP4 stream")
            .expect("failed to read fMP4 header");
        assert_eq!(&header[4..8], b"ftyp");

        sub_task.abort();
        pub_task.abort();
    }

    fn mp4_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let size = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    fn make_moof(track_id: u32, default_sample_flags: u32) -> Vec<u8> {
        let mfhd = mp4_box(b"mfhd", &[0, 0, 0, 0, 0, 0, 0, 1]);

        let mut tfhd_payload = Vec::new();
        tfhd_payload.extend_from_slice(&[0, 0, 0, 0x20]); // version=0, FLAG_DEFAULT_SAMPLE_FLAGS
        tfhd_payload.extend_from_slice(&track_id.to_be_bytes());
        tfhd_payload.extend_from_slice(&default_sample_flags.to_be_bytes());
        let tfhd = mp4_box(b"tfhd", &tfhd_payload);

        let trun = mp4_box(b"trun", &[0, 0, 0, 0, 0, 0, 0, 1]); // 1 sample using tfhd defaults

        let mut traf_payload = tfhd;
        traf_payload.extend_from_slice(&trun);
        let traf = mp4_box(b"traf", &traf_payload);

        let mut moof_payload = mfhd;
        moof_payload.extend_from_slice(&traf);
        mp4_box(b"moof", &moof_payload)
    }

    #[test]
    fn next_box_handles_partial_complete_and_invalid_boxes() {
        let mut buf = BytesMut::from(&[0, 0, 0, 10, b'f', b't', b'y', b'p'][..]);
        assert!(next_box(&mut buf).unwrap().is_none());

        buf.extend_from_slice(&[1, 2, 3, 4]);
        let atom = next_box(&mut buf).unwrap().unwrap();
        assert_eq!(atom.len(), 10);
        assert_eq!(&atom[4..8], b"ftyp");
        assert_eq!(buf.len(), 2);

        let mut invalid = BytesMut::from(&[0, 0, 0, 4, b'b', b'a', b'd', b'!'][..]);
        assert!(next_box(&mut invalid).is_err());
    }

    #[test]
    fn detects_video_keyframes_and_ignores_other_tracks() {
        // depends_on_none (bits 24..26 = 2) and non_sync (bit 16 = 0)
        let keyframe_flags = 0x0200_0000;
        let non_keyframe_flags = 0x0101_0000;

        assert!(is_video_keyframe(&make_moof(1, keyframe_flags), 1).unwrap());
        assert!(!is_video_keyframe(&make_moof(1, non_keyframe_flags), 1).unwrap());
        assert!(!is_video_keyframe(&make_moof(2, keyframe_flags), 1).unwrap());
    }

    #[test]
    fn bind_rejects_missing_video_file() {
        let res = Publisher::bind("/nonexistent/halo-missing-video.mp4", [0u8; 32]);
        assert!(res.is_err());
    }

    #[test]
    fn bind_camera_rejects_missing_device() {
        let res = Publisher::bind_camera("/nonexistent/halo-missing-camera", [0u8; 32]);
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn chat_messages_are_broadcast_to_connected_clients() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (chat_tx, _) = broadcast::channel(8);

        let server_tx = chat_tx.clone();
        let server = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let chat_tx = server_tx.clone();
                tokio::spawn(async move {
                    let _ = serve_chat_peer(stream, chat_tx).await;
                });
            }
        });

        let mut first = TcpStream::connect(address).await.unwrap();
        let mut second = TcpStream::connect(address).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while chat_tx.receiver_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let expected = ChatMessage {
            sender_id: "viewer-1".to_owned(),
            author: "Viewer".to_owned(),
            content: "Bonjour".to_owned(),
        };
        let encoded = serde_json::to_vec(&expected).unwrap();
        first.write_u32(encoded.len() as u32).await.unwrap();
        first.write_all(&encoded).await.unwrap();

        for client in [&mut first, &mut second] {
            let size = client.read_u32().await.unwrap() as usize;
            let mut received = vec![0; size];
            client.read_exact(&mut received).await.unwrap();
            let received: ChatMessage = serde_json::from_slice(&received).unwrap();
            assert_eq!(received.sender_id, expected.sender_id);
            assert_eq!(received.author, expected.author);
            assert_eq!(received.content, expected.content);
        }

        server.abort();
    }
}
