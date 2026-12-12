//! Official native low-latency Rust SDK for **zromessage**.
//!
//! Responsibilities owned on the client/SDK side:
//! - Generates mandatory RFC 9562 [`UuidV7`] client-side (`UuidV7::now()`) — zero generation
//!   overhead on `zrod` and full end-to-end idempotency on network retry.
//! - Caches `subject -> subject_id: u32` mappings automatically (`REG_SUBJ`) with bounded size.
//! - First-class API for `Broadcast`, `OneToOne`, `MaxConsumers(N)`, scheduled `deliver_at_ms`,
//!   `cancel(subject, uuid)`, `update(subject, uuid, opts)`, `publish_batch`, and auto-chunking
//!   (`64 KiB..16 MiB`) with bounded reassembly.
//! - Automatic batched credit window replenishment (`Opcode::Credit`).
//! - Connect/write/control timeouts, TCP keepalive, optional auto-reconnect, and heartbeat helper.

mod cluster;

pub use cluster::{ClusterOptions, ZroClusterClient};

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use zro_cluster::TopologySnapshot;
use zro_proto::{
    BatchEncoder, CancelAckInfo, ChunkMeta, CreditPayload, DeliveryCategory, DeliveryTier,
    ExtHeader, FrameFlags, FrameHeader, FrameView, HEADER_LEN, MAX_CHUNK_PAYLOAD_LEN,
    MAX_CHUNKED_PAYLOAD_LEN, MAX_CHUNKS, MAX_FRAME_BODY_LEN, Opcode, ProtoError, UpdateAckInfo,
    UpdateMask, UuidV7, chunk_ranges, current_unix_ms, encode_frame,
};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(30);
const DEFAULT_MAX_BUFFERED_DELIVERIES: usize = 65_536;
const DEFAULT_MAX_SUBJECT_CACHE: usize = 65_536;
const DEFAULT_MAX_REASSEMBLY_TRANSFERS: usize = 64;
const DEFAULT_MAX_REASSEMBLY_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_REASSEMBLY_TTL: Duration = Duration::from_secs(30);
const BATCH_ENTRY_HEADER_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("unexpected opcode from broker: {0:?}")]
    UnexpectedOpcode(Opcode),

    #[error("broker returned error code {0}")]
    BrokerError(u32),

    #[error("not leader (leader_id={leader_id}, leader_addr={leader_addr})")]
    NotLeader { leader_id: u32, leader_addr: String },

    #[error("connection closed by broker")]
    Disconnected,

    #[error("connection is broken due to protocol/timeout desync; reconnect required")]
    ConnectionBroken,

    #[error("buffer overflow: {0}")]
    BufferOverflow(&'static str),

    #[error("control frame UUID correlation mismatch (expected {expected}, got {got})")]
    CorrelationMismatch { expected: UuidV7, got: UuidV7 },
}

impl ClientError {
    /// Returns `true` for permanent/client/auth/quota errors that must fail fast without retrying.
    pub fn is_non_retryable(&self) -> bool {
        match self {
            Self::BrokerError(code) => matches!(code, 400 | 401 | 403 | 404 | 413 | 422 | 429),
            Self::Proto(
                ProtoError::BodyTooLarge { .. }
                | ProtoError::PayloadTooLarge { .. }
                | ProtoError::InvalidUuidV7
                | ProtoError::InvalidUpdateMask,
            ) => true,
            _ => false,
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// A fully decoded buffered frame: header, optional chunk metadata, optional origin cluster ID, and body bytes.
type DecodedBufferedFrame = (FrameHeader, Option<ChunkMeta>, Option<u32>, Vec<u8>);

/// Connection, timeout, keepalive, auth, buffer-bound, and reconnect options for [`ZroClient`].
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub connect_timeout: Duration,
    pub write_timeout: Option<Duration>,
    pub control_timeout: Duration,
    pub tcp_keepalive: Option<Duration>,
    pub auto_reconnect: bool,
    pub auth_token: Option<String>,
    pub max_buffered_deliveries: usize,
    pub max_subject_cache: usize,
    pub max_reassembly_transfers: usize,
    pub max_reassembly_bytes: usize,
    pub reassembly_ttl: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            write_timeout: Some(DEFAULT_WRITE_TIMEOUT),
            control_timeout: DEFAULT_CONTROL_TIMEOUT,
            tcp_keepalive: Some(DEFAULT_KEEPALIVE),
            auto_reconnect: false,
            auth_token: None,
            max_buffered_deliveries: DEFAULT_MAX_BUFFERED_DELIVERIES,
            max_subject_cache: DEFAULT_MAX_SUBJECT_CACHE,
            max_reassembly_transfers: DEFAULT_MAX_REASSEMBLY_TRANSFERS,
            max_reassembly_bytes: DEFAULT_MAX_REASSEMBLY_BYTES,
            reassembly_ttl: DEFAULT_REASSEMBLY_TTL,
        }
    }
}

impl ClientOptions {
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn with_write_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.write_timeout = timeout;
        self
    }

    pub fn with_control_timeout(mut self, timeout: Duration) -> Self {
        self.control_timeout = timeout;
        self
    }

    pub fn with_tcp_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.tcp_keepalive = keepalive;
        self
    }

    pub fn with_auto_reconnect(mut self, enabled: bool) -> Self {
        self.auto_reconnect = enabled;
        self
    }

    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    pub fn with_max_buffered_deliveries(mut self, max: usize) -> Self {
        self.max_buffered_deliveries = max.max(1);
        self
    }

    pub fn with_max_subject_cache(mut self, max: usize) -> Self {
        self.max_subject_cache = max.max(1);
        self
    }
}

/// Converts a positive delay into a Unix ms timestamp, rounding sub-millisecond positive delays
/// up to `1ms` so they never truncate to `0` (immediate delivery).
#[inline]
fn delay_to_deliver_at_ms(delay: Duration) -> u64 {
    if delay.is_zero() {
        return 0;
    }
    let ms = (delay.as_millis() as u64).max(1);
    current_unix_ms().saturating_add(ms)
}

/// Options for publishing a message via [`ZroClient::publish`].
#[derive(Debug, Clone, Copy)]
pub struct PublishOptions {
    pub category: DeliveryCategory,
    pub deliver_at_ms: u64,
    pub tier: DeliveryTier,
    pub priority: u8,
    pub crc: bool,
    /// Optional caller-supplied UUIDv7 (if `None`, SDK generates `UuidV7::now()`).
    pub msg_uuid: Option<UuidV7>,
    /// Optional originating cluster/region ID carried in `ExtHeader::OriginClusterId`
    /// for async geo-replication anti-loop detection.
    pub origin_cluster_id: Option<u32>,
}

impl Default for PublishOptions {
    fn default() -> Self {
        Self::broadcast()
    }
}

impl PublishOptions {
    pub const fn broadcast() -> Self {
        Self {
            category: DeliveryCategory::Broadcast,
            deliver_at_ms: 0,
            tier: DeliveryTier::PolicyDefault,
            priority: 0,
            crc: false,
            msg_uuid: None,
            origin_cluster_id: None,
        }
    }

    pub const fn one_to_one() -> Self {
        Self {
            category: DeliveryCategory::OneToOne,
            ..Self::broadcast()
        }
    }

    pub const fn max_consumers(n: u32) -> Self {
        Self {
            category: DeliveryCategory::MaxConsumers(n),
            ..Self::broadcast()
        }
    }

    pub const fn with_deliver_at_ms(mut self, epoch_ms: u64) -> Self {
        self.deliver_at_ms = epoch_ms;
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.deliver_at_ms = delay_to_deliver_at_ms(delay);
        self
    }

    pub const fn with_uuid(mut self, uuid: UuidV7) -> Self {
        self.msg_uuid = Some(uuid);
        self
    }

    pub const fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    pub const fn with_tier(mut self, tier: DeliveryTier) -> Self {
        self.tier = tier;
        self
    }

    pub const fn with_crc(mut self, enabled: bool) -> Self {
        self.crc = enabled;
        self
    }

    pub const fn with_origin_cluster_id(mut self, cluster_id: u32) -> Self {
        self.origin_cluster_id = Some(cluster_id);
        self
    }
}

/// Entry for [`ZroClient::publish_batch`] / [`ZroClient::publish_batch_by_id`].
#[derive(Debug, Clone, Copy)]
pub struct BatchMessage<'a> {
    pub payload: &'a [u8],
    pub category: DeliveryCategory,
    pub deliver_at_ms: u64,
    pub msg_uuid: Option<UuidV7>,
}

impl<'a> BatchMessage<'a> {
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            payload,
            category: DeliveryCategory::Broadcast,
            deliver_at_ms: 0,
            msg_uuid: None,
        }
    }

    pub const fn with_category(mut self, category: DeliveryCategory) -> Self {
        self.category = category;
        self
    }

    pub const fn with_deliver_at_ms(mut self, epoch_ms: u64) -> Self {
        self.deliver_at_ms = epoch_ms;
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.deliver_at_ms = delay_to_deliver_at_ms(delay);
        self
    }

    pub const fn with_uuid(mut self, uuid: UuidV7) -> Self {
        self.msg_uuid = Some(uuid);
        self
    }
}

/// Options for updating an undelivered/scheduled message by its `UuidV7` via [`ZroClient::update`].
#[derive(Debug, Clone, Default)]
pub struct UpdateOptions<'a> {
    pub deliver_at_ms: Option<u64>,
    pub payload: Option<&'a [u8]>,
    pub category: Option<DeliveryCategory>,
    pub priority: Option<u8>,
    pub if_undelivered_only: bool,
    pub crc: bool,
}

impl<'a> UpdateOptions<'a> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_deliver_at_ms(mut self, epoch_ms: u64) -> Self {
        self.deliver_at_ms = Some(epoch_ms);
        self
    }

    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.deliver_at_ms = Some(delay_to_deliver_at_ms(delay));
        self
    }

    pub fn with_immediate(mut self) -> Self {
        self.deliver_at_ms = Some(0);
        self
    }

    pub fn with_payload(mut self, payload: &'a [u8]) -> Self {
        self.payload = Some(payload);
        self
    }

    pub fn with_category(mut self, category: DeliveryCategory) -> Self {
        self.category = Some(category);
        self
    }

    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = Some(priority);
        self
    }

    pub fn if_undelivered_only(mut self, strict: bool) -> Self {
        self.if_undelivered_only = strict;
        self
    }

    pub fn with_crc(mut self, enabled: bool) -> Self {
        self.crc = enabled;
        self
    }
}

/// Decoded message delivered to a subscriber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredMessage {
    pub msg_uuid: UuidV7,
    pub subject_id: u32,
    pub sub_id: u32,
    pub category: DeliveryCategory,
    pub deliver_at_ms: u64,
    pub origin_cluster_id: Option<u32>,
    pub payload: Vec<u8>,
}

struct SubCreditTracker {
    window: u32,
    consumed_msgs: u32,
    consumed_bytes: u64,
}

#[derive(Clone)]
struct SubSpec {
    pattern: String,
    window: u32,
}

#[derive(Clone)]
struct Endpoint {
    addr: SocketAddr,
    tls: Option<(String, Arc<ClientConfig>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReassemblyKey {
    subject_id: u32,
    sub_id: u32,
    transfer_id: u64,
}

struct ReassemblyEntry {
    msg_uuid: UuidV7,
    category: DeliveryCategory,
    deliver_at_ms: u64,
    total_chunks: u16,
    total_len: u32,
    received: u16,
    stored_bytes: usize,
    chunks: Vec<Option<Vec<u8>>>,
    created_at: Instant,
}

struct ChunkReassembler {
    entries: FxHashMap<ReassemblyKey, ReassemblyEntry>,
    total_bytes: usize,
    max_transfers: usize,
    max_bytes: usize,
    ttl: Duration,
}

impl ChunkReassembler {
    fn new(max_transfers: usize, max_bytes: usize, ttl: Duration) -> Self {
        Self {
            entries: FxHashMap::default(),
            total_bytes: 0,
            max_transfers: max_transfers.max(1),
            max_bytes: max_bytes.max(1),
            ttl,
        }
    }

    fn reset(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn evict_expired(&mut self, now: Instant) {
        let ttl = self.ttl;
        let mut freed = 0usize;
        self.entries.retain(|_, e| {
            if now.saturating_duration_since(e.created_at) >= ttl {
                freed = freed.saturating_add(e.stored_bytes);
                false
            } else {
                true
            }
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    fn push(
        &mut self,
        hdr: FrameHeader,
        meta: ChunkMeta,
        chunk_payload: Vec<u8>,
    ) -> Result<Option<DeliveredMessage>> {
        if meta.total_chunks == 0
            || meta.total_chunks > MAX_CHUNKS
            || meta.chunk_idx >= meta.total_chunks
        {
            return Err(ClientError::Proto(ProtoError::MalformedExtHeaders));
        }
        if (meta.total_len as usize) > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: meta.total_len as usize,
            }));
        }

        let now = Instant::now();
        let key = ReassemblyKey {
            subject_id: hdr.subject_id,
            sub_id: hdr.aux,
            transfer_id: meta.transfer_id,
        };

        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.max_transfers {
                self.evict_expired(now);
            }
            if self.entries.len() >= self.max_transfers {
                return Err(ClientError::BufferOverflow(
                    "chunk reassembly transfer limit exceeded",
                ));
            }
            if self.total_bytes.saturating_add(chunk_payload.len()) > self.max_bytes {
                self.evict_expired(now);
            }
            if self.total_bytes.saturating_add(chunk_payload.len()) > self.max_bytes {
                return Err(ClientError::BufferOverflow(
                    "chunk reassembly byte limit exceeded",
                ));
            }
            self.entries.insert(
                key,
                ReassemblyEntry {
                    msg_uuid: hdr.msg_uuid,
                    category: hdr.category(),
                    deliver_at_ms: hdr.deliver_at_ms,
                    total_chunks: meta.total_chunks,
                    total_len: meta.total_len,
                    received: 0,
                    stored_bytes: 0,
                    chunks: vec![None; meta.total_chunks as usize],
                    created_at: now,
                },
            );
        }

        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(ClientError::Proto(ProtoError::MalformedExtHeaders));
        };
        if entry.total_chunks != meta.total_chunks || entry.total_len != meta.total_len {
            return Err(ClientError::Proto(ProtoError::MalformedExtHeaders));
        }

        let idx = meta.chunk_idx as usize;
        if entry.chunks[idx].is_none() {
            if self.total_bytes.saturating_add(chunk_payload.len()) > self.max_bytes {
                self.evict_expired(now);
                // Re-fetch entry after eviction (it may have been evicted if expired)
                if self.total_bytes.saturating_add(chunk_payload.len()) > self.max_bytes {
                    return Err(ClientError::BufferOverflow(
                        "chunk reassembly byte limit exceeded",
                    ));
                }
            }
            let Some(entry) = self.entries.get_mut(&key) else {
                return Err(ClientError::BufferOverflow(
                    "chunk reassembly entry expired",
                ));
            };
            if meta.chunk_idx == 0 {
                entry.msg_uuid = hdr.msg_uuid;
            }
            let clen = chunk_payload.len();
            entry.chunks[idx] = Some(chunk_payload);
            entry.received += 1;
            entry.stored_bytes += clen;
            self.total_bytes += clen;
        }

        let complete = self
            .entries
            .get(&key)
            .is_some_and(|e| e.received >= e.total_chunks);
        if !complete {
            return Ok(None);
        }

        let entry = self
            .entries
            .remove(&key)
            .ok_or(ClientError::Proto(ProtoError::MalformedExtHeaders))?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.stored_bytes);

        if entry.stored_bytes != entry.total_len as usize {
            return Err(ClientError::Proto(ProtoError::MalformedExtHeaders));
        }
        let mut full = Vec::with_capacity(entry.total_len as usize);
        for chunk in entry.chunks {
            let bytes = chunk.ok_or(ClientError::Proto(ProtoError::MalformedExtHeaders))?;
            full.extend_from_slice(&bytes);
        }
        Ok(Some(DeliveredMessage {
            msg_uuid: entry.msg_uuid,
            subject_id: hdr.subject_id,
            sub_id: hdr.aux,
            category: entry.category,
            deliver_at_ms: entry.deliver_at_ms,
            origin_cluster_id: None,
            payload: full,
        }))
    }
}

enum Transport {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Transport {
    #[inline]
    fn raw_socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(t) => &t.sock,
        }
    }

    #[inline]
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.raw_socket().set_read_timeout(timeout)
    }

    #[inline]
    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.raw_socket().set_nonblocking(nonblocking)
    }

    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(t) => t.read(buf),
        }
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf),
            Self::Tls(t) => {
                t.write_all(buf)?;
                t.flush()
            }
        }
    }
}

fn connect_tcp<A: ToSocketAddrs>(
    addr: A,
    opts: &ClientOptions,
) -> io::Result<(TcpStream, SocketAddr)> {
    let mut last_err = None;
    for sock_addr in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&sock_addr, opts.connect_timeout) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                stream.set_write_timeout(opts.write_timeout)?;
                if let Some(ka) = opts.tcp_keepalive {
                    let sock_ref = SockRef::from(&stream);
                    let keepalive = TcpKeepalive::new().with_time(ka);
                    let _ = sock_ref.set_tcp_keepalive(&keepalive);
                }
                return Ok((stream, sock_addr));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve any socket address",
        )
    }))
}

fn handshake_tls(
    stream: TcpStream,
    server_name: &str,
    tls_config: Arc<ClientConfig>,
    opts: &ClientOptions,
) -> io::Result<Transport> {
    let sni = ServerName::try_from(server_name.to_owned())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let conn = ClientConnection::new(tls_config, sni)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    stream.set_read_timeout(Some(opts.connect_timeout))?;
    stream.set_write_timeout(Some(opts.connect_timeout))?;
    let mut tls = StreamOwned::new(conn, stream);
    let deadline = Instant::now() + opts.connect_timeout;
    while tls.conn.is_handshaking() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ));
        };
        tls.sock
            .set_read_timeout(Some(rem.max(Duration::from_millis(1))))?;
        tls.sock
            .set_write_timeout(Some(rem.max(Duration::from_millis(1))))?;
        match tls.conn.complete_io(&mut tls.sock) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    tls.sock.set_read_timeout(None)?;
    tls.sock.set_write_timeout(opts.write_timeout)?;
    Ok(Transport::Tls(Box::new(tls)))
}

/// Native low-latency TCP / TLS 1.3 client for **zromessage**.
pub struct ZroClient {
    stream: Transport,
    endpoint: Option<Endpoint>,
    opts: ClientOptions,
    auth_token: Option<String>,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    subject_cache: FxHashMap<String, u32>,
    next_sub_id: u32,
    sub_credits: FxHashMap<u32, SubCreditTracker>,
    active_subs: FxHashMap<u32, SubSpec>,
    auto_credit: bool,
    buffered_deliveries: VecDeque<DeliveredMessage>,
    reassembler: ChunkReassembler,
    last_read_timeout: Option<Option<Duration>>,
    broken: bool,
}

impl ZroClient {
    pub fn connect<A: ToSocketAddrs>(addr: A) -> Result<Self> {
        Self::connect_with_options(addr, ClientOptions::default())
    }

    /// Connect via plain TCP with custom timeouts, keepalive, auth, and reconnect options.
    pub fn connect_with_options<A: ToSocketAddrs>(addr: A, opts: ClientOptions) -> Result<Self> {
        let (stream, peer) = connect_tcp(addr, &opts)?;
        let endpoint = Endpoint {
            addr: peer,
            tls: None,
        };
        let mut client = Self::from_transport(Transport::Plain(stream), Some(endpoint), opts);
        if let Some(tok) = client.opts.auth_token.clone() {
            client.authenticate(&tok)?;
        }
        Ok(client)
    }

    /// Connect to a `zrod` TLS 1.3 gateway (`--tls-listen`) using native `rustls`.
    pub fn connect_tls<A: ToSocketAddrs>(
        addr: A,
        server_name: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self> {
        Self::connect_tls_with_options(addr, server_name, tls_config, ClientOptions::default())
    }

    /// Connect to a `zrod` TLS 1.3 gateway with custom timeouts, keepalive, auth, and reconnect options.
    pub fn connect_tls_with_options<A: ToSocketAddrs>(
        addr: A,
        server_name: &str,
        tls_config: Arc<ClientConfig>,
        opts: ClientOptions,
    ) -> Result<Self> {
        let (stream, peer) = connect_tcp(addr, &opts)?;
        let transport = handshake_tls(stream, server_name, Arc::clone(&tls_config), &opts)?;
        let endpoint = Endpoint {
            addr: peer,
            tls: Some((server_name.to_owned(), tls_config)),
        };
        let mut client = Self::from_transport(transport, Some(endpoint), opts);
        if let Some(tok) = client.opts.auth_token.clone() {
            client.authenticate(&tok)?;
        }
        Ok(client)
    }

    fn from_transport(stream: Transport, endpoint: Option<Endpoint>, opts: ClientOptions) -> Self {
        let reassembler = ChunkReassembler::new(
            opts.max_reassembly_transfers,
            opts.max_reassembly_bytes,
            opts.reassembly_ttl,
        );
        let auth_token = opts.auth_token.clone();
        Self {
            stream,
            endpoint,
            opts,
            auth_token,
            tx_buf: vec![0u8; HEADER_LEN + MAX_FRAME_BODY_LEN],
            rx_buf: Vec::with_capacity(131_072),
            rx_pos: 0,
            subject_cache: FxHashMap::default(),
            next_sub_id: 1,
            sub_credits: FxHashMap::default(),
            active_subs: FxHashMap::default(),
            auto_credit: true,
            buffered_deliveries: VecDeque::new(),
            reassembler,
            last_read_timeout: None,
            broken: false,
        }
    }

    /// Returns `true` if the connection suffered a protocol/timeout desync and must be reconnected.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    fn mark_broken(&mut self) {
        self.broken = true;
        self.rx_buf.clear();
        self.rx_pos = 0;
    }

    fn ensure_usable(&mut self) -> Result<()> {
        if !self.broken {
            return Ok(());
        }
        if self.opts.auto_reconnect && self.endpoint.is_some() {
            return self.reconnect();
        }
        Err(ClientError::ConnectionBroken)
    }

    /// Re-establish TCP/TLS connection, invalidate `subject_cache`, clear buffers,
    /// re-authenticate if configured, and re-subscribe all active subscriptions.
    pub fn reconnect(&mut self) -> Result<()> {
        let Some(ep) = self.endpoint.clone() else {
            return Err(ClientError::ConnectionBroken);
        };
        let (stream, _) = connect_tcp(ep.addr, &self.opts)?;
        let transport = match &ep.tls {
            Some((sni, cfg)) => handshake_tls(stream, sni, Arc::clone(cfg), &self.opts)?,
            None => Transport::Plain(stream),
        };
        self.stream = transport;
        self.broken = false;
        self.rx_buf.clear();
        self.rx_pos = 0;
        self.last_read_timeout = None;
        self.subject_cache.clear();
        self.buffered_deliveries.clear();
        self.reassembler.reset();

        if let Some(tok) = self.auth_token.clone() {
            if let Err(e) = self.authenticate(&tok) {
                self.mark_broken();
                return Err(e);
            }
        }

        let subs: Vec<(u32, SubSpec)> = self
            .active_subs
            .iter()
            .map(|(&id, spec)| (id, spec.clone()))
            .collect();
        for (sub_id, spec) in subs {
            let mut hdr = FrameHeader::control(Opcode::Sub, 0).with_aux(sub_id);
            hdr.max_consumers = spec.window;
            self.send_frame(hdr, spec.pattern.as_bytes())?;
            let (ack, _) = self.read_control_frame(Opcode::Sub)?;
            if ack.aux != sub_id {
                self.mark_broken();
                return Err(ClientError::UnexpectedOpcode(ack.opcode));
            }
            self.sub_credits.insert(
                sub_id,
                SubCreditTracker {
                    window: spec.window,
                    consumed_msgs: 0,
                    consumed_bytes: 0,
                },
            );
        }
        Ok(())
    }

    /// Heartbeat health-check (`PING` / `PONG`) that transparently reconnects if `auto_reconnect` is enabled.
    pub fn heartbeat(&mut self) -> Result<Duration> {
        match self.ping() {
            Ok(rtt) => Ok(rtt),
            Err(e) if self.opts.auto_reconnect && self.endpoint.is_some() => {
                let _ = e;
                self.reconnect()?;
                self.ping()
            }
            Err(e) => Err(e),
        }
    }

    /// Authenticate this connection with a bearer token / API key (`Opcode::Auth`).
    /// Returns the authenticated `tenant_id` on success or `ClientError::BrokerError(401)`.
    pub fn authenticate(&mut self, token: &str) -> Result<u32> {
        self.ensure_usable()?;
        let hdr = FrameHeader::control(Opcode::Auth, 0);
        self.send_frame(hdr, token.as_bytes())?;
        let (ack, _) = self.read_control_frame(Opcode::AuthAck)?;
        if ack.aux == 0 {
            self.auth_token = Some(token.to_owned());
            Ok(ack.subject_id)
        } else {
            Err(ClientError::BrokerError(ack.aux))
        }
    }

    /// Toggle automatic credit replenishment (disable to simulate slow consumers or manual flow control).
    pub fn set_auto_credit(&mut self, enabled: bool) {
        self.auto_credit = enabled;
    }

    /// Manually grant additional `(msg_credits, byte_credits)` for `sub_id` (also drains disk spill).
    pub fn send_credits(&mut self, sub_id: u32, msg_credits: u32, byte_credits: u64) -> Result<()> {
        let mut body = [0u8; CreditPayload::ENCODED_LEN];
        CreditPayload {
            msg_credits,
            byte_credits,
        }
        .encode_into(&mut body)?;
        let hdr = FrameHeader::control(Opcode::Credit, 0).with_aux(sub_id);
        self.send_frame(hdr, &body)
    }

    #[inline]
    fn ensure_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        if self.last_read_timeout != Some(timeout) {
            self.stream.set_read_timeout(timeout)?;
            self.last_read_timeout = Some(timeout);
        }
        Ok(())
    }

    /// Fetch the live cluster placement map (`nodes` and `partition_id -> leader_node_id`).
    pub fn cluster_topology(&mut self) -> Result<TopologySnapshot> {
        self.ensure_usable()?;
        let hdr = FrameHeader::control(Opcode::ClusterTopology, 0);
        self.send_frame(hdr, &[])?;
        let (_ack, body) = self.read_control_frame(Opcode::ClusterTopologyAck)?;
        Ok(TopologySnapshot::decode(&body)?)
    }

    /// Measure wire round-trip latency with `PING` / `PONG`.
    pub fn ping(&mut self) -> Result<Duration> {
        self.ensure_usable()?;
        let start = Instant::now();
        let hdr = FrameHeader::control(Opcode::Ping, 0).with_aux(0x1234);
        self.send_frame(hdr, &[])?;
        let (resp, _) = self.read_control_frame(Opcode::Pong)?;
        if resp.aux != 0x1234 {
            self.mark_broken();
            return Err(ClientError::UnexpectedOpcode(resp.opcode));
        }
        Ok(start.elapsed())
    }

    /// Register (or fetch cached) numeric `subject_id: u32` for `subject`.
    pub fn register_subject(&mut self, subject: &str) -> Result<u32> {
        self.ensure_usable()?;
        if let Some(&id) = self.subject_cache.get(subject) {
            return Ok(id);
        }
        let hdr = FrameHeader::control(Opcode::RegSubject, 0);
        self.send_frame(hdr, subject.as_bytes())?;
        let (ack, _) = self.read_control_frame(Opcode::RegSubjectAck)?;
        if self.subject_cache.len() >= self.opts.max_subject_cache {
            self.subject_cache.clear();
        }
        self.subject_cache
            .insert(subject.to_owned(), ack.subject_id);
        Ok(ack.subject_id)
    }

    /// Publish a message with SDK-generated (or caller-supplied) mandatory UUIDv7.
    /// Payloads `> 64 KiB` (up to `16 MiB`) are automatically chunked via `CHUNKED` + `ChunkMeta`.
    pub fn publish(
        &mut self,
        subject: &str,
        payload: &[u8],
        opts: PublishOptions,
    ) -> Result<UuidV7> {
        if payload.len() > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: payload.len(),
            }));
        }
        let subject_id = self.register_subject(subject)?;
        self.publish_by_id(subject_id, payload, opts)
    }

    /// Zero-lookup publish using a pre-registered `subject_id: u32` (benchmark/hot path).
    /// Payloads `> 64 KiB` (up to `16 MiB`) are automatically chunked via `CHUNKED` + `ChunkMeta`.
    #[inline]
    pub fn publish_by_id(
        &mut self,
        subject_id: u32,
        payload: &[u8],
        opts: PublishOptions,
    ) -> Result<UuidV7> {
        self.ensure_usable()?;
        if payload.len() > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: payload.len(),
            }));
        }
        let uuid = opts.msg_uuid.unwrap_or_else(UuidV7::now);
        let origin_ext_overhead = if opts.origin_cluster_id.is_some() {
            // 2B ext_len + 1B tag + 2B vlen + 4B u32
            9
        } else {
            0
        };
        if payload.len() + origin_ext_overhead <= MAX_FRAME_BODY_LEN {
            let flags = FrameFlags::EMPTY
                .with_tier(opts.tier)
                .with_priority(opts.priority)
                .with_crc(opts.crc);
            let hdr = FrameHeader::publish(subject_id, uuid, opts.category)
                .with_deliver_at_ms(opts.deliver_at_ms)
                .with_flags(flags);
            if let Some(cid) = opts.origin_cluster_id {
                self.send_frame_with_ext(hdr, &[ExtHeader::OriginClusterId(cid)], payload)?;
            } else {
                self.send_frame(hdr, payload)?;
            }
            return Ok(uuid);
        }
        self.send_chunked(subject_id, uuid, payload, opts, false)?;
        Ok(uuid)
    }

    fn send_chunked(
        &mut self,
        subject_id: u32,
        logical_uuid: UuidV7,
        payload: &[u8],
        opts: PublishOptions,
        await_ack: bool,
    ) -> Result<u32> {
        let ranges = chunk_ranges(payload.len(), MAX_CHUNK_PAYLOAD_LEN)?;
        let uuid_bytes = logical_uuid.as_bytes();
        let mut transfer_id = u64::from_le_bytes([
            uuid_bytes[8],
            uuid_bytes[9],
            uuid_bytes[10],
            uuid_bytes[11],
            uuid_bytes[12],
            uuid_bytes[13],
            uuid_bytes[14],
            uuid_bytes[15],
        ]);
        if transfer_id == 0 {
            transfer_id = 1;
        }
        let base_flags = FrameFlags::EMPTY
            .with_tier(opts.tier)
            .with_priority(opts.priority)
            .with_crc(opts.crc)
            .with_chunked(true);

        let mut last_idx = 0u32;
        for range in ranges {
            let chunk_uuid = if range.chunk_idx == 0 {
                logical_uuid
            } else {
                UuidV7::now()
            };
            let meta = ChunkMeta {
                transfer_id,
                chunk_idx: range.chunk_idx,
                total_chunks: range.total_chunks,
                total_len: payload.len() as u32,
            };
            let hdr = FrameHeader::publish(subject_id, chunk_uuid, opts.category)
                .with_deliver_at_ms(opts.deliver_at_ms)
                .with_flags(base_flags);
            self.send_frame_with_ext(
                hdr,
                &[ExtHeader::ChunkMeta(meta)],
                &payload[range.start..range.end],
            )?;
            if await_ack {
                let (ack, _) = self.read_control_frame(Opcode::PubAck)?;
                if ack.msg_uuid != chunk_uuid {
                    self.mark_broken();
                    return Err(ClientError::CorrelationMismatch {
                        expected: chunk_uuid,
                        got: ack.msg_uuid,
                    });
                }
                last_idx = ack.aux;
            }
        }
        Ok(last_idx)
    }

    /// Pack multiple messages into one or more `PUB_BATCH` frames (up to 64 KiB each).
    pub fn publish_batch(
        &mut self,
        subject: &str,
        msgs: &[BatchMessage<'_>],
        tier: DeliveryTier,
        priority: u8,
        crc: bool,
    ) -> Result<Vec<UuidV7>> {
        if msgs.is_empty() {
            return Ok(Vec::new());
        }
        for m in msgs {
            let entry_len = BATCH_ENTRY_HEADER_LEN + m.payload.len();
            if entry_len > MAX_FRAME_BODY_LEN {
                return Err(ClientError::Proto(ProtoError::BodyTooLarge {
                    len: entry_len,
                }));
            }
        }
        let subject_id = self.register_subject(subject)?;
        self.publish_batch_by_id(subject_id, msgs, tier, priority, crc)
    }

    /// Pack multiple messages into one or more `PUB_BATCH` frames for a pre-registered `subject_id`.
    pub fn publish_batch_by_id(
        &mut self,
        subject_id: u32,
        msgs: &[BatchMessage<'_>],
        tier: DeliveryTier,
        priority: u8,
        crc: bool,
    ) -> Result<Vec<UuidV7>> {
        self.ensure_usable()?;
        if msgs.is_empty() {
            return Ok(Vec::new());
        }
        let mut uuids = Vec::with_capacity(msgs.len());
        for m in msgs {
            let entry_len = BATCH_ENTRY_HEADER_LEN + m.payload.len();
            if entry_len > MAX_FRAME_BODY_LEN {
                return Err(ClientError::Proto(ProtoError::BodyTooLarge {
                    len: entry_len,
                }));
            }
            let id = m.msg_uuid.unwrap_or_else(UuidV7::now);
            if !id.is_valid_v7() {
                return Err(ClientError::Proto(ProtoError::InvalidUuidV7));
            }
            uuids.push(id);
        }

        let flags = FrameFlags::EMPTY
            .with_tier(tier)
            .with_priority(priority)
            .with_crc(crc);

        let mut i = 0;
        while i < msgs.len() {
            let batch_uuid = UuidV7::now();
            let mut enc = BatchEncoder::new(&mut self.tx_buf, subject_id, batch_uuid, flags)?;
            while i < msgs.len() {
                let m = &msgs[i];
                if enc.push(uuids[i], m.category, m.deliver_at_ms, m.payload)? {
                    i += 1;
                } else {
                    break;
                }
            }
            let n = enc.finish()?;
            self.stream.write_all(&self.tx_buf[..n])?;
        }
        Ok(uuids)
    }

    /// Publish a durable Tier 1 (`LocalWal`) message and wait for broker `PUB_ACK` confirming
    /// that the record has been flushed (`O_DIRECT` + `fdatasync`) to the shard WAL.
    pub fn publish_durable(
        &mut self,
        subject: &str,
        payload: &[u8],
        opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        if payload.len() > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: payload.len(),
            }));
        }
        let subject_id = self.register_subject(subject)?;
        self.publish_durable_by_id(subject_id, payload, opts)
    }

    /// Hot-path durable publish by pre-registered `subject_id` awaiting `PUB_ACK`.
    #[inline]
    pub fn publish_durable_by_id(
        &mut self,
        subject_id: u32,
        payload: &[u8],
        mut opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        opts.tier = DeliveryTier::LocalWal;
        self.publish_acked_by_id(subject_id, payload, opts)
    }

    /// Publish a Tier 2 (`Quorum` / Multi-Raft `RF=3`) message and wait for majority commit `PUB_ACK`.
    pub fn publish_quorum(
        &mut self,
        subject: &str,
        payload: &[u8],
        opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        if payload.len() > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: payload.len(),
            }));
        }
        let subject_id = self.register_subject(subject)?;
        self.publish_quorum_by_id(subject_id, payload, opts)
    }

    /// Hot-path Tier 2 Quorum publish by pre-registered `subject_id` awaiting majority `PUB_ACK`.
    #[inline]
    pub fn publish_quorum_by_id(
        &mut self,
        subject_id: u32,
        payload: &[u8],
        mut opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        opts.tier = DeliveryTier::Quorum;
        self.publish_acked_by_id(subject_id, payload, opts)
    }

    fn publish_acked_by_id(
        &mut self,
        subject_id: u32,
        payload: &[u8],
        opts: PublishOptions,
    ) -> Result<(UuidV7, u32)> {
        self.ensure_usable()?;
        if payload.len() > MAX_CHUNKED_PAYLOAD_LEN {
            return Err(ClientError::Proto(ProtoError::PayloadTooLarge {
                len: payload.len(),
            }));
        }
        if payload.len() > MAX_FRAME_BODY_LEN {
            let uuid = opts.msg_uuid.unwrap_or_else(UuidV7::now);
            let idx = self.send_chunked(subject_id, uuid, payload, opts, true)?;
            return Ok((uuid, idx));
        }
        let uuid = self.publish_by_id(subject_id, payload, opts)?;
        let (ack, _) = self.read_control_frame(Opcode::PubAck)?;
        if ack.msg_uuid != uuid {
            self.mark_broken();
            return Err(ClientError::CorrelationMismatch {
                expected: uuid,
                got: ack.msg_uuid,
            });
        }
        Ok((uuid, ack.aux))
    }

    /// Acknowledge successful processing of a delivered durable message.
    pub fn ack(&mut self, msg: &DeliveredMessage) -> Result<()> {
        self.ensure_usable()?;
        let hdr = FrameHeader::new(Opcode::Ack, msg.subject_id, msg.msg_uuid).with_aux(msg.sub_id);
        self.send_frame(hdr, &[])
    }

    /// Negatively acknowledge a delivered message (requeue immediately if `retry_delay == None`,
    /// schedule delayed retry in Timing Wheel if `Some(delay)`, or escalate to DLQ after `max_retries`).
    pub fn nack(&mut self, msg: &DeliveredMessage, retry_delay: Option<Duration>) -> Result<()> {
        self.ensure_usable()?;
        let deliver_at_ms = retry_delay.map(delay_to_deliver_at_ms).unwrap_or(0);
        let hdr = FrameHeader::new(Opcode::Nack, msg.subject_id, msg.msg_uuid)
            .with_deliver_at_ms(deliver_at_ms)
            .with_aux(msg.sub_id);
        self.send_frame(hdr, &[])
    }

    /// Terminate processing of a delivered message and route it immediately to its Declarative DLQ.
    pub fn term(&mut self, msg: &DeliveredMessage) -> Result<()> {
        self.ensure_usable()?;
        let hdr = FrameHeader::new(Opcode::Term, msg.subject_id, msg.msg_uuid).with_aux(msg.sub_id);
        self.send_frame(hdr, &[])
    }

    /// Cancel a scheduled or pending message by its `UuidV7`.
    pub fn cancel(&mut self, subject: &str, msg_uuid: UuidV7) -> Result<CancelAckInfo> {
        if !msg_uuid.is_valid_v7() {
            return Err(ClientError::Proto(ProtoError::InvalidUuidV7));
        }
        let subject_id = self.register_subject(subject)?;
        let hdr = FrameHeader::cancel(subject_id, msg_uuid);
        self.send_frame(hdr, &[])?;
        let (ack, _) = self.read_control_frame(Opcode::CancelAck)?;
        if ack.msg_uuid != msg_uuid {
            self.mark_broken();
            return Err(ClientError::CorrelationMismatch {
                expected: msg_uuid,
                got: ack.msg_uuid,
            });
        }
        ack.cancel_ack_info()
            .ok_or(ClientError::UnexpectedOpcode(ack.opcode))
    }

    /// Update an undelivered/scheduled message (reschedule `deliver_at_ms`, replace payload,
    /// change category or priority) by its `UuidV7`.
    pub fn update(
        &mut self,
        subject: &str,
        msg_uuid: UuidV7,
        opts: UpdateOptions<'_>,
    ) -> Result<UpdateAckInfo> {
        if !msg_uuid.is_valid_v7() {
            return Err(ClientError::Proto(ProtoError::InvalidUuidV7));
        }
        let mut mask = UpdateMask::default();
        if opts.deliver_at_ms.is_some() {
            mask = mask | UpdateMask::DELIVER_AT;
        }
        if let Some(p) = opts.payload {
            if p.len() > MAX_FRAME_BODY_LEN {
                return Err(ClientError::Proto(ProtoError::BodyTooLarge {
                    len: p.len(),
                }));
            }
            mask = mask | UpdateMask::PAYLOAD;
        }
        if opts.category.is_some() {
            mask = mask | UpdateMask::CATEGORY;
        }
        if opts.priority.is_some() {
            mask = mask | UpdateMask::PRIORITY;
        }
        if opts.if_undelivered_only {
            mask = mask | UpdateMask::IF_UNDELIVERED_ONLY;
        }
        // Validate UpdateMask BEFORE register_subject so invalid calls never hit the network (sec#25).
        if !mask.has_any_mutation() {
            return Err(ClientError::Proto(ProtoError::InvalidUpdateMask));
        }

        let subject_id = self.register_subject(subject)?;

        let flags = FrameFlags::EMPTY
            .with_priority(opts.priority.unwrap_or(0))
            .with_crc(opts.crc);
        let mut hdr = FrameHeader::update(subject_id, msg_uuid, mask).with_flags(flags);
        if let Some(ts) = opts.deliver_at_ms {
            hdr = hdr.with_deliver_at_ms(ts);
        }
        if let Some(cat) = opts.category {
            hdr = hdr.with_category(cat);
        }

        self.send_frame(hdr, opts.payload.unwrap_or(&[]))?;
        let (ack, _) = self.read_control_frame(Opcode::UpdateAck)?;
        if ack.msg_uuid != msg_uuid {
            self.mark_broken();
            return Err(ClientError::CorrelationMismatch {
                expected: msg_uuid,
                got: ack.msg_uuid,
            });
        }
        ack.update_ack_info()
            .ok_or(ClientError::UnexpectedOpcode(ack.opcode))
    }

    fn allocate_sub_id(&mut self) -> u32 {
        loop {
            let id = self.next_sub_id;
            self.next_sub_id = self.next_sub_id.wrapping_add(1);
            if self.next_sub_id == 0 {
                self.next_sub_id = 1;
            }
            if id != 0 && !self.active_subs.contains_key(&id) {
                return id;
            }
        }
    }

    /// Subscribe to a subject or wildcard pattern (`orders.*`, `orders.>`) with credit window.
    /// Passing `0` uses the broker default credit window (`65,536`).
    pub fn subscribe(&mut self, pattern: &str, credit_window: u32) -> Result<u32> {
        self.ensure_usable()?;
        let sub_id = self.allocate_sub_id();
        let window = if credit_window == 0 {
            65_536
        } else {
            credit_window
        };
        let mut hdr = FrameHeader::control(Opcode::Sub, 0).with_aux(sub_id);
        hdr.max_consumers = window;
        self.send_frame(hdr, pattern.as_bytes())?;
        let (ack, _) = self.read_control_frame(Opcode::Sub)?;
        if ack.aux != sub_id {
            self.mark_broken();
            return Err(ClientError::UnexpectedOpcode(ack.opcode));
        }
        self.sub_credits.insert(
            sub_id,
            SubCreditTracker {
                window,
                consumed_msgs: 0,
                consumed_bytes: 0,
            },
        );
        self.active_subs.insert(
            sub_id,
            SubSpec {
                pattern: pattern.to_owned(),
                window,
            },
        );
        Ok(sub_id)
    }

    /// Unsubscribe an active subscription ID.
    pub fn unsubscribe(&mut self, sub_id: u32) -> Result<()> {
        self.ensure_usable()?;
        let hdr = FrameHeader::control(Opcode::Unsub, 0).with_aux(sub_id);
        self.sub_credits.remove(&sub_id);
        self.active_subs.remove(&sub_id);
        self.send_frame(hdr, &[])
    }

    /// Receive the next delivered message (returning `Ok(None)` if `timeout` elapses).
    pub fn next_message(&mut self, timeout: Option<Duration>) -> Result<Option<DeliveredMessage>> {
        if let Some(msg) = self.buffered_deliveries.pop_front() {
            self.account_credit_no_drop(msg.sub_id, msg.payload.len());
            return Ok(Some(msg));
        }

        self.ensure_usable()?;

        // Handle Duration::ZERO as a true non-blocking poll of the socket (sec#12).
        if timeout == Some(Duration::ZERO) {
            if let Some(res) = self.try_poll_once()? {
                return res;
            }
            return Ok(None);
        }

        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            match self.try_decode_buffered() {
                Ok(Some((hdr, chunk_meta, origin_cluster_id, payload))) => {
                    if hdr.opcode == Opcode::Deliver {
                        // Account credit per wire Deliver frame so chunked transfers never stall.
                        self.account_credit_no_drop(hdr.aux, payload.len());
                        if let Some(msg) = self.handle_delivery_frame(
                            hdr,
                            chunk_meta,
                            origin_cluster_id,
                            payload,
                        )? {
                            return Ok(Some(msg));
                        }
                        if deadline.is_some_and(|dl| Instant::now() >= dl) {
                            return Ok(None);
                        }
                        continue;
                    }
                    if hdr.opcode == Opcode::NotLeader {
                        let leader_addr = String::from_utf8_lossy(&payload).into_owned();
                        return Err(ClientError::NotLeader {
                            leader_id: hdr.aux,
                            leader_addr,
                        });
                    }
                    if hdr.opcode == Opcode::Error {
                        return Err(ClientError::BrokerError(hdr.aux));
                    }
                    // Ignore Opcode::CancelNotify and other non-delivery frames cleanly.
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        return Ok(None);
                    }
                }
                Ok(None) => {
                    if let Some(dl) = deadline {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                            return Ok(None);
                        };
                        // Amortize setsockopt on hot loops (>= 1s) when rem is still within 50ms of
                        // original timeout, while tightening to exact remaining time once elapsed > 50ms
                        // so total wait NEVER overshoots 2x (sec#12).
                        if let Some(orig) = timeout
                            && orig >= Duration::from_secs(1)
                            && orig.saturating_sub(rem) <= Duration::from_millis(50)
                        {
                            self.ensure_read_timeout(Some(orig))?;
                        } else {
                            self.ensure_read_timeout(Some(rem.max(Duration::from_millis(1))))?;
                        }
                    } else {
                        self.ensure_read_timeout(None)?;
                    }
                    match self.read_more() {
                        Ok(true) => {}
                        Ok(false) => {
                            self.mark_broken();
                            return Err(ClientError::Disconnected);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::TimedOut =>
                        {
                            return Ok(None);
                        }
                        Err(e) => {
                            self.mark_broken();
                            return Err(ClientError::Io(e));
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_poll_once(&mut self) -> Result<Option<Result<Option<DeliveredMessage>>>> {
        // First check if a complete frame is already buffered.
        if let Some(res) = self.drain_buffered_for_poll()? {
            return Ok(Some(res));
        }
        // Perform one non-blocking read from the socket, always restoring blocking mode.
        self.stream.set_nonblocking(true)?;
        let read_res = self.read_more();
        let restore_res = self.stream.set_nonblocking(false);
        restore_res?;

        match read_res {
            Ok(true) => self.drain_buffered_for_poll(),
            Ok(false) => {
                self.mark_broken();
                Ok(Some(Err(ClientError::Disconnected)))
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                Ok(None)
            }
            Err(e) => {
                self.mark_broken();
                Ok(Some(Err(ClientError::Io(e))))
            }
        }
    }

    fn drain_buffered_for_poll(&mut self) -> Result<Option<Result<Option<DeliveredMessage>>>> {
        while let Some((hdr, chunk_meta, origin_cluster_id, payload)) =
            self.try_decode_buffered()?
        {
            if hdr.opcode == Opcode::Deliver {
                self.account_credit_no_drop(hdr.aux, payload.len());
                if let Some(msg) =
                    self.handle_delivery_frame(hdr, chunk_meta, origin_cluster_id, payload)?
                {
                    return Ok(Some(Ok(Some(msg))));
                }
            } else if hdr.opcode == Opcode::NotLeader {
                let leader_addr = String::from_utf8_lossy(&payload).into_owned();
                return Ok(Some(Err(ClientError::NotLeader {
                    leader_id: hdr.aux,
                    leader_addr,
                })));
            } else if hdr.opcode == Opcode::Error {
                return Ok(Some(Err(ClientError::BrokerError(hdr.aux))));
            }
        }
        Ok(None)
    }

    fn handle_delivery_frame(
        &mut self,
        hdr: FrameHeader,
        chunk_meta: Option<ChunkMeta>,
        origin_cluster_id: Option<u32>,
        payload: Vec<u8>,
    ) -> Result<Option<DeliveredMessage>> {
        if !hdr.flags.is_chunked() {
            return Ok(Some(DeliveredMessage {
                msg_uuid: hdr.msg_uuid,
                subject_id: hdr.subject_id,
                sub_id: hdr.aux,
                category: hdr.category(),
                deliver_at_ms: hdr.deliver_at_ms,
                origin_cluster_id,
                payload,
            }));
        }
        let Some(meta) = chunk_meta else {
            return Err(ClientError::Proto(ProtoError::MalformedExtHeaders));
        };
        let mut msg = self.reassembler.push(hdr, meta, payload)?;
        if let Some(ref mut m) = msg {
            m.origin_cluster_id = origin_cluster_id;
        }
        Ok(msg)
    }

    /// Updates credit counters and sends `Opcode::Credit` when threshold is reached.
    /// Does NOT zero counters or drop the already-received message if `send_credits` fails (sec#20).
    #[inline]
    fn account_credit_no_drop(&mut self, sub_id: u32, payload_len: usize) {
        if !self.auto_credit {
            return;
        }
        let replenish = if let Some(tracker) = self.sub_credits.get_mut(&sub_id) {
            tracker.consumed_msgs = tracker.consumed_msgs.saturating_add(1);
            tracker.consumed_bytes = tracker.consumed_bytes.saturating_add(payload_len as u64);
            let threshold = (tracker.window / 2).max(1);
            if tracker.consumed_msgs >= threshold {
                let msgs = tracker.consumed_msgs;
                let bytes = tracker.consumed_bytes.max((msgs as u64) * 64 * 1024);
                Some((msgs, bytes))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((msg_credits, byte_credits)) = replenish
            && self.send_credits(sub_id, msg_credits, byte_credits).is_ok()
            && let Some(tracker) = self.sub_credits.get_mut(&sub_id)
        {
            tracker.consumed_msgs = 0;
            tracker.consumed_bytes = 0;
        }
    }

    #[inline]
    fn send_frame(&mut self, hdr: FrameHeader, payload: &[u8]) -> Result<()> {
        let n = encode_frame(hdr, &[], payload, &mut self.tx_buf)?;
        self.stream.write_all(&self.tx_buf[..n])?;
        Ok(())
    }

    #[inline]
    fn send_frame_with_ext(
        &mut self,
        hdr: FrameHeader,
        ext_headers: &[ExtHeader<'_>],
        payload: &[u8],
    ) -> Result<()> {
        let n = encode_frame(hdr, ext_headers, payload, &mut self.tx_buf)?;
        self.stream.write_all(&self.tx_buf[..n])?;
        Ok(())
    }

    fn read_control_frame(&mut self, expected: Opcode) -> Result<(FrameHeader, Vec<u8>)> {
        let deadline = Instant::now() + self.opts.control_timeout;
        loop {
            match self.try_decode_buffered()? {
                Some((hdr, chunk_meta, origin_cluster_id, payload)) => {
                    if hdr.opcode == expected {
                        return Ok((hdr, payload));
                    }
                    if hdr.opcode == Opcode::Deliver {
                        // Preserve concurrent deliveries arriving ahead of our control ACK (bounded!).
                        if let Some(msg) = self.handle_delivery_frame(
                            hdr,
                            chunk_meta,
                            origin_cluster_id,
                            payload,
                        )? {
                            if self.buffered_deliveries.len() >= self.opts.max_buffered_deliveries {
                                self.mark_broken();
                                return Err(ClientError::BufferOverflow(
                                    "buffered delivery queue limit exceeded",
                                ));
                            }
                            self.buffered_deliveries.push_back(msg);
                        }
                        if Instant::now() >= deadline {
                            self.mark_broken();
                            return Err(ClientError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "control frame read timed out",
                            )));
                        }
                        continue;
                    }
                    if hdr.opcode == Opcode::CancelNotify {
                        // Async server-pushed cancellation notice: ignore cleanly without desyncing.
                        if Instant::now() >= deadline {
                            self.mark_broken();
                            return Err(ClientError::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "control frame read timed out",
                            )));
                        }
                        continue;
                    }
                    if hdr.opcode == Opcode::NotLeader {
                        let leader_addr = String::from_utf8_lossy(&payload).into_owned();
                        return Err(ClientError::NotLeader {
                            leader_id: hdr.aux,
                            leader_addr,
                        });
                    }
                    if hdr.opcode == Opcode::Error {
                        return Err(ClientError::BrokerError(hdr.aux));
                    }
                    self.mark_broken();
                    return Err(ClientError::UnexpectedOpcode(hdr.opcode));
                }
                None => loop {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        self.mark_broken();
                        return Err(ClientError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "control frame read timed out",
                        )));
                    };
                    let orig = self.opts.control_timeout;
                    if orig >= Duration::from_secs(1)
                        && orig.saturating_sub(rem) <= Duration::from_millis(50)
                    {
                        self.ensure_read_timeout(Some(orig))?;
                    } else {
                        self.ensure_read_timeout(Some(rem.max(Duration::from_millis(1))))?;
                    }
                    match self.read_more() {
                        Ok(true) => break,
                        Ok(false) => {
                            self.mark_broken();
                            return Err(ClientError::Disconnected);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            self.mark_broken();
                            return Err(ClientError::Io(e));
                        }
                    }
                },
            }
        }
    }

    #[inline]
    fn try_decode_buffered(&mut self) -> Result<Option<DecodedBufferedFrame>> {
        if self.rx_pos >= self.rx_buf.len() {
            return Ok(None);
        }
        match FrameView::decode(&self.rx_buf[self.rx_pos..]) {
            Ok((view, consumed)) => {
                let hdr = view.header;
                let mut chunk_meta = None;
                let mut origin_cluster_id = None;
                if hdr.flags.has_ext_headers() {
                    for ext in view.ext_headers() {
                        match ext {
                            Ok(ExtHeader::ChunkMeta(m)) => {
                                chunk_meta = Some(m);
                            }
                            Ok(ExtHeader::OriginClusterId(cid)) => {
                                origin_cluster_id = Some(cid);
                            }
                            Ok(_) => {}
                            Err(e) => {
                                self.mark_broken();
                                return Err(ClientError::Proto(e));
                            }
                        }
                    }
                }
                let payload = view.payload.to_vec();
                self.rx_pos += consumed;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                } else if self.rx_pos >= 65_536 {
                    self.rx_buf.drain(..self.rx_pos);
                    self.rx_pos = 0;
                }
                Ok(Some((hdr, chunk_meta, origin_cluster_id, payload)))
            }
            Err(ProtoError::Incomplete { .. }) => Ok(None),
            Err(e) => {
                // Clear buffer and mark broken so client never wedges on corrupt bytes (sec#21).
                self.mark_broken();
                Err(ClientError::Proto(e))
            }
        }
    }

    fn read_more(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 65_536];
        let n = self.stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(false);
        }
        self.rx_buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }
}
