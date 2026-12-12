//! Password-protected embedded Web Management Console for **zromessage**.
//!
//! Security properties:
//! - Fail-closed: refuses to start if `username` or `password` is empty.
//! - Supports both browser session cookies (`HttpOnly; SameSite=Strict`, HMAC-SHA256 signed with
//!   a CSPRNG startup key) and `Authorization: Basic` for API/curl automation.
//! - Constant-time credential verification via SHA-256 digest comparison (no length timing leak).
//! - Per-client-IP brute-force rate limiting via [`zro_security::AuthRateLimiter`].
//! - Strict header (16 KiB) & body (128 KiB) caps, 3s read/write timeouts, bounded concurrent
//!   connections, and resilient accept loop with `EMFILE` backoff.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;
use zro_client::{DeliveredMessage, PublishOptions, UpdateOptions, ZroClient};
use zro_proto::{DeliveryCategory, UuidV7};
use zro_router::MessageInspection;
use zro_security::{AuthRateLimiter, AuthRateLimiterConfig};
use zro_storage::StreamEntry;
use zro_telemetry::BrokerMetrics;

use crate::mirror::MirrorStats;

const INDEX_HTML: &str = include_str!("admin_ui.html");
const ZRO_ICON_PNG: &[u8] = include_bytes!("zro-icon.png");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 128 * 1024;
const SESSION_TTL_SECS: u64 = 12 * 3600;
const SESSION_COOKIE_NAME: &str = "zro_session";
const MAX_HELD_MESSAGES: usize = 256;

struct UiConsumerSession {
    client: ZroClient,
    pattern: String,
    held: FxHashMap<UuidV7, DeliveredMessage>,
}

/// Callback returning a read-only snapshot of active/scheduled/in-flight messages.
pub type MessagesProvider =
    Arc<dyn Fn(Option<&str>, usize) -> Vec<MessageInspection> + Send + Sync>;

/// Callback returning historical messages replayed from the WORM StreamArchive.
pub type ReplayProvider =
    Arc<dyn Fn(Option<&str>, u64, u64, usize) -> Vec<StreamEntry> + Send + Sync>;

/// Optional live async geo-replication mirror status displayed in the Web Console.
#[derive(Clone)]
pub struct MirrorUiStatus {
    pub target_addr: String,
    pub patterns: Vec<String>,
    pub stats: Arc<MirrorStats>,
}

/// Configuration for [`AdminUiServer`].
pub struct AdminUiConfig {
    pub listen_addr: SocketAddr,
    pub backend_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub backend_auth_token: Option<String>,
    pub backend_name: &'static str,
    pub shards: usize,
    pub metrics: Arc<BrokerMetrics>,
    pub health: Arc<AtomicBool>,
    pub subjects_provider: Arc<dyn Fn() -> Vec<(u32, String)> + Send + Sync>,
    pub messages_provider: MessagesProvider,
    pub replay_provider: ReplayProvider,
    pub mirror_status: Option<MirrorUiStatus>,
    pub max_connections: usize,
}

struct UiShared {
    backend_addr: SocketAddr,
    backend_auth_token: Option<String>,
    backend_name: &'static str,
    shards: usize,
    user_hash: [u8; 32],
    pass_hash: [u8; 32],
    session_secret: [u8; 32],
    started_at: Instant,
    metrics: Arc<BrokerMetrics>,
    health: Arc<AtomicBool>,
    subjects_provider: Arc<dyn Fn() -> Vec<(u32, String)> + Send + Sync>,
    messages_provider: MessagesProvider,
    replay_provider: ReplayProvider,
    mirror_status: Option<MirrorUiStatus>,
    rate_limiter: AuthRateLimiter,
    consumer: Mutex<Option<UiConsumerSession>>,
    active_conns: AtomicUsize,
    max_connections: usize,
}

/// Running password-protected Web Management UI HTTP server.
pub struct AdminUiServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl AdminUiServer {
    pub fn start(cfg: AdminUiConfig) -> io::Result<Self> {
        if cfg.username.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admin UI username must not be empty",
            ));
        }
        if cfg.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "admin UI password must not be empty (refusing to start unauthenticated UI)",
            ));
        }

        let listener = TcpListener::bind(cfg.listen_addr)?;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;

        let shared = Arc::new(UiShared {
            backend_addr: cfg.backend_addr,
            backend_auth_token: cfg.backend_auth_token,
            backend_name: cfg.backend_name,
            shards: cfg.shards,
            user_hash: sha256(cfg.username.as_bytes()),
            pass_hash: sha256(cfg.password.as_bytes()),
            session_secret: generate_random_key_32(),
            started_at: Instant::now(),
            metrics: cfg.metrics,
            health: cfg.health,
            subjects_provider: cfg.subjects_provider,
            messages_provider: cfg.messages_provider,
            replay_provider: cfg.replay_provider,
            mirror_status: cfg.mirror_status,
            rate_limiter: AuthRateLimiter::new(AuthRateLimiterConfig::default()),
            consumer: Mutex::new(None),
            active_conns: AtomicUsize::new(0),
            max_connections: cfg.max_connections.max(4),
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let shut_cl = Arc::clone(&shutdown);
        let shared_cl = Arc::clone(&shared);

        let accept_thread = thread::Builder::new()
            .name("zro-admin-ui".to_owned())
            .spawn(move || {
                while !shut_cl.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let cur = shared_cl.active_conns.fetch_add(1, Ordering::AcqRel);
                            if cur >= shared_cl.max_connections {
                                shared_cl.active_conns.fetch_sub(1, Ordering::AcqRel);
                                drop(stream);
                                continue;
                            }
                            let st = Arc::clone(&shared_cl);
                            let spawn_res = thread::Builder::new()
                                .name("zro-ui-req".to_owned())
                                .spawn(move || {
                                    handle_connection(stream, peer.ip(), &st);
                                    st.active_conns.fetch_sub(1, Ordering::AcqRel);
                                });
                            if spawn_res.is_err() {
                                shared_cl.active_conns.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            // Transient EMFILE/ENFILE/ECONNABORTED: back off, never kill accept loop.
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AdminUiServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: FxHashMap<String, String>,
    body: Vec<u8>,
}

fn handle_connection(mut stream: TcpStream, peer_ip: IpAddr, state: &UiShared) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(code) => {
            let _ = write_response(&mut stream, code, "text/plain", b"Bad request", None);
            return;
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            let _ = write_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                None,
            );
        }
        ("GET", "/assets/zro.png") | ("GET", "/favicon.ico") => {
            let _ = write_response_with_extra(
                &mut stream,
                200,
                "image/png",
                ZRO_ICON_PNG,
                "Cache-Control: public, max-age=86400\r\n",
            );
        }
        ("POST", "/api/login") => handle_login(&mut stream, peer_ip, &req, state),
        ("POST", "/api/logout") => {
            let clear =
                format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0");
            let _ = write_response(
                &mut stream,
                200,
                "application/json",
                b"{\"ok\":true}",
                Some(&clear),
            );
        }
        ("GET", "/api/overview") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_overview(&mut stream, state);
        }
        ("GET", "/api/messages") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_messages(&mut stream, &req, state);
        }
        ("POST", "/api/ping") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_ping(&mut stream, state);
        }
        ("POST", "/api/publish") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_publish(&mut stream, &req, state);
        }
        ("POST", "/api/cancel") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_cancel(&mut stream, &req, state);
        }
        ("POST", "/api/update") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_update(&mut stream, &req, state);
        }
        ("POST", "/api/consume") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_consume(&mut stream, &req, state);
        }
        ("POST", "/api/ack") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_ack(&mut stream, &req, state);
        }
        ("GET", "/api/held") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_held(&mut stream, state);
        }
        ("GET", "/api/replay") => {
            if !require_auth(&mut stream, peer_ip, &req, state) {
                return;
            }
            handle_replay(&mut stream, &req, state);
        }
        _ => {
            let _ = write_response(
                &mut stream,
                404,
                "application/json",
                b"{\"error\":\"not found\"}",
                None,
            );
        }
    }
}

fn verify_credentials(user: &str, pass: &str, state: &UiShared) -> bool {
    let uh = sha256(user.as_bytes());
    let ph = sha256(pass.as_bytes());
    ct_eq_32(&uh, &state.user_hash) & ct_eq_32(&ph, &state.pass_hash)
}

fn handle_login(stream: &mut TcpStream, peer_ip: IpAddr, req: &HttpRequest, state: &UiShared) {
    let rk = peer_ip.to_string();
    if state.rate_limiter.check_allowed(&rk).is_err() {
        let _ = write_response(
            stream,
            429,
            "application/json",
            b"{\"error\":\"too many login attempts\"}",
            None,
        );
        return;
    }

    let body_str = String::from_utf8_lossy(&req.body);
    let user = json_get_string(&body_str, "username").unwrap_or_default();
    let pass = json_get_string(&body_str, "password").unwrap_or_default();

    if verify_credentials(&user, &pass, state) {
        state.rate_limiter.record_success(&rk);
        let token = mint_session_token(&state.session_secret);
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}"
        );
        let _ = write_response(
            stream,
            200,
            "application/json",
            b"{\"ok\":true}",
            Some(&cookie),
        );
    } else {
        let _ = state.rate_limiter.record_failure(&rk);
        let _ = write_response(
            stream,
            401,
            "application/json",
            b"{\"error\":\"invalid credentials\"}",
            None,
        );
    }
}

fn require_auth(
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    req: &HttpRequest,
    state: &UiShared,
) -> bool {
    // 1. Check signed session cookie first (no rate-limit penalty on valid cookie).
    if let Some(cookie_hdr) = req.headers.get("cookie") {
        for part in cookie_hdr.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
                && verify_session_token(val, &state.session_secret)
            {
                return true;
            }
        }
    }

    // 2. Check Authorization: Basic <base64(user:pass)>
    let rk = peer_ip.to_string();
    if let Some(auth_hdr) = req.headers.get("authorization")
        && let Some(b64) = auth_hdr
            .strip_prefix("Basic ")
            .or_else(|| auth_hdr.strip_prefix("basic "))
    {
        if state.rate_limiter.check_allowed(&rk).is_err() {
            let _ = write_response(
                stream,
                429,
                "application/json",
                b"{\"error\":\"too many failed auth attempts\"}",
                None,
            );
            return false;
        }
        if let Some(decoded) = base64_decode(b64.trim())
            && let Ok(pair) = std::str::from_utf8(&decoded)
            && let Some((u, p)) = pair.split_once(':')
            && verify_credentials(u, p, state)
        {
            state.rate_limiter.record_success(&rk);
            return true;
        }
        let _ = state.rate_limiter.record_failure(&rk);
    }

    let _ = write_response_with_extra(
        stream,
        401,
        "application/json",
        b"{\"error\":\"unauthorized\"}",
        "WWW-Authenticate: Basic realm=\"zromessage\"\r\n",
    );
    false
}

fn connect_backend(state: &UiShared) -> Result<ZroClient, String> {
    let mut cli = ZroClient::connect(state.backend_addr).map_err(|e| format!("connect: {e}"))?;
    if let Some(ref tok) = state.backend_auth_token {
        cli.authenticate(tok).map_err(|e| format!("auth: {e}"))?;
    }
    Ok(cli)
}

fn handle_overview(stream: &mut TcpStream, state: &UiShared) {
    let m = state.metrics.snapshot();
    let healthy = state.health.load(Ordering::Acquire);
    let uptime = state.started_at.elapsed().as_secs();
    let subjects = (state.subjects_provider)();

    let cluster_json = match connect_backend(state)
        .and_then(|mut c| c.cluster_topology().map_err(|e| format!("topology: {e}")))
    {
        Ok(topo) => {
            let mut nodes = String::new();
            for (i, (nid, addr)) in topo.nodes.iter().enumerate() {
                if i > 0 {
                    nodes.push(',');
                }
                let _ = write!(
                    nodes,
                    "{{\"node_id\":{nid},\"client_addr\":\"{}\"}}",
                    json_escape(addr)
                );
            }
            format!(
                "{{\"self_node_id\":{},\"num_partitions\":{},\"nodes\":[{nodes}]}}",
                topo.self_node_id, topo.num_partitions
            )
        }
        Err(_) => "null".to_owned(),
    };

    // Compute live per-subject message counts (pending / scheduled / in_flight / total).
    let active_msgs = (state.messages_provider)(None, 500);
    let mut subj_counts: FxHashMap<u32, (usize, usize, usize)> = FxHashMap::default();
    for m in &active_msgs {
        let entry = subj_counts.entry(m.subject_id).or_insert((0, 0, 0));
        match m.state {
            "scheduled" => entry.1 += 1,
            "in_flight" => entry.2 += 1,
            _ => entry.0 += 1,
        }
    }

    let mut subjs_json = String::new();
    for (i, (id, name)) in subjects.iter().enumerate() {
        if i > 0 {
            subjs_json.push(',');
        }
        let (pending, scheduled, in_flight) = subj_counts.get(id).copied().unwrap_or((0, 0, 0));
        let total = pending + scheduled + in_flight;
        let _ = write!(
            subjs_json,
            "{{\"id\":{id},\"name\":\"{}\",\"pending\":{pending},\"scheduled\":{scheduled},\"in_flight\":{in_flight},\"total\":{total}}}",
            json_escape(name)
        );
    }

    let mirror_json = match &state.mirror_status {
        Some(ms) => {
            let pats = ms
                .patterns
                .iter()
                .map(|p| format!("\"{}\"", json_escape(p)))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                concat!(
                    "{{\"target_addr\":\"{}\",\"patterns\":[{}],\"connected\":{},",
                    "\"msgs_mirrored\":{},\"msgs_skipped_loop\":{},\"reconnects\":{},\"errors\":{}}}"
                ),
                json_escape(&ms.target_addr),
                pats,
                ms.stats.connected.load(Ordering::Relaxed),
                ms.stats.msgs_mirrored.load(Ordering::Relaxed),
                ms.stats.msgs_skipped_loop.load(Ordering::Relaxed),
                ms.stats.reconnects.load(Ordering::Relaxed),
                ms.stats.errors.load(Ordering::Relaxed),
            )
        }
        None => "null".to_owned(),
    };

    let body = format!(
        concat!(
            "{{\"healthy\":{},\"uptime_secs\":{},\"backend\":\"{}\",\"shards\":{},",
            "\"metrics\":{{\"active_conns\":{},\"msgs_published\":{},\"msgs_delivered\":{},",
            "\"msgs_cancelled\":{},\"msgs_updated\":{},\"msgs_conflated\":{},\"wal_group_commits\":{},",
            "\"bytes_in\":{},\"bytes_out\":{},\"mesh_overflow_dropped\":{}}},",
            "\"subjects\":[{}],\"cluster\":{},\"mirror\":{}}}"
        ),
        healthy,
        uptime,
        json_escape(state.backend_name),
        state.shards,
        m.active_conns,
        m.msgs_published,
        m.msgs_delivered,
        m.msgs_cancelled,
        m.msgs_updated,
        m.msgs_conflated,
        m.wal_group_commits,
        m.bytes_in,
        m.bytes_out,
        m.mesh_overflow_dropped,
        subjs_json,
        cluster_json,
        mirror_json
    );
    let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
}

fn handle_messages(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let mut subject_filter: Option<String> = None;
    let mut limit: usize = 100;
    for pair in req.query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "subject" && !v.is_empty() {
                subject_filter = Some(url_decode(v));
            } else if k == "limit"
                && let Ok(n) = v.parse::<usize>()
            {
                limit = n.clamp(1, 500);
            }
        }
    }

    let items = (state.messages_provider)(subject_filter.as_deref(), limit);
    let mut arr = String::with_capacity(items.len() * 160);
    for (i, m) in items.iter().enumerate() {
        if i > 0 {
            arr.push(',');
        }
        let cat_str = match m.category {
            DeliveryCategory::Broadcast => "Broadcast".to_owned(),
            DeliveryCategory::OneToOne => "1-to-1".to_owned(),
            DeliveryCategory::MaxConsumers(n) => format!("MaxConsumers({n})"),
        };
        let (payload_text, is_binary) = match std::str::from_utf8(&m.payload) {
            Ok(s) => (s.to_owned(), false),
            Err(_) => (format!("0x{}", hex_encode(&m.payload)), true),
        };
        let _ = write!(
            arr,
            "{{\"msg_uuid\":\"{}\",\"subject_id\":{},\"subject\":\"{}\",\"state\":\"{}\",\"category\":\"{}\",\"deliver_at_ms\":{},\"already_delivered\":{},\"payload_len\":{},\"payload\":\"{}\",\"is_binary\":{}}}",
            m.msg_uuid,
            m.subject_id,
            json_escape(&m.subject),
            m.state,
            json_escape(&cat_str),
            m.deliver_at_ms,
            m.already_delivered,
            m.payload_len,
            json_escape(&payload_text),
            is_binary
        );
    }
    let body = format!("{{\"count\":{},\"messages\":[{arr}]}}", items.len());
    let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
}

fn handle_replay(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let mut subject_filter: Option<String> = None;
    let mut from_ts_ms: u64 = 0;
    let mut to_ts_ms: u64 = 0;
    let mut limit: usize = 100;
    for pair in req.query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "subject" if !v.is_empty() => subject_filter = Some(url_decode(v)),
                "from_ts" => {
                    if let Ok(n) = v.parse::<u64>() {
                        from_ts_ms = n;
                    }
                }
                "to_ts" => {
                    if let Ok(n) = v.parse::<u64>() {
                        to_ts_ms = n;
                    }
                }
                "limit" => {
                    if let Ok(n) = v.parse::<usize>() {
                        limit = n.clamp(1, 500);
                    }
                }
                _ => {}
            }
        }
    }

    let items = (state.replay_provider)(subject_filter.as_deref(), from_ts_ms, to_ts_ms, limit);
    let mut arr = String::with_capacity(items.len() * 160);
    for (i, m) in items.iter().enumerate() {
        if i > 0 {
            arr.push(',');
        }
        let cat_str = match m.category {
            DeliveryCategory::Broadcast => "Broadcast".to_owned(),
            DeliveryCategory::OneToOne => "1-to-1".to_owned(),
            DeliveryCategory::MaxConsumers(n) => format!("MaxConsumers({n})"),
        };
        let preview = &m.payload[..m.payload.len().min(4096)];
        let (payload_text, is_binary) = match std::str::from_utf8(preview) {
            Ok(s) => (s.to_owned(), false),
            Err(_) => (format!("0x{}", hex_encode(preview)), true),
        };
        let _ = write!(
            arr,
            "{{\"msg_uuid\":\"{}\",\"ts_ms\":{},\"subject\":\"{}\",\"category\":\"{}\",\"payload_len\":{},\"payload\":\"{}\",\"is_binary\":{}}}",
            m.msg_uuid,
            m.ts_ms,
            json_escape(&m.subject),
            json_escape(&cat_str),
            m.payload.len(),
            json_escape(&payload_text),
            is_binary
        );
    }
    let body = format!("{{\"count\":{},\"entries\":[{arr}]}}", items.len());
    let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        if b[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle_ping(stream: &mut TcpStream, state: &UiShared) {
    match connect_backend(state).and_then(|mut c| c.ping().map_err(|e| format!("{e}"))) {
        Ok(rtt) => {
            let body = format!("{{\"ok\":true,\"rtt_us\":{}}}", rtt.as_micros());
            let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        }
        Err(e) => {
            let body = format!("{{\"error\":\"{}\"}}", json_escape(&e));
            let _ = write_response(stream, 502, "application/json", body.as_bytes(), None);
        }
    }
}

fn handle_publish(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let s = String::from_utf8_lossy(&req.body);
    let subject = match json_get_string(&s, "subject") {
        Some(v) if !v.is_empty() => v,
        _ => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"subject is required\"}",
                None,
            );
            return;
        }
    };
    let payload = json_get_string(&s, "payload").unwrap_or_default();
    let category_str = json_get_string(&s, "category").unwrap_or_else(|| "one_to_one".to_owned());
    let max_c = json_get_u64(&s, "max_consumers").unwrap_or(2).max(2) as u32;
    let tier_str = json_get_string(&s, "tier").unwrap_or_else(|| "wal".to_owned());
    let deliver_at_ms = json_get_u64(&s, "deliver_at_ms").unwrap_or(0);
    let crc = json_get_bool(&s, "crc").unwrap_or(true);

    let mut opts = match category_str.as_str() {
        "broadcast" => PublishOptions::broadcast(),
        "max_consumers" => PublishOptions::max_consumers(max_c),
        _ => PublishOptions::one_to_one(),
    };
    opts = opts.with_deliver_at_ms(deliver_at_ms).with_crc(crc);

    let res = connect_backend(state).and_then(|mut c| match tier_str.as_str() {
        "ephemeral" => c
            .publish(&subject, payload.as_bytes(), opts)
            .map(|id| (id, 0u32))
            .map_err(|e| format!("{e}")),
        "quorum" => c
            .publish_quorum(&subject, payload.as_bytes(), opts)
            .map_err(|e| format!("{e}")),
        _ => c
            .publish_durable(&subject, payload.as_bytes(), opts)
            .map_err(|e| format!("{e}")),
    });

    match res {
        Ok((id, seq)) => {
            let body = format!(
                "{{\"ok\":true,\"msg_uuid\":\"{id}\",\"seq\":{seq},\"deliver_at_ms\":{deliver_at_ms}}}"
            );
            let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        }
        Err(e) => {
            let body = format!("{{\"error\":\"{}\"}}", json_escape(&e));
            let _ = write_response(stream, 400, "application/json", body.as_bytes(), None);
        }
    }
}

fn handle_cancel(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let s = String::from_utf8_lossy(&req.body);
    let subject = match json_get_string(&s, "subject") {
        Some(v) if !v.is_empty() => v,
        _ => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"subject is required\"}",
                None,
            );
            return;
        }
    };
    let uuid_str = json_get_string(&s, "msg_uuid").unwrap_or_default();
    let msg_uuid = match UuidV7::from_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"invalid UUIDv7\"}",
                None,
            );
            return;
        }
    };

    match connect_backend(state)
        .and_then(|mut c| c.cancel(&subject, msg_uuid).map_err(|e| format!("{e}")))
    {
        Ok(ack) => {
            let body = format!(
                "{{\"ok\":true,\"status\":\"{:?}\",\"already_delivered\":{}}}",
                ack.status, ack.already_delivered
            );
            let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        }
        Err(e) => {
            let body = format!("{{\"error\":\"{}\"}}", json_escape(&e));
            let _ = write_response(stream, 400, "application/json", body.as_bytes(), None);
        }
    }
}

fn handle_update(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let s = String::from_utf8_lossy(&req.body);
    let subject = match json_get_string(&s, "subject") {
        Some(v) if !v.is_empty() => v,
        _ => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"subject is required\"}",
                None,
            );
            return;
        }
    };
    let uuid_str = json_get_string(&s, "msg_uuid").unwrap_or_default();
    let msg_uuid = match UuidV7::from_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"invalid UUIDv7\"}",
                None,
            );
            return;
        }
    };

    let payload_owned = json_get_string(&s, "payload");
    let immediate = json_get_bool(&s, "immediate").unwrap_or(false);
    let deliver_at_ms = json_get_u64(&s, "deliver_at_ms");
    let category = json_get_string(&s, "category").map(|cat| match cat.as_str() {
        "broadcast" => DeliveryCategory::Broadcast,
        "max_consumers" => {
            let n = json_get_u64(&s, "max_consumers").unwrap_or(2).max(2) as u32;
            DeliveryCategory::MaxConsumers(n)
        }
        _ => DeliveryCategory::OneToOne,
    });

    let mut opts = UpdateOptions::new();
    if immediate {
        opts = opts.with_immediate();
    } else if let Some(ts) = deliver_at_ms {
        opts = opts.with_deliver_at_ms(ts);
    }
    if let Some(ref p) = payload_owned {
        opts = opts.with_payload(p.as_bytes());
    }
    if let Some(cat) = category {
        opts = opts.with_category(cat);
    }

    match connect_backend(state).and_then(|mut c| {
        c.update(&subject, msg_uuid, opts)
            .map_err(|e| format!("{e}"))
    }) {
        Ok(ack) => {
            let body = format!(
                "{{\"ok\":true,\"status\":\"{:?}\",\"already_delivered\":{}}}",
                ack.status, ack.already_delivered
            );
            let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        }
        Err(e) => {
            let body = format!("{{\"error\":\"{}\"}}", json_escape(&e));
            let _ = write_response(stream, 400, "application/json", body.as_bytes(), None);
        }
    }
}

fn format_delivered_json(m: &DeliveredMessage, subject_map: &FxHashMap<u32, String>) -> String {
    let subj = subject_map
        .get(&m.subject_id)
        .map(String::as_str)
        .unwrap_or("");
    let cat_str = match m.category {
        DeliveryCategory::Broadcast => "Broadcast".to_owned(),
        DeliveryCategory::OneToOne => "1-to-1".to_owned(),
        DeliveryCategory::MaxConsumers(n) => format!("MaxConsumers({n})"),
    };
    let preview = &m.payload[..m.payload.len().min(4096)];
    let (payload_text, is_binary) = match std::str::from_utf8(preview) {
        Ok(s) => (s.to_owned(), false),
        Err(_) => (format!("0x{}", hex_encode(preview)), true),
    };
    format!(
        "{{\"msg_uuid\":\"{}\",\"subject_id\":{},\"subject\":\"{}\",\"sub_id\":{},\"category\":\"{}\",\"deliver_at_ms\":{},\"payload_len\":{},\"payload\":\"{}\",\"is_binary\":{}}}",
        m.msg_uuid,
        m.subject_id,
        json_escape(subj),
        m.sub_id,
        json_escape(&cat_str),
        m.deliver_at_ms,
        m.payload.len(),
        json_escape(&payload_text),
        is_binary
    )
}

fn handle_consume(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let s = String::from_utf8_lossy(&req.body);
    let pattern = match json_get_string(&s, "pattern") {
        Some(v) if !v.trim().is_empty() => v.trim().to_owned(),
        _ => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"pattern is required\"}",
                None,
            );
            return;
        }
    };
    let count = json_get_u64(&s, "count").unwrap_or(10).clamp(1, 50) as usize;
    let ack_mode = json_get_string(&s, "ack_mode").unwrap_or_else(|| "manual".to_owned());

    let mut guard = state.consumer.lock().unwrap_or_else(|e| e.into_inner());
    let need_reconnect = match guard.as_ref() {
        Some(sess) => sess.pattern != pattern,
        None => true,
    };
    if need_reconnect {
        *guard = None;
        let mut cli = match connect_backend(state) {
            Ok(c) => c,
            Err(e) => {
                let body = format!("{{\"error\":\"{}\"}}", json_escape(&e));
                let _ = write_response(stream, 502, "application/json", body.as_bytes(), None);
                return;
            }
        };
        if let Err(e) = cli.subscribe(&pattern, 1024) {
            let body = format!(
                "{{\"error\":\"subscribe: {}\"}}",
                json_escape(&e.to_string())
            );
            let _ = write_response(stream, 400, "application/json", body.as_bytes(), None);
            return;
        }
        *guard = Some(UiConsumerSession {
            client: cli,
            pattern: pattern.clone(),
            held: FxHashMap::default(),
        });
    }

    let sess = guard.as_mut().unwrap();
    let mut pulled = Vec::new();
    for i in 0..count {
        if ack_mode == "manual" && sess.held.len() >= MAX_HELD_MESSAGES {
            break;
        }
        let wait = if i == 0 {
            Duration::from_millis(180)
        } else {
            Duration::from_millis(25)
        };
        match sess.client.next_message(Some(wait)) {
            Ok(Some(msg)) => {
                match ack_mode.as_str() {
                    "ack" => {
                        let _ = sess.client.ack(&msg);
                    }
                    "nack_requeue" => {
                        let _ = sess.client.nack(&msg, None);
                    }
                    _ => {
                        sess.held.insert(msg.msg_uuid, msg.clone());
                    }
                }
                pulled.push(msg);
            }
            Ok(None) => break,
            Err(e) => {
                *guard = None;
                let body = format!("{{\"error\":\"{}\"}}", json_escape(&e.to_string()));
                let _ = write_response(stream, 502, "application/json", body.as_bytes(), None);
                return;
            }
        }
    }

    let held_count = sess.held.len();
    drop(guard);

    let subj_map: FxHashMap<u32, String> = (state.subjects_provider)().into_iter().collect();
    let mut arr = String::new();
    for (i, m) in pulled.iter().enumerate() {
        if i > 0 {
            arr.push(',');
        }
        arr.push_str(&format_delivered_json(m, &subj_map));
    }
    let body = format!(
        "{{\"ok\":true,\"ack_mode\":\"{}\",\"pulled_count\":{},\"held_count\":{},\"messages\":[{arr}]}}",
        json_escape(&ack_mode),
        pulled.len(),
        held_count
    );
    let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
}

fn handle_held(stream: &mut TcpStream, state: &UiShared) {
    let guard = state.consumer.lock().unwrap_or_else(|e| e.into_inner());
    let (pattern, mut items): (String, Vec<DeliveredMessage>) = match guard.as_ref() {
        Some(sess) => (sess.pattern.clone(), sess.held.values().cloned().collect()),
        None => (String::new(), Vec::new()),
    };
    drop(guard);
    items.sort_unstable_by_key(|m| m.msg_uuid);

    let subj_map: FxHashMap<u32, String> = (state.subjects_provider)().into_iter().collect();
    let mut arr = String::new();
    for (i, m) in items.iter().enumerate() {
        if i > 0 {
            arr.push(',');
        }
        arr.push_str(&format_delivered_json(m, &subj_map));
    }
    let body = format!(
        "{{\"pattern\":\"{}\",\"count\":{},\"messages\":[{arr}]}}",
        json_escape(&pattern),
        items.len()
    );
    let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
}

fn handle_ack(stream: &mut TcpStream, req: &HttpRequest, state: &UiShared) {
    let s = String::from_utf8_lossy(&req.body);
    let action = json_get_string(&s, "action").unwrap_or_else(|| "ack".to_owned());
    let retry_delay_ms = json_get_u64(&s, "retry_delay_ms").unwrap_or(0);

    let mut guard = state.consumer.lock().unwrap_or_else(|e| e.into_inner());
    let Some(sess) = guard.as_mut() else {
        let _ = write_response(
            stream,
            400,
            "application/json",
            b"{\"error\":\"no active UI consumer session; consume messages first\"}",
            None,
        );
        return;
    };

    if action == "ack_all" {
        let mut acked = 0usize;
        let all: Vec<DeliveredMessage> = sess.held.drain().map(|(_, m)| m).collect();
        for m in all {
            if sess.client.ack(&m).is_ok() {
                acked += 1;
            }
        }
        let body = format!("{{\"ok\":true,\"action\":\"ack_all\",\"count\":{acked}}}");
        let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        return;
    }

    let uuid_str = json_get_string(&s, "msg_uuid").unwrap_or_default();
    let msg_uuid = match UuidV7::from_str(&uuid_str) {
        Ok(u) => u,
        Err(_) => {
            let _ = write_response(
                stream,
                400,
                "application/json",
                b"{\"error\":\"invalid UUIDv7\"}",
                None,
            );
            return;
        }
    };
    let Some(msg) = sess.held.remove(&msg_uuid) else {
        let _ = write_response(
            stream,
            404,
            "application/json",
            b"{\"error\":\"message not currently held in-flight by UI consumer\"}",
            None,
        );
        return;
    };

    let res = match action.as_str() {
        "nack" => {
            let delay = (retry_delay_ms > 0).then(|| Duration::from_millis(retry_delay_ms));
            sess.client.nack(&msg, delay)
        }
        "term" => sess.client.term(&msg),
        _ => sess.client.ack(&msg),
    };

    match res {
        Ok(()) => {
            let body = format!(
                "{{\"ok\":true,\"action\":\"{}\",\"msg_uuid\":\"{msg_uuid}\",\"held_remaining\":{}}}",
                json_escape(&action),
                sess.held.len()
            );
            let _ = write_response(stream, 200, "application/json", body.as_bytes(), None);
        }
        Err(e) => {
            *guard = None;
            let body = format!("{{\"error\":\"{}\"}}", json_escape(&e.to_string()));
            let _ = write_response(stream, 502, "application/json", body.as_bytes(), None);
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, u16> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(400);
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(408),
        };
        if buf.len() + n > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(413);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(431);
        }
    }

    let hdr_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| 400u16)?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next().ok_or(400u16)?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_owned();
    let raw_target = parts.next().ok_or(400u16)?;
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (raw_target.to_owned(), String::new()),
    };

    let mut headers = FxHashMap::default();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse::<usize>().map_err(|_| 400u16)?;
                if content_len > MAX_BODY_BYTES {
                    return Err(413);
                }
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_len);
    if buf.len() > body_start {
        body.extend_from_slice(&buf[body_start..]);
    }
    while body.len() < content_len {
        let rem = content_len - body.len();
        let take = rem.min(tmp.len());
        let n = match stream.read(&mut tmp[..take]) {
            Ok(0) => return Err(400),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(408),
        };
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn write_response(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) -> io::Result<()> {
    let extra = match set_cookie {
        Some(c) => format!("Set-Cookie: {c}\r\n"),
        None => String::new(),
    };
    write_response_with_extra(stream, code, content_type, body, &extra)
}

fn write_response_with_extra(
    stream: &mut TcpStream,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
) -> io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency crypto (SHA-256, HMAC-SHA256, CSPRNG, Base64) & JSON
// ---------------------------------------------------------------------------

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn generate_random_key_32() -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut key).is_ok()
    {
        return key;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let mut seed = [0u8; 20];
    seed[0..16].copy_from_slice(&nanos.to_le_bytes());
    seed[16..20].copy_from_slice(&pid.to_le_bytes());
    sha256(&seed)
}

fn mint_session_token(secret: &[u8; 32]) -> String {
    let exp = now_unix_secs().saturating_add(SESSION_TTL_SECS);
    let exp_s = exp.to_string();
    let mac = hmac_sha256(secret, exp_s.as_bytes());
    format!("{exp_s}.{}", hex_encode(&mac))
}

fn verify_session_token(token: &str, secret: &[u8; 32]) -> bool {
    let Some((exp_s, mac_hex)) = token.split_once('.') else {
        return false;
    };
    let Ok(exp) = exp_s.parse::<u64>() else {
        return false;
    };
    if exp < now_unix_secs() {
        return false;
    }
    let Some(provided) = hex_decode_32(mac_hex) else {
        return false;
    };
    let expected = hmac_sha256(secret, exp_s.as_bytes());
    ct_eq_32(&provided, &expected)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        block[..32].copy_from_slice(&h);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)? as u8;
        let lo = (b[i * 2 + 1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Find the byte index right after `"key":` at top-level JSON object.
fn json_find_value<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut rest = src;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(val) = trimmed.strip_prefix(':') {
            return Some(val.trim_start());
        }
        rest = after;
    }
    None
}

fn json_get_string(src: &str, key: &str) -> Option<String> {
    let val = json_find_value(src, key)?;
    let mut chars = val.chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'u' => {
                    let hex: String = (0..4).filter_map(|_| chars.next()).collect();
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn json_get_u64(src: &str, key: &str) -> Option<u64> {
    let val = json_find_value(src, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn json_get_bool(src: &str, key: &str) -> Option<bool> {
    let val = json_find_value(src, key)?;
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}
