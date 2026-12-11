use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustc_hash::FxHashMap;
use zro_client::{ClientError, DeliveredMessage, PublishOptions, ZroClient};

fn escape_mqtt_segment(seg: &str) -> String {
    if seg.is_empty() {
        return "%00".to_owned();
    }
    if !seg.bytes().any(|b| matches!(b, b'%' | b'.' | b'*' | b'>')) {
        return seg.to_owned();
    }
    let mut out = String::with_capacity(seg.len() + 4);
    for ch in seg.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '.' => out.push_str("%2E"),
            '*' => out.push_str("%2A"),
            '>' => out.push_str("%3E"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_zro_segment(seg: &str) -> String {
    if seg == "%00" {
        return String::new();
    }
    if !seg.contains('%') {
        return seg.to_owned();
    }
    let bytes = seg.as_bytes();
    let mut out = String::with_capacity(seg.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            match &seg[i..i + 3] {
                "%25" => {
                    out.push('%');
                    i += 3;
                    continue;
                }
                "%2E" | "%2e" => {
                    out.push('.');
                    i += 3;
                    continue;
                }
                "%2A" | "%2a" => {
                    out.push('*');
                    i += 3;
                    continue;
                }
                "%3E" | "%3e" => {
                    out.push('>');
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        let ch = seg[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Losslessly convert an MQTT topic (`sensors/lab1/temp`, `devices/v1.2/temp`) to a
/// `zromessage` dot-separated subject (`sensors.lab1.temp`, `devices.v1%2E2.temp`).
pub fn mqtt_topic_to_zro(topic: &str) -> String {
    topic
        .split('/')
        .map(escape_mqtt_segment)
        .collect::<Vec<_>>()
        .join(".")
}

/// Validate an MQTT 3.1.1 topic filter (`+` must occupy a full level; `#` must be alone or terminal).
pub fn validate_mqtt_filter(filter: &str) -> bool {
    if filter.is_empty() {
        return false;
    }
    let mut iter = filter.split('/').peekable();
    while let Some(seg) = iter.next() {
        if seg.contains('#') && (seg != "#" || iter.peek().is_some()) {
            return false;
        }
        if seg.contains('+') && seg != "+" {
            return false;
        }
    }
    true
}

/// Convert an MQTT wildcard filter into one or two `zromessage` subject patterns.
///
/// Per MQTT 3.1.1 §4.7.1.2, `sensors/#` must match both the parent topic `sensors`
/// AND all descendants `sensors/...`, so it expands to `["sensors", "sensors.>"]`.
pub fn mqtt_filter_to_zro_patterns(filter: &str) -> Option<Vec<String>> {
    if !validate_mqtt_filter(filter) {
        return None;
    }
    if filter == "#" {
        return Some(vec![">".to_owned()]);
    }
    if let Some(prefix) = filter.strip_suffix("/#") {
        let prefix_zro = prefix
            .split('/')
            .map(|seg| match seg {
                "+" => "*".to_owned(),
                other => escape_mqtt_segment(other),
            })
            .collect::<Vec<_>>()
            .join(".");
        let descendants = format!("{prefix_zro}.>");
        return Some(vec![prefix_zro, descendants]);
    }
    let single = filter
        .split('/')
        .map(|seg| match seg {
            "+" => "*".to_owned(),
            other => escape_mqtt_segment(other),
        })
        .collect::<Vec<_>>()
        .join(".");
    Some(vec![single])
}

/// Convert MQTT wildcard filter (`sensors/+/temp`, `sensors/#`) to its primary `zromessage`
/// pattern (`sensors.*.temp`, `sensors.>`). Prefer [`mqtt_filter_to_zro_patterns`] when
/// subscribing so `#` also matches its parent topic.
pub fn mqtt_filter_to_zro(filter: &str) -> String {
    filter
        .split('/')
        .map(|seg| match seg {
            "+" => "*".to_owned(),
            "#" => ">".to_owned(),
            other => escape_mqtt_segment(other),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Losslessly convert a `zromessage` subject back to an MQTT slash topic.
pub fn zro_subject_to_mqtt(subject: &str) -> String {
    subject
        .split('.')
        .map(unescape_zro_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Tuning & security configuration for [`MqttGateway`].
#[derive(Debug, Clone)]
pub struct MqttGatewayConfig {
    /// Optional default bearer token used to authenticate backend `ZroClient` connections
    /// when an MQTT client does not supply password/username credentials in `CONNECT`.
    pub auth_token: Option<String>,
    /// Maximum concurrent client connections (excess connections are dropped immediately).
    pub max_connections: usize,
    /// Maximum allowed MQTT packet Remaining Length in bytes (enforced BEFORE allocation).
    pub max_packet_size: usize,
    /// Write timeout applied to client sockets.
    pub write_timeout: Duration,
}

impl Default for MqttGatewayConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            max_connections: 1024,
            max_packet_size: 65_536,
            write_timeout: Duration::from_secs(5),
        }
    }
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_slot(counter: &AtomicUsize, max_conns: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max_conns {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn reap_finished_handles(handles: &mut Vec<JoinHandle<()>>) {
    let mut i = 0;
    while i < handles.len() {
        if handles[i].is_finished() {
            let h = handles.swap_remove(i);
            let _ = h.join();
        } else {
            i += 1;
        }
    }
}

/// Edge **MQTT 3.1.1** binary protocol gateway (`:1883`) translating MQTT packets to native `ZROv1`.
///
/// Supports `CONNECT`/`CONNACK`, `PINGREQ`/`PINGRESP`, `PUBLISH` (QoS 0 Ephemeral & QoS 1
/// Durable WAL with real `PUBACK` delivery and broker `Ack` forwarding), `SUBSCRIBE`/`SUBACK`,
/// `UNSUBSCRIBE`/`UNSUBACK`, and `DISCONNECT`.
pub struct MqttGateway {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl MqttGateway {
    pub fn start(listen_addr: SocketAddr, backend_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_config(listen_addr, backend_addr, MqttGatewayConfig::default())
    }

    pub fn start_with_config(
        listen_addr: SocketAddr,
        backend_addr: SocketAddr,
        config: MqttGatewayConfig,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shut_cl = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_cl = Arc::clone(&active_conns);
        let subject_names: Arc<RwLock<FxHashMap<u32, String>>> =
            Arc::new(RwLock::new(FxHashMap::default()));

        let handle = thread::Builder::new()
            .name("zro-gw-mqtt".into())
            .spawn(move || {
                let mut conn_handles: Vec<JoinHandle<()>> = Vec::new();
                while !shut_cl.load(Ordering::Relaxed) {
                    reap_finished_handles(&mut conn_handles);

                    match listener.accept() {
                        Ok((stream, _)) => {
                            if try_acquire_conn_slot(&active_cl, config.max_connections) {
                                let _ = stream.set_nodelay(true);
                                let _ = stream.set_nonblocking(false);
                                let shut = Arc::clone(&shut_cl);
                                let names = Arc::clone(&subject_names);
                                let cfg = config.clone();
                                let guard = ActiveConnGuard {
                                    counter: Arc::clone(&active_cl),
                                };
                                match thread::Builder::new()
                                    .name("zro-gw-mqtt-conn".into())
                                    .spawn(move || {
                                        let _guard = guard;
                                        handle_mqtt_conn(stream, backend_addr, names, shut, cfg);
                                    }) {
                                    Ok(h) => conn_handles.push(h),
                                    Err(_) => {
                                        thread::sleep(Duration::from_millis(20));
                                    }
                                }
                            } else {
                                drop(stream);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }

                for h in conn_handles {
                    let _ = h.join();
                }
            })?;

        Ok(Self {
            local_addr,
            shutdown,
            active_conns,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MqttGateway {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn read_remaining_len(stream: &mut TcpStream) -> io::Result<Option<usize>> {
    let mut mult = 1usize;
    let mut val = 0usize;
    let mut b = [0u8; 1];
    for _ in 0..4 {
        match stream.read_exact(&mut b) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        val += ((b[0] & 0x7F) as usize) * mult;
        if (b[0] & 0x80) == 0 {
            return Ok(Some(val));
        }
        mult *= 128;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed MQTT remaining length",
    ))
}

fn encode_mqtt_publish_qos0(topic: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let tb = topic.as_bytes();
    let tlen = u16::try_from(tb.len()).ok()?;
    let rem_len = 2 + tb.len() + payload.len();
    let mut pkt = Vec::with_capacity(5 + rem_len);
    pkt.push(0x30); // PUBLISH QoS 0
    encode_remaining_len(rem_len, &mut pkt);
    pkt.extend_from_slice(&tlen.to_be_bytes());
    pkt.extend_from_slice(tb);
    pkt.extend_from_slice(payload);
    Some(pkt)
}

fn encode_mqtt_publish_qos1(topic: &str, pkt_id: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let tb = topic.as_bytes();
    let tlen = u16::try_from(tb.len()).ok()?;
    let rem_len = 2 + tb.len() + 2 + payload.len();
    let mut pkt = Vec::with_capacity(5 + rem_len);
    pkt.push(0x32); // PUBLISH QoS 1
    encode_remaining_len(rem_len, &mut pkt);
    pkt.extend_from_slice(&tlen.to_be_bytes());
    pkt.extend_from_slice(tb);
    pkt.extend_from_slice(&pkt_id.to_be_bytes());
    pkt.extend_from_slice(payload);
    Some(pkt)
}

fn read_mqtt_str<'a>(body: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    if *pos + 2 > body.len() {
        return None;
    }
    let len = u16::from_be_bytes([body[*pos], body[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > body.len() {
        return None;
    }
    let s = std::str::from_utf8(&body[*pos..*pos + len]).ok()?;
    *pos += len;
    Some(s)
}

fn read_mqtt_bytes<'a>(body: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos + 2 > body.len() {
        return None;
    }
    let len = u16::from_be_bytes([body[*pos], body[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > body.len() {
        return None;
    }
    let slice = &body[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

enum ConnectParseResult {
    Ok {
        username: Option<String>,
        password: Option<String>,
    },
    UnacceptableProtocolVersion,
    Malformed,
}

fn parse_mqtt_connect(body: &[u8]) -> ConnectParseResult {
    let mut pos = 0usize;
    let Some(proto_name) = read_mqtt_str(body, &mut pos) else {
        return ConnectParseResult::Malformed;
    };
    if proto_name != "MQTT" {
        return ConnectParseResult::Malformed;
    }
    if pos + 4 > body.len() {
        return ConnectParseResult::Malformed;
    }
    let proto_level = body[pos];
    let connect_flags = body[pos + 1];
    let _keep_alive = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
    pos += 4;

    if proto_level != 4 {
        return ConnectParseResult::UnacceptableProtocolVersion;
    }
    // MQTT 3.1.1 §3.1.2.3: Reserved bit 0 MUST be 0.
    if (connect_flags & 0x01) != 0 {
        return ConnectParseResult::Malformed;
    }

    let will_flag = (connect_flags & 0x04) != 0;
    let will_qos = (connect_flags >> 3) & 0x03;
    let will_retain = (connect_flags & 0x20) != 0;
    let password_flag = (connect_flags & 0x40) != 0;
    let username_flag = (connect_flags & 0x80) != 0;

    if !will_flag && (will_qos != 0 || will_retain) {
        return ConnectParseResult::Malformed;
    }
    if will_flag && will_qos == 3 {
        return ConnectParseResult::Malformed;
    }
    if password_flag && !username_flag {
        return ConnectParseResult::Malformed;
    }

    // ClientId (must be valid UTF-8)
    if read_mqtt_str(body, &mut pos).is_none() {
        return ConnectParseResult::Malformed;
    }

    if will_flag {
        if read_mqtt_str(body, &mut pos).is_none() {
            return ConnectParseResult::Malformed;
        }
        if read_mqtt_bytes(body, &mut pos).is_none() {
            return ConnectParseResult::Malformed;
        }
    }

    let username = if username_flag {
        let Some(u) = read_mqtt_str(body, &mut pos) else {
            return ConnectParseResult::Malformed;
        };
        Some(u.to_owned())
    } else {
        None
    };

    let password = if password_flag {
        let Some(p_bytes) = read_mqtt_bytes(body, &mut pos) else {
            return ConnectParseResult::Malformed;
        };
        let Ok(p_str) = std::str::from_utf8(p_bytes) else {
            return ConnectParseResult::Malformed;
        };
        Some(p_str.to_owned())
    } else {
        None
    };

    if pos != body.len() {
        return ConnectParseResult::Malformed;
    }

    ConnectParseResult::Ok { username, password }
}

struct MqttSubMeta {
    zro_pattern: String,
    granted_qos: u8,
}

enum MqttSubCmd {
    Authenticate {
        token: String,
        ack_tx: mpsc::Sender<Result<(), ClientError>>,
    },
    Subscribe {
        zro_pattern: String,
        granted_qos: u8,
        ack_tx: mpsc::Sender<Result<u32, ClientError>>,
    },
    Unsubscribe {
        zro_sub_id: u32,
    },
    PubAck {
        packet_id: u16,
    },
}

fn send_frame(tx: &SyncSender<Vec<u8>>, bytes: Vec<u8>) -> bool {
    match tx.try_send(bytes) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
    }
}

fn next_available_pkt_id(
    next_id: &mut u16,
    in_flight: &FxHashMap<u16, DeliveredMessage>,
) -> Option<u16> {
    for _ in 0..65_535 {
        let id = *next_id;
        *next_id = if *next_id == u16::MAX {
            1
        } else {
            *next_id + 1
        };
        if id != 0 && !in_flight.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

fn handle_mqtt_conn(
    mut stream: TcpStream,
    backend_addr: SocketAddr,
    subject_names: Arc<RwLock<FxHashMap<u32, String>>>,
    shutdown: Arc<AtomicBool>,
    cfg: MqttGatewayConfig,
) {
    let Ok(mut writer_sock) = stream.try_clone() else {
        return;
    };
    let _ = writer_sock.set_write_timeout(Some(cfg.write_timeout));
    let shutdown_sock = stream.try_clone().ok();

    let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(512);
    let conn_closed = Arc::new(AtomicBool::new(false));

    // Dedicated writer thread: no Mutex<TcpStream> held across blocking writes.
    let writer_handle = {
        let closed_c = Arc::clone(&conn_closed);
        thread::spawn(move || {
            while let Ok(buf) = write_rx.recv() {
                if writer_sock.write_all(&buf).is_err() {
                    closed_c.store(true, Ordering::SeqCst);
                    let _ = writer_sock.shutdown(Shutdown::Both);
                    break;
                }
            }
        })
    };

    let Ok(mut pub_cli) = ZroClient::connect(backend_addr) else {
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    };
    let Ok(mut sub_cli) = ZroClient::connect(backend_addr) else {
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    };

    let (cmd_tx, cmd_rx) = mpsc::channel::<MqttSubCmd>();
    let mut filter_to_subs: FxHashMap<String, Vec<u32>> = FxHashMap::default();

    let fwd_handle = {
        let write_tx_c = write_tx.clone();
        let names_c = Arc::clone(&subject_names);
        let closed_c = Arc::clone(&conn_closed);
        let shut_c = Arc::clone(&shutdown);
        thread::spawn(move || {
            let mut sub_meta: FxHashMap<u32, MqttSubMeta> = FxHashMap::default();
            let mut in_flight: FxHashMap<u16, DeliveredMessage> = FxHashMap::default();
            let mut next_pkt_id: u16 = 1;

            while !closed_c.load(Ordering::Relaxed) && !shut_c.load(Ordering::Relaxed) {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        MqttSubCmd::Authenticate { token, ack_tx } => {
                            let res = sub_cli.authenticate(&token).map(|_| ());
                            let _ = ack_tx.send(res);
                        }
                        MqttSubCmd::Subscribe {
                            zro_pattern,
                            granted_qos,
                            ack_tx,
                        } => match sub_cli.subscribe(&zro_pattern, 4096) {
                            Ok(zro_id) => {
                                sub_meta.insert(
                                    zro_id,
                                    MqttSubMeta {
                                        zro_pattern,
                                        granted_qos,
                                    },
                                );
                                let _ = ack_tx.send(Ok(zro_id));
                            }
                            Err(e) => {
                                let _ = ack_tx.send(Err(e));
                            }
                        },
                        MqttSubCmd::Unsubscribe { zro_sub_id } => {
                            sub_meta.remove(&zro_sub_id);
                            let _ = sub_cli.unsubscribe(zro_sub_id);
                        }
                        MqttSubCmd::PubAck { packet_id } => {
                            if let Some(msg) = in_flight.remove(&packet_id) {
                                let _ = sub_cli.ack(&msg);
                            }
                        }
                    }
                }

                match sub_cli.next_message(Some(Duration::from_millis(5))) {
                    Ok(Some(msg)) => {
                        let Some(meta) = sub_meta.get(&msg.sub_id) else {
                            continue;
                        };
                        let zro_subj = names_c
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&msg.subject_id)
                            .cloned()
                            .unwrap_or_else(|| meta.zro_pattern.clone());
                        let mqtt_topic = zro_subject_to_mqtt(&zro_subj);

                        if meta.granted_qos >= 1 {
                            if in_flight.len() >= 4096 {
                                closed_c.store(true, Ordering::SeqCst);
                                break;
                            }
                            let Some(pkt_id) = next_available_pkt_id(&mut next_pkt_id, &in_flight)
                            else {
                                closed_c.store(true, Ordering::SeqCst);
                                break;
                            };
                            let Some(pkt) =
                                encode_mqtt_publish_qos1(&mqtt_topic, pkt_id, &msg.payload)
                            else {
                                continue;
                            };
                            in_flight.insert(pkt_id, msg);
                            if !send_frame(&write_tx_c, pkt) {
                                closed_c.store(true, Ordering::SeqCst);
                                break;
                            }
                        } else {
                            let Some(pkt) = encode_mqtt_publish_qos0(&mqtt_topic, &msg.payload)
                            else {
                                continue;
                            };
                            if !send_frame(&write_tx_c, pkt) {
                                closed_c.store(true, Ordering::SeqCst);
                                break;
                            }
                            // Immediately ack durable messages delivered to QoS 0 subscribers
                            // so broker `in_flight` RAM never leaks.
                            let _ = sub_cli.ack(&msg);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        })
    };

    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut hdr_byte = [0u8; 1];
    let mut connected = false;

    while !shutdown.load(Ordering::Relaxed) && !conn_closed.load(Ordering::Relaxed) {
        match stream.read_exact(&mut hdr_byte) {
            Ok(()) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => break,
        }

        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let Ok(Some(rem_len)) = read_remaining_len(&mut stream) else {
            break;
        };
        // sec#3: Enforce strict packet size cap BEFORE allocating buffer!
        if rem_len > cfg.max_packet_size {
            break;
        }
        let mut body = vec![0u8; rem_len];
        if rem_len > 0 && stream.read_exact(&mut body).is_err() {
            break;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));

        let pkt_type = hdr_byte[0] >> 4;
        let flags = hdr_byte[0] & 0x0F;

        // MQTT 3.1.1 §3.1.0-1 & §3.1.0-2: First packet MUST be CONNECT, and only once.
        if !connected {
            if pkt_type != 1 || flags != 0x00 {
                break;
            }
            match parse_mqtt_connect(&body) {
                ConnectParseResult::Ok { username, password } => {
                    let effective_token = password
                        .filter(|s| !s.is_empty())
                        .or_else(|| username.filter(|s| !s.is_empty()))
                        .or_else(|| cfg.auth_token.clone());

                    if let Some(tok) = effective_token {
                        let pub_ok = pub_cli.authenticate(&tok).is_ok();
                        let (ack_tx, ack_rx) = mpsc::channel();
                        let sub_ok = cmd_tx
                            .send(MqttSubCmd::Authenticate { token: tok, ack_tx })
                            .is_ok()
                            && matches!(ack_rx.recv_timeout(Duration::from_secs(2)), Ok(Ok(())));
                        if !pub_ok || !sub_ok {
                            // CONNACK 0x05 = Not Authorized
                            let _ = send_frame(&write_tx, vec![0x20, 0x02, 0x00, 0x05]);
                            break;
                        }
                    }

                    connected = true;
                    if !send_frame(&write_tx, vec![0x20, 0x02, 0x00, 0x00]) {
                        break;
                    }
                }
                ConnectParseResult::UnacceptableProtocolVersion => {
                    let _ = send_frame(&write_tx, vec![0x20, 0x02, 0x00, 0x01]);
                    break;
                }
                ConnectParseResult::Malformed => {
                    break;
                }
            }
            continue;
        }

        match pkt_type {
            1 => {
                // Duplicate CONNECT -> protocol violation, disconnect immediately.
                break;
            }
            3 => {
                // PUBLISH (QoS 0 or QoS 1; reject QoS 2 and QoS 3 cleanly)
                let qos = (flags >> 1) & 0x03;
                if qos >= 2 {
                    // QoS 3 is a protocol violation; QoS 2 is unsupported (do NOT send PUBACK).
                    break;
                }
                if body.len() < 2 {
                    break;
                }
                let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
                if body.len() < 2 + tlen {
                    break;
                }
                let Ok(topic) = std::str::from_utf8(&body[2..2 + tlen]) else {
                    break;
                };
                if topic.is_empty() || topic.contains('+') || topic.contains('#') {
                    break;
                }
                let mut pos = 2 + tlen;
                let pkt_id = if qos == 1 {
                    if body.len() < pos + 2 {
                        break;
                    }
                    let id = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    if id == 0 {
                        break;
                    }
                    pos += 2;
                    Some(id)
                } else {
                    None
                };
                let payload = &body[pos..];
                let zro_subj = mqtt_topic_to_zro(topic);

                let pub_ok = match pub_cli.register_subject(&zro_subj) {
                    Ok(sid) => {
                        subject_names
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(sid, zro_subj);
                        if qos == 1 {
                            pub_cli
                                .publish_durable_by_id(
                                    sid,
                                    payload,
                                    PublishOptions::broadcast().with_crc(true),
                                )
                                .is_ok()
                        } else {
                            pub_cli
                                .publish_by_id(sid, payload, PublishOptions::broadcast())
                                .is_ok()
                        }
                    }
                    Err(_) => false,
                };

                // sec#4: NEVER send PUBACK if backend publish failed!
                if !pub_ok {
                    break;
                }

                if let Some(id) = pkt_id {
                    let id_b = id.to_be_bytes();
                    if !send_frame(&write_tx, vec![0x40, 0x02, id_b[0], id_b[1]]) {
                        break;
                    }
                }
            }
            4 => {
                // PUBACK: forward to subscriber thread so `sub_cli.ack(&msg)` releases broker `in_flight`
                if flags != 0x00 || body.len() != 2 {
                    break;
                }
                let packet_id = u16::from_be_bytes([body[0], body[1]]);
                if packet_id == 0 {
                    break;
                }
                let _ = cmd_tx.send(MqttSubCmd::PubAck { packet_id });
            }
            8 => {
                // SUBSCRIBE: MQTT 3.1.1 §3.8.1 requires flags == 0x02
                if flags != 0x02 || body.len() < 2 {
                    break;
                }
                let pkt_id_u16 = u16::from_be_bytes([body[0], body[1]]);
                if pkt_id_u16 == 0 {
                    break;
                }
                let pkt_id = [body[0], body[1]];
                let mut pos = 2usize;
                let mut granted = Vec::new();
                let mut malformed = false;

                while pos < body.len() {
                    if pos + 2 > body.len() {
                        malformed = true;
                        break;
                    }
                    let flen = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    if pos + flen + 1 > body.len() {
                        malformed = true;
                        break;
                    }
                    let Ok(filter) = std::str::from_utf8(&body[pos..pos + flen]) else {
                        malformed = true;
                        break;
                    };
                    let raw_qos = body[pos + flen];
                    pos += flen + 1;
                    // MQTT 3.1.1 §3.8.3: reserved upper 6 bits must be 0 and QoS <= 2.
                    if raw_qos > 2 {
                        malformed = true;
                        break;
                    }
                    let granted_qos = raw_qos.min(1);

                    let Some(zro_patterns) = mqtt_filter_to_zro_patterns(filter) else {
                        granted.push(0x80);
                        continue;
                    };

                    // Prevent duplicate subscription leak on re-subscribe of same filter.
                    if let Some(old_ids) = filter_to_subs.remove(filter) {
                        for old_id in old_ids {
                            let _ = cmd_tx.send(MqttSubCmd::Unsubscribe { zro_sub_id: old_id });
                        }
                    }

                    let mut new_ids = Vec::with_capacity(zro_patterns.len());
                    let mut all_ok = true;
                    for zro_pat in zro_patterns {
                        let (ack_tx, ack_rx) = mpsc::channel();
                        if cmd_tx
                            .send(MqttSubCmd::Subscribe {
                                zro_pattern: zro_pat,
                                granted_qos,
                                ack_tx,
                            })
                            .is_ok()
                            && let Ok(Ok(zro_sub_id)) = ack_rx.recv_timeout(Duration::from_secs(2))
                        {
                            new_ids.push(zro_sub_id);
                        } else {
                            all_ok = false;
                            break;
                        }
                    }

                    if all_ok {
                        filter_to_subs.insert(filter.to_owned(), new_ids);
                        granted.push(granted_qos);
                    } else {
                        for partial_id in new_ids {
                            let _ = cmd_tx.send(MqttSubCmd::Unsubscribe {
                                zro_sub_id: partial_id,
                            });
                        }
                        granted.push(0x80);
                    }
                }

                if malformed || granted.is_empty() {
                    break;
                }

                let mut ack = Vec::with_capacity(4 + granted.len());
                ack.push(0x90); // SUBACK
                encode_remaining_len(2 + granted.len(), &mut ack);
                ack.extend_from_slice(&pkt_id);
                ack.extend_from_slice(&granted);
                if !send_frame(&write_tx, ack) {
                    break;
                }
            }
            10 => {
                // UNSUBSCRIBE: MQTT 3.1.1 §3.10.1 requires flags == 0x02
                if flags != 0x02 || body.len() < 2 {
                    break;
                }
                let pkt_id_u16 = u16::from_be_bytes([body[0], body[1]]);
                if pkt_id_u16 == 0 {
                    break;
                }
                let pkt_id = [body[0], body[1]];
                let mut pos = 2usize;
                let mut malformed = false;
                while pos < body.len() {
                    if pos + 2 > body.len() {
                        malformed = true;
                        break;
                    }
                    let flen = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2;
                    if pos + flen > body.len() {
                        malformed = true;
                        break;
                    }
                    let Ok(filter) = std::str::from_utf8(&body[pos..pos + flen]) else {
                        malformed = true;
                        break;
                    };
                    pos += flen;
                    if let Some(sub_ids) = filter_to_subs.remove(filter) {
                        for sub_id in sub_ids {
                            let _ = cmd_tx.send(MqttSubCmd::Unsubscribe { zro_sub_id: sub_id });
                        }
                    }
                }
                if malformed {
                    break;
                }
                if !send_frame(&write_tx, vec![0xB0, 0x02, pkt_id[0], pkt_id[1]]) {
                    break;
                }
            }
            12 => {
                // PINGREQ -> PINGRESP
                if flags != 0x00 || !body.is_empty() {
                    break;
                }
                if !send_frame(&write_tx, vec![0xD0, 0x00]) {
                    break;
                }
            }
            14 => {
                // DISCONNECT
                break;
            }
            _ => {
                // Unknown or unsupported packet type -> disconnect cleanly.
                break;
            }
        }
    }

    conn_closed.store(true, Ordering::SeqCst);
    drop(write_tx);
    let _ = fwd_handle.join();
    if shutdown.load(Ordering::Relaxed)
        && let Some(ref sock) = shutdown_sock
    {
        let _ = sock.shutdown(Shutdown::Both);
    }
    let _ = writer_handle.join();
    if let Some(sock) = shutdown_sock {
        let _ = sock.shutdown(Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossless_mqtt_topic_escaping_and_hash_parent_matching() {
        // Standard topics remain native-interop clean
        assert_eq!(mqtt_topic_to_zro("sensors/lab1/temp"), "sensors.lab1.temp");
        assert_eq!(
            zro_subject_to_mqtt("sensors.lab1.temp"),
            "sensors/lab1/temp"
        );

        // Dots and percents inside MQTT segments roundtrip losslessly
        let zro = mqtt_topic_to_zro("devices/v1.2/temp%c");
        assert_eq!(zro, "devices.v1%2E2.temp%25c");
        assert_eq!(zro_subject_to_mqtt(&zro), "devices/v1.2/temp%c");

        // Wildcard `#` expands to both parent and descendants per MQTT 3.1.1 §4.7.1.2
        assert_eq!(
            mqtt_filter_to_zro_patterns("sensors/#").unwrap(),
            vec!["sensors".to_owned(), "sensors.>".to_owned()]
        );
        assert_eq!(
            mqtt_filter_to_zro_patterns("#").unwrap(),
            vec![">".to_owned()]
        );
        assert_eq!(
            mqtt_filter_to_zro_patterns("devices/+/temp").unwrap(),
            vec!["devices.*.temp".to_owned()]
        );

        // Invalid MQTT filters rejected
        assert!(mqtt_filter_to_zro_patterns("").is_none());
        assert!(mqtt_filter_to_zro_patterns("a/#/b").is_none());
        assert!(mqtt_filter_to_zro_patterns("a/b#").is_none());
        assert!(mqtt_filter_to_zro_patterns("a/+b/c").is_none());
    }
}
