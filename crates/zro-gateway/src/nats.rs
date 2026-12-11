use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustc_hash::FxHashMap;
use zro_client::{ClientError, PublishOptions, ZroClient};

/// Tuning & security configuration for [`NatsGateway`].
#[derive(Debug, Clone)]
pub struct NatsGatewayConfig {
    /// Optional default bearer token used to authenticate backend `ZroClient` connections
    /// when a NATS client does not supply credentials in `CONNECT`.
    pub auth_token: Option<String>,
    /// Maximum concurrent client connections (excess connections are dropped immediately).
    pub max_connections: usize,
    /// Maximum allowed NATS `PUB` payload size in bytes (advertised in `INFO` and enforced strictly).
    pub max_payload: usize,
    /// Maximum allowed NATS control line length in bytes (prevents unbounded `read_line` OOM).
    pub max_line_len: usize,
    /// Write timeout applied to client sockets (prevents slow consumers from stalling threads).
    pub write_timeout: Duration,
}

impl Default for NatsGatewayConfig {
    fn default() -> Self {
        Self {
            auth_token: None,
            max_connections: 1024,
            max_payload: 65_536,
            max_line_len: 8_192,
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

/// Edge **NATS Text Protocol** gateway (`:4222`) translating NATS wire commands to native `ZROv1`.
pub struct NatsGateway {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl NatsGateway {
    pub fn start(listen_addr: SocketAddr, backend_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_config(listen_addr, backend_addr, NatsGatewayConfig::default())
    }

    pub fn start_with_config(
        listen_addr: SocketAddr,
        backend_addr: SocketAddr,
        config: NatsGatewayConfig,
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
            .name("zro-gw-nats".into())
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
                                    .name("zro-gw-nats-conn".into())
                                    .spawn(move || {
                                        let _guard = guard;
                                        handle_nats_conn(stream, backend_addr, names, shut, cfg);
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
                            // Resilient accept loop: back off on transient errors (e.g. EMFILE).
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

impl Drop for NatsGateway {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

struct SubMeta {
    nats_sid: String,
    pattern: String,
    delivered: u64,
    max_msgs: Option<u64>,
}

enum NatsSubCmd {
    Authenticate {
        token: String,
        ack_tx: mpsc::Sender<Result<(), ClientError>>,
    },
    Subscribe {
        pattern: String,
        nats_sid: String,
        ack_tx: mpsc::Sender<Result<u32, ClientError>>,
    },
    Unsubscribe {
        zro_sub_id: u32,
        max_msgs: Option<u64>,
    },
}

/// Read a single `\n`-terminated line without allowing unbounded allocation.
/// Returns `Ok(None)` on clean EOF, `Err(InvalidData)` if line exceeds `max_len`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_len: usize,
    out: &mut Vec<u8>,
) -> io::Result<Option<()>> {
    out.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(()));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if out.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NATS control line exceeds max_line_len",
                ));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(()));
        }
        let len = available.len();
        if out.len() + len > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NATS control line exceeds max_line_len",
            ));
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

/// Parsed subset of NATS `CONNECT {...}` JSON payload.
#[derive(Debug, Default, PartialEq, Eq)]
struct ConnectOpts {
    verbose: Option<bool>,
    auth_token: Option<String>,
    pass: Option<String>,
}

/// Minimal zero-dependency parser for flat NATS `CONNECT {...}` JSON objects.
fn parse_connect_json(json: &str) -> Option<ConnectOpts> {
    let s = json.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    let mut opts = ConnectOpts::default();

    while i < end {
        while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= end {
            break;
        }
        let (key, next_i) = parse_json_string(s, i)?;
        i = next_i;
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end || bytes[i] != b':' {
            return None;
        }
        i += 1;
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            return None;
        }
        match bytes[i] {
            b'"' => {
                let (val, next_i) = parse_json_string(s, i)?;
                i = next_i;
                match key.as_str() {
                    "auth_token" => opts.auth_token = Some(val),
                    "pass" => opts.pass = Some(val),
                    _ => {}
                }
            }
            b't' if s[i..end].starts_with("true") => {
                i += 4;
                if key == "verbose" {
                    opts.verbose = Some(true);
                }
            }
            b'f' if s[i..end].starts_with("false") => {
                i += 5;
                if key == "verbose" {
                    opts.verbose = Some(false);
                }
            }
            b'n' if s[i..end].starts_with("null") => {
                i += 4;
            }
            _ => {
                // Skip number or nested value until comma or closing brace.
                let mut depth = 0i32;
                while i < end {
                    match bytes[i] {
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        b',' if depth == 0 => break,
                        _ => {}
                    }
                    i += 1;
                }
            }
        }
    }

    Some(opts)
}

fn parse_json_string(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    let rest = &s[i..];
    let mut chars = rest.char_indices();
    while let Some((off, ch)) = chars.next() {
        if ch == '\\' {
            let (_, esc) = chars.next()?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else if ch == '"' {
            i += off + 1;
            return Some((out, i));
        } else {
            out.push(ch);
        }
    }
    None
}

fn send_frame(tx: &SyncSender<Vec<u8>>, bytes: Vec<u8>) -> bool {
    match tx.try_send(bytes) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => false,
    }
}

fn handle_nats_conn(
    stream: TcpStream,
    backend_addr: SocketAddr,
    subject_names: Arc<RwLock<FxHashMap<u32, String>>>,
    shutdown: Arc<AtomicBool>,
    cfg: NatsGatewayConfig,
) {
    let Ok(mut writer_sock) = stream.try_clone() else {
        return;
    };
    let _ = writer_sock.set_write_timeout(Some(cfg.write_timeout));
    let shutdown_sock = stream.try_clone().ok();

    let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(512);
    let conn_closed = Arc::new(AtomicBool::new(false));

    // Dedicated writer thread: no Mutex<TcpStream> is ever held across blocking writes.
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

    let mut reader = BufReader::new(stream);

    // Send standard NATS INFO greeting immediately upon TCP connect.
    // Explicitly advertise `"headers":false` since HPUB is not supported.
    let info = format!(
        "INFO {{\"server_id\":\"zromessage\",\"version\":\"0.1.0\",\"proto\":1,\"max_payload\":{},\"headers\":false}}\r\n",
        cfg.max_payload
    );
    if !send_frame(&write_tx, info.into_bytes()) {
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    }

    let Ok(mut pub_cli) = ZroClient::connect(backend_addr) else {
        let _ = send_frame(&write_tx, b"-ERR 'Backend Unavailable'\r\n".to_vec());
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    };
    let Ok(mut sub_cli) = ZroClient::connect(backend_addr) else {
        let _ = send_frame(&write_tx, b"-ERR 'Backend Unavailable'\r\n".to_vec());
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    };

    // Pre-authenticate backend clients if gateway has a configured auth_token.
    if let Some(ref tok) = cfg.auth_token
        && (pub_cli.authenticate(tok).is_err() || sub_cli.authenticate(tok).is_err())
    {
        let _ = send_frame(&write_tx, b"-ERR 'Authorization Violation'\r\n".to_vec());
        drop(write_tx);
        let _ = writer_handle.join();
        return;
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<NatsSubCmd>();
    let mut nats_to_zro_sub: FxHashMap<String, u32> = FxHashMap::default();

    // Dedicated single-owner subscriber thread
    let fwd_handle = {
        let write_tx_c = write_tx.clone();
        let names_c = Arc::clone(&subject_names);
        let closed_c = Arc::clone(&conn_closed);
        let shut_c = Arc::clone(&shutdown);
        thread::spawn(move || {
            let mut sub_map: FxHashMap<u32, SubMeta> = FxHashMap::default();
            while !closed_c.load(Ordering::Relaxed) && !shut_c.load(Ordering::Relaxed) {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        NatsSubCmd::Authenticate { token, ack_tx } => {
                            let res = sub_cli.authenticate(&token).map(|_| ());
                            let _ = ack_tx.send(res);
                        }
                        NatsSubCmd::Subscribe {
                            pattern,
                            nats_sid,
                            ack_tx,
                        } => match sub_cli.subscribe(&pattern, 4096) {
                            Ok(zro_id) => {
                                sub_map.insert(
                                    zro_id,
                                    SubMeta {
                                        nats_sid,
                                        pattern,
                                        delivered: 0,
                                        max_msgs: None,
                                    },
                                );
                                let _ = ack_tx.send(Ok(zro_id));
                            }
                            Err(e) => {
                                let _ = ack_tx.send(Err(e));
                            }
                        },
                        NatsSubCmd::Unsubscribe {
                            zro_sub_id,
                            max_msgs,
                        } => {
                            let should_unsub_now = match (sub_map.get_mut(&zro_sub_id), max_msgs) {
                                (Some(meta), Some(limit))
                                    if limit > 0 && meta.delivered < limit =>
                                {
                                    meta.max_msgs = Some(limit);
                                    false
                                }
                                _ => true,
                            };
                            if should_unsub_now {
                                sub_map.remove(&zro_sub_id);
                                let _ = sub_cli.unsubscribe(zro_sub_id);
                            }
                        }
                    }
                }

                match sub_cli.next_message(Some(Duration::from_millis(5))) {
                    Ok(Some(msg)) => {
                        let Some(meta) = sub_map.get_mut(&msg.sub_id) else {
                            continue;
                        };
                        let subj = names_c
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&msg.subject_id)
                            .cloned()
                            .unwrap_or_else(|| meta.pattern.clone());
                        let header =
                            format!("MSG {subj} {} {}\r\n", meta.nats_sid, msg.payload.len());
                        let mut frame = Vec::with_capacity(header.len() + msg.payload.len() + 2);
                        frame.extend_from_slice(header.as_bytes());
                        frame.extend_from_slice(&msg.payload);
                        frame.extend_from_slice(b"\r\n");

                        if !send_frame(&write_tx_c, frame) {
                            closed_c.store(true, Ordering::SeqCst);
                            break;
                        }

                        meta.delivered = meta.delivered.saturating_add(1);
                        if let Some(limit) = meta.max_msgs
                            && meta.delivered >= limit
                        {
                            let zro_id = msg.sub_id;
                            sub_map.remove(&zro_id);
                            let _ = sub_cli.unsubscribe(zro_id);
                        }
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        })
    };

    // NATS spec: verbose defaults to `true` until CONNECT sets `"verbose": false`.
    let mut verbose = true;
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(50)));

    while !shutdown.load(Ordering::Relaxed) && !conn_closed.load(Ordering::Relaxed) {
        match read_line_bounded(&mut reader, cfg.max_line_len, &mut line_buf) {
            Ok(None) => break,
            Ok(Some(())) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let _ = send_frame(
                    &write_tx,
                    b"-ERR 'Maximum Control Line Exceeded'\r\n".to_vec(),
                );
                break;
            }
            Err(_) => break,
        }

        let Ok(line_str) = std::str::from_utf8(&line_buf) else {
            let _ = send_frame(&write_tx, b"-ERR 'Invalid UTF-8'\r\n".to_vec());
            break;
        };
        let trimmed = line_str.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else { continue };

        match cmd.to_ascii_uppercase().as_str() {
            "PING" => {
                if !send_frame(&write_tx, b"PONG\r\n".to_vec()) {
                    break;
                }
            }
            "PONG" => {}
            "CONNECT" => {
                let json_part = trimmed[cmd.len()..].trim();
                let Some(opts) = parse_connect_json(json_part) else {
                    let _ = send_frame(&write_tx, b"-ERR 'Invalid CONNECT JSON'\r\n".to_vec());
                    break;
                };
                if let Some(v) = opts.verbose {
                    verbose = v;
                }
                if let Some(tok) = opts.auth_token.or(opts.pass) {
                    let pub_ok = pub_cli.authenticate(&tok).is_ok();
                    let (ack_tx, ack_rx) = mpsc::channel();
                    let sub_ok = cmd_tx
                        .send(NatsSubCmd::Authenticate { token: tok, ack_tx })
                        .is_ok()
                        && matches!(ack_rx.recv_timeout(Duration::from_secs(2)), Ok(Ok(())));
                    if !pub_ok || !sub_ok {
                        let _ =
                            send_frame(&write_tx, b"-ERR 'Authorization Violation'\r\n".to_vec());
                        break;
                    }
                }
                if verbose && !send_frame(&write_tx, b"+OK\r\n".to_vec()) {
                    break;
                }
            }
            "HPUB" => {
                let _ = send_frame(&write_tx, b"-ERR 'Headers Not Supported'\r\n".to_vec());
                break;
            }
            "PUB" => {
                let args: Vec<&str> = parts.collect();
                let (subject, reply_to, len_s) = match args.as_slice() {
                    [subj, len_s] => (*subj, None, *len_s),
                    [subj, reply, len_s] => (*subj, Some(*reply), *len_s),
                    _ => {
                        let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                        break;
                    }
                };
                let Ok(byte_len) = len_s.parse::<usize>() else {
                    let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                    break;
                };
                if byte_len > cfg.max_payload {
                    let _ = send_frame(&write_tx, b"-ERR 'Maximum Payload Violation'\r\n".to_vec());
                    break;
                }

                let mut payload = vec![0u8; byte_len];
                let mut crlf = [0u8; 2];
                let _ = reader
                    .get_ref()
                    .set_read_timeout(Some(Duration::from_secs(2)));
                if reader.read_exact(&mut payload).is_err() || reader.read_exact(&mut crlf).is_err()
                {
                    break;
                }
                let _ = reader
                    .get_ref()
                    .set_read_timeout(Some(Duration::from_millis(50)));

                if &crlf != b"\r\n" {
                    let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                    break;
                }

                if reply_to.is_some() {
                    if !send_frame(&write_tx, b"-ERR 'Reply-To Not Supported'\r\n".to_vec()) {
                        break;
                    }
                    continue;
                }

                match pub_cli.register_subject(subject) {
                    Ok(sid) => {
                        subject_names
                            .write()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(sid, subject.to_owned());
                        match pub_cli.publish_by_id(sid, &payload, PublishOptions::broadcast()) {
                            Ok(_) => {
                                if verbose && !send_frame(&write_tx, b"+OK\r\n".to_vec()) {
                                    break;
                                }
                            }
                            Err(ClientError::BrokerError(401 | 403)) => {
                                if !send_frame(
                                    &write_tx,
                                    b"-ERR 'Authorization Violation'\r\n".to_vec(),
                                ) {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ =
                                    send_frame(&write_tx, b"-ERR 'Publish Failed'\r\n".to_vec());
                                break;
                            }
                        }
                    }
                    Err(ClientError::BrokerError(401 | 403)) => {
                        if !send_frame(&write_tx, b"-ERR 'Authorization Violation'\r\n".to_vec()) {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = send_frame(&write_tx, b"-ERR 'Publish Failed'\r\n".to_vec());
                        break;
                    }
                }
            }
            "SUB" => {
                let args: Vec<&str> = parts.collect();
                let (pattern, nats_sid) = match args.as_slice() {
                    [pat, sid] => (*pat, *sid),
                    [_pat, _queue_group, _sid] => {
                        if !send_frame(&write_tx, b"-ERR 'Queue Groups Not Supported'\r\n".to_vec())
                        {
                            break;
                        }
                        continue;
                    }
                    _ => {
                        let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                        break;
                    }
                };

                // Prevent duplicate subscription leak if client reuses the same nats_sid.
                if let Some(old_zro_id) = nats_to_zro_sub.remove(nats_sid) {
                    let _ = cmd_tx.send(NatsSubCmd::Unsubscribe {
                        zro_sub_id: old_zro_id,
                        max_msgs: None,
                    });
                }

                let (ack_tx, ack_rx) = mpsc::channel();
                let sub_res = if cmd_tx
                    .send(NatsSubCmd::Subscribe {
                        pattern: pattern.to_owned(),
                        nats_sid: nats_sid.to_owned(),
                        ack_tx,
                    })
                    .is_ok()
                {
                    ack_rx.recv_timeout(Duration::from_secs(2)).ok()
                } else {
                    None
                };

                match sub_res {
                    Some(Ok(zro_sub_id)) => {
                        nats_to_zro_sub.insert(nats_sid.to_owned(), zro_sub_id);
                        if verbose && !send_frame(&write_tx, b"+OK\r\n".to_vec()) {
                            break;
                        }
                    }
                    Some(Err(ClientError::BrokerError(401))) => {
                        if !send_frame(&write_tx, b"-ERR 'Authorization Violation'\r\n".to_vec()) {
                            break;
                        }
                    }
                    Some(Err(ClientError::BrokerError(403))) => {
                        if !send_frame(&write_tx, b"-ERR 'Permissions Violation'\r\n".to_vec()) {
                            break;
                        }
                    }
                    _ => {
                        let _ = send_frame(&write_tx, b"-ERR 'Subscribe Failed'\r\n".to_vec());
                        break;
                    }
                }
            }
            "UNSUB" => {
                let args: Vec<&str> = parts.collect();
                let (nats_sid, max_msgs) = match args.as_slice() {
                    [sid] => (*sid, None),
                    [sid, max_s] => match max_s.parse::<u64>() {
                        Ok(n) => (*sid, Some(n)),
                        Err(_) => {
                            let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                            break;
                        }
                    },
                    _ => {
                        let _ = send_frame(&write_tx, b"-ERR 'Invalid Protocol'\r\n".to_vec());
                        break;
                    }
                };

                if let Some(&zro_sub_id) = nats_to_zro_sub.get(nats_sid) {
                    if max_msgs.is_none() || max_msgs == Some(0) {
                        nats_to_zro_sub.remove(nats_sid);
                    }
                    let _ = cmd_tx.send(NatsSubCmd::Unsubscribe {
                        zro_sub_id,
                        max_msgs,
                    });
                }
                if verbose && !send_frame(&write_tx, b"+OK\r\n".to_vec()) {
                    break;
                }
            }
            _ => {
                let _ = send_frame(&write_tx, b"-ERR 'Unknown Protocol Operation'\r\n".to_vec());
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
    fn parse_connect_handles_whitespace_and_tokens() {
        let opts = parse_connect_json(
            r#" { "verbose" : false , "auth_token" : "tok-123" , "pedantic": true } "#,
        )
        .unwrap();
        assert_eq!(opts.verbose, Some(false));
        assert_eq!(opts.auth_token.as_deref(), Some("tok-123"));
        assert_eq!(opts.pass, None);

        let opts2 = parse_connect_json(r#"{"verbose": true, "pass": "p\"w"}"#).unwrap();
        assert_eq!(opts2.verbose, Some(true));
        assert_eq!(opts2.pass.as_deref(), Some("p\"w"));

        assert!(parse_connect_json("not-json").is_none());
    }

    #[test]
    fn bounded_line_reader_rejects_oversized_lines() {
        let data = vec![b'A'; 200];
        let mut reader = BufReader::new(data.as_slice());
        let mut out = Vec::new();
        let err = read_line_bounded(&mut reader, 64, &mut out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let ok_data = b"PING\r\nPONG\r\n";
        let mut reader2 = BufReader::new(&ok_data[..]);
        assert!(
            read_line_bounded(&mut reader2, 64, &mut out)
                .unwrap()
                .is_some()
        );
        assert_eq!(&out, b"PING\r\n");
        assert!(
            read_line_bounded(&mut reader2, 64, &mut out)
                .unwrap()
                .is_some()
        );
        assert_eq!(&out, b"PONG\r\n");
        assert!(
            read_line_bounded(&mut reader2, 64, &mut out)
                .unwrap()
                .is_none()
        );
    }
}
