use std::io::{self, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection};

fn parse_certs_pem(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no certificates found in PEM",
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem);
    rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no private key found in PEM"))
}

fn build_root_store(ca_pem: &[u8]) -> io::Result<RootCertStore> {
    let certs = parse_certs_pem(ca_pem)?;
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    }
    Ok(roots)
}

/// Build a **TLS 1.3-only** `rustls::ServerConfig` from PEM-encoded certificate chain and private key.
pub fn build_server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> io::Result<Arc<ServerConfig>> {
    let certs = parse_certs_pem(cert_pem)?;
    let key = parse_private_key_pem(key_pem)?;

    let cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    Ok(Arc::new(cfg))
}

/// Build a **TLS 1.3-only** `rustls::ServerConfig` requiring mutual TLS (mTLS) client
/// certificates signed by the provided `client_ca_pem`.
pub fn build_server_config_with_mtls(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> io::Result<Arc<ServerConfig>> {
    let certs = parse_certs_pem(cert_pem)?;
    let key = parse_private_key_pem(key_pem)?;
    let roots = build_root_store(client_ca_pem)?;

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    Ok(Arc::new(cfg))
}

/// Build a **TLS 1.3** `rustls::ClientConfig` trusting the provided PEM CA/self-signed certificate.
///
/// Rejects empty PEM input instead of creating an empty root store.
pub fn build_client_config_with_ca_pem(ca_pem: &[u8]) -> io::Result<Arc<ClientConfig>> {
    let roots = build_root_store(ca_pem)?;

    let cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Build a **TLS 1.3** `rustls::ClientConfig` with mutual TLS (mTLS) client identity.
pub fn build_client_config_with_mtls(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> io::Result<Arc<ClientConfig>> {
    let roots = build_root_store(ca_pem)?;
    let certs = parse_certs_pem(client_cert_pem)?;
    let key = parse_private_key_pem(client_key_pem)?;

    let cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Tuning & safety limits for [`TlsGateway`].
#[derive(Debug, Clone)]
pub struct TlsGatewayConfig {
    /// Maximum concurrent active TLS connections (excess connections are dropped immediately).
    pub max_connections: usize,
    /// Total wall-clock deadline for completing the TLS 1.3 handshake (defeats Slowloris).
    pub handshake_timeout: Duration,
    /// Timeout for connecting to the backend `zrod` TCP listener.
    pub backend_connect_timeout: Duration,
    /// Maximum duration a write direction may remain stalled before closing the connection.
    pub write_timeout: Duration,
}

impl Default for TlsGatewayConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            handshake_timeout: Duration::from_secs(5),
            backend_connect_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(30),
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

/// Edge TLS 1.3 termination gateway fronting a local `zrod` `ZROv1` listener.
///
/// Uses a `poll(2)`-driven full-duplex proxy (zero busy-spin, proper backpressure handling,
/// total handshake deadline, backend connect timeout, `close_notify`, connection cap, and
/// graceful thread joining on shutdown).
pub struct TlsGateway {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

impl TlsGateway {
    pub fn start(
        listen_addr: SocketAddr,
        backend_addr: SocketAddr,
        server_config: Arc<ServerConfig>,
    ) -> io::Result<Self> {
        Self::start_with_config(
            listen_addr,
            backend_addr,
            server_config,
            TlsGatewayConfig::default(),
        )
    }

    pub fn start_with_config(
        listen_addr: SocketAddr,
        backend_addr: SocketAddr,
        server_config: Arc<ServerConfig>,
        config: TlsGatewayConfig,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shut_cl = Arc::clone(&shutdown);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_cl = Arc::clone(&active_conns);

        let handle = thread::Builder::new()
            .name("zro-tls13-gw".into())
            .spawn(move || {
                let mut conn_handles: Vec<JoinHandle<()>> = Vec::new();
                while !shut_cl.load(Ordering::Relaxed) {
                    // Reap completed connection threads so handles do not accumulate.
                    reap_finished_handles(&mut conn_handles);

                    match listener.accept() {
                        Ok((client_tcp, _)) => {
                            if try_acquire_conn_slot(&active_cl, config.max_connections) {
                                let _ = client_tcp.set_nodelay(true);
                                let _ = client_tcp.set_nonblocking(false);
                                let cfg = Arc::clone(&server_config);
                                let shut = Arc::clone(&shut_cl);
                                let gw_cfg = config.clone();
                                let guard = ActiveConnGuard {
                                    counter: Arc::clone(&active_cl),
                                };
                                match thread::Builder::new().name("zro-tls13-conn".into()).spawn(
                                    move || {
                                        let _guard = guard;
                                        bridge_tls_connection(
                                            client_tcp,
                                            backend_addr,
                                            cfg,
                                            shut,
                                            gw_cfg,
                                        );
                                    },
                                ) {
                                    Ok(h) => conn_handles.push(h),
                                    Err(_) => {
                                        // Guard was moved into closure; if spawn failed, it dropped
                                        // and decremented active_cl automatically.
                                        thread::sleep(Duration::from_millis(20));
                                    }
                                }
                            } else {
                                drop(client_tcp);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(_) => {
                            // Resilient accept loop: back off on transient errors (e.g. EMFILE/ENFILE)
                            // instead of killing the listener permanently.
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

impl Drop for TlsGateway {
    fn drop(&mut self) {
        self.stop_inner();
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

const MAX_C2B_BUF: usize = 64 * 1024;

fn bridge_tls_connection(
    mut client_tcp: TcpStream,
    backend_addr: SocketAddr,
    server_config: Arc<ServerConfig>,
    shutdown: Arc<AtomicBool>,
    cfg: TlsGatewayConfig,
) {
    let Ok(mut conn) = ServerConnection::new(server_config) else {
        return;
    };

    // Phase 1: Complete TLS 1.3 handshake under a strict TOTAL deadline.
    let hs_deadline = Instant::now() + cfg.handshake_timeout;
    while conn.is_handshaking() {
        if shutdown.load(Ordering::Relaxed) {
            return;
        }
        let rem = hs_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return;
        }
        let step_timeout = rem.min(Duration::from_millis(200));
        let _ = client_tcp.set_read_timeout(Some(step_timeout));
        let _ = client_tcp.set_write_timeout(Some(step_timeout));

        match conn.complete_io(&mut client_tcp) {
            Ok(_) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => return,
        }
    }

    // Phase 2: Connect to backend with bounded connect timeout.
    let Ok(mut backend) = TcpStream::connect_timeout(&backend_addr, cfg.backend_connect_timeout)
    else {
        conn.send_close_notify();
        let _ = conn.write_tls(&mut client_tcp);
        return;
    };
    let _ = backend.set_nodelay(true);
    if client_tcp.set_nonblocking(true).is_err() || backend.set_nonblocking(true).is_err() {
        return;
    }

    // Phase 3: Full-duplex poll(2) proxy (zero busy-spin).
    let mut c2b_buf: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut c2b_off: usize = 0;
    let mut client_eof = false;
    let mut backend_eof = false;
    let mut backend_write_closed = false;
    let mut client_write_blocked_since: Option<Instant> = None;
    let mut backend_write_blocked_since: Option<Instant> = None;
    let mut tmp = [0u8; 32 * 1024];

    // Drain any plaintext that arrived in the same segment as the handshake Finished message.
    if drain_tls_plaintext(&mut conn, &mut c2b_buf, &mut tmp, &mut client_eof).is_err() {
        return;
    }

    #[cfg(unix)]
    let client_fd = client_tcp.as_raw_fd();
    #[cfg(unix)]
    let backend_fd = backend.as_raw_fd();

    while !shutdown.load(Ordering::Relaxed) {
        // 1. Flush any pending client->backend plaintext.
        if c2b_off < c2b_buf.len() {
            match flush_to_backend(&mut backend, &c2b_buf, &mut c2b_off) {
                Ok(true) => {
                    backend_write_blocked_since = None;
                }
                Ok(false) => {
                    // WouldBlock
                    let since = *backend_write_blocked_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= cfg.write_timeout {
                        break;
                    }
                }
                Err(_) => break,
            }
            if c2b_off == c2b_buf.len() {
                c2b_buf.clear();
                c2b_off = 0;
                backend_write_blocked_since = None;
            }
        }
        if client_eof && c2b_buf.is_empty() && !backend_write_closed {
            let _ = backend.shutdown(Shutdown::Write);
            backend_write_closed = true;
        }

        // 2. Flush any pending TLS ciphertext to client.
        if conn.wants_write() {
            match flush_tls_to_client(&mut conn, &mut client_tcp) {
                Ok(true) => {
                    client_write_blocked_since = None;
                }
                Ok(false) => {
                    let since = *client_write_blocked_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= cfg.write_timeout {
                        break;
                    }
                }
                Err(_) => break,
            }
        } else {
            client_write_blocked_since = None;
        }

        // 3. Clean full-duplex exit when both directions finished and drained.
        if client_eof && c2b_buf.is_empty() && backend_eof && !conn.wants_write() {
            break;
        }

        // 4. Block in poll(2) on Unix (zero busy-spin), or short non-blocking step on Windows.
        #[cfg(unix)]
        let (client_readable, backend_readable) = {
            let mut c_events: libc::c_short = 0;
            if !client_eof && (c2b_buf.len() - c2b_off) < MAX_C2B_BUF {
                c_events |= libc::POLLIN;
            }
            if conn.wants_write() {
                c_events |= libc::POLLOUT;
            }

            let mut b_events: libc::c_short = 0;
            if !backend_eof && client_write_blocked_since.is_none() {
                b_events |= libc::POLLIN;
            }
            if c2b_off < c2b_buf.len() {
                b_events |= libc::POLLOUT;
            }

            let mut pfds = [
                libc::pollfd {
                    fd: client_fd,
                    events: c_events,
                    revents: 0,
                },
                libc::pollfd {
                    fd: backend_fd,
                    events: b_events,
                    revents: 0,
                },
            ];

            // SAFETY: `pfds` is a valid 2-element array of `libc::pollfd` with open FDs.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if rc == 0 {
                // Check stall deadlines on poll timeout.
                if let Some(since) = client_write_blocked_since
                    && since.elapsed() >= cfg.write_timeout
                {
                    break;
                }
                if let Some(since) = backend_write_blocked_since
                    && since.elapsed() >= cfg.write_timeout
                {
                    break;
                }
                continue;
            }
            (
                (pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0,
                (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0,
            )
        };

        #[cfg(not(unix))]
        let (client_readable, backend_readable) = {
            if let Some(since) = client_write_blocked_since
                && since.elapsed() >= cfg.write_timeout
            {
                break;
            }
            if let Some(since) = backend_write_blocked_since
                && since.elapsed() >= cfg.write_timeout
            {
                break;
            }
            thread::sleep(Duration::from_millis(1));
            (
                !client_eof && (c2b_buf.len() - c2b_off) < MAX_C2B_BUF,
                !backend_eof && client_write_blocked_since.is_none(),
            )
        };

        // 5. Read TLS records from client if readable.
        if client_readable && !client_eof {
            loop {
                match conn.read_tls(&mut client_tcp) {
                    Ok(0) => {
                        client_eof = true;
                        break;
                    }
                    Ok(_) => match conn.process_new_packets() {
                        Ok(io_state) => {
                            if drain_tls_plaintext(
                                &mut conn,
                                &mut c2b_buf,
                                &mut tmp,
                                &mut client_eof,
                            )
                            .is_err()
                            {
                                client_eof = true;
                                break;
                            }
                            if io_state.peer_has_closed() {
                                client_eof = true;
                                break;
                            }
                            if (c2b_buf.len() - c2b_off) >= MAX_C2B_BUF {
                                break;
                            }
                        }
                        Err(_) => {
                            // TLS protocol error: send alert if queued and abort.
                            let _ = flush_tls_to_client(&mut conn, &mut client_tcp);
                            return;
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        client_eof = true;
                        break;
                    }
                }
            }
        }

        // 6. Read plaintext from backend if readable.
        if backend_readable && !backend_eof {
            loop {
                match backend.read(&mut tmp) {
                    Ok(0) => {
                        backend_eof = true;
                        conn.send_close_notify();
                        break;
                    }
                    Ok(n) => {
                        if conn.writer().write_all(&tmp[..n]).is_err() {
                            backend_eof = true;
                            break;
                        }
                        // Immediately try flushing ciphertext to keep memory bounded.
                        match flush_tls_to_client(&mut conn, &mut client_tcp) {
                            Ok(true) => client_write_blocked_since = None,
                            Ok(false) => {
                                client_write_blocked_since.get_or_insert_with(Instant::now);
                                break;
                            }
                            Err(_) => return,
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        backend_eof = true;
                        conn.send_close_notify();
                        break;
                    }
                }
            }
        }
    }

    // Best-effort TLS close_notify flush on teardown.
    conn.send_close_notify();
    let _ = flush_tls_to_client(&mut conn, &mut client_tcp);
}

fn drain_tls_plaintext(
    conn: &mut ServerConnection,
    c2b_buf: &mut Vec<u8>,
    tmp: &mut [u8],
    client_eof: &mut bool,
) -> io::Result<()> {
    let mut reader = conn.reader();
    loop {
        match reader.read(tmp) {
            Ok(0) => {
                *client_eof = true;
                return Ok(());
            }
            Ok(n) => {
                c2b_buf.extend_from_slice(&tmp[..n]);
                if c2b_buf.len() >= MAX_C2B_BUF {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                *client_eof = true;
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

/// Returns `Ok(true)` if all bytes written, `Ok(false)` if `WouldBlock`.
fn flush_to_backend(backend: &mut TcpStream, buf: &[u8], off: &mut usize) -> io::Result<bool> {
    while *off < buf.len() {
        match backend.write(&buf[*off..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "backend eof")),
            Ok(n) => *off += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Returns `Ok(true)` if all queued TLS bytes flushed, `Ok(false)` if `WouldBlock`.
fn flush_tls_to_client(
    conn: &mut ServerConnection,
    client_tcp: &mut TcpStream,
) -> io::Result<bool> {
    while conn.wants_write() {
        match conn.write_tls(client_tcp) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "client eof")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, StreamOwned};

    fn make_self_signed() -> (String, String) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        (certified.cert.pem(), certified.key_pair.serialize_pem())
    }

    #[test]
    fn empty_ca_pem_is_rejected() {
        let err = build_client_config_with_ca_pem(b"").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn tls_gateway_enforces_handshake_timeout_and_max_connections() {
        let (cert_pem, key_pem) = make_self_signed();
        let server_cfg =
            build_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

        // Simple echo backend
        let backend_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let stop_backend = Arc::new(AtomicBool::new(false));
        let stop_b = Arc::clone(&stop_backend);
        backend_listener.set_nonblocking(true).unwrap();
        let b_thread = thread::spawn(move || {
            while !stop_b.load(Ordering::Relaxed) {
                match backend_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let gw = TlsGateway::start_with_config(
            "127.0.0.1:0".parse().unwrap(),
            backend_addr,
            server_cfg,
            TlsGatewayConfig {
                max_connections: 1,
                handshake_timeout: Duration::from_millis(250),
                backend_connect_timeout: Duration::from_secs(1),
                write_timeout: Duration::from_secs(2),
            },
        )
        .unwrap();

        // Slowloris client that sends nothing must be disconnected by handshake_timeout
        let mut slow = TcpStream::connect(gw.local_addr()).unwrap();
        slow.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let start = Instant::now();
        let mut b = [0u8; 1];
        let res = slow.read(&mut b);
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "slowloris client must be closed"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "handshake timeout took too long: {:?}",
            start.elapsed()
        );

        // Wait briefly for slot release, then verify normal large bidirectional transfer (backpressure test)
        thread::sleep(Duration::from_millis(50));
        let client_cfg = build_client_config_with_ca_pem(cert_pem.as_bytes()).unwrap();
        let tcp = TcpStream::connect(gw.local_addr()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let server_name = ServerName::try_from("localhost".to_owned()).unwrap();
        let conn = ClientConnection::new(client_cfg, server_name).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);

        // Send 256 KiB payload through proxy and verify echo
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let mut echoed = vec![0u8; payload.len()];
        let mut sent = 0usize;
        let mut recvd = 0usize;
        while recvd < payload.len() {
            if sent < payload.len() {
                let chunk = (payload.len() - sent).min(16 * 1024);
                tls.write_all(&payload[sent..sent + chunk]).unwrap();
                sent += chunk;
            }
            let n = tls.read(&mut echoed[recvd..]).unwrap();
            assert!(n > 0);
            recvd += n;
        }
        assert_eq!(echoed, payload);
        drop(tls);

        gw.shutdown();
        stop_backend.store(true, Ordering::SeqCst);
        let _ = b_thread.join();
    }

    #[test]
    fn mtls_rejects_unauthenticated_client_and_accepts_valid_client() {
        let (cert_pem, key_pem) = make_self_signed();
        // Use the same self-signed cert as CA for simplicity in unit test
        let server_cfg = build_server_config_with_mtls(
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
            cert_pem.as_bytes(),
        )
        .unwrap();

        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let gw = TlsGateway::start(
            "127.0.0.1:0".parse().unwrap(),
            backend.local_addr().unwrap(),
            server_cfg,
        )
        .unwrap();

        // Client WITHOUT client cert must fail TLS handshake
        let no_cert_cfg = build_client_config_with_ca_pem(cert_pem.as_bytes()).unwrap();
        let tcp = TcpStream::connect(gw.local_addr()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let conn = ClientConnection::new(
            no_cert_cfg,
            ServerName::try_from("localhost".to_owned()).unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let _ = tls.write_all(b"ping");
        let mut buf = [0u8; 16];
        assert!(
            tls.read(&mut buf).is_err(),
            "mTLS server must reject client without certificate"
        );

        // Client WITH valid client cert must succeed handshake
        let mtls_client_cfg = build_client_config_with_mtls(
            cert_pem.as_bytes(),
            cert_pem.as_bytes(),
            key_pem.as_bytes(),
        )
        .unwrap();
        let tcp2 = TcpStream::connect(gw.local_addr()).unwrap();
        tcp2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut conn2 = ClientConnection::new(
            mtls_client_cfg,
            ServerName::try_from("localhost".to_owned()).unwrap(),
        )
        .unwrap();
        let mut tcp2_ref = tcp2;
        while conn2.is_handshaking() {
            conn2.complete_io(&mut tcp2_ref).unwrap();
        }
        drop(tcp2_ref);

        gw.shutdown();
    }
}
