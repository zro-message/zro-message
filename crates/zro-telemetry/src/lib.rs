//! Zero-lock per-shard telemetry and Prometheus HTTP exposition server for **zromessage**.
//!
//! Each CPU-pinned shard increments its own 128-byte [`zro_mem::CachePadded`] [`ShardCounters`]
//! using relaxed atomics — **zero mutexes and zero cross-core cache-line bouncing** on the hot path.
//! Aggregation happens lazily only when Prometheus scrapes `GET /metrics`.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zro_mem::CachePadded;

/// Per-shard counters padded to 128 bytes to eliminate false sharing across cores.
#[derive(Default)]
pub struct ShardCounters {
    pub msgs_published: AtomicU64,
    pub msgs_delivered: AtomicU64,
    pub msgs_spilled: AtomicU64,
    pub msgs_cancelled: AtomicU64,
    pub msgs_updated: AtomicU64,
    pub msgs_dlq: AtomicU64,
    pub wal_group_commits: AtomicU64,
    pub quorum_commits: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub active_conns: AtomicI64,
    pub auth_rejected: AtomicU64,
    pub rbac_denied: AtomicU64,
    pub quota_throttled: AtomicU64,
    pub mesh_overflow_dropped: AtomicU64,
    pub msgs_conflated: AtomicU64,
}

/// Aggregated snapshot summed across all shards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub msgs_published: u64,
    pub msgs_delivered: u64,
    pub msgs_spilled: u64,
    pub msgs_cancelled: u64,
    pub msgs_updated: u64,
    pub msgs_dlq: u64,
    pub wal_group_commits: u64,
    pub quorum_commits: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub active_conns: i64,
    pub auth_rejected: u64,
    pub rbac_denied: u64,
    pub quota_throttled: u64,
    pub mesh_overflow_dropped: u64,
    pub msgs_conflated: u64,
}

/// Shared metrics registry containing one cache-padded [`ShardCounters`] per broker shard.
pub struct BrokerMetrics {
    shards: Vec<CachePadded<ShardCounters>>,
}

impl BrokerMetrics {
    pub fn new(num_shards: usize) -> Arc<Self> {
        let n = num_shards.max(1);
        let shards = (0..n)
            .map(|_| CachePadded::new(ShardCounters::default()))
            .collect();
        Arc::new(Self { shards })
    }

    #[inline]
    pub fn shard(&self, shard_id: usize) -> &ShardCounters {
        &self.shards[shard_id % self.shards.len()]
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut s = MetricsSnapshot::default();
        for c in &self.shards {
            s.msgs_published += c.msgs_published.load(Ordering::Relaxed);
            s.msgs_delivered += c.msgs_delivered.load(Ordering::Relaxed);
            s.msgs_spilled += c.msgs_spilled.load(Ordering::Relaxed);
            s.msgs_cancelled += c.msgs_cancelled.load(Ordering::Relaxed);
            s.msgs_updated += c.msgs_updated.load(Ordering::Relaxed);
            s.msgs_dlq += c.msgs_dlq.load(Ordering::Relaxed);
            s.wal_group_commits += c.wal_group_commits.load(Ordering::Relaxed);
            s.quorum_commits += c.quorum_commits.load(Ordering::Relaxed);
            s.bytes_in += c.bytes_in.load(Ordering::Relaxed);
            s.bytes_out += c.bytes_out.load(Ordering::Relaxed);
            s.active_conns += c.active_conns.load(Ordering::Relaxed);
            s.auth_rejected += c.auth_rejected.load(Ordering::Relaxed);
            s.rbac_denied += c.rbac_denied.load(Ordering::Relaxed);
            s.quota_throttled += c.quota_throttled.load(Ordering::Relaxed);
            s.mesh_overflow_dropped += c.mesh_overflow_dropped.load(Ordering::Relaxed);
            s.msgs_conflated += c.msgs_conflated.load(Ordering::Relaxed);
        }
        s
    }

    /// Render standard Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        format!(
            concat!(
                "# HELP zro_msgs_published_total Total messages published to zromessage\n",
                "# TYPE zro_msgs_published_total counter\n",
                "zro_msgs_published_total {}\n",
                "# HELP zro_msgs_delivered_total Total message deliveries pushed to consumers\n",
                "# TYPE zro_msgs_delivered_total counter\n",
                "zro_msgs_delivered_total {}\n",
                "# HELP zro_msgs_spilled_total Total messages spilled to disk for slow consumers\n",
                "# TYPE zro_msgs_spilled_total counter\n",
                "zro_msgs_spilled_total {}\n",
                "# HELP zro_msgs_cancelled_total Total messages cancelled by UUIDv7\n",
                "# TYPE zro_msgs_cancelled_total counter\n",
                "zro_msgs_cancelled_total {}\n",
                "# HELP zro_msgs_updated_total Total messages updated before delivery by UUIDv7\n",
                "# TYPE zro_msgs_updated_total counter\n",
                "zro_msgs_updated_total {}\n",
                "# HELP zro_msgs_dlq_total Total messages routed to Dead-Letter Subjects\n",
                "# TYPE zro_msgs_dlq_total counter\n",
                "zro_msgs_dlq_total {}\n",
                "# HELP zro_wal_group_commits_total Total 4KB-aligned O_DIRECT WAL group commits\n",
                "# TYPE zro_wal_group_commits_total counter\n",
                "zro_wal_group_commits_total {}\n",
                "# HELP zro_quorum_commits_total Total Multi-Raft Quorum commits\n",
                "# TYPE zro_quorum_commits_total counter\n",
                "zro_quorum_commits_total {}\n",
                "# HELP zro_bytes_in_total Total payload bytes received\n",
                "# TYPE zro_bytes_in_total counter\n",
                "zro_bytes_in_total {}\n",
                "# HELP zro_bytes_out_total Total frame bytes transmitted\n",
                "# TYPE zro_bytes_out_total counter\n",
                "zro_bytes_out_total {}\n",
                "# HELP zro_active_connections Current open client TCP connections\n",
                "# TYPE zro_active_connections gauge\n",
                "zro_active_connections {}\n",
                "# HELP zro_auth_rejected_total Rejected unauthenticated requests\n",
                "# TYPE zro_auth_rejected_total counter\n",
                "zro_auth_rejected_total {}\n",
                "# HELP zro_rbac_denied_total Denied subject RBAC operations\n",
                "# TYPE zro_rbac_denied_total counter\n",
                "zro_rbac_denied_total {}\n",
                "# HELP zro_quota_throttled_total Rate-limited tenant publish operations\n",
                "# TYPE zro_quota_throttled_total counter\n",
                "zro_quota_throttled_total {}\n",
                "# HELP zro_mesh_overflow_dropped_total Cross-shard messages dropped due to overflow cap\n",
                "# TYPE zro_mesh_overflow_dropped_total counter\n",
                "zro_mesh_overflow_dropped_total {}\n",
                "# HELP zro_msgs_conflated_total Pending messages superseded by Last-Value Conflation\n",
                "# TYPE zro_msgs_conflated_total counter\n",
                "zro_msgs_conflated_total {}\n",
            ),
            s.msgs_published,
            s.msgs_delivered,
            s.msgs_spilled,
            s.msgs_cancelled,
            s.msgs_updated,
            s.msgs_dlq,
            s.wal_group_commits,
            s.quorum_commits,
            s.bytes_in,
            s.bytes_out,
            s.active_conns,
            s.auth_rejected,
            s.rbac_denied,
            s.quota_throttled,
            s.mesh_overflow_dropped,
            s.msgs_conflated,
        )
    }
}

const MAX_HTTP_REQ_BYTES: usize = 8192;

/// Lightweight zero-dependency HTTP server exposing `/metrics` (Prometheus) and `/healthz`.
pub struct MetricsServer {
    local_addr: SocketAddr,
    health: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MetricsServer {
    pub fn start(listen_addr: SocketAddr, metrics: Arc<BrokerMetrics>) -> io::Result<Self> {
        Self::start_with_health(listen_addr, metrics, Arc::new(AtomicBool::new(true)))
    }

    pub fn start_with_health(
        listen_addr: SocketAddr,
        metrics: Arc<BrokerMetrics>,
        health: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shut_cl = Arc::clone(&shutdown);
        let health_cl = Arc::clone(&health);

        let handle = thread::Builder::new()
            .name("zro-metrics-http".into())
            .spawn(move || {
                while !shut_cl.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                            handle_http_request(&mut stream, &metrics, &health_cl);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            // Transient accept error (e.g. EMFILE / ECONNABORTED): backoff and retry
                            // rather than permanently killing /metrics and /healthz.
                            thread::sleep(Duration::from_millis(25));
                        }
                    }
                }
            })?;

        Ok(Self {
            local_addr,
            health,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn health_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.health)
    }

    pub fn set_healthy(&self, healthy: bool) {
        self.health.store(healthy, Ordering::Release);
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

impl Drop for MetricsServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn read_http_request_head(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut req = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_HTTP_REQ_BYTES.saturating_sub(req.len());
                let take = n.min(remaining);
                req.extend_from_slice(&chunk[..take]);
                if req.windows(4).any(|w| w == b"\r\n\r\n")
                    || req.windows(2).any(|w| w == b"\n\n")
                    || req.len() >= MAX_HTTP_REQ_BYTES
                {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if req.is_empty() { None } else { Some(req) }
}

fn handle_http_request(stream: &mut TcpStream, metrics: &BrokerMetrics, health: &AtomicBool) {
    let Some(req) = read_http_request_head(stream) else {
        return;
    };
    let first_line = std::str::from_utf8(&req)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or("");

    let (status, content_type, body) = if method == "GET" && path == "/metrics" {
        (
            "200 OK",
            "text/plain; version=0.0.4; charset=utf-8",
            metrics.render_prometheus(),
        )
    } else if method == "GET" && path == "/healthz" {
        if health.load(Ordering::Acquire) {
            (
                "200 OK",
                "application/json",
                "{\"status\":\"ok\"}\n".to_owned(),
            )
        } else {
            (
                "503 Service Unavailable",
                "application/json",
                "{\"status\":\"unhealthy\"}\n".to_owned(),
            )
        }
    } else {
        ("404 Not Found", "text/plain", "not found\n".to_owned())
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_get(addr: SocketAddr, req: &[u8]) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(req).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn healthz_returns_200_when_healthy_and_503_when_unhealthy() {
        let metrics = BrokerMetrics::new(2);
        let health = Arc::new(AtomicBool::new(true));
        let srv = MetricsServer::start_with_health(
            "127.0.0.1:0".parse().unwrap(),
            metrics,
            Arc::clone(&health),
        )
        .unwrap();

        let ok_resp = http_get(
            srv.local_addr(),
            b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "got: {ok_resp}");
        assert!(ok_resp.contains("\"ok\""));

        health.store(false, Ordering::SeqCst);
        let fail_resp = http_get(
            srv.local_addr(),
            b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(
            fail_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
            "got: {fail_resp}"
        );
        assert!(fail_resp.contains("\"unhealthy\""));
    }

    #[test]
    fn fragmented_http_request_and_exact_path_matching() {
        let metrics = BrokerMetrics::new(1);
        let srv = MetricsServer::start("127.0.0.1:0".parse().unwrap(), metrics).unwrap();

        let mut stream = TcpStream::connect(srv.local_addr()).unwrap();
        stream.write_all(b"GET /met").unwrap();
        thread::sleep(Duration::from_millis(10));
        stream
            .write_all(b"rics HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("zro_msgs_published_total"));

        let not_found = http_get(
            srv.local_addr(),
            b"GET /metrics_extra HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert!(
            not_found.starts_with("HTTP/1.1 404 Not Found"),
            "got: {not_found}"
        );
    }
}
