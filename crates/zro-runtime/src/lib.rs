//! Thread-per-Core shared-nothing network runtime for **zromessage**.
//!
//! Architecture:
//! - One pinned OS thread per shard (`SO_REUSEPORT` + `TCP_NODELAY` listener per shard)
//! - Native Linux `io_uring` reactor (completion-safe owned buffers, batched `submit_and_wait`,
//!   coalesced `eventfd` cross-shard wakeups) with automatic `poll` fallback when `io_uring`
//!   is unavailable or blocked by container seccomp
//! - Native Windows IOCP reactor (overlapped `WSARecv`/`WSASend`, batched completion harvest,
//!   completion-port wakeups) driving the same lock-free state machine
//! - Lock-free `ShardMesh` (`zro-mem` wait-free SPSC rings) for cross-shard routing
//! - Deterministic `owner_shard = subject_id % num_shards` ownership for atomic `O(1)`
//!   `TimingWheel`, `MaxConsumers(N)`, `Cancel`, and `Update` with zero hot-path locks

mod control;
#[cfg(unix)]
mod poll_reactor;
mod shard;
mod snapshot;
#[cfg(target_os = "linux")]
mod uring_reactor;
#[cfg(windows)]
mod windows_iocp;
#[cfg(windows)]
mod windows_reactor;

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustc_hash::FxHashSet;
use socket2::{Domain, Protocol, Socket, Type};
use zro_cluster::{ClusterConfig, ClusterNode, ClusterOptions};
use zro_mem::{CachePadded, ShardMesh};
use zro_router::{ShardRouter, SubjectFilter, subject_matches};
use zro_security::{AuthRateLimiter, SecurityPolicy, TenantQuotaTracker};
use zro_storage::{
    ShardWal, SpillRing, StreamArchive, StreamArchiveConfig, StreamEntry, WalConfig, WalRecord,
};
use zro_telemetry::BrokerMetrics;

#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, OwnedHandle};
#[cfg(windows)]
use std::sync::OnceLock;
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows_sys::Win32::System::IO::PostQueuedCompletionStatus;

use control::ControlPlane;
use shard::{InterShardMsg, ShardContext, now_unix_ms};

/// Configuration for starting a [`BrokerServer`].
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub listen_addr: SocketAddr,
    pub shards: usize,
    pub pin_cores: bool,
    pub ring_entries: u32,
    pub mesh_ring_capacity: usize,
    /// Force fallback `poll` reactor even on Linux (useful for testing fallback path).
    pub force_poll_fallback: bool,
    /// Optional persistence directory enabling per-shard `O_DIRECT` WAL + Adaptive Spill-to-Disk.
    pub data_dir: Option<PathBuf>,
    /// Call `fdatasync` on every Adaptive Group Commit block flush (default: `true`).
    pub wal_sync: bool,
    /// Pre-allocated WAL segment size in bytes (default: 64 MiB).
    pub wal_segment_bytes: u64,
    /// Hard disk quota per slow consumer spill ring (default: 64 MiB).
    pub spill_max_bytes_per_sub: u64,
    /// Maximum NACK retries before automatic Dead-Letter Subject routing (`dlq.<subject>`).
    pub max_retries: u16,
    /// In-flight durable ACK timeout in milliseconds (`0` disables timeout sweep; default: 30,000 ms).
    pub ack_wait_ms: u64,
    /// Optional Multi-Raft cluster configuration enabling Tier 2 (`RF=3`) Quorum replication.
    pub cluster: Option<ClusterConfig>,
    /// Optional HMAC-SHA256 shared secret authenticating inter-node Raft RPC traffic.
    pub raft_secret: Option<String>,
    /// Number of committed entries per Raft partition before taking a `ZRS1` state-machine
    /// snapshot and calling [`ClusterNode::compact_partition`] (`0` disables; default: 1,000).
    pub raft_snapshot_threshold: u64,
    /// Opt-in subject wildcard patterns using Last-Value / Conflation Mode (`Feature #4`).
    pub conflation_patterns: Vec<String>,
    /// Opt-in subject wildcard patterns archived into the Immutable WORM Audit Log (`Feature #2`).
    pub retain_patterns: Vec<String>,
    /// Maximum age of archived WORM segments in seconds (`0` = unlimited; default: 7 days).
    pub retain_max_age_secs: u64,
    /// Maximum total bytes for archived WORM segments (`0` = unlimited; default: 1 GiB).
    pub retain_max_bytes: u64,
    /// Authentication, Wildcard RBAC, and Multi-Tenant Rate Quota policy (default: open).
    pub security: SecurityPolicy,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        let cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            listen_addr: "127.0.0.1:7222".parse().unwrap(),
            shards: cpus,
            pin_cores: true,
            ring_entries: 4096,
            mesh_ring_capacity: 8192,
            force_poll_fallback: false,
            data_dir: None,
            wal_sync: true,
            wal_segment_bytes: 64 * 1024 * 1024,
            spill_max_bytes_per_sub: 64 * 1024 * 1024,
            max_retries: 3,
            ack_wait_ms: 30_000,
            cluster: None,
            raft_secret: None,
            raft_snapshot_threshold: 1_000,
            conflation_patterns: Vec::new(),
            retain_patterns: Vec::new(),
            retain_max_age_secs: 7 * 24 * 3600,
            retain_max_bytes: 1024 * 1024 * 1024,
            security: SecurityPolicy::open(),
        }
    }
}

/// Callback returning a read-only snapshot of active/scheduled/in-flight messages across shards.
pub type MessagesProvider =
    Arc<dyn Fn(Option<&str>, usize) -> Vec<zro_router::MessageInspection> + Send + Sync>;

/// Callback returning historical messages replayed from the WORM StreamArchive (`Feature #2`).
pub type ReplayProvider =
    Arc<dyn Fn(Option<&str>, u64, u64, usize) -> Vec<StreamEntry> + Send + Sync>;

/// Runtime handle to a running multi-shard `zromessage` broker.
/// Shuts down cleanly and joins all shard threads on [`shutdown`](Self::shutdown) or `Drop`.
pub struct BrokerHandle {
    local_addr: SocketAddr,
    backend_name: &'static str,
    shards: usize,
    cluster: Option<Arc<ClusterNode>>,
    control: Arc<ControlPlane>,
    stream_archive: Option<Arc<Mutex<StreamArchive>>>,
    metrics: Arc<BrokerMetrics>,
    health: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    wakers: Arc<Vec<ShardWaker>>,
    threads: Vec<JoinHandle<()>>,
}

impl BrokerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend_name
    }

    pub fn shards(&self) -> usize {
        self.shards
    }

    pub fn cluster(&self) -> Option<&Arc<ClusterNode>> {
        self.cluster.as_ref()
    }

    pub fn metrics(&self) -> Arc<BrokerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Return a read-only snapshot of all registered `(subject_id, subject_name)` pairs.
    pub fn subjects_snapshot(&self) -> Vec<(u32, String)> {
        self.control.subjects_snapshot()
    }

    /// Return a cloneable read-only subject-listing closure for admin/UI servers.
    pub fn subjects_provider(&self) -> Arc<dyn Fn() -> Vec<(u32, String)> + Send + Sync> {
        let ctrl = Arc::clone(&self.control);
        Arc::new(move || ctrl.subjects_snapshot())
    }

    /// Return a cloneable read-only message-inspection closure for admin/UI servers.
    pub fn messages_provider(&self) -> MessagesProvider {
        let ctrl = Arc::clone(&self.control);
        let wakers = Arc::clone(&self.wakers);
        let num_shards = self.shards;
        Arc::new(move |subject_filter, limit| {
            let cap = limit.clamp(1, 500);
            let (tx, rx) = mpsc::channel();
            ctrl.publish_event(control::ControlEvent::InspectMessages {
                subject_filter: subject_filter.map(str::to_owned),
                limit: cap,
                reply: tx,
            });
            for w in wakers.iter() {
                w.force_wake();
            }
            let mut merged = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_millis(250);
            for _ in 0..num_shards {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match rx.recv_timeout(rem) {
                    Ok(mut chunk) => merged.append(&mut chunk),
                    Err(_) => break,
                }
            }
            merged.sort_unstable_by_key(|m| m.msg_uuid);
            merged.truncate(cap);
            merged
        })
    }

    /// Replay historical archived messages from the WORM StreamArchive (`Feature #2`).
    pub fn replay_messages(
        &self,
        subject_pattern: Option<&str>,
        from_ts_ms: u64,
        to_ts_ms: u64,
        limit: usize,
    ) -> Vec<StreamEntry> {
        let Some(ref arch) = self.stream_archive else {
            return Vec::new();
        };
        let filter = subject_pattern.map(str::trim).filter(|s| !s.is_empty());
        let guard = arch.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .replay(from_ts_ms, to_ts_ms, limit, |subj| match filter {
                Some(pat) => subj == pat || subject_matches(pat, subj),
                None => true,
            })
            .unwrap_or_default()
    }

    /// Return a cloneable read-only historical replay closure for admin/UI servers.
    pub fn replay_provider(&self) -> ReplayProvider {
        let arch_opt = self.stream_archive.clone();
        Arc::new(move |subject_pattern, from_ts_ms, to_ts_ms, limit| {
            let Some(ref arch) = arch_opt else {
                return Vec::new();
            };
            let filter = subject_pattern.map(str::trim).filter(|s| !s.is_empty());
            let guard = arch.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .replay(from_ts_ms, to_ts_ms, limit, |subj| match filter {
                    Some(pat) => subj == pat || subject_matches(pat, subj),
                    None => true,
                })
                .unwrap_or_default()
        })
    }

    pub fn health_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.health)
    }

    pub fn is_healthy(&self) -> bool {
        if !self.health.load(Ordering::Acquire) {
            return false;
        }
        if let Some(ref c) = self.cluster
            && !c.is_healthy()
        {
            return false;
        }
        true
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if !self.shutdown_flag.swap(true, Ordering::SeqCst) {
            for w in self.wakers.iter() {
                w.force_wake();
            }
        }
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(cluster) = self.cluster.take()
            && let Ok(owned) = Arc::try_unwrap(cluster)
        {
            owned.shutdown();
        }
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Completion key of the wake-up packet [`ShardWaker`] posts to a Windows shard's completion
/// port. `windows_reactor` keys real I/O by connection id, which starts at 1.
#[cfg(windows)]
const IOCP_WAKE_KEY: usize = 0;

/// Coalesced per-shard wakeup primitive backed by Linux `eventfd` (pipe on macOS/BSD, a
/// completion-port packet on Windows).
pub(crate) struct ShardWaker {
    pub(crate) sleeping: CachePadded<AtomicBool>,
    #[cfg(target_os = "linux")]
    efd: i32,
    #[cfg(all(unix, not(target_os = "linux")))]
    pipe_fds: [i32; 2],
    /// The shard's completion port, published by the shard thread once it starts waiting on it.
    #[cfg(windows)]
    port: OnceLock<OwnedHandle>,
}

impl ShardWaker {
    fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: Valid `eventfd` syscall.
            let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if efd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                sleeping: CachePadded::new(AtomicBool::new(false)),
                efd,
            })
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let mut fds = [0i32; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK);
                libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK);
            }
            Ok(Self {
                sleeping: CachePadded::new(AtomicBool::new(false)),
                pipe_fds: fds,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                sleeping: CachePadded::new(AtomicBool::new(false)),
                port: OnceLock::new(),
            })
        }
    }

    /// Publish the shard's completion port so cross-shard wake-ups can post to it, and return the
    /// raw handle the shard waits on. The waker keeps the port open until all wakers are dropped.
    #[cfg(windows)]
    pub(crate) fn attach_port(&self, port: OwnedHandle) -> Option<HANDLE> {
        self.port.set(port).ok()?;
        self.port.get().map(|owned| owned.as_raw_handle() as HANDLE)
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn read_fd(&self) -> i32 {
        #[cfg(target_os = "linux")]
        {
            self.efd
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            self.pipe_fds[0]
        }
    }

    /// Wake the target shard ONLY if it is currently asleep inside `submit_and_wait` / `poll`.
    /// Zero syscalls under active load!
    #[inline]
    pub(crate) fn wake_if_sleeping(&self) {
        if self.sleeping.swap(false, Ordering::SeqCst) {
            self.write_signal();
        }
    }

    pub(crate) fn force_wake(&self) {
        self.sleeping.store(false, Ordering::SeqCst);
        self.write_signal();
    }

    #[inline]
    fn write_signal(&self) {
        #[cfg(target_os = "linux")]
        {
            let val: u64 = 1;
            // SAFETY: Writing 8 bytes to valid non-blocking eventfd.
            unsafe {
                let _ = libc::write(self.efd, (&val as *const u64).cast(), 8);
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let byte: u8 = 1;
            unsafe {
                let _ = libc::write(self.pipe_fds[1], (&byte as *const u8).cast(), 1);
            }
        }
        #[cfg(windows)]
        if let Some(port) = self.port.get() {
            // SAFETY: the stored handle stays open until every `ShardWaker` is dropped, which
            // outlives all shard threads; a key-only packet without an OVERLAPPED is always
            // accepted.
            unsafe {
                PostQueuedCompletionStatus(
                    port.as_raw_handle() as HANDLE,
                    0,
                    IOCP_WAKE_KEY,
                    std::ptr::null(),
                );
            }
        }
    }

    #[cfg(unix)]
    pub(crate) fn drain(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut val: u64 = 0;
            unsafe {
                let _ = libc::read(self.efd, (&mut val as *mut u64).cast(), 8);
            }
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let mut buf = [0u8; 64];
            unsafe { while libc::read(self.pipe_fds[0], buf.as_mut_ptr().cast(), buf.len()) > 0 {} }
        }
    }
}

impl Drop for ShardWaker {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        unsafe {
            libc::close(self.efd);
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        unsafe {
            libc::close(self.pipe_fds[0]);
            libc::close(self.pipe_fds[1]);
        }
    }
}

/// Probe whether Linux `io_uring` is available and permitted by seccomp on this host.
pub fn probe_io_uring() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Run the probe on a throwaway thread. Creating and closing an io_uring
        // queues task work (`TIF_NOTIFY_SIGNAL`) on the calling task; that makes
        // later blocking socket calls with `SO_RCVTIMEO` return `EINTR` even
        // though no signal is ever delivered. Keeping the probe on its own
        // thread leaves the caller's task-work state clean.
        thread::Builder::new()
            .name("zro-uring-probe".into())
            .spawn(|| {
                let mut params = [0u8; 120];
                let fd =
                    unsafe { libc::syscall(libc::SYS_io_uring_setup, 2u32, params.as_mut_ptr()) };
                if fd >= 0 {
                    unsafe {
                        libc::close(fd as libc::c_int);
                    }
                    true
                } else {
                    false
                }
            })
            .map(|handle| handle.join().unwrap_or(false))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn bind_reuseport_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.set_nodelay(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    Ok(sock.into())
}

#[cfg(target_os = "linux")]
fn pin_thread_to_core(core_idx: usize) {
    unsafe {
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut cpuset);
        libc::CPU_SET(core_idx % 1024, &mut cpuset);
        let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpuset);
    }
}

/// Multi-shard Thread-per-Core broker launcher.
pub struct BrokerServer;

impl BrokerServer {
    pub fn start(config: BrokerConfig) -> io::Result<BrokerHandle> {
        let num_shards = config.shards.max(1);
        let use_uring = !config.force_poll_fallback && probe_io_uring();
        let backend_name = if use_uring {
            "Linux io_uring (Thread-per-Core)"
        } else if cfg!(windows) {
            "Windows IOCP (Thread-per-Core)"
        } else {
            "POSIX poll fallback (Thread-per-Core)"
        };

        let mut wakers_vec = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            wakers_vec.push(ShardWaker::new()?);
        }
        let wakers = Arc::new(wakers_vec);

        // Collision-free node-ID-based subject-ID allocation so dynamic cluster membership
        // (adding/removing nodes online) never collides with previously allocated subject IDs.
        const CLUSTER_SUBJECT_ID_STRIDE: u32 = 64;
        let (ctrl_start_id, ctrl_stride) = match &config.cluster {
            Some(c) => (
                c.self_id.max(1),
                CLUSTER_SUBJECT_ID_STRIDE.max(c.self_id.saturating_add(1)),
            ),
            None => (1, 1),
        };
        let control = Arc::new(ControlPlane::new(ctrl_start_id, ctrl_stride, num_shards));
        let metrics = BrokerMetrics::new(num_shards);
        let security = Arc::new(config.security);
        let quota_tracker = Arc::new(TenantQuotaTracker::new());
        let auth_limiter = Arc::new(AuthRateLimiter::default());
        let health = Arc::new(AtomicBool::new(true));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let mesh_endpoints =
            ShardMesh::<InterShardMsg>::new(num_shards, config.mesh_ring_capacity).into_endpoints();

        let now_ms = now_unix_ms();
        let spill_dir = config.data_dir.as_ref().map(|d| d.join("spill"));
        if let Some(ref dir) = spill_dir {
            let _ = SpillRing::cleanup_orphans(dir);
        }

        // Start Fixed-K Sharded Multi-Raft ClusterNode if configured!
        let snapshot_tracker = Arc::new(Mutex::new(snapshot::PartitionSnapshotTracker::new(
            config.raft_snapshot_threshold,
        )));
        let retain_filters: Arc<Vec<SubjectFilter>> = Arc::new(
            config
                .retain_patterns
                .iter()
                .filter_map(|p| SubjectFilter::try_parse(p))
                .collect(),
        );
        let (stream_archive, archive_tx_opt, archive_rx_opt) = if !retain_filters.is_empty()
            && let Some(ref root) = config.data_dir
        {
            let arch = StreamArchive::open(StreamArchiveConfig {
                dir: root.join("audit-stream"),
                segment_bytes: 32 * 1024 * 1024,
                max_age_ms: config.retain_max_age_secs.saturating_mul(1000),
                max_bytes: config.retain_max_bytes,
                sync_on_flush: config.wal_sync,
            })
            .map_err(|e| io::Error::other(e.to_string()))?;
            let (tx, rx) = mpsc::sync_channel::<StreamEntry>(4096);
            (Some(Arc::new(Mutex::new(arch))), Some(tx), Some(rx))
        } else {
            (None, None, None)
        };

        let (compact_tx, compact_rx) = mpsc::sync_channel::<(u16, u64, Vec<u8>)>(128);
        let (ack_batch_tx_opt, ack_batch_rx_opt) = if config.cluster.is_some() {
            let (tx, rx) = mpsc::sync_channel::<(String, WalRecord)>(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let cluster = if let Some(cluster_cfg) = config.cluster {
            let ctrl_cb = Arc::clone(&control);
            let wakers_cb = Arc::clone(&wakers);
            let tracker_cb = Arc::clone(&snapshot_tracker);
            let compact_tx_cb = compact_tx.clone();
            let cb = Arc::new(
                move |pid: u16, log_index: u64, rec: WalRecord, is_leader: bool| {
                    let maybe_snap = {
                        let mut guard = tracker_cb.lock().unwrap_or_else(|e| e.into_inner());
                        guard.apply(pid, log_index, &rec)
                    };
                    if let Some((applied_idx, snap_bytes)) = maybe_snap {
                        let _ = compact_tx_cb.try_send((pid, applied_idx, snap_bytes));
                    }
                    if !is_leader {
                        if let WalRecord::SubjectReg {
                            subject_id,
                            ref subject,
                        } = rec
                        {
                            ctrl_cb.restore_subject(subject_id, subject);
                        }
                        ctrl_cb.publish_event(control::ControlEvent::RaftFollowerCommit {
                            partition_id: pid,
                            log_index,
                            record: rec,
                        });
                        for w in wakers_cb.iter() {
                            w.wake_if_sleeping();
                        }
                    }
                },
            );

            let ctrl_snap = Arc::clone(&control);
            let wakers_snap = Arc::clone(&wakers);
            let tracker_snap = Arc::clone(&snapshot_tracker);
            let snap_cb = Arc::new(move |pid: u16, snap: zro_cluster::RaftSnapshot| {
                match snapshot::decode_partition_snapshot(&snap.data) {
                    Ok((_encoded_pid, records)) => {
                        {
                            let mut guard = tracker_snap.lock().unwrap_or_else(|e| e.into_inner());
                            guard.restore_snapshot(pid, snap.last_included_index, &records);
                        }
                        for rec in &records {
                            if let WalRecord::SubjectReg {
                                subject_id,
                                subject,
                            } = rec
                            {
                                ctrl_snap.restore_subject(*subject_id, subject);
                            }
                        }
                        ctrl_snap.publish_event(control::ControlEvent::RaftSnapshotInstalled {
                            partition_id: pid,
                            last_included_index: snap.last_included_index,
                            records,
                        });
                        for w in wakers_snap.iter() {
                            w.wake_if_sleeping();
                        }
                    }
                    Err(e) => {
                        eprintln!("[zrod] failed to decode InstallSnapshot for p={pid}: {e}");
                    }
                }
            });

            let node = ClusterNode::start_with_options(ClusterOptions {
                config: cluster_cfg,
                raft_secret: config.raft_secret.clone(),
                on_commit: None,
                on_commit_indexed: Some(cb),
                on_snapshot: Some(snap_cb),
            })
            .map_err(|e| io::Error::other(e.to_string()))?;
            Some(Arc::new(node))
        } else {
            None
        };
        drop(compact_tx);

        let mut recovered_shards = Vec::with_capacity(num_shards);

        // Phase 2 Crash Recovery: synchronously recover every shard's WAL BEFORE binding client
        // sockets so clients never connect to a half-recovered broker (rt#27).
        for shard_id in 0..num_shards {
            let mut router = ShardRouter::new(now_ms);
            router.set_max_retries(config.max_retries);
            router.set_spill_enabled(config.data_dir.is_some());
            if !config.conflation_patterns.is_empty() {
                router.set_conflation_patterns(&config.conflation_patterns);
            }
            let mut persisted_subjects = FxHashSet::default();

            let wal = if let Some(ref root) = config.data_dir {
                let wal_cfg = WalConfig {
                    dir: root.join("wal").join(format!("shard-{shard_id:02}")),
                    segment_bytes: config.wal_segment_bytes,
                    use_direct_io: true,
                    sync_on_commit: config.wal_sync,
                };
                let (w, _stats) = ShardWal::open_and_recover(wal_cfg, |rec| {
                    if let WalRecord::SubjectReg {
                        subject_id,
                        ref subject,
                    } = rec
                    {
                        control.restore_subject(subject_id, subject);
                        persisted_subjects.insert(subject_id);
                    }
                    router.replay_wal_record(rec, now_ms);
                })
                .map_err(|e| io::Error::other(e.to_string()))?;
                Some(w)
            } else {
                None
            };

            recovered_shards.push((router, wal, persisted_subjects));
        }

        // Replay any recovered Raft snapshots and committed entries from `<data_dir>/raft-state/`
        // into their owning shard routers (and snapshot tracker) so Quorum state survives restarts.
        if let Some(ref node) = cluster {
            let mut tracker_guard = snapshot_tracker.lock().unwrap_or_else(|e| e.into_inner());
            for pdata in node.take_recovered_state() {
                if let Some(snap) = pdata.snapshot {
                    match snapshot::decode_partition_snapshot(&snap.data) {
                        Ok((_encoded_pid, records)) => {
                            tracker_guard.restore_snapshot(
                                pdata.partition_id,
                                snap.last_included_index,
                                &records,
                            );
                            for rec in records {
                                if let WalRecord::SubjectReg {
                                    subject_id,
                                    ref subject,
                                } = rec
                                {
                                    control.restore_subject(subject_id, subject);
                                    for (router, _, persisted) in &mut recovered_shards {
                                        router.register_subject(subject_id, subject.clone());
                                        persisted.insert(subject_id);
                                    }
                                } else if let Some(sid) = shard::wal_record_subject_id(&rec) {
                                    let owner = (sid as usize) % num_shards;
                                    recovered_shards[owner].0.replay_wal_record(rec, now_ms);
                                } else {
                                    for (router, _, _) in &mut recovered_shards {
                                        router.replay_wal_record(rec.clone(), now_ms);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "[zrod] corrupt recovered snapshot for p={}: {e}",
                                pdata.partition_id
                            );
                        }
                    }
                }
                for (idx, rec) in pdata.committed_entries {
                    let _ = tracker_guard.apply(pdata.partition_id, idx, &rec);
                    if let WalRecord::SubjectReg {
                        subject_id,
                        ref subject,
                    } = rec
                    {
                        control.restore_subject(subject_id, subject);
                        for (router, _, persisted) in &mut recovered_shards {
                            router.register_subject(subject_id, subject.clone());
                            persisted.insert(subject_id);
                        }
                    } else if let Some(sid) = shard::wal_record_subject_id(&rec) {
                        let owner = (sid as usize) % num_shards;
                        recovered_shards[owner].0.replay_wal_record(rec, now_ms);
                    } else {
                        for (router, _, _) in &mut recovered_shards {
                            router.replay_wal_record(rec.clone(), now_ms);
                        }
                    }
                }
            }
        }

        // Bind client listeners ONLY AFTER WAL + Raft recovery completes (rt#27).
        let first_listener = bind_reuseport_listener(config.listen_addr)?;
        let actual_addr = first_listener.local_addr()?;

        #[cfg(unix)]
        let shard_acceptors: Vec<TcpListener> = {
            let mut listeners = Vec::with_capacity(num_shards);
            listeners.push(first_listener);
            for _ in 1..num_shards {
                listeners.push(bind_reuseport_listener(actual_addr)?);
            }
            listeners
        };

        let mut threads = Vec::with_capacity(num_shards + 1);

        #[cfg(windows)]
        let shard_acceptors: Vec<mpsc::Receiver<std::net::TcpStream>> = {
            let mut txs = Vec::with_capacity(num_shards);
            let mut rxs = Vec::with_capacity(num_shards);
            for _ in 0..num_shards {
                let (tx, rx) = mpsc::channel();
                txs.push(tx);
                rxs.push(rx);
            }
            let shut_acc = Arc::clone(&shutdown_flag);
            let wakers_acc = Arc::clone(&wakers);
            let acc_thread = thread::Builder::new()
                .name("zro-accept-win".to_owned())
                .spawn(move || {
                    let mut rr = 0usize;
                    while !shut_acc.load(Ordering::Relaxed) {
                        match first_listener.accept() {
                            Ok((stream, _)) => {
                                let target = rr % txs.len();
                                rr = rr.wrapping_add(1);
                                if txs[target].send(stream).is_ok() {
                                    wakers_acc[target].wake_if_sleeping();
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(_) => {
                                thread::sleep(Duration::from_millis(5));
                            }
                        }
                    }
                })?;
            threads.push(acc_thread);
            rxs
        };

        let num_cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        for (shard_id, ((acceptor, endpoints), (router, wal, persisted_subjects))) in shard_acceptors
            .into_iter()
            .zip(mesh_endpoints.into_iter())
            .zip(recovered_shards.into_iter())
            .enumerate()
        {
            let wakers_cl = Arc::clone(&wakers);
            let control_cl = Arc::clone(&control);
            let shutdown_cl = Arc::clone(&shutdown_flag);
            let health_cl = Arc::clone(&health);
            let pin_cores = config.pin_cores;
            let ring_entries = config.ring_entries;
            let spill_dir_cl = spill_dir.clone();
            let spill_max = config.spill_max_bytes_per_sub;
            let ack_wait_ms = config.ack_wait_ms;
            let cluster_cl = cluster.clone();
            let ack_tx_cl = ack_batch_tx_opt.clone();
            let archive_tx_cl = archive_tx_opt.clone();
            let retain_filters_cl = Arc::clone(&retain_filters);
            let metrics_cl = Arc::clone(&metrics);
            let security_cl = Arc::clone(&security);
            let quota_cl = Arc::clone(&quota_tracker);
            let auth_limiter_cl = Arc::clone(&auth_limiter);
            let listen_str = actual_addr.to_string();

            let spawn_res = thread::Builder::new()
                .name(format!("zro-shard-{shard_id}"))
                .spawn(move || {
                    #[cfg(target_os = "linux")]
                    if pin_cores {
                        pin_thread_to_core(shard_id % num_cpus);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = (pin_cores, num_cpus);

                    let ctx = ShardContext::new(
                        shard_id as u16,
                        num_shards,
                        listen_str,
                        router,
                        wal,
                        persisted_subjects,
                        spill_dir_cl,
                        spill_max,
                        ack_wait_ms,
                        cluster_cl,
                        ack_tx_cl,
                        archive_tx_cl,
                        retain_filters_cl,
                        metrics_cl,
                        security_cl,
                        quota_cl,
                        auth_limiter_cl,
                        endpoints,
                        wakers_cl,
                        control_cl,
                        shutdown_cl,
                    );

                    #[cfg(target_os = "linux")]
                    if use_uring {
                        if let Err(err) =
                            uring_reactor::run_uring_shard(acceptor, ctx, ring_entries)
                        {
                            eprintln!("[zrod shard {shard_id}] io_uring exited with error: {err}");
                            health_cl.store(false, Ordering::SeqCst);
                        }
                        return;
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = ring_entries;

                    #[cfg(unix)]
                    if let Err(err) = poll_reactor::run_poll_shard(acceptor, ctx) {
                        eprintln!("[zrod shard {shard_id}] poll reactor exited with error: {err}");
                        health_cl.store(false, Ordering::SeqCst);
                    }

                    #[cfg(windows)]
                    if let Err(err) = windows_reactor::run_windows_shard(acceptor, ctx) {
                        eprintln!("[zrod shard {shard_id}] windows reactor exited with error: {err}");
                        health_cl.store(false, Ordering::SeqCst);
                    }
                });

            match spawn_res {
                Ok(handle) => threads.push(handle),
                Err(err) => {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    for w in wakers.iter() {
                        w.force_wake();
                    }
                    for h in threads.drain(..) {
                        let _ = h.join();
                    }
                    return Err(err);
                }
            }
        }

        drop(ack_batch_tx_opt);
        drop(archive_tx_opt);

        if let (Some(arch), Some(archive_rx)) = (stream_archive.clone(), archive_rx_opt) {
            let arch_shut = Arc::clone(&shutdown_flag);
            let arch_handle = thread::Builder::new()
                .name("zro-stream-archive".to_owned())
                .spawn(move || {
                    while !arch_shut.load(Ordering::Relaxed) {
                        match archive_rx.recv_timeout(Duration::from_millis(25)) {
                            Ok(first) => {
                                let now_ms = now_unix_ms();
                                let mut guard = arch.lock().unwrap_or_else(|e| e.into_inner());
                                let _ = guard.append(&first, now_ms);
                                while let Ok(next) = archive_rx.try_recv() {
                                    let _ = guard.append(&next, now_ms);
                                }
                                let _ = guard.flush();
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    // Final drain on clean shutdown so no queued audit records are lost.
                    let now_ms = now_unix_ms();
                    let mut guard = arch.lock().unwrap_or_else(|e| e.into_inner());
                    let mut drained = false;
                    while let Ok(next) = archive_rx.try_recv() {
                        let _ = guard.append(&next, now_ms);
                        drained = true;
                    }
                    if drained {
                        let _ = guard.flush();
                    }
                })?;
            threads.push(arch_handle);
        }

        if let Some(ref node) = cluster {
            if let Some(ack_batch_rx) = ack_batch_rx_opt {
                let ack_node = Arc::downgrade(node);
                let ack_shut = Arc::clone(&shutdown_flag);
                let ack_handle = thread::Builder::new()
                    .name("zro-raft-ack".to_owned())
                    .spawn(move || {
                        while !ack_shut.load(Ordering::Relaxed) {
                            match ack_batch_rx.recv_timeout(Duration::from_millis(25)) {
                                Ok((subj, rec)) => {
                                    if let Some(n) = ack_node.upgrade() {
                                        // Non-blocking best-effort batched ACK replication;
                                        // NotLeader/transient errors are safely absorbed by UUIDv7 idempotency.
                                        let _ = n.propose_quorum(&subj, rec);
                                    }
                                }
                                Err(mpsc::RecvTimeoutError::Timeout) => {}
                                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                    })?;
                threads.push(ack_handle);
            }

            let compact_node = Arc::downgrade(node);
            let compact_shut = Arc::clone(&shutdown_flag);
            let compact_handle = thread::Builder::new()
                .name("zro-raft-compact".to_owned())
                .spawn(move || {
                    while !compact_shut.load(Ordering::Relaxed) {
                        match compact_rx.recv_timeout(Duration::from_millis(25)) {
                            Ok((pid, applied_idx, snap_bytes)) => {
                                if let Some(n) = compact_node.upgrade()
                                    && let Err(err) =
                                        n.compact_partition(pid, applied_idx, snap_bytes)
                                {
                                    eprintln!(
                                        "[zrod] Raft snapshot compaction failed p={pid} idx={applied_idx}: {err}"
                                    );
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                })?;
            threads.push(compact_handle);
        }

        Ok(BrokerHandle {
            local_addr: actual_addr,
            backend_name,
            shards: num_shards,
            cluster,
            control,
            stream_archive,
            metrics,
            health,
            shutdown_flag,
            wakers,
            threads,
        })
    }
}
