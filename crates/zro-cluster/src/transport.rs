use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::topology::{ClusterPeer, NodeId};
use crate::wire::{MAX_RPC_FRAME_LEN, RaftRpc};

const OUTBOUND_QUEUE_CAP: usize = 512;
const MAX_INBOUND_CONNS: usize = 256;
const MAX_BATCH_RETRIES: usize = 3;
/// Absolute wall-clock budget for reading ONE complete RPC frame off an inbound peer
/// connection (rt#8). Without it, a connection that trickles or withholds frame bytes would
/// occupy one of the `MAX_INBOUND_CONNS` slots forever — 256 such sockets permanently starve
/// all legitimate Raft peers.
const FRAME_READ_BUDGET: Duration = Duration::from_secs(10);

/// Built-in Jepsen-style network fault injector for deterministic partition & split-brain testing.
#[derive(Default)]
pub struct FaultInjector {
    isolated: AtomicBool,
    blocked_peers: Mutex<FxHashSet<NodeId>>,
}

impl FaultInjector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Isolate this node completely from all cluster peers (simulates full `iptables DROP`).
    pub fn set_isolated(&self, isolated: bool) {
        self.isolated.store(isolated, Ordering::SeqCst);
    }

    /// Drop all Raft traffic to/from a specific peer node.
    pub fn block_peer(&self, peer_id: NodeId, blocked: bool) {
        let mut set = self.blocked_peers.lock().unwrap_or_else(|e| e.into_inner());
        if blocked {
            set.insert(peer_id);
        } else {
            set.remove(&peer_id);
        }
    }

    #[inline]
    pub fn should_drop(&self, peer_id: NodeId) -> bool {
        if self.isolated.load(Ordering::Relaxed) {
            return true;
        }
        self.blocked_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&peer_id)
    }
}

/// Persistent `TCP_NODELAY` multiplexed peer transport for Multi-Raft RPCs.
pub(crate) struct PeerTransport {
    self_id: NodeId,
    peer_senders: FxHashMap<NodeId, SyncSender<Vec<u8>>>,
    known_peers: Arc<RwLock<FxHashSet<NodeId>>>,
    raft_secret: Option<Arc<Vec<u8>>>,
    faults: Arc<FaultInjector>,
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    rx_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl PeerTransport {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start<F>(
        self_id: NodeId,
        listen_addr: &str,
        peers: &[ClusterPeer],
        raft_secret: Option<Vec<u8>>,
        on_rpc: F,
        faults: Arc<FaultInjector>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<Self>
    where
        F: Fn(NodeId, RaftRpc) -> bool + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(listen_addr)?;
        listener.set_nonblocking(true)?;

        let secret_arc = raft_secret.map(Arc::new);
        let known_peers: Arc<RwLock<FxHashSet<NodeId>>> = Arc::new(RwLock::new(
            peers
                .iter()
                .map(|p| p.node_id)
                .filter(|&id| id != self_id)
                .collect(),
        ));
        let on_rpc = Arc::new(on_rpc);
        let rx_handles: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));

        let mut threads = Vec::new();

        // Inbound accept thread
        {
            let on_rpc_cl = Arc::clone(&on_rpc);
            let faults_cl = Arc::clone(&faults);
            let shut = Arc::clone(&shutdown);
            let secret_cl = secret_arc.clone();
            let known_cl = Arc::clone(&known_peers);
            let rx_handles_cl = Arc::clone(&rx_handles);

            threads.push(
                thread::Builder::new()
                    .name(format!("zro-raft-accept-{self_id}"))
                    .spawn(move || {
                        while !shut.load(Ordering::Relaxed) {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    // Prune finished rx threads and cap concurrent inbound sockets.
                                    let mut handles =
                                        rx_handles_cl.lock().unwrap_or_else(|e| e.into_inner());
                                    handles.retain(|h| !h.is_finished());
                                    if handles.len() >= MAX_INBOUND_CONNS {
                                        drop(stream);
                                        continue;
                                    }

                                    let _ = stream.set_nodelay(true);
                                    let _ = stream.set_nonblocking(false);
                                    let _ =
                                        stream.set_read_timeout(Some(Duration::from_millis(50)));
                                    let cb = Arc::clone(&on_rpc_cl);
                                    let faults_c = Arc::clone(&faults_cl);
                                    let shut_c = Arc::clone(&shut);
                                    let sec_c = secret_cl.clone();
                                    let known_c = Arc::clone(&known_cl);
                                    if let Ok(h) = thread::Builder::new()
                                        .name(format!("zro-raft-rx-{self_id}"))
                                        .spawn(move || {
                                            read_peer_stream(
                                                stream,
                                                &*cb,
                                                sec_c.as_deref().map(Vec::as_slice),
                                                &known_c,
                                                &faults_c,
                                                &shut_c,
                                                FRAME_READ_BUDGET,
                                            );
                                        })
                                    {
                                        handles.push(h);
                                    }
                                }
                                Err(e)
                                    if e.kind() == io::ErrorKind::WouldBlock
                                        || e.kind() == io::ErrorKind::Interrupted =>
                                {
                                    thread::sleep(Duration::from_millis(5));
                                }
                                Err(_) => {
                                    // Transient accept error (e.g. EMFILE) — brief backoff, don't die.
                                    thread::sleep(Duration::from_millis(10));
                                }
                            }
                        }
                    })?,
            );
        }

        // Dedicated persistent outbound sender thread per peer (bounded queue + DNS + retry!)
        let mut peer_senders = FxHashMap::default();
        for peer in peers {
            if peer.node_id == self_id {
                continue;
            }
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(OUTBOUND_QUEUE_CAP);
            peer_senders.insert(peer.node_id, tx);

            let peer_id = peer.node_id;
            let addr = peer.raft_addr.clone();
            let faults_cl = Arc::clone(&faults);
            let shut = Arc::clone(&shutdown);

            threads.push(
                thread::Builder::new()
                    .name(format!("zro-raft-tx-{self_id}-to-{peer_id}"))
                    .spawn(move || {
                        run_peer_sender(peer_id, addr, rx, faults_cl, shut);
                    })?,
            );
        }

        Ok(Self {
            self_id,
            peer_senders,
            known_peers,
            raft_secret: secret_arc,
            faults,
            shutdown,
            threads,
            rx_handles,
        })
    }

    /// Dynamically register a new cluster peer (voter or learner) without restarting the node.
    pub(crate) fn add_peer(&mut self, peer: &ClusterPeer) {
        if peer.node_id == self.self_id {
            return;
        }
        {
            let mut guard = self.known_peers.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(peer.node_id);
        }
        if self.peer_senders.contains_key(&peer.node_id) {
            return;
        }
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(OUTBOUND_QUEUE_CAP);
        self.peer_senders.insert(peer.node_id, tx);

        let self_id = self.self_id;
        let peer_id = peer.node_id;
        let addr = peer.raft_addr.clone();
        let faults_cl = Arc::clone(&self.faults);
        let shut = Arc::clone(&self.shutdown);
        if let Ok(h) = thread::Builder::new()
            .name(format!("zro-raft-tx-{self_id}-to-{peer_id}"))
            .spawn(move || {
                run_peer_sender(peer_id, addr, rx, faults_cl, shut);
            })
        {
            self.threads.push(h);
        }
    }

    /// Dynamically remove a cluster peer and close its outbound sender queue.
    pub(crate) fn remove_peer(&mut self, node_id: NodeId) {
        {
            let mut guard = self.known_peers.write().unwrap_or_else(|e| e.into_inner());
            guard.remove(&node_id);
        }
        self.peer_senders.remove(&node_id);
    }

    #[inline]
    pub(crate) fn send(&self, target: NodeId, rpc: &RaftRpc) {
        if self.faults.should_drop(target) {
            return;
        }
        if let Some(tx) = self.peer_senders.get(&target) {
            let mut buf = Vec::with_capacity(96);
            rpc.encode_envelope(
                self.self_id,
                self.raft_secret.as_deref().map(Vec::as_slice),
                &mut buf,
            );
            // Non-blocking bounded send: if peer queue is saturated, drop and let Raft retransmit.
            let _ = tx.try_send(buf);
        }
    }

    pub(crate) fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.peer_senders.clear();
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
        let rx_list: Vec<JoinHandle<()>> = {
            let mut guard = self.rx_handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in rx_list {
            let _ = h.join();
        }
    }
}

fn connect_peer(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let addrs = addr.to_socket_addrs()?;
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses");
    for sa in addrs {
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn run_peer_sender(
    peer_id: NodeId,
    addr: String,
    rx: Receiver<Vec<u8>>,
    faults: Arc<FaultInjector>,
    shutdown: Arc<AtomicBool>,
) {
    let mut conn: Option<TcpStream> = None;
    let mut batch_buf = Vec::with_capacity(64 * 1024);

    while !shutdown.load(Ordering::Relaxed) {
        let first = match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(pkt) => pkt,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        if faults.should_drop(peer_id) {
            conn = None;
            while rx.try_recv().is_ok() {}
            continue;
        }

        batch_buf.clear();
        batch_buf.extend_from_slice(&first);
        // Coalesce additional queued RPCs into one TCP write (up to 64 KiB)
        while batch_buf.len() < 64 * 1024 {
            match rx.try_recv() {
                Ok(pkt) => batch_buf.extend_from_slice(&pkt),
                Err(_) => break,
            }
        }

        // Retry with short backoff instead of silently dropping the coalesced batch on transient errors.
        for attempt in 0..MAX_BATCH_RETRIES {
            if shutdown.load(Ordering::Relaxed) || faults.should_drop(peer_id) {
                conn = None;
                break;
            }
            if conn.is_none()
                && let Ok(s) = connect_peer(&addr, Duration::from_millis(100))
            {
                let _ = s.set_nodelay(true);
                let _ = s.set_write_timeout(Some(Duration::from_millis(150)));
                conn = Some(s);
            }

            if let Some(ref mut s) = conn {
                if s.write_all(&batch_buf).is_ok() {
                    break;
                }
                conn = None;
            }

            if attempt + 1 < MAX_BATCH_RETRIES {
                thread::sleep(Duration::from_millis(15 * (attempt as u64 + 1)));
            }
        }
    }
}

fn read_peer_stream<F>(
    mut stream: TcpStream,
    on_rpc: &F,
    secret: Option<&[u8]>,
    known_peers: &RwLock<FxHashSet<NodeId>>,
    faults: &FaultInjector,
    shutdown: &AtomicBool,
    frame_budget: Duration,
) where
    F: Fn(NodeId, RaftRpc) -> bool,
{
    let mut len_buf = [0u8; 4];
    let mut body = Vec::with_capacity(4096);

    while !shutdown.load(Ordering::Relaxed) {
        // rt#8: absolute per-frame budget. Reset after every complete frame; a connection
        // that cannot deliver a full frame within the budget is closed.
        let deadline = Instant::now() + frame_budget;
        match read_exact_or_timeout(&mut stream, &mut len_buf, shutdown, deadline) {
            Ok(true) => {}
            Ok(false) | Err(_) => break,
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_RPC_FRAME_LEN {
            break;
        }
        body.resize(len, 0);
        match read_exact_or_timeout(&mut stream, &mut body, shutdown, deadline) {
            Ok(true) => {}
            _ => break,
        }
        match RaftRpc::decode_frame(&body, secret) {
            Ok((from, rpc)) => {
                // Reject unknown / spoofed peer IDs immediately (rt#8).
                if !known_peers
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&from)
                {
                    break;
                }
                if faults.should_drop(from) {
                    continue;
                }
                if !on_rpc(from, rpc) {
                    break;
                }
            }
            Err(_) => {
                // Invalid framing or failed HMAC authentication -> close connection!
                break;
            }
        }
    }
}

fn read_exact_or_timeout(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    shutdown: &AtomicBool,
    deadline: Instant,
) -> io::Result<bool> {
    while !buf.is_empty() {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(false);
        }
        match stream.read(buf) {
            Ok(0) => return Ok(false),
            Ok(n) => buf = &mut buf[n..],
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                // Slow or silent peer: give up on this frame once the budget is spent.
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_peer_resolves_dns_hostname_without_panic() {
        // rt#21 regression: DNS hostnames like "localhost:<port>" must resolve via ToSocketAddrs
        // instead of panicking in `addr.parse().unwrap()`.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let host_addr = format!("localhost:{port}");
        let stream = connect_peer(&host_addr, Duration::from_millis(500));
        assert!(stream.is_ok(), "localhost DNS resolution must succeed");

        // Unresolvable / invalid hostname returns Err cleanly without panic
        let bad = connect_peer("not a valid host:::99999", Duration::from_millis(100));
        assert!(bad.is_err());
    }

    #[test]
    fn slowloris_partial_frame_connection_is_closed_within_budget() {
        // rt#8 regression: an inbound connection that announces a frame but then withholds
        // (or trickles) the body must be closed once the per-frame read budget is spent,
        // instead of occupying one of MAX_INBOUND_CONNS inbound slots forever.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        let acc = Arc::clone(&accepted);
        thread::spawn(move || {
            if let Ok((s, _)) = listener.accept() {
                *acc.lock().unwrap() = Some(s);
            }
        });

        let mut attacker = TcpStream::connect(addr).unwrap();
        // Announce a 1000-byte frame but never send the body.
        attacker.write_all(&1000u32.to_le_bytes()).unwrap();
        attacker.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while accepted.lock().unwrap().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let stream = accepted.lock().unwrap().take().expect("peer accepted");
        // read_exact_or_timeout relies on the socket read timeout to poll the budget.
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let known: RwLock<FxHashSet<NodeId>> = RwLock::new([2u32].into_iter().collect());
        let faults = FaultInjector::new();
        let shutdown = AtomicBool::new(false);
        let cb = |_from: NodeId, _rpc: RaftRpc| true;
        let reader = thread::spawn(move || {
            read_peer_stream(
                stream,
                &cb,
                None,
                &known,
                &faults,
                &shutdown,
                Duration::from_millis(150),
            );
        });

        // With the budget the reader gives up promptly; without it, it spins forever.
        let watchdog = Instant::now() + Duration::from_secs(2);
        while !reader.is_finished() && Instant::now() < watchdog {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            reader.is_finished(),
            "reader must give up on the stalled frame after the budget"
        );
        reader.join().unwrap();

        // The attacker side observes the connection being closed (EOF).
        attacker
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut b = [0u8; 1];
        assert_eq!(
            attacker.read(&mut b).unwrap(),
            0,
            "connection must be closed after the frame budget expires"
        );
    }
}
