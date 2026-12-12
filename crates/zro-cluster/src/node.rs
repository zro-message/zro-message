use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustc_hash::{FxHashMap, FxHashSet};
use zro_storage::{ConfigChangeType, WalRecord};

use crate::raft::{PartitionRaft, RaftRole, RaftTimings};
use crate::storage::{
    CompactPartitionView, PersistOp, RaftSnapshot, RaftStore, RecoveredPartitionState,
};
use crate::topology::{ClusterPeer, NodeId, PartitionId, TopologySnapshot, partition_for_subject};
use crate::transport::{FaultInjector, PeerTransport};
use crate::wire::{PartitionHeartbeat, RaftRpc};
use crate::{ClusterError, Result};

/// Maximum events drained per Multi-Raft loop iteration so ticks/heartbeats/WAL flushes are never starved.
const MAX_EVENTS_PER_BATCH: usize = 256;

/// Callback invoked whenever a partition commits a `WalRecord` (`is_leader == false` on Followers).
pub type CommitCallback = Arc<dyn Fn(PartitionId, WalRecord, bool) + Send + Sync>;

/// Callback invoked whenever a partition commits a `WalRecord`, including the entry's Raft
/// log index (`is_leader == false` on Followers).
///
/// The log index is REQUIRED to drive Raft log compaction: snapshot the state machine and
/// call [`ClusterNode::compact_partition`] with the highest index already applied (`rt#11`).
/// When both this and [`ClusterOptions::on_commit`] are set, only this one is invoked.
pub type CommitIndexCallback = Arc<dyn Fn(PartitionId, u64, WalRecord, bool) + Send + Sync>;

/// Callback invoked when a follower installs a full state-machine snapshot via `InstallSnapshot`.
pub type SnapshotCallback = Arc<dyn Fn(PartitionId, RaftSnapshot) + Send + Sync>;

/// Configuration for starting a Fixed-K Sharded Multi-Raft [`ClusterNode`].
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub self_id: NodeId,
    pub peers: Vec<ClusterPeer>,
    /// Fixed number of Partition Raft Groups (`K`). Thousands of queues multiplex onto `K`!
    pub num_partitions: u16,
    /// Optional persistence directory for Raft state (`<data_dir>/raft-state/`).
    pub data_dir: Option<PathBuf>,
    pub wal_sync: bool,
    pub timings: RaftTimings,
}

impl ClusterConfig {
    pub fn self_peer(&self) -> Option<&ClusterPeer> {
        self.peers.iter().find(|p| p.node_id == self.self_id)
    }

    /// Validate cluster peers and Raft timing invariants.
    pub fn validate(&self) -> Result<()> {
        if self.self_id == 0 {
            return Err(ClusterError::InvalidConfig("self_id must be >= 1".into()));
        }
        if self.peers.is_empty() {
            return Err(ClusterError::InvalidConfig(
                "peers must not be empty".into(),
            ));
        }
        let mut seen = FxHashSet::default();
        let mut found_self = false;
        for p in &self.peers {
            if p.node_id == 0 {
                return Err(ClusterError::InvalidConfig(
                    "peer node_id must be >= 1".into(),
                ));
            }
            if !seen.insert(p.node_id) {
                return Err(ClusterError::InvalidConfig(format!(
                    "duplicate node_id {} in peers",
                    p.node_id
                )));
            }
            if p.node_id == self.self_id {
                found_self = true;
            }
        }
        if !found_self {
            return Err(ClusterError::InvalidConfig(
                "self_id missing from peers".into(),
            ));
        }
        self.timings
            .validate()
            .map_err(ClusterError::InvalidConfig)?;
        Ok(())
    }
}

/// Extended startup options for [`ClusterNode::start_with_options`], supporting optional
/// HMAC-SHA256 peer authentication and snapshot install callbacks without breaking
/// existing [`ClusterConfig`] initializers.
#[derive(Clone)]
pub struct ClusterOptions {
    pub config: ClusterConfig,
    /// Optional shared secret for HMAC-SHA256 authentication on the inter-node Raft port.
    pub raft_secret: Option<String>,
    pub on_commit: Option<CommitCallback>,
    /// Indexed commit callback (receives the entry's Raft log index). Preferred over
    /// `on_commit` when set; required to drive log compaction (`rt#11`).
    pub on_commit_indexed: Option<CommitIndexCallback>,
    pub on_snapshot: Option<SnapshotCallback>,
}

/// Durable state recovered from `<data_dir>/raft-state/` for one partition on node startup.
///
/// Downstream runtimes (`zro-runtime`) should call [`ClusterNode::take_recovered_state`]
/// immediately after startup and restore any snapshot followed by replaying `committed_entries`
/// into the partition's owning shard(s).
#[derive(Debug, Clone)]
pub struct RecoveredPartitionData {
    pub partition_id: PartitionId,
    pub snapshot: Option<RaftSnapshot>,
    pub committed_entries: Vec<(u64, WalRecord)>,
    pub last_committed_index: u64,
}

struct ProposalReq {
    partition_id: PartitionId,
    record: WalRecord,
    reply_tx: Sender<Result<u64>>,
}

struct CompactReq {
    partition_id: PartitionId,
    applied_index: u64,
    snapshot_bytes: Vec<u8>,
    reply_tx: Sender<Result<bool>>,
}

struct PendingCommit {
    log_index: u64,
    reply_tx: Sender<Result<u64>>,
}

enum EngineEvent {
    Proposal(ProposalReq),
    Compact(CompactReq),
    PeerRpc(NodeId, RaftRpc),
}

#[inline]
fn monotonic_ms(epoch: Instant) -> u64 {
    // Offset by 1_000 ms so 0 cleanly means "never" in Raft timers/leases.
    1_000u64.saturating_add(epoch.elapsed().as_millis() as u64)
}

/// Live Multi-Raft coordinator managing all `K` Partition Raft Groups on one broker node.
pub struct ClusterNode {
    self_id: NodeId,
    num_partitions: u16,
    peer_client_addrs: FxHashMap<NodeId, String>,
    event_tx: Sender<EngineEvent>,
    topology: Arc<RwLock<TopologySnapshot>>,
    recovered_state: Mutex<Vec<RecoveredPartitionData>>,
    faults: Arc<FaultInjector>,
    /// Set to `false` only when the Multi-Raft engine halted because Raft state could not
    /// be durably persisted (rt#1/rt#21). A node in this state MUST be treated as down.
    health: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ClusterNode {
    pub fn start(config: ClusterConfig, on_commit: Option<CommitCallback>) -> Result<Self> {
        Self::start_with_options(ClusterOptions {
            config,
            raft_secret: None,
            on_commit,
            on_commit_indexed: None,
            on_snapshot: None,
        })
    }

    pub fn start_with_options(opts: ClusterOptions) -> Result<Self> {
        let mut config = opts.config;
        config.validate()?;

        // Deterministically sort peers by node_id so every node agrees on `preferred_idx`!
        config.peers.sort_unstable_by_key(|p| p.node_id);

        let num_partitions = config.num_partitions.max(1);
        let self_peer = config
            .self_peer()
            .ok_or_else(|| ClusterError::InvalidConfig("self_id missing from peers".into()))?
            .clone();

        let all_node_ids: Vec<NodeId> = config.peers.iter().map(|p| p.node_id).collect();
        let peer_client_addrs: FxHashMap<NodeId, String> = config
            .peers
            .iter()
            .map(|p| (p.node_id, p.client_addr.clone()))
            .collect();

        let nodes_vec: Vec<(NodeId, String)> = config
            .peers
            .iter()
            .map(|p| (p.node_id, p.client_addr.clone()))
            .collect();

        // Open durable RaftStore and recover ALL partitions' hard state, log, commit_index, & snapshots!
        let (store, recovered_raw) = if let Some(ref dir) = config.data_dir {
            let (s, states) =
                RaftStore::open(dir.join("raft-state"), num_partitions, config.wal_sync)
                    .map_err(|e| ClusterError::Storage(e.to_string()))?;
            (Some(s), states)
        } else {
            let empty = (0..num_partitions)
                .map(RecoveredPartitionState::empty)
                .collect();
            (None, empty)
        };

        // Extract recovered snapshots & committed WalRecords for zro-runtime replay.
        let recovered_data: Vec<RecoveredPartitionData> = recovered_raw
            .iter()
            .map(|st| {
                let mut committed_entries = Vec::new();
                for entry in &st.log {
                    if entry.index <= st.commit_index
                        && !entry.data.is_empty()
                        && let Ok((rec, _)) = WalRecord::decode(&entry.data)
                    {
                        committed_entries.push((entry.index, rec));
                    }
                }
                RecoveredPartitionData {
                    partition_id: st.partition_id,
                    snapshot: st.snapshot.clone(),
                    committed_entries,
                    last_committed_index: st.commit_index,
                }
            })
            .collect();

        let initial_snap = TopologySnapshot {
            self_node_id: config.self_id,
            num_partitions,
            nodes: nodes_vec.clone(),
            partitions: recovered_raw
                .iter()
                .map(|st| (st.partition_id, 0, st.current_term))
                .collect(),
        };
        let topology = Arc::new(RwLock::new(initial_snap));
        let faults = Arc::new(FaultInjector::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let health = Arc::new(AtomicBool::new(true));

        let (ev_tx, ev_rx) = mpsc::channel::<EngineEvent>();
        let ev_tx_for_net = ev_tx.clone();

        let secret_bytes = opts
            .raft_secret
            .filter(|s| !s.is_empty())
            .map(String::into_bytes);

        let transport = PeerTransport::start(
            config.self_id,
            &self_peer.raft_addr,
            &config.peers,
            secret_bytes,
            move |from, rpc| ev_tx_for_net.send(EngineEvent::PeerRpc(from, rpc)).is_ok(),
            Arc::clone(&faults),
            Arc::clone(&shutdown),
        )
        .map_err(|e| ClusterError::Storage(e.to_string()))?;

        let topo_cl = Arc::clone(&topology);
        let shut_cl = Arc::clone(&shutdown);
        let health_cl = Arc::clone(&health);
        let self_id = config.self_id;
        let timings = config.timings;
        let peer_addrs_cl = peer_client_addrs.clone();
        let on_commit = opts.on_commit;
        let on_commit_indexed = opts.on_commit_indexed;
        let on_snapshot = opts.on_snapshot;

        let handle = thread::Builder::new()
            .name(format!("zro-multiraft-{self_id}"))
            .spawn(move || {
                run_multiraft_loop(
                    self_id,
                    &all_node_ids,
                    num_partitions,
                    nodes_vec,
                    peer_addrs_cl,
                    timings,
                    store,
                    recovered_raw,
                    transport,
                    ev_rx,
                    topo_cl,
                    shut_cl,
                    health_cl,
                    on_commit,
                    on_commit_indexed,
                    on_snapshot,
                );
            })
            .map_err(|e| ClusterError::Storage(e.to_string()))?;

        Ok(Self {
            self_id,
            num_partitions,
            peer_client_addrs,
            event_tx: ev_tx,
            topology,
            recovered_state: Mutex::new(recovered_data),
            faults,
            health,
            shutdown,
            handle: Some(handle),
        })
    }

    #[inline]
    pub fn self_id(&self) -> NodeId {
        self.self_id
    }

    #[inline]
    pub fn num_partitions(&self) -> u16 {
        self.num_partitions
    }

    #[inline]
    pub fn partition_for(&self, subject: &str) -> PartitionId {
        partition_for_subject(subject, self.num_partitions)
    }

    pub fn topology(&self) -> TopologySnapshot {
        self.topology
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Take all partition snapshots and committed `WalRecord`s recovered from durable Raft
    /// storage on startup. Call once right after `ClusterNode::start*` to restore runtime state.
    pub fn take_recovered_state(&self) -> Vec<RecoveredPartitionData> {
        let mut guard = self
            .recovered_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    pub fn fault_injector(&self) -> Arc<FaultInjector> {
        Arc::clone(&self.faults)
    }

    pub fn peer_client_addr(&self, node_id: NodeId) -> Option<&str> {
        self.peer_client_addrs.get(&node_id).map(String::as_str)
    }

    /// Propose a `WalRecord` into the Raft Partition Group owning `subject` and wait for
    /// majority quorum commit (`RF=3` -> 2/3 nodes durably persisted!).
    pub fn propose_quorum(&self, subject: &str, record: WalRecord) -> Result<u64> {
        let partition_id = self.partition_for(subject);
        self.propose_to_partition(partition_id, record)
    }

    pub fn propose_to_partition(
        &self,
        partition_id: PartitionId,
        record: WalRecord,
    ) -> Result<u64> {
        let reply_rx = self.propose_to_partition_async(partition_id, record)?;
        match reply_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ClusterError::QuorumTimeout),
            // The engine thread exited (e.g. halted after unrecoverable persistence
            // failures) — report shutdown, not a misleading quorum timeout.
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ClusterError::Shutdown),
        }
    }

    /// Non-blocking variant of [`Self::propose_to_partition`]: queues the proposal onto the
    /// Multi-Raft engine and immediately returns the reply channel (`Ok(log_index)` once a
    /// majority durably persisted it).
    ///
    /// This exists so CPU-pinned caller threads (e.g. `zro-runtime` shard reactors) are never
    /// parked inside the Raft engine for up to 3s; park the *client reply* on the returned
    /// receiver instead (rt#6).
    pub fn propose_to_partition_async(
        &self,
        partition_id: PartitionId,
        record: WalRecord,
    ) -> Result<Receiver<Result<u64>>> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.event_tx
            .send(EngineEvent::Proposal(ProposalReq {
                partition_id,
                record,
                reply_tx,
            }))
            .map_err(|_| ClusterError::Shutdown)?;
        Ok(reply_rx)
    }

    /// Propose a single-server Raft membership change (Ongaro §4.1) on one partition.
    pub fn propose_config_change(
        &self,
        partition_id: PartitionId,
        change_type: ConfigChangeType,
        peer: ClusterPeer,
        timeout: Duration,
    ) -> Result<u64> {
        let rec = WalRecord::ConfigChange {
            change_type,
            node_id: peer.node_id,
            client_addr: peer.client_addr,
            raft_addr: peer.raft_addr,
        };
        let rx = self.propose_to_partition_async(partition_id, rec)?;
        rx.recv_timeout(timeout)
            .map_err(|_| ClusterError::QuorumTimeout)?
    }

    /// Add (or promote) a peer across all partitions owned by this node's Raft leaders.
    /// Set `as_learner = true` to stage a non-voting learner before promoting to voter.
    pub fn add_peer(&self, peer: ClusterPeer, as_learner: bool, timeout: Duration) -> Result<()> {
        if peer.node_id == 0 {
            return Err(ClusterError::InvalidConfig(
                "peer node_id must be >= 1".into(),
            ));
        }
        let change_type = if as_learner {
            ConfigChangeType::AddLearner
        } else {
            ConfigChangeType::AddVoter
        };
        for pid in 0..self.num_partitions {
            self.propose_config_change(pid, change_type, peer.clone(), timeout)?;
        }
        Ok(())
    }

    /// Remove a peer across all partitions owned by this node's Raft leaders.
    pub fn remove_peer(&self, node_id: NodeId, timeout: Duration) -> Result<()> {
        if node_id == 0 {
            return Err(ClusterError::InvalidConfig(
                "peer node_id must be >= 1".into(),
            ));
        }
        let peer = ClusterPeer {
            node_id,
            client_addr: String::new(),
            raft_addr: String::new(),
        };
        for pid in 0..self.num_partitions {
            self.propose_config_change(pid, ConfigChangeType::RemoveVoter, peer.clone(), timeout)?;
        }
        Ok(())
    }

    /// Returns `false` once the Multi-Raft engine halted because Raft state could not be
    /// durably persisted (rt#1/rt#21). A `false` node must be treated as DOWN: it no longer
    /// replicates, commits, or acknowledges anything, and all proposals fail.
    /// Stays `true` across a deliberate [`Self::shutdown`].
    #[inline]
    pub fn is_healthy(&self) -> bool {
        self.health.load(Ordering::SeqCst)
    }

    /// Compact the Raft log prefix for `partition_id` up to `applied_index` and durably
    /// persist `snapshot_bytes` so lagging followers can catch up via `InstallSnapshot`.
    pub fn compact_partition(
        &self,
        partition_id: PartitionId,
        applied_index: u64,
        snapshot_bytes: Vec<u8>,
    ) -> Result<bool> {
        let (reply_tx, reply_rx) = mpsc::channel();
        self.event_tx
            .send(EngineEvent::Compact(CompactReq {
                partition_id,
                applied_index,
                snapshot_bytes,
                reply_tx,
            }))
            .map_err(|_| ClusterError::Shutdown)?;

        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| ClusterError::QuorumTimeout)?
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

impl Drop for ClusterNode {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn not_leader_err(
    partition_id: PartitionId,
    self_id: NodeId,
    p: &PartitionRaft,
    peer_client_addrs: &FxHashMap<NodeId, String>,
) -> ClusterError {
    // rt#24: NEVER redirect a client back to `self_id`!
    let leader_id = p.leader_id.filter(|&id| id != self_id);
    let leader_addr = leader_id.and_then(|id| peer_client_addrs.get(&id).cloned());
    ClusterError::NotLeader {
        partition_id,
        leader_id,
        leader_addr,
    }
}

/// Consecutive failed Raft-WAL persistence passes tolerated before the engine halts
/// (rt#1/rt#21): a node that cannot durably persist its state MUST NOT answer RPCs.
const MAX_CONSECUTIVE_PERSIST_FAILURES: u32 = 3;
/// Hard cap on re-queued (failed, not yet durable) `PersistOp` bytes before halting.
const MAX_PERSIST_RETRY_BYTES: u64 = 128 * 1024 * 1024;
/// Backoff between `RaftStore::compact_wal` retries after a reclamation failure (rt#21).
const COMPACT_WAL_RETRY_BACKOFF_MS: u64 = 500;

#[inline]
fn persist_op_bytes(op: &PersistOp) -> u64 {
    match op {
        PersistOp::LogAppend { entry, .. } => 38 + entry.data.len() as u64,
        PersistOp::InstallSnapshot { snapshot, .. } => 18 + snapshot.data.len() as u64,
        PersistOp::HardState { .. }
        | PersistOp::LogTruncate { .. }
        | PersistOp::CommitAdvance { .. } => 24,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_multiraft_loop(
    self_id: NodeId,
    all_node_ids: &[NodeId],
    num_partitions: u16,
    mut nodes_vec: Vec<(NodeId, String)>,
    mut peer_client_addrs: FxHashMap<NodeId, String>,
    timings: RaftTimings,
    mut store: Option<RaftStore>,
    recovered_raw: Vec<RecoveredPartitionState>,
    mut transport: PeerTransport,
    ev_rx: Receiver<EngineEvent>,
    topology: Arc<RwLock<TopologySnapshot>>,
    shutdown: Arc<AtomicBool>,
    health: Arc<AtomicBool>,
    on_commit: Option<CommitCallback>,
    on_commit_indexed: Option<CommitIndexCallback>,
    on_snapshot: Option<SnapshotCallback>,
) {
    let epoch = Instant::now();
    let start_ms = monotonic_ms(epoch);

    let mut partitions: Vec<PartitionRaft> = recovered_raw
        .into_iter()
        .map(|rec| PartitionRaft::from_recovered(rec, self_id, all_node_ids, start_ms, timings))
        .collect();
    // Replay any committed ConfigChange entries from recovered Raft logs so dynamic membership
    // survives full node restarts.
    for p in &mut partitions {
        let committed_configs: Vec<(ConfigChangeType, NodeId, String, String)> = p
            .log_entries()
            .iter()
            .filter(|e| e.index <= p.commit_index && !e.data.is_empty())
            .filter_map(|e| WalRecord::decode(&e.data).ok().map(|(r, _)| r))
            .filter_map(|r| match r {
                WalRecord::ConfigChange {
                    change_type,
                    node_id,
                    client_addr,
                    raft_addr,
                } => Some((change_type, node_id, client_addr, raft_addr)),
                _ => None,
            })
            .collect();
        for (change_type, node_id, client_addr, raft_addr) in committed_configs {
            p.apply_membership_change(change_type, node_id, start_ms);
            match change_type {
                ConfigChangeType::AddLearner | ConfigChangeType::AddVoter => {
                    if !raft_addr.is_empty() {
                        transport.add_peer(&ClusterPeer {
                            node_id,
                            client_addr: client_addr.clone(),
                            raft_addr,
                        });
                    }
                    if !client_addr.is_empty() {
                        peer_client_addrs.insert(node_id, client_addr.clone());
                        if !nodes_vec.iter().any(|(id, _)| *id == node_id) {
                            nodes_vec.push((node_id, client_addr));
                            nodes_vec.sort_by_key(|(id, _)| *id);
                        }
                    }
                }
                ConfigChangeType::RemoveVoter => {
                    peer_client_addrs.remove(&node_id);
                    nodes_vec.retain(|(id, _)| *id != node_id);
                }
            }
        }
    }
    let mut pending: Vec<Vec<PendingCommit>> = (0..num_partitions).map(|_| Vec::new()).collect();

    // Persist any initial single-node boot hard-state/no-op ops. Failures are NOT dropped:
    // the ops are handed to the persistence barrier below, which retries them and halts the
    // engine if they cannot be made durable (rt#1/rt#21).
    let mut retry_ops: Vec<PersistOp> = Vec::new();
    if store.is_some() {
        for p in &mut partitions {
            retry_ops.extend(p.take_persist_ops());
        }
    } else {
        for p in &mut partitions {
            let _ = p.take_persist_ops();
        }
    }
    let mut retry_bytes: u64 = retry_ops.iter().map(persist_op_bytes).sum();
    let mut persist_failures: u32 = 0;

    // rt#11/rt#21: WAL segment reclamation is retried with backoff until it succeeds.
    let mut compact_wal_pending = false;
    let mut compact_wal_retry_at_ms: Option<u64> = None;

    let mut out_rpcs: Vec<(NodeId, RaftRpc)> = Vec::with_capacity(128);
    let mut out_hbs: Vec<(NodeId, PartitionHeartbeat)> = Vec::with_capacity(128);
    let mut hb_grouped: FxHashMap<NodeId, Vec<PartitionHeartbeat>> = FxHashMap::default();
    let mut persist_ops: Vec<PersistOp> = Vec::with_capacity(128);
    let mut compact_replies: Vec<(Sender<Result<bool>>, Result<bool>)> = Vec::new();
    let mut last_tick_ms = start_ms;
    let mut last_topo_publish_ms = 0u64;

    while !shutdown.load(Ordering::Relaxed) {
        let first = match ev_rx.recv_timeout(Duration::from_millis(5)) {
            Ok(ev) => Some(ev),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let now = monotonic_ms(epoch);

        let handle_ev = |ev: EngineEvent,
                         partitions: &mut [PartitionRaft],
                         pending: &mut [Vec<PendingCommit>],
                         out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
                         compact_replies: &mut Vec<(Sender<Result<bool>>, Result<bool>)>,
                         compact_wal_pending: &mut bool| {
            match ev {
                EngineEvent::PeerRpc(from, rpc) => match rpc {
                    RaftRpc::HeartbeatBatch(hbs) => {
                        for hb in hbs {
                            if let Some(p) = partitions.get_mut(hb.partition_id as usize) {
                                p.handle_heartbeat(from, hb, now, out_rpcs);
                            }
                        }
                    }
                    other => {
                        let pid = rpc_partition_id(&other);
                        if let Some(p) = partitions.get_mut(pid as usize) {
                            p.handle_rpc(from, other, now, out_rpcs);
                        }
                    }
                },
                EngineEvent::Proposal(req) => {
                    let pid = req.partition_id as usize;
                    if let Some(p) = partitions.get_mut(pid) {
                        if !p.is_valid_leader(now) {
                            let err =
                                not_leader_err(req.partition_id, self_id, p, &peer_client_addrs);
                            let _ = req.reply_tx.send(Err(err));
                            return;
                        }
                        let mut encoded = Vec::with_capacity(128);
                        // rt#2/rt#8: encode WITHOUT panicking — an oversized record must
                        // fail the proposal, never kill the Multi-Raft engine thread.
                        if let Err(e) = req.record.try_encode_into(&mut encoded) {
                            let _ = req
                                .reply_tx
                                .send(Err(ClusterError::InvalidRecord(e.to_string())));
                            return;
                        }
                        if let Some(log_index) = p.propose(encoded, now, out_rpcs) {
                            pending[pid].push(PendingCommit {
                                log_index,
                                reply_tx: req.reply_tx,
                            });
                        } else {
                            let err =
                                not_leader_err(req.partition_id, self_id, p, &peer_client_addrs);
                            let _ = req.reply_tx.send(Err(err));
                        }
                    } else {
                        let _ = req.reply_tx.send(Err(ClusterError::InvalidConfig(format!(
                            "unknown partition_id {}",
                            req.partition_id
                        ))));
                    }
                }
                EngineEvent::Compact(req) => {
                    let pid = req.partition_id as usize;
                    if let Some(p) = partitions.get_mut(pid) {
                        let ok = p.compact_up_to(req.applied_index, req.snapshot_bytes);
                        if ok {
                            *compact_wal_pending = true;
                        }
                        compact_replies.push((req.reply_tx, Ok(ok)));
                    } else {
                        compact_replies.push((
                            req.reply_tx,
                            Err(ClusterError::InvalidConfig(format!(
                                "unknown partition_id {}",
                                req.partition_id
                            ))),
                        ));
                    }
                }
            }
        };

        if let Some(ev) = first {
            handle_ev(
                ev,
                &mut partitions,
                &mut pending,
                &mut out_rpcs,
                &mut compact_replies,
                &mut compact_wal_pending,
            );
        }
        // rt#21: Bounded event batch so continuous load never starves ticks/heartbeats/WAL flushes!
        let mut drained = 1usize;
        while drained < MAX_EVENTS_PER_BATCH {
            match ev_rx.try_recv() {
                Ok(ev) => {
                    drained += 1;
                    handle_ev(
                        ev,
                        &mut partitions,
                        &mut pending,
                        &mut out_rpcs,
                        &mut compact_replies,
                        &mut compact_wal_pending,
                    );
                }
                Err(_) => break,
            }
        }

        // Periodic Multi-Raft tick (every 5ms)
        if now.saturating_sub(last_tick_ms) >= 5 {
            last_tick_ms = now;
            for p in &mut partitions {
                p.tick(now, &mut out_rpcs, &mut out_hbs);
            }
        }

        // rt#1: DURABLE PERSISTENCE BARRIER!
        // Collect ALL hard-state, log-truncate, log-append, commit-advance, and snapshot ops
        // and fsync them BEFORE sending ANY VoteResp / AppendResp / AppendReq / Heartbeat!
        // Failed ops are re-queued (older ops first) and retried; a node that cannot persist
        // must never let a response leave the process (durability before acknowledgement).
        persist_ops.clear();
        for p in &mut partitions {
            persist_ops.extend(p.take_persist_ops());
        }
        if !retry_ops.is_empty() {
            let mut batch = std::mem::take(&mut retry_ops);
            batch.append(&mut persist_ops);
            persist_ops = batch;
            retry_bytes = 0;
        }

        let persist_err = if let Some(ref mut st) = store {
            st.apply_and_sync(&persist_ops).err()
        } else {
            None
        };

        if let Some(io_err) = persist_err {
            persist_failures += 1;
            let batch_bytes = retry_bytes + persist_ops.iter().map(persist_op_bytes).sum::<u64>();
            if persist_failures >= MAX_CONSECUTIVE_PERSIST_FAILURES
                || batch_bytes > MAX_PERSIST_RETRY_BYTES
            {
                // FAIL LOUDLY (rt#21): halting is the only safe continuation — the node must
                // not keep serving Raft traffic whose state it cannot make durable.
                health.store(false, Ordering::SeqCst);
                let err_msg = io_err.to_string();
                for p_list in &mut pending {
                    for pc in p_list.drain(..) {
                        let _ = pc
                            .reply_tx
                            .send(Err(ClusterError::Storage(err_msg.clone())));
                    }
                }
                for (tx, _) in compact_replies.drain(..) {
                    let _ = tx.send(Err(ClusterError::Storage(err_msg.clone())));
                }
                break;
            }
            // Transient failure: re-queue the whole ordered batch for the next pass and
            // discard all outbound RPCs so nothing is acknowledged before durability.
            out_rpcs.clear();
            out_hbs.clear();
            retry_ops = std::mem::take(&mut persist_ops);
            retry_bytes = batch_bytes;
            continue;
        }

        persist_failures = 0;
        retry_bytes = 0;
        persist_ops.clear();

        // rt#11/rt#21: rewrite the Raft WAL into a fresh compacted segment and reclaim old
        // segments after compaction. Failures are surfaced to the compaction caller and
        // retried with backoff — never silently discarded. (The Raft snapshot itself was
        // already durably persisted by the barrier above, so this is reclamation only.)
        if let Some(ref mut st) = store
            && compact_wal_pending
            && compact_wal_retry_at_ms.is_none_or(|at| now >= at)
        {
            let snap_views: Vec<CompactPartitionView<'_>> = partitions
                .iter()
                .map(|p| CompactPartitionView {
                    partition_id: p.partition_id,
                    current_term: p.current_term,
                    voted_for: p.voted_for,
                    commit_index: p.commit_index,
                    snapshot_index: p.snapshot_index(),
                    entries: p.log_entries(),
                })
                .collect();
            match st.compact_wal(&snap_views) {
                Ok(()) => {
                    compact_wal_pending = false;
                    compact_wal_retry_at_ms = None;
                }
                Err(e) => {
                    compact_wal_retry_at_ms =
                        Some(now.saturating_add(COMPACT_WAL_RETRY_BACKOFF_MS));
                    let err = ClusterError::Storage(e.to_string());
                    for (tx, _) in compact_replies.drain(..) {
                        let _ = tx.send(Err(err.clone()));
                    }
                }
            }
        }

        for (tx, res) in compact_replies.drain(..) {
            let _ = tx.send(res);
        }

        // Send coalesced HeartbeatBatch
        if !out_hbs.is_empty() {
            hb_grouped.clear();
            for (peer, hb) in out_hbs.drain(..) {
                hb_grouped.entry(peer).or_default().push(hb);
            }
            for (peer, list) in hb_grouped.drain() {
                transport.send(peer, &RaftRpc::HeartbeatBatch(list));
            }
        }

        // Send pipelined AppendEntries / Vote / InstallSnapshot RPCs
        for (peer, rpc) in out_rpcs.drain(..) {
            transport.send(peer, &rpc);
        }

        // Apply installed snapshots & newly committed entries, and notify waiting callers!
        let mut committed_callbacks: Vec<(PartitionId, u64, WalRecord, bool)> = Vec::new();
        let mut ready_replies: Vec<(Sender<Result<u64>>, Result<u64>)> = Vec::new();
        let mut pending_config_removals: Vec<NodeId> = Vec::new();
        let mut topo_dirty = false;

        for pid in 0..num_partitions as usize {
            let p = &mut partitions[pid];

            if let Some(snap) = p.take_installed_snapshot()
                && let Some(ref cb) = on_snapshot
            {
                cb(pid as PartitionId, snap);
            }

            if !p.is_valid_leader(now) && !pending[pid].is_empty() {
                let err = not_leader_err(pid as PartitionId, self_id, p, &peer_client_addrs);
                for pc in pending[pid].drain(..) {
                    ready_replies.push((pc.reply_tx, Err(err.clone())));
                }
            }

            let committed = p.drain_committed();
            if !committed.is_empty() {
                let is_leader = p.role == RaftRole::Leader;
                for entry in committed {
                    // Empty data entries are leader no-ops; skip WalRecord decode.
                    if !entry.data.is_empty()
                        && let Ok((rec, _)) = WalRecord::decode(&entry.data)
                    {
                        if let WalRecord::ConfigChange {
                            change_type,
                            node_id,
                            ref client_addr,
                            ref raft_addr,
                        } = rec
                        {
                            p.apply_membership_change(change_type, node_id, now);
                            topo_dirty = true;
                            match change_type {
                                ConfigChangeType::AddLearner | ConfigChangeType::AddVoter => {
                                    if !raft_addr.is_empty() {
                                        transport.add_peer(&ClusterPeer {
                                            node_id,
                                            client_addr: client_addr.clone(),
                                            raft_addr: raft_addr.clone(),
                                        });
                                    }
                                    if !client_addr.is_empty() {
                                        peer_client_addrs.insert(node_id, client_addr.clone());
                                        if let Some(existing) =
                                            nodes_vec.iter_mut().find(|(id, _)| *id == node_id)
                                        {
                                            existing.1 = client_addr.clone();
                                        } else {
                                            nodes_vec.push((node_id, client_addr.clone()));
                                            nodes_vec.sort_by_key(|(id, _)| *id);
                                        }
                                    }
                                }
                                ConfigChangeType::RemoveVoter => {
                                    pending_config_removals.push(node_id);
                                }
                            }
                        }
                        committed_callbacks.push((pid as PartitionId, entry.index, rec, is_leader));
                    }
                }
                let commit_idx = p.commit_index;
                let mut i = 0;
                while i < pending[pid].len() {
                    if pending[pid][i].log_index <= commit_idx {
                        let pc = pending[pid].swap_remove(i);
                        ready_replies.push((pc.reply_tx, Ok(pc.log_index)));
                    } else {
                        i += 1;
                    }
                }
            }
        }

        for removed_id in pending_config_removals {
            let still_present = partitions
                .iter()
                .any(|p| p.peers.contains(&removed_id) || p.learners.contains(&removed_id));
            if !still_present {
                transport.remove_peer(removed_id);
                peer_client_addrs.remove(&removed_id);
                nodes_vec.retain(|(id, _)| *id != removed_id);
            }
        }

        if let Some(ref cb) = on_commit_indexed {
            for (pid, log_index, rec, is_leader) in committed_callbacks {
                cb(pid, log_index, rec, is_leader);
            }
        } else if let Some(ref cb) = on_commit {
            for (pid, _, rec, is_leader) in committed_callbacks {
                cb(pid, rec, is_leader);
            }
        }
        for (tx, res) in ready_replies {
            let _ = tx.send(res);
        }

        // Refresh topology snapshot immediately on membership change or every 20ms.
        if topo_dirty || now.saturating_sub(last_topo_publish_ms) >= 20 {
            last_topo_publish_ms = now;
            let part_rows: Vec<(PartitionId, NodeId, u64)> = partitions
                .iter()
                .map(|p| {
                    let advertised_leader = if p.role == RaftRole::Leader && !p.is_valid_leader(now)
                    {
                        0
                    } else {
                        p.leader_id.unwrap_or(0)
                    };
                    (p.partition_id, advertised_leader, p.current_term)
                })
                .collect();
            let mut guard = topology.write().unwrap_or_else(|e| e.into_inner());
            guard.nodes = nodes_vec.clone();
            guard.partitions = part_rows;
        }
    }

    // Fail any in-flight proposals on shutdown.
    for p_list in &mut pending {
        for pc in p_list.drain(..) {
            let _ = pc.reply_tx.send(Err(ClusterError::Shutdown));
        }
    }

    transport.shutdown();
}

#[inline]
fn rpc_partition_id(rpc: &RaftRpc) -> PartitionId {
    match rpc {
        RaftRpc::PreVoteReq { partition_id, .. }
        | RaftRpc::PreVoteResp { partition_id, .. }
        | RaftRpc::VoteReq { partition_id, .. }
        | RaftRpc::VoteResp { partition_id, .. }
        | RaftRpc::AppendReq { partition_id, .. }
        | RaftRpc::AppendResp { partition_id, .. }
        | RaftRpc::InstallSnapshotReq { partition_id, .. }
        | RaftRpc::InstallSnapshotResp { partition_id, .. } => *partition_id,
        RaftRpc::HeartbeatBatch(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{RaftStore, RecoveredPartitionState};
    use std::time::Instant;

    fn temp_node_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zro-cluster-node-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// Drive `run_multiraft_loop` directly with a single-node (instant-leader) cluster on
    /// partition 0 and a durable store, so persistence failures can be injected via the
    /// store's test hooks.
    fn spawn_loop_with_store(
        store: RaftStore,
        states: Vec<RecoveredPartitionState>,
    ) -> (
        Sender<EngineEvent>,
        Arc<AtomicBool>,
        Arc<AtomicBool>,
        JoinHandle<()>,
    ) {
        let peers = vec![ClusterPeer {
            node_id: 1,
            client_addr: "127.0.0.1:0".into(),
            raft_addr: "127.0.0.1:0".into(),
        }];
        let faults = Arc::new(FaultInjector::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let (ev_tx, ev_rx) = mpsc::channel::<EngineEvent>();
        let transport = PeerTransport::start(
            1,
            "127.0.0.1:0",
            &peers,
            None,
            |_, _| true,
            Arc::clone(&faults),
            Arc::clone(&shutdown),
        )
        .expect("start test transport");
        let topology = Arc::new(RwLock::new(TopologySnapshot {
            self_node_id: 1,
            num_partitions: 1,
            nodes: vec![(1, "127.0.0.1:0".into())],
            partitions: vec![(0, 1, 0)],
        }));
        let health = Arc::new(AtomicBool::new(true));
        let shut_cl = Arc::clone(&shutdown);
        let health_cl = Arc::clone(&health);
        let handle = thread::Builder::new()
            .name("zro-test-multiraft".into())
            .spawn(move || {
                run_multiraft_loop(
                    1,
                    &[1],
                    1,
                    vec![(1, "127.0.0.1:0".into())],
                    FxHashMap::default(),
                    RaftTimings::default(),
                    Some(store),
                    states,
                    transport,
                    ev_rx,
                    topology,
                    shut_cl,
                    health_cl,
                    None,
                    None,
                    None,
                );
            })
            .expect("spawn loop thread");
        (ev_tx, health, shutdown, handle)
    }

    #[test]
    fn transient_persist_failure_retries_ops_to_disk() {
        // rt#1/rt#21 regression: a transient Raft WAL write failure must re-queue the
        // persistence ops until they are durable instead of dropping them forever (which
        // silently left in-RAM Raft state ahead of disk).
        let dir = temp_node_dir("transient-persist");
        let (store, states) = RaftStore::open(dir.clone(), 1, true).expect("open store");
        let hook = store.fail_writes_hook();
        hook.store(2, Ordering::Relaxed); // two consecutive transient failures

        let (_ev_tx, health, shutdown, handle) = spawn_loop_with_store(store, states);
        thread::sleep(Duration::from_millis(300)); // several passes to retry & persist
        assert!(
            health.load(Ordering::SeqCst),
            "transient failures must NOT halt the engine"
        );

        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("loop thread must not panic");

        // The single-node boot hard state + leader no-op MUST be durable on disk.
        let (_, recovered) = RaftStore::open(dir.clone(), 1, true).expect("reopen store");
        assert_eq!(
            recovered[0].current_term, 1,
            "term must survive the transient write failure"
        );
        assert_eq!(recovered[0].voted_for, Some(1));
        assert!(
            !recovered[0].log.is_empty(),
            "leader no-op entry must be persisted"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_persist_failure_halts_engine_loudly() {
        // rt#1/rt#21 regression: when Raft state cannot be made durable the engine must halt
        // (fail loudly) instead of continuing to answer Raft traffic with RAM-only state.
        let dir = temp_node_dir("permanent-persist");
        let (store, states) = RaftStore::open(dir.clone(), 1, true).expect("open store");
        let hook = store.fail_writes_hook();
        hook.store(u64::MAX, Ordering::Relaxed); // never succeeds

        let (ev_tx, health, _shutdown, handle) = spawn_loop_with_store(store, states);
        let deadline = Instant::now() + Duration::from_secs(2);
        while health.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !health.load(Ordering::SeqCst),
            "engine must mark itself unhealthy after persistent failures"
        );
        handle.join().expect("halted loop must join promptly");

        // The engine thread is gone: the event channel is disconnected.
        let (reply_tx, _reply_rx) = mpsc::channel();
        assert!(
            ev_tx
                .send(EngineEvent::Proposal(ProposalReq {
                    partition_id: 0,
                    record: WalRecord::SubjectReg {
                        subject_id: 1,
                        subject: "s".into(),
                    },
                    reply_tx,
                }))
                .is_err(),
            "event channel must be disconnected after halt"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_wal_failure_surfaces_error_and_retries() {
        // rt#21 regression: `compact_wal` I/O errors must reach the compact caller (not be
        // discarded with `let _ =`), and segment reclamation must be retried.
        let dir = temp_node_dir("compact-wal-err");
        let (store, states) = RaftStore::open(dir.clone(), 1, true).expect("open store");
        let hook = store.fail_compact_wal_hook();
        hook.store(1, Ordering::Relaxed); // exactly one compact_wal failure

        let (ev_tx, _health, shutdown, handle) = spawn_loop_with_store(store, states);
        // Let the boot no-op commit + apply first (compact_up_to requires applied <= last_applied).
        thread::sleep(Duration::from_millis(150));

        let (reply_tx, reply_rx) = mpsc::channel();
        ev_tx
            .send(EngineEvent::Compact(CompactReq {
                partition_id: 0,
                applied_index: 1,
                snapshot_bytes: b"sm-state".to_vec(),
                reply_tx,
            }))
            .expect("send compact event");
        match reply_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("compact reply")
        {
            Err(ClusterError::Storage(_)) => {}
            other => panic!("compact must surface the WAL reclamation error, got {other:?}"),
        }

        // The backoff retry must rewrite the WAL into a fresh segment and reclaim the old one.
        thread::sleep(Duration::from_millis(800));
        let seg_count = std::fs::read_dir(&dir)
            .expect("read store dir")
            .filter(|e| {
                e.as_ref()
                    .map(|e| e.file_name().to_string_lossy().starts_with("raft-"))
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(
            seg_count, 1,
            "old Raft WAL segments must be reclaimed after the retry"
        );

        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("loop thread must not panic");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
