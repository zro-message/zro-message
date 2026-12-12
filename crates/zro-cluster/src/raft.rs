use rustc_hash::{FxHashMap, FxHashSet};
use zro_storage::ConfigChangeType;

use crate::storage::{PersistOp, RaftSnapshot, RecoveredPartitionState};
use crate::topology::{NodeId, PartitionId};
use crate::wire::{LogEntryWire, PartitionHeartbeat, RaftRpc};

/// Chunk size for `InstallSnapshotReq` streaming (256 KiB).
const SNAPSHOT_CHUNK_BYTES: usize = 256 * 1024;
/// Maximum total snapshot size accepted from a peer (64 MiB).
///
/// Also enforced by [`PartitionRaft::compact_up_to`], so a leader can never retain a
/// snapshot it would refuse to stream or that followers would refuse to install (`rt#11`).
pub const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// Raft role for a single Partition Raft Group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaftRole {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

/// Timings tuned for sub-500ms leader failover while keeping heartbeat overhead negligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaftTimings {
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    /// Leader lease duration (strictly < `election_timeout_min_ms` to prevent split-brain!).
    pub leader_lease_ms: u64,
}

impl Default for RaftTimings {
    fn default() -> Self {
        Self {
            heartbeat_interval_ms: 40,
            election_timeout_min_ms: 180,
            election_timeout_max_ms: 320,
            leader_lease_ms: 160,
        }
    }
}

impl RaftTimings {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.heartbeat_interval_ms == 0 {
            return Err("heartbeat_interval_ms must be > 0".into());
        }
        if self.election_timeout_min_ms == 0 {
            return Err("election_timeout_min_ms must be > 0".into());
        }
        if self.election_timeout_min_ms >= self.election_timeout_max_ms {
            return Err(format!(
                "election_timeout_min_ms ({}) must be < election_timeout_max_ms ({})",
                self.election_timeout_min_ms, self.election_timeout_max_ms
            ));
        }
        if self.leader_lease_ms == 0 || self.leader_lease_ms >= self.election_timeout_min_ms {
            return Err(format!(
                "leader_lease_ms ({}) must be in 1..election_timeout_min_ms ({})",
                self.leader_lease_ms, self.election_timeout_min_ms
            ));
        }
        Ok(())
    }
}

struct IncomingSnapshot {
    last_included_index: u64,
    last_included_term: u64,
    total_len: u64,
    data: Vec<u8>,
}

/// Deterministic, lock-free Raft state machine for one Partition Group inside Fixed-K Multi-Raft.
///
/// Implements:
/// - **Pre-Vote** (prevents partitioned minority nodes from disrupting healthy leaders)
/// - **Check-Quorum + Monotonic Leader Lease** (isolated minority leader steps down automatically)
/// - **Leader No-Op Commit** (commits prior-term entries immediately upon election)
/// - **Pipelined `AppendEntries` + Probe-Mode Backtrack Protection**
/// - **Log Compaction + Chunked `InstallSnapshot`**
/// - **Strict Persistence Ordering** via `take_persist_ops()`
pub struct PartitionRaft {
    pub partition_id: PartitionId,
    pub self_id: NodeId,
    pub peers: Vec<NodeId>, // sorted, excludes `self_id`
    /// Non-voting learner nodes (receive replication but do not vote or count toward quorum).
    pub learners: FxHashSet<NodeId>,
    pub timings: RaftTimings,

    pub role: RaftRole,
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub leader_id: Option<NodeId>,

    /// Compacted snapshot prefix metadata & opaque payload.
    snapshot_index: u64,
    snapshot_term: u64,
    snapshot_data: Option<Vec<u8>>,

    /// Contiguous Raft log entries strictly after `snapshot_index`:
    /// `log[i].index == snapshot_index + 1 + i as u64`.
    log: Vec<LogEntryWire>,
    pub commit_index: u64,
    pub last_applied: u64,

    // Election / lease clocks (monotonic ms)
    last_leader_contact_ms: u64,
    election_deadline_ms: u64,
    last_heartbeat_sent_ms: u64,
    leader_elected_at_ms: u64,
    pre_votes: FxHashSet<NodeId>,
    votes: FxHashSet<NodeId>,

    // Leader replication state
    next_index: FxHashMap<NodeId, u64>,
    match_index: FxHashMap<NodeId, u64>,
    peer_last_ack_ms: FxHashMap<NodeId, u64>,
    peer_probing: FxHashSet<NodeId>,
    peer_snap_offset: FxHashMap<NodeId, u64>,

    // Follower snapshot assembly + pending notification to state machine
    incoming_snapshot: Option<IncomingSnapshot>,
    installed_snapshot: Option<RaftSnapshot>,

    // Pending durable operations that MUST be persisted before sending out_rpcs
    persist_ops: Vec<PersistOp>,
}

impl PartitionRaft {
    pub fn new(
        partition_id: PartitionId,
        self_id: NodeId,
        all_nodes: &[NodeId],
        now_ms: u64,
        timings: RaftTimings,
    ) -> Self {
        Self::from_recovered(
            RecoveredPartitionState::empty(partition_id),
            self_id,
            all_nodes,
            now_ms,
            timings,
        )
    }

    pub(crate) fn from_recovered(
        recovered: RecoveredPartitionState,
        self_id: NodeId,
        all_nodes: &[NodeId],
        now_ms: u64,
        timings: RaftTimings,
    ) -> Self {
        let mut sorted_all: Vec<NodeId> = all_nodes.to_vec();
        sorted_all.sort_unstable();
        sorted_all.dedup();

        let peers: Vec<NodeId> = sorted_all
            .iter()
            .copied()
            .filter(|&id| id != self_id)
            .collect();

        // Stagger initial election deadline deterministically using sorted `sorted_all`.
        let preferred_idx = (recovered.partition_id as usize) % sorted_all.len().max(1);
        let is_preferred = sorted_all.get(preferred_idx).copied() == Some(self_id);
        let span = timings
            .election_timeout_max_ms
            .saturating_sub(timings.election_timeout_min_ms)
            .max(1);
        let initial_wait = if is_preferred {
            45 + (recovered.partition_id as u64 % 25)
        } else {
            timings.election_timeout_min_ms
                + ((self_id as u64 * 37 + recovered.partition_id as u64 * 17) % span)
        };

        let (snapshot_index, snapshot_term, snapshot_data) = match recovered.snapshot {
            Some(s) => (s.last_included_index, s.last_included_term, Some(s.data)),
            None => (0, 0, None),
        };

        let commit_index = recovered.commit_index.max(snapshot_index);

        let mut rf = Self {
            partition_id: recovered.partition_id,
            self_id,
            peers,
            learners: FxHashSet::default(),
            timings,
            role: RaftRole::Follower,
            current_term: recovered.current_term,
            voted_for: recovered.voted_for,
            leader_id: None,
            snapshot_index,
            snapshot_term,
            snapshot_data,
            log: recovered.log,
            commit_index,
            last_applied: commit_index,
            last_leader_contact_ms: 0,
            election_deadline_ms: now_ms.saturating_add(initial_wait),
            last_heartbeat_sent_ms: now_ms,
            leader_elected_at_ms: 0,
            pre_votes: FxHashSet::default(),
            votes: FxHashSet::default(),
            next_index: FxHashMap::default(),
            match_index: FxHashMap::default(),
            peer_last_ack_ms: FxHashMap::default(),
            peer_probing: FxHashSet::default(),
            peer_snap_offset: FxHashMap::default(),
            incoming_snapshot: None,
            installed_snapshot: None,
            persist_ops: Vec::new(),
        };

        // Single-node cluster becomes leader immediately without resetting persisted term.
        if rf.peers.is_empty() {
            if rf.current_term == 0 {
                rf.current_term = 1;
                rf.voted_for = Some(self_id);
                rf.persist_ops.push(PersistOp::HardState {
                    partition_id: rf.partition_id,
                    current_term: rf.current_term,
                    voted_for: rf.voted_for,
                });
            }
            let mut dummy_out = Vec::new();
            rf.become_leader(now_ms, &mut dummy_out);
        }
        rf
    }

    #[inline]
    pub fn quorum_size(&self) -> usize {
        let voting_peers = self
            .peers
            .iter()
            .filter(|p| !self.learners.contains(p))
            .count();
        let self_votes = usize::from(!self.learners.contains(&self.self_id));
        (voting_peers + self_votes) / 2 + 1
    }

    /// Apply a committed single-server Raft membership change (Ongaro §4.1).
    pub fn apply_membership_change(
        &mut self,
        change_type: ConfigChangeType,
        node_id: NodeId,
        now_ms: u64,
    ) {
        match change_type {
            ConfigChangeType::AddLearner => {
                self.learners.insert(node_id);
                if node_id != self.self_id && !self.peers.contains(&node_id) {
                    self.peers.push(node_id);
                    self.peers.sort_unstable();
                    self.next_index
                        .insert(node_id, self.last_log_index().saturating_add(1));
                    self.match_index.insert(node_id, 0);
                }
            }
            ConfigChangeType::AddVoter => {
                self.learners.remove(&node_id);
                if node_id != self.self_id && !self.peers.contains(&node_id) {
                    self.peers.push(node_id);
                    self.peers.sort_unstable();
                    self.next_index
                        .insert(node_id, self.last_log_index().saturating_add(1));
                    self.match_index.insert(node_id, 0);
                }
                if node_id != self.self_id && self.role == RaftRole::Leader {
                    self.peer_last_ack_ms.entry(node_id).or_insert(now_ms);
                }
            }
            ConfigChangeType::RemoveVoter => {
                self.learners.remove(&node_id);
                self.peers.retain(|&p| p != node_id);
                self.next_index.remove(&node_id);
                self.match_index.remove(&node_id);
                self.peer_last_ack_ms.remove(&node_id);
                self.peer_probing.remove(&node_id);
                self.peer_snap_offset.remove(&node_id);
                self.pre_votes.remove(&node_id);
                self.votes.remove(&node_id);
                if node_id == self.self_id && self.role == RaftRole::Leader {
                    self.role = RaftRole::Follower;
                    self.leader_id = None;
                } else if self.role == RaftRole::Leader {
                    self.advance_commit_index();
                }
            }
        }
    }

    #[inline]
    pub fn snapshot_index(&self) -> u64 {
        self.snapshot_index
    }

    #[inline]
    pub fn snapshot_term(&self) -> u64 {
        self.snapshot_term
    }

    #[inline]
    pub fn log_len(&self) -> usize {
        self.log.len()
    }

    #[inline]
    pub(crate) fn log_entries(&self) -> &[LogEntryWire] {
        &self.log
    }

    #[inline]
    pub fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or(self.snapshot_index)
    }

    #[inline]
    pub fn last_log_term(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.term)
            .unwrap_or(self.snapshot_term)
    }

    #[inline]
    pub fn term_at(&self, index: u64) -> Option<u64> {
        if index == self.snapshot_index {
            return Some(self.snapshot_term);
        }
        if index < self.snapshot_index {
            return None;
        }
        let offset = (index - self.snapshot_index - 1) as usize;
        self.log.get(offset).map(|e| e.term)
    }

    pub(crate) fn take_persist_ops(&mut self) -> Vec<PersistOp> {
        std::mem::take(&mut self.persist_ops)
    }

    /// Take a newly installed follower snapshot (received via `InstallSnapshotReq`) so the
    /// runtime can restore its state machine.
    pub fn take_installed_snapshot(&mut self) -> Option<RaftSnapshot> {
        self.installed_snapshot.take()
    }

    /// Compact the in-memory Raft log prefix up to `applied_index`, storing `snapshot_bytes`
    /// as the state-machine snapshot at `(applied_index, term_at(applied_index))`.
    ///
    /// Returns `true` if compaction occurred, `false` if `applied_index` is invalid, already
    /// compacted, or the snapshot exceeds `MAX_SNAPSHOT_BYTES` (followers reject snapshots
    /// above that bound, so the leader must never retain one it could never stream — rt#11
    /// bounded memory).
    pub fn compact_up_to(&mut self, applied_index: u64, snapshot_bytes: Vec<u8>) -> bool {
        if applied_index <= self.snapshot_index
            || applied_index > self.commit_index
            || applied_index > self.last_applied
            || snapshot_bytes.len() as u64 > MAX_SNAPSHOT_BYTES
        {
            return false;
        }
        let Some(snap_term) = self.term_at(applied_index) else {
            return false;
        };
        let drop_count = (applied_index - self.snapshot_index) as usize;
        if drop_count > self.log.len() {
            return false;
        }
        self.log.drain(..drop_count);
        self.snapshot_index = applied_index;
        self.snapshot_term = snap_term;
        self.snapshot_data = Some(snapshot_bytes.clone());
        self.persist_ops.push(PersistOp::InstallSnapshot {
            partition_id: self.partition_id,
            snapshot: RaftSnapshot {
                last_included_index: applied_index,
                last_included_term: snap_term,
                data: snapshot_bytes,
            },
        });
        true
    }

    /// True ONLY if this node is Leader AND holds a valid majority Leader Lease (anti split-brain!).
    #[inline]
    pub fn is_valid_leader(&self, now_ms: u64) -> bool {
        if self.role != RaftRole::Leader {
            return false;
        }
        if self.peers.is_empty() {
            return true;
        }
        self.quorum_alive_count(now_ms) >= self.quorum_size()
    }

    fn quorum_alive_count(&self, now_ms: u64) -> usize {
        let mut alive = usize::from(!self.learners.contains(&self.self_id));
        for &p in &self.peers {
            if self.learners.contains(&p) {
                continue;
            }
            let last = self.peer_last_ack_ms.get(&p).copied().unwrap_or(0);
            if last > 0 && now_ms.saturating_sub(last) <= self.timings.leader_lease_ms {
                alive += 1;
            }
        }
        alive
    }

    fn reset_election_deadline(&mut self, now_ms: u64) {
        let span = self
            .timings
            .election_timeout_max_ms
            .saturating_sub(self.timings.election_timeout_min_ms)
            .max(1);
        // SplitMix64 mixing of (self_id, partition_id, term, now_ms) breaks split votes cleanly!
        let mut z = now_ms
            .wrapping_add((self.self_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .wrapping_add((self.partition_id as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9))
            .wrapping_add(self.current_term.wrapping_mul(0x94D0_49BB_1331_11EB));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let jitter = (z ^ (z >> 31)) % span;
        self.election_deadline_ms = now_ms
            .saturating_add(self.timings.election_timeout_min_ms)
            .saturating_add(jitter);
    }

    fn step_down(&mut self, new_term: u64, now_ms: u64) {
        if new_term > self.current_term {
            self.current_term = new_term;
            self.voted_for = None;
            self.persist_ops.push(PersistOp::HardState {
                partition_id: self.partition_id,
                current_term: self.current_term,
                voted_for: None,
            });
        }
        self.role = RaftRole::Follower;
        self.leader_id = None;
        self.pre_votes.clear();
        self.votes.clear();
        self.peer_probing.clear();
        self.peer_snap_offset.clear();
        self.reset_election_deadline(now_ms);
    }

    fn become_leader(&mut self, now_ms: u64, out_rpcs: &mut Vec<(NodeId, RaftRpc)>) {
        self.role = RaftRole::Leader;
        self.leader_id = Some(self.self_id);
        self.leader_elected_at_ms = now_ms;
        self.last_heartbeat_sent_ms = now_ms;

        // Append a leader no-op entry in current_term (Raft §5.4.2 / §8) so any replicated
        // entries from prior terms commit immediately once a quorum acks this no-op!
        let noop_idx = self.last_log_index() + 1;
        let noop_entry = LogEntryWire {
            index: noop_idx,
            term: self.current_term,
            data: Vec::new(),
        };
        self.log.push(noop_entry.clone());
        self.persist_ops.push(PersistOp::LogAppend {
            partition_id: self.partition_id,
            entry: noop_entry,
        });

        self.peer_probing.clear();
        self.peer_snap_offset.clear();
        self.peer_last_ack_ms.clear();

        if self.peers.is_empty() {
            self.commit_index = noop_idx;
            self.persist_ops.push(PersistOp::CommitAdvance {
                partition_id: self.partition_id,
                commit_index: self.commit_index,
            });
            return;
        }

        // Do NOT grant an unconditional initial lease (`peer_last_ack_ms = 0`); lease is
        // established as soon as a quorum acks the initial no-op AppendEntries!
        for &p in &self.peers {
            self.next_index.insert(p, noop_idx);
            self.match_index.insert(p, 0);
            self.peer_last_ack_ms.insert(p, 0);
            self.peer_probing.insert(p);
        }

        self.broadcast_append_entries(now_ms, out_rpcs);
    }

    /// Append a newly proposed opaque record on the Leader and produce pipelined `AppendEntries` RPCs.
    pub fn propose(
        &mut self,
        data: Vec<u8>,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) -> Option<u64> {
        if !self.is_valid_leader(now_ms) {
            return None;
        }
        let idx = self.last_log_index() + 1;
        let entry = LogEntryWire {
            index: idx,
            term: self.current_term,
            data,
        };
        self.log.push(entry.clone());
        self.persist_ops.push(PersistOp::LogAppend {
            partition_id: self.partition_id,
            entry,
        });

        if self.peers.is_empty() {
            self.commit_index = idx;
            self.persist_ops.push(PersistOp::CommitAdvance {
                partition_id: self.partition_id,
                commit_index: self.commit_index,
            });
            return Some(idx);
        }

        // Pipeline immediately to all followers!
        self.broadcast_append_entries(now_ms, out_rpcs);
        Some(idx)
    }

    /// Periodic tick: handles Check-Quorum step-down, coalesced heartbeats, and Pre-Vote elections.
    pub fn tick(
        &mut self,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
        out_heartbeats: &mut Vec<(NodeId, PartitionHeartbeat)>,
    ) {
        match self.role {
            RaftRole::Leader => {
                // Check-Quorum: if isolated on minority side of partition (after initial grace
                // window to establish the first lease), step down immediately!
                if !self.peers.is_empty()
                    && now_ms.saturating_sub(self.leader_elected_at_ms)
                        > self.timings.leader_lease_ms
                    && self.quorum_alive_count(now_ms) < self.quorum_size()
                {
                    self.step_down(self.current_term, now_ms);
                    return;
                }
                if now_ms.saturating_sub(self.last_heartbeat_sent_ms)
                    >= self.timings.heartbeat_interval_ms
                {
                    self.last_heartbeat_sent_ms = now_ms;
                    for &peer in &self.peers.clone() {
                        let next_idx = self.next_index.get(&peer).copied().unwrap_or(1);
                        if next_idx <= self.last_log_index() {
                            // Peer is lagging -> send AppendEntries or InstallSnapshot
                            self.send_append_to_peer(peer, now_ms, out_rpcs);
                        } else {
                            // Peer is caught up -> push lightweight coalesced Heartbeat!
                            out_heartbeats.push((
                                peer,
                                PartitionHeartbeat {
                                    partition_id: self.partition_id,
                                    term: self.current_term,
                                    leader_id: self.self_id,
                                    prev_log_index: self.last_log_index(),
                                    prev_log_term: self.last_log_term(),
                                    leader_commit: self.commit_index,
                                    sent_at_ms: now_ms,
                                },
                            ));
                        }
                    }
                }
            }
            RaftRole::Follower | RaftRole::PreCandidate | RaftRole::Candidate => {
                if now_ms >= self.election_deadline_ms {
                    self.start_pre_vote(now_ms, out_rpcs);
                }
            }
        }
    }

    fn start_pre_vote(&mut self, now_ms: u64, out_rpcs: &mut Vec<(NodeId, RaftRpc)>) {
        if self.learners.contains(&self.self_id) {
            self.reset_election_deadline(now_ms);
            return;
        }
        self.role = RaftRole::PreCandidate;
        self.leader_id = None;
        self.pre_votes.clear();
        self.pre_votes.insert(self.self_id);
        self.reset_election_deadline(now_ms);

        let next_term = self.current_term + 1;
        for &peer in &self.peers {
            if self.learners.contains(&peer) {
                continue;
            }
            out_rpcs.push((
                peer,
                RaftRpc::PreVoteReq {
                    partition_id: self.partition_id,
                    next_term,
                    candidate_id: self.self_id,
                    last_log_index: self.last_log_index(),
                    last_log_term: self.last_log_term(),
                },
            ));
        }
    }

    fn start_election(&mut self, now_ms: u64, out_rpcs: &mut Vec<(NodeId, RaftRpc)>) {
        if self.learners.contains(&self.self_id) {
            self.reset_election_deadline(now_ms);
            return;
        }
        self.role = RaftRole::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.self_id);
        self.leader_id = None;
        self.votes.clear();
        self.votes.insert(self.self_id);
        self.reset_election_deadline(now_ms);

        self.persist_ops.push(PersistOp::HardState {
            partition_id: self.partition_id,
            current_term: self.current_term,
            voted_for: self.voted_for,
        });

        for &peer in &self.peers {
            if self.learners.contains(&peer) {
                continue;
            }
            out_rpcs.push((
                peer,
                RaftRpc::VoteReq {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    candidate_id: self.self_id,
                    last_log_index: self.last_log_index(),
                    last_log_term: self.last_log_term(),
                },
            ));
        }
    }

    fn broadcast_append_entries(&mut self, now_ms: u64, out_rpcs: &mut Vec<(NodeId, RaftRpc)>) {
        self.last_heartbeat_sent_ms = now_ms;
        for &peer in &self.peers.clone() {
            self.send_append_to_peer(peer, now_ms, out_rpcs);
        }
    }

    fn send_append_to_peer(
        &mut self,
        peer: NodeId,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        let next_idx = self.next_index.get(&peer).copied().unwrap_or(1).max(1);

        // If the peer needs entries that were already compacted into our snapshot, stream the snapshot!
        if next_idx <= self.snapshot_index {
            self.send_snapshot_chunk_to_peer(peer, now_ms, out_rpcs);
            return;
        }

        let prev_log_index = next_idx - 1;
        let Some(prev_log_term) = self.term_at(prev_log_index) else {
            self.send_snapshot_chunk_to_peer(peer, now_ms, out_rpcs);
            return;
        };

        let start_off = (next_idx - self.snapshot_index - 1) as usize;
        let end_off = (start_off + 64).min(self.log.len());
        let entries = if start_off < self.log.len() {
            let slice = self.log[start_off..end_off].to_vec();
            // Optimistic pipelining ONLY when not in Probe mode!
            if !self.peer_probing.contains(&peer) {
                let new_next = self.snapshot_index + 1 + end_off as u64;
                self.next_index.insert(peer, new_next);
            }
            slice
        } else {
            Vec::new()
        };

        out_rpcs.push((
            peer,
            RaftRpc::AppendReq {
                partition_id: self.partition_id,
                term: self.current_term,
                leader_id: self.self_id,
                prev_log_index,
                prev_log_term,
                leader_commit: self.commit_index,
                sent_at_ms: now_ms,
                entries,
            },
        ));
    }

    fn send_snapshot_chunk_to_peer(
        &mut self,
        peer: NodeId,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        let snap_bytes = self.snapshot_data.as_deref().unwrap_or(&[]);
        let total_len = snap_bytes.len() as u64;
        let offset = self
            .peer_snap_offset
            .get(&peer)
            .copied()
            .unwrap_or(0)
            .min(total_len);
        let start = offset as usize;
        let end = (start + SNAPSHOT_CHUNK_BYTES).min(snap_bytes.len());
        let done = end == snap_bytes.len();
        out_rpcs.push((
            peer,
            RaftRpc::InstallSnapshotReq {
                partition_id: self.partition_id,
                term: self.current_term,
                leader_id: self.self_id,
                last_included_index: self.snapshot_index,
                last_included_term: self.snapshot_term,
                offset,
                total_len,
                done,
                sent_at_ms: now_ms,
                data: snap_bytes[start..end].to_vec(),
            },
        ));
    }

    /// True if this node recently heard from a valid leader (or is itself a valid leader).
    fn leader_is_fresh(&self, now_ms: u64) -> bool {
        if self.role == RaftRole::Leader {
            return self.is_valid_leader(now_ms);
        }
        self.leader_id.is_some()
            && self.last_leader_contact_ms > 0
            && now_ms.saturating_sub(self.last_leader_contact_ms)
                < self.timings.election_timeout_min_ms
    }

    /// Handle an incoming Raft RPC for this partition.
    pub fn handle_rpc(
        &mut self,
        from: NodeId,
        rpc: RaftRpc,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        // Reject RPCs from unknown peers (rt#8).
        if !self.peers.contains(&from) {
            return;
        }

        match rpc {
            RaftRpc::PreVoteReq {
                next_term,
                last_log_index,
                last_log_term,
                ..
            } => {
                // Reject Pre-Vote if we recently heard from a live leader (prevents disruption!).
                let leader_fresh = self.leader_is_fresh(now_ms);
                let log_ok = (last_log_term, last_log_index)
                    >= (self.last_log_term(), self.last_log_index());
                let granted = !leader_fresh && next_term > self.current_term && log_ok;
                let resp_term = if granted {
                    next_term
                } else {
                    self.current_term
                };
                out_rpcs.push((
                    from,
                    RaftRpc::PreVoteResp {
                        partition_id: self.partition_id,
                        term: resp_term,
                        granted,
                    },
                ));
            }
            RaftRpc::PreVoteResp { term, granted, .. } => {
                if !granted && term > self.current_term {
                    self.step_down(term, now_ms);
                    return;
                }
                // Strictly ignore stale-term PreVoteResp!
                if self.role == RaftRole::PreCandidate && granted && term == self.current_term + 1 {
                    self.pre_votes.insert(from);
                    if self.pre_votes.len() >= self.quorum_size() {
                        self.start_election(now_ms, out_rpcs);
                    }
                }
            }
            RaftRpc::VoteReq {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                ..
            } => {
                // Leader-stickiness guard (Raft §4.2.3 + Leader Lease safety):
                // Do NOT step down or grant votes while a healthy leader lease is active!
                if self.leader_is_fresh(now_ms) {
                    out_rpcs.push((
                        from,
                        RaftRpc::VoteResp {
                            partition_id: self.partition_id,
                            term: self.current_term,
                            granted: false,
                        },
                    ));
                    return;
                }

                if term > self.current_term {
                    self.step_down(term, now_ms);
                }
                let log_ok = (last_log_term, last_log_index)
                    >= (self.last_log_term(), self.last_log_index());
                let vote_ok = self.voted_for.is_none() || self.voted_for == Some(candidate_id);
                let granted = term == self.current_term && log_ok && vote_ok;
                if granted {
                    self.voted_for = Some(candidate_id);
                    self.persist_ops.push(PersistOp::HardState {
                        partition_id: self.partition_id,
                        current_term: self.current_term,
                        voted_for: self.voted_for,
                    });
                    self.reset_election_deadline(now_ms);
                }
                out_rpcs.push((
                    from,
                    RaftRpc::VoteResp {
                        partition_id: self.partition_id,
                        term: self.current_term,
                        granted,
                    },
                ));
            }
            RaftRpc::VoteResp { term, granted, .. } => {
                if term > self.current_term {
                    self.step_down(term, now_ms);
                    return;
                }
                if self.role == RaftRole::Candidate && term == self.current_term && granted {
                    self.votes.insert(from);
                    if self.votes.len() >= self.quorum_size() {
                        self.become_leader(now_ms, out_rpcs);
                    }
                }
            }
            RaftRpc::AppendReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                leader_commit,
                sent_at_ms,
                entries,
                ..
            } => {
                self.handle_append_common(
                    from,
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    leader_commit,
                    sent_at_ms,
                    entries,
                    now_ms,
                    out_rpcs,
                );
            }
            RaftRpc::AppendResp {
                term,
                success,
                match_index,
                sent_at_ms,
                ..
            } => {
                if term > self.current_term {
                    self.step_down(term, now_ms);
                    return;
                }
                if self.role != RaftRole::Leader || term != self.current_term {
                    return;
                }

                if success {
                    // Refresh peer lease timestamp ONLY on successful ack, using request send time!
                    if sent_at_ms <= now_ms {
                        let prev_ack = self.peer_last_ack_ms.get(&from).copied().unwrap_or(0);
                        if sent_at_ms > prev_ack {
                            self.peer_last_ack_ms.insert(from, sent_at_ms);
                        }
                    }
                    self.peer_probing.remove(&from);
                    self.peer_snap_offset.remove(&from);

                    let prev_m = self.match_index.get(&from).copied().unwrap_or(0);
                    if match_index > prev_m {
                        self.match_index.insert(from, match_index);
                        let cur_n = self.next_index.get(&from).copied().unwrap_or(1);
                        if match_index + 1 > cur_n {
                            self.next_index.insert(from, match_index + 1);
                        }
                        self.advance_commit_index();
                    }
                    // If more entries exist, continue pipelining immediately.
                    let next_i = self.next_index.get(&from).copied().unwrap_or(1);
                    if next_i <= self.last_log_index() {
                        self.send_append_to_peer(from, now_ms, out_rpcs);
                    }
                } else {
                    // rt#26: Never rewind next_index below known match_index + 1, and switch
                    // to Probe mode so stale out-of-order rejections don't cause retransmit storms.
                    let known_match = self.match_index.get(&from).copied().unwrap_or(0);
                    let cur_next = self.next_index.get(&from).copied().unwrap_or(1);
                    let target = (match_index + 1)
                        .max(known_match + 1)
                        .min(self.last_log_index() + 1);
                    let newly_probing = self.peer_probing.insert(from);
                    if target < cur_next || newly_probing {
                        self.next_index.insert(from, target);
                        self.send_append_to_peer(from, now_ms, out_rpcs);
                    }
                }
            }
            RaftRpc::InstallSnapshotReq {
                term,
                leader_id,
                last_included_index,
                last_included_term,
                offset,
                total_len,
                done,
                sent_at_ms,
                data,
                ..
            } => {
                self.handle_install_snapshot(
                    from,
                    term,
                    leader_id,
                    last_included_index,
                    last_included_term,
                    offset,
                    total_len,
                    done,
                    sent_at_ms,
                    data,
                    now_ms,
                    out_rpcs,
                );
            }
            RaftRpc::InstallSnapshotResp {
                term,
                success,
                next_offset,
                last_included_index,
                sent_at_ms,
                ..
            } => {
                if term > self.current_term {
                    self.step_down(term, now_ms);
                    return;
                }
                if self.role != RaftRole::Leader || term != self.current_term {
                    return;
                }
                if success {
                    if sent_at_ms <= now_ms {
                        let prev_ack = self.peer_last_ack_ms.get(&from).copied().unwrap_or(0);
                        if sent_at_ms > prev_ack {
                            self.peer_last_ack_ms.insert(from, sent_at_ms);
                        }
                    }
                    if last_included_index == self.snapshot_index {
                        let snap_len = self
                            .snapshot_data
                            .as_ref()
                            .map(|d| d.len() as u64)
                            .unwrap_or(0);
                        if next_offset >= snap_len {
                            self.peer_snap_offset.remove(&from);
                            let prev_m = self.match_index.get(&from).copied().unwrap_or(0);
                            if self.snapshot_index > prev_m {
                                self.match_index.insert(from, self.snapshot_index);
                            }
                            self.next_index.insert(from, self.snapshot_index + 1);
                            self.peer_probing.remove(&from);
                            self.advance_commit_index();
                            if self.snapshot_index < self.last_log_index() {
                                self.send_append_to_peer(from, now_ms, out_rpcs);
                            }
                        } else {
                            self.peer_snap_offset.insert(from, next_offset);
                            self.send_snapshot_chunk_to_peer(from, now_ms, out_rpcs);
                        }
                    } else {
                        // Snapshot moved forward on leader; restart transfer at 0
                        self.peer_snap_offset.insert(from, 0);
                        self.send_snapshot_chunk_to_peer(from, now_ms, out_rpcs);
                    }
                } else {
                    self.peer_snap_offset.insert(from, 0);
                }
            }
            RaftRpc::HeartbeatBatch(_) => {}
        }
    }

    /// Handle one unpacked entry from a coalesced `HeartbeatBatch`.
    pub fn handle_heartbeat(
        &mut self,
        from: NodeId,
        hb: PartitionHeartbeat,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        if !self.peers.contains(&from) {
            return;
        }
        self.handle_append_common(
            from,
            hb.term,
            hb.leader_id,
            hb.prev_log_index,
            hb.prev_log_term,
            hb.leader_commit,
            hb.sent_at_ms,
            Vec::new(),
            now_ms,
            out_rpcs,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_append_common(
        &mut self,
        from: NodeId,
        term: u64,
        leader_id: NodeId,
        prev_log_index: u64,
        prev_log_term: u64,
        leader_commit: u64,
        sent_at_ms: u64,
        entries: Vec<LogEntryWire>,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        if term < self.current_term {
            out_rpcs.push((
                from,
                RaftRpc::AppendResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.commit_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        if term > self.current_term || self.role != RaftRole::Follower {
            self.step_down(term, now_ms);
        }
        // rt#24 hardening: only trust `leader_id == from` — a known peer cannot legitimately
        // claim leadership for another node, and NotLeader redirects/topology must never be
        // poisoned toward a spoofed leader.
        if leader_id == from {
            self.leader_id = Some(leader_id);
        }
        self.last_leader_contact_ms = now_ms;
        self.reset_election_deadline(now_ms);

        // Validate entries are non-zero and strictly contiguous starting at prev_log_index + 1 (rt#2 / rt#8).
        for (i, e) in entries.iter().enumerate() {
            let expected = prev_log_index.checked_add(1 + i as u64);
            if e.index == 0 || expected != Some(e.index) {
                out_rpcs.push((
                    from,
                    RaftRpc::AppendResp {
                        partition_id: self.partition_id,
                        term: self.current_term,
                        success: false,
                        match_index: self.commit_index,
                        sent_at_ms,
                    },
                ));
                return;
            }
        }

        // If prev_log_index is behind our snapshot, tell leader our snapshot_index so it jumps forward.
        if prev_log_index < self.snapshot_index {
            out_rpcs.push((
                from,
                RaftRpc::AppendResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    match_index: self.snapshot_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        // Verify log prefix match (Raft Figure 2 Receiver Rule 2).
        if prev_log_index > self.last_log_index()
            || self.term_at(prev_log_index) != Some(prev_log_term)
        {
            let hint = self.commit_index.min(prev_log_index.saturating_sub(1));
            out_rpcs.push((
                from,
                RaftRpc::AppendResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    match_index: hint,
                    sent_at_ms,
                },
            ));
            return;
        }

        let last_new_index = prev_log_index + entries.len() as u64;

        // Append entries, truncating conflicting suffix if any (Raft Figure 2 Receiver Rules 3 & 4).
        for entry in entries {
            if entry.index <= self.last_log_index() {
                let existing_term = self.term_at(entry.index);
                if existing_term != Some(entry.term) {
                    // NEVER truncate committed or snapshotted entries!
                    if entry.index <= self.commit_index || entry.index <= self.snapshot_index {
                        out_rpcs.push((
                            from,
                            RaftRpc::AppendResp {
                                partition_id: self.partition_id,
                                term: self.current_term,
                                success: false,
                                match_index: self.commit_index,
                                sent_at_ms,
                            },
                        ));
                        return;
                    }
                    let keep_len = (entry.index - self.snapshot_index - 1) as usize;
                    self.log.truncate(keep_len);
                    self.persist_ops.push(PersistOp::LogTruncate {
                        partition_id: self.partition_id,
                        from_index: entry.index,
                    });
                    self.log.push(entry.clone());
                    self.persist_ops.push(PersistOp::LogAppend {
                        partition_id: self.partition_id,
                        entry,
                    });
                }
            } else if entry.index == self.last_log_index() + 1 {
                self.log.push(entry.clone());
                self.persist_ops.push(PersistOp::LogAppend {
                    partition_id: self.partition_id,
                    entry,
                });
            }
        }

        // Raft Figure 2 Receiver Rule 5:
        // commit_index = min(leader_commit, index of last new entry) — NEVER self.last_log_index()!
        if leader_commit > self.commit_index {
            let new_commit = leader_commit.min(last_new_index).max(self.commit_index);
            if new_commit > self.commit_index {
                self.commit_index = new_commit;
                self.persist_ops.push(PersistOp::CommitAdvance {
                    partition_id: self.partition_id,
                    commit_index: self.commit_index,
                });
            }
        }

        // Reply with `match_index = prev_log_index + entries.len()` (rt#2), NOT `self.last_log_index()`!
        out_rpcs.push((
            from,
            RaftRpc::AppendResp {
                partition_id: self.partition_id,
                term: self.current_term,
                success: true,
                match_index: last_new_index,
                sent_at_ms,
            },
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_install_snapshot(
        &mut self,
        from: NodeId,
        term: u64,
        leader_id: NodeId,
        last_included_index: u64,
        last_included_term: u64,
        offset: u64,
        total_len: u64,
        done: bool,
        sent_at_ms: u64,
        data: Vec<u8>,
        now_ms: u64,
        out_rpcs: &mut Vec<(NodeId, RaftRpc)>,
    ) {
        if term < self.current_term {
            out_rpcs.push((
                from,
                RaftRpc::InstallSnapshotResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    next_offset: 0,
                    last_included_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        if term > self.current_term || self.role != RaftRole::Follower {
            self.step_down(term, now_ms);
        }
        // rt#24 hardening: only trust `leader_id == from` (see handle_append_common).
        if leader_id == from {
            self.leader_id = Some(leader_id);
        }
        self.last_leader_contact_ms = now_ms;
        self.reset_election_deadline(now_ms);

        if total_len > MAX_SNAPSHOT_BYTES {
            out_rpcs.push((
                from,
                RaftRpc::InstallSnapshotResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    next_offset: 0,
                    last_included_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        // If we already have a snapshot or committed log at or past this snapshot, ack immediately!
        if last_included_index <= self.snapshot_index || last_included_index <= self.commit_index {
            out_rpcs.push((
                from,
                RaftRpc::InstallSnapshotResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: true,
                    next_offset: total_len,
                    last_included_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        if offset == 0 {
            self.incoming_snapshot = Some(IncomingSnapshot {
                last_included_index,
                last_included_term,
                total_len,
                data: Vec::with_capacity((total_len as usize).min(SNAPSHOT_CHUNK_BYTES)),
            });
        }

        let Some(ref mut inc) = self.incoming_snapshot else {
            out_rpcs.push((
                from,
                RaftRpc::InstallSnapshotResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    next_offset: 0,
                    last_included_index,
                    sent_at_ms,
                },
            ));
            return;
        };

        if inc.last_included_index != last_included_index
            || inc.last_included_term != last_included_term
            || inc.total_len != total_len
            || inc.data.len() as u64 != offset
            || (inc.data.len() as u64).saturating_add(data.len() as u64) > total_len
        {
            self.incoming_snapshot = None;
            out_rpcs.push((
                from,
                RaftRpc::InstallSnapshotResp {
                    partition_id: self.partition_id,
                    term: self.current_term,
                    success: false,
                    next_offset: 0,
                    last_included_index,
                    sent_at_ms,
                },
            ));
            return;
        }

        inc.data.extend_from_slice(&data);
        let next_offset = inc.data.len() as u64;

        if done {
            if next_offset != total_len {
                self.incoming_snapshot = None;
                out_rpcs.push((
                    from,
                    RaftRpc::InstallSnapshotResp {
                        partition_id: self.partition_id,
                        term: self.current_term,
                        success: false,
                        next_offset: 0,
                        last_included_index,
                        sent_at_ms,
                    },
                ));
                return;
            }
            let finished = self.incoming_snapshot.take().unwrap();
            // Retain suffix entries after `last_included_index` ONLY if existing log matches
            // `(last_included_index, last_included_term)`; otherwise discard entire log.
            if self.term_at(last_included_index) == Some(last_included_term) {
                let drop_count = (last_included_index - self.snapshot_index) as usize;
                self.log.drain(..drop_count.min(self.log.len()));
            } else {
                self.log.clear();
            }

            self.snapshot_index = last_included_index;
            self.snapshot_term = last_included_term;
            self.snapshot_data = Some(finished.data.clone());
            self.commit_index = self.commit_index.max(last_included_index);
            self.last_applied = self.last_applied.max(last_included_index);

            let snap = RaftSnapshot {
                last_included_index,
                last_included_term,
                data: finished.data,
            };
            self.persist_ops.push(PersistOp::InstallSnapshot {
                partition_id: self.partition_id,
                snapshot: snap.clone(),
            });
            self.installed_snapshot = Some(snap);
        }

        out_rpcs.push((
            from,
            RaftRpc::InstallSnapshotResp {
                partition_id: self.partition_id,
                term: self.current_term,
                success: true,
                next_offset,
                last_included_index,
                sent_at_ms,
            },
        ));
    }

    fn advance_commit_index(&mut self) {
        let mut matches = Vec::with_capacity(self.peers.len() + 1);
        if !self.learners.contains(&self.self_id) {
            matches.push(self.last_log_index());
        }
        for &p in &self.peers {
            if self.learners.contains(&p) {
                continue;
            }
            matches.push(self.match_index.get(&p).copied().unwrap_or(0));
        }
        if matches.is_empty() {
            return;
        }
        matches.sort_unstable_by(|a, b| b.cmp(a));
        let idx = self.quorum_size().saturating_sub(1).min(matches.len() - 1);
        let quorum_match = matches[idx];
        // Raft Figure 2 safety rule: only commit entries from `current_term` directly.
        if quorum_match > self.commit_index && self.term_at(quorum_match) == Some(self.current_term)
        {
            self.commit_index = quorum_match;
            self.persist_ops.push(PersistOp::CommitAdvance {
                partition_id: self.partition_id,
                commit_index: self.commit_index,
            });
        }
    }

    /// Drain newly committed entries (`last_applied < index <= commit_index`) in strict FIFO order.
    pub fn drain_committed(&mut self) -> Vec<LogEntryWire> {
        if self.last_applied < self.snapshot_index {
            self.last_applied = self.snapshot_index;
        }
        if self.last_applied >= self.commit_index {
            return Vec::new();
        }
        let start = (self.last_applied - self.snapshot_index) as usize;
        let end = (self.commit_index - self.snapshot_index) as usize;
        self.last_applied = self.commit_index;
        self.log[start..end].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deliver_all(
        nodes: &mut [PartitionRaft],
        queue: &mut Vec<(NodeId, NodeId, RaftRpc)>,
        partitioned: Option<NodeId>,
        now_ms: u64,
    ) {
        let mut guard = 0;
        while !queue.is_empty() && guard < 2000 {
            guard += 1;
            let batch = std::mem::take(queue);
            for (from, to, rpc) in batch {
                if let Some(iso) = partitioned
                    && (from == iso || to == iso)
                {
                    continue;
                }
                let idx = (to - 1) as usize;
                let mut out = Vec::new();
                nodes[idx].handle_rpc(from, rpc, now_ms, &mut out);
                for (dst, resp) in out {
                    queue.push((to, dst, resp));
                }
            }
        }
    }

    fn tick_all(
        nodes: &mut [PartitionRaft],
        queue: &mut Vec<(NodeId, NodeId, RaftRpc)>,
        now_ms: u64,
    ) {
        let mut hbs = Vec::new();
        for n in nodes.iter_mut() {
            let mut out = Vec::new();
            n.tick(now_ms, &mut out, &mut hbs);
            for (dst, rpc) in out {
                queue.push((n.self_id, dst, rpc));
            }
            for (dst, hb) in hbs.drain(..) {
                queue.push((
                    n.self_id,
                    dst,
                    RaftRpc::AppendReq {
                        partition_id: hb.partition_id,
                        term: hb.term,
                        leader_id: hb.leader_id,
                        prev_log_index: hb.prev_log_index,
                        prev_log_term: hb.prev_log_term,
                        leader_commit: hb.leader_commit,
                        sent_at_ms: hb.sent_at_ms,
                        entries: Vec::new(),
                    },
                ));
            }
        }
    }

    #[test]
    fn raft_prevote_leader_lease_prevents_split_brain_dual_write() {
        let ids = [1, 2, 3];
        let timings = RaftTimings::default();
        let mut nodes: Vec<PartitionRaft> = ids
            .iter()
            .map(|&id| PartitionRaft::new(0, id, &ids, 1000, timings))
            .collect();

        let mut q = Vec::new();
        let mut now = 1000u64;
        for _ in 0..30 {
            now += 15;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, None, now);
        }

        let leader_idx = nodes
            .iter()
            .position(|n| n.is_valid_leader(now))
            .expect("cluster must elect a leader");
        let old_leader_id = nodes[leader_idx].self_id;

        // Propose entry #1 -> must commit on majority!
        let mut out = Vec::new();
        let idx1 = nodes[leader_idx]
            .propose(b"entry-1".to_vec(), now, &mut out)
            .expect("valid leader accepts write");
        for (dst, rpc) in out {
            q.push((old_leader_id, dst, rpc));
        }
        deliver_all(&mut nodes, &mut q, None, now);
        assert_eq!(nodes[leader_idx].commit_index, idx1);

        // NETWORK PARTITION: isolate old_leader_id from the other 2 nodes!
        for _ in 0..40 {
            now += 20;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, Some(old_leader_id), now);
        }

        // 1. Isolated minority old leader MUST have stepped down & reject writes!
        assert!(!nodes[leader_idx].is_valid_leader(now));
        let mut out_rej = Vec::new();
        assert!(
            nodes[leader_idx]
                .propose(b"split-brain-write".to_vec(), now, &mut out_rej)
                .is_none()
        );

        // 2. Majority side elected a NEW leader and commits entry #2!
        let new_leader_idx = nodes
            .iter()
            .position(|n| n.self_id != old_leader_id && n.is_valid_leader(now))
            .expect("majority side must elect new leader");
        let new_leader_id = nodes[new_leader_idx].self_id;
        let mut out2 = Vec::new();
        let idx2 = nodes[new_leader_idx]
            .propose(b"entry-2-majority".to_vec(), now, &mut out2)
            .unwrap();
        for (dst, rpc) in out2 {
            q.push((new_leader_id, dst, rpc));
        }
        deliver_all(&mut nodes, &mut q, Some(old_leader_id), now);
        assert_eq!(nodes[new_leader_idx].commit_index, idx2);

        // 3. Heal partition -> old isolated node catches up cleanly with ZERO term disruption!
        let term_before_heal = nodes[new_leader_idx].current_term;
        for _ in 0..15 {
            now += 20;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, None, now);
        }
        assert_eq!(nodes[new_leader_idx].current_term, term_before_heal);
        assert_eq!(nodes[leader_idx].commit_index, idx2);
    }

    #[test]
    fn figure2_stale_suffix_never_commits_or_falsely_reports_match_index() {
        // rt#2 regression test:
        // Follower has uncommitted conflicting entries [1(t1), 2(t1), 3(t1), 4(t1)].
        // Leader (term 2) sends empty heartbeat with prev_log_index=2, prev_log_term=1, leader_commit=4.
        // Follower MUST set commit_index = min(4, 2) = 2 (NOT 4!) and reply match_index = 2 (NOT 4!).
        let ids = [1, 2, 3];
        let mut follower = PartitionRaft::new(0, 2, &ids, 1000, RaftTimings::default());
        let mut out = Vec::new();

        // Populate follower with [1(t1), 2(t1), 3(t1), 4(t1)]
        follower.handle_rpc(
            1,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 1,
                leader_id: 1,
                prev_log_index: 0,
                prev_log_term: 0,
                leader_commit: 0,
                sent_at_ms: 1000,
                entries: vec![
                    LogEntryWire {
                        index: 1,
                        term: 1,
                        data: b"a".to_vec(),
                    },
                    LogEntryWire {
                        index: 2,
                        term: 1,
                        data: b"b".to_vec(),
                    },
                    LogEntryWire {
                        index: 3,
                        term: 1,
                        data: b"stale3".to_vec(),
                    },
                    LogEntryWire {
                        index: 4,
                        term: 1,
                        data: b"stale4".to_vec(),
                    },
                ],
            },
            1000,
            &mut out,
        );
        out.clear();

        // New leader (term 2) sends empty AppendReq at prev_log_index=2, leader_commit=4
        follower.handle_rpc(
            3,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 2,
                leader_id: 3,
                prev_log_index: 2,
                prev_log_term: 1,
                leader_commit: 4,
                sent_at_ms: 1050,
                entries: Vec::new(),
            },
            1050,
            &mut out,
        );

        assert_eq!(
            follower.commit_index, 2,
            "must NOT commit stale suffix entries 3..4"
        );
        assert_eq!(out.len(), 1);
        match &out[0].1 {
            RaftRpc::AppendResp {
                success,
                match_index,
                ..
            } => {
                assert!(*success);
                assert_eq!(
                    *match_index, 2,
                    "must reply prev_log_index + entries.len() = 2"
                );
            }
            other => panic!("unexpected rpc: {other:?}"),
        }

        // Now leader sends conflicting [3(t2), 4(t2)] -> follower cleanly truncates 3..4 and commits!
        out.clear();
        follower.handle_rpc(
            3,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 2,
                leader_id: 3,
                prev_log_index: 2,
                prev_log_term: 1,
                leader_commit: 4,
                sent_at_ms: 1060,
                entries: vec![
                    LogEntryWire {
                        index: 3,
                        term: 2,
                        data: b"good3".to_vec(),
                    },
                    LogEntryWire {
                        index: 4,
                        term: 2,
                        data: b"good4".to_vec(),
                    },
                ],
            },
            1060,
            &mut out,
        );
        assert_eq!(follower.commit_index, 4);
        let committed = follower.drain_committed();
        assert_eq!(committed.len(), 4);
        assert_eq!(committed[2].data, b"good3");
        assert_eq!(committed[3].data, b"good4");
    }

    #[test]
    fn reject_index_zero_entry_without_panic() {
        // rt#2 / rt#8 regression: spoofed entry with index == 0 must be rejected cleanly
        let ids = [1, 2, 3];
        let mut follower = PartitionRaft::new(0, 2, &ids, 1000, RaftTimings::default());
        let mut out = Vec::new();
        follower.handle_rpc(
            1,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 1,
                leader_id: 1,
                prev_log_index: 0,
                prev_log_term: 0,
                leader_commit: 0,
                sent_at_ms: 1000,
                entries: vec![LogEntryWire {
                    index: 0,
                    term: 1,
                    data: b"bad".to_vec(),
                }],
            },
            1000,
            &mut out,
        );
        assert_eq!(follower.last_log_index(), 0);
        assert!(matches!(
            out[0].1,
            RaftRpc::AppendResp { success: false, .. }
        ));
    }

    #[test]
    fn leader_lease_uses_send_time_and_rejects_failed_acks_and_stale_prevote() {
        // rt#10 regression:
        // 1. Newly elected leader has NO unconditional lease before acks arrive.
        // 2. A delayed AppendResp (sent_at_ms 200ms ago) does NOT extend lease.
        // 3. AppendResp { success: false } does NOT extend lease.
        // 4. Stale-term PreVoteResp is ignored.
        let ids = [1, 2, 3];
        let timings = RaftTimings::default(); // leader_lease_ms = 160
        let mut n = PartitionRaft::new(0, 1, &ids, 1000, timings);
        let mut out = Vec::new();
        n.current_term = 2;
        n.become_leader(1000, &mut out);
        assert!(!n.is_valid_leader(1000), "no unconditional initial lease");

        // Failed ack must not grant lease
        out.clear();
        n.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 2,
                success: false,
                match_index: 0,
                sent_at_ms: 1000,
            },
            1010,
            &mut out,
        );
        assert!(!n.is_valid_leader(1010));

        // Delayed successful ack from 200ms ago must not grant lease at now=1200 (> 160ms)
        out.clear();
        n.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 2,
                success: true,
                match_index: 1,
                sent_at_ms: 1000,
            },
            1200,
            &mut out,
        );
        assert!(
            !n.is_valid_leader(1200),
            "delayed ack must not extend lease"
        );

        // Fresh successful ack establishes lease!
        out.clear();
        n.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 2,
                success: true,
                match_index: 1,
                sent_at_ms: 1180,
            },
            1200,
            &mut out,
        );
        assert!(n.is_valid_leader(1200));

        // Leader-stickiness: while lease is valid, higher-term VoteReq is rejected!
        out.clear();
        n.handle_rpc(
            3,
            RaftRpc::VoteReq {
                partition_id: 0,
                term: 5,
                candidate_id: 3,
                last_log_index: 10,
                last_log_term: 5,
            },
            1210,
            &mut out,
        );
        assert_eq!(n.role, RaftRole::Leader);
        assert_eq!(n.current_term, 2);
        assert!(matches!(out[0].1, RaftRpc::VoteResp { granted: false, .. }));
    }

    #[test]
    fn leader_noop_commits_prior_term_replicated_entries() {
        // rt#10 regression: entry replicated in term 1 (uncommitted) MUST commit automatically
        // when a new leader wins in term 2 via its no-op entry!
        let ids = [1, 2, 3];
        let timings = RaftTimings::default();
        let mut nodes: Vec<PartitionRaft> = ids
            .iter()
            .map(|&id| PartitionRaft::new(0, id, &ids, 1000, timings))
            .collect();

        // Manually seed nodes 1 & 2 with uncommitted entry 1(t1)
        let entry1 = LogEntryWire {
            index: 1,
            term: 1,
            data: b"prior-term-entry".to_vec(),
        };
        for n in &mut nodes[0..2] {
            n.current_term = 1;
            n.log.push(entry1.clone());
        }

        // Run elections until a leader emerges and commits its no-op!
        let mut q = Vec::new();
        let mut now = 1000u64;
        for _ in 0..40 {
            now += 15;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, None, now);
        }

        let leader = nodes
            .iter()
            .find(|n| n.is_valid_leader(now))
            .expect("must elect leader");
        // Entry 1 (prior term) AND Entry 2 (leader no-op) must both be committed!
        assert!(leader.commit_index >= 2);
        assert_eq!(leader.log[0].data, b"prior-term-entry");
        assert!(leader.log[1].data.is_empty(), "entry 2 is leader no-op");
    }

    #[test]
    fn snapshot_compaction_and_install_snapshot_catches_up_lagging_follower() {
        // rt#11 regression: compact leader log up to index N, then heal lagging follower ->
        // follower receives chunked InstallSnapshotReq, installs snapshot, and catches up!
        let ids = [1, 2, 3];
        let timings = RaftTimings::default();
        let mut nodes: Vec<PartitionRaft> = ids
            .iter()
            .map(|&id| PartitionRaft::new(0, id, &ids, 1000, timings))
            .collect();

        let mut q = Vec::new();
        let mut now = 1000u64;
        for _ in 0..30 {
            now += 15;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, None, now);
        }

        let leader_idx = nodes.iter().position(|n| n.is_valid_leader(now)).unwrap();
        let leader_id = nodes[leader_idx].self_id;
        let lagging_id = ids.iter().copied().find(|&id| id != leader_id).unwrap();
        let lagging_idx = (lagging_id - 1) as usize;

        // Partition lagging_id while leader + remaining follower commit 20 entries
        let mut last_idx = 0;
        for i in 0..20u32 {
            let mut out = Vec::new();
            last_idx = nodes[leader_idx]
                .propose(format!("msg-{i}").into_bytes(), now, &mut out)
                .unwrap();
            for (dst, rpc) in out {
                q.push((leader_id, dst, rpc));
            }
            deliver_all(&mut nodes, &mut q, Some(lagging_id), now);
        }
        assert_eq!(nodes[leader_idx].commit_index, last_idx);
        let _ = nodes[leader_idx].drain_committed();

        // Compact leader log up to last_idx with a multi-chunk (>256 KiB) snapshot!
        let snap_payload = vec![0xABu8; 300 * 1024];
        assert!(nodes[leader_idx].compact_up_to(last_idx, snap_payload.clone()));
        assert_eq!(nodes[leader_idx].log_len(), 0);
        assert_eq!(nodes[leader_idx].snapshot_index(), last_idx);

        // Propose 2 more entries after compaction
        for i in 0..2 {
            let mut out = Vec::new();
            let idx = nodes[leader_idx]
                .propose(format!("post-snap-{i}").into_bytes(), now, &mut out)
                .unwrap();
            for (dst, rpc) in out {
                q.push((leader_id, dst, rpc));
            }
            deliver_all(&mut nodes, &mut q, Some(lagging_id), now);
            assert_eq!(nodes[leader_idx].commit_index, idx);
        }

        // Heal partition -> lagging follower must receive InstallSnapshot + post-snap entries!
        for _ in 0..20 {
            now += 20;
            tick_all(&mut nodes, &mut q, now);
            deliver_all(&mut nodes, &mut q, None, now);
        }

        let installed = nodes[lagging_idx]
            .take_installed_snapshot()
            .expect("lagging follower must have installed snapshot");
        assert_eq!(installed.last_included_index, last_idx);
        assert_eq!(installed.data, snap_payload);
        assert_eq!(
            nodes[lagging_idx].commit_index,
            nodes[leader_idx].commit_index
        );
    }

    #[test]
    fn pipelining_backtrack_never_rewinds_below_match_index() {
        // rt#26 regression: stale rejection with match_index=0 must NOT rewind next_index below match_index+1
        let ids = [1, 2, 3];
        let mut leader = PartitionRaft::new(0, 1, &ids, 1000, RaftTimings::default());
        let mut out = Vec::new();
        leader.current_term = 1;
        leader.become_leader(1000, &mut out);
        // Peer 2 acks entry 1 (establishes lease & match_index = 1)
        out.clear();
        leader.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 1,
                success: true,
                match_index: 1,
                sent_at_ms: 1000,
            },
            1005,
            &mut out,
        );
        // Propose 5 more entries
        for i in 0..5 {
            out.clear();
            leader.propose(vec![i], 1005, &mut out);
        }
        // Peer 2 acks up to index 4
        out.clear();
        leader.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 1,
                success: true,
                match_index: 4,
                sent_at_ms: 1005,
            },
            1010,
            &mut out,
        );
        // Now a stale/reordered rejection with match_index=0 arrives
        out.clear();
        leader.handle_rpc(
            2,
            RaftRpc::AppendResp {
                partition_id: 0,
                term: 1,
                success: false,
                match_index: 0,
                sent_at_ms: 1005,
            },
            1015,
            &mut out,
        );
        // next_index[2] MUST NOT drop below match_index[2] + 1 = 5!
        assert!(leader.next_index[&2] >= 5);
    }

    #[test]
    fn persisted_vote_prevents_double_voting_in_same_term_after_restart() {
        // rt#1 election safety regression:
        // Node 1 votes for Node 2 in term 5, persists hard state to disk, crashes/restarts,
        // and MUST reject a VoteReq from Node 3 in term 5!
        let dir = std::env::temp_dir().join(format!(
            "zro-raft-election-safety-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ids = [1, 2, 3];

        {
            let (mut store, states) =
                crate::storage::RaftStore::open(dir.clone(), 1, true).unwrap();
            let mut n1 = PartitionRaft::from_recovered(
                states.into_iter().next().unwrap(),
                1,
                &ids,
                1000,
                RaftTimings::default(),
            );
            let mut out = Vec::new();
            n1.handle_rpc(
                2,
                RaftRpc::VoteReq {
                    partition_id: 0,
                    term: 5,
                    candidate_id: 2,
                    last_log_index: 0,
                    last_log_term: 0,
                },
                1000,
                &mut out,
            );
            assert!(matches!(out[0].1, RaftRpc::VoteResp { granted: true, .. }));
            let ops = n1.take_persist_ops();
            assert!(
                !ops.is_empty(),
                "VoteReq grant must emit PersistOp::HardState"
            );
            store.apply_and_sync(&ops).unwrap();
        }

        // Restart Node 1 from durable RaftStore
        {
            let (_store, states) = crate::storage::RaftStore::open(dir.clone(), 1, true).unwrap();
            let mut n1_restarted = PartitionRaft::from_recovered(
                states.into_iter().next().unwrap(),
                1,
                &ids,
                2000,
                RaftTimings::default(),
            );
            assert_eq!(n1_restarted.current_term, 5);
            assert_eq!(n1_restarted.voted_for, Some(2));

            let mut out = Vec::new();
            n1_restarted.handle_rpc(
                3,
                RaftRpc::VoteReq {
                    partition_id: 0,
                    term: 5,
                    candidate_id: 3,
                    last_log_index: 0,
                    last_log_term: 0,
                },
                2000,
                &mut out,
            );
            assert!(
                matches!(out[0].1, RaftRpc::VoteResp { granted: false, .. }),
                "restarted node MUST NOT grant a second vote in term 5"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_rejects_oversized_snapshot_bytes() {
        // rt#11 regression: snapshots above MAX_SNAPSHOT_BYTES (the bound followers accept)
        // must be rejected so the leader never retains an unbounded, unstreamable snapshot
        // in RAM.
        let mut n = PartitionRaft::new(0, 1, &[1], 1000, RaftTimings::default());
        let _ = n.drain_committed(); // apply the leader no-op so index 1 is applied
        assert_eq!(n.commit_index, 1);

        let oversized = vec![0u8; MAX_SNAPSHOT_BYTES as usize + 1];
        assert!(
            !n.compact_up_to(1, oversized),
            "oversized snapshot must be rejected"
        );
        assert_eq!(n.log_len(), 1, "log must not be compacted");
        assert_eq!(n.snapshot_index(), 0);

        // A snapshot within the bound compacts normally.
        assert!(n.compact_up_to(1, b"ok".to_vec()));
        assert_eq!(n.snapshot_index(), 1);
        assert_eq!(n.log_len(), 0);
    }

    #[test]
    fn append_claiming_foreign_leader_does_not_poison_leader_id() {
        // rt#24 hardening: a peer (from=1) may not claim that another node (leader_id=2) is
        // the leader — NotLeader redirects and topology must never point at a spoofed leader.
        let ids = [1, 2, 3];
        let mut follower = PartitionRaft::new(0, 3, &ids, 1000, RaftTimings::default());
        assert_eq!(follower.leader_id, None);
        let mut out = Vec::new();
        follower.handle_rpc(
            1,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 1,
                leader_id: 2, // foreign leader claim!
                prev_log_index: 0,
                prev_log_term: 0,
                leader_commit: 0,
                sent_at_ms: 1000,
                entries: vec![LogEntryWire {
                    index: 1,
                    term: 1,
                    data: b"x".to_vec(),
                }],
            },
            1000,
            &mut out,
        );
        assert_eq!(
            follower.leader_id, None,
            "spoofed leader_id must be ignored"
        );
        // ... but the append itself is still processed under term rules:
        assert_eq!(follower.last_log_index(), 1);

        // A genuine leader (leader_id == from) is recorded.
        follower.handle_rpc(
            2,
            RaftRpc::AppendReq {
                partition_id: 0,
                term: 1,
                leader_id: 2,
                prev_log_index: 1,
                prev_log_term: 1,
                leader_commit: 0,
                sent_at_ms: 1001,
                entries: Vec::new(),
            },
            1001,
            &mut out,
        );
        assert_eq!(follower.leader_id, Some(2));
    }
}
