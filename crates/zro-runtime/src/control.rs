use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};

use rustc_hash::FxHashMap;
use zro_router::{MessageInspection, SubscriberKey};
use zro_storage::WalRecord;

/// Replicated control-plane event applied lock-free by every shard's local [`ShardRouter`].
#[derive(Debug, Clone)]
pub(crate) enum ControlEvent {
    SubjectRegistered {
        subject_id: u32,
        subject: String,
    },
    SubAdded {
        key: SubscriberKey,
        pattern: String,
        initial_msg_credits: u32,
        initial_byte_credits: u64,
    },
    SubRemoved {
        key: SubscriberKey,
    },
    ConnClosed {
        shard_id: u16,
        conn_id: u32,
    },
    /// Committed Multi-Raft record replicated from Leader to Follower shards so Follower routers
    /// stay hot and ready for instant < 500ms leader failover!
    RaftFollowerCommit {
        partition_id: u16,
        log_index: u64,
        record: WalRecord,
    },
    /// State-machine snapshot installed on a lagging Follower via `InstallSnapshot` (`rt#11`).
    RaftSnapshotInstalled {
        partition_id: u16,
        last_included_index: u64,
        records: Vec<WalRecord>,
    },
    /// Cold-path read-only message inspection request from Admin UI.
    InspectMessages {
        subject_filter: Option<String>,
        limit: usize,
        reply: mpsc::Sender<Vec<MessageInspection>>,
    },
}

struct ControlInner {
    subject_to_id: FxHashMap<String, u32>,
    next_subject_id: u32,
    id_stride: u32,
    /// Global sequence number of `events[0]`.
    base_seq: u64,
    events: VecDeque<ControlEvent>,
    /// Per-shard acknowledged cursor so `events` can be compacted once all shards have drained it.
    shard_cursors: Vec<u64>,
}

impl ControlInner {
    #[inline]
    fn head_seq(&self) -> u64 {
        self.base_seq + self.events.len() as u64
    }

    fn maybe_compact(&mut self) {
        if self.events.is_empty() || self.shard_cursors.is_empty() {
            return;
        }
        let min_cursor = self
            .shard_cursors
            .iter()
            .copied()
            .min()
            .unwrap_or(self.base_seq);
        if min_cursor > self.base_seq {
            let drop_n = (min_cursor - self.base_seq) as usize;
            let drop_n = drop_n.min(self.events.len());
            if drop_n > 0 {
                self.events.drain(..drop_n);
                self.base_seq += drop_n as u64;
            }
        }
    }
}

/// Cold-path metadata registry (`REG_SUBJ`, `SUB`, `UNSUB`, disconnect).
///
/// In a multi-node cluster, each node allocates disjoint strided `subject_id`s
/// (`1 + peer_rank, 1 + peer_rank + stride, ...`) so replicated `SubjectReg`
/// records from peer leaders NEVER collide while keeping `routes[subject_id]` dense `O(1)`.
pub(crate) struct ControlPlane {
    generation: AtomicU64,
    inner: Mutex<ControlInner>,
}

impl ControlPlane {
    pub(crate) fn new(start_id: u32, stride: u32, num_shards: usize) -> Self {
        Self {
            generation: AtomicU64::new(0),
            inner: Mutex::new(ControlInner {
                subject_to_id: FxHashMap::default(),
                next_subject_id: start_id.max(1),
                id_stride: stride.max(1),
                base_seq: 0,
                events: VecDeque::with_capacity(256),
                shard_cursors: vec![0; num_shards.max(1)],
            }),
        }
    }

    #[inline]
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Restore a recovered or replicated `(subject_id, subject)` pair.
    pub(crate) fn restore_subject(&self, subject_id: u32, subject: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.subject_to_id.contains_key(subject) {
            return;
        }
        inner.subject_to_id.insert(subject.to_owned(), subject_id);
        if inner.next_subject_id <= subject_id {
            let diff = subject_id - inner.next_subject_id;
            let steps = (diff / inner.id_stride).saturating_add(1);
            let advance = steps.saturating_mul(inner.id_stride);
            inner.next_subject_id = inner.next_subject_id.saturating_add(advance);
        }
        inner.events.push_back(ControlEvent::SubjectRegistered {
            subject_id,
            subject: subject.to_owned(),
        });
        let head = inner.head_seq();
        self.generation.store(head, Ordering::Release);
    }

    /// Intern a subject string to a globally unique `subject_id: u32`.
    /// Returns `None` if the `u32` ID space is exhausted.
    pub(crate) fn register_subject(&self, subject: &str) -> Option<u32> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&existing) = inner.subject_to_id.get(subject) {
            return Some(existing);
        }
        let id = inner.next_subject_id;
        if id == u32::MAX {
            return None;
        }
        inner.next_subject_id = id.saturating_add(inner.id_stride);
        inner.subject_to_id.insert(subject.to_owned(), id);
        inner.events.push_back(ControlEvent::SubjectRegistered {
            subject_id: id,
            subject: subject.to_owned(),
        });
        let head = inner.head_seq();
        self.generation.store(head, Ordering::Release);
        Some(id)
    }

    pub(crate) fn publish_event(&self, event: ControlEvent) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.events.push_back(event);
        let head = inner.head_seq();
        self.generation.store(head, Ordering::Release);
    }

    /// Fetch all control events since `cursor` for `shard_id`, advance `cursor`,
    /// and compact any prefix already consumed by every shard.
    pub(crate) fn drain_since(
        &self,
        shard_id: usize,
        cursor: &mut u64,
        out: &mut Vec<ControlEvent>,
    ) {
        if self.generation.load(Ordering::Acquire) == *cursor {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let head = inner.head_seq();
        if *cursor < head {
            let start = (*cursor).saturating_sub(inner.base_seq) as usize;
            for ev in inner.events.iter().skip(start) {
                out.push(ev.clone());
            }
            *cursor = head;
        }
        if let Some(slot) = inner.shard_cursors.get_mut(shard_id) {
            *slot = (*slot).max(*cursor);
        }
        inner.maybe_compact();
    }

    /// Return a sorted snapshot of all registered `(subject_id, subject_name)` pairs.
    pub(crate) fn subjects_snapshot(&self) -> Vec<(u32, String)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<(u32, String)> = inner
            .subject_to_id
            .iter()
            .map(|(name, &id)| (id, name.clone()))
            .collect();
        out.sort_unstable_by_key(|(id, _)| *id);
        out
    }
}
