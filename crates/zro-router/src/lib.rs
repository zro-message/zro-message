//! Lock-free, single-shard (`!Send`) routing, scheduling, priority, ACK/DLQ, and lifecycle engine.
//!
//! Each CPU-pinned shard owns a [`ShardRouter`] instance with zero mutexes:
//! - [`SubjectFilter`] & pre-compiled `O(1)` `CompiledRoute` cache indexed by `subject_id: u32`
//! - First-class [`DeliveryCategory`] routing (`Broadcast`, `OneToOne`, `MaxConsumers(N)`)
//! - 4-level [`TimingWheel`] (`O(1)` insert/tick) for scheduled `deliver_at_ms` & delayed retries
//! - 8-lane [`PriorityScheduler`] (WFQ `TZCNT` `O(1)`) for pending & retry traffic
//! - `ActiveMsgIndex` + bounded FIFO-evicted [`TerminalStore`] for `O(1)` `Cancel` and `Update`
//! - Per-`(msg_uuid, consumer)` `ACK` / `NACK` / `TERM` tracking with automatic **Declarative DLQ**
//! - Credit window enforcement emitting `spill_to_disk` actions for slow consumers
//! - Full crash-recovery replay from [`zro_storage::WalRecord`]

mod priority;
mod scheduler;
mod subject;

pub use priority::{PRIORITY_LANES, PriorityScheduler};
pub use scheduler::{ScheduledEntry, TimingWheel};
pub use subject::{SubjectFilter, is_valid_subject_name, pattern_subsumes, subject_matches};

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

use rustc_hash::{FxHashMap, FxHashSet};
use zro_mem::SharedBuf;
use zro_proto::{
    CancelAckInfo, CancelStatus, DeliveryCategory, DeliveryTier, FrameFlags, MAX_SUBJECT_LEN,
    UpdateAckInfo, UpdateMask, UpdateStatus, UuidV7,
};
use zro_storage::WalRecord;

/// Default upper bound on `subject_id` accepted by [`ShardRouter::register_subject`] (prevents OOM).
pub const DEFAULT_MAX_SUBJECT_ID: u32 = 1_048_576;
/// Default maximum pending messages queued per subject before returning `RejectedCapacity`.
pub const DEFAULT_MAX_PENDING_PER_SUBJECT: usize = 65_536;
/// Default maximum active (pending + scheduled) messages in `msg_index`.
pub const DEFAULT_MAX_ACTIVE_MESSAGES: usize = 262_144;
/// Default maximum scheduled entries in the `TimingWheel` (including overflow heap).
pub const DEFAULT_MAX_SCHEDULED_ENTRIES: usize = 262_144;
/// Default bounded FIFO capacity of [`TerminalStore`] for UUIDv7 dedup & terminal status.
pub const DEFAULT_TERMINAL_CAPACITY: usize = 262_144;

/// Globally unique identifier for a subscriber across shards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriberKey {
    pub shard_id: u16,
    pub conn_id: u32,
    pub sub_id: u32,
}

/// Outbound delivery instruction produced by [`ShardRouter`] for the I/O reactor to transmit.
#[derive(Debug, Clone)]
pub struct DeliveryAction {
    pub target: SubscriberKey,
    pub subject_id: u32,
    pub msg_uuid: UuidV7,
    pub category: DeliveryCategory,
    pub flags: FrameFlags,
    pub deliver_at_ms: u64,
    pub payload: SharedBuf,
    /// Raw validated extended-header TLV block (WITHOUT the 2-byte `ext_len` prefix) to be
    /// forwarded verbatim on the `Deliver` frame via
    /// `zro_proto::encode_frame_with_raw_ext` (core#22 / rt#29: never strip `ExtHeader`s).
    pub ext: Option<SharedBuf>,
    /// When `true`, consumer has 0 credits (or existing disk spill backlog): reactor MUST
    /// spill this frame into that consumer's per-consumer `SpillRing` on disk to preserve FIFO
    /// without slowing healthy peers or disconnecting TCP!
    pub spill_to_disk: bool,
}

/// Outcome of processing a consumer's `Opcode::Nack` on an in-flight durable message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NackOutcome {
    RequeuedImmediate { retries: u16 },
    ScheduledRetry { retries: u16, deliver_at_ms: u64 },
    MovedToDlq { dlq_subject_id: u32, retries: u16 },
    DroppedCancelled,
    NotFound,
}

/// Read-only snapshot of an active, scheduled, or in-flight message for admin inspection.
#[derive(Debug, Clone)]
pub struct MessageInspection {
    pub msg_uuid: UuidV7,
    pub subject_id: u32,
    pub subject: String,
    /// `"pending"`, `"scheduled"`, or `"in_flight"`.
    pub state: &'static str,
    pub category: DeliveryCategory,
    pub deliver_at_ms: u64,
    pub already_delivered: u32,
    pub payload_len: usize,
    /// Up to 4 KiB preview of the message payload.
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Subscription {
    key: SubscriberKey,
    filter: SubjectFilter,
    msg_credits: u32,
    byte_credits: u64,
    /// Number of frames currently spilled to disk for this slow consumer.
    /// While > 0, subsequent deliveries also spill to disk so per-consumer FIFO is never violated!
    spilled_frames: u64,
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    epoch: u64,
    targets: Vec<SubscriberKey>,
    rr_cursor: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleState {
    Active,
}

#[derive(Debug, Clone)]
struct ActiveMessage {
    subject_id: u32,
    flags: FrameFlags,
    deliver_at_ms: u64,
    category: DeliveryCategory,
    payload: SharedBuf,
    /// Extended-header TLV block forwarded verbatim on every delivery of this message.
    ext: Option<SharedBuf>,
    state: LifecycleState,
    generation: u32,
    already_delivered: u32,
    delivered_to: Vec<SubscriberKey>,
    retries: u16,
    in_pending: bool,
}

#[derive(Debug, Clone)]
struct InFlightMessage {
    subject_id: u32,
    msg_uuid: UuidV7,
    flags: FrameFlags,
    payload: SharedBuf,
    /// Extended-header TLV block preserved across ACK/NACK redeliveries (core#22 / rt#29).
    ext: Option<SharedBuf>,
    retries: u16,
    sent_at_ms: u64,
    /// Authoritative cancellation flag: set on `cancel()` so a cancelled in-flight message
    /// can NEVER be resurrected on NACK/disconnect/timeout even after terminal history eviction.
    cancelled: bool,
}

/// Independent retry item decoupled from `msg_index` so NACKs from one consumer never
/// overwrite active `MaxConsumers(N)` state or collide with another consumer's NACK.
#[derive(Debug, Clone)]
struct RetryMessage {
    subject_id: u32,
    msg_uuid: UuidV7,
    flags: FrameFlags,
    payload: SharedBuf,
    /// Extended-header TLV block preserved across retries and DLQ routing (core#22 / rt#29).
    ext: Option<SharedBuf>,
    retries: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalKind {
    Delivered(u32),
    Cancelled(u32),
}

/// Bounded FIFO-evicted authoritative terminal & UUIDv7 deduplication store.
///
/// Unlike a lossy fixed-way cache that evicts recent entries on hash collisions,
/// `TerminalStore` evicts strictly in oldest-first FIFO order (and optionally by age),
/// guaranteeing reliable UUIDv7 deduplication across `capacity` messages with zero
/// steady-state heap allocations once warmed up.
struct TerminalStore {
    map: FxHashMap<UuidV7, (TerminalKind, u64)>,
    order: VecDeque<UuidV7>,
    max_entries: usize,
    max_age_ms: u64,
}

impl TerminalStore {
    fn new(max_entries: usize, max_age_ms: u64) -> Self {
        Self {
            map: FxHashMap::default(),
            order: VecDeque::new(),
            max_entries,
            max_age_ms,
        }
    }

    #[inline]
    fn get(&self, uuid: UuidV7) -> Option<TerminalKind> {
        self.map.get(&uuid).map(|(k, _)| *k)
    }

    #[inline]
    fn insert(&mut self, uuid: UuidV7, kind: TerminalKind, now_ms: u64) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(entry) = self.map.get_mut(&uuid) {
            entry.0 = kind;
            entry.1 = now_ms;
            return;
        }
        self.evict_if_needed(now_ms);
        self.map.insert(uuid, (kind, now_ms));
        self.order.push_back(uuid);
    }

    fn set_capacity(&mut self, max_entries: usize) {
        self.max_entries = max_entries;
        while self.map.len() > self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
    }

    fn set_ttl_ms(&mut self, max_age_ms: u64) {
        self.max_age_ms = max_age_ms;
    }

    #[inline]
    fn evict_if_needed(&mut self, now_ms: u64) {
        if self.max_age_ms > 0 {
            // Amortized O(1): only pop expired entries from the front of the FIFO queue.
            while let Some(&front) = self.order.front() {
                let expired = self
                    .map
                    .get(&front)
                    .map(|(_, ts)| now_ms.saturating_sub(*ts) > self.max_age_ms)
                    .unwrap_or(true);
                if expired {
                    self.order.pop_front();
                    self.map.remove(&front);
                } else {
                    break;
                }
            }
        }
        while self.map.len() >= self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
    }
}

/// Result of publishing a message into the authoritative owner shard's [`ShardRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    DispatchedNow {
        delivered: u32,
    },
    /// Message replaced an earlier unconsumed pending message on a conflated subject (`Feature #4`).
    Conflated {
        replaced_uuid: UuidV7,
    },
    Scheduled,
    DuplicateIgnored,
    /// Rejected because the router reached a configured memory bound
    /// (`max_active_messages`, `max_pending_per_subject`, or `max_scheduled_entries`).
    RejectedCapacity,
}

#[derive(Debug, Clone)]
struct LastValueEntry {
    msg_uuid: UuidV7,
    flags: FrameFlags,
    deliver_at_ms: u64,
    payload: SharedBuf,
    ext: Option<SharedBuf>,
}

/// Single-shard lock-free router, Timing Wheel, 8-lane WFQ Priority, ACK/DLQ, and UUIDv7 lifecycle manager.
pub struct ShardRouter {
    subjects: Vec<Option<String>>,
    routes: Vec<Option<CompiledRoute>>,
    route_epoch: u64,
    subs: FxHashMap<SubscriberKey, Subscription>,
    wheel: TimingWheel,
    stale_wheel_entries: usize,
    msg_index: FxHashMap<UuidV7, ActiveMessage>,
    terminal_store: TerminalStore,
    /// Pending `OneToOne` / `MaxConsumers(N)` messages per subject, ordered by 8-lane WFQ priority.
    pending_by_subject: FxHashMap<u32, PriorityScheduler<UuidV7>>,
    /// Immediate/credit-starved retry messages per subject, ordered by 8-lane WFQ priority.
    pending_retries_by_subject: FxHashMap<u32, PriorityScheduler<RetryMessage>>,
    /// Pending DLQ messages queued when no DLQ subscriber was online or had credits.
    pending_dlq_by_subject: FxHashMap<u32, VecDeque<RetryMessage>>,
    /// Delayed retries scheduled by `nack()` with `retry_deliver_at_ms > now_ms`.
    delayed_retries: FxHashMap<u64, RetryMessage>,
    delayed_retry_heap: BinaryHeap<Reverse<(u64, u64)>>,
    next_retry_id: u64,

    /// Unacknowledged in-flight durable messages (`(msg_uuid, consumer)` -> payload + retry count).
    in_flight: FxHashMap<(UuidV7, SubscriberKey), InFlightMessage>,
    /// Maximum NACK retries before automatic Dead-Letter Queue routing.
    max_retries: u16,
    /// Enable spill-to-disk actions when slow consumers exhaust credits.
    spill_enabled: bool,

    /// Last observed wall-clock timestamp (ms) for internal lifecycle operations.
    last_now_ms: u64,

    /// Memory / DoS bounds.
    max_subject_id: u32,
    max_pending_per_subject: usize,
    max_active_messages: usize,
    max_scheduled_entries: usize,

    /// Opt-in Last-Value / Conflation Mode per subject pattern (`Feature #4`).
    conflation_filters: Vec<SubjectFilter>,
    /// Dense `O(1)` cache indexed by `subject_id` (zero pattern matching on hot path).
    conflated_subjects: Vec<bool>,
    /// Most recent unconsumed pending `OneToOne`/`MaxConsumers` UUID per conflated subject.
    latest_pending_by_subject: FxHashMap<u32, UuidV7>,
    /// Last-Value Cache (LVC) for conflated `Broadcast` subjects (delivered to new subscribers).
    last_value_cache: FxHashMap<u32, LastValueEntry>,
}

impl ShardRouter {
    pub fn new(now_ms: u64) -> Self {
        Self {
            subjects: vec![None],
            routes: vec![None],
            route_epoch: 1,
            subs: FxHashMap::default(),
            wheel: TimingWheel::new(now_ms),
            stale_wheel_entries: 0,
            msg_index: FxHashMap::default(),
            terminal_store: TerminalStore::new(DEFAULT_TERMINAL_CAPACITY, 0),
            pending_by_subject: FxHashMap::default(),
            pending_retries_by_subject: FxHashMap::default(),
            pending_dlq_by_subject: FxHashMap::default(),
            delayed_retries: FxHashMap::default(),
            delayed_retry_heap: BinaryHeap::new(),
            next_retry_id: 1,
            in_flight: FxHashMap::default(),
            max_retries: 3,
            spill_enabled: false,
            last_now_ms: now_ms,
            max_subject_id: DEFAULT_MAX_SUBJECT_ID,
            max_pending_per_subject: DEFAULT_MAX_PENDING_PER_SUBJECT,
            max_active_messages: DEFAULT_MAX_ACTIVE_MESSAGES,
            max_scheduled_entries: DEFAULT_MAX_SCHEDULED_ENTRIES,
            conflation_filters: Vec::new(),
            conflated_subjects: vec![false],
            latest_pending_by_subject: FxHashMap::default(),
            last_value_cache: FxHashMap::default(),
        }
    }

    /// Configure opt-in subject wildcard patterns that use Last-Value / Conflation Mode (`Feature #4`).
    pub fn set_conflation_patterns(&mut self, patterns: &[String]) {
        self.conflation_filters = patterns
            .iter()
            .filter_map(|p| SubjectFilter::try_parse(p))
            .collect();
        self.conflated_subjects.resize(self.subjects.len(), false);
        for (idx, subj_opt) in self.subjects.iter().enumerate() {
            self.conflated_subjects[idx] = subj_opt
                .as_deref()
                .is_some_and(|s| self.conflation_filters.iter().any(|f| f.matches(s)));
        }
    }

    #[inline]
    pub fn is_conflated_subject(&self, subject_id: u32) -> bool {
        self.conflated_subjects
            .get(subject_id as usize)
            .copied()
            .unwrap_or(false)
    }

    pub fn set_max_retries(&mut self, max_retries: u16) {
        self.max_retries = max_retries;
    }

    pub fn set_spill_enabled(&mut self, enabled: bool) {
        self.spill_enabled = enabled;
    }

    /// Configure upper bound on `subject_id` accepted by `register_subject` / `try_register_subject`.
    pub fn set_max_subject_id(&mut self, max_subject_id: u32) {
        self.max_subject_id = max_subject_id;
    }

    /// Configure maximum pending messages allowed per subject before `PublishOutcome::RejectedCapacity`.
    pub fn set_max_pending_per_subject(&mut self, max_pending: usize) {
        self.max_pending_per_subject = max_pending;
    }

    /// Configure maximum active (pending + scheduled) messages in `msg_index`.
    pub fn set_max_active_messages(&mut self, max_active: usize) {
        self.max_active_messages = max_active;
    }

    /// Configure maximum scheduled entries in `TimingWheel` (including overflow heap).
    pub fn set_max_scheduled_entries(&mut self, max_scheduled: usize) {
        self.max_scheduled_entries = max_scheduled;
    }

    /// Configure maximum entries retained in the FIFO terminal/dedup store.
    pub fn set_terminal_capacity(&mut self, max_entries: usize) {
        self.terminal_store.set_capacity(max_entries);
    }

    /// Configure optional age-based TTL (ms, `0` = capacity-only FIFO) for terminal/dedup entries.
    pub fn set_terminal_ttl_ms(&mut self, ttl_ms: u64) {
        self.terminal_store.set_ttl_ms(ttl_ms);
    }

    pub fn subject_name(&self, subject_id: u32) -> Option<&str> {
        self.subjects
            .get(subject_id as usize)
            .and_then(|s| s.as_deref())
    }

    /// Register `subject_id -> subject` if `subject_id <= max_subject_id` and the subject
    /// name fits `zro_proto::MAX_SUBJECT_LEN` (rt#13: a name longer than the WAL `u16`
    /// length prefix would panic or corrupt records downstream).
    /// Returns `false` (without allocating) if either bound is exceeded.
    pub fn try_register_subject(&mut self, subject_id: u32, subject: String) -> bool {
        if subject_id > self.max_subject_id {
            return false;
        }
        if subject.len() > MAX_SUBJECT_LEN {
            return false;
        }
        let idx = subject_id as usize;
        if self.subjects.len() <= idx {
            self.subjects.resize(idx + 1, None);
            self.routes.resize(idx + 1, None);
            self.conflated_subjects.resize(idx + 1, false);
        }
        let is_conflated = self.conflation_filters.iter().any(|f| f.matches(&subject));
        self.subjects[idx] = Some(subject);
        self.routes[idx] = None;
        self.conflated_subjects[idx] = is_conflated;
        true
    }

    /// Register `subject_id -> subject`, silently ignoring out-of-bounds IDs (`> max_subject_id`)
    /// to prevent OOM panics on corrupt WAL records or hostile callers.
    pub fn register_subject(&mut self, subject_id: u32, subject: String) {
        let _ = self.try_register_subject(subject_id, subject);
    }

    pub fn add_subscription(
        &mut self,
        key: SubscriberKey,
        pattern: &str,
        initial_msg_credits: u32,
        initial_byte_credits: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        let filter = SubjectFilter::parse(pattern);
        // Preserve existing `spilled_frames` if re-subscribing with the same SubscriberKey
        // so per-consumer disk spill FIFO is never broken.
        let existing_spilled = self.subs.get(&key).map(|s| s.spilled_frames).unwrap_or(0);
        self.subs.insert(
            key,
            Subscription {
                key,
                filter: filter.clone(),
                msg_credits: initial_msg_credits,
                byte_credits: initial_byte_credits,
                spilled_frames: existing_spilled,
            },
        );
        self.route_epoch = self.route_epoch.wrapping_add(1);

        if filter.is_valid() {
            let now_ms = self.last_now_ms;
            // Deliver Last-Value Cache snapshots for matching conflated Broadcast subjects.
            self.deliver_lvc_to_subscriber(key, &filter, out);
            self.drain_matching_subjects(&filter, now_ms, out);
        }
    }

    fn deliver_lvc_to_subscriber(
        &mut self,
        key: SubscriberKey,
        filter: &SubjectFilter,
        out: &mut Vec<DeliveryAction>,
    ) {
        if self.last_value_cache.is_empty() {
            return;
        }
        let mut matched: Vec<(u32, LastValueEntry)> = Vec::new();
        for (&sid, entry) in &self.last_value_cache {
            if let Some(name) = self.subject_name(sid)
                && filter.matches(name)
            {
                matched.push((sid, entry.clone()));
            }
        }
        matched.sort_unstable_by_key(|(sid, _)| *sid);
        for (sid, entry) in matched {
            let Some(sub) = self.subs.get_mut(&key) else {
                break;
            };
            let plen = entry.payload.len() as u64;
            if sub.msg_credits == 0 || sub.byte_credits < plen || sub.spilled_frames > 0 {
                continue;
            }
            sub.msg_credits -= 1;
            sub.byte_credits -= plen;
            out.push(DeliveryAction {
                target: key,
                subject_id: sid,
                msg_uuid: entry.msg_uuid,
                category: DeliveryCategory::Broadcast,
                flags: entry.flags,
                deliver_at_ms: entry.deliver_at_ms,
                payload: entry.payload,
                ext: entry.ext,
                spill_to_disk: false,
            });
        }
    }

    /// Remove a subscription and requeue any unacknowledged in-flight durable messages
    /// into pending retry queues (prefer [`Self::remove_subscription_with_redelivery`] so
    /// healthy competing consumers receive them immediately).
    ///
    /// The subscriber's `MaxConsumers(N)` delivery slots are released (core#30) so a
    /// consumer that re-subscribes with a fresh identity cannot exhaust `N` alone.
    pub fn remove_subscription(&mut self, key: SubscriberKey) {
        if self.subs.remove(&key).is_some() {
            self.route_epoch = self.route_epoch.wrapping_add(1);
        }
        self.release_delivered_slots_for(|k| k == &key);
        self.requeue_inflight_for(|k| k == key);
    }

    /// Remove a subscription, clean up all its `in_flight` entries, and immediately redeliver
    /// unacknowledged non-cancelled durable messages to healthy competing consumers (or queue
    /// them to `pending_retries_by_subject` if none are available).
    pub fn remove_subscription_with_redelivery(
        &mut self,
        key: SubscriberKey,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> usize {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if self.subs.remove(&key).is_some() {
            self.route_epoch = self.route_epoch.wrapping_add(1);
        }
        self.release_delivered_slots_for(|k| k == &key);
        self.redeliver_inflight_for(|k| k == key, now_ms, out)
    }

    /// Return a bounded read-only snapshot of currently active (`pending` / `scheduled`) and
    /// unacknowledged `in_flight` messages for admin inspection (off hot-path).
    pub fn inspect_messages(
        &self,
        subject_filter: Option<&str>,
        now_ms: u64,
        limit: usize,
    ) -> Vec<MessageInspection> {
        const MAX_PREVIEW_BYTES: usize = 4096;
        let cap = limit.clamp(1, 500);
        let filter = subject_filter.map(str::trim).filter(|s| !s.is_empty());
        let mut out = Vec::new();
        let mut seen = FxHashSet::default();

        for (&msg_uuid, msg) in &self.msg_index {
            if out.len() >= cap {
                break;
            }
            let subj = self
                .subjects
                .get(msg.subject_id as usize)
                .and_then(|o| o.as_deref())
                .unwrap_or("");
            if let Some(f) = filter
                && subj != f
                && !subject_matches(f, subj)
            {
                continue;
            }
            let state = if msg.deliver_at_ms > now_ms {
                "scheduled"
            } else {
                "pending"
            };
            let slice = msg.payload.as_slice();
            let preview_len = slice.len().min(MAX_PREVIEW_BYTES);
            seen.insert(msg_uuid);
            out.push(MessageInspection {
                msg_uuid,
                subject_id: msg.subject_id,
                subject: subj.to_owned(),
                state,
                category: msg.category,
                deliver_at_ms: msg.deliver_at_ms,
                already_delivered: msg.already_delivered,
                payload_len: slice.len(),
                payload: slice[..preview_len].to_vec(),
            });
        }

        for ((msg_uuid, _sub), inf) in &self.in_flight {
            if out.len() >= cap {
                break;
            }
            if inf.cancelled || seen.contains(msg_uuid) {
                continue;
            }
            let subj = self
                .subjects
                .get(inf.subject_id as usize)
                .and_then(|o| o.as_deref())
                .unwrap_or("");
            if let Some(f) = filter
                && subj != f
                && !subject_matches(f, subj)
            {
                continue;
            }
            let slice = inf.payload.as_slice();
            let preview_len = slice.len().min(MAX_PREVIEW_BYTES);
            seen.insert(*msg_uuid);
            out.push(MessageInspection {
                msg_uuid: *msg_uuid,
                subject_id: inf.subject_id,
                subject: subj.to_owned(),
                state: "in_flight",
                category: DeliveryCategory::OneToOne,
                deliver_at_ms: inf.sent_at_ms,
                already_delivered: 1,
                payload_len: slice.len(),
                payload: slice[..preview_len].to_vec(),
            });
        }

        out.sort_unstable_by_key(|m| m.msg_uuid);
        out
    }

    /// Remove all subscriptions for `(shard_id, conn_id)` and requeue any unacknowledged
    /// in-flight durable messages (prefer [`Self::remove_connection_with_redelivery`]).
    ///
    /// The connection's `MaxConsumers(N)` delivery slots are released (core#30) so a
    /// reconnecting consumer (new `conn_id`) cannot exhaust `N` alone.
    pub fn remove_connection(&mut self, shard_id: u16, conn_id: u32) {
        let before = self.subs.len();
        self.subs
            .retain(|k, _| !(k.shard_id == shard_id && k.conn_id == conn_id));
        if self.subs.len() != before {
            self.route_epoch = self.route_epoch.wrapping_add(1);
        }
        self.release_delivered_slots_for(|k| k.shard_id == shard_id && k.conn_id == conn_id);
        self.requeue_inflight_for(|k| k.shard_id == shard_id && k.conn_id == conn_id);
    }

    /// Remove all subscriptions for `(shard_id, conn_id)`, purge all its `in_flight` entries,
    /// and immediately redeliver unacknowledged non-cancelled durable messages to healthy peers.
    pub fn remove_connection_with_redelivery(
        &mut self,
        shard_id: u16,
        conn_id: u32,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> usize {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let before = self.subs.len();
        self.subs
            .retain(|k, _| !(k.shard_id == shard_id && k.conn_id == conn_id));
        if self.subs.len() != before {
            self.route_epoch = self.route_epoch.wrapping_add(1);
        }
        self.release_delivered_slots_for(|k| k.shard_id == shard_id && k.conn_id == conn_id);
        self.redeliver_inflight_for(
            |k| k.shard_id == shard_id && k.conn_id == conn_id,
            now_ms,
            out,
        )
    }

    /// Release `MaxConsumers(N)` cap slots held by disconnected/unsubscribed consumers
    /// (core#30): removes their keys from every active message's `delivered_to` and restores
    /// the corresponding `already_delivered` count so reconnecting or new consumers can fill
    /// the freed slots. Only ACTIVE messages are affected; completed (terminal) messages stay
    /// completed. Complexity: `O(|msg_index|)` per disconnect event (bounded by
    /// `max_active_messages`), which is acceptable on the connection-teardown path.
    fn release_delivered_slots_for(&mut self, pred: impl Fn(&SubscriberKey) -> bool) {
        if self.msg_index.is_empty() {
            return;
        }
        for m in self.msg_index.values_mut() {
            if m.delivered_to.is_empty() {
                continue;
            }
            let before = m.delivered_to.len();
            m.delivered_to.retain(|k| !pred(k));
            if m.delivered_to.len() != before {
                let released = (before - m.delivered_to.len()) as u32;
                m.already_delivered = m
                    .already_delivered
                    .saturating_sub(released)
                    .max(m.delivered_to.len() as u32);
            }
        }
    }

    /// Consumers holding `msg_uuid` in-flight whose entries were marked cancelled by a
    /// prior [`Self::cancel`] call — the recipients for an `Opcode::CancelNotify`
    /// cooperative-cancellation frame (core#22).
    ///
    /// Call this immediately AFTER `cancel(msg_uuid)`: those entries stay in `in_flight`
    /// (flagged `cancelled`) until each consumer `ACK`/`NACK`s or the ACK-timeout sweep
    /// removes them, so the broker can notify them while they still hold the message.
    /// The reactor should then encode zero-body `CancelNotify` frames (subject_id of the
    /// cancelled message, `aux = sub_id`) addressed to each returned [`SubscriberKey`].
    pub fn cancel_notify_recipients(&self, msg_uuid: UuidV7) -> Vec<SubscriberKey> {
        self.in_flight
            .iter()
            .filter(|((u, _), entry)| *u == msg_uuid && entry.cancelled)
            .map(|((_, k), _)| *k)
            .collect()
    }

    /// Sweep `in_flight` for durable messages that have exceeded `ack_wait_ms` without an ACK.
    ///
    /// Timed-out non-cancelled messages have their retry count incremented (saturating) and are
    /// either redelivered to an eligible consumer / queued to pending retries, or escalated to
    /// `dlq.<subject>` if `retries > max_retries` and a DLQ subject is registered.
    pub fn sweep_ack_timeouts(
        &mut self,
        now_ms: u64,
        ack_wait_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> usize {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if ack_wait_ms == 0 || self.in_flight.is_empty() {
            return 0;
        }
        let expired_keys: Vec<(UuidV7, SubscriberKey)> = self
            .in_flight
            .iter()
            .filter_map(|(&k, v)| {
                if now_ms.saturating_sub(v.sent_at_ms) >= ack_wait_ms {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();

        let count = expired_keys.len();
        for key in expired_keys {
            let Some(inflight) = self.in_flight.remove(&key) else {
                continue;
            };
            if inflight.cancelled
                || matches!(
                    self.terminal_store.get(inflight.msg_uuid),
                    Some(TerminalKind::Cancelled(_))
                )
            {
                continue;
            }
            let exceeded = inflight.retries >= self.max_retries;
            let next_retries = inflight.retries.saturating_add(1);
            if exceeded {
                if let Some(dlq_sid) = self.find_dlq_subject_id(inflight.subject_id) {
                    self.route_to_dlq(
                        inflight.subject_id,
                        dlq_sid,
                        inflight.msg_uuid,
                        inflight.flags,
                        inflight.payload,
                        inflight.ext.as_ref(),
                        now_ms,
                        out,
                    );
                }
                continue;
            }
            let retry = RetryMessage {
                subject_id: inflight.subject_id,
                msg_uuid: inflight.msg_uuid,
                flags: inflight.flags,
                payload: inflight.payload,
                ext: inflight.ext,
                retries: next_retries,
            };
            self.dispatch_or_enqueue_retry(retry, now_ms, out);
        }
        count
    }

    /// Replenish a consumer's credit window (`Opcode::Credit`).
    /// Returns `(available_msg_credits, available_byte_credits, has_spilled_backlog)`.
    ///
    /// Prefer [`Self::add_credits_and_drain`] so queued `OneToOne`/`MaxConsumers`/retry messages
    /// are immediately dispatched when credits become available.
    pub fn add_credits(
        &mut self,
        key: SubscriberKey,
        msg_credits: u32,
        byte_credits: u64,
    ) -> (u32, u64, bool) {
        if let Some(sub) = self.subs.get_mut(&key) {
            sub.msg_credits = sub.msg_credits.saturating_add(msg_credits);
            sub.byte_credits = sub.byte_credits.saturating_add(byte_credits);
            return (sub.msg_credits, sub.byte_credits, sub.spilled_frames > 0);
        }
        (0, 0, false)
    }

    /// Replenish a consumer's credit window AND immediately drain any matching pending,
    /// retry, or DLQ messages into `out` if the consumer has no disk spill backlog.
    pub fn add_credits_and_drain(
        &mut self,
        key: SubscriberKey,
        msg_credits: u32,
        byte_credits: u64,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> (u32, u64, bool) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let (mc, bc, has_spill, filter) = match self.subs.get_mut(&key) {
            Some(sub) => {
                sub.msg_credits = sub.msg_credits.saturating_add(msg_credits);
                sub.byte_credits = sub.byte_credits.saturating_add(byte_credits);
                (
                    sub.msg_credits,
                    sub.byte_credits,
                    sub.spilled_frames > 0,
                    if sub.spilled_frames == 0 && sub.msg_credits > 0 && sub.byte_credits > 0 {
                        Some(sub.filter.clone())
                    } else {
                        None
                    },
                )
            }
            None => return (0, 0, false),
        };
        if let Some(f) = filter
            && f.is_valid()
        {
            self.drain_matching_subjects(&f, now_ms, out);
        }
        let (mc2, bc2, has_spill2) = self
            .subs
            .get(&key)
            .map(|s| (s.msg_credits, s.byte_credits, s.spilled_frames > 0))
            .unwrap_or((mc, bc, has_spill));
        (mc2, bc2, has_spill2)
    }

    /// Account for `drained_msgs` frames (and `drained_bytes`) drained back out of a slow
    /// consumer's `SpillRing`. Prefer [`Self::on_spill_drained_and_drain`] to also drain
    /// pending messages once `spilled_frames` reaches `0`.
    pub fn on_spill_drained(&mut self, key: SubscriberKey, drained_msgs: u32, drained_bytes: u64) {
        if let Some(sub) = self.subs.get_mut(&key) {
            sub.spilled_frames = sub.spilled_frames.saturating_sub(drained_msgs as u64);
            sub.msg_credits = sub.msg_credits.saturating_sub(drained_msgs);
            sub.byte_credits = sub.byte_credits.saturating_sub(drained_bytes);
        }
    }

    /// Account for drained `SpillRing` frames AND drain matching pending queues into `out`
    /// once `spilled_frames == 0` and credits remain.
    pub fn on_spill_drained_and_drain(
        &mut self,
        key: SubscriberKey,
        drained_msgs: u32,
        drained_bytes: u64,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let filter = match self.subs.get_mut(&key) {
            Some(sub) => {
                sub.spilled_frames = sub.spilled_frames.saturating_sub(drained_msgs as u64);
                sub.msg_credits = sub.msg_credits.saturating_sub(drained_msgs);
                sub.byte_credits = sub.byte_credits.saturating_sub(drained_bytes);
                if sub.spilled_frames == 0 && sub.msg_credits > 0 && sub.byte_credits > 0 {
                    Some(sub.filter.clone())
                } else {
                    None
                }
            }
            None => None,
        };
        if let Some(f) = filter
            && f.is_valid()
        {
            self.drain_matching_subjects(&f, now_ms, out);
        }
    }

    /// Roll back `spilled_frames` for `key` when the runtime's `SpillRing::push_frame` fails
    /// (e.g. `SpillQuotaExceeded` or I/O error) so the consumer is not permanently trapped in spill mode.
    pub fn revert_spilled_frame(&mut self, key: SubscriberKey) {
        if let Some(sub) = self.subs.get_mut(&key) {
            sub.spilled_frames = sub.spilled_frames.saturating_sub(1);
        }
    }

    /// Roll back `spilled_frames` AND remove the `in_flight` entry for `(msg_uuid, key)`
    /// when the runtime's `SpillRing::push_frame` fails for a durable message.
    pub fn revert_spilled_frame_for_msg(&mut self, key: SubscriberKey, msg_uuid: UuidV7) {
        self.revert_spilled_frame(key);
        self.in_flight.remove(&(msg_uuid, key));
    }

    #[inline]
    pub fn scheduled_count(&self) -> usize {
        self.wheel.len() + self.delayed_retries.len()
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Total pending messages currently queued across all subjects (primary + retries + DLQ).
    pub fn pending_count(&self) -> usize {
        let p: usize = self.pending_by_subject.values().map(|q| q.len()).sum();
        let r: usize = self
            .pending_retries_by_subject
            .values()
            .map(|q| q.len())
            .sum();
        let d: usize = self.pending_dlq_by_subject.values().map(|q| q.len()).sum();
        p + r + d
    }

    #[inline]
    fn pending_count_for_subject(&self, subject_id: u32) -> usize {
        self.pending_by_subject
            .get(&subject_id)
            .map(|q| q.len())
            .unwrap_or(0)
    }

    /// Replay a persisted [`WalRecord`] during shard crash recovery (`open_and_recover`).
    ///
    /// Restores subjects, scheduled Timing Wheel timers, pending durable queues, updated payloads,
    /// `MaxConsumers(N)` partial delivery counts, and Cancel tombstones so cancelled messages
    /// NEVER resurrect after `kill -9`.
    pub fn replay_wal_record(&mut self, rec: WalRecord, now_ms: u64) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        match rec {
            WalRecord::SubjectReg {
                subject_id,
                subject,
            } => {
                self.register_subject(subject_id, subject);
            }
            WalRecord::Publish {
                subject_id,
                msg_uuid,
                category,
                flags,
                deliver_at_ms,
                payload,
            } => {
                if self.msg_index.contains_key(&msg_uuid)
                    || self.terminal_store.get(msg_uuid).is_some()
                {
                    return;
                }
                let category = category.normalized();
                // Consistent Broadcast semantics: immediate Broadcast is fire-and-forget,
                // never queued into `pending_by_subject` on replay.
                if deliver_at_ms <= now_ms && category == DeliveryCategory::Broadcast {
                    self.terminal_store
                        .insert(msg_uuid, TerminalKind::Delivered(0), now_ms);
                    return;
                }
                let shared = SharedBuf::from_slice(&payload);
                let in_pending = deliver_at_ms <= now_ms;
                self.msg_index.insert(
                    msg_uuid,
                    ActiveMessage {
                        subject_id,
                        flags,
                        deliver_at_ms,
                        category,
                        payload: shared,
                        ext: None,
                        state: LifecycleState::Active,
                        generation: 0,
                        already_delivered: 0,
                        delivered_to: Vec::new(),
                        retries: 0,
                        in_pending,
                    },
                );
                if deliver_at_ms > now_ms {
                    self.wheel.schedule(ScheduledEntry {
                        deliver_at_ms,
                        msg_uuid,
                        generation: 0,
                    });
                } else {
                    self.pending_by_subject
                        .entry(subject_id)
                        .or_default()
                        .push(flags.priority(), msg_uuid);
                }
            }
            WalRecord::PublishExt {
                subject_id,
                msg_uuid,
                category,
                flags,
                deliver_at_ms,
                ext,
                payload,
            } => {
                if self.msg_index.contains_key(&msg_uuid)
                    || self.terminal_store.get(msg_uuid).is_some()
                {
                    return;
                }
                let category = category.normalized();
                if deliver_at_ms <= now_ms && category == DeliveryCategory::Broadcast {
                    self.terminal_store
                        .insert(msg_uuid, TerminalKind::Delivered(0), now_ms);
                    return;
                }
                let shared = SharedBuf::from_slice(&payload);
                let ext_shared = SharedBuf::from_slice(&ext);
                let in_pending = deliver_at_ms <= now_ms;
                self.msg_index.insert(
                    msg_uuid,
                    ActiveMessage {
                        subject_id,
                        flags,
                        deliver_at_ms,
                        category,
                        payload: shared,
                        ext: Some(ext_shared),
                        state: LifecycleState::Active,
                        generation: 0,
                        already_delivered: 0,
                        delivered_to: Vec::new(),
                        retries: 0,
                        in_pending,
                    },
                );
                if deliver_at_ms > now_ms {
                    self.wheel.schedule(ScheduledEntry {
                        deliver_at_ms,
                        msg_uuid,
                        generation: 0,
                    });
                } else {
                    self.pending_by_subject
                        .entry(subject_id)
                        .or_default()
                        .push(flags.priority(), msg_uuid);
                }
            }
            WalRecord::Update {
                subject_id: _,
                msg_uuid,
                mask,
                deliver_at_ms,
                category,
                priority,
                payload,
            } => {
                let mut remove_from_pending: Option<u32> = None;
                let mut add_to_pending: Option<(u32, u8)> = None;
                let mut mark_terminal: Option<(u32, u32)> = None;

                if let Some(msg) = self.msg_index.get_mut(&msg_uuid) {
                    if mask.contains(UpdateMask::PAYLOAD)
                        && let Some(p) = payload
                    {
                        msg.payload = SharedBuf::from_slice(&p);
                    }
                    if mask.contains(UpdateMask::CATEGORY) {
                        msg.category = category.normalized();
                    }
                    if mask.contains(UpdateMask::PRIORITY) {
                        msg.flags = msg.flags.with_priority(priority);
                    }
                    if mask.contains(UpdateMask::DELIVER_AT) {
                        let was_scheduled = msg.deliver_at_ms > now_ms;
                        msg.deliver_at_ms = deliver_at_ms;
                        msg.generation = msg.generation.wrapping_add(1);
                        if was_scheduled {
                            self.stale_wheel_entries += 1;
                        }
                        let generation = msg.generation;
                        let sid = msg.subject_id;
                        if deliver_at_ms > now_ms {
                            if msg.in_pending {
                                msg.in_pending = false;
                                remove_from_pending = Some(sid);
                            }
                            self.wheel.schedule(ScheduledEntry {
                                deliver_at_ms,
                                msg_uuid,
                                generation,
                            });
                        } else if msg.category == DeliveryCategory::Broadcast {
                            if msg.in_pending {
                                msg.in_pending = false;
                                remove_from_pending = Some(sid);
                            }
                            mark_terminal = Some((sid, msg.already_delivered));
                        } else if !msg.in_pending {
                            msg.in_pending = true;
                            add_to_pending = Some((sid, msg.flags.priority()));
                        }
                    } else if mask.contains(UpdateMask::CATEGORY) && msg.deliver_at_ms <= now_ms {
                        let sid = msg.subject_id;
                        match msg.category {
                            DeliveryCategory::Broadcast => {
                                if msg.in_pending {
                                    msg.in_pending = false;
                                    remove_from_pending = Some(sid);
                                }
                                mark_terminal = Some((sid, msg.already_delivered));
                            }
                            DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_) => {
                                let cap = msg.category.to_max_consumers();
                                if msg.already_delivered >= cap {
                                    if msg.in_pending {
                                        msg.in_pending = false;
                                        remove_from_pending = Some(sid);
                                    }
                                    mark_terminal = Some((sid, msg.already_delivered));
                                }
                            }
                        }
                    }
                }

                if let Some(sid) = remove_from_pending {
                    self.remove_from_pending(sid, msg_uuid);
                }
                if let Some((_, delivered)) = mark_terminal {
                    self.msg_index.remove(&msg_uuid);
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Delivered(delivered),
                        now_ms,
                    );
                } else if let Some((sid, prio)) = add_to_pending {
                    self.pending_by_subject
                        .entry(sid)
                        .or_default()
                        .push(prio, msg_uuid);
                }
                self.maybe_compact_wheel();
            }
            WalRecord::Cancel { msg_uuid, .. } => {
                let already = if let Some(m) = self.msg_index.remove(&msg_uuid) {
                    if m.in_pending {
                        self.remove_from_pending(m.subject_id, msg_uuid);
                    }
                    if m.deliver_at_ms > now_ms {
                        self.stale_wheel_entries += 1;
                    }
                    m.already_delivered
                } else {
                    0
                };
                self.mark_inflight_and_retries_cancelled(msg_uuid);
                self.terminal_store
                    .insert(msg_uuid, TerminalKind::Cancelled(already), now_ms);
                self.maybe_compact_wheel();
            }
            WalRecord::Delivered {
                msg_uuid,
                delivered_count,
                completed,
            } => {
                if completed {
                    if let Some(m) = self.msg_index.remove(&msg_uuid)
                        && m.in_pending
                    {
                        self.remove_from_pending(m.subject_id, msg_uuid);
                    }
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Delivered(delivered_count),
                        now_ms,
                    );
                } else if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                    m.already_delivered = m.already_delivered.max(delivered_count);
                    let cat = m.category.normalized();
                    if matches!(
                        cat,
                        DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_)
                    ) && m.already_delivered >= cat.to_max_consumers()
                    {
                        let sid = m.subject_id;
                        let total = m.already_delivered;
                        let was_pending = m.in_pending;
                        self.msg_index.remove(&msg_uuid);
                        if was_pending {
                            self.remove_from_pending(sid, msg_uuid);
                        }
                        self.terminal_store.insert(
                            msg_uuid,
                            TerminalKind::Delivered(total),
                            now_ms,
                        );
                    }
                }
            }
            WalRecord::DeliveredTo {
                msg_uuid,
                shard_id,
                conn_id,
                sub_id,
                delivered_count,
                completed,
            } => {
                let consumer = SubscriberKey {
                    shard_id,
                    conn_id,
                    sub_id,
                };
                if completed {
                    if let Some(m) = self.msg_index.remove(&msg_uuid)
                        && m.in_pending
                    {
                        self.remove_from_pending(m.subject_id, msg_uuid);
                    }
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Delivered(delivered_count),
                        now_ms,
                    );
                } else if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                    if !m.delivered_to.contains(&consumer) {
                        m.delivered_to.push(consumer);
                    }
                    m.already_delivered = m
                        .already_delivered
                        .max(delivered_count)
                        .max(m.delivered_to.len() as u32);
                    let cat = m.category.normalized();
                    if matches!(
                        cat,
                        DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_)
                    ) && m.already_delivered >= cat.to_max_consumers()
                    {
                        let sid = m.subject_id;
                        let total = m.already_delivered;
                        let was_pending = m.in_pending;
                        self.msg_index.remove(&msg_uuid);
                        if was_pending {
                            self.remove_from_pending(sid, msg_uuid);
                        }
                        self.terminal_store.insert(
                            msg_uuid,
                            TerminalKind::Delivered(total),
                            now_ms,
                        );
                    }
                }
            }
            WalRecord::AckBatch {
                subject_id: _,
                uuids,
            } => {
                for msg_uuid in uuids {
                    self.replay_wal_record(WalRecord::Ack { msg_uuid }, now_ms);
                }
            }
            WalRecord::ConfigChange { .. } => {}
            WalRecord::Ack { msg_uuid } => {
                // Legacy Ack carries no consumer identity: NEVER prematurely delete an active
                // `MaxConsumers(N)` message whose `already_delivered < N`!
                if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                    let cat = m.category.normalized();
                    match cat {
                        DeliveryCategory::MaxConsumers(cap) => {
                            if m.already_delivered == 0 {
                                m.already_delivered = 1;
                            }
                            if m.already_delivered >= cap {
                                let sid = m.subject_id;
                                let total = m.already_delivered;
                                let was_pending = m.in_pending;
                                self.msg_index.remove(&msg_uuid);
                                if was_pending {
                                    self.remove_from_pending(sid, msg_uuid);
                                }
                                self.terminal_store.insert(
                                    msg_uuid,
                                    TerminalKind::Delivered(total),
                                    now_ms,
                                );
                            }
                        }
                        DeliveryCategory::OneToOne | DeliveryCategory::Broadcast => {
                            let sid = m.subject_id;
                            let total = m.already_delivered.max(1);
                            let was_pending = m.in_pending;
                            self.msg_index.remove(&msg_uuid);
                            if was_pending {
                                self.remove_from_pending(sid, msg_uuid);
                            }
                            self.terminal_store.insert(
                                msg_uuid,
                                TerminalKind::Delivered(total),
                                now_ms,
                            );
                        }
                    }
                } else if self.terminal_store.get(msg_uuid).is_none() {
                    self.terminal_store
                        .insert(msg_uuid, TerminalKind::Delivered(1), now_ms);
                }
            }
            WalRecord::AckConsumer {
                msg_uuid,
                shard_id,
                conn_id,
                sub_id,
                completed,
            } => {
                let consumer = SubscriberKey {
                    shard_id,
                    conn_id,
                    sub_id,
                };
                self.in_flight.remove(&(msg_uuid, consumer));
                if completed {
                    let total = if let Some(m) = self.msg_index.remove(&msg_uuid) {
                        if m.in_pending {
                            self.remove_from_pending(m.subject_id, msg_uuid);
                        }
                        m.already_delivered.max(1)
                    } else {
                        1
                    };
                    self.terminal_store
                        .insert(msg_uuid, TerminalKind::Delivered(total), now_ms);
                } else if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                    if !m.delivered_to.contains(&consumer) {
                        m.delivered_to.push(consumer);
                    }
                    m.already_delivered = m.already_delivered.max(m.delivered_to.len() as u32);
                    let cat = m.category.normalized();
                    if matches!(
                        cat,
                        DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_)
                    ) && m.already_delivered >= cat.to_max_consumers()
                    {
                        let sid = m.subject_id;
                        let total = m.already_delivered;
                        let was_pending = m.in_pending;
                        self.msg_index.remove(&msg_uuid);
                        if was_pending {
                            self.remove_from_pending(sid, msg_uuid);
                        }
                        self.terminal_store.insert(
                            msg_uuid,
                            TerminalKind::Delivered(total),
                            now_ms,
                        );
                    }
                }
            }
            WalRecord::DeadLetter { msg_uuid, .. } => {
                if let Some(m) = self.msg_index.remove(&msg_uuid)
                    && m.in_pending
                {
                    self.remove_from_pending(m.subject_id, msg_uuid);
                }
                self.terminal_store
                    .insert(msg_uuid, TerminalKind::Delivered(1), now_ms);
            }
        }
    }

    /// Publish a message into this router.
    ///
    /// Extended headers are NOT carried: use [`Self::publish_with_ext`] when the publishing
    /// frame carried `ExtHeader`s so they are forwarded on every delivery (core#22 / rt#29).
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: SharedBuf,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> PublishOutcome {
        self.publish_with_ext(
            subject_id,
            msg_uuid,
            category,
            flags,
            deliver_at_ms,
            payload,
            None,
            now_ms,
            out,
        )
    }

    /// Publish a message into this router, carrying its extended-header TLV block.
    ///
    /// `ext` is the raw validated TLV block WITHOUT the 2-byte `ext_len` prefix (exactly
    /// `FrameView::ext_raw()`). It is stored with the message, forwarded on every delivery,
    /// preserved across NACK retries / disconnect redelivery / DLQ routing, and restored
    /// from WAL on crash recovery (via `WalRecord::PublishExt`).
    #[allow(clippy::too_many_arguments)]
    pub fn publish_with_ext(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: SharedBuf,
        ext: Option<SharedBuf>,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> PublishOutcome {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        if self.msg_index.contains_key(&msg_uuid) || self.terminal_store.get(msg_uuid).is_some() {
            return PublishOutcome::DuplicateIgnored;
        }
        let category = category.normalized();

        if deliver_at_ms <= now_ms {
            let track_ack = Self::should_track_ack(flags);
            match category {
                DeliveryCategory::Broadcast => {
                    if self.is_conflated_subject(subject_id) {
                        self.last_value_cache.insert(
                            subject_id,
                            LastValueEntry {
                                msg_uuid,
                                flags,
                                deliver_at_ms,
                                payload: payload.clone(),
                                ext: ext.clone(),
                            },
                        );
                    }
                    let delivered = self.dispatch_broadcast(
                        subject_id,
                        msg_uuid,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        0,
                        track_ack,
                        now_ms,
                        &[],
                        out,
                    );
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Delivered(delivered),
                        now_ms,
                    );
                    return PublishOutcome::DispatchedNow { delivered };
                }
                DeliveryCategory::OneToOne => {
                    if let Some(_target) = self.dispatch_one_to_one(
                        subject_id,
                        msg_uuid,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        0,
                        track_ack,
                        now_ms,
                        out,
                    ) {
                        self.terminal_store
                            .insert(msg_uuid, TerminalKind::Delivered(1), now_ms);
                        return PublishOutcome::DispatchedNow { delivered: 1 };
                    }
                    // Last-Value / Conflation Mode (`Feature #4`): replace existing unconsumed
                    // pending message for this subject in O(1) instead of queueing stale values!
                    let mut replaced_uuid = None;
                    if self.is_conflated_subject(subject_id)
                        && let Some(old_uuid) = self.latest_pending_by_subject.remove(&subject_id)
                        && let Some(old_msg) = self.msg_index.get(&old_uuid)
                        && old_msg.in_pending
                        && old_msg.already_delivered == 0
                    {
                        self.msg_index.remove(&old_uuid);
                        self.remove_from_pending(subject_id, old_uuid);
                        self.terminal_store
                            .insert(old_uuid, TerminalKind::Delivered(0), now_ms);
                        replaced_uuid = Some(old_uuid);
                    }
                    if replaced_uuid.is_none()
                        && (self.msg_index.len() >= self.max_active_messages
                            || self.pending_count_for_subject(subject_id)
                                >= self.max_pending_per_subject)
                    {
                        return PublishOutcome::RejectedCapacity;
                    }
                    self.msg_index.insert(
                        msg_uuid,
                        ActiveMessage {
                            subject_id,
                            flags,
                            deliver_at_ms,
                            category,
                            payload,
                            ext,
                            state: LifecycleState::Active,
                            generation: 0,
                            already_delivered: 0,
                            delivered_to: Vec::new(),
                            retries: 0,
                            in_pending: true,
                        },
                    );
                    self.pending_by_subject
                        .entry(subject_id)
                        .or_default()
                        .push(flags.priority(), msg_uuid);
                    if self.is_conflated_subject(subject_id) {
                        self.latest_pending_by_subject.insert(subject_id, msg_uuid);
                    }
                    if let Some(old) = replaced_uuid {
                        return PublishOutcome::Conflated { replaced_uuid: old };
                    }
                    return PublishOutcome::DispatchedNow { delivered: 0 };
                }
                DeliveryCategory::MaxConsumers(cap) => {
                    let mut delivered_to = Vec::with_capacity(cap.min(16) as usize);
                    let mut already_delivered = 0u32;
                    let delivered = self.dispatch_capped(
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        cap,
                        0,
                        track_ack,
                        now_ms,
                        &mut already_delivered,
                        &mut delivered_to,
                        out,
                    );
                    if already_delivered >= cap {
                        self.terminal_store.insert(
                            msg_uuid,
                            TerminalKind::Delivered(already_delivered),
                            now_ms,
                        );
                    } else {
                        if self.msg_index.len() >= self.max_active_messages
                            || self.pending_count_for_subject(subject_id)
                                >= self.max_pending_per_subject
                        {
                            if delivered == 0 {
                                return PublishOutcome::RejectedCapacity;
                            }
                            self.terminal_store.insert(
                                msg_uuid,
                                TerminalKind::Delivered(already_delivered),
                                now_ms,
                            );
                            return PublishOutcome::DispatchedNow { delivered };
                        }
                        self.msg_index.insert(
                            msg_uuid,
                            ActiveMessage {
                                subject_id,
                                flags,
                                deliver_at_ms,
                                category,
                                payload,
                                ext,
                                state: LifecycleState::Active,
                                generation: 0,
                                already_delivered,
                                delivered_to,
                                retries: 0,
                                in_pending: true,
                            },
                        );
                        self.pending_by_subject
                            .entry(subject_id)
                            .or_default()
                            .push(flags.priority(), msg_uuid);
                    }
                    return PublishOutcome::DispatchedNow { delivered };
                }
            }
        }

        // Scheduled message (`deliver_at_ms > now_ms`) -> Timing Wheel O(1)
        if self.msg_index.len() >= self.max_active_messages {
            return PublishOutcome::RejectedCapacity;
        }
        if self.wheel.len() >= self.max_scheduled_entries {
            self.compact_wheel_now();
            if self.wheel.len() >= self.max_scheduled_entries {
                return PublishOutcome::RejectedCapacity;
            }
        }
        self.msg_index.insert(
            msg_uuid,
            ActiveMessage {
                subject_id,
                flags,
                deliver_at_ms,
                category,
                payload,
                ext,
                state: LifecycleState::Active,
                generation: 0,
                already_delivered: 0,
                delivered_to: Vec::new(),
                retries: 0,
                in_pending: false,
            },
        );
        self.wheel.schedule(ScheduledEntry {
            deliver_at_ms,
            msg_uuid,
            generation: 0,
        });
        PublishOutcome::Scheduled
    }

    /// Process consumer `Opcode::Ack(msg_uuid)`. Returns `true` if message was tracked in-flight.
    pub fn ack(&mut self, msg_uuid: UuidV7, consumer: SubscriberKey) -> bool {
        self.in_flight.remove(&(msg_uuid, consumer)).is_some()
    }

    /// Process consumer `Opcode::Nack(msg_uuid, retry_deliver_at_ms)`.
    ///
    /// - Drops without requeue if producer cancelled `msg_uuid` while in-flight.
    /// - Routes automatically to `dlq_subject_id` once `retries > max_retries` (with saturating math).
    /// - Schedules in `delayed_retries` if `retry_deliver_at_ms > now_ms` WITHOUT overwriting
    ///   active `MaxConsumers(N)` state in `msg_index`.
    /// - Dispatches immediately via WFQ priority if `retry_deliver_at_ms <= now_ms`, queueing to
    ///   `pending_retries_by_subject` if no consumer currently has credits (never silently drops!).
    pub fn nack(
        &mut self,
        msg_uuid: UuidV7,
        consumer: SubscriberKey,
        retry_deliver_at_ms: u64,
        now_ms: u64,
        dlq_subject_id: u32,
        out: &mut Vec<DeliveryAction>,
    ) -> NackOutcome {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let Some(inflight) = self.in_flight.remove(&(msg_uuid, consumer)) else {
            return NackOutcome::NotFound;
        };

        // Authoritative cooperative cancel check: never requeue a message the producer cancelled!
        if inflight.cancelled
            || matches!(
                self.terminal_store.get(msg_uuid),
                Some(TerminalKind::Cancelled(_))
            )
        {
            return NackOutcome::DroppedCancelled;
        }

        let exceeded = inflight.retries >= self.max_retries;
        let next_retries = inflight.retries.saturating_add(1);
        if exceeded {
            self.route_to_dlq(
                inflight.subject_id,
                dlq_subject_id,
                inflight.msg_uuid,
                inflight.flags,
                inflight.payload,
                inflight.ext.as_ref(),
                now_ms,
                out,
            );
            return NackOutcome::MovedToDlq {
                dlq_subject_id,
                retries: next_retries,
            };
        }

        let retry = RetryMessage {
            subject_id: inflight.subject_id,
            msg_uuid: inflight.msg_uuid,
            flags: inflight.flags,
            payload: inflight.payload,
            ext: inflight.ext,
            retries: next_retries,
        };

        if retry_deliver_at_ms > now_ms {
            let retry_id = self.next_retry_id;
            self.next_retry_id = self.next_retry_id.wrapping_add(1);
            self.delayed_retries.insert(retry_id, retry);
            self.delayed_retry_heap
                .push(Reverse((retry_deliver_at_ms, retry_id)));
            NackOutcome::ScheduledRetry {
                retries: next_retries,
                deliver_at_ms: retry_deliver_at_ms,
            }
        } else {
            // Immediate retry: enqueue into per-subject WFQ priority queue and drain immediately.
            // If no consumer has credits right now, it stays safely in `pending_retries_by_subject`.
            let sid = retry.subject_id;
            let prio = retry.flags.priority();
            self.pending_retries_by_subject
                .entry(sid)
                .or_default()
                .push(prio, retry);
            self.drain_pending_retries_for_subject(sid, now_ms, out);
            NackOutcome::RequeuedImmediate {
                retries: next_retries,
            }
        }
    }

    /// Process consumer `Opcode::Term(msg_uuid)`: move immediately to Declarative DLQ.
    pub fn term(
        &mut self,
        msg_uuid: UuidV7,
        consumer: SubscriberKey,
        dlq_subject_id: u32,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> bool {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let Some(inflight) = self.in_flight.remove(&(msg_uuid, consumer)) else {
            return false;
        };
        if inflight.cancelled {
            return true;
        }
        self.route_to_dlq(
            inflight.subject_id,
            dlq_subject_id,
            inflight.msg_uuid,
            inflight.flags,
            inflight.payload,
            inflight.ext.as_ref(),
            now_ms,
            out,
        );
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn route_to_dlq(
        &mut self,
        source_subject_id: u32,
        dlq_subject_id: u32,
        msg_uuid: UuidV7,
        flags: FrameFlags,
        payload: SharedBuf,
        ext: Option<&SharedBuf>,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        // Guard against self-DLQ loops and recursive `dlq.dlq.*` escalation.
        if dlq_subject_id == source_subject_id {
            return;
        }
        if let Some(src_name) = self.subject_name(source_subject_id)
            && src_name.starts_with("dlq.")
        {
            return;
        }
        if let Some(dlq_name) = self.subject_name(dlq_subject_id)
            && dlq_name.starts_with("dlq.dlq.")
        {
            return;
        }

        let delivered = self.dispatch_broadcast(
            dlq_subject_id,
            msg_uuid,
            flags,
            0,
            &payload,
            ext,
            0,
            false,
            now_ms,
            &[],
            out,
        );
        if delivered == 0 {
            // Queue to pending DLQ backlog (bounded) so dead-lettered messages are not
            // silently lost when no DLQ consumer is connected yet.
            let queue = self
                .pending_dlq_by_subject
                .entry(dlq_subject_id)
                .or_default();
            if queue.len() < self.max_pending_per_subject {
                queue.push_back(RetryMessage {
                    subject_id: dlq_subject_id,
                    msg_uuid,
                    flags,
                    payload,
                    ext: ext.cloned(),
                    retries: 0,
                });
            }
        }
    }

    /// Advance the Timing Wheel & delayed retry heap to `now_ms` and dispatch all due messages.
    pub fn tick(&mut self, now_ms: u64, out: &mut Vec<DeliveryAction>) -> usize {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let due = self.wheel.advance(now_ms);
        let mut fired = 0usize;

        for entry in due {
            let Some(msg) = self.msg_index.get(&entry.msg_uuid) else {
                self.stale_wheel_entries = self.stale_wheel_entries.saturating_sub(1);
                continue;
            };
            if msg.state != LifecycleState::Active || msg.generation != entry.generation {
                self.stale_wheel_entries = self.stale_wheel_entries.saturating_sub(1);
                continue;
            }
            let subject_id = msg.subject_id;
            let category = msg.category.normalized();
            let flags = msg.flags;
            let deliver_at_ms = msg.deliver_at_ms;
            let payload = msg.payload.clone();
            let ext = msg.ext.clone();
            let retries = msg.retries;
            let track_ack = Self::should_track_ack(flags);

            match category {
                DeliveryCategory::Broadcast => {
                    let delivered_to = msg.delivered_to.clone();
                    let already_before = msg.already_delivered;
                    let delivered = self.dispatch_broadcast(
                        subject_id,
                        entry.msg_uuid,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        retries,
                        track_ack,
                        now_ms,
                        &delivered_to,
                        out,
                    );
                    self.msg_index.remove(&entry.msg_uuid);
                    self.terminal_store.insert(
                        entry.msg_uuid,
                        TerminalKind::Delivered(already_before.saturating_add(delivered)),
                        now_ms,
                    );
                    fired += 1;
                }
                DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_) => {
                    let cap = category.to_max_consumers();
                    let (mut already_delivered, mut delivered_to) = self
                        .msg_index
                        .get(&entry.msg_uuid)
                        .map(|m| (m.already_delivered, m.delivered_to.clone()))
                        .unwrap_or((0, Vec::new()));
                    let newly_delivered = self.dispatch_capped(
                        subject_id,
                        entry.msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        cap,
                        retries,
                        track_ack,
                        now_ms,
                        &mut already_delivered,
                        &mut delivered_to,
                        out,
                    );
                    if already_delivered >= cap {
                        self.msg_index.remove(&entry.msg_uuid);
                        self.terminal_store.insert(
                            entry.msg_uuid,
                            TerminalKind::Delivered(already_delivered),
                            now_ms,
                        );
                    } else if let Some(m) = self.msg_index.get_mut(&entry.msg_uuid) {
                        m.already_delivered = already_delivered;
                        m.delivered_to = delivered_to;
                        if !m.in_pending {
                            m.in_pending = true;
                            let prio = m.flags.priority();
                            self.pending_by_subject
                                .entry(subject_id)
                                .or_default()
                                .push(prio, entry.msg_uuid);
                        }
                    }
                    if newly_delivered > 0 {
                        fired += 1;
                    }
                }
            }
        }

        // Also fire any due delayed NACK retries.
        while let Some(&Reverse((due_ms, retry_id))) = self.delayed_retry_heap.peek() {
            if due_ms > now_ms {
                break;
            }
            self.delayed_retry_heap.pop();
            let Some(retry) = self.delayed_retries.remove(&retry_id) else {
                continue;
            };
            if matches!(
                self.terminal_store.get(retry.msg_uuid),
                Some(TerminalKind::Cancelled(_))
            ) {
                continue;
            }
            if self.dispatch_or_enqueue_retry(retry, now_ms, out) {
                fired += 1;
            }
        }

        fired
    }

    pub fn cancel(&mut self, msg_uuid: UuidV7) -> CancelAckInfo {
        let now_ms = self.last_now_ms;
        let inflight_marked = self.mark_inflight_and_retries_cancelled(msg_uuid);

        if let Some(msg) = self.msg_index.remove(&msg_uuid) {
            if msg.in_pending {
                self.remove_from_pending(msg.subject_id, msg_uuid);
            }
            if msg.deliver_at_ms > now_ms {
                self.stale_wheel_entries += 1;
            }
            let already = msg.already_delivered;
            self.terminal_store
                .insert(msg_uuid, TerminalKind::Cancelled(already), now_ms);
            self.maybe_compact_wheel();
            return if already == 0 {
                CancelAckInfo::new(CancelStatus::Cancelled, 0)
            } else {
                CancelAckInfo::new(CancelStatus::CancelledRemaining, already)
            };
        }

        match self.terminal_store.get(msg_uuid) {
            Some(TerminalKind::Cancelled(n)) => {
                CancelAckInfo::new(CancelStatus::AlreadyCancelled, n)
            }
            Some(TerminalKind::Delivered(n)) => {
                if inflight_marked > 0 {
                    self.terminal_store
                        .insert(msg_uuid, TerminalKind::Cancelled(n), now_ms);
                    CancelAckInfo::new(CancelStatus::CancelledRemaining, n)
                } else {
                    CancelAckInfo::new(CancelStatus::AlreadyDelivered, n)
                }
            }
            None => {
                if inflight_marked > 0 {
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Cancelled(inflight_marked),
                        now_ms,
                    );
                    CancelAckInfo::new(CancelStatus::CancelledRemaining, inflight_marked)
                } else {
                    CancelAckInfo::new(CancelStatus::NotFound, 0)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        msg_uuid: UuidV7,
        mask: UpdateMask,
        new_deliver_at_ms: u64,
        new_category: DeliveryCategory,
        new_priority: u8,
        new_payload: Option<SharedBuf>,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> UpdateAckInfo {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let Some(msg) = self.msg_index.get_mut(&msg_uuid) else {
            return match self.terminal_store.get(msg_uuid) {
                Some(TerminalKind::Cancelled(n)) => {
                    UpdateAckInfo::new(UpdateStatus::AlreadyCancelled, n)
                }
                Some(TerminalKind::Delivered(n)) => {
                    UpdateAckInfo::new(UpdateStatus::AlreadyDelivered, n)
                }
                None => UpdateAckInfo::new(UpdateStatus::NotFound, 0),
            };
        };

        if mask.contains(UpdateMask::IF_UNDELIVERED_ONLY) && msg.already_delivered > 0 {
            return UpdateAckInfo::new(
                UpdateStatus::RejectedPartiallyDelivered,
                msg.already_delivered,
            );
        }

        let already_before = msg.already_delivered;
        let was_scheduled = msg.deliver_at_ms > now_ms;
        let mut rescheduled = false;
        let category_changed = mask.contains(UpdateMask::CATEGORY);

        if mask.contains(UpdateMask::PAYLOAD)
            && let Some(p) = new_payload
        {
            msg.payload = p;
        }
        if category_changed {
            msg.category = new_category.normalized();
        }
        if mask.contains(UpdateMask::PRIORITY) {
            msg.flags = msg.flags.with_priority(new_priority);
        }
        if mask.contains(UpdateMask::DELIVER_AT) {
            msg.deliver_at_ms = new_deliver_at_ms;
            msg.generation = msg.generation.wrapping_add(1);
            rescheduled = true;
            if was_scheduled {
                self.stale_wheel_entries += 1;
            }
        }

        let generation = msg.generation;
        let deliver_at_ms = msg.deliver_at_ms;
        let subject_id = msg.subject_id;
        let category = msg.category.normalized();
        let flags = msg.flags;
        let payload = msg.payload.clone();
        let ext = msg.ext.clone();
        let retries = msg.retries;
        let was_in_pending = msg.in_pending;
        let track_ack = Self::should_track_ack(flags);

        if rescheduled && deliver_at_ms > now_ms {
            // Rescheduled into the future: MUST remove from `pending_by_subject` so it
            // cannot be delivered prematurely when a subscriber joins!
            if was_in_pending {
                if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                    m.in_pending = false;
                }
                self.remove_from_pending(subject_id, msg_uuid);
            }
            self.wheel.schedule(ScheduledEntry {
                deliver_at_ms,
                msg_uuid,
                generation,
            });
            self.maybe_compact_wheel();
        } else if deliver_at_ms <= now_ms && (rescheduled || category_changed) {
            // Immediate/pending message whose schedule or category changed -> re-evaluate dispatch/completion.
            match category {
                DeliveryCategory::Broadcast => {
                    let delivered_to = self
                        .msg_index
                        .get(&msg_uuid)
                        .map(|m| m.delivered_to.clone())
                        .unwrap_or_default();
                    let delivered = self.dispatch_broadcast(
                        subject_id,
                        msg_uuid,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        retries,
                        track_ack,
                        now_ms,
                        &delivered_to,
                        out,
                    );
                    if was_in_pending {
                        self.remove_from_pending(subject_id, msg_uuid);
                    }
                    self.msg_index.remove(&msg_uuid);
                    self.terminal_store.insert(
                        msg_uuid,
                        TerminalKind::Delivered(already_before.saturating_add(delivered)),
                        now_ms,
                    );
                }
                DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_) => {
                    let cap = category.to_max_consumers();
                    let (mut already_delivered, mut delivered_to) = self
                        .msg_index
                        .get(&msg_uuid)
                        .map(|m| (m.already_delivered, m.delivered_to.clone()))
                        .unwrap_or((already_before, Vec::new()));
                    let _ = self.dispatch_capped(
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        &payload,
                        ext.as_ref(),
                        cap,
                        retries,
                        track_ack,
                        now_ms,
                        &mut already_delivered,
                        &mut delivered_to,
                        out,
                    );
                    if already_delivered >= cap {
                        if was_in_pending {
                            self.remove_from_pending(subject_id, msg_uuid);
                        }
                        self.msg_index.remove(&msg_uuid);
                        self.terminal_store.insert(
                            msg_uuid,
                            TerminalKind::Delivered(already_delivered),
                            now_ms,
                        );
                    } else if let Some(m) = self.msg_index.get_mut(&msg_uuid) {
                        m.already_delivered = already_delivered;
                        m.delivered_to = delivered_to;
                        if !m.in_pending {
                            m.in_pending = true;
                            let prio = m.flags.priority();
                            self.pending_by_subject
                                .entry(subject_id)
                                .or_default()
                                .push(prio, msg_uuid);
                        }
                    }
                }
            }
            self.maybe_compact_wheel();
        } else {
            self.maybe_compact_wheel();
        }

        if already_before == 0 {
            UpdateAckInfo::new(UpdateStatus::Updated, 0)
        } else {
            UpdateAckInfo::new(UpdateStatus::UpdatedRemaining, already_before)
        }
    }

    #[inline]
    fn should_track_ack(flags: FrameFlags) -> bool {
        matches!(flags.tier(), DeliveryTier::LocalWal | DeliveryTier::Quorum)
    }

    fn maybe_compact_wheel(&mut self) {
        if self.msg_index.is_empty() && !self.wheel.is_empty() {
            self.wheel.clear();
            self.stale_wheel_entries = 0;
            return;
        }
        if self.stale_wheel_entries >= 1024 && self.stale_wheel_entries >= self.msg_index.len() {
            self.compact_wheel_now();
        }
    }

    fn compact_wheel_now(&mut self) {
        let msg_index = &self.msg_index;
        self.wheel.retain(|e| {
            msg_index
                .get(&e.msg_uuid)
                .is_some_and(|m| m.generation == e.generation)
        });
        self.stale_wheel_entries = 0;
    }

    fn remove_from_pending(&mut self, subject_id: u32, msg_uuid: UuidV7) {
        if self.latest_pending_by_subject.get(&subject_id) == Some(&msg_uuid) {
            self.latest_pending_by_subject.remove(&subject_id);
        }
        if let Some(q) = self.pending_by_subject.get_mut(&subject_id) {
            q.retain(|u| *u != msg_uuid);
            if q.is_empty() {
                self.pending_by_subject.remove(&subject_id);
            }
        }
    }

    fn mark_inflight_and_retries_cancelled(&mut self, msg_uuid: UuidV7) -> u32 {
        let mut count = 0u32;
        for ((u, _), entry) in self.in_flight.iter_mut() {
            if *u == msg_uuid {
                entry.cancelled = true;
                count = count.saturating_add(1);
            }
        }
        // Purge any delayed retries for this msg_uuid
        self.delayed_retries.retain(|_, r| r.msg_uuid != msg_uuid);
        // Purge any immediate pending retries for this msg_uuid
        for q in self.pending_retries_by_subject.values_mut() {
            q.retain(|r| r.msg_uuid != msg_uuid);
        }
        count
    }

    fn requeue_inflight_for(&mut self, pred: impl Fn(SubscriberKey) -> bool) {
        let keys: Vec<(UuidV7, SubscriberKey)> = self
            .in_flight
            .keys()
            .copied()
            .filter(|(_, k)| pred(*k))
            .collect();
        for key in keys {
            if let Some(inflight) = self.in_flight.remove(&key) {
                if inflight.cancelled
                    || matches!(
                        self.terminal_store.get(inflight.msg_uuid),
                        Some(TerminalKind::Cancelled(_))
                    )
                {
                    continue;
                }
                let sid = inflight.subject_id;
                let prio = inflight.flags.priority();
                let queue = self.pending_retries_by_subject.entry(sid).or_default();
                if queue.len() < self.max_pending_per_subject {
                    queue.push(
                        prio,
                        RetryMessage {
                            subject_id: sid,
                            msg_uuid: inflight.msg_uuid,
                            flags: inflight.flags,
                            payload: inflight.payload,
                            ext: inflight.ext,
                            retries: inflight.retries,
                        },
                    );
                }
            }
        }
    }

    fn redeliver_inflight_for(
        &mut self,
        pred: impl Fn(SubscriberKey) -> bool,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> usize {
        let keys: Vec<(UuidV7, SubscriberKey)> = self
            .in_flight
            .keys()
            .copied()
            .filter(|(_, k)| pred(*k))
            .collect();
        let mut requeued = 0usize;
        for key in keys {
            if let Some(inflight) = self.in_flight.remove(&key) {
                if inflight.cancelled
                    || matches!(
                        self.terminal_store.get(inflight.msg_uuid),
                        Some(TerminalKind::Cancelled(_))
                    )
                {
                    continue;
                }
                requeued += 1;
                let retry = RetryMessage {
                    subject_id: inflight.subject_id,
                    msg_uuid: inflight.msg_uuid,
                    flags: inflight.flags,
                    payload: inflight.payload,
                    ext: inflight.ext,
                    retries: inflight.retries,
                };
                self.dispatch_or_enqueue_retry(retry, now_ms, out);
            }
        }
        requeued
    }

    fn dispatch_or_enqueue_retry(
        &mut self,
        retry: RetryMessage,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> bool {
        let track_ack = Self::should_track_ack(retry.flags);
        if self
            .dispatch_one_to_one(
                retry.subject_id,
                retry.msg_uuid,
                retry.flags,
                0,
                &retry.payload,
                retry.ext.as_ref(),
                retry.retries,
                track_ack,
                now_ms,
                out,
            )
            .is_some()
        {
            return true;
        }
        let sid = retry.subject_id;
        let prio = retry.flags.priority();
        let queue = self.pending_retries_by_subject.entry(sid).or_default();
        if queue.len() < self.max_pending_per_subject {
            queue.push(prio, retry);
        }
        false
    }

    fn find_dlq_subject_id(&self, source_subject_id: u32) -> Option<u32> {
        let src = self.subject_name(source_subject_id)?;
        if src.starts_with("dlq.") {
            return None;
        }
        let target = format!("dlq.{src}");
        self.subjects.iter().enumerate().find_map(|(idx, name)| {
            if name.as_deref() == Some(target.as_str()) {
                Some(idx as u32)
            } else {
                None
            }
        })
    }

    #[inline]
    fn ensure_route(&mut self, subject_id: u32) -> Option<usize> {
        let idx = subject_id as usize;
        if idx >= self.subjects.len() {
            return None;
        }
        let needs_rebuild = match &self.routes[idx] {
            Some(r) => r.epoch != self.route_epoch,
            None => true,
        };
        if needs_rebuild {
            let subject_name = self.subjects[idx].as_deref()?;
            let mut targets: Vec<SubscriberKey> = self
                .subs
                .values()
                .filter(|s| s.filter.matches(subject_name))
                .map(|s| s.key)
                .collect();
            targets.sort_unstable_by_key(|k| (k.shard_id, k.conn_id, k.sub_id));
            let old_cursor = self.routes[idx].as_ref().map(|r| r.rr_cursor).unwrap_or(0);
            self.routes[idx] = Some(CompiledRoute {
                epoch: self.route_epoch,
                targets,
                rr_cursor: old_cursor,
            });
        }
        Some(idx)
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_broadcast(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: &SharedBuf,
        ext: Option<&SharedBuf>,
        retries: u16,
        track_ack: bool,
        now_ms: u64,
        exclude: &[SubscriberKey],
        out: &mut Vec<DeliveryAction>,
    ) -> u32 {
        let Some(idx) = self.ensure_route(subject_id) else {
            return 0;
        };
        let targets = &self.routes[idx].as_ref().unwrap().targets;
        let payload_len = payload.len() as u64;
        let mut delivered = 0u32;

        for &target in targets {
            if !exclude.is_empty() && exclude.contains(&target) {
                continue;
            }
            if let Some(sub) = self.subs.get_mut(&target) {
                let must_spill = sub.spilled_frames > 0
                    || sub.msg_credits == 0
                    || sub.byte_credits < payload_len;
                if must_spill {
                    if self.spill_enabled {
                        sub.spilled_frames += 1;
                        if track_ack {
                            self.in_flight.insert(
                                (msg_uuid, target),
                                InFlightMessage {
                                    subject_id,
                                    msg_uuid,
                                    flags,
                                    payload: payload.clone(),
                                    ext: ext.cloned(),
                                    retries,
                                    sent_at_ms: now_ms,
                                    cancelled: false,
                                },
                            );
                        }
                        out.push(DeliveryAction {
                            target,
                            subject_id,
                            msg_uuid,
                            category: DeliveryCategory::Broadcast,
                            flags,
                            deliver_at_ms,
                            payload: payload.clone(),
                            ext: ext.cloned(),
                            spill_to_disk: true,
                        });
                        delivered += 1;
                    }
                    continue;
                }
                sub.msg_credits -= 1;
                sub.byte_credits -= payload_len;
                if track_ack {
                    self.in_flight.insert(
                        (msg_uuid, target),
                        InFlightMessage {
                            subject_id,
                            msg_uuid,
                            flags,
                            payload: payload.clone(),
                            ext: ext.cloned(),
                            retries,
                            sent_at_ms: now_ms,
                            cancelled: false,
                        },
                    );
                }
                out.push(DeliveryAction {
                    target,
                    subject_id,
                    msg_uuid,
                    category: DeliveryCategory::Broadcast,
                    flags,
                    deliver_at_ms,
                    payload: payload.clone(),
                    ext: ext.cloned(),
                    spill_to_disk: false,
                });
                delivered += 1;
            }
        }
        delivered
    }

    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn dispatch_one_to_one(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: &SharedBuf,
        ext: Option<&SharedBuf>,
        retries: u16,
        track_ack: bool,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) -> Option<SubscriberKey> {
        let idx = self.ensure_route(subject_id)?;
        let route = self.routes[idx].as_mut().unwrap();
        let n = route.targets.len();
        if n == 0 {
            return None;
        }
        let start = route.rr_cursor % n;
        let payload_len = payload.len() as u64;
        for step in 0..n {
            let pos = (start + step) % n;
            let target = route.targets[pos];
            // Never double-deliver to a consumer that already holds this message in-flight.
            if self.in_flight.contains_key(&(msg_uuid, target)) {
                continue;
            }
            if let Some(sub) = self.subs.get_mut(&target) {
                if sub.spilled_frames > 0 || sub.msg_credits == 0 || sub.byte_credits < payload_len
                {
                    continue;
                }
                sub.msg_credits -= 1;
                sub.byte_credits -= payload_len;
                route.rr_cursor = (pos + 1) % n;
                if track_ack {
                    self.in_flight.insert(
                        (msg_uuid, target),
                        InFlightMessage {
                            subject_id,
                            msg_uuid,
                            flags,
                            payload: payload.clone(),
                            ext: ext.cloned(),
                            retries,
                            sent_at_ms: now_ms,
                            cancelled: false,
                        },
                    );
                }
                out.push(DeliveryAction {
                    target,
                    subject_id,
                    msg_uuid,
                    category: DeliveryCategory::OneToOne,
                    flags,
                    deliver_at_ms,
                    payload: payload.clone(),
                    ext: ext.cloned(),
                    spill_to_disk: false,
                });
                return Some(target);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_capped(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: &SharedBuf,
        ext: Option<&SharedBuf>,
        cap: u32,
        retries: u16,
        track_ack: bool,
        now_ms: u64,
        already_delivered: &mut u32,
        delivered_to: &mut Vec<SubscriberKey>,
        out: &mut Vec<DeliveryAction>,
    ) -> u32 {
        if *already_delivered >= cap {
            return 0;
        }
        let Some(idx) = self.ensure_route(subject_id) else {
            return 0;
        };
        let route = self.routes[idx].as_mut().unwrap();
        let n = route.targets.len();
        if n == 0 {
            return 0;
        }
        let start_cursor = route.rr_cursor % n;
        let payload_len = payload.len() as u64;
        let mut newly_delivered = 0u32;
        let mut last_picked = start_cursor;

        for step in 0..n {
            if *already_delivered >= cap {
                break;
            }
            let pos = (start_cursor + step) % n;
            let target = route.targets[pos];
            if (!delivered_to.is_empty() && delivered_to.contains(&target))
                || self.in_flight.contains_key(&(msg_uuid, target))
            {
                continue;
            }
            if let Some(sub) = self.subs.get_mut(&target) {
                if sub.spilled_frames > 0 || sub.msg_credits == 0 || sub.byte_credits < payload_len
                {
                    continue;
                }
                sub.msg_credits -= 1;
                sub.byte_credits -= payload_len;
                delivered_to.push(target);
                *already_delivered += 1;
                if track_ack {
                    self.in_flight.insert(
                        (msg_uuid, target),
                        InFlightMessage {
                            subject_id,
                            msg_uuid,
                            flags,
                            payload: payload.clone(),
                            ext: ext.cloned(),
                            retries,
                            sent_at_ms: now_ms,
                            cancelled: false,
                        },
                    );
                }
                out.push(DeliveryAction {
                    target,
                    subject_id,
                    msg_uuid,
                    category,
                    flags,
                    deliver_at_ms,
                    payload: payload.clone(),
                    ext: ext.cloned(),
                    spill_to_disk: false,
                });
                newly_delivered += 1;
                last_picked = (pos + 1) % n;
            }
        }

        if newly_delivered > 0 {
            route.rr_cursor = last_picked;
        }

        newly_delivered
    }

    fn drain_matching_subjects(
        &mut self,
        filter: &SubjectFilter,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        let mut candidate_sids: Vec<u32> = Vec::new();
        for &sid in self
            .pending_by_subject
            .keys()
            .chain(self.pending_retries_by_subject.keys())
            .chain(self.pending_dlq_by_subject.keys())
        {
            if let Some(name) = self.subjects.get(sid as usize).and_then(|s| s.as_deref())
                && filter.matches(name)
            {
                candidate_sids.push(sid);
            }
        }
        candidate_sids.sort_unstable();
        candidate_sids.dedup();

        for sid in candidate_sids {
            self.drain_pending_retries_for_subject(sid, now_ms, out);
            self.drain_pending_for_subject(sid, now_ms, out);
            self.drain_pending_dlq_for_subject(sid, now_ms, out);
        }
    }

    fn drain_pending_retries_for_subject(
        &mut self,
        subject_id: u32,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        let Some(mut pq) = self.pending_retries_by_subject.remove(&subject_id) else {
            return;
        };
        let mut still_pending: Vec<RetryMessage> = Vec::new();
        while let Some(retry) = pq.pop() {
            if matches!(
                self.terminal_store.get(retry.msg_uuid),
                Some(TerminalKind::Cancelled(_))
            ) {
                continue;
            }
            let track_ack = Self::should_track_ack(retry.flags);
            if self
                .dispatch_one_to_one(
                    retry.subject_id,
                    retry.msg_uuid,
                    retry.flags,
                    0,
                    &retry.payload,
                    retry.ext.as_ref(),
                    retry.retries,
                    track_ack,
                    now_ms,
                    out,
                )
                .is_none()
            {
                still_pending.push(retry);
            }
        }
        if !still_pending.is_empty() {
            let mut next_pq = PriorityScheduler::new();
            for r in still_pending {
                next_pq.push(r.flags.priority(), r);
            }
            self.pending_retries_by_subject.insert(subject_id, next_pq);
        }
    }

    fn drain_pending_dlq_for_subject(
        &mut self,
        subject_id: u32,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        let Some(mut queue) = self.pending_dlq_by_subject.remove(&subject_id) else {
            return;
        };
        let mut still_pending = VecDeque::new();
        while let Some(msg) = queue.pop_front() {
            let delivered = self.dispatch_broadcast(
                subject_id,
                msg.msg_uuid,
                msg.flags,
                0,
                &msg.payload,
                msg.ext.as_ref(),
                0,
                false,
                now_ms,
                &[],
                out,
            );
            if delivered == 0 {
                still_pending.push_back(msg);
            }
        }
        if !still_pending.is_empty() {
            self.pending_dlq_by_subject
                .insert(subject_id, still_pending);
        }
    }

    fn drain_pending_for_subject(
        &mut self,
        subject_id: u32,
        now_ms: u64,
        out: &mut Vec<DeliveryAction>,
    ) {
        let Some(mut pq) = self.pending_by_subject.remove(&subject_id) else {
            return;
        };
        let mut still_pending: Vec<(u8, UuidV7)> = Vec::new();
        while let Some(uuid) = pq.pop() {
            let Some(snapshot) = self.msg_index.get(&uuid).cloned() else {
                continue;
            };
            if snapshot.state != LifecycleState::Active {
                continue;
            }
            // Defense-in-depth: never prematurely deliver a message rescheduled into the future!
            if snapshot.deliver_at_ms > now_ms {
                if let Some(m) = self.msg_index.get_mut(&uuid) {
                    m.in_pending = false;
                }
                continue;
            }
            let track_ack = Self::should_track_ack(snapshot.flags);
            let category = snapshot.category.normalized();
            match category {
                DeliveryCategory::Broadcast => {
                    let delivered = self.dispatch_broadcast(
                        subject_id,
                        uuid,
                        snapshot.flags,
                        snapshot.deliver_at_ms,
                        &snapshot.payload,
                        snapshot.ext.as_ref(),
                        snapshot.retries,
                        track_ack,
                        now_ms,
                        &snapshot.delivered_to,
                        out,
                    );
                    self.msg_index.remove(&uuid);
                    self.terminal_store.insert(
                        uuid,
                        TerminalKind::Delivered(
                            snapshot.already_delivered.saturating_add(delivered),
                        ),
                        now_ms,
                    );
                }
                DeliveryCategory::OneToOne | DeliveryCategory::MaxConsumers(_) => {
                    let cap = category.to_max_consumers();
                    let mut already_delivered = snapshot.already_delivered;
                    let mut delivered_to = snapshot.delivered_to;
                    let _ = self.dispatch_capped(
                        subject_id,
                        uuid,
                        category,
                        snapshot.flags,
                        snapshot.deliver_at_ms,
                        &snapshot.payload,
                        snapshot.ext.as_ref(),
                        cap,
                        snapshot.retries,
                        track_ack,
                        now_ms,
                        &mut already_delivered,
                        &mut delivered_to,
                        out,
                    );
                    if already_delivered >= cap {
                        self.msg_index.remove(&uuid);
                        self.terminal_store.insert(
                            uuid,
                            TerminalKind::Delivered(already_delivered),
                            now_ms,
                        );
                    } else if let Some(m) = self.msg_index.get_mut(&uuid) {
                        m.already_delivered = already_delivered;
                        m.delivered_to = delivered_to;
                        m.in_pending = true;
                        still_pending.push((m.flags.priority(), uuid));
                    }
                }
            }
        }
        if !still_pending.is_empty() {
            let mut next_pq = PriorityScheduler::new();
            for (prio, uuid) in still_pending {
                next_pq.push(prio, uuid);
            }
            self.pending_by_subject.insert(subject_id, next_pq);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashSet;
    use zro_proto::{ExtHeader, encode_ext_headers, ext_headers_encoded_len};

    fn mk_uuid(seq: u16) -> UuidV7 {
        UuidV7::from_parts(1_760_000_000_000 + seq as u64, seq, 0xABCD_1234).unwrap()
    }

    fn sub_key(id: u32) -> SubscriberKey {
        SubscriberKey {
            shard_id: 0,
            conn_id: id,
            sub_id: id,
        }
    }

    /// Validated raw TLV block (TtlMs + DelayMs) without the 2-byte `ext_len` prefix.
    fn mk_ext() -> SharedBuf {
        let exts = [ExtHeader::TtlMs(60_000), ExtHeader::DelayMs(1_500)];
        let mut buf = vec![0u8; ext_headers_encoded_len(&exts)];
        encode_ext_headers(&exts, &mut buf).unwrap();
        SharedBuf::from_slice(&buf[2..])
    }

    /// Byte-level equality check between an optional carried ext block and `expected`.
    fn ext_is(a: &Option<SharedBuf>, expected: &SharedBuf) -> bool {
        a.as_ref()
            .is_some_and(|e| e.as_slice() == expected.as_slice())
    }

    #[test]
    fn routing_broadcast_onetoone_and_max_consumers() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "orders.created".into());

        let mut out = Vec::new();
        for i in 1..=5 {
            router.add_subscription(sub_key(i), "orders.*", 100, 1_000_000, &mut out);
        }

        let res = router.publish(
            1,
            mk_uuid(1),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"all"),
            now,
            &mut out,
        );
        assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 5 });
        assert_eq!(out.len(), 5);
        out.clear();

        let mut seen = FxHashSet::default();
        for i in 0..5 {
            let res = router.publish(
                1,
                mk_uuid(10 + i),
                DeliveryCategory::OneToOne,
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"one"),
                now,
                &mut out,
            );
            assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 1 });
        }
        assert_eq!(out.len(), 5);
        for d in &out {
            seen.insert(d.target);
        }
        assert_eq!(seen.len(), 5);
        out.clear();

        let res = router.publish(
            1,
            mk_uuid(20),
            DeliveryCategory::MaxConsumers(3),
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"top3"),
            now,
            &mut out,
        );
        assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 3 });
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn durable_nack_delayed_retry_and_dlq_escalation() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(2);
        router.register_subject(1, "jobs.invoice".into());
        router.register_subject(2, "dlq.jobs.invoice".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "jobs.invoice", 100, 1_000_000, &mut out);
        router.add_subscription(sub_key(99), "dlq.>", 100, 1_000_000, &mut out);

        let uuid = mk_uuid(50);
        router.publish(
            1,
            uuid,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"invoice-99"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(router.in_flight_count(), 1);
        out.clear();

        // NACK #1 with +100ms delay -> enters delayed retries
        let n1 = router.nack(uuid, sub_key(1), now + 100, now, 2, &mut out);
        assert_eq!(
            n1,
            NackOutcome::ScheduledRetry {
                retries: 1,
                deliver_at_ms: now + 100
            }
        );
        assert!(out.is_empty());

        // Tick to +100ms -> redelivered!
        router.tick(now + 100, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(1));
        out.clear();

        // NACK #2 immediate -> redelivered immediately via WFQ priority
        let n2 = router.nack(uuid, sub_key(1), 0, now + 105, 2, &mut out);
        assert_eq!(n2, NackOutcome::RequeuedImmediate { retries: 2 });
        assert_eq!(out.len(), 1);
        out.clear();

        // NACK #3 (> max_retries=2) -> automatically escalated to DLQ subscriber 99!
        let n3 = router.nack(uuid, sub_key(1), 0, now + 110, 2, &mut out);
        assert_eq!(
            n3,
            NackOutcome::MovedToDlq {
                dlq_subject_id: 2,
                retries: 3
            }
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(99));
        assert_eq!(out[0].msg_uuid, uuid);
        assert_eq!(out[0].payload.as_slice(), b"invoice-99");
    }

    #[test]
    fn slow_consumer_emits_spill_while_healthy_peers_stay_in_ram() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_spill_enabled(true);
        router.register_subject(1, "ticks.btc".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "ticks.>", 1, 10_000, &mut out); // slow: 1 credit!
        router.add_subscription(sub_key(2), "ticks.>", 100, 1_000_000, &mut out); // healthy

        // Msg 1 -> both receive in RAM
        router.publish(
            1,
            mk_uuid(1),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"tick-1"),
            now,
            &mut out,
        );
        assert_eq!(out.iter().filter(|a| !a.spill_to_disk).count(), 2);
        out.clear();

        // Msg 2 -> healthy sub 2 gets RAM, slow sub 1 gets spill_to_disk = true!
        router.publish(
            1,
            mk_uuid(2),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"tick-2"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 2);
        let s1 = out.iter().find(|a| a.target == sub_key(1)).unwrap();
        let s2 = out.iter().find(|a| a.target == sub_key(2)).unwrap();
        assert!(s1.spill_to_disk);
        assert!(!s2.spill_to_disk);
    }

    #[test]
    fn scheduled_delay_cancel_and_update_lifecycle() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "notify.user".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "notify.>", 100, 1_000_000, &mut out);

        let u1 = mk_uuid(1);
        assert_eq!(
            router.publish(
                1,
                u1,
                DeliveryCategory::Broadcast,
                FrameFlags::EMPTY,
                now + 500,
                SharedBuf::from_slice(b"v1-body"),
                now,
                &mut out,
            ),
            PublishOutcome::Scheduled
        );

        let upd = router.update(
            u1,
            UpdateMask::PAYLOAD | UpdateMask::DELIVER_AT | UpdateMask::IF_UNDELIVERED_ONLY,
            now + 1000,
            DeliveryCategory::Broadcast,
            0,
            Some(SharedBuf::from_slice(b"v2-updated-body")),
            now + 200,
            &mut out,
        );
        assert_eq!(upd, UpdateAckInfo::new(UpdateStatus::Updated, 0));

        router.tick(now + 600, &mut out);
        assert!(out.is_empty());

        router.tick(now + 1000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.as_slice(), b"v2-updated-body");
        out.clear();

        let u2 = mk_uuid(2);
        router.publish(
            1,
            u2,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            now + 2000,
            SharedBuf::from_slice(b"will-cancel"),
            now + 1010,
            &mut out,
        );
        assert_eq!(
            router.cancel(u2),
            CancelAckInfo::new(CancelStatus::Cancelled, 0)
        );
        assert_eq!(
            router
                .update(
                    u2,
                    UpdateMask::PAYLOAD,
                    0,
                    DeliveryCategory::OneToOne,
                    0,
                    Some(SharedBuf::from_slice(b"zombie")),
                    now + 1020,
                    &mut out,
                )
                .status,
            UpdateStatus::AlreadyCancelled
        );
        router.tick(now + 3000, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn immediate_nack_with_zero_credits_queues_instead_of_dropping() {
        // core#2 + core#4 / rt#15
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(3);
        router.register_subject(1, "jobs.work".into());
        router.register_subject(2, "dlq.jobs.work".into());

        let mut out = Vec::new();
        // Consumer starts with only 1 credit -> exhausted on first delivery.
        router.add_subscription(sub_key(1), "jobs.work", 1, 10_000, &mut out);

        let u = mk_uuid(1);
        router.publish(
            1,
            u,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"critical-job"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        out.clear();

        // Immediate NACK while consumer has 0 credits -> must NOT drop!
        let n = router.nack(u, sub_key(1), 0, now + 1, 2, &mut out);
        assert_eq!(n, NackOutcome::RequeuedImmediate { retries: 1 });
        assert!(out.is_empty());
        assert_eq!(router.pending_count(), 1);

        // Replenishing credits via add_credits_and_drain delivers the queued retry!
        router.add_credits_and_drain(sub_key(1), 5, 10_000, now + 2, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].msg_uuid, u);
        assert_eq!(out[0].payload.as_slice(), b"critical-job");
        assert_eq!(router.pending_count(), 0);
    }

    #[test]
    fn delayed_nack_preserves_max_consumers_and_multi_consumer_retries_and_no_double_delivery() {
        // core#3
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(3);
        router.register_subject(1, "orders.cap".into());
        router.register_subject(2, "dlq.orders.cap".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "orders.cap", 10, 10_000, &mut out);
        router.add_subscription(sub_key(2), "orders.cap", 10, 10_000, &mut out);

        // Publish MaxConsumers(3) with only 2 consumers -> 2 delivered, 1 still pending in msg_index!
        let u = mk_uuid(2);
        let res = router.publish(
            1,
            u,
            DeliveryCategory::MaxConsumers(3),
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"cap3"),
            now,
            &mut out,
        );
        assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 2 });
        out.clear();

        // Both sub1 (+100ms) and sub2 (+200ms) delayed-NACK the same message.
        assert_eq!(
            router.nack(u, sub_key(1), now + 100, now + 1, 2, &mut out),
            NackOutcome::ScheduledRetry {
                retries: 1,
                deliver_at_ms: now + 100
            }
        );
        assert_eq!(
            router.nack(u, sub_key(2), now + 200, now + 2, 2, &mut out),
            NackOutcome::ScheduledRetry {
                retries: 1,
                deliver_at_ms: now + 200
            }
        );

        // A 3rd consumer joins -> receives the remaining 3rd slot of MaxConsumers(3)!
        router.add_subscription(sub_key(3), "orders.cap", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(3));
        out.clear();

        // At +100ms, sub1's retry fires (sub3 already holds u in-flight, so it MUST NOT go to sub3).
        router.tick(now + 100, &mut out);
        assert_eq!(out.len(), 1);
        assert_ne!(out[0].target, sub_key(3));
        out.clear();

        // At +200ms, sub2's retry ALSO fires (was not overwritten by sub1!).
        router.tick(now + 200, &mut out);
        assert_eq!(out.len(), 1);
        assert_ne!(out[0].target, sub_key(3));
    }

    #[test]
    fn nack_retries_saturates_at_u16_max_and_escalates_to_dlq() {
        // core#3: max_retries = u16::MAX must not panic or wrap to 0
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(u16::MAX);
        router.register_subject(1, "jobs.sat".into());
        router.register_subject(2, "dlq.jobs.sat".into());
        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "jobs.sat", 10, 10_000, &mut out);
        router.add_subscription(sub_key(9), "dlq.>", 10, 10_000, &mut out);

        let u = mk_uuid(3);
        router.in_flight.insert(
            (u, sub_key(1)),
            InFlightMessage {
                subject_id: 1,
                msg_uuid: u,
                flags: FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
                payload: SharedBuf::from_slice(b"sat"),
                ext: None,
                retries: u16::MAX,
                sent_at_ms: now,
                cancelled: false,
            },
        );
        let outcome = router.nack(u, sub_key(1), 0, now + 1, 2, &mut out);
        assert_eq!(
            outcome,
            NackOutcome::MovedToDlq {
                dlq_subject_id: 2,
                retries: u16::MAX
            }
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(9));
    }

    #[test]
    fn add_credits_and_on_spill_drained_drain_pending_by_subject() {
        // core#4 / rt#15
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "q.jobs".into());
        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "q.jobs", 1, 10_000, &mut out);

        router.publish(
            1,
            mk_uuid(1),
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"m1"),
            now,
            &mut out,
        );
        router.publish(
            1,
            mk_uuid(2),
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"m2"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(router.pending_count(), 1);
        out.clear();

        router.add_credits_and_drain(sub_key(1), 5, 10_000, now + 1, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.as_slice(), b"m2");
        assert_eq!(router.pending_count(), 0);
        out.clear();

        // Also test on_spill_drained_and_drain
        router.set_spill_enabled(true);
        router.subs.get_mut(&sub_key(1)).unwrap().spilled_frames = 1;
        router.publish(
            1,
            mk_uuid(3),
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"m3"),
            now + 2,
            &mut out,
        );
        assert!(out.is_empty());
        assert_eq!(router.pending_count(), 1);

        router.on_spill_drained_and_drain(sub_key(1), 1, 0, now + 3, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.as_slice(), b"m3");
    }

    #[test]
    fn max_consumers_wal_recovery_honors_already_delivered_and_single_ack() {
        // core#5
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.replay_wal_record(
            WalRecord::SubjectReg {
                subject_id: 1,
                subject: "flash.sale".into(),
            },
            now,
        );
        let u = mk_uuid(10);
        router.replay_wal_record(
            WalRecord::Publish {
                subject_id: 1,
                msg_uuid: u,
                category: DeliveryCategory::MaxConsumers(3),
                flags: FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
                deliver_at_ms: 0,
                payload: b"voucher".to_vec(),
            },
            now,
        );
        // 2 consumers already received it before crash.
        router.replay_wal_record(
            WalRecord::Delivered {
                msg_uuid: u,
                delivered_count: 2,
                completed: false,
            },
            now,
        );
        // 1 consumer ACKed before crash -> MUST NOT delete MaxConsumers(3) from msg_index!
        router.replay_wal_record(WalRecord::Ack { msg_uuid: u }, now);

        // After restart, 3 new subscribers connect -> ONLY 1 more consumer may receive it (total 3)!
        let mut out = Vec::new();
        router.add_subscription(sub_key(10), "flash.sale", 10, 10_000, &mut out);
        router.add_subscription(sub_key(11), "flash.sale", 10, 10_000, &mut out);
        router.add_subscription(sub_key(12), "flash.sale", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(10));
    }

    #[test]
    fn terminal_store_dedups_beyond_65k_and_cancelled_inflight_never_resurrects() {
        // core#6
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "events.stream".into());
        router.register_subject(2, "dlq.events.stream".into());
        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "events.stream", 100_000, 100_000_000, &mut out);

        // Publish a durable message and cancel it while in-flight.
        let target_u = UuidV7::from_parts(now, 0, 1).unwrap();
        router.publish(
            1,
            target_u,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"cancel-me"),
            now,
            &mut out,
        );
        assert_eq!(
            router.cancel(target_u).status,
            CancelStatus::CancelledRemaining
        );
        out.clear();

        // Publish 70,000 unrelated messages (> 65,536 old FixedTerminalTable size!).
        let first_unrelated = UuidV7::from_parts(now + 1, 1, 2).unwrap();
        for i in 0..70_000u64 {
            let u = if i == 0 {
                first_unrelated
            } else {
                UuidV7::from_parts(now + 1 + (i >> 12), (i & 0x0FFF) as u16, i + 10).unwrap()
            };
            let res = router.publish(
                1,
                u,
                DeliveryCategory::Broadcast,
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"x"),
                now + 1,
                &mut out,
            );
            assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 1 });
            out.clear();
        }

        // First unrelated message must STILL be deduplicated after 70,000 messages!
        assert_eq!(
            router.publish(
                1,
                first_unrelated,
                DeliveryCategory::Broadcast,
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"dup"),
                now + 2,
                &mut out,
            ),
            PublishOutcome::DuplicateIgnored
        );

        // Even if terminal_store capacity is shrunk to 1, cancelled in-flight MUST NOT resurrect on NACK!
        router.set_terminal_capacity(1);
        let nack = router.nack(target_u, sub_key(1), 0, now + 3, 2, &mut out);
        assert_eq!(nack, NackOutcome::DroppedCancelled);
        assert!(out.is_empty());
    }

    #[test]
    fn update_reschedule_removes_pending_and_category_update_avoids_double_delivery() {
        // core#10
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "upd.test".into());
        let mut out = Vec::new();

        // 1. Immediate OneToOne with 0 subscribers enters pending_by_subject
        let u1 = mk_uuid(1);
        router.publish(
            1,
            u1,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"wait"),
            now,
            &mut out,
        );
        assert_eq!(router.pending_count(), 1);

        // Reschedule into the future (+1 hour) -> MUST remove from pending!
        router.update(
            u1,
            UpdateMask::DELIVER_AT,
            now + 3_600_000,
            DeliveryCategory::OneToOne,
            0,
            None,
            now + 1,
            &mut out,
        );
        assert_eq!(router.pending_count(), 0);

        // Subscriber joins 1s later -> MUST NOT receive u1 prematurely!
        router.add_subscription(sub_key(1), "upd.test", 10, 10_000, &mut out);
        assert!(out.is_empty());

        // 2. MaxConsumers(3) delivered to sub1, then updated to Broadcast without DELIVER_AT
        let u2 = mk_uuid(2);
        router.publish(
            1,
            u2,
            DeliveryCategory::MaxConsumers(3),
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"promo"),
            now + 2,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(1));
        out.clear();

        router.add_subscription(sub_key(2), "upd.test", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(2));
        out.clear();

        // Add sub3 with 0 credits first, then switch u2 -> Broadcast:
        // sub1 and sub2 already got it -> MUST NOT double-deliver to sub1 or sub2!
        router.add_subscription(sub_key(3), "upd.test", 10, 10_000, &mut out);
        // Wait: sub3 would immediately get slot 3 of MaxConsumers(3); let's test lowering cap instead
        // and test MaxConsumers(4) -> Broadcast with sub1/sub2 already delivered and sub3 having credits.
        out.clear();
        let u3 = mk_uuid(3);
        router.publish(
            1,
            u3,
            DeliveryCategory::MaxConsumers(5),
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"cap5"),
            now + 3,
            &mut out,
        );
        assert_eq!(out.len(), 3); // sub1, sub2, sub3 got it
        out.clear();

        // Lower cap to MaxConsumers(3) without DELIVER_AT -> immediately completes!
        router.update(
            u3,
            UpdateMask::CATEGORY,
            0,
            DeliveryCategory::MaxConsumers(3),
            0,
            None,
            now + 4,
            &mut out,
        );
        assert_eq!(router.pending_count(), 0);
        assert_eq!(router.cancel(u3).status, CancelStatus::AlreadyDelivered);

        // Test MaxConsumers(5) -> Broadcast: add sub4 AFTER update? No, sub4 joins with 0 credits,
        // publish MaxConsumers(5) (goes to sub1,2,3), give sub4 credits via add_credits (no drain),
        // then update CATEGORY -> Broadcast -> ONLY sub4 receives it!
        router.add_subscription(sub_key(4), "upd.test", 0, 10_000, &mut out);
        let u4 = mk_uuid(4);
        router.publish(
            1,
            u4,
            DeliveryCategory::MaxConsumers(5),
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"to-bcast"),
            now + 5,
            &mut out,
        );
        assert_eq!(out.len(), 3);
        out.clear();

        router.add_credits(sub_key(4), 10, 10_000);
        router.update(
            u4,
            UpdateMask::CATEGORY,
            0,
            DeliveryCategory::Broadcast,
            0,
            None,
            now + 6,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, sub_key(4));
    }

    #[test]
    fn disconnect_redelivery_and_ack_timeout_sweep() {
        // core#11 / rt#16
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(2);
        router.register_subject(1, "jobs.durable".into());
        router.register_subject(2, "dlq.jobs.durable".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "jobs.durable", 10, 10_000, &mut out);
        router.add_subscription(sub_key(2), "jobs.durable", 10, 10_000, &mut out);

        let u = mk_uuid(1);
        router.publish(
            1,
            u,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"job1"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        let first_holder = out[0].target;
        let other = if first_holder == sub_key(1) {
            sub_key(2)
        } else {
            sub_key(1)
        };
        out.clear();

        // Disconnect first_holder -> in_flight cleaned up and redelivered to `other`!
        let requeued = router.remove_connection_with_redelivery(
            first_holder.shard_id,
            first_holder.conn_id,
            now + 10,
            &mut out,
        );
        assert_eq!(requeued, 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, other);
        assert_eq!(router.in_flight_count(), 1);
        out.clear();

        // Now `other` never ACKs -> ack_wait_ms = 5000ms sweep redelivers!
        assert_eq!(router.sweep_ack_timeouts(now + 4_999, 5_000, &mut out), 0);
        assert_eq!(router.sweep_ack_timeouts(now + 5_010, 5_000, &mut out), 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, other);
    }

    #[test]
    fn spill_tracks_inflight_revert_works_and_duplicate_sub_preserves_spill() {
        // core#19
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_spill_enabled(true);
        router.register_subject(1, "ticks.eth".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "ticks.>", 0, 10_000, &mut out);

        let u = mk_uuid(1);
        router.publish(
            1,
            u,
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"eth-1"),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].spill_to_disk);
        // Durable spilled message MUST be tracked in_flight!
        assert_eq!(router.in_flight_count(), 1);
        assert_eq!(router.subs.get(&sub_key(1)).unwrap().spilled_frames, 1);

        // Duplicate add_subscription MUST NOT reset spilled_frames!
        router.add_subscription(sub_key(1), "ticks.>", 10, 10_000, &mut out);
        assert_eq!(router.subs.get(&sub_key(1)).unwrap().spilled_frames, 1);

        // revert_spilled_frame_for_msg rolls back both spilled_frames and in_flight!
        router.revert_spilled_frame_for_msg(sub_key(1), u);
        assert_eq!(router.subs.get(&sub_key(1)).unwrap().spilled_frames, 0);
        assert_eq!(router.in_flight_count(), 0);
    }

    #[test]
    fn dlq_queues_when_no_subscriber_and_guards_self_dlq() {
        // core#20
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_max_retries(0);
        router.register_subject(1, "orders.pay".into());
        router.register_subject(2, "dlq.orders.pay".into());
        router.register_subject(3, "dlq.dlq.orders.pay".into());

        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "orders.pay", 10, 10_000, &mut out);

        let u = mk_uuid(1);
        router.publish(
            1,
            u,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"poison"),
            now,
            &mut out,
        );
        out.clear();

        // NACK -> DLQ with NO DLQ subscriber online -> queued in pending DLQ!
        let res = router.nack(u, sub_key(1), 0, now + 1, 2, &mut out);
        assert_eq!(
            res,
            NackOutcome::MovedToDlq {
                dlq_subject_id: 2,
                retries: 1
            }
        );
        assert!(out.is_empty());
        assert_eq!(router.pending_count(), 1);

        // Later a DLQ subscriber connects -> receives the queued poison message!
        router.add_subscription(sub_key(99), "dlq.>", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].subject_id, 2);
        assert_eq!(out[0].payload.as_slice(), b"poison");
        out.clear();

        // Self-DLQ / dlq.dlq.* guard: publishing durable directly to dlq.orders.pay and NACKing
        // MUST NOT escalate into dlq.dlq.orders.pay!
        let u2 = mk_uuid(2);
        router.publish(
            2,
            u2,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"already-dlq"),
            now + 2,
            &mut out,
        );
        out.clear();
        let _ = router.nack(u2, sub_key(99), 0, now + 3, 3, &mut out);
        assert!(out.is_empty());
        assert_eq!(router.pending_count(), 0);
    }

    #[test]
    fn register_subject_rejects_absurd_id_and_capacity_bounds_enforce_limits() {
        // core#21 + memory bounds + core#16 + core#22 + core#27
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);

        // core#21: u32::MAX must not OOM
        assert!(!router.try_register_subject(u32::MAX, "oom.attack".into()));
        assert!(router.subject_name(u32::MAX).is_none());

        router.register_subject(1, "bounded.q".into());
        router.set_max_pending_per_subject(2);
        let mut out = Vec::new();

        // core#22: PriorityScheduler orders P0 ahead of P7 in pending queue
        assert_eq!(
            router.publish(
                1,
                mk_uuid(1),
                DeliveryCategory::OneToOne,
                FrameFlags::EMPTY.with_priority(7),
                0,
                SharedBuf::from_slice(b"low"),
                now,
                &mut out,
            ),
            PublishOutcome::DispatchedNow { delivered: 0 }
        );
        assert_eq!(
            router.publish(
                1,
                mk_uuid(2),
                DeliveryCategory::OneToOne,
                FrameFlags::EMPTY.with_priority(0),
                0,
                SharedBuf::from_slice(b"high"),
                now,
                &mut out,
            ),
            PublishOutcome::DispatchedNow { delivered: 0 }
        );
        // 3rd pending exceeds max_pending_per_subject = 2 -> RejectedCapacity!
        assert_eq!(
            router.publish(
                1,
                mk_uuid(3),
                DeliveryCategory::OneToOne,
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"overflow"),
                now,
                &mut out,
            ),
            PublishOutcome::RejectedCapacity
        );

        // Subscriber joins -> P0 ("high") delivered BEFORE P7 ("low")!
        router.add_subscription(sub_key(1), "bounded.q", 10, 10_000, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].payload.as_slice(), b"high");
        assert_eq!(out[1].payload.as_slice(), b"low");
        out.clear();

        // core#27: immediate Broadcast replay does NOT queue into pending_by_subject
        router.replay_wal_record(
            WalRecord::Publish {
                subject_id: 1,
                msg_uuid: mk_uuid(10),
                category: DeliveryCategory::Broadcast,
                flags: FrameFlags::EMPTY,
                deliver_at_ms: 0,
                payload: b"bcast-replay".to_vec(),
            },
            now,
        );
        assert_eq!(router.pending_count(), 0);

        // core#16: repeated update(DELIVER_AT) on 10-year scheduled message compacts wheel
        let long_u = mk_uuid(20);
        let ten_years_ms = 10 * 365 * 24 * 3600 * 1000u64;
        assert_eq!(
            router.publish(
                1,
                long_u,
                DeliveryCategory::OneToOne,
                FrameFlags::EMPTY,
                now + ten_years_ms,
                SharedBuf::from_slice(b"long"),
                now,
                &mut out,
            ),
            PublishOutcome::Scheduled
        );
        for i in 1..=2500u64 {
            router.update(
                long_u,
                UpdateMask::DELIVER_AT,
                now + ten_years_ms + i,
                DeliveryCategory::OneToOne,
                0,
                None,
                now + 1,
                &mut out,
            );
        }
        assert!(router.scheduled_count() < 1024);
        router.cancel(long_u);
        assert_eq!(router.scheduled_count(), 0);
    }

    #[test]
    fn publish_with_ext_forwards_ext_headers_on_every_delivery_path() {
        // core#22.1 / rt#29: ExtHeader bytes must never be stripped on any delivery path.
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "ext.flow".into());
        let ext = mk_ext();
        let mut out = Vec::new();

        // 1. Immediate Broadcast: every recipient carries the ext block.
        router.add_subscription(sub_key(1), "ext.>", 100, 1_000_000, &mut out);
        router.add_subscription(sub_key(2), "ext.>", 100, 1_000_000, &mut out);
        router.publish_with_ext(
            1,
            mk_uuid(1),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"bcast"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|a| ext_is(&a.ext, &ext)));
        out.clear();

        // 2. Legacy `publish` (no ext) keeps `ext == None` — backward compatible.
        router.publish(
            1,
            mk_uuid(2),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"plain"),
            now,
            &mut out,
        );
        assert!(out.iter().all(|a| a.ext.is_none()));
        out.clear();

        // 3. Pending OneToOne (0 subscribers at publish time) -> drained on SUB with ext.
        let mut router2 = ShardRouter::new(now);
        router2.register_subject(1, "ext.flow".into());
        router2.publish_with_ext(
            1,
            mk_uuid(3),
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            0,
            SharedBuf::from_slice(b"pending"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        assert!(out.is_empty());
        router2.add_subscription(sub_key(1), "ext.flow", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert!(ext_is(&out[0].ext, &ext));
        out.clear();

        // 4. Scheduled message -> tick() fires with ext.
        router2.publish_with_ext(
            1,
            mk_uuid(4),
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY,
            now + 100,
            SharedBuf::from_slice(b"sched"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        assert!(out.is_empty());
        router2.tick(now + 100, &mut out);
        assert_eq!(out.len(), 1);
        assert!(ext_is(&out[0].ext, &ext));
        out.clear();

        // 5. Immediate + delayed NACK redeliveries preserve ext.
        let mut router3 = ShardRouter::new(now);
        router3.register_subject(1, "ext.flow".into());
        router3.register_subject(2, "dlq.ext.flow".into());
        router3.add_subscription(sub_key(1), "ext.flow", 10, 10_000, &mut out);
        let u5 = mk_uuid(5);
        router3.publish_with_ext(
            1,
            u5,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"durable"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        out.clear();
        // Immediate NACK -> redelivered right away with ext.
        assert_eq!(
            router3.nack(u5, sub_key(1), 0, now + 1, 2, &mut out),
            NackOutcome::RequeuedImmediate { retries: 1 }
        );
        assert_eq!(out.len(), 1);
        assert!(ext_is(&out[0].ext, &ext));
        out.clear();
        // Delayed NACK -> tick fires with ext.
        assert_eq!(
            router3.nack(u5, sub_key(1), now + 50, now + 2, 2, &mut out),
            NackOutcome::ScheduledRetry {
                retries: 2,
                deliver_at_ms: now + 50
            }
        );
        router3.tick(now + 50, &mut out);
        assert_eq!(out.len(), 1);
        assert!(ext_is(&out[0].ext, &ext));
        out.clear();

        // 6. Consumer disconnect -> redelivery to a healthy peer preserves ext.
        let mut router4 = ShardRouter::new(now);
        router4.register_subject(1, "ext.flow".into());
        router4.add_subscription(sub_key(1), "ext.flow", 10, 10_000, &mut out);
        router4.add_subscription(sub_key(2), "ext.flow", 10, 10_000, &mut out);
        let u6 = mk_uuid(6);
        router4.publish_with_ext(
            1,
            u6,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"disc"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        let holder = out[0].target;
        out.clear();
        let other = if holder == sub_key(1) {
            sub_key(2)
        } else {
            sub_key(1)
        };
        router4.remove_connection_with_redelivery(
            holder.shard_id,
            holder.conn_id,
            now + 1,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].target, other);
        assert!(ext_is(&out[0].ext, &ext));

        // 7. WAL replay of PublishExt restores ext on delivery.
        let mut router5 = ShardRouter::new(now);
        router5.replay_wal_record(
            WalRecord::SubjectReg {
                subject_id: 1,
                subject: "ext.flow".into(),
            },
            now,
        );
        router5.replay_wal_record(
            WalRecord::PublishExt {
                subject_id: 1,
                msg_uuid: mk_uuid(7),
                category: DeliveryCategory::OneToOne,
                flags: FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
                deliver_at_ms: 0,
                ext: ext.as_slice().to_vec(),
                payload: b"recovered".to_vec(),
            },
            now,
        );
        let mut out5 = Vec::new();
        router5.add_subscription(sub_key(1), "ext.flow", 10, 10_000, &mut out5);
        assert_eq!(out5.len(), 1);
        assert!(ext_is(&out5[0].ext, &ext));
        assert_eq!(out5[0].payload.as_slice(), b"recovered");
    }

    #[test]
    fn dlq_routing_and_spilled_deliveries_preserve_ext_headers() {
        // core#22.1 / rt#29 continued: DLQ escalation and disk-spill frames keep ext.
        let now = 1_760_000_000_000;
        let ext = mk_ext();
        let mut out = Vec::new();

        // DLQ path (no DLQ subscriber online at first -> pending DLQ backlog -> drained).
        let mut router = ShardRouter::new(now);
        router.set_max_retries(0);
        router.register_subject(1, "ext.dlq".into());
        router.register_subject(2, "dlq.ext.dlq".into());
        router.add_subscription(sub_key(1), "ext.dlq", 10, 10_000, &mut out);
        let u = mk_uuid(1);
        router.publish_with_ext(
            1,
            u,
            DeliveryCategory::OneToOne,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"poison"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        out.clear();
        assert_eq!(
            router.nack(u, sub_key(1), 0, now + 1, 2, &mut out),
            NackOutcome::MovedToDlq {
                dlq_subject_id: 2,
                retries: 1
            }
        );
        assert!(out.is_empty());
        router.add_subscription(sub_key(99), "dlq.>", 10, 10_000, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].subject_id, 2);
        assert!(ext_is(&out[0].ext, &ext));

        // Disk-spill path (durable Broadcast spilled to a credit-starved consumer).
        let mut router2 = ShardRouter::new(now);
        router2.set_spill_enabled(true);
        router2.register_subject(1, "ext.spill".into());
        router2.add_subscription(sub_key(1), "ext.spill", 0, 10_000, &mut out);
        out.clear();
        router2.publish_with_ext(
            1,
            mk_uuid(2),
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"spill-me"),
            Some(ext.clone()),
            now,
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert!(out[0].spill_to_disk);
        assert!(ext_is(&out[0].ext, &ext));
        // The durable spilled frame is tracked in-flight with its ext for ACK/NACK handling.
        assert_eq!(router2.in_flight_count(), 1);
    }

    #[test]
    fn max_consumers_reconnect_cannot_exhaust_cap() {
        // core#30: a disconnecting consumer releases its MaxConsumers(N) slots so the same
        // logical consumer reconnecting with a new conn_id cannot exhaust N alone.
        // Uses a NON-durable delivery (no in-flight redelivery) to isolate the cap-slot leak.
        let now = 1_760_000_000_000;

        // Variant A: remove_connection (non-redelivery).
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "jobs.cap2".into());
        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "jobs.cap2", 10, 10_000, &mut out);
        let u = mk_uuid(1);
        // MaxConsumers(2), one subscriber: 1 slot delivered, message stays pending.
        assert_eq!(
            router.publish(
                1,
                u,
                DeliveryCategory::MaxConsumers(2),
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"cap2"),
                now,
                &mut out,
            ),
            PublishOutcome::DispatchedNow { delivered: 1 }
        );
        out.clear();

        // sub1 disconnects (nothing in-flight; its delivered_to slot MUST be released).
        router.remove_connection(sub_key(1).shard_id, sub_key(1).conn_id);
        assert_eq!(router.pending_count(), 1);

        // sub1 reconnects with a NEW conn_id, then a distinct consumer sub2 joins.
        router.add_subscription(sub_key(11), "jobs.cap2", 10, 10_000, &mut out);
        router.add_subscription(sub_key(2), "jobs.cap2", 10, 10_000, &mut out);
        // BEFORE FIX: the stale slot of old sub1 made sub11 consume the final cap slot,
        // completing the message and permanently starving sub2.
        assert!(
            out.iter()
                .any(|a| a.target == sub_key(11) && a.msg_uuid == u)
        );
        assert!(
            out.iter()
                .any(|a| a.target == sub_key(2) && a.msg_uuid == u)
        );

        // Variant B: remove_connection_with_redelivery.
        let mut router_b = ShardRouter::new(now);
        router_b.register_subject(1, "jobs.cap2".into());
        let mut out_b = Vec::new();
        router_b.add_subscription(sub_key(1), "jobs.cap2", 10, 10_000, &mut out_b);
        assert_eq!(
            router_b.publish(
                1,
                mk_uuid(2),
                DeliveryCategory::MaxConsumers(3),
                FrameFlags::EMPTY,
                0,
                SharedBuf::from_slice(b"cap3"),
                now,
                &mut out_b,
            ),
            PublishOutcome::DispatchedNow { delivered: 1 }
        );
        out_b.clear();
        router_b.remove_connection_with_redelivery(
            sub_key(1).shard_id,
            sub_key(1).conn_id,
            now + 1,
            &mut out_b,
        );
        router_b.add_subscription(sub_key(12), "jobs.cap2", 10, 10_000, &mut out_b);
        router_b.add_subscription(sub_key(2), "jobs.cap2", 10, 10_000, &mut out_b);
        router_b.add_subscription(sub_key(3), "jobs.cap2", 10, 10_000, &mut out_b);
        // All three remaining logical consumers can fill the 3 cap slots.
        assert!(out_b.iter().any(|a| a.target == sub_key(12)));
        assert!(out_b.iter().any(|a| a.target == sub_key(2)));
        assert!(out_b.iter().any(|a| a.target == sub_key(3)));
    }

    #[test]
    fn cancel_notify_recipients_lists_cancelled_inflight_holders() {
        // core#22.2: cooperative CancelNotify support.
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.register_subject(1, "notify.me".into());
        let mut out = Vec::new();
        router.add_subscription(sub_key(1), "notify.me", 10, 10_000, &mut out);
        router.add_subscription(sub_key(2), "notify.me", 10, 10_000, &mut out);

        let u = mk_uuid(1);
        router.publish(
            1,
            u,
            DeliveryCategory::Broadcast,
            FrameFlags::EMPTY.with_tier(DeliveryTier::LocalWal),
            0,
            SharedBuf::from_slice(b"notify"),
            now,
            &mut out,
        );
        // No cancel yet -> no recipients.
        assert!(router.cancel_notify_recipients(u).is_empty());

        assert_eq!(router.cancel(u).status, CancelStatus::CancelledRemaining);
        let mut recipients = router.cancel_notify_recipients(u);
        recipients.sort_by_key(|k| (k.shard_id, k.conn_id, k.sub_id));
        assert_eq!(recipients, vec![sub_key(1), sub_key(2)]);

        // Once a consumer ACKs (or NACKs), it stops being a notify recipient.
        assert!(router.ack(u, sub_key(1)));
        assert_eq!(router.cancel_notify_recipients(u), vec![sub_key(2)]);
    }

    #[test]
    fn register_subject_rejects_oversized_names() {
        // rt#13: subjects longer than MAX_SUBJECT_LEN must never enter the route table
        // (they cannot be persisted by WalRecord::SubjectReg without overflow).
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        assert!(!router.try_register_subject(1, "x".repeat(MAX_SUBJECT_LEN + 1)));
        assert!(router.subject_name(1).is_none());
        // Exactly at the bound is accepted.
        assert!(router.try_register_subject(1, "x".repeat(MAX_SUBJECT_LEN)));
        assert!(router.subject_name(1).is_some());
    }

    #[test]
    fn conflation_replaces_pending_one_to_one_and_preserves_scheduled() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_conflation_patterns(&["md.tick.>".to_owned()]);
        router.register_subject(1, "md.tick.gold".to_owned());
        router.register_subject(2, "orders.normal".to_owned());
        let mut out = Vec::new();

        // Publish 10 immediate OneToOne messages on conflated subject with 0 subscribers:
        // messages 2..=10 must conflate in-place, leaving ONLY message 10 pending!
        let mut last_id = mk_uuid(1);
        for i in 1..=10u16 {
            let id = mk_uuid(i);
            let res = router.publish(
                1,
                id,
                DeliveryCategory::OneToOne,
                FrameFlags::default(),
                0,
                SharedBuf::from_slice(format!("tick-{i}").as_bytes()),
                now,
                &mut out,
            );
            if i == 1 {
                assert_eq!(res, PublishOutcome::DispatchedNow { delivered: 0 });
            } else {
                assert_eq!(
                    res,
                    PublishOutcome::Conflated {
                        replaced_uuid: last_id
                    }
                );
            }
            last_id = id;
        }
        assert_eq!(router.pending_count_for_subject(1), 1);

        // Scheduled message on conflated subject must NOT overwrite the pending entry.
        let sched_id = mk_uuid(99);
        assert_eq!(
            router.publish(
                1,
                sched_id,
                DeliveryCategory::OneToOne,
                FrameFlags::default(),
                now + 5_000,
                SharedBuf::from_slice(b"scheduled-tick"),
                now,
                &mut out,
            ),
            PublishOutcome::Scheduled
        );

        // Non-conflated subject keeps strict FIFO (all 3 messages pending).
        for i in 20..23u16 {
            router.publish(
                2,
                mk_uuid(i),
                DeliveryCategory::OneToOne,
                FrameFlags::default(),
                0,
                SharedBuf::from_slice(b"order"),
                now,
                &mut out,
            );
        }
        assert_eq!(router.pending_count_for_subject(2), 3);

        // Subscriber joins `md.tick.gold` -> receives ONLY tick-10!
        out.clear();
        router.add_subscription(sub_key(1), "md.tick.gold", 16, 65536, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].msg_uuid, last_id);
        assert_eq!(out[0].payload.as_slice(), b"tick-10");
    }

    #[test]
    fn conflation_broadcast_lvc_delivers_latest_to_new_subscriber() {
        let now = 1_760_000_000_000;
        let mut router = ShardRouter::new(now);
        router.set_conflation_patterns(&["md.quote.*".to_owned()]);
        router.register_subject(1, "md.quote.eurusd".to_owned());
        let mut out = Vec::new();

        for i in 1..=5u16 {
            router.publish(
                1,
                mk_uuid(i),
                DeliveryCategory::Broadcast,
                FrameFlags::default(),
                0,
                SharedBuf::from_slice(format!("1.080{i}").as_bytes()),
                now,
                &mut out,
            );
        }
        assert!(out.is_empty());

        // New subscriber immediately receives the latest cached value (`1.0805`).
        router.add_subscription(sub_key(7), "md.quote.*", 16, 65536, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.as_slice(), b"1.0805");
    }
}
