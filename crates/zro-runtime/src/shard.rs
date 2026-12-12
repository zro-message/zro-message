use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustc_hash::{FxHashMap, FxHashSet};
use zro_cluster::{ClusterError, ClusterNode, TopologySnapshot};
use zro_mem::{ShardEndpoints, SharedBuf, SlabClass, SlabPool};
use zro_proto::{
    CancelAckInfo, CreditPayload, DeliveryCategory, DeliveryTier, FrameFlags, FrameHeader,
    FrameView, HEADER_LEN, MAX_SUBJECT_LEN, MAX_WIRE_FRAME_LEN, Opcode, ProtoError, UpdateAckInfo,
    UpdateMask, UuidV7, encode_frame_with_raw_ext,
};
use zro_router::{
    DeliveryAction, NackOutcome, PublishOutcome, ShardRouter, SubjectFilter, SubscriberKey,
};
use zro_security::{AuthAction, AuthRateLimiter, SecurityPolicy, TenantId, TenantQuotaTracker};
use zro_storage::{ShardWal, SpillConfig, SpillRing, StreamEntry, WalRecord};
use zro_telemetry::BrokerMetrics;

use crate::ShardWaker;
use crate::control::{ControlEvent, ControlPlane};

/// Maximum queued cross-shard overflow messages per peer shard before dropping + counting.
const MAX_MESH_OVERFLOW_PER_PEER: usize = 65_536;

/// Wait-free cross-shard messages passed through [`zro_mem::ShardMesh`].
pub(crate) enum InterShardMsg {
    RoutePublish {
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: SharedBuf,
        ext: Option<SharedBuf>,
    },
    RouteCancel {
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
    },
    RouteUpdate {
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        mask: UpdateMask,
        deliver_at_ms: u64,
        category: DeliveryCategory,
        priority: u8,
        payload: Option<SharedBuf>,
    },
    RouteAck {
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
    },
    RouteNack {
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
        retry_deliver_at_ms: u64,
    },
    RouteTerm {
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
    },
    RouteCredit {
        sub_key: SubscriberKey,
        msg_credits: u32,
        byte_credits: u64,
        drained_spill_msgs: u32,
        drained_spill_bytes: u64,
    },
    SpillToSub {
        sub_key: SubscriberKey,
        msg_uuid: UuidV7,
        frame: SharedBuf,
    },
    RevertSpill {
        sub_key: SubscriberKey,
        msg_uuid: UuidV7,
    },
    DeliverBytes {
        conn_id: u32,
        frame: SharedBuf,
    },
}

/// Outbound frame queued for a local TCP connection owned by this shard.
pub(crate) struct LocalWrite {
    pub(crate) conn_id: u32,
    pub(crate) frame: SharedBuf,
}

struct PendingPubAck {
    reply_shard: u16,
    reply_conn_id: u32,
    subject_id: u32,
    msg_uuid: UuidV7,
}

enum PendingWalDelivery {
    Local(LocalWrite),
    Remote {
        target_shard: u16,
        msg: InterShardMsg,
    },
    LocalSpill {
        sub_key: SubscriberKey,
        msg_uuid: UuidV7,
        frame: SharedBuf,
    },
}

#[inline]
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

#[inline]
fn is_durable_tier(flags: FrameFlags) -> bool {
    matches!(flags.tier(), DeliveryTier::LocalWal | DeliveryTier::Quorum)
}

/// Extract the subject ID for records owned by a single shard.
/// Returns `None` for cluster-wide records (`SubjectReg`) or records without a `subject_id`.
#[inline]
pub(crate) fn wal_record_subject_id(rec: &WalRecord) -> Option<u32> {
    match rec {
        WalRecord::Publish { subject_id, .. }
        | WalRecord::PublishExt { subject_id, .. }
        | WalRecord::Update { subject_id, .. }
        | WalRecord::Cancel { subject_id, .. }
        | WalRecord::AckBatch { subject_id, .. } => Some(*subject_id),
        WalRecord::SubjectReg { .. }
        | WalRecord::Delivered { .. }
        | WalRecord::DeliveredTo { .. }
        | WalRecord::Ack { .. }
        | WalRecord::AckConsumer { .. }
        | WalRecord::DeadLetter { .. }
        | WalRecord::ConfigChange { .. } => None,
    }
}

/// Shared-nothing protocol + routing + WAL + Spill-to-Disk state machine owned by 1 shard thread.
pub(crate) struct ShardContext {
    pub(crate) shard_id: u16,
    pub(crate) num_shards: usize,
    listen_addr_str: String,
    pub(crate) router: ShardRouter,
    pub(crate) endpoints: ShardEndpoints<InterShardMsg>,
    pub(crate) wakers: Arc<Vec<ShardWaker>>,
    pub(crate) control: Arc<ControlPlane>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) encode_pool: SlabPool,

    wal: Option<ShardWal>,
    persisted_subjects: FxHashSet<u32>,
    pending_pub_acks: Vec<PendingPubAck>,
    pending_wal_deliveries: Vec<PendingWalDelivery>,
    cluster: Option<Arc<ClusterNode>>,
    last_applied_raft_index: FxHashMap<u16, u64>,
    metrics: Arc<BrokerMetrics>,
    security: Arc<SecurityPolicy>,
    conn_tenants: FxHashMap<u32, TenantId>,
    quota_tracker: Arc<TenantQuotaTracker>,
    auth_limiter: Arc<AuthRateLimiter>,

    spill_dir: Option<PathBuf>,
    spill_max_bytes: u64,
    spill_rings: FxHashMap<SubscriberKey, SpillRing>,

    ack_wait_ms: u64,
    last_ack_sweep_ms: u64,
    ack_batch_tx: Option<std::sync::mpsc::SyncSender<(String, WalRecord)>>,
    pending_raft_acks: FxHashMap<u32, Vec<UuidV7>>,
    last_ack_batch_flush_ms: u64,
    archive_tx: Option<std::sync::mpsc::SyncSender<StreamEntry>>,
    retain_filters: Arc<Vec<SubjectFilter>>,
    retained_subjects: Vec<Option<bool>>,

    control_cursor: u64,
    control_scratch: Vec<ControlEvent>,
    mesh_scratch: Vec<InterShardMsg>,
    mesh_overflow: Vec<VecDeque<InterShardMsg>>,
    delivery_scratch: Vec<DeliveryAction>,
    woken_mask: Vec<bool>,
}

impl ShardContext {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        shard_id: u16,
        num_shards: usize,
        listen_addr_str: String,
        router: ShardRouter,
        wal: Option<ShardWal>,
        persisted_subjects: FxHashSet<u32>,
        spill_dir: Option<PathBuf>,
        spill_max_bytes: u64,
        ack_wait_ms: u64,
        cluster: Option<Arc<ClusterNode>>,
        ack_batch_tx: Option<std::sync::mpsc::SyncSender<(String, WalRecord)>>,
        archive_tx: Option<std::sync::mpsc::SyncSender<StreamEntry>>,
        retain_filters: Arc<Vec<SubjectFilter>>,
        metrics: Arc<BrokerMetrics>,
        security: Arc<SecurityPolicy>,
        quota_tracker: Arc<TenantQuotaTracker>,
        auth_limiter: Arc<AuthRateLimiter>,
        endpoints: ShardEndpoints<InterShardMsg>,
        wakers: Arc<Vec<ShardWaker>>,
        control: Arc<ControlPlane>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            shard_id,
            num_shards,
            listen_addr_str,
            router,
            endpoints,
            wakers,
            control,
            shutdown,
            encode_pool: SlabPool::new(SlabClass::B64K, 64),
            wal,
            persisted_subjects,
            pending_pub_acks: Vec::with_capacity(64),
            pending_wal_deliveries: Vec::with_capacity(64),
            cluster,
            last_applied_raft_index: FxHashMap::default(),
            metrics,
            security,
            conn_tenants: FxHashMap::default(),
            quota_tracker,
            auth_limiter,
            spill_dir,
            spill_max_bytes,
            spill_rings: FxHashMap::default(),
            ack_wait_ms,
            last_ack_sweep_ms: now_unix_ms(),
            ack_batch_tx,
            pending_raft_acks: FxHashMap::default(),
            last_ack_batch_flush_ms: now_unix_ms(),
            archive_tx,
            retain_filters,
            retained_subjects: Vec::new(),
            control_cursor: 0,
            control_scratch: Vec::with_capacity(64),
            mesh_scratch: Vec::with_capacity(128),
            mesh_overflow: (0..num_shards).map(|_| VecDeque::new()).collect(),
            delivery_scratch: Vec::with_capacity(128),
            woken_mask: vec![false; num_shards],
        }
    }

    #[inline]
    pub(crate) fn owner_shard(&self, subject_id: u32) -> u16 {
        (subject_id as usize % self.num_shards) as u16
    }

    #[inline]
    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn has_scheduled_timers(&self) -> bool {
        self.router.scheduled_count() > 0
            || self.has_mesh_overflow()
            || (self.ack_wait_ms > 0 && self.ack_wait_ms < 200 && self.router.in_flight_count() > 0)
    }

    #[inline]
    fn has_mesh_overflow(&self) -> bool {
        self.mesh_overflow.iter().any(|q| !q.is_empty())
    }

    /// Stage a WAL record, flushing early if the staged batch approaches `max_batch_payload_bytes`
    /// so `flush_group_commit()` never fails with `StorageError::BatchTooLarge` (`core#17`).
    fn stage_wal_record(&mut self, rec: &WalRecord, local_writes: &mut Vec<LocalWrite>) {
        let should_flush = if let Some(wal) = self.wal.as_ref() {
            wal.has_staged()
                && (wal.staged_bytes_len() as u64).saturating_add(MAX_WIRE_FRAME_LEN as u64)
                    >= wal.max_batch_payload_bytes()
        } else {
            false
        };
        if should_flush {
            let _ = self.commit_wal(local_writes);
        }
        if let Some(wal) = self.wal.as_mut() {
            wal.stage(rec);
        }
    }

    /// Flush all staged durable WAL records in ONE Adaptive Group Commit (`pwrite` + `fdatasync`),
    /// release buffered durable deliveries ONLY AFTER durability succeeds (preventing dirty reads),
    /// and emit `Opcode::PubAck` for every committed durable publish (`rt#7`).
    ///
    /// Returns `true` on success (or nothing staged), `false` if the WAL flush failed.
    pub(crate) fn commit_wal(&mut self, local_writes: &mut Vec<LocalWrite>) -> bool {
        let Some(wal) = self.wal.as_mut() else {
            // In-memory mode (`data_dir == None`): still flush any buffered deliveries & PubAcks.
            self.flush_pending_wal_deliveries(local_writes);
            if !self.pending_pub_acks.is_empty() {
                let mut acks = Vec::new();
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                for ack in acks.drain(..) {
                    self.send_pub_ack(
                        ack.reply_shard,
                        ack.reply_conn_id,
                        ack.subject_id,
                        ack.msg_uuid,
                        0,
                        local_writes,
                    );
                }
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                self.flush_wakes();
            }
            return true;
        };

        if !wal.has_staged() {
            if !self.pending_wal_deliveries.is_empty() {
                self.flush_pending_wal_deliveries(local_writes);
            }
            return true;
        }

        match wal.flush_group_commit() {
            Ok(Some(block_seq)) => {
                self.metrics
                    .shard(self.shard_id as usize)
                    .wal_group_commits
                    .fetch_add(1, Ordering::Relaxed);
                self.flush_pending_wal_deliveries(local_writes);
                let mut acks = Vec::new();
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                for ack in acks.drain(..) {
                    self.send_pub_ack(
                        ack.reply_shard,
                        ack.reply_conn_id,
                        ack.subject_id,
                        ack.msg_uuid,
                        block_seq as u32,
                        local_writes,
                    );
                }
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                self.maybe_gc_wal_segments();
                self.flush_wakes();
                true
            }
            Ok(None) => {
                self.flush_pending_wal_deliveries(local_writes);
                true
            }
            Err(err) => {
                eprintln!(
                    "[zrod shard {}] WAL group commit failed: {err}",
                    self.shard_id
                );
                if let Some(wal) = self.wal.as_mut() {
                    wal.clear_staged();
                }
                self.pending_wal_deliveries.clear();
                let mut acks = Vec::new();
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                for ack in acks.drain(..) {
                    self.send_error_to(ack.reply_shard, ack.reply_conn_id, 500, local_writes);
                }
                std::mem::swap(&mut acks, &mut self.pending_pub_acks);
                self.flush_wakes();
                false
            }
        }
    }

    fn flush_pending_wal_deliveries(&mut self, local_writes: &mut Vec<LocalWrite>) {
        if self.pending_wal_deliveries.is_empty() {
            return;
        }
        let mut pending = Vec::new();
        std::mem::swap(&mut pending, &mut self.pending_wal_deliveries);
        for item in pending.drain(..) {
            match item {
                PendingWalDelivery::Local(lw) => local_writes.push(lw),
                PendingWalDelivery::Remote { target_shard, msg } => {
                    self.send_to_shard(target_shard, msg);
                }
                PendingWalDelivery::LocalSpill {
                    sub_key,
                    msg_uuid,
                    frame,
                } => {
                    if !self.spill_local_sub(sub_key, frame.as_slice()) {
                        self.router.revert_spilled_frame_for_msg(sub_key, msg_uuid);
                    }
                }
            }
        }
        std::mem::swap(&mut pending, &mut self.pending_wal_deliveries);
    }

    /// Reclaim closed WAL segments when this shard has no active/in-flight/pending/scheduled
    /// messages (`core#17`, `rt#11`). Re-stages `SubjectReg` records into the active segment
    /// before deleting old segments so subject names survive crash recovery.
    fn maybe_gc_wal_segments(&mut self) {
        let should_gc = match self.wal.as_ref() {
            Some(wal) => {
                wal.segment_count() > 1
                    && wal.current_block_seq() > 0
                    && !wal.has_staged()
                    && self.router.scheduled_count() == 0
                    && self.router.in_flight_count() == 0
                    && self.router.pending_count() == 0
            }
            None => false,
        };
        if !should_gc {
            return;
        }
        // Snapshot persisted subject names into the active segment so deleting older segments
        // never loses SubjectReg mappings on restart.
        let mut regs = Vec::new();
        for &sid in &self.persisted_subjects {
            if let Some(name) = self.router.subject_name(sid) {
                regs.push((sid, name.to_owned()));
            }
        }
        if let Some(wal) = self.wal.as_mut() {
            let min_keep_seq = if regs.is_empty() {
                wal.current_block_seq()
            } else {
                for (subject_id, subject) in regs {
                    wal.stage(&WalRecord::SubjectReg {
                        subject_id,
                        subject,
                    });
                }
                match wal.flush_group_commit() {
                    Ok(Some(seq)) => seq,
                    _ => return,
                }
            };
            let _ = wal.delete_segments_before_seq(min_keep_seq);
        }
    }

    fn ensure_subject_persisted(&mut self, subject_id: u32, local_writes: &mut Vec<LocalWrite>) {
        if self.wal.is_none() || self.persisted_subjects.contains(&subject_id) {
            return;
        }
        if let Some(name) = self.router.subject_name(subject_id).map(str::to_owned) {
            self.stage_wal_record(
                &WalRecord::SubjectReg {
                    subject_id,
                    subject: name,
                },
                local_writes,
            );
            self.persisted_subjects.insert(subject_id);
        }
    }

    /// Stage consumer-attributed WAL delivery records (`Delivered` / `DeliveredTo`) for all
    /// durable deliveries currently in `self.delivery_scratch` (`rt#17`, `core#5`).
    fn stage_delivery_wal_records(&mut self, local_writes: &mut Vec<LocalWrite>) {
        if self.wal.is_none() || self.delivery_scratch.is_empty() {
            return;
        }
        let mut records = Vec::new();
        for act in &self.delivery_scratch {
            if !is_durable_tier(act.flags) {
                continue;
            }
            match act.category.normalized() {
                DeliveryCategory::Broadcast => {
                    records.push(WalRecord::Delivered {
                        msg_uuid: act.msg_uuid,
                        delivered_count: 1,
                        completed: true,
                    });
                }
                DeliveryCategory::OneToOne => {
                    records.push(WalRecord::DeliveredTo {
                        msg_uuid: act.msg_uuid,
                        shard_id: act.target.shard_id,
                        conn_id: act.target.conn_id,
                        sub_id: act.target.sub_id,
                        delivered_count: 1,
                        completed: true,
                    });
                }
                DeliveryCategory::MaxConsumers(_) => {
                    records.push(WalRecord::DeliveredTo {
                        msg_uuid: act.msg_uuid,
                        shard_id: act.target.shard_id,
                        conn_id: act.target.conn_id,
                        sub_id: act.target.sub_id,
                        delivered_count: 1,
                        completed: false,
                    });
                }
            }
        }
        for rec in &records {
            self.stage_wal_record(rec, local_writes);
        }
    }

    #[inline]
    pub(crate) fn sync_control(&mut self, local_writes: &mut Vec<LocalWrite>) {
        if self.control.generation() == self.control_cursor {
            return;
        }
        self.control_scratch.clear();
        self.control.drain_since(
            self.shard_id as usize,
            &mut self.control_cursor,
            &mut self.control_scratch,
        );

        let now_ms = now_unix_ms();
        self.delivery_scratch.clear();
        for idx in 0..self.control_scratch.len() {
            match self.control_scratch[idx].clone() {
                ControlEvent::SubjectRegistered {
                    subject_id,
                    subject,
                } => {
                    self.router.register_subject(subject_id, subject);
                }
                ControlEvent::SubAdded {
                    key,
                    pattern,
                    initial_msg_credits,
                    initial_byte_credits,
                } => {
                    self.router.add_subscription(
                        key,
                        &pattern,
                        initial_msg_credits,
                        initial_byte_credits,
                        &mut self.delivery_scratch,
                    );
                }
                ControlEvent::SubRemoved { key } => {
                    self.router.remove_subscription_with_redelivery(
                        key,
                        now_ms,
                        &mut self.delivery_scratch,
                    );
                }
                ControlEvent::ConnClosed { shard_id, conn_id } => {
                    self.router.remove_connection_with_redelivery(
                        shard_id,
                        conn_id,
                        now_ms,
                        &mut self.delivery_scratch,
                    );
                }
                ControlEvent::RaftFollowerCommit {
                    partition_id,
                    log_index,
                    record,
                } => {
                    // Apply commits in strict (partition_id, log_index) order (`HANDOFF-cluster.md` §2).
                    if log_index > 0 {
                        let prev = self
                            .last_applied_raft_index
                            .get(&partition_id)
                            .copied()
                            .unwrap_or(0);
                        if log_index <= prev {
                            continue;
                        }
                        self.last_applied_raft_index.insert(partition_id, log_index);
                    }
                    // Owner-shard filter (`rt#3`): ONLY replay subject-owned Raft records on the
                    // shard that owns `subject_id`, preventing Nx duplicate delivery & resurrection!
                    if let Some(sid) = wal_record_subject_id(&record)
                        && self.owner_shard(sid) != self.shard_id
                    {
                        continue;
                    }
                    self.router.replay_wal_record(record, now_ms);
                }
                ControlEvent::RaftSnapshotInstalled {
                    partition_id,
                    last_included_index,
                    records,
                } => {
                    let prev = self
                        .last_applied_raft_index
                        .get(&partition_id)
                        .copied()
                        .unwrap_or(0);
                    if last_included_index <= prev {
                        continue;
                    }
                    self.last_applied_raft_index
                        .insert(partition_id, last_included_index);
                    for record in records {
                        if let WalRecord::SubjectReg {
                            subject_id,
                            ref subject,
                        } = record
                        {
                            self.router.register_subject(subject_id, subject.clone());
                            self.persisted_subjects.insert(subject_id);
                        } else if let Some(sid) = wal_record_subject_id(&record) {
                            if self.owner_shard(sid) == self.shard_id {
                                self.router.replay_wal_record(record, now_ms);
                            }
                        } else {
                            self.router.replay_wal_record(record, now_ms);
                        }
                    }
                }
                ControlEvent::InspectMessages {
                    subject_filter,
                    limit,
                    reply,
                } => {
                    let items =
                        self.router
                            .inspect_messages(subject_filter.as_deref(), now_ms, limit);
                    let _ = reply.send(items);
                }
            }
        }
        self.stage_delivery_wal_records(local_writes);
        self.emit_deliveries(local_writes, false);
    }

    pub(crate) fn tick_timers(&mut self, local_writes: &mut Vec<LocalWrite>) {
        self.flush_mesh_overflow();
        let now_ms = now_unix_ms();

        if !self.pending_raft_acks.is_empty()
            && now_ms.saturating_sub(self.last_ack_batch_flush_ms) >= 50
        {
            self.flush_all_raft_ack_batches(now_ms);
        }

        let do_wheel = self.router.scheduled_count() > 0;
        let sweep_interval = if self.ack_wait_ms > 0 {
            (self.ack_wait_ms / 4).clamp(50, 1000)
        } else {
            u64::MAX
        };
        let do_ack_sweep = self.ack_wait_ms > 0
            && self.router.in_flight_count() > 0
            && now_ms.saturating_sub(self.last_ack_sweep_ms) >= sweep_interval;

        if !do_wheel && !do_ack_sweep {
            return;
        }

        self.sync_control(local_writes);
        self.delivery_scratch.clear();
        if do_wheel {
            self.router.tick(now_ms, &mut self.delivery_scratch);
        }
        if do_ack_sweep {
            self.last_ack_sweep_ms = now_ms;
            self.router
                .sweep_ack_timeouts(now_ms, self.ack_wait_ms, &mut self.delivery_scratch);
        }
        self.stage_delivery_wal_records(local_writes);
        self.emit_deliveries(local_writes, false);
        let _ = self.commit_wal(local_writes);
    }

    pub(crate) fn drain_mesh(&mut self, local_writes: &mut Vec<LocalWrite>) -> usize {
        self.flush_mesh_overflow();
        self.sync_control(local_writes);
        let mut total = 0usize;
        let now_ms = now_unix_ms();

        for src in 0..self.num_shards {
            if src == self.shard_id as usize {
                continue;
            }
            self.mesh_scratch.clear();
            if let Some(rx) = self.endpoints.rx[src].as_mut() {
                let n = rx.pop_batch(&mut self.mesh_scratch, 128);
                if n == 0 {
                    continue;
                }
                total += n;
            }

            let mut msgs = Vec::new();
            std::mem::swap(&mut msgs, &mut self.mesh_scratch);
            for msg in msgs.drain(..) {
                match msg {
                    InterShardMsg::RoutePublish {
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        payload,
                        ext,
                    } => {
                        self.exec_owner_publish(
                            reply_shard,
                            reply_conn_id,
                            subject_id,
                            msg_uuid,
                            category,
                            flags,
                            deliver_at_ms,
                            payload,
                            ext,
                            now_ms,
                            local_writes,
                        );
                    }
                    InterShardMsg::RouteCancel {
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        msg_uuid,
                    } => {
                        self.exec_owner_cancel(
                            reply_shard,
                            reply_conn_id,
                            subject_id,
                            msg_uuid,
                            local_writes,
                        );
                    }
                    InterShardMsg::RouteUpdate {
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        msg_uuid,
                        mask,
                        deliver_at_ms,
                        category,
                        priority,
                        payload,
                    } => {
                        self.exec_owner_update(
                            reply_shard,
                            reply_conn_id,
                            subject_id,
                            msg_uuid,
                            mask,
                            deliver_at_ms,
                            category,
                            priority,
                            payload,
                            now_ms,
                            local_writes,
                        );
                    }
                    InterShardMsg::RouteAck {
                        subject_id,
                        msg_uuid,
                        sub_key,
                    } => {
                        self.exec_owner_ack(subject_id, msg_uuid, sub_key, local_writes);
                    }
                    InterShardMsg::RouteNack {
                        subject_id,
                        msg_uuid,
                        sub_key,
                        retry_deliver_at_ms,
                    } => {
                        self.exec_owner_nack(
                            subject_id,
                            msg_uuid,
                            sub_key,
                            retry_deliver_at_ms,
                            now_ms,
                            local_writes,
                        );
                    }
                    InterShardMsg::RouteTerm {
                        subject_id,
                        msg_uuid,
                        sub_key,
                    } => {
                        self.exec_owner_term(subject_id, msg_uuid, sub_key, now_ms, local_writes);
                    }
                    InterShardMsg::RouteCredit {
                        sub_key,
                        msg_credits,
                        byte_credits,
                        drained_spill_msgs,
                        drained_spill_bytes,
                    } => {
                        self.delivery_scratch.clear();
                        self.router.add_credits_and_drain(
                            sub_key,
                            msg_credits,
                            byte_credits,
                            now_ms,
                            &mut self.delivery_scratch,
                        );
                        if drained_spill_msgs > 0 {
                            self.router.on_spill_drained_and_drain(
                                sub_key,
                                drained_spill_msgs,
                                drained_spill_bytes,
                                now_ms,
                                &mut self.delivery_scratch,
                            );
                        }
                        self.stage_delivery_wal_records(local_writes);
                        self.emit_deliveries(local_writes, false);
                    }
                    InterShardMsg::SpillToSub {
                        sub_key,
                        msg_uuid,
                        frame,
                    } => {
                        if !self.spill_local_sub(sub_key, frame.as_slice()) {
                            let owner = src as u16;
                            self.send_to_shard(
                                owner,
                                InterShardMsg::RevertSpill { sub_key, msg_uuid },
                            );
                        }
                    }
                    InterShardMsg::RevertSpill { sub_key, msg_uuid } => {
                        self.router.revert_spilled_frame_for_msg(sub_key, msg_uuid);
                    }
                    InterShardMsg::DeliverBytes { conn_id, frame } => {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                }
            }
            std::mem::swap(&mut msgs, &mut self.mesh_scratch);
        }

        let _ = self.commit_wal(local_writes);
        self.flush_mesh_overflow();
        self.flush_wakes();
        total
    }

    fn authorize_conn(
        &mut self,
        conn_id: u32,
        action: AuthAction,
        subject: &str,
        local_writes: &mut Vec<LocalWrite>,
    ) -> bool {
        if !self.security.auth_required {
            return true;
        }
        let Some(&tid) = self.conn_tenants.get(&conn_id) else {
            self.metrics
                .shard(self.shard_id as usize)
                .auth_rejected
                .fetch_add(1, Ordering::Relaxed);
            self.send_error(conn_id, 401, local_writes);
            return false;
        };
        if !self.security.authorize(tid, action, subject) {
            self.metrics
                .shard(self.shard_id as usize)
                .rbac_denied
                .fetch_add(1, Ordering::Relaxed);
            self.send_error(conn_id, 403, local_writes);
            return false;
        }
        true
    }

    pub(crate) fn handle_frame(
        &mut self,
        conn_id: u32,
        view: FrameView<'_>,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        self.sync_control(local_writes);
        let h = view.header;
        let now_ms = now_unix_ms();
        let shard_m = self.metrics.shard(self.shard_id as usize);
        shard_m
            .bytes_in
            .fetch_add((HEADER_LEN + view.payload.len()) as u64, Ordering::Relaxed);

        // Security gate: zero overhead when `auth_required == false`
        if self.security.auth_required
            && !matches!(h.opcode, Opcode::Auth | Opcode::Ping)
            && !self.conn_tenants.contains_key(&conn_id)
        {
            shard_m.auth_rejected.fetch_add(1, Ordering::Relaxed);
            self.send_error(conn_id, 401, local_writes);
            return;
        }

        match h.opcode {
            Opcode::Auth => {
                let auth_key = format!("s{}-c{}", self.shard_id, conn_id);
                if self.auth_limiter.check_allowed(&auth_key).is_err() {
                    self.conn_tenants.remove(&conn_id);
                    self.metrics
                        .shard(self.shard_id as usize)
                        .auth_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    let ack = FrameHeader::control(Opcode::AuthAck, 0).with_aux(429);
                    if let Some(frame) = self.encode_to_shared(ack, &[]) {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                    return;
                }
                let token = std::str::from_utf8(view.payload).unwrap_or("");
                if let Some(tenant) = self.security.authenticate(token) {
                    let tid = tenant.tenant_id;
                    self.auth_limiter.record_success(&auth_key);
                    self.conn_tenants.insert(conn_id, tid);
                    let ack = FrameHeader::control(Opcode::AuthAck, tid).with_aux(0);
                    if let Some(frame) = self.encode_to_shared(ack, &[]) {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                } else {
                    // Revoke any prior tenant binding on failed re-auth (`sec#19`).
                    self.conn_tenants.remove(&conn_id);
                    let _ = self.auth_limiter.record_failure(&auth_key);
                    self.metrics
                        .shard(self.shard_id as usize)
                        .auth_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    let ack = FrameHeader::control(Opcode::AuthAck, 0).with_aux(401);
                    if let Some(frame) = self.encode_to_shared(ack, &[]) {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                }
            }
            Opcode::ClusterTopology => {
                let snap = if let Some(ref cluster) = self.cluster {
                    cluster.topology()
                } else {
                    TopologySnapshot {
                        self_node_id: 1,
                        num_partitions: 1,
                        nodes: vec![(1, self.listen_addr_str.clone())],
                        partitions: vec![(0, 1, 1)],
                    }
                };
                let body = snap.encode();
                let ack =
                    FrameHeader::control(Opcode::ClusterTopologyAck, 0).with_aux(snap.self_node_id);
                if let Some(frame) = self.encode_to_shared(ack, &body) {
                    local_writes.push(LocalWrite { conn_id, frame });
                }
            }
            Opcode::Ping => {
                let pong = FrameHeader::control(Opcode::Pong, 0).with_aux(h.aux);
                if let Some(frame) = self.encode_to_shared(pong, &[]) {
                    local_writes.push(LocalWrite { conn_id, frame });
                }
            }
            Opcode::RegSubject => {
                if let Ok(name) = std::str::from_utf8(view.payload) {
                    if !zro_router::is_valid_subject_name(name) || name.len() > MAX_SUBJECT_LEN {
                        self.send_error(conn_id, 400, local_writes);
                        return;
                    }
                    if !self.authorize_conn(conn_id, AuthAction::RegSubject, name, local_writes) {
                        return;
                    }
                    let Some(sid) = self.control.register_subject(name) else {
                        self.send_error(conn_id, 507, local_writes);
                        return;
                    };
                    self.sync_control(local_writes);
                    let owner = self.owner_shard(sid) as u32;
                    let ack = FrameHeader::control(Opcode::RegSubjectAck, sid).with_aux(owner);
                    if let Some(frame) = self.encode_to_shared(ack, &[]) {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                } else {
                    self.send_error(conn_id, 400, local_writes);
                }
            }
            Opcode::Sub => {
                if let Ok(pattern) = std::str::from_utf8(view.payload) {
                    if pattern.is_empty() || pattern.len() > MAX_SUBJECT_LEN {
                        self.send_error(conn_id, 400, local_writes);
                        return;
                    }
                    if !self.authorize_conn(conn_id, AuthAction::Subscribe, pattern, local_writes) {
                        return;
                    }
                    let sub_id = h.aux;
                    let init_msgs = if h.max_consumers == 0 {
                        65_536
                    } else {
                        h.max_consumers
                    };
                    let init_bytes = (init_msgs as u64).saturating_mul(64 * 1024);
                    let key = SubscriberKey {
                        shard_id: self.shard_id,
                        conn_id,
                        sub_id,
                    };
                    self.control.publish_event(ControlEvent::SubAdded {
                        key,
                        pattern: pattern.to_owned(),
                        initial_msg_credits: init_msgs,
                        initial_byte_credits: init_bytes,
                    });
                    self.sync_control(local_writes);
                    for peer in 0..self.num_shards {
                        if peer != self.shard_id as usize {
                            self.woken_mask[peer] = true;
                        }
                    }
                    let ack = FrameHeader::control(Opcode::Sub, 0).with_aux(sub_id);
                    if let Some(frame) = self.encode_to_shared(ack, &[]) {
                        local_writes.push(LocalWrite { conn_id, frame });
                    }
                } else {
                    self.send_error(conn_id, 400, local_writes);
                }
            }
            Opcode::Unsub => {
                let key = SubscriberKey {
                    shard_id: self.shard_id,
                    conn_id,
                    sub_id: h.aux,
                };
                self.spill_rings.remove(&key);
                self.control.publish_event(ControlEvent::SubRemoved { key });
                self.sync_control(local_writes);
                for peer in 0..self.num_shards {
                    if peer != self.shard_id as usize {
                        self.woken_mask[peer] = true;
                    }
                }
            }
            Opcode::Credit => {
                if let Ok(credit) = CreditPayload::decode(view.payload) {
                    let sub_key = SubscriberKey {
                        shard_id: self.shard_id,
                        conn_id,
                        sub_id: h.aux,
                    };
                    // Drain any spilled frames from disk in strict FIFO order FIRST!
                    let (drained_msgs, drained_bytes) = self.drain_local_spill(
                        sub_key,
                        credit.msg_credits as usize,
                        credit.byte_credits,
                        local_writes,
                    );

                    self.delivery_scratch.clear();
                    self.router.add_credits_and_drain(
                        sub_key,
                        credit.msg_credits,
                        credit.byte_credits,
                        now_ms,
                        &mut self.delivery_scratch,
                    );
                    if drained_msgs > 0 {
                        self.router.on_spill_drained_and_drain(
                            sub_key,
                            drained_msgs,
                            drained_bytes,
                            now_ms,
                            &mut self.delivery_scratch,
                        );
                    }
                    self.stage_delivery_wal_records(local_writes);
                    self.emit_deliveries(local_writes, false);

                    for peer in 0..self.num_shards {
                        if peer != self.shard_id as usize {
                            self.send_to_shard(
                                peer as u16,
                                InterShardMsg::RouteCredit {
                                    sub_key,
                                    msg_credits: credit.msg_credits,
                                    byte_credits: credit.byte_credits,
                                    drained_spill_msgs: drained_msgs,
                                    drained_spill_bytes: drained_bytes,
                                },
                            );
                        }
                    }
                }
            }
            Opcode::Pub => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Publish, &subj_name, local_writes)
                    {
                        return;
                    }
                    let Some(&tid) = self.conn_tenants.get(&conn_id) else {
                        self.send_error(conn_id, 401, local_writes);
                        return;
                    };
                    let Some(policy) = self.security.tenant(tid) else {
                        self.send_error(conn_id, 401, local_writes);
                        return;
                    };
                    if !self
                        .quota_tracker
                        .check_and_consume_now(policy, view.payload.len() as u64)
                    {
                        self.metrics
                            .shard(self.shard_id as usize)
                            .quota_throttled
                            .fetch_add(1, Ordering::Relaxed);
                        self.send_error(conn_id, 429, local_writes);
                        return;
                    }
                }
                self.metrics
                    .shard(self.shard_id as usize)
                    .msgs_published
                    .fetch_add(1, Ordering::Relaxed);
                let owner = self.owner_shard(h.subject_id);
                let payload = SharedBuf::from_slice(view.payload);
                let ext = if h.flags.has_ext_headers() && !view.ext_raw().is_empty() {
                    Some(SharedBuf::from_slice(view.ext_raw()))
                } else {
                    None
                };
                if owner == self.shard_id {
                    self.exec_owner_publish(
                        self.shard_id,
                        conn_id,
                        h.subject_id,
                        h.msg_uuid,
                        h.category(),
                        h.flags,
                        h.deliver_at_ms,
                        payload,
                        ext,
                        now_ms,
                        local_writes,
                    );
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RoutePublish {
                            reply_shard: self.shard_id,
                            reply_conn_id: conn_id,
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                            category: h.category(),
                            flags: h.flags,
                            deliver_at_ms: h.deliver_at_ms,
                            payload,
                            ext,
                        },
                    );
                }
            }
            Opcode::PubBatch => {
                let Ok(iter) = view.batch_iter() else {
                    self.send_error(conn_id, 400, local_writes);
                    return;
                };
                let mut items = Vec::new();
                let mut total_bytes = 0u64;
                for item_res in iter {
                    match item_res {
                        Ok(item) => {
                            total_bytes = total_bytes.saturating_add(item.payload.len() as u64);
                            items.push(item);
                        }
                        Err(_) => {
                            self.send_error(conn_id, 400, local_writes);
                            return;
                        }
                    }
                }
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Publish, &subj_name, local_writes)
                    {
                        return;
                    }
                    let Some(&tid) = self.conn_tenants.get(&conn_id) else {
                        self.send_error(conn_id, 401, local_writes);
                        return;
                    };
                    let Some(policy) = self.security.tenant(tid) else {
                        self.send_error(conn_id, 401, local_writes);
                        return;
                    };
                    if !items.is_empty()
                        && !self.quota_tracker.check_and_consume_batch(
                            policy,
                            items.len() as u64,
                            total_bytes,
                        )
                    {
                        self.metrics
                            .shard(self.shard_id as usize)
                            .quota_throttled
                            .fetch_add(1, Ordering::Relaxed);
                        self.send_error(conn_id, 429, local_writes);
                        return;
                    }
                }
                let ext = if h.flags.has_ext_headers() && !view.ext_raw().is_empty() {
                    Some(SharedBuf::from_slice(view.ext_raw()))
                } else {
                    None
                };
                self.metrics
                    .shard(self.shard_id as usize)
                    .msgs_published
                    .fetch_add(items.len() as u64, Ordering::Relaxed);
                let owner = self.owner_shard(h.subject_id);
                for item in items {
                    let payload = SharedBuf::from_slice(item.payload);
                    if owner == self.shard_id {
                        self.exec_owner_publish(
                            self.shard_id,
                            conn_id,
                            h.subject_id,
                            item.msg_uuid,
                            item.category,
                            h.flags,
                            item.deliver_at_ms,
                            payload,
                            ext.clone(),
                            now_ms,
                            local_writes,
                        );
                    } else {
                        self.send_to_shard(
                            owner,
                            InterShardMsg::RoutePublish {
                                reply_shard: self.shard_id,
                                reply_conn_id: conn_id,
                                subject_id: h.subject_id,
                                msg_uuid: item.msg_uuid,
                                category: item.category,
                                flags: h.flags,
                                deliver_at_ms: item.deliver_at_ms,
                                payload,
                                ext: ext.clone(),
                            },
                        );
                    }
                }
            }
            Opcode::Cancel => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Cancel, &subj_name, local_writes) {
                        return;
                    }
                }
                let owner = self.owner_shard(h.subject_id);
                if owner == self.shard_id {
                    self.exec_owner_cancel(
                        self.shard_id,
                        conn_id,
                        h.subject_id,
                        h.msg_uuid,
                        local_writes,
                    );
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RouteCancel {
                            reply_shard: self.shard_id,
                            reply_conn_id: conn_id,
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                        },
                    );
                }
            }
            Opcode::Update => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Update, &subj_name, local_writes) {
                        return;
                    }
                }
                let owner = self.owner_shard(h.subject_id);
                let mask = h.update_mask();
                let payload = if mask.contains(UpdateMask::PAYLOAD) {
                    Some(SharedBuf::from_slice(view.payload))
                } else {
                    None
                };
                if owner == self.shard_id {
                    self.exec_owner_update(
                        self.shard_id,
                        conn_id,
                        h.subject_id,
                        h.msg_uuid,
                        mask,
                        h.deliver_at_ms,
                        h.category(),
                        h.flags.priority(),
                        payload,
                        now_ms,
                        local_writes,
                    );
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RouteUpdate {
                            reply_shard: self.shard_id,
                            reply_conn_id: conn_id,
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                            mask,
                            deliver_at_ms: h.deliver_at_ms,
                            category: h.category(),
                            priority: h.flags.priority(),
                            payload,
                        },
                    );
                }
            }
            Opcode::Ack => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Ack, &subj_name, local_writes) {
                        return;
                    }
                }
                let owner = self.owner_shard(h.subject_id);
                let sub_key = SubscriberKey {
                    shard_id: self.shard_id,
                    conn_id,
                    sub_id: h.aux,
                };
                if owner == self.shard_id {
                    self.exec_owner_ack(h.subject_id, h.msg_uuid, sub_key, local_writes);
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RouteAck {
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                            sub_key,
                        },
                    );
                }
            }
            Opcode::Nack => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Ack, &subj_name, local_writes) {
                        return;
                    }
                }
                let owner = self.owner_shard(h.subject_id);
                let sub_key = SubscriberKey {
                    shard_id: self.shard_id,
                    conn_id,
                    sub_id: h.aux,
                };
                if owner == self.shard_id {
                    self.exec_owner_nack(
                        h.subject_id,
                        h.msg_uuid,
                        sub_key,
                        h.deliver_at_ms,
                        now_ms,
                        local_writes,
                    );
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RouteNack {
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                            sub_key,
                            retry_deliver_at_ms: h.deliver_at_ms,
                        },
                    );
                }
            }
            Opcode::Term => {
                if self.security.auth_required {
                    let subj_name = self
                        .router
                        .subject_name(h.subject_id)
                        .unwrap_or("")
                        .to_owned();
                    if !self.authorize_conn(conn_id, AuthAction::Ack, &subj_name, local_writes) {
                        return;
                    }
                }
                let owner = self.owner_shard(h.subject_id);
                let sub_key = SubscriberKey {
                    shard_id: self.shard_id,
                    conn_id,
                    sub_id: h.aux,
                };
                if owner == self.shard_id {
                    self.exec_owner_term(h.subject_id, h.msg_uuid, sub_key, now_ms, local_writes);
                } else {
                    self.send_to_shard(
                        owner,
                        InterShardMsg::RouteTerm {
                            subject_id: h.subject_id,
                            msg_uuid: h.msg_uuid,
                            sub_key,
                        },
                    );
                }
            }
            _ => {}
        }

        self.flush_wakes();
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_owner_publish(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: SharedBuf,
        ext: Option<SharedBuf>,
        now_ms: u64,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let is_quorum = flags.tier() == DeliveryTier::Quorum && self.cluster.is_some();
        if is_quorum {
            let cluster = self.cluster.as_ref().unwrap();
            let Some(subj_name) = self.router.subject_name(subject_id).map(str::to_owned) else {
                self.send_error_to(reply_shard, reply_conn_id, 404, local_writes);
                return;
            };
            // Replicate SubjectReg once on partition before Publish; NEVER insert on failure (rt#19).
            if !self.persisted_subjects.contains(&subject_id) {
                match cluster.propose_quorum(
                    &subj_name,
                    WalRecord::SubjectReg {
                        subject_id,
                        subject: subj_name.clone(),
                    },
                ) {
                    Ok(_) => {
                        self.persisted_subjects.insert(subject_id);
                    }
                    Err(ClusterError::NotLeader {
                        leader_id,
                        leader_addr,
                        ..
                    }) => {
                        self.send_not_leader(
                            reply_shard,
                            reply_conn_id,
                            subject_id,
                            leader_id.unwrap_or(0),
                            leader_addr.as_deref().unwrap_or(""),
                            local_writes,
                        );
                        return;
                    }
                    Err(_) => {
                        self.send_error_to(reply_shard, reply_conn_id, 503, local_writes);
                        return;
                    }
                }
            }
            let rec = match ext.as_ref() {
                Some(ext_buf) if !ext_buf.is_empty() => WalRecord::PublishExt {
                    subject_id,
                    msg_uuid,
                    category,
                    flags,
                    deliver_at_ms,
                    ext: ext_buf.as_slice().to_vec(),
                    payload: payload.as_slice().to_vec(),
                },
                _ => WalRecord::Publish {
                    subject_id,
                    msg_uuid,
                    category,
                    flags,
                    deliver_at_ms,
                    payload: payload.as_slice().to_vec(),
                },
            };
            match cluster.propose_quorum(&subj_name, rec) {
                Ok(commit_idx) => {
                    self.metrics
                        .shard(self.shard_id as usize)
                        .quorum_commits
                        .fetch_add(1, Ordering::Relaxed);
                    self.delivery_scratch.clear();
                    self.router.publish_with_ext(
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        payload,
                        ext,
                        now_ms,
                        &mut self.delivery_scratch,
                    );
                    self.emit_deliveries(local_writes, false);
                    self.send_pub_ack(
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        msg_uuid,
                        commit_idx as u32,
                        local_writes,
                    );
                }
                Err(ClusterError::NotLeader {
                    leader_id,
                    leader_addr,
                    ..
                }) => {
                    self.send_not_leader(
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        leader_id.unwrap_or(0),
                        leader_addr.as_deref().unwrap_or(""),
                        local_writes,
                    );
                }
                Err(_) => {
                    self.send_error_to(reply_shard, reply_conn_id, 503, local_writes);
                }
            }
            return;
        }

        let durable = is_durable_tier(flags);
        let defer_until_wal = durable && self.wal.is_some();
        if durable {
            self.ensure_subject_persisted(subject_id, local_writes);
            if self.wal.is_some() {
                let rec = match ext.as_ref() {
                    Some(ext_buf) if !ext_buf.is_empty() => WalRecord::PublishExt {
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        ext: ext_buf.as_slice().to_vec(),
                        payload: payload.as_slice().to_vec(),
                    },
                    _ => WalRecord::Publish {
                        subject_id,
                        msg_uuid,
                        category,
                        flags,
                        deliver_at_ms,
                        payload: payload.as_slice().to_vec(),
                    },
                };
                self.stage_wal_record(&rec, local_writes);
            }
            self.pending_pub_acks.push(PendingPubAck {
                reply_shard,
                reply_conn_id,
                subject_id,
                msg_uuid,
            });
        }

        self.delivery_scratch.clear();
        let archive_payload = if self.archive_tx.is_some() && self.is_retained_subject(subject_id) {
            Some(payload.as_slice().to_vec())
        } else {
            None
        };

        let outcome = self.router.publish_with_ext(
            subject_id,
            msg_uuid,
            category,
            flags,
            deliver_at_ms,
            payload,
            ext,
            now_ms,
            &mut self.delivery_scratch,
        );

        if let (Some(tx), Some(pbytes)) = (&self.archive_tx, archive_payload)
            && !matches!(
                outcome,
                PublishOutcome::DuplicateIgnored | PublishOutcome::RejectedCapacity
            )
            && let Some(subj_name) = self.router.subject_name(subject_id)
        {
            let _ = tx.try_send(StreamEntry {
                msg_uuid,
                ts_ms: msg_uuid.timestamp_ms(),
                subject: subj_name.to_owned(),
                category,
                flags,
                payload: pbytes,
            });
        }

        if let PublishOutcome::Conflated { replaced_uuid } = outcome {
            self.metrics
                .shard(self.shard_id as usize)
                .msgs_conflated
                .fetch_add(1, Ordering::Relaxed);
            if durable && self.wal.is_some() {
                self.stage_wal_record(
                    &WalRecord::Delivered {
                        msg_uuid: replaced_uuid,
                        delivered_count: 0,
                        completed: true,
                    },
                    local_writes,
                );
            }
        }

        if durable && self.wal.is_some() {
            if let PublishOutcome::DispatchedNow { delivered } = outcome
                && matches!(category.normalized(), DeliveryCategory::Broadcast)
            {
                // Stage terminal Delivered even when delivered == 0 so recovery never resurrects
                // fire-and-forget Broadcasts (`rt#17`).
                self.stage_wal_record(
                    &WalRecord::Delivered {
                        msg_uuid,
                        delivered_count: delivered,
                        completed: true,
                    },
                    local_writes,
                );
            } else {
                self.stage_delivery_wal_records(local_writes);
            }
        }

        // Hold outbound deliveries until AFTER `commit_wal()` fdatasync succeeds (prevents dirty
        // reads on `LocalWal` publishes, `rt#7`).
        self.emit_deliveries(local_writes, defer_until_wal);
    }

    fn exec_owner_cancel(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        if let Some(ref cluster) = self.cluster {
            let Some(subj_name) = self.router.subject_name(subject_id).map(str::to_owned) else {
                self.send_error_to(reply_shard, reply_conn_id, 404, local_writes);
                return;
            };
            let rec = WalRecord::Cancel {
                subject_id,
                msg_uuid,
            };
            match cluster.propose_quorum(&subj_name, rec) {
                Ok(_) => {}
                Err(ClusterError::NotLeader {
                    leader_id,
                    leader_addr,
                    ..
                }) => {
                    self.send_not_leader(
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        leader_id.unwrap_or(0),
                        leader_addr.as_deref().unwrap_or(""),
                        local_writes,
                    );
                    return;
                }
                Err(_) => {
                    self.send_error_to(reply_shard, reply_conn_id, 503, local_writes);
                    return;
                }
            }
        }
        let ack = self.router.cancel(msg_uuid);
        if matches!(
            ack.status,
            zro_proto::CancelStatus::Cancelled | zro_proto::CancelStatus::CancelledRemaining
        ) {
            self.metrics
                .shard(self.shard_id as usize)
                .msgs_cancelled
                .fetch_add(1, Ordering::Relaxed);
        }
        // Emit cooperative CancelNotify frames to every consumer currently holding `msg_uuid`
        // in-flight (`core#22.2`, `HANDOFF-router.md` §2).
        for target in self.router.cancel_notify_recipients(msg_uuid) {
            let hdr = FrameHeader::new(Opcode::CancelNotify, subject_id, msg_uuid)
                .with_aux(target.sub_id);
            if let Some(frame) = self.encode_to_shared(hdr, &[]) {
                if target.shard_id == self.shard_id {
                    local_writes.push(LocalWrite {
                        conn_id: target.conn_id,
                        frame,
                    });
                } else {
                    self.send_to_shard(
                        target.shard_id,
                        InterShardMsg::DeliverBytes {
                            conn_id: target.conn_id,
                            frame,
                        },
                    );
                }
            }
        }
        if self.wal.is_some() {
            self.stage_wal_record(
                &WalRecord::Cancel {
                    subject_id,
                    msg_uuid,
                },
                local_writes,
            );
            // Flush via `commit_wal` so any staged `pending_pub_acks` & buffered deliveries in
            // the same batch are properly sent and WAL errors are never ignored (`rt#7`).
            if !self.commit_wal(local_writes) {
                self.send_error_to(reply_shard, reply_conn_id, 500, local_writes);
                return;
            }
        }
        self.send_cancel_ack(
            reply_shard,
            reply_conn_id,
            subject_id,
            msg_uuid,
            ack,
            local_writes,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_owner_update(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        mask: UpdateMask,
        deliver_at_ms: u64,
        category: DeliveryCategory,
        priority: u8,
        payload: Option<SharedBuf>,
        now_ms: u64,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let payload_vec = payload.as_ref().map(|p| p.as_slice().to_vec());
        if let Some(ref cluster) = self.cluster {
            let Some(subj_name) = self.router.subject_name(subject_id).map(str::to_owned) else {
                self.send_error_to(reply_shard, reply_conn_id, 404, local_writes);
                return;
            };
            let rec = WalRecord::Update {
                subject_id,
                msg_uuid,
                mask,
                deliver_at_ms,
                category,
                priority,
                payload: payload_vec.clone(),
            };
            match cluster.propose_quorum(&subj_name, rec) {
                Ok(_) => {}
                Err(ClusterError::NotLeader {
                    leader_id,
                    leader_addr,
                    ..
                }) => {
                    self.send_not_leader(
                        reply_shard,
                        reply_conn_id,
                        subject_id,
                        leader_id.unwrap_or(0),
                        leader_addr.as_deref().unwrap_or(""),
                        local_writes,
                    );
                    return;
                }
                Err(_) => {
                    self.send_error_to(reply_shard, reply_conn_id, 503, local_writes);
                    return;
                }
            }
        }
        self.delivery_scratch.clear();
        let ack = self.router.update(
            msg_uuid,
            mask,
            deliver_at_ms,
            category,
            priority,
            payload,
            now_ms,
            &mut self.delivery_scratch,
        );
        if matches!(
            ack.status,
            zro_proto::UpdateStatus::Updated | zro_proto::UpdateStatus::UpdatedRemaining
        ) {
            self.metrics
                .shard(self.shard_id as usize)
                .msgs_updated
                .fetch_add(1, Ordering::Relaxed);
            if self.wal.is_some() {
                self.stage_wal_record(
                    &WalRecord::Update {
                        subject_id,
                        msg_uuid,
                        mask,
                        deliver_at_ms,
                        category,
                        priority,
                        payload: payload_vec,
                    },
                    local_writes,
                );
                self.stage_delivery_wal_records(local_writes);
                if !self.commit_wal(local_writes) {
                    self.delivery_scratch.clear();
                    self.send_error_to(reply_shard, reply_conn_id, 500, local_writes);
                    return;
                }
            }
        }
        self.emit_deliveries(local_writes, false);
        self.send_update_ack(
            reply_shard,
            reply_conn_id,
            subject_id,
            msg_uuid,
            ack,
            local_writes,
        );
    }

    fn exec_owner_ack(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        if self.router.ack(msg_uuid, sub_key) {
            if self.wal.is_some() {
                self.stage_wal_record(
                    &WalRecord::AckConsumer {
                        msg_uuid,
                        shard_id: sub_key.shard_id,
                        conn_id: sub_key.conn_id,
                        sub_id: sub_key.sub_id,
                        completed: false,
                    },
                    local_writes,
                );
            }
            // Queue for non-blocking batched async Raft ACK replication (0 hot-path latency).
            if self.ack_batch_tx.is_some() {
                let batch = self.pending_raft_acks.entry(subject_id).or_default();
                batch.push(msg_uuid);
                if batch.len() >= 500 {
                    let uuids = std::mem::take(batch);
                    self.dispatch_raft_ack_batch(subject_id, uuids);
                }
            }
        }
    }

    fn dispatch_raft_ack_batch(&self, subject_id: u32, uuids: Vec<UuidV7>) {
        if uuids.is_empty() {
            return;
        }
        let Some(tx) = &self.ack_batch_tx else {
            return;
        };
        let Some(subj_name) = self.router.subject_name(subject_id) else {
            return;
        };
        let _ = tx.try_send((
            subj_name.to_owned(),
            WalRecord::AckBatch { subject_id, uuids },
        ));
    }

    fn is_retained_subject(&mut self, subject_id: u32) -> bool {
        if self.retain_filters.is_empty() {
            return false;
        }
        let idx = subject_id as usize;
        if let Some(Some(cached)) = self.retained_subjects.get(idx) {
            return *cached;
        }
        let Some(name) = self.router.subject_name(subject_id) else {
            return false;
        };
        let matched = self.retain_filters.iter().any(|f| f.matches(name));
        if self.retained_subjects.len() <= idx {
            self.retained_subjects.resize(idx + 1, None);
        }
        self.retained_subjects[idx] = Some(matched);
        matched
    }

    fn flush_all_raft_ack_batches(&mut self, now_ms: u64) {
        self.last_ack_batch_flush_ms = now_ms;
        let drained: Vec<(u32, Vec<UuidV7>)> = self
            .pending_raft_acks
            .drain()
            .filter(|(_, v)| !v.is_empty())
            .collect();
        for (subject_id, uuids) in drained {
            self.dispatch_raft_ack_batch(subject_id, uuids);
        }
    }

    fn resolve_dlq_subject(&mut self, subject_id: u32, local_writes: &mut Vec<LocalWrite>) -> u32 {
        let base = self
            .router
            .subject_name(subject_id)
            .unwrap_or("unknown")
            .to_owned();
        let dlq_name = format!("dlq.{base}");
        if dlq_name.len() > MAX_SUBJECT_LEN {
            return 0;
        }
        let Some(dlq_sid) = self.control.register_subject(&dlq_name) else {
            return 0;
        };
        self.sync_control(local_writes);
        dlq_sid
    }

    fn exec_owner_nack(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
        retry_deliver_at_ms: u64,
        now_ms: u64,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let dlq_sid = self.resolve_dlq_subject(subject_id, local_writes);
        self.delivery_scratch.clear();
        let outcome = self.router.nack(
            msg_uuid,
            sub_key,
            retry_deliver_at_ms,
            now_ms,
            dlq_sid,
            &mut self.delivery_scratch,
        );
        if let NackOutcome::MovedToDlq {
            dlq_subject_id,
            retries,
        } = outcome
        {
            self.metrics
                .shard(self.shard_id as usize)
                .msgs_dlq
                .fetch_add(1, Ordering::Relaxed);
            if self.wal.is_some() {
                self.stage_wal_record(
                    &WalRecord::DeadLetter {
                        msg_uuid,
                        dlq_subject_id,
                        retries,
                    },
                    local_writes,
                );
            }
        }
        self.emit_deliveries(local_writes, false);
    }

    fn exec_owner_term(
        &mut self,
        subject_id: u32,
        msg_uuid: UuidV7,
        sub_key: SubscriberKey,
        now_ms: u64,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let dlq_sid = self.resolve_dlq_subject(subject_id, local_writes);
        self.delivery_scratch.clear();
        if self.router.term(
            msg_uuid,
            sub_key,
            dlq_sid,
            now_ms,
            &mut self.delivery_scratch,
        ) {
            self.metrics
                .shard(self.shard_id as usize)
                .msgs_dlq
                .fetch_add(1, Ordering::Relaxed);
            if self.wal.is_some() {
                self.stage_wal_record(
                    &WalRecord::DeadLetter {
                        msg_uuid,
                        dlq_subject_id: dlq_sid,
                        retries: 0,
                    },
                    local_writes,
                );
            }
        }
        self.emit_deliveries(local_writes, false);
    }

    /// Fallible disk spill push (`rt#14`): returns `false` on create/quota/IO failure so the
    /// caller can revert `spilled_frames` & `in_flight` instead of panicking or wedging.
    fn spill_local_sub(&mut self, sub_key: SubscriberKey, frame: &[u8]) -> bool {
        let Some(ref spill_dir) = self.spill_dir else {
            return false;
        };
        if !self.spill_rings.contains_key(&sub_key) {
            let file_path = spill_dir.join(format!(
                "s{}-c{}-sub{}.spill",
                sub_key.shard_id, sub_key.conn_id, sub_key.sub_id
            ));
            match SpillRing::create(SpillConfig {
                file_path,
                max_bytes: self.spill_max_bytes,
            }) {
                Ok(ring) => {
                    self.spill_rings.insert(sub_key, ring);
                }
                Err(err) => {
                    eprintln!(
                        "[zrod shard {}] failed to create spill ring for {:?}: {err}",
                        self.shard_id, sub_key
                    );
                    return false;
                }
            }
        }
        let Some(ring) = self.spill_rings.get_mut(&sub_key) else {
            return false;
        };
        match ring.push_frame(frame) {
            Ok(()) => true,
            Err(err) => {
                eprintln!(
                    "[zrod shard {}] spill push_frame failed for {:?}: {err}",
                    self.shard_id, sub_key
                );
                false
            }
        }
    }

    fn drain_local_spill(
        &mut self,
        sub_key: SubscriberKey,
        max_msgs: usize,
        byte_budget: u64,
        local_writes: &mut Vec<LocalWrite>,
    ) -> (u32, u64) {
        let Some(ring) = self.spill_rings.get_mut(&sub_key) else {
            return (0, 0);
        };
        if ring.is_empty() {
            return (0, 0);
        }
        let mut drained = Vec::new();
        let Ok(n) = ring.pop_batch(max_msgs, byte_budget, &mut drained) else {
            return (0, 0);
        };
        let mut payload_bytes = 0u64;
        for frame in drained {
            payload_bytes += frame.len().saturating_sub(HEADER_LEN) as u64;
            local_writes.push(LocalWrite {
                conn_id: sub_key.conn_id,
                frame: SharedBuf::from_slice(&frame),
            });
        }
        (n as u32, payload_bytes)
    }

    pub(crate) fn on_connection_opened(&self) {
        self.metrics
            .shard(self.shard_id as usize)
            .active_conns
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn on_connection_closed(
        &mut self,
        conn_id: u32,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        self.metrics
            .shard(self.shard_id as usize)
            .active_conns
            .fetch_sub(1, Ordering::Relaxed);
        self.conn_tenants.remove(&conn_id);
        self.spill_rings
            .retain(|k, _| !(k.shard_id == self.shard_id && k.conn_id == conn_id));
        self.control.publish_event(ControlEvent::ConnClosed {
            shard_id: self.shard_id,
            conn_id,
        });
        for peer in 0..self.num_shards {
            if peer != self.shard_id as usize {
                self.woken_mask[peer] = true;
            }
        }
        let now_ms = now_unix_ms();
        self.delivery_scratch.clear();
        self.router.remove_connection_with_redelivery(
            self.shard_id,
            conn_id,
            now_ms,
            &mut self.delivery_scratch,
        );
        self.emit_deliveries(local_writes, false);
        self.flush_wakes();
    }

    fn emit_deliveries(&mut self, local_writes: &mut Vec<LocalWrite>, defer_until_wal: bool) {
        if self.delivery_scratch.is_empty() {
            return;
        }
        let mut actions = Vec::new();
        std::mem::swap(&mut actions, &mut self.delivery_scratch);
        for act in actions.drain(..) {
            let ext_slice: &[u8] = act.ext.as_deref().unwrap_or(&[]);
            let hdr = FrameHeader::new(Opcode::Deliver, act.subject_id, act.msg_uuid)
                .with_category(act.category)
                .with_deliver_at_ms(act.deliver_at_ms)
                .with_flags(act.flags.with_ext_headers(!ext_slice.is_empty()))
                .with_aux(act.target.sub_id);

            let Some(frame) =
                self.encode_to_shared_with_ext(hdr, ext_slice, act.payload.as_slice())
            else {
                eprintln!(
                    "[zrod shard {}] failed to encode delivery frame (ext={}B, payload={}B)",
                    self.shard_id,
                    ext_slice.len(),
                    act.payload.len()
                );
                self.send_error_to(act.target.shard_id, act.target.conn_id, 500, local_writes);
                continue;
            };

            let frame_len = frame.len() as u64;
            if act.spill_to_disk {
                self.metrics
                    .shard(self.shard_id as usize)
                    .msgs_spilled
                    .fetch_add(1, Ordering::Relaxed);
                if act.target.shard_id == self.shard_id {
                    if defer_until_wal {
                        self.pending_wal_deliveries
                            .push(PendingWalDelivery::LocalSpill {
                                sub_key: act.target,
                                msg_uuid: act.msg_uuid,
                                frame,
                            });
                    } else if !self.spill_local_sub(act.target, frame.as_slice()) {
                        self.router
                            .revert_spilled_frame_for_msg(act.target, act.msg_uuid);
                    }
                } else {
                    let msg = InterShardMsg::SpillToSub {
                        sub_key: act.target,
                        msg_uuid: act.msg_uuid,
                        frame,
                    };
                    if defer_until_wal {
                        self.pending_wal_deliveries
                            .push(PendingWalDelivery::Remote {
                                target_shard: act.target.shard_id,
                                msg,
                            });
                    } else {
                        self.send_to_shard(act.target.shard_id, msg);
                    }
                }
            } else {
                let m = self.metrics.shard(self.shard_id as usize);
                m.msgs_delivered.fetch_add(1, Ordering::Relaxed);
                m.bytes_out.fetch_add(frame_len, Ordering::Relaxed);
                if act.target.shard_id == self.shard_id {
                    let lw = LocalWrite {
                        conn_id: act.target.conn_id,
                        frame,
                    };
                    if defer_until_wal {
                        self.pending_wal_deliveries
                            .push(PendingWalDelivery::Local(lw));
                    } else {
                        local_writes.push(lw);
                    }
                } else {
                    let msg = InterShardMsg::DeliverBytes {
                        conn_id: act.target.conn_id,
                        frame,
                    };
                    if defer_until_wal {
                        self.pending_wal_deliveries
                            .push(PendingWalDelivery::Remote {
                                target_shard: act.target.shard_id,
                                msg,
                            });
                    } else {
                        self.send_to_shard(act.target.shard_id, msg);
                    }
                }
            }
        }
        std::mem::swap(&mut actions, &mut self.delivery_scratch);
    }

    fn send_not_leader(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        leader_id: u32,
        leader_addr: &str,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let hdr = FrameHeader::not_leader(subject_id, leader_id);
        if let Some(frame) = self.encode_to_shared(hdr, leader_addr.as_bytes()) {
            if reply_shard == self.shard_id {
                local_writes.push(LocalWrite {
                    conn_id: reply_conn_id,
                    frame,
                });
            } else {
                self.send_to_shard(
                    reply_shard,
                    InterShardMsg::DeliverBytes {
                        conn_id: reply_conn_id,
                        frame,
                    },
                );
            }
        }
    }

    fn send_pub_ack(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        commit_seq_lo: u32,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let hdr = FrameHeader::pub_ack(subject_id, msg_uuid, commit_seq_lo);
        if let Some(frame) = self.encode_to_shared(hdr, &[]) {
            if reply_shard == self.shard_id {
                local_writes.push(LocalWrite {
                    conn_id: reply_conn_id,
                    frame,
                });
            } else {
                self.send_to_shard(
                    reply_shard,
                    InterShardMsg::DeliverBytes {
                        conn_id: reply_conn_id,
                        frame,
                    },
                );
            }
        }
    }

    fn send_cancel_ack(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        info: CancelAckInfo,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let hdr = FrameHeader::cancel_ack(subject_id, msg_uuid, info);
        if let Some(frame) = self.encode_to_shared(hdr, &[]) {
            if reply_shard == self.shard_id {
                local_writes.push(LocalWrite {
                    conn_id: reply_conn_id,
                    frame,
                });
            } else {
                self.send_to_shard(
                    reply_shard,
                    InterShardMsg::DeliverBytes {
                        conn_id: reply_conn_id,
                        frame,
                    },
                );
            }
        }
    }

    fn send_update_ack(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        subject_id: u32,
        msg_uuid: UuidV7,
        info: UpdateAckInfo,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let hdr = FrameHeader::update_ack(subject_id, msg_uuid, info);
        if let Some(frame) = self.encode_to_shared(hdr, &[]) {
            if reply_shard == self.shard_id {
                local_writes.push(LocalWrite {
                    conn_id: reply_conn_id,
                    frame,
                });
            } else {
                self.send_to_shard(
                    reply_shard,
                    InterShardMsg::DeliverBytes {
                        conn_id: reply_conn_id,
                        frame,
                    },
                );
            }
        }
    }

    pub(crate) fn send_error(
        &mut self,
        conn_id: u32,
        code: u32,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        let hdr = FrameHeader::control(Opcode::Error, 0).with_aux(code);
        if let Some(frame) = self.encode_to_shared(hdr, &[]) {
            local_writes.push(LocalWrite { conn_id, frame });
        }
    }

    /// Route an `Opcode::Error(code)` frame back to the requesting connection on `reply_shard`
    /// (never writing to `local_writes` on the wrong shard, `rt#18` / `sec#15`).
    fn send_error_to(
        &mut self,
        reply_shard: u16,
        reply_conn_id: u32,
        code: u32,
        local_writes: &mut Vec<LocalWrite>,
    ) {
        if reply_shard == self.shard_id {
            self.send_error(reply_conn_id, code, local_writes);
        } else {
            let hdr = FrameHeader::control(Opcode::Error, 0).with_aux(code);
            if let Some(frame) = self.encode_to_shared(hdr, &[]) {
                self.send_to_shard(
                    reply_shard,
                    InterShardMsg::DeliverBytes {
                        conn_id: reply_conn_id,
                        frame,
                    },
                );
            }
        }
    }

    #[inline]
    fn encode_to_shared(&self, hdr: FrameHeader, payload: &[u8]) -> Option<SharedBuf> {
        self.encode_to_shared_with_ext(hdr, &[], payload)
    }

    /// Encode a wire frame (with optional raw ext TLV block) into a `SharedBuf`.
    /// Never silently returns `None` for valid frames up to `MAX_WIRE_FRAME_LEN` (65,584 B) (`rt#12`):
    /// falls back to an exact-sized heap buffer whenever the 64 KiB slab is too small.
    #[inline]
    fn encode_to_shared_with_ext(
        &self,
        hdr: FrameHeader,
        ext_raw: &[u8],
        payload: &[u8],
    ) -> Option<SharedBuf> {
        let ext_wire = if ext_raw.is_empty() {
            0
        } else {
            2 + ext_raw.len()
        };
        let needed = HEADER_LEN + ext_wire + payload.len();
        if needed <= SlabClass::B64K.bytes()
            && let Some(mut slab) = self.encode_pool.acquire()
        {
            match encode_frame_with_raw_ext(hdr, ext_raw, payload, slab.as_capacity_mut()) {
                Ok(n) => return Some(SharedBuf::from_slice(&slab.as_capacity_mut()[..n])),
                Err(ProtoError::BufferTooSmall { .. }) => {
                    // Fall through to heap allocation path below.
                }
                Err(_) => return None,
            }
        }
        let mut tmp = vec![0u8; needed.max(MAX_WIRE_FRAME_LEN)];
        let n = encode_frame_with_raw_ext(hdr, ext_raw, payload, &mut tmp).ok()?;
        Some(SharedBuf::from_slice(&tmp[..n]))
    }

    /// Drain any cross-shard overflow queues into their SPSC rings before processing new work (`rt#6`).
    fn flush_mesh_overflow(&mut self) {
        for idx in 0..self.num_shards {
            if idx == self.shard_id as usize || self.mesh_overflow[idx].is_empty() {
                continue;
            }
            if let Some(tx) = self.endpoints.tx[idx].as_mut() {
                let mut pushed_any = false;
                while let Some(msg) = self.mesh_overflow[idx].pop_front() {
                    if let Err(returned) = tx.try_push(msg) {
                        self.mesh_overflow[idx].push_front(returned);
                        self.wakers[idx].wake_if_sleeping();
                        break;
                    }
                    pushed_any = true;
                }
                if pushed_any {
                    self.woken_mask[idx] = true;
                }
            }
        }
    }

    #[inline]
    fn send_to_shard(&mut self, target_shard: u16, mut msg: InterShardMsg) {
        let idx = target_shard as usize;
        if let Some(tx) = self.endpoints.tx[idx].as_mut() {
            // Preserve strict FIFO order if overflow already has messages for this peer.
            if !self.mesh_overflow[idx].is_empty() {
                while let Some(front) = self.mesh_overflow[idx].pop_front() {
                    if let Err(returned) = tx.try_push(front) {
                        self.mesh_overflow[idx].push_front(returned);
                        break;
                    }
                    self.woken_mask[idx] = true;
                }
                if !self.mesh_overflow[idx].is_empty() {
                    if self.mesh_overflow[idx].len() < MAX_MESH_OVERFLOW_PER_PEER {
                        self.mesh_overflow[idx].push_back(msg);
                    } else {
                        self.metrics
                            .shard(self.shard_id as usize)
                            .mesh_overflow_dropped
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    self.wakers[idx].wake_if_sleeping();
                    return;
                }
            }

            let mut spins = 0u32;
            while let Err(returned) = tx.try_push(msg) {
                msg = returned;
                spins += 1;
                if spins == 1 {
                    self.wakers[idx].wake_if_sleeping();
                } else if spins >= 64 {
                    if self.mesh_overflow[idx].len() < MAX_MESH_OVERFLOW_PER_PEER {
                        self.mesh_overflow[idx].push_back(msg);
                    } else {
                        self.metrics
                            .shard(self.shard_id as usize)
                            .mesh_overflow_dropped
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return;
                }
                std::hint::spin_loop();
            }
            self.woken_mask[idx] = true;
        }
    }

    #[inline]
    pub(crate) fn flush_wakes(&mut self) {
        for (idx, flag) in self.woken_mask.iter_mut().enumerate() {
            if *flag {
                *flag = false;
                self.wakers[idx].wake_if_sleeping();
            }
        }
    }

    pub(crate) fn process_incoming_bytes(
        &mut self,
        conn_id: u32,
        accum: &mut Vec<u8>,
        incoming: &[u8],
        local_writes: &mut Vec<LocalWrite>,
    ) -> bool {
        if accum.is_empty() {
            let mut pos = 0usize;
            while pos < incoming.len() {
                match FrameView::decode(&incoming[pos..]) {
                    Ok((view, consumed)) => {
                        self.handle_frame(conn_id, view, local_writes);
                        pos += consumed;
                    }
                    Err(ProtoError::Incomplete { .. }) => {
                        accum.extend_from_slice(&incoming[pos..]);
                        return true;
                    }
                    Err(_) => {
                        self.send_error(conn_id, 422, local_writes);
                        return false;
                    }
                }
            }
            return true;
        }

        accum.extend_from_slice(incoming);
        let mut pos = 0usize;
        while pos < accum.len() {
            match FrameView::decode(&accum[pos..]) {
                Ok((view, consumed)) => {
                    self.handle_frame(conn_id, view, local_writes);
                    pos += consumed;
                }
                Err(ProtoError::Incomplete { .. }) => break,
                Err(_) => {
                    self.send_error(conn_id, 422, local_writes);
                    accum.clear();
                    return false;
                }
            }
        }
        if pos > 0 {
            if pos == accum.len() {
                accum.clear();
            } else {
                accum.drain(..pos);
            }
        }
        true
    }
}
