//! Partition state-machine snapshot codec and periodic Raft compaction tracker (`rt#11`).
//!
//! Each partition snapshot encodes ONLY the minimal live state of that Raft partition
//! (registered subjects, live/uncompleted messages, and bounded recent cancel tombstones)
//! as a CRC32C-protected stream of [`WalRecord`]s (`ZRS1` wire format).

use std::collections::VecDeque;

use rustc_hash::FxHashMap;
use zro_proto::{UpdateMask, UuidV7};
use zro_storage::WalRecord;

const SNAPSHOT_MAGIC: &[u8; 4] = b"ZRS1";
const SNAPSHOT_HEADER_LEN: usize = 14; // magic(4) + partition_id(2) + rec_count(4) + crc32c(4)
const MAX_RECENT_CANCELS_PER_PARTITION: usize = 8_192;

/// Encode a partition's minimal live state as a CRC32C-protected `ZRS1` snapshot blob.
pub(crate) fn encode_partition_snapshot(partition_id: u16, records: &[WalRecord]) -> Vec<u8> {
    let mut body = Vec::with_capacity(records.len().saturating_mul(64));
    let mut scratch = Vec::with_capacity(256);
    let mut encoded_count: u32 = 0;

    for rec in records {
        scratch.clear();
        if rec.try_encode_into(&mut scratch).is_err() {
            continue;
        }
        let Ok(rlen) = u32::try_from(scratch.len()) else {
            continue;
        };
        body.extend_from_slice(&rlen.to_le_bytes());
        body.extend_from_slice(&scratch);
        encoded_count = encoded_count.saturating_add(1);
    }

    let mut hdr_prefix = [0u8; 10];
    hdr_prefix[0..4].copy_from_slice(SNAPSHOT_MAGIC);
    hdr_prefix[4..6].copy_from_slice(&partition_id.to_le_bytes());
    hdr_prefix[6..10].copy_from_slice(&encoded_count.to_le_bytes());

    let crc = crc32c::crc32c_append(crc32c::crc32c(&hdr_prefix), &body);

    let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN + body.len());
    out.extend_from_slice(&hdr_prefix);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode and CRC32C-verify a `ZRS1` partition snapshot blob.
pub(crate) fn decode_partition_snapshot(bytes: &[u8]) -> Result<(u16, Vec<WalRecord>), String> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err("truncated partition snapshot header".to_owned());
    }
    if &bytes[0..4] != SNAPSHOT_MAGIC {
        return Err("invalid partition snapshot magic".to_owned());
    }
    let partition_id = u16::from_le_bytes([bytes[4], bytes[5]]);
    let rec_count = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let stored_crc = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
    let body = &bytes[SNAPSHOT_HEADER_LEN..];

    let computed_crc = crc32c::crc32c_append(crc32c::crc32c(&bytes[0..10]), body);
    if computed_crc != stored_crc {
        return Err("partition snapshot CRC32C mismatch".to_owned());
    }

    // Bound allocation against actual body length (each record has at least 4B length + 1B tag).
    if rec_count > body.len() / 5 {
        return Err(format!(
            "partition snapshot rec_count {rec_count} exceeds body size {}",
            body.len()
        ));
    }

    let mut records = Vec::with_capacity(rec_count);
    let mut pos = 0usize;
    for _ in 0..rec_count {
        if pos + 4 > body.len() {
            return Err("truncated snapshot record length".to_owned());
        }
        let rlen =
            u32::from_le_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + rlen > body.len() {
            return Err("truncated snapshot record payload".to_owned());
        }
        let (rec, consumed) = WalRecord::decode(&body[pos..pos + rlen])
            .map_err(|e| format!("corrupt WalRecord in snapshot: {e}"))?;
        if consumed != rlen {
            return Err("snapshot record length mismatch".to_owned());
        }
        records.push(rec);
        pos += rlen;
    }
    if pos != body.len() {
        return Err("trailing bytes in partition snapshot".to_owned());
    }
    Ok((partition_id, records))
}

#[derive(Default)]
struct PartitionMirror {
    subjects: FxHashMap<u32, String>,
    active_msgs: FxHashMap<UuidV7, WalRecord>,
    recent_cancels: VecDeque<(u32, UuidV7)>,
    last_applied_index: u64,
    entries_since_compact: u64,
}

impl PartitionMirror {
    fn apply_record(&mut self, rec: &WalRecord) {
        match rec {
            WalRecord::SubjectReg {
                subject_id,
                subject,
            } => {
                self.subjects.insert(*subject_id, subject.clone());
            }
            WalRecord::Publish { msg_uuid, .. } | WalRecord::PublishExt { msg_uuid, .. } => {
                self.active_msgs.insert(*msg_uuid, rec.clone());
            }
            WalRecord::Cancel {
                subject_id,
                msg_uuid,
            } => {
                self.active_msgs.remove(msg_uuid);
                self.recent_cancels.push_back((*subject_id, *msg_uuid));
                while self.recent_cancels.len() > MAX_RECENT_CANCELS_PER_PARTITION {
                    self.recent_cancels.pop_front();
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
                if let Some(
                    WalRecord::Publish {
                        category: c,
                        flags: f,
                        deliver_at_ms: d,
                        payload: p,
                        ..
                    }
                    | WalRecord::PublishExt {
                        category: c,
                        flags: f,
                        deliver_at_ms: d,
                        payload: p,
                        ..
                    },
                ) = self.active_msgs.get_mut(msg_uuid)
                {
                    if mask.contains(UpdateMask::DELIVER_AT) {
                        *d = *deliver_at_ms;
                    }
                    if mask.contains(UpdateMask::CATEGORY) {
                        *c = *category;
                    }
                    if mask.contains(UpdateMask::PRIORITY) {
                        *f = f.with_priority(*priority);
                    }
                    if mask.contains(UpdateMask::PAYLOAD)
                        && let Some(new_p) = payload
                    {
                        *p = new_p.clone();
                    }
                }
            }
            WalRecord::Delivered {
                msg_uuid,
                completed,
                ..
            }
            | WalRecord::DeliveredTo {
                msg_uuid,
                completed,
                ..
            } => {
                if *completed {
                    self.active_msgs.remove(msg_uuid);
                }
            }
            WalRecord::Ack { msg_uuid } => {
                self.active_msgs.remove(msg_uuid);
            }
            WalRecord::AckBatch { uuids, .. } => {
                for u in uuids {
                    self.active_msgs.remove(u);
                }
            }
            WalRecord::ConfigChange { .. } => {}
            WalRecord::AckConsumer {
                msg_uuid,
                completed,
                ..
            } => {
                if *completed {
                    self.active_msgs.remove(msg_uuid);
                }
            }
            WalRecord::DeadLetter { msg_uuid, .. } => {
                self.active_msgs.remove(msg_uuid);
            }
        }
    }

    fn build_snapshot(&self, partition_id: u16) -> Vec<u8> {
        let mut recs = Vec::with_capacity(
            self.subjects.len() + self.active_msgs.len() + self.recent_cancels.len(),
        );
        // 1. Subjects first so replay resolves subject_ids before messages.
        let mut subj_entries: Vec<(u32, &String)> =
            self.subjects.iter().map(|(&id, s)| (id, s)).collect();
        subj_entries.sort_unstable_by_key(|(id, _)| *id);
        for (subject_id, subject) in subj_entries {
            recs.push(WalRecord::SubjectReg {
                subject_id,
                subject: subject.clone(),
            });
        }
        // 2. Active/uncompleted messages (scheduled, pending, or in-flight).
        for rec in self.active_msgs.values() {
            recs.push(rec.clone());
        }
        // 3. Recent cancel tombstones.
        for &(subject_id, msg_uuid) in &self.recent_cancels {
            recs.push(WalRecord::Cancel {
                subject_id,
                msg_uuid,
            });
        }
        encode_partition_snapshot(partition_id, &recs)
    }
}

/// Lightweight per-partition state mirror owned by the Raft commit callback to drive
/// periodic [`ClusterNode::compact_partition`] calls without touching shard hot paths.
pub(crate) struct PartitionSnapshotTracker {
    partitions: FxHashMap<u16, PartitionMirror>,
    compact_threshold: u64,
}

impl PartitionSnapshotTracker {
    pub(crate) fn new(compact_threshold: u64) -> Self {
        Self {
            partitions: FxHashMap::default(),
            compact_threshold,
        }
    }

    /// Apply a committed Raft record; returns `Some((applied_index, snapshot_bytes))` when
    /// `entries_since_compact >= compact_threshold`.
    pub(crate) fn apply(
        &mut self,
        partition_id: u16,
        log_index: u64,
        rec: &WalRecord,
    ) -> Option<(u64, Vec<u8>)> {
        let p = self.partitions.entry(partition_id).or_default();
        if log_index > 0 && log_index <= p.last_applied_index {
            return None;
        }
        p.apply_record(rec);
        if log_index > 0 {
            p.last_applied_index = log_index;
        }
        p.entries_since_compact = p.entries_since_compact.saturating_add(1);

        if self.compact_threshold > 0
            && log_index > 0
            && p.entries_since_compact >= self.compact_threshold
        {
            p.entries_since_compact = 0;
            return Some((log_index, p.build_snapshot(partition_id)));
        }
        None
    }

    /// Replace a partition's tracked state from a restored `InstallSnapshot` or startup snapshot.
    pub(crate) fn restore_snapshot(
        &mut self,
        partition_id: u16,
        last_included_index: u64,
        records: &[WalRecord],
    ) {
        let mut p = PartitionMirror {
            last_applied_index: last_included_index,
            ..PartitionMirror::default()
        };
        for rec in records {
            p.apply_record(rec);
        }
        self.partitions.insert(partition_id, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zro_proto::{DeliveryCategory, FrameFlags};

    #[test]
    fn snapshot_roundtrip_and_crc_tamper_detection() {
        let u1 = UuidV7::from_bytes([
            0x01, 0x90, 0x00, 0x00, 0x00, 0x01, 0x70, 0x00, 0x80, 0x00, 0, 0, 0, 0, 0, 1,
        ])
        .unwrap();
        let u2 = UuidV7::from_bytes([
            0x01, 0x90, 0x00, 0x00, 0x00, 0x02, 0x70, 0x00, 0x80, 0x00, 0, 0, 0, 0, 0, 2,
        ])
        .unwrap();
        let mut tracker = PartitionSnapshotTracker::new(3);
        assert!(
            tracker
                .apply(
                    5,
                    1,
                    &WalRecord::SubjectReg {
                        subject_id: 7,
                        subject: "orders.new".to_owned(),
                    },
                )
                .is_none()
        );
        assert!(
            tracker
                .apply(
                    5,
                    2,
                    &WalRecord::Publish {
                        subject_id: 7,
                        msg_uuid: u1,
                        category: DeliveryCategory::OneToOne,
                        flags: FrameFlags::default(),
                        deliver_at_ms: 999_999,
                        payload: b"hello".to_vec(),
                    },
                )
                .is_none()
        );
        let (idx, mut blob) = tracker
            .apply(
                5,
                3,
                &WalRecord::Cancel {
                    subject_id: 7,
                    msg_uuid: u2,
                },
            )
            .expect("should trigger compaction at threshold 3");
        assert_eq!(idx, 3);

        let (pid, recs) = decode_partition_snapshot(&blob).expect("valid snapshot");
        assert_eq!(pid, 5);
        assert_eq!(recs.len(), 3);

        // Tamper 1 bit -> CRC mismatch
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(decode_partition_snapshot(&blob).is_err());
    }
}
