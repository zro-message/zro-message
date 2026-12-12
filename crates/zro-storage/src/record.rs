use zro_proto::{DeliveryCategory, ExtHeaderIter, FrameFlags, MAX_SUBJECT_LEN, UpdateMask, UuidV7};

use crate::{Result, StorageError};

const REC_SUBJECT_REG: u8 = 1;
const REC_PUBLISH: u8 = 2;
const REC_UPDATE: u8 = 3;
const REC_CANCEL: u8 = 4;
const REC_DELIVERED: u8 = 5;
const REC_ACK: u8 = 6;
const REC_DEAD_LETTER: u8 = 7;
const REC_DELIVERED_TO: u8 = 8;
const REC_ACK_CONSUMER: u8 = 9;
const REC_PUBLISH_EXT: u8 = 10;
const REC_ACK_BATCH: u8 = 11;
const REC_CONFIG_CHANGE: u8 = 12;

/// Single-server Raft cluster membership change kind (Ongaro §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConfigChangeType {
    /// Add or promote a node to full voting member.
    AddVoter = 1,
    /// Remove a voting or learner node from the cluster.
    RemoveVoter = 2,
    /// Add a non-voting learner that catches up via AppendEntries/InstallSnapshot
    /// without affecting quorum until promoted via `AddVoter`.
    AddLearner = 3,
}

impl ConfigChangeType {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::AddVoter),
            2 => Some(Self::RemoveVoter),
            3 => Some(Self::AddLearner),
            _ => None,
        }
    }
}

/// Append-only WAL record types persisted sequentially into [`crate::ShardWal`].
///
/// Even `Update` and `Cancel` are strictly append-only (zero in-place random disk writes),
/// preserving NVMe sequential throughput and atomic crash safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalRecord {
    SubjectReg {
        subject_id: u32,
        subject: String,
    },
    Publish {
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        payload: Vec<u8>,
    },
    /// `Publish` carrying the message's extended TLV headers alongside the payload so
    /// durable messages survive crash recovery without stripping `ExtHeader`s
    /// (`core#22` / `rt#29`).
    ///
    /// `ext` is the raw validated TLV byte block WITHOUT the 2-byte `ext_len` wire prefix
    /// (exactly `FrameView::ext_raw()`). Prefer this variant over [`WalRecord::Publish`]
    /// whenever the publishing frame carried extended headers.
    PublishExt {
        subject_id: u32,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        flags: FrameFlags,
        deliver_at_ms: u64,
        ext: Vec<u8>,
        payload: Vec<u8>,
    },
    Update {
        subject_id: u32,
        msg_uuid: UuidV7,
        mask: UpdateMask,
        deliver_at_ms: u64,
        category: DeliveryCategory,
        priority: u8,
        payload: Option<Vec<u8>>,
    },
    Cancel {
        subject_id: u32,
        msg_uuid: UuidV7,
    },
    Delivered {
        msg_uuid: UuidV7,
        delivered_count: u32,
        completed: bool,
    },
    Ack {
        msg_uuid: UuidV7,
    },
    DeadLetter {
        msg_uuid: UuidV7,
        dlq_subject_id: u32,
        retries: u16,
    },
    /// Consumer-attributed delivery record for accurate `MaxConsumers(N)` crash recovery.
    DeliveredTo {
        msg_uuid: UuidV7,
        shard_id: u16,
        conn_id: u32,
        sub_id: u32,
        delivered_count: u32,
        completed: bool,
    },
    /// Consumer-attributed ACK record so a single consumer's ACK never prematurely
    /// terminates a partially-delivered `MaxConsumers(N)` message on recovery.
    AckConsumer {
        msg_uuid: UuidV7,
        shard_id: u16,
        conn_id: u32,
        sub_id: u32,
        completed: bool,
    },
    /// Batched async replicated ACKs for a subject (`Feature #1A`), preventing redelivery
    /// storms on Multi-Raft leader failover with zero hot-path latency penalty.
    AckBatch {
        subject_id: u32,
        uuids: Vec<UuidV7>,
    },
    /// Dynamic Multi-Raft cluster membership change (`Feature #1B`, Ongaro §4.1).
    ConfigChange {
        change_type: ConfigChangeType,
        node_id: u32,
        client_addr: String,
        raft_addr: String,
    },
}

impl WalRecord {
    /// Fallible encode as `[rec_len: u32][tag: u8][body...]` directly into `dst`.
    ///
    /// Rejects overlong subjects (`> u16::MAX` bytes) or payloads (`> u32::MAX` bytes)
    /// without leaving partial bytes in `dst`, preventing silent WAL corruption.
    pub fn try_encode_into(&self, dst: &mut Vec<u8>) -> Result<()> {
        let len_pos = dst.len();
        dst.extend_from_slice(&0u32.to_le_bytes());
        let body_start = dst.len();

        match self {
            Self::SubjectReg {
                subject_id,
                subject,
            } => {
                let sb = subject.as_bytes();
                // MAX_SUBJECT_LEN (< u16::MAX) is the authoritative bound: subjects up to it
                // always fit the u16 length prefix, so the prefix can never overflow (rt#13).
                if sb.len() > MAX_SUBJECT_LEN {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                }
                let slen = sb.len() as u16;
                dst.push(REC_SUBJECT_REG);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(&slen.to_le_bytes());
                dst.extend_from_slice(sb);
            }
            Self::Publish {
                subject_id,
                msg_uuid,
                category,
                flags,
                deliver_at_ms,
                payload,
            } => {
                let Ok(plen) = u32::try_from(payload.len()) else {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                };
                dst.push(REC_PUBLISH);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&category.to_max_consumers().to_le_bytes());
                dst.push(flags.raw());
                dst.extend_from_slice(&deliver_at_ms.to_le_bytes());
                dst.extend_from_slice(&plen.to_le_bytes());
                dst.extend_from_slice(payload);
            }
            Self::PublishExt {
                subject_id,
                msg_uuid,
                category,
                flags,
                deliver_at_ms,
                ext,
                payload,
            } => {
                let Ok(plen) = u32::try_from(payload.len()) else {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                };
                // The 2-byte ext length prefix bounds the ext block at u16::MAX.
                let Ok(elen) = u16::try_from(ext.len()) else {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                };
                dst.push(REC_PUBLISH_EXT);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&category.to_max_consumers().to_le_bytes());
                dst.push(flags.raw());
                dst.extend_from_slice(&deliver_at_ms.to_le_bytes());
                dst.extend_from_slice(&elen.to_le_bytes());
                dst.extend_from_slice(ext);
                dst.extend_from_slice(&plen.to_le_bytes());
                dst.extend_from_slice(payload);
            }
            Self::Update {
                subject_id,
                msg_uuid,
                mask,
                deliver_at_ms,
                category,
                priority,
                payload,
            } => {
                dst.push(REC_UPDATE);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&mask.raw().to_le_bytes());
                dst.extend_from_slice(&deliver_at_ms.to_le_bytes());
                dst.extend_from_slice(&category.to_max_consumers().to_le_bytes());
                dst.push(*priority);
                match payload {
                    Some(p) => {
                        let Ok(plen) = u32::try_from(p.len()) else {
                            dst.truncate(len_pos);
                            return Err(StorageError::CorruptRecord);
                        };
                        dst.push(1);
                        dst.extend_from_slice(&plen.to_le_bytes());
                        dst.extend_from_slice(p);
                    }
                    None => {
                        dst.push(0);
                    }
                }
            }
            Self::Cancel {
                subject_id,
                msg_uuid,
            } => {
                dst.push(REC_CANCEL);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(msg_uuid.as_bytes());
            }
            Self::Delivered {
                msg_uuid,
                delivered_count,
                completed,
            } => {
                dst.push(REC_DELIVERED);
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&delivered_count.to_le_bytes());
                dst.push(u8::from(*completed));
            }
            Self::Ack { msg_uuid } => {
                dst.push(REC_ACK);
                dst.extend_from_slice(msg_uuid.as_bytes());
            }
            Self::DeadLetter {
                msg_uuid,
                dlq_subject_id,
                retries,
            } => {
                dst.push(REC_DEAD_LETTER);
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&dlq_subject_id.to_le_bytes());
                dst.extend_from_slice(&retries.to_le_bytes());
            }
            Self::DeliveredTo {
                msg_uuid,
                shard_id,
                conn_id,
                sub_id,
                delivered_count,
                completed,
            } => {
                dst.push(REC_DELIVERED_TO);
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&shard_id.to_le_bytes());
                dst.extend_from_slice(&conn_id.to_le_bytes());
                dst.extend_from_slice(&sub_id.to_le_bytes());
                dst.extend_from_slice(&delivered_count.to_le_bytes());
                dst.push(u8::from(*completed));
            }
            Self::AckConsumer {
                msg_uuid,
                shard_id,
                conn_id,
                sub_id,
                completed,
            } => {
                dst.push(REC_ACK_CONSUMER);
                dst.extend_from_slice(msg_uuid.as_bytes());
                dst.extend_from_slice(&shard_id.to_le_bytes());
                dst.extend_from_slice(&conn_id.to_le_bytes());
                dst.extend_from_slice(&sub_id.to_le_bytes());
                dst.push(u8::from(*completed));
            }
            Self::AckBatch { subject_id, uuids } => {
                let Ok(cnt) = u32::try_from(uuids.len()) else {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                };
                dst.push(REC_ACK_BATCH);
                dst.extend_from_slice(&subject_id.to_le_bytes());
                dst.extend_from_slice(&cnt.to_le_bytes());
                for u in uuids {
                    dst.extend_from_slice(u.as_bytes());
                }
            }
            Self::ConfigChange {
                change_type,
                node_id,
                client_addr,
                raft_addr,
            } => {
                let cb = client_addr.as_bytes();
                let rb = raft_addr.as_bytes();
                let (Ok(clen), Ok(rlen)) = (u16::try_from(cb.len()), u16::try_from(rb.len()))
                else {
                    dst.truncate(len_pos);
                    return Err(StorageError::CorruptRecord);
                };
                dst.push(REC_CONFIG_CHANGE);
                dst.push(*change_type as u8);
                dst.extend_from_slice(&node_id.to_le_bytes());
                dst.extend_from_slice(&clen.to_le_bytes());
                dst.extend_from_slice(cb);
                dst.extend_from_slice(&rlen.to_le_bytes());
                dst.extend_from_slice(rb);
            }
        }

        let Ok(rec_len) = u32::try_from(dst.len() - body_start) else {
            dst.truncate(len_pos);
            return Err(StorageError::CorruptRecord);
        };
        dst[len_pos..len_pos + 4].copy_from_slice(&rec_len.to_le_bytes());
        Ok(())
    }

    /// Encode as `[rec_len: u32][tag: u8][body...]` directly into `dst`.
    ///
    /// Prefer [`Self::try_encode_into`] for untrusted inputs. Panics if the record
    /// exceeds wire length limits rather than silently truncating and corrupting the WAL.
    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        self.try_encode_into(dst)
            .expect("WalRecord exceeds maximum encodable wire length; use try_encode_into");
    }

    /// Decode one record from `src`, returning `(WalRecord, total_bytes_consumed)`.
    pub fn decode(src: &[u8]) -> Result<(Self, usize)> {
        if src.len() < 5 {
            return Err(StorageError::CorruptRecord);
        }
        let rec_len = u32::from_le_bytes(src[0..4].try_into().unwrap()) as usize;
        if rec_len == 0 || src.len() < 4 + rec_len {
            return Err(StorageError::CorruptRecord);
        }
        let b = &src[4..4 + rec_len];
        let tag = b[0];
        let rec = match tag {
            REC_SUBJECT_REG => {
                if b.len() < 7 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let slen = u16::from_le_bytes(b[5..7].try_into().unwrap()) as usize;
                if b.len() != 7 + slen {
                    return Err(StorageError::CorruptRecord);
                }
                let subject = std::str::from_utf8(&b[7..7 + slen])
                    .map_err(|_| StorageError::CorruptRecord)?
                    .to_owned();
                Self::SubjectReg {
                    subject_id,
                    subject,
                }
            }
            REC_PUBLISH => {
                if b.len() < 38 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let msg_uuid = UuidV7::from_bytes(b[5..21].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let max_consumers = u32::from_le_bytes(b[21..25].try_into().unwrap());
                let flags = FrameFlags::from_raw(b[25]);
                let deliver_at_ms = u64::from_le_bytes(b[26..34].try_into().unwrap());
                let plen = u32::from_le_bytes(b[34..38].try_into().unwrap()) as usize;
                if b.len() != 38 + plen {
                    return Err(StorageError::CorruptRecord);
                }
                Self::Publish {
                    subject_id,
                    msg_uuid,
                    category: DeliveryCategory::from_max_consumers(max_consumers),
                    flags,
                    deliver_at_ms,
                    payload: b[38..38 + plen].to_vec(),
                }
            }
            REC_PUBLISH_EXT => {
                // [tag][subject_id:4][uuid:16][max_consumers:4][flags:1][deliver_at:8]
                //   [ext_len:2][ext][plen:4][payload]
                if b.len() < 36 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let msg_uuid = UuidV7::from_bytes(b[5..21].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let max_consumers = u32::from_le_bytes(b[21..25].try_into().unwrap());
                let flags = FrameFlags::from_raw(b[25]);
                let deliver_at_ms = u64::from_le_bytes(b[26..34].try_into().unwrap());
                let elen = u16::from_le_bytes(b[34..36].try_into().unwrap()) as usize;
                if b.len() < 36 + elen + 4 {
                    return Err(StorageError::CorruptRecord);
                }
                let plen =
                    u32::from_le_bytes(b[36 + elen..36 + elen + 4].try_into().unwrap()) as usize;
                let Some(payload_end) = 40usize.checked_add(elen).and_then(|v| v.checked_add(plen))
                else {
                    return Err(StorageError::CorruptRecord);
                };
                if b.len() != payload_end {
                    return Err(StorageError::CorruptRecord);
                }
                let ext = b[36..36 + elen].to_vec();
                // A corrupt (CRC-valid but malformed) ext block must never silently pass
                // into delivery: validate every TLV entry before accepting the record.
                for item in ExtHeaderIter::new(&ext) {
                    item.map_err(|_| StorageError::CorruptRecord)?;
                }
                Self::PublishExt {
                    subject_id,
                    msg_uuid,
                    category: DeliveryCategory::from_max_consumers(max_consumers),
                    flags,
                    deliver_at_ms,
                    ext,
                    payload: b[40 + elen..payload_end].to_vec(),
                }
            }
            REC_UPDATE => {
                if b.len() < 39 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let msg_uuid = UuidV7::from_bytes(b[5..21].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let mask = UpdateMask::from_raw(u32::from_le_bytes(b[21..25].try_into().unwrap()));
                let deliver_at_ms = u64::from_le_bytes(b[25..33].try_into().unwrap());
                let max_consumers = u32::from_le_bytes(b[33..37].try_into().unwrap());
                let priority = b[37];
                let has_payload = b[38];
                let payload = match has_payload {
                    1 => {
                        if b.len() < 43 {
                            return Err(StorageError::CorruptRecord);
                        }
                        let plen = u32::from_le_bytes(b[39..43].try_into().unwrap()) as usize;
                        if b.len() != 43 + plen {
                            return Err(StorageError::CorruptRecord);
                        }
                        Some(b[43..43 + plen].to_vec())
                    }
                    0 => {
                        if b.len() != 39 {
                            return Err(StorageError::CorruptRecord);
                        }
                        None
                    }
                    _ => return Err(StorageError::CorruptRecord),
                };
                Self::Update {
                    subject_id,
                    msg_uuid,
                    mask,
                    deliver_at_ms,
                    category: DeliveryCategory::from_max_consumers(max_consumers),
                    priority,
                    payload,
                }
            }
            REC_CANCEL => {
                if b.len() != 21 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let msg_uuid = UuidV7::from_bytes(b[5..21].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                Self::Cancel {
                    subject_id,
                    msg_uuid,
                }
            }
            REC_DELIVERED => {
                if b.len() != 22 {
                    return Err(StorageError::CorruptRecord);
                }
                let msg_uuid = UuidV7::from_bytes(b[1..17].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let delivered_count = u32::from_le_bytes(b[17..21].try_into().unwrap());
                let completed = decode_bool(b[21])?;
                Self::Delivered {
                    msg_uuid,
                    delivered_count,
                    completed,
                }
            }
            REC_ACK => {
                if b.len() != 17 {
                    return Err(StorageError::CorruptRecord);
                }
                let msg_uuid = UuidV7::from_bytes(b[1..17].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                Self::Ack { msg_uuid }
            }
            REC_DEAD_LETTER => {
                if b.len() != 23 {
                    return Err(StorageError::CorruptRecord);
                }
                let msg_uuid = UuidV7::from_bytes(b[1..17].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let dlq_subject_id = u32::from_le_bytes(b[17..21].try_into().unwrap());
                let retries = u16::from_le_bytes(b[21..23].try_into().unwrap());
                Self::DeadLetter {
                    msg_uuid,
                    dlq_subject_id,
                    retries,
                }
            }
            REC_DELIVERED_TO => {
                if b.len() != 32 {
                    return Err(StorageError::CorruptRecord);
                }
                let msg_uuid = UuidV7::from_bytes(b[1..17].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let shard_id = u16::from_le_bytes(b[17..19].try_into().unwrap());
                let conn_id = u32::from_le_bytes(b[19..23].try_into().unwrap());
                let sub_id = u32::from_le_bytes(b[23..27].try_into().unwrap());
                let delivered_count = u32::from_le_bytes(b[27..31].try_into().unwrap());
                let completed = decode_bool(b[31])?;
                Self::DeliveredTo {
                    msg_uuid,
                    shard_id,
                    conn_id,
                    sub_id,
                    delivered_count,
                    completed,
                }
            }
            REC_ACK_CONSUMER => {
                if b.len() != 28 {
                    return Err(StorageError::CorruptRecord);
                }
                let msg_uuid = UuidV7::from_bytes(b[1..17].try_into().unwrap())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let shard_id = u16::from_le_bytes(b[17..19].try_into().unwrap());
                let conn_id = u32::from_le_bytes(b[19..23].try_into().unwrap());
                let sub_id = u32::from_le_bytes(b[23..27].try_into().unwrap());
                let completed = decode_bool(b[27])?;
                Self::AckConsumer {
                    msg_uuid,
                    shard_id,
                    conn_id,
                    sub_id,
                    completed,
                }
            }
            REC_ACK_BATCH => {
                if b.len() < 9 {
                    return Err(StorageError::CorruptRecord);
                }
                let subject_id = u32::from_le_bytes(b[1..5].try_into().unwrap());
                let cnt = u32::from_le_bytes(b[5..9].try_into().unwrap()) as usize;
                let expected = cnt
                    .checked_mul(16)
                    .and_then(|n| n.checked_add(9))
                    .ok_or(StorageError::CorruptRecord)?;
                if b.len() != expected {
                    return Err(StorageError::CorruptRecord);
                }
                let mut uuids = Vec::with_capacity(cnt);
                let mut pos = 9;
                for _ in 0..cnt {
                    let u = UuidV7::from_bytes(b[pos..pos + 16].try_into().unwrap())
                        .map_err(|_| StorageError::CorruptRecord)?;
                    uuids.push(u);
                    pos += 16;
                }
                Self::AckBatch { subject_id, uuids }
            }
            REC_CONFIG_CHANGE => {
                if b.len() < 10 {
                    return Err(StorageError::CorruptRecord);
                }
                let change_type =
                    ConfigChangeType::from_u8(b[1]).ok_or(StorageError::CorruptRecord)?;
                let node_id = u32::from_le_bytes(b[2..6].try_into().unwrap());
                let clen = u16::from_le_bytes(b[6..8].try_into().unwrap()) as usize;
                let c_end = 8usize
                    .checked_add(clen)
                    .ok_or(StorageError::CorruptRecord)?;
                if b.len() < c_end + 2 {
                    return Err(StorageError::CorruptRecord);
                }
                let client_addr = String::from_utf8(b[8..c_end].to_vec())
                    .map_err(|_| StorageError::CorruptRecord)?;
                let rlen = u16::from_le_bytes(b[c_end..c_end + 2].try_into().unwrap()) as usize;
                let r_start = c_end + 2;
                let r_end = r_start
                    .checked_add(rlen)
                    .ok_or(StorageError::CorruptRecord)?;
                if b.len() != r_end {
                    return Err(StorageError::CorruptRecord);
                }
                let raft_addr = String::from_utf8(b[r_start..r_end].to_vec())
                    .map_err(|_| StorageError::CorruptRecord)?;
                Self::ConfigChange {
                    change_type,
                    node_id,
                    client_addr,
                    raft_addr,
                }
            }
            _ => return Err(StorageError::CorruptRecord),
        };

        Ok((rec, 4 + rec_len))
    }
}

#[inline]
fn decode_bool(b: u8) -> Result<bool> {
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StorageError::CorruptRecord),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_uuid(seq: u16) -> UuidV7 {
        UuidV7::from_parts(1_760_000_000_000 + seq as u64, seq, 0xBEEF).unwrap()
    }

    #[test]
    fn ack_batch_roundtrip_and_bounds_check() {
        let rec = WalRecord::AckBatch {
            subject_id: 42,
            uuids: vec![mk_uuid(1), mk_uuid(2), mk_uuid(3)],
        };
        let mut buf = Vec::new();
        rec.try_encode_into(&mut buf).expect("encode ack batch");
        let (dec, consumed) = WalRecord::decode(&buf).expect("decode ack batch");
        assert_eq!(consumed, buf.len());
        assert_eq!(dec, rec);

        // Corrupt count -> rejected without OOM
        buf[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            WalRecord::decode(&buf),
            Err(StorageError::CorruptRecord)
        ));
    }

    #[test]
    fn try_encode_into_rejects_overlong_subject_without_mutating_dst() {
        let huge = "a".repeat((u16::MAX as usize) + 1);
        let rec = WalRecord::SubjectReg {
            subject_id: 1,
            subject: huge,
        };
        let mut dst = vec![0xDE, 0xAD];
        let err = rec.try_encode_into(&mut dst).unwrap_err();
        assert!(matches!(err, StorageError::CorruptRecord));
        assert_eq!(dst, vec![0xDE, 0xAD]);

        // MAX_SUBJECT_LEN is the tighter authoritative bound (rt#13).
        let over = "a".repeat(MAX_SUBJECT_LEN + 1);
        let rec = WalRecord::SubjectReg {
            subject_id: 1,
            subject: over,
        };
        let mut dst2 = vec![0xDE, 0xAD];
        assert!(matches!(
            rec.try_encode_into(&mut dst2).unwrap_err(),
            StorageError::CorruptRecord
        ));
        assert_eq!(dst2, vec![0xDE, 0xAD]);
    }

    #[test]
    fn publish_ext_roundtrip_preserves_ext_headers() {
        // core#22 / rt#29: durable Publish records must carry ExtHeader bytes through WAL.
        let exts = [
            zro_proto::ExtHeader::TtlMs(60_000),
            zro_proto::ExtHeader::CustomKv {
                key: b"traceparent",
                val: b"00-4bf92f3577b34da6a3ce929d0e0e4736",
            },
        ];
        let mut raw_ext = vec![0u8; zro_proto::ext_headers_encoded_len(&exts)];
        zro_proto::encode_ext_headers(&exts, &mut raw_ext).unwrap();
        let ext_raw = raw_ext[2..].to_vec(); // strip the 2-byte ext_len prefix

        let rec = WalRecord::PublishExt {
            subject_id: 7,
            msg_uuid: mk_uuid(5),
            category: DeliveryCategory::MaxConsumers(3),
            flags: FrameFlags::from_raw(0b1000_0010),
            deliver_at_ms: 1_900_000_000_000,
            ext: ext_raw.clone(),
            payload: b"durable-with-ext".to_vec(),
        };
        let mut buf = Vec::new();
        rec.try_encode_into(&mut buf).unwrap();
        let (decoded, consumed) = WalRecord::decode(&buf).unwrap();
        assert_eq!(consumed, buf.len());
        assert_eq!(decoded, rec);

        // Overlong ext block (> u16::MAX) is rejected without corrupting dst.
        let bad = WalRecord::PublishExt {
            subject_id: 7,
            msg_uuid: mk_uuid(6),
            category: DeliveryCategory::OneToOne,
            flags: FrameFlags::EMPTY,
            deliver_at_ms: 0,
            ext: vec![0u8; (u16::MAX as usize) + 1],
            payload: vec![],
        };
        let mut dst = vec![0xC0, 0xFF];
        assert!(matches!(
            bad.try_encode_into(&mut dst).unwrap_err(),
            StorageError::CorruptRecord
        ));
        assert_eq!(dst, vec![0xC0, 0xFF]);
    }

    #[test]
    fn publish_ext_decode_rejects_malformed_ext_block() {
        // A CRC-valid-but-malformed ext TLV block must never pass WAL decode silently.
        let mut buf = Vec::new();
        WalRecord::PublishExt {
            subject_id: 1,
            msg_uuid: mk_uuid(7),
            category: DeliveryCategory::OneToOne,
            flags: FrameFlags::EMPTY,
            deliver_at_ms: 0,
            ext: vec![0x01, 0x02, 0x00, 0xAA, 0xBB], // DelayMs tag with 2-byte value
            payload: b"p".to_vec(),
        }
        .try_encode_into(&mut buf)
        .unwrap();
        assert!(matches!(
            WalRecord::decode(&buf),
            Err(StorageError::CorruptRecord)
        ));

        // Truncated record (declared ext_len longer than the record) is rejected.
        let mut trunc = Vec::new();
        WalRecord::PublishExt {
            subject_id: 1,
            msg_uuid: mk_uuid(8),
            category: DeliveryCategory::OneToOne,
            flags: FrameFlags::EMPTY,
            deliver_at_ms: 0,
            ext: vec![0x01, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8],
            payload: b"p".to_vec(),
        }
        .try_encode_into(&mut trunc)
        .unwrap();
        // Chop the trailing payload bytes off the record body and fix rec_len.
        let cut = trunc.len() - 5;
        trunc.truncate(cut);
        let new_len = (cut - 4) as u32;
        trunc[0..4].copy_from_slice(&new_len.to_le_bytes());
        assert!(matches!(
            WalRecord::decode(&trunc),
            Err(StorageError::CorruptRecord)
        ));
    }

    #[test]
    fn delivered_to_and_ack_consumer_roundtrip() {
        let mut buf = Vec::new();
        let r1 = WalRecord::DeliveredTo {
            msg_uuid: mk_uuid(1),
            shard_id: 2,
            conn_id: 42,
            sub_id: 7,
            delivered_count: 2,
            completed: false,
        };
        let r2 = WalRecord::AckConsumer {
            msg_uuid: mk_uuid(2),
            shard_id: 1,
            conn_id: 99,
            sub_id: 3,
            completed: true,
        };
        r1.try_encode_into(&mut buf).unwrap();
        let off = buf.len();
        r2.try_encode_into(&mut buf).unwrap();

        let (d1, n1) = WalRecord::decode(&buf).unwrap();
        assert_eq!(d1, r1);
        assert_eq!(n1, off);
        let (d2, n2) = WalRecord::decode(&buf[n1..]).unwrap();
        assert_eq!(d2, r2);
        assert_eq!(n1 + n2, buf.len());
    }

    #[test]
    fn decode_rejects_non_boolean_tags() {
        // Corrupt `completed` byte in Delivered (2 instead of 0/1)
        let mut buf = Vec::new();
        WalRecord::Delivered {
            msg_uuid: mk_uuid(1),
            delivered_count: 1,
            completed: true,
        }
        .try_encode_into(&mut buf)
        .unwrap();
        *buf.last_mut().unwrap() = 2;
        assert!(matches!(
            WalRecord::decode(&buf),
            Err(StorageError::CorruptRecord)
        ));

        // Corrupt `has_payload` byte in Update (2 instead of 0/1)
        let mut ubuf = Vec::new();
        WalRecord::Update {
            subject_id: 1,
            msg_uuid: mk_uuid(2),
            mask: UpdateMask::PRIORITY,
            deliver_at_ms: 0,
            category: DeliveryCategory::OneToOne,
            priority: 1,
            payload: None,
        }
        .try_encode_into(&mut ubuf)
        .unwrap();
        *ubuf.last_mut().unwrap() = 2;
        assert!(matches!(
            WalRecord::decode(&ubuf),
            Err(StorageError::CorruptRecord)
        ));
    }
}
