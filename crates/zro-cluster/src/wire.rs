use std::io;

use crate::auth::{HMAC_TAG_LEN, hmac_sha256, verify_hmac_sha256};
use crate::topology::{NodeId, PartitionId};

const RPC_PRE_VOTE_REQ: u8 = 1;
const RPC_PRE_VOTE_RESP: u8 = 2;
const RPC_VOTE_REQ: u8 = 3;
const RPC_VOTE_RESP: u8 = 4;
const RPC_APPEND_REQ: u8 = 5;
const RPC_APPEND_RESP: u8 = 6;
const RPC_HEARTBEAT_BATCH: u8 = 7;
const RPC_INSTALL_SNAPSHOT_REQ: u8 = 8;
const RPC_INSTALL_SNAPSHOT_RESP: u8 = 9;

/// Maximum wire frame body size accepted on the Raft TCP port (8 MiB).
pub const MAX_RPC_FRAME_LEN: usize = 8 * 1024 * 1024;

/// Maximum number of log entries permitted in a single `AppendReq`.
pub const MAX_APPEND_ENTRIES: usize = 10_000;

/// Maximum number of partition heartbeats permitted in a single `HeartbeatBatch`.
pub const MAX_HEARTBEATS: usize = 4_096;

/// Maximum chunk payload bytes in a single `InstallSnapshotReq` (1 MiB).
pub const MAX_SNAPSHOT_CHUNK_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntryWire {
    pub index: u64,
    pub term: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionHeartbeat {
    pub partition_id: PartitionId,
    pub term: u64,
    pub leader_id: NodeId,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub leader_commit: u64,
    /// Monotonic leader send timestamp echoed back in `AppendResp` for exact lease tracking.
    pub sent_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftRpc {
    PreVoteReq {
        partition_id: PartitionId,
        next_term: u64,
        candidate_id: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    PreVoteResp {
        partition_id: PartitionId,
        term: u64,
        granted: bool,
    },
    VoteReq {
        partition_id: PartitionId,
        term: u64,
        candidate_id: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    VoteResp {
        partition_id: PartitionId,
        term: u64,
        granted: bool,
    },
    AppendReq {
        partition_id: PartitionId,
        term: u64,
        leader_id: NodeId,
        prev_log_index: u64,
        prev_log_term: u64,
        leader_commit: u64,
        sent_at_ms: u64,
        entries: Vec<LogEntryWire>,
    },
    AppendResp {
        partition_id: PartitionId,
        term: u64,
        success: bool,
        match_index: u64,
        sent_at_ms: u64,
    },
    /// Coalesced heartbeat packet carrying up to hundreds of partition heartbeats in 1 TCP write!
    HeartbeatBatch(Vec<PartitionHeartbeat>),
    /// Chunked opaque state-machine snapshot transfer for lagging followers.
    InstallSnapshotReq {
        partition_id: PartitionId,
        term: u64,
        leader_id: NodeId,
        last_included_index: u64,
        last_included_term: u64,
        offset: u64,
        total_len: u64,
        done: bool,
        sent_at_ms: u64,
        data: Vec<u8>,
    },
    InstallSnapshotResp {
        partition_id: PartitionId,
        term: u64,
        success: bool,
        next_offset: u64,
        last_included_index: u64,
        sent_at_ms: u64,
    },
}

impl RaftRpc {
    /// Encode as `[frame_len: u32][from_node: u32][tag: u8][body...]([hmac: 32] if secret)`.
    pub fn encode_envelope(&self, from: NodeId, secret: Option<&[u8]>, dst: &mut Vec<u8>) {
        let start = dst.len();
        dst.extend_from_slice(&0u32.to_le_bytes());
        let body_start = dst.len();
        dst.extend_from_slice(&from.to_le_bytes());

        match self {
            Self::PreVoteReq {
                partition_id,
                next_term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                dst.push(RPC_PRE_VOTE_REQ);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&next_term.to_le_bytes());
                dst.extend_from_slice(&candidate_id.to_le_bytes());
                dst.extend_from_slice(&last_log_index.to_le_bytes());
                dst.extend_from_slice(&last_log_term.to_le_bytes());
            }
            Self::PreVoteResp {
                partition_id,
                term,
                granted,
            } => {
                dst.push(RPC_PRE_VOTE_RESP);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.push(u8::from(*granted));
            }
            Self::VoteReq {
                partition_id,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                dst.push(RPC_VOTE_REQ);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.extend_from_slice(&candidate_id.to_le_bytes());
                dst.extend_from_slice(&last_log_index.to_le_bytes());
                dst.extend_from_slice(&last_log_term.to_le_bytes());
            }
            Self::VoteResp {
                partition_id,
                term,
                granted,
            } => {
                dst.push(RPC_VOTE_RESP);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.push(u8::from(*granted));
            }
            Self::AppendReq {
                partition_id,
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                leader_commit,
                sent_at_ms,
                entries,
            } => {
                dst.push(RPC_APPEND_REQ);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.extend_from_slice(&leader_id.to_le_bytes());
                dst.extend_from_slice(&prev_log_index.to_le_bytes());
                dst.extend_from_slice(&prev_log_term.to_le_bytes());
                dst.extend_from_slice(&leader_commit.to_le_bytes());
                dst.extend_from_slice(&sent_at_ms.to_le_bytes());
                dst.extend_from_slice(&(entries.len() as u32).to_le_bytes());
                for e in entries {
                    dst.extend_from_slice(&e.index.to_le_bytes());
                    dst.extend_from_slice(&e.term.to_le_bytes());
                    dst.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
                    dst.extend_from_slice(&e.data);
                }
            }
            Self::AppendResp {
                partition_id,
                term,
                success,
                match_index,
                sent_at_ms,
            } => {
                dst.push(RPC_APPEND_RESP);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.push(u8::from(*success));
                dst.extend_from_slice(&match_index.to_le_bytes());
                dst.extend_from_slice(&sent_at_ms.to_le_bytes());
            }
            Self::HeartbeatBatch(hbs) => {
                dst.push(RPC_HEARTBEAT_BATCH);
                dst.extend_from_slice(&(hbs.len() as u16).to_le_bytes());
                for hb in hbs {
                    dst.extend_from_slice(&hb.partition_id.to_le_bytes());
                    dst.extend_from_slice(&hb.term.to_le_bytes());
                    dst.extend_from_slice(&hb.leader_id.to_le_bytes());
                    dst.extend_from_slice(&hb.prev_log_index.to_le_bytes());
                    dst.extend_from_slice(&hb.prev_log_term.to_le_bytes());
                    dst.extend_from_slice(&hb.leader_commit.to_le_bytes());
                    dst.extend_from_slice(&hb.sent_at_ms.to_le_bytes());
                }
            }
            Self::InstallSnapshotReq {
                partition_id,
                term,
                leader_id,
                last_included_index,
                last_included_term,
                offset,
                total_len,
                done,
                sent_at_ms,
                data,
            } => {
                dst.push(RPC_INSTALL_SNAPSHOT_REQ);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.extend_from_slice(&leader_id.to_le_bytes());
                dst.extend_from_slice(&last_included_index.to_le_bytes());
                dst.extend_from_slice(&last_included_term.to_le_bytes());
                dst.extend_from_slice(&offset.to_le_bytes());
                dst.extend_from_slice(&total_len.to_le_bytes());
                dst.push(u8::from(*done));
                dst.extend_from_slice(&sent_at_ms.to_le_bytes());
                dst.extend_from_slice(&(data.len() as u32).to_le_bytes());
                dst.extend_from_slice(data);
            }
            Self::InstallSnapshotResp {
                partition_id,
                term,
                success,
                next_offset,
                last_included_index,
                sent_at_ms,
            } => {
                dst.push(RPC_INSTALL_SNAPSHOT_RESP);
                dst.extend_from_slice(&partition_id.to_le_bytes());
                dst.extend_from_slice(&term.to_le_bytes());
                dst.push(u8::from(*success));
                dst.extend_from_slice(&next_offset.to_le_bytes());
                dst.extend_from_slice(&last_included_index.to_le_bytes());
                dst.extend_from_slice(&sent_at_ms.to_le_bytes());
            }
        }

        if let Some(key) = secret {
            let tag = hmac_sha256(key, &dst[body_start..]);
            dst.extend_from_slice(&tag);
        }

        let len = (dst.len() - body_start) as u32;
        dst[start..start + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// Verify optional HMAC-SHA256 tag and decode frame body.
    pub fn decode_frame(frame: &[u8], secret: Option<&[u8]>) -> io::Result<(NodeId, Self)> {
        if frame.len() > MAX_RPC_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rpc frame exceeds max size",
            ));
        }
        let body = if let Some(key) = secret {
            if frame.len() <= HMAC_TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "missing hmac tag",
                ));
            }
            let (payload, tag) = frame.split_at(frame.len() - HMAC_TAG_LEN);
            if !verify_hmac_sha256(key, payload, tag) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid raft hmac",
                ));
            }
            payload
        } else {
            frame
        };
        Self::decode_body(body)
    }

    pub fn decode_body(body: &[u8]) -> io::Result<(NodeId, Self)> {
        if body.len() < 5 || body.len() > MAX_RPC_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid rpc len",
            ));
        }
        let from = read_u32_le(body, 0)?;
        let tag = body[4];
        let b = &body[5..];

        let rpc = match tag {
            RPC_PRE_VOTE_REQ => {
                if b.len() != 30 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad prevote req",
                    ));
                }
                Self::PreVoteReq {
                    partition_id: read_u16_le(b, 0)?,
                    next_term: read_u64_le(b, 2)?,
                    candidate_id: read_u32_le(b, 10)?,
                    last_log_index: read_u64_le(b, 14)?,
                    last_log_term: read_u64_le(b, 22)?,
                }
            }
            RPC_PRE_VOTE_RESP => {
                if b.len() != 11 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad prevote resp",
                    ));
                }
                Self::PreVoteResp {
                    partition_id: read_u16_le(b, 0)?,
                    term: read_u64_le(b, 2)?,
                    granted: b[10] != 0,
                }
            }
            RPC_VOTE_REQ => {
                if b.len() != 30 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad vote req"));
                }
                Self::VoteReq {
                    partition_id: read_u16_le(b, 0)?,
                    term: read_u64_le(b, 2)?,
                    candidate_id: read_u32_le(b, 10)?,
                    last_log_index: read_u64_le(b, 14)?,
                    last_log_term: read_u64_le(b, 22)?,
                }
            }
            RPC_VOTE_RESP => {
                if b.len() != 11 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad vote resp"));
                }
                Self::VoteResp {
                    partition_id: read_u16_le(b, 0)?,
                    term: read_u64_le(b, 2)?,
                    granted: b[10] != 0,
                }
            }
            RPC_APPEND_REQ => {
                if b.len() < 50 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad append req"));
                }
                let partition_id = read_u16_le(b, 0)?;
                let term = read_u64_le(b, 2)?;
                let leader_id = read_u32_le(b, 10)?;
                let prev_log_index = read_u64_le(b, 14)?;
                let prev_log_term = read_u64_le(b, 22)?;
                let leader_commit = read_u64_le(b, 30)?;
                let sent_at_ms = read_u64_le(b, 38)?;
                let count = read_u32_le(b, 46)? as usize;
                let mut pos = 50usize;

                // Bound allocation strictly against remaining bytes and MAX_APPEND_ENTRIES!
                let remaining = b.len() - pos;
                let max_possible = remaining / 20;
                if count > MAX_APPEND_ENTRIES || count > max_possible {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "append entry count exceeds bounds",
                    ));
                }

                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    if pos.checked_add(20).is_none_or(|end| end > b.len()) {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "short entry"));
                    }
                    let index = read_u64_le(b, pos)?;
                    let eterm = read_u64_le(b, pos + 8)?;
                    let dlen = read_u32_le(b, pos + 16)? as usize;
                    pos += 20;
                    if pos.checked_add(dlen).is_none_or(|end| end > b.len()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "short entry data",
                        ));
                    }
                    entries.push(LogEntryWire {
                        index,
                        term: eterm,
                        data: b[pos..pos + dlen].to_vec(),
                    });
                    pos += dlen;
                }
                if pos != b.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in append req",
                    ));
                }
                Self::AppendReq {
                    partition_id,
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    leader_commit,
                    sent_at_ms,
                    entries,
                }
            }
            RPC_APPEND_RESP => {
                if b.len() != 27 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad append resp",
                    ));
                }
                Self::AppendResp {
                    partition_id: read_u16_le(b, 0)?,
                    term: read_u64_le(b, 2)?,
                    success: b[10] != 0,
                    match_index: read_u64_le(b, 11)?,
                    sent_at_ms: read_u64_le(b, 19)?,
                }
            }
            RPC_HEARTBEAT_BATCH => {
                if b.len() < 2 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad hb batch"));
                }
                let count = read_u16_le(b, 0)? as usize;
                let expected_len = count.checked_mul(46).and_then(|n| n.checked_add(2));
                if count > MAX_HEARTBEATS || expected_len != Some(b.len()) {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "bad hb len"));
                }
                let mut hbs = Vec::with_capacity(count);
                let mut pos = 2usize;
                for _ in 0..count {
                    hbs.push(PartitionHeartbeat {
                        partition_id: read_u16_le(b, pos)?,
                        term: read_u64_le(b, pos + 2)?,
                        leader_id: read_u32_le(b, pos + 10)?,
                        prev_log_index: read_u64_le(b, pos + 14)?,
                        prev_log_term: read_u64_le(b, pos + 22)?,
                        leader_commit: read_u64_le(b, pos + 30)?,
                        sent_at_ms: read_u64_le(b, pos + 38)?,
                    });
                    pos += 46;
                }
                Self::HeartbeatBatch(hbs)
            }
            RPC_INSTALL_SNAPSHOT_REQ => {
                if b.len() < 59 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad install snapshot req",
                    ));
                }
                let partition_id = read_u16_le(b, 0)?;
                let term = read_u64_le(b, 2)?;
                let leader_id = read_u32_le(b, 10)?;
                let last_included_index = read_u64_le(b, 14)?;
                let last_included_term = read_u64_le(b, 22)?;
                let offset = read_u64_le(b, 30)?;
                let total_len = read_u64_le(b, 38)?;
                let done = b[46] != 0;
                let sent_at_ms = read_u64_le(b, 47)?;
                let dlen = read_u32_le(b, 55)? as usize;
                if dlen > MAX_SNAPSHOT_CHUNK_LEN || 59usize.checked_add(dlen) != Some(b.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad install snapshot chunk len",
                    ));
                }
                Self::InstallSnapshotReq {
                    partition_id,
                    term,
                    leader_id,
                    last_included_index,
                    last_included_term,
                    offset,
                    total_len,
                    done,
                    sent_at_ms,
                    data: b[59..59 + dlen].to_vec(),
                }
            }
            RPC_INSTALL_SNAPSHOT_RESP => {
                if b.len() != 35 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad install snapshot resp",
                    ));
                }
                Self::InstallSnapshotResp {
                    partition_id: read_u16_le(b, 0)?,
                    term: read_u64_le(b, 2)?,
                    success: b[10] != 0,
                    next_offset: read_u64_le(b, 11)?,
                    last_included_index: read_u64_le(b, 19)?,
                    sent_at_ms: read_u64_le(b, 27)?,
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown rpc tag",
                ));
            }
        };

        Ok((from, rpc))
    }
}

#[inline]
fn read_u16_le(src: &[u8], off: usize) -> io::Result<u16> {
    let bytes: [u8; 2] = src
        .get(off..off + 2)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated u16"))?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid u16"))?;
    Ok(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u32_le(src: &[u8], off: usize) -> io::Result<u32> {
    let bytes: [u8; 4] = src
        .get(off..off + 4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated u32"))?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid u32"))?;
    Ok(u32::from_le_bytes(bytes))
}

#[inline]
fn read_u64_le(src: &[u8], off: usize) -> io::Result<u64> {
    let bytes: [u8; 8] = src
        .get(off..off + 8)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated u64"))?
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid u64"))?;
    Ok(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_req_huge_count_does_not_oom_or_panic() {
        // rt#8 regression: 55-byte packet with tag=RPC_APPEND_REQ and count=u32::MAX
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_le_bytes()); // from
        body.push(RPC_APPEND_REQ);
        body.extend_from_slice(&0u16.to_le_bytes()); // partition_id
        body.extend_from_slice(&1u64.to_le_bytes()); // term
        body.extend_from_slice(&1u32.to_le_bytes()); // leader_id
        body.extend_from_slice(&0u64.to_le_bytes()); // prev_log_index
        body.extend_from_slice(&0u64.to_le_bytes()); // prev_log_term
        body.extend_from_slice(&0u64.to_le_bytes()); // leader_commit
        body.extend_from_slice(&100u64.to_le_bytes()); // sent_at_ms
        body.extend_from_slice(&u32::MAX.to_le_bytes()); // malicious count!
        let err = RaftRpc::decode_body(&body).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn hmac_roundtrip_and_tamper_rejection() {
        let secret = b"super-secret-raft-key";
        let rpc = RaftRpc::InstallSnapshotReq {
            partition_id: 3,
            term: 7,
            leader_id: 2,
            last_included_index: 500,
            last_included_term: 6,
            offset: 0,
            total_len: 12,
            done: true,
            sent_at_ms: 12345,
            data: b"snapshotdata".to_vec(),
        };
        let mut wire = Vec::new();
        rpc.encode_envelope(2, Some(secret), &mut wire);
        let frame_len = u32::from_le_bytes(wire[0..4].try_into().unwrap()) as usize;
        assert_eq!(frame_len, wire.len() - 4);

        let (from, decoded) = RaftRpc::decode_frame(&wire[4..], Some(secret)).unwrap();
        assert_eq!(from, 2);
        assert_eq!(decoded, rpc);

        // Wrong secret fails
        assert!(RaftRpc::decode_frame(&wire[4..], Some(b"wrong")).is_err());

        // Bit-flip fails
        let mut tampered = wire[4..].to_vec();
        tampered[10] ^= 0x01;
        assert!(RaftRpc::decode_frame(&tampered, Some(secret)).is_err());
    }

    #[test]
    fn fuzz_malformed_rpcs_never_panic() {
        // Deterministic pseudo-random fuzzing of all tags & truncated/malformed payloads
        let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        for _ in 0..2_000 {
            let len = (next_u64() % 128) as usize;
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = (next_u64() >> 32) as u8;
            }
            // Force valid tags half the time
            if len >= 5 && (next_u64() & 1) == 0 {
                buf[4] = (next_u64() % 10) as u8;
            }
            let _ = RaftRpc::decode_frame(&buf, None);
            let _ = RaftRpc::decode_frame(&buf, Some(b"key"));
        }
    }
}
