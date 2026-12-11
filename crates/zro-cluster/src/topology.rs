use std::io;

/// Globally unique broker node ID (`>= 1`; `0` means unknown/no leader).
pub type NodeId = u32;

/// Partition Raft Group ID (`0..num_partitions`).
pub type PartitionId = u16;

/// Static peer endpoint definition for bootstrapping a Multi-Raft cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPeer {
    pub node_id: NodeId,
    /// Client-facing `ZROv1` TCP address (e.g. `127.0.0.1:7221`).
    pub client_addr: String,
    /// Inter-node Multi-Raft TCP address (e.g. `127.0.0.1:8221`).
    pub raft_addr: String,
}

/// Deterministic subject-to-partition mapper using FNV-1a 64-bit + Google Jump Consistent Hash.
///
/// Guarantees that both all cluster nodes and Smart Clients map any UTF-8 subject name
/// (even 50,000+ distinct queues/topics) onto the exact same fixed `K` Partition Raft Group
/// in `O(ln K)` time with near-perfect uniform balance and zero shared state!
#[inline]
pub fn partition_for_subject(subject: &str, num_partitions: u16) -> PartitionId {
    if num_partitions <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in subject.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    jump_consistent_hash(hash, num_partitions as i32) as PartitionId
}

#[inline]
fn jump_consistent_hash(mut key: u64, num_buckets: i32) -> i32 {
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < num_buckets as i64 {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        j = ((b + 1) as f64 * ((1u64 << 31) as f64 / (((key >> 33) + 1) as f64))) as i64;
    }
    b as i32
}

/// Live cluster placement map returned by `Opcode::ClusterTopologyAck`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologySnapshot {
    pub self_node_id: NodeId,
    pub num_partitions: u16,
    /// `(node_id, client_addr)` for every node in the cluster.
    pub nodes: Vec<(NodeId, String)>,
    /// `(partition_id, leader_node_id (0 if unknown), term)` for every partition `0..num_partitions`.
    pub partitions: Vec<(PartitionId, NodeId, u64)>,
}

impl TopologySnapshot {
    /// Look up the client-facing address of the current leader for `partition_id`.
    pub fn leader_for(&self, partition_id: PartitionId) -> Option<(NodeId, &str)> {
        let &(_, leader_id, _) = self
            .partitions
            .iter()
            .find(|&&(pid, _, _)| pid == partition_id)?;
        if leader_id == 0 {
            return None;
        }
        let addr = self
            .nodes
            .iter()
            .find(|(nid, _)| *nid == leader_id)
            .map(|(_, a)| a.as_str())?;
        Some((leader_id, addr))
    }

    pub fn node_addr(&self, node_id: NodeId) -> Option<&str> {
        self.nodes
            .iter()
            .find(|(nid, _)| *nid == node_id)
            .map(|(_, a)| a.as_str())
    }

    /// Compact binary encoding for `Opcode::ClusterTopologyAck` body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.partitions.len() * 14);
        out.extend_from_slice(&self.self_node_id.to_le_bytes());
        out.extend_from_slice(&self.num_partitions.to_le_bytes());
        out.extend_from_slice(&(self.nodes.len() as u16).to_le_bytes());
        for (nid, addr) in &self.nodes {
            out.extend_from_slice(&nid.to_le_bytes());
            let ab = addr.as_bytes();
            out.extend_from_slice(&(ab.len() as u16).to_le_bytes());
            out.extend_from_slice(ab);
        }
        out.extend_from_slice(&(self.partitions.len() as u16).to_le_bytes());
        for &(pid, leader, term) in &self.partitions {
            out.extend_from_slice(&pid.to_le_bytes());
            out.extend_from_slice(&leader.to_le_bytes());
            out.extend_from_slice(&term.to_le_bytes());
        }
        out
    }

    /// Decode binary body from `Opcode::ClusterTopologyAck`.
    pub fn decode(src: &[u8]) -> io::Result<Self> {
        const MAX_TOPOLOGY_BYTES: usize = 4 * 1024 * 1024;
        if src.len() < 8 || src.len() > MAX_TOPOLOGY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid topology frame length",
            ));
        }
        let self_node_id = read_u32_le(src, 0)?;
        let num_partitions = read_u16_le(src, 4)?;
        let node_count = read_u16_le(src, 6)? as usize;
        let mut pos = 8usize;

        // Each node entry requires at least 6 bytes (node_id: u32 + addr_len: u16).
        let max_possible_nodes = (src.len() - pos) / 6;
        if node_count > max_possible_nodes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "node_count exceeds remaining bytes",
            ));
        }

        let mut nodes = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            if pos.checked_add(6).is_none_or(|end| end > src.len()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated node"));
            }
            let nid = read_u32_le(src, pos)?;
            let alen = read_u16_le(src, pos + 4)? as usize;
            pos += 6;
            if pos.checked_add(alen).is_none_or(|end| end > src.len()) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated addr"));
            }
            let addr = std::str::from_utf8(&src[pos..pos + alen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad utf8 addr"))?
                .to_owned();
            pos += alen;
            nodes.push((nid, addr));
        }

        if pos.checked_add(2).is_none_or(|end| end > src.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated partition count",
            ));
        }
        let part_count = read_u16_le(src, pos)? as usize;
        pos += 2;

        // Each partition entry requires exactly 14 bytes (pid: u16 + leader: u32 + term: u64).
        let max_possible_parts = (src.len() - pos) / 14;
        if part_count > max_possible_parts {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "part_count exceeds remaining bytes",
            ));
        }

        let mut partitions = Vec::with_capacity(part_count);
        for _ in 0..part_count {
            if pos.checked_add(14).is_none_or(|end| end > src.len()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated partition entry",
                ));
            }
            let pid = read_u16_le(src, pos)?;
            let leader = read_u32_le(src, pos + 2)?;
            let term = read_u64_le(src, pos + 6)?;
            pos += 14;
            partitions.push((pid, leader, term));
        }

        if pos != src.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in topology snapshot",
            ));
        }

        Ok(Self {
            self_node_id,
            num_partitions,
            nodes,
            partitions,
        })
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
    fn jump_hash_multiplexes_20k_queues_uniformly_into_64_partitions() {
        let mut counts = vec![0usize; 64];
        for i in 0..20_000 {
            let subj = format!("tenant.{}.orders.queue.{i}", i % 100);
            let p = partition_for_subject(&subj, 64) as usize;
            counts[p] += 1;
        }
        // Expected average: 20_000 / 64 = 312.5; every partition should be well-balanced!
        let min = *counts.iter().min().unwrap();
        let max = *counts.iter().max().unwrap();
        assert!(
            min > 240 && max < 390,
            "imbalanced hash: min={min} max={max}"
        );
    }

    #[test]
    fn topology_binary_roundtrip() {
        let snap = TopologySnapshot {
            self_node_id: 1,
            num_partitions: 4,
            nodes: vec![
                (1, "127.0.0.1:7221".into()),
                (2, "127.0.0.1:7222".into()),
                (3, "127.0.0.1:7223".into()),
            ],
            partitions: vec![(0, 1, 2), (1, 2, 2), (2, 3, 2), (3, 1, 3)],
        };
        let bytes = snap.encode();
        let decoded = TopologySnapshot::decode(&bytes).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded.leader_for(2), Some((3, "127.0.0.1:7223")));
    }

    #[test]
    fn leader_for_matches_by_partition_id_not_slice_index() {
        // Out-of-order and sparse partition entries (sec#24)
        let snap = TopologySnapshot {
            self_node_id: 1,
            num_partitions: 8,
            nodes: vec![
                (1, "127.0.0.1:7221".into()),
                (2, "127.0.0.1:7222".into()),
                (3, "127.0.0.1:7223".into()),
            ],
            partitions: vec![(5, 3, 4), (2, 1, 2), (7, 2, 9)],
        };
        assert_eq!(snap.leader_for(0), None);
        assert_eq!(snap.leader_for(1), None);
        assert_eq!(snap.leader_for(2), Some((1, "127.0.0.1:7221")));
        assert_eq!(snap.leader_for(5), Some((3, "127.0.0.1:7223")));
        assert_eq!(snap.leader_for(7), Some((2, "127.0.0.1:7222")));
    }

    #[test]
    fn topology_decode_rejects_oversized_counts_without_oom() {
        let mut bad = Vec::new();
        bad.extend_from_slice(&1u32.to_le_bytes()); // self_node_id
        bad.extend_from_slice(&4u16.to_le_bytes()); // num_partitions
        bad.extend_from_slice(&u16::MAX.to_le_bytes()); // bogus huge node_count
        assert!(TopologySnapshot::decode(&bad).is_err());
    }
}
