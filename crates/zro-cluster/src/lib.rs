//! Fixed-K Sharded Multi-Raft consensus engine for **zromessage**.
//!
//! Solves both **JetStream Raft Explosion** (thousands of subjects multiplexed onto fixed `K`
//! Partition Raft Groups with coalesced `O(K)` heartbeats) and **RabbitMQ Split-Brain**
//! (Pre-Vote + Check-Quorum + Leader Lease rejecting writes on isolated minority nodes).

mod auth;
mod node;
mod raft;
mod storage;
mod topology;
mod transport;
mod wire;

pub use node::{
    ClusterConfig, ClusterNode, ClusterOptions, CommitCallback, CommitIndexCallback,
    RecoveredPartitionData, SnapshotCallback,
};
pub use raft::{MAX_SNAPSHOT_BYTES, PartitionRaft, RaftRole, RaftTimings};
pub use storage::RaftSnapshot;
pub use topology::{ClusterPeer, NodeId, PartitionId, TopologySnapshot, partition_for_subject};
pub use transport::FaultInjector;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClusterError {
    #[error(
        "not leader for partition {partition_id} (known leader={leader_id:?}, addr={leader_addr:?})"
    )]
    NotLeader {
        partition_id: PartitionId,
        leader_id: Option<NodeId>,
        leader_addr: Option<String>,
    },

    #[error("proposal timed out waiting for quorum commit")]
    QuorumTimeout,

    #[error("cluster node is shutting down")]
    Shutdown,

    #[error("storage error: {0}")]
    Storage(String),

    #[error("invalid cluster configuration: {0}")]
    InvalidConfig(String),

    #[error("record cannot be replicated: {0}")]
    InvalidRecord(String),
}

pub type Result<T> = std::result::Result<T, ClusterError>;
