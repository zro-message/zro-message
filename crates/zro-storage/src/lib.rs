//! Durable storage primitives for **zromessage**:
//!
//! 1. [`ShardWal`]: Shared-nothing, 4096-byte aligned, segmented append-only WAL
//!    using Linux `O_DIRECT` (with automatic fallback on filesystems like `tmpfs` that
//!    reject `O_DIRECT`), `fallocate` segment pre-allocation, **Adaptive Group Commit**
//!    (coalescing concurrent writes into 1 aligned `pwrite` + 1 `fdatasync`), hardware
//!    CRC32C block integrity, and crash-safe torn-write recovery.
//! 2. [`SpillRing`]: Per-slow-consumer bounded disk-backed FIFO queue that absorbs
//!    backpressure without dropping TCP connections (unlike Core NATS) and without
//!    freezing healthy consumers or publishers (unlike RabbitMQ memory alarms).

mod record;
mod spill;
mod stream_log;
mod wal;

pub use record::{ConfigChangeType, WalRecord};
pub use spill::{MIN_SPILL_MAX_BYTES, SpillConfig, SpillRing};
pub use stream_log::{StreamArchive, StreamArchiveConfig, StreamEntry};
pub use wal::{RecoveryStats, ShardWal, SparseIndexEntry, WalConfig};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("corrupt WAL record")]
    CorruptRecord,

    #[error("corrupt WAL at segment {segment_id} offset {offset}: {reason}")]
    CorruptWal {
        segment_id: u64,
        offset: u64,
        reason: String,
    },

    #[error(
        "WAL batch ({aligned_bytes} aligned bytes) exceeds segment capacity ({segment_bytes} bytes)"
    )]
    BatchTooLarge {
        aligned_bytes: u64,
        segment_bytes: u64,
    },

    #[error("invalid storage configuration: {0}")]
    InvalidConfig(String),

    #[error("spill disk quota exceeded ({max_bytes} bytes)")]
    SpillQuotaExceeded { max_bytes: u64 },
}

pub type Result<T> = std::result::Result<T, StorageError>;
