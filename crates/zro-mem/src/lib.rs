//! Low-latency memory primitives for **zromessage**:
//!
//! - [`CachePadded`]: 128-byte aligned wrapper preventing cross-core false sharing
//! - [`IoBuf`] / [`IoBufMut`]: Owned buffer traits designed for completion-based Linux `io_uring`
//! - [`SlabPool`] / [`SlabBuf`]: Thread-local, 4096-byte page-aligned contiguous slab allocator
//!   (0 heap allocations and 0 atomic instructions on the local hot path)
//! - [`SharedBuf`]: Reference-counted aligned buffer for zero-copy cross-shard fan-out
//! - [`spsc_ring`] & [`ShardMesh`]: Wait-free bounded SPSC channels connecting thread-per-core shards

mod cache_padded;
mod iobuf;
mod slab;
mod spsc;

pub use cache_padded::CachePadded;
pub use iobuf::{IoBuf, IoBufMut};
pub use slab::{PAGE_SIZE, SharedBuf, SlabBuf, SlabClass, SlabPool};
pub use spsc::{ShardEndpoints, ShardMesh, SpscConsumer, SpscProducer, spsc_ring};
