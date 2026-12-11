//! Zero-copy binary wire protocol (`ZROv1`) for **zromessage**.
//!
//! Designed for zero heap allocation on the publish/deliver hot path:
//! - Fixed 48-byte aligned header (`HEADER_LEN`, fits in a single 64-byte CPU cache line)
//! - Mandatory client/SDK-generated RFC 9562 [`UuidV7`] on every message opcode
//!   (broker strictly validates; generator is gated behind the SDK-only `uuidv7-gen` feature)
//! - First-class [`DeliveryCategory`] (`Broadcast`, `OneToOne`, `MaxConsumers(N)`)
//! - First-class scheduled delivery time (`deliver_at_ms` Unix epoch milliseconds)
//! - First-class [`Opcode::Cancel`] / [`Opcode::CancelAck`] and
//!   [`Opcode::Update`] / [`Opcode::UpdateAck`] for mutating pending/scheduled messages by UUIDv7
//! - Optional hardware-accelerated CRC32C (SSE4.2 / ARMv8) & auto-chunking up to `16 MiB`

mod ext;
mod frame;
mod header;
mod uuidv7;

pub use ext::{
    ChunkMeta, CompressionAlgo, ExtHeader, ExtHeaderIter, encode_ext_headers,
    ext_headers_encoded_len,
};
pub use frame::{
    BatchEncoder, BatchEntry, BatchIter, ChunkRange, ChunkRanges, CreditPayload, FrameView,
    chunk_ranges, encode_frame, encode_frame_with_raw_ext,
};
pub use header::{
    CancelAckInfo, CancelStatus, DeliveryCategory, DeliveryTier, FrameFlags, FrameHeader, Opcode,
    UpdateAckInfo, UpdateMask, UpdateStatus,
};
pub use uuidv7::UuidV7;
#[cfg(feature = "uuidv7-gen")]
pub use uuidv7::current_unix_ms;

use thiserror::Error;

/// Magic bytes `"ZR"` (`0x5A, 0x52`).
pub const MAGIC: [u8; 2] = *b"ZR";

/// Wire protocol version 1 (stored in high 2 bits of `ver_op`).
pub const PROTO_VERSION_1: u8 = 0;

/// Fixed byte length of a `ZROv1` frame header (48 bytes; fits inside 1 CPU cache line).
pub const HEADER_LEN: usize = 48;

/// Maximum body length (ExtHeaders + Payload) for a standard single frame (`64 KiB`).
/// Matches the largest slab size class in `zro-mem` to avoid allocator fragmentation.
pub const MAX_FRAME_BODY_LEN: usize = 64 * 1024;

/// Maximum total wire length of a single `ZROv1` frame: `HEADER_LEN + MAX_FRAME_BODY_LEN`
/// (`65,584` bytes). Any buffer used to encode a maximum-size frame MUST be at least this
/// large — a `64 KiB` slab alone is NOT enough for a full `64 KiB` body plus its header.
/// Fixes the buffer-sizing contract behind valid `65,489..=65,536`-byte payload drops (rt#12).
pub const MAX_WIRE_FRAME_LEN: usize = HEADER_LEN + MAX_FRAME_BODY_LEN;

/// Maximum byte length of a subject name (or RBAC subscription pattern).
/// Bounds `dlq.<subject>` name formatting, pattern parsing, route tables, and WAL records;
/// comfortably above real-world subject conventions. Subjects up to this length always fit
/// the `u16` length prefix used by `WalRecord::SubjectReg` (rt#13).
pub const MAX_SUBJECT_LEN: usize = 4096;

/// Maximum logical message payload supported via auto-chunking (`16 MiB`).
pub const MAX_CHUNKED_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Fixed overhead inside a chunk frame's body for `[ext_len: 2B][tag: 1B][vlen: 2B][ChunkMeta: 16B]`.
pub const CHUNK_META_OVERHEAD_LEN: usize = 2 + 3 + ChunkMeta::ENCODED_LEN;

/// Maximum raw payload bytes carried in a single auto-chunked frame (`65,515` bytes),
/// leaving room for `ExtHeader::ChunkMeta` inside [`MAX_FRAME_BODY_LEN`].
pub const MAX_CHUNK_PAYLOAD_LEN: usize = MAX_FRAME_BODY_LEN - CHUNK_META_OVERHEAD_LEN;

/// Maximum number of chunks allowed for a single logical message (`257` chunks * `65,515` B >= `16 MiB`).
pub const MAX_CHUNKS: u16 = 257;

/// Errors returned during zero-copy encoding or decoding of `ZROv1` frames.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    #[error("incomplete frame: need at least {needed} bytes")]
    Incomplete { needed: usize },

    #[error("invalid magic bytes: expected ZR, got {0:02x?}")]
    InvalidMagic([u8; 2]),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown opcode: 0x{0:02x}")]
    UnknownOpcode(u8),

    #[error("invalid or missing RFC 9562 UUIDv7 (mandatory for message frames)")]
    InvalidUuidV7,

    #[error("UPDATE frame must specify at least one mutation flag in UpdateMask")]
    InvalidUpdateMask,

    #[error("frame body too large: {len} bytes (max {MAX_FRAME_BODY_LEN})")]
    BodyTooLarge { len: usize },

    #[error(
        "payload exceeds maximum auto-chunked size: {len} bytes (max {MAX_CHUNKED_PAYLOAD_LEN})"
    )]
    PayloadTooLarge { len: usize },

    #[error("destination buffer too small: need {needed} bytes, have {available}")]
    BufferTooSmall { needed: usize, available: usize },

    #[error("CRC32C mismatch: expected 0x{expected:08x}, computed 0x{computed:08x}")]
    CrcMismatch { expected: u32, computed: u32 },

    #[error("malformed extended headers block")]
    MalformedExtHeaders,

    #[error("malformed batch payload")]
    MalformedBatch,

    #[error("invalid opcode for operation: {0:?}")]
    UnexpectedOpcode(Opcode),
}
