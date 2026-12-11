use std::ops::BitOr;
#[cfg(feature = "uuidv7-gen")]
use std::time::Duration;

#[cfg(feature = "uuidv7-gen")]
use crate::current_unix_ms;
use crate::{HEADER_LEN, MAGIC, MAX_FRAME_BODY_LEN, PROTO_VERSION_1, ProtoError, UuidV7};

/// `ZROv1` wire opcodes (6-bit value stored in low bits of `ver_op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Opcode {
    Ping = 0x01,
    Pong = 0x02,
    RegSubject = 0x03,
    RegSubjectAck = 0x04,
    Pub = 0x05,
    PubBatch = 0x06,
    Sub = 0x07,
    Unsub = 0x08,
    Deliver = 0x09,
    Ack = 0x0A,
    Nack = 0x0B,
    Term = 0x0C,
    Credit = 0x0D,
    /// Cancel a pending/scheduled/partially-delivered message by its mandatory SDK UUIDv7.
    Cancel = 0x0E,
    /// Zero-body acknowledgement reporting the outcome of a `Cancel` request.
    CancelAck = 0x0F,
    /// Optional cooperative cancellation notification sent to consumers holding an in-flight message.
    CancelNotify = 0x10,
    /// Mutate an undelivered/scheduled message (deliver_at_ms, payload, category, priority) by UUIDv7.
    Update = 0x11,
    /// Zero-body acknowledgement reporting the outcome of an `Update` request.
    UpdateAck = 0x12,
    /// Zero-body durable publish commit confirmation (sent for Tier 1 LocalWal & Tier 2 Quorum).
    PubAck = 0x13,
    /// Client requests cluster node map & partition leader placement table.
    ClusterTopology = 0x14,
    /// Broker returns binary cluster topology map (`num_partitions`, nodes, leader per partition).
    ClusterTopologyAck = 0x15,
    /// Follower redirect: `aux = leader_node_id` (0 if election in progress), body = leader addr UTF-8.
    NotLeader = 0x16,
    /// Client bearer authentication handshake (body = UTF-8 token / JWT).
    Auth = 0x17,
    /// Broker authentication outcome (`aux = 0` OK with `subject_id = tenant_id`, `aux = 401` rejected).
    AuthAck = 0x18,
    Error = 0x3F,
}

impl Opcode {
    /// Returns `true` for all message-lifecycle opcodes that **must** carry a valid RFC 9562 UUIDv7.
    #[inline]
    pub const fn requires_uuidv7(self) -> bool {
        matches!(
            self,
            Self::Pub
                | Self::PubBatch
                | Self::Deliver
                | Self::Ack
                | Self::Nack
                | Self::Term
                | Self::Cancel
                | Self::CancelAck
                | Self::CancelNotify
                | Self::Update
                | Self::UpdateAck
                | Self::PubAck
        )
    }
}

impl TryFrom<u8> for Opcode {
    type Error = ProtoError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, ProtoError> {
        match value {
            0x01 => Ok(Self::Ping),
            0x02 => Ok(Self::Pong),
            0x03 => Ok(Self::RegSubject),
            0x04 => Ok(Self::RegSubjectAck),
            0x05 => Ok(Self::Pub),
            0x06 => Ok(Self::PubBatch),
            0x07 => Ok(Self::Sub),
            0x08 => Ok(Self::Unsub),
            0x09 => Ok(Self::Deliver),
            0x0A => Ok(Self::Ack),
            0x0B => Ok(Self::Nack),
            0x0C => Ok(Self::Term),
            0x0D => Ok(Self::Credit),
            0x0E => Ok(Self::Cancel),
            0x0F => Ok(Self::CancelAck),
            0x10 => Ok(Self::CancelNotify),
            0x11 => Ok(Self::Update),
            0x12 => Ok(Self::UpdateAck),
            0x13 => Ok(Self::PubAck),
            0x14 => Ok(Self::ClusterTopology),
            0x15 => Ok(Self::ClusterTopologyAck),
            0x16 => Ok(Self::NotLeader),
            0x17 => Ok(Self::Auth),
            0x18 => Ok(Self::AuthAck),
            0x3F => Ok(Self::Error),
            other => Err(ProtoError::UnknownOpcode(other)),
        }
    }
}

/// First-class per-message delivery routing category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryCategory {
    /// Fan-out to all matching active subscribers (`max_consumers == 0`).
    Broadcast,
    /// Unicast / competing-consumer delivery to exactly 1 consumer (`max_consumers == 1`).
    OneToOne,
    /// Limited fan-out delivering this message to at most `N` unique consumers (`N >= 2`).
    MaxConsumers(u32),
}

impl DeliveryCategory {
    #[inline]
    pub const fn from_max_consumers(max_consumers: u32) -> Self {
        match max_consumers {
            0 => Self::Broadcast,
            1 => Self::OneToOne,
            n => Self::MaxConsumers(n),
        }
    }

    #[inline]
    pub const fn to_max_consumers(self) -> u32 {
        match self {
            Self::Broadcast => 0,
            Self::OneToOne => 1,
            Self::MaxConsumers(n) => n,
        }
    }

    /// Normalize degenerate `MaxConsumers(0)` / `MaxConsumers(1)` variants to their
    /// canonical `Broadcast` / `OneToOne` representations.
    #[inline]
    pub const fn normalized(self) -> Self {
        Self::from_max_consumers(self.to_max_consumers())
    }
}

/// Outcome of a `CANCEL(msg_uuid)` request, packed into `FrameHeader::aux` on `CancelAck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CancelStatus {
    Cancelled = 0,
    CancelledRemaining = 1,
    AlreadyDelivered = 2,
    AlreadyCancelled = 3,
    NotFound = 4,
}

impl CancelStatus {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Cancelled),
            1 => Some(Self::CancelledRemaining),
            2 => Some(Self::AlreadyDelivered),
            3 => Some(Self::AlreadyCancelled),
            4 => Some(Self::NotFound),
            _ => None,
        }
    }
}

/// Compact zero-body `CANCEL_ACK` outcome packed into `FrameHeader::aux` (`u32`).
/// High 8 bits = `CancelStatus`, low 24 bits = `already_delivered` count (up to 16.7M).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelAckInfo {
    pub status: CancelStatus,
    pub already_delivered: u32,
}

impl CancelAckInfo {
    const COUNT_MASK: u32 = 0x00FF_FFFF;

    #[inline]
    pub const fn new(status: CancelStatus, already_delivered: u32) -> Self {
        Self {
            status,
            already_delivered: if already_delivered > Self::COUNT_MASK {
                Self::COUNT_MASK
            } else {
                already_delivered
            },
        }
    }

    #[inline]
    pub const fn to_aux(self) -> u32 {
        ((self.status as u32) << 24) | (self.already_delivered & Self::COUNT_MASK)
    }

    #[inline]
    pub const fn from_aux(aux: u32) -> Option<Self> {
        let Some(status) = CancelStatus::from_u8((aux >> 24) as u8) else {
            return None;
        };
        Some(Self {
            status,
            already_delivered: aux & Self::COUNT_MASK,
        })
    }
}

/// Bitmask stored in `FrameHeader::aux` on `Opcode::Update` specifying which fields to mutate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct UpdateMask(u32);

impl UpdateMask {
    /// Update `deliver_at_ms` (reschedule in Timing Wheel or promote to immediate `0`).
    pub const DELIVER_AT: Self = Self(1 << 0);
    /// Replace payload (and ExtHeaders if `HAS_EXT` flag is set) with the body of this `UPDATE` frame.
    pub const PAYLOAD: Self = Self(1 << 1);
    /// Update `max_consumers` (`Broadcast` / `1-to-1` / `MaxConsumers(N)`).
    pub const CATEGORY: Self = Self(1 << 2);
    /// Update priority lane (`0..=7`) from `header.flags.priority()`.
    pub const PRIORITY: Self = Self(1 << 3);
    /// Reject the update if `already_delivered > 0` instead of updating only remaining deliveries.
    pub const IF_UNDELIVERED_ONLY: Self = Self(1 << 4);

    const MUTATION_BITS: u32 =
        Self::DELIVER_AT.0 | Self::PAYLOAD.0 | Self::CATEGORY.0 | Self::PRIORITY.0;

    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if at least one field mutation bit (`DELIVER_AT | PAYLOAD | CATEGORY | PRIORITY`) is set.
    #[inline]
    pub const fn has_any_mutation(self) -> bool {
        (self.0 & Self::MUTATION_BITS) != 0
    }
}

impl BitOr for UpdateMask {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

/// Outcome of an `UPDATE(msg_uuid)` request, packed into `FrameHeader::aux` on `UpdateAck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UpdateStatus {
    /// Updated completely before delivery to any consumer.
    Updated = 0,
    /// Updated for remaining deliveries after `already_delivered` consumers received the prior version.
    UpdatedRemaining = 1,
    /// Rejected because `UpdateMask::IF_UNDELIVERED_ONLY` was set and `already_delivered > 0`.
    RejectedPartiallyDelivered = 2,
    /// Message already completed delivery before update arrived.
    AlreadyDelivered = 3,
    /// Message was already cancelled (cannot be resurrected by update).
    AlreadyCancelled = 4,
    /// Unknown `msg_uuid` or already expired by TTL.
    NotFound = 5,
}

impl UpdateStatus {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Updated),
            1 => Some(Self::UpdatedRemaining),
            2 => Some(Self::RejectedPartiallyDelivered),
            3 => Some(Self::AlreadyDelivered),
            4 => Some(Self::AlreadyCancelled),
            5 => Some(Self::NotFound),
            _ => None,
        }
    }
}

/// Compact zero-body `UPDATE_ACK` outcome packed into `FrameHeader::aux` (`u32`).
/// High 8 bits = `UpdateStatus`, low 24 bits = `already_delivered` count (up to 16.7M).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateAckInfo {
    pub status: UpdateStatus,
    pub already_delivered: u32,
}

impl UpdateAckInfo {
    const COUNT_MASK: u32 = 0x00FF_FFFF;

    #[inline]
    pub const fn new(status: UpdateStatus, already_delivered: u32) -> Self {
        Self {
            status,
            already_delivered: if already_delivered > Self::COUNT_MASK {
                Self::COUNT_MASK
            } else {
                already_delivered
            },
        }
    }

    #[inline]
    pub const fn to_aux(self) -> u32 {
        ((self.status as u32) << 24) | (self.already_delivered & Self::COUNT_MASK)
    }

    #[inline]
    pub const fn from_aux(aux: u32) -> Option<Self> {
        let Some(status) = UpdateStatus::from_u8((aux >> 24) as u8) else {
            return None;
        };
        Some(Self {
            status,
            already_delivered: aux & Self::COUNT_MASK,
        })
    }
}

/// Storage & replication delivery tier override carried in `FrameFlags` bits `0..=1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DeliveryTier {
    #[default]
    PolicyDefault = 0,
    Ephemeral = 1,
    LocalWal = 2,
    Quorum = 3,
}

impl DeliveryTier {
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::PolicyDefault,
            1 => Self::Ephemeral,
            2 => Self::LocalWal,
            _ => Self::Quorum,
        }
    }
}

/// Compact 1-byte bitfield carried in every `ZROv1` frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct FrameFlags(u8);

impl FrameFlags {
    pub const EMPTY: Self = Self(0);
    const TIER_MASK: u8 = 0b0000_0011;
    const PRIORITY_MASK: u8 = 0b0001_1100;
    const HAS_EXT_BIT: u8 = 1 << 5;
    const CHUNKED_BIT: u8 = 1 << 6;
    const CRC_EN_BIT: u8 = 1 << 7;

    #[inline]
    pub const fn from_raw(raw: u8) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn with_tier(self, tier: DeliveryTier) -> Self {
        Self((self.0 & !Self::TIER_MASK) | (tier as u8))
    }

    #[inline]
    pub const fn with_priority(self, priority: u8) -> Self {
        let p = if priority > 7 { 7 } else { priority };
        Self((self.0 & !Self::PRIORITY_MASK) | (p << 2))
    }

    #[inline]
    pub const fn with_ext_headers(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::HAS_EXT_BIT)
        } else {
            Self(self.0 & !Self::HAS_EXT_BIT)
        }
    }

    #[inline]
    pub const fn with_chunked(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::CHUNKED_BIT)
        } else {
            Self(self.0 & !Self::CHUNKED_BIT)
        }
    }

    #[inline]
    pub const fn with_crc(self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | Self::CRC_EN_BIT)
        } else {
            Self(self.0 & !Self::CRC_EN_BIT)
        }
    }

    #[inline]
    pub const fn tier(self) -> DeliveryTier {
        DeliveryTier::from_bits(self.0 & Self::TIER_MASK)
    }

    #[inline]
    pub const fn priority(self) -> u8 {
        (self.0 & Self::PRIORITY_MASK) >> 2
    }

    #[inline]
    pub const fn has_ext_headers(self) -> bool {
        (self.0 & Self::HAS_EXT_BIT) != 0
    }

    #[inline]
    pub const fn is_chunked(self) -> bool {
        (self.0 & Self::CHUNKED_BIT) != 0
    }

    #[inline]
    pub const fn crc_enabled(self) -> bool {
        (self.0 & Self::CRC_EN_BIT) != 0
    }
}

/// Fixed 48-byte `ZROv1` frame header (fits inside a single 64-byte CPU cache line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub opcode: Opcode,
    pub flags: FrameFlags,
    pub subject_id: u32,
    /// Mandatory client/SDK-generated RFC 9562 UUIDv7 for all message-lifecycle frames.
    pub msg_uuid: UuidV7,
    /// Scheduled delivery time in Unix epoch milliseconds (`0` = immediate delivery).
    pub deliver_at_ms: u64,
    /// Per-message consumer delivery cap (`0` = Broadcast, `1` = 1-to-1, `N` = max N consumers).
    pub max_consumers: u32,
    pub body_len: u32,
    /// Auxiliary field (`CancelAckInfo`, `UpdateMask`, `UpdateAckInfo`, `batch_count`).
    pub aux: u32,
    pub crc32c: u32,
}

impl FrameHeader {
    /// Create a frame header carrying an explicit client-supplied [`UuidV7`].
    #[inline]
    pub const fn new(opcode: Opcode, subject_id: u32, msg_uuid: UuidV7) -> Self {
        Self {
            opcode,
            flags: FrameFlags::EMPTY,
            subject_id,
            msg_uuid,
            deliver_at_ms: 0,
            max_consumers: 0,
            body_len: 0,
            aux: 0,
            crc32c: 0,
        }
    }

    /// Create a publish header with an explicit client-supplied UUIDv7 and [`DeliveryCategory`].
    #[inline]
    pub const fn publish(subject_id: u32, msg_uuid: UuidV7, category: DeliveryCategory) -> Self {
        Self::new(Opcode::Pub, subject_id, msg_uuid).with_category(category)
    }

    /// SDK-only convenience constructor that generates a fresh monotonic UUIDv7 client-side.
    #[cfg(feature = "uuidv7-gen")]
    #[inline]
    pub fn publish_new(subject_id: u32, category: DeliveryCategory) -> Self {
        Self::publish(subject_id, UuidV7::now(), category)
    }

    /// Create a `CANCEL` header targeting `msg_uuid` on `subject_id`.
    #[inline]
    pub const fn cancel(subject_id: u32, msg_uuid: UuidV7) -> Self {
        Self::new(Opcode::Cancel, subject_id, msg_uuid)
    }

    /// Create a `CANCEL_ACK` header packing [`CancelAckInfo`] into `aux` (zero body bytes).
    #[inline]
    pub const fn cancel_ack(subject_id: u32, msg_uuid: UuidV7, info: CancelAckInfo) -> Self {
        Self::new(Opcode::CancelAck, subject_id, msg_uuid).with_aux(info.to_aux())
    }

    /// Create an `UPDATE` header targeting an undelivered/scheduled `msg_uuid` with `mask`.
    #[inline]
    pub const fn update(subject_id: u32, msg_uuid: UuidV7, mask: UpdateMask) -> Self {
        Self::new(Opcode::Update, subject_id, msg_uuid).with_aux(mask.raw())
    }

    /// Create an `UPDATE_ACK` header packing [`UpdateAckInfo`] into `aux` (zero body bytes).
    #[inline]
    pub const fn update_ack(subject_id: u32, msg_uuid: UuidV7, info: UpdateAckInfo) -> Self {
        Self::new(Opcode::UpdateAck, subject_id, msg_uuid).with_aux(info.to_aux())
    }

    /// Create a durable `PUB_ACK` header confirming WAL/Quorum commit for `msg_uuid`.
    #[inline]
    pub const fn pub_ack(subject_id: u32, msg_uuid: UuidV7, commit_seq_lo: u32) -> Self {
        Self::new(Opcode::PubAck, subject_id, msg_uuid).with_aux(commit_seq_lo)
    }

    /// Create a `NOT_LEADER` redirect header pointing the client to `leader_node_id`.
    #[inline]
    pub const fn not_leader(subject_id: u32, leader_node_id: u32) -> Self {
        Self::new(Opcode::NotLeader, subject_id, UuidV7::NIL).with_aux(leader_node_id)
    }

    /// Create a control frame header (`PING`, `PONG`, `CREDIT`, `REG_SUBJ`, etc.) with `UuidV7::NIL`.
    #[inline]
    pub const fn control(opcode: Opcode, subject_id: u32) -> Self {
        Self::new(opcode, subject_id, UuidV7::NIL)
    }

    #[inline]
    pub const fn with_flags(mut self, flags: FrameFlags) -> Self {
        self.flags = flags;
        self
    }

    #[inline]
    pub const fn with_category(mut self, category: DeliveryCategory) -> Self {
        self.max_consumers = category.to_max_consumers();
        self
    }

    /// Schedule delivery at an exact Unix epoch millisecond timestamp (`0` = immediate).
    #[inline]
    pub const fn with_deliver_at_ms(mut self, epoch_ms: u64) -> Self {
        self.deliver_at_ms = epoch_ms;
        self
    }

    /// SDK convenience helper: schedule delivery at `current_unix_ms() + delay`.
    #[cfg(feature = "uuidv7-gen")]
    #[inline]
    pub fn with_delay_from_now(mut self, delay: Duration) -> Self {
        let delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.deliver_at_ms = current_unix_ms().saturating_add(delay_ms);
        self
    }

    #[inline]
    pub const fn with_aux(mut self, aux: u32) -> Self {
        self.aux = aux;
        self
    }

    #[inline]
    pub const fn category(&self) -> DeliveryCategory {
        DeliveryCategory::from_max_consumers(self.max_consumers)
    }

    #[inline]
    pub const fn is_scheduled(&self, now_ms: u64) -> bool {
        self.deliver_at_ms > now_ms
    }

    #[inline]
    pub const fn cancel_ack_info(&self) -> Option<CancelAckInfo> {
        CancelAckInfo::from_aux(self.aux)
    }

    #[inline]
    pub const fn update_mask(&self) -> UpdateMask {
        UpdateMask::from_raw(self.aux)
    }

    #[inline]
    pub const fn update_ack_info(&self) -> Option<UpdateAckInfo> {
        UpdateAckInfo::from_aux(self.aux)
    }

    /// Encode this 48-byte header into `dst` (little-endian), enforcing mandatory UUIDv7 & UpdateMask.
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), ProtoError> {
        let Some(out) = dst.get_mut(..HEADER_LEN) else {
            return Err(ProtoError::BufferTooSmall {
                needed: HEADER_LEN,
                available: dst.len(),
            });
        };
        if self.opcode.requires_uuidv7() && !self.msg_uuid.is_valid_v7() {
            return Err(ProtoError::InvalidUuidV7);
        }
        if self.opcode == Opcode::Update && !self.update_mask().has_any_mutation() {
            return Err(ProtoError::InvalidUpdateMask);
        }
        if (self.body_len as usize) > MAX_FRAME_BODY_LEN {
            return Err(ProtoError::BodyTooLarge {
                len: self.body_len as usize,
            });
        }

        let out: &mut [u8; HEADER_LEN] = out.try_into().unwrap();
        out[0] = MAGIC[0];
        out[1] = MAGIC[1];
        out[2] = (PROTO_VERSION_1 << 6) | (self.opcode as u8 & 0x3F);
        out[3] = self.flags.raw();
        out[4..8].copy_from_slice(&self.subject_id.to_le_bytes());
        out[8..24].copy_from_slice(self.msg_uuid.as_bytes());
        out[24..32].copy_from_slice(&self.deliver_at_ms.to_le_bytes());
        out[32..36].copy_from_slice(&self.max_consumers.to_le_bytes());
        out[36..40].copy_from_slice(&self.body_len.to_le_bytes());
        out[40..44].copy_from_slice(&self.aux.to_le_bytes());
        out[44..48].copy_from_slice(&self.crc32c.to_le_bytes());
        Ok(())
    }

    /// Decode a 48-byte header from `src` with zero heap allocations, enforcing mandatory UUIDv7.
    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        let Some(hdr) = src.get(..HEADER_LEN) else {
            return Err(ProtoError::Incomplete { needed: HEADER_LEN });
        };
        let hdr: &[u8; HEADER_LEN] = hdr.try_into().unwrap();

        if hdr[0] != MAGIC[0] || hdr[1] != MAGIC[1] {
            return Err(ProtoError::InvalidMagic([hdr[0], hdr[1]]));
        }

        let ver_op = hdr[2];
        let version = ver_op >> 6;
        if version != PROTO_VERSION_1 {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let opcode = Opcode::try_from(ver_op & 0x3F)?;
        let flags = FrameFlags::from_raw(hdr[3]);

        let subject_id = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
        let uuid_bytes: [u8; 16] = hdr[8..24].try_into().unwrap();
        let msg_uuid = if opcode.requires_uuidv7() {
            UuidV7::from_bytes(uuid_bytes)?
        } else {
            UuidV7::from_raw_unchecked(uuid_bytes)
        };

        let deliver_at_ms = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let max_consumers = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        let body_len = u32::from_le_bytes(hdr[36..40].try_into().unwrap());
        let aux = u32::from_le_bytes(hdr[40..44].try_into().unwrap());
        let crc32c = u32::from_le_bytes(hdr[44..48].try_into().unwrap());

        if opcode == Opcode::Update && !UpdateMask::from_raw(aux).has_any_mutation() {
            return Err(ProtoError::InvalidUpdateMask);
        }
        if (body_len as usize) > MAX_FRAME_BODY_LEN {
            return Err(ProtoError::BodyTooLarge {
                len: body_len as usize,
            });
        }

        Ok(Self {
            opcode,
            flags,
            subject_id,
            msg_uuid,
            deliver_at_ms,
            max_consumers,
            body_len,
            aux,
            crc32c,
        })
    }
}
