use crate::{
    DeliveryCategory, ExtHeader, ExtHeaderIter, FrameFlags, FrameHeader, HEADER_LEN,
    MAX_CHUNK_PAYLOAD_LEN, MAX_CHUNKED_PAYLOAD_LEN, MAX_CHUNKS, MAX_FRAME_BODY_LEN, Opcode,
    ProtoError, UuidV7, encode_ext_headers, ext_headers_encoded_len,
};

/// Byte length of each sub-entry header inside a `PUB_BATCH` frame:
/// `[payload_len: u32][msg_uuid: 16B][deliver_at_ms: u64][max_consumers: u32]`.
const BATCH_ENTRY_HEADER_LEN: usize = 32;

/// Zero-copy borrowed view of a decoded `ZROv1` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameView<'a> {
    pub header: FrameHeader,
    ext_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> FrameView<'a> {
    /// Decode one `ZROv1` frame from `buf` without heap allocations.
    ///
    /// Returns `(FrameView, total_bytes_consumed)`.
    #[inline]
    pub fn decode(buf: &'a [u8]) -> Result<(Self, usize), ProtoError> {
        let header = FrameHeader::decode(buf)?;
        let total_len = HEADER_LEN + header.body_len as usize;
        if buf.len() < total_len {
            return Err(ProtoError::Incomplete { needed: total_len });
        }

        let body = &buf[HEADER_LEN..total_len];

        if header.flags.crc_enabled() {
            // CRC32C covers header[0..44] || body (only 2 contiguous slices!)
            let h_crc = crc32c::crc32c(&buf[..44]);
            let computed = crc32c::crc32c_append(h_crc, body);
            if computed != header.crc32c {
                return Err(ProtoError::CrcMismatch {
                    expected: header.crc32c,
                    computed,
                });
            }
        }

        let (ext_raw, payload) = if header.flags.has_ext_headers() {
            if body.len() < 2 {
                return Err(ProtoError::MalformedExtHeaders);
            }
            let ext_len = u16::from_le_bytes([body[0], body[1]]) as usize;
            if body.len() < 2 + ext_len {
                return Err(ProtoError::MalformedExtHeaders);
            }
            let ext_slice = &body[2..2 + ext_len];
            // Validate all TLV entries upfront so malformed extended headers never pass decode.
            for item in ExtHeaderIter::new(ext_slice) {
                item?;
            }
            (ext_slice, &body[2 + ext_len..])
        } else {
            (&[][..], body)
        };

        Ok((
            Self {
                header,
                ext_raw,
                payload,
            },
            total_len,
        ))
    }

    /// Iterate over extended TLV headers with zero heap allocation.
    #[inline]
    pub fn ext_headers(&self) -> ExtHeaderIter<'a> {
        ExtHeaderIter::new(self.ext_raw)
    }

    /// Raw (already-validated) extended-header TLV byte block, WITHOUT the 2-byte `ext_len`
    /// prefix. Forward this to downstream encoders (e.g. [`encode_frame_with_raw_ext`]) so
    /// `ExtHeader`s survive broker hops without re-parsing or re-allocating (rt#29).
    #[inline]
    pub fn ext_raw(&self) -> &'a [u8] {
        self.ext_raw
    }

    /// Iterate over entries of a `PUB_BATCH` frame with zero heap allocation.
    ///
    /// Enforces that the payload contains exactly `header.aux` well-formed entries
    /// with no trailing bytes.
    #[inline]
    pub fn batch_iter(&self) -> Result<BatchIter<'a>, ProtoError> {
        if self.header.opcode != Opcode::PubBatch {
            return Err(ProtoError::UnexpectedOpcode(self.header.opcode));
        }
        Ok(BatchIter {
            raw: self.payload,
            remaining: self.header.aux,
        })
    }
}

/// Encode a full `ZROv1` frame into `dst` with zero heap allocations.
///
/// Enforces mandatory UUIDv7 for all message opcodes, updates `FrameFlags::HAS_EXT_HEADERS`
/// if `ext_headers` is non-empty, sets `body_len`, and computes hardware CRC32C when enabled.
#[inline]
pub fn encode_frame(
    mut header: FrameHeader,
    ext_headers: &[ExtHeader<'_>],
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, ProtoError> {
    let ext_total = ext_headers_encoded_len(ext_headers);
    let body_len = ext_total + payload.len();
    if body_len > MAX_FRAME_BODY_LEN {
        return Err(ProtoError::BodyTooLarge { len: body_len });
    }
    let total_len = HEADER_LEN + body_len;
    if dst.len() < total_len {
        return Err(ProtoError::BufferTooSmall {
            needed: total_len,
            available: dst.len(),
        });
    }

    header.flags = header.flags.with_ext_headers(!ext_headers.is_empty());
    header.body_len = body_len as u32;
    header.crc32c = 0;

    header.encode_into(&mut dst[..HEADER_LEN])?;

    let mut pos = HEADER_LEN;
    if !ext_headers.is_empty() {
        pos += encode_ext_headers(ext_headers, &mut dst[pos..])?;
    }
    dst[pos..pos + payload.len()].copy_from_slice(payload);

    if header.flags.crc_enabled() {
        let h_crc = crc32c::crc32c(&dst[..44]);
        let crc = crc32c::crc32c_append(h_crc, &dst[HEADER_LEN..total_len]);
        dst[44..48].copy_from_slice(&crc.to_le_bytes());
    }

    Ok(total_len)
}

/// Encode a full `ZROv1` frame from a raw, pre-encoded extended-header TLV block.
///
/// `ext_raw` is the TLV byte block WITHOUT the 2-byte `ext_len` prefix — exactly the slice
/// returned by [`FrameView::ext_raw`] (already validated by [`FrameView::decode`]). This
/// lets routers/reactors forward `ExtHeader`s byte-for-byte without re-parsing them into
/// [`ExtHeader`] values or re-allocating, closing the ExtHeader-stripping path of rt#29 /
/// core#22. As defense in depth the block is re-validated here: any malformed TLV entry
/// fails with [`ProtoError::MalformedExtHeaders`] before a single byte is written.
#[inline]
pub fn encode_frame_with_raw_ext(
    mut header: FrameHeader,
    ext_raw: &[u8],
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, ProtoError> {
    for item in ExtHeaderIter::new(ext_raw) {
        item?;
    }
    if ext_raw.is_empty() {
        return encode_frame(header, &[], payload, dst);
    }
    // `body_len` bound subsumes the `u16` ext_len prefix bound: any ext block that would
    // overflow the prefix necessarily overflows MAX_FRAME_BODY_LEN first.
    let body_len = 2 + ext_raw.len() + payload.len();
    if body_len > MAX_FRAME_BODY_LEN {
        return Err(ProtoError::BodyTooLarge { len: body_len });
    }
    let ext_len = u16::try_from(ext_raw.len()).map_err(|_| ProtoError::MalformedExtHeaders)?;
    let total_len = HEADER_LEN + body_len;
    if dst.len() < total_len {
        return Err(ProtoError::BufferTooSmall {
            needed: total_len,
            available: dst.len(),
        });
    }

    header.flags = header.flags.with_ext_headers(true);
    header.body_len = body_len as u32;
    header.crc32c = 0;

    header.encode_into(&mut dst[..HEADER_LEN])?;

    let mut pos = HEADER_LEN;
    dst[pos..pos + 2].copy_from_slice(&ext_len.to_le_bytes());
    pos += 2;
    dst[pos..pos + ext_raw.len()].copy_from_slice(ext_raw);
    pos += ext_raw.len();
    dst[pos..pos + payload.len()].copy_from_slice(payload);

    if header.flags.crc_enabled() {
        let h_crc = crc32c::crc32c(&dst[..44]);
        let crc = crc32c::crc32c_append(h_crc, &dst[HEADER_LEN..total_len]);
        dst[44..48].copy_from_slice(&crc.to_le_bytes());
    }

    Ok(total_len)
}

/// Zero-copy borrowed entry inside a `PUB_BATCH` payload.
/// Each entry carries its own mandatory [`UuidV7`], scheduled `deliver_at_ms`, and [`DeliveryCategory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchEntry<'a> {
    pub msg_uuid: UuidV7,
    pub deliver_at_ms: u64,
    pub category: DeliveryCategory,
    pub payload: &'a [u8],
}

/// Zero-copy iterator over sub-entries inside a `PUB_BATCH` frame.
#[derive(Debug, Clone)]
pub struct BatchIter<'a> {
    raw: &'a [u8],
    remaining: u32,
}

impl<'a> Iterator for BatchIter<'a> {
    type Item = Result<BatchEntry<'a>, ProtoError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            if !self.raw.is_empty() {
                // Declared `aux` count exhausted, but unexpected trailing bytes remain.
                self.raw = &[];
                return Some(Err(ProtoError::MalformedBatch));
            }
            return None;
        }
        if self.raw.len() < BATCH_ENTRY_HEADER_LEN {
            self.raw = &[];
            self.remaining = 0;
            return Some(Err(ProtoError::MalformedBatch));
        }

        let plen =
            u32::from_le_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]]) as usize;
        let uuid_bytes: [u8; 16] = self.raw[4..20].try_into().unwrap();
        let msg_uuid = match UuidV7::from_bytes(uuid_bytes) {
            Ok(id) => id,
            Err(e) => {
                self.raw = &[];
                self.remaining = 0;
                return Some(Err(e));
            }
        };
        let deliver_at_ms = u64::from_le_bytes(self.raw[20..28].try_into().unwrap());
        let max_consumers = u32::from_le_bytes(self.raw[28..32].try_into().unwrap());

        let Some(entry_end) = BATCH_ENTRY_HEADER_LEN.checked_add(plen) else {
            self.raw = &[];
            self.remaining = 0;
            return Some(Err(ProtoError::MalformedBatch));
        };
        if self.raw.len() < entry_end {
            self.raw = &[];
            self.remaining = 0;
            return Some(Err(ProtoError::MalformedBatch));
        }

        let payload = &self.raw[BATCH_ENTRY_HEADER_LEN..entry_end];
        self.raw = &self.raw[entry_end..];
        self.remaining -= 1;
        Some(Ok(BatchEntry {
            msg_uuid,
            deliver_at_ms,
            category: DeliveryCategory::from_max_consumers(max_consumers),
            payload,
        }))
    }
}

/// Zero-allocation encoder that packs multiple UUIDv7 messages into a single `PUB_BATCH` frame.
pub struct BatchEncoder<'a> {
    buf: &'a mut [u8],
    pos: usize,
    count: u32,
    subject_id: u32,
    batch_uuid: UuidV7,
    flags: FrameFlags,
}

impl<'a> BatchEncoder<'a> {
    /// Start encoding a `PUB_BATCH` frame into `buf`.
    pub fn new(
        buf: &'a mut [u8],
        subject_id: u32,
        batch_uuid: UuidV7,
        flags: FrameFlags,
    ) -> Result<Self, ProtoError> {
        if buf.len() < HEADER_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: HEADER_LEN,
                available: buf.len(),
            });
        }
        if !batch_uuid.is_valid_v7() {
            return Err(ProtoError::InvalidUuidV7);
        }
        Ok(Self {
            buf,
            pos: HEADER_LEN,
            count: 0,
            subject_id,
            batch_uuid,
            flags: flags.with_ext_headers(false),
        })
    }

    /// Append one message (with mandatory UUIDv7, delivery category, and optional scheduled time).
    /// Returns `Ok(false)` if this batch frame has no more room.
    #[inline]
    pub fn push(
        &mut self,
        msg_uuid: UuidV7,
        category: DeliveryCategory,
        deliver_at_ms: u64,
        payload: &[u8],
    ) -> Result<bool, ProtoError> {
        if !msg_uuid.is_valid_v7() {
            return Err(ProtoError::InvalidUuidV7);
        }
        let entry_len = BATCH_ENTRY_HEADER_LEN + payload.len();
        let next_body = (self.pos - HEADER_LEN) + entry_len;
        if next_body > MAX_FRAME_BODY_LEN || self.pos + entry_len > self.buf.len() {
            return Ok(false);
        }

        self.buf[self.pos..self.pos + 4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        self.buf[self.pos + 4..self.pos + 20].copy_from_slice(msg_uuid.as_bytes());
        self.buf[self.pos + 20..self.pos + 28].copy_from_slice(&deliver_at_ms.to_le_bytes());
        self.buf[self.pos + 28..self.pos + 32]
            .copy_from_slice(&category.to_max_consumers().to_le_bytes());
        self.buf[self.pos + 32..self.pos + entry_len].copy_from_slice(payload);

        self.pos += entry_len;
        self.count += 1;
        Ok(true)
    }

    #[inline]
    pub fn len(&self) -> u32 {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Finalize 48-byte header + optional CRC32C and return total encoded byte length.
    pub fn finish(self) -> Result<usize, ProtoError> {
        let body_len = (self.pos - HEADER_LEN) as u32;
        let mut header = FrameHeader::new(Opcode::PubBatch, self.subject_id, self.batch_uuid)
            .with_flags(self.flags)
            .with_aux(self.count);
        header.body_len = body_len;
        header.encode_into(&mut self.buf[..HEADER_LEN])?;

        if header.flags.crc_enabled() {
            let h_crc = crc32c::crc32c(&self.buf[..44]);
            let crc = crc32c::crc32c_append(h_crc, &self.buf[HEADER_LEN..self.pos]);
            self.buf[44..48].copy_from_slice(&crc.to_le_bytes());
        }
        Ok(self.pos)
    }
}

/// Fixed 12-byte body payload for `Opcode::Credit` flow-control updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditPayload {
    pub msg_credits: u32,
    pub byte_credits: u64,
}

impl CreditPayload {
    pub const ENCODED_LEN: usize = 12;

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<usize, ProtoError> {
        if dst.len() < Self::ENCODED_LEN {
            return Err(ProtoError::BufferTooSmall {
                needed: Self::ENCODED_LEN,
                available: dst.len(),
            });
        }
        dst[0..4].copy_from_slice(&self.msg_credits.to_le_bytes());
        dst[4..12].copy_from_slice(&self.byte_credits.to_le_bytes());
        Ok(Self::ENCODED_LEN)
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() < Self::ENCODED_LEN {
            return Err(ProtoError::Incomplete {
                needed: Self::ENCODED_LEN,
            });
        }
        if src.len() > Self::ENCODED_LEN {
            return Err(ProtoError::BodyTooLarge { len: src.len() });
        }
        Ok(Self {
            msg_credits: u32::from_le_bytes(src[0..4].try_into().unwrap()),
            byte_credits: u64::from_le_bytes(src[4..12].try_into().unwrap()),
        })
    }
}

/// Byte range of a single chunk produced by [`chunk_ranges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRange {
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub start: usize,
    pub end: usize,
}

/// Iterator over chunk byte ranges for payloads between `64 KiB` and `16 MiB`.
#[derive(Debug, Clone)]
pub struct ChunkRanges {
    total_len: usize,
    chunk_size: usize,
    total_chunks: u16,
    next_idx: u16,
}

impl Iterator for ChunkRanges {
    type Item = ChunkRange;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.next_idx >= self.total_chunks {
            return None;
        }
        let idx = self.next_idx;
        self.next_idx += 1;
        let start = (idx as usize) * self.chunk_size;
        let end = (start + self.chunk_size).min(self.total_len);
        Some(ChunkRange {
            chunk_idx: idx,
            total_chunks: self.total_chunks,
            start,
            end,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let rem = (self.total_chunks - self.next_idx) as usize;
        (rem, Some(rem))
    }
}

impl ExactSizeIterator for ChunkRanges {}

/// Plan chunk ranges for payloads up to `16 MiB` without allocating.
///
/// `max_chunk_payload` must be in `1..=MAX_CHUNK_PAYLOAD_LEN` (`65,515` bytes) so each
/// encoded chunk frame including `ExtHeader::ChunkMeta` fits within [`MAX_FRAME_BODY_LEN`].
pub fn chunk_ranges(total_len: usize, max_chunk_payload: usize) -> Result<ChunkRanges, ProtoError> {
    if total_len > MAX_CHUNKED_PAYLOAD_LEN {
        return Err(ProtoError::PayloadTooLarge { len: total_len });
    }
    if max_chunk_payload == 0 || max_chunk_payload > MAX_CHUNK_PAYLOAD_LEN {
        return Err(ProtoError::BodyTooLarge {
            len: max_chunk_payload,
        });
    }
    let chunks = total_len.max(1).div_ceil(max_chunk_payload);
    if chunks > MAX_CHUNKS as usize {
        return Err(ProtoError::PayloadTooLarge { len: total_len });
    }
    Ok(ChunkRanges {
        total_len,
        chunk_size: max_chunk_payload,
        total_chunks: chunks as u16,
        next_idx: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CancelAckInfo, CancelStatus, ChunkMeta, CompressionAlgo, DeliveryTier, MAX_SUBJECT_LEN,
        MAX_WIRE_FRAME_LEN, UpdateAckInfo, UpdateMask, UpdateStatus,
    };

    fn test_uuid(seq: u16) -> UuidV7 {
        UuidV7::from_parts(1_760_000_000_000 + seq as u64, seq, 0xCAFE_BABE_1234_5678).unwrap()
    }

    #[test]
    fn roundtrip_broadcast_onetoone_maxconsumers_and_scheduled_delay() {
        let mut buf = [0u8; 256];
        let payload = b"flash-sale-voucher-top-3";
        let uuid = test_uuid(1);
        let target_ts = uuid.timestamp_ms() + 60_000;

        let hdr = FrameHeader::publish(42, uuid, DeliveryCategory::MaxConsumers(3))
            .with_deliver_at_ms(target_ts)
            .with_flags(
                FrameFlags::EMPTY
                    .with_tier(DeliveryTier::LocalWal)
                    .with_priority(1)
                    .with_crc(true),
            );

        let n = encode_frame(hdr, &[], payload, &mut buf).unwrap();
        assert_eq!(n, HEADER_LEN + payload.len());

        let (view, consumed) = FrameView::decode(&buf[..n]).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(view.header.msg_uuid, uuid);
        assert_eq!(view.header.category(), DeliveryCategory::MaxConsumers(3));
        assert_eq!(view.header.deliver_at_ms, target_ts);
        assert!(view.header.is_scheduled(uuid.timestamp_ms()));
        assert!(!view.header.is_scheduled(target_ts));
        assert_eq!(view.payload, payload);

        assert_eq!(
            FrameHeader::publish(1, test_uuid(2), DeliveryCategory::Broadcast).category(),
            DeliveryCategory::Broadcast
        );
        assert_eq!(
            FrameHeader::publish(1, test_uuid(3), DeliveryCategory::OneToOne).category(),
            DeliveryCategory::OneToOne
        );
    }

    #[test]
    fn mandatory_uuidv7_enforced_on_encode_and_decode() {
        let mut buf = [0u8; 128];
        let bad_pub = FrameHeader::new(Opcode::Pub, 10, UuidV7::NIL);
        assert_eq!(
            encode_frame(bad_pub, &[], b"hi", &mut buf),
            Err(ProtoError::InvalidUuidV7)
        );

        let ping = FrameHeader::control(Opcode::Ping, 0);
        let n = encode_frame(ping, &[], &[], &mut buf).unwrap();
        let (view, _) = FrameView::decode(&buf[..n]).unwrap();
        assert_eq!(view.header.opcode, Opcode::Ping);
        assert!(view.header.msg_uuid.is_nil());

        let good_pub = FrameHeader::publish(10, test_uuid(4), DeliveryCategory::OneToOne);
        let m = encode_frame(good_pub, &[], b"ok", &mut buf).unwrap();
        buf[8 + 6] = 0x40; // mutate version 7 -> version 4
        assert_eq!(FrameView::decode(&buf[..m]), Err(ProtoError::InvalidUuidV7));
    }

    #[test]
    fn cancel_and_cancel_ack_zero_body_roundtrip() {
        let mut buf = [0u8; 64];
        let target_uuid = test_uuid(5);

        let cancel_hdr = FrameHeader::cancel(42, target_uuid);
        let n = encode_frame(cancel_hdr, &[], &[], &mut buf).unwrap();
        assert_eq!(n, HEADER_LEN);
        let (view, _) = FrameView::decode(&buf[..n]).unwrap();
        assert_eq!(view.header.opcode, Opcode::Cancel);
        assert_eq!(view.header.msg_uuid, target_uuid);

        let ack_info = CancelAckInfo::new(CancelStatus::CancelledRemaining, 2);
        let ack_hdr = FrameHeader::cancel_ack(42, target_uuid, ack_info)
            .with_flags(FrameFlags::EMPTY.with_crc(true));
        let m = encode_frame(ack_hdr, &[], &[], &mut buf).unwrap();
        assert_eq!(m, HEADER_LEN);

        let (ack_view, _) = FrameView::decode(&buf[..m]).unwrap();
        assert_eq!(ack_view.header.opcode, Opcode::CancelAck);
        assert_eq!(ack_view.header.msg_uuid, target_uuid);
        assert_eq!(ack_view.header.cancel_ack_info(), Some(ack_info));
    }

    #[test]
    fn update_and_update_ack_roundtrip_and_mask_validation() {
        let mut buf = [0u8; 256];
        let target_uuid = test_uuid(6);
        let new_time = target_uuid.timestamp_ms() + 120_000;

        // Empty update mask (only IF_UNDELIVERED_ONLY, no actual field change) must be rejected
        let empty_upd = FrameHeader::update(42, target_uuid, UpdateMask::IF_UNDELIVERED_ONLY);
        assert_eq!(
            encode_frame(empty_upd, &[], &[], &mut buf),
            Err(ProtoError::InvalidUpdateMask)
        );

        // Update both scheduled time + payload + category strictly if undelivered
        let mask = UpdateMask::DELIVER_AT
            | UpdateMask::PAYLOAD
            | UpdateMask::CATEGORY
            | UpdateMask::IF_UNDELIVERED_ONLY;
        let upd_hdr = FrameHeader::update(42, target_uuid, mask)
            .with_deliver_at_ms(new_time)
            .with_category(DeliveryCategory::MaxConsumers(5))
            .with_flags(FrameFlags::EMPTY.with_crc(true));

        let new_payload = b"updated-reminder-body-v2";
        let n = encode_frame(upd_hdr, &[], new_payload, &mut buf).unwrap();

        let (view, consumed) = FrameView::decode(&buf[..n]).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(view.header.opcode, Opcode::Update);
        assert_eq!(view.header.msg_uuid, target_uuid);
        assert_eq!(view.header.deliver_at_ms, new_time);
        assert_eq!(view.header.category(), DeliveryCategory::MaxConsumers(5));
        assert!(view.header.update_mask().contains(UpdateMask::DELIVER_AT));
        assert!(view.header.update_mask().contains(UpdateMask::PAYLOAD));
        assert!(view.header.update_mask().contains(UpdateMask::CATEGORY));
        assert!(
            view.header
                .update_mask()
                .contains(UpdateMask::IF_UNDELIVERED_ONLY)
        );
        assert!(!view.header.update_mask().contains(UpdateMask::PRIORITY));
        assert_eq!(view.payload, new_payload);

        // Broker -> Client: UPDATE_ACK (zero-body)
        let ack_info = UpdateAckInfo::new(UpdateStatus::Updated, 0);
        let ack_hdr = FrameHeader::update_ack(42, target_uuid, ack_info)
            .with_flags(FrameFlags::EMPTY.with_crc(true));
        let m = encode_frame(ack_hdr, &[], &[], &mut buf).unwrap();
        assert_eq!(m, HEADER_LEN);

        let (ack_view, _) = FrameView::decode(&buf[..m]).unwrap();
        assert_eq!(ack_view.header.opcode, Opcode::UpdateAck);
        assert_eq!(ack_view.header.msg_uuid, target_uuid);
        assert_eq!(ack_view.header.update_ack_info(), Some(ack_info));
    }

    #[test]
    fn roundtrip_durable_with_crc_and_ext_headers() {
        let mut buf = [0u8; 512];
        let chunk = ChunkMeta {
            transfer_id: 777,
            chunk_idx: 1,
            total_chunks: 4,
            total_len: 200_000,
        };
        let exts = [
            ExtHeader::TtlMs(60_000),
            ExtHeader::ChunkMeta(chunk),
            ExtHeader::Compression(CompressionAlgo::Lz4),
            ExtHeader::CustomKv {
                key: b"traceparent",
                val: b"00-4bf92f3577b34da6a3ce929d0e0e4736",
            },
        ];
        let payload = b"order-created-payload";
        let hdr = FrameHeader::publish(7, test_uuid(7), DeliveryCategory::OneToOne).with_flags(
            FrameFlags::EMPTY
                .with_tier(DeliveryTier::Quorum)
                .with_priority(0)
                .with_chunked(true)
                .with_crc(true),
        );

        let n = encode_frame(hdr, &exts, payload, &mut buf).unwrap();
        let (view, consumed) = FrameView::decode(&buf[..n]).unwrap();
        assert_eq!(consumed, n);
        assert!(view.header.flags.crc_enabled());
        assert!(view.header.flags.is_chunked());
        assert!(view.header.flags.has_ext_headers());
        assert_eq!(view.payload, payload);

        let decoded_exts: Vec<_> = view.ext_headers().map(|r| r.unwrap()).collect();
        assert_eq!(decoded_exts, exts);

        buf[n - 1] ^= 0x01;
        assert!(matches!(
            FrameView::decode(&buf[..n]),
            Err(ProtoError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn batch_encode_decode_preserves_per_message_uuidv7_category_and_schedule() {
        let mut buf = [0u8; 1024];
        let flags = FrameFlags::EMPTY
            .with_tier(DeliveryTier::LocalWal)
            .with_crc(true);
        let batch_id = test_uuid(10);
        let u1 = test_uuid(11);
        let u2 = test_uuid(12);
        let u3 = test_uuid(13);

        let mut enc = BatchEncoder::new(&mut buf, 100, batch_id, flags).unwrap();
        assert!(
            enc.push(u1, DeliveryCategory::Broadcast, 0, b"msg-one")
                .unwrap()
        );
        assert!(
            enc.push(
                u2,
                DeliveryCategory::OneToOne,
                1_900_000_000_000,
                b"msg-delayed"
            )
            .unwrap()
        );
        assert!(
            enc.push(u3, DeliveryCategory::MaxConsumers(5), 0, b"limited-5")
                .unwrap()
        );
        assert_eq!(enc.len(), 3);
        let written = enc.finish().unwrap();

        let (view, consumed) = FrameView::decode(&buf[..written]).unwrap();
        assert_eq!(consumed, written);
        assert_eq!(view.header.opcode, Opcode::PubBatch);
        assert_eq!(view.header.msg_uuid, batch_id);
        assert_eq!(view.header.aux, 3);

        let items: Vec<_> = view.batch_iter().unwrap().map(|r| r.unwrap()).collect();
        assert_eq!(
            items,
            vec![
                BatchEntry {
                    msg_uuid: u1,
                    deliver_at_ms: 0,
                    category: DeliveryCategory::Broadcast,
                    payload: b"msg-one"
                },
                BatchEntry {
                    msg_uuid: u2,
                    deliver_at_ms: 1_900_000_000_000,
                    category: DeliveryCategory::OneToOne,
                    payload: b"msg-delayed"
                },
                BatchEntry {
                    msg_uuid: u3,
                    deliver_at_ms: 0,
                    category: DeliveryCategory::MaxConsumers(5),
                    payload: b"limited-5"
                },
            ]
        );
    }

    #[test]
    fn incomplete_and_malformed_inputs_handled_safely() {
        assert!(matches!(
            FrameView::decode(&[0u8; 10]),
            Err(ProtoError::Incomplete { needed: HEADER_LEN })
        ));
        let mut bad_magic = [0u8; HEADER_LEN];
        bad_magic[0] = b'N';
        bad_magic[1] = b'O';
        assert!(matches!(
            FrameView::decode(&bad_magic),
            Err(ProtoError::InvalidMagic([b'N', b'O']))
        ));
    }

    #[test]
    fn chunk_planner_supports_up_to_16mib() {
        let ranges: Vec<_> = chunk_ranges(200_000, 64_000).unwrap().collect();
        assert_eq!(ranges.len(), 4);
        assert_eq!(ranges[0].start, 0);
        assert_eq!(ranges[0].end, 64_000);
        assert_eq!(ranges[3].start, 192_000);
        assert_eq!(ranges[3].end, 200_000);

        // 65,536 leaves no room for ChunkMeta ext header -> must be rejected.
        assert!(matches!(
            chunk_ranges(MAX_CHUNKED_PAYLOAD_LEN, MAX_FRAME_BODY_LEN),
            Err(ProtoError::BodyTooLarge { .. })
        ));

        // 16 MiB at MAX_CHUNK_PAYLOAD_LEN (65,515) fits in 257 chunks and encodes cleanly!
        let max_ranges = chunk_ranges(MAX_CHUNKED_PAYLOAD_LEN, MAX_CHUNK_PAYLOAD_LEN).unwrap();
        assert_eq!(max_ranges.len(), 257);

        let mut frame_buf = vec![0u8; HEADER_LEN + MAX_FRAME_BODY_LEN];
        let chunk_payload = vec![0xABu8; MAX_CHUNK_PAYLOAD_LEN];
        let hdr = FrameHeader::publish(1, test_uuid(99), DeliveryCategory::OneToOne)
            .with_flags(FrameFlags::EMPTY.with_chunked(true).with_crc(true));
        let meta = [ExtHeader::ChunkMeta(ChunkMeta {
            transfer_id: 1,
            chunk_idx: 0,
            total_chunks: 257,
            total_len: MAX_CHUNKED_PAYLOAD_LEN as u32,
        })];
        let written = encode_frame(hdr, &meta, &chunk_payload, &mut frame_buf).unwrap();
        assert_eq!(written, HEADER_LEN + MAX_FRAME_BODY_LEN);

        assert!(matches!(
            chunk_ranges(MAX_CHUNKED_PAYLOAD_LEN + 1, MAX_CHUNK_PAYLOAD_LEN),
            Err(ProtoError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn frame_decode_rejects_malformed_tlv_ext_headers() {
        let mut buf = [0u8; 128];
        let hdr = FrameHeader::publish(1, test_uuid(20), DeliveryCategory::Broadcast)
            .with_flags(FrameFlags::EMPTY.with_ext_headers(true));
        let mut h = hdr;
        // Body: ext_len = 5, tag = 0x01 (DelayMs expects 8 bytes), vlen = 2 (invalid!)
        let bad_ext_body: [u8; 7] = [5, 0, 0x01, 2, 0, 0xAA, 0xBB];
        h.body_len = bad_ext_body.len() as u32;
        h.encode_into(&mut buf[..HEADER_LEN]).unwrap();
        buf[HEADER_LEN..HEADER_LEN + bad_ext_body.len()].copy_from_slice(&bad_ext_body);

        assert_eq!(
            FrameView::decode(&buf[..HEADER_LEN + bad_ext_body.len()]),
            Err(ProtoError::MalformedExtHeaders)
        );
    }

    #[test]
    fn batch_iter_enforces_aux_count_and_rejects_trailing_or_short() {
        let mut buf = [0u8; 512];
        let flags = FrameFlags::EMPTY;
        let mut enc = BatchEncoder::new(&mut buf, 1, test_uuid(30), flags).unwrap();
        assert!(
            enc.push(test_uuid(31), DeliveryCategory::OneToOne, 0, b"a")
                .unwrap()
        );
        assert!(
            enc.push(test_uuid(32), DeliveryCategory::OneToOne, 0, b"b")
                .unwrap()
        );
        let written = enc.finish().unwrap();

        // Corrupt `aux` from 2 -> 3 (fewer entries than declared)
        let mut short_buf = buf[..written].to_vec();
        short_buf[40..44].copy_from_slice(&3u32.to_le_bytes());
        let (view, _) = FrameView::decode(&short_buf).unwrap();
        let results: Vec<_> = view.batch_iter().unwrap().collect();
        assert_eq!(results.len(), 3);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert_eq!(results[2], Err(ProtoError::MalformedBatch));

        // Corrupt `aux` from 2 -> 1 (trailing bytes after aux entries)
        let mut trailing_buf = buf[..written].to_vec();
        trailing_buf[40..44].copy_from_slice(&1u32.to_le_bytes());
        let (view, _) = FrameView::decode(&trailing_buf).unwrap();
        let results: Vec<_> = view.batch_iter().unwrap().collect();
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert_eq!(results[1], Err(ProtoError::MalformedBatch));
    }

    #[test]
    fn header_encode_validates_body_len_and_credit_decode_checks_oversize() {
        let mut buf = [0u8; HEADER_LEN];
        let mut hdr = FrameHeader::publish(1, test_uuid(40), DeliveryCategory::OneToOne);
        hdr.body_len = (MAX_FRAME_BODY_LEN + 1) as u32;
        assert_eq!(
            hdr.encode_into(&mut buf),
            Err(ProtoError::BodyTooLarge {
                len: MAX_FRAME_BODY_LEN + 1
            })
        );

        assert_eq!(
            CreditPayload::decode(&[0u8; 11]),
            Err(ProtoError::Incomplete { needed: 12 })
        );
        assert_eq!(
            CreditPayload::decode(&[0u8; 16]),
            Err(ProtoError::BodyTooLarge { len: 16 })
        );

        assert_eq!(
            DeliveryCategory::MaxConsumers(0).normalized(),
            DeliveryCategory::Broadcast
        );
        assert_eq!(
            DeliveryCategory::MaxConsumers(1).normalized(),
            DeliveryCategory::OneToOne
        );
    }

    #[test]
    fn max_payload_fits_exact_max_wire_frame_len_buffer() {
        // rt#12: a legal 65,536-byte payload needs a 65,584-byte wire frame; encode buffers
        // sized MAX_WIRE_FRAME_LEN (not just a 64 KiB slab) must always succeed.
        let payload = vec![0x5Au8; MAX_FRAME_BODY_LEN];
        let mut buf = vec![0u8; MAX_WIRE_FRAME_LEN];
        let hdr = FrameHeader::publish(1, test_uuid(42), DeliveryCategory::OneToOne).with_flags(
            FrameFlags::EMPTY
                .with_tier(DeliveryTier::LocalWal)
                .with_crc(true),
        );
        let n = encode_frame(hdr, &[], &payload, &mut buf).unwrap();
        assert_eq!(n, MAX_WIRE_FRAME_LEN);

        let (view, consumed) = FrameView::decode(&buf).unwrap();
        assert_eq!(consumed, MAX_WIRE_FRAME_LEN);
        assert_eq!(view.payload.len(), MAX_FRAME_BODY_LEN);
    }

    #[test]
    fn encode_frame_with_raw_ext_roundtrips_and_matches_encode_frame() {
        // rt#29 / core#22: raw ext bytes forwarded from FrameView::ext_raw must produce a
        // byte-identical frame to re-encoding the parsed ExtHeader values.
        let exts = [
            ExtHeader::TtlMs(60_000),
            ExtHeader::DelayMs(1_500),
            ExtHeader::CustomKv {
                key: b"traceparent",
                val: b"00-4bf92f3577b34da6a3ce929d0e0e4736",
            },
        ];
        let payload = b"forwarded-payload";
        let hdr = FrameHeader::publish(7, test_uuid(43), DeliveryCategory::Broadcast).with_flags(
            FrameFlags::EMPTY
                .with_tier(DeliveryTier::Quorum)
                .with_crc(true),
        );

        let mut parsed_buf = [0u8; 256];
        let n_parsed = encode_frame(hdr, &exts, payload, &mut parsed_buf).unwrap();
        let (view, _) = FrameView::decode(&parsed_buf[..n_parsed]).unwrap();
        assert!(view.header.flags.has_ext_headers());

        let mut raw_buf = [0u8; 256];
        let n_raw = encode_frame_with_raw_ext(hdr, view.ext_raw(), payload, &mut raw_buf).unwrap();
        assert_eq!(n_raw, n_parsed);
        assert_eq!(&raw_buf[..n_raw], &parsed_buf[..n_parsed]);

        // Empty raw ext behaves like encode_frame with no ext headers (HAS_EXT cleared).
        let mut none_buf = [0u8; 128];
        let n_none = encode_frame_with_raw_ext(hdr, &[], payload, &mut none_buf).unwrap();
        assert!(
            !FrameView::decode(&none_buf[..n_none])
                .unwrap()
                .0
                .header
                .flags
                .has_ext_headers()
        );
    }

    #[test]
    fn encode_frame_with_raw_ext_rejects_malformed_and_oversized_blocks() {
        let hdr = FrameHeader::publish(1, test_uuid(44), DeliveryCategory::OneToOne);
        let mut dst = [0u8; 128];

        // Malformed TLV (tag 0x01 DelayMs with 2-byte value) must never hit the wire.
        let malformed: [u8; 5] = [0x01, 2, 0, 0xAA, 0xBB];
        assert_eq!(
            encode_frame_with_raw_ext(hdr, &malformed, b"p", &mut dst),
            Err(ProtoError::MalformedExtHeaders)
        );

        // Well-formed TLV block whose body (2 + 65,533 ext + 4 payload) exceeds
        // MAX_FRAME_BODY_LEN.
        let mut big = vec![0u8; MAX_FRAME_BODY_LEN - 3];
        let vlen = (big.len() - 3) as u16;
        big[0] = 0x06; // TAG_CUSTOM_KV
        big[1..3].copy_from_slice(&vlen.to_le_bytes());
        assert!(matches!(
            encode_frame_with_raw_ext(hdr, &big, b"pppp", &mut dst),
            Err(ProtoError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn max_subject_len_is_within_wal_u16_and_wire_bounds() {
        // rt#13: any subject accepted at the protocol boundary must fit WalRecord's u16
        // length prefix, and a RegSubject frame carrying it must stay within body bounds.
        assert!(MAX_SUBJECT_LEN <= u16::MAX as usize);
        let mut dst = [0u8; MAX_WIRE_FRAME_LEN];
        let hdr = FrameHeader::control(Opcode::RegSubject, 1);
        let subject = vec![b's'; MAX_SUBJECT_LEN];
        let n = encode_frame(hdr, &[], &subject, &mut dst).unwrap();
        let (view, _) = FrameView::decode(&dst[..n]).unwrap();
        assert_eq!(view.payload.len(), MAX_SUBJECT_LEN);
    }

    #[cfg(feature = "uuidv7-gen")]
    #[test]
    fn with_delay_from_now_saturates_huge_duration() {
        let hdr = FrameHeader::publish(1, test_uuid(41), DeliveryCategory::OneToOne)
            .with_delay_from_now(std::time::Duration::MAX);
        assert_eq!(hdr.deliver_at_ms, u64::MAX);
    }
}
