use crate::ProtoError;

const TAG_DELAY_MS: u8 = 0x01;
const TAG_TTL_MS: u8 = 0x02;
const TAG_DEDUP_ID: u8 = 0x03;
const TAG_CHUNK_META: u8 = 0x04;
const TAG_COMPRESSION: u8 = 0x05;
const TAG_CUSTOM_KV: u8 = 0x06;
const TAG_ORIGIN_CLUSTER: u8 = 0x07;

/// Optional payload compression indicator carried in `ExtHeader::Compression`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionAlgo {
    None = 0,
    Lz4 = 1,
    Zstd = 2,
}

impl CompressionAlgo {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Lz4),
            2 => Some(Self::Zstd),
            _ => None,
        }
    }
}

/// 16-byte metadata carried by every chunk of an auto-chunked payload (`64 KiB..16 MiB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkMeta {
    pub transfer_id: u64,
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub total_len: u32,
}

impl ChunkMeta {
    pub const ENCODED_LEN: usize = 16;

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.transfer_id.to_le_bytes());
        dst[8..10].copy_from_slice(&self.chunk_idx.to_le_bytes());
        dst[10..12].copy_from_slice(&self.total_chunks.to_le_bytes());
        dst[12..16].copy_from_slice(&self.total_len.to_le_bytes());
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self, ProtoError> {
        if src.len() != Self::ENCODED_LEN {
            return Err(ProtoError::MalformedExtHeaders);
        }
        Ok(Self {
            transfer_id: u64::from_le_bytes(src[0..8].try_into().unwrap()),
            chunk_idx: u16::from_le_bytes(src[8..10].try_into().unwrap()),
            total_chunks: u16::from_le_bytes(src[10..12].try_into().unwrap()),
            total_len: u32::from_le_bytes(src[12..16].try_into().unwrap()),
        })
    }
}

/// Zero-copy extended header TLV entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtHeader<'a> {
    DelayMs(u64),
    TtlMs(u64),
    DedupId([u8; 16]),
    ChunkMeta(ChunkMeta),
    Compression(CompressionAlgo),
    CustomKv { key: &'a [u8], val: &'a [u8] },
    /// Originating cluster/region ID stamped by async geo-replication (`MirrorWorker`)
    /// to prevent infinite forwarding loops across bi-directional / multi-region links.
    OriginClusterId(u32),
    Unknown { tag: u8, data: &'a [u8] },
}

impl<'a> ExtHeader<'a> {
    #[inline]
    pub fn value_len(&self) -> usize {
        match self {
            Self::DelayMs(_) | Self::TtlMs(_) => 8,
            Self::DedupId(_) | Self::ChunkMeta(_) => 16,
            Self::Compression(_) => 1,
            Self::OriginClusterId(_) => 4,
            Self::CustomKv { key, val } => 2 + key.len() + val.len(),
            Self::Unknown { data, .. } => data.len(),
        }
    }

    #[inline]
    pub fn encoded_len(&self) -> usize {
        3 + self.value_len()
    }
}

/// Compute total encoded byte length of an extended header block (including 2-byte `ext_len` prefix).
/// Returns `0` if `headers` is empty.
#[inline]
pub fn ext_headers_encoded_len(headers: &[ExtHeader<'_>]) -> usize {
    if headers.is_empty() {
        return 0;
    }
    let inner: usize = headers.iter().map(ExtHeader::encoded_len).sum();
    2 + inner
}

/// Encode extended headers into `dst` as `[ext_len: u16][TLV entries...]`.
/// Returns total bytes written (`0` if `headers` is empty).
pub fn encode_ext_headers(headers: &[ExtHeader<'_>], dst: &mut [u8]) -> Result<usize, ProtoError> {
    if headers.is_empty() {
        return Ok(0);
    }
    let total = ext_headers_encoded_len(headers);
    let inner = total - 2;
    if inner > u16::MAX as usize {
        return Err(ProtoError::MalformedExtHeaders);
    }
    if dst.len() < total {
        return Err(ProtoError::BufferTooSmall {
            needed: total,
            available: dst.len(),
        });
    }

    dst[0..2].copy_from_slice(&(inner as u16).to_le_bytes());
    let mut pos = 2;

    for h in headers {
        let vlen = h.value_len();
        if vlen > u16::MAX as usize {
            return Err(ProtoError::MalformedExtHeaders);
        }
        let vlen_bytes = (vlen as u16).to_le_bytes();
        match h {
            ExtHeader::DelayMs(ms) => {
                dst[pos] = TAG_DELAY_MS;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 11].copy_from_slice(&ms.to_le_bytes());
            }
            ExtHeader::TtlMs(ms) => {
                dst[pos] = TAG_TTL_MS;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 11].copy_from_slice(&ms.to_le_bytes());
            }
            ExtHeader::DedupId(id) => {
                dst[pos] = TAG_DEDUP_ID;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 19].copy_from_slice(id);
            }
            ExtHeader::ChunkMeta(meta) => {
                dst[pos] = TAG_CHUNK_META;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                meta.encode_into(&mut dst[pos + 3..pos + 19]);
            }
            ExtHeader::Compression(algo) => {
                dst[pos] = TAG_COMPRESSION;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3] = *algo as u8;
            }
            ExtHeader::CustomKv { key, val } => {
                if key.len() > u16::MAX as usize {
                    return Err(ProtoError::MalformedExtHeaders);
                }
                dst[pos] = TAG_CUSTOM_KV;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 5].copy_from_slice(&(key.len() as u16).to_le_bytes());
                let k_end = pos + 5 + key.len();
                dst[pos + 5..k_end].copy_from_slice(key);
                dst[k_end..k_end + val.len()].copy_from_slice(val);
            }
            ExtHeader::OriginClusterId(cid) => {
                dst[pos] = TAG_ORIGIN_CLUSTER;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 7].copy_from_slice(&cid.to_le_bytes());
            }
            ExtHeader::Unknown { tag, data } => {
                dst[pos] = *tag;
                dst[pos + 1..pos + 3].copy_from_slice(&vlen_bytes);
                dst[pos + 3..pos + 3 + data.len()].copy_from_slice(data);
            }
        }
        pos += 3 + vlen;
    }

    debug_assert_eq!(pos, total);
    Ok(total)
}

/// Zero-copy iterator over TLV entries inside a validated extended header slice.
#[derive(Debug, Clone)]
pub struct ExtHeaderIter<'a> {
    raw: &'a [u8],
}

impl<'a> ExtHeaderIter<'a> {
    #[inline]
    pub const fn new(raw: &'a [u8]) -> Self {
        Self { raw }
    }
}

impl<'a> Iterator for ExtHeaderIter<'a> {
    type Item = Result<ExtHeader<'a>, ProtoError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.raw.is_empty() {
            return None;
        }
        if self.raw.len() < 3 {
            self.raw = &[];
            return Some(Err(ProtoError::MalformedExtHeaders));
        }
        let tag = self.raw[0];
        let vlen = u16::from_le_bytes([self.raw[1], self.raw[2]]) as usize;
        if self.raw.len() < 3 + vlen {
            self.raw = &[];
            return Some(Err(ProtoError::MalformedExtHeaders));
        }
        let val = &self.raw[3..3 + vlen];
        self.raw = &self.raw[3 + vlen..];

        let parsed = match tag {
            TAG_DELAY_MS => {
                if val.len() != 8 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    Ok(ExtHeader::DelayMs(u64::from_le_bytes(
                        val.try_into().unwrap(),
                    )))
                }
            }
            TAG_TTL_MS => {
                if val.len() != 8 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    Ok(ExtHeader::TtlMs(u64::from_le_bytes(
                        val.try_into().unwrap(),
                    )))
                }
            }
            TAG_DEDUP_ID => {
                if val.len() != 16 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    Ok(ExtHeader::DedupId(val.try_into().unwrap()))
                }
            }
            TAG_CHUNK_META => ChunkMeta::decode(val).map(ExtHeader::ChunkMeta),
            TAG_COMPRESSION => {
                if val.len() != 1 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    CompressionAlgo::from_u8(val[0])
                        .map(ExtHeader::Compression)
                        .ok_or(ProtoError::MalformedExtHeaders)
                }
            }
            TAG_CUSTOM_KV => {
                if val.len() < 2 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    let klen = u16::from_le_bytes([val[0], val[1]]) as usize;
                    if val.len() < 2 + klen {
                        Err(ProtoError::MalformedExtHeaders)
                    } else {
                        Ok(ExtHeader::CustomKv {
                            key: &val[2..2 + klen],
                            val: &val[2 + klen..],
                        })
                    }
                }
            }
            TAG_ORIGIN_CLUSTER => {
                if val.len() != 4 {
                    Err(ProtoError::MalformedExtHeaders)
                } else {
                    Ok(ExtHeader::OriginClusterId(u32::from_le_bytes(
                        val.try_into().unwrap(),
                    )))
                }
            }
            other => Ok(ExtHeader::Unknown {
                tag: other,
                data: val,
            }),
        };

        Some(parsed)
    }
}
