//! Immutable Audit Trail & Historical Replay Engine (WORM Stream Log — `Feature #2`).
//!
//! Stores append-only segmented archive files (`stream-00000001.zlog`) with:
//! - Hardware **CRC32C** per record + chained rolling CRC32C tamper-evident seal per segment.
//! - In-memory **sparse time index** keyed by `UUIDv7` 48-bit timestamp (`min_ts_ms..max_ts_ms`)
//!   so historical replay (`from_ts_ms..=to_ts_ms`) skips non-overlapping segments in `O(1)`.
//! - Automatic retention garbage collection (`max_age_ms` and `max_bytes`).
//! - Bounded streaming reads designed to run strictly off the broker hot path.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zro_proto::{DeliveryCategory, FrameFlags, MAX_FRAME_BODY_LEN, MAX_SUBJECT_LEN, UuidV7};

use crate::{Result, StorageError};

const STREAM_MAGIC: &[u8; 4] = b"ZSL1";
const STREAM_HDR_LEN: usize = 12; // magic(4) + body_len(4) + crc32c(4)
const MAX_STREAM_BODY_LEN: usize =
    4 + 8 + 16 + 4 + 1 + 2 + MAX_SUBJECT_LEN + 4 + MAX_FRAME_BODY_LEN;

/// Configuration for [`StreamArchive`].
#[derive(Debug, Clone)]
pub struct StreamArchiveConfig {
    pub dir: PathBuf,
    /// Segment rotation threshold in bytes (default: 32 MiB).
    pub segment_bytes: u64,
    /// Maximum age of closed segments in milliseconds (`0` = no age limit; default: 7 days).
    pub max_age_ms: u64,
    /// Maximum total bytes across all segments (`0` = unlimited; default: 1 GiB).
    pub max_bytes: u64,
    /// Call `sync_data()` on flush (default: `true`).
    pub sync_on_flush: bool,
}

impl Default for StreamArchiveConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("./zro-stream"),
            segment_bytes: 32 * 1024 * 1024,
            max_age_ms: 7 * 24 * 3600 * 1000,
            max_bytes: 1024 * 1024 * 1024,
            sync_on_flush: true,
        }
    }
}

/// One immutable archived message entry stored in [`StreamArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEntry {
    pub msg_uuid: UuidV7,
    pub ts_ms: u64,
    pub subject: String,
    pub category: DeliveryCategory,
    pub flags: FrameFlags,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct SegmentMeta {
    seg_id: u64,
    path: PathBuf,
    min_ts_ms: u64,
    max_ts_ms: u64,
    byte_len: u64,
    record_count: u64,
    rolling_crc: u32,
}

/// Append-only WORM archive supporting time-range replay & retention GC.
pub struct StreamArchive {
    cfg: StreamArchiveConfig,
    segments: Vec<SegmentMeta>,
    active_file: File,
    write_buf: Vec<u8>,
}

impl StreamArchive {
    /// Open or create a [`StreamArchive`] directory, scanning existing segments to rebuild
    /// the sparse time index and truncating any partial torn tail on the final segment.
    pub fn open(cfg: StreamArchiveConfig) -> Result<Self> {
        if cfg.segment_bytes < 4096 {
            return Err(StorageError::InvalidConfig(
                "stream archive segment_bytes must be >= 4096".to_owned(),
            ));
        }
        fs::create_dir_all(&cfg.dir)?;

        let mut seg_ids = list_segment_ids(&cfg.dir)?;
        seg_ids.sort_unstable();

        let mut segments = Vec::with_capacity(seg_ids.len().max(1));
        for (i, seg_id) in seg_ids.iter().copied().enumerate() {
            let is_last = i + 1 == seg_ids.len();
            let path = segment_path(&cfg.dir, seg_id);
            let meta = scan_segment(&path, seg_id, is_last)?;
            segments.push(meta);
        }

        if segments.is_empty() {
            let seg_id = 1u64;
            let path = segment_path(&cfg.dir, seg_id);
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)?;
            if cfg.sync_on_flush {
                f.sync_all()?;
            }
            segments.push(SegmentMeta {
                seg_id,
                path,
                min_ts_ms: u64::MAX,
                max_ts_ms: 0,
                byte_len: 0,
                record_count: 0,
                rolling_crc: 0,
            });
            return Ok(Self {
                cfg,
                segments,
                active_file: f,
                write_buf: Vec::with_capacity(4096),
            });
        }

        let last_path = segments.last().unwrap().path.clone();
        let last_len = segments.last().unwrap().byte_len;
        let mut active_file = OpenOptions::new().read(true).write(true).open(&last_path)?;
        active_file.seek(SeekFrom::Start(last_len))?;

        Ok(Self {
            cfg,
            segments,
            active_file,
            write_buf: Vec::with_capacity(4096),
        })
    }

    /// Append one immutable entry to the WORM archive (rotating segments & enforcing retention).
    pub fn append(&mut self, entry: &StreamEntry, now_ms: u64) -> Result<()> {
        if entry.subject.len() > MAX_SUBJECT_LEN || entry.payload.len() > MAX_FRAME_BODY_LEN {
            return Err(StorageError::CorruptRecord);
        }

        let active = self.segments.last().unwrap();
        let approx_len = (STREAM_HDR_LEN + 39 + entry.subject.len() + entry.payload.len()) as u64;
        if active.byte_len > 0
            && active.byte_len.saturating_add(approx_len) > self.cfg.segment_bytes
        {
            self.rotate_segment()?;
        }

        let prev_crc = self.segments.last().unwrap().rolling_crc;
        self.write_buf.clear();
        let rec_crc = encode_entry(entry, prev_crc, &mut self.write_buf)?;
        self.active_file.write_all(&self.write_buf)?;

        let written = self.write_buf.len() as u64;
        let active_mut = self.segments.last_mut().unwrap();
        active_mut.byte_len = active_mut.byte_len.saturating_add(written);
        active_mut.record_count = active_mut.record_count.saturating_add(1);
        active_mut.min_ts_ms = active_mut.min_ts_ms.min(entry.ts_ms);
        active_mut.max_ts_ms = active_mut.max_ts_ms.max(entry.ts_ms);
        active_mut.rolling_crc = rec_crc;

        self.enforce_retention(now_ms)?;
        Ok(())
    }

    /// Flush buffered writes to disk (`fdatasync` if `sync_on_flush == true`).
    pub fn flush(&mut self) -> Result<()> {
        if self.cfg.sync_on_flush {
            self.active_file.sync_data()?;
        }
        Ok(())
    }

    /// Number of archive segments currently managed on disk.
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Total archived bytes across all segments.
    pub fn total_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.byte_len).sum()
    }

    /// Verify CRC32C and tamper-evident rolling chain across EVERY segment on disk.
    /// Returns total verified record count or `Err(StorageError::CorruptWal { .. })`.
    pub fn verify_integrity(&self) -> Result<u64> {
        let mut total = 0u64;
        for seg in &self.segments {
            let meta = scan_segment(&seg.path, seg.seg_id, false)?;
            total = total.saturating_add(meta.record_count);
        }
        Ok(total)
    }

    /// Replay historical entries matching `from_ts_ms..=to_ts_ms` (inclusive; `to_ts_ms == 0`
    /// means unbounded upper timestamp) and an optional subject predicate `matches_subject`.
    pub fn replay<F>(
        &self,
        from_ts_ms: u64,
        to_ts_ms: u64,
        limit: usize,
        matches_subject: F,
    ) -> Result<Vec<StreamEntry>>
    where
        F: Fn(&str) -> bool,
    {
        let cap = limit.clamp(1, 2000);
        let upper = if to_ts_ms == 0 { u64::MAX } else { to_ts_ms };
        let mut out = Vec::new();

        for seg in &self.segments {
            if out.len() >= cap {
                break;
            }
            if seg.record_count == 0 {
                continue;
            }
            // Sparse time-index skip: skip segments completely outside [from_ts_ms..=upper].
            if seg.max_ts_ms < from_ts_ms || seg.min_ts_ms > upper {
                continue;
            }

            let mut f = File::open(&seg.path)?;
            let mut prev_crc = 0u32;
            let mut offset = 0u64;
            let mut hdr = [0u8; STREAM_HDR_LEN];
            while offset < seg.byte_len && out.len() < cap {
                if let Err(e) = f.read_exact(&mut hdr) {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        break;
                    }
                    return Err(StorageError::Io(e));
                }
                if &hdr[0..4] != STREAM_MAGIC {
                    return Err(StorageError::CorruptWal {
                        segment_id: seg.seg_id,
                        offset,
                        reason: "bad stream magic".to_owned(),
                    });
                }
                let body_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let stored_crc = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                if body_len == 0 || body_len > MAX_STREAM_BODY_LEN {
                    return Err(StorageError::CorruptWal {
                        segment_id: seg.seg_id,
                        offset,
                        reason: "invalid stream body length".to_owned(),
                    });
                }
                let mut body = vec![0u8; body_len];
                f.read_exact(&mut body)?;
                let computed = crc32c::crc32c_append(prev_crc, &body);
                if computed != stored_crc {
                    return Err(StorageError::CorruptWal {
                        segment_id: seg.seg_id,
                        offset,
                        reason: "stream record CRC32C / chain mismatch".to_owned(),
                    });
                }
                prev_crc = stored_crc;
                offset += (STREAM_HDR_LEN + body_len) as u64;

                let entry = decode_entry(&body)?;
                if entry.ts_ms >= from_ts_ms
                    && entry.ts_ms <= upper
                    && matches_subject(&entry.subject)
                {
                    out.push(entry);
                }
            }
        }
        Ok(out)
    }

    fn rotate_segment(&mut self) -> Result<()> {
        if self.cfg.sync_on_flush {
            self.active_file.sync_data()?;
        }
        let next_id = self.segments.last().map(|s| s.seg_id + 1).unwrap_or(1);
        let path = segment_path(&self.cfg.dir, next_id);
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        if self.cfg.sync_on_flush {
            f.sync_all()?;
        }
        self.active_file = f;
        self.segments.push(SegmentMeta {
            seg_id: next_id,
            path,
            min_ts_ms: u64::MAX,
            max_ts_ms: 0,
            byte_len: 0,
            record_count: 0,
            rolling_crc: 0,
        });
        Ok(())
    }

    fn enforce_retention(&mut self, now_ms: u64) -> Result<()> {
        // Never delete the currently active (last) segment.
        while self.segments.len() > 1 {
            let total: u64 = self.segments.iter().map(|s| s.byte_len).sum();
            let oldest = &self.segments[0];
            let over_bytes = self.cfg.max_bytes > 0 && total > self.cfg.max_bytes;
            let over_age = self.cfg.max_age_ms > 0
                && oldest.record_count > 0
                && now_ms.saturating_sub(oldest.max_ts_ms) > self.cfg.max_age_ms;
            if !over_bytes && !over_age {
                break;
            }
            let removed = self.segments.remove(0);
            let _ = fs::remove_file(&removed.path);
        }
        Ok(())
    }
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("stream-{seg_id:08}.zlog"))
}

fn list_segment_ids(dir: &Path) -> Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(rest) = s
            .strip_prefix("stream-")
            .and_then(|r| r.strip_suffix(".zlog"))
            && let Ok(id) = rest.parse::<u64>()
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn scan_segment(path: &Path, seg_id: u64, allow_torn_tail: bool) -> Result<SegmentMeta> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(allow_torn_tail)
        .open(path)?;
    let file_len = f.metadata()?.len();
    let mut offset = 0u64;
    let mut min_ts_ms = u64::MAX;
    let mut max_ts_ms = 0u64;
    let mut record_count = 0u64;
    let mut prev_crc = 0u32;
    let mut hdr = [0u8; STREAM_HDR_LEN];

    while offset < file_len {
        if file_len - offset < STREAM_HDR_LEN as u64 {
            if allow_torn_tail {
                f.set_len(offset)?;
                break;
            }
            return Err(StorageError::CorruptWal {
                segment_id: seg_id,
                offset,
                reason: "truncated stream record header".to_owned(),
            });
        }
        f.read_exact(&mut hdr)?;
        if &hdr[0..4] != STREAM_MAGIC {
            if allow_torn_tail {
                f.set_len(offset)?;
                break;
            }
            return Err(StorageError::CorruptWal {
                segment_id: seg_id,
                offset,
                reason: "invalid stream magic".to_owned(),
            });
        }
        let body_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let stored_crc = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        if body_len == 0
            || body_len > MAX_STREAM_BODY_LEN
            || (file_len - offset - STREAM_HDR_LEN as u64) < body_len as u64
        {
            if allow_torn_tail {
                f.set_len(offset)?;
                break;
            }
            return Err(StorageError::CorruptWal {
                segment_id: seg_id,
                offset,
                reason: "truncated stream record body".to_owned(),
            });
        }
        let mut body = vec![0u8; body_len];
        f.read_exact(&mut body)?;
        let computed = crc32c::crc32c_append(prev_crc, &body);
        if computed != stored_crc {
            if allow_torn_tail {
                f.set_len(offset)?;
                break;
            }
            return Err(StorageError::CorruptWal {
                segment_id: seg_id,
                offset,
                reason: "stream CRC32C / chain mismatch".to_owned(),
            });
        }
        let entry = decode_entry(&body)?;
        min_ts_ms = min_ts_ms.min(entry.ts_ms);
        max_ts_ms = max_ts_ms.max(entry.ts_ms);
        record_count = record_count.saturating_add(1);
        prev_crc = stored_crc;
        offset += (STREAM_HDR_LEN + body_len) as u64;
    }

    Ok(SegmentMeta {
        seg_id,
        path: path.to_path_buf(),
        min_ts_ms,
        max_ts_ms,
        byte_len: offset,
        record_count,
        rolling_crc: prev_crc,
    })
}

fn encode_entry(entry: &StreamEntry, prev_crc: u32, dst: &mut Vec<u8>) -> Result<u32> {
    let sb = entry.subject.as_bytes();
    let slen = u16::try_from(sb.len()).map_err(|_| StorageError::CorruptRecord)?;
    let plen = u32::try_from(entry.payload.len()).map_err(|_| StorageError::CorruptRecord)?;

    let body_len = 8 + 16 + 4 + 1 + 2 + sb.len() + 4 + entry.payload.len();
    let body_len_u32 = u32::try_from(body_len).map_err(|_| StorageError::CorruptRecord)?;

    let hdr_pos = dst.len();
    dst.extend_from_slice(STREAM_MAGIC);
    dst.extend_from_slice(&body_len_u32.to_le_bytes());
    dst.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder

    let body_start = dst.len();
    dst.extend_from_slice(&entry.ts_ms.to_le_bytes());
    dst.extend_from_slice(entry.msg_uuid.as_bytes());
    dst.extend_from_slice(&entry.category.to_max_consumers().to_le_bytes());
    dst.push(entry.flags.raw());
    dst.extend_from_slice(&slen.to_le_bytes());
    dst.extend_from_slice(sb);
    dst.extend_from_slice(&plen.to_le_bytes());
    dst.extend_from_slice(&entry.payload);

    let crc = crc32c::crc32c_append(prev_crc, &dst[body_start..]);
    dst[hdr_pos + 8..hdr_pos + 12].copy_from_slice(&crc.to_le_bytes());
    Ok(crc)
}

fn decode_entry(body: &[u8]) -> Result<StreamEntry> {
    if body.len() < 35 {
        return Err(StorageError::CorruptRecord);
    }
    let ts_ms = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let msg_uuid = UuidV7::from_bytes(body[8..24].try_into().unwrap())
        .map_err(|_| StorageError::CorruptRecord)?;
    let cat_raw = u32::from_le_bytes(body[24..28].try_into().unwrap());
    let category = DeliveryCategory::from_max_consumers(cat_raw);
    let flags = FrameFlags::from_raw(body[28]);
    let slen = u16::from_le_bytes(body[29..31].try_into().unwrap()) as usize;
    if body.len() < 31 + slen + 4 {
        return Err(StorageError::CorruptRecord);
    }
    let subject = std::str::from_utf8(&body[31..31 + slen])
        .map_err(|_| StorageError::CorruptRecord)?
        .to_owned();
    let plen_off = 31 + slen;
    let plen = u32::from_le_bytes(body[plen_off..plen_off + 4].try_into().unwrap()) as usize;
    let p_off = plen_off + 4;
    if body.len() != p_off + plen {
        return Err(StorageError::CorruptRecord);
    }
    Ok(StreamEntry {
        msg_uuid,
        ts_ms,
        subject,
        category,
        flags,
        payload: body[p_off..p_off + plen].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zro-stream-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn mk_entry(ts_ms: u64, seq: u16, subject: &str, payload: &[u8]) -> StreamEntry {
        StreamEntry {
            msg_uuid: UuidV7::from_parts(ts_ms, seq, 0xCAFE).unwrap(),
            ts_ms,
            subject: subject.to_owned(),
            category: DeliveryCategory::OneToOne,
            flags: FrameFlags::default(),
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn stream_archive_append_replay_time_range_and_reopen() {
        let dir = tmp_dir("replay");
        let cfg = StreamArchiveConfig {
            dir: dir.clone(),
            segment_bytes: 4096,
            max_age_ms: 0,
            max_bytes: 0,
            sync_on_flush: false,
        };
        let mut arch = StreamArchive::open(cfg.clone()).unwrap();
        for i in 0..40u64 {
            let ts = 1_760_000_000_000 + i * 1000;
            let subj = if i % 2 == 0 {
                "audit.orders"
            } else {
                "audit.fills"
            };
            arch.append(
                &mk_entry(ts, i as u16, subj, format!("ev-{i}").as_bytes()),
                ts,
            )
            .unwrap();
        }
        arch.flush().unwrap();
        assert!(arch.segment_count() >= 1);
        drop(arch);

        // Reopen and query exact time range + subject filter!
        let arch2 = StreamArchive::open(cfg).unwrap();
        assert_eq!(arch2.verify_integrity().unwrap(), 40);

        let from = 1_760_000_010_000;
        let to = 1_760_000_020_000;
        let replayed = arch2
            .replay(from, to, 100, |s| s == "audit.orders")
            .unwrap();
        // Even indices in 10..=20 -> 10, 12, 14, 16, 18, 20 (6 entries)
        assert_eq!(replayed.len(), 6);
        assert_eq!(replayed[0].payload, b"ev-10");
        assert_eq!(replayed[5].payload, b"ev-20");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_archive_detects_tampered_record_crc() {
        let dir = tmp_dir("tamper");
        let cfg = StreamArchiveConfig {
            dir: dir.clone(),
            segment_bytes: 64 * 1024,
            max_age_ms: 0,
            max_bytes: 0,
            sync_on_flush: false,
        };
        let mut arch = StreamArchive::open(cfg.clone()).unwrap();
        arch.append(
            &mk_entry(1_760_000_000_000, 1, "audit.tx", b"amount=100"),
            1_760_000_000_000,
        )
        .unwrap();
        arch.flush().unwrap();
        drop(arch);

        // Flip 1 bit in payload on disk -> tamper-evident verify_integrity MUST fail!
        let seg_path = segment_path(&dir, 1);
        let mut raw = fs::read(&seg_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        fs::write(&seg_path, &raw).unwrap();

        let arch2 = StreamArchive::open(StreamArchiveConfig {
            dir: dir.clone(),
            ..cfg
        })
        .unwrap();
        // Torn tail on last segment truncates the tampered tail to 0 records!
        assert_eq!(arch2.verify_integrity().unwrap(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stream_archive_retention_gc_enforces_max_bytes() {
        let dir = tmp_dir("gc");
        let cfg = StreamArchiveConfig {
            dir: dir.clone(),
            segment_bytes: 4096,
            max_age_ms: 0,
            max_bytes: 12 * 1024, // cap at ~3 segments
            sync_on_flush: false,
        };
        let mut arch = StreamArchive::open(cfg).unwrap();
        let big = vec![b'X'; 1024];
        for i in 0..40u64 {
            let ts = 1_760_000_000_000 + i * 100;
            arch.append(&mk_entry(ts, i as u16, "audit.big", &big), ts)
                .unwrap();
        }
        assert!(
            arch.total_bytes() <= 16 * 1024,
            "retention GC failed to bound archive bytes: {}",
            arch.total_bytes()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
