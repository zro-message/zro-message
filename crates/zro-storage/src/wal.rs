use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use zro_mem::PAGE_SIZE;

use crate::{Result, StorageError, WalRecord};

const BLOCK_MAGIC: [u8; 4] = *b"ZWB1";
const BLOCK_HEADER_LEN: usize = 32;
/// Minimum encoded size of a single `WalRecord` (`[rec_len: u32][tag: u8]`).
const MIN_WAL_RECORD_BYTES: usize = 5;
/// Hard upper bound on in-memory `sparse_index` entries (~96 KiB RAM max).
const MAX_SPARSE_INDEX_ENTRIES: usize = 4096;
/// Default reusable buffer size for staging / aligned writes (64 KiB).
const DEFAULT_BUF_CAP: usize = 64 * 1024;
/// Threshold above which transient spike buffers shrink back to `DEFAULT_BUF_CAP`.
const SHRINK_THRESHOLD: usize = 1024 * 1024;

/// Configuration for a per-shard [`ShardWal`].
#[derive(Debug, Clone)]
pub struct WalConfig {
    /// Directory dedicated to this shard's segment files (`seg-00000001.wal`, ...).
    pub dir: PathBuf,
    /// Fixed pre-allocated segment size (rounded up to 4 KiB multiple; default 64 MiB).
    pub segment_bytes: u64,
    /// Attempt `O_DIRECT` on Linux to bypass OS page cache writeback stalls.
    pub use_direct_io: bool,
    /// Call `fdatasync` after every Adaptive Group Commit block flush.
    pub sync_on_commit: bool,
}

impl WalConfig {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            segment_bytes: 64 * 1024 * 1024,
            use_direct_io: true,
            sync_on_commit: true,
        }
    }
}

/// Statistics returned by [`ShardWal::open_and_recover`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryStats {
    pub segments_scanned: usize,
    pub blocks_recovered: u64,
    pub records_recovered: u64,
    pub torn_tail_truncated: bool,
    pub direct_io_active: bool,
}

/// Reusable 4096-byte page-aligned buffer for `O_DIRECT` block writes.
struct AlignedWriteBuf {
    ptr: NonNull<u8>,
    layout: Layout,
}

// SAFETY: `AlignedWriteBuf` exclusively owns its heap allocation with no interior sharing.
unsafe impl Send for AlignedWriteBuf {}

impl AlignedWriteBuf {
    fn try_new(min_cap: usize) -> Result<Self> {
        let clamped = min_cap.max(PAGE_SIZE);
        let size = clamped
            .checked_add(PAGE_SIZE - 1)
            .map(|v| v & !(PAGE_SIZE - 1))
            .ok_or_else(|| {
                StorageError::InvalidConfig(format!("aligned buffer size overflow: {min_cap}"))
            })?;
        let layout = Layout::from_size_align(size, PAGE_SIZE).map_err(|_| {
            StorageError::InvalidConfig(format!("invalid aligned buffer layout: {size}"))
        })?;
        // SAFETY: `size > 0` and `PAGE_SIZE` is a power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };
        Ok(Self { ptr, layout })
    }

    fn ensure_capacity(&mut self, needed: usize) -> Result<()> {
        if needed <= self.layout.size() {
            return Ok(());
        }
        // Double up to the next power of two if it doesn't overflow, otherwise align `needed` to PAGE_SIZE.
        let target = needed.checked_next_power_of_two().unwrap_or(needed);
        let next = AlignedWriteBuf::try_new(target)?;
        *self = next;
        Ok(())
    }

    fn maybe_shrink(&mut self, last_used: usize) {
        if self.layout.size() > SHRINK_THRESHOLD && last_used <= DEFAULT_BUF_CAP {
            if let Ok(shrunk) = AlignedWriteBuf::try_new(DEFAULT_BUF_CAP) {
                *self = shrunk;
            }
        }
    }

    #[inline]
    fn as_mut_slice(&mut self, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.layout.size());
        // SAFETY: `len <= self.layout.size()` and `self` has exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), len) }
    }
}

impl Drop for AlignedWriteBuf {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Sparse index entry tracking `(block_seq -> segment_id, file_offset)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparseIndexEntry {
    pub block_seq: u64,
    pub segment_id: u64,
    pub file_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SegmentMeta {
    seg_id: u64,
    first_block_seq: u64,
    last_block_seq: u64,
}

/// Single-shard, shared-nothing, 4096-byte aligned segmented WAL with **Adaptive Group Commit**.
///
/// Multiple records queued within the same event-loop tick are packed into one 4KB-aligned
/// CRC32C-protected block and flushed in a single `pwrite` + single `fdatasync`.
pub struct ShardWal {
    config: WalConfig,
    segment_bytes: u64,
    active_seg_id: u64,
    active_file: File,
    write_offset: u64,
    next_block_seq: u64,
    direct_io_active: bool,

    /// Staging buffer collecting records for the current Adaptive Group Commit batch.
    staged_bytes: Vec<u8>,
    staged_count: u32,
    aligned_buf: AlignedWriteBuf,
    sparse_index: Vec<SparseIndexEntry>,
    /// Ordered metadata of all on-disk segments (oldest to active).
    segments: Vec<SegmentMeta>,
}

impl ShardWal {
    /// Open (or create) a shard WAL directory, validate & replay all committed records in order,
    /// gracefully truncating any torn/unflushed tail block on the final segment caused by
    /// `kill -9` or power loss.
    ///
    /// Mid-log corruption in any non-final segment returns `Err(StorageError::CorruptWal { .. })`.
    pub fn open_and_recover<F>(config: WalConfig, mut on_record: F) -> Result<(Self, RecoveryStats)>
    where
        F: FnMut(WalRecord),
    {
        let dir_existed = config.dir.exists();
        fs::create_dir_all(&config.dir)?;
        if !dir_existed {
            sync_dir(&config.dir)?;
            if let Some(parent) = config.dir.parent()
                && !parent.as_os_str().is_empty()
            {
                // Best-effort sync of parent directory for the newly created WAL dir entry.
                let _ = sync_dir(parent);
            }
        }

        let min_seg = (PAGE_SIZE as u64) * 4;
        let raw_seg = config.segment_bytes.max(min_seg);
        let segment_bytes = raw_seg
            .checked_add(PAGE_SIZE as u64 - 1)
            .map(|v| v & !(PAGE_SIZE as u64 - 1))
            .ok_or_else(|| {
                StorageError::InvalidConfig(format!("segment_bytes overflow: {raw_seg}"))
            })?;

        let mut seg_ids = list_segment_ids(&config.dir)?;
        seg_ids.sort_unstable();

        let mut stats = RecoveryStats::default();
        let mut sparse_index = Vec::new();
        let mut segments = Vec::with_capacity(seg_ids.len().max(1));
        let mut last_block_seq = 0u64;
        let mut active_seg_id = 1u64;
        let mut write_offset = 0u64;
        let mut read_buf = Vec::new();

        for (seg_idx, &seg_id) in seg_ids.iter().enumerate() {
            let is_last_segment = seg_idx + 1 == seg_ids.len();
            stats.segments_scanned += 1;
            let path = segment_path(&config.dir, seg_id);
            let mut file = File::open(&path)?;
            let file_len = file.metadata()?.len();
            let mut offset = 0u64;
            let mut seg_first_seq = 0u64;
            let mut seg_last_seq = 0u64;

            while offset.saturating_add(BLOCK_HEADER_LEN as u64) <= file_len {
                file.seek(SeekFrom::Start(offset))?;
                let mut hdr = [0u8; BLOCK_HEADER_LEN];
                file.read_exact(&mut hdr)?;

                if hdr[0..4] == [0, 0, 0, 0] {
                    if hdr.iter().all(|&b| b == 0) {
                        // Clean pre-allocated zero region -> end of valid data in this segment.
                        break;
                    }
                    // Non-zero bytes inside a zero-magic header: torn write or corruption.
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: "partially zeroed block header in non-final segment".into(),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                if hdr[0..4] != BLOCK_MAGIC {
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: "invalid block magic in non-final segment".into(),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                let block_seq = u64::from_le_bytes(hdr[4..12].try_into().unwrap());
                let payload_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
                let expected_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
                let rec_count = u32::from_le_bytes(hdr[20..24].try_into().unwrap());

                let aligned_block_len = (BLOCK_HEADER_LEN as u64)
                    .checked_add(payload_len as u64)
                    .and_then(|v| v.checked_add(PAGE_SIZE as u64 - 1))
                    .map(|v| v & !(PAGE_SIZE as u64 - 1));

                let bad_header_reason: Option<&str> = if block_seq <= last_block_seq {
                    Some("non-increasing block_seq")
                } else if payload_len == 0 {
                    Some("zero payload_len")
                } else if aligned_block_len
                    .and_then(|len| offset.checked_add(len))
                    .is_none_or(|end| end > file_len)
                {
                    Some("block extends past end of segment file")
                } else {
                    None
                };

                if let Some(reason) = bad_header_reason {
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: reason.into(),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                let aligned_block_len = aligned_block_len.unwrap();

                // Cap record count against minimum possible encoded size before allocating.
                let max_possible_recs = payload_len / MIN_WAL_RECORD_BYTES;
                if rec_count == 0 || (rec_count as usize) > max_possible_recs {
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: format!(
                                "invalid rec_count {rec_count} for payload_len {payload_len}"
                            ),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                // Stream only this block's payload into the reusable read buffer.
                read_buf.resize(payload_len, 0);
                file.read_exact(&mut read_buf)?;

                let h1 = crc32c::crc32c(&hdr[0..16]);
                let h2 = crc32c::crc32c_append(h1, &hdr[20..BLOCK_HEADER_LEN]);
                let computed_crc = crc32c::crc32c_append(h2, &read_buf);
                if computed_crc != expected_crc {
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: format!(
                                "CRC32C mismatch (expected {expected_crc:#010x}, got {computed_crc:#010x})"
                            ),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                // Block CRC verified intact; decode all records inside.
                let mut rpos = 0usize;
                let mut decoded = 0u32;
                let mut block_valid = true;
                let mut recs = Vec::with_capacity(rec_count as usize);
                while rpos < read_buf.len() && decoded < rec_count {
                    match WalRecord::decode(&read_buf[rpos..]) {
                        Ok((rec, consumed)) => {
                            recs.push(rec);
                            rpos += consumed;
                            decoded += 1;
                        }
                        Err(_) => {
                            block_valid = false;
                            break;
                        }
                    }
                }
                if !block_valid || decoded != rec_count || rpos != read_buf.len() {
                    if !is_last_segment {
                        return Err(StorageError::CorruptWal {
                            segment_id: seg_id,
                            offset,
                            reason: "corrupt WAL record payload in non-final segment".into(),
                        });
                    }
                    stats.torn_tail_truncated = true;
                    break;
                }

                for rec in recs {
                    on_record(rec);
                    stats.records_recovered += 1;
                }
                push_sparse_index(
                    &mut sparse_index,
                    SparseIndexEntry {
                        block_seq,
                        segment_id: seg_id,
                        file_offset: offset,
                    },
                );
                if seg_first_seq == 0 {
                    seg_first_seq = block_seq;
                }
                seg_last_seq = block_seq;
                last_block_seq = block_seq;
                stats.blocks_recovered += 1;
                offset += aligned_block_len;
            }

            segments.push(SegmentMeta {
                seg_id,
                first_block_seq: seg_first_seq,
                last_block_seq: seg_last_seq,
            });
            active_seg_id = seg_id;
            write_offset = offset;
        }

        if segments.is_empty() {
            segments.push(SegmentMeta {
                seg_id: active_seg_id,
                first_block_seq: 0,
                last_block_seq: 0,
            });
        }

        // Open (or create) the active segment with O_DIRECT (falling back cleanly if unsupported).
        let seg_path = segment_path(&config.dir, active_seg_id);
        let (active_file, direct_io_active) =
            open_segment_file(&seg_path, segment_bytes, config.use_direct_io)?;
        stats.direct_io_active = direct_io_active;

        // If recovery truncated a torn tail block on the last segment, zero the ENTIRE remaining
        // extent from `write_offset` to the end of the file so no multi-page torn block bytes
        // survive to poison future recoveries.
        if stats.torn_tail_truncated {
            let file_len = active_file.metadata()?.len().max(segment_bytes);
            let zero_end = file_len
                .checked_add(PAGE_SIZE as u64 - 1)
                .map(|v| v & !(PAGE_SIZE as u64 - 1))
                .unwrap_or(file_len);
            if write_offset < zero_end {
                let mut zero_buf = AlignedWriteBuf::try_new(DEFAULT_BUF_CAP)?;
                let chunk_cap = DEFAULT_BUF_CAP as u64;
                let mut pos = write_offset;
                while pos < zero_end {
                    let to_zero = (zero_end - pos).min(chunk_cap) as usize;
                    pwrite_all_aligned(&active_file, zero_buf.as_mut_slice(to_zero), pos)?;
                    pos += to_zero as u64;
                }
                if config.sync_on_commit {
                    active_file.sync_data()?;
                }
            }
        }

        Ok((
            Self {
                config,
                segment_bytes,
                active_seg_id,
                active_file,
                write_offset,
                next_block_seq: last_block_seq + 1,
                direct_io_active,
                staged_bytes: Vec::with_capacity(DEFAULT_BUF_CAP),
                staged_count: 0,
                aligned_buf: AlignedWriteBuf::try_new(DEFAULT_BUF_CAP)?,
                sparse_index,
                segments,
            },
            stats,
        ))
    }

    #[inline]
    pub fn direct_io_active(&self) -> bool {
        self.direct_io_active
    }

    #[inline]
    pub fn has_staged(&self) -> bool {
        self.staged_count > 0
    }

    #[inline]
    pub fn staged_count(&self) -> u32 {
        self.staged_count
    }

    #[inline]
    pub fn staged_bytes_len(&self) -> usize {
        self.staged_bytes.len()
    }

    /// Maximum raw payload bytes that can fit into a single group-commit block for this WAL's
    /// configured `segment_bytes`.
    #[inline]
    pub fn max_batch_payload_bytes(&self) -> u64 {
        self.segment_bytes.saturating_sub(BLOCK_HEADER_LEN as u64)
    }

    /// Discard any currently staged (unflushed) records, e.g. after a failed flush.
    pub fn clear_staged(&mut self) {
        self.staged_bytes.clear();
        if self.staged_bytes.capacity() > SHRINK_THRESHOLD {
            self.staged_bytes.shrink_to(DEFAULT_BUF_CAP);
        }
        self.staged_count = 0;
    }

    /// Last durably committed block sequence number (`0` if no blocks have been committed yet).
    #[inline]
    pub fn current_block_seq(&self) -> u64 {
        self.next_block_seq.saturating_sub(1)
    }

    /// Number of WAL segment files currently managed on disk.
    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Delete all closed (non-active) WAL segments whose blocks are strictly older than
    /// `min_keep_seq` (i.e. `segment.last_block_seq < min_keep_seq`).
    ///
    /// The currently active segment is never deleted. Returns the number of deleted segments.
    pub fn delete_segments_before_seq(&mut self, min_keep_seq: u64) -> Result<usize> {
        let mut deleted = 0usize;
        let mut keep = Vec::with_capacity(self.segments.len());

        for seg in &self.segments {
            let can_delete = seg.seg_id != self.active_seg_id && seg.last_block_seq < min_keep_seq;
            if can_delete {
                let path = segment_path(&self.config.dir, seg.seg_id);
                match fs::remove_file(&path) {
                    Ok(()) => deleted += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => deleted += 1,
                    Err(e) => {
                        // Preserve remaining segments metadata accurately on partial failure.
                        keep.push(*seg);
                        self.segments = keep;
                        return Err(e.into());
                    }
                }
            } else {
                keep.push(*seg);
            }
        }

        if deleted > 0 {
            self.segments = keep;
            if let Some(min_seg_id) = self.segments.first().map(|s| s.seg_id) {
                self.sparse_index.retain(|e| e.segment_id >= min_seg_id);
            }
            if self.config.sync_on_commit {
                sync_dir(&self.config.dir)?;
            }
        }

        Ok(deleted)
    }

    #[inline]
    pub fn sparse_index(&self) -> &[SparseIndexEntry] {
        &self.sparse_index
    }

    /// Stage one record into the current Adaptive Group Commit batch (zero syscalls).
    #[inline]
    pub fn stage(&mut self, record: &WalRecord) {
        record.encode_into(&mut self.staged_bytes);
        self.staged_count += 1;
    }

    /// Flush all staged records as ONE 4096-byte aligned CRC32C-protected block
    /// using 1 `pwrite` + (optional) 1 `fdatasync`. Returns committed `block_seq`.
    ///
    /// On error (`BatchTooLarge`, `pwrite`, `sync_data`, or rotation I/O failure), in-memory
    /// sequence numbers, offsets, and staged records remain consistent (no sequence gap).
    pub fn flush_group_commit(&mut self) -> Result<Option<u64>> {
        if self.staged_count == 0 {
            return Ok(None);
        }

        let payload_len = self.staged_bytes.len();
        let payload_len_u32 =
            u32::try_from(payload_len).map_err(|_| StorageError::BatchTooLarge {
                aligned_bytes: payload_len as u64,
                segment_bytes: self.segment_bytes,
            })?;
        let aligned_len = BLOCK_HEADER_LEN
            .checked_add(payload_len)
            .and_then(|v| v.checked_add(PAGE_SIZE - 1))
            .map(|v| v & !(PAGE_SIZE - 1))
            .ok_or(StorageError::BatchTooLarge {
                aligned_bytes: u64::MAX,
                segment_bytes: self.segment_bytes,
            })?;

        if (aligned_len as u64) > self.segment_bytes {
            return Err(StorageError::BatchTooLarge {
                aligned_bytes: aligned_len as u64,
                segment_bytes: self.segment_bytes,
            });
        }

        // Rotate to next pre-allocated segment if this block exceeds remaining segment capacity.
        if self.write_offset + (aligned_len as u64) > self.segment_bytes {
            self.rotate_segment()?;
        }

        let block_seq = self.next_block_seq;

        self.aligned_buf.ensure_capacity(aligned_len)?;
        let buf = self.aligned_buf.as_mut_slice(aligned_len);

        // Write 32-byte block header
        buf[0..4].copy_from_slice(&BLOCK_MAGIC);
        buf[4..12].copy_from_slice(&block_seq.to_le_bytes());
        buf[12..16].copy_from_slice(&payload_len_u32.to_le_bytes());
        buf[16..20].copy_from_slice(&0u32.to_le_bytes());
        buf[20..24].copy_from_slice(&self.staged_count.to_le_bytes());
        buf[24..32].fill(0);

        // Copy staged records and zero-pad tail to 4096-byte boundary
        buf[BLOCK_HEADER_LEN..BLOCK_HEADER_LEN + payload_len].copy_from_slice(&self.staged_bytes);
        buf[BLOCK_HEADER_LEN + payload_len..aligned_len].fill(0);

        let h1 = crc32c::crc32c(&buf[0..16]);
        let h2 = crc32c::crc32c_append(h1, &buf[20..BLOCK_HEADER_LEN]);
        let crc = crc32c::crc32c_append(h2, &buf[BLOCK_HEADER_LEN..BLOCK_HEADER_LEN + payload_len]);
        buf[16..20].copy_from_slice(&crc.to_le_bytes());

        pwrite_all_aligned(&self.active_file, buf, self.write_offset)?;
        if self.config.sync_on_commit {
            self.active_file.sync_data()?;
        }

        // Only advance in-memory state after durable write + sync succeed.
        push_sparse_index(
            &mut self.sparse_index,
            SparseIndexEntry {
                block_seq,
                segment_id: self.active_seg_id,
                file_offset: self.write_offset,
            },
        );
        if let Some(meta) = self.segments.last_mut() {
            if meta.first_block_seq == 0 {
                meta.first_block_seq = block_seq;
            }
            meta.last_block_seq = block_seq;
        }
        self.next_block_seq = block_seq + 1;
        self.write_offset += aligned_len as u64;
        self.staged_bytes.clear();
        if self.staged_bytes.capacity() > SHRINK_THRESHOLD {
            self.staged_bytes.shrink_to(DEFAULT_BUF_CAP);
        }
        self.staged_count = 0;
        self.aligned_buf.maybe_shrink(aligned_len);

        Ok(Some(block_seq))
    }

    fn rotate_segment(&mut self) -> Result<()> {
        if self.config.sync_on_commit {
            self.active_file.sync_data()?;
        }
        let next_seg_id = self.active_seg_id + 1;
        let next_path = segment_path(&self.config.dir, next_seg_id);
        let (file, direct) =
            open_segment_file(&next_path, self.segment_bytes, self.config.use_direct_io)?;
        self.active_seg_id = next_seg_id;
        self.active_file = file;
        self.direct_io_active = direct;
        self.write_offset = 0;
        self.segments.push(SegmentMeta {
            seg_id: next_seg_id,
            first_block_seq: 0,
            last_block_seq: 0,
        });
        Ok(())
    }
}

fn push_sparse_index(index: &mut Vec<SparseIndexEntry>, entry: SparseIndexEntry) {
    if index.len() >= MAX_SPARSE_INDEX_ENTRIES {
        index.drain(..MAX_SPARSE_INDEX_ENTRIES / 2);
    }
    index.push(entry);
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("seg-{seg_id:08}.wal"))
}

fn list_segment_ids(dir: &Path) -> io::Result<Vec<u64>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix("seg-").and_then(|x| x.strip_suffix(".wal"))
            && let Ok(id) = rest.parse::<u64>()
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let d = File::open(dir)?;
        d.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn open_segment_file(
    path: &Path,
    segment_bytes: u64,
    try_direct: bool,
) -> io::Result<(File, bool)> {
    let existed = path.exists();

    #[cfg(target_os = "linux")]
    let (file, direct) = {
        use std::os::unix::fs::OpenOptionsExt;
        if try_direct {
            match OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .custom_flags(libc::O_DIRECT)
                .open(path)
            {
                Ok(f) => (f, true),
                // Fallback gracefully only when filesystem rejects O_DIRECT (e.g. tmpfs).
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) =>
                {
                    (
                        OpenOptions::new()
                            .create(true)
                            .truncate(false)
                            .read(true)
                            .write(true)
                            .open(path)?,
                        false,
                    )
                }
                Err(e) => return Err(e),
            }
        } else {
            (
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .read(true)
                    .write(true)
                    .open(path)?,
                false,
            )
        }
    };

    #[cfg(not(target_os = "linux"))]
    let (file, direct) = {
        let _ = try_direct;
        (
            OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?,
            false,
        )
    };

    // Pre-allocate full segment size to eliminate filesystem metadata/extent stalls on hot path.
    let mut allocated = false;
    if file.metadata()?.len() < segment_bytes {
        if let Err(e) = preallocate_segment(&file, segment_bytes) {
            drop(file);
            if !existed {
                let _ = fs::remove_file(path);
            }
            return Err(e);
        }
        allocated = true;
    }

    // Persist newly created/allocated segment inode, extents, and parent directory entry.
    if !existed || allocated {
        file.sync_all()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir(parent)?;
        }
    }

    Ok((file, direct))
}

fn preallocate_segment(file: &File, segment_bytes: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let off_len = libc::off_t::try_from(segment_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "segment_bytes exceeds off_t")
        })?;
        // SAFETY: `file` is an open writable FD and `off_len >= 0`.
        let ret = unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, off_len) };
        if ret != 0 {
            let err = io::Error::last_os_error();
            // Only fall back to `set_len` when filesystem does not support `fallocate`.
            // Surface `ENOSPC` and all other I/O errors immediately!
            if should_fallback_fallocate(err.raw_os_error()) {
                file.set_len(segment_bytes)?;
            } else {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        file.set_len(segment_bytes)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[inline]
fn should_fallback_fallocate(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL))
}

fn pwrite_all_aligned(file: &File, buf: &[u8], mut offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        let fd = file.as_raw_fd();
        let mut written = 0usize;
        while written < buf.len() {
            let slice = &buf[written..];
            // SAFETY: `fd` is valid and `slice` is readable for `slice.len()` bytes.
            let n = unsafe {
                libc::pwrite(
                    fd,
                    slice.as_ptr().cast(),
                    slice.len(),
                    offset as libc::off_t,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short pwrite"));
            }
            written += n as usize;
            offset += n as u64;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut written = 0usize;
        while written < buf.len() {
            let n = file.seek_write(&buf[written..], offset)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short seek_write"));
            }
            written += n;
            offset += n as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zro_proto::{DeliveryCategory, FrameFlags, UpdateMask, UuidV7};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zro-wal-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn mk_uuid(seq: u16) -> UuidV7 {
        UuidV7::from_parts(1_760_000_000_000 + seq as u64, seq, 0xDEAD_BEEF).unwrap()
    }

    #[test]
    fn wal_group_commit_rotation_and_torn_tail_crash_recovery() {
        let dir = tmp_dir("recovery");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 32 * 1024, // 32 KiB small segment to exercise multi-segment rotation
            use_direct_io: true,
            sync_on_commit: true,
        };

        let u1 = mk_uuid(1);
        let u2 = mk_uuid(2);
        {
            let (mut wal, stats) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
            assert_eq!(stats.records_recovered, 0);
            assert_eq!(wal.current_block_seq(), 0);
            assert_eq!(wal.segment_count(), 1);

            // Group Commit Batch 1: SubjectReg + Publish + Update + Cancel
            wal.stage(&WalRecord::SubjectReg {
                subject_id: 1,
                subject: "orders.created".into(),
            });
            wal.stage(&WalRecord::Publish {
                subject_id: 1,
                msg_uuid: u1,
                category: DeliveryCategory::MaxConsumers(3),
                flags: FrameFlags::EMPTY.with_priority(1),
                deliver_at_ms: 1_900_000_000_000,
                payload: vec![0xAA; 1024],
            });
            wal.stage(&WalRecord::Update {
                subject_id: 1,
                msg_uuid: u1,
                mask: UpdateMask::PAYLOAD | UpdateMask::DELIVER_AT,
                deliver_at_ms: 1_900_000_060_000,
                category: DeliveryCategory::MaxConsumers(3),
                priority: 1,
                payload: Some(b"updated-body".to_vec()),
            });
            wal.stage(&WalRecord::Cancel {
                subject_id: 1,
                msg_uuid: u2,
            });
            let seq1 = wal.flush_group_commit().unwrap().unwrap();
            assert_eq!(seq1, 1);

            // Force segment rotation with several 8KB commits
            for i in 0..6u16 {
                wal.stage(&WalRecord::Publish {
                    subject_id: 1,
                    msg_uuid: mk_uuid(10 + i),
                    category: DeliveryCategory::OneToOne,
                    flags: FrameFlags::EMPTY,
                    deliver_at_ms: 0,
                    payload: vec![i as u8; 8000],
                });
                wal.flush_group_commit().unwrap().unwrap();
            }
            assert!(wal.active_seg_id >= 2, "must have rotated segments");
            assert_eq!(wal.current_block_seq(), 7);

            // Simulate a torn/corrupted tail block written right after the last valid block
            let seg_path = segment_path(&dir, wal.active_seg_id);
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&seg_path)
                .unwrap();
            let mut junk = vec![0u8; PAGE_SIZE];
            junk[0..4].copy_from_slice(&BLOCK_MAGIC);
            junk[4..12].copy_from_slice(&999u64.to_le_bytes());
            junk[12..16].copy_from_slice(&500u32.to_le_bytes());
            junk[16..20].copy_from_slice(&0xBAD0_C0DEu32.to_le_bytes()); // invalid CRC
            pwrite_all_aligned(&f, &junk, wal.write_offset).unwrap();
            f.sync_data().unwrap();
        }

        // Re-open & recover: all 10 committed records must survive intact, torn tail truncated
        let mut recovered = Vec::new();
        let (mut wal2, stats2) = ShardWal::open_and_recover(cfg, |r| recovered.push(r)).unwrap();
        assert_eq!(recovered.len(), 10);
        assert_eq!(stats2.blocks_recovered, 7);
        assert!(stats2.torn_tail_truncated);
        assert!(stats2.segments_scanned >= 2);

        // Appending after recovery must continue seamlessly
        wal2.stage(&WalRecord::Ack { msg_uuid: u1 });
        let next_seq = wal2.flush_group_commit().unwrap().unwrap();
        assert_eq!(next_seq, 8);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_corrupt_middle_segment_returns_error() {
        let dir = tmp_dir("corrupt-middle");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 16 * 1024,
            use_direct_io: false,
            sync_on_commit: true,
        };

        {
            let (mut wal, _) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
            // Write enough 6 KiB records to span at least 2 segments
            for i in 0..5u16 {
                wal.stage(&WalRecord::Publish {
                    subject_id: 1,
                    msg_uuid: mk_uuid(i + 1),
                    category: DeliveryCategory::OneToOne,
                    flags: FrameFlags::EMPTY,
                    deliver_at_ms: 0,
                    payload: vec![0x55; 6000],
                });
                wal.flush_group_commit().unwrap().unwrap();
            }
            assert!(wal.segment_count() >= 2);

            // Corrupt a payload byte inside segment 1 (a non-final segment!)
            let seg1 = segment_path(&dir, 1);
            let mut data = fs::read(&seg1).unwrap();
            data[BLOCK_HEADER_LEN + 10] ^= 0xFF;
            fs::write(&seg1, &data).unwrap();
        }

        let err = ShardWal::open_and_recover(cfg, |_| {})
            .err()
            .expect("corrupt non-final segment must return Err");
        assert!(
            matches!(err, StorageError::CorruptWal { segment_id: 1, .. }),
            "expected CorruptWal for segment 1, got {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_multi_page_torn_tail_zeroes_full_extent() {
        let dir = tmp_dir("multipage-torn");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 32 * 1024,
            use_direct_io: false,
            sync_on_commit: true,
        };

        let torn_offset;
        {
            let (mut wal, _) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
            wal.stage(&WalRecord::Ack {
                msg_uuid: mk_uuid(1),
            });
            wal.flush_group_commit().unwrap().unwrap();
            torn_offset = wal.write_offset;
            assert_eq!(torn_offset, PAGE_SIZE as u64);

            // Write a 16 KiB (4-page) torn block with bad CRC at `torn_offset`,
            // placing non-zero garbage on pages 1, 2, 3 as well.
            let seg_path = segment_path(&dir, wal.active_seg_id);
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&seg_path)
                .unwrap();
            let mut junk = vec![0xEEu8; 4 * PAGE_SIZE];
            junk[0..4].copy_from_slice(&BLOCK_MAGIC);
            junk[4..12].copy_from_slice(&2u64.to_le_bytes());
            junk[12..16].copy_from_slice(&(14_000u32).to_le_bytes());
            junk[16..20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            pwrite_all_aligned(&f, &junk, torn_offset).unwrap();
            f.sync_data().unwrap();
        }

        let (wal2, stats) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
        assert!(stats.torn_tail_truncated);
        assert_eq!(stats.blocks_recovered, 1);
        assert_eq!(wal2.write_offset, torn_offset);

        // Verify EVERY byte from `torn_offset` to EOF is zeroed (not just the first 4 KiB page!)
        let data = fs::read(segment_path(&dir, wal2.active_seg_id)).unwrap();
        assert!(
            data[torn_offset as usize..].iter().all(|&b| b == 0),
            "all pages of multi-page torn tail must be zeroed"
        );

        drop(wal2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_gc_deletes_old_segments_and_bounds_sparse_index() {
        let dir = tmp_dir("gc");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 16 * 1024,
            use_direct_io: false,
            sync_on_commit: false,
        };

        let (mut wal, _) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
        // Write 10 blocks of 6 KiB each -> spans 5 segments (2 blocks per 16 KiB segment)
        for i in 0..10u16 {
            wal.stage(&WalRecord::Publish {
                subject_id: 1,
                msg_uuid: mk_uuid(i + 1),
                category: DeliveryCategory::OneToOne,
                flags: FrameFlags::EMPTY,
                deliver_at_ms: 0,
                payload: vec![i as u8; 6000],
            });
            wal.flush_group_commit().unwrap().unwrap();
        }
        assert_eq!(wal.current_block_seq(), 10);
        let before_segs = wal.segment_count();
        assert!(before_segs >= 4);

        // Delete all closed segments whose last_block_seq < 7
        let deleted = wal.delete_segments_before_seq(7).unwrap();
        assert!(deleted >= 2);
        assert_eq!(wal.segment_count(), before_segs - deleted);

        // Active segment must NEVER be deleted even if min_keep_seq > current_block_seq
        let deleted_more = wal.delete_segments_before_seq(u64::MAX).unwrap();
        assert_eq!(wal.segment_count(), 1);
        assert_eq!(deleted + deleted_more, before_segs - 1);

        // Re-open after GC must recover surviving active segment blocks cleanly
        let active_seq = wal.current_block_seq();
        drop(wal);
        let mut recovered = Vec::new();
        let (wal2, stats) = ShardWal::open_and_recover(cfg, |r| recovered.push(r)).unwrap();
        assert!(!recovered.is_empty());
        assert_eq!(wal2.current_block_seq(), active_seq);
        assert_eq!(stats.segments_scanned, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_batch_larger_than_segment_errors_cleanly_without_seq_gap() {
        let dir = tmp_dir("batch-too-large");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 16 * 1024,
            use_direct_io: false,
            sync_on_commit: false,
        };

        let (mut wal, _) = ShardWal::open_and_recover(cfg, |_| {}).unwrap();
        wal.stage(&WalRecord::Publish {
            subject_id: 1,
            msg_uuid: mk_uuid(1),
            category: DeliveryCategory::OneToOne,
            flags: FrameFlags::EMPTY,
            deliver_at_ms: 0,
            payload: vec![0xAA; 20 * 1024], // > 16 KiB segment!
        });
        let err = wal.flush_group_commit().unwrap_err();
        assert!(matches!(err, StorageError::BatchTooLarge { .. }));
        // No sequence gap, no rotation
        assert_eq!(wal.current_block_seq(), 0);
        assert_eq!(wal.segment_count(), 1);

        wal.clear_staged();
        wal.stage(&WalRecord::Ack {
            msg_uuid: mk_uuid(2),
        });
        let seq = wal.flush_group_commit().unwrap().unwrap();
        assert_eq!(seq, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_caps_malicious_rec_count_without_oom() {
        let dir = tmp_dir("rec-count-cap");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 16 * 1024,
            use_direct_io: false,
            sync_on_commit: false,
        };

        {
            let (wal, _) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
            // Craft a valid-CRC block with payload_len=16 but rec_count=u32::MAX
            let mut block = vec![0u8; PAGE_SIZE];
            block[0..4].copy_from_slice(&BLOCK_MAGIC);
            block[4..12].copy_from_slice(&1u64.to_le_bytes());
            block[12..16].copy_from_slice(&16u32.to_le_bytes());
            block[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
            let h1 = crc32c::crc32c(&block[0..16]);
            let h2 = crc32c::crc32c_append(h1, &block[20..BLOCK_HEADER_LEN]);
            let crc = crc32c::crc32c_append(h2, &block[BLOCK_HEADER_LEN..BLOCK_HEADER_LEN + 16]);
            block[16..20].copy_from_slice(&crc.to_le_bytes());

            pwrite_all_aligned(&wal.active_file, &block, 0).unwrap();
            wal.active_file.sync_data().unwrap();
        }

        // Must treat as torn tail on last segment rather than OOM-aborting
        let (_, stats) = ShardWal::open_and_recover(cfg, |_| {}).unwrap();
        assert!(stats.torn_tail_truncated);
        assert_eq!(stats.blocks_recovered, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aligned_write_buf_rejects_overflow_without_panic() {
        let mut buf = AlignedWriteBuf::try_new(PAGE_SIZE).unwrap();
        let err = buf.ensure_capacity(usize::MAX);
        assert!(err.is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fallocate_fallback_rejects_enospc() {
        assert!(!should_fallback_fallocate(Some(libc::ENOSPC)));
        assert!(!should_fallback_fallocate(Some(libc::EIO)));
        assert!(should_fallback_fallocate(Some(libc::EOPNOTSUPP)));
        assert!(should_fallback_fallocate(Some(libc::ENOSYS)));
        assert!(should_fallback_fallocate(Some(libc::EINVAL)));
    }

    #[test]
    fn wal_non_increasing_block_seq_is_rejected() {
        let dir = tmp_dir("non-increasing-seq");
        let cfg = WalConfig {
            dir: dir.clone(),
            segment_bytes: 16 * 1024,
            use_direct_io: false,
            sync_on_commit: false,
        };

        {
            let (mut wal, _) = ShardWal::open_and_recover(cfg.clone(), |_| {}).unwrap();
            wal.stage(&WalRecord::Ack {
                msg_uuid: mk_uuid(1),
            });
            wal.flush_group_commit().unwrap().unwrap();
            wal.stage(&WalRecord::Ack {
                msg_uuid: mk_uuid(2),
            });
            wal.flush_group_commit().unwrap().unwrap();

            // Overwrite block 2's sequence number with 1 (duplicate/non-increasing) and recompute CRC
            let seg_path = segment_path(&dir, wal.active_seg_id);
            let mut data = fs::read(&seg_path).unwrap();
            let off = PAGE_SIZE;
            data[off + 4..off + 12].copy_from_slice(&1u64.to_le_bytes());
            let payload_len =
                u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
            let h1 = crc32c::crc32c(&data[off..off + 16]);
            let h2 = crc32c::crc32c_append(h1, &data[off + 20..off + BLOCK_HEADER_LEN]);
            let crc = crc32c::crc32c_append(
                h2,
                &data[off + BLOCK_HEADER_LEN..off + BLOCK_HEADER_LEN + payload_len],
            );
            data[off + 16..off + 20].copy_from_slice(&crc.to_le_bytes());
            fs::write(&seg_path, &data).unwrap();
        }

        // On final segment, non-increasing block_seq is truncated as torn tail
        let mut recovered = Vec::new();
        let (_, stats) = ShardWal::open_and_recover(cfg, |r| recovered.push(r)).unwrap();
        assert!(stats.torn_tail_truncated);
        assert_eq!(stats.blocks_recovered, 1);
        assert_eq!(recovered.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_index_is_strictly_bounded() {
        let mut idx = Vec::new();
        for seq in 1..=(MAX_SPARSE_INDEX_ENTRIES as u64 * 3) {
            push_sparse_index(
                &mut idx,
                SparseIndexEntry {
                    block_seq: seq,
                    segment_id: 1,
                    file_offset: seq * PAGE_SIZE as u64,
                },
            );
            assert!(idx.len() <= MAX_SPARSE_INDEX_ENTRIES);
        }
    }
}
