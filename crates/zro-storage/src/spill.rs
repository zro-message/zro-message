use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::{Result, StorageError};

/// Minimum allowed `SpillConfig::max_bytes` (large enough for a framed entry header + payload).
pub const MIN_SPILL_MAX_BYTES: u64 = 64;

/// Configuration for a per-consumer [`SpillRing`] disk spillover file.
#[derive(Debug, Clone)]
pub struct SpillConfig {
    pub file_path: PathBuf,
    /// Hard disk cap per slow consumer (prevents a stalled consumer from exhausting NVMe space).
    /// Must be at least [`MIN_SPILL_MAX_BYTES`].
    pub max_bytes: u64,
}

/// Bounded per-slow-consumer FIFO disk spillover circular ring buffer.
///
/// When a consumer stops replenishing credits:
/// - Healthy peers keep receiving from RAM at `< 30 us` with zero head-of-line blocking.
/// - Slow consumer's frames spill into its private circular `SpillRing` file whose on-disk size
///   is strictly bounded by `max_bytes` even under continuous steady lag where the queue never
///   drains completely to zero.
/// - When the slow consumer sends `CREDIT` again, frames drain back in exact FIFO order;
///   once empty, the file resets to offset 0 and normal zero-copy RAM delivery resumes.
pub struct SpillRing {
    path: PathBuf,
    file: File,
    max_bytes: u64,
    read_pos: u64,
    write_pos: u64,
    used_bytes: u64,
    queued_frames: u64,
    dropped_frames: u64,
}

impl SpillRing {
    pub fn create(config: SpillConfig) -> Result<Self> {
        if config.max_bytes < MIN_SPILL_MAX_BYTES {
            return Err(StorageError::InvalidConfig(format!(
                "spill max_bytes ({}) must be >= {MIN_SPILL_MAX_BYTES}",
                config.max_bytes
            )));
        }

        if let Some(parent) = config.file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&config.file_path)?;

        Ok(Self {
            path: config.file_path,
            file,
            max_bytes: config.max_bytes,
            read_pos: 0,
            write_pos: 0,
            used_bytes: 0,
            queued_frames: 0,
            dropped_frames: 0,
        })
    }

    /// Remove any orphaned `.spill` files left behind in `dir` after an unclean crash (`kill -9`).
    ///
    /// Returns the number of removed orphan files. Returns `Ok(0)` if `dir` does not exist.
    pub fn cleanup_orphans(dir: &Path) -> Result<usize> {
        if !dir.exists() {
            return Ok(0);
        }
        let mut removed = 0usize;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("spill")
                && entry.file_type()?.is_file()
            {
                match fs::remove_file(&path) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(removed)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.queued_frames == 0
    }

    #[inline]
    pub fn queued_frames(&self) -> u64 {
        self.queued_frames
    }

    #[inline]
    pub fn queued_bytes(&self) -> u64 {
        self.used_bytes
    }

    #[inline]
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    #[inline]
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    /// Spill one pre-encoded wire frame `[len: u32][frame_bytes]` into the circular ring file.
    pub fn push_frame(&mut self, frame: &[u8]) -> Result<()> {
        let frame_len_u32 =
            u32::try_from(frame.len()).map_err(|_| StorageError::SpillQuotaExceeded {
                max_bytes: self.max_bytes,
            })?;
        let entry_bytes = 4u64 + frame_len_u32 as u64;
        if self.used_bytes.saturating_add(entry_bytes) > self.max_bytes {
            self.dropped_frames += 1;
            return Err(StorageError::SpillQuotaExceeded {
                max_bytes: self.max_bytes,
            });
        }

        let saved_write_pos = self.write_pos;
        let len_bytes = frame_len_u32.to_le_bytes();
        if let Err(e) = self
            .write_ring(&len_bytes)
            .and_then(|()| self.write_ring(frame))
        {
            self.write_pos = saved_write_pos;
            return Err(e.into());
        }

        self.used_bytes += entry_bytes;
        self.queued_frames += 1;
        Ok(())
    }

    /// Drain up to `max_frames` (respecting `byte_budget` credit) in FIFO order.
    /// Automatically rewinds and truncates the spill file to 0 once fully drained.
    pub fn pop_batch(
        &mut self,
        max_frames: usize,
        mut byte_budget: u64,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<usize> {
        if self.queued_frames == 0 || max_frames == 0 || byte_budget == 0 {
            return Ok(0);
        }

        let mut popped = 0usize;
        let mut len_buf = [0u8; 4];

        while popped < max_frames && self.queued_frames > 0 {
            if self.used_bytes < 4 {
                return Err(StorageError::CorruptRecord);
            }
            let after_len_pos = self.read_ring_at(self.read_pos, &mut len_buf)?;
            let flen = u32::from_le_bytes(len_buf) as usize;
            let entry_bytes = 4u64 + flen as u64;
            if entry_bytes > self.used_bytes {
                return Err(StorageError::CorruptRecord);
            }

            if (flen as u64) > byte_budget && popped > 0 {
                break;
            }

            let mut frame = vec![0u8; flen];
            let next_read_pos = self.read_ring_at(after_len_pos, &mut frame)?;

            self.read_pos = next_read_pos;
            self.used_bytes -= entry_bytes;
            self.queued_frames -= 1;
            byte_budget = byte_budget.saturating_sub(flen as u64);
            out.push(frame);
            popped += 1;
        }

        // Caught up! Reset file to 0 so disk space is reclaimed immediately.
        if self.queued_frames == 0 {
            self.read_pos = 0;
            self.write_pos = 0;
            self.used_bytes = 0;
            let _ = self.file.set_len(0);
        }

        Ok(popped)
    }

    fn write_ring(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let first_len = (self.max_bytes - self.write_pos).min(data.len() as u64) as usize;
        self.file.seek(SeekFrom::Start(self.write_pos))?;
        self.file.write_all(&data[..first_len])?;
        self.write_pos = (self.write_pos + first_len as u64) % self.max_bytes;

        if first_len < data.len() {
            let rem = &data[first_len..];
            self.file.seek(SeekFrom::Start(0))?;
            self.file.write_all(rem)?;
            self.write_pos = rem.len() as u64 % self.max_bytes;
        }
        Ok(())
    }

    fn read_ring_at(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<u64> {
        if buf.is_empty() {
            return Ok(pos);
        }
        let first_len = (self.max_bytes - pos).min(buf.len() as u64) as usize;
        self.file.seek(SeekFrom::Start(pos))?;
        self.file.read_exact(&mut buf[..first_len])?;
        let mut next_pos = (pos + first_len as u64) % self.max_bytes;

        if first_len < buf.len() {
            let rem = &mut buf[first_len..];
            self.file.seek(SeekFrom::Start(0))?;
            self.file.read_exact(rem)?;
            next_pos = rem.len() as u64 % self.max_bytes;
        }
        Ok(next_pos)
    }
}

impl Drop for SpillRing {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zro-spill-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn spill_ring_fifo_drain_and_quota_cap() {
        let dir = unique_tmp_dir("fifo");
        let path = dir.join("sub-1.spill");
        let mut ring = SpillRing::create(SpillConfig {
            file_path: path.clone(),
            max_bytes: 64 * 1024,
        })
        .unwrap();

        for i in 0..500u32 {
            let payload = format!("spilled-msg-{i:04}");
            ring.push_frame(payload.as_bytes()).unwrap();
        }
        assert_eq!(ring.queued_frames(), 500);

        let mut drained = Vec::new();
        let mut total = 0usize;
        while !ring.is_empty() {
            let n = ring.pop_batch(64, 1_000_000, &mut drained).unwrap();
            total += n;
        }
        assert_eq!(total, 500);
        assert_eq!(ring.queued_bytes(), 0);
        assert_eq!(drained[0], b"spilled-msg-0000");
        assert_eq!(drained[499], b"spilled-msg-0499");

        // Verify disk cap enforcement
        let big = vec![0x77u8; 32 * 1024];
        ring.push_frame(&big).unwrap();
        assert!(matches!(
            ring.push_frame(&big),
            Err(StorageError::SpillQuotaExceeded { .. })
        ));
        assert_eq!(ring.dropped_frames(), 1);

        drop(ring);
        assert!(!path.exists(), "spill file must unlink on drop");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_ring_strictly_bounded_under_continuous_steady_lag() {
        let dir = unique_tmp_dir("steady-lag");
        let path = dir.join("steady.spill");
        let max_bytes = 4 * 1024; // 4 KiB strict cap
        let mut ring = SpillRing::create(SpillConfig {
            file_path: path.clone(),
            max_bytes,
        })
        .unwrap();

        // Prime with 5 frames so queued_frames NEVER drops to 0 throughout the test!
        for i in 0..5u32 {
            let frame = format!("frame-{i:06}-{}", "X".repeat(120));
            ring.push_frame(frame.as_bytes()).unwrap();
        }

        let mut expected_pop = 0u32;
        let mut out = Vec::new();
        // Push and pop 2,000 frames (~280 KiB total throughput) through a 4 KiB ring
        // while keeping 5 frames constantly in lag.
        for i in 5..2_005u32 {
            let frame = format!("frame-{i:06}-{}", "X".repeat(120));
            ring.push_frame(frame.as_bytes()).unwrap();
            out.clear();
            let n = ring.pop_batch(1, 1024, &mut out).unwrap();
            assert_eq!(n, 1);
            let expected = format!("frame-{expected_pop:06}-{}", "X".repeat(120));
            assert_eq!(out[0], expected.as_bytes());
            expected_pop += 1;
            assert_eq!(ring.queued_frames(), 5);

            // On-disk file size must NEVER exceed max_bytes!
            let disk_len = fs::metadata(&path).unwrap().len();
            assert!(
                disk_len <= max_bytes,
                "disk file grew to {disk_len} > max_bytes ({max_bytes}) at iteration {i}"
            );
        }

        // Drain the final 5 frames and verify FIFO integrity
        out.clear();
        let n = ring.pop_batch(10, 1024 * 1024, &mut out).unwrap();
        assert_eq!(n, 5);
        for (idx, frame) in out.iter().enumerate() {
            let expected = format!("frame-{:06}-{}", expected_pop + idx as u32, "X".repeat(120));
            assert_eq!(frame.as_slice(), expected.as_bytes());
        }
        assert!(ring.is_empty());
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        drop(ring);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_ring_edge_cases_zero_budget_min_quota_and_orphans() {
        let dir = unique_tmp_dir("edges");

        // 1. Quota below MIN_SPILL_MAX_BYTES must return explicit InvalidConfig error
        let err = SpillRing::create(SpillConfig {
            file_path: dir.join("too-small.spill"),
            max_bytes: 0,
        })
        .err()
        .expect("max_bytes=0 must fail");
        assert!(matches!(err, StorageError::InvalidConfig(_)));

        // 2. Small valid quota (e.g. 512 bytes) is honored exactly (not silently overridden to 64 KiB)
        let path = dir.join("small.spill");
        let mut ring = SpillRing::create(SpillConfig {
            file_path: path.clone(),
            max_bytes: 512,
        })
        .unwrap();
        assert_eq!(ring.max_bytes(), 512);
        ring.push_frame(&[0xAB; 200]).unwrap();
        ring.push_frame(&[0xCD; 200]).unwrap();
        // 2 * 204 = 408 bytes used; another 204 bytes must fail quota (not succeed under 64 KiB!)
        assert!(matches!(
            ring.push_frame(&[0xEF; 200]),
            Err(StorageError::SpillQuotaExceeded { max_bytes: 512 })
        ));

        // 3. byte_budget == 0 must return 0 frames without popping!
        let mut out = Vec::new();
        assert_eq!(ring.pop_batch(10, 0, &mut out).unwrap(), 0);
        assert!(out.is_empty());
        assert_eq!(ring.queued_frames(), 2);

        drop(ring);

        // 4. cleanup_orphans removes stale .spill files and preserves non-.spill files
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("orphan-1.spill"), b"stale1").unwrap();
        fs::write(dir.join("orphan-2.spill"), b"stale2").unwrap();
        fs::write(dir.join("keep.wal"), b"important").unwrap();
        let removed = SpillRing::cleanup_orphans(&dir).unwrap();
        assert_eq!(removed, 2);
        assert!(!dir.join("orphan-1.spill").exists());
        assert!(!dir.join("orphan-2.spill").exists());
        assert!(dir.join("keep.wal").exists());

        // Non-existent dir returns Ok(0)
        assert_eq!(
            SpillRing::cleanup_orphans(&dir.join("does-not-exist")).unwrap(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_ring_accepts_bare_relative_filename() {
        // Construct a unique bare filename in current working dir (cleaned up by Drop)
        let bare = PathBuf::from(format!("zro-bare-spill-test-{}.spill", std::process::id()));
        let mut ring = SpillRing::create(SpillConfig {
            file_path: bare.clone(),
            max_bytes: 1024,
        })
        .unwrap();
        ring.push_frame(b"hello-bare").unwrap();
        let mut out = Vec::new();
        assert_eq!(ring.pop_batch(1, 1024, &mut out).unwrap(), 1);
        assert_eq!(out[0], b"hello-bare");
        drop(ring);
        assert!(!bare.exists());
    }
}
