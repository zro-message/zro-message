//! Durable, CRC32C-verified, fsync-backed persistence for Multi-Raft hard state,
//! log entries, commit index, and state-machine snapshots.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use crate::topology::{NodeId, PartitionId};
use crate::wire::LogEntryWire;

const WAL_MAGIC: [u8; 4] = *b"ZRFT";
const SNAP_MAGIC: [u8; 4] = *b"ZSNP";
const WAL_HDR_LEN: usize = 13; // magic(4) + type(1) + len(4) + crc(4)
const SNAP_HDR_LEN: usize = 28; // magic(4) + index(8) + term(8) + len(4) + crc(4)

const REC_HARD_STATE: u8 = 1;
const REC_LOG_APPEND: u8 = 2;
const REC_LOG_TRUNCATE: u8 = 3;
const REC_COMMIT_ADVANCE: u8 = 4;
const REC_SNAPSHOT_META: u8 = 5;

const DEFAULT_SEGMENT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WAL_RECORD_LEN: usize = 16 * 1024 * 1024;
const MAX_SNAPSHOT_FILE_LEN: usize = 64 * 1024 * 1024;

/// Opaque state-machine snapshot for a single Raft partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftSnapshot {
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub data: Vec<u8>,
}

/// Durable mutation emitted by `PartitionRaft` that MUST be persisted before
/// replying to RPCs or counting self in quorum.
#[derive(Debug, Clone)]
pub(crate) enum PersistOp {
    HardState {
        partition_id: PartitionId,
        current_term: u64,
        voted_for: Option<NodeId>,
    },
    LogTruncate {
        partition_id: PartitionId,
        from_index: u64,
    },
    LogAppend {
        partition_id: PartitionId,
        entry: LogEntryWire,
    },
    CommitAdvance {
        partition_id: PartitionId,
        commit_index: u64,
    },
    InstallSnapshot {
        partition_id: PartitionId,
        snapshot: RaftSnapshot,
    },
}

/// Reconstructed durable state for one partition loaded on node startup.
#[derive(Debug, Clone)]
pub(crate) struct RecoveredPartitionState {
    pub partition_id: PartitionId,
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub commit_index: u64,
    pub snapshot: Option<RaftSnapshot>,
    pub log: Vec<LogEntryWire>,
}

impl RecoveredPartitionState {
    pub(crate) fn empty(partition_id: PartitionId) -> Self {
        Self {
            partition_id,
            current_term: 0,
            voted_for: None,
            commit_index: 0,
            snapshot: None,
            log: Vec::new(),
        }
    }

    pub(crate) fn snapshot_index(&self) -> u64 {
        self.snapshot
            .as_ref()
            .map(|s| s.last_included_index)
            .unwrap_or(0)
    }

    pub(crate) fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or_else(|| self.snapshot_index())
    }
}

pub(crate) struct CompactPartitionView<'a> {
    pub partition_id: PartitionId,
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
    pub commit_index: u64,
    pub snapshot_index: u64,
    pub entries: &'a [LogEntryWire],
}

pub(crate) struct RaftStore {
    dir: PathBuf,
    sync_on_commit: bool,
    segment_bytes: u64,
    active_seg_id: u64,
    active_file: File,
    active_size: u64,
    write_buf: Vec<u8>,
    /// Set when a failed write could not be rolled back to `active_size`; every subsequent
    /// operation then fails so the Multi-Raft engine halts instead of journaling onto a
    /// corrupt tail (rt#1 / rt#21).
    poisoned: Option<String>,
    /// Test-only countdown of injected `apply_and_sync` failures (rt#1/rt#21 regression tests).
    #[cfg(test)]
    fail_writes: Arc<AtomicU64>,
    /// Test-only countdown of injected `compact_wal` failures (rt#21 regression tests).
    #[cfg(test)]
    fail_compact_wal: Arc<AtomicU64>,
}

impl RaftStore {
    /// Open or create `<dir>`, load all partition snapshots and replay all CRC-verified
    /// Raft WAL segments, truncating any torn tail record cleanly.
    pub(crate) fn open(
        dir: PathBuf,
        num_partitions: u16,
        sync_on_commit: bool,
    ) -> io::Result<(Self, Vec<RecoveredPartitionState>)> {
        fs::create_dir_all(&dir)?;
        // Remove `.tmp` files orphaned by a crash mid-compact / mid-snapshot (rt#11 disk hygiene).
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.file_name().to_string_lossy().ends_with(".tmp")
                && let Err(e) = fs::remove_file(entry.path())
            {
                return Err(e);
            }
        }

        let mut states: Vec<RecoveredPartitionState> = (0..num_partitions)
            .map(RecoveredPartitionState::empty)
            .collect();

        // 1. Load persisted snapshots per partition first.
        for pid in 0..num_partitions {
            let snap_path = snapshot_path(&dir, pid);
            if snap_path.exists() {
                let snap = read_snapshot_file(&snap_path)?;
                states[pid as usize].commit_index = snap.last_included_index;
                states[pid as usize].snapshot = Some(snap);
            }
        }

        // 2. Discover and sort all `raft-*.log` segments.
        let mut segments = list_segments(&dir)?;
        segments.sort_unstable_by_key(|(id, _)| *id);

        // 3. Replay all segments in order.
        for (idx, (_seg_id, path)) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            let raw = fs::read(path)?;
            let valid_len = replay_segment_bytes(&raw, &mut states)?;
            if valid_len < raw.len() {
                if is_last {
                    // Cleanly truncate torn tail on the newest segment.
                    let f = OpenOptions::new().write(true).open(path)?;
                    f.set_len(valid_len as u64)?;
                    if sync_on_commit {
                        f.sync_data()?;
                    }
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("corrupt non-tail raft segment {}", path.display()),
                    ));
                }
            }
        }

        // Clamp commit_index to last_log_index for safety.
        for st in &mut states {
            let max_idx = st.last_log_index();
            if st.commit_index > max_idx {
                st.commit_index = max_idx;
            }
        }

        // 4. Open active segment for appending (or create segment 1).
        let (active_seg_id, active_path) = if let Some((id, p)) = segments.last() {
            (*id, p.clone())
        } else {
            (1, segment_path(&dir, 1))
        };

        let mut active_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&active_path)?;
        let active_size = active_file.seek(SeekFrom::End(0))?;

        Ok((
            Self {
                dir,
                sync_on_commit,
                segment_bytes: DEFAULT_SEGMENT_BYTES,
                active_seg_id,
                active_file,
                active_size,
                write_buf: Vec::with_capacity(64 * 1024),
                poisoned: None,
                #[cfg(test)]
                fail_writes: Arc::new(AtomicU64::new(0)),
                #[cfg(test)]
                fail_compact_wal: Arc::new(AtomicU64::new(0)),
            },
            states,
        ))
    }

    /// Test-only handle for injecting a counted number of `apply_and_sync` failures.
    #[cfg(test)]
    pub(crate) fn fail_writes_hook(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.fail_writes)
    }

    /// Test-only handle for injecting a counted number of `compact_wal` failures.
    #[cfg(test)]
    pub(crate) fn fail_compact_wal_hook(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.fail_compact_wal)
    }

    /// Persist a batch of Raft operations durably (`fsync` when `sync_on_commit` is true).
    ///
    /// On write failure the active segment is rolled back to `active_size` (the last
    /// durably-known end) so a torn partial write never strands subsequently retried
    /// records behind unreadable bytes; callers MUST re-queue the ops and retry (rt#1/rt#21).
    pub(crate) fn apply_and_sync(&mut self, ops: &[PersistOp]) -> io::Result<()> {
        #[cfg(test)]
        {
            let remaining = self.fail_writes.load(Ordering::Relaxed);
            if remaining > 0 {
                self.fail_writes.store(remaining - 1, Ordering::Relaxed);
                return Err(io::Error::other("injected raft wal write failure"));
            }
        }
        if let Some(ref msg) = self.poisoned {
            return Err(io::Error::other(msg.clone()));
        }
        if ops.is_empty() {
            return Ok(());
        }

        self.write_buf.clear();
        for op in ops {
            match op {
                PersistOp::HardState {
                    partition_id,
                    current_term,
                    voted_for,
                } => {
                    let mut payload = [0u8; 14];
                    payload[0..2].copy_from_slice(&partition_id.to_le_bytes());
                    payload[2..10].copy_from_slice(&current_term.to_le_bytes());
                    payload[10..14].copy_from_slice(&voted_for.unwrap_or(0).to_le_bytes());
                    encode_wal_record(REC_HARD_STATE, &payload, &mut self.write_buf);
                }
                PersistOp::LogTruncate {
                    partition_id,
                    from_index,
                } => {
                    let mut payload = [0u8; 10];
                    payload[0..2].copy_from_slice(&partition_id.to_le_bytes());
                    payload[2..10].copy_from_slice(&from_index.to_le_bytes());
                    encode_wal_record(REC_LOG_TRUNCATE, &payload, &mut self.write_buf);
                }
                PersistOp::LogAppend {
                    partition_id,
                    entry,
                } => {
                    let mut payload = Vec::with_capacity(22 + entry.data.len());
                    payload.extend_from_slice(&partition_id.to_le_bytes());
                    payload.extend_from_slice(&entry.index.to_le_bytes());
                    payload.extend_from_slice(&entry.term.to_le_bytes());
                    payload.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
                    payload.extend_from_slice(&entry.data);
                    encode_wal_record(REC_LOG_APPEND, &payload, &mut self.write_buf);
                }
                PersistOp::CommitAdvance {
                    partition_id,
                    commit_index,
                } => {
                    let mut payload = [0u8; 10];
                    payload[0..2].copy_from_slice(&partition_id.to_le_bytes());
                    payload[2..10].copy_from_slice(&commit_index.to_le_bytes());
                    encode_wal_record(REC_COMMIT_ADVANCE, &payload, &mut self.write_buf);
                }
                PersistOp::InstallSnapshot {
                    partition_id,
                    snapshot,
                } => {
                    write_snapshot_file_atomic(
                        &self.dir,
                        *partition_id,
                        snapshot,
                        self.sync_on_commit,
                    )?;
                    let mut payload = [0u8; 18];
                    payload[0..2].copy_from_slice(&partition_id.to_le_bytes());
                    payload[2..10].copy_from_slice(&snapshot.last_included_index.to_le_bytes());
                    payload[10..18].copy_from_slice(&snapshot.last_included_term.to_le_bytes());
                    encode_wal_record(REC_SNAPSHOT_META, &payload, &mut self.write_buf);
                }
            }
        }

        if !self.write_buf.is_empty() {
            if let Err(e) = self.active_file.write_all(&self.write_buf) {
                // Roll the segment back to the last durably-known end. Without this, the
                // retried batch would be appended after a torn record and silently lost by
                // recovery's torn-tail truncation (rt#1 / rt#21).
                if self.active_file.set_len(self.active_size).is_err()
                    || self
                        .active_file
                        .seek(SeekFrom::Start(self.active_size))
                        .is_err()
                {
                    self.poisoned = Some("raft wal rollback after write failure failed".into());
                }
                return Err(e);
            }
            self.active_size += self.write_buf.len() as u64;
            if self.sync_on_commit {
                self.active_file.sync_data()?;
            }
            if self.active_size >= self.segment_bytes {
                self.rotate_segment()?;
            }
        }
        Ok(())
    }

    /// Rewrite all active partition states into a fresh compacted WAL segment and remove
    /// older segments, bounding on-disk Raft WAL growth after snapshots.
    pub(crate) fn compact_wal(
        &mut self,
        partitions: &[CompactPartitionView<'_>],
    ) -> io::Result<()> {
        #[cfg(test)]
        {
            let remaining = self.fail_compact_wal.load(Ordering::Relaxed);
            if remaining > 0 {
                self.fail_compact_wal
                    .store(remaining - 1, Ordering::Relaxed);
                return Err(io::Error::other("injected compact_wal failure"));
            }
        }
        if let Some(ref msg) = self.poisoned {
            return Err(io::Error::other(msg.clone()));
        }
        let next_id = self.active_seg_id + 1;
        let tmp_path = self.dir.join(format!("raft-{next_id:08}.log.tmp"));
        let final_path = segment_path(&self.dir, next_id);

        let mut buf = Vec::with_capacity(64 * 1024);
        for view in partitions {
            let pid = view.partition_id;
            let mut hs = [0u8; 14];
            hs[0..2].copy_from_slice(&pid.to_le_bytes());
            hs[2..10].copy_from_slice(&view.current_term.to_le_bytes());
            hs[10..14].copy_from_slice(&view.voted_for.unwrap_or(0).to_le_bytes());
            encode_wal_record(REC_HARD_STATE, &hs, &mut buf);

            let mut trunc = [0u8; 10];
            trunc[0..2].copy_from_slice(&pid.to_le_bytes());
            trunc[2..10].copy_from_slice(&(view.snapshot_index + 1).to_le_bytes());
            encode_wal_record(REC_LOG_TRUNCATE, &trunc, &mut buf);

            for e in view.entries {
                let mut payload = Vec::with_capacity(22 + e.data.len());
                payload.extend_from_slice(&pid.to_le_bytes());
                payload.extend_from_slice(&e.index.to_le_bytes());
                payload.extend_from_slice(&e.term.to_le_bytes());
                payload.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
                payload.extend_from_slice(&e.data);
                encode_wal_record(REC_LOG_APPEND, &payload, &mut buf);
            }

            if view.commit_index > 0 {
                let mut ca = [0u8; 10];
                ca[0..2].copy_from_slice(&pid.to_le_bytes());
                ca[2..10].copy_from_slice(&view.commit_index.to_le_bytes());
                encode_wal_record(REC_COMMIT_ADVANCE, &ca, &mut buf);
            }
        }

        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            f.write_all(&buf)?;
            if self.sync_on_commit {
                f.sync_all()?;
            }
        }
        fs::rename(&tmp_path, &final_path)?;
        if self.sync_on_commit {
            sync_dir(&self.dir)?;
        }

        let old_segments = list_segments(&self.dir)?;
        let mut new_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&final_path)?;
        let new_size = new_file.seek(SeekFrom::End(0))?;
        self.active_seg_id = next_id;
        self.active_file = new_file;
        self.active_size = new_size;

        for (seg_id, path) in old_segments {
            if seg_id < next_id {
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }

    fn rotate_segment(&mut self) -> io::Result<()> {
        let next_id = self.active_seg_id + 1;
        let path = segment_path(&self.dir, next_id);
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        if self.sync_on_commit {
            sync_dir(&self.dir)?;
        }
        self.active_seg_id = next_id;
        self.active_file = file;
        self.active_size = 0;
        Ok(())
    }
}

fn segment_path(dir: &Path, seg_id: u64) -> PathBuf {
    dir.join(format!("raft-{seg_id:08}.log"))
}

fn snapshot_path(dir: &Path, pid: PartitionId) -> PathBuf {
    dir.join(format!("snap-p{pid:04}.bin"))
}

fn list_segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if let Some(rest) = s.strip_prefix("raft-").and_then(|r| r.strip_suffix(".log"))
            && let Ok(id) = rest.parse::<u64>()
        {
            out.push((id, entry.path()));
        }
    }
    Ok(out)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let f = File::open(dir)?;
        f.sync_all()
    }
    // Windows refuses to open a directory as a plain file (`ERROR_ACCESS_DENIED`); the file's
    // own `sync_all` already provides the durability, matching `zro_storage::wal::sync_dir`.
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

fn encode_wal_record(rec_type: u8, payload: &[u8], dst: &mut Vec<u8>) {
    let len = payload.len() as u32;
    let mut crc = crc32c::crc32c(&[rec_type]);
    crc = crc32c::crc32c_append(crc, &len.to_le_bytes());
    crc = crc32c::crc32c_append(crc, payload);

    dst.extend_from_slice(&WAL_MAGIC);
    dst.push(rec_type);
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(&crc.to_le_bytes());
    dst.extend_from_slice(payload);
}

fn replay_segment_bytes(raw: &[u8], states: &mut [RecoveredPartitionState]) -> io::Result<usize> {
    let mut pos = 0usize;
    while pos + WAL_HDR_LEN <= raw.len() {
        if raw[pos..pos + 4] != WAL_MAGIC {
            break;
        }
        let rec_type = raw[pos + 4];
        let payload_len =
            u32::from_le_bytes([raw[pos + 5], raw[pos + 6], raw[pos + 7], raw[pos + 8]]) as usize;
        let stored_crc =
            u32::from_le_bytes([raw[pos + 9], raw[pos + 10], raw[pos + 11], raw[pos + 12]]);
        if payload_len > MAX_WAL_RECORD_LEN {
            break;
        }
        let Some(end) = pos
            .checked_add(WAL_HDR_LEN)
            .and_then(|p| p.checked_add(payload_len))
        else {
            break;
        };
        if end > raw.len() {
            break;
        }
        let payload = &raw[pos + WAL_HDR_LEN..end];
        let mut calc = crc32c::crc32c(&[rec_type]);
        calc = crc32c::crc32c_append(calc, &(payload_len as u32).to_le_bytes());
        calc = crc32c::crc32c_append(calc, payload);
        if calc != stored_crc {
            break;
        }

        apply_replayed_record(rec_type, payload, states);
        pos = end;
    }
    Ok(pos)
}

fn apply_replayed_record(rec_type: u8, p: &[u8], states: &mut [RecoveredPartitionState]) {
    match rec_type {
        REC_HARD_STATE => {
            if p.len() != 14 {
                return;
            }
            let pid = u16::from_le_bytes([p[0], p[1]]) as usize;
            let term = u64::from_le_bytes([p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]]);
            let vf = u32::from_le_bytes([p[10], p[11], p[12], p[13]]);
            if let Some(st) = states.get_mut(pid) {
                st.current_term = term;
                st.voted_for = if vf == 0 { None } else { Some(vf) };
            }
        }
        REC_LOG_TRUNCATE => {
            if p.len() != 10 {
                return;
            }
            let pid = u16::from_le_bytes([p[0], p[1]]) as usize;
            let from_index = u64::from_le_bytes([p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]]);
            if let Some(st) = states.get_mut(pid) {
                st.log.retain(|e| e.index < from_index);
            }
        }
        REC_LOG_APPEND => {
            if p.len() < 22 {
                return;
            }
            let pid = u16::from_le_bytes([p[0], p[1]]) as usize;
            let index = u64::from_le_bytes([p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]]);
            let term = u64::from_le_bytes([p[10], p[11], p[12], p[13], p[14], p[15], p[16], p[17]]);
            let dlen = u32::from_le_bytes([p[18], p[19], p[20], p[21]]) as usize;
            if p.len() != 22 + dlen || index == 0 {
                return;
            }
            if let Some(st) = states.get_mut(pid) {
                let snap_idx = st.snapshot_index();
                if index <= snap_idx {
                    return;
                }
                if let Some(last) = st.log.last()
                    && index <= last.index
                {
                    st.log.retain(|e| e.index < index);
                }
                let expected = st.last_log_index() + 1;
                if index == expected {
                    st.log.push(LogEntryWire {
                        index,
                        term,
                        data: p[22..22 + dlen].to_vec(),
                    });
                }
            }
        }
        REC_COMMIT_ADVANCE => {
            if p.len() != 10 {
                return;
            }
            let pid = u16::from_le_bytes([p[0], p[1]]) as usize;
            let commit_index = u64::from_le_bytes([p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]]);
            if let Some(st) = states.get_mut(pid) {
                st.commit_index = st.commit_index.max(commit_index);
            }
        }
        REC_SNAPSHOT_META => {
            if p.len() != 18 {
                return;
            }
            let pid = u16::from_le_bytes([p[0], p[1]]) as usize;
            let snap_idx = u64::from_le_bytes([p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]]);
            if let Some(st) = states.get_mut(pid) {
                st.log.retain(|e| e.index > snap_idx);
                st.commit_index = st.commit_index.max(snap_idx);
            }
        }
        _ => {}
    }
}

fn write_snapshot_file_atomic(
    dir: &Path,
    pid: PartitionId,
    snap: &RaftSnapshot,
    sync: bool,
) -> io::Result<()> {
    let tmp = dir.join(format!("snap-p{pid:04}.bin.tmp"));
    let final_path = snapshot_path(dir, pid);
    let dlen = snap.data.len() as u32;

    let mut crc = crc32c::crc32c(&snap.last_included_index.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &snap.last_included_term.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &dlen.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &snap.data);

    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(&SNAP_MAGIC)?;
        f.write_all(&snap.last_included_index.to_le_bytes())?;
        f.write_all(&snap.last_included_term.to_le_bytes())?;
        f.write_all(&dlen.to_le_bytes())?;
        f.write_all(&crc.to_le_bytes())?;
        f.write_all(&snap.data)?;
        if sync {
            f.sync_all()?;
        }
    }
    fs::rename(&tmp, &final_path)?;
    if sync {
        sync_dir(dir)?;
    }
    Ok(())
}

fn read_snapshot_file(path: &Path) -> io::Result<RaftSnapshot> {
    let raw = fs::read(path)?;
    if raw.len() < SNAP_HDR_LEN || raw.len() > MAX_SNAPSHOT_FILE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid snapshot file length",
        ));
    }
    if raw[0..4] != SNAP_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid snapshot magic",
        ));
    }
    let last_included_index = u64::from_le_bytes([
        raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
    ]);
    let last_included_term = u64::from_le_bytes([
        raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
    ]);
    let dlen = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
    let stored_crc = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
    if SNAP_HDR_LEN.checked_add(dlen) != Some(raw.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated snapshot payload",
        ));
    }
    let data = &raw[SNAP_HDR_LEN..];
    let mut crc = crc32c::crc32c(&last_included_index.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &last_included_term.to_le_bytes());
    crc = crc32c::crc32c_append(crc, &(dlen as u32).to_le_bytes());
    crc = crc32c::crc32c_append(crc, data);
    if crc != stored_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot crc mismatch",
        ));
    }
    Ok(RaftSnapshot {
        last_included_index,
        last_included_term,
        data: data.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zro-raft-store-{name}-{}-{}",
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
    fn hard_state_log_truncate_commit_and_snapshot_roundtrip() {
        let dir = temp_dir("roundtrip");
        {
            let (mut store, states) = RaftStore::open(dir.clone(), 2, true).unwrap();
            assert_eq!(states.len(), 2);
            assert_eq!(states[0].current_term, 0);

            store
                .apply_and_sync(&[
                    PersistOp::HardState {
                        partition_id: 0,
                        current_term: 5,
                        voted_for: Some(2),
                    },
                    PersistOp::LogAppend {
                        partition_id: 0,
                        entry: LogEntryWire {
                            index: 1,
                            term: 5,
                            data: b"alpha".to_vec(),
                        },
                    },
                    PersistOp::LogAppend {
                        partition_id: 0,
                        entry: LogEntryWire {
                            index: 2,
                            term: 5,
                            data: b"beta-bad".to_vec(),
                        },
                    },
                    PersistOp::LogTruncate {
                        partition_id: 0,
                        from_index: 2,
                    },
                    PersistOp::LogAppend {
                        partition_id: 0,
                        entry: LogEntryWire {
                            index: 2,
                            term: 6,
                            data: b"beta-good".to_vec(),
                        },
                    },
                    PersistOp::CommitAdvance {
                        partition_id: 0,
                        commit_index: 2,
                    },
                    PersistOp::InstallSnapshot {
                        partition_id: 1,
                        snapshot: RaftSnapshot {
                            last_included_index: 10,
                            last_included_term: 3,
                            data: b"snap-p1".to_vec(),
                        },
                    },
                ])
                .unwrap();
        }

        // Reopen and verify full recovery
        let (_store, recovered) = RaftStore::open(dir.clone(), 2, true).unwrap();
        assert_eq!(recovered[0].current_term, 5);
        assert_eq!(recovered[0].voted_for, Some(2));
        assert_eq!(recovered[0].commit_index, 2);
        assert_eq!(recovered[0].log.len(), 2);
        assert_eq!(recovered[0].log[0].data, b"alpha");
        assert_eq!(recovered[0].log[1].term, 6);
        assert_eq!(recovered[0].log[1].data, b"beta-good");

        assert_eq!(recovered[1].commit_index, 10);
        let snap = recovered[1].snapshot.as_ref().unwrap();
        assert_eq!(snap.last_included_index, 10);
        assert_eq!(snap.last_included_term, 3);
        assert_eq!(snap.data, b"snap-p1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_tail_is_truncated_cleanly_on_recovery() {
        let dir = temp_dir("torn");
        {
            let (mut store, _) = RaftStore::open(dir.clone(), 1, false).unwrap();
            store
                .apply_and_sync(&[PersistOp::HardState {
                    partition_id: 0,
                    current_term: 3,
                    voted_for: Some(1),
                }])
                .unwrap();
        }
        // Append garbage bytes simulating power loss mid-write
        let seg = segment_path(&dir, 1);
        let mut f = OpenOptions::new().append(true).open(&seg).unwrap();
        f.write_all(b"ZRFT\x01\x10\x00\x00\x00corrupt").unwrap();
        drop(f);

        let (mut store, recovered) = RaftStore::open(dir.clone(), 1, false).unwrap();
        assert_eq!(recovered[0].current_term, 3);
        assert_eq!(recovered[0].voted_for, Some(1));

        // Subsequent append after torn-tail truncation must persist cleanly
        store
            .apply_and_sync(&[PersistOp::HardState {
                partition_id: 0,
                current_term: 4,
                voted_for: Some(2),
            }])
            .unwrap();
        drop(store);

        let (_, recovered2) = RaftStore::open(dir.clone(), 1, false).unwrap();
        assert_eq!(recovered2[0].current_term, 4);
        assert_eq!(recovered2[0].voted_for, Some(2));

        let _ = fs::remove_dir_all(&dir);
    }
}
