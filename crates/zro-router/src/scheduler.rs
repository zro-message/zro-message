use std::cmp::Reverse;
use std::collections::BinaryHeap;

use zro_proto::UuidV7;

/// Lightweight handle stored in the Timing Wheel (32 bytes).
/// Actual payload lives in `ShardRouter::msg_index`, allowing `O(1)` lazy cancel/reschedule
/// via `generation` check without scanning wheel buckets!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledEntry {
    pub deliver_at_ms: u64,
    pub msg_uuid: UuidV7,
    pub generation: u32,
}

impl Ord for ScheduledEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at_ms
            .cmp(&other.deliver_at_ms)
            .then_with(|| self.msg_uuid.cmp(&other.msg_uuid))
    }
}

impl PartialOrd for ScheduledEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const L0_BITS: u32 = 8; // 256 slots x 1 ms = 256 ms
const L0_SIZE: usize = 1 << L0_BITS;
const L0_MASK: u64 = (L0_SIZE as u64) - 1;

const L1_BITS: u32 = 6; // 64 slots x 256 ms = 16.384 s
const L1_SIZE: usize = 1 << L1_BITS;
const L1_MASK: u64 = (L1_SIZE as u64) - 1;

const L2_BITS: u32 = 6; // 64 slots x 16.384 s = ~17.47 min
const L2_SIZE: usize = 1 << L2_BITS;
const L2_MASK: u64 = (L2_SIZE as u64) - 1;

const L3_BITS: u32 = 6; // 64 slots x 17.47 min = ~18.64 hours
const L3_SIZE: usize = 1 << L3_BITS;
const L3_MASK: u64 = (L3_SIZE as u64) - 1;

const MAX_WHEEL_SPAN_MS: u64 = 1 << (L0_BITS + L1_BITS + L2_BITS + L3_BITS); // ~18.64 hours

/// 4-Level Hierarchical Hashed Timing Wheel (`O(1)` insert & tick) with min-heap overflow
/// for long-horizon schedules (> 18.6 hours).
pub struct TimingWheel {
    cursor_ms: u64,
    count: usize,
    l0: Vec<Vec<ScheduledEntry>>,
    l1: Vec<Vec<ScheduledEntry>>,
    l2: Vec<Vec<ScheduledEntry>>,
    l3: Vec<Vec<ScheduledEntry>>,
    overflow: BinaryHeap<Reverse<ScheduledEntry>>,
}

impl TimingWheel {
    pub fn new(start_ms: u64) -> Self {
        Self {
            cursor_ms: start_ms,
            count: 0,
            l0: (0..L0_SIZE).map(|_| Vec::new()).collect(),
            l1: (0..L1_SIZE).map(|_| Vec::new()).collect(),
            l2: (0..L2_SIZE).map(|_| Vec::new()).collect(),
            l3: (0..L3_SIZE).map(|_| Vec::new()).collect(),
            overflow: BinaryHeap::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn cursor_ms(&self) -> u64 {
        self.cursor_ms
    }

    #[inline]
    pub fn overflow_len(&self) -> usize {
        self.overflow.len()
    }

    /// Clear all scheduled entries while keeping `cursor_ms` intact.
    pub fn clear(&mut self) {
        if self.count == 0 {
            return;
        }
        for wheel in [&mut self.l0, &mut self.l1, &mut self.l2, &mut self.l3] {
            for bucket in wheel.iter_mut() {
                bucket.clear();
            }
        }
        self.overflow.clear();
        self.count = 0;
    }

    /// Compact the wheel in place, keeping only entries for which `keep(&entry)` returns `true`.
    /// Used to purge stale cancelled/rescheduled entries and bound overflow heap growth.
    pub fn retain<F: FnMut(&ScheduledEntry) -> bool>(&mut self, mut keep: F) {
        let mut live = 0usize;
        for wheel in [&mut self.l0, &mut self.l1, &mut self.l2, &mut self.l3] {
            for bucket in wheel.iter_mut() {
                bucket.retain(|e| keep(e));
                live += bucket.len();
            }
        }
        if !self.overflow.is_empty() {
            let old = std::mem::take(&mut self.overflow);
            let kept: Vec<Reverse<ScheduledEntry>> =
                old.into_iter().filter(|Reverse(e)| keep(e)).collect();
            live += kept.len();
            self.overflow = BinaryHeap::from(kept);
        }
        self.count = live;
    }

    /// Schedule an entry in `O(1)` time (or `O(log N)` only if scheduled > 18.6 hours out).
    #[inline]
    pub fn schedule(&mut self, entry: ScheduledEntry) {
        self.count += 1;
        self.insert_internal(entry);
    }

    #[inline]
    fn insert_internal(&mut self, entry: ScheduledEntry) {
        // Past or immediate timestamps (`deliver_at_ms <= cursor_ms`) MUST go into the
        // current cursor slot so they fire immediately on the next `advance()` instead
        // of wrapping behind `cursor_ms` for up to 255ms.
        if entry.deliver_at_ms <= self.cursor_ms {
            let slot = (self.cursor_ms & L0_MASK) as usize;
            self.l0[slot].push(entry);
            return;
        }
        let delta = entry.deliver_at_ms - self.cursor_ms;
        if delta < L0_SIZE as u64 {
            let slot = (entry.deliver_at_ms & L0_MASK) as usize;
            self.l0[slot].push(entry);
        } else if delta < (1u64 << (L0_BITS + L1_BITS)) {
            let slot = ((entry.deliver_at_ms >> L0_BITS) & L1_MASK) as usize;
            self.l1[slot].push(entry);
        } else if delta < (1u64 << (L0_BITS + L1_BITS + L2_BITS)) {
            let slot = ((entry.deliver_at_ms >> (L0_BITS + L1_BITS)) & L2_MASK) as usize;
            self.l2[slot].push(entry);
        } else if delta < MAX_WHEEL_SPAN_MS {
            let slot = ((entry.deliver_at_ms >> (L0_BITS + L1_BITS + L2_BITS)) & L3_MASK) as usize;
            self.l3[slot].push(entry);
        } else {
            self.overflow.push(Reverse(entry));
        }
    }

    /// Advance the wheel clock to `now_ms` and return all entries with `deliver_at_ms <= now_ms`.
    pub fn advance(&mut self, now_ms: u64) -> Vec<ScheduledEntry> {
        let mut due = Vec::new();
        if self.count == 0 {
            if now_ms > self.cursor_ms {
                self.cursor_ms = now_ms;
            }
            return due;
        }
        if now_ms < self.cursor_ms {
            // Even if wall clock stepped backward, fire any past-due entries sitting in the
            // current cursor slot whose `deliver_at_ms <= now_ms`.
            let slot0 = (self.cursor_ms & L0_MASK) as usize;
            self.drain_l0_slot_due(slot0, now_ms, &mut due);
            return due;
        }

        // Fast jump if clock jumped far ahead (> 60s): advance cursor, drain due entries,
        // and re-bucket all remaining entries relative to the new cursor so none are trapped.
        if now_ms - self.cursor_ms > 60_000 {
            self.cursor_ms = now_ms;
            self.drain_and_rebucket_direct(now_ms, &mut due);
            return due;
        }

        while self.cursor_ms <= now_ms {
            let slot0 = (self.cursor_ms & L0_MASK) as usize;

            // Cascade higher levels on bucket boundary wrap
            if slot0 == 0 {
                let slot1 = ((self.cursor_ms >> L0_BITS) & L1_MASK) as usize;
                self.cascade_l1(slot1);
                if slot1 == 0 {
                    let slot2 = ((self.cursor_ms >> (L0_BITS + L1_BITS)) & L2_MASK) as usize;
                    self.cascade_l2(slot2);
                    if slot2 == 0 {
                        let slot3 =
                            ((self.cursor_ms >> (L0_BITS + L1_BITS + L2_BITS)) & L3_MASK) as usize;
                        self.cascade_l3(slot3);
                        self.cascade_overflow();
                    }
                }
            }

            self.drain_l0_slot_due(slot0, now_ms, &mut due);

            if self.cursor_ms == now_ms {
                break;
            }
            self.cursor_ms += 1;
        }

        // Also pull any overflow entries that became due
        while let Some(&Reverse(top)) = self.overflow.peek() {
            if top.deliver_at_ms <= now_ms {
                self.overflow.pop();
                self.count -= 1;
                due.push(top);
            } else {
                break;
            }
        }

        due
    }

    #[inline]
    fn drain_l0_slot_due(&mut self, slot0: usize, now_ms: u64, due: &mut Vec<ScheduledEntry>) {
        if self.l0[slot0].is_empty() {
            return;
        }
        let mut bucket = std::mem::take(&mut self.l0[slot0]);
        let mut i = 0;
        while i < bucket.len() {
            if bucket[i].deliver_at_ms <= now_ms {
                let item = bucket.swap_remove(i);
                self.count -= 1;
                due.push(item);
            } else {
                i += 1;
            }
        }
        self.l0[slot0] = bucket;
    }

    fn cascade_l1(&mut self, slot: usize) {
        if self.l1[slot].is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.l1[slot]);
        for e in items {
            self.insert_internal(e);
        }
    }

    fn cascade_l2(&mut self, slot: usize) {
        if self.l2[slot].is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.l2[slot]);
        for e in items {
            self.insert_internal(e);
        }
    }

    fn cascade_l3(&mut self, slot: usize) {
        if self.l3[slot].is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.l3[slot]);
        for e in items {
            self.insert_internal(e);
        }
    }

    fn cascade_overflow(&mut self) {
        let horizon = self.cursor_ms.saturating_add(MAX_WHEEL_SPAN_MS);
        while let Some(&Reverse(top)) = self.overflow.peek() {
            if top.deliver_at_ms < horizon {
                let Reverse(e) = self.overflow.pop().unwrap();
                self.insert_internal(e);
            } else {
                break;
            }
        }
    }

    fn drain_and_rebucket_direct(&mut self, now_ms: u64, due: &mut Vec<ScheduledEntry>) {
        let mut reinsert = Vec::new();
        for wheel in [&mut self.l0, &mut self.l1, &mut self.l2, &mut self.l3] {
            for bucket in wheel.iter_mut() {
                if bucket.is_empty() {
                    continue;
                }
                for e in bucket.drain(..) {
                    if e.deliver_at_ms <= now_ms {
                        self.count -= 1;
                        due.push(e);
                    } else {
                        reinsert.push(e);
                    }
                }
            }
        }
        let horizon = now_ms.saturating_add(MAX_WHEEL_SPAN_MS);
        while let Some(&Reverse(top)) = self.overflow.peek() {
            if top.deliver_at_ms <= now_ms {
                self.overflow.pop();
                self.count -= 1;
                due.push(top);
            } else if top.deliver_at_ms < horizon {
                let Reverse(e) = self.overflow.pop().unwrap();
                reinsert.push(e);
            } else {
                break;
            }
        }
        for e in reinsert {
            self.insert_internal(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(ts: u64, seq: u16) -> ScheduledEntry {
        ScheduledEntry {
            deliver_at_ms: ts,
            msg_uuid: UuidV7::from_parts(1_760_000_000_000 + seq as u64, seq, 42).unwrap(),
            generation: 0,
        }
    }

    #[test]
    fn timing_wheel_multi_level_cascade_and_overflow() {
        let start = 1_000_000;
        let mut tw = TimingWheel::new(start);

        tw.schedule(mk_entry(start + 10, 1)); // L0
        tw.schedule(mk_entry(start + 500, 2)); // L1
        tw.schedule(mk_entry(start + 25_000, 3)); // L2
        tw.schedule(mk_entry(start + 100_000_000, 4)); // Overflow (> 18.6h)

        assert_eq!(tw.advance(start + 9).len(), 0);
        assert_eq!(tw.advance(start + 10).len(), 1);
        assert_eq!(tw.advance(start + 499).len(), 0);
        assert_eq!(tw.advance(start + 500).len(), 1);
        assert_eq!(tw.advance(start + 25_000).len(), 1);
        assert_eq!(tw.len(), 1);
        assert_eq!(tw.advance(start + 100_000_000).len(), 1);
        assert!(tw.is_empty());
    }

    #[test]
    fn fast_jump_rebuckets_l2_and_l3_entries_without_trapping() {
        // core#1: L2 entry at 70_000 (in l2[4], spanning 65_536..81_920)
        // Jump from 0 -> 66_000 (>60s) must re-bucket so it fires at 70_000, not 17m late!
        let mut tw = TimingWheel::new(0);
        tw.schedule(mk_entry(70_000, 1));
        // L3 entry at 1_100_000 (in l3[1], spanning 1_048_576..)
        tw.schedule(mk_entry(1_100_000, 2));

        assert!(tw.advance(66_000).is_empty());
        assert_eq!(tw.len(), 2);

        // Tick 1ms at a time to 70_000 -> entry 1 MUST fire at 70_000!
        assert!(tw.advance(69_999).is_empty());
        let due1 = tw.advance(70_000);
        assert_eq!(due1.len(), 1);
        assert_eq!(due1[0].deliver_at_ms, 70_000);

        // Fast-jump across L3 boundary (70_000 -> 1_070_000, crossing 1_048_576)
        assert!(tw.advance(1_070_000).is_empty());
        assert!(tw.advance(1_099_999).is_empty());
        let due2 = tw.advance(1_100_000);
        assert_eq!(due2.len(), 1);
        assert_eq!(due2[0].deliver_at_ms, 1_100_000);
        assert!(tw.is_empty());
    }

    #[test]
    fn past_timestamp_fires_immediately_on_next_advance() {
        // core#15: cursor_ms = 1000, schedule at 999 -> must fire immediately, not +255ms late.
        let mut tw = TimingWheel::new(1000);
        tw.schedule(mk_entry(999, 1));
        tw.schedule(mk_entry(500, 2));

        // Even if wall clock stepped backward to 999, both <= 999 fire immediately!
        let due = tw.advance(999);
        assert_eq!(due.len(), 2);
        assert!(tw.is_empty());
    }

    #[test]
    fn retain_compacts_stale_entries_and_overflow() {
        // core#16
        let mut tw = TimingWheel::new(0);
        for i in 0..100u16 {
            tw.schedule(ScheduledEntry {
                deliver_at_ms: 1_000_000_000 + i as u64, // overflow heap
                msg_uuid: mk_entry(0, i).msg_uuid,
                generation: i as u32,
            });
        }
        assert_eq!(tw.overflow_len(), 100);
        tw.retain(|e| e.generation == 99);
        assert_eq!(tw.len(), 1);
        assert_eq!(tw.overflow_len(), 1);
    }
}
