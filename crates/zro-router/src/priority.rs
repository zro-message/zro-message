use std::collections::VecDeque;

/// Number of hardware-friendly fixed priority lanes (`P0` highest .. `P7` lowest).
pub const PRIORITY_LANES: usize = 8;

/// Weighted Fair Queueing (WFQ) quantum per round so high-priority traffic (`P0`) preempts
/// bulk traffic (`P7`) in `O(1)` while low-priority lanes NEVER starve.
const WFQ_WEIGHTS: [u8; PRIORITY_LANES] = [32, 16, 8, 4, 2, 1, 1, 1];

/// `O(1)` 8-lane Weighted Fair Queueing (WFQ) priority scheduler.
///
/// Uses an 8-bit `active_mask` (`trailing_zeros()` = single CPU `TZCNT` instruction) —
/// no binary heap, no B-Tree, zero locks!
pub struct PriorityScheduler<T> {
    lanes: [VecDeque<T>; PRIORITY_LANES],
    quantum: [u8; PRIORITY_LANES],
    /// Bit `i` is 1 iff `lanes[i]` is non-empty.
    active_mask: u8,
    /// Bit `i` is 1 iff `lanes[i]` is non-empty AND still has quantum left in this WFQ round.
    eligible_mask: u8,
    total_len: usize,
}

impl<T> Default for PriorityScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PriorityScheduler<T> {
    pub fn new() -> Self {
        Self {
            lanes: std::array::from_fn(|_| VecDeque::new()),
            quantum: WFQ_WEIGHTS,
            active_mask: 0,
            eligible_mask: 0,
            total_len: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Enqueue `item` into priority lane `0..=7` (`0` highest) in `O(1)`.
    #[inline]
    pub fn push(&mut self, priority: u8, item: T) {
        let lane = (priority as usize).min(PRIORITY_LANES - 1);
        self.lanes[lane].push_back(item);
        let bit = 1u8 << lane;
        self.active_mask |= bit;
        if self.quantum[lane] > 0 {
            self.eligible_mask |= bit;
        }
        self.total_len += 1;
    }

    /// Pop next item according to WFQ priority discipline in `O(1)` (`TZCNT`).
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        if self.active_mask == 0 {
            return None;
        }
        if self.eligible_mask == 0 {
            // Start a fresh WFQ round for all non-empty lanes
            self.quantum = WFQ_WEIGHTS;
            self.eligible_mask = self.active_mask;
        }

        let lane = self.eligible_mask.trailing_zeros() as usize;
        let item = self.lanes[lane].pop_front()?;
        self.total_len -= 1;

        self.quantum[lane] = self.quantum[lane].saturating_sub(1);
        let bit = 1u8 << lane;
        if self.lanes[lane].is_empty() {
            self.active_mask &= !bit;
            self.eligible_mask &= !bit;
        } else if self.quantum[lane] == 0 {
            self.eligible_mask &= !bit;
        }

        Some(item)
    }

    /// Retain only items matching predicate `f`, updating masks and `total_len` accurately.
    pub fn retain<F: FnMut(&T) -> bool>(&mut self, mut f: F) {
        let mut total = 0usize;
        for lane in 0..PRIORITY_LANES {
            let bit = 1u8 << lane;
            if (self.active_mask & bit) == 0 {
                continue;
            }
            self.lanes[lane].retain(|item| f(item));
            let len = self.lanes[lane].len();
            total += len;
            if len == 0 {
                self.active_mask &= !bit;
                self.eligible_mask &= !bit;
            }
        }
        self.total_len = total;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wfq_priority_preempts_without_starving_low_priority() {
        let mut pq = PriorityScheduler::new();
        for i in 0..40 {
            pq.push(7, (7u8, i)); // lowest priority
        }
        for i in 0..40 {
            pq.push(0, (0u8, i)); // highest priority
        }

        // First 32 items come from P0 (quantum = 32), then P7 gets its fair turn (quantum = 1)!
        let mut first_33 = Vec::new();
        for _ in 0..33 {
            first_33.push(pq.pop().unwrap());
        }
        assert!(first_33[..32].iter().all(|(p, _)| *p == 0));
        assert_eq!(first_33[32], (7, 0), "P7 must not starve under P0 flood");

        // Next round resumes P0 immediately
        assert_eq!(pq.pop().unwrap(), (0, 32));
    }
}
