use std::time::{Duration, Instant};

/// Open-loop constant-rate pacer that prevents **Coordinated Omission**.
///
/// Each event receives an intended `scheduled_at` timestamp derived strictly from
/// `start + seq / target_rate`. If the system stalls, `scheduled_at` remains in the past
/// so recorded end-to-end latency truthfully captures queueing delay.
pub struct OpenLoopPacer {
    start: Instant,
    interval_ns: f64,
    seq: u64,
}

impl OpenLoopPacer {
    pub fn new(target_rate_per_sec: u64) -> Self {
        assert!(target_rate_per_sec > 0, "target_rate_per_sec must be > 0");
        Self {
            start: Instant::now(),
            interval_ns: 1_000_000_000.0 / (target_rate_per_sec as f64),
            seq: 0,
        }
    }

    /// Wait (spin-yield) until the next scheduled send time and return `(seq, scheduled_at)`.
    #[inline]
    pub fn next_tick(&mut self) -> (u64, Instant) {
        let seq = self.seq;
        self.seq += 1;
        let offset_ns = (seq as f64 * self.interval_ns) as u64;
        let scheduled_at = self.start + Duration::from_nanos(offset_ns);

        loop {
            let now = Instant::now();
            if now >= scheduled_at {
                return (seq, scheduled_at);
            }
            let rem = scheduled_at.saturating_duration_since(now);
            if rem > Duration::from_micros(200) {
                std::thread::sleep(rem - Duration::from_micros(100));
            } else {
                std::hint::spin_loop();
            }
        }
    }
}
