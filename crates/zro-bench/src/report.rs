use std::time::Duration;

use hdrhistogram::Histogram;

/// High-dynamic-range nanosecond latency recorder.
pub struct LatencyReport {
    hist: Histogram<u64>,
    payload_bytes: usize,
    elapsed: Duration,
}

impl LatencyReport {
    pub fn new(payload_bytes: usize) -> Self {
        // Record 1 ns .. 60_000_000_000 ns (60s) with 3 significant digits.
        let hist = Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3)
            .expect("valid histogram bounds");
        Self {
            hist,
            payload_bytes,
            elapsed: Duration::ZERO,
        }
    }

    #[inline]
    pub fn record_ns(&mut self, ns: u64) {
        let clamped = ns.clamp(1, 60_000_000_000);
        let _ = self.hist.record(clamped);
    }

    pub fn set_elapsed(&mut self, elapsed: Duration) {
        self.elapsed = elapsed;
    }

    pub fn print_summary(&self, title: &str) {
        let count = self.hist.len();
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        let msg_per_sec = (count as f64) / secs;
        let mb_per_sec = (count as f64 * self.payload_bytes as f64) / (1024.0 * 1024.0) / secs;

        let p50 = self.hist.value_at_quantile(0.50) as f64 / 1_000.0;
        let p90 = self.hist.value_at_quantile(0.90) as f64 / 1_000.0;
        let p99 = self.hist.value_at_quantile(0.99) as f64 / 1_000.0;
        let p999 = self.hist.value_at_quantile(0.999) as f64 / 1_000.0;
        let p9999 = self.hist.value_at_quantile(0.9999) as f64 / 1_000.0;
        let max = self.hist.max() as f64 / 1_000.0;

        println!("=== {title} ===");
        println!("Messages      : {count} ({:.2}s)", secs);
        println!("Payload       : {} bytes", self.payload_bytes);
        println!(
            "Throughput    : {:.0} msg/s ({:.2} MiB/s)",
            msg_per_sec, mb_per_sec
        );
        println!(
            "Latency (us)  : p50={p50:.2} | p90={p90:.2} | p99={p99:.2} | p99.9={p999:.2} | p99.99={p9999:.2} | max={max:.2}"
        );
    }
}
