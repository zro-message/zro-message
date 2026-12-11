use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::CachePadded;

struct SpscInner<T> {
    mask: usize,
    capacity: usize,
    /// Written by consumer, read by producer.
    head: CachePadded<AtomicUsize>,
    /// Written by producer, read by consumer.
    tail: CachePadded<AtomicUsize>,
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
}

// SAFETY: Single producer writes strictly to `[tail]` and single consumer reads strictly from `[head]`.
// Synchronization is enforced via Acquire/Release ordering on `head` and `tail`.
unsafe impl<T: Send> Sync for SpscInner<T> {}
unsafe impl<T: Send> Send for SpscInner<T> {}

impl<T> Drop for SpscInner<T> {
    fn drop(&mut self) {
        // Both Producer and Consumer are gone; drop any remaining unread items cleanly.
        let mut head = *self.head.get_mut();
        let tail = *self.tail.get_mut();
        while head != tail {
            let slot = head & self.mask;
            // SAFETY: `[head..tail)` elements are initialized and exclusively owned on drop.
            unsafe {
                (*self.buf[slot].get()).assume_init_drop();
            }
            head = head.wrapping_add(1);
        }
    }
}

/// Producer endpoint of a wait-free bounded SPSC ring buffer.
///
/// Caches the consumer's `head` locally to avoid cross-core cache-line reads on every push.
pub struct SpscProducer<T> {
    inner: Arc<SpscInner<T>>,
    cached_head: usize,
    local_tail: usize,
    /// Statically enforces `!Sync` while preserving `Send` (for `T: Send`).
    _not_sync: PhantomData<Cell<()>>,
}

/// Consumer endpoint of a wait-free bounded SPSC ring buffer.
///
/// Caches the producer's `tail` locally to avoid cross-core cache-line reads on every pop.
pub struct SpscConsumer<T> {
    inner: Arc<SpscInner<T>>,
    local_head: usize,
    cached_tail: usize,
    /// Statically enforces `!Sync` while preserving `Send` (for `T: Send`).
    _not_sync: PhantomData<Cell<()>>,
}

// Enforce SPSC statically: `Send` (can move to a dedicated core) but `!Sync` (cannot share).
unsafe impl<T: Send> Send for SpscProducer<T> {}
unsafe impl<T: Send> Send for SpscConsumer<T> {}

/// Construct a wait-free bounded SPSC ring buffer with power-of-two `capacity`.
pub fn spsc_ring<T>(capacity: usize) -> (SpscProducer<T>, SpscConsumer<T>) {
    assert!(
        capacity >= 2 && capacity.is_power_of_two(),
        "SPSC ring capacity must be a power of two >= 2"
    );

    let mut vec = Vec::with_capacity(capacity);
    for _ in 0..capacity {
        vec.push(UnsafeCell::new(MaybeUninit::uninit()));
    }

    let inner = Arc::new(SpscInner {
        mask: capacity - 1,
        capacity,
        head: CachePadded::new(AtomicUsize::new(0)),
        tail: CachePadded::new(AtomicUsize::new(0)),
        buf: vec.into_boxed_slice(),
    });

    (
        SpscProducer {
            inner: Arc::clone(&inner),
            cached_head: 0,
            local_tail: 0,
            _not_sync: PhantomData,
        },
        SpscConsumer {
            inner,
            local_head: 0,
            cached_tail: 0,
            _not_sync: PhantomData,
        },
    )
}

impl<T> SpscProducer<T> {
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Push one item without blocking. Returns `Err(item)` if the ring is full.
    #[inline]
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        let next_tail = self.local_tail.wrapping_add(1);
        if self.local_tail.wrapping_sub(self.cached_head) == self.inner.capacity {
            self.cached_head = self.inner.head.load(Ordering::Acquire);
            if self.local_tail.wrapping_sub(self.cached_head) == self.inner.capacity {
                return Err(item);
            }
        }

        let slot = self.local_tail & self.inner.mask;
        // SAFETY: Slot is free because `local_tail - cached_head < capacity`.
        unsafe {
            (*self.inner.buf[slot].get()).write(item);
        }
        self.local_tail = next_tail;
        self.inner.tail.store(self.local_tail, Ordering::Release);
        Ok(())
    }

    /// Push as many items from `iter` as fit, publishing `tail` once with a single `Release` store.
    /// Returns number of items pushed.
    ///
    /// Panic-safe: if `iter.next()` panics partway through, all already-written items are still
    /// published to `inner.tail` so they are never leaked or hidden from the consumer.
    #[inline]
    pub fn push_batch<I: ExactSizeIterator<Item = T>>(&mut self, mut iter: I) -> usize {
        let mut free = self.inner.capacity - self.local_tail.wrapping_sub(self.cached_head);
        let want = iter.len();
        if free < want {
            self.cached_head = self.inner.head.load(Ordering::Acquire);
            free = self.inner.capacity - self.local_tail.wrapping_sub(self.cached_head);
        }
        let count = free.min(want);
        if count == 0 {
            return 0;
        }

        struct PublishOnDrop<'a, T> {
            producer: &'a mut SpscProducer<T>,
        }
        impl<T> Drop for PublishOnDrop<'_, T> {
            #[inline]
            fn drop(&mut self) {
                self.producer
                    .inner
                    .tail
                    .store(self.producer.local_tail, Ordering::Release);
            }
        }

        let guard = PublishOnDrop { producer: self };
        let mask = guard.producer.inner.mask;
        let mut pushed = 0usize;
        for _ in 0..count {
            let Some(item) = iter.next() else {
                break;
            };
            let slot = guard.producer.local_tail & mask;
            // SAFETY: Guaranteed `pushed < count <= free` slots are owned exclusively by producer.
            unsafe {
                (*guard.producer.inner.buf[slot].get()).write(item);
            }
            guard.producer.local_tail = guard.producer.local_tail.wrapping_add(1);
            pushed += 1;
        }
        drop(guard);
        pushed
    }
}

impl<T> SpscConsumer<T> {
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Pop one item without blocking. Returns `None` if the ring is empty.
    #[inline]
    pub fn try_pop(&mut self) -> Option<T> {
        if self.local_head == self.cached_tail {
            self.cached_tail = self.inner.tail.load(Ordering::Acquire);
            if self.local_head == self.cached_tail {
                return None;
            }
        }

        let slot = self.local_head & self.inner.mask;
        // SAFETY: Producer published `slot` with Release ordering before advancing `tail`.
        let item = unsafe { (*self.inner.buf[slot].get()).assume_init_read() };
        self.local_head = self.local_head.wrapping_add(1);
        self.inner.head.store(self.local_head, Ordering::Release);
        Some(item)
    }

    /// Drain up to `max_items` into `out`, publishing `head` once with a single `Release` store.
    #[inline]
    pub fn pop_batch(&mut self, out: &mut Vec<T>, max_items: usize) -> usize {
        if max_items == 0 {
            return 0;
        }
        let mut avail = self.cached_tail.wrapping_sub(self.local_head);
        if avail < max_items {
            self.cached_tail = self.inner.tail.load(Ordering::Acquire);
            avail = self.cached_tail.wrapping_sub(self.local_head);
            if avail == 0 {
                return 0;
            }
        }

        let count = avail.min(max_items);
        let mask = self.inner.mask;
        out.reserve(count);
        for _ in 0..count {
            let slot = self.local_head & mask;
            // SAFETY: `[local_head .. local_head + count)` are initialized by producer.
            let item = unsafe { (*self.inner.buf[slot].get()).assume_init_read() };
            out.push(item);
            self.local_head = self.local_head.wrapping_add(1);
        }
        self.inner.head.store(self.local_head, Ordering::Release);
        count
    }
}

/// Dedicated cross-shard SPSC mesh endpoints owned by a single CPU-pinned shard.
pub struct ShardEndpoints<T> {
    pub shard_id: usize,
    /// `tx[target_shard]` is `Some` for every `target_shard != shard_id`.
    pub tx: Vec<Option<SpscProducer<T>>>,
    /// `rx[source_shard]` is `Some` for every `source_shard != shard_id`.
    pub rx: Vec<Option<SpscConsumer<T>>>,
}

/// Builder for an `N x N` lock-free SPSC mesh connecting all shards in a Thread-per-Core broker.
pub struct ShardMesh<T> {
    shards: Vec<ShardEndpoints<T>>,
}

impl<T> ShardMesh<T> {
    /// Allocate an `N x N` SPSC mesh where each directed link has `ring_capacity` slots.
    pub fn new(num_shards: usize, ring_capacity: usize) -> Self {
        assert!(num_shards >= 1, "num_shards must be >= 1");

        let mut txs: Vec<Vec<Option<SpscProducer<T>>>> = (0..num_shards)
            .map(|_| (0..num_shards).map(|_| None).collect())
            .collect();
        let mut rxs: Vec<Vec<Option<SpscConsumer<T>>>> = (0..num_shards)
            .map(|_| (0..num_shards).map(|_| None).collect())
            .collect();

        for (src, tx_row) in txs.iter_mut().enumerate() {
            for (dst, rx_row) in rxs.iter_mut().enumerate() {
                if src == dst {
                    continue;
                }
                let (p, c) = spsc_ring(ring_capacity);
                tx_row[dst] = Some(p);
                rx_row[src] = Some(c);
            }
        }

        let shards = (0..num_shards)
            .zip(txs)
            .zip(rxs)
            .map(|((shard_id, tx), rx)| ShardEndpoints { shard_id, tx, rx })
            .collect();

        Self { shards }
    }

    /// Consume the mesh and return the per-shard endpoints to move onto each pinned OS thread.
    pub fn into_endpoints(self) -> Vec<ShardEndpoints<T>> {
        self.shards
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[test]
    fn spsc_multithread_fifo_stress() {
        const COUNT: u64 = 500_000;
        let (mut tx, mut rx) = spsc_ring::<u64>(1024);

        let producer = thread::spawn(move || {
            for i in 0..COUNT {
                let mut v = i;
                while let Err(returned) = tx.try_push(v) {
                    v = returned;
                    std::hint::spin_loop();
                }
            }
        });

        let mut expected = 0u64;
        let mut batch = Vec::with_capacity(64);
        while expected < COUNT {
            batch.clear();
            let n = rx.pop_batch(&mut batch, 64);
            if n == 0 {
                std::hint::spin_loop();
                continue;
            }
            for &val in &batch {
                assert_eq!(val, expected);
                expected += 1;
            }
        }

        producer.join().unwrap();
        assert!(rx.try_pop().is_none());
    }

    #[test]
    fn spsc_drops_unread_items_without_leak() {
        struct DropTracker(Arc<AtomicUsize>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        {
            let (mut tx, mut rx) = spsc_ring(16);
            for _ in 0..10 {
                tx.try_push(DropTracker(Arc::clone(&drops))).ok().unwrap();
            }
            // Pop 3 items (dropped immediately), leave 7 inside the ring
            for _ in 0..3 {
                drop(rx.try_pop().unwrap());
            }
            assert_eq!(drops.load(Ordering::Relaxed), 3);
        }
        // Remaining 7 items must be dropped when ring tears down
        assert_eq!(drops.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn shard_mesh_connects_all_pairs() {
        let mut endpoints = ShardMesh::<usize>::new(4, 16).into_endpoints();
        assert_eq!(endpoints.len(), 4);
        endpoints[0].tx[3].as_mut().unwrap().try_push(42).unwrap();
        assert_eq!(endpoints[3].rx[0].as_mut().unwrap().try_pop(), Some(42));
        assert!(endpoints[0].tx[0].is_none());
        assert!(endpoints[0].rx[0].is_none());
    }

    #[test]
    fn spsc_push_batch_panic_safety_publishes_and_drops_written_items() {
        struct DropTracker(Arc<AtomicUsize>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        struct PanickingIter {
            drops: Arc<AtomicUsize>,
            emitted: usize,
            panic_at: usize,
            reported_len: usize,
        }
        impl Iterator for PanickingIter {
            type Item = DropTracker;
            fn next(&mut self) -> Option<Self::Item> {
                if self.emitted == self.panic_at {
                    panic!("iterator boom");
                }
                self.emitted += 1;
                Some(DropTracker(Arc::clone(&self.drops)))
            }
        }
        impl ExactSizeIterator for PanickingIter {
            fn len(&self) -> usize {
                self.reported_len.saturating_sub(self.emitted)
            }
        }

        let drops = Arc::new(AtomicUsize::new(0));
        let (mut tx, mut rx) = spsc_ring(16);

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tx.push_batch(PanickingIter {
                drops: Arc::clone(&drops),
                emitted: 0,
                panic_at: 3,
                reported_len: 5,
            });
        }));
        assert!(res.is_err());

        // The 3 items written before the panic must be visible to the consumer!
        let mut out = Vec::new();
        let popped = rx.pop_batch(&mut out, 16);
        assert_eq!(popped, 3);
        drop(out);
        assert_eq!(drops.load(Ordering::Relaxed), 3);

        // Also test an ExactSizeIterator that over-reports len() without panicking
        struct OverReportingIter {
            remaining: usize,
        }
        impl Iterator for OverReportingIter {
            type Item = u64;
            fn next(&mut self) -> Option<u64> {
                if self.remaining == 0 {
                    return None;
                }
                self.remaining -= 1;
                Some(self.remaining as u64)
            }
        }
        impl ExactSizeIterator for OverReportingIter {
            fn len(&self) -> usize {
                10
            }
        }
        let (mut tx2, mut rx2) = spsc_ring(16);
        let pushed = tx2.push_batch(OverReportingIter { remaining: 2 });
        assert_eq!(pushed, 2);
        assert_eq!(rx2.try_pop(), Some(1));
        assert_eq!(rx2.try_pop(), Some(0));
        assert_eq!(rx2.try_pop(), None);
    }

    #[test]
    fn spsc_pop_batch_refreshes_cached_tail_when_avail_lt_max_items() {
        let (mut tx, mut rx) = spsc_ring::<u64>(16);
        // Push 2 items; consumer pops 1 so cached_tail = 2, local_head = 1 (avail = 1).
        tx.try_push(10).unwrap();
        tx.try_push(20).unwrap();
        assert_eq!(rx.try_pop(), Some(10));

        // Producer pushes 4 more items; cached_tail is still 2 (avail = 1 < max_items = 5).
        for v in [30, 40, 50, 60] {
            tx.try_push(v).unwrap();
        }

        let mut out = Vec::new();
        let n = rx.pop_batch(&mut out, 5);
        assert_eq!(n, 5);
        assert_eq!(out, vec![20, 30, 40, 50, 60]);
    }

    #[test]
    fn spsc_endpoints_are_send_and_not_sync() {
        fn assert_send<T: Send>() {}
        assert_send::<SpscProducer<u64>>();
        assert_send::<SpscConsumer<u64>>();

        // Compile-time check that SpscProducer and SpscConsumer are !Sync via trait ambiguity trick:
        trait IsNotSync {
            const IS_SYNC: bool = false;
        }
        impl<T: ?Sized> IsNotSync for T {}
        struct Check<T: ?Sized>(PhantomData<T>);
        impl<T: Sync + ?Sized> Check<T> {
            const IS_SYNC: bool = true;
        }
        // Positive control: u64 IS Sync, while SpscProducer/SpscConsumer are !Sync.
        #[allow(clippy::assertions_on_constants)]
        const {
            assert!(Check::<u64>::IS_SYNC);
            assert!(!Check::<SpscProducer<u64>>::IS_SYNC);
            assert!(!Check::<SpscConsumer<u64>>::IS_SYNC);
        }
    }
}
