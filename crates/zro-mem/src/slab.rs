use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;

use crate::{IoBuf, IoBufMut};

/// OS page / `O_DIRECT` alignment boundary (4 KiB).
pub const PAGE_SIZE: usize = 4096;

/// Standard slab slot size classes aligned to the `64B..64KiB` sweet spot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabClass {
    /// 256-byte slots for control frames and tiny telemetry/trading payloads.
    B256 = 256,
    /// 4 KiB page-aligned slots (`O_DIRECT` compatible).
    B4K = 4 * 1024,
    /// 16 KiB page-aligned slots (`O_DIRECT` compatible).
    B16K = 16 * 1024,
    /// 64 KiB page-aligned slots (`O_DIRECT` & max standard `ZROv1` frame).
    B64K = 64 * 1024,
}

impl SlabClass {
    #[inline]
    pub const fn bytes(self) -> usize {
        self as usize
    }
}

/// Contiguous 4096-byte page-aligned arena suitable for `O_DIRECT` and `io_uring` fixed buffers.
struct AlignedArena {
    ptr: NonNull<u8>,
    layout: Layout,
}

impl AlignedArena {
    fn new(total_bytes: usize) -> Self {
        assert!(total_bytes > 0, "arena size must be non-zero");
        let aligned_size = total_bytes
            .checked_add(PAGE_SIZE - 1)
            .map(|v| v & !(PAGE_SIZE - 1))
            .expect("arena size overflow");
        let layout =
            Layout::from_size_align(aligned_size, PAGE_SIZE).expect("valid page-aligned layout");

        // SAFETY: `aligned_size > 0` and `PAGE_SIZE` is a power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };

        #[cfg(target_os = "linux")]
        if aligned_size >= 2 * 1024 * 1024 {
            // Hint Linux transparent huge pages to cut TLB misses on large arenas.
            // Best-effort: failure is harmless.
            unsafe {
                libc::madvise(ptr.as_ptr().cast(), aligned_size, libc::MADV_HUGEPAGE);
            }
        }

        Self { ptr, layout }
    }

    #[inline]
    fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.layout.size()
    }
}

impl Drop for AlignedArena {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` via `alloc_zeroed`.
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

struct SlabInner {
    arena: AlignedArena,
    slot_size: usize,
    slot_count: usize,
    /// Thread-local freelist (`SlabPool` is `!Send` via `Rc`).
    free_slots: UnsafeCell<Vec<u32>>,
}

impl SlabInner {
    #[inline]
    fn pop_slot(&self) -> Option<u32> {
        // SAFETY: `!Send` single-threaded access; no user code runs inside this borrow.
        unsafe { (*self.free_slots.get()).pop() }
    }

    #[inline]
    fn push_slot(&self, slot: u32) {
        // SAFETY: `!Send` single-threaded access; capacity was pre-reserved to `slot_count`.
        unsafe { (*self.free_slots.get()).push(slot) }
    }

    #[inline]
    fn available_slots(&self) -> usize {
        // SAFETY: `!Send` single-threaded access.
        unsafe { (*self.free_slots.get()).len() }
    }

    #[inline]
    fn slot_ptr(&self, slot_idx: u32) -> *mut u8 {
        let offset = (slot_idx as usize) * self.slot_size;
        debug_assert!(offset + self.slot_size <= self.arena.len());
        // SAFETY: Bounds checked above against contiguous `arena`.
        unsafe { self.arena.as_ptr().add(offset) }
    }
}

/// Thread-local (`!Send`) fixed-size slab allocator backed by a single 4096-byte aligned arena.
///
/// Guarantees **0 heap allocations** and **0 atomic operations** on `acquire()` and `Drop`
/// of [`SlabBuf`]. Designed for one-pool-per-shard Thread-per-Core runtimes and direct
/// registration with Linux `io_uring` fixed buffers.
#[derive(Clone)]
pub struct SlabPool {
    inner: Rc<SlabInner>,
}

impl SlabPool {
    /// Pre-allocate `slot_count` contiguous slots of `class.bytes()` inside a page-aligned arena.
    pub fn new(class: SlabClass, slot_count: usize) -> Self {
        Self::with_slot_size(class.bytes(), slot_count)
    }

    /// Pre-allocate `slot_count` slots of custom `slot_size` (must be power of two >= 64).
    pub fn with_slot_size(slot_size: usize, slot_count: usize) -> Self {
        assert!(
            slot_size >= 64 && slot_size.is_power_of_two(),
            "slot_size must be a power of two >= 64"
        );
        assert!(
            slot_count > 0 && slot_count <= u32::MAX as usize,
            "slot_count must be in 1..=u32::MAX"
        );

        let total_bytes = slot_size
            .checked_mul(slot_count)
            .expect("slab arena size overflow");
        let arena = AlignedArena::new(total_bytes);

        let mut free_slots = Vec::with_capacity(slot_count);
        for idx in (0..slot_count as u32).rev() {
            free_slots.push(idx);
        }

        Self {
            inner: Rc::new(SlabInner {
                arena,
                slot_size,
                slot_count,
                free_slots: UnsafeCell::new(free_slots),
            }),
        }
    }

    /// Acquire one exclusive slot buffer in `O(1)` without heap allocation.
    /// Returns `None` if the pool is exhausted (triggering backpressure).
    #[inline]
    pub fn acquire(&self) -> Option<SlabBuf> {
        let slot_idx = self.inner.pop_slot()?;
        Some(SlabBuf {
            pool: Rc::clone(&self.inner),
            slot_idx,
            len: 0,
            dirty_len: 0,
        })
    }

    #[inline]
    pub fn slot_size(&self) -> usize {
        self.inner.slot_size
    }

    #[inline]
    pub fn capacity_slots(&self) -> usize {
        self.inner.slot_count
    }

    #[inline]
    pub fn available_slots(&self) -> usize {
        self.inner.available_slots()
    }

    /// Raw pointer and byte length of the backing contiguous page-aligned arena
    /// (for `io_uring_register_buffers`).
    #[inline]
    pub fn arena_raw_parts(&self) -> (*mut u8, usize) {
        (self.inner.arena.as_ptr(), self.inner.arena.len())
    }
}

/// Exclusive RAII handle to a single slot inside a thread-local [`SlabPool`].
/// Automatically recycles its slot back into the freelist on `Drop` with zero atomics.
pub struct SlabBuf {
    pool: Rc<SlabInner>,
    slot_idx: u32,
    len: usize,
    /// High-water mark of bytes potentially written by this handle; zeroed on `Drop`
    /// so recycled slots never leak stale payload bytes to subsequent acquirers.
    dirty_len: usize,
}

impl SlabBuf {
    #[inline]
    pub fn slot_idx(&self) -> u32 {
        self.slot_idx
    }

    /// Byte offset of this slot from the start of the backing `io_uring` registered arena.
    #[inline]
    pub fn arena_offset(&self) -> usize {
        (self.slot_idx as usize) * self.pool.slot_size
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.pool.slot_size
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn set_len(&mut self, len: usize) {
        assert!(len <= self.pool.slot_size, "SlabBuf::set_len out of bounds");
        self.len = len;
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Copy `src` into the start of this slab slot and update `len`.
    #[inline]
    pub fn copy_from_slice(&mut self, src: &[u8]) {
        assert!(src.len() <= self.capacity(), "payload exceeds slab slot");
        let ptr = self.pool.slot_ptr(self.slot_idx);
        // SAFETY: `SlabBuf` owns `slot_idx` exclusively and `src.len() <= slot_size`.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len());
        }
        self.len = src.len();
        if src.len() > self.dirty_len {
            self.dirty_len = src.len();
        }
    }

    /// Mutable access to the full slot capacity (all bytes are guaranteed zeroed on acquire).
    #[inline]
    pub fn as_capacity_mut(&mut self) -> &mut [u8] {
        let ptr = self.pool.slot_ptr(self.slot_idx);
        let cap = self.pool.slot_size;
        self.dirty_len = cap;
        // SAFETY: `SlabBuf` owns `slot_idx` exclusively until `Drop`.
        unsafe { std::slice::from_raw_parts_mut(ptr, cap) }
    }

    /// Immutable access to initialized bytes `0..self.len`.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let ptr = self.pool.slot_ptr(self.slot_idx);
        // SAFETY: `self.len <= slot_size`, arena is initialized and exclusively owned.
        unsafe { std::slice::from_raw_parts(ptr, self.len) }
    }

    /// Mutable access to initialized bytes `0..self.len`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let ptr = self.pool.slot_ptr(self.slot_idx);
        if self.len > self.dirty_len {
            self.dirty_len = self.len;
        }
        // SAFETY: `self.len <= slot_size`, exclusively owned by `self`.
        unsafe { std::slice::from_raw_parts_mut(ptr, self.len) }
    }
}

impl Deref for SlabBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for SlabBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for SlabBuf {
    #[inline]
    fn drop(&mut self) {
        if self.dirty_len > 0 {
            let ptr = self.pool.slot_ptr(self.slot_idx);
            // SAFETY: `SlabBuf` still owns `slot_idx` exclusively and `dirty_len <= slot_size`.
            unsafe {
                std::ptr::write_bytes(ptr, 0, self.dirty_len);
            }
        }
        self.pool.push_slot(self.slot_idx);
    }
}

// SAFETY: `SlabBuf` points into a fixed heap-allocated `AlignedArena` kept alive by `Rc<SlabInner>`.
unsafe impl IoBuf for SlabBuf {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        self.pool.slot_ptr(self.slot_idx)
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

// SAFETY: `SlabBuf` has exclusive ownership of its slot until `Drop`.
unsafe impl IoBufMut for SlabBuf {
    #[inline]
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.dirty_len = self.pool.slot_size;
        self.pool.slot_ptr(self.slot_idx)
    }

    #[inline]
    fn capacity(&self) -> usize {
        self.pool.slot_size
    }

    #[inline]
    unsafe fn set_len(&mut self, len: usize) {
        debug_assert!(len <= self.pool.slot_size);
        self.len = len;
    }
}

/// Immutable, reference-counted buffer for zero-copy cross-shard fan-out via [`crate::SpscRing`].
///
/// Cloning a `SharedBuf` only bumps an atomic refcount and transfers a 16-byte handle
/// across cores — payload bytes are never copied.
#[derive(Clone, Debug)]
pub struct SharedBuf {
    inner: Arc<[u8]>,
}

impl SharedBuf {
    #[inline]
    pub fn from_slice(data: &[u8]) -> Self {
        Self {
            inner: Arc::from(data),
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl Deref for SharedBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

// SAFETY: `Arc<[u8]>` provides a stable heap pointer valid for the lifetime of `SharedBuf`.
unsafe impl IoBuf for SharedBuf {
    #[inline]
    fn as_ptr(&self) -> *const u8 {
        self.inner.as_ptr()
    }

    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_slots_are_page_aligned_for_odirect() {
        let pool = SlabPool::new(SlabClass::B4K, 16);
        let (arena_ptr, arena_len) = pool.arena_raw_parts();
        assert_eq!((arena_ptr as usize) % PAGE_SIZE, 0);
        assert_eq!(arena_len, 16 * 4096);

        let mut bufs = Vec::new();
        for i in 0..16 {
            let mut b = pool.acquire().expect("slot available");
            assert_eq!((IoBuf::as_ptr(&b) as usize) % PAGE_SIZE, 0);
            b.copy_from_slice(&[i as u8; 64]);
            assert_eq!(b.len(), 64);
            bufs.push(b);
        }
        assert!(pool.acquire().is_none());
        assert_eq!(pool.available_slots(), 0);

        // Dropping buffers immediately recycles all slots
        bufs.clear();
        assert_eq!(pool.available_slots(), 16);
        let reused = pool.acquire().unwrap();
        assert_eq!(reused.len(), 0);
    }

    #[test]
    fn shared_buf_zero_copy_clone() {
        let a = SharedBuf::from_slice(b"cross-shard-payload");
        let b = a.clone();
        assert_eq!(a.as_ptr(), b.as_ptr());
        assert_eq!(a.as_slice(), b"cross-shard-payload");
    }

    #[test]
    fn slab_recycled_slot_has_no_stale_bytes() {
        let pool = SlabPool::new(SlabClass::B256, 1);
        {
            let mut b = pool.acquire().unwrap();
            b.copy_from_slice(b"tenant-A-secret-payload");
            assert_eq!(b.as_slice(), b"tenant-A-secret-payload");
        }
        {
            let mut b = pool.acquire().unwrap();
            b.set_len(64);
            assert!(
                b.as_slice().iter().all(|&x| x == 0),
                "recycled slot must not expose stale bytes via set_len"
            );
            b.as_capacity_mut()[..16].fill(0xFE);
        }
        {
            let mut b = pool.acquire().unwrap();
            assert!(
                b.as_capacity_mut().iter().all(|&x| x == 0),
                "recycled slot after as_capacity_mut must be zeroed"
            );
        }
    }

    #[test]
    fn iobuf_mut_as_mut_slice_matches_len_not_capacity() {
        let pool = SlabPool::new(SlabClass::B256, 1);
        let mut b = pool.acquire().unwrap();
        b.copy_from_slice(b"hello");
        assert_eq!(b.as_mut_slice().len(), 5);
        assert_eq!(IoBufMut::as_mut_slice(&mut b).len(), 5);
        assert_eq!(IoBufMut::as_uninit_capacity_mut(&mut b).len(), 256);
    }

    #[test]
    #[should_panic(expected = "arena size overflow")]
    fn aligned_arena_overflow_panics_cleanly() {
        let _ = AlignedArena::new(usize::MAX);
    }
}
