use std::mem::MaybeUninit;

/// Owned immutable buffer safe to transfer across completion-based I/O boundaries (`io_uring`).
///
/// # Safety
/// Implementors must guarantee that:
/// - The pointer returned by [`as_ptr`](Self::as_ptr) remains valid and stable for the entire
///   lifetime of `self` without moving when `self` is moved (heap/arena-backed).
/// - At least [`len`](Self::len) initialized bytes are readable starting at `as_ptr()`.
pub unsafe trait IoBuf: Unpin + 'static {
    fn as_ptr(&self) -> *const u8;
    fn len(&self) -> usize;

    #[inline]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        // SAFETY: Trait contract guarantees `as_ptr()` is valid for `len()` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len()) }
    }
}

/// Owned mutable buffer safe to transfer to kernel write/read completions (`io_uring`).
///
/// # Safety
/// Implementors must guarantee that:
/// - [`as_mut_ptr`](Self::as_mut_ptr) points to the same stable exclusive allocation as
///   [`IoBuf::as_ptr`] of at least [`capacity`](Self::capacity) bytes (`len() <= capacity()`),
///   which does not move when `self` is moved.
/// - Bytes `0..len()` are initialized. Bytes `len()..capacity()` may be uninitialized.
pub unsafe trait IoBufMut: IoBuf {
    fn as_mut_ptr(&mut self) -> *mut u8;
    fn capacity(&self) -> usize;

    /// Update the initialized byte length after the kernel writes `len` bytes.
    ///
    /// # Safety
    /// Caller must ensure `len <= self.capacity()` and bytes `0..len` are initialized.
    unsafe fn set_len(&mut self, len: usize);

    /// Mutable access to the initialized portion `0..self.len()`.
    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len();
        debug_assert!(len <= self.capacity());
        // SAFETY: `IoBuf`/`IoBufMut` contracts guarantee `as_mut_ptr()` is exclusively owned
        // and bytes `0..len` are initialized.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), len) }
    }

    /// Mutable access to the entire backing capacity `0..self.capacity()` as `MaybeUninit<u8>`.
    #[inline]
    fn as_uninit_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        let cap = self.capacity();
        // SAFETY: `IoBufMut` guarantees `as_mut_ptr()` is exclusively owned for `capacity()` bytes,
        // and `MaybeUninit<u8>` imposes no initialization invariant.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr().cast::<MaybeUninit<u8>>(), cap) }
    }
}
