//! Completion-safe IOCP / overlapped-Winsock layer of the Windows shard reactor.
//!
//! Invariants:
//! - Every [`ConnState`] is heap-pinned (`Box<ConnState>`). While `recv_inflight` / `send_inflight`
//!   is set the kernel owns `recv_buf` + `ov_recv` / `tx_inflight` + `ov_send`: nothing may read,
//!   write, move or free them until the matching completion has been dequeued.
//! - Each socket is associated with the shard's completion port exactly once, so every overlapped
//!   `WSARecv` / `WSASend` posts exactly one completion packet, even when it completes
//!   synchronously. Buffers are therefore only ever consumed from the completion queue.
//! - [`IocpConns::drop`] aborts and drains whatever is still outstanding on any exit path, so the
//!   kernel can never write into released memory.

use std::io;
use std::net::TcpStream;
use std::os::windows::io::{AsRawSocket, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Networking::WinSock::{
    SOCKET_ERROR, WSA_IO_PENDING, WSABUF, WSAGetLastError, WSARecv, WSASend,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, OVERLAPPED, OVERLAPPED_ENTRY,
};

/// Per-connection receive buffer: the largest wire frame always fits into one completion.
const RECV_BUF_LEN: usize = 65536;
/// Completion packets harvested per `GetQueuedCompletionStatusEx` call.
const COMPLETION_BATCH: usize = 256;
/// Upper bound on the abort drain performed by [`IocpConns::drop`].
const TEARDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// The in-flight operation a completion packet belongs to.
pub(super) enum Op {
    Recv,
    Send,
}

/// Per-connection state. See the module invariants before touching any field.
pub(super) struct ConnState {
    pub(super) id: u32,
    pub(super) rx_accum: Vec<u8>,
    /// Outbound bytes not yet submitted to the kernel.
    pub(super) tx_pending: Vec<u8>,
    pub(super) send_inflight: bool,
    pub(super) closing: bool,
    stream: TcpStream,
    /// Dedicated receive target of the kernel; stable for the lifetime of the connection.
    pub(super) recv_buf: Box<[u8; RECV_BUF_LEN]>,
    /// Outbound bytes owned by the kernel while `send_inflight`.
    tx_inflight: Vec<u8>,
    tx_inflight_off: usize,
    ov_recv: OVERLAPPED,
    ov_send: OVERLAPPED,
    recv_inflight: bool,
}

impl ConnState {
    pub(super) fn new(id: u32, stream: TcpStream) -> Self {
        // SAFETY: `OVERLAPPED` is plain-old-data and all-zero is its valid initial state.
        let (ov_recv, ov_send) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        Self {
            id,
            rx_accum: Vec::new(),
            tx_pending: Vec::with_capacity(8192),
            send_inflight: false,
            closing: false,
            stream,
            recv_buf: Box::new([0u8; RECV_BUF_LEN]),
            tx_inflight: Vec::with_capacity(8192),
            tx_inflight_off: 0,
            ov_recv,
            ov_send,
            recv_inflight: false,
        }
    }

    /// `windows-sys` 0.52 models `SOCKET` as `usize`.
    fn socket(&self) -> usize {
        self.stream.as_raw_socket() as usize
    }

    /// Outbound bytes queued for this connection but not yet handed to the client.
    pub(super) fn queued_tx_len(&self) -> usize {
        self.tx_pending
            .len()
            .saturating_add(self.tx_inflight.len().saturating_sub(self.tx_inflight_off))
    }

    /// Match a completion packet to one of this connection's operations and clear its in-flight
    /// flag. Returns `None` for a packet that belongs to neither.
    pub(super) fn take_completion(&mut self, entry: &OVERLAPPED_ENTRY) -> Option<Op> {
        if std::ptr::eq(entry.lpOverlapped, &self.ov_recv) {
            self.recv_inflight = false;
            Some(Op::Recv)
        } else if std::ptr::eq(entry.lpOverlapped, &self.ov_send) {
            self.send_inflight = false;
            Some(Op::Send)
        } else {
            None
        }
    }

    /// `true` once a closing connection has nothing outstanding and may be released.
    pub(super) fn is_drained(&self) -> bool {
        self.closing && !self.recv_inflight && !self.send_inflight
    }
}

/// Every connection owned by the shard, keyed by its completion key (`conn_id`).
pub(super) struct IocpConns {
    /// Raw completion-port handle; the owning `OwnedHandle` lives in the shard's `ShardWaker`,
    /// which outlives every shard thread.
    pub(super) port: HANDLE,
    pub(super) map: FxHashMap<u32, Box<ConnState>>,
}

impl IocpConns {
    pub(super) fn new(port: HANDLE) -> Self {
        Self {
            port,
            map: FxHashMap::default(),
        }
    }

    /// Associate the socket with the shard's completion port and submit its first receive.
    pub(super) fn register(&mut self, conn: &mut ConnState) -> io::Result<()> {
        let sock = conn.socket() as HANDLE;
        // SAFETY: passes a live socket handle and the live completion port; on success the kernel
        // queues every later completion for this socket to `port` under the key `conn.id`.
        let associated = unsafe { CreateIoCompletionPort(sock, self.port, conn.id as usize, 0) };
        if associated == 0 {
            return Err(io::Error::last_os_error());
        }
        arm_recv(conn)
    }

    fn inflight(&self) -> usize {
        self.map
            .values()
            .filter(|conn| conn.recv_inflight || conn.send_inflight)
            .count()
    }
}

impl Drop for IocpConns {
    fn drop(&mut self) {
        // 1. Abort every outstanding operation ...
        for conn in self.map.values() {
            // SAFETY: live socket handle; aborting an operation that already completed is a no-op.
            unsafe { CancelIoEx(conn.socket() as HANDLE, std::ptr::null()) };
        }
        // 2. ... and wait for the aborts to be reported before any buffer or OVERLAPPED is freed.
        let mut entries = completion_entries();
        let deadline = Instant::now() + TEARDOWN_DEADLINE;
        while self.inflight() > 0 && Instant::now() < deadline {
            let n = dequeue(self.port, &mut entries, 25);
            for entry in &entries[..n] {
                if let Some(conn) = self.map.get_mut(&(entry.lpCompletionKey as u32)) {
                    conn.take_completion(entry);
                }
            }
        }
        // 3. Anything still outstanding is leaked rather than freed: the kernel may still write
        //    into its buffers, and this only happens while the shard is going away.
        for (_, conn) in self.map.drain() {
            if conn.recv_inflight || conn.send_inflight {
                std::mem::forget(conn);
            }
        }
    }
}

/// Create the shard's completion port. The caller owns (and closes) the returned handle.
pub(super) fn create_port() -> io::Result<OwnedHandle> {
    // SAFETY: `INVALID_HANDLE_VALUE` asks for a fresh port that is not bound to any file handle.
    let raw = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 0) };
    if raw == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a live port handle nobody else owns; ownership moves to the `OwnedHandle`.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw as _) })
}

/// A zeroed scratch buffer for [`dequeue`], reused for the lifetime of the shard.
pub(super) fn completion_entries() -> Vec<OVERLAPPED_ENTRY> {
    // SAFETY: `OVERLAPPED_ENTRY` is plain-old-data; an all-zero entry is never read.
    vec![unsafe { std::mem::zeroed() }; COMPLETION_BATCH]
}

/// Block up to `timeout_ms` for completion packets; returns how many were written to `entries`
/// (`0` on timeout).
pub(super) fn dequeue(port: HANDLE, entries: &mut [OVERLAPPED_ENTRY], timeout_ms: u32) -> usize {
    let (ptr, cap, mut removed) = (entries.as_mut_ptr(), entries.len() as u32, 0u32);
    // SAFETY: `entries` is valid for `entries.len()` elements; only `[..removed]` is read after.
    let ok = unsafe { GetQueuedCompletionStatusEx(port, ptr, cap, &mut removed, timeout_ms, 0) };
    if ok == 0 { 0 } else { removed as usize }
}

/// Submit one overlapped receive into the connection's dedicated, fixed-address buffer.
pub(super) fn arm_recv(conn: &mut ConnState) -> io::Result<()> {
    let buf = WSABUF {
        len: RECV_BUF_LEN as u32,
        buf: conn.recv_buf.as_mut_ptr(),
    };
    let (sock, mut n, mut flags) = (conn.socket(), 0u32, 0u32);
    conn.ov_recv = zeroed_overlapped();
    // SAFETY: `recv_buf` and `ov_recv` live in this heap-pinned `ConnState` and are not touched
    // again until the matching completion is dequeued; the other pointers reference call-local
    // values that Winsock only reads during the call. `n` and `flags` only describe a synchronous
    // completion; the authoritative byte count arrives with the completion packet.
    let rc = unsafe { WSARecv(sock, &buf, 1, &mut n, &mut flags, &mut conn.ov_recv, None) };
    check_pending(rc)?;
    conn.recv_inflight = true;
    Ok(())
}

/// Submit a send for `tx_pending`, unless a send is already in flight or nothing is queued.
pub(super) fn maybe_arm_send(conn: &mut ConnState) -> io::Result<()> {
    if conn.closing || conn.send_inflight || conn.tx_pending.is_empty() {
        return Ok(());
    }
    std::mem::swap(&mut conn.tx_inflight, &mut conn.tx_pending);
    conn.tx_pending.clear();
    conn.tx_inflight_off = 0;
    arm_send_current(conn)
}

fn arm_send_current(conn: &mut ConnState) -> io::Result<()> {
    // SAFETY: `tx_inflight_off` is always a valid boundary of `tx_inflight`.
    let buf = WSABUF {
        len: (conn.tx_inflight.len() - conn.tx_inflight_off) as u32,
        buf: unsafe { conn.tx_inflight.as_mut_ptr().add(conn.tx_inflight_off) },
    };
    let (sock, mut sent) = (conn.socket(), 0u32);
    conn.ov_send = zeroed_overlapped();
    // SAFETY: as for `arm_recv`; `tx_inflight` is never mutated while this send is in flight.
    let rc = unsafe { WSASend(sock, &buf, 1, &mut sent, 0, &mut conn.ov_send, None) };
    check_pending(rc)?;
    conn.send_inflight = true;
    Ok(())
}

/// Account for a finished send and keep submitting until every byte is out (short writes).
pub(super) fn complete_send(conn: &mut ConnState, sent: usize) -> io::Result<()> {
    conn.tx_inflight_off += sent;
    if conn.tx_inflight_off < conn.tx_inflight.len() {
        return arm_send_current(conn);
    }
    conn.tx_inflight.clear();
    conn.tx_inflight_off = 0;
    maybe_arm_send(conn)
}

/// Abort a closing connection's outstanding operations. Their cancelled completions are what
/// finally releases the connection.
pub(super) fn abort_pending(conn: &mut ConnState) {
    let sock = conn.socket() as HANDLE;
    // SAFETY: live socket handle; aborting an operation that already completed is a no-op.
    unsafe {
        if conn.recv_inflight {
            CancelIoEx(sock, &conn.ov_recv);
        }
        if conn.send_inflight {
            CancelIoEx(sock, &conn.ov_send);
        }
    }
}

/// Translate the return value of an overlapped Winsock call: anything but "completed now" or
/// "pending" is fatal for the connection.
fn check_pending(rc: i32) -> io::Result<()> {
    if rc != SOCKET_ERROR {
        return Ok(());
    }
    // SAFETY: no other Winsock call may run between the failing call and `WSAGetLastError`.
    let err = unsafe { WSAGetLastError() };
    if err == WSA_IO_PENDING {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(err))
    }
}

fn zeroed_overlapped() -> OVERLAPPED {
    // SAFETY: `OVERLAPPED` is plain-old-data and all-zero is its valid initial state.
    unsafe { std::mem::zeroed() }
}
