//! Native Linux `io_uring` Thread-per-Core shard reactor.
//!
//! Completion-safety invariants:
//! - Every `ConnState` is heap-pinned (`Box<ConnState>`) with dedicated fixed-address
//!   `recv_chunk: Box<[u8; 65536]>` and `tx_inflight: Vec<u8>` buffers that are NEVER
//!   reallocated or dropped while `recv_inflight` or `send_inflight` is `true`.
//! - Closing a connection cancels pending SQEs and defers `close(fd)` + `Box` drop until
//!   both `recv_inflight` and `send_inflight` return `false`.
//! - `UringGuard` guarantees `IoUring` is ALWAYS dropped BEFORE `conns`, `efd_buf`, `ts_fast`,
//!   and `ts_idle` on any normal exit, `?` error return, or unwind (`rt#5`).

use std::io;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::time::Duration;

use io_uring::types::{Fd, Timespec};
use io_uring::{IoUring, opcode};
use rustc_hash::FxHashMap;

use crate::shard::{LocalWrite, ShardContext};

const TAG_SHIFT: u32 = 56;
const TAG_ACCEPT: u64 = 1;
const TAG_EVENTFD: u64 = 2;
const TAG_TIMEOUT: u64 = 3;
const TAG_RECV: u64 = 4;
const TAG_SEND: u64 = 5;
const TAG_CANCEL: u64 = 6;

/// Hard per-connection outbound queue cap (16 MiB) preventing slow/abusive readers from OOMing
/// the broker (`rt#20`).
const MAX_CONN_TX_BYTES: usize = 16 * 1024 * 1024;

#[inline]
const fn encode_ud(tag: u64, conn_id: u32) -> u64 {
    (tag << TAG_SHIFT) | (conn_id as u64)
}

#[inline]
const fn decode_ud(ud: u64) -> (u64, u32) {
    (ud >> TAG_SHIFT, (ud & 0xFFFF_FFFF) as u32)
}

struct ConnState {
    id: u32,
    fd: RawFd,
    recv_chunk: Box<[u8; 65536]>,
    rx_accum: Vec<u8>,
    tx_inflight: Vec<u8>,
    tx_inflight_off: usize,
    tx_pending: Vec<u8>,
    recv_inflight: bool,
    send_inflight: bool,
    closing: bool,
}

impl ConnState {
    fn new(id: u32, fd: RawFd) -> Box<Self> {
        Box::new(Self {
            id,
            fd,
            recv_chunk: Box::new([0u8; 65536]),
            rx_accum: Vec::new(),
            tx_inflight: Vec::with_capacity(8192),
            tx_inflight_off: 0,
            tx_pending: Vec::with_capacity(8192),
            recv_inflight: false,
            send_inflight: false,
            closing: false,
        })
    }
}

/// RAII owner ensuring `ring` is ALWAYS dropped before any pinned buffers or connection FDs,
/// even on `?` error returns or panics (`rt#5`).
struct UringState {
    ring: Option<IoUring>,
    conns: FxHashMap<u32, Box<ConnState>>,
    efd_buf: Box<u64>,
    ts_fast: Box<Timespec>,
    ts_idle: Box<Timespec>,
}

impl Drop for UringState {
    fn drop(&mut self) {
        // 1. Drop IoUring FIRST so the kernel releases all references to buffers & FDs.
        drop(self.ring.take());
        // 2. Close all remaining client FDs cleanly.
        for (_, conn) in self.conns.drain() {
            unsafe {
                libc::close(conn.fd);
            }
        }
        // 3. `efd_buf`, `ts_fast`, `ts_idle`, and `conns` drop safely afterwards.
    }
}

fn configure_accepted_fd(fd: RawFd) {
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

#[inline]
fn push_sqe(ring: &mut IoUring, entry: &io_uring::squeue::Entry) -> io::Result<()> {
    // SAFETY: Caller guarantees buffers referenced by `entry` remain valid until CQE returns.
    unsafe {
        if ring.submission().push(entry).is_err() {
            ring.submit()?;
            ring.submission()
                .push(entry)
                .map_err(|_| io::Error::other("io_uring submission queue full"))?;
        }
    }
    Ok(())
}

pub(crate) fn run_uring_shard(
    listener: TcpListener,
    mut ctx: ShardContext,
    ring_entries: u32,
) -> io::Result<()> {
    let ring = IoUring::builder()
        .setup_single_issuer()
        .setup_coop_taskrun()
        .build(ring_entries)
        .or_else(|_| IoUring::new(ring_entries))?;

    let mut state = UringState {
        ring: Some(ring),
        conns: FxHashMap::default(),
        efd_buf: Box::new(0),
        ts_fast: Box::new(Timespec::new().nsec(1_000_000)), // 1 ms when timers active
        ts_idle: Box::new(Timespec::new().nsec(25_000_000)), // 25 ms when idle
    };

    let listen_fd = listener.as_raw_fd();
    let wakers = std::sync::Arc::clone(&ctx.wakers);
    let my_waker = &wakers[ctx.shard_id as usize];
    let efd = my_waker.read_fd();

    let mut efd_armed = false;
    let mut accept_armed = false;
    let mut timeout_armed = false;
    let mut timeout_is_idle = false;

    let mut next_conn_id: u32 = 1;
    let mut local_writes: Vec<LocalWrite> = Vec::with_capacity(256);
    let mut dirty_send_conns: Vec<u32> = Vec::with_capacity(128);
    let mut overflow_close_conns: Vec<u32> = Vec::with_capacity(16);
    let mut cqes: Vec<(u64, i32)> = Vec::with_capacity(256);

    // Arm initial accept + eventfd read
    arm_accept(state.ring.as_mut().unwrap(), listen_fd, &mut accept_armed)?;
    arm_eventfd(
        state.ring.as_mut().unwrap(),
        efd,
        &mut state.efd_buf,
        &mut efd_armed,
    )?;

    while !ctx.is_shutting_down() {
        // 1. Drain cross-shard SPSC mesh & control plane + tick Timing Wheel
        ctx.drain_mesh(&mut local_writes);
        ctx.tick_timers(&mut local_writes);
        flush_local_writes(
            &mut state.conns,
            &mut local_writes,
            &mut dirty_send_conns,
            &mut overflow_close_conns,
        );
        close_overflow_conns(
            state.ring.as_mut().unwrap(),
            &mut state.conns,
            &mut overflow_close_conns,
            &mut ctx,
            &mut local_writes,
        )?;

        // 2. Submit any pending sends for connections that aren't currently sending
        for conn_id in dirty_send_conns.drain(..) {
            if let Some(conn) = state.conns.get_mut(&conn_id) {
                maybe_arm_send(state.ring.as_mut().unwrap(), conn)?;
            }
        }

        // 3. Re-arm accept / eventfd / timer SQEs if needed
        if !accept_armed {
            arm_accept(state.ring.as_mut().unwrap(), listen_fd, &mut accept_armed)?;
        }
        if !efd_armed {
            arm_eventfd(
                state.ring.as_mut().unwrap(),
                efd,
                &mut state.efd_buf,
                &mut efd_armed,
            )?;
        }
        if timeout_armed && timeout_is_idle && ctx.has_scheduled_timers() {
            // Upgrade idle 25ms timeout immediately to 1ms timer precision!
            let cancel_to = opcode::AsyncCancel::new(encode_ud(TAG_TIMEOUT, 0))
                .build()
                .user_data(encode_ud(TAG_CANCEL, 0));
            let _ = push_sqe(state.ring.as_mut().unwrap(), &cancel_to);
            timeout_is_idle = false;
        }
        if !timeout_armed {
            let is_idle = !ctx.has_scheduled_timers();
            let ts_ptr: *const Timespec = if is_idle {
                &*state.ts_idle
            } else {
                &*state.ts_fast
            };
            let sqe = opcode::Timeout::new(ts_ptr)
                .build()
                .user_data(encode_ud(TAG_TIMEOUT, 0));
            push_sqe(state.ring.as_mut().unwrap(), &sqe)?;
            timeout_armed = true;
            timeout_is_idle = is_idle;
        }

        // 4. Coalesced sleep check: mark sleeping, double-check mesh to prevent lost wakeup
        my_waker.sleeping.store(true, Ordering::SeqCst);

        // If any peer pushed right before we set sleeping=true, don't block!
        let waited = if ctx.drain_mesh(&mut local_writes) > 0 || !local_writes.is_empty() {
            my_waker.sleeping.store(false, Ordering::Relaxed);
            flush_local_writes(
                &mut state.conns,
                &mut local_writes,
                &mut dirty_send_conns,
                &mut overflow_close_conns,
            );
            close_overflow_conns(
                state.ring.as_mut().unwrap(),
                &mut state.conns,
                &mut overflow_close_conns,
                &mut ctx,
                &mut local_writes,
            )?;
            for conn_id in dirty_send_conns.drain(..) {
                if let Some(conn) = state.conns.get_mut(&conn_id) {
                    maybe_arm_send(state.ring.as_mut().unwrap(), conn)?;
                }
            }
            state.ring.as_mut().unwrap().submit()?
        } else {
            let res = state.ring.as_mut().unwrap().submit_and_wait(1);
            my_waker.sleeping.store(false, Ordering::Relaxed);
            match res {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        let _ = waited;

        // 5. Harvest all ready CQEs in one tight loop (zero lock, zero syscall!)
        cqes.clear();
        {
            let mut cq = state.ring.as_mut().unwrap().completion();
            for cqe in &mut cq {
                cqes.push((cqe.user_data(), cqe.result()));
            }
        }

        for &(ud, res) in &cqes {
            let (tag, conn_id) = decode_ud(ud);
            match tag {
                TAG_ACCEPT => {
                    accept_armed = false;
                    if res >= 0 {
                        let fd = res as RawFd;
                        configure_accepted_fd(fd);
                        let id = next_conn_id;
                        next_conn_id = next_conn_id.wrapping_add(1).max(1);
                        let mut conn = ConnState::new(id, fd);
                        ctx.on_connection_opened();
                        arm_recv(state.ring.as_mut().unwrap(), &mut conn)?;
                        state.conns.insert(id, conn);
                    } else if res == -libc::EMFILE || res == -libc::ENFILE {
                        // Avoid 100% CPU busy-spin on FD exhaustion (`rt#27`).
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                TAG_EVENTFD => {
                    efd_armed = false;
                }
                TAG_TIMEOUT => {
                    timeout_armed = false;
                    ctx.tick_timers(&mut local_writes);
                }
                TAG_RECV => {
                    let mut should_remove = false;
                    if let Some(conn) = state.conns.get_mut(&conn_id) {
                        conn.recv_inflight = false;
                        if res > 0 && !conn.closing {
                            let n = res as usize;
                            let ok = ctx.process_incoming_bytes(
                                conn_id,
                                &mut conn.rx_accum,
                                &conn.recv_chunk[..n],
                                &mut local_writes,
                            );
                            if ok {
                                arm_recv(state.ring.as_mut().unwrap(), conn)?;
                            } else {
                                initiate_close(
                                    state.ring.as_mut().unwrap(),
                                    conn,
                                    &mut ctx,
                                    &mut local_writes,
                                )?;
                            }
                        } else if (res == -libc::EINTR || res == -libc::EAGAIN) && !conn.closing {
                            arm_recv(state.ring.as_mut().unwrap(), conn)?;
                        } else {
                            // Peer closed (res == 0) or fatal error
                            initiate_close(
                                state.ring.as_mut().unwrap(),
                                conn,
                                &mut ctx,
                                &mut local_writes,
                            )?;
                        }
                        if conn.closing && !conn.recv_inflight && !conn.send_inflight {
                            should_remove = true;
                        }
                    }
                    if should_remove && let Some(conn) = state.conns.remove(&conn_id) {
                        unsafe {
                            libc::close(conn.fd);
                        }
                    }
                }
                TAG_SEND => {
                    let mut should_remove = false;
                    if let Some(conn) = state.conns.get_mut(&conn_id) {
                        conn.send_inflight = false;
                        if res > 0 && !conn.closing {
                            conn.tx_inflight_off += res as usize;
                            if conn.tx_inflight_off < conn.tx_inflight.len() {
                                // Short write: submit remaining bytes of `tx_inflight`
                                arm_send_current(state.ring.as_mut().unwrap(), conn)?;
                            } else {
                                conn.tx_inflight.clear();
                                conn.tx_inflight_off = 0;
                                // Immediately coalesce any bytes queued while previous send ran
                                maybe_arm_send(state.ring.as_mut().unwrap(), conn)?;
                            }
                        } else if (res == -libc::EINTR || res == -libc::EAGAIN) && !conn.closing {
                            arm_send_current(state.ring.as_mut().unwrap(), conn)?;
                        } else {
                            initiate_close(
                                state.ring.as_mut().unwrap(),
                                conn,
                                &mut ctx,
                                &mut local_writes,
                            )?;
                        }
                        if conn.closing && !conn.recv_inflight && !conn.send_inflight {
                            should_remove = true;
                        }
                    }
                    if should_remove && let Some(conn) = state.conns.remove(&conn_id) {
                        unsafe {
                            libc::close(conn.fd);
                        }
                    }
                }
                TAG_CANCEL => {}
                _ => {}
            }
        }

        // Adaptive Group Commit: flush all durable WAL records staged across this entire CQE batch
        // in ONE single 4KB-aligned O_DIRECT pwrite + ONE single fdatasync!
        let _ = ctx.commit_wal(&mut local_writes);

        // Flush any outbound frames generated by CQE processing right away
        flush_local_writes(
            &mut state.conns,
            &mut local_writes,
            &mut dirty_send_conns,
            &mut overflow_close_conns,
        );
        close_overflow_conns(
            state.ring.as_mut().unwrap(),
            &mut state.conns,
            &mut overflow_close_conns,
            &mut ctx,
            &mut local_writes,
        )?;
        for conn_id in dirty_send_conns.drain(..) {
            if let Some(conn) = state.conns.get_mut(&conn_id) {
                maybe_arm_send(state.ring.as_mut().unwrap(), conn)?;
            }
        }
    }

    // `state` drops here in guaranteed safe order: `IoUring` first, then FDs, then buffers.
    Ok(())
}

fn arm_accept(ring: &mut IoUring, listen_fd: RawFd, armed: &mut bool) -> io::Result<()> {
    let sqe = opcode::Accept::new(Fd(listen_fd), std::ptr::null_mut(), std::ptr::null_mut())
        .build()
        .user_data(encode_ud(TAG_ACCEPT, 0));
    push_sqe(ring, &sqe)?;
    *armed = true;
    Ok(())
}

fn arm_eventfd(
    ring: &mut IoUring,
    efd: RawFd,
    efd_buf: &mut Box<u64>,
    armed: &mut bool,
) -> io::Result<()> {
    let ptr: *mut u8 = (&mut **efd_buf as *mut u64).cast();
    let sqe = opcode::Read::new(Fd(efd), ptr, 8)
        .build()
        .user_data(encode_ud(TAG_EVENTFD, 0));
    push_sqe(ring, &sqe)?;
    *armed = true;
    Ok(())
}

fn arm_recv(ring: &mut IoUring, conn: &mut ConnState) -> io::Result<()> {
    let sqe = opcode::Recv::new(
        Fd(conn.fd),
        conn.recv_chunk.as_mut_ptr(),
        conn.recv_chunk.len() as u32,
    )
    .build()
    .user_data(encode_ud(TAG_RECV, conn.id));
    push_sqe(ring, &sqe)?;
    conn.recv_inflight = true;
    Ok(())
}

fn maybe_arm_send(ring: &mut IoUring, conn: &mut ConnState) -> io::Result<()> {
    if conn.closing || conn.send_inflight || conn.tx_pending.is_empty() {
        return Ok(());
    }
    std::mem::swap(&mut conn.tx_inflight, &mut conn.tx_pending);
    conn.tx_pending.clear();
    conn.tx_inflight_off = 0;
    arm_send_current(ring, conn)
}

fn arm_send_current(ring: &mut IoUring, conn: &mut ConnState) -> io::Result<()> {
    let rem = conn.tx_inflight.len() - conn.tx_inflight_off;
    let len = rem.min(u32::MAX as usize) as u32;
    // SAFETY: `tx_inflight` is untouched until `TAG_SEND` CQE returns.
    let ptr = unsafe { conn.tx_inflight.as_ptr().add(conn.tx_inflight_off) };
    let sqe = opcode::Send::new(Fd(conn.fd), ptr, len)
        .flags(libc::MSG_NOSIGNAL)
        .build()
        .user_data(encode_ud(TAG_SEND, conn.id));
    push_sqe(ring, &sqe)?;
    conn.send_inflight = true;
    Ok(())
}

fn initiate_close(
    ring: &mut IoUring,
    conn: &mut ConnState,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
) -> io::Result<()> {
    if conn.closing {
        return Ok(());
    }
    conn.closing = true;
    ctx.on_connection_closed(conn.id, local_writes);
    if conn.recv_inflight {
        let cancel = opcode::AsyncCancel::new(encode_ud(TAG_RECV, conn.id))
            .build()
            .user_data(encode_ud(TAG_CANCEL, conn.id));
        let _ = push_sqe(ring, &cancel);
    }
    if conn.send_inflight {
        let cancel = opcode::AsyncCancel::new(encode_ud(TAG_SEND, conn.id))
            .build()
            .user_data(encode_ud(TAG_CANCEL, conn.id));
        let _ = push_sqe(ring, &cancel);
    }
    Ok(())
}

fn flush_local_writes(
    conns: &mut FxHashMap<u32, Box<ConnState>>,
    local_writes: &mut Vec<LocalWrite>,
    dirty_send_conns: &mut Vec<u32>,
    overflow_close_conns: &mut Vec<u32>,
) {
    for lw in local_writes.drain(..) {
        if let Some(conn) = conns.get_mut(&lw.conn_id)
            && !conn.closing
        {
            let queued = conn
                .tx_pending
                .len()
                .saturating_add(conn.tx_inflight.len().saturating_sub(conn.tx_inflight_off))
                .saturating_add(lw.frame.len());
            if queued > MAX_CONN_TX_BYTES {
                overflow_close_conns.push(lw.conn_id);
                continue;
            }
            if conn.tx_pending.is_empty() && !conn.send_inflight {
                dirty_send_conns.push(lw.conn_id);
            }
            conn.tx_pending.extend_from_slice(lw.frame.as_slice());
        }
    }
}

fn close_overflow_conns(
    ring: &mut IoUring,
    conns: &mut FxHashMap<u32, Box<ConnState>>,
    overflow_close_conns: &mut Vec<u32>,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
) -> io::Result<()> {
    for conn_id in overflow_close_conns.drain(..) {
        let mut should_remove = false;
        if let Some(conn) = conns.get_mut(&conn_id) {
            initiate_close(ring, conn, ctx, local_writes)?;
            if conn.closing && !conn.recv_inflight && !conn.send_inflight {
                should_remove = true;
            }
        }
        if should_remove && let Some(conn) = conns.remove(&conn_id) {
            unsafe {
                libc::close(conn.fd);
            }
        }
    }
    Ok(())
}
