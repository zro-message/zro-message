//! Native Windows IOCP Thread-per-Core shard reactor.
//!
//! Drives the exact same lock-free [`ShardContext`] state machine as the Linux `io_uring`
//! reactor, sleeping in `GetQueuedCompletionStatusEx` until the kernel reports a finished
//! `WSARecv`/`WSASend`, a peer shard posts a wake-up packet, or the acceptor thread dispatches a
//! new connection. Buffer lifetimes and the abort/deferred-close rules live in
//! [`super::windows_iocp`].

use std::io;
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;

use crate::IOCP_WAKE_KEY;
use crate::shard::{LocalWrite, ShardContext};
use crate::windows_iocp::{
    ConnState, IocpConns, Op, abort_pending, arm_recv, complete_send, completion_entries,
    create_port, dequeue, maybe_arm_send,
};

/// Hard per-connection outbound queue cap (16 MiB) preventing slow/abusive readers from OOMing
/// the broker (`rt#20`).
const MAX_CONN_TX_BYTES: usize = 16 * 1024 * 1024;
/// Kernel wait while the Timing Wheel has timers (1 ms) and while fully idle (25 ms safety net:
/// wake-ups normally arrive as completion-port packets).
const TIMER_WAIT_MS: u32 = 1;
const IDLE_WAIT_MS: u32 = 25;

pub(crate) fn run_windows_shard(
    accept_rx: Receiver<TcpStream>,
    mut ctx: ShardContext,
) -> io::Result<()> {
    let wakers = std::sync::Arc::clone(&ctx.wakers);
    let my_waker = &wakers[ctx.shard_id as usize];
    let port = my_waker
        .attach_port(create_port()?)
        .ok_or_else(|| io::Error::other("shard waker already owns a completion port"))?;

    let mut next_conn_id: u32 = 1;
    let mut conns = IocpConns::new(port);
    let mut local_writes: Vec<LocalWrite> = Vec::with_capacity(256);
    let mut outbound = Outbound::default();
    let mut entries = completion_entries();

    while !ctx.is_shutting_down() {
        // 1. Register the connections the acceptor thread dispatched to this shard.
        accept_new(&accept_rx, &mut conns, &mut ctx, &mut next_conn_id);

        // 2. Drain cross-shard SPSC mesh & control plane, tick the Timing Wheel, queue outbound
        //    frames and submit sends for connections that have no send in flight.
        ctx.drain_mesh(&mut local_writes);
        ctx.tick_timers(&mut local_writes);
        flush_outbound(&mut conns, &mut ctx, &mut local_writes, &mut outbound);

        // 3. Coalesced sleep check: mark sleeping, then re-check every asynchronous source so a
        //    wake-up that raced with the work above is never lost.
        my_waker.sleeping.store(true, Ordering::SeqCst);
        let mut raced = accept_new(&accept_rx, &mut conns, &mut ctx, &mut next_conn_id);
        raced |= ctx.drain_mesh(&mut local_writes) > 0;
        raced |= !local_writes.is_empty();
        let timeout_ms = if raced {
            0
        } else if ctx.has_scheduled_timers() {
            TIMER_WAIT_MS
        } else {
            IDLE_WAIT_MS
        };

        // 4. Sleep in the kernel until a completion or wake-up packet arrives.
        let n = dequeue(port, &mut entries, timeout_ms);
        my_waker.sleeping.store(false, Ordering::Relaxed);

        // 5. Harvest the whole batch of completions in one pass (zero lock, one syscall).
        for entry in &entries[..n] {
            if entry.lpCompletionKey == IOCP_WAKE_KEY {
                continue;
            }
            let conn_id = entry.lpCompletionKey as u32;
            let Some(conn) = conns.map.get_mut(&conn_id) else {
                continue;
            };
            // `Internal` carries the NTSTATUS of the finished I/O; `0` is `STATUS_SUCCESS`.
            let ok = entry.Internal == 0;
            let bytes = entry.dwNumberOfBytesTransferred as usize;
            match conn.take_completion(entry) {
                Some(Op::Recv) => on_recv_complete(conn, ok, bytes, &mut ctx, &mut local_writes),
                Some(Op::Send) => on_send_complete(conn, ok, bytes, &mut ctx, &mut local_writes),
                None => continue,
            }
            if conn.is_drained() {
                conns.map.remove(&conn_id);
            }
        }

        // 6. Adaptive Group Commit: flush every durable record staged while handling this batch
        //    in ONE write + sync, then push the frames it produced right away.
        let _ = ctx.commit_wal(&mut local_writes);
        flush_outbound(&mut conns, &mut ctx, &mut local_writes, &mut outbound);
    }

    // `conns` aborts and drains every outstanding operation here before anything is freed.
    Ok(())
}

/// Register the connections dispatched by the acceptor thread; `true` if any were taken.
fn accept_new(
    accept_rx: &Receiver<TcpStream>,
    conns: &mut IocpConns,
    ctx: &mut ShardContext,
    next_conn_id: &mut u32,
) -> bool {
    let mut any = false;
    while let Ok(stream) = accept_rx.try_recv() {
        any = true;
        let _ = stream.set_nodelay(true);
        let conn_id = *next_conn_id;
        *next_conn_id = next_conn_id.wrapping_add(1).max(1);
        let mut conn = Box::new(ConnState::new(conn_id, stream));
        if conns.register(&mut conn).is_ok() {
            ctx.on_connection_opened();
            conns.map.insert(conn_id, conn);
        }
        // A failed registration leaves nothing in flight, so dropping `conn` closes the socket.
    }
    any
}

/// Scratch lists shared by consecutive [`flush_outbound`] calls; always drained before returning.
#[derive(Default)]
struct Outbound {
    /// Connections whose first pending bytes just arrived and may need a send submitted.
    dirty_send: Vec<u32>,
    /// Connections whose outbound queue exceeded `MAX_CONN_TX_BYTES`.
    overflow: Vec<u32>,
}

/// Queue pending local writes, tear down overflowed connections, and submit sends for
/// connections that have bytes ready and no send in flight.
fn flush_outbound(
    conns: &mut IocpConns,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
    out: &mut Outbound,
) {
    for lw in local_writes.drain(..) {
        let Some(conn) = conns.map.get_mut(&lw.conn_id) else {
            continue;
        };
        if conn.closing {
            continue;
        }
        if conn.queued_tx_len().saturating_add(lw.frame.len()) > MAX_CONN_TX_BYTES {
            out.overflow.push(lw.conn_id);
            continue;
        }
        let idle = conn.tx_pending.is_empty() && !conn.send_inflight;
        conn.tx_pending.extend_from_slice(lw.frame.as_slice());
        if idle {
            out.dirty_send.push(lw.conn_id);
        }
    }
    for conn_id in out.overflow.drain(..) {
        if let Some(conn) = conns.map.get_mut(&conn_id) {
            initiate_close(conn, ctx, local_writes);
            if conn.is_drained() {
                conns.map.remove(&conn_id);
            }
        }
    }
    for conn_id in out.dirty_send.drain(..) {
        if let Some(conn) = conns.map.get_mut(&conn_id) {
            if maybe_arm_send(conn).is_err() {
                initiate_close(conn, ctx, local_writes);
            }
            if conn.is_drained() {
                conns.map.remove(&conn_id);
            }
        }
    }
}

/// Begin tearing a connection down: release its router state, then abort its outstanding
/// operations. Their cancelled completions are what finally release the connection.
fn initiate_close(
    conn: &mut ConnState,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
) {
    if conn.closing {
        return;
    }
    conn.closing = true;
    ctx.on_connection_closed(conn.id, local_writes);
    abort_pending(conn);
}

/// A receive finished: parse the bytes and re-arm, or tear the connection down (`0` bytes means
/// the peer closed, a failed status means the socket broke).
fn on_recv_complete(
    conn: &mut ConnState,
    ok: bool,
    len: usize,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
) {
    let healthy = ok
        && len > 0
        && !conn.closing
        && ctx.process_incoming_bytes(
            conn.id,
            &mut conn.rx_accum,
            &conn.recv_buf[..len],
            local_writes,
        )
        && arm_recv(conn).is_ok();
    if !healthy {
        initiate_close(conn, ctx, local_writes);
    }
}

/// A send finished: hand over the next pending bytes, or tear the connection down.
fn on_send_complete(
    conn: &mut ConnState,
    ok: bool,
    sent: usize,
    ctx: &mut ShardContext,
    local_writes: &mut Vec<LocalWrite>,
) {
    if ok && !conn.closing && complete_send(conn, sent).is_ok() {
        return;
    }
    initiate_close(conn, ctx, local_writes);
}
