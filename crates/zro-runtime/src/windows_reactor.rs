//! Portable Windows Thread-per-Core reactor.
//!
//! Drives the exact same lock-free [`ShardContext`] state machine as the Linux `io_uring`
//! and POSIX `poll` reactors, accepting sockets distributed round-robin from the main
//! Windows TCP listener thread.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::time::Duration;

use rustc_hash::FxHashMap;

use crate::shard::{LocalWrite, ShardContext};

const MAX_CONN_TX_BYTES: usize = 16 * 1024 * 1024;

struct WinConn {
    stream: TcpStream,
    rx_accum: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    overflow_close: bool,
}

impl WinConn {
    #[inline]
    fn compact_tx(&mut self) {
        if self.tx_off == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        } else if self.tx_off >= 4096 {
            self.tx_buf.drain(..self.tx_off);
            self.tx_off = 0;
        }
    }
}

pub(crate) fn run_windows_shard(
    accept_rx: Receiver<TcpStream>,
    mut ctx: ShardContext,
) -> io::Result<()> {
    let wakers = std::sync::Arc::clone(&ctx.wakers);
    let my_waker = &wakers[ctx.shard_id as usize];

    let mut next_conn_id: u32 = 1;
    let mut conns: FxHashMap<u32, WinConn> = FxHashMap::default();
    let mut local_writes: Vec<LocalWrite> = Vec::with_capacity(256);
    let mut read_buf = vec![0u8; 65536];
    let mut dead_ids: Vec<u32> = Vec::with_capacity(16);
    let mut conn_ids: Vec<u32> = Vec::with_capacity(64);

    while !ctx.is_shutting_down() {
        let mut active = false;

        // 1. Accept any newly dispatched TCP connections.
        while let Ok(stream) = accept_rx.try_recv() {
            let _ = stream.set_nonblocking(true);
            let _ = stream.set_nodelay(true);
            let id = next_conn_id;
            next_conn_id = next_conn_id.wrapping_add(1).max(1);
            ctx.on_connection_opened();
            conns.insert(
                id,
                WinConn {
                    stream,
                    rx_accum: Vec::new(),
                    tx_buf: Vec::with_capacity(8192),
                    tx_off: 0,
                    overflow_close: false,
                },
            );
            active = true;
        }

        // 2. Drain inter-shard mesh & fire Timing Wheel timers.
        if ctx.drain_mesh(&mut local_writes) > 0 {
            active = true;
        }
        ctx.tick_timers(&mut local_writes);
        if !local_writes.is_empty() {
            active = true;
            queue_writes(&mut conns, &mut local_writes);
        }

        // 3. Non-blocking read from all active connections.
        conn_ids.clear();
        conn_ids.extend(conns.keys().copied());
        dead_ids.clear();

        for &conn_id in &conn_ids {
            let mut close = false;
            if let Some(conn) = conns.get_mut(&conn_id) {
                loop {
                    match conn.stream.read(&mut read_buf) {
                        Ok(0) => {
                            close = true;
                            break;
                        }
                        Ok(n) => {
                            active = true;
                            let ok = ctx.process_incoming_bytes(
                                conn_id,
                                &mut conn.rx_accum,
                                &read_buf[..n],
                                &mut local_writes,
                            );
                            if !ok {
                                close = true;
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            close = true;
                            break;
                        }
                    }
                }
            }
            if close {
                dead_ids.push(conn_id);
            }
        }

        // 4. Adaptive Group Commit for all durable records received in this tick.
        let _ = ctx.commit_wal(&mut local_writes);

        // 5. Flush outbound buffers across all connections.
        queue_writes(&mut conns, &mut local_writes);
        for (&conn_id, conn) in conns.iter_mut() {
            if conn.overflow_close {
                if !dead_ids.contains(&conn_id) {
                    dead_ids.push(conn_id);
                }
                continue;
            }
            if conn.tx_off < conn.tx_buf.len() {
                loop {
                    match conn.stream.write(&conn.tx_buf[conn.tx_off..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            active = true;
                            conn.tx_off += n;
                            conn.compact_tx();
                            if conn.tx_off >= conn.tx_buf.len() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if !dead_ids.contains(&conn_id) {
                                dead_ids.push(conn_id);
                            }
                            break;
                        }
                    }
                }
            }
        }

        // 6. Clean up closed/overflowed connections.
        for cid in dead_ids.drain(..) {
            if conns.remove(&cid).is_some() {
                ctx.on_connection_closed(cid, &mut local_writes);
            }
        }
        queue_writes(&mut conns, &mut local_writes);

        if !active {
            my_waker.sleeping.store(true, Ordering::SeqCst);
            if ctx.drain_mesh(&mut local_writes) == 0 && local_writes.is_empty() {
                let wait = if ctx.has_scheduled_timers() {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(2)
                };
                std::thread::sleep(wait);
            }
            my_waker.sleeping.store(false, Ordering::Relaxed);
        }
    }

    ctx.flush_on_shutdown();
    Ok(())
}

fn queue_writes(conns: &mut FxHashMap<u32, WinConn>, writes: &mut Vec<LocalWrite>) {
    for w in writes.drain(..) {
        if let Some(conn) = conns.get_mut(&w.conn_id) {
            let pending = conn.tx_buf.len().saturating_sub(conn.tx_off);
            if pending.saturating_add(w.data.len()) > MAX_CONN_TX_BYTES {
                conn.overflow_close = true;
                continue;
            }
            conn.tx_buf.extend_from_slice(&w.data);
        }
    }
}
