//! Portable POSIX `poll()` Thread-per-Core fallback reactor.
//!
//! Automatically used on macOS/BSD or Linux containers where seccomp blocks `io_uring_setup`.
//! Drives the exact same lock-free [`ShardContext`] state machine as the native `io_uring` reactor.

use std::io;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::time::Duration;

use rustc_hash::FxHashMap;

use crate::shard::{LocalWrite, ShardContext};

/// Hard per-connection outbound queue cap (16 MiB) preventing slow/abusive readers from OOMing
/// the broker (`rt#20`).
const MAX_CONN_TX_BYTES: usize = 16 * 1024 * 1024;

#[cfg(target_os = "linux")]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(target_os = "linux"))]
const SEND_FLAGS: libc::c_int = 0;

struct PollConn {
    fd: RawFd,
    rx_accum: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    overflow_close: bool,
}

impl PollConn {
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

pub(crate) fn run_poll_shard(listener: TcpListener, mut ctx: ShardContext) -> io::Result<()> {
    let listen_fd = listener.as_raw_fd();
    let wakers = std::sync::Arc::clone(&ctx.wakers);
    let my_waker = &wakers[ctx.shard_id as usize];
    let wake_fd = my_waker.read_fd();

    let mut next_conn_id: u32 = 1;
    let mut conns: FxHashMap<u32, PollConn> = FxHashMap::default();
    let mut fd_to_id: FxHashMap<RawFd, u32> = FxHashMap::default();
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(64);
    let mut local_writes: Vec<LocalWrite> = Vec::with_capacity(256);
    let mut read_buf = vec![0u8; 65536];
    let mut dead_ids: Vec<u32> = Vec::with_capacity(16);

    while !ctx.is_shutting_down() {
        ctx.drain_mesh(&mut local_writes);
        ctx.tick_timers(&mut local_writes);
        queue_writes(&mut conns, &mut local_writes);

        pollfds.clear();
        pollfds.push(libc::pollfd {
            fd: listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        pollfds.push(libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for conn in conns.values() {
            let mut ev = libc::POLLIN;
            if conn.tx_off < conn.tx_buf.len() {
                ev |= libc::POLLOUT;
            }
            pollfds.push(libc::pollfd {
                fd: conn.fd,
                events: ev,
                revents: 0,
            });
        }

        my_waker.sleeping.store(true, Ordering::SeqCst);
        let timeout_ms = if ctx.drain_mesh(&mut local_writes) > 0 || !local_writes.is_empty() {
            my_waker.sleeping.store(false, Ordering::Relaxed);
            queue_writes(&mut conns, &mut local_writes);
            0
        } else if ctx.has_scheduled_timers() {
            1
        } else {
            50
        };

        let ready = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        my_waker.sleeping.store(false, Ordering::Relaxed);

        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if pollfds[1].revents & libc::POLLIN != 0 {
            ctx.wakers[ctx.shard_id as usize].drain();
        }

        if pollfds[0].revents & libc::POLLIN != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.set_nodelay(true);
                        use std::os::fd::IntoRawFd;
                        let fd = stream.into_raw_fd();
                        let id = next_conn_id;
                        next_conn_id = next_conn_id.wrapping_add(1).max(1);
                        fd_to_id.insert(fd, id);
                        ctx.on_connection_opened();
                        conns.insert(
                            id,
                            PollConn {
                                fd,
                                rx_accum: Vec::new(),
                                tx_buf: Vec::with_capacity(8192),
                                tx_off: 0,
                                overflow_close: false,
                            },
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(e.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE)) =>
                    {
                        // Avoid 100% CPU busy-spin on FD exhaustion (`rt#27`).
                        std::thread::sleep(Duration::from_millis(10));
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        for pfd in &pollfds[2..] {
            if pfd.revents == 0 {
                continue;
            }
            let Some(&conn_id) = fd_to_id.get(&pfd.fd) else {
                continue;
            };
            let mut close = (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0;

            // Read POLLIN BEFORE honoring POLLHUP so unread bytes from half-closing peers
            // are never dropped (`rt#20`).
            if !close && (pfd.revents & libc::POLLIN != 0) {
                loop {
                    let n = unsafe {
                        libc::recv(pfd.fd, read_buf.as_mut_ptr().cast(), read_buf.len(), 0)
                    };
                    if n > 0 {
                        if let Some(conn) = conns.get_mut(&conn_id) {
                            let ok = ctx.process_incoming_bytes(
                                conn_id,
                                &mut conn.rx_accum,
                                &read_buf[..n as usize],
                                &mut local_writes,
                            );
                            if !ok {
                                close = true;
                                break;
                            }
                        }
                    } else if n == 0 {
                        close = true;
                        break;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        close = true;
                        break;
                    }
                }
            }

            if pfd.revents & libc::POLLHUP != 0 {
                close = true;
            }

            queue_writes(&mut conns, &mut local_writes);

            if !close && let Some(conn) = conns.get_mut(&conn_id) {
                if conn.overflow_close {
                    close = true;
                } else if conn.tx_off < conn.tx_buf.len() {
                    loop {
                        let slice = &conn.tx_buf[conn.tx_off..];
                        let n = unsafe {
                            libc::send(pfd.fd, slice.as_ptr().cast(), slice.len(), SEND_FLAGS)
                        };
                        if n > 0 {
                            conn.tx_off += n as usize;
                            conn.compact_tx();
                            break;
                        } else if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() != io::ErrorKind::WouldBlock {
                                close = true;
                            }
                            break;
                        } else {
                            break;
                        }
                    }
                }
            }

            if close {
                fd_to_id.remove(&pfd.fd);
                conns.remove(&conn_id);
                ctx.on_connection_closed(conn_id, &mut local_writes);
                unsafe {
                    libc::close(pfd.fd);
                }
            }
        }

        // Adaptive Group Commit for all durable records received in this poll tick
        let _ = ctx.commit_wal(&mut local_writes);

        // Attempt immediate flush of newly generated local writes without waiting for next poll
        queue_writes(&mut conns, &mut local_writes);
        dead_ids.clear();
        for (&conn_id, conn) in conns.iter_mut() {
            if conn.overflow_close {
                dead_ids.push(conn_id);
                continue;
            }
            if conn.tx_off < conn.tx_buf.len() {
                loop {
                    let slice = &conn.tx_buf[conn.tx_off..];
                    let n = unsafe {
                        libc::send(conn.fd, slice.as_ptr().cast(), slice.len(), SEND_FLAGS)
                    };
                    if n > 0 {
                        conn.tx_off += n as usize;
                        conn.compact_tx();
                        break;
                    } else if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() != io::ErrorKind::WouldBlock {
                            dead_ids.push(conn_id);
                        }
                        break;
                    } else {
                        break;
                    }
                }
            }
        }
        for conn_id in dead_ids.drain(..) {
            if let Some(conn) = conns.remove(&conn_id) {
                fd_to_id.remove(&conn.fd);
                ctx.on_connection_closed(conn_id, &mut local_writes);
                unsafe {
                    libc::close(conn.fd);
                }
            }
        }
    }

    for (_, conn) in conns {
        unsafe {
            libc::close(conn.fd);
        }
    }
    Ok(())
}

fn queue_writes(conns: &mut FxHashMap<u32, PollConn>, local_writes: &mut Vec<LocalWrite>) {
    for lw in local_writes.drain(..) {
        if let Some(conn) = conns.get_mut(&lw.conn_id) {
            let pending = conn
                .tx_buf
                .len()
                .saturating_sub(conn.tx_off)
                .saturating_add(lw.frame.len());
            if pending > MAX_CONN_TX_BYTES {
                conn.overflow_close = true;
                continue;
            }
            conn.tx_buf.extend_from_slice(lw.frame.as_slice());
        }
    }
}
