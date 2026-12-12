mod pacer;
mod report;

use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use pacer::OpenLoopPacer;
use report::LatencyReport;
use zro_client::{PublishOptions, ZroClient, ZroClusterClient};
use zro_cluster::{ClusterConfig, ClusterPeer};
use zro_mem::{SharedBuf, SlabClass, SlabPool, spsc_ring};
use zro_proto::{
    DeliveryCategory, DeliveryTier, FrameFlags, FrameHeader, FrameView, Opcode, UuidV7,
    encode_frame,
};
use zro_runtime::{BrokerConfig, BrokerServer};

#[derive(Parser, Debug)]
#[command(
    name = "zro-bench",
    about = "Open-loop low-latency benchmark suite for zromessage"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Phase 0 sanity benchmark: cross-thread open-loop UUIDv7 + ZROv1 encode -> SPSC -> decode
    Pipeline {
        #[arg(long, default_value_t = 200_000)]
        rate: u64,
        #[arg(long, default_value_t = 3)]
        duration_secs: u64,
        #[arg(long, default_value_t = 128)]
        payload_bytes: usize,
        #[arg(long, default_value_t = 0)]
        max_consumers: u32,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long, default_value_t = false)]
        crc: bool,
    },

    /// Phase 1 live TCP open-loop pub -> zrod (io_uring) -> sub end-to-end latency benchmark
    Tcp {
        /// Connect to an external zrod address; omit to launch an embedded live zrod broker
        #[arg(long)]
        addr: Option<SocketAddr>,

        /// Number of shards when launching an embedded broker (default: 4)
        #[arg(long, default_value_t = 4)]
        shards: usize,

        /// Force POSIX poll fallback when launching embedded broker
        #[arg(long, default_value_t = false)]
        force_poll: bool,

        /// Constant open-loop publish rate (messages/second)
        #[arg(long, default_value_t = 50_000)]
        rate: u64,

        /// Measurement duration in seconds
        #[arg(long, default_value_t = 3)]
        duration_secs: u64,

        /// Message payload size in bytes (>= 8, <= 65000)
        #[arg(long, default_value_t = 128)]
        payload_bytes: usize,

        /// Delivery category cap: 0 = Broadcast, 1 = 1-to-1, N = Max N consumers
        #[arg(long, default_value_t = 1)]
        max_consumers: u32,

        /// Enable hardware CRC32C on every message
        #[arg(long, default_value_t = false)]
        crc: bool,

        /// Enable Tier 1 Durable O_DIRECT WAL + fdatasync Group Commit (`PubAck` latency)
        #[arg(long, default_value_t = false)]
        durable: bool,

        /// Number of concurrent publisher connections (exercises Adaptive Group Commit under --durable)
        #[arg(long, default_value_t = 1)]
        publishers: usize,

        /// Optional directory for durable WAL (defaults to a fresh temporary dir)
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },

    /// Phase 3 live 3-node Multi-Raft (RF=3) Quorum benchmark
    Cluster {
        /// Number of Fixed-K Partition Raft Groups (default: 32)
        #[arg(long, default_value_t = 32)]
        partitions: u16,

        /// Concurrent publisher threads across partitions
        #[arg(long, default_value_t = 8)]
        publishers: usize,

        /// Total messages across all publishers
        #[arg(long, default_value_t = 16_000)]
        messages: u64,

        /// Message payload size in bytes
        #[arg(long, default_value_t = 1024)]
        payload_bytes: usize,

        /// Disable fdatasync on Raft WAL (measure pure 3-node Raft network replication)
        #[arg(long, default_value_t = false)]
        no_wal_sync: bool,
    },

    /// Apples-to-apples comparison with `api-worker-fix-v2` Trade Command -> Worker -> Result flow
    TradeRt {
        /// Number of round-trip commands to run per mode
        #[arg(long, default_value_t = 2_000)]
        count: usize,

        /// Command payload size in bytes (SendOrderRequest protobuf ~160B)
        #[arg(long, default_value_t = 160)]
        cmd_bytes: usize,

        /// Result payload size in bytes (TradeCommandResult protobuf ~120B)
        #[arg(long, default_value_t = 120)]
        res_bytes: usize,
    },
}

struct WireMsg {
    scheduled_at: Instant,
    frame: SharedBuf,
}

fn run_pipeline(
    rate: u64,
    duration_secs: u64,
    payload_bytes: usize,
    max_consumers: u32,
    delay_ms: u64,
    crc: bool,
) {
    let total_msgs = rate.saturating_mul(duration_secs).max(1);
    let category = DeliveryCategory::from_max_consumers(max_consumers);
    let (mut tx, mut rx) = spsc_ring::<WireMsg>(4096);

    let producer = thread::spawn(move || {
        let pool = SlabPool::new(SlabClass::B64K, 32);
        let payload = vec![0x5Au8; payload_bytes];
        let flags = FrameFlags::EMPTY
            .with_tier(DeliveryTier::Ephemeral)
            .with_crc(crc);

        let mut pacer = OpenLoopPacer::new(rate);
        for _ in 0..total_msgs {
            let (_seq, scheduled_at) = pacer.next_tick();
            let mut slab = pool.acquire().expect("local slab available");
            let uuid = UuidV7::now();
            let deliver_at_ms = if delay_ms > 0 {
                uuid.timestamp_ms().saturating_add(delay_ms)
            } else {
                0
            };
            let hdr = FrameHeader::new(Opcode::Pub, 42, uuid)
                .with_category(category)
                .with_deliver_at_ms(deliver_at_ms)
                .with_flags(flags);

            let n = encode_frame(hdr, &[], &payload, slab.as_capacity_mut())
                .expect("encode ZROv1 frame");
            slab.set_len(n);

            let mut msg = WireMsg {
                scheduled_at,
                frame: SharedBuf::from_slice(slab.as_slice()),
            };
            while let Err(returned) = tx.try_push(msg) {
                msg = returned;
                std::hint::spin_loop();
            }
        }
    });

    let start = Instant::now();
    let mut report = LatencyReport::new(payload_bytes);
    let mut received = 0u64;
    let mut batch = Vec::with_capacity(64);

    while received < total_msgs {
        batch.clear();
        let n = rx.pop_batch(&mut batch, 64);
        if n == 0 {
            std::hint::spin_loop();
            continue;
        }
        for msg in batch.drain(..) {
            let (view, _) = FrameView::decode(msg.frame.as_slice()).expect("valid ZROv1 frame");
            debug_assert_eq!(view.header.subject_id, 42);
            debug_assert!(view.header.msg_uuid.is_valid_v7());
            debug_assert_eq!(view.header.category(), category);
            debug_assert_eq!(view.payload.len(), payload_bytes);
            let lat_ns = msg.scheduled_at.elapsed().as_nanos() as u64;
            report.record_ns(lat_ns);
            received += 1;
        }
    }

    let elapsed = start.elapsed().max(Duration::from_nanos(1));
    producer.join().unwrap();
    report.set_elapsed(elapsed);
    report.print_summary(&format!(
        "Phase 0 Open-Loop Cross-Core Pipeline (UUIDv7 + ZROv1, cat={category:?}, crc={crc})"
    ));
}

#[cfg(target_os = "linux")]
fn pin_to_core(core: usize) {
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    unsafe {
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut cpuset);
        libc::CPU_SET((core % cpus) % 1024, &mut cpuset);
        let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpuset);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_tcp_bench(
    addr: Option<SocketAddr>,
    shards: usize,
    force_poll: bool,
    rate: u64,
    duration_secs: u64,
    payload_bytes: usize,
    max_consumers: u32,
    crc: bool,
    durable: bool,
    publishers: usize,
    data_dir: Option<PathBuf>,
) {
    let payload_len = payload_bytes.max(8);
    let category = DeliveryCategory::from_max_consumers(max_consumers);

    let temp_wal_dir = if durable && addr.is_none() && data_dir.is_none() {
        let p = std::env::temp_dir().join(format!(
            "zro-bench-wal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Some(p)
    } else {
        None
    };
    let effective_data_dir = data_dir.or_else(|| temp_wal_dir.clone());

    let embedded_broker = if addr.is_none() {
        Some(
            BrokerServer::start(BrokerConfig {
                listen_addr: "127.0.0.1:0".parse().unwrap(),
                shards,
                pin_cores: true,
                ring_entries: 4096,
                mesh_ring_capacity: 8192,
                force_poll_fallback: force_poll,
                data_dir: effective_data_dir,
                wal_sync: true,
                ..BrokerConfig::default()
            })
            .expect("start embedded zrod"),
        )
    } else {
        None
    };

    let target_addr = addr.unwrap_or_else(|| embedded_broker.as_ref().unwrap().local_addr());
    let backend_label = embedded_broker
        .as_ref()
        .map(|b| b.backend_name())
        .unwrap_or("external zrod");

    if durable {
        // Phase 2 Durable Write-to-PubAck Benchmark (exercises Adaptive Group Commit across N publishers!)
        let num_pubs = publishers.max(1);
        let per_pub_msgs = (rate.saturating_mul(duration_secs) / num_pubs as u64).max(1);
        let start = Instant::now();
        let barrier = Arc::new(Barrier::new(num_pubs));

        let mut handles = Vec::with_capacity(num_pubs);
        for p_idx in 0..num_pubs {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let mut cli = ZroClient::connect(target_addr).expect("durable pub connect");
                let sid = cli.register_subject("bench.durable").expect("reg subject");
                let opts = PublishOptions {
                    category,
                    deliver_at_ms: 0,
                    tier: DeliveryTier::LocalWal,
                    priority: 0,
                    crc,
                    msg_uuid: None,
                    origin_cluster_id: None,
                };
                let payload = vec![0x5Au8; payload_len];
                b.wait();
                let mut latencies = Vec::with_capacity(per_pub_msgs as usize);
                for _ in 0..per_pub_msgs {
                    let t0 = Instant::now();
                    cli.publish_durable_by_id(sid, &payload, opts)
                        .expect("durable pub_ack");
                    latencies.push(t0.elapsed().as_nanos() as u64);
                }
                let _ = p_idx;
                latencies
            }));
        }

        let mut report = LatencyReport::new(payload_len);
        for h in handles {
            for ns in h.join().expect("pub thread") {
                report.record_ns(ns);
            }
        }
        report.set_elapsed(start.elapsed());
        report.print_summary(&format!(
            "Phase 2 Durable O_DIRECT WAL + fdatasync ({backend_label}, shards={shards}, pubs={num_pubs}, crc={crc})"
        ));

        if let Some(b) = embedded_broker {
            b.shutdown();
        }
        if let Some(p) = temp_wal_dir {
            let _ = fs::remove_dir_all(p);
        }
        return;
    }

    let warmup_msgs: u64 = (rate / 5).clamp(1_000, 10_000);
    let total_msgs: u64 = rate.saturating_mul(duration_secs).max(1);
    let bench_epoch = Instant::now();
    let ready = Arc::new(Barrier::new(2));

    let ready_sub = Arc::clone(&ready);
    let sub_core = shards + 1;
    let sub_thread = thread::spawn(move || {
        #[cfg(target_os = "linux")]
        pin_to_core(sub_core);
        let mut sub = ZroClient::connect(target_addr).expect("sub connect");
        sub.subscribe("bench.latency", 65_536).expect("sub");
        ready_sub.wait();

        // Drain warm-up messages (not recorded in histogram)
        for _ in 0..warmup_msgs {
            sub.next_message(Some(Duration::from_secs(5)))
                .expect("warmup recv")
                .expect("warmup msg");
        }

        let measure_start = Instant::now();
        let mut report = LatencyReport::new(payload_len);
        for _ in 0..total_msgs {
            let msg = sub
                .next_message(Some(Duration::from_secs(5)))
                .expect("bench recv")
                .expect("bench msg");
            let now_off = bench_epoch.elapsed().as_nanos() as u64;
            let sched_off = u64::from_le_bytes(msg.payload[..8].try_into().unwrap());
            let lat_ns = now_off.saturating_sub(sched_off);
            report.record_ns(lat_ns);
        }
        report.set_elapsed(measure_start.elapsed());
        report
    });

    #[cfg(target_os = "linux")]
    pin_to_core(shards);
    let mut pub_cli = ZroClient::connect(target_addr).expect("pub connect");
    let subject_id = pub_cli
        .register_subject("bench.latency")
        .expect("reg subject");
    let opts = PublishOptions {
        category,
        deliver_at_ms: 0,
        tier: DeliveryTier::Ephemeral,
        priority: 0,
        crc,
        msg_uuid: None,
        origin_cluster_id: None,
    };

    ready.wait();

    let mut payload = vec![0x5Au8; payload_len];
    // Warm-up phase
    let mut warmup_pacer = OpenLoopPacer::new(rate);
    for _ in 0..warmup_msgs {
        let _ = warmup_pacer.next_tick();
        pub_cli
            .publish_by_id(subject_id, &payload, opts)
            .expect("warmup pub");
    }

    // Open-loop measured phase (scheduled timestamp embedded in payload[0..8])
    let mut pacer = OpenLoopPacer::new(rate);
    for _ in 0..total_msgs {
        let (_seq, scheduled_at) = pacer.next_tick();
        let sched_off = scheduled_at
            .saturating_duration_since(bench_epoch)
            .as_nanos() as u64;
        payload[..8].copy_from_slice(&sched_off.to_le_bytes());
        pub_cli
            .publish_by_id(subject_id, &payload, opts)
            .expect("bench pub");
    }

    let report = sub_thread.join().expect("sub thread");
    report.print_summary(&format!(
        "Phase 1 Live TCP Open-Loop ({backend_label}, shards={shards}, cat={category:?}, crc={crc})"
    ));

    if let Some(b) = embedded_broker {
        b.shutdown();
    }
}

fn run_cluster_bench(
    partitions: u16,
    publishers: usize,
    messages: u64,
    payload_bytes: usize,
    wal_sync: bool,
) {
    let root = std::env::temp_dir().join(format!(
        "zro-bench-cluster-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);

    let mut peers = Vec::new();
    for node_id in 1..=3u32 {
        let cp = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rp = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        peers.push(ClusterPeer {
            node_id,
            client_addr: format!("127.0.0.1:{cp}"),
            raft_addr: format!("127.0.0.1:{rp}"),
        });
    }

    let mut brokers = Vec::new();
    for peer in &peers {
        let ndir = root.join(format!("node-{}", peer.node_id));
        brokers.push(
            BrokerServer::start(BrokerConfig {
                listen_addr: peer.client_addr.parse().unwrap(),
                shards: 2,
                pin_cores: false,
                ring_entries: 2048,
                mesh_ring_capacity: 4096,
                data_dir: Some(ndir.clone()),
                wal_sync,
                cluster: Some(ClusterConfig {
                    self_id: peer.node_id,
                    peers: peers.clone(),
                    num_partitions: partitions,
                    data_dir: Some(ndir),
                    wal_sync,
                    timings: Default::default(),
                }),
                ..BrokerConfig::default()
            })
            .expect("start cluster node"),
        );
    }

    // Wait for all partitions to elect leaders
    loop {
        let topo = brokers[0].cluster().unwrap().topology();
        if topo.partitions.iter().all(|&(_, l, _)| l != 0) {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let seeds: Vec<String> = peers.iter().map(|p| p.client_addr.clone()).collect();
    let num_pubs = publishers.max(1);
    let per_pub = (messages / num_pubs as u64).max(1);
    let barrier = Arc::new(Barrier::new(num_pubs));

    let start = Instant::now();
    let mut handles = Vec::with_capacity(num_pubs);
    for idx in 0..num_pubs {
        let s = seeds.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut cli = ZroClusterClient::connect(&s).expect("cluster connect");
            let subject = format!("bench.quorum.stream.{idx}");
            let payload = vec![0x5Au8; payload_bytes];
            let opts = PublishOptions::one_to_one().with_crc(true);
            b.wait();
            let mut lats = Vec::with_capacity(per_pub as usize);
            for _ in 0..per_pub {
                let t0 = Instant::now();
                cli.publish_quorum(&subject, &payload, opts)
                    .expect("quorum publish");
                lats.push(t0.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }

    let mut report = LatencyReport::new(payload_bytes);
    for h in handles {
        for ns in h.join().expect("pub thread") {
            report.record_ns(ns);
        }
    }
    report.set_elapsed(start.elapsed());
    report.print_summary(&format!(
        "Phase 3 Live 3-Node Multi-Raft Quorum (RF=3, K={partitions}, pubs={num_pubs}, wal_sync={wal_sync})"
    ));

    for b in brokers {
        b.shutdown();
    }
    let _ = fs::remove_dir_all(&root);
}

fn run_trade_rt_single_mode(
    label: &str,
    durable: bool,
    wal_sync: bool,
    count: usize,
    cmd_bytes: usize,
    res_bytes: usize,
    concurrency: usize,
) {
    let dir = if durable {
        let p = std::env::temp_dir().join(format!(
            "zro-trade-rt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        Some(p)
    } else {
        None
    };

    let broker = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: true,
        ring_entries: 4096,
        mesh_ring_capacity: 4096,
        data_dir: dir.clone(),
        wal_sync,
        ..BrokerConfig::default()
    })
    .expect("start zrod for trade-rt");
    let addr = broker.local_addr();

    let n_workers = concurrency.max(1);
    let per_pair = (count / n_workers).max(1);
    let warmup = (per_pair / 10).clamp(50, 200);
    let ready = Arc::new(Barrier::new(n_workers * 2));

    let mut worker_handles = Vec::with_capacity(n_workers);
    let mut api_handles = Vec::with_capacity(n_workers);

    for idx in 0..n_workers {
        let cmd_subj = format!("fix.trade.cmd.order.{idx}");
        let res_subj = format!("fix.trade.result.{idx}");
        let cmd_pat = cmd_subj.clone();
        let res_pat = res_subj.clone();
        let b_worker = Arc::clone(&ready);
        let b_api = Arc::clone(&ready);
        let total_iters = warmup + per_pair;

        // FIX Worker thread: receives command, publishes TradeCommandResult, ACKs command
        worker_handles.push(thread::spawn(move || {
            let mut sub = ZroClient::connect(addr).expect("worker sub");
            let mut pub_c = ZroClient::connect(addr).expect("worker pub");
            sub.subscribe(&cmd_pat, 65_536).expect("worker subscribe");
            let res_sid = pub_c.register_subject(&res_subj).expect("reg res");
            let res_payload = vec![0x33u8; res_bytes];
            let res_opts = PublishOptions::one_to_one().with_crc(durable);
            b_worker.wait();

            for _ in 0..total_iters {
                let msg = sub
                    .next_message(Some(Duration::from_secs(10)))
                    .expect("worker recv")
                    .expect("worker cmd");
                if durable {
                    pub_c
                        .publish_durable_by_id(res_sid, &res_payload, res_opts)
                        .expect("worker pub durable result");
                    sub.ack(&msg).expect("worker ack cmd");
                } else {
                    pub_c
                        .publish_by_id(res_sid, &res_payload, res_opts)
                        .expect("worker pub result");
                }
            }
        }));

        // API Caller thread: publishes SendOrderRequest (measuring PubAck), awaits TradeCommandResult
        api_handles.push(thread::spawn(move || {
            let mut pub_c = ZroClient::connect(addr).expect("api pub");
            let mut sub = ZroClient::connect(addr).expect("api sub");
            sub.subscribe(&res_pat, 65_536).expect("api subscribe");
            let cmd_sid = pub_c.register_subject(&cmd_subj).expect("reg cmd");
            let cmd_payload = vec![0x11u8; cmd_bytes];
            let cmd_opts = PublishOptions::one_to_one().with_crc(durable);
            b_api.wait();

            // Warm-up
            for _ in 0..warmup {
                if durable {
                    let _ = pub_c
                        .publish_durable_by_id(cmd_sid, &cmd_payload, cmd_opts)
                        .expect("warmup pub");
                } else {
                    let _ = pub_c
                        .publish_by_id(cmd_sid, &cmd_payload, cmd_opts)
                        .expect("warmup pub");
                }
                let res = sub
                    .next_message(Some(Duration::from_secs(10)))
                    .expect("warmup res")
                    .expect("warmup msg");
                if durable {
                    sub.ack(&res).expect("warmup ack res");
                }
            }

            let t_bench = Instant::now();
            let mut pub_lats = Vec::with_capacity(per_pair);
            let mut e2e_lats = Vec::with_capacity(per_pair);

            for _ in 0..per_pair {
                let t0 = Instant::now();
                if durable {
                    let _ = pub_c
                        .publish_durable_by_id(cmd_sid, &cmd_payload, cmd_opts)
                        .expect("pub durable cmd");
                    pub_lats.push(t0.elapsed().as_nanos() as u64);
                } else {
                    let _ = pub_c
                        .publish_by_id(cmd_sid, &cmd_payload, cmd_opts)
                        .expect("pub cmd");
                }
                let res = sub
                    .next_message(Some(Duration::from_secs(10)))
                    .expect("recv res")
                    .expect("res msg");
                e2e_lats.push(t0.elapsed().as_nanos() as u64);
                if durable {
                    sub.ack(&res).expect("ack res");
                }
            }
            (t_bench.elapsed(), pub_lats, e2e_lats)
        }));
    }

    let mut max_elapsed = Duration::from_nanos(1);
    let mut pub_hist =
        hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3).unwrap();
    let mut e2e_hist =
        hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3).unwrap();

    for h in api_handles {
        let (el, pl, elats) = h.join().expect("api join");
        if el > max_elapsed {
            max_elapsed = el;
        }
        for ns in pl {
            let _ = pub_hist.record(ns.clamp(1, 60_000_000_000));
        }
        for ns in elats {
            let _ = e2e_hist.record(ns.clamp(1, 60_000_000_000));
        }
    }
    for h in worker_handles {
        h.join().expect("worker join");
    }

    let total_ops = e2e_hist.len();
    let tput = (total_ops as f64) / max_elapsed.as_secs_f64();
    let pub_str = if durable {
        format!(
            "{:.3} ms",
            pub_hist.value_at_quantile(0.50) as f64 / 1_000_000.0
        )
    } else {
        "–".to_owned()
    };
    let e2e_p50_us = e2e_hist.value_at_quantile(0.50) as f64 / 1_000.0;
    let e2e_p99_us = e2e_hist.value_at_quantile(0.99) as f64 / 1_000.0;

    println!(
        "{label:<46} | pub p50: {pub_str:<10} | cmd->res p50/p99: {e2e_p50_us:>7.1} us / {e2e_p99_us:>7.1} us | tput: {tput:>9.0}/s (n={total_ops})"
    );

    broker.shutdown();
    if let Some(p) = dir {
        let _ = fs::remove_dir_all(p);
    }
}

fn run_trade_rt_quorum_mode(
    label: &str,
    wal_sync: bool,
    count: usize,
    cmd_bytes: usize,
    res_bytes: usize,
) {
    let root = std::env::temp_dir().join(format!(
        "zro-trade-rt-quorum-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);

    let mut peers = Vec::new();
    for node_id in 1..=3u32 {
        let cp = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let rp = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        peers.push(ClusterPeer {
            node_id,
            client_addr: format!("127.0.0.1:{cp}"),
            raft_addr: format!("127.0.0.1:{rp}"),
        });
    }

    let mut brokers = Vec::new();
    for peer in &peers {
        let ndir = root.join(format!("node-{}", peer.node_id));
        brokers.push(
            BrokerServer::start(BrokerConfig {
                listen_addr: peer.client_addr.parse().unwrap(),
                shards: 1,
                pin_cores: false,
                ring_entries: 2048,
                mesh_ring_capacity: 2048,
                data_dir: Some(ndir.clone()),
                wal_sync,
                cluster: Some(ClusterConfig {
                    self_id: peer.node_id,
                    peers: peers.clone(),
                    num_partitions: 8,
                    data_dir: Some(ndir),
                    wal_sync,
                    timings: Default::default(),
                }),
                ..BrokerConfig::default()
            })
            .expect("start quorum node"),
        );
    }

    loop {
        let topo = brokers[0].cluster().unwrap().topology();
        if topo.partitions.iter().all(|&(_, l, _)| l != 0) {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let topo = brokers[0].cluster().unwrap().topology();
    let cmd_subj = "fix.trade.cmd.order.1";
    let res_subj = "fix.trade.result.1";
    let cmd_pid = zro_cluster::partition_for_subject(cmd_subj, topo.num_partitions);
    let res_pid = zro_cluster::partition_for_subject(res_subj, topo.num_partitions);
    let (_, cmd_leader_addr) = topo
        .leader_for(cmd_pid)
        .map(|(i, a)| (i, a.to_owned()))
        .unwrap();
    let (_, res_leader_addr) = topo
        .leader_for(res_pid)
        .map(|(i, a)| (i, a.to_owned()))
        .unwrap();

    let warmup = (count / 10).clamp(30, 100);
    let total_iters = warmup + count;
    let ready = Arc::new(Barrier::new(2));

    let b_w = Arc::clone(&ready);
    let cmd_addr_w = cmd_leader_addr.clone();
    let res_addr_w = res_leader_addr.clone();
    let worker = thread::spawn(move || {
        let mut sub = ZroClient::connect(cmd_addr_w.as_str()).expect("w sub");
        let mut pub_c = ZroClient::connect(res_addr_w.as_str()).expect("w pub");
        sub.subscribe(cmd_subj, 65_536).expect("w sub");
        let res_sid = pub_c.register_subject(res_subj).expect("w reg");
        let res_payload = vec![0x33u8; res_bytes];
        let opts = PublishOptions::one_to_one().with_crc(true);
        b_w.wait();

        for _ in 0..total_iters {
            let msg = sub
                .next_message(Some(Duration::from_secs(10)))
                .expect("w recv")
                .expect("w msg");
            pub_c
                .publish_quorum_by_id(res_sid, &res_payload, opts)
                .expect("w quorum res");
            sub.ack(&msg).expect("w ack");
        }
    });

    let mut api_pub = ZroClient::connect(cmd_leader_addr.as_str()).expect("api pub");
    let mut api_sub = ZroClient::connect(res_leader_addr.as_str()).expect("api sub");
    api_sub.subscribe(res_subj, 65_536).expect("api sub");
    let cmd_sid = api_pub.register_subject(cmd_subj).expect("api reg");
    let cmd_payload = vec![0x11u8; cmd_bytes];
    let opts = PublishOptions::one_to_one().with_crc(true);
    ready.wait();

    for _ in 0..warmup {
        let _ = api_pub
            .publish_quorum_by_id(cmd_sid, &cmd_payload, opts)
            .expect("warmup qpub");
        let res = api_sub
            .next_message(Some(Duration::from_secs(10)))
            .expect("warmup qres")
            .expect("msg");
        api_sub.ack(&res).expect("ack");
    }

    let mut pub_hist =
        hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3).unwrap();
    let mut e2e_hist =
        hdrhistogram::Histogram::<u64>::new_with_bounds(1, 60_000_000_000, 3).unwrap();
    let t_bench = Instant::now();
    for _ in 0..count {
        let t0 = Instant::now();
        let _ = api_pub
            .publish_quorum_by_id(cmd_sid, &cmd_payload, opts)
            .expect("qpub");
        let _ = pub_hist.record((t0.elapsed().as_nanos() as u64).clamp(1, 60_000_000_000));
        let res = api_sub
            .next_message(Some(Duration::from_secs(10)))
            .expect("qres")
            .expect("msg");
        let _ = e2e_hist.record((t0.elapsed().as_nanos() as u64).clamp(1, 60_000_000_000));
        api_sub.ack(&res).expect("ack");
    }
    let elapsed = t_bench.elapsed();
    worker.join().unwrap();

    let tput = (count as f64) / elapsed.as_secs_f64();
    let pub_p50_ms = pub_hist.value_at_quantile(0.50) as f64 / 1_000_000.0;
    let e2e_p50_us = e2e_hist.value_at_quantile(0.50) as f64 / 1_000.0;
    let e2e_p99_us = e2e_hist.value_at_quantile(0.99) as f64 / 1_000.0;

    println!(
        "{label:<46} | pub p50: {pub_p50_ms:<6.3} ms | cmd->res p50/p99: {e2e_p50_us:>7.1} us / {e2e_p99_us:>7.1} us | tput: {tput:>9.0}/s (n={count})"
    );

    for b in brokers {
        b.shutdown();
    }
    let _ = fs::remove_dir_all(&root);
}

fn run_trade_rt_suite(count: usize, cmd_bytes: usize, res_bytes: usize) {
    println!(
        "=== zromessage vs api-worker-fix-v2 Trade Command -> Worker -> Result (cmd={cmd_bytes}B, res={res_bytes}B) ==="
    );
    // 1. Tier 0 Ephemeral (vs gRPC): sequential 1-in-flight & concurrent 8 pairs
    run_trade_rt_single_mode(
        "zro Tier 0 Ephemeral (1-in-flight, vs gRPC)",
        false,
        false,
        count * 5,
        cmd_bytes,
        res_bytes,
        1,
    );
    run_trade_rt_single_mode(
        "zro Tier 0 Ephemeral (8 parallel, vs gRPC)",
        false,
        false,
        count * 10,
        cmd_bytes,
        res_bytes,
        8,
    );
    // 2. Tier 1 WAL default (O_DIRECT write, async sync — vs NATS JetStream default & RabbitMQ classic)
    run_trade_rt_single_mode(
        "zro Tier 1 WAL default (1-in-flight)",
        true,
        false,
        count,
        cmd_bytes,
        res_bytes,
        1,
    );
    run_trade_rt_single_mode(
        "zro Tier 1 WAL default (8 parallel)",
        true,
        false,
        count * 4,
        cmd_bytes,
        res_bytes,
        8,
    );
    // 3. Tier 1 WAL sync: always (O_DIRECT + fdatasync every commit — vs NATS JetStream sync: always)
    run_trade_rt_single_mode(
        "zro Tier 1 WAL sync:always (1-in-flight)",
        true,
        true,
        count.min(1000),
        cmd_bytes,
        res_bytes,
        1,
    );
    run_trade_rt_single_mode(
        "zro Tier 1 WAL sync:always (8 parallel GC)",
        true,
        true,
        count * 2,
        cmd_bytes,
        res_bytes,
        8,
    );
    // 4. Tier 2 3-Node Multi-Raft Quorum (RF=3 — vs RabbitMQ quorum queue)
    run_trade_rt_quorum_mode(
        "zro Tier 2 3-Node Quorum RF=3 (default)",
        false,
        count.min(1000),
        cmd_bytes,
        res_bytes,
    );
    run_trade_rt_quorum_mode(
        "zro Tier 2 3-Node Quorum RF=3 (sync:always)",
        true,
        count.min(500),
        cmd_bytes,
        res_bytes,
    );
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Pipeline {
            rate,
            duration_secs,
            payload_bytes,
            max_consumers,
            delay_ms,
            crc,
        } => run_pipeline(
            rate,
            duration_secs,
            payload_bytes,
            max_consumers,
            delay_ms,
            crc,
        ),
        Command::Tcp {
            addr,
            shards,
            force_poll,
            rate,
            duration_secs,
            payload_bytes,
            max_consumers,
            crc,
            durable,
            publishers,
            data_dir,
        } => run_tcp_bench(
            addr,
            shards,
            force_poll,
            rate,
            duration_secs,
            payload_bytes,
            max_consumers,
            crc,
            durable,
            publishers,
            data_dir,
        ),
        Command::Cluster {
            partitions,
            publishers,
            messages,
            payload_bytes,
            no_wal_sync,
        } => run_cluster_bench(
            partitions,
            publishers,
            messages,
            payload_bytes,
            !no_wal_sync,
        ),
        Command::TradeRt {
            count,
            cmd_bytes,
            res_bytes,
        } => run_trade_rt_suite(count, cmd_bytes, res_bytes),
    }
}
