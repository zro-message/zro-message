use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::Parser;
use zro_cluster::{ClusterConfig, ClusterPeer, RaftTimings};
use zro_gateway::{
    AdminUiConfig, AdminUiServer, MirrorConfig, MirrorUiStatus, MirrorWorker, MqttGateway,
    MqttGatewayConfig, NatsGateway, NatsGatewayConfig,
};
use zro_mem::{PAGE_SIZE, SlabClass, SlabPool};
use zro_proto::DeliveryTier;
use zro_runtime::{BrokerConfig, BrokerServer, probe_io_uring};
use zro_security::{SecurityPolicy, TlsGateway, build_server_config_from_pem};
use zro_telemetry::MetricsServer;

static STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_SIGNAL.store(true, Ordering::SeqCst);
}

#[cfg(windows)]
unsafe extern "system" fn handle_windows_ctrl(_ctrl_type: u32) -> i32 {
    STOP_SIGNAL.store(true, Ordering::SeqCst);
    1
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

fn install_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    #[cfg(windows)]
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handle_windows_ctrl), 1);
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "zrod",
    version,
    about = "zromessage hybrid low-latency message broker"
)]
struct Args {
    /// TCP listen address (shared across all shards via SO_REUSEPORT)
    #[arg(long, default_value = "127.0.0.1:7222")]
    listen: SocketAddr,

    /// Number of Thread-per-Core shards (defaults to available CPUs)
    #[arg(long)]
    shards: Option<usize>,

    /// Disable CPU core pinning for shard threads
    #[arg(long, default_value_t = false)]
    no_pin: bool,

    /// Force POSIX poll fallback instead of Linux io_uring
    #[arg(long, default_value_t = false)]
    force_poll: bool,

    /// Persistence directory enabling Tier 1 O_DIRECT WAL + crash recovery + Spill-to-Disk
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Disable fdatasync on WAL group commits (benchmark / dev mode only)
    #[arg(long, default_value_t = false)]
    no_wal_sync: bool,

    /// Maximum NACK retries before automatic Dead-Letter Subject routing (`dlq.<subject>`)
    #[arg(long, default_value_t = 3)]
    max_retries: u16,

    /// Durable in-flight ACK timeout in milliseconds (0 disables timeout redelivery sweep)
    #[arg(long, default_value_t = 30_000)]
    ack_wait_ms: u64,

    /// Cluster node ID (must be set alongside --peers to join a Multi-Raft cluster)
    #[arg(long)]
    node_id: Option<u32>,

    /// Comma-separated cluster peers: `id=client_addr=raft_addr,...`
    #[arg(long)]
    peers: Option<String>,

    /// Fixed-K Partition Raft Groups per cluster (default: 64)
    #[arg(long, default_value_t = 64)]
    partitions: u16,

    /// Optional shared secret for HMAC-SHA256 authentication on the inter-node Raft TCP port
    #[arg(long)]
    raft_secret: Option<String>,

    /// Committed Raft entries per partition before taking a state-machine snapshot & compacting (0 disables)
    #[arg(long, default_value_t = 1_000)]
    raft_snapshot_threshold: u64,

    /// Raft leader heartbeat interval in ms (default: 40 for LAN; use 200-300 for cross-region WAN)
    #[arg(long)]
    raft_heartbeat_ms: Option<u64>,

    /// Raft minimum election timeout in ms (default: 180 for LAN; use 1000-1500 for cross-region WAN)
    #[arg(long)]
    raft_election_min_ms: Option<u64>,

    /// Raft maximum election timeout in ms (default: 320 for LAN; use 2000-2500 for cross-region WAN)
    #[arg(long)]
    raft_election_max_ms: Option<u64>,

    /// Raft leader lease duration in ms (must be < --raft-election-min-ms; auto-derived if omitted)
    #[arg(long)]
    raft_lease_ms: Option<u64>,

    /// Optional Prometheus `/metrics` & `/healthz` HTTP listen address (e.g. 127.0.0.1:9100)
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,

    /// Optional password-protected Web Management UI HTTP listen address (e.g. 0.0.0.0:15672)
    #[arg(long)]
    ui_listen: Option<SocketAddr>,

    /// Username for the Web Management UI (fallback env: ZRO_UI_USER, default: admin)
    #[arg(long)]
    ui_user: Option<String>,

    /// Password for the Web Management UI (required when --ui-listen is set; fallback env: ZRO_UI_PASSWORD)
    #[arg(long)]
    ui_password: Option<String>,

    /// Optional NATS Text Protocol gateway listen address (e.g. 127.0.0.1:4222)
    #[arg(long)]
    nats_listen: Option<SocketAddr>,

    /// Optional MQTT 3.1.1 gateway listen address (e.g. 127.0.0.1:1883)
    #[arg(long)]
    mqtt_listen: Option<SocketAddr>,

    /// Optional TLS 1.3 listen address (requires --tls-cert and --tls-key)
    #[arg(long)]
    tls_listen: Option<SocketAddr>,

    /// PEM certificate chain file path for TLS 1.3 gateway
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// PEM private key file path for TLS 1.3 gateway
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Require bearer token authentication on all native client connections (and gateways)
    #[arg(long)]
    auth_token: Option<String>,

    /// Path to multi-tenant RBAC & rate-quota security configuration file
    #[arg(long)]
    security_config: Option<PathBuf>,

    /// Opt-in subject wildcard patterns using Last-Value / Conflation Mode (repeatable, e.g. --conflate-pattern "md.tick.>")
    #[arg(long = "conflate-pattern")]
    conflate_patterns: Vec<String>,

    /// Opt-in subject wildcard patterns archived into the Immutable WORM Audit Log (repeatable, e.g. --retain-pattern "audit.>")
    #[arg(long = "retain-pattern")]
    retain_patterns: Vec<String>,

    /// Maximum age of WORM audit archive segments in seconds (0 = unlimited; default: 7 days)
    #[arg(long, default_value_t = 7 * 24 * 3600)]
    retain_max_age_secs: u64,

    /// Maximum total bytes for WORM audit archive segments (0 = unlimited; default: 1 GiB)
    #[arg(long, default_value_t = 1024 * 1024 * 1024)]
    retain_max_bytes: u64,

    /// Local cluster/region ID stamped on async geo-replicated frames for anti-loop detection
    #[arg(long, default_value_t = 1)]
    cluster_id: u32,

    /// Remote region broker address for Async Geo-Replication mirroring (e.g. uk-zrod:7222)
    #[arg(long)]
    mirror_target: Option<String>,

    /// Remote target cluster/region ID for anti-loop suppression (must differ from --cluster-id)
    #[arg(long, default_value_t = 2)]
    mirror_target_cluster_id: u32,

    /// Subject wildcard patterns mirrored asynchronously to --mirror-target (repeatable, e.g. --mirror-pattern "exec.>")
    #[arg(long = "mirror-pattern")]
    mirror_patterns: Vec<String>,

    /// Optional bearer auth token when connecting to --mirror-target
    #[arg(long)]
    mirror_auth_token: Option<String>,

    /// Optional PEM CA certificate file path for TLS 1.3 connection to --mirror-target
    #[arg(long)]
    mirror_tls_ca: Option<PathBuf>,

    /// Probe OS/kernel capabilities (io_uring, page-aligned slabs, CPU cores) and exit
    #[arg(long, default_value_t = false)]
    check: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("zrod error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    let detected_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let shards = args.shards.unwrap_or(detected_cpus).max(1);
    let uring_ready = probe_io_uring();

    println!("zrod v{} — zromessage broker", env!("CARGO_PKG_VERSION"));
    println!(
        "  OS / Arch       : {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("  CPU Cores       : {detected_cpus} (configured shards: {shards})");
    println!(
        "  I/O Backend     : {}",
        if cfg!(windows) {
            "Windows IOCP (native, READY)"
        } else if uring_ready && !args.force_poll {
            "Linux io_uring (native, READY)"
        } else {
            "POSIX poll fallback"
        }
    );
    println!(
        "  Protocol        : ZROv1 (header={}B, SDK-generated UUIDv7 validated by broker, max_frame={}KiB, max_chunked={}MiB)",
        zro_proto::HEADER_LEN,
        zro_proto::MAX_FRAME_BODY_LEN / 1024,
        zro_proto::MAX_CHUNKED_PAYLOAD_LEN / (1024 * 1024)
    );
    println!(
        "  Routing Modes   : Broadcast (0) | 1-to-1 (1) | MaxConsumers (N) | Scheduled Delay | Cancel & Update (UUIDv7)"
    );
    println!(
        "  Edge Ecosystem  : TLS 1.3 (rustls) | RBAC & Quotas | Prometheus /metrics | NATS (:4222) | MQTT (:1883)"
    );

    if args.check {
        let test_pool = SlabPool::new(SlabClass::B4K, 64);
        let (arena_ptr, arena_bytes) = test_pool.arena_raw_parts();
        let aligned = (arena_ptr as usize) % PAGE_SIZE == 0;
        println!(
            "  Slab Pool Test  : 64 x 4KiB = {} KiB (page-aligned={aligned})",
            arena_bytes / 1024
        );
        println!("Capability check PASSED.");
        return Ok(());
    }

    // Validate cluster flags BEFORE booting anything (`rt#28`).
    let cluster = match (args.node_id, args.peers.as_deref()) {
        (Some(self_id), Some(peer_spec)) => {
            let mut peers = Vec::new();
            for entry in peer_spec.split(',').filter(|s| !s.is_empty()) {
                let parts: Vec<&str> = entry.split('=').collect();
                if parts.len() != 3 {
                    return Err(format!(
                        "invalid --peers entry '{entry}', expected id=client_addr=raft_addr"
                    ));
                }
                let node_id: u32 = parts[0]
                    .parse()
                    .map_err(|e| format!("invalid node_id '{}' in --peers: {e}", parts[0]))?;
                peers.push(ClusterPeer {
                    node_id,
                    client_addr: parts[1].to_owned(),
                    raft_addr: parts[2].to_owned(),
                });
            }
            let mut timings = RaftTimings::default();
            if let Some(hb) = args.raft_heartbeat_ms {
                timings.heartbeat_interval_ms = hb;
            }
            if let Some(emin) = args.raft_election_min_ms {
                timings.election_timeout_min_ms = emin;
                if args.raft_lease_ms.is_none() {
                    timings.leader_lease_ms = (emin * 8 / 10).max(1);
                }
            }
            if let Some(emax) = args.raft_election_max_ms {
                timings.election_timeout_max_ms = emax;
            }
            if let Some(lease) = args.raft_lease_ms {
                timings.leader_lease_ms = lease;
            }
            let cfg = ClusterConfig {
                self_id,
                peers,
                num_partitions: args.partitions,
                data_dir: args.data_dir.clone(),
                wal_sync: !args.no_wal_sync,
                timings,
            };
            cfg.validate()
                .map_err(|e| format!("invalid cluster config: {e}"))?;
            Some(cfg)
        }
        (Some(_), None) => {
            return Err("--node-id requires --peers (refusing to silently boot standalone)".into());
        }
        (None, Some(_)) => {
            return Err("--peers requires --node-id (refusing to silently boot standalone)".into());
        }
        (None, None) => None,
    };

    // Resolve secret flags with environment-variable fallbacks (for Docker / Kubernetes).
    let auth_token = args.auth_token.or_else(|| {
        std::env::var("ZRO_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.is_empty())
    });
    let raft_secret = args.raft_secret.or_else(|| {
        std::env::var("ZRO_RAFT_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
    });

    // Validate security flags BEFORE booting.
    let (security, gateway_auth_token) = match (args.security_config.as_ref(), auth_token) {
        (Some(_), Some(_)) => {
            return Err("cannot specify both --security-config and --auth-token".into());
        }
        (Some(path), None) => {
            let policy = SecurityPolicy::from_config_file(path).map_err(|e| {
                format!("failed to load --security-config '{}': {e}", path.display())
            })?;
            (policy, None)
        }
        (None, Some(tok)) => {
            if tok.is_empty() {
                return Err("--auth-token must not be empty".into());
            }
            let policy = SecurityPolicy::single_token(tok.clone());
            (policy, Some(tok))
        }
        (None, None) => (SecurityPolicy::open(), None),
    };

    // Validate Web Management UI credentials BEFORE booting (fail-closed if password missing).
    let ui_cfg_params = match args.ui_listen {
        Some(addr) => {
            let user = args
                .ui_user
                .or_else(|| std::env::var("ZRO_UI_USER").ok())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "admin".to_owned());
            let pass = args
                .ui_password
                .or_else(|| std::env::var("ZRO_UI_PASSWORD").ok())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "--ui-password (or ZRO_UI_PASSWORD env) is required when --ui-listen is set"
                        .to_owned()
                })?;
            Some((addr, user, pass))
        }
        None => None,
    };

    // Validate TLS flags and load cert/key BEFORE starting broker or gateways (`rt#28`).
    let tls_cfg = match args.tls_listen {
        Some(addr) => {
            let cert_path = args
                .tls_cert
                .as_ref()
                .ok_or_else(|| "--tls-cert is required when --tls-listen is set".to_owned())?;
            let key_path = args
                .tls_key
                .as_ref()
                .ok_or_else(|| "--tls-key is required when --tls-listen is set".to_owned())?;
            let cert_pem = fs::read(cert_path)
                .map_err(|e| format!("failed to read --tls-cert '{}': {e}", cert_path.display()))?;
            let key_pem = fs::read(key_path)
                .map_err(|e| format!("failed to read --tls-key '{}': {e}", key_path.display()))?;
            let cfg = build_server_config_from_pem(&cert_pem, &key_pem)
                .map_err(|e| format!("failed to build TLS 1.3 config: {e}"))?;
            Some((addr, cfg))
        }
        None => None,
    };

    install_signal_handlers();

    let handle = BrokerServer::start(BrokerConfig {
        listen_addr: args.listen,
        shards,
        pin_cores: !args.no_pin,
        ring_entries: 4096,
        mesh_ring_capacity: 8192,
        force_poll_fallback: args.force_poll,
        data_dir: args.data_dir,
        wal_sync: !args.no_wal_sync,
        max_retries: args.max_retries,
        ack_wait_ms: args.ack_wait_ms,
        cluster,
        raft_secret,
        raft_snapshot_threshold: args.raft_snapshot_threshold,
        conflation_patterns: args.conflate_patterns,
        retain_patterns: args.retain_patterns,
        retain_max_age_secs: args.retain_max_age_secs,
        retain_max_bytes: args.retain_max_bytes,
        security,
        ..BrokerConfig::default()
    })
    .map_err(|e| format!("failed to start zrod broker: {e}"))?;

    let listen_bound = handle.local_addr();
    // Normalize 0.0.0.0 / :: to loopback so in-process gateways & UI connect cleanly in Docker.
    let backend_addr = if listen_bound.ip().is_unspecified() {
        let lo = match listen_bound.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(lo, listen_bound.port())
    } else {
        listen_bound
    };
    println!(
        "Listening on {} ({}, {} shards).",
        listen_bound,
        handle.backend_name(),
        handle.shards()
    );

    let metrics_srv = match args.metrics_listen {
        Some(addr) => {
            let srv =
                MetricsServer::start_with_health(addr, handle.metrics(), handle.health_flag())
                    .map_err(|e| format!("failed to start metrics server on {addr}: {e}"))?;
            println!("  Prometheus HTTP : http://{}/metrics", srv.local_addr());
            Some(srv)
        }
        None => None,
    };

    let nats_gw = match args.nats_listen {
        Some(addr) => {
            let cfg = NatsGatewayConfig {
                auth_token: gateway_auth_token.clone(),
                ..Default::default()
            };
            let gw = NatsGateway::start_with_config(addr, backend_addr, cfg)
                .map_err(|e| format!("failed to start NATS gateway on {addr}: {e}"))?;
            println!("  NATS Gateway    : {}", gw.local_addr());
            Some(gw)
        }
        None => None,
    };

    let mqtt_gw = match args.mqtt_listen {
        Some(addr) => {
            let cfg = MqttGatewayConfig {
                auth_token: gateway_auth_token.clone(),
                ..Default::default()
            };
            let gw = MqttGateway::start_with_config(addr, backend_addr, cfg)
                .map_err(|e| format!("failed to start MQTT gateway on {addr}: {e}"))?;
            println!("  MQTT Gateway    : {}", gw.local_addr());
            Some(gw)
        }
        None => None,
    };

    let tls_gw = match tls_cfg {
        Some((addr, cfg)) => {
            let gw = TlsGateway::start(addr, backend_addr, cfg)
                .map_err(|e| format!("failed to start TLS 1.3 gateway on {addr}: {e}"))?;
            println!("  TLS 1.3 Gateway : {}", gw.local_addr());
            Some(gw)
        }
        None => None,
    };

    let mirror_worker = match args.mirror_target.clone() {
        Some(target_addr) => {
            if args.mirror_patterns.is_empty() {
                return Err("--mirror-target requires at least one --mirror-pattern".into());
            }
            if args.cluster_id == args.mirror_target_cluster_id {
                return Err(format!(
                    "--cluster-id ({}) and --mirror-target-cluster-id ({}) must differ to prevent loops",
                    args.cluster_id, args.mirror_target_cluster_id
                ));
            }
            let tls_ca_pem = match &args.mirror_tls_ca {
                Some(path) => Some(
                    fs::read_to_string(path)
                        .map_err(|e| format!("failed to read --mirror-tls-ca {}: {e}", path.display()))?,
                ),
                None => None,
            };
            let worker = MirrorWorker::start(MirrorConfig {
                source_addr: backend_addr.to_string(),
                source_auth_token: gateway_auth_token.clone(),
                target_addr: target_addr.clone(),
                target_auth_token: args.mirror_auth_token.clone(),
                target_tls_ca_pem: tls_ca_pem,
                target_tls_server_name: None,
                patterns: args.mirror_patterns.clone(),
                local_cluster_id: args.cluster_id,
                target_cluster_id: args.mirror_target_cluster_id,
                target_tier: DeliveryTier::LocalWal,
                subjects_provider: handle.subjects_provider(),
            })
            .map_err(|e| format!("failed to start Async Geo-Replication mirror: {e}"))?;
            println!(
                "  Geo-Replication : -> {} (cluster {} -> {}, patterns: {})",
                target_addr,
                args.cluster_id,
                args.mirror_target_cluster_id,
                args.mirror_patterns.join(", ")
            );
            Some(worker)
        }
        None => None,
    };

    let admin_ui = match ui_cfg_params {
        Some((addr, username, password)) => {
            let mirror_status = mirror_worker.as_ref().map(|mw| MirrorUiStatus {
                target_addr: mw.target_addr().to_owned(),
                patterns: mw.patterns().to_vec(),
                stats: mw.stats(),
            });
            let srv = AdminUiServer::start(AdminUiConfig {
                listen_addr: addr,
                backend_addr,
                username: username.clone(),
                password,
                backend_auth_token: gateway_auth_token.clone(),
                backend_name: handle.backend_name(),
                shards: handle.shards(),
                metrics: handle.metrics(),
                health: handle.health_flag(),
                subjects_provider: handle.subjects_provider(),
                messages_provider: handle.messages_provider(),
                replay_provider: handle.replay_provider(),
                mirror_status,
                max_connections: 64,
            })
            .map_err(|e| format!("failed to start Web Management UI on {addr}: {e}"))?;
            println!(
                "  Web Console UI  : http://{} (user: {})",
                srv.local_addr(),
                username
            );
            Some(srv)
        }
        None => None,
    };

    println!("Press Ctrl+C to stop.");
    let mut unhealthy_halt = false;
    while !STOP_SIGNAL.load(Ordering::Relaxed) {
        if !handle.is_healthy() {
            if let Some(ref srv) = metrics_srv {
                srv.set_healthy(false);
            }
            eprintln!("CRITICAL: broker/cluster reported unhealthy state; halting node.");
            unhealthy_halt = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    println!("Shutting down zrod gracefully...");
    drop(admin_ui);
    drop(mirror_worker);
    drop(tls_gw);
    drop(mqtt_gw);
    drop(nats_gw);
    drop(metrics_srv);
    handle.shutdown();
    println!("Shutdown complete.");

    if unhealthy_halt {
        Err("node halted due to unrecoverable shard or cluster persistence failure".into())
    } else {
        Ok(())
    }
}
