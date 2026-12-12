use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use zro_client::{
    ClientOptions, ClusterOptions, PublishOptions, UpdateOptions, ZroClient, ZroClusterClient,
};
use zro_proto::{DeliveryCategory, DeliveryTier, UuidV7};
use zro_security::build_client_config_with_ca_pem;

#[derive(Parser, Debug)]
#[command(
    name = "zroctl",
    version,
    about = "CLI administration & messaging tool for zromessage"
)]
struct Cli {
    /// Target zrod broker address
    #[arg(long, default_value = "127.0.0.1:7222", global = true)]
    addr: String,

    /// Comma-separated cluster seed addresses (enables smart-client 1-hop leader routing)
    #[arg(long, global = true)]
    cluster: Option<String>,

    /// Bearer authentication token for secured brokers
    #[arg(long, global = true)]
    auth_token: Option<String>,

    /// Connect using TLS 1.3 (requires --tls-ca for custom/self-signed CAs)
    #[arg(long, default_value_t = false, global = true)]
    tls: bool,

    /// PEM CA certificate file path for verifying the broker's TLS certificate (implies --tls)
    #[arg(long, global = true)]
    tls_ca: Option<PathBuf>,

    /// TLS SNI server name (defaults to the host portion of --addr or 'localhost')
    #[arg(long, global = true)]
    tls_server_name: Option<String>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum TierArg {
    Ephemeral,
    Wal,
    Quorum,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Measure round-trip ping latency to zrod
    Ping {
        #[arg(long, default_value_t = 5)]
        count: u32,
    },
    /// Display live Multi-Raft cluster topology & partition leader placement
    ClusterStatus,
    /// Publish a message (generates SDK UUIDv7 client-side and prints it)
    Pub {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        payload: String,
        /// 0 = Broadcast, 1 = 1-to-1, N = Max N Consumers
        #[arg(long, default_value_t = 0)]
        max_consumers: u32,
        /// Optional scheduled delivery delay in milliseconds
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long, value_enum, default_value_t = TierArg::Ephemeral)]
        tier: TierArg,
        #[arg(long, default_value_t = 0)]
        priority: u8,
        #[arg(long, default_value_t = false)]
        crc: bool,
    },
    /// Cancel a scheduled or pending message by its UUIDv7
    Cancel {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        uuid: String,
    },
    /// Update an undelivered/scheduled message by its UUIDv7
    Update {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        uuid: String,
        #[arg(long)]
        payload: Option<String>,
        #[arg(long)]
        delay_ms: Option<u64>,
        #[arg(long)]
        max_consumers: Option<u32>,
        #[arg(long)]
        priority: Option<u8>,
        #[arg(long, default_value_t = false)]
        if_undelivered_only: bool,
    },
    /// Subscribe to a subject/wildcard pattern and stream messages (count=0 streams forever)
    Sub {
        #[arg(long)]
        pattern: String,
        #[arg(long, default_value_t = 10)]
        count: usize,
    },
}

fn default_server_name(addr: &str) -> String {
    if let Some((host, _)) = addr.rsplit_once(':') {
        host.trim_matches(|c| c == '[' || c == ']').to_owned()
    } else {
        "localhost".to_owned()
    }
}

fn build_cluster_options(cli: &Cli) -> Result<ClusterOptions, String> {
    let mut client_opts = ClientOptions::default();
    if let Some(ref tok) = cli.auth_token {
        client_opts.auth_token = Some(tok.clone());
    }
    let mut cluster_opts = ClusterOptions::default().with_client_options(client_opts);

    if cli.tls || cli.tls_ca.is_some() {
        let ca_path = cli.tls_ca.as_ref().ok_or_else(|| {
            "--tls requires --tls-ca <ca.pem> to verify the broker certificate".to_owned()
        })?;
        let ca_pem = fs::read(ca_path)
            .map_err(|e| format!("failed to read --tls-ca '{}': {e}", ca_path.display()))?;
        let tls_cfg = build_client_config_with_ca_pem(&ca_pem)
            .map_err(|e| format!("failed to build TLS client config: {e}"))?;
        let sni = cli
            .tls_server_name
            .clone()
            .unwrap_or_else(|| default_server_name(&cli.addr));
        cluster_opts = cluster_opts.with_tls(sni, tls_cfg);
    }

    Ok(cluster_opts)
}

fn connect_single(cli: &Cli, opts: &ClusterOptions) -> Result<ZroClient, String> {
    match &opts.tls {
        Some((sni, tls_cfg)) => ZroClient::connect_tls_with_options(
            cli.addr.as_str(),
            sni.as_str(),
            std::sync::Arc::clone(tls_cfg),
            opts.client.clone(),
        )
        .map_err(|e| format!("failed to connect (TLS) to {}: {e}", cli.addr)),
        None => ZroClient::connect_with_options(cli.addr.as_str(), opts.client.clone())
            .map_err(|e| format!("failed to connect to {}: {e}", cli.addr)),
    }
}

fn parse_cluster_seeds(spec: &str) -> Result<Vec<String>, String> {
    let seeds: Vec<String> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if seeds.is_empty() {
        return Err("--cluster must contain at least one seed address".into());
    }
    Ok(seeds)
}

fn print_topology(topo: &zro_cluster::TopologySnapshot) {
    println!(
        "zromessage Cluster Topology (node={}, partitions={})",
        topo.self_node_id, topo.num_partitions
    );
    println!("Nodes:");
    for (nid, addr) in &topo.nodes {
        let led = topo
            .partitions
            .iter()
            .filter(|&&(_, l, _)| l == *nid)
            .count();
        println!("  - Node {nid:<3} | {addr:<22} | leads {led} partition(s)");
    }
    println!("Partitions:");
    for &(pid, leader, term) in &topo.partitions {
        let l_str = if leader == 0 {
            "ELECTING".to_owned()
        } else {
            format!("Node {leader}")
        };
        println!("  - Partition {pid:<3} | Leader: {l_str:<10} | Term: {term}");
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("zroctl error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let opts = build_cluster_options(&cli)?;

    if let Some(ref seed_spec) = cli.cluster {
        let seeds = parse_cluster_seeds(seed_spec)?;
        match cli.cmd {
            Command::ClusterStatus => {
                let cluster = ZroClusterClient::connect_with_options(&seeds, opts)
                    .map_err(|e| format!("failed to connect to cluster: {e}"))?;
                print_topology(cluster.topology());
                return Ok(());
            }
            Command::Pub {
                subject,
                payload,
                max_consumers,
                delay_ms,
                tier: _,
                priority,
                crc,
            } => {
                let mut cluster = ZroClusterClient::connect_with_options(&seeds, opts)
                    .map_err(|e| format!("failed to connect to cluster: {e}"))?;
                let mut pub_opts = PublishOptions {
                    category: DeliveryCategory::from_max_consumers(max_consumers),
                    deliver_at_ms: 0,
                    tier: DeliveryTier::Quorum,
                    priority,
                    crc,
                    msg_uuid: None,
                    origin_cluster_id: None,
                };
                if delay_ms > 0 {
                    pub_opts = pub_opts.with_delay(Duration::from_millis(delay_ms));
                }
                let (uuid, idx) = cluster
                    .publish_quorum(&subject, payload.as_bytes(), pub_opts)
                    .map_err(|e| format!("publish_quorum failed: {e}"))?;
                println!(
                    "Published (Quorum commit_idx={idx}) uuid={uuid} category={:?}",
                    pub_opts.category
                );
                return Ok(());
            }
            Command::Cancel { subject, uuid } => {
                let parsed: UuidV7 = uuid
                    .parse()
                    .map_err(|e| format!("invalid RFC 9562 UUIDv7 '{uuid}': {e}"))?;
                let mut cluster = ZroClusterClient::connect_with_options(&seeds, opts)
                    .map_err(|e| format!("failed to connect to cluster: {e}"))?;
                let ack = cluster
                    .cancel(&subject, parsed)
                    .map_err(|e| format!("cancel failed: {e}"))?;
                println!(
                    "Cancel uuid={parsed} -> status={:?} already_delivered={}",
                    ack.status, ack.already_delivered
                );
                return Ok(());
            }
            Command::Update {
                subject,
                uuid,
                payload,
                delay_ms,
                max_consumers,
                priority,
                if_undelivered_only,
            } => {
                let parsed: UuidV7 = uuid
                    .parse()
                    .map_err(|e| format!("invalid RFC 9562 UUIDv7 '{uuid}': {e}"))?;
                let mut uopts = UpdateOptions::new().if_undelivered_only(if_undelivered_only);
                if let Some(ref p) = payload {
                    uopts = uopts.with_payload(p.as_bytes());
                }
                if let Some(ms) = delay_ms {
                    if ms == 0 {
                        uopts = uopts.with_immediate();
                    } else {
                        uopts = uopts.with_delay(Duration::from_millis(ms));
                    }
                }
                if let Some(mc) = max_consumers {
                    uopts = uopts.with_category(DeliveryCategory::from_max_consumers(mc));
                }
                if let Some(prio) = priority {
                    uopts = uopts.with_priority(prio);
                }
                let mut cluster = ZroClusterClient::connect_with_options(&seeds, opts)
                    .map_err(|e| format!("failed to connect to cluster: {e}"))?;
                let ack = cluster
                    .update(&subject, parsed, uopts)
                    .map_err(|e| format!("update failed: {e}"))?;
                println!(
                    "Update uuid={parsed} -> status={:?} already_delivered={}",
                    ack.status, ack.already_delivered
                );
                return Ok(());
            }
            Command::Ping { .. } | Command::Sub { .. } => {
                // Fall through to single-node connection using the first seed address.
                let mut single_cli = cli;
                single_cli.addr = seeds[0].clone();
                return run_single(single_cli, opts);
            }
        }
    }

    run_single(cli, opts)
}

fn run_single(cli: Cli, opts: ClusterOptions) -> Result<(), String> {
    let mut client = connect_single(&cli, &opts)?;

    match cli.cmd {
        Command::Ping { count } => {
            for i in 1..=count {
                let rtt = client
                    .ping()
                    .map_err(|e| format!("PING #{i} failed: {e}"))?;
                println!("PING #{i}: {:.2} us", rtt.as_secs_f64() * 1_000_000.0);
            }
        }
        Command::ClusterStatus => {
            let topo = client
                .cluster_topology()
                .map_err(|e| format!("fetch cluster topology failed: {e}"))?;
            print_topology(&topo);
        }
        Command::Pub {
            subject,
            payload,
            max_consumers,
            delay_ms,
            tier,
            priority,
            crc,
        } => {
            let mut pub_opts = PublishOptions {
                category: DeliveryCategory::from_max_consumers(max_consumers),
                deliver_at_ms: 0,
                tier: match tier {
                    TierArg::Ephemeral => DeliveryTier::Ephemeral,
                    TierArg::Wal => DeliveryTier::LocalWal,
                    TierArg::Quorum => DeliveryTier::Quorum,
                },
                priority,
                crc,
                msg_uuid: None,
                origin_cluster_id: None,
            };
            if delay_ms > 0 {
                pub_opts = pub_opts.with_delay(Duration::from_millis(delay_ms));
            }
            match tier {
                TierArg::Ephemeral => {
                    let uuid = client
                        .publish(&subject, payload.as_bytes(), pub_opts)
                        .map_err(|e| format!("publish failed: {e}"))?;
                    println!(
                        "Published (Ephemeral) uuid={uuid} category={:?}",
                        pub_opts.category
                    );
                }
                TierArg::Wal => {
                    let (uuid, seq) = client
                        .publish_durable(&subject, payload.as_bytes(), pub_opts)
                        .map_err(|e| format!("publish_durable failed: {e}"))?;
                    println!(
                        "Published (WAL fsync seq={seq}) uuid={uuid} category={:?}",
                        pub_opts.category
                    );
                }
                TierArg::Quorum => {
                    let (uuid, idx) = client
                        .publish_quorum(&subject, payload.as_bytes(), pub_opts)
                        .map_err(|e| format!("publish_quorum failed: {e}"))?;
                    println!(
                        "Published (Quorum commit_idx={idx}) uuid={uuid} category={:?}",
                        pub_opts.category
                    );
                }
            }
        }
        Command::Cancel { subject, uuid } => {
            let parsed: UuidV7 = uuid
                .parse()
                .map_err(|e| format!("invalid RFC 9562 UUIDv7 '{uuid}': {e}"))?;
            let ack = client
                .cancel(&subject, parsed)
                .map_err(|e| format!("cancel failed: {e}"))?;
            println!(
                "Cancel uuid={parsed} -> status={:?} already_delivered={}",
                ack.status, ack.already_delivered
            );
        }
        Command::Update {
            subject,
            uuid,
            payload,
            delay_ms,
            max_consumers,
            priority,
            if_undelivered_only,
        } => {
            let parsed: UuidV7 = uuid
                .parse()
                .map_err(|e| format!("invalid RFC 9562 UUIDv7 '{uuid}': {e}"))?;
            let mut uopts = UpdateOptions::new().if_undelivered_only(if_undelivered_only);
            if let Some(ref p) = payload {
                uopts = uopts.with_payload(p.as_bytes());
            }
            if let Some(ms) = delay_ms {
                if ms == 0 {
                    uopts = uopts.with_immediate();
                } else {
                    uopts = uopts.with_delay(Duration::from_millis(ms));
                }
            }
            if let Some(mc) = max_consumers {
                uopts = uopts.with_category(DeliveryCategory::from_max_consumers(mc));
            }
            if let Some(prio) = priority {
                uopts = uopts.with_priority(prio);
            }
            let ack = client
                .update(&subject, parsed, uopts)
                .map_err(|e| format!("update failed: {e}"))?;
            println!(
                "Update uuid={parsed} -> status={:?} already_delivered={}",
                ack.status, ack.already_delivered
            );
        }
        Command::Sub { pattern, count } => {
            client
                .subscribe(&pattern, 1024)
                .map_err(|e| format!("subscribe failed: {e}"))?;
            if count == 0 {
                println!("Subscribed to '{pattern}' (streaming indefinitely)...");
            } else {
                println!("Subscribed to '{pattern}' (waiting for {count} message(s))...");
            }
            let mut received = 0usize;
            while count == 0 || received < count {
                match client
                    .next_message(None)
                    .map_err(|e| format!("recv failed: {e}"))?
                {
                    Some(msg) => {
                        received += 1;
                        let body = String::from_utf8_lossy(&msg.payload);
                        println!(
                            "#{received} uuid={} cat={:?} len={} payload={body}",
                            msg.msg_uuid,
                            msg.category,
                            msg.payload.len()
                        );
                        if let Err(e) = client.ack(&msg) {
                            return Err(format!("ack failed: {e}"));
                        }
                    }
                    None => break,
                }
            }
        }
    }

    Ok(())
}
