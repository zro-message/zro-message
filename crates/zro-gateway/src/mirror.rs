//! Async Geo-Replication (`MirrorWorker`) for multi-region **zromessage** deployments.
//!
//! Enables sub-millisecond local execution in each region (e.g. NY / UK / Jakarta) while
//! asynchronously mirroring selected subject patterns over WAN (plain TCP or TLS 1.3):
//!
//! - **UUIDv7 Preservation**: forwarded messages retain their original client `UuidV7`,
//!   guaranteeing idempotent deduplication on WAN retries.
//! - **Anti-Loop Protection**: stamps `ExtHeader::OriginClusterId(local_cluster_id)` on
//!   mirrored frames and drops any incoming frame whose `origin_cluster_id == target_cluster_id`,
//!   preventing infinite bounce across bi-directional or ring topologies.
//! - **Disconnect Catch-Up**: source messages are ACKed only *after* the remote target
//!   confirms receipt; if the WAN link drops, unacked messages stay safe in the source
//!   broker's WAL/redelivery queue and automatically catch up upon reconnect with zero
//!   impact on local publish latency.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustc_hash::FxHashMap;
use zro_client::{ClientOptions, PublishOptions, ZroClient};
use zro_proto::DeliveryTier;
use zro_security::build_client_config_with_ca_pem;

/// Callback returning the local broker's known `(subject_id, subject_name)` mappings.
pub type SubjectsProvider = Arc<dyn Fn() -> Vec<(u32, String)> + Send + Sync>;

/// Live telemetry counters for a running [`MirrorWorker`].
#[derive(Debug, Default)]
pub struct MirrorStats {
    pub connected: AtomicBool,
    pub msgs_mirrored: AtomicU64,
    pub msgs_skipped_loop: AtomicU64,
    pub reconnects: AtomicU64,
    pub errors: AtomicU64,
}

/// Configuration for an async multi-region [`MirrorWorker`].
pub struct MirrorConfig {
    /// Local source broker TCP address (usually loopback).
    pub source_addr: String,
    pub source_auth_token: Option<String>,
    /// Remote target region broker address (e.g. `uk-zrod:7222`).
    pub target_addr: String,
    pub target_auth_token: Option<String>,
    /// Optional PEM CA certificate to connect to the remote target over TLS 1.3.
    pub target_tls_ca_pem: Option<String>,
    /// Optional TLS SNI server name (defaults to host part of `target_addr`).
    pub target_tls_server_name: Option<String>,
    /// Subject patterns to mirror asynchronously (e.g. `["exec.>", "audit.>"]`).
    pub patterns: Vec<String>,
    /// Local cluster/region ID stamped on outbound frames if not already stamped.
    pub local_cluster_id: u32,
    /// Remote target cluster/region ID used for anti-loop suppression.
    pub target_cluster_id: u32,
    /// Durability tier used when publishing to the remote target (default: `LocalWal`).
    pub target_tier: DeliveryTier,
    /// Local broker subject registry resolver (`subject_id -> subject_name`).
    pub subjects_provider: SubjectsProvider,
}

/// Background async geo-replication worker.
pub struct MirrorWorker {
    target_addr: String,
    patterns: Vec<String>,
    stats: Arc<MirrorStats>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MirrorWorker {
    pub fn start(cfg: MirrorConfig) -> io::Result<Self> {
        if cfg.patterns.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mirror patterns must not be empty",
            ));
        }
        if cfg.target_addr.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mirror target_addr must not be empty",
            ));
        }

        let target_addr = cfg.target_addr.clone();
        let patterns = cfg.patterns.clone();
        let stats = Arc::new(MirrorStats::default());
        let shutdown = Arc::new(AtomicBool::new(false));

        let stats_cl = Arc::clone(&stats);
        let shut_cl = Arc::clone(&shutdown);

        let handle = thread::Builder::new()
            .name(format!("zro-mirror-{}", cfg.target_cluster_id))
            .spawn(move || run_mirror_loop(cfg, stats_cl, shut_cl))?;

        Ok(Self {
            target_addr,
            patterns,
            stats,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn target_addr(&self) -> &str {
        &self.target_addr
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn stats(&self) -> Arc<MirrorStats> {
        Arc::clone(&self.stats)
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MirrorWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn default_sni(addr: &str) -> String {
    if let Some((host, _)) = addr.rsplit_once(':') {
        host.trim_matches(|c| c == '[' || c == ']').to_owned()
    } else {
        "localhost".to_owned()
    }
}

fn connect_client(
    addr: &str,
    auth_token: Option<&str>,
    tls_ca_pem: Option<&str>,
    tls_server_name: Option<&str>,
) -> io::Result<ZroClient> {
    let mut opts = ClientOptions::default()
        .with_connect_timeout(Duration::from_secs(3))
        .with_control_timeout(Duration::from_secs(3))
        .with_write_timeout(Some(Duration::from_secs(3)));
    if let Some(tok) = auth_token {
        opts = opts.with_auth_token(tok.to_owned());
    }

    let res = if let Some(pem) = tls_ca_pem {
        let tls_cfg = build_client_config_with_ca_pem(pem.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let sni = tls_server_name
            .map(str::to_owned)
            .unwrap_or_else(|| default_sni(addr));
        ZroClient::connect_tls_with_options(addr, &sni, tls_cfg, opts)
    } else {
        ZroClient::connect_with_options(addr, opts)
    };

    res.map_err(|e| io::Error::other(e.to_string()))
}

fn resolve_subject(
    subject_id: u32,
    cache: &mut FxHashMap<u32, String>,
    provider: &SubjectsProvider,
) -> Option<String> {
    if let Some(name) = cache.get(&subject_id) {
        return Some(name.clone());
    }
    for (sid, name) in (provider)() {
        cache.insert(sid, name);
    }
    cache.get(&subject_id).cloned()
}

fn run_mirror_loop(cfg: MirrorConfig, stats: Arc<MirrorStats>, shutdown: Arc<AtomicBool>) {
    let mut backoff_ms: u64 = 100;
    let mut subject_cache: FxHashMap<u32, String> = FxHashMap::default();
    let mut ever_connected = false;

    while !shutdown.load(Ordering::Relaxed) {
        // 1. Connect to remote target first so we only pull from source when WAN is reachable.
        let mut target = match connect_client(
            &cfg.target_addr,
            cfg.target_auth_token.as_deref(),
            cfg.target_tls_ca_pem.as_deref(),
            cfg.target_tls_server_name.as_deref(),
        ) {
            Ok(c) => c,
            Err(_) => {
                stats.connected.store(false, Ordering::Relaxed);
                stats.errors.fetch_add(1, Ordering::Relaxed);
                sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
                backoff_ms = (backoff_ms * 2).min(3_000);
                continue;
            }
        };

        // 2. Connect to local source broker and subscribe to all configured mirror patterns.
        let mut source = match connect_client(
            &cfg.source_addr,
            cfg.source_auth_token.as_deref(),
            None,
            None,
        ) {
            Ok(c) => c,
            Err(_) => {
                stats.connected.store(false, Ordering::Relaxed);
                stats.errors.fetch_add(1, Ordering::Relaxed);
                sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
                backoff_ms = (backoff_ms * 2).min(3_000);
                continue;
            }
        };

        let mut sub_ok = true;
        for pat in &cfg.patterns {
            if source.subscribe(pat, 512).is_err() {
                sub_ok = false;
                break;
            }
        }
        if !sub_ok {
            stats.connected.store(false, Ordering::Relaxed);
            stats.errors.fetch_add(1, Ordering::Relaxed);
            sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
            backoff_ms = (backoff_ms * 2).min(3_000);
            continue;
        }

        if ever_connected {
            stats.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        ever_connected = true;
        backoff_ms = 100;
        stats.connected.store(true, Ordering::Relaxed);

        // 3. Pump messages from source -> target asynchronously.
        while !shutdown.load(Ordering::Relaxed) {
            match source.next_message(Some(Duration::from_millis(100))) {
                Ok(Some(msg)) => {
                    // Anti-loop: never bounce a message back to its originating cluster!
                    if msg.origin_cluster_id == Some(cfg.target_cluster_id) {
                        stats.msgs_skipped_loop.fetch_add(1, Ordering::Relaxed);
                        let _ = source.ack(&msg);
                        continue;
                    }

                    let Some(subject) =
                        resolve_subject(msg.subject_id, &mut subject_cache, &cfg.subjects_provider)
                    else {
                        stats.errors.fetch_add(1, Ordering::Relaxed);
                        let _ = source.nack(&msg, Some(Duration::from_millis(200)));
                        continue;
                    };

                    let origin_id = msg.origin_cluster_id.unwrap_or(cfg.local_cluster_id);
                    let mut opts = PublishOptions {
                        category: msg.category,
                        deliver_at_ms: msg.deliver_at_ms,
                        tier: cfg.target_tier,
                        priority: 0,
                        crc: true,
                        msg_uuid: Some(msg.msg_uuid),
                        origin_cluster_id: Some(origin_id),
                    };

                    let forward_res = match cfg.target_tier {
                        DeliveryTier::LocalWal => {
                            target.publish_durable(&subject, &msg.payload, opts).map(|_| ())
                        }
                        DeliveryTier::Quorum => {
                            target.publish_quorum(&subject, &msg.payload, opts).map(|_| ())
                        }
                        DeliveryTier::Ephemeral | DeliveryTier::PolicyDefault => {
                            opts.tier = cfg.target_tier;
                            target.publish(&subject, &msg.payload, opts).map(|_| ())
                        }
                    };

                    match forward_res {
                        Ok(()) => {
                            stats.msgs_mirrored.fetch_add(1, Ordering::Relaxed);
                            if source.ack(&msg).is_err() {
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                        }
                        Err(_) => {
                            // Do NOT ACK on source — requeue with short delay and reconnect
                            // so the message is safely caught up once WAN recovers.
                            stats.errors.fetch_add(1, Ordering::Relaxed);
                            let _ = source.nack(&msg, Some(Duration::from_millis(200)));
                            break;
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }

        stats.connected.store(false, Ordering::Relaxed);
        if !shutdown.load(Ordering::Relaxed) {
            sleep_interruptible(Duration::from_millis(backoff_ms), &shutdown);
            backoff_ms = (backoff_ms * 2).min(3_000);
        }
    }
}

fn sleep_interruptible(dur: Duration, shutdown: &AtomicBool) {
    let step = Duration::from_millis(25);
    let mut rem = dur;
    while !rem.is_zero() && !shutdown.load(Ordering::Relaxed) {
        let s = rem.min(step);
        thread::sleep(s);
        rem = rem.saturating_sub(s);
    }
}
