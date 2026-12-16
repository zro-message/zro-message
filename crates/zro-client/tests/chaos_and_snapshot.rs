//! Production-readiness chaos, `SIGKILL` crash-recovery, Raft snapshot compaction,
//! and sustained WAL-GC soak tests.

use std::collections::HashSet;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zro_client::{PublishOptions, UpdateOptions, ZroClient, ZroClusterClient};
use zro_cluster::{ClusterConfig, ClusterPeer};
use zro_proto::{CancelStatus, UpdateStatus, UuidV7};
use zro_runtime::{BrokerConfig, BrokerServer};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local_addr")
        .port()
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "zro-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

/// Count `.wal` segment files across both shards of a 2-shard broker data dir.
fn wal_segment_count(data_dir: &std::path::Path) -> usize {
    let mut total = 0usize;
    for s in 0..2 {
        let seg_dir = data_dir.join("wal").join(format!("shard-{s:02}"));
        if let Ok(rd) = fs::read_dir(&seg_dir) {
            total += rd
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".wal"))
                .count();
        }
    }
    total
}

/// 1. Raft state-machine snapshot compaction + full 3-node restart recovery (`rt#11`, `rt#1`).
#[test]
fn raft_snapshot_compaction_and_full_restart_recovery() {
    let root = unique_temp_dir("raft-snap");
    let peers: Vec<ClusterPeer> = (1..=3u32)
        .map(|node_id| ClusterPeer {
            node_id,
            client_addr: format!("127.0.0.1:{}", free_port()),
            raft_addr: format!("127.0.0.1:{}", free_port()),
        })
        .collect();

    let start_cluster = |peers: &[ClusterPeer], root: &PathBuf| {
        peers
            .iter()
            .map(|p| {
                BrokerServer::start(BrokerConfig {
                    listen_addr: p.client_addr.parse().unwrap(),
                    shards: 2,
                    pin_cores: false,
                    data_dir: Some(root.join(format!("node-{}", p.node_id))),
                    wal_sync: false,
                    raft_snapshot_threshold: 15, // aggressive snapshot compaction every 15 entries!
                    cluster: Some(ClusterConfig {
                        self_id: p.node_id,
                        peers: peers.to_vec(),
                        num_partitions: 4,
                        data_dir: Some(root.join(format!("node-{}", p.node_id))),
                        wal_sync: false,
                        timings: Default::default(),
                    }),
                    ..BrokerConfig::default()
                })
                .expect("start cluster node")
            })
            .collect::<Vec<_>>()
    };

    let seed_strs: Vec<String> = peers.iter().map(|p| p.client_addr.clone()).collect();
    let seed_addr0: SocketAddr = seed_strs[0].parse().unwrap();

    // Boot #1: write 40 Quorum messages (exceeding raft_snapshot_threshold=15 multiple times),
    // cancel 5 of them, update 5 of them.
    let brokers = start_cluster(&peers, &root);

    // Wait for leader election on all 4 partitions.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut cli) = ZroClient::connect(seed_addr0)
            && let Ok(topo) = cli.cluster_topology()
            && topo.partitions.len() == 4
            && topo.partitions.iter().all(|p| p.1 != 0)
        {
            break;
        }
        assert!(Instant::now() < deadline, "cluster did not elect leaders");
        std::thread::sleep(Duration::from_millis(30));
    }

    let mut cc = ZroClusterClient::connect(&seed_strs).expect("connect cluster");
    let mut published = Vec::new();
    let far_future = now_unix_ms() + 120_000;
    for i in 0..40u32 {
        let opts = PublishOptions::one_to_one()
            .with_deliver_at_ms(far_future)
            .with_crc(true);
        let (id, _seq) = cc
            .publish_quorum("snap.orders", format!("order-{i}").as_bytes(), opts)
            .expect("publish quorum");
        published.push(id);
    }

    // Cancel first 5 messages.
    for &id in &published[0..5] {
        let ack = cc.cancel("snap.orders", id).expect("cancel quorum");
        assert_eq!(
            ack.status,
            CancelStatus::Cancelled,
            "expected cancelled, got {ack:?}"
        );
    }
    // Update next 5 messages' payload.
    for (idx, &id) in published[5..10].iter().enumerate() {
        let body = format!("updated-{idx}");
        let ack = cc
            .update(
                "snap.orders",
                id,
                UpdateOptions::new().with_payload(body.as_bytes()),
            )
            .expect("update quorum");
        assert_eq!(
            ack.status,
            UpdateStatus::Updated,
            "expected updated, got {ack:?}"
        );
    }

    // Allow background `zro-raft-compact` thread to persist snapshots & compact logs.
    std::thread::sleep(Duration::from_millis(200));

    // Verify at least one snapshot file was persisted on disk!
    let mut snapshot_files = 0usize;
    for p in &peers {
        let raft_dir = root.join(format!("node-{}", p.node_id)).join("raft-state");
        if let Ok(entries) = fs::read_dir(&raft_dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().contains("snap") {
                    snapshot_files += 1;
                }
            }
        }
    }
    assert!(
        snapshot_files > 0,
        "expected Raft snapshot files to be persisted on disk after compaction"
    );

    // Full 3-node shutdown & restart from disk!
    drop(cc);
    for b in brokers {
        b.shutdown();
    }

    let brokers2 = start_cluster(&peers, &root);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut cli) = ZroClient::connect(seed_addr0)
            && let Ok(topo) = cli.cluster_topology()
            && topo.partitions.len() == 4
            && topo.partitions.iter().all(|p| p.1 != 0)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "restarted cluster did not elect leaders"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    // Verify recovered state via post-restart Cancel/Update on surviving vs cancelled IDs!
    let mut cc2 = ZroClusterClient::connect(&seed_strs).expect("reconnect cluster");
    // Already-cancelled IDs must NOT be resurrectable (AlreadyCancelled or NotFound, never Cancelled again).
    for &id in &published[0..5] {
        let ack = cc2
            .cancel("snap.orders", id)
            .expect("cancel already-cancelled after restart");
        assert_ne!(
            ack.status,
            CancelStatus::Cancelled,
            "cancelled message {id} should NOT be live after snapshot+restart: {ack:?}"
        );
    }
    // Surviving scheduled messages (including the updated ones) MUST still exist & be cancellable!
    for &id in &published[5..15] {
        let ack = cc2
            .cancel("snap.orders", id)
            .expect("cancel surviving message after restart");
        assert_eq!(
            ack.status,
            CancelStatus::Cancelled,
            "surviving message {id} was lost across snapshot+restart: {ack:?}"
        );
    }

    drop(cc2);
    for b in brokers2 {
        b.shutdown();
    }
    let _ = fs::remove_dir_all(&root);
}

/// 2. Real `SIGKILL` (`kill -9`) crash-recovery test against the compiled `zrod` binary.
#[test]
fn kill9_single_node_wal_crash_recovery_zero_loss() {
    // Locate compiled `zrod` binary (prefer release, fallback to debug).
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let release_bin = workspace_root.join("target/release/zrod");
    let debug_bin = workspace_root.join("target/debug/zrod");
    let zrod_bin = if release_bin.exists() {
        release_bin
    } else if debug_bin.exists() {
        debug_bin
    } else {
        eprintln!("skipping kill9_single_node_wal_crash_recovery_zero_loss: zrod binary not built");
        return;
    };

    let data_dir = unique_temp_dir("kill9-wal");
    let port = free_port();
    let addr_str = format!("127.0.0.1:{port}");
    let addr: SocketAddr = addr_str.parse().unwrap();

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let spawn_zrod = |bin: &PathBuf, addr_s: &str, dir: &PathBuf| -> ChildGuard {
        let child = Command::new(bin)
            .args([
                "--listen",
                addr_s,
                "--shards",
                "2",
                "--no-pin",
                "--data-dir",
                dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn zrod");
        let guard = ChildGuard(child);

        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl {
            if let Ok(mut c) = ZroClient::connect(addr_s)
                && c.ping().is_ok()
            {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("zrod did not pass PING on {addr_s} in time");
    };

    // Phase 1: Boot zrod, publish 100 durable OneToOne messages with NO consumer online
    // (all queued in WAL + pending_by_subject), cancel 10, update 10.
    let child1 = spawn_zrod(&zrod_bin, &addr_str, &data_dir);
    let mut pub_cli = ZroClient::connect(addr).expect("connect pub");

    let mut expected: HashSet<(UuidV7, Vec<u8>)> = HashSet::new();
    let mut ids = Vec::with_capacity(100);
    for i in 0..100u32 {
        let payload = format!("durable-job-{i:04}").into_bytes();
        let (id, _seq) = pub_cli
            .publish_durable(
                "chaos.jobs",
                &payload,
                PublishOptions::one_to_one().with_crc(true),
            )
            .expect("publish_durable");
        ids.push((id, payload));
    }
    // Cancel 0..10
    for (id, _) in &ids[0..10] {
        let ack = pub_cli.cancel("chaos.jobs", *id).expect("cancel");
        assert_eq!(ack.status, CancelStatus::Cancelled);
    }
    // Update 10..20
    for (i, (id, _)) in ids[10..20].iter().enumerate() {
        let new_payload = format!("updated-job-{i:04}").into_bytes();
        let ack = pub_cli
            .update(
                "chaos.jobs",
                *id,
                UpdateOptions::new().with_payload(&new_payload),
            )
            .expect("update");
        assert_eq!(ack.status, UpdateStatus::Updated);
        expected.insert((*id, new_payload));
    }
    for (id, payload) in &ids[20..100] {
        expected.insert((*id, payload.clone()));
    }
    drop(pub_cli);

    // HARD CRASH via SIGKILL (kill -9) — zero graceful shutdown!
    drop(child1);

    // Phase 2: Restart zrod on the EXACT same data_dir and verify 100% zero-loss recovery!
    let child2 = spawn_zrod(&zrod_bin, &addr_str, &data_dir);
    let mut sub_cli = ZroClient::connect(addr).expect("connect sub after kill-9");
    sub_cli
        .subscribe("chaos.jobs", 1024)
        .expect("subscribe after kill-9");

    let mut received: HashSet<(UuidV7, Vec<u8>)> = HashSet::new();
    let dl = Instant::now() + Duration::from_secs(5);
    while received.len() < expected.len() && Instant::now() < dl {
        if let Some(msg) = sub_cli
            .next_message(Some(Duration::from_millis(500)))
            .expect("next_message")
        {
            sub_cli.ack(&msg).expect("ack recovered");
            received.insert((msg.msg_uuid, msg.payload));
        }
    }

    // Ensure no extra/cancelled messages arrive.
    let extra = sub_cli
        .next_message(Some(Duration::from_millis(120)))
        .expect("check no extra");
    assert!(
        extra.is_none(),
        "unexpected extra/cancelled message after SIGKILL recovery: {extra:?}"
    );
    assert_eq!(
        received, expected,
        "recovered message set must match exact PubAck'd & updated set (zero loss, zero resurrection)"
    );

    drop(sub_cli);
    drop(child2);
    let _ = fs::remove_dir_all(&data_dir);
}

/// 3. Sustained durable soak test verifying bounded WAL segment GC & zero mesh drops.
#[test]
fn sustained_soak_bounded_wal_gc_and_zero_drops() {
    let data_dir = unique_temp_dir("soak-gc");
    let handle = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        data_dir: Some(data_dir.clone()),
        wal_sync: false, // fast soak covering many 256 KiB segment rotations
        wal_segment_bytes: 256 * 1024,
        ..BrokerConfig::default()
    })
    .expect("start soak broker");
    let addr = handle.local_addr();

    let mut sub = ZroClient::connect(addr).expect("soak sub");
    sub.subscribe("soak.stream", 4096).expect("soak subscribe");
    let mut pub_cli = ZroClient::connect(addr).expect("soak pub");
    let sid = pub_cli.register_subject("soak.stream").expect("reg soak");

    // 1,500 durable messages x 1 KiB ≈ 1.5 MiB+ of WAL (>6x 256 KiB segments).
    let payload = vec![0xABu8; 1024];
    let total = 1_500usize;
    for _ in 0..total {
        let (id, _seq) = pub_cli
            .publish_durable_by_id(sid, &payload, PublishOptions::one_to_one().with_crc(true))
            .expect("soak publish");
        let msg = sub
            .next_message(Some(Duration::from_secs(2)))
            .expect("soak recv")
            .expect("soak msg");
        assert_eq!(msg.msg_uuid, id);
        assert_eq!(msg.payload.len(), 1024);
        sub.ack(&msg).expect("soak ack");
    }

    // Trigger one more publish+ack cycle so WAL GC runs after segments rotate & drain.
    let (id, _) = pub_cli
        .publish_durable_by_id(sid, &payload, PublishOptions::one_to_one())
        .expect("final soak pub");
    let msg = sub
        .next_message(Some(Duration::from_secs(2)))
        .expect("final recv")
        .expect("final msg");
    assert_eq!(msg.msg_uuid, id);
    sub.ack(&msg).expect("final ack");

    // Verify zero cross-shard mesh drops and bounded WAL segment count!
    let snap = handle.metrics().snapshot();
    assert_eq!(
        snap.mesh_overflow_dropped, 0,
        "soak must have zero mesh drops"
    );

    let mut total_wal_segs = wal_segment_count(&data_dir);
    // Segment GC only runs on a durable commit boundary where the owner shard has no
    // in-flight/pending/scheduled traffic. The last ACK is fire-and-forget, so an
    // immediate sample races the ACK itself; drive quiet commit boundaries until the
    // WAL settles instead of asserting on a single instantaneous observation.
    let deadline = Instant::now() + Duration::from_secs(5);
    while total_wal_segs > 4 && Instant::now() < deadline {
        pub_cli.ping().expect("soak ping barrier");
        let (id, _) = pub_cli
            .publish_durable_by_id(sid, &payload, PublishOptions::one_to_one())
            .expect("soak gc-drive pub");
        let msg = sub
            .next_message(Some(Duration::from_secs(2)))
            .expect("soak gc-drive recv")
            .expect("soak gc-drive msg");
        assert_eq!(msg.msg_uuid, id);
        sub.ack(&msg).expect("soak gc-drive ack");
        std::thread::sleep(Duration::from_millis(2));
        total_wal_segs = wal_segment_count(&data_dir);
    }
    assert!(
        total_wal_segs <= 4,
        "WAL segment GC failed to reclaim closed segments (found {total_wal_segs} .wal files after >1.5 MiB durable traffic on 256 KiB segments)"
    );

    drop(pub_cli);
    drop(sub);
    handle.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

/// 4. Batched async replicated ACK prevents redelivery storm on 3-node Leader failover (`Feature #1A`).
#[test]
fn batched_replicated_ack_prevents_redelivery_storm_on_failover() {
    let root = unique_temp_dir("batched-ack-failover");
    let peers: Vec<ClusterPeer> = (1..=3u32)
        .map(|node_id| ClusterPeer {
            node_id,
            client_addr: format!("127.0.0.1:{}", free_port()),
            raft_addr: format!("127.0.0.1:{}", free_port()),
        })
        .collect();

    let mut brokers: Vec<Option<_>> = peers
        .iter()
        .map(|p| {
            Some(
                BrokerServer::start(BrokerConfig {
                    listen_addr: p.client_addr.parse().unwrap(),
                    shards: 2,
                    pin_cores: false,
                    data_dir: Some(root.join(format!("node-{}", p.node_id))),
                    wal_sync: false,
                    cluster: Some(ClusterConfig {
                        self_id: p.node_id,
                        peers: peers.to_vec(),
                        num_partitions: 4,
                        data_dir: Some(root.join(format!("node-{}", p.node_id))),
                        wal_sync: false,
                        timings: Default::default(),
                    }),
                    ..BrokerConfig::default()
                })
                .expect("start node"),
            )
        })
        .collect();

    let seed_strs: Vec<String> = peers.iter().map(|p| p.client_addr.clone()).collect();
    let seed0: SocketAddr = seed_strs[0].parse().unwrap();

    // Wait for leader election on all 4 partitions.
    let dl = Instant::now() + Duration::from_secs(5);
    let topo = loop {
        if let Ok(mut c) = ZroClient::connect(seed0)
            && let Ok(t) = c.cluster_topology()
            && t.partitions.len() == 4
            && t.partitions.iter().all(|p| p.1 != 0)
        {
            break t;
        }
        assert!(Instant::now() < dl, "cluster did not elect leaders");
        std::thread::sleep(Duration::from_millis(25));
    };

    let subj = "ackbatch.orders";
    let pid = zro_cluster::partition_for_subject(subj, 4);
    let (old_leader_id, old_leader_addr) = topo.leader_for(pid).expect("leader for subject");

    // Subscribe consumer on the current Leader and publish + consume + ACK 20 Quorum messages!
    let mut sub = ZroClient::connect(old_leader_addr).expect("sub on leader");
    sub.subscribe(subj, 1024).expect("subscribe");

    let mut cc = ZroClusterClient::connect(&seed_strs).expect("connect cluster");
    for i in 0..20u32 {
        let (id, _) = cc
            .publish_quorum(
                subj,
                format!("acked-order-{i}").as_bytes(),
                PublishOptions::one_to_one().with_crc(true),
            )
            .expect("publish quorum");
        let msg = sub
            .next_message(Some(Duration::from_secs(2)))
            .expect("recv")
            .expect("msg");
        assert_eq!(msg.msg_uuid, id);
        sub.ack(&msg).expect("ack on leader");
    }

    // Wait >150ms for the 50ms batched async Raft ACK replication to commit across Followers!
    std::thread::sleep(Duration::from_millis(200));

    // Kill the old Leader node to trigger failover!
    drop(sub);
    drop(cc);
    let kill_idx = (old_leader_id - 1) as usize;
    if let Some(b) = brokers[kill_idx].take() {
        b.shutdown();
    }

    // Wait for a surviving Follower to become the new Leader for `pid`.
    let survivor_addr: SocketAddr = peers
        .iter()
        .find(|p| p.node_id != old_leader_id)
        .unwrap()
        .client_addr
        .parse()
        .unwrap();

    let dl = Instant::now() + Duration::from_secs(5);
    let new_leader_addr = loop {
        if let Ok(mut c) = ZroClient::connect(survivor_addr)
            && let Ok(t) = c.cluster_topology()
            && let Some((lid, addr)) = t.leader_for(pid)
            && lid != old_leader_id
        {
            break addr.to_owned();
        }
        assert!(
            Instant::now() < dl,
            "new leader did not emerge after failover"
        );
        std::thread::sleep(Duration::from_millis(30));
    };

    // Subscribe a fresh consumer on the NEW Leader: ZERO of the 20 already-ACKed messages should redeliver!
    let mut sub_after = ZroClient::connect(&new_leader_addr).expect("sub on new leader");
    sub_after
        .subscribe(subj, 1024)
        .expect("subscribe after failover");
    let unexpected = sub_after
        .next_message(Some(Duration::from_millis(200)))
        .expect("check no redelivery");
    assert!(
        unexpected.is_none(),
        "already-ACKed message was unexpectedly redelivered after failover: {unexpected:?}"
    );

    drop(sub_after);
    for b in brokers.into_iter().flatten() {
        b.shutdown();
    }
    let _ = fs::remove_dir_all(&root);
}

/// 5. Last-Value / Conflation Mode replaces pending ticks in-place & survives WAL recovery (`Feature #4`).
#[test]
fn conflation_mode_replaces_pending_and_survives_wal_recovery() {
    let data_dir = unique_temp_dir("conflate-wal");

    // Boot #1: publish 50 durable OneToOne ticks on conflated subject `md.tick.gold` with 0 consumers,
    // plus 5 Broadcast quotes on `md.quote.eurusd`.
    let handle1 = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        data_dir: Some(data_dir.clone()),
        wal_sync: false,
        conflation_patterns: vec!["md.tick.>".to_owned(), "md.quote.*".to_owned()],
        ..BrokerConfig::default()
    })
    .expect("start conflation broker");
    let addr1 = handle1.local_addr();

    let mut pub_cli = ZroClient::connect(addr1).expect("connect pub");
    let mut last_tick_id = None;
    for i in 1..=50u32 {
        let (id, _) = pub_cli
            .publish_durable(
                "md.tick.gold",
                format!("price-{i}").as_bytes(),
                PublishOptions::one_to_one().with_crc(true),
            )
            .expect("pub tick");
        last_tick_id = Some(id);
    }
    assert_eq!(
        handle1.metrics().snapshot().msgs_conflated,
        49,
        "expected 49 superseded pending messages"
    );

    // Broadcast LVC check while live: publish 5 quotes, then subscribe -> gets latest immediately!
    // Durable publishes are required as a barrier: a PING is answered by this connection's
    // local shard, while a Broadcast is executed by the subject's owner shard, and only the
    // owner updates the Last-Value Cache. Waiting for PUB_ACK proves the owner has applied
    // every quote before the SUB, so the snapshot must be `1.0905`.
    for i in 1..=5u32 {
        let _ = pub_cli
            .publish_durable(
                "md.quote.eurusd",
                format!("1.090{i}").as_bytes(),
                PublishOptions::broadcast(),
            )
            .expect("pub quote");
    }
    let mut qsub = ZroClient::connect(addr1).expect("connect quote sub");
    qsub.subscribe("md.quote.*", 64).expect("sub quote");
    let lvc_msg = qsub
        .next_message(Some(Duration::from_secs(2)))
        .expect("lvc recv")
        .expect("lvc msg");
    assert_eq!(lvc_msg.payload, b"1.0905");

    drop(qsub);
    drop(pub_cli);
    handle1.shutdown();

    // Boot #2: restart from WAL -> subscribe to `md.tick.gold` -> ONLY tick #50 is delivered!
    let handle2 = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        data_dir: Some(data_dir.clone()),
        wal_sync: false,
        conflation_patterns: vec!["md.tick.>".to_owned(), "md.quote.*".to_owned()],
        ..BrokerConfig::default()
    })
    .expect("restart conflation broker");
    let mut sub2 = ZroClient::connect(handle2.local_addr()).expect("connect sub2");
    sub2.subscribe("md.tick.gold", 64).expect("sub tick");
    let only_msg = sub2
        .next_message(Some(Duration::from_secs(2)))
        .expect("recv latest tick")
        .expect("latest tick");
    assert_eq!(only_msg.msg_uuid, last_tick_id.unwrap());
    assert_eq!(only_msg.payload, b"price-50");
    sub2.ack(&only_msg).expect("ack latest tick");

    let extra = sub2
        .next_message(Some(Duration::from_millis(120)))
        .expect("no stale ticks");
    assert!(
        extra.is_none(),
        "stale conflated tick resurrected: {extra:?}"
    );

    drop(sub2);
    handle2.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}

/// 6. Immutable WORM Audit Trail replays already-ACKed messages across full restart (`Feature #2`).
#[test]
fn worm_audit_log_replays_already_acked_messages_across_restart() {
    let data_dir = unique_temp_dir("worm-audit");
    let t_start = now_unix_ms().saturating_sub(1000);

    // Boot #1: publish 15 durable messages on `audit.exec`, consume & ACK ALL 15.
    let handle1 = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        data_dir: Some(data_dir.clone()),
        wal_sync: false,
        retain_patterns: vec!["audit.>".to_owned()],
        ..BrokerConfig::default()
    })
    .expect("start worm broker");
    let addr1 = handle1.local_addr();

    let mut sub = ZroClient::connect(addr1).expect("sub");
    sub.subscribe("audit.exec", 128).expect("subscribe");
    let mut pub_cli = ZroClient::connect(addr1).expect("pub");

    let mut sent_ids = Vec::new();
    for i in 0..15u32 {
        let (id, _) = pub_cli
            .publish_durable(
                "audit.exec",
                format!("fill-{i:02}").as_bytes(),
                PublishOptions::one_to_one().with_crc(true),
            )
            .expect("pub audit");
        sent_ids.push(id);
        let msg = sub
            .next_message(Some(Duration::from_secs(2)))
            .expect("recv")
            .expect("msg");
        assert_eq!(msg.msg_uuid, id);
        sub.ack(&msg).expect("ack");
    }

    drop(pub_cli);
    drop(sub);
    handle1.shutdown(); // flushes background `zro-stream-archive` cleanly!
    let t_end = now_unix_ms().saturating_add(5000);

    // Boot #2: restart broker from disk -> active queue is empty (all 15 were ACKed),
    // yet WORM historical replay returns ALL 15 messages intact!
    let handle2 = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        data_dir: Some(data_dir.clone()),
        wal_sync: false,
        retain_patterns: vec!["audit.>".to_owned()],
        ..BrokerConfig::default()
    })
    .expect("restart worm broker");

    let replayed = handle2.replay_messages(Some("audit.exec"), t_start, t_end, 100);
    assert_eq!(
        replayed.len(),
        15,
        "expected all 15 ACKed messages in WORM audit replay"
    );
    for (i, entry) in replayed.iter().enumerate() {
        assert_eq!(entry.subject, "audit.exec");
        assert_eq!(entry.payload, format!("fill-{i:02}").as_bytes());
    }
    let ids_replayed: HashSet<UuidV7> = replayed.iter().map(|e| e.msg_uuid).collect();
    let ids_sent: HashSet<UuidV7> = sent_ids.into_iter().collect();
    assert_eq!(ids_replayed, ids_sent);

    handle2.shutdown();
    let _ = fs::remove_dir_all(&data_dir);
}
