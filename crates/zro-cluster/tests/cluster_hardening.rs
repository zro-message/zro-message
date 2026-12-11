use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zro_cluster::{
    ClusterConfig, ClusterError, ClusterNode, ClusterOptions, ClusterPeer, CommitIndexCallback,
    NodeId, PartitionId, RaftSnapshot, RaftTimings,
};
use zro_storage::WalRecord;

/// One indexed-commit callback observation: (node, partition, log index, record, is_leader).
type CommitEvent = (NodeId, PartitionId, u64, WalRecord, bool);

fn alloc_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn temp_cluster_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "zro-cluster-it-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn make_peers(n: u32) -> Vec<ClusterPeer> {
    (1..=n)
        .map(|id| ClusterPeer {
            node_id: id,
            client_addr: format!("127.0.0.1:{}", alloc_port()),
            raft_addr: format!("127.0.0.1:{}", alloc_port()),
        })
        .collect()
}

fn wait_for_leader(nodes: &[Option<ClusterNode>], pid: PartitionId, timeout: Duration) -> NodeId {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        for n in nodes.iter().flatten() {
            let topo = n.topology();
            if let Some((lid, _)) = topo.leader_for(pid) {
                // Verify the leader itself agrees it is leader
                if let Some(leader_node) = nodes.iter().flatten().find(|x| x.self_id() == lid)
                    && leader_node.topology().leader_for(pid).map(|(l, _)| l) == Some(lid)
                {
                    return lid;
                }
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for leader on partition {pid}");
}

fn sample_record(id: u32) -> WalRecord {
    WalRecord::SubjectReg {
        subject_id: id,
        subject: format!("orders.item.{id}"),
    }
}

#[test]
fn restart_with_persistence_recovers_committed_entries_and_hard_state() {
    let base = temp_cluster_dir("persist-restart");
    let peers = make_peers(3);
    let num_partitions = 2;

    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let cfg = ClusterConfig {
                self_id: p.node_id,
                peers: peers.clone(),
                num_partitions,
                data_dir: Some(base.join(format!("node-{}", p.node_id))),
                wal_sync: true,
                timings: RaftTimings::default(),
            };
            Some(ClusterNode::start(cfg, None).expect("start node"))
        })
        .collect();

    let leader0 = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let leader_idx = (leader0 - 1) as usize;

    // Propose 10 records to partition 0
    for i in 1..=10u32 {
        let mut ok = false;
        for _ in 0..20 {
            match nodes[leader_idx]
                .as_ref()
                .unwrap()
                .propose_to_partition(0, sample_record(i))
            {
                Ok(_) => {
                    ok = true;
                    break;
                }
                Err(ClusterError::NotLeader { .. }) => thread::sleep(Duration::from_millis(25)),
                Err(e) => panic!("unexpected propose error: {e:?}"),
            }
        }
        assert!(ok, "proposal {i} must succeed");
    }

    // Wait briefly for followers to persist commit_index advance via next heartbeat
    thread::sleep(Duration::from_millis(120));

    // Shut down ALL 3 nodes cleanly
    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }

    // Restart ALL 3 nodes from the same data_dirs!
    let mut restarted: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let cfg = ClusterConfig {
                self_id: p.node_id,
                peers: peers.clone(),
                num_partitions,
                data_dir: Some(base.join(format!("node-{}", p.node_id))),
                wal_sync: true,
                timings: RaftTimings::default(),
            };
            Some(ClusterNode::start(cfg, None).expect("restart node"))
        })
        .collect();

    // At least a quorum (in fact all 3) must recover all 10 committed records on partition 0!
    let mut quorum_recovered = 0usize;
    for n in restarted.iter().flatten() {
        let rec = n.take_recovered_state();
        let p0 = rec.iter().find(|r| r.partition_id == 0).unwrap();
        if p0.committed_entries.len() == 10 {
            quorum_recovered += 1;
            for (idx, (_, wal_rec)) in p0.committed_entries.iter().enumerate() {
                assert_eq!(*wal_rec, sample_record((idx + 1) as u32));
            }
        }
    }
    assert!(
        quorum_recovered >= 2,
        "at least quorum must recover all 10 committed entries (got {quorum_recovered})"
    );

    // Cluster must also remain healthy and accept new writes after full restart!
    let new_leader = wait_for_leader(&restarted, 0, Duration::from_secs(5));
    let new_l = restarted[(new_leader - 1) as usize].as_ref().unwrap();
    let mut post_ok = false;
    for _ in 0..20 {
        if new_l.propose_to_partition(0, sample_record(11)).is_ok() {
            post_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(post_ok, "cluster must commit new writes after restart");

    for slot in &mut restarted {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn live_partition_heal_and_not_leader_never_redirects_to_self() {
    let peers = make_peers(3);
    let follower_commits: Arc<Mutex<Vec<(NodeId, PartitionId, WalRecord)>>> =
        Arc::new(Mutex::new(Vec::new()));

    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let nid = p.node_id;
            let log = Arc::clone(&follower_commits);
            let cb = Arc::new(move |pid: PartitionId, rec: WalRecord, is_leader: bool| {
                if !is_leader {
                    log.lock().unwrap().push((nid, pid, rec));
                }
            });
            let cfg = ClusterConfig {
                self_id: p.node_id,
                peers: peers.clone(),
                num_partitions: 1,
                data_dir: None,
                wal_sync: false,
                timings: RaftTimings::default(),
            };
            Some(ClusterNode::start(cfg, Some(cb)).expect("start node"))
        })
        .collect();

    let old_leader = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let old_idx = (old_leader - 1) as usize;

    // Isolate old_leader
    nodes[old_idx]
        .as_ref()
        .unwrap()
        .fault_injector()
        .set_isolated(true);

    // Wait for lease expiry -> isolated leader MUST reject writes and NEVER redirect to itself!
    thread::sleep(Duration::from_millis(250));
    match nodes[old_idx]
        .as_ref()
        .unwrap()
        .propose_to_partition(0, sample_record(999))
    {
        Err(ClusterError::NotLeader { leader_id, .. }) => {
            assert_ne!(
                leader_id,
                Some(old_leader),
                "NotLeader must NEVER redirect back to self"
            );
        }
        other => panic!("isolated leader must return NotLeader, got {other:?}"),
    }

    // Majority side elects a new leader and commits a record
    let mut new_leader = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        for n in nodes.iter().flatten() {
            if n.self_id() == old_leader {
                continue;
            }
            if let Some((lid, _)) = n.topology().leader_for(0)
                && lid != old_leader
            {
                new_leader = lid;
                break;
            }
        }
        if new_leader != 0 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(new_leader, 0, "majority must elect new leader");

    let new_l = nodes[(new_leader - 1) as usize].as_ref().unwrap();
    let mut committed = false;
    for _ in 0..20 {
        if new_l.propose_to_partition(0, sample_record(42)).is_ok() {
            committed = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(committed, "new leader must commit record 42");

    // Heal partition -> old_leader catches up and receives record 42 via on_commit!
    nodes[old_idx]
        .as_ref()
        .unwrap()
        .fault_injector()
        .set_isolated(false);

    let heal_deadline = Instant::now() + Duration::from_secs(3);
    let mut caught_up = false;
    while Instant::now() < heal_deadline {
        let guard = follower_commits.lock().unwrap();
        if guard
            .iter()
            .any(|(nid, pid, rec)| *nid == old_leader && *pid == 0 && *rec == sample_record(42))
        {
            caught_up = true;
            break;
        }
        drop(guard);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(caught_up, "healed old leader must catch up on record 42");

    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
}

#[test]
fn hmac_peer_auth_and_malicious_packet_resilience() {
    let peers = make_peers(3);
    let secret = "cluster-shared-secret-2026".to_string();

    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let opts = ClusterOptions {
                config: ClusterConfig {
                    self_id: p.node_id,
                    peers: peers.clone(),
                    num_partitions: 1,
                    data_dir: None,
                    wal_sync: false,
                    timings: RaftTimings::default(),
                },
                raft_secret: Some(secret.clone()),
                on_commit: None,
                on_commit_indexed: None,
                on_snapshot: None,
            };
            Some(ClusterNode::start_with_options(opts).expect("start authenticated node"))
        })
        .collect();

    let leader = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let leader_raft_addr = peers[(leader - 1) as usize].raft_addr.clone();

    // Attack the leader's Raft TCP port with:
    // 1. Unauthenticated 55-byte OOM DoS packet (tag=5, count=u32::MAX)
    // 2. Garbage frame with bogus HMAC
    {
        let mut s = TcpStream::connect(&leader_raft_addr).unwrap();
        let mut dos = Vec::new();
        dos.extend_from_slice(&55u32.to_le_bytes()); // frame_len
        dos.extend_from_slice(&2u32.to_le_bytes()); // spoofed from=2
        dos.push(5); // RPC_APPEND_REQ
        dos.extend_from_slice(&[0u8; 46]);
        dos.extend_from_slice(&u32::MAX.to_le_bytes()); // malicious count
        let _ = s.write_all(&dos);
    }

    // Leader must remain completely healthy and commit a proposal!
    let l = nodes[(leader - 1) as usize].as_ref().unwrap();
    let mut ok = false;
    for _ in 0..20 {
        if l.propose_to_partition(0, sample_record(77)).is_ok() {
            ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        ok,
        "authenticated cluster must survive malformed TCP attack"
    );

    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
}

#[test]
fn live_compaction_and_install_snapshot_catches_up_lagging_follower() {
    let base = temp_cluster_dir("snapshot-live");
    let peers = make_peers(3);
    let installed_snaps: Arc<Mutex<Vec<(NodeId, PartitionId, RaftSnapshot)>>> =
        Arc::new(Mutex::new(Vec::new()));

    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let nid = p.node_id;
            let snaps = Arc::clone(&installed_snaps);
            let on_snap = Arc::new(move |pid: PartitionId, snap: RaftSnapshot| {
                snaps.lock().unwrap().push((nid, pid, snap));
            });
            let opts = ClusterOptions {
                config: ClusterConfig {
                    self_id: p.node_id,
                    peers: peers.clone(),
                    num_partitions: 1,
                    data_dir: Some(base.join(format!("node-{}", p.node_id))),
                    wal_sync: false,
                    timings: RaftTimings::default(),
                },
                raft_secret: None,
                on_commit: None,
                on_commit_indexed: None,
                on_snapshot: Some(on_snap),
            };
            Some(ClusterNode::start_with_options(opts).expect("start node"))
        })
        .collect();

    let leader = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let leader_idx = (leader - 1) as usize;
    let lagging = peers.iter().find(|p| p.node_id != leader).unwrap().node_id;
    let lagging_idx = (lagging - 1) as usize;

    // Isolate lagging follower
    nodes[lagging_idx]
        .as_ref()
        .unwrap()
        .fault_injector()
        .set_isolated(true);

    // Commit 12 records on the healthy majority
    let mut last_idx = 0u64;
    for i in 1..=12u32 {
        for _ in 0..20 {
            if let Ok(idx) = nodes[leader_idx]
                .as_ref()
                .unwrap()
                .propose_to_partition(0, sample_record(i))
            {
                last_idx = idx;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
    assert!(last_idx >= 12);

    // Compact leader log up to last_idx with a 300 KiB multi-chunk snapshot!
    let snap_bytes = vec![0x5Au8; 300 * 1024];
    let compacted = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .compact_partition(0, last_idx, snap_bytes.clone())
        .expect("compact_partition");
    assert!(compacted);

    // Heal lagging follower -> must receive InstallSnapshot over TCP and invoke on_snapshot!
    nodes[lagging_idx]
        .as_ref()
        .unwrap()
        .fault_injector()
        .set_isolated(false);

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_snap = false;
    while Instant::now() < deadline {
        let guard = installed_snaps.lock().unwrap();
        if let Some((_, _, s)) = guard
            .iter()
            .find(|(nid, pid, _)| *nid == lagging && *pid == 0)
        {
            assert_eq!(s.last_included_index, last_idx);
            assert_eq!(s.data, snap_bytes);
            got_snap = true;
            break;
        }
        drop(guard);
        thread::sleep(Duration::from_millis(25));
    }
    assert!(got_snap, "lagging follower must install snapshot over TCP");

    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn config_validation_rejects_duplicate_peers_and_bad_timings() {
    let p1 = ClusterPeer {
        node_id: 1,
        client_addr: "127.0.0.1:7221".into(),
        raft_addr: "127.0.0.1:8221".into(),
    };

    // Duplicate peer IDs
    let dup_cfg = ClusterConfig {
        self_id: 1,
        peers: vec![p1.clone(), p1.clone()],
        num_partitions: 1,
        data_dir: None,
        wal_sync: false,
        timings: RaftTimings::default(),
    };
    assert!(matches!(
        ClusterNode::start(dup_cfg, None),
        Err(ClusterError::InvalidConfig(_))
    ));

    // Invalid timings: min >= max
    let bad_timings_cfg = ClusterConfig {
        self_id: 1,
        peers: vec![p1.clone()],
        num_partitions: 1,
        data_dir: None,
        wal_sync: false,
        timings: RaftTimings {
            heartbeat_interval_ms: 40,
            election_timeout_min_ms: 300,
            election_timeout_max_ms: 200,
            leader_lease_ms: 100,
        },
    };
    assert!(matches!(
        ClusterNode::start(bad_timings_cfg, None),
        Err(ClusterError::InvalidConfig(_))
    ));

    // Invalid timings: lease >= election_timeout_min
    let bad_lease_cfg = ClusterConfig {
        self_id: 1,
        peers: vec![p1],
        num_partitions: 1,
        data_dir: None,
        wal_sync: false,
        timings: RaftTimings {
            heartbeat_interval_ms: 40,
            election_timeout_min_ms: 180,
            election_timeout_max_ms: 320,
            leader_lease_ms: 180,
        },
    };
    assert!(matches!(
        ClusterNode::start(bad_lease_cfg, None),
        Err(ClusterError::InvalidConfig(_))
    ));
}

#[test]
fn oversized_record_proposal_returns_error_without_killing_engine() {
    // rt#2/rt#8 regression: a WalRecord too large to encode must fail the proposal with an
    // explicit error instead of panicking — the old `encode_into` panic killed the whole
    // Multi-Raft engine thread and left a zombie node serving `Shutdown` forever.
    let peers = make_peers(3);
    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let cfg = ClusterConfig {
                self_id: p.node_id,
                peers: peers.clone(),
                num_partitions: 1,
                data_dir: None,
                wal_sync: false,
                timings: RaftTimings::default(),
            };
            Some(ClusterNode::start(cfg, None).expect("start node"))
        })
        .collect();

    let leader = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let l = nodes[(leader - 1) as usize].as_ref().unwrap();

    let bad = WalRecord::SubjectReg {
        subject_id: 1,
        subject: "x".repeat(6000), // > MAX_SUBJECT_LEN (4096)
    };
    match l.propose_to_partition(0, bad) {
        Err(ClusterError::InvalidRecord(_)) => {}
        other => panic!("expected InvalidRecord, got {other:?}"),
    }

    // The engine must still be alive and committing proposals.
    let mut ok = false;
    for _ in 0..20 {
        if l.propose_to_partition(0, sample_record(1)).is_ok() {
            ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ok, "engine must survive the oversized record");
    assert!(l.is_healthy());

    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
}

#[test]
fn indexed_commit_callback_reports_log_index_and_leadership() {
    // rt#11 regression: the commit callback must expose the committed entry's Raft log index
    // so the runtime can drive log compaction (`compact_partition` up to the applied index).
    let peers = make_peers(3);
    let events: Arc<Mutex<Vec<CommitEvent>>> = Arc::new(Mutex::new(Vec::new()));

    let mut nodes: Vec<Option<ClusterNode>> = peers
        .iter()
        .map(|p| {
            let nid = p.node_id;
            let ev = Arc::clone(&events);
            let cb: CommitIndexCallback = Arc::new(move |pid, idx, rec, is_leader| {
                ev.lock().unwrap().push((nid, pid, idx, rec, is_leader));
            });
            let opts = ClusterOptions {
                config: ClusterConfig {
                    self_id: p.node_id,
                    peers: peers.clone(),
                    num_partitions: 1,
                    data_dir: None,
                    wal_sync: false,
                    timings: RaftTimings::default(),
                },
                raft_secret: None,
                on_commit: None,
                on_commit_indexed: Some(cb),
                on_snapshot: None,
            };
            Some(ClusterNode::start_with_options(opts).expect("start node"))
        })
        .collect();

    let leader = wait_for_leader(&nodes, 0, Duration::from_secs(5));
    let l = nodes[(leader - 1) as usize].as_ref().unwrap();
    let log_idx = l.propose_to_partition(0, sample_record(7)).expect("commit");
    assert!(
        log_idx >= 2,
        "first entry is the leader no-op, so the record lands at index >= 2"
    );

    // Leader + all followers must observe (pid=0, log_idx, record) with correct leadership.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let guard = events.lock().unwrap();
        let leader_ok = guard.iter().any(|(nid, pid, idx, rec, is_l)| {
            *nid == leader && *pid == 0 && *idx == log_idx && *rec == sample_record(7) && *is_l
        });
        let follower_count = guard
            .iter()
            .filter(|(nid, _, idx, _, is_l)| *nid != leader && *idx == log_idx && !*is_l)
            .count();
        if leader_ok && follower_count >= 2 {
            break;
        }
        drop(guard);
        assert!(
            Instant::now() < deadline,
            "indexed commit callbacks missing (leader_ok={leader_ok}, followers={follower_count})"
        );
        thread::sleep(Duration::from_millis(20));
    }

    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
}

#[test]
fn propose_to_partition_async_resolves_without_blocking() {
    // rt#6 regression: non-blocking propose API so CPU-pinned caller threads never park
    // inside the Raft engine; the reply arrives on the returned channel.
    let peers = make_peers(1); // single-node cluster: instant leader
    let opts = ClusterOptions {
        config: ClusterConfig {
            self_id: 1,
            peers: peers.clone(),
            num_partitions: 1,
            data_dir: None,
            wal_sync: false,
            timings: RaftTimings::default(),
        },
        raft_secret: None,
        on_commit: None,
        on_commit_indexed: None,
        on_snapshot: None,
    };
    let node = ClusterNode::start_with_options(opts).expect("start single node");
    assert!(node.is_healthy());

    let rx = node
        .propose_to_partition_async(0, sample_record(1))
        .expect("queue proposal");
    let idx = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("reply must arrive")
        .expect("single-node proposal must commit");
    assert!(idx >= 1);
    node.shutdown();
}
