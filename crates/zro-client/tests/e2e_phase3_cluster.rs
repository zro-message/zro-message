use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zro_client::{PublishOptions, UpdateOptions, ZroClient, ZroClusterClient};
use zro_cluster::{ClusterConfig, ClusterPeer, NodeId, partition_for_subject};
use zro_proto::{CancelStatus, UpdateStatus};
use zro_runtime::{BrokerConfig, BrokerHandle, BrokerServer};

fn reserve_free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "zro-cluster-e2e-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    p
}

struct TestCluster {
    nodes: Vec<Option<BrokerHandle>>,
    peers: Vec<ClusterPeer>,
    root_dir: PathBuf,
}

impl TestCluster {
    fn start(tag: &str, num_partitions: u16) -> Self {
        let root_dir = unique_tmp_dir(tag);
        let mut peers = Vec::new();
        for node_id in 1..=3u32 {
            let cport = reserve_free_port();
            let rport = reserve_free_port();
            peers.push(ClusterPeer {
                node_id,
                client_addr: format!("127.0.0.1:{cport}"),
                raft_addr: format!("127.0.0.1:{rport}"),
            });
        }

        let mut nodes = Vec::new();
        for peer in &peers {
            let ndir = root_dir.join(format!("node-{}", peer.node_id));
            let handle = BrokerServer::start(BrokerConfig {
                listen_addr: peer.client_addr.parse().unwrap(),
                shards: 1,
                pin_cores: false,
                ring_entries: 1024,
                mesh_ring_capacity: 1024,
                data_dir: Some(ndir.clone()),
                wal_sync: false, // fast unit test speed; WAL durability tested in e2e_phase2 & bench
                wal_segment_bytes: 2 * 1024 * 1024,
                cluster: Some(ClusterConfig {
                    self_id: peer.node_id,
                    peers: peers.clone(),
                    num_partitions,
                    data_dir: Some(ndir),
                    wal_sync: false,
                    timings: Default::default(),
                }),
                ..BrokerConfig::default()
            })
            .expect("start cluster node");
            nodes.push(Some(handle));
        }

        let cluster = Self {
            nodes,
            peers,
            root_dir,
        };
        cluster.wait_all_partitions_elected(Duration::from_secs(3));
        cluster
    }

    fn seed_addrs(&self) -> Vec<String> {
        self.peers.iter().map(|p| p.client_addr.clone()).collect()
    }

    fn wait_all_partitions_elected(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(Some(n)) = self.nodes.first()
                && let Some(c) = n.cluster()
            {
                let topo = c.topology();
                if topo.partitions.iter().all(|&(_, l, _)| l != 0) {
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!("cluster did not elect leaders for all partitions within {timeout:?}");
    }

    fn kill_node(&mut self, node_id: NodeId) {
        let idx = (node_id - 1) as usize;
        if let Some(h) = self.nodes[idx].take() {
            h.shutdown();
        }
    }

    fn node(&self, node_id: NodeId) -> &BrokerHandle {
        self.nodes[(node_id - 1) as usize]
            .as_ref()
            .expect("node alive")
    }
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            if let Some(h) = n.take() {
                h.shutdown();
            }
        }
        let _ = fs::remove_dir_all(&self.root_dir);
    }
}

#[test]
fn e2e_phase3_three_node_quorum_1hop_failover_and_20k_queue_multiplexing() {
    // 64 fixed Raft partitions across 3 live TCP nodes!
    let mut cluster = TestCluster::start("failover", 64);
    let seeds = cluster.seed_addrs();

    let mut smart = ZroClusterClient::connect(&seeds).unwrap();
    let topo = smart.topology().clone();
    assert_eq!(topo.nodes.len(), 3);
    assert_eq!(topo.num_partitions, 64);

    // 1. Verify balanced leadership across all 3 nodes (zero hotspot!)
    for nid in 1..=3u32 {
        let count = topo
            .partitions
            .iter()
            .filter(|&&(_, l, _)| l == nid)
            .count();
        assert!(
            count >= 10,
            "Node {nid} should lead balanced share of 64 partitions, got {count}"
        );
    }

    // 2. Publish 30 Quorum (RF=3) messages + scheduled message + UPDATE + CANCEL via Smart 1-Hop Client!
    let subject = "orders.quorum.checkout";
    for i in 0..30u32 {
        let (uuid, commit_idx) = smart
            .publish_quorum(
                subject,
                format!("quorum-msg-{i}").as_bytes(),
                PublishOptions::one_to_one().with_crc(true),
            )
            .unwrap();
        assert!(uuid.is_valid_v7());
        assert!(commit_idx >= 1);
    }

    let (sched_uuid, _) = smart
        .publish_quorum(
            subject,
            b"sched-v1",
            PublishOptions::broadcast().with_delay(Duration::from_secs(30)),
        )
        .unwrap();
    let upd = smart
        .update(
            subject,
            sched_uuid,
            UpdateOptions::new().with_payload(b"sched-v2-replicated"),
        )
        .unwrap();
    assert_eq!(upd.status, UpdateStatus::Updated);

    // 3. FAULT INJECTION: Identify the exact Leader for `subject` and KILL IT!
    let pid = partition_for_subject(subject, 64);
    let (old_leader_id, _) = smart.topology().leader_for(pid).unwrap();
    let failover_start = Instant::now();
    cluster.kill_node(old_leader_id);

    // 4. Smart Client MUST automatically detect dead leader, wait for <500ms election on the
    //    2 surviving nodes, refresh topology, and commit a new Quorum write + cancel replicated msg!
    let (post_uuid, _) = smart
        .publish_quorum(
            subject,
            b"after-leader-kill",
            PublishOptions::one_to_one().with_crc(true),
        )
        .expect("Smart Client must automatically fail over to new leader");
    let failover_elapsed = failover_start.elapsed();
    assert!(post_uuid.is_valid_v7());
    assert!(
        failover_elapsed < Duration::from_secs(2),
        "failover took too long: {failover_elapsed:?}"
    );

    let (new_leader_id, _) = smart.topology().leader_for(pid).unwrap();
    assert_ne!(
        new_leader_id, old_leader_id,
        "new leader must be a surviving node"
    );

    // 5. Verify Follower had replicated `sched_uuid` BEFORE failover -> CANCEL on NEW leader works!
    let cancel_ack = smart.cancel(subject, sched_uuid).unwrap();
    assert_eq!(
        cancel_ack.status,
        CancelStatus::Cancelled,
        "replicated scheduled message must exist on newly elected leader and be cancellable!"
    );

    // 6. High-density check: 20,000 distinct subject names multiplex into fixed K=64 partitions!
    let mut seen_parts = std::collections::HashSet::new();
    for i in 0..20_000 {
        let p = partition_for_subject(&format!("tenant.{}.q.{i}", i % 200), 64);
        seen_parts.insert(p);
    }
    assert_eq!(seen_parts.len(), 64);
}

#[test]
fn e2e_phase3_network_partition_prevents_split_brain_writes() {
    let cluster = TestCluster::start("splitbrain", 12);
    let subject = "ledger.critical";
    let pid = partition_for_subject(subject, 12);

    let topo = cluster.node(1).cluster().unwrap().topology();
    let (leader_id, leader_addr) = topo
        .leader_for(pid)
        .map(|(id, a)| (id, a.to_owned()))
        .unwrap();

    // Isolate the current Partition Leader completely from the other 2 nodes!
    cluster
        .node(leader_id)
        .cluster()
        .unwrap()
        .fault_injector()
        .set_isolated(true);

    // Wait slightly past leader_lease_ms (160ms) + election_timeout (~320ms)
    std::thread::sleep(Duration::from_millis(500));

    // 1. Direct write to the isolated minority old leader MUST BE REJECTED with NotLeader (ZERO split-brain!)
    let mut minority_cli = ZroClient::connect(leader_addr.as_str()).unwrap();
    let minority_res = minority_cli.publish_quorum(
        subject,
        b"forbidden-split-brain-write",
        PublishOptions::one_to_one(),
    );
    assert!(
        matches!(minority_res, Err(zro_client::ClientError::NotLeader { .. })),
        "isolated minority node MUST reject Quorum writes, got: {minority_res:?}"
    );

    // 2. Majority side (the 2 non-isolated nodes) elected a new leader and commits cleanly!
    let majority_seeds: Vec<String> = cluster
        .peers
        .iter()
        .filter(|p| p.node_id != leader_id)
        .map(|p| p.client_addr.clone())
        .collect();
    let mut majority_smart = ZroClusterClient::connect(&majority_seeds).unwrap();
    let (ok_uuid, _) = majority_smart
        .publish_quorum(
            subject,
            b"safe-majority-commit",
            PublishOptions::one_to_one(),
        )
        .expect("majority partition must continue committing");
    assert!(ok_uuid.is_valid_v7());

    // 3. Heal partition -> isolated node rejoins smoothly without disrupting majority!
    cluster
        .node(leader_id)
        .cluster()
        .unwrap()
        .fault_injector()
        .set_isolated(false);
    std::thread::sleep(Duration::from_millis(150));

    let (post_heal_uuid, _) = majority_smart
        .publish_quorum(subject, b"post-heal-commit", PublishOptions::one_to_one())
        .expect("cluster stays healthy after partition heal");
    assert!(post_heal_uuid.is_valid_v7());
}
