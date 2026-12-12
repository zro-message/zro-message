use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zro_cluster::{ClusterConfig, ClusterNode, ClusterOptions, ClusterPeer, RaftTimings};
use zro_storage::WalRecord;

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn dynamic_membership_add_learner_promote_voter_and_remove_live() {
    let p1 = ClusterPeer {
        node_id: 1,
        client_addr: free_addr(),
        raft_addr: free_addr(),
    };
    let p2 = ClusterPeer {
        node_id: 2,
        client_addr: free_addr(),
        raft_addr: free_addr(),
    };
    let p3 = ClusterPeer {
        node_id: 3,
        client_addr: free_addr(),
        raft_addr: free_addr(),
    };
    let p4 = ClusterPeer {
        node_id: 4,
        client_addr: free_addr(),
        raft_addr: free_addr(),
    };

    let initial_peers = vec![p1.clone(), p2.clone(), p3.clone()];
    let mut nodes: Vec<ClusterNode> = Vec::new();
    for id in 1..=3u32 {
        let cfg = ClusterConfig {
            self_id: id,
            peers: initial_peers.clone(),
            num_partitions: 1,
            data_dir: None,
            wal_sync: false,
            timings: RaftTimings::default(),
        };
        nodes.push(ClusterNode::start(cfg, None).unwrap());
    }

    // Wait for leader election on partition 0.
    let mut leader_idx = None;
    assert!(
        wait_until(Duration::from_secs(4), || {
            for (i, n) in nodes.iter().enumerate() {
                let topo = n.topology();
                if topo
                    .leader_for(0)
                    .is_some_and(|(lid, _)| lid == (i as u32 + 1))
                {
                    leader_idx = Some(i);
                    return true;
                }
            }
            false
        }),
        "3-node cluster must elect a leader"
    );
    let leader_idx = leader_idx.unwrap();

    // Commit an initial record before membership change.
    nodes[leader_idx]
        .propose_to_partition(
            0,
            WalRecord::SubjectReg {
                subject_id: 1,
                subject: "orders.btcusd".to_owned(),
            },
        )
        .unwrap();

    // Boot Node 4 knowing the existing peers + itself.
    let node4_commits = Arc::new(AtomicUsize::new(0));
    let n4_counter = Arc::clone(&node4_commits);
    let node4 = ClusterNode::start_with_options(ClusterOptions {
        config: ClusterConfig {
            self_id: 4,
            peers: vec![p1.clone(), p2.clone(), p3.clone(), p4.clone()],
            num_partitions: 1,
            data_dir: None,
            wal_sync: false,
            timings: RaftTimings::default(),
        },
        raft_secret: None,
        on_commit: Some(Arc::new(move |_pid, _rec, _is_leader| {
            n4_counter.fetch_add(1, Ordering::Relaxed);
        })),
        on_commit_indexed: None,
        on_snapshot: None,
    })
    .unwrap();

    // Step 1: Add Node 4 as a Non-Voting Learner first (Ongaro §4.1).
    nodes[leader_idx]
        .add_peer(p4.clone(), true, Duration::from_secs(3))
        .unwrap();

    // Verify Node 4 receives replicated log entries as a Learner!
    assert!(
        wait_until(Duration::from_secs(3), || {
            node4_commits.load(Ordering::Relaxed) >= 1
        }),
        "Node 4 learner must catch up committed entries"
    );

    // Step 2: Promote Node 4 to full Voter.
    nodes[leader_idx]
        .add_peer(p4.clone(), false, Duration::from_secs(3))
        .unwrap();

    // Verify all 3 original nodes' TopologySnapshot now include 4 nodes!
    assert!(
        wait_until(Duration::from_secs(3), || {
            nodes
                .iter()
                .all(|n| n.topology().nodes.iter().any(|(id, _)| *id == 4))
        }),
        "all cluster nodes must advertise Node 4 in TopologySnapshot"
    );

    // Step 3: Commit another record with the 4-node cluster active.
    nodes[leader_idx]
        .propose_to_partition(
            0,
            WalRecord::SubjectReg {
                subject_id: 2,
                subject: "orders.ethusd".to_owned(),
            },
        )
        .unwrap();

    // Step 4: Dynamically remove Node 4 cleanly without downtime.
    nodes[leader_idx]
        .remove_peer(4, Duration::from_secs(3))
        .unwrap();

    assert!(
        wait_until(Duration::from_secs(3), || {
            nodes
                .iter()
                .all(|n| !n.topology().nodes.iter().any(|(id, _)| *id == 4))
        }),
        "Node 4 must be removed from TopologySnapshot across cluster"
    );

    // Verify cluster still commits writes cleanly after Node 4 leaves.
    node4.shutdown();
    nodes[leader_idx]
        .propose_to_partition(
            0,
            WalRecord::SubjectReg {
                subject_id: 3,
                subject: "orders.solusd".to_owned(),
            },
        )
        .unwrap();

    for n in nodes {
        n.shutdown();
    }
}
