use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use super::*;

#[test]
fn cluster_options_carry_auth_and_client_settings() {
    // sec#5 regression: cluster connections must be configurable with an auth token and
    // client-level options; plain `connect` keeps the previous default behavior.
    let opts = ClusterOptions::default()
        .with_client_options(ClientOptions::default().with_auto_reconnect(true))
        .with_auth_token("secret");
    assert_eq!(opts.client.auth_token.as_deref(), Some("secret"));
    assert!(opts.client.auto_reconnect);
    assert!(opts.tls.is_none());
}

fn bare_client(seeds: Vec<String>) -> ZroClusterClient {
    ZroClusterClient {
        seeds,
        opts: ClusterOptions::default(),
        topology: TopologySnapshot {
            self_node_id: 1,
            num_partitions: 1,
            nodes: vec![],
            partitions: vec![],
        },
        conns: FxHashMap::default(),
        dial_backoff: FxHashMap::default(),
    }
}

#[test]
fn failed_dial_backs_off_its_address_without_extending() {
    // Windows CI regression: survivors keep advertising a dead leader until their election
    // timeout fires, and on Windows a refused loopback connect blocks ~2s in SYN retransmits,
    // so a node that just failed must not be re-dialed right away.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = closed.local_addr().unwrap().to_string();
    drop(closed);
    let live = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live.local_addr().unwrap().to_string();
    let mut cc = bare_client(vec![closed_addr.clone(), live_addr.clone()]);

    // A refused dial arms the backoff for that address only.
    assert!(cc.dial_node(&closed_addr).is_err());
    assert!(cc.in_backoff(&closed_addr));
    assert!(!cc.in_backoff(&live_addr));

    // Re-arming halfway through must not push the next real dial further away.
    cc.back_off(&live_addr);
    assert!(cc.in_backoff(&live_addr));
    thread::sleep(DIAL_BACKOFF / 2);
    cc.back_off(&live_addr);
    thread::sleep(DIAL_BACKOFF / 2 + Duration::from_millis(50));
    assert!(
        Instant::now() >= cc.dial_backoff[&live_addr],
        "backoff must lapse after DIAL_BACKOFF despite the mid-way re-arm"
    );

    // Once lapsed, the address is dialed again (the listener accepts the TCP connection).
    assert!(cc.dial_node(&live_addr).is_ok());
}

#[test]
fn failover_loop_retries_a_failing_leader_only_after_backoff_and_as_last_resort() {
    use std::cell::Cell;

    // A failing leader is not hammered every attempt: it is dialed once up front, again once
    // the backoff has lapsed (23 skipped attempts x >=40ms always outlast DIAL_BACKOFF), and
    // once more on the final attempt. A slow runner only stretches time, i.e. adds a few lapsed
    // dials — never fewer, and never anything near FAILOVER_ATTEMPTS.
    let live = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = live.local_addr().unwrap().to_string();
    let mut cc = bare_client(Vec::new());
    cc.topology.nodes = vec![(1, addr.clone())];
    cc.topology.partitions = vec![(0, 1, 1)];

    let dials = Cell::new(0);
    let res = cc.on_partition_leader("subject", |_cli| {
        dials.set(dials.get() + 1);
        Err::<(), ClientError>(ClientError::Disconnected)
    });
    assert!(matches!(res, Err(ClientError::Disconnected)));
    let dials = dials.get();
    assert!(
        (3..FAILOVER_ATTEMPTS / 2).contains(&dials),
        "a failing leader must only be re-dialed after its backoff lapsed, got {dials} dials"
    );
}
