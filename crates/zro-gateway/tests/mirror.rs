use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use zro_client::{PublishOptions, ZroClient};
use zro_gateway::{MirrorConfig, MirrorWorker};
use zro_proto::DeliveryTier;
use zro_runtime::{BrokerConfig, BrokerServer};

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    false
}

#[test]
fn async_geo_mirror_preserves_uuidv7_and_prevents_bidirectional_loops() {
    let broker_a = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .unwrap();
    let addr_a = broker_a.local_addr();

    let broker_b = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .unwrap();
    let addr_b = broker_b.local_addr();

    // Start bi-directional mirror: Region A (cluster 1) <-> Region B (cluster 2).
    let mut mirror_a_to_b = MirrorWorker::start(MirrorConfig {
        source_addr: addr_a.to_string(),
        source_auth_token: None,
        target_addr: addr_b.to_string(),
        target_auth_token: None,
        target_tls_ca_pem: None,
        target_tls_server_name: None,
        patterns: vec!["exec.>".to_owned()],
        local_cluster_id: 1,
        target_cluster_id: 2,
        target_tier: DeliveryTier::LocalWal,
        subjects_provider: broker_a.subjects_provider(),
    })
    .unwrap();

    let mut mirror_b_to_a = MirrorWorker::start(MirrorConfig {
        source_addr: addr_b.to_string(),
        source_auth_token: None,
        target_addr: addr_a.to_string(),
        target_auth_token: None,
        target_tls_ca_pem: None,
        target_tls_server_name: None,
        patterns: vec!["exec.>".to_owned()],
        local_cluster_id: 2,
        target_cluster_id: 1,
        target_tier: DeliveryTier::LocalWal,
        subjects_provider: broker_b.subjects_provider(),
    })
    .unwrap();

    let stats_ab = mirror_a_to_b.stats();
    let stats_ba = mirror_b_to_a.stats();

    assert!(
        wait_until(Duration::from_secs(3), || {
            stats_ab.connected.load(Ordering::Relaxed) && stats_ba.connected.load(Ordering::Relaxed)
        }),
        "both mirrors should connect"
    );

    // Subscribe on Region B to verify forwarded message arrives with exact UUIDv7 & origin=1.
    let mut sub_b = ZroClient::connect(addr_b).unwrap();
    sub_b.subscribe("exec.>", 64).unwrap();

    // Publish on Region A (Broadcast so both local mirror and any local consumer see it).
    let mut pub_a = ZroClient::connect(addr_a).unwrap();
    let sent_uuid = pub_a
        .publish("exec.fill.btcusd", b"fill-100", PublishOptions::broadcast())
        .unwrap();

    let received = sub_b
        .next_message(Some(Duration::from_secs(3)))
        .unwrap()
        .expect("Region B subscriber should receive mirrored message");
    assert_eq!(received.msg_uuid, sent_uuid, "UUIDv7 must be preserved");
    assert_eq!(received.payload, b"fill-100");
    assert_eq!(
        received.origin_cluster_id,
        Some(1),
        "origin_cluster_id must be stamped with Region A (1)"
    );

    // Verify Region B->A mirror skipped the loop instead of bouncing back.
    assert!(
        wait_until(Duration::from_secs(2), || {
            stats_ba.msgs_skipped_loop.load(Ordering::Relaxed) >= 1
        }),
        "Region B->A mirror should detect and drop loop frame"
    );
    assert_eq!(
        stats_ba.msgs_mirrored.load(Ordering::Relaxed),
        0,
        "anti-loop must prevent any bounce back to Region A"
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            stats_ab.msgs_mirrored.load(Ordering::Relaxed) == 1
        }),
        "Region A->B should mirror exactly once"
    );

    mirror_a_to_b.shutdown();
    mirror_b_to_a.shutdown();
    drop(sub_b);
    drop(pub_a);
    broker_a.shutdown();
    broker_b.shutdown();
}

#[test]
fn async_geo_mirror_catches_up_after_target_restart() {
    let broker_a = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .unwrap();
    let addr_a = broker_a.local_addr();

    // Reserve a fixed port for Region B so we can shut it down and restart on the same port.
    let broker_b1 = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .unwrap();
    let addr_b = broker_b1.local_addr();

    let mut mirror = MirrorWorker::start(MirrorConfig {
        source_addr: addr_a.to_string(),
        source_auth_token: None,
        target_addr: addr_b.to_string(),
        target_auth_token: None,
        target_tls_ca_pem: None,
        target_tls_server_name: None,
        patterns: vec!["audit.>".to_owned()],
        local_cluster_id: 1,
        target_cluster_id: 2,
        target_tier: DeliveryTier::LocalWal,
        subjects_provider: broker_a.subjects_provider(),
    })
    .unwrap();
    let stats = mirror.stats();

    assert!(wait_until(Duration::from_secs(3), || {
        stats.connected.load(Ordering::Relaxed)
    }));

    // Simulate WAN outage / Region B downtime.
    broker_b1.shutdown();

    // Publish durable OneToOne message locally on Region A while Region B is down.
    let mut pub_a = ZroClient::connect(addr_a).unwrap();
    let (queued_uuid, _) = pub_a
        .publish_durable("audit.order", b"while-wan-down", PublishOptions::one_to_one())
        .unwrap();

    // Wait until mirror detects the disconnect.
    assert!(wait_until(Duration::from_secs(3), || {
        !stats.connected.load(Ordering::Relaxed)
    }));

    // Bring Region B back up on the same address.
    let broker_b2 = BrokerServer::start(BrokerConfig {
        listen_addr: addr_b,
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .unwrap();

    let mut sub_b = ZroClient::connect(addr_b).unwrap();
    sub_b.subscribe("audit.>", 64).unwrap();

    assert!(
        wait_until(Duration::from_secs(5), || {
            stats.connected.load(Ordering::Relaxed)
                && stats.msgs_mirrored.load(Ordering::Relaxed) >= 1
        }),
        "mirror should reconnect and catch up queued message"
    );

    let msg = sub_b
        .next_message(Some(Duration::from_secs(3)))
        .unwrap()
        .expect("Region B should receive caught-up message after reconnect");
    assert_eq!(msg.msg_uuid, queued_uuid);
    assert_eq!(msg.payload, b"while-wan-down");
    assert!(stats.reconnects.load(Ordering::Relaxed) >= 1);

    mirror.shutdown();
    drop(sub_b);
    drop(pub_a);
    broker_a.shutdown();
    broker_b2.shutdown();
}
