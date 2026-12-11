use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zro_client::{PublishOptions, UpdateOptions, ZroClient};
use zro_proto::{CancelStatus, UpdateStatus};
use zro_runtime::{BrokerConfig, BrokerServer};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "zro-e2e-p2-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    p
}

fn start_durable_broker(
    data_dir: PathBuf,
    shards: usize,
    max_retries: u16,
) -> zro_runtime::BrokerHandle {
    BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards,
        pin_cores: false,
        ring_entries: 1024,
        mesh_ring_capacity: 1024,
        data_dir: Some(data_dir),
        wal_sync: true,
        wal_segment_bytes: 2 * 1024 * 1024,
        spill_max_bytes_per_sub: 16 * 1024 * 1024,
        max_retries,
        ..BrokerConfig::default()
    })
    .expect("start durable zrod")
}

#[test]
fn e2e_phase2_durable_wal_crash_recovery_preserves_pending_updates_and_cancels() {
    let dir = unique_tmp_dir("crash-recovery");

    let (pending_uuid, updated_uuid, cancelled_uuid);

    // === RUN 1: Publish durable messages, UPDATE one, CANCEL another, then shut down ===
    {
        let broker = start_durable_broker(dir.clone(), 2, 3);
        let addr = broker.local_addr();
        let mut pub_cli = ZroClient::connect(addr).unwrap();

        // 1. Durable OneToOne message with NO consumer online -> persisted in WAL
        let (u_pend, seq1) = pub_cli
            .publish_durable(
                "orders.durable",
                b"must-survive-crash",
                PublishOptions::one_to_one(),
            )
            .unwrap();
        assert!(seq1 >= 1);
        pending_uuid = u_pend;

        // 2. Durable scheduled message (+350ms), then UPDATE its payload before crash
        let (u_upd, _) = pub_cli
            .publish_durable(
                "reminders.durable",
                b"old-before-crash",
                PublishOptions::broadcast().with_delay(Duration::from_millis(350)),
            )
            .unwrap();
        let upd_ack = pub_cli
            .update(
                "reminders.durable",
                u_upd,
                UpdateOptions::new()
                    .with_payload(b"new-survived-crash")
                    .with_delay(Duration::from_millis(250)),
            )
            .unwrap();
        assert_eq!(upd_ack.status, UpdateStatus::Updated);
        updated_uuid = u_upd;

        // 3. Durable scheduled message (+250ms), then CANCEL before crash -> must NEVER resurrect!
        let (u_can, _) = pub_cli
            .publish_durable(
                "reminders.durable",
                b"cancelled-before-crash",
                PublishOptions::broadcast().with_delay(Duration::from_millis(250)),
            )
            .unwrap();
        let can_ack = pub_cli.cancel("reminders.durable", u_can).unwrap();
        assert_eq!(can_ack.status, CancelStatus::Cancelled);
        cancelled_uuid = u_can;

        // Stop broker (simulating full restart from WAL directory)
        broker.shutdown();
    }

    // === RUN 2: Fresh BrokerServer recovering strictly from WAL on disk ===
    {
        let broker2 = start_durable_broker(dir.clone(), 2, 3);
        let addr2 = broker2.local_addr();

        let mut sub_orders = ZroClient::connect(addr2).unwrap();
        sub_orders.subscribe("orders.durable", 1024).unwrap();

        let mut sub_rem = ZroClient::connect(addr2).unwrap();
        sub_rem.subscribe("reminders.durable", 1024).unwrap();

        // Pending OneToOne durable message immediately delivers upon reconnect!
        let m1 = sub_orders
            .next_message(Some(Duration::from_secs(2)))
            .unwrap()
            .expect("pending durable message recovered from WAL");
        assert_eq!(m1.msg_uuid, pending_uuid);
        assert_eq!(m1.payload, b"must-survive-crash");

        // Updated scheduled message fires with its NEW payload after ~250ms!
        let m2 = sub_rem
            .next_message(Some(Duration::from_secs(2)))
            .unwrap()
            .expect("updated scheduled message recovered and fired");
        assert_eq!(m2.msg_uuid, updated_uuid);
        assert_eq!(m2.payload, b"new-survived-crash");

        // Cancelled message MUST NOT resurrect after WAL recovery!
        assert!(
            sub_rem
                .next_message(Some(Duration::from_millis(250)))
                .unwrap()
                .is_none(),
            "cancelled message must never resurrect after restart"
        );

        // Checking CANCEL again on recovered cancelled_uuid returns AlreadyCancelled!
        let mut cli2 = ZroClient::connect(addr2).unwrap();
        let re_cancel = cli2.cancel("reminders.durable", cancelled_uuid).unwrap();
        assert_eq!(re_cancel.status, CancelStatus::AlreadyCancelled);

        broker2.shutdown();
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_phase2_slow_consumer_spills_to_disk_without_impacting_healthy_peers() {
    let dir = unique_tmp_dir("slow-spill");
    let broker = start_durable_broker(dir.clone(), 2, 3);
    let addr = broker.local_addr();

    // 1 slow consumer with tiny credit window = 4 and auto_credit DISABLED (simulates stalled app!)
    let mut slow_sub = ZroClient::connect(addr).unwrap();
    slow_sub.set_auto_credit(false);
    let slow_sub_id = slow_sub.subscribe("market.ticks", 4).unwrap();

    // 2 healthy consumers with generous credits
    let mut healthy1 = ZroClient::connect(addr).unwrap();
    healthy1.subscribe("market.ticks", 4096).unwrap();
    let mut healthy2 = ZroClient::connect(addr).unwrap();
    healthy2.subscribe("market.ticks", 4096).unwrap();

    let mut pub_cli = ZroClient::connect(addr).unwrap();
    let sid = pub_cli.register_subject("market.ticks").unwrap();

    // Blast 500 broadcast messages while slow_sub is frozen!
    const TOTAL: usize = 500;
    for i in 0..TOTAL {
        let body = format!("tick-{i:04}");
        pub_cli
            .publish_by_id(sid, body.as_bytes(), PublishOptions::broadcast())
            .unwrap();
    }

    // Both healthy consumers immediately receive ALL 500 messages with 0 blocking!
    for healthy in [&mut healthy1, &mut healthy2] {
        for i in 0..TOTAL {
            let msg = healthy
                .next_message(Some(Duration::from_secs(2)))
                .unwrap()
                .expect("healthy consumer receives all messages");
            assert_eq!(msg.payload, format!("tick-{i:04}").as_bytes());
        }
    }

    // Slow consumer initially receives only its first 4 RAM-credited messages; 496 spilled to disk!
    for i in 0..4 {
        let msg = slow_sub
            .next_message(Some(Duration::from_secs(2)))
            .unwrap()
            .expect("initial 4 RAM messages");
        assert_eq!(msg.payload, format!("tick-{i:04}").as_bytes());
    }

    // Now slow consumer recovers and grants +1000 credits -> drains ALL 496 spilled messages in strict FIFO!
    slow_sub
        .send_credits(slow_sub_id, 1000, 64 * 1024 * 1024)
        .unwrap();
    for i in 4..TOTAL {
        let msg = slow_sub
            .next_message(Some(Duration::from_secs(3)))
            .unwrap()
            .expect("spilled message drained in FIFO order");
        assert_eq!(msg.payload, format!("tick-{i:04}").as_bytes());
    }

    broker.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_phase2_nack_delayed_retry_and_declarative_dlq() {
    let dir = unique_tmp_dir("nack-dlq");
    let broker = start_durable_broker(dir.clone(), 2, 1); // max_retries = 1
    let addr = broker.local_addr();

    let mut worker = ZroClient::connect(addr).unwrap();
    worker.subscribe("payments.charge", 1024).unwrap();

    let mut dlq_monitor = ZroClient::connect(addr).unwrap();
    dlq_monitor.subscribe("dlq.>", 1024).unwrap();

    let mut pub_cli = ZroClient::connect(addr).unwrap();

    // 1. Publish durable OneToOne job
    let (job_uuid, _) = pub_cli
        .publish_durable(
            "payments.charge",
            b"card-declined-order-7",
            PublishOptions::one_to_one(),
        )
        .unwrap();

    let attempt1 = worker
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("attempt 1 received");
    assert_eq!(attempt1.msg_uuid, job_uuid);

    // NACK #1 with +100ms delayed backoff
    let nack_start = Instant::now();
    worker
        .nack(&attempt1, Some(Duration::from_millis(100)))
        .unwrap();

    let attempt2 = worker
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("retry attempt 2 received after delay");
    assert_eq!(attempt2.msg_uuid, job_uuid);
    assert!(
        nack_start.elapsed() >= Duration::from_millis(80),
        "delayed NACK retry must respect backoff delay"
    );

    // NACK #2 exceeds max_retries=1 -> automatically escalated to `dlq.payments.charge`!
    worker.nack(&attempt2, None).unwrap();

    let dead = dlq_monitor
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("DLQ monitor receives escalated message");
    assert_eq!(dead.msg_uuid, job_uuid);
    assert_eq!(dead.payload, b"card-declined-order-7");

    // 2. Also test immediate `TERM` -> straight to DLQ without retries
    let (term_uuid, _) = pub_cli
        .publish_durable(
            "payments.charge",
            b"poison-pill-json",
            PublishOptions::one_to_one(),
        )
        .unwrap();
    let poison = worker
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("poison pill received");
    worker.term(&poison).unwrap();

    let dead2 = dlq_monitor
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("TERM immediately routed to DLQ");
    assert_eq!(dead2.msg_uuid, term_uuid);
    assert_eq!(dead2.payload, b"poison-pill-json");

    broker.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
