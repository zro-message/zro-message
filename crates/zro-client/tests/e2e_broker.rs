use std::time::{Duration, Instant};

use zro_client::{PublishOptions, UpdateOptions, ZroClient};
use zro_proto::{CancelStatus, DeliveryCategory, UpdateStatus};
use zro_runtime::{BrokerConfig, BrokerServer};

fn start_test_broker(shards: usize, force_poll_fallback: bool) -> zro_runtime::BrokerHandle {
    BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards,
        pin_cores: false,
        ring_entries: 1024,
        mesh_ring_capacity: 1024,
        force_poll_fallback,
        ..BrokerConfig::default()
    })
    .expect("start zromessage test broker")
}

#[test]
fn e2e_broadcast_onetoone_and_max_consumers_over_live_io_uring() {
    let broker = start_test_broker(4, false);
    let addr = broker.local_addr();

    let mut pub_cli = ZroClient::connect(addr).unwrap();
    assert!(pub_cli.ping().unwrap() < Duration::from_secs(1));

    let mut subs: Vec<ZroClient> = (0..5)
        .map(|_| {
            let mut c = ZroClient::connect(addr).unwrap();
            c.subscribe("flash.*", 1024).unwrap();
            c
        })
        .collect();

    // 1. Broadcast -> ALL 5 subscribers receive it with exact same UUIDv7
    let b_uuid = pub_cli
        .publish("flash.sale", b"broadcast-msg", PublishOptions::broadcast())
        .unwrap();
    for s in &mut subs {
        let m = s
            .next_message(Some(Duration::from_secs(2)))
            .unwrap()
            .expect("broadcast received");
        assert_eq!(m.msg_uuid, b_uuid);
        assert_eq!(m.category, DeliveryCategory::Broadcast);
        assert_eq!(m.payload, b"broadcast-msg");
    }

    // 2. 1-to-1 (OneToOne) -> publish 10 messages, TOTAL across all 5 subscribers == 10!
    for i in 0..10u8 {
        pub_cli
            .publish("flash.task", &[i], PublishOptions::one_to_one())
            .unwrap();
    }
    let mut one_to_one_total = 0usize;
    for s in &mut subs {
        while let Some(m) = s.next_message(Some(Duration::from_millis(80))).unwrap() {
            assert_eq!(m.category, DeliveryCategory::OneToOne);
            one_to_one_total += 1;
        }
    }
    assert_eq!(
        one_to_one_total, 10,
        "each 1-to-1 message must go to exactly 1 consumer"
    );

    // 3. MaxConsumers(2) -> out of 5 subscribers, EXACTLY 2 unique consumers receive it!
    let mc_uuid = pub_cli
        .publish(
            "flash.voucher",
            b"only-2-winners",
            PublishOptions::max_consumers(2).with_crc(true),
        )
        .unwrap();
    let mut winners = 0usize;
    for s in &mut subs {
        if let Some(m) = s.next_message(Some(Duration::from_millis(80))).unwrap() {
            assert_eq!(m.msg_uuid, mc_uuid);
            assert_eq!(m.category, DeliveryCategory::MaxConsumers(2));
            assert_eq!(m.payload, b"only-2-winners");
            winners += 1;
        }
    }
    assert_eq!(
        winners, 2,
        "MaxConsumers(2) must deliver to exactly 2 consumers"
    );

    broker.shutdown();
}

#[test]
fn e2e_scheduled_delay_cancel_and_update_by_uuidv7() {
    let broker = start_test_broker(4, false);
    let addr = broker.local_addr();

    let mut pub_cli = ZroClient::connect(addr).unwrap();
    let mut sub_cli = ZroClient::connect(addr).unwrap();
    sub_cli.subscribe("reminders.>", 1024).unwrap();

    // A. Publish scheduled message (+200ms) then CANCEL it -> consumer must NEVER receive it!
    let cancel_uuid = pub_cli
        .publish(
            "reminders.email",
            b"do-not-send",
            PublishOptions::one_to_one().with_delay(Duration::from_millis(200)),
        )
        .unwrap();
    let cancel_ack = pub_cli.cancel("reminders.email", cancel_uuid).unwrap();
    assert_eq!(cancel_ack.status, CancelStatus::Cancelled);
    assert_eq!(cancel_ack.already_delivered, 0);

    // Trying to UPDATE an already-cancelled message must be rejected cleanly
    let upd_after_cancel = pub_cli
        .update(
            "reminders.email",
            cancel_uuid,
            UpdateOptions::new().with_payload(b"zombie"),
        )
        .unwrap();
    assert_eq!(upd_after_cancel.status, UpdateStatus::AlreadyCancelled);

    // B. Publish scheduled message (+400ms), then UPDATE both payload & schedule (+120ms)!
    let start = Instant::now();
    let upd_uuid = pub_cli
        .publish(
            "reminders.sms",
            b"old-text-v1",
            PublishOptions::broadcast().with_delay(Duration::from_millis(400)),
        )
        .unwrap();

    let upd_ack = pub_cli
        .update(
            "reminders.sms",
            upd_uuid,
            UpdateOptions::new()
                .with_payload(b"updated-text-v2")
                .with_delay(Duration::from_millis(120))
                .if_undelivered_only(true),
        )
        .unwrap();
    assert_eq!(upd_ack.status, UpdateStatus::Updated);

    // Must NOT arrive immediately (check 50ms window)
    assert!(
        sub_cli
            .next_message(Some(Duration::from_millis(50)))
            .unwrap()
            .is_none(),
        "scheduled message must not fire prematurely"
    );

    // Must arrive right around ~120ms with the UPDATED payload!
    let msg = sub_cli
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("updated scheduled message should arrive");
    let elapsed = start.elapsed();
    assert_eq!(msg.msg_uuid, upd_uuid);
    assert_eq!(msg.payload, b"updated-text-v2");
    assert!(
        elapsed >= Duration::from_millis(95) && elapsed < Duration::from_millis(350),
        "expected delivery around ~120ms (updated schedule), got {elapsed:?}"
    );

    // Confirm cancelled message never showed up even after waiting >200ms
    assert!(
        sub_cli
            .next_message(Some(Duration::from_millis(180)))
            .unwrap()
            .is_none()
    );

    broker.shutdown();
}

#[test]
fn e2e_poll_fallback_reactor_also_passes() {
    let broker = start_test_broker(2, true);
    let addr = broker.local_addr();

    let mut pub_cli = ZroClient::connect(addr).unwrap();
    let mut sub_cli = ZroClient::connect(addr).unwrap();
    sub_cli.subscribe("fallback.test", 1024).unwrap();

    let uuid = pub_cli
        .publish("fallback.test", b"via-poll", PublishOptions::one_to_one())
        .unwrap();
    let msg = sub_cli
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("received over fallback poll reactor");
    assert_eq!(msg.msg_uuid, uuid);
    assert_eq!(msg.payload, b"via-poll");

    broker.shutdown();
}
