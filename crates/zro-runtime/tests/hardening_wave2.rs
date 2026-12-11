use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zro_proto::{
    BatchEncoder, CreditPayload, DeliveryCategory, DeliveryTier, ExtHeader, FrameFlags,
    FrameHeader, FrameView, MAX_FRAME_BODY_LEN, MAX_SUBJECT_LEN, MAX_WIRE_FRAME_LEN, Opcode,
    ProtoError, UpdateMask, UuidV7, encode_frame,
};
use zro_runtime::{BrokerConfig, BrokerHandle, BrokerServer};
use zro_security::{SecurityPolicy, TenantPolicy};

static UUID_SEQ: AtomicU64 = AtomicU64::new(1);

fn gen_uuid() -> UuidV7 {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let seq = UUID_SEQ.fetch_add(1, Ordering::Relaxed);
    UuidV7::from_parts(ts_ms, (seq & 0x0FFF) as u16, 0xA5A5_0000_0000_0000 ^ seq).unwrap()
}

struct RawConn {
    stream: TcpStream,
    rx: Vec<u8>,
}

impl RawConn {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect to broker");
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        Self {
            stream,
            rx: Vec::with_capacity(MAX_WIRE_FRAME_LEN),
        }
    }

    fn send_frame(&mut self, hdr: FrameHeader, ext: &[ExtHeader<'_>], payload: &[u8]) {
        let mut buf = vec![0u8; MAX_WIRE_FRAME_LEN + 1024];
        let n = encode_frame(hdr, ext, payload, &mut buf).expect("encode frame");
        self.stream.write_all(&buf[..n]).expect("write frame");
    }

    fn recv_frame(&mut self) -> (FrameHeader, Vec<u8>, Vec<u8>) {
        let mut tmp = [0u8; 65536];
        loop {
            match FrameView::decode(&self.rx) {
                Ok((view, consumed)) => {
                    let hdr = view.header;
                    let ext_raw = view.ext_raw().to_vec();
                    let payload = view.payload.to_vec();
                    self.rx.drain(..consumed);
                    return (hdr, ext_raw, payload);
                }
                Err(ProtoError::Incomplete { .. }) => {
                    let n = self.stream.read(&mut tmp).expect("read frame");
                    assert!(n > 0, "unexpected EOF while waiting for frame");
                    self.rx.extend_from_slice(&tmp[..n]);
                }
                Err(e) => panic!("protocol decode error: {e:?}"),
            }
        }
    }

    fn auth(&mut self, token: &str) -> (u32, u32) {
        let hdr = FrameHeader::control(Opcode::Auth, 0);
        self.send_frame(hdr, &[], token.as_bytes());
        let (ack, _, _) = self.recv_frame();
        assert_eq!(ack.opcode, Opcode::AuthAck);
        (ack.subject_id, ack.aux)
    }

    fn reg_subject(&mut self, name: &str) -> Result<u32, u32> {
        let hdr = FrameHeader::control(Opcode::RegSubject, 0);
        self.send_frame(hdr, &[], name.as_bytes());
        let (ack, _, _) = self.recv_frame();
        match ack.opcode {
            Opcode::RegSubjectAck => Ok(ack.subject_id),
            Opcode::Error => Err(ack.aux),
            other => panic!("unexpected opcode {other:?} for RegSubject"),
        }
    }

    fn subscribe(&mut self, pattern: &str, sub_id: u32, credit_window: u32) {
        let hdr = FrameHeader::control(Opcode::Sub, 0)
            .with_aux(sub_id)
            .with_category(DeliveryCategory::from_max_consumers(credit_window));
        self.send_frame(hdr, &[], pattern.as_bytes());
        let (ack, _, _) = self.recv_frame();
        assert_eq!(ack.opcode, Opcode::Sub);
        assert_eq!(ack.aux, sub_id);
    }

    fn send_credit(&mut self, sub_id: u32, msg_credits: u32, byte_credits: u64) {
        let hdr = FrameHeader::control(Opcode::Credit, 0).with_aux(sub_id);
        let mut body = [0u8; 12];
        let n = CreditPayload {
            msg_credits,
            byte_credits,
        }
        .encode_into(&mut body)
        .unwrap();
        self.send_frame(hdr, &[], &body[..n]);
    }
}

fn start_broker(
    shards: usize,
    security: SecurityPolicy,
    data_dir: Option<std::path::PathBuf>,
) -> BrokerHandle {
    BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards,
        pin_cores: false,
        data_dir,
        wal_sync: false,
        ack_wait_ms: 0,
        security,
        ..BrokerConfig::default()
    })
    .expect("start broker")
}

#[test]
fn ext_headers_roundtrip_end_to_end() {
    let broker = start_broker(2, SecurityPolicy::open(), None);
    let mut sub = RawConn::connect(broker.local_addr());
    let mut pubc = RawConn::connect(broker.local_addr());

    sub.subscribe("ext.orders", 1, 16);
    let sid = pubc.reg_subject("ext.orders").unwrap();

    let uuid = gen_uuid();
    let hdr = FrameHeader::new(Opcode::Pub, sid, uuid)
        .with_category(DeliveryCategory::Broadcast)
        .with_flags(FrameFlags::default().with_tier(DeliveryTier::Ephemeral));
    let exts = [
        ExtHeader::TtlMs(60_000),
        ExtHeader::CustomKv {
            key: b"trace-id",
            val: b"abc-123",
        },
    ];
    pubc.send_frame(hdr, &exts, b"hello-ext");

    let (dhdr, ext_raw, payload) = sub.recv_frame();
    assert_eq!(dhdr.opcode, Opcode::Deliver);
    assert_eq!(dhdr.msg_uuid, uuid);
    assert_eq!(payload, b"hello-ext");
    assert!(
        dhdr.flags.has_ext_headers(),
        "Deliver must preserve HAS_EXT flag"
    );
    assert!(
        !ext_raw.is_empty(),
        "Deliver must carry non-empty ext TLV block"
    );

    let mut found_ttl = false;
    let mut found_kv = false;
    for item in zro_proto::ExtHeaderIter::new(&ext_raw) {
        match item.unwrap() {
            ExtHeader::TtlMs(60_000) => found_ttl = true,
            ExtHeader::CustomKv {
                key: b"trace-id",
                val: b"abc-123",
            } => found_kv = true,
            _ => {}
        }
    }
    assert!(
        found_ttl && found_kv,
        "all extended headers must roundtrip intact"
    );
}

#[test]
fn cancel_notify_emitted_to_inflight_consumer() {
    let broker = start_broker(2, SecurityPolicy::open(), None);
    let mut sub = RawConn::connect(broker.local_addr());
    let mut pubc = RawConn::connect(broker.local_addr());

    sub.subscribe("jobs.cancel", 7, 16);
    let sid = pubc.reg_subject("jobs.cancel").unwrap();

    let uuid = gen_uuid();
    let hdr = FrameHeader::new(Opcode::Pub, sid, uuid)
        .with_category(DeliveryCategory::OneToOne)
        .with_flags(FrameFlags::default().with_tier(DeliveryTier::LocalWal));
    pubc.send_frame(hdr, &[], b"in-flight-job");

    let (pub_ack, _, _) = pubc.recv_frame();
    assert_eq!(pub_ack.opcode, Opcode::PubAck);

    let (deliv, _, payload) = sub.recv_frame();
    assert_eq!(deliv.opcode, Opcode::Deliver);
    assert_eq!(deliv.msg_uuid, uuid);
    assert_eq!(payload, b"in-flight-job");

    // Consumer has NOT ACKed yet; producer cancels the in-flight message.
    let cancel_hdr = FrameHeader::new(Opcode::Cancel, sid, uuid);
    pubc.send_frame(cancel_hdr, &[], &[]);
    let (cancel_ack, _, _) = pubc.recv_frame();
    assert_eq!(cancel_ack.opcode, Opcode::CancelAck);

    // Consumer MUST receive Opcode::CancelNotify for that in-flight message!
    let (notify, _, _) = sub.recv_frame();
    assert_eq!(notify.opcode, Opcode::CancelNotify);
    assert_eq!(notify.subject_id, sid);
    assert_eq!(notify.msg_uuid, uuid);
    assert_eq!(notify.aux, 7);
}

#[test]
fn max_65536_byte_payload_delivered_intact() {
    let broker = start_broker(2, SecurityPolicy::open(), None);
    let mut sub = RawConn::connect(broker.local_addr());
    let mut pubc = RawConn::connect(broker.local_addr());

    sub.subscribe("big.payload", 1, 16);
    let sid = pubc.reg_subject("big.payload").unwrap();

    let big_payload = vec![0x5Au8; MAX_FRAME_BODY_LEN]; // 65,536 bytes -> wire len 65,584 > 64 KiB slab
    let uuid = gen_uuid();
    let hdr = FrameHeader::new(Opcode::Pub, sid, uuid).with_category(DeliveryCategory::Broadcast);
    pubc.send_frame(hdr, &[], &big_payload);

    let (dhdr, _, payload) = sub.recv_frame();
    assert_eq!(dhdr.opcode, Opcode::Deliver);
    assert_eq!(dhdr.msg_uuid, uuid);
    assert_eq!(payload.len(), MAX_FRAME_BODY_LEN);
    assert_eq!(payload, big_payload);
}

#[test]
fn reg_subject_rejects_overlong_and_invalid_names_with_400() {
    let broker = start_broker(1, SecurityPolicy::open(), None);
    let mut client = RawConn::connect(broker.local_addr());

    let overlong = "a".repeat(MAX_SUBJECT_LEN + 1);
    assert_eq!(client.reg_subject(&overlong), Err(400));
    assert_eq!(client.reg_subject(""), Err(400));
    assert_eq!(client.reg_subject("orders.*"), Err(400));
    assert_eq!(client.reg_subject("orders.>"), Err(400));

    // Valid subject still succeeds right after
    assert!(client.reg_subject("orders.valid").is_ok());
}

#[test]
fn pub_batch_cancel_update_rbac_and_global_cross_shard_quota() {
    let mut admin_policy = TenantPolicy::admin("tok-admin");
    admin_policy.tenant_id = 2;
    let policy = SecurityPolicy::with_tenants(vec![
        TenantPolicy {
            tenant_id: 1,
            name: "restricted".into(),
            token: "tok-restricted".into(),
            allow_pub: vec!["allowed.>".into()],
            allow_sub: vec!["allowed.>".into()],
            max_msgs_per_sec: 4, // Global cap across ALL 4 shards!
            max_bytes_per_sec: 0,
        },
        admin_policy,
    ]);

    let broker = start_broker(4, policy, None);

    // Admin registers forbidden + allowed subjects
    let mut admin = RawConn::connect(broker.local_addr());
    assert_eq!(admin.auth("tok-admin"), (2, 0));
    let forbidden_sid = admin.reg_subject("secret.data").unwrap();
    let allowed_sid = admin.reg_subject("allowed.events").unwrap();

    // Restricted tenant tests RBAC on RegSubject, PubBatch, Cancel, Update
    let mut user = RawConn::connect(broker.local_addr());
    assert_eq!(user.auth("tok-restricted"), (1, 0));

    // 1. RegSubject on forbidden subject -> 403
    assert_eq!(user.reg_subject("secret.other"), Err(403));

    // 2. PubBatch on forbidden subject -> 403
    let u1 = gen_uuid();
    let mut batch_buf = [0u8; 256];
    let mut enc =
        BatchEncoder::new(&mut batch_buf, forbidden_sid, u1, FrameFlags::default()).unwrap();
    enc.push(u1, DeliveryCategory::Broadcast, 0, b"nope")
        .unwrap();
    let batch_len = enc.finish().unwrap();
    user.stream.write_all(&batch_buf[..batch_len]).unwrap();
    let (err, _, _) = user.recv_frame();
    assert_eq!(err.opcode, Opcode::Error);
    assert_eq!(err.aux, 403);

    // 3. Cancel on forbidden subject -> 403
    user.send_frame(
        FrameHeader::new(Opcode::Cancel, forbidden_sid, u1),
        &[],
        &[],
    );
    let (err, _, _) = user.recv_frame();
    assert_eq!(err.opcode, Opcode::Error);
    assert_eq!(err.aux, 403);

    // 4. Update on forbidden subject -> 403
    user.send_frame(
        FrameHeader::new(Opcode::Update, forbidden_sid, u1).with_aux(UpdateMask::PAYLOAD.raw()),
        &[],
        b"x",
    );
    let (err, _, _) = user.recv_frame();
    assert_eq!(err.opcode, Opcode::Error);
    assert_eq!(err.aux, 403);

    // 5. Global cross-shard quota enforcement: open 8 connections across 4 shards and publish 10
    // messages total; with max_msgs_per_sec = 4 shared globally, at least 5 MUST be throttled (429)!
    let mut conns: Vec<RawConn> = (0..8)
        .map(|_| {
            let mut c = RawConn::connect(broker.local_addr());
            assert_eq!(c.auth("tok-restricted"), (1, 0));
            c
        })
        .collect();

    let mut throttled = 0usize;
    for (idx, c) in conns.iter_mut().enumerate() {
        let u = gen_uuid();
        c.send_frame(
            FrameHeader::new(Opcode::Pub, allowed_sid, u)
                .with_flags(FrameFlags::default().with_tier(DeliveryTier::LocalWal)),
            &[],
            format!("msg-{idx}").as_bytes(),
        );
        let (resp, _, _) = c.recv_frame();
        if resp.opcode == Opcode::Error && resp.aux == 429 {
            throttled += 1;
        }
    }
    assert!(
        throttled >= 4,
        "global cross-shard quota (4 msgs/sec across 4 shards) must throttle excess across 8 conns, got {throttled}"
    );
}

#[test]
fn credit_drains_pending_and_disconnect_redelivers_inflight() {
    let broker = start_broker(2, SecurityPolicy::open(), None);
    let mut c1 = RawConn::connect(broker.local_addr());
    let mut c2 = RawConn::connect(broker.local_addr());
    let mut pubc = RawConn::connect(broker.local_addr());

    // c1 subscribes with credit_window = 1 (OneToOne jobs)
    c1.subscribe("work.queue", 1, 1);
    let sid = pubc.reg_subject("work.queue").unwrap();

    // Publish 2 durable OneToOne jobs: Job 1 goes to c1 (credits 1 -> 0); Job 2 queues in pending!
    let u1 = gen_uuid();
    let u2 = gen_uuid();
    for (u, body) in [(u1, b"job-1".as_slice()), (u2, b"job-2".as_slice())] {
        pubc.send_frame(
            FrameHeader::new(Opcode::Pub, sid, u)
                .with_category(DeliveryCategory::OneToOne)
                .with_flags(FrameFlags::default().with_tier(DeliveryTier::LocalWal)),
            &[],
            body,
        );
        let (ack, _, _) = pubc.recv_frame();
        assert_eq!(ack.opcode, Opcode::PubAck);
    }

    let (d1, _, p1) = c1.recv_frame();
    assert_eq!(d1.opcode, Opcode::Deliver);
    assert_eq!(p1, b"job-1");

    // Replenish 1 credit on c1 -> MUST immediately drain Job 2 from pending_by_subject (`rt#15`)!
    c1.send_credit(1, 1, 65_536);
    let (d2, _, p2) = c1.recv_frame();
    assert_eq!(d2.opcode, Opcode::Deliver);
    assert_eq!(p2, b"job-2");

    // Now c2 subscribes, and c1 disconnects WITHOUT ACKing job-1 and job-2!
    c2.subscribe("work.queue", 2, 16);
    drop(c1);

    // c2 MUST receive both unacknowledged in-flight jobs via disconnect redelivery (`rt#16`)!
    let mut redelivered = Vec::new();
    for _ in 0..2 {
        let (d, _, p) = c2.recv_frame();
        assert_eq!(d.opcode, Opcode::Deliver);
        redelivered.push(p);
    }
    redelivered.sort();
    assert_eq!(redelivered, vec![b"job-1".to_vec(), b"job-2".to_vec()]);
}

#[test]
fn cancel_concurrent_with_local_wal_publish_does_not_swallow_pub_ack() {
    let dir = std::env::temp_dir().join(format!(
        "zro-rt-wal-test-{}-{}",
        std::process::id(),
        UUID_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let broker = start_broker(1, SecurityPolicy::open(), Some(dir.clone()));

    let mut client = RawConn::connect(broker.local_addr());
    let sid = client.reg_subject("wal.pipelined").unwrap();

    // Pipeline a LocalWal Publish + a Cancel in the exact same TCP write so both execute
    // in the same shard CQE/recv batch (`rt#7`).
    let u_pub = gen_uuid();
    let u_cancel = gen_uuid();
    let mut wire = Vec::new();
    let mut tmp = vec![0u8; 4096];

    let n1 = encode_frame(
        FrameHeader::new(Opcode::Pub, sid, u_pub)
            .with_category(DeliveryCategory::OneToOne)
            .with_flags(FrameFlags::default().with_tier(DeliveryTier::LocalWal)),
        &[],
        b"durable-payload",
        &mut tmp,
    )
    .unwrap();
    wire.extend_from_slice(&tmp[..n1]);

    let n2 = encode_frame(
        FrameHeader::new(Opcode::Cancel, sid, u_cancel),
        &[],
        &[],
        &mut tmp,
    )
    .unwrap();
    wire.extend_from_slice(&tmp[..n2]);

    client.stream.write_all(&wire).unwrap();

    // We MUST receive BOTH PubAck (for u_pub) and CancelAck (for u_cancel) — neither swallowed!
    let mut got_pub_ack = false;
    let mut got_cancel_ack = false;
    for _ in 0..2 {
        let (hdr, _, _) = client.recv_frame();
        match hdr.opcode {
            Opcode::PubAck if hdr.msg_uuid == u_pub => got_pub_ack = true,
            Opcode::CancelAck if hdr.msg_uuid == u_cancel => got_cancel_ack = true,
            other => panic!("unexpected opcode {other:?}"),
        }
    }
    assert!(
        got_pub_ack,
        "PubAck must NOT be swallowed when Cancel flushes WAL"
    );
    assert!(got_cancel_ack, "CancelAck must be returned");

    broker.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_reauth_revokes_tenant_and_throttles_brute_force() {
    let broker = start_broker(1, SecurityPolicy::single_token("secret-token"), None);
    let mut client = RawConn::connect(broker.local_addr());

    // Initial auth succeeds
    assert_eq!(client.auth("secret-token"), (1, 0));
    assert!(client.reg_subject("ok.subj").is_ok());

    // Failed re-auth MUST revoke prior tenant binding
    assert_eq!(client.auth("wrong-token"), (0, 401));
    assert_eq!(client.reg_subject("after.fail"), Err(401));

    // Repeated failed auth attempts MUST trigger rate-limit throttling (429)
    let mut saw_429 = false;
    for _ in 0..8 {
        let (_, code) = client.auth("wrong-again");
        if code == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "AuthRateLimiter must throttle repeated failed auth attempts with 429"
    );
}
