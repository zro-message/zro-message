use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use zro_gateway::{MqttGateway, MqttGatewayConfig, NatsGateway, NatsGatewayConfig};
use zro_runtime::{BrokerConfig, BrokerServer};
use zro_security::SecurityPolicy;

fn start_broker(security: SecurityPolicy) -> zro_runtime::BrokerHandle {
    BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        ring_entries: 1024,
        mesh_ring_capacity: 1024,
        security,
        ..BrokerConfig::default()
    })
    .expect("start broker")
}

fn mqtt_connect_packet(client_id: &str, creds: Option<(&str, &str)>) -> Vec<u8> {
    let mut flags = 0x02u8; // Clean Session
    let mut payload = Vec::new();
    payload.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
    payload.extend_from_slice(client_id.as_bytes());
    if let Some((user, pass)) = creds {
        flags |= 0xC0; // Username + Password
        payload.extend_from_slice(&(user.len() as u16).to_be_bytes());
        payload.extend_from_slice(user.as_bytes());
        payload.extend_from_slice(&(pass.len() as u16).to_be_bytes());
        payload.extend_from_slice(pass.as_bytes());
    }
    let mut var_hdr = vec![0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, flags, 0x00, 0x3C];
    var_hdr.extend_from_slice(&payload);
    let mut pkt = vec![0x10, var_hdr.len() as u8];
    pkt.extend_from_slice(&var_hdr);
    pkt
}

#[test]
fn sec3_nats_rejects_oom_payload_and_oversized_line() {
    let broker = start_broker(SecurityPolicy::open());
    let gw = NatsGateway::start_with_config(
        "127.0.0.1:0".parse().unwrap(),
        broker.local_addr(),
        NatsGatewayConfig {
            max_payload: 1024,
            max_line_len: 128,
            ..NatsGatewayConfig::default()
        },
    )
    .unwrap();

    // 1. Huge PUB length must NOT OOM; must return -ERR and close
    let sock = TcpStream::connect(gw.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut writer = sock.try_clone().unwrap();
    let mut reader = BufReader::new(sock);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("\"headers\":false"), "got: {line}");
    assert!(line.contains("\"max_payload\":1024"), "got: {line}");

    writer.write_all(b"PUB evil 99999999999999\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("-ERR"), "expected -ERR, got: {line}");

    // 2. Oversized control line without newline must return -ERR and close
    let sock2 = TcpStream::connect(gw.local_addr()).unwrap();
    sock2
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut writer2 = sock2.try_clone().unwrap();
    let mut reader2 = BufReader::new(sock2);
    line.clear();
    reader2.read_line(&mut line).unwrap(); // INFO
    writer2.write_all(&vec![b'X'; 512]).unwrap();
    line.clear();
    reader2.read_line(&mut line).unwrap();
    assert!(line.starts_with("-ERR"), "expected -ERR, got: {line}");

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec3_mqtt_rejects_256mib_remaining_len_without_allocating() {
    let broker = start_broker(SecurityPolicy::open());
    let gw = MqttGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();

    let mut sock = TcpStream::connect(gw.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.write_all(&mqtt_connect_packet("oom-test", None))
        .unwrap();
    let mut connack = [0u8; 4];
    sock.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);

    // Send 5-byte PUBLISH header claiming 268,435,455 bytes Remaining Length
    sock.write_all(&[0x30, 0xFF, 0xFF, 0xFF, 0x7F]).unwrap();
    let mut buf = [0u8; 4];
    let res = sock.read(&mut buf);
    assert!(
        matches!(res, Ok(0) | Err(_)),
        "oversized MQTT packet must disconnect immediately, got: {res:?}"
    );

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec4_nats_auth_and_no_false_ok_on_backend_rejection() {
    let broker = start_broker(SecurityPolicy::single_token("super-secret"));
    let gw = NatsGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();

    // Unauthenticated client: PUB and SUB must return -ERR, NEVER +OK!
    let sock = TcpStream::connect(gw.local_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut writer = sock.try_clone().unwrap();
    let mut reader = BufReader::new(sock);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap(); // INFO

    writer.write_all(b"PUB orders.a 2\r\nhi\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(
        line.starts_with("-ERR 'Authorization Violation'"),
        "must not return +OK on 401, got: {line}"
    );

    writer.write_all(b"SUB orders.* 1\r\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(
        line.starts_with("-ERR 'Authorization Violation'"),
        "must not return +OK on 401 SUB, got: {line}"
    );

    // Authenticated via CONNECT auth_token -> succeeds with +OK (verbose default true)
    let sock2 = TcpStream::connect(gw.local_addr()).unwrap();
    sock2
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut writer2 = sock2.try_clone().unwrap();
    let mut reader2 = BufReader::new(sock2);
    line.clear();
    reader2.read_line(&mut line).unwrap(); // INFO

    writer2
        .write_all(b"CONNECT {\"auth_token\": \"super-secret\"}\r\n")
        .unwrap();
    line.clear();
    reader2.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");

    writer2.write_all(b"SUB orders.* 1\r\n").unwrap();
    line.clear();
    reader2.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");

    writer2.write_all(b"PUB orders.ok 2\r\nok\r\n").unwrap();
    line.clear();
    reader2.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");

    // Gateway-configured auth_token also works without client CONNECT credentials
    let gw_preauth = NatsGateway::start_with_config(
        "127.0.0.1:0".parse().unwrap(),
        broker.local_addr(),
        NatsGatewayConfig {
            auth_token: Some("super-secret".into()),
            ..NatsGatewayConfig::default()
        },
    )
    .unwrap();
    let sock3 = TcpStream::connect(gw_preauth.local_addr()).unwrap();
    sock3
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut writer3 = sock3.try_clone().unwrap();
    let mut reader3 = BufReader::new(sock3);
    line.clear();
    reader3.read_line(&mut line).unwrap(); // INFO
    writer3.write_all(b"PUB orders.pre 2\r\nhi\r\n").unwrap();
    line.clear();
    reader3.read_line(&mut line).unwrap();
    assert_eq!(line, "+OK\r\n");

    gw_preauth.shutdown();
    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec4_mqtt_auth_and_no_false_puback_on_backend_rejection() {
    let broker = start_broker(SecurityPolicy::single_token("mqtt-secret"));
    let gw = MqttGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();

    // 1. Wrong password -> CONNACK 0x05 (Not Authorized)
    let mut bad = TcpStream::connect(gw.local_addr()).unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    bad.write_all(&mqtt_connect_packet("c-bad", Some(("u", "wrong"))))
        .unwrap();
    let mut connack = [0u8; 4];
    bad.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x05]);

    // 2. Unauthenticated client -> QoS 1 PUBLISH must NEVER receive PUBACK
    let mut anon = TcpStream::connect(gw.local_addr()).unwrap();
    anon.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    anon.write_all(&mqtt_connect_packet("c-anon", None))
        .unwrap();
    anon.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);
    let topic = b"a/b";
    let mut pub_pkt = vec![0x32, (2 + topic.len() + 2 + 2) as u8];
    pub_pkt.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    pub_pkt.extend_from_slice(topic);
    pub_pkt.extend_from_slice(&7u16.to_be_bytes());
    pub_pkt.extend_from_slice(b"hi");
    anon.write_all(&pub_pkt).unwrap();
    let mut resp = [0u8; 4];
    let r = anon.read(&mut resp);
    assert!(
        matches!(r, Ok(0) | Err(_)),
        "unauthenticated QoS 1 PUBLISH must NOT receive PUBACK, got: {r:?} {resp:?}"
    );

    // 3. Valid credentials in CONNECT -> succeeds with PUBACK
    let mut ok_c = TcpStream::connect(gw.local_addr()).unwrap();
    ok_c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    ok_c.write_all(&mqtt_connect_packet("c-ok", Some(("u", "mqtt-secret"))))
        .unwrap();
    ok_c.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);
    ok_c.write_all(&pub_pkt).unwrap();
    let mut puback = [0u8; 4];
    ok_c.read_exact(&mut puback).unwrap();
    assert_eq!(puback, [0x40, 0x02, 0x00, 7]);

    // 4. Gateway-configured auth_token works for clients without CONNECT credentials
    let gw_preauth = MqttGateway::start_with_config(
        "127.0.0.1:0".parse().unwrap(),
        broker.local_addr(),
        MqttGatewayConfig {
            auth_token: Some("mqtt-secret".into()),
            ..MqttGatewayConfig::default()
        },
    )
    .unwrap();
    let mut pre_c = TcpStream::connect(gw_preauth.local_addr()).unwrap();
    pre_c
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    pre_c
        .write_all(&mqtt_connect_packet("c-pre", None))
        .unwrap();
    pre_c.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);
    pre_c.write_all(&pub_pkt).unwrap();
    pre_c.read_exact(&mut puback).unwrap();
    assert_eq!(puback, [0x40, 0x02, 0x00, 7]);

    gw_preauth.shutdown();
    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec9_nats_compliance_unsub_max_msgs_hpub_queue_reply_and_dup_sub() {
    let broker = start_broker(SecurityPolicy::open());
    let gw = NatsGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();

    // 1. UNSUB <sid> <max_msgs> auto-unsubscribes after exactly 2 messages
    let sub_sock = TcpStream::connect(gw.local_addr()).unwrap();
    sub_sock
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut sub_w = sub_sock.try_clone().unwrap();
    let mut sub_r = BufReader::new(sub_sock);
    let mut line = String::new();
    sub_r.read_line(&mut line).unwrap(); // INFO

    sub_w
        .write_all(b"CONNECT {\"verbose\":false}\r\nSUB jobs.* 1\r\nUNSUB 1 2\r\nPING\r\n")
        .unwrap();
    line.clear();
    sub_r.read_line(&mut line).unwrap();
    assert_eq!(line, "PONG\r\n");

    let pub_sock = TcpStream::connect(gw.local_addr()).unwrap();
    pub_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut pub_w = pub_sock.try_clone().unwrap();
    let mut pub_r = BufReader::new(pub_sock);
    line.clear();
    pub_r.read_line(&mut line).unwrap(); // INFO
    // One subject: publish order is only guaranteed within a subject, since subjects with
    // different owner shards travel different paths through the mesh.
    pub_w
        .write_all(b"CONNECT {\"verbose\":false}\r\nPUB jobs.1 1\r\na\r\nPUB jobs.1 1\r\nb\r\nPUB jobs.1 1\r\nc\r\n")
        .unwrap();

    // Must receive msg 1 and msg 2, then NO msg 3!
    for expected in ["a", "b"] {
        line.clear();
        sub_r.read_line(&mut line).unwrap();
        assert!(line.starts_with("MSG jobs."), "got: {line}");
        let mut body = [0u8; 3];
        sub_r.read_exact(&mut body).unwrap();
        assert_eq!(&body[..1], expected.as_bytes());
    }
    line.clear();
    assert!(
        sub_r.read_line(&mut line).is_err(),
        "3rd message must NOT be delivered after UNSUB 1 2, got: {line}"
    );

    // 2. Queue group and reply-to return explicit -ERR without desyncing stream
    pub_w.write_all(b"SUB q.* workers 9\r\n").unwrap();
    line.clear();
    pub_r.read_line(&mut line).unwrap();
    assert!(line.contains("Queue Groups Not Supported"), "got: {line}");

    pub_w
        .write_all(b"PUB req.1 _INBOX.1 2\r\nhi\r\nPING\r\n")
        .unwrap();
    line.clear();
    pub_r.read_line(&mut line).unwrap();
    assert!(line.contains("Reply-To Not Supported"), "got: {line}");
    line.clear();
    pub_r.read_line(&mut line).unwrap();
    assert_eq!(line, "PONG\r\n");

    // 3. HPUB returns -ERR and disconnects cleanly
    pub_w.write_all(b"HPUB a 10 15\r\n").unwrap();
    line.clear();
    pub_r.read_line(&mut line).unwrap();
    assert!(line.contains("Headers Not Supported"), "got: {line}");

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec10_mqtt_compliance_qos2_reject_connect_first_dot_escape_and_hash_parent() {
    let broker = start_broker(SecurityPolicy::open());
    let gw = MqttGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();

    // 1. PUBLISH before CONNECT -> immediate disconnect
    let mut pre = TcpStream::connect(gw.local_addr()).unwrap();
    pre.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    pre.write_all(&[0x30, 0x05, 0x00, 0x01, b'a', b'h', b'i'])
        .unwrap();
    let mut b = [0u8; 4];
    assert!(matches!(pre.read(&mut b), Ok(0) | Err(_)));

    // 2. QoS 2 PUBLISH -> disconnected, NO PUBACK
    let mut q2 = TcpStream::connect(gw.local_addr()).unwrap();
    q2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    q2.write_all(&mqtt_connect_packet("q2", None)).unwrap();
    let mut connack = [0u8; 4];
    q2.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);
    // 0x34 = PUBLISH with QoS 2
    q2.write_all(&[0x34, 0x07, 0x00, 0x01, b'a', 0x00, 0x01, b'h', b'i'])
        .unwrap();
    assert!(matches!(q2.read(&mut b), Ok(0) | Err(_)));

    // 3. Lossless dot escaping (`devices/v1.2/temp` matches `devices/+/temp`) AND `#` matches parent topic (`sensors`)
    let mut sub = TcpStream::connect(gw.local_addr()).unwrap();
    sub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sub.write_all(&mqtt_connect_packet("sub-esc", None))
        .unwrap();
    sub.read_exact(&mut connack).unwrap();

    // Subscribe to `devices/+/temp` (QoS 0) and `sensors/#` (QoS 0)
    let f1 = b"devices/+/temp";
    let f2 = b"sensors/#";
    let rem = 2 + (2 + f1.len() + 1) + (2 + f2.len() + 1);
    let mut sub_pkt = vec![0x82, rem as u8, 0x00, 0x01];
    sub_pkt.extend_from_slice(&(f1.len() as u16).to_be_bytes());
    sub_pkt.extend_from_slice(f1);
    sub_pkt.push(0x00);
    sub_pkt.extend_from_slice(&(f2.len() as u16).to_be_bytes());
    sub_pkt.extend_from_slice(f2);
    sub_pkt.push(0x00);
    sub.write_all(&sub_pkt).unwrap();
    let mut suback = [0u8; 6];
    sub.read_exact(&mut suback).unwrap();
    assert_eq!(suback, [0x90, 0x04, 0x00, 0x01, 0x00, 0x00]);

    let mut pub_c = TcpStream::connect(gw.local_addr()).unwrap();
    pub_c
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    pub_c
        .write_all(&mqtt_connect_packet("pub-esc", None))
        .unwrap();
    pub_c.read_exact(&mut connack).unwrap();

    // Publish `devices/v1.2/temp` = "ok1"
    let t1 = b"devices/v1.2/temp";
    let mut p1 = vec![0x30, (2 + t1.len() + 3) as u8];
    p1.extend_from_slice(&(t1.len() as u16).to_be_bytes());
    p1.extend_from_slice(t1);
    p1.extend_from_slice(b"ok1");
    pub_c.write_all(&p1).unwrap();

    // Publish parent topic `sensors` = "ok2" (must match `sensors/#`!)
    let t2 = b"sensors";
    let mut p2 = vec![0x30, (2 + t2.len() + 3) as u8];
    p2.extend_from_slice(&(t2.len() as u16).to_be_bytes());
    p2.extend_from_slice(t2);
    p2.extend_from_slice(b"ok2");
    pub_c.write_all(&p2).unwrap();

    let mut received = Vec::new();
    for _ in 0..2 {
        let mut hdr = [0u8; 2];
        sub.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], 0x30);
        let mut body = vec![0u8; hdr[1] as usize];
        sub.read_exact(&mut body).unwrap();
        let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
        let topic = std::str::from_utf8(&body[2..2 + tlen]).unwrap().to_owned();
        let payload = body[2 + tlen..].to_vec();
        received.push((topic, payload));
    }
    assert!(received.contains(&("devices/v1.2/temp".to_owned(), b"ok1".to_vec())));
    assert!(received.contains(&("sensors".to_owned(), b"ok2".to_vec())));

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn sec7_gateway_enforces_max_connections_cap() {
    let broker = start_broker(SecurityPolicy::open());
    let gw = NatsGateway::start_with_config(
        "127.0.0.1:0".parse().unwrap(),
        broker.local_addr(),
        NatsGatewayConfig {
            max_connections: 1,
            ..NatsGatewayConfig::default()
        },
    )
    .unwrap();

    let c1 = TcpStream::connect(gw.local_addr()).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut r1 = BufReader::new(c1);
    let mut line = String::new();
    r1.read_line(&mut line).unwrap();
    assert!(line.starts_with("INFO"));
    assert_eq!(gw.active_connections(), 1);

    // 2nd concurrent connection must be dropped immediately without INFO
    let mut c2 = TcpStream::connect(gw.local_addr()).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut buf = [0u8; 16];
    let r2 = loop {
        match c2.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => break other,
        }
    };
    // A rejected connection is closed by the gateway (EOF on Unix, connection
    // reset on some platforms). A timeout means the gateway kept it open.
    match r2 {
        Ok(0) => {}
        Err(e)
            if e.kind() != std::io::ErrorKind::WouldBlock
                && e.kind() != std::io::ErrorKind::TimedOut => {}
        other => panic!("second connection was not rejected by the gateway: {other:?}"),
    }

    // Dropping c1 frees the slot
    drop(r1);
    let t0 = std::time::Instant::now();
    while gw.active_connections() != 0 && t0.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(gw.active_connections(), 0);

    let c3 = TcpStream::connect(gw.local_addr()).unwrap();
    c3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut r3 = BufReader::new(c3);
    line.clear();
    r3.read_line(&mut line).unwrap();
    assert!(line.starts_with("INFO"));

    drop(r3);
    gw.shutdown();
    broker.shutdown();
}
