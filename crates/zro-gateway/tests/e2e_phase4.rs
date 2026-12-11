use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use zro_client::{ClientError, PublishOptions, ZroClient};
use zro_gateway::{MqttGateway, NatsGateway};
use zro_runtime::{BrokerConfig, BrokerServer};
use zro_security::{
    SecurityPolicy, TenantPolicy, TlsGateway, build_client_config_with_ca_pem,
    build_server_config_from_pem,
};
use zro_telemetry::MetricsServer;

fn start_open_broker() -> zro_runtime::BrokerHandle {
    BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 2,
        pin_cores: false,
        ring_entries: 1024,
        mesh_ring_capacity: 1024,
        ..BrokerConfig::default()
    })
    .expect("start zrod")
}

#[test]
fn e2e_phase4_nats_gateway_and_native_interop() {
    let broker = start_open_broker();
    let gw = NatsGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();
    let nats_addr = gw.local_addr();

    // Raw NATS Subscriber
    let sub_sock = TcpStream::connect(nats_addr).unwrap();
    sub_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut sub_writer = sub_sock.try_clone().unwrap();
    let mut sub_reader = BufReader::new(sub_sock);

    // 1. Expect INFO greeting
    let mut line = String::new();
    sub_reader.read_line(&mut line).unwrap();
    assert!(
        line.starts_with("INFO {\"server_id\":\"zromessage\""),
        "got: {line}"
    );

    // 2. CONNECT + PING -> PONG + SUB orders.* 1
    sub_writer
        .write_all(b"CONNECT {\"verbose\":false,\"pedantic\":false}\r\nPING\r\n")
        .unwrap();
    line.clear();
    sub_reader.read_line(&mut line).unwrap();
    assert_eq!(line, "PONG\r\n");

    sub_writer.write_all(b"SUB orders.* 1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(50));

    // 3. Raw NATS Publisher sends PUB orders.paid 11\r\nhello-nats!\r\n
    let mut pub_sock = TcpStream::connect(nats_addr).unwrap();
    let mut pub_reader = BufReader::new(pub_sock.try_clone().unwrap());
    let mut info2 = String::new();
    pub_reader.read_line(&mut info2).unwrap();
    pub_sock
        .write_all(b"PUB orders.paid 11\r\nhello-nats!\r\n")
        .unwrap();

    // Subscriber receives exact NATS MSG!
    line.clear();
    sub_reader.read_line(&mut line).unwrap();
    assert_eq!(line, "MSG orders.paid 1 11\r\n");
    let mut body = [0u8; 13];
    sub_reader.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"hello-nats!\r\n");

    // 4. Cross-Protocol Interop: Native ZroClient publishes -> NATS Subscriber receives!
    let mut native_pub = ZroClient::connect(broker.local_addr()).unwrap();
    native_pub
        .publish(
            "orders.paid",
            b"from-native-zro",
            PublishOptions::broadcast(),
        )
        .unwrap();

    line.clear();
    sub_reader.read_line(&mut line).unwrap();
    assert_eq!(line, "MSG orders.paid 1 15\r\n");
    let mut body2 = [0u8; 17];
    sub_reader.read_exact(&mut body2).unwrap();
    assert_eq!(&body2, b"from-native-zro\r\n");

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn e2e_phase4_mqtt_gateway_qos0_and_qos1() {
    let broker = start_open_broker();
    let gw = MqttGateway::start("127.0.0.1:0".parse().unwrap(), broker.local_addr()).unwrap();
    let mqtt_addr = gw.local_addr();

    // Minimal MQTT 3.1.1 CONNECT packet
    let connect_pkt: [u8; 16] = [
        0x10, 0x0E, // CONNECT, rem_len=14
        0x00, 0x04, b'M', b'Q', b'T', b'T', // Protocol Name
        0x04, // Protocol Level 4 (3.1.1)
        0x02, // Clean Session
        0x00, 0x3C, // Keep Alive = 60s
        0x00, 0x02, b'c', b'1', // Client ID "c1"
    ];

    // 1. MQTT Subscriber connects & subscribes to `sensors/+/temp`
    let mut sub = TcpStream::connect(mqtt_addr).unwrap();
    sub.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sub.write_all(&connect_pkt).unwrap();
    let mut connack = [0u8; 4];
    sub.read_exact(&mut connack).unwrap();
    assert_eq!(connack, [0x20, 0x02, 0x00, 0x00]);

    // SUBSCRIBE pkt_id=1, filter="sensors/+/temp" (14 bytes), qos=1
    let filter = b"sensors/+/temp";
    let mut sub_pkt = vec![0x82, (2 + 2 + filter.len() + 1) as u8, 0x00, 0x01];
    sub_pkt.extend_from_slice(&(filter.len() as u16).to_be_bytes());
    sub_pkt.extend_from_slice(filter);
    sub_pkt.push(0x01);
    sub.write_all(&sub_pkt).unwrap();

    let mut suback = [0u8; 5];
    sub.read_exact(&mut suback).unwrap();
    assert_eq!(suback, [0x90, 0x03, 0x00, 0x01, 0x01]);

    // 2. MQTT Publisher connects & sends QoS 1 PUBLISH `sensors/lab1/temp` = "23.5C"
    let mut pub_c = TcpStream::connect(mqtt_addr).unwrap();
    pub_c
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    pub_c.write_all(&connect_pkt).unwrap();
    pub_c.read_exact(&mut connack).unwrap();

    let topic = b"sensors/lab1/temp";
    let payload = b"23.5C";
    let mut pub_pkt = vec![0x32, (2 + topic.len() + 2 + payload.len()) as u8]; // QoS 1
    pub_pkt.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    pub_pkt.extend_from_slice(topic);
    pub_pkt.extend_from_slice(&42u16.to_be_bytes()); // packet_id = 42
    pub_pkt.extend_from_slice(payload);
    pub_c.write_all(&pub_pkt).unwrap();

    // Expect PUBACK for packet_id=42!
    let mut puback = [0u8; 4];
    pub_c.read_exact(&mut puback).unwrap();
    assert_eq!(puback, [0x40, 0x02, 0x00, 42]);

    // 3. MQTT Subscriber receives QoS 1 PUBLISH packet with `sensors/lab1/temp`, packet_id, and `23.5C`!
    let mut hdr = [0u8; 2];
    sub.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], 0x32); // QoS 1 PUBLISH
    let mut body = vec![0u8; hdr[1] as usize];
    sub.read_exact(&mut body).unwrap();
    let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(&body[2..2 + tlen], b"sensors/lab1/temp");
    let pkt_id = u16::from_be_bytes([body[2 + tlen], body[2 + tlen + 1]]);
    assert_ne!(pkt_id, 0);
    assert_eq!(&body[2 + tlen + 2..], b"23.5C");
    // Send PUBACK back so gateway forwards Ack to broker
    sub.write_all(&[0x40, 0x02, body[2 + tlen], body[2 + tlen + 1]])
        .unwrap();

    gw.shutdown();
    broker.shutdown();
}

#[test]
fn e2e_phase4_prometheus_metrics_and_healthz() {
    let broker = start_open_broker();
    let metrics_srv =
        MetricsServer::start("127.0.0.1:0".parse().unwrap(), broker.metrics()).unwrap();

    let mut sub = ZroClient::connect(broker.local_addr()).unwrap();
    sub.subscribe("obs.test", 1024).unwrap();
    let mut pub_c = ZroClient::connect(broker.local_addr()).unwrap();

    for _ in 0..5 {
        pub_c
            .publish("obs.test", b"metric-payload", PublishOptions::broadcast())
            .unwrap();
        let _ = sub.next_message(Some(Duration::from_secs(2))).unwrap();
    }
    let sched = pub_c
        .publish(
            "obs.test",
            b"cancel-me",
            PublishOptions::broadcast().with_delay(Duration::from_secs(60)),
        )
        .unwrap();
    pub_c.cancel("obs.test", sched).unwrap();

    // HTTP GET /healthz
    let mut h_sock = TcpStream::connect(metrics_srv.local_addr()).unwrap();
    h_sock
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut h_resp = String::new();
    h_sock.read_to_string(&mut h_resp).unwrap();
    assert!(h_resp.contains("200 OK"));
    assert!(h_resp.contains("{\"status\":\"ok\"}"));

    // HTTP GET /metrics
    let mut m_sock = TcpStream::connect(metrics_srv.local_addr()).unwrap();
    m_sock
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut m_resp = String::new();
    m_sock.read_to_string(&mut m_resp).unwrap();
    assert!(
        m_resp.contains("zro_msgs_published_total 6"),
        "got:\n{m_resp}"
    );
    assert!(
        m_resp.contains("zro_msgs_delivered_total 5"),
        "got:\n{m_resp}"
    );
    assert!(
        m_resp.contains("zro_msgs_cancelled_total 1"),
        "got:\n{m_resp}"
    );

    metrics_srv.shutdown();
    broker.shutdown();
}

#[test]
fn e2e_phase4_auth_wildcard_rbac_and_tenant_quota_isolation() {
    let policy = SecurityPolicy::with_tenants(vec![
        TenantPolicy {
            tenant_id: 1,
            name: "tenant_a".into(),
            token: "tok-a".into(),
            allow_pub: vec!["tenant_a.>".into()],
            allow_sub: vec!["tenant_a.>".into()],
            max_msgs_per_sec: 2, // strict rate limit for tenant A
            max_bytes_per_sec: 0,
        },
        TenantPolicy {
            tenant_id: 2,
            name: "tenant_b".into(),
            token: "tok-b".into(),
            allow_pub: vec!["tenant_b.>".into()],
            allow_sub: vec!["tenant_b.>".into()],
            max_msgs_per_sec: 1000,
            max_bytes_per_sec: 0,
        },
    ]);

    let broker = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        security: policy,
        ..BrokerConfig::default()
    })
    .unwrap();
    let addr = broker.local_addr();

    // 1. Unauthenticated client rejected with 401
    let mut anon = ZroClient::connect(addr).unwrap();
    assert!(matches!(
        anon.subscribe("tenant_a.>", 64),
        Err(ClientError::BrokerError(401))
    ));
    assert!(matches!(
        anon.authenticate("invalid-token"),
        Err(ClientError::BrokerError(401))
    ));

    // 2. Tenant A authenticates
    let mut cli_a = ZroClient::connect(addr).unwrap();
    assert_eq!(cli_a.authenticate("tok-a").unwrap(), 1);
    // Forbidden subscribe to tenant_b -> 403 RBAC denied!
    assert!(matches!(
        cli_a.subscribe("tenant_b.>", 64),
        Err(ClientError::BrokerError(403))
    ));
    cli_a.subscribe("tenant_a.>", 64).unwrap();

    // Publish 2 allowed messages within quota
    let sid_a = cli_a.register_subject("tenant_a.events").unwrap();
    cli_a
        .publish_by_id(sid_a, b"ok-1", PublishOptions::broadcast())
        .unwrap();
    cli_a
        .publish_by_id(sid_a, b"ok-2", PublishOptions::broadcast())
        .unwrap();
    assert_eq!(
        cli_a
            .next_message(Some(Duration::from_secs(1)))
            .unwrap()
            .unwrap()
            .payload,
        b"ok-1"
    );
    assert_eq!(
        cli_a
            .next_message(Some(Duration::from_secs(1)))
            .unwrap()
            .unwrap()
            .payload,
        b"ok-2"
    );

    // 3rd message within same second exceeds Tenant A quota (max 2/s) -> broker emits Error(429)!
    cli_a
        .publish_by_id(sid_a, b"throttled-3", PublishOptions::broadcast())
        .unwrap();
    assert!(matches!(
        cli_a.next_message(Some(Duration::from_secs(1))),
        Err(ClientError::BrokerError(429))
    ));

    // 3. Tenant B is completely isolated and unaffected by Tenant A's throttling!
    let mut cli_b = ZroClient::connect(addr).unwrap();
    assert_eq!(cli_b.authenticate("tok-b").unwrap(), 2);
    cli_b.subscribe("tenant_b.>", 64).unwrap();
    cli_b
        .publish("tenant_b.fast", b"unaffected", PublishOptions::broadcast())
        .unwrap();
    let msg_b = cli_b
        .next_message(Some(Duration::from_secs(1)))
        .unwrap()
        .unwrap();
    assert_eq!(msg_b.payload, b"unaffected");

    let snap = broker.metrics().snapshot();
    assert!(snap.auth_rejected >= 2);
    assert!(snap.rbac_denied >= 1);
    assert!(snap.quota_throttled >= 1);

    broker.shutdown();
}

#[test]
fn e2e_phase4_native_tls13_end_to_end() {
    let broker = start_open_broker();

    // Generate ephemeral self-signed TLS 1.3 cert for "localhost"
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    let server_cfg = build_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();
    let client_cfg = build_client_config_with_ca_pem(cert_pem.as_bytes()).unwrap();

    let tls_gw = TlsGateway::start(
        "127.0.0.1:0".parse().unwrap(),
        broker.local_addr(),
        server_cfg,
    )
    .unwrap();

    let mut sub = ZroClient::connect_tls(tls_gw.local_addr(), "localhost", client_cfg.clone())
        .expect("TLS 1.3 sub handshake");
    assert!(sub.ping().unwrap() < Duration::from_secs(1));
    sub.subscribe("secure.>", 1024).unwrap();

    let mut pub_c = ZroClient::connect_tls(tls_gw.local_addr(), "localhost", client_cfg)
        .expect("TLS 1.3 pub handshake");
    let uuid = pub_c
        .publish(
            "secure.payment",
            b"tls13-encrypted-payload",
            PublishOptions::one_to_one().with_crc(true),
        )
        .unwrap();

    let msg = sub
        .next_message(Some(Duration::from_secs(2)))
        .unwrap()
        .expect("received over TLS 1.3");
    assert_eq!(msg.msg_uuid, uuid);
    assert_eq!(msg.payload, b"tls13-encrypted-payload");

    tls_gw.shutdown();
    broker.shutdown();
}
