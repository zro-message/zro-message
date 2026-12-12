use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zro_gateway::{AdminUiConfig, AdminUiServer};
use zro_runtime::{BrokerConfig, BrokerServer};

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect admin ui");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let resp = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, head.to_owned(), resp_body.to_owned())
}

#[test]
fn admin_ui_refuses_empty_password() {
    let broker = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .expect("start broker");

    let err = AdminUiServer::start(AdminUiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        backend_addr: broker.local_addr(),
        username: "admin".to_owned(),
        password: String::new(),
        backend_auth_token: None,
        backend_name: broker.backend_name(),
        shards: broker.shards(),
        metrics: broker.metrics(),
        health: broker.health_flag(),
        subjects_provider: broker.subjects_provider(),
        messages_provider: broker.messages_provider(),
        replay_provider: broker.replay_provider(),
        mirror_status: None,
        max_connections: 16,
    });
    assert!(err.is_err(), "empty password must be rejected");
    broker.shutdown();
}

#[test]
fn admin_ui_auth_cookie_basic_and_publish_update_cancel_e2e() {
    let broker = BrokerServer::start(BrokerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        shards: 1,
        pin_cores: false,
        ..BrokerConfig::default()
    })
    .expect("start broker");

    let ui = AdminUiServer::start(AdminUiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        backend_addr: broker.local_addr(),
        username: "admin".to_owned(),
        password: "s3cr3t-ui-password".to_owned(),
        backend_auth_token: None,
        backend_name: broker.backend_name(),
        shards: broker.shards(),
        metrics: broker.metrics(),
        health: broker.health_flag(),
        subjects_provider: broker.subjects_provider(),
        messages_provider: broker.messages_provider(),
        replay_provider: broker.replay_provider(),
        mirror_status: None,
        max_connections: 32,
    })
    .expect("start admin ui");
    let addr = ui.local_addr();

    // 1. HTML index & brand PNG icon are served; API requires auth.
    let (code, _, html) = http_req(addr, "GET", "/", "", "");
    assert_eq!(code, 200);
    assert!(html.contains("MESSAGE BROKER CONSOLE"));

    let (code, head, _) = http_req(addr, "GET", "/assets/zro.png", "", "");
    assert_eq!(code, 200);
    assert!(head.contains("image/png"));

    let (code, _, _) = http_req(addr, "GET", "/api/overview", "", "");
    assert_eq!(code, 401);

    // 2. Wrong password rejected with 401.
    let (code, _, _) = http_req(
        addr,
        "POST",
        "/api/login",
        "",
        r#"{"username":"admin","password":"wrong"}"#,
    );
    assert_eq!(code, 401);

    // 3. Valid login returns HttpOnly session cookie.
    let (code, head, _) = http_req(
        addr,
        "POST",
        "/api/login",
        "",
        r#"{"username":"admin","password":"s3cr3t-ui-password"}"#,
    );
    assert_eq!(code, 200);
    let cookie_val = head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("expected Set-Cookie header");
    assert!(head.contains("HttpOnly") && head.contains("SameSite=Strict"));
    let cookie_hdr = format!("Cookie: {cookie_val}\r\n");

    // 4. Overview & Ping succeed with session cookie.
    let (code, _, body) = http_req(addr, "GET", "/api/overview", &cookie_hdr, "");
    assert_eq!(code, 200);
    assert!(body.contains("\"healthy\":true"));

    let (code, _, body) = http_req(addr, "POST", "/api/ping", &cookie_hdr, "{}");
    assert_eq!(code, 200);
    assert!(body.contains("\"rtt_us\":"));

    // 5. Publish scheduled message, update it, then cancel it via UI API.
    let future_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000;
    let pub_body = format!(
        r#"{{"subject":"ui.orders","payload":"hello","category":"one_to_one","tier":"wal","deliver_at_ms":{future_ms}}}"#
    );
    let (code, _, body) = http_req(addr, "POST", "/api/publish", &cookie_hdr, &pub_body);
    assert_eq!(code, 200, "publish failed: {body}");
    let uuid = body
        .split("\"msg_uuid\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("msg_uuid in publish response")
        .to_owned();

    // 5b. List & read messages via GET /api/messages?subject=ui.orders
    let (code, _, body) = http_req(
        addr,
        "GET",
        "/api/messages?subject=ui.orders",
        &cookie_hdr,
        "",
    );
    assert_eq!(code, 200, "list messages failed: {body}");
    assert!(
        body.contains(&uuid),
        "expected uuid in /api/messages: {body}"
    );
    assert!(
        body.contains("\"state\":\"scheduled\""),
        "expected scheduled state: {body}"
    );
    assert!(
        body.contains("\"payload\":\"hello\""),
        "expected readable payload: {body}"
    );

    let upd_body = format!(r#"{{"subject":"ui.orders","msg_uuid":"{uuid}","payload":"hello-v2"}}"#);
    let (code, _, body) = http_req(addr, "POST", "/api/update", &cookie_hdr, &upd_body);
    assert_eq!(code, 200, "update failed: {body}");
    assert!(body.contains("Updated"), "unexpected update resp: {body}");

    let can_body = format!(r#"{{"subject":"ui.orders","msg_uuid":"{uuid}"}}"#);
    let (code, _, body) = http_req(addr, "POST", "/api/cancel", &cookie_hdr, &can_body);
    assert_eq!(code, 200, "cancel failed: {body}");
    assert!(body.contains("Cancelled"), "unexpected cancel resp: {body}");

    // 6. Overview lists `ui.orders` with per-subject counts.
    let (code, _, body) = http_req(addr, "GET", "/api/overview", &cookie_hdr, "");
    assert_eq!(code, 200);
    assert!(body.contains("\"name\":\"ui.orders\""));
    assert!(body.contains("\"pending\":0,\"scheduled\":0,\"in_flight\":0,\"total\":0"));

    // 7. Publish an immediate durable message -> verify pending=1 -> Consume (manual ACK) -> Held -> ACK!
    let (code, _, body) = http_req(
        addr,
        "POST",
        "/api/publish",
        &cookie_hdr,
        r#"{"subject":"ui.jobs","payload":"job-42","category":"one_to_one","tier":"wal"}"#,
    );
    assert_eq!(code, 200, "publish job failed: {body}");
    let job_uuid = body
        .split("\"msg_uuid\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("job msg_uuid")
        .to_owned();

    let (code, _, body) = http_req(addr, "GET", "/api/overview", &cookie_hdr, "");
    assert_eq!(code, 200);
    assert!(
        body.contains("\"name\":\"ui.jobs\",\"pending\":1"),
        "expected pending=1 for ui.jobs: {body}"
    );

    let (code, _, body) = http_req(
        addr,
        "POST",
        "/api/consume",
        &cookie_hdr,
        r#"{"pattern":"ui.jobs","count":5,"ack_mode":"manual"}"#,
    );
    assert_eq!(code, 200, "consume failed: {body}");
    assert!(
        body.contains(&job_uuid),
        "expected job_uuid in consume: {body}"
    );
    assert!(
        body.contains("\"held_count\":1"),
        "expected held_count=1: {body}"
    );

    let (code, _, body) = http_req(addr, "GET", "/api/held", &cookie_hdr, "");
    assert_eq!(code, 200);
    assert!(
        body.contains(&job_uuid),
        "expected job_uuid in /api/held: {body}"
    );

    let ack_req = format!(r#"{{"msg_uuid":"{job_uuid}","action":"ack"}}"#);
    let (code, _, body) = http_req(addr, "POST", "/api/ack", &cookie_hdr, &ack_req);
    assert_eq!(code, 200, "manual ack failed: {body}");
    assert!(
        body.contains("\"held_remaining\":0"),
        "expected held_remaining=0: {body}"
    );

    // 8. Authorization: Basic also works (base64("admin:s3cr3t-ui-password") = YWRtaW46czNjcjN0LXVpLXBhc3N3b3Jk).
    let (code, _, _) = http_req(
        addr,
        "GET",
        "/api/overview",
        "Authorization: Basic YWRtaW46czNjcjN0LXVpLXBhc3N3b3Jk\r\n",
        "",
    );
    assert_eq!(code, 200);

    ui.shutdown();
    broker.shutdown();
}
