//! Edge Protocol Compatibility Gateways for **zromessage**:
//!
//! - [`NatsGateway`]: Wire-compatible **NATS Text Protocol** (`INFO`, `CONNECT`, `PING`/`PONG`,
//!   `PUB`, `SUB`, `UNSUB`, `MSG`) allowing existing NATS clients to publish & subscribe into
//!   `zrod` and interoperate seamlessly with native `ZROv1` clients.
//! - [`MqttGateway`]: Core **MQTT 3.1.1** binary gateway (`CONNECT`/`CONNACK`, `PINGREQ`/`PINGRESP`,
//!   `PUBLISH` QoS 0 & QoS 1 with `PUBACK`, `SUBSCRIBE`/`SUBACK`, `UNSUBSCRIBE`/`UNSUBACK`,
//!   `DISCONNECT`), translating `/` + `+` + `#` topics to `zromessage` `.` + `*` + `>` subjects.

mod admin_ui;
mod mirror;
mod mqtt;
mod nats;

pub use admin_ui::{AdminUiConfig, AdminUiServer, MirrorUiStatus};
pub use mirror::{MirrorConfig, MirrorStats, MirrorWorker};
pub use mqtt::{
    MqttGateway, MqttGatewayConfig, mqtt_filter_to_zro, mqtt_filter_to_zro_patterns,
    mqtt_topic_to_zro, validate_mqtt_filter, zro_subject_to_mqtt,
};
pub use nats::{NatsGateway, NatsGatewayConfig};
