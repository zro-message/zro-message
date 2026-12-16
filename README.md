<p align="center">
  <img src="assets/zro.png" alt="zromessage" width="110" />
</p>

<h1 align="center">zromessage</h1>

<p align="center">
  <strong>Ultra-Low-Latency Hybrid Message Broker in Rust</strong><br/>
  Thread-per-Core <code>io_uring</code> engine unifying microsecond ephemeral pub/sub, <code>O_DIRECT</code> durable WAL queues, and sharded Multi-Raft quorum replication in a single zero-dependency binary.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.85%2B-orange?style=flat-square&logo=rust" alt="Rust 1.85+">
  <img src="https://img.shields.io/badge/io-Linux%20io__uring%20%2B%20poll-blue?style=flat-square" alt="Linux io_uring">
  <img src="https://img.shields.io/badge/consensus-Sharded%20Multi--Raft-brightgreen?style=flat-square" alt="Multi-Raft">
  <img src="https://img.shields.io/badge/gateways-NATS%20%7C%20MQTT%203.1.1-blueviolet?style=flat-square" alt="Gateways">
  <img src="https://img.shields.io/badge/license-Apache--2.0-lightgrey?style=flat-square" alt="Apache-2.0">
</p>

---

## Why zromessage?

Most distributed systems end up stitching together multiple brokers: one for sub-millisecond pub/sub, another for durable work queues, a third for scheduled jobs, and a fourth for audit streams. **zromessage** combines all of them into **one predictable Rust binary** with per-message durability tiers and zero hot-path locks:

- **3 Durability Tiers on the Same Wire**: Choose `Ephemeral` (RAM), `LocalWal` (`O_DIRECT` + Adaptive Group Commit), or `Quorum` (Fixed-K Multi-Raft `RF=3`) per publish.
- **Native `UUIDv7` Message Control**: Every message carries a client-generated RFC 9562 `UUIDv7`, unlocking first-class **Scheduled Delivery** (`deliver_at_ms`), **Pre-Delivery `Update`** (reschedule, edit payload, priority, or consumer cap), and **In-Flight `Cancel`** (with `CancelNotify`).
- **Flexible Delivery Semantics**: Per-message `Broadcast` (`0`), `OneToOne` (`1`), or `MaxConsumers(N)` (`N >= 2`), plus `ACK` / `NACK` (immediate or delayed retry) and automatic Dead-Letter Subjects (`dlq.<subject>`).
- **Zero-Regression Production Features** *(all opt-in / off hot-path)*:
  - **Last-Value / Conflation Mode (`--conflate-pattern`)** + Broadcast Last-Value Cache (LVC) — replaces superseded pending messages in `O(1)` so state/price feeds never build stale backlogs.
  - **Immutable WORM Audit Log & Historical Replay (`--retain-pattern`)** — chained CRC32C archive segments with `UUIDv7` sparse time-range replay (`from_ts..to_ts`), even for already-ACKed messages.
  - **Async Geo-Replication (`--mirror-target`)** — multi-region mirroring over TCP/TLS 1.3 preserving original `UUIDv7`, with built-in anti-loop (`ExtHeader::OriginClusterId`) and automatic WAN disconnect catch-up.
  - **Dynamic Multi-Raft Membership** — online Learner → Voter promotion & live node removal (Ongaro §4.1), plus batched async replicated ACKs for minimal failover redelivery with zero hot-path overhead.
- **Batteries Included**: Password-protected **Web Management Console** (`:15672`), zero-lock **Prometheus `/metrics`** & `/healthz`, **TLS 1.3 (`rustls`)**, wildcard RBAC & multi-tenant quotas, plus built-in **NATS Text (`:4222`)** and **MQTT 3.1.1 (`:1883`)** gateways.

---

## Delivery Tiers at a Glance

| Tier | Engine | Durability | Typical Use Case | Bare-Metal p50 (2-Hop) |
| :--- | :--- | :--- | :--- | :---: |
| **Tier 0 — Ephemeral** | Lock-free in-memory Thread-per-Core | RAM only | Ultra-low-latency ticks, telemetry, signals | **19.8 µs** |
| **Tier 1 — Local WAL** | 4 KiB-aligned `O_DIRECT` + Group Commit | Local NVMe crash-safe (`SIGKILL` verified) | Fast durable job queues, local order pipelines | **73.6 µs** *(default)* / **1.31 ms** *(`sync:always`)* |
| **Tier 2 — Quorum (`RF=3`)** | Fixed-K Sharded Multi-Raft + `ZRS1` Snapshots | Majority replicated across nodes | High-availability financial & mission-critical events | **164.0 µs** *(default)* |

---

## Benchmarks

All benchmarks measure a real **2-Hop Request → Worker → Result** round-trip (`160B` command → broker → worker ACK + reply `120B` result → client ACK) on Linux 6.14 (`x86_64`, 12 CPU cores, local NVMe SSD, `--release` build).

### 1. Live Docker Container Benchmark (Apples-to-Apples)

To reflect real containerized deployments, **zromessage**, **NATS 2.12**, and **RabbitMQ 4** were benchmarked live one-by-one in Docker containers on the **exact same machine**, using the **same Docker bridge port-mapping (`-p`)**, the **same Go client runtime**, and the **same `160B` → `120B` round-trip workload** (`100` warm-up messages before measurement):

#### Strict Disk `fdatasync` per Commit (`sync: always` / Quorum)

| Broker (Docker Container) | Concurrency | Publish Confirm (p50) | End-to-End (p50 / p99) | Throughput |
| :--- | :---: | :---: | :---: | :---: |
| **zromessage Tier 1 WAL (`sync:always`, default)** | 1-in-flight | **1.220 ms** | **1.715 ms / 2.881 ms** | **601 msg/s** |
| NATS 2.12 JetStream (`sync_interval: always`) | 1-in-flight | 1.519 ms | 3.226 ms / 5.118 ms | 300 msg/s |
| RabbitMQ 4 Quorum Queue (1-node) | 1-in-flight | 2.039 ms | 4.171 ms / 7.905 ms | 202 msg/s |
| **zromessage Tier 1 WAL (`sync:always`, default)** | 8 parallel | **2.295 ms** | **4.807 ms** / 12.105 ms | **1,276 msg/s** |
| NATS 2.12 JetStream (`sync_interval: always`) | 8 parallel | 13.029 ms | 26.782 ms / 43.328 ms | 289 msg/s |
| RabbitMQ 4 Quorum Queue (1-node) | 8 parallel | 2.484 ms | 5.017 ms / **9.657 ms** | 1,487 msg/s |

#### Durable Default (Page-Cache / Async Flush)

| Broker (Docker Container) | Concurrency | Publish Confirm (p50) | End-to-End (p50 / p99) | Throughput |
| :--- | :---: | :---: | :---: | :---: |
| **zromessage Tier 1 WAL (`--no-wal-sync`)** | 1-in-flight | 0.369 ms | **0.388 ms / 0.858 ms** | **2,471 msg/s** |
| NATS 2.12 JetStream (default) | 1-in-flight | **0.249 ms** | 0.568 ms / 0.896 ms | 1,734 msg/s |
| RabbitMQ 4 Classic Durable Queue | 1-in-flight | 0.588 ms | 0.964 ms / 1.442 ms | 1,007 msg/s |
| **zromessage Tier 1 WAL (`--no-wal-sync`)** | 8 parallel | 0.713 ms | **1.448 ms / 2.535 ms** | 5,028 msg/s |
| NATS 2.12 JetStream (default) | 8 parallel | **0.614 ms** | 1.472 ms / 3.617 ms | **5,192 msg/s** |
| RabbitMQ 4 Classic Durable Queue | 8 parallel | 1.270 ms | 2.301 ms / 4.758 ms | 3,217 msg/s |

#### Ephemeral (In-Memory, Non-Durable)

| Broker (Docker Container) | Concurrency | End-to-End (p50 / p99) | Throughput |
| :--- | :---: | :---: | :---: |
| **zromessage Tier 0 Ephemeral** | 1-in-flight | 0.474 ms / **0.804 ms** | 2,019 msg/s |
| NATS 2.12 Core | 1-in-flight | **0.416 ms** / 0.872 ms | **2,240 msg/s** |
| **zromessage Tier 0 Ephemeral** | 8 parallel | 0.804 ms / **1.183 ms** | 9,651 msg/s |
| NATS 2.12 Core | 8 parallel | **0.715 ms** / 1.680 ms | **10,730 msg/s** |

> **Docker Tuning Tip:** Default Docker seccomp blocks `io_uring` (causing `zrod` to fall back to POSIX `poll`) and bridge `-p` adds `docker-proxy` NAT overhead (~0.3–0.4 ms/hop). For sub-100 µs latency in Docker, run with `--network host` and allow `io_uring` syscalls in your seccomp profile.

---

### 2. Native Bare-Metal Linux `io_uring` Benchmark (`zro-bench`)

Running natively on Linux with `io_uring` enabled (bypassing Docker NAT and seccomp):

| Mode (`zro-bench trade-rt --count 2000`) | Publish Confirm (p50) | End-to-End (p50 / p99) | Throughput |
| :--- | :---: | :---: | :---: |
| **Tier 0 Ephemeral** (1-in-flight) | – | **19.8 µs / 36.1 µs** | **44,674 msg/s** |
| **Tier 0 Ephemeral** (8 parallel) | – | **75.1 µs / 106.8 µs** | **103,912 msg/s** |
| **Tier 1 WAL default** (1-in-flight) | **0.046 ms** | **73.6 µs / 134.9 µs** | **12,533 msg/s** |
| **Tier 1 WAL default** (8 parallel) | **0.099 ms** | **161.8 µs / 208.3 µs** | **47,031 msg/s** |
| **Tier 1 WAL `sync:always`** (1-in-flight) | **0.861 ms** | **1.31 ms / 1.78 ms** | **754 msg/s** |
| **Tier 1 WAL `sync:always`** (8 parallel Group Commit) | **0.552 ms** | **1.37 ms / 2.13 ms** | **5,774 msg/s** |
| **Tier 2 3-Node Quorum `RF=3`** (default) | **0.103 ms** | **164.0 µs / 257.9 µs** | **5,689 msg/s** |
| **Tier 2 3-Node Quorum `RF=3`** (`sync:always`, 1-in-flight) | 2.341 ms | 4.06 ms / 5.32 ms | 245 msg/s |

#### Microbenchmarks (`criterion`) & Open-Loop TCP

| Component / Test | Result |
| :--- | :--- |
| `zro-proto` decode / encode ephemeral 128B | **~10 ns** / **~14.5 ns** |
| `zro-proto` decode durable + hardware CRC32C 128B | **~37.6 ns** |
| `zro-mem` 4 KiB slab acquire + zero-on-drop | **1.87 ns** (~534M ops/s) |
| `zro-mem` wait-free `SpscRing` push + pop | **2.45 ns** (~408M ops/s) |
| Open-loop TCP 250k msg/s (128B, `io_uring`) | **15.98 µs** p50 / **25.50 µs** p99 / **36.51 µs** p99.9 |

**Reproduce locally:**

```bash
./target/release/zro-bench trade-rt --count 2000
./target/release/zro-bench tcp --shards 1 --rate 250000 --duration-secs 2 --payload-bytes 128
./target/release/zro-bench cluster --partitions 32 --publishers 16 --messages 32000 --payload-bytes 1024 --no-wal-sync
```

---

## Quick Start

### 1. Install on Linux, macOS, or Windows (No Rust / Cargo Required!)

**Linux & macOS (one-line auto-installer, `x86_64` & `arm64`):**

```bash
# Install zrod + zroctl into /usr/local/bin (works on Linux & macOS Apple Silicon/Intel)
curl -fsSL https://raw.githubusercontent.com/zro-message/zro-message/main/install.sh | sudo sh

# Linux: install with systemd service (auto-start on boot)
curl -fsSL https://raw.githubusercontent.com/zro-message/zro-message/main/install.sh | sudo sh -s -- --systemd
sudo systemctl start zrod
```

**Windows Server / Windows 10 & 11 (PowerShell 1-line installer):**

```powershell
irm https://raw.githubusercontent.com/zro-message/zro-message/main/install.ps1 | iex
```

**Ubuntu / Debian `.deb` package:**

```bash
curl -LO https://github.com/zro-message/zro-message/releases/latest/download/zromessage_0.1.0_amd64.deb
sudo apt install ./zromessage_0.1.0_amd64.deb
sudo systemctl enable --now zrod
```

**Docker (Multi-Arch `ghcr.io` Image):**

```bash
docker run -d --name zrod \
  -p 7222:7222 -p 15672:15672 -p 9100:9100 \
  -e ZRO_UI_USER=admin -e ZRO_UI_PASSWORD="your-strong-password" \
  ghcr.io/zro-message/zrod:latest
```

**Or build from source (Rust 1.85+):**

```bash
# Run workspace tests & strict linter
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build optimized release binaries (zrod, zroctl, zro-bench)
cargo build --release -p zrod -p zroctl -p zro-bench
```

### 2. Run Single-Node with Web Console, Conflation, WORM Audit & Gateways

```bash
ZRO_UI_USER=admin ZRO_UI_PASSWORD="change-me" \
./target/release/zrod \
  --listen 127.0.0.1:7222 \
  --data-dir ./zro-data \
  --ui-listen 127.0.0.1:15672 \
  --metrics-listen 127.0.0.1:9100 \
  --nats-listen 127.0.0.1:4222 \
  --mqtt-listen 127.0.0.1:1883 \
  --conflate-pattern "md.tick.>" \
  --retain-pattern "audit.>"
```

Open **`http://127.0.0.1:15672`** to inspect live metrics, subjects, message queues, interactive Consume & ACK, Geo-Replication status, and WORM **Audit Replay** (`from_ts..to_ts`).

### 3. Run with Docker Compose

```bash
ZRO_UI_USER=admin ZRO_UI_PASSWORD="your-strong-password" docker compose up -d --build
# Web Management Console: http://localhost:15672
```

### 4. Run a 3-Node Multi-Raft Quorum Cluster (`RF=3`)

```bash
PEERS="1=127.0.0.1:7221=127.0.0.1:8221,2=127.0.0.1:7222=127.0.0.1:8222,3=127.0.0.1:7223=127.0.0.1:8223"

./target/release/zrod --listen 127.0.0.1:7221 --data-dir ./data-1 --node-id 1 --peers "$PEERS" --raft-secret "cluster-key"
./target/release/zrod --listen 127.0.0.1:7222 --data-dir ./data-2 --node-id 2 --peers "$PEERS" --raft-secret "cluster-key"
./target/release/zrod --listen 127.0.0.1:7223 --data-dir ./data-3 --node-id 3 --peers "$PEERS" --raft-secret "cluster-key"
```

### 5. Enable Async Geo-Replication (Multi-Region Mirroring)

Keep local execution `< 1 ms` in Region A while asynchronously mirroring selected subjects to Region B with `UUIDv7` preservation and automatic anti-loop:

```bash
# Region A (cluster-id 1) -> mirrors exec.> and audit.> to Region B (cluster-id 2)
./target/release/zrod \
  --listen 0.0.0.0:7222 \
  --data-dir ./data-region-a \
  --cluster-id 1 \
  --mirror-target "region-b.internal:7222" \
  --mirror-target-cluster-id 2 \
  --mirror-pattern "exec.>" \
  --mirror-pattern "audit.>"
```

### 6. Use the Rust SDK (`zro-client`)

```rust
use std::time::Duration;
use zro_client::{PublishOptions, UpdateOptions, ZroClient};

let mut client = ZroClient::connect("127.0.0.1:7222")?;

// Durable 1-to-1 publish delayed by 5 seconds (returns client-generated UUIDv7)
let opts = PublishOptions::one_to_one()
    .with_delay(Duration::from_secs(5))
    .with_crc(true);
let (msg_id, _wal_seq) = client.publish_durable("orders.created", b"order-1001", opts)?;

// Mutate payload/schedule or cancel before delivery using the same UUIDv7
client.update("orders.created", msg_id, UpdateOptions::new().with_payload(b"order-1001-v2"))?;
client.cancel("orders.created", msg_id)?;
```

### 7. Admin CLI (`zroctl`)

```bash
# Check connectivity & live Raft topology
./target/release/zroctl --addr 127.0.0.1:7222 ping
./target/release/zroctl --addr 127.0.0.1:7222 cluster-status

# Stream messages (auto-ACKs durable messages)
./target/release/zroctl --addr 127.0.0.1:7222 sub --pattern "orders.*" --count 0

# Publish a delayed message capped to at most 3 consumers
./target/release/zroctl --addr 127.0.0.1:7222 pub \
  --subject orders.created \
  --payload "order-1001" \
  --max-consumers 3 \
  --delay-ms 5000

# Update or cancel a pending/scheduled message by its UUIDv7
./target/release/zroctl --addr 127.0.0.1:7222 update --subject orders.created --uuid <UUIDv7> --payload "order-1001-v2" --delay-ms 1000
./target/release/zroctl --addr 127.0.0.1:7222 cancel --subject orders.created --uuid <UUIDv7>
```

---

## Official SDKs

| Language / Runtime | Repository | Install |
| :--- | :--- | :--- |
| **Rust** | [`zro-client`](crates/zro-client) *(in this repo)* | Cargo workspace / path |
| **Go** | [`zro-message/zro-message-go`](https://github.com/zro-message/zro-message-go) | `go get github.com/zro-message/zro-message-go` |
| **JavaScript / TypeScript (Node.js & Bun)** | [`zro-message/zro-message-js`](https://github.com/zro-message/zro-message-js) | `npm i @zro-message/client` / `bun add @zro-message/client` |
| **PHP / Laravel** *(drop-in `laravel-queue-rabbitmq` compat)* | [`zro-message/zro-message-laravel`](https://github.com/zro-message/zro-message-laravel) | `composer require zro-message/zro-message-laravel` |
| **Java 17+** | [`zro-message/zro-message-java`](https://github.com/zro-message/zro-message-java) | `io.github.zro-message:zro-message-java:0.1.0` (Maven Central) |

---

## Workspace Layout

| Crate / Binary | Responsibility |
| :--- | :--- |
| `crates/zro-proto` | Zero-copy `ZROv1` 48B framing, hardware CRC32C, `UUIDv7`, `PUB_BATCH`, TLV `ExtHeader`s (`OriginClusterId`, `ChunkMeta`), chunk planner |
| `crates/zro-mem` | 4 KiB-aligned slab allocator (`SlabPool`, `IoBuf`/`IoBufMut`), `CachePadded`, wait-free `SpscRing`, `ShardMesh` |
| `crates/zro-storage` | `O_DIRECT` segmented WAL, Adaptive Group Commit, `SIGKILL` crash recovery, WAL GC, circular `SpillRing`, WORM `StreamArchive` |
| `crates/zro-router` | Wildcard matcher & RBAC subsumption, `O(1)` `CompiledRoute`, 4-level `TimingWheel`, Conflation + LVC, `Cancel`/`Update`/`ACK`/`NACK`/`DLQ` |
| `crates/zro-cluster` | Fixed-K Sharded Multi-Raft (Pre-Vote, Leader Lease, pipelined replication, `RaftStore`, snapshot compaction, dynamic membership) |
| `crates/zro-telemetry` | Zero-lock per-shard counters and HTTP Prometheus `/metrics` & `/healthz` server |
| `crates/zro-security` | Constant-time auth, brute-force rate limiter, wildcard RBAC, global multi-tenant quotas, TLS 1.3 (`rustls`) |
| `crates/zro-runtime` | Thread-per-Core Linux `io_uring`, Windows IOCP and POSIX `poll` reactors, WAL/Raft recovery, batched ACK replicator, WORM archive worker |
| `crates/zro-client` | Native Rust SDK (`ZroClient` TCP/TLS 1.3 and `ZroClusterClient` 1-hop smart leader routing) |
| `crates/zro-gateway` | Web Management Console (`:15672`), Async Geo-Replication `MirrorWorker`, NATS Text (`:4222`), and MQTT 3.1.1 (`:1883`) gateways |
| `crates/zro-bench` | Open-loop benchmark suite (pipeline, TCP, durable WAL, 3-node quorum, 2-hop request/worker) |
| `bin/zrod` & `bin/zroctl` | Broker daemon and admin CLI |

---

## License

Apache-2.0
