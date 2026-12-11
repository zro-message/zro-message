# Baseline Benchmark Suite (NATS vs RabbitMQ vs zromessage)

Stack ini menyiapkan **NATS 2.10 (Core & JetStream)** dan **RabbitMQ 4.0** dengan batasan CPU (`cpuset`) dan RAM (`4 GiB`) yang setara agar seluruh pengukuran *head-to-head* adil dan dapat direproduksi.

## Menjalankan Broker Pembanding

```bash
docker compose -f deploy/bench-suite/docker-compose.yml up -d
```

- NATS client port: `localhost:4222` (monitoring: `http://localhost:8222`)
- RabbitMQ AMQP port: `localhost:5672`, Streams: `localhost:5552` (UI: `http://localhost:15672`, user/pass: `bench`/`bench`)

## Prinsip Pengukuran Adil
1. Selalu gunakan **open-loop pacer** (`zro-bench`) untuk menghindari *coordinated omission*.
2. Rekam minimal **p50, p99, p99.9, p99.99, max latency, throughput (msg/s), dan RSS RAM**.
3. Pastikan `zrod` juga di-pin ke jumlah core identik (`--shards 4`) saat dibandingkan dengan container `cpuset: "0-3"`.
