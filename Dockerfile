# syntax=docker/dockerfile:1.7

FROM rust:1.89-slim-bookworm AS builder
WORKDIR /src

# Copy full workspace and build optimized release binaries
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bin ./bin

RUN cargo build --release --locked -p zrod -p zroctl \
    && strip /src/target/release/zrod /src/target/release/zroctl

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/zro --shell /usr/sbin/nologin zro \
    && mkdir -p /var/lib/zro \
    && chown -R zro:zro /var/lib/zro

COPY --from=builder /src/target/release/zrod /usr/local/bin/zrod
COPY --from=builder /src/target/release/zroctl /usr/local/bin/zroctl

USER zro
WORKDIR /var/lib/zro
VOLUME ["/var/lib/zro"]

# 7222: ZROv1 native | 7443: TLS 1.3 | 15672: Web Management UI | 9100: Prometheus/Healthz
# 4222: NATS Gateway | 1883: MQTT 3.1.1 Gateway | 8222: Multi-Raft peer port
EXPOSE 7222 7443 15672 9100 4222 1883 8222

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/zroctl", "--addr", "127.0.0.1:7222", "ping"]

ENTRYPOINT ["/usr/local/bin/zrod"]
CMD [ \
  "--listen", "0.0.0.0:7222", \
  "--data-dir", "/var/lib/zro", \
  "--metrics-listen", "0.0.0.0:9100", \
  "--ui-listen", "0.0.0.0:15672", \
  "--no-pin" \
]
