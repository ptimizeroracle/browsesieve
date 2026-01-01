# syntax=docker/dockerfile:1.7

# Stage 1: Reproducible locked Rust 1.85 release build (zero unsafe, zero ML/TLS deps)
FROM rust:1.85-bookworm AS builder

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked \
    && test -f /build/target/release/browsesieve

# Stage 2: Minimal distroless non-root runtime (<30 MB target, UID 65532)
FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="browsesieve" \
      org.opencontainers.image.description="Deterministic dual-chokepoint Same-Origin Policy & egress firewall for browser agents" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chmod=0555 /build/target/release/browsesieve /usr/local/bin/browsesieve

USER 65532:65532

EXPOSE 8888 9222

ENTRYPOINT ["/usr/local/bin/browsesieve"]
CMD ["run", "--egress-listen", "0.0.0.0:8888", "--cdp-listen", "0.0.0.0:9222", "--upstream-cdp", "http://127.0.0.1:9223", "--cdp-public-host", "browsesieve:9222", "--profile", "playwright", "--log-format", "jsonl"]
