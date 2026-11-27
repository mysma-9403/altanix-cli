FROM rust:1.85-bookworm AS builder

WORKDIR /usr/src/altanix
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 altanix

COPY --from=builder /usr/src/altanix/target/release/altanix /usr/local/bin/altanix

USER altanix
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/altanix"]
CMD ["mcp"]
