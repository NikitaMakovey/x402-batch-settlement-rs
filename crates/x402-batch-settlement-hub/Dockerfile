# x402-hub: batch-settlement seller + facilitator.
#   docker build -f crates/x402-batch-settlement-hub/Dockerfile -t x402-batch-settlement-hub:local .
# Build context: the workspace root (see .dockerignore).

# Base images pinned by digest (tag kept for readers; `docker buildx imagetools
# inspect <tag>` shows the current digest when bumping).
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
# rust-toolchain.toml pins the same release as the image; keep rustup offline.
ENV RUSTUP_TOOLCHAIN=1.100.1 CARGO_TERM_COLOR=never
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p x402-batch-settlement-hub --bin x402-hub \
 && install -m 0755 target/release/x402-hub /usr/local/bin/x402-hub

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10402 --no-create-home --shell /usr/sbin/nologin hub
COPY --from=build /usr/local/bin/x402-hub /usr/local/bin/x402-hub
USER hub
ENV HUB_LISTEN_ADDR=0.0.0.0:8402 HUB_ADMIN_ADDR=0.0.0.0:8403 RUST_LOG=info
EXPOSE 8402 8403
# `x402-hub healthcheck` probes /readyz on loopback (no curl in the image).
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=12 CMD ["/usr/local/bin/x402-hub", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/x402-hub"]
