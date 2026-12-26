# syntax=docker/dockerfile:1
# The agentctl-engine sidecar (behavioral scoring + EIP-712 signature inspection).
# From the repository root:
#
#   docker build -f crates/agentctl-engine/Dockerfile -t agentctl-engine .
#   docker run -p 127.0.0.1:8088:8088 -e AGENTCTL_ENGINE_TOKEN=... agentctl-engine
#
# The token is required: inside a container the service has to listen on every interface.

FROM rust:1.97-slim-bookworm AS build
WORKDIR /app
COPY crates/agentctl-engine/Cargo.toml crates/agentctl-engine/Cargo.lock ./
COPY crates/agentctl-engine/src src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN useradd --system --uid 1001 agentctl
COPY --from=build /app/target/release/agentctl-engine /usr/local/bin/agentctl-engine
USER agentctl

EXPOSE 8088
ENV AGENTCTL_ENGINE_HOST=0.0.0.0
ENTRYPOINT ["/usr/local/bin/agentctl-engine"]
