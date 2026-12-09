# syntax=docker/dockerfile:1
#
# Limen gateway image.
#
# Two stages: a full Rust toolchain to compile, and a minimal Debian runtime that
# carries no compiler. The binary links rustls rather than OpenSSL, so the
# runtime stage needs nothing beyond CA roots.
#
# The builder tag tracks the toolchain this workspace is developed against. Pin
# it to a digest in a locked-down environment.

FROM rust:1.100-bookworm AS builder
WORKDIR /src

# Provenance stamped into `/v1/version`. Pass them from CI so a running
# container can name the commit it was built from; local builds leave them
# unset and the binary reports `unknown` rather than guessing.
ARG LIMEN_GIT_SHA=unknown
ARG LIMEN_BUILD_TIME=unknown
ENV LIMEN_GIT_SHA=${LIMEN_GIT_SHA} \
    LIMEN_BUILD_TIME=${LIMEN_BUILD_TIME}

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY examples ./examples

# The `target` cache mount is why this stays fast on rebuild: a source change
# invalidates the COPY layers and re-runs cargo, but the dependency artifacts
# survive in the mount, so only the crates that changed recompile. The binary is
# copied out inside the same RUN because cache mounts are not part of the image.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p limen-gateway \
    && cp target/release/limen-gateway /usr/local/bin/limen

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin limen

COPY --from=builder /usr/local/bin/limen /usr/local/bin/limen
COPY examples/config.json /etc/limen/config.json

# Defaults that make the container behave like a server rather than a demo:
# listen on all interfaces, JSON logs for the collector, auth required. The token
# comes from the environment at runtime; a container started without
# LIMEN_AUTH_TOKENS refuses to boot instead of serving anonymously.
ENV LIMEN_LISTEN=0.0.0.0:8080 \
    LIMEN_LOG_FORMAT=json \
    LIMEN_LOG_LEVEL=info \
    LIMEN_REQUIRE_AUTH=true

USER limen
EXPOSE 8080

# The binary probes itself: no curl, no shell needed in the runtime image.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/limen", "healthcheck", "--url", "http://127.0.0.1:8080/readyz"]

ENTRYPOINT ["/usr/local/bin/limen", "serve", "--config", "/etc/limen/config.json"]
