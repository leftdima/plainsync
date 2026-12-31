# syntax=docker/dockerfile:1

# Multi-stage cross-compilation build for linux/amd64 and linux/arm64 (4K and 16K memory pages).
# Runs Rust natively on $BUILDPLATFORM (no QEMU needed) and bundles SQLite via rusqlite.
# Builder and distroless runtime both track Debian 12 (bookworm) for matching glibc.
FROM --platform=$BUILDPLATFORM rust:1-slim-bookworm AS builder

ARG BUILDARCH
ARG TARGETARCH

WORKDIR /src

RUN set -eu; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
        case "$TARGETARCH" in \
            amd64) \
                apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross && rm -rf /var/lib/apt/lists/*; \
                rustup target add x86_64-unknown-linux-gnu ;; \
            arm64) \
                apt-get update && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross && rm -rf /var/lib/apt/lists/*; \
                rustup target add aarch64-unknown-linux-gnu ;; \
            *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
        esac; \
    fi

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN set -eu; \
    mkdir -p /out; \
    if [ "$TARGETARCH" = "arm64" ]; then \
        export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=65536"; \
    fi; \
    if [ "$TARGETARCH" = "$BUILDARCH" ]; then \
        cargo build --release --locked -j 2; \
        cp target/release/plainsync /out/plainsync; \
    elif [ "$TARGETARCH" = "amd64" ]; then \
        export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
        cargo build --release --locked --target x86_64-unknown-linux-gnu -j 2; \
        cp target/x86_64-unknown-linux-gnu/release/plainsync /out/plainsync; \
    elif [ "$TARGETARCH" = "arm64" ]; then \
        export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
        cargo build --release --locked --target aarch64-unknown-linux-gnu -j 2; \
        cp target/aarch64-unknown-linux-gnu/release/plainsync /out/plainsync; \
    else \
        echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1; \
    fi

FROM gcr.io/distroless/cc-debian12 AS runtime

COPY --from=builder /out/plainsync /usr/local/bin/plainsync

ENV PLAINSYNC_CONFIG=/config/config.toml \
    MALLOC_ARENA_MAX=2 \
    TOKIO_WORKER_THREADS=2

EXPOSE 8787

# Exec-form healthcheck using the built-in subcommand (distroless has no shell or curl).
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["/usr/local/bin/plainsync", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/plainsync"]
CMD ["serve"]
