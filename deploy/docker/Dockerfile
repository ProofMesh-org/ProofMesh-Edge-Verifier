FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p pmev-worker && strip target/release/pmev-worker

FROM build AS tests
RUN cargo test --locked --release -p pmev-sandbox --test linux_sandbox --no-run \
    && cp "$(find target/release -type f -name 'linux_sandbox-*' -executable -print -quit)" /linux_sandbox
FROM scratch AS suite
COPY --from=tests /linux_sandbox /

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl jq zstd util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pmev-worker /usr/local/bin/
COPY deploy/docker/entry.sh deploy/docker/install-lean.sh /
RUN pmev-worker self-check
