# syntax=docker/dockerfile:1.7

FROM rust:1.100.1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS builder

RUN apt-get update \
    && apt-get install --yes --no-install-recommends clang cmake ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /source
COPY . .
RUN cargo build --release --locked -p phantom-http --example quic-interop-client

FROM martenseemann/quic-network-simulator-endpoint@sha256:3b2b9e6fa317da238c8140a7b6d2bf8d4d45a8464b873eecac3ff2a32520b71a

WORKDIR /phantom
COPY --from=builder /source/target/release/examples/quic-interop-client /usr/local/bin/
COPY scripts/conformance/quic-interop/run_endpoint.sh ./run_endpoint.sh
RUN chmod 0755 ./run_endpoint.sh

ENTRYPOINT ["./run_endpoint.sh"]
