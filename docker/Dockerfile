# SPDX-License-Identifier: Apache-2.0
#
# Images for the APK bridge PoC. The build context is the PARENT of this repository, because the
# polkadot node comes from the polkadot-sdk checkout next to it: compiled from its sources, or
# copied from its target/release/ (see POLKADOT_SOURCE):
#
#   <context>/apk-bridge-poc   this repository
#   <context>/polkadot-sdk     polkadot-sdk PR #11149 (rev a2a2e8216)
#
# The relayer and gen-chainspec do not use the checkout: cargo fetches their polkadot-sdk crates
# (sp-core, sp-consensus-beefy) from git, at the commit pinned in their Cargo.lock files.
#
# Targets:
#   relayer   the apk-relayer binary and the rust-light-client example
#   network   the polkadot node (bls-beefy-experimental, fast-runtime), gen-chainspec and the
#             network scripts; starts 5 validators and a full node
#
# POLKADOT_SOURCE picks where the node binary comes from:
#   build      compile it here (the default; 13 min on 12 cores, ~15 GB of build cache)
#   prebuilt   copy polkadot, polkadot-prepare-worker and polkadot-execute-worker from
#              polkadot-sdk/target/release/ (a Linux build for this platform, same features)
#
# Usually built through docker/compose.yml; see the README.

ARG POLKADOT_SOURCE=build
ARG RUST_IMAGE=rust:1.96.1-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim

# --------------------------------------------------------------------------------- toolchain
FROM ${RUST_IMAGE} AS toolchain
RUN apt-get update \
	&& apt-get install -y --no-install-recommends clang libclang-dev protobuf-compiler \
	&& rm -rf /var/lib/apt/lists/* \
	&& rustup target add wasm32-unknown-unknown \
	&& rustup component add rust-src
WORKDIR /src

# ------------------------------------------------------------------------ relayer + light client
# polkadot-sdk crates come from git (relayer/Cargo.lock), not from the copied checkout.
FROM toolchain AS relayer-build
COPY polkadot-sdk polkadot-sdk
COPY apk-bridge-poc/relayer apk-bridge-poc/relayer
WORKDIR /src/apk-bridge-poc/relayer
RUN --mount=type=cache,target=/usr/local/cargo/registry \
	--mount=type=cache,target=/usr/local/cargo/git \
	--mount=type=cache,target=/src/apk-bridge-poc/relayer/target \
	cargo build --locked --release --bin apk-relayer --example rust-light-client \
	&& mkdir -p /out \
	&& cp target/release/apk-relayer target/release/examples/rust-light-client /out/

# ---------------------------------------------------------------------------------- gen-chainspec
# sp-core comes from git (network/gen-chainspec/Cargo.lock), not from the copied checkout.
FROM toolchain AS gen-chainspec-build
COPY polkadot-sdk polkadot-sdk
COPY apk-bridge-poc/network/gen-chainspec apk-bridge-poc/network/gen-chainspec
WORKDIR /src/apk-bridge-poc/network/gen-chainspec
RUN --mount=type=cache,target=/usr/local/cargo/registry \
	--mount=type=cache,target=/usr/local/cargo/git \
	--mount=type=cache,target=/src/apk-bridge-poc/network/gen-chainspec/target \
	cargo build --locked --release \
	&& mkdir -p /out \
	&& cp target/release/gen-chainspec /out/

# ------------------------------------------------------------------------------- polkadot node
# POLKADOT_SOURCE=build: compile the node from the checkout's sources.
FROM toolchain AS polkadot-build
COPY polkadot-sdk polkadot-sdk
WORKDIR /src/polkadot-sdk
RUN --mount=type=cache,target=/usr/local/cargo/registry \
	--mount=type=cache,target=/usr/local/cargo/git \
	--mount=type=cache,target=/src/polkadot-sdk/target \
	cargo build --locked --release -p polkadot --features bls-beefy-experimental,fast-runtime \
	&& mkdir -p /out \
	&& cp target/release/polkadot target/release/polkadot-prepare-worker \
		target/release/polkadot-execute-worker /out/

# POLKADOT_SOURCE=prebuilt: copy the node binaries already built in the checkout.
FROM ${RUNTIME_IMAGE} AS polkadot-prebuilt
COPY polkadot-sdk/target/release/polkadot \
	polkadot-sdk/target/release/polkadot-prepare-worker \
	polkadot-sdk/target/release/polkadot-execute-worker /out/

# Only the stage named here is built.
FROM polkadot-${POLKADOT_SOURCE} AS polkadot

# ------------------------------------------------------------------------------------ relayer
FROM ${RUNTIME_IMAGE} AS relayer
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=relayer-build /out/ /usr/local/bin/
WORKDIR /state
ENTRYPOINT ["apk-relayer"]

# ------------------------------------------------------------------------------------ network
FROM ${RUNTIME_IMAGE} AS network
RUN apt-get update \
	&& apt-get install -y --no-install-recommends bash ca-certificates curl python3 \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=polkadot /out/ /usr/local/bin/
COPY --from=gen-chainspec-build /out/gen-chainspec /usr/local/bin/
COPY apk-bridge-poc/network/*.sh /opt/apk-bridge-poc/network/
COPY --chmod=755 apk-bridge-poc/docker/network-entrypoint.sh /usr/local/bin/
ENV POLKADOT_BIN=/usr/local/bin/polkadot \
	GEN_CHAINSPEC_BIN=/usr/local/bin/gen-chainspec
WORKDIR /opt/apk-bridge-poc
ENTRYPOINT ["network-entrypoint.sh"]
