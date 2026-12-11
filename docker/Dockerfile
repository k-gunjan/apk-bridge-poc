# SPDX-License-Identifier: Apache-2.0
#
# Images for the APK bridge PoC. The build context is this repository; everything is compiled
# inside the build, so the host needs only Docker.
#
# Targets:
#   relayer   the apk-relayer binary and the rust-light-client example
#   network   the polkadot node (bls-beefy-experimental, fast-runtime), gen-chainspec and the
#             network scripts; starts 5 validators and a full node
#   contracts Foundry (forge, cast, anvil) and the contracts, compiled; runs contracts/script/apk.sh, or anvil
#
# The node is polkadot-sdk PR #11149 (branch skalman--enable-bls-beefy-on-westend) at commit
# a2a2e8216, the commit the relayer's and gen-chainspec's Cargo.lock pin for their polkadot-sdk
# crates. Its build fetches that one commit, compiles the node and keeps only the three binaries:
# the sources and the build directory are deleted in the same step, so neither the image nor the
# build cache holds them.
#
# Built through docker/compose.yml; see the README.

ARG RUST_IMAGE=rust:1.96.1-bookworm
ARG RUNTIME_IMAGE=debian:bookworm-slim
ARG FOUNDRY_IMAGE=ghcr.io/foundry-rs/foundry:v1.8.7

# The cargo registry and git caches are mounted with sharing=locked: cargo's own lock lives in
# CARGO_HOME, outside the mounts, so stages running at the same time must not write them together.
# The node build has its own caches, so it does not wait for the others.

# --------------------------------------------------------------------------------- toolchain
FROM ${RUST_IMAGE} AS toolchain
RUN apt-get update \
	&& apt-get install -y --no-install-recommends clang libclang-dev protobuf-compiler \
	&& rm -rf /var/lib/apt/lists/* \
	&& rustup target add wasm32-unknown-unknown \
	&& rustup component add rust-src
WORKDIR /src

# ------------------------------------------------------------------------ relayer + light client
# polkadot-sdk crates come from git (relayer/Cargo.lock).
FROM toolchain AS relayer-build
ARG TARGETARCH
COPY relayer relayer
WORKDIR /src/relayer
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
	--mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
	--mount=type=cache,id=relayer-target-${TARGETARCH},target=/src/relayer/target \
	cargo build --locked --release --bin apk-relayer --example rust-light-client \
	&& mkdir -p /out \
	&& cp target/release/apk-relayer target/release/examples/rust-light-client /out/

# ---------------------------------------------------------------------------------- gen-chainspec
# sp-core comes from git (network/gen-chainspec/Cargo.lock).
FROM toolchain AS gen-chainspec-build
ARG TARGETARCH
COPY network/gen-chainspec network/gen-chainspec
WORKDIR /src/network/gen-chainspec
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
	--mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
	--mount=type=cache,id=gen-chainspec-target-${TARGETARCH},target=/src/network/gen-chainspec/target \
	cargo build --locked --release \
	&& mkdir -p /out \
	&& cp target/release/gen-chainspec /out/

# ------------------------------------------------------------------------------- polkadot node
FROM toolchain AS polkadot-build
ARG POLKADOT_SDK_URL=https://github.com/paritytech/polkadot-sdk
ARG POLKADOT_SDK_COMMIT=a2a2e8216e1f8f0df9916c1948158daaedc2f413
RUN --mount=type=cache,id=polkadot-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
	--mount=type=cache,id=polkadot-cargo-git,target=/usr/local/cargo/git,sharing=locked \
	git init -q polkadot-sdk \
	&& git -C polkadot-sdk fetch -q --depth 1 "$POLKADOT_SDK_URL" "$POLKADOT_SDK_COMMIT" \
	&& git -C polkadot-sdk checkout -q FETCH_HEAD \
	&& cd polkadot-sdk \
	&& cargo build --locked --release -p polkadot --features bls-beefy-experimental,fast-runtime \
	&& mkdir -p /out \
	&& cp target/release/polkadot target/release/polkadot-prepare-worker \
		target/release/polkadot-execute-worker /out/ \
	&& cd /src \
	&& rm -rf polkadot-sdk

# ------------------------------------------------------------------------------------ relayer
FROM ${RUNTIME_IMAGE} AS relayer
RUN apt-get update \
	&& apt-get install -y --no-install-recommends ca-certificates \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=relayer-build /out/ /usr/local/bin/
COPY relayer/start-relayer.sh /usr/local/bin/
WORKDIR /state
ENTRYPOINT ["apk-relayer"]

# ------------------------------------------------------------------------------------ network
FROM ${RUNTIME_IMAGE} AS network
RUN apt-get update \
	&& apt-get install -y --no-install-recommends bash ca-certificates curl python3 \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=polkadot-build /out/ /usr/local/bin/
COPY --from=gen-chainspec-build /out/gen-chainspec /usr/local/bin/
COPY network/*.sh /opt/apk-bridge-poc/network/
COPY --chmod=755 docker/network-entrypoint.sh /usr/local/bin/
ENV POLKADOT_BIN=/usr/local/bin/polkadot \
	GEN_CHAINSPEC_BIN=/usr/local/bin/gen-chainspec
WORKDIR /opt/apk-bridge-poc
ENTRYPOINT ["network-entrypoint.sh"]

# ---------------------------------------------------------------------------------- contracts
# Foundry's own image, for its binaries only (built against an older glibc than bookworm's).
FROM ${FOUNDRY_IMAGE} AS foundry

FROM ${RUNTIME_IMAGE} AS contracts
RUN apt-get update \
	&& apt-get install -y --no-install-recommends bash ca-certificates jq \
	&& rm -rf /var/lib/apt/lists/*
COPY --from=foundry /usr/local/bin/forge /usr/local/bin/cast /usr/local/bin/anvil /usr/local/bin/
COPY contracts /opt/apk-bridge-poc/contracts
WORKDIR /opt/apk-bridge-poc/contracts
# Compiled here, with solc fetched once, so a run only compiles what a mounted file changed.
RUN forge build
ENTRYPOINT ["script/apk.sh"]
