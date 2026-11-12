# Docker

- [`Dockerfile`](Dockerfile): two images. `relayer` holds `apk-relayer` and `rust-light-client`;
  `network` holds the polkadot node (built with `bls-beefy-experimental,fast-runtime`),
  `gen-chainspec` and the network scripts. The build context is this repository. The node build
  fetches polkadot-sdk at the pinned commit, compiles the node and keeps only its binaries; the
  relayer and `gen-chainspec` take their polkadot-sdk crates through git.
  [`Dockerfile.dockerignore`](Dockerfile.dockerignore) keeps the context to the sources needed.
- [`compose.yml`](compose.yml): the network (5 validators + a full node), a one-shot `setup`
  service that writes the setup file to a shared volume, the light client and the relayer.
- [`network-entrypoint.sh`](network-entrypoint.sh): starts the network, marks the container healthy
  once BEEFY finalizes, follows the full node's log, and stops the nodes on SIGTERM/SIGINT.

How to build and run: the root [README](../README.md#build-and-run-with-docker).
