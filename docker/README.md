# Docker

- [`Dockerfile`](Dockerfile): three images. `network`: the polkadot node built with
  `bls-beefy-experimental,fast-runtime` from the pinned polkadot-sdk commit, `gen-chainspec` and the network
  scripts. `relayer`: `apk-relayer`, `rust-light-client` and `start-relayer.sh`. `contracts`: Foundry and the
  compiled contracts; runs `contracts/script/apk.sh`, or anvil. The build context is this repository.
- [`compose.yml`](compose.yml): the network (5 validators + a full node), a one-shot `setup` service that writes the
  setup file to a shared volume, the light client and the relayer. Profile `evm`: `relayer-evm`, the
  relayer against the BeefyClient and sink `relayer/.env` names (Passeo Asset Hub); no anvil. Profile `anvil`: `anvil`
  and `relayer-anvil`, the same relayer with its sink set to anvil. Profile `tools`: `contracts` (with anvil).
  `up` with no service names also starts the light client and its relayer; name `relayer-evm` or `relayer-anvil`
  to start only that relayer and what it depends on.
- [`network-entrypoint.sh`](network-entrypoint.sh): starts the network, marks the container healthy once BEEFY
  finalizes, follows the full node's log, and stops the nodes on SIGTERM/SIGINT.

How to build and run: the root [README](../README.md#build-and-run-with-docker).
