// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// Read access to the latest BEEFY head a `BeefyClient` has verified.
interface IBeefyClient {
    /// The latest verified MMR root and the block it commits to. (0, 0x0) before the first submission.
    function beefyHead() external view returns (uint32 blockNumber, bytes32 mmrRoot);

    /// The validator set that signs now: its id and the keccak256 of its keyset commitment. (0, 0x0) before one is set.
    function currentKeysetCommitment() external view returns (uint64 setId, bytes32 keysetCommitmentHash);
}
