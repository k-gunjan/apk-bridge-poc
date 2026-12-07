// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// The aggregate signature check, as `IApkVerifier.verifyAggSig`: `BlsAggSigVerifier`, with the EIP-2537 precompiles, or
/// `PassetHubBlsAggSigVerifier`, without them.
interface IBlsAggSigVerifier {
    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool);
}
