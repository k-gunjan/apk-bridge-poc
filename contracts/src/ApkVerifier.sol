// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {ApkVerifierBase} from "./ApkVerifierBase.sol";
import {BlsAggSigVerifier} from "./BlsAggSigVerifier.sol";
import {G2Lines} from "./common/bw6767/G2Lines.sol";
import {BitmaskTables} from "./common/poly/BitmaskSum.sol";

/// APK-381 verifier: the APK proof check of `ApkVerifierBase`, and the signature check in its own contract,
/// `sigVerifier`, so that this one stays under the code-size limit.
contract ApkVerifier is ApkVerifierBase {
    BlsAggSigVerifier public immutable sigVerifier;

    constructor(bytes memory vkBytes, BlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_)
        ApkVerifierBase(vkBytes, g2Lines_, bitmaskTables_)
    {
        require(address(sigVerifier_).code.length != 0, "ApkVerifier: no sig verifier");
        sigVerifier = sigVerifier_;
    }

    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return sigVerifier.verifyAggSig(message, apkG1, apkG2, asigG1);
    }
}
