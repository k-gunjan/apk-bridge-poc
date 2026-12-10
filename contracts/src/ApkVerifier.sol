// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {ApkVerifierBase} from "./ApkVerifierBase.sol";
import {BlsAggSigVerifier} from "./BlsAggSigVerifier.sol";
import {G2Lines} from "./common/bw6767/G2Lines.sol";
import {BitmaskTables} from "./common/poly/BitmaskSum.sol";

/// APK-381 verifier for EVM chains with the EIP-2537 precompiles, with the signature check of `BlsAggSigVerifier`.
contract ApkVerifier is ApkVerifierBase {
    constructor(bytes memory vkBytes, BlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_)
        ApkVerifierBase(vkBytes, sigVerifier_, g2Lines_, bitmaskTables_)
    {}
}
