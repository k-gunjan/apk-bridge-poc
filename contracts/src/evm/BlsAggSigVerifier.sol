// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Bls12381} from "./Bls12381.sol";
import {IBlsAggSigVerifier} from "../core/IBlsAggSigVerifier.sol";

/// Aggregate BLS12-381 signature check for BEEFY, with the w3f-bls TinyBLS381 hash to G1.
contract BlsAggSigVerifier is IBlsAggSigVerifier {
    /// DST ‖ len(DST) for w3f-bls TinyBLS381 (DST = 0x01).
    bytes internal constant H_DST_PRIME = hex"0101";
    bytes internal constant MESSAGE_PREFIX = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    /// As `IApkVerifier.verifyAggSig`.
    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return Bls12381.verifyAggSig(H_DST_PRIME, MESSAGE_PREFIX, message, apkG1, apkG2, asigG1);
    }
}
