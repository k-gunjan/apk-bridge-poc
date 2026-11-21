// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Bls12381} from "./Bls12381.sol";
import {IBlsAggregateVerifier} from "./IBlsAggregateVerifier.sol";

/// Aggregate BLS signatures of BEEFY validators (w3f-bls 0.1.9, TinyBLS381)
contract BlsAggregate is IBlsAggregateVerifier {
    bytes internal constant H_DST_PRIME = hex"0101";
    bytes internal constant MESSAGE_PREFIX = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    function verifyAggregate(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return Bls12381.verifyAggregate(H_DST_PRIME, MESSAGE_PREFIX, message, apkG1, apkG2, asigG1);
    }
}
