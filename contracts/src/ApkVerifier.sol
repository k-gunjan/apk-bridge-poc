// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Bls12381} from "./Bls12381.sol";
import {IApkVerifier} from "./IApkVerifier.sol";
import {Apk, Installed} from "./apk/Apk.sol";
import {Kzg} from "./apk/pcs/Kzg.sol";

/// APK-381 verifier: BLS12-381 keys, proofs over BW6-767. It holds the KZG verifier key and no other state. The
/// key is fixed at construction; a verifier for another key or domain size is a new deployment.
contract ApkVerifier is IApkVerifier {
    /// DST ‖ len(DST) for w3f-bls TinyBLS381 (DST = 0x01).
    bytes internal constant H_DST_PRIME = hex"0101";
    bytes internal constant MESSAGE_PREFIX = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    bytes private verifierKey;

    /// `vk` is g1 ‖ g2 ‖ tau·g2, each 192 bytes. Reverts if a point is malformed or off its curve.
    constructor(bytes memory vk) {
        Kzg.decodeVk(vk);
        verifierKey = vk;
    }

    function checkKeysetCommitment(bytes calldata keysetCommitment) external view returns (bool) {
        return Apk.checkKeysetCommitment(keysetCommitment);
    }

    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return Bls12381.verifyAggSig(H_DST_PRIME, MESSAGE_PREFIX, message, apkG1, apkG2, asigG1);
    }

    function verifyAggKey(
        bytes calldata keysetCommitment,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external view returns (bool) {
        Installed memory s = Apk.prepare(verifierKey, keysetCommitment);
        return Apk.verifySimple(s, apkG1, bitmask, proof);
    }
}
