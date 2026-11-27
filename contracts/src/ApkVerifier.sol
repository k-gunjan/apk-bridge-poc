// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {BlsAggSigVerifier} from "./BlsAggSigVerifier.sol";
import {IApkVerifier} from "./IApkVerifier.sol";
import {Apk, Installed} from "./apk/Apk.sol";
import {Kzg} from "./apk/pcs/Kzg.sol";

/// APK-381 verifier: BLS12-381 keys, proofs over BW6-767. It holds the KZG verifier key and the signature verifier,
/// both fixed at construction; a verifier for another key or domain size is a new deployment.
///
/// The signature check lives in its own contract, `sigVerifier`, so that this one stays under the code-size limit.
contract ApkVerifier is IApkVerifier {
    BlsAggSigVerifier public immutable sigVerifier;

    bytes private verifierKey;

    constructor(bytes memory vk, BlsAggSigVerifier sigVerifier_) {
        require(address(sigVerifier_).code.length != 0, "ApkVerifier: no sig verifier");
        Kzg.decodeVk(vk);
        verifierKey = vk;
        sigVerifier = sigVerifier_;
    }

    function checkKeysetCommitment(bytes calldata keysetCommitment) external view returns (bool) {
        return Apk.checkKeysetCommitment(keysetCommitment);
    }

    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return sigVerifier.verifyAggSig(message, apkG1, apkG2, asigG1);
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
