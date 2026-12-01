// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {BlsAggSigVerifier} from "./BlsAggSigVerifier.sol";
import {IApkVerifier} from "./IApkVerifier.sol";
import {Apk, Installed, Keyset} from "./apk/Apk.sol";
import {Kzg, VerifierKey} from "./apk/pcs/Kzg.sol";

/// APK-381 verifier: BLS12-381 keys, proofs over BW6-767. It holds the KZG verifier key and the signature verifier,
/// both fixed at construction; a verifier for another key or domain size is a new deployment.
///
/// The verifier key and each registered keyset commitment are stored decoded, so `verifyAggKey` reads them
/// instead of decoding and checking bytes on every call.
///
/// The signature check lives in its own contract, `sigVerifier`, so that this one stays under the code-size limit.
contract ApkVerifier is IApkVerifier {
    BlsAggSigVerifier public immutable sigVerifier;

    VerifierKey private vk;
    /// keccak256 of the keyset commitment's bytes => the commitment decoded, with its domain constants.
    mapping(bytes32 => Keyset) private keysets;

    constructor(bytes memory vkBytes, BlsAggSigVerifier sigVerifier_) {
        require(address(sigVerifier_).code.length != 0, "ApkVerifier: no sig verifier");
        vk = Kzg.decodeVk(vkBytes);
        sigVerifier = sigVerifier_;
    }

    function registerKeysetCommitment(bytes calldata keysetCommitment) external returns (bool) {
        bytes32 hash = keccak256(keysetCommitment);
        if (keysets[hash].domain.n != 0) return true;
        (bool ok, Keyset memory k) = Apk.tryDecodeKeyset(keysetCommitment);
        if (!ok) return false;
        keysets[hash] = k;
        emit KeysetCommitmentRegistered(hash);
        return true;
    }

    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        return sigVerifier.verifyAggSig(message, apkG1, apkG2, asigG1);
    }

    function verifyAggKey(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external view returns (bool) {
        Keyset storage k = keysets[keysetCommitmentHash];
        require(k.domain.n != 0, "ApkVerifier: keyset not registered");
        Installed memory s = Apk.prepare(vk, k);
        return Apk.verifySimple(s, apkG1, bitmask, proof);
    }
}
