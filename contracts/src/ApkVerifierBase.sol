// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {IApkVerifier} from "./IApkVerifier.sol";
import {Apk, Installed, Keyset} from "./apk/Apk.sol";
import {Kzg, VerifierKey} from "./apk/pcs/Kzg.sol";
import {G2Lines} from "./common/bw6767/G2Lines.sol";

/// The APK-381 proof check, shared by the verifiers: BLS12-381 keys, proofs over BW6-767. It holds the KZG verifier key
/// and the line tables of its two G2 points, fixed at construction; a verifier for another key is a new deployment. The
/// tables must have been built by the `G2Lines` contract given to the constructor.
///
/// The verifier key and the registered keyset commitments are stored decoded.
abstract contract ApkVerifierBase is IApkVerifier {
    G2Lines public immutable g2Lines;

    /// The line tables of g2 and of tau g2. Immutables cannot be arrays.
    address private immutable g20;
    address private immutable g21;
    address private immutable g22;
    address private immutable tau0;
    address private immutable tau1;
    address private immutable tau2;

    VerifierKey private vk;
    /// keccak256 of the keyset commitment's bytes => the commitment decoded, with its domain constants.
    mapping(bytes32 => Keyset) private keysets;

    constructor(bytes memory vkBytes, G2Lines g2Lines_) {
        vk = Kzg.decodeVk(vkBytes);
        g2Lines = g2Lines_;
        address[3] memory t = g2Lines_.linesOf(Kzg.vkPointHash(vkBytes, 1));
        (g20, g21, g22) = (t[0], t[1], t[2]);
        t = g2Lines_.linesOf(Kzg.vkPointHash(vkBytes, 2));
        (tau0, tau1, tau2) = (t[0], t[1], t[2]);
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

    function verifyAggKey(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) public view virtual returns (bool) {
        Keyset storage k = keysets[keysetCommitmentHash];
        require(k.domain.n != 0, "ApkVerifier: keyset not registered");
        Installed memory s = Apk.prepare(vk, _lines(), k);
        return Apk.verifySimple(s, apkG1, bitmask, proof);
    }

    function _lines() private view returns (address[] memory l) {
        l = new address[](6);
        (l[0], l[1], l[2], l[3], l[4], l[5]) = (g20, g21, g22, tau0, tau1, tau2);
    }
}
