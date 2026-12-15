// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Bls12381} from "../../evm/Bls12381.sol";
import {Fp} from "./Field381.sol";
import {G1, G2} from "./Curve381.sol";
import {HashToG1381} from "./HashToG1381.sol";
import {Codec381} from "./Codec381.sol";
import {Pairing381} from "./Pairing381.sol";

/// @title Bls381
/// @dev `Bls12381.verifyAggSig` without the EIP-2537 precompiles (only modexp, 0x05), for chains that lack them.
/// Same inputs, encodings (EIP-2537, see `Bls12381`) and result. Where a precompile would revert on an invalid point,
/// this reverts with `Codec381.InvalidPoint`.
library Bls381 {
    /// @dev As `Bls12381.verifyAggSig`: e(asig + t apkG1, -g2) e(H(m) + t g1, apkG2) = 1, with
    /// t = keccak256(H(m) ‖ apkG2 ‖ apkG1 ‖ asigG1). Points are checked as by the precompiles: apkG1 is in G1
    /// (G1MSM), every point is on its curve, and both pairing inputs that are not built from G1 points are in their
    /// subgroups (asig + t apkG1, apkG2).
    function verifyAggSig(
        bytes memory hDstPrime,
        bytes memory messagePrefix,
        bytes memory message,
        bytes memory apkG1,
        bytes memory apkG2,
        bytes memory asigG1
    ) internal view returns (bool) {
        if (apkG1.length != Bls12381.G1_LEN) {
            revert Bls12381.BadLength(Bls12381.G1_LEN, apkG1.length);
        }
        if (apkG2.length != Bls12381.G2_LEN) revert Bls12381.BadLength(Bls12381.G2_LEN, apkG2.length);
        if (asigG1.length != Bls12381.G1_LEN) revert Bls12381.BadLength(Bls12381.G1_LEN, asigG1.length);
        if (Bls12381.isZero(apkG1) || Bls12381.isZero(apkG2)) revert Bls12381.IdentityPublicKey();

        uint256 h = hashToG1(hDstPrime, messagePrefix, message);
        uint256 t = Bls12381.aggregateChallenge(Codec381.encodeG1(h), apkG2, apkG1, asigG1);

        uint256 apk = Codec381.loadG1(apkG1);
        if (!G1.inG1(apk)) revert Codec381.InvalidPoint();
        uint256 asig = Codec381.loadG1(asigG1);
        uint256 q = Codec381.loadG2(apkG2);
        if (!G2.inG2(q)) revert Codec381.InvalidPoint();

        // p1 = asig + t apk, p2 = h + t g1.
        uint256 j = Fp.alloc(6);
        uint256 p1 = Fp.alloc(4);
        uint256 p2 = Fp.alloc(4);
        G1.mulG1(j, apk, t);
        G1.addMixed(j, j, asig);
        G1.toAffine(p1, j);
        if (!G1.inG1(p1)) revert Codec381.InvalidPoint();
        G1.mulG1(j, Codec381.loadG1(Bls12381.G1_GEN), t);
        G1.addMixed(j, j, h);
        G1.toAffine(p2, j);
        return Pairing381.pairingCheck(Codec381.encodeG1(p1), Bls12381.NEG_G2_GEN, Codec381.encodeG1(p2), apkG2);
    }

    /// @dev As `Bls12381.hashToG1`, as an affine point.
    function hashToG1(bytes memory dstPrime, bytes memory messagePrefix, bytes memory message)
        internal
        view
        returns (uint256 h)
    {
        bytes32[4] memory b = Bls12381.expandMessageXmd(dstPrime, abi.encodePacked(messagePrefix, message));
        uint256 u = Fp.alloc(4);
        Fp.fromWide(u, uint256(b[0]), uint256(b[1]));
        Fp.fromWide(u + 0x40, uint256(b[2]), uint256(b[3]));
        h = Fp.alloc(4);
        HashToG1381.mapToG1(h, u, u + 0x40);
    }
}
