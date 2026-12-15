// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {ApkVerifierBase} from "../core/ApkVerifierBase.sol";
import {BlsAggSigVerifier} from "./BlsAggSigVerifier.sol";
import {G2Lines} from "../core/bw6767/G2Lines.sol";
import {BitmaskTables} from "../core/poly/BitmaskSum.sol";
import {
    Apk,
    Installed,
    Fr,
    Pt,
    LinearPair,
    SimpleProof,
    ApkProofLib,
    Fq6,
    Msm,
    Pairing,
    Kzg
} from "../core/apk/Apk.sol";

/// APK-381 verifier for EVM chains with the EIP-2537 precompiles, with the signature check of `BlsAggSigVerifier`.
///
/// Where the APK proof does not fit in one transaction (Ethereum caps one at 2^24 gas), `checkAggKeyStep` runs
/// `checkAggKey` in `KEY_STEPS` steps, one per transaction; the last one records the check. Each step stores what the
/// next one needs under the `keyId`.
contract ApkVerifier is ApkVerifierBase {
    uint256 public constant KEY_STEPS = 6;
    /// `keyId` => the next step of `checkAggKeyStep`.
    mapping(bytes32 => uint256) public keyStep;
    /// `keyId` => the output of the last step, for the next one.
    mapping(bytes32 => bytes) private keyCarry;

    constructor(bytes memory vkBytes, BlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_)
        ApkVerifierBase(vkBytes, sigVerifier_, g2Lines_, bitmaskTables_)
    {}

    /// Runs the next step of `checkAggKey` for these inputs: 0 and 1 check the proof's points in G1, 2 the transcript
    /// and the constraints, 3 the msm, 4 the Miller loop and 5 the final exponentiation, which records the check.
    /// Returns false if the step fails, and then changes nothing; true if it passed or the check is recorded.
    /// Reverts as `IApkVerifier.verifyAggKey`. Anyone may run any step: each one depends only on the inputs.
    function checkAggKeyStep(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external returns (bool) {
        bytes32 id = keyId(keysetCommitmentHash, apkG1, bitmask, proof);
        if (checked[id]) return true;
        uint256 step = keyStep[id];
        (bool ok, bytes memory out) =
            _keyStep(step, keyCarry[id], _installed(keysetCommitmentHash), apkG1, bitmask, proof);
        if (!ok) return false;
        if (step + 1 == KEY_STEPS) {
            delete keyStep[id];
            delete keyCarry[id];
            _record(id);
        } else {
            keyStep[id] = step + 1;
            keyCarry[id] = out;
        }
        return true;
    }

    function _keyStep(
        uint256 step,
        bytes memory carry,
        Installed memory s,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) private view returns (bool, bytes memory) {
        Apk.inputs(s, apkG1, bitmask);
        SimpleProof memory p = ApkProofLib.decodeProof(proof);
        if (step < 2) return (Apk.proofInG1(p, 3 * step, 3 + 2 * step), "");
        if (step == 2) return _constraints(s, apkG1, bitmask, p);
        if (step == 3) return (true, _msm(carry, s, p));
        if (step == 4) {
            (Pt memory acc, Pt memory pr) = abi.decode(carry, (Pt, Pt));
            return (true, abi.encode(Kzg.millerAccumulated(s.lines, acc, pr)));
        }
        return (Pairing.isOne(abi.decode(carry, (Fq6))), "");
    }

    function _constraints(Installed memory s, bytes calldata apkG1, bytes calldata bitmask, SimpleProof memory p)
        private
        view
        returns (bool, bytes memory)
    {
        (Fr memory ax, Fr memory ay) = Apk.inputs(s, apkG1, bitmask);
        (bool ok, LinearPair memory q, Fr memory c) = Apk.constraints(s, ax, ay, bitmask, p);
        if (!ok) return (false, "");
        return (true, abi.encode(Kzg.linearScalars(q, c), c));
    }

    function _msm(bytes memory carry, Installed memory s, SimpleProof memory p) private view returns (bytes memory) {
        (Fr[] memory ks, Fr memory c) = abi.decode(carry, (Fr[], Fr));
        (Pt memory acc, Pt memory pr) =
            Msm.msm2(Kzg.linearPoints(s.vk, Apk.claimPoints(s, p)), ks, Kzg.proofScalars(ks.length, c));
        return abi.encode(acc, pr);
    }
}
