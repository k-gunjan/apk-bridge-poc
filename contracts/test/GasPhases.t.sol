// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {ApkVerifier} from "../src/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../src/BlsAggSigVerifier.sol";
import "../src/apk/Apk.sol";
import "./fixtures/ApkFixtures.sol";
import "./TestLines.sol";

contract PhaseHarness {
    function accumulate(VerifierKey memory vk, LinearPair memory q, Fr memory c) external view returns (uint256 g) {
        g = gasleft();
        Kzg.accumulateLinear(vk, q, c);
        g -= gasleft();
    }

    function check(address[] memory lines, Pt memory acc, Pt memory proof) external view returns (uint256 g, bool ok) {
        g = gasleft();
        ok = Kzg.verifyAccumulated(lines, acc, proof);
        g -= gasleft();
    }
}

/// Prints the gas of `verifyAggKey`, and of its multi-scalar multiplication and pairing.
contract GasPhasesTest is Test {
    function test_gasPhases() public {
        G2Lines l = TestLines.forVk(ApkFixtures.vk());
        ApkVerifier v = new ApkVerifier(ApkFixtures.vk(), new BlsAggSigVerifier(), l);
        v.registerKeysetCommitment(ApkFixtures.keysetCommitment());
        bytes32 h = keccak256(ApkFixtures.keysetCommitment());
        uint256 g = gasleft();
        bool ok = v.verifyAggKey(h, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof());
        g -= gasleft();
        assertTrue(ok);
        console.log("GAS verifyAggKey", g);

        PhaseHarness p = new PhaseHarness();
        VerifierKey memory vk = Kzg.decodeVk(ApkFixtures.vk());
        ApkExpect memory e = ApkFixtures.expect();
        console.log("GAS msm", p.accumulate(vk, _pair(e), Fr381.fromUint(e.c)));
        (g, ok) = p.check(TestLines.vkAddresses(l, ApkFixtures.vk()), e.acc, e.kproof);
        assertTrue(ok);
        console.log("GAS pairing", g);
    }

    function _pair(ApkExpect memory e) internal view returns (LinearPair memory q) {
        SimpleProof memory p = ApkProofLib.decodeProof(ApkFixtures.proof());
        KeysetCommitment memory k = ApkProofLib.decodeKeysetCommitment(ApkFixtures.keysetCommitment());
        q.bases = new Pt[](5);
        (q.bases[0], q.bases[1]) = (k.pks0, k.pks1);
        (q.bases[2], q.bases[3], q.bases[4]) = (p.ps0, p.ps1, p.q);
        q.a = new Fr[](5);
        q.b = new Fr[](5);
        Fr[5] memory nus = [e.nu0, e.nu1, e.nu2, e.nu3, e.nu4];
        for (uint256 i = 0; i < 5; i++) {
            (q.a[i], q.b[i]) = (nus[i], Fr381.zero());
        }
        (q.b[2], q.b[3]) = (e.s0, e.s1);
        (q.x0, q.y0, q.pi0) = (e.zeta, e.wAtZeta, p.wProof);
        (q.x1, q.y1, q.pi1) = (e.zetaOmega, p.rZetaOmega, p.rProof);
    }
}
