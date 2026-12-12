// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {ApkVerifier} from "../../src/evm/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../../src/evm/BlsAggSigVerifier.sol";
import {Bls12381} from "../../src/evm/Bls12381.sol";
import {Fq767} from "../../src/core/bw6767/Fq767.sol";
import {ApkFixtures} from "../fixtures/ApkFixtures.sol";
import {G2Lines, TestLines, BitmaskTables} from "../core/TestLines.sol";

contract ApkVerifierTest is Test {
    BitmaskTables tables = new BitmaskTables();
    BlsAggSigVerifier sigVerifier;
    ApkVerifier verifier;
    G2Lines g2Lines;

    event KeysetCommitmentRegistered(bytes32 keysetCommitmentHash);

    bytes32 hash;

    function setUp() public {
        sigVerifier = new BlsAggSigVerifier();
        g2Lines = TestLines.forVk(ApkFixtures.vk());
        verifier = new ApkVerifier(ApkFixtures.vk(), sigVerifier, g2Lines, tables);
        assertTrue(verifier.registerKeysetCommitment(ApkFixtures.keysetCommitment()));
        hash = keccak256(ApkFixtures.keysetCommitment());
    }

    function test_constructorRejectsBadKey() public {
        vm.expectRevert("Kzg: vk length");
        new ApkVerifier(new bytes(575), sigVerifier, g2Lines, tables);
        bytes memory vk = ApkFixtures.vk();
        vk[191] = bytes1(uint8(vk[191]) ^ 0x01);
        vm.expectRevert("Curve: not on curve");
        new ApkVerifier(vk, sigVerifier, g2Lines, tables);
    }

    function test_constructorRejectsSigVerifierWithoutCode() public {
        vm.expectRevert("ApkVerifier: no sig verifier");
        new ApkVerifier(ApkFixtures.vk(), BlsAggSigVerifier(makeAddr("eoa")), g2Lines, tables);
    }

    /// The tables of both points must be there, and in the contract that is given.
    function test_constructorRequiresLines() public {
        G2Lines g = new G2Lines();
        vm.expectRevert("G2Lines: not built");
        new ApkVerifier(ApkFixtures.vk(), sigVerifier, g, tables);
        bytes memory vk = ApkFixtures.vk();
        bytes[2] memory q;
        for (uint256 k = 0; k < 2; k++) {
            q[k] = new bytes(192);
            for (uint256 i = 0; i < 192; i++) {
                q[k][i] = vk[192 * (k + 1) + i];
            }
            TestLines.build(g, q[k]);
            if (k == 0) {
                vm.expectRevert("G2Lines: not built");
                new ApkVerifier(vk, sigVerifier, g, tables);
            }
        }
        ApkVerifier v = new ApkVerifier(vk, sigVerifier, g, tables);
        assertEq(address(v.g2Lines()), address(g));
        // the key's points swapped: g2 and tau g2 are used for what they are
        bytes memory swapped = new bytes(576);
        for (uint256 i = 0; i < 192; i++) {
            (swapped[i], swapped[192 + i], swapped[384 + i]) = (vk[i], q[1][i], q[0][i]);
        }
        ApkVerifier w = new ApkVerifier(swapped, sigVerifier, g, tables);
        w.registerKeysetCommitment(ApkFixtures.keysetCommitment());
        assertFalse(w.verifyAggKey(hash, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()));
        G2Lines none = G2Lines(makeAddr("no code"));
        vm.expectRevert();
        new ApkVerifier(vk, sigVerifier, none, tables);
    }

    function test_registerKeysetCommitment() public {
        ApkVerifier fresh = new ApkVerifier(ApkFixtures.vk(), sigVerifier, g2Lines, tables);
        vm.expectEmit(address(fresh));
        emit KeysetCommitmentRegistered(hash);
        assertTrue(fresh.registerKeysetCommitment(ApkFixtures.keysetCommitment()));
        assertTrue(fresh.verifyAggKey(hash, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()));
    }

    /// A second registration is not checked again and emits nothing.
    function test_registerTwice() public {
        vm.recordLogs();
        uint256 g = gasleft();
        assertTrue(verifier.registerKeysetCommitment(ApkFixtures.keysetCommitment()));
        assertLt(g - gasleft(), 100_000);
        assertEq(vm.getRecordedLogs().length, 0);
    }

    function test_registerRejectsMalformed() public {
        bytes memory bad = ApkFixtures.keysetCommitment();
        bad[191] = bytes1(uint8(bad[191]) ^ 0x01);
        assertFalse(verifier.registerKeysetCommitment(bad));
        assertFalse(verifier.registerKeysetCommitment(new bytes(399)));
        assertFalse(verifier.registerKeysetCommitment(""));
        vm.expectRevert("ApkVerifier: keyset not registered");
        verifier.verifyAggKey(keccak256(bad), ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof());
    }

    function test_verifyAggKeyNeedsRegisteredKeyset() public {
        vm.expectRevert("ApkVerifier: keyset not registered");
        verifier.verifyAggKey(bytes32(0), ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof());
    }

    function test_verifyAggSig() public view {
        assertTrue(
            verifier.verifyAggSig(
                ApkFixtures.commitment(), ApkFixtures.apk(), ApkFixtures.apkG2(), ApkFixtures.asigG1()
            )
        );
    }

    function test_verifyAggSigRejectsOtherMessage() public view {
        bytes memory other = ApkFixtures.commitment();
        other[47] = bytes1(uint8(other[47]) ^ 0x01);
        assertFalse(verifier.verifyAggSig(other, ApkFixtures.apk(), ApkFixtures.apkG2(), ApkFixtures.asigG1()));
    }

    function test_verifyAggSigRejectsOtherSignature() public view {
        assertFalse(
            verifier.verifyAggSig(ApkFixtures.commitment(), ApkFixtures.apk(), ApkFixtures.apkG2(), Bls12381.G1_GEN)
        );
    }

    function test_verifyAggKey() public view {
        assertTrue(
            verifier.verifyAggKey(
                hash, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()
            )
        );
    }

    function test_verifyAggKeyRejectsOtherBitmask() public view {
        bytes memory mask = ApkFixtures.bitmask();
        mask[0] = bytes1(uint8(mask[0]) ^ 0x02);
        assertFalse(verifier.verifyAggKey(hash, ApkFixtures.apk(), mask, ApkFixtures.proof()));
    }

    function test_verifyAggKeyRevertsOnMalformedInput() public {
        vm.expectRevert("Apk: bitmask");
        verifier.verifyAggKey(hash, ApkFixtures.apk(), hex"3f", ApkFixtures.proof());
        vm.expectRevert("ApkProof: length");
        verifier.verifyAggKey(hash, ApkFixtures.apk(), ApkFixtures.bitmask(), new bytes(1247));
    }

    /// Each of the proof's five points replaced by (-1, 0) of order 2, (0, 1) of order 3 and the identity: the proof's
    /// subgroup check (`Apk.proofInG1`) turns each into `false` before any MSM table is built.
    function test_verifyAggKeyRejectsSmallOrderPoints() public {
        bytes[3] memory pts;
        pts[0] = abi.encodePacked(_pMinus1(), new bytes(96));
        pts[1] = abi.encodePacked(new bytes(191), hex"01");
        pts[2] = new bytes(192);
        uint256[5] memory offs = [uint256(0), 192, 384, 864, 1056];
        for (uint256 i = 0; i < 5; i++) {
            for (uint256 j = 0; j < 3; j++) {
                bytes memory proof = ApkFixtures.proof();
                for (uint256 k = 0; k < 192; k++) {
                    proof[offs[i] + k] = pts[j][k];
                }
                bool ok = verifier.verifyAggKey(hash, ApkFixtures.apk(), ApkFixtures.bitmask(), proof);
                assertFalse(ok);
            }
        }
    }

    function _pMinus1() internal pure returns (bytes memory) {
        return abi.encodePacked(Fq767.P_A, Fq767.P_B, Fq767.P_C - 1);
    }
}
