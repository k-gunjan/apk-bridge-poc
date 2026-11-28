// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {ApkVerifier} from "../src/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../src/BlsAggSigVerifier.sol";
import {Bls12381} from "../src/Bls12381.sol";
import {ApkFixtures} from "./fixtures/ApkFixtures.sol";

contract ApkVerifierTest is Test {
    BlsAggSigVerifier sigVerifier;
    ApkVerifier verifier;

    function setUp() public {
        sigVerifier = new BlsAggSigVerifier();
        verifier = new ApkVerifier(ApkFixtures.vk(), sigVerifier);
    }

    function test_constructorRejectsBadKey() public {
        vm.expectRevert("Kzg: vk length");
        new ApkVerifier(new bytes(575), sigVerifier);
        bytes memory vk = ApkFixtures.vk();
        vk[191] = bytes1(uint8(vk[191]) ^ 0x01);
        vm.expectRevert("Curve: not on curve");
        new ApkVerifier(vk, sigVerifier);
    }

    function test_constructorRejectsSigVerifierWithoutCode() public {
        vm.expectRevert("ApkVerifier: no sig verifier");
        new ApkVerifier(ApkFixtures.vk(), BlsAggSigVerifier(makeAddr("eoa")));
    }

    function test_verifierKey() public view {
        assertEq(verifier.verifierKey(), ApkFixtures.vk());
    }

    function test_checkKeysetCommitment() public view {
        assertTrue(verifier.checkKeysetCommitment(ApkFixtures.keysetCommitment()));
        assertFalse(verifier.checkKeysetCommitment(new bytes(399)));
        assertFalse(verifier.checkKeysetCommitment(""));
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
                ApkFixtures.keysetCommitment(), ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()
            )
        );
    }

    function test_verifyAggKeyRejectsOtherBitmask() public view {
        bytes memory mask = ApkFixtures.bitmask();
        mask[0] = bytes1(uint8(mask[0]) ^ 0x02);
        assertFalse(verifier.verifyAggKey(ApkFixtures.keysetCommitment(), ApkFixtures.apk(), mask, ApkFixtures.proof()));
    }

    function test_verifyAggKeyRevertsOnMalformedInput() public {
        vm.expectRevert("Apk: bitmask");
        verifier.verifyAggKey(ApkFixtures.keysetCommitment(), ApkFixtures.apk(), hex"3f", ApkFixtures.proof());
        vm.expectRevert("ApkProof: length");
        verifier.verifyAggKey(ApkFixtures.keysetCommitment(), ApkFixtures.apk(), ApkFixtures.bitmask(), new bytes(1247));
    }
}
