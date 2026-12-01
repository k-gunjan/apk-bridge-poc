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

    event KeysetCommitmentRegistered(bytes32 keysetCommitmentHash);

    bytes32 hash;

    function setUp() public {
        sigVerifier = new BlsAggSigVerifier();
        verifier = new ApkVerifier(ApkFixtures.vk(), sigVerifier);
        assertTrue(verifier.registerKeysetCommitment(ApkFixtures.keysetCommitment()));
        hash = keccak256(ApkFixtures.keysetCommitment());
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

    function test_registerKeysetCommitment() public {
        ApkVerifier fresh = new ApkVerifier(ApkFixtures.vk(), sigVerifier);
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
}
