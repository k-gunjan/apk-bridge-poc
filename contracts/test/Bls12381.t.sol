// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Bls12381} from "../src/Bls12381.sol";
import {ApkVerifier} from "../src/ApkVerifier.sol";
import {BlsFixtures as F} from "./fixtures/BlsFixtures.sol";
import {ApkFixtures} from "./fixtures/ApkFixtures.sol";

/// Exposes the library's internal functions, so each call has its own line in `--gas-report` and
/// `vm.expectRevert` sees reverts one call deeper than the test.
contract Bls12381Harness {
    function expandMessageXmd(bytes memory dstPrime, bytes memory m) external pure returns (bytes32[4] memory) {
        return Bls12381.expandMessageXmd(dstPrime, m);
    }

    function hashToField(bytes memory dstPrime, bytes memory m) external view returns (bytes memory, bytes memory) {
        return Bls12381.hashToField(dstPrime, m);
    }

    function aggregateChallenge(bytes memory h, bytes memory apkG2, bytes memory apkG1, bytes memory asigG1)
        external
        pure
        returns (uint256)
    {
        return Bls12381.aggregateChallenge(h, apkG2, apkG1, asigG1);
    }

    function verifyAggSig(
        bytes memory hDstPrime,
        bytes memory prefix,
        bytes memory m,
        bytes memory apkG1,
        bytes memory apkG2,
        bytes memory asigG1
    ) external view returns (bool) {
        return Bls12381.verifyAggSig(hDstPrime, prefix, m, apkG1, apkG2, asigG1);
    }

    function hashToG1(bytes memory dstPrime, bytes memory prefix, bytes memory m) external view returns (bytes memory) {
        return Bls12381.hashToG1(dstPrime, prefix, m);
    }

    function verifySingle(
        bytes memory dstPrime,
        bytes memory prefix,
        bytes memory m,
        bytes memory pkG2,
        bytes memory sigG1
    ) external view returns (bool) {
        return Bls12381.verifySingle(dstPrime, prefix, m, pkG2, sigG1);
    }
}

/// The same code for calls that must revert; `gas_reports_ignore` leaves it out of the report.
contract Bls12381RevertHarness is Bls12381Harness {}

/// One TinyBLS signature on the message [0x01].
contract Bls12381SingleTest is Test {
    /// Enough for the precompile to run and reject its input, which burns what it is given.
    uint256 constant REJECTED_CALL_GAS = 500_000;

    Bls12381Harness immutable bls = new Bls12381Harness();
    Bls12381RevertHarness immutable reverting = new Bls12381RevertHarness();

    /// g2 + (−g2) = 0, via the G2ADD precompile (0x0d): catches a typo in NEG_G2_GEN.
    function test_negG2_isNegationOfG2() public view {
        (bool ok, bytes memory sum) = address(0x0d).staticcall(abi.encodePacked(Bls12381.G2_GEN, Bls12381.NEG_G2_GEN));
        assertTrue(ok);
        assertEq(sum, new bytes(256));
    }

    /// The library trusts the precomputed DST': each one must be DST ‖ len(DST).
    function test_dstPrime_matchesDst() public pure {
        assertEq(F.DST_PRIME, abi.encodePacked(F.DST, uint8(F.DST.length)));
        assertEq(F.CUSTOM_DST_PRIME, abi.encodePacked(F.CUSTOM_DST, uint8(F.CUSTOM_DST.length)));
        assertEq(F.EMPTY_DST_PRIME, abi.encodePacked(F.EMPTY_DST, uint8(F.EMPTY_DST.length)));
        assertEq(F.MAX_DST_PRIME, abi.encodePacked(F.MAX_DST, uint8(F.MAX_DST.length)));
    }

    function test_expandMessageXmd() public view {
        assertEq(F.SINGLE_HASH_INPUT, abi.encodePacked(F.CIPHER_SUITE, F.SINGLE_MESSAGE));
        assertEq(abi.encodePacked(bls.expandMessageXmd(F.DST_PRIME, F.SINGLE_HASH_INPUT)), F.SINGLE_EXPANDED);
    }

    function test_hashToField() public view {
        (bytes memory u0, bytes memory u1) = bls.hashToField(F.DST_PRIME, F.SINGLE_HASH_INPUT);
        assertEq(u0, F.SINGLE_U0);
        assertEq(u1, F.SINGLE_U1);
    }

    /// MAP_FP_TO_G1 + G1ADD reproduce arkworks' hash to G1.
    function test_hashToG1() public view {
        assertEq(bls.hashToG1(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE), F.SINGLE_H);
    }

    /// The DST is an input: other values, including the empty and the longest one, match arkworks.
    function test_hashToField_customDst() public view {
        assertEq(abi.encodePacked(bls.expandMessageXmd(F.CUSTOM_DST_PRIME, F.CUSTOM_HASH_INPUT)), F.CUSTOM_EXPANDED);
        (bytes memory u0, bytes memory u1) = bls.hashToField(F.CUSTOM_DST_PRIME, F.CUSTOM_HASH_INPUT);
        assertEq(u0, F.CUSTOM_U0);
        assertEq(u1, F.CUSTOM_U1);
    }

    function test_hashToField_emptyDst() public view {
        assertEq(abi.encodePacked(bls.expandMessageXmd(F.EMPTY_DST_PRIME, F.EMPTY_HASH_INPUT)), F.EMPTY_EXPANDED);
        (bytes memory u0, bytes memory u1) = bls.hashToField(F.EMPTY_DST_PRIME, F.EMPTY_HASH_INPUT);
        assertEq(u0, F.EMPTY_U0);
        assertEq(u1, F.EMPTY_U1);
    }

    function test_hashToField_maxLengthDst() public view {
        assertEq(F.MAX_DST_PRIME.length, 256);
        assertEq(abi.encodePacked(bls.expandMessageXmd(F.MAX_DST_PRIME, F.MAX_HASH_INPUT)), F.MAX_EXPANDED);
        (bytes memory u0, bytes memory u1) = bls.hashToField(F.MAX_DST_PRIME, F.MAX_HASH_INPUT);
        assertEq(u0, F.MAX_U0);
        assertEq(u1, F.MAX_U1);
    }

    function test_hashToG1_differentDstChangesResult() public view {
        assertNotEq(bls.hashToG1(F.CUSTOM_DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE), F.SINGLE_H);
    }

    function test_hashToG1_differentPrefixChangesResult() public view {
        assertNotEq(bls.hashToG1(F.DST_PRIME, "", F.SINGLE_MESSAGE), F.SINGLE_H);
    }

    function test_verifySingle_wrongDst() public view {
        assertFalse(
            bls.verifySingle(F.CUSTOM_DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, F.SINGLE_SIG_G1)
        );
    }

    function test_verifySingle_wrongPrefix() public view {
        assertFalse(bls.verifySingle(F.DST_PRIME, "", F.SINGLE_MESSAGE, F.SINGLE_PK_G2, F.SINGLE_SIG_G1));
    }

    function test_verifySingle_valid() public view {
        assertTrue(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, F.SINGLE_SIG_G1));
    }

    function test_verifySingle_wrongMessage() public view {
        assertFalse(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, hex"02", F.SINGLE_PK_G2, F.SINGLE_SIG_G1));
    }

    function test_verifySingle_emptyMessage() public view {
        assertFalse(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, "", F.SINGLE_PK_G2, F.SINGLE_SIG_G1));
    }

    /// A valid G1 point that is not the signature.
    function test_verifySingle_wrongSignature() public view {
        assertFalse(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, Bls12381.G1_GEN));
    }

    /// A valid G2 point that is not the key.
    function test_verifySingle_wrongKey() public view {
        assertFalse(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, Bls12381.G2_GEN, F.SINGLE_SIG_G1));
    }

    function test_verifySingle_revertsOnIdentityKey() public {
        vm.expectRevert(Bls12381.IdentityPublicKey.selector);
        reverting.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, new bytes(256), new bytes(128));
    }

    /// Only the key's last byte is set: not the identity, so it reaches PAIRING_CHECK and fails there.
    function test_verifySingle_lastKeyByteCountsAsNonZero() public {
        bytes memory key = new bytes(256);
        key[255] = 0x01;
        vm.expectRevert(abi.encodeWithSelector(Bls12381.PrecompileFailed.selector, Bls12381.PAIRING_CHECK));
        reverting.verifySingle{gas: REJECTED_CALL_GAS}(
            F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, key, F.SINGLE_SIG_G1
        );
    }

    /// Changing the last byte of y moves the point off the curve: PAIRING_CHECK rejects it.
    function test_verifySingle_revertsOnSignatureOffCurve() public {
        bytes memory bad = F.SINGLE_SIG_G1;
        bad[127] ^= 0x01;
        vm.expectRevert(abi.encodeWithSelector(Bls12381.PrecompileFailed.selector, Bls12381.PAIRING_CHECK));
        reverting.verifySingle{gas: REJECTED_CALL_GAS}(
            F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, bad
        );
    }

    /// A nonzero byte in the 16-byte zero padding of a coordinate is rejected.
    function test_verifySingle_revertsOnNonCanonicalCoordinate() public {
        bytes memory bad = F.SINGLE_SIG_G1;
        bad[0] = 0x01;
        vm.expectRevert(abi.encodeWithSelector(Bls12381.PrecompileFailed.selector, Bls12381.PAIRING_CHECK));
        reverting.verifySingle{gas: REJECTED_CALL_GAS}(
            F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, bad
        );
    }

    function test_verifySingle_revertsOnBadLength() public {
        vm.expectRevert(abi.encodeWithSelector(Bls12381.BadLength.selector, 128, 127));
        reverting.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.SINGLE_MESSAGE, F.SINGLE_PK_G2, new bytes(127));
    }
}

/// Real BLS signatures from the local BLS-BEEFY network. Every signer signs the same raw SCALE
/// commitment, so the plain aggregate satisfies e(asig, g2) == e(H(m), apk_G2).
contract Bls12381BeefyNodeTest is Test {
    Bls12381Harness immutable bls = new Bls12381Harness();

    /// H(SCALE commitment) equals the H(m) the node's w3f-bls computed.
    function test_hashToG1_realCommitment() public view {
        assertEq(F.BEEFY_MESSAGE.length, 48);
        assertEq(bls.hashToG1(F.DST_PRIME, F.CIPHER_SUITE, F.BEEFY_MESSAGE), F.BEEFY_H);
    }

    /// The aggregate of 4 real validator signatures verifies under the summed G2 key.
    function test_verifySingle_realAggregate() public view {
        assertTrue(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, F.BEEFY_MESSAGE, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
    }

    /// Same signatures, block number byte changed: rejected.
    function test_verifySingle_realAggregate_tamperedCommitment() public view {
        bytes memory message = F.BEEFY_MESSAGE;
        message[36] ^= 0x01;
        assertFalse(bls.verifySingle(F.DST_PRIME, F.CIPHER_SUITE, message, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
    }
}

/// The aggregate check e(asig + t·apk_G1, g2) == e(H(m) + t·g1, apk_G2) on the same real signatures,
/// with t = keccak256(H(m) ‖ apk_G2 ‖ apk_G1 ‖ asig).
contract Bls12381AggregateTest is Test {
    uint256 constant REJECTED_CALL_GAS = 500_000;

    Bls12381Harness immutable bls = new Bls12381Harness();
    Bls12381RevertHarness immutable reverting = new Bls12381RevertHarness();
    ApkVerifier immutable verifier = new ApkVerifier(ApkFixtures.vk());

    // ---------------------------------------------------------------- t

    /// Matches the t computed in Rust-Light-Client from the same points.
    function test_aggregateChallenge() public view {
        assertEq(
            bls.aggregateChallenge(F.BEEFY_H, F.BEEFY_APK_G2, F.BEEFY_APK_G1, F.BEEFY_ASIG_G1),
            uint256(bytes32(F.BEEFY_T))
        );
    }

    // ---------------------------------------------------------------- verifyAggSig

    function test_verifyAggSig_realAggregate() public view {
        assertTrue(verifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
    }

    function test_verifyAggSig_tamperedCommitment() public view {
        bytes memory message = F.BEEFY_MESSAGE;
        message[36] ^= 0x01;
        assertFalse(verifier.verifyAggSig(message, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
    }

    /// apk_G1 is a valid G1 point but not the G1 copy of apk_G2: rejected even though the signature
    /// alone verifies under apk_G2.
    function test_verifyAggSig_apkG1NotMatchingApkG2() public view {
        assertFalse(verifier.verifyAggSig(F.BEEFY_MESSAGE, Bls12381.G1_GEN, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
    }

    function test_verifyAggSig_wrongSignature() public view {
        assertFalse(verifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, Bls12381.G1_GEN));
    }

    function test_verifyAggSig_wrongApkG2() public view {
        assertFalse(verifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, Bls12381.G2_GEN, F.BEEFY_ASIG_G1));
    }

    function test_verifyAggSig_revertsOnIdentityApkG1() public {
        vm.expectRevert(Bls12381.IdentityPublicKey.selector);
        verifyReverting(new bytes(128), F.BEEFY_APK_G2, F.BEEFY_ASIG_G1);
    }

    function test_verifyAggSig_revertsOnIdentityApkG2() public {
        vm.expectRevert(Bls12381.IdentityPublicKey.selector);
        verifyReverting(F.BEEFY_APK_G1, new bytes(256), F.BEEFY_ASIG_G1);
    }

    function test_verifyAggSig_revertsOnBadLength() public {
        vm.expectRevert(abi.encodeWithSelector(Bls12381.BadLength.selector, 128, 127));
        verifyReverting(F.BEEFY_APK_G1, F.BEEFY_APK_G2, new bytes(127));
    }

    /// On the curve but outside G1: G1MSM rejects it.
    function test_verifyAggSig_revertsOnApkG1NotInG1() public {
        vm.expectRevert(abi.encodeWithSelector(Bls12381.PrecompileFailed.selector, Bls12381.G1MSM));
        verifyReverting(F.POINT_NOT_IN_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1);
    }

    /// On the curve but outside G1: G1ADD accepts it, then PAIRING_CHECK rejects asig + t·apk_G1.
    function test_verifyAggSig_revertsOnSignatureNotInG1() public {
        vm.expectRevert(abi.encodeWithSelector(Bls12381.PrecompileFailed.selector, Bls12381.PAIRING_CHECK));
        verifyReverting(F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.POINT_NOT_IN_G1);
    }

    function verifyReverting(bytes memory apkG1, bytes memory apkG2, bytes memory asigG1) internal view {
        reverting.verifyAggSig{gas: REJECTED_CALL_GAS}(
            F.DST_PRIME, F.CIPHER_SUITE, F.BEEFY_MESSAGE, apkG1, apkG2, asigG1
        );
    }
}
