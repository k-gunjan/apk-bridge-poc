// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Test, console} from "forge-std/Test.sol";
import {Bls12381} from "../../src/Bls12381.sol";
import {BlsAggSigVerifier} from "../../src/BlsAggSigVerifier.sol";
import {PassetHubBlsAggSigVerifier} from "../../src/passethub/PassetHubBlsAggSigVerifier.sol";
import {Bls381} from "../../src/passethub/bls12381/Bls381.sol";
import {Codec381} from "../../src/passethub/bls12381/Codec381.sol";
import {Fp} from "../../src/passethub/bls12381/Field381.sol";
import {G1, G2} from "../../src/passethub/bls12381/Curve381.sol";
import {Pairing381} from "../../src/passethub/bls12381/Pairing381.sol";
import {BlsFixtures as F} from "../fixtures/BlsFixtures.sol";

/// Exposes the precompile-free library, so reverts surface one call deeper than the test.
contract Bls381Harness {
    function hashToG1(bytes memory dstPrime, bytes memory prefix, bytes memory m) external view returns (bytes memory) {
        return Codec381.encodeG1(Bls381.hashToG1(dstPrime, prefix, m));
    }

    function g1Mul(bytes memory p, uint256 k) external view returns (bytes memory) {
        uint256 j = Fp.alloc(6);
        uint256 a = Fp.alloc(4);
        G1.mul(j, Codec381.loadG1(p), k);
        G1.toAffine(a, j);
        return Codec381.encodeG1(a);
    }

    function g1MulGLV(bytes memory p, uint256 k) external view returns (bytes memory) {
        uint256 j = Fp.alloc(6);
        uint256 a = Fp.alloc(4);
        G1.mulG1(j, Codec381.loadG1(p), k);
        G1.toAffine(a, j);
        return Codec381.encodeG1(a);
    }

    function inG1(bytes memory p) external view returns (bool) {
        return G1.inG1(Codec381.loadG1(p));
    }

    function inG2(bytes memory p) external pure returns (bool) {
        return G2.inG2(Codec381.loadG2(p));
    }

    function pairingCheck2(bytes memory p0, bytes memory q0, bytes memory p1, bytes memory q1)
        external
        view
        returns (bool)
    {
        return Pairing381.check2(Codec381.loadG1(p0), Codec381.loadG2(q0), Codec381.loadG1(p1), Codec381.loadG2(q1));
    }
}

/// Precompile G1 and G2 scalar multiplications, as references.
contract Precompiles {
    function g1Mul(bytes memory p, uint256 k) public view returns (bytes memory out) {
        bool ok;
        (ok, out) = address(0x0c).staticcall(abi.encodePacked(p, k));
        require(ok);
    }

    function g2Mul(bytes memory q, uint256 k) public view returns (bytes memory out) {
        bool ok;
        (ok, out) = address(0x0e).staticcall(abi.encodePacked(q, k));
        require(ok);
    }

    function pairing(bytes memory input) public view returns (bool) {
        (bool ok, bytes memory out) = address(0x0f).staticcall(input);
        require(ok);
        return uint8(out[31]) == 1;
    }
}

/// The precompile-free verifier against the EIP-2537 one, on the BEEFY fixture and on random points.
contract Bls381Test is Test {
    Bls381Harness immutable soft = new Bls381Harness();
    Precompiles immutable pre = new Precompiles();
    BlsAggSigVerifier immutable verifier = new BlsAggSigVerifier();
    PassetHubBlsAggSigVerifier immutable softVerifier = new PassetHubBlsAggSigVerifier();

    bytes constant PREFIX = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    function test_hashToG1_beefy() public view {
        assertEq(soft.hashToG1(F.DST_PRIME, PREFIX, F.BEEFY_MESSAGE), F.BEEFY_H);
    }

    function testFuzz_hashToG1(bytes memory m) public view {
        vm.assume(m.length < 200);
        assertEq(soft.hashToG1(F.DST_PRIME, PREFIX, m), Bls12381.hashToG1(F.DST_PRIME, PREFIX, m));
    }

    function testFuzz_g1Mul(uint256 k) public view {
        assertEq(soft.g1Mul(Bls12381.G1_GEN, k), pre.g1Mul(Bls12381.G1_GEN, k));
    }

    function testFuzz_g1MulGLV(uint256 k) public view {
        assertEq(soft.g1MulGLV(Bls12381.G1_GEN, k), pre.g1Mul(Bls12381.G1_GEN, k));
        assertEq(soft.g1MulGLV(F.BEEFY_APK_G1, k), pre.g1Mul(F.BEEFY_APK_G1, k));
    }

    function test_subgroups() public view {
        assertTrue(soft.inG1(Bls12381.G1_GEN));
        assertTrue(soft.inG1(F.BEEFY_APK_G1));
        assertFalse(soft.inG1(F.POINT_NOT_IN_G1));
        assertTrue(soft.inG2(Bls12381.G2_GEN));
        assertTrue(soft.inG2(F.BEEFY_APK_G2));
    }

    /// e(a g1, b g2) e(-ab g1, g2) = 1, and a wrong product is rejected, by both implementations.
    function testFuzz_pairing(uint64 a, uint64 b, bool wrong) public view {
        vm.assume(a != 0 && b != 0);
        uint256 r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
        uint256 ab = mulmod(a, b, r);
        if (wrong) ab = addmod(ab, 1, r);
        bytes memory p0 = pre.g1Mul(Bls12381.G1_GEN, a);
        bytes memory q0 = pre.g2Mul(Bls12381.G2_GEN, b);
        bytes memory p1 = pre.g1Mul(Bls12381.G1_GEN, r - ab);
        bytes memory q1 = Bls12381.G2_GEN;
        bool expected = pre.pairing(abi.encodePacked(p0, q0, p1, q1));
        assertEq(expected, !wrong);
        assertEq(soft.pairingCheck2(p0, q0, p1, q1), expected);
    }

    function test_verifyAggSig_real() public view {
        uint256 g = gasleft();
        assertTrue(softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
        console.log("soft verifyAggSig gas", g - gasleft());
    }

    function test_verifyAggSig_rejections() public view {
        bytes memory message = F.BEEFY_MESSAGE;
        message[36] ^= 0x01;
        assertFalse(softVerifier.verifyAggSig(message, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
        assertFalse(softVerifier.verifyAggSig(F.BEEFY_MESSAGE, Bls12381.G1_GEN, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1));
        assertFalse(softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, Bls12381.G1_GEN));
        assertFalse(softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, Bls12381.G2_GEN, F.BEEFY_ASIG_G1));
    }

    function test_verifyAggSig_reverts() public {
        vm.expectRevert(Bls12381.IdentityPublicKey.selector);
        softVerifier.verifyAggSig(F.BEEFY_MESSAGE, new bytes(128), F.BEEFY_APK_G2, F.BEEFY_ASIG_G1);
        vm.expectRevert(abi.encodeWithSelector(Bls12381.BadLength.selector, 128, 127));
        softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, new bytes(127));
        vm.expectRevert(Codec381.InvalidPoint.selector);
        softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.POINT_NOT_IN_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1);
        vm.expectRevert(Codec381.InvalidPoint.selector);
        softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.POINT_NOT_IN_G1);
        bytes memory off = F.BEEFY_ASIG_G1;
        off[127] ^= 0x01;
        vm.expectRevert(Codec381.InvalidPoint.selector);
        softVerifier.verifyAggSig(F.BEEFY_MESSAGE, F.BEEFY_APK_G1, F.BEEFY_APK_G2, off);
    }

    /// Both verifiers agree on the fixture and on every single-byte tamper of the message.
    function testFuzz_agreesWithPrecompile(uint8 i, uint8 bit) public view {
        bytes memory message = F.BEEFY_MESSAGE;
        message[i % message.length] ^= bytes1(uint8(1) << (bit % 8));
        assertEq(
            softVerifier.verifyAggSig(message, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1),
            verifier.verifyAggSig(message, F.BEEFY_APK_G1, F.BEEFY_APK_G2, F.BEEFY_ASIG_G1)
        );
    }
}
