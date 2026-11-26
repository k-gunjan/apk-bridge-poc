// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../src/apk/ApkVerifier.sol";
import "../fixtures/ApkFixtures.sol";
import "../fixtures/CurveFixtures.sol";

contract ApkVerifierHarness {
    function install(bytes memory vk, bytes memory ks) external view returns (Installed memory) {
        return ApkVerifier.install(vk, ks);
    }

    function verifySimple(Installed memory s, bytes memory apk, bytes memory mask, bytes memory proof)
        external
        view
        returns (bool)
    {
        return ApkVerifier.verifySimple(s, apk, mask, proof);
    }
}

contract ApkVerifierTest is Test {
    ApkVerifierHarness h = new ApkVerifierHarness();

    function _eq(Fr memory a, Fr memory b) internal pure {
        assertTrue(Fr381.eq(a, b));
    }

    function _apkCoords() internal pure returns (Fr memory x, Fr memory y) {
        bytes memory a = ApkFixtures.apk();
        bytes memory xb = new bytes(64);
        bytes memory yb = new bytes(64);
        for (uint256 i = 0; i < 64; i++) {
            xb[i] = a[i];
            yb[i] = a[64 + i];
        }
        x = Fr381.fromEip2537(xb);
        y = Fr381.fromEip2537(yb);
    }

    function test_install() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        ApkExpect memory e = ApkFixtures.expect();
        assertEq(s.keyset.domainSize, e.n);
        assertEq(s.keyset.keysetSize, e.k);
        _eq(s.domain.omega, e.omega);
    }

    function test_challengesMatchRust() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        ApkExpect memory e = ApkFixtures.expect();
        (Fr memory ax, Fr memory ay) = _apkCoords();
        SimpleProof memory p = ApkProofLib.decodeProof(ApkFixtures.proof());
        Challenges memory ch = ApkVerifier.challenges(s, ax, ay, ApkFixtures.bitmask(), p);
        _eq(ch.r, e.r);
        _eq(ch.phi, e.phi);
        _eq(ch.zeta, e.zeta);
        _eq(ch.nus[0], e.nu0);
        _eq(ch.nus[1], e.nu1);
        _eq(ch.nus[2], e.nu2);
        _eq(ch.nus[3], e.nu3);
        _eq(ch.nus[4], e.nu4);
        assertEq(uint256(ch.c), e.c);
    }

    function test_verifySimple() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        assertTrue(ApkVerifier.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()));
    }

    function test_rejectsWrongBitmask() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        bytes memory mask = ApkFixtures.bitmask();
        mask[0] = bytes1(uint8(mask[0]) ^ 0x02);
        assertFalse(ApkVerifier.verifySimple(s, ApkFixtures.apk(), mask, ApkFixtures.proof()));
    }

    function test_rejectsTamperedProof() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        bytes memory proof = ApkFixtures.proof();
        // flip the low bit of q_zeta (bytes 768..815 hold it big-endian)
        proof[815] = bytes1(uint8(proof[815]) ^ 0x01);
        assertFalse(ApkVerifier.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), proof));
    }

    function test_rejectsPointOutsideG1() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        bytes memory proof = ApkFixtures.proof();
        // a curve point that is not a multiple of the generator, in place of the quotient commitment
        bytes memory bad = Curve.toBe192(CurveFixtures.g1Vectors()[7].p);
        for (uint256 i = 0; i < 192; i++) {
            proof[384 + i] = bad[i];
        }
        assertFalse(ApkVerifier.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), proof));
    }

    function test_rejectsDifferentApk() public view {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        // the BLS12-381 generator is on the curve but is not this proof's apk
        bytes memory g = abi.encodePacked(
            bytes16(0),
            hex"17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            bytes16(0),
            hex"08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        );
        assertFalse(ApkVerifier.verifySimple(s, g, ApkFixtures.bitmask(), ApkFixtures.proof()));
    }

    function test_reverts() public {
        Installed memory s = ApkVerifier.install(ApkFixtures.vk(), ApkFixtures.keyset());
        vm.expectRevert("ApkVerifier: bitmask");
        h.verifySimple(s, ApkFixtures.apk(), hex"25", ApkFixtures.proof());
        vm.expectRevert("ApkVerifier: apk is the identity");
        h.verifySimple(s, new bytes(128), ApkFixtures.bitmask(), ApkFixtures.proof());
        vm.expectRevert("ApkProof: length");
        h.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), new bytes(1247));
    }

    function test_installRejectsBadKeyset() public {
        bytes memory ks = ApkFixtures.keyset();
        // keyset_size 0
        bytes memory zero = ks;
        for (uint256 i = 392; i < 400; i++) {
            zero[i] = 0;
        }
        vm.expectRevert("ApkVerifier: keyset size");
        h.install(ApkFixtures.vk(), zero);
        // domain size 12 is not in the table
        bytes memory bad = ApkFixtures.keyset();
        bad[391] = 0x0c;
        vm.expectRevert("ApkVerifier: domain size");
        h.install(ApkFixtures.vk(), bad);
    }
}