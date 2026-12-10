// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/core/apk/Apk.sol";
import "../../fixtures/ApkFixtures.sol";
import "../TestLines.sol";
import "../../fixtures/CurveFixtures.sol";

contract ApkHarness {
    function prepare(bytes memory vk, bytes memory ks) external view returns (Installed memory) {
        return Apk.prepare(vk, new address[](0), ks);
    }

    function verifySimple(Installed memory s, bytes memory apk, bytes memory mask, bytes memory proof)
        external
        view
        returns (bool)
    {
        return Apk.verifySimple(s, apk, mask, proof);
    }
}

contract ApkTest is Test {
    BitmaskTables tables = new BitmaskTables();
    ApkHarness h = new ApkHarness();
    address[] lines;

    function setUp() public {
        lines = TestLines.vkAddresses(TestLines.forVk(ApkFixtures.vk()), ApkFixtures.vk());
    }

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

    function test_prepare() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        ApkExpect memory e = ApkFixtures.expect();
        assertEq(s.keysetCommitment.domainSize, e.n);
        assertEq(s.keysetCommitment.keysetSize, e.k);
        _eq(s.domain.omega, e.omega);
    }

    function test_challengesMatchRust() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        ApkExpect memory e = ApkFixtures.expect();
        (Fr memory ax, Fr memory ay) = _apkCoords();
        SimpleProof memory p = ApkProofLib.decodeProof(ApkFixtures.proof());
        Challenges memory ch = Apk.challenges(s, ax, ay, ApkFixtures.bitmask(), p);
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
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        assertTrue(Apk.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof()));
    }

    function test_rejectsWrongBitmask() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        bytes memory mask = ApkFixtures.bitmask();
        mask[0] = bytes1(uint8(mask[0]) ^ 0x02);
        assertFalse(Apk.verifySimple(s, ApkFixtures.apk(), mask, ApkFixtures.proof()));
    }

    function test_rejectsTamperedProof() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        bytes memory proof = ApkFixtures.proof();
        // flip the low bit of q_zeta (bytes 768..815 hold it big-endian)
        proof[815] = bytes1(uint8(proof[815]) ^ 0x01);
        assertFalse(Apk.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), proof));
    }

    function test_rejectsPointOutsideG1() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        bytes memory proof = ApkFixtures.proof();
        // a curve point that is not a multiple of the generator, in place of the quotient commitment
        bytes memory bad = Curve.toBe192(CurveFixtures.g1Vectors()[7].p);
        for (uint256 i = 0; i < 192; i++) {
            proof[384 + i] = bad[i];
        }
        assertFalse(Apk.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), proof));
    }

    function test_rejectsDifferentApk() public view {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        // the BLS12-381 generator is on the curve but is not this proof's apk
        bytes memory g = abi.encodePacked(
            bytes16(0),
            hex"17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            bytes16(0),
            hex"08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        );
        assertFalse(Apk.verifySimple(s, g, ApkFixtures.bitmask(), ApkFixtures.proof()));
    }

    function test_reverts() public {
        Installed memory s = Apk.prepare(ApkFixtures.vk(), lines, ApkFixtures.keysetCommitment());
        s.tables = tables;
        vm.expectRevert("Apk: bitmask");
        h.verifySimple(s, ApkFixtures.apk(), hex"25", ApkFixtures.proof());
        vm.expectRevert("Apk: apk is the identity");
        h.verifySimple(s, new bytes(128), ApkFixtures.bitmask(), ApkFixtures.proof());
        vm.expectRevert("ApkProof: length");
        h.verifySimple(s, ApkFixtures.apk(), ApkFixtures.bitmask(), new bytes(1247));
    }

    function test_checkKeysetCommitment() public view {
        assertTrue(Apk.checkKeysetCommitment(ApkFixtures.keysetCommitment()));
    }

    function test_checkRejectsBadSizes() public view {
        bytes memory kc = ApkFixtures.keysetCommitment();
        // keysetSize 0
        for (uint256 i = 392; i < 400; i++) {
            kc[i] = 0;
        }
        assertFalse(Apk.checkKeysetCommitment(kc));
        // keysetSize equal to the domain size
        kc[399] = 0x0b;
        assertFalse(Apk.checkKeysetCommitment(kc));
        // domain size 12 is not in the table
        bytes memory bad = ApkFixtures.keysetCommitment();
        bad[391] = 0x0c;
        assertFalse(Apk.checkKeysetCommitment(bad));
    }

    function test_checkRejectsBadEncoding() public view {
        assertFalse(Apk.checkKeysetCommitment(new bytes(399)));
        assertFalse(Apk.checkKeysetCommitment(""));
        // unreduced x of pks0
        bytes memory kc = ApkFixtures.keysetCommitment();
        for (uint256 i = 0; i < 96; i++) {
            kc[i] = 0xff;
        }
        assertFalse(Apk.checkKeysetCommitment(kc));
        // y of pks1 off the curve
        kc = ApkFixtures.keysetCommitment();
        kc[383] = bytes1(uint8(kc[383]) ^ 0x01);
        assertFalse(Apk.checkKeysetCommitment(kc));
    }

    /// The keyset commitment is trusted: a point on the curve but outside G1 is accepted.
    function test_checkAcceptsPointOutsideG1() public view {
        bytes memory kc = ApkFixtures.keysetCommitment();
        bytes memory bad = Curve.toBe192(CurveFixtures.g1Vectors()[7].p);
        for (uint256 i = 0; i < 192; i++) {
            kc[i] = bad[i];
        }
        assertTrue(Apk.checkKeysetCommitment(kc));
    }
}
