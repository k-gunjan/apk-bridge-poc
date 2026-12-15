// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../../src/core/apk/piop/AffineAddition.sol";
import "../../../fixtures/ApkFixtures.sol";

contract AffineAdditionHarness {
    function apkPlusSeed(Fr memory x, Fr memory y) external view returns (Fr memory, Fr memory) {
        return AffineAddition.apkPlusSeed(x, y);
    }
}

contract AffineAdditionTest is Test {
    AffineAdditionHarness h = new AffineAdditionHarness();

    function _eq(Fr memory a, Fr memory b) internal pure {
        assertTrue(Fr381.eq(a, b));
    }

    /// @dev The proof's register evaluations: keyset x, y then partial sums x, y, each 48 bytes.
    function _evals() internal pure returns (AffineEvals memory e) {
        bytes memory p = ApkFixtures.proof();
        bytes memory ev = new bytes(192);
        for (uint256 i = 0; i < 192; i++) {
            ev[i] = p[576 + i];
        }
        e = AffineEvals(_fr(ev, 0), _fr(ev, 1), _fr(ev, 2), _fr(ev, 3));
    }

    function _fr(bytes memory b, uint256 i) internal pure returns (Fr memory) {
        bytes memory s = new bytes(48);
        for (uint256 j = 0; j < 48; j++) {
            s[j] = b[48 * i + j];
        }
        return Fr381.fromBe48(s);
    }

    function _apk() internal pure returns (Fr memory x, Fr memory y) {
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

    function test_apkPlusSeed() public view {
        ApkExpect memory e = ApkFixtures.expect();
        (Fr memory x, Fr memory y) = _apk();
        (Fr memory sx, Fr memory sy) = AffineAddition.apkPlusSeed(x, y);
        _eq(sx, e.apkPlusHx);
        _eq(sy, e.apkPlusHy);
    }

    function test_apkPlusSeedEdges() public {
        // h + h = -h
        (Fr memory x, Fr memory y) = h.apkPlusSeed(Fr381.zero(), Fr381.fromUint(2));
        _eq(x, Fr381.zero());
        _eq(y, Fr381.neg(Fr381.fromUint(2)));
        // h + (-h) is the identity
        vm.expectRevert("AffineAddition: apk is the negated seed");
        h.apkPlusSeed(Fr381.zero(), Fr381.neg(Fr381.fromUint(2)));
    }

    function test_constraints() public view {
        ApkExpect memory e = ApkFixtures.expect();
        Lagrange memory l = Lagrange(e.vanishing, e.lFirst, e.lLast, e.zetaMinusOmegaInv, e.zetaOmega);
        Fr[5] memory a = AffineAddition.constraints(_evals(), e.bZeta, l, e.apkPlusHx, e.apkPlusHy);
        _eq(a[0], e.a1);
        _eq(a[1], e.a2);
        _eq(a[2], e.a3);
        _eq(a[3], e.a4);
        _eq(a[4], e.a5);
        _eq(AffineAddition.aggregate(a, e.phi), e.w);
    }

    function test_linearization() public view {
        ApkExpect memory e = ApkFixtures.expect();
        (Fr memory s0, Fr memory s1) = AffineAddition.linearization(_evals(), e.bZeta, e.phi, e.zetaMinusOmegaInv);
        _eq(s0, e.s0);
        _eq(s1, e.s1);
    }
}
