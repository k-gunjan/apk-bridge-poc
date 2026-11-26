// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/poly/Domain.sol";
import "../../fixtures/ApkFixtures.sol";

contract DomainHarness {
    function make(uint256 n) external view returns (Domain memory) {
        return DomainLib.make(n);
    }
}

contract DomainTest is Test {
    DomainHarness h = new DomainHarness();

    function _eq(Fr memory a, Fr memory b) internal pure {
        assertTrue(Fr381.eq(a, b));
    }

    function test_makeMatchesRust() public view {
        ApkExpect memory e = ApkFixtures.expect();
        Domain memory d = DomainLib.make(e.n);
        _eq(d.omega, e.omega);
        _eq(d.omegaInv, e.omegaInv);
        _eq(d.nInv, e.nInv);
    }

    function test_makeIsPrimitive() public view {
        uint256[3] memory ns = [uint256(3), 1551, 3243];
        for (uint256 i = 0; i < ns.length; i++) {
            Domain memory d = DomainLib.make(ns[i]);
            _eq(Fr381.pow(d.omega, ns[i]), Fr381.one());
            _eq(Fr381.mul(d.omega, d.omegaInv), Fr381.one());
            _eq(Fr381.mul(Fr381.fromUint(ns[i]), d.nInv), Fr381.one());
        }
        // 1551 = 3 * 11 * 47: omega^(n / q) != 1 for each prime factor
        Domain memory d1551 = DomainLib.make(1551);
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 517), Fr381.one()));
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 141), Fr381.one()));
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 33), Fr381.one()));
    }

    function test_makeRejectsNonDivisor() public {
        vm.expectRevert("Domain: n does not divide r-1");
        h.make(13);
        vm.expectRevert("Domain: size");
        h.make(0);
    }

    function test_sizes() public pure {
        assertTrue(DomainLib.isSupportedSize(11));
        assertTrue(DomainLib.isSupportedSize(1551));
        assertFalse(DomainLib.isSupportedSize(10177));
        assertFalse(DomainLib.isSupportedSize(30531));
        assertFalse(DomainLib.isSupportedSize(12));
    }

    function test_evaluateMatchesRust() public view {
        ApkExpect memory e = ApkFixtures.expect();
        Domain memory d = Domain(e.n, e.omega, e.omegaInv, e.nInv);
        (Lagrange memory l, Fr memory b) = DomainLib.evaluate(d, e.zeta, ApkFixtures.bitmask(), e.k);
        _eq(l.vanishing, e.vanishing);
        _eq(l.lFirst, e.lFirst);
        _eq(l.lLast, e.lLast);
        _eq(l.zetaMinusOmegaInv, e.zetaMinusOmegaInv);
        _eq(l.zetaOmega, e.zetaOmega);
        _eq(b, e.bZeta);
    }
}