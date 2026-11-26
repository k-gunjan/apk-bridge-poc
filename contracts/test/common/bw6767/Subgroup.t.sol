// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Subgroup.sol";
import "../../fixtures/CurveFixtures.sol";

contract SubgroupTest is Test {
    function test_inSubgroup() public view {
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        assertTrue(Subgroup.isInG1(G1.generator()));
        assertTrue(Subgroup.isInG1(Curve.infinity()));
        // vectors 6, 8, 10, 12 hold multiples of the generator
        for (uint256 i = 6; i < vs.length; i += 2) {
            assertTrue(Subgroup.isInG1(vs[i].p));
            assertTrue(Subgroup.isInG1(vs[i].q));
        }
    }

    function test_notInSubgroup() public view {
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        // vectors 7, 9, 11, 13 hold random curve points, not multiples of the generator
        for (uint256 i = 7; i < vs.length; i += 2) {
            assertTrue(G1.isOnCurve(vs[i].p));
            assertFalse(Subgroup.isInG1(vs[i].p));
            assertFalse(Subgroup.isInG1(vs[i].q));
        }
        // (0, 1) is on y^2 = x^3 + 1 and has order 3
        Pt memory flex = Pt(Fq767.zero(), Fq767.one());
        assertTrue(G1.isOnCurve(flex));
        assertFalse(Subgroup.isInG1(flex));
    }

    function test_offCurve() public view {
        Pt memory bad = G1.generator();
        bad.y = Fq767.add(bad.y, Fq767.one());
        assertFalse(Subgroup.isInG1(bad));
    }
}