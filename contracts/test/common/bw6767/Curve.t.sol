// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Curve.sol";
import "../../fixtures/CurveFixtures.sol";

contract CurveHarness {
    function fromBe192G1(bytes memory d) external view returns (Pt memory) {
        return G1.fromBe192(d);
    }

    function msm(Pt[] memory ps, Fr[] memory ks) external view returns (Pt memory) {
        return Curve.msm(ps, ks);
    }
}

contract CurveTest is Test {
    CurveHarness h = new CurveHarness();

    function _eq(Pt memory a, Pt memory b) internal pure {
        assertTrue(Curve.eq(a, b));
    }

    function _check(CurveVector[] memory vs) internal view {
        for (uint256 i = 0; i < vs.length; i++) {
            CurveVector memory v = vs[i];
            _eq(Curve.add(v.p, v.q), v.add);
            _eq(Curve.double(v.p), v.dbl);
            _eq(Curve.neg(v.p), v.neg);
            _eq(Curve.mul(v.p, v.khi, v.klo), v.mulPk);
        }
    }

    function test_generators() public view {
        Generators memory g = CurveFixtures.generators();
        _eq(G1.generator(), g.g1);
        _eq(G2.generator(), g.g2);
        assertTrue(G1.isOnCurve(g.g1));
        assertTrue(G2.isOnCurve(g.g2));
        assertFalse(G1.isOnCurve(g.g2));
    }

    function test_g1Fixtures() public view {
        _check(CurveFixtures.g1Vectors());
    }

    function test_g2Fixtures() public view {
        _check(CurveFixtures.g2Vectors());
    }

    function test_onCurve() public view {
        CurveVector[] memory v1 = CurveFixtures.g1Vectors();
        CurveVector[] memory v2 = CurveFixtures.g2Vectors();
        for (uint256 i = 0; i < v1.length; i++) {
            assertTrue(G1.isOnCurve(v1[i].p) && G1.isOnCurve(v1[i].mulPk));
            assertTrue(G2.isOnCurve(v2[i].p) && G2.isOnCurve(v2[i].mulPk));
        }
        Pt memory bad = G1.generator();
        bad.y = Fq767.add(bad.y, Fq767.one());
        assertFalse(G1.isOnCurve(bad));
    }

    function test_group() public view {
        Pt memory g = G1.generator();
        Pt memory g2 = Curve.double(g);
        Pt memory g3 = Curve.add(g2, g);
        _eq(Curve.add(g, g2), g3);
        _eq(Curve.mul(g, 0, 3), g3);
        _eq(Curve.add(g3, Curve.neg(g3)), Curve.infinity());
        _eq(Curve.add(Curve.add(g, g2), g3), Curve.add(g, Curve.add(g2, g3)));
        _eq(Curve.mul(g3, 0, 5), Curve.mul(g, 0, 15));
        // the scalar r annihilates the generators
        Fr memory r = Fr(Fr381.R_HI, Fr381.R_LO);
        _eq(Curve.mulFr(g, r), Curve.infinity());
        _eq(Curve.mulFr(G2.generator(), r), Curve.infinity());
    }

    function test_msm() public view {
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        Pt[] memory ps = new Pt[](3);
        Fr[] memory ks = new Fr[](3);
        Pt memory expect = Curve.infinity();
        for (uint256 i = 0; i < 3; i++) {
            CurveVector memory v = vs[6 + i];
            ps[i] = v.p;
            ks[i] = Fr(v.khi, v.klo);
            expect = Curve.add(expect, v.mulPk);
        }
        _eq(h.msm(ps, ks), expect);
    }

    function test_msmEdgeCases() public view {
        Pt memory g = G1.generator();
        Pt[] memory ps = new Pt[](4);
        Fr[] memory ks = new Fr[](4);
        // infinity, a zero scalar, g twice (the adds meet as a doubling), and -g cancelling one of them
        (ps[0], ks[0]) = (Curve.infinity(), Fr(0, 7));
        (ps[1], ks[1]) = (g, Fr381.zero());
        (ps[2], ks[2]) = (g, Fr(0, 5));
        (ps[3], ks[3]) = (g, Fr(0, 5));
        _eq(h.msm(ps, ks), Curve.mulFr(g, Fr(0, 10)));
        ps[3] = Curve.neg(g);
        _eq(h.msm(ps, ks), Curve.infinity());
        _eq(h.msm(new Pt[](0), new Fr[](0)), Curve.infinity());
    }

    function test_msmRevertsOnLengthMismatch() public {
        vm.expectRevert("Curve: msm length");
        h.msm(new Pt[](2), new Fr[](1));
    }

    /// forge-config: default.fuzz.runs = 16
    function testFuzz_msmMatchesSum(uint256 hi0, uint256 lo0, uint256 hi1, uint256 lo1) public view {
        Fr memory k0 = Fr(bound(hi0, 0, Fr381.R_HI - 1), lo0);
        Fr memory k1 = Fr(bound(hi1, 0, Fr381.R_HI - 1), lo1);
        Pt[] memory ps = new Pt[](2);
        Fr[] memory ks = new Fr[](2);
        (ps[0], ks[0]) = (G1.generator(), k0);
        (ps[1], ks[1]) = (CurveFixtures.g1Vectors()[0].p, k1);
        _eq(h.msm(ps, ks), Curve.add(Curve.mulFr(ps[0], k0), Curve.mulFr(ps[1], k1)));
    }

    function test_decoders() public {
        Pt memory g = G1.generator();
        bytes memory enc = Curve.toBe192(g);
        assertEq(enc.length, 192);
        _eq(h.fromBe192G1(enc), g);
        _eq(h.fromBe192G1(new bytes(192)), Curve.infinity());

        vm.expectRevert("Curve: not on curve");
        h.fromBe192G1(Curve.toBe192(G2.generator()));
        vm.expectRevert("Curve: len192");
        h.fromBe192G1(new bytes(191));
        bytes memory unreduced = abi.encodePacked(Fq767.P_A, Fq767.P_B, Fq767.P_C, uint256(0), uint256(0), uint256(1));
        vm.expectRevert("Fq767: not reduced");
        h.fromBe192G1(unreduced);
    }
}