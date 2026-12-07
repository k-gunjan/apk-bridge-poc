// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Pairing.sol";
import "../../fixtures/PairingFixtures.sol";
import "../../TestLines.sol";

/// The kernel needs a call frame of its own for each operation.
contract PairingHarness {
    function millerLoop(Pt[] memory ps, address[] memory ls) external view returns (Fq6 memory) {
        return Pairing.millerLoop(ps, ls);
    }

    function pairingProduct(Pt[] memory ps, address[] memory ls) external view returns (Fq6 memory) {
        return FinalExp.finalExponentiation(Pairing.millerLoop(ps, ls));
    }

    function finalExponentiation(Fq6 memory f) external view returns (Fq6 memory) {
        return FinalExp.finalExponentiation(f);
    }
}

contract PairingTest is Test {
    PairingHarness h = new PairingHarness();
    G2Lines g2Lines = new G2Lines();

    function _ls(Pt[] memory qs) internal returns (address[] memory) {
        return TestLines.forPoints(g2Lines, qs);
    }

    /// @dev Equal up to a nonzero factor in Fq3, which the final exponentiation removes (it starts with q^3 - 1). The
    /// vertical lines that the Miller loop leaves out are such factors, and which ones depends on the addition chain.
    function _sameUpToFq3(Fq6 memory x, Fq6 memory y) internal view returns (bool) {
        Fq6 memory q = Fq6Lib.mul(x, Fq6Lib.inverse(y));
        return !Fq3Lib.isZero(q.c0) && Fq3Lib.isZero(q.c1);
    }

    function _pair(Pt memory p, Pt memory q) internal pure returns (Pt[] memory ps, Pt[] memory qs) {
        ps = new Pt[](1);
        qs = new Pt[](1);
        ps[0] = p;
        qs[0] = q;
    }

    function _two(Pt memory p1, Pt memory q1, Pt memory p2, Pt memory q2)
        internal
        pure
        returns (Pt[] memory ps, Pt[] memory qs)
    {
        ps = new Pt[](2);
        qs = new Pt[](2);
        ps[0] = p1;
        ps[1] = p2;
        qs[0] = q1;
        qs[1] = q2;
    }

    function test_loopConstants() public pure {
        assertEq(MillerPlan.X >> (MillerPlan.X_BITS - 1), 1);
        assertEq((MillerPlan.X + 1) >> (MillerPlan.X_BITS - 1), 1);
        assertEq(FinalExp.X_PLUS_1_DIV_3 * 3, FinalExp.X + 1);
        assertEq(FinalExp.X, MillerPlan.X);
    }

    function test_millerLoop() public {
        PairingVector[] memory vs = PairingFixtures.pairingVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            PairingVector memory v = vs[i];
            (Pt[] memory ps, Pt[] memory qs) = _two(v.p1, v.q1, v.p2, v.q2);
            assertTrue(_sameUpToFq3(h.millerLoop(ps, _ls(qs)), v.ml));
        }
    }

    function test_pairing() public {
        PairingVector[] memory vs = PairingFixtures.pairingVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            PairingVector memory v = vs[i];
            (Pt[] memory ps, Pt[] memory qs) = _two(v.p1, v.q1, v.p2, v.q2);
            assertTrue(Fq6Lib.eq(h.pairingProduct(ps, _ls(qs)), v.out));
        }
        assertTrue(Fq6Lib.eq(h.finalExponentiation(vs[2].ml), Fq6Lib.one()));
    }

    function test_finalExponentiation() public view {
        FeVector[] memory vs = PairingFixtures.feVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            assertTrue(Fq6Lib.eq(h.finalExponentiation(vs[i].f), vs[i].out));
        }
    }

    function test_pairingCheck() public {
        Pt memory g1 = G1.generator();
        Pt memory g2 = G2.generator();
        Pt memory p = Curve.mul(g1, 0, 7);
        Pt memory q = Curve.mul(g2, 0, 11);

        // e(7 G1, 11 G2) = e(77 G1, G2) = e(G1, 77 G2), so the product with the negated one is 1
        (Pt[] memory ps, Pt[] memory qs) = _two(p, q, Curve.neg(Curve.mul(g1, 0, 77)), g2);
        assertTrue(Pairing.pairingCheck(ps, _ls(qs)));
        (ps, qs) = _two(Curve.mul(g1, 0, 77), g2, Curve.neg(g1), Curve.mul(g2, 0, 77));
        assertTrue(Pairing.pairingCheck(ps, _ls(qs)));

        // a wrong relation, and the identity cases
        (ps, qs) = _two(p, q, Curve.neg(Curve.mul(g1, 0, 78)), g2);
        assertFalse(Pairing.pairingCheck(ps, _ls(qs)));
        (ps, qs) = _pair(p, q);
        assertFalse(Pairing.pairingCheck(ps, _ls(qs)));
        (ps, qs) = _pair(Curve.infinity(), q);
        assertTrue(Pairing.pairingCheck(ps, _ls(qs)));
        assertTrue(Fq6Lib.eq(h.pairingProduct(ps, _ls(qs)), Fq6Lib.one()));
    }
}