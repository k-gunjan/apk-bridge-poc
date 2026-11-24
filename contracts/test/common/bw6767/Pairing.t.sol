// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Pairing.sol";
import "../../fixtures/PairingFixtures.sol";

contract PairingTest is Test {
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
        assertEq(Pairing.LOOP2_POS >> 128, 1);
        assertEq(Pairing.LOOP2_NEG >> 127, 0);
        assertEq(Pairing.LOOP2_POS & Pairing.LOOP2_NEG, 0);
        assertEq(Pairing.X_PLUS_1_DIV_3 * 3, Pairing.X + 1);
    }

    function test_millerLoop() public view {
        PairingVector[] memory vs = PairingFixtures.pairingVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            PairingVector memory v = vs[i];
            (Pt[] memory ps, Pt[] memory qs) = _two(v.p1, v.q1, v.p2, v.q2);
            assertTrue(Fq6Lib.eq(Pairing.millerLoop(ps, qs), v.ml));
        }
    }

    function test_pairing() public view {
        PairingVector[] memory vs = PairingFixtures.pairingVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            PairingVector memory v = vs[i];
            (Pt[] memory ps, Pt[] memory qs) = _two(v.p1, v.q1, v.p2, v.q2);
            assertTrue(Fq6Lib.eq(Pairing.finalExponentiation(Pairing.millerLoop(ps, qs)), v.out));
        }
        assertTrue(Fq6Lib.eq(Pairing.finalExponentiation(vs[2].ml), Fq6Lib.one()));
    }

    function test_finalExponentiation() public view {
        FeVector[] memory vs = PairingFixtures.feVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            assertTrue(Fq6Lib.eq(Pairing.finalExponentiation(vs[i].f), vs[i].out));
        }
    }

    function test_pairingCheck() public view {
        Pt memory g1 = G1.generator();
        Pt memory g2 = G2.generator();
        Pt memory p = Curve.mul(g1, 0, 7);
        Pt memory q = Curve.mul(g2, 0, 11);

        // e(7 G1, 11 G2) = e(77 G1, G2) = e(G1, 77 G2), so the product with the negated one is 1
        (Pt[] memory ps, Pt[] memory qs) = _two(p, q, Curve.neg(Curve.mul(g1, 0, 77)), g2);
        assertTrue(Pairing.pairingCheck(ps, qs));
        (ps, qs) = _two(Curve.mul(g1, 0, 77), g2, Curve.neg(g1), Curve.mul(g2, 0, 77));
        assertTrue(Pairing.pairingCheck(ps, qs));

        // a wrong relation, and the identity cases
        (ps, qs) = _two(p, q, Curve.neg(Curve.mul(g1, 0, 78)), g2);
        assertFalse(Pairing.pairingCheck(ps, qs));
        (ps, qs) = _pair(p, q);
        assertFalse(Pairing.pairingCheck(ps, qs));
        (ps, qs) = _pair(Curve.infinity(), q);
        assertTrue(Pairing.pairingCheck(ps, qs));
        assertTrue(Fq6Lib.eq(Pairing.pairing(Curve.infinity(), g2), Fq6Lib.one()));
    }
}