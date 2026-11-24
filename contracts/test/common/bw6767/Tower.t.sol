// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Fq6.sol";
import "../../fixtures/TowerFixtures.sol";

contract TowerHarness {
    function inverse3(Fq3 memory x) external view returns (Fq3 memory) {
        return Fq3Lib.inverse(x);
    }

    function inverse6(Fq6 memory x) external view returns (Fq6 memory) {
        return Fq6Lib.inverse(x);
    }
}

contract TowerTest is Test {
    TowerHarness h = new TowerHarness();

    function _eq3(Fq3 memory x, Fq3 memory y) internal pure {
        assertTrue(Fq3Lib.eq(x, y));
    }

    function _eq6(Fq6 memory x, Fq6 memory y) internal pure {
        assertTrue(Fq6Lib.eq(x, y));
    }

    function test_fq3Fixtures() public view {
        Fq3Vector[] memory vs = TowerFixtures.fq3Vectors();
        for (uint256 i = 0; i < vs.length; i++) {
            Fq3Vector memory v = vs[i];
            _eq3(Fq3Lib.add(v.a, v.b), v.add);
            _eq3(Fq3Lib.sub(v.a, v.b), v.sub);
            _eq3(Fq3Lib.neg(v.a), v.neg);
            _eq3(Fq3Lib.mul(v.a, v.b), v.mul);
            _eq3(Fq3Lib.square(v.a), v.sq);
            _eq3(Fq3Lib.mulByU(v.a), v.mulU);
            _eq3(Fq3Lib.mulByFq(v.a, v.b.c0), v.mulK);
            _eq3(Fq3Lib.frobenius(v.a, 1), v.f1);
            _eq3(Fq3Lib.frobenius(v.a, 2), v.f2);
            if (!Fq3Lib.isZero(v.a)) _eq3(Fq3Lib.inverse(v.a), v.inv);
        }
    }

    function test_fq6Fixtures() public view {
        Fq6Vector[] memory vs = TowerFixtures.fq6Vectors();
        for (uint256 i = 0; i < vs.length; i++) {
            Fq6Vector memory v = vs[i];
            _eq6(Fq6Lib.add(v.a, v.b), v.add);
            _eq6(Fq6Lib.sub(v.a, v.b), v.sub);
            _eq6(Fq6Lib.mul(v.a, v.b), v.mul);
            _eq6(Fq6Lib.square(v.a), v.sq);
            _eq6(Fq6Lib.conjugate(v.a), v.conj);
            _eq6(Fq6Lib.frobenius(v.a, 1), v.f1);
            _eq6(Fq6Lib.frobenius(v.a, 2), v.f2);
            _eq6(Fq6Lib.frobenius(v.a, 3), v.f3);
            _eq6(Fq6Lib.frobenius(v.a, 4), v.f4);
            _eq6(Fq6Lib.frobenius(v.a, 5), v.f5);
            _eq6(Fq6Lib.frobenius(v.a, 6), v.a);
            if (!Fq6Lib.isZero(v.a)) _eq6(Fq6Lib.inverse(v.a), v.inv);
        }
    }

    function test_lineFixtures() public view {
        LineVector[] memory vs = TowerFixtures.lineVectors();
        for (uint256 i = 0; i < vs.length; i++) {
            LineVector memory v = vs[i];
            _eq6(Fq6Lib.mulBy014(v.f, v.c0, v.c1, v.c4), v.out);
        }
    }

    function test_identities() public view {
        Fq6Vector[] memory vs = TowerFixtures.fq6Vectors();
        for (uint256 i = 5; i + 2 < vs.length; i++) {
            Fq6 memory a = vs[i].a;
            Fq6 memory b = vs[i + 1].a;
            Fq6 memory c = vs[i + 2].a;
            _eq6(Fq6Lib.mul(Fq6Lib.mul(a, b), c), Fq6Lib.mul(a, Fq6Lib.mul(b, c)));
            _eq6(Fq6Lib.mul(a, Fq6Lib.add(b, c)), Fq6Lib.add(Fq6Lib.mul(a, b), Fq6Lib.mul(a, c)));
            _eq6(Fq6Lib.mul(a, Fq6Lib.inverse(a)), Fq6Lib.one());
        }
    }

    function test_zeroAndOne() public {
        _eq3(Fq3Lib.mul(Fq3Lib.one(), Fq3Lib.one()), Fq3Lib.one());
        _eq6(Fq6Lib.mul(Fq6Lib.one(), Fq6Lib.one()), Fq6Lib.one());
        _eq6(Fq6Lib.add(Fq6Lib.one(), Fq6Lib.neg(Fq6Lib.one())), Fq6Lib.zero());
        vm.expectRevert("Fq767: inverse of zero");
        h.inverse3(Fq3Lib.zero());
        vm.expectRevert("Fq767: inverse of zero");
        h.inverse6(Fq6Lib.zero());
    }
}