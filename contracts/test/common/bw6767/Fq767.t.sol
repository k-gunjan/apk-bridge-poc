// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Fq767.sol";
import "../../fixtures/Fq767Fixtures.sol";

contract FqHarness {
    function inverse(Fq memory x) external view returns (Fq memory) {
        return Fq767.inverse(x);
    }

    function fromBe96(bytes memory b) external pure returns (Fq memory) {
        return Fq767.fromBe96(b);
    }
}

contract Fq767Test is Test {
    using Fq767 for Fq;

    FqHarness h = new FqHarness();

    function _pm1() internal pure returns (Fq memory) {
        return Fq(Fq767.P_A, Fq767.P_B, Fq767.P_C - 1);
    }

    function _assertEq(Fq memory x, Fq memory y) internal pure {
        assertEq(x.a, y.a, "a");
        assertEq(x.b, y.b, "b");
        assertEq(x.c, y.c, "c");
    }

    function test_modulusMatchesRust() public pure {
        assertEq(Fq767.P_A, Fq767Fixtures.P_A);
        assertEq(Fq767.P_B, Fq767Fixtures.P_B);
        assertEq(Fq767.P_C, Fq767Fixtures.P_C);
        assertEq(Fq767.P_A >> 255, 0);
    }

    function test_fixtures() public view {
        FqVector[] memory vs = Fq767Fixtures.vectors();
        for (uint256 i = 0; i < vs.length; i++) {
            FqVector memory v = vs[i];
            _assertEq(v.a.add(v.b), v.add);
            _assertEq(v.a.sub(v.b), v.sub);
            _assertEq(v.a.mul(v.b), v.mul);
            _assertEq(v.a.pow(v.e), v.powAE);
            if (!v.a.isZero()) _assertEq(v.a.inverse(), v.invA);
        }
    }

    function test_edges() public view {
        Fq memory m1 = _pm1();
        _assertEq(m1.add(Fq767.one()), Fq767.zero());
        _assertEq(Fq767.zero().sub(Fq767.one()), m1);
        _assertEq(Fq767.one().neg(), m1);
        _assertEq(Fq767.zero().neg(), Fq767.zero());
        _assertEq(m1.mul(m1), Fq767.one());
        _assertEq(m1.add(m1), m1.sub(Fq767.one()));
        _assertEq(Fq767.zero().pow(0), Fq767.one());
        // carries across all three words
        Fq memory x = Fq(0, type(uint256).max, type(uint256).max);
        _assertEq(x.add(Fq767.one()), Fq(1, 0, 0));
        _assertEq(Fq(1, 0, 0).sub(Fq767.one()), x);
    }

    function test_inverseZeroReverts() public {
        vm.expectRevert("Fq767: inverse of zero");
        h.inverse(Fq767.zero());
    }

    function test_mulSmall() public pure {
        Fq memory x = _pm1();
        _assertEq(x.mulSmall(0), Fq767.zero());
        _assertEq(x.mulSmall(1), x);
        _assertEq(x.mulSmall(2), x.double());
        _assertEq(x.mulSmall(3), x.double().add(x));
        _assertEq(x.mulSmall(8), x.double().double().double());
    }

    function testFuzz_ring(uint256 a0, uint256 a1, uint256 a2, uint256 b0, uint256 b1, uint256 b2) public view {
        Fq memory a = _reduce(a0, a1, a2);
        Fq memory b = _reduce(b0, b1, b2);
        _assertEq(a.mul(b), b.mul(a));
        _assertEq(a.add(b).sub(b), a);
        _assertEq(a.add(a.neg()), Fq767.zero());
        _assertEq(a.square(), a.mul(a));
        if (!a.isZero()) _assertEq(a.mul(a.inverse()), Fq767.one());
    }

    /// @dev Top word below p's top word, so the value is below p.
    function _reduce(uint256 a, uint256 b, uint256 c) internal pure returns (Fq memory) {
        return Fq(a % Fq767.P_A, b, c);
    }

    function test_decoders() public {
        Fq memory m1 = _pm1();
        bytes memory b = m1.toBe96();
        assertEq(b.length, 96);
        _assertEq(h.fromBe96(b), m1);

        vm.expectRevert("Fq767: not reduced");
        h.fromBe96(abi.encodePacked(Fq767.P_A, Fq767.P_B, Fq767.P_C));
        vm.expectRevert("Fq767: len96");
        h.fromBe96(new bytes(95));
    }
}