// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Fr381.sol";
import "../../fixtures/Fr381Fixtures.sol";

contract FrHarness {
    function inverse(Fr memory x) external view returns (Fr memory) {
        return Fr381.inverse(x);
    }

    function batchInverse(Fr[] memory xs) external view returns (Fr[] memory) {
        return Fr381.batchInverse(xs);
    }

    function fromBe48(bytes memory b) external pure returns (Fr memory) {
        return Fr381.fromBe48(b);
    }

    function fromEip2537(bytes memory b) external pure returns (Fr memory) {
        return Fr381.fromEip2537(b);
    }
}

contract Fr381Test is Test {
    using Fr381 for Fr;

    FrHarness h = new FrHarness();

    function _rm1() internal pure returns (Fr memory) {
        return Fr(Fr381.R_HI, Fr381.R_LO - 1);
    }

    function _assertEq(Fr memory x, Fr memory y) internal pure {
        assertEq(x.hi, y.hi, "hi");
        assertEq(x.lo, y.lo, "lo");
    }

    function test_modulusMatchesRust() public pure {
        assertEq(Fr381.R_HI, Fr381Fixtures.R_HI);
        assertEq(Fr381.R_LO, Fr381Fixtures.R_LO);
    }

    function test_fixtures() public view {
        FrVector[] memory vs = Fr381Fixtures.vectors();
        for (uint256 i = 0; i < vs.length; i++) {
            FrVector memory v = vs[i];
            _assertEq(v.a.add(v.b), v.add);
            _assertEq(v.a.sub(v.b), v.sub);
            _assertEq(v.a.mul(v.b), v.mul);
            _assertEq(v.a.pow(v.e), v.powAE);
            if (!v.a.isZero()) _assertEq(v.a.inverse(), v.invA);
        }
    }

    function test_edges() public view {
        Fr memory m1 = _rm1();
        _assertEq(m1.add(Fr381.one()), Fr381.zero());
        _assertEq(Fr381.zero().sub(Fr381.one()), m1);
        _assertEq(Fr381.one().neg(), m1);
        _assertEq(Fr381.zero().neg(), Fr381.zero());
        _assertEq(m1.mul(m1), Fr381.one());
        _assertEq(m1.add(m1), m1.sub(Fr381.one()));
        _assertEq(Fr381.zero().pow(0), Fr381.one());
    }

    function test_inverseZeroReverts() public {
        vm.expectRevert("Fr381: inverse of zero");
        h.inverse(Fr381.zero());
    }

    function testFuzz_ring(uint256 ah, uint256 al, uint256 bh, uint256 bl) public view {
        Fr memory a = _reduce(ah, al);
        Fr memory b = _reduce(bh, bl);
        _assertEq(a.mul(b), b.mul(a));
        _assertEq(a.add(b).sub(b), a);
        _assertEq(a.add(a.neg()), Fr381.zero());
        _assertEq(a.square(), a.mul(a));
        if (!a.isZero()) _assertEq(a.mul(a.inverse()), Fr381.one());
    }

    function _reduce(uint256 hi, uint256 lo) internal pure returns (Fr memory) {
        Fr memory x = Fr(hi % (Fr381.R_HI + 1), lo);
        if (!x.isReduced()) x = Fr(hi % Fr381.R_HI, lo);
        return x;
    }

    function test_batchInverse() public view {
        FrVector[] memory vs = Fr381Fixtures.vectors();
        Fr[] memory xs = new Fr[](vs.length - 1);
        for (uint256 i = 1; i < vs.length; i++) {
            xs[i - 1] = vs[i].a.isZero() ? Fr381.one() : vs[i].a;
        }
        Fr[] memory ys = Fr381.batchInverse(xs);
        for (uint256 i = 0; i < xs.length; i++) {
            _assertEq(ys[i], xs[i].inverse());
        }
        assertEq(Fr381.batchInverse(new Fr[](0)).length, 0);
    }

    function test_batchInverseZeroReverts() public {
        Fr[] memory xs = new Fr[](2);
        xs[0] = Fr381.one();
        xs[1] = Fr381.zero();
        vm.expectRevert("Fr381: inverse of zero");
        h.batchInverse(xs);
    }

    function test_sumMulSumHorner() public view {
        Fr[] memory c = new Fr[](3);
        c[0] = Fr381.fromUint(5);
        c[1] = Fr381.fromUint(7);
        c[2] = Fr381.fromUint(11);
        _assertEq(Fr381.sum(c), Fr381.fromUint(23));
        Fr[] memory w = new Fr[](3);
        w[0] = Fr381.fromUint(1);
        w[1] = Fr381.fromUint(2);
        w[2] = Fr381.fromUint(3);
        _assertEq(Fr381.mulSum(c, w), Fr381.fromUint(5 + 14 + 33));
        // 5 + 7*3 + 11*9 = 125
        _assertEq(Fr381.horner(c, Fr381.fromUint(3)), Fr381.fromUint(125));
    }

    function test_decoders() public {
        Fr memory m1 = _rm1();
        bytes memory b = m1.toBe48();
        assertEq(b.length, 48);
        _assertEq(h.fromBe48(b), m1);

        bytes memory rBytes = Codec.toBe48(Fr381.R_HI, Fr381.R_LO);
        vm.expectRevert("Fr381: not reduced");
        h.fromBe48(rBytes);

        _assertEq(h.fromEip2537(abi.encodePacked(m1.hi, m1.lo)), m1);
        vm.expectRevert("Fr381: padding");
        h.fromEip2537(abi.encodePacked(uint256(1) << 128, uint256(0)));
        vm.expectRevert("Fr381: len64");
        h.fromEip2537(new bytes(48));

        _assertEq(Fr381.fromChallenge(bytes16(uint128(0xdeadbeef))), Fr(0, 0xdeadbeef));
        _assertEq(Fr381.fromChallenge(bytes16(type(uint128).max)), Fr(0, type(uint128).max));
    }
}