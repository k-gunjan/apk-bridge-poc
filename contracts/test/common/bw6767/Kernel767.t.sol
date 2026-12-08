// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Fq6Slots.sol";
import "../../../src/common/bw6767/Msm.sol";
import "../../../src/common/bw6767/Pairing.sol";
import "../../TestLines.sol";
import "../../../src/common/bw6767/Subgroup.sol";
import "../../fixtures/CurveFixtures.sol";

/// One kernel operation per call, since the workspace needs a call frame of its own.
contract KernelHarness {
    uint256 constant ST = Kernel767.STRIDE;

    function enterTwice() external view {
        Kernel767.enter();
        Kernel767.enter();
    }

    function enterLate() external view {
        bytes memory b = new bytes(Kernel767.BASE);
        b[0] = 0x01;
        Kernel767.enter();
    }

    function enter() external view {
        Kernel767.enter();
    }

    /// @dev Memory full of ones before the kernel's workspace is prepared, and in what `alloc` hands out: the sums of
    /// slots need zeros between them. F^2 and F * line, as `fq6` and `line`.
    function dirty(Fq6 memory f, Fq[2] memory l, Fq[2] memory p) external view returns (Fq6 memory, Fq6 memory) {
        assembly ("memory-safe") {
            for { let i := mload(0x40) } lt(i, 0x10000) { i := add(i, 0x20) } { mstore(i, not(0)) }
        }
        Kernel767.enter();
        uint256 a = Fq6Slots.create();
        Fq6Slots.write(a, f);
        uint256 pt = Fq6Slots.alloc(4);
        bytes memory table = new bytes(192);
        for (uint256 i = 0; i < 2; i++) {
            Kernel767.store(pt + i * ST, p[i]);
            Kernel767.store(pt + (2 + i) * ST, Fq767.square(p[i]));
        }
        Fq6Slots.copy6(Kernel767.F0, a);
        Kernel767.fq6Square();
        Fq6 memory sq = Fq6Slots.read(Kernel767.F0);
        Fq6Slots.copy6(Kernel767.F0, a);
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := add(table, 0x20)
        }
        Kernel767.toTable(ptr, l[0]);
        Kernel767.toTable(ptr + 0x60, l[1]);
        Kernel767.fq6Line(ptr, pt);
        return (sq, Fq6Slots.read(Kernel767.F0));
    }

    function zero(Fq memory x) external view returns (bool) {
        Kernel767.enter();
        Kernel767.store(Kernel767.X, x);
        return Kernel767.isZero(Kernel767.X);
    }

    function load(Fq memory x) external view returns (Fq memory) {
        Kernel767.enter();
        Kernel767.store(Kernel767.X, x);
        return Kernel767.load(Kernel767.X);
    }

    function halve(Fq memory x) external view returns (Fq memory) {
        Kernel767.enter();
        Kernel767.store(Kernel767.X, x);
        Kernel767.halve(Kernel767.X, 1);
        return Kernel767.load(Kernel767.X);
    }

    function fq6(uint256 op, Fq6 memory f, Fq6 memory g) external view returns (Fq6 memory) {
        Kernel767.enter();
        Fq6Slots.write(Kernel767.F0, f);
        Fq6Slots.write(Kernel767.G0, g);
        if (op == 0) Kernel767.fq6Square();
        if (op == 1) Kernel767.fq6Mul();
        if (op == 2) Kernel767.fq6CyclotomicSquare();
        if (op == 3) Kernel767.fq6Conjugate();
        return Fq6Slots.read(Kernel767.F0);
    }

    /// F after fq6Line with the line w || u and the point p.
    function line(Fq6 memory f, Fq[2] memory l, Fq[2] memory p) external view returns (Fq6 memory) {
        Kernel767.enter();
        Fq6Slots.write(Kernel767.F0, f);
        bytes memory table = new bytes(192);
        uint256 pt = Fq6Slots.alloc(4);
        for (uint256 i = 0; i < 2; i++) {
            Kernel767.store(pt + i * ST, p[i]);
            Kernel767.store(pt + (2 + i) * ST, Fq767.square(p[i]));
        }
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := add(table, 0x20)
        }
        Kernel767.toTable(ptr, l[0]);
        Kernel767.toTable(ptr + 0x60, l[1]);
        Kernel767.fq6Line(ptr, pt);
        return Fq6Slots.read(Kernel767.F0);
    }

    /// The new R, L0, L2, L3 of g2Double (b = false) or g2Add.
    function g2(bool b, Fq[3] memory r, Fq[2] memory q) external view returns (Fq[6] memory o) {
        Kernel767.enter();
        for (uint256 i = 0; i < 3; i++) {
            Kernel767.store(Kernel767.RX + i * ST, r[i]);
        }
        for (uint256 i = 0; i < 2; i++) {
            Kernel767.store(Kernel767.BX + i * ST, q[i]);
        }
        if (b) Kernel767.g2Add();
        else Kernel767.g2Double();
        for (uint256 i = 0; i < 3; i++) {
            o[i] = Kernel767.load(Kernel767.RX + i * ST);
            o[3 + i] = Kernel767.load(Kernel767.L0 + i * ST);
        }
    }

    /// H and s of the mixed addition, from raw (QX, QY).
    function jac(Fq[3] memory p, Fq[2] memory q) external view returns (Fq memory, Fq memory) {
        Kernel767.enter();
        for (uint256 i = 0; i < 3; i++) {
            Kernel767.store(Kernel767.X + i * ST, p[i]);
        }
        Kernel767.store(Kernel767.QX, q[0]);
        Kernel767.store(Kernel767.QY, q[1]);
        Kernel767.jacAddBegin();
        return (Kernel767.load(Kernel767.H), Kernel767.load(Kernel767.S));
    }
}

contract Kernel767Test is Test {
    KernelHarness h = new KernelHarness();
    G2Lines g2Lines = new G2Lines();

    function _eq(Fq memory x, Fq memory y) internal pure {
        assertTrue(Fq767.eq(x, y));
    }

    function _p() internal pure returns (Fq memory) {
        return Fq767.p();
    }

    /// @dev Values that put carries and borrows everywhere: small, all-ones words, zero words, next to p, and words
    /// of 2p, which `ss` adds.
    function _edges() internal pure returns (Fq[] memory e) {
        uint256 m = type(uint256).max;
        uint256 b2 = (Fq767.P_B << 1) | (Fq767.P_C >> 255);
        uint256 c2 = Fq767.P_C << 1;
        e = new Fq[](18);
        e[0] = Fq(0, 0, 0);
        e[1] = Fq(0, 0, 1);
        e[2] = Fq(0, 0, m);
        e[3] = Fq(0, m, m);
        e[4] = Fq(0, m, 0);
        e[5] = Fq(1, 0, 0);
        e[6] = Fq(0, 1, 0);
        e[7] = Fq(Fq767.P_A, Fq767.P_B, Fq767.P_C - 1);
        e[8] = Fq(Fq767.P_A, Fq767.P_B, 0);
        e[9] = Fq(Fq767.P_A, 0, 0);
        e[10] = Fq(Fq767.P_A - 1, m, m);
        e[11] = Fq(0, b2, c2);
        e[12] = Fq(0, b2 + 1, 0);
        e[13] = Fq(0, b2, c2 + 1);
        e[14] = Fq(0, b2 + 1, 1);
        e[15] = Fq(0, b2 - 1, m);
        e[16] = Fq(0, type(uint64).max, m << 64);
        e[17] = Fq(Fq767.P_A >> 1, Fq767.P_B, Fq767.P_C);
    }

    function _rnd(uint256 seed, uint256 i) internal pure returns (Fq memory) {
        return Fq(
            uint256(keccak256(abi.encode(seed, i, 0))) % Fq767.P_A,
            uint256(keccak256(abi.encode(seed, i, 1))),
            uint256(keccak256(abi.encode(seed, i, 2)))
        );
    }

    /// @dev Coefficients from the edge values and random ones, mixed by `seed`.
    function _rnd6(uint256 seed) internal pure returns (Fq6 memory) {
        Fq[] memory e = _edges();
        Fq[6] memory c;
        for (uint256 i = 0; i < 6; i++) {
            uint256 s = uint256(keccak256(abi.encode(seed, i, "pick")));
            c[i] = s & 1 == 0 ? e[(s >> 8) % e.length] : _rnd(seed, i);
        }
        return Fq6(Fq3(c[0], c[1], c[2]), Fq3(c[3], c[4], c[5]));
    }

    function _double6(Fq6 memory x) internal pure returns (Fq6 memory) {
        return Fq6Lib.add(x, x);
    }

    function test_enter() public {
        vm.expectRevert("Kernel767: workspace in use");
        h.enterTwice();
        vm.expectRevert("Kernel767: workspace in use");
        h.enterLate();
        // a chain without the precompile: the call succeeds and returns nothing
        vm.mockCall(address(5), bytes(""), bytes(""));
        vm.expectRevert("Kernel767: no modexp");
        h.enter();
        vm.clearMockedCalls();
        h.enter();
    }

    /// Weakly reduced values, from 0 to just above p.
    function test_weaklyReduced() public view {
        assertTrue(h.zero(Fq767.zero()) && h.zero(_p()));
        assertFalse(h.zero(Fq767.one()));
        assertFalse(h.zero(Fq(1, 0, 0)) || h.zero(Fq(0, 1, 0)));
        assertFalse(h.zero(Fq(Fq767.P_A, Fq767.P_B, Fq767.P_C - 1)) || h.zero(Fq(0, 0, Fq767.P_C)));
        _eq(h.load(_p()), Fq767.zero());
        _eq(h.load(Fq(Fq767.P_A, Fq767.P_B, Fq767.P_C + 5)), Fq(0, 0, 5));
        _eq(h.load(Fq(Fq767.P_A, Fq767.P_B + 7, 0)), Fq(0, 6, ~Fq767.P_C + 1));
        _eq(h.load(Fq(Fq767.P_A + 1, 0, 0)), Fq(0, ~Fq767.P_B, ~Fq767.P_C + 1));
        Fq[] memory e = _edges();
        for (uint256 i = 0; i < e.length; i++) {
            _eq(h.load(e[i]), e[i]);
            _eq(Fq767.double(h.halve(e[i])), e[i]);
        }
    }

    /// Every pair of edge values through (x - y)^2 and (x + y)^2: H = 4 QX Z^2 - X and s = 16 QY Z^3 - Y.
    function test_sumsAndDifferences() public view {
        Fq[] memory e = _edges();
        for (uint256 i = 0; i < e.length; i++) {
            for (uint256 j = 0; j < e.length; j++) {
                (Fq memory hh, Fq memory s) = h.jac([e[j], e[i], e[i]], [e[j], e[j]]);
                Fq memory zz = Fq767.square(e[i]);
                _eq(hh, Fq767.sub(Fq767.mulSmall(Fq767.mul(e[j], zz), 4), e[j]));
                _eq(s, Fq767.sub(Fq767.mulSmall(Fq767.mul(e[j], Fq767.mul(zz, e[i])), 16), e[i]));
            }
        }
    }

    /// For RX = RY = 0, g2Add has L2 = 16 BY RZ and L3 = -16 BX RZ, so `ss` gets x = BX, BY and y = RZ. These hit the two
    /// rare branches of its middle word: a carry into an all-ones word, and a borrow from a zero one.
    function test_differenceCarries() public view {
        uint256 b2 = (Fq767.P_B << 1) | (Fq767.P_C >> 255);
        uint256 c2 = Fq767.P_C << 1;
        Fq memory big = Fq(0, 0, type(uint128).max);
        Fq[5] memory ys = [Fq(0, b2 + 1, 0), Fq(0, b2 + 1, 1), Fq(0, b2, c2 + 1), Fq(0, b2, type(uint256).max), Fq(0, b2, c2)];
        for (uint256 i = 0; i < 5; i++) {
            for (uint256 j = 0; j < 2; j++) {
                Fq memory x = j == 0 ? big : Fq767.zero();
                Fq memory o = Fq767.zero();
                Fq[6] memory g = h.g2(true, [o, o, ys[i]], [x, x]);
                Fq memory v = Fq767.mulSmall(Fq767.mul(x, ys[i]), 16);
                _eq(g[4], v);
                _eq(g[5], Fq767.neg(v));
            }
        }
    }

    /// The same two branches with (x, y) = (QX, Z^2) in jacAddBegin, and with (BY, RZ) in g2Add.
    function test_differenceCarriesMore() public view {
        uint256 m = type(uint256).max;
        uint256 b2 = (Fq767.P_B << 1) | (Fq767.P_C >> 255);
        // x - y + 2p has an all-ones middle word and a carry into it, or a zero one and a borrow from it
        Fq[2] memory xs = [Fq(1, ~b2, m), Fq(1, ~b2 + 1, 0)];
        Fq[2] memory zs = [Fq767.one(), Fq(0, 0, type(uint128).max)];
        Fq memory o = Fq767.zero();
        for (uint256 i = 0; i < 2; i++) {
            (Fq memory hh,) = h.jac([o, o, zs[i]], [xs[i], o]);
            _eq(hh, Fq767.mulSmall(Fq767.mul(xs[i], Fq767.square(zs[i])), 4));
            // L2 = -4 (RY - 4 BY RZ) and L3 = 4 (RX - 4 BX RZ)
            Fq memory z = Fq767.square(zs[i]);
            Fq[6] memory g = h.g2(true, [o, o, z], [xs[i], xs[i]]);
            Fq memory v = Fq767.mulSmall(Fq767.mul(xs[i], z), 16);
            _eq(g[4], v);
            _eq(g[5], Fq767.neg(v));
        }
    }

    /// Every pair of edge values as F0 and G0, and as a coefficient of F and of the line.
    function test_fq6Edges() public view {
        Fq[] memory e = _edges();
        Fq memory o = Fq767.zero();
        Fq memory half = Fq767.inverse(Fq767.fromUint(2));
        for (uint256 i = 0; i < e.length; i++) {
            for (uint256 j = 0; j < e.length; j++) {
                Fq6 memory f = Fq6(Fq3(e[i], e[j], o), Fq3(e[j], o, e[i]));
                Fq6 memory g = Fq6(Fq3(e[j], o, o), Fq3(o, o, o));
                Fq6 memory want = Fq6(Fq3Lib.mulByFq(f.c0, e[j]), Fq3Lib.mulByFq(f.c1, e[j]));
                want = _double6(want);
                // 2 w x = e[j] and 2 u y = -e[j]
                Fq[2] memory l = [Fq767.mul(e[j], half), Fq767.neg(Fq767.mul(e[j], half))];
                _eq(Fq767.double(l[0]), e[j]);
                assertTrue(Fq6Lib.eq(h.line(f, l, [Fq767.one(), Fq767.one()]), _line(f, l, [Fq767.one(), Fq767.one()])));
                assertTrue(Fq6Lib.eq(h.fq6(1, f, g), want));
            }
        }
    }

    function test_halveCarries() public view {
        uint256 m = type(uint256).max;
        Fq[3] memory xs = [Fq(0, ~Fq767.P_B, m), Fq(0, ~Fq767.P_B, 1), Fq(0, m, m)];
        for (uint256 i = 0; i < 3; i++) {
            _eq(Fq767.double(h.halve(xs[i])), xs[i]);
        }
    }

    /// forge-config: default.fuzz.runs = 64
    function testFuzz_fq6(uint256 s0, uint256 s1) public view {
        Fq6 memory f = _rnd6(s0);
        Fq6 memory g = _rnd6(s1);
        assertTrue(Fq6Lib.eq(h.fq6(0, f, g), Fq6Lib.square(f)));
        assertTrue(Fq6Lib.eq(h.fq6(1, f, g), _double6(Fq6Lib.mul(f, g))));
        assertTrue(Fq6Lib.eq(h.fq6(3, f, g), Fq6Lib.conjugate(f)));
        Fq[2] memory l = [g.c0.c0, g.c0.c1];
        Fq[2] memory p = [g.c1.c1, g.c1.c2];
        assertTrue(Fq6Lib.eq(h.line(f, l, p), _line(f, l, p)));
        if (Fq6Lib.isZero(f)) return;
        // into the cyclotomic subgroup: f^((q^3 - 1)(q + 1))
        g = Fq6Lib.mul(Fq6Lib.conjugate(f), Fq6Lib.inverse(f));
        g = Fq6Lib.mul(Fq6Lib.frobenius(g, 1), g);
        assertTrue(Fq6Lib.eq(h.fq6(2, g, g), Fq6Lib.square(g)));
    }

    /// Coefficients given as p, or a little above it.
    function test_fq6WeakInputs() public view {
        Fq6 memory f = _rnd6(1);
        Fq6 memory g = _rnd6(2);
        (f.c0.c0, f.c1.c2, g.c0.c1) = (Fq767.zero(), Fq(0, 0, 5), Fq767.zero());
        (Fq6 memory f2, Fq6 memory g2) = (_rnd6(1), _rnd6(2));
        (f2.c0.c0, f2.c1.c2, g2.c0.c1) = (_p(), Fq(Fq767.P_A, Fq767.P_B, Fq767.P_C + 5), _p());
        for (uint256 op = 0; op < 4; op++) {
            assertTrue(Fq6Lib.eq(h.fq6(op, f2, g2), h.fq6(op, f, g)));
        }
        Fq[2] memory l = [g.c1.c1, g.c0.c1];
        assertTrue(Fq6Lib.eq(h.line(f2, l, l), _line(f, l, l)));
    }

    /// Nothing depends on what was in memory before.
    function test_dirtyMemory() public view {
        Fq6 memory f = _rnd6(5);
        Fq[2] memory l = [_rnd(6, 1), _rnd(6, 2)];
        Fq[2] memory p = [_rnd(7, 1), _rnd(7, 2)];
        (Fq6 memory sq, Fq6 memory fl) = h.dirty(f, l, p);
        assertTrue(Fq6Lib.eq(sq, Fq6Lib.square(f)));
        assertTrue(Fq6Lib.eq(fl, _line(f, l, p)));
    }

    /// A point at infinity, (0, 0), and a zero line give 4 F.
    function test_lineOfInfinity() public view {
        Fq6 memory f = _rnd6(3);
        Fq[2] memory o = [Fq767.zero(), Fq767.zero()];
        Fq[2] memory l = [_rnd(1, 1), _rnd(1, 2)];
        Fq6 memory want = _double6(_double6(f));
        assertTrue(Fq6Lib.eq(h.line(f, l, o), want));
        assertTrue(Fq6Lib.eq(h.line(f, o, l), want));
    }

    /// 4 f (1 + w x v^2 + u y v^3)
    function _line(Fq6 memory f, Fq[2] memory l, Fq[2] memory p) internal view returns (Fq6 memory) {
        return _double6(
            _double6(Fq6Lib.mulBy014(f, Fq767.one(), Fq767.mul(l[0], p[0]), Fq767.mul(l[1], p[1])))
        );
    }

    function _affine(Fq[6] memory o) internal view returns (Pt memory) {
        Fq memory zi = Fq767.inverse(o[2]);
        return Pt(Fq767.mul(o[0], zi), Fq767.mul(o[1], zi));
    }

    /// The points of g2Double and g2Add against the affine group law, and the lines through zero at the points' own
    /// coordinates: L0 + L2' x + L3' y vanishes there (the twist swaps the roles of the coefficients).
    function test_g2Steps() public view {
        CurveVector[] memory vs = CurveFixtures.g2Vectors();
        uint256 n;
        for (uint256 i = 0; i < vs.length; i++) {
            (Pt memory r, Pt memory q) = (vs[i].p, vs[i].q);
            if (Curve.isInfinity(r) || Curve.isInfinity(q) || Fq767.eq(r.x, q.x)) continue;
            _g2Step(r, q, _rnd(i, 9));
            n++;
        }
        assertGt(n, 3);
    }

    function _g2Step(Pt memory r, Pt memory q, Fq memory z) internal view {
        Fq memory quarter = Fq767.inverse(Fq767.fromUint(4));
        Fq[3] memory pr = [Fq767.mul(r.x, z), Fq767.mul(r.y, z), z];
        Fq[2] memory b = [Fq767.mul(q.x, quarter), Fq767.mul(q.y, quarter)];
        Fq[6] memory o = h.g2(false, pr, b);
        assertTrue(Curve.eq(_affine(o), Curve.double(r)));
        _eq(_lineAt(o, r), Fq767.zero());
        o = h.g2(true, pr, b);
        assertTrue(Curve.eq(_affine(o), Curve.add(r, q)));
        _eq(_lineAt(o, q), Fq767.zero());
        _eq(_lineAt(o, r), Fq767.zero());
    }

    function _lineAt(Fq[6] memory o, Pt memory p) internal view returns (Fq memory) {
        return Fq767.add(o[3], Fq767.add(Fq767.mul(o[4], p.x), Fq767.mul(o[5], p.y)));
    }

    function _msm(Pt[] memory ps, Fr[] memory ks) internal view returns (Pt memory p) {
        (p,) = Msm.msm2(ps, ks, new Fr[](ks.length));
    }

    function _msm1(Pt memory p, uint256 k) internal view returns (Pt memory) {
        Pt[] memory ps = new Pt[](1);
        Fr[] memory ks = new Fr[](1);
        (ps[0], ks[0]) = (p, Fr(0, k));
        return _msm(ps, ks);
    }

    function test_msmSmall() public view {
        Pt memory flex = Pt(Fq767.zero(), Fq767.one());
        for (uint256 k = 0; k < 40; k++) {
            assertTrue(Curve.eq(_msm1(G1.generator(), k), Curve.mul(G1.generator(), 0, k)));
        }
        for (uint256 k = 0; k < 10; k++) {
            // a point of order 3: the sum passes through the identity
            assertTrue(Curve.eq(_msm1(flex, k), Curve.mul(flex, 0, k)));
            // (-1, 0), of order 2: doubling it gives the identity
            Pt memory two = Pt(Fq767.neg(Fq767.one()), Fq767.zero());
            assertTrue(Curve.eq(_msm1(two, k), Curve.mul(two, 0, k)));
        }
    }

    uint256 constant LAMBDA_HI = 0x5f19672fdf76ce51ba69c6076a0f77ea;
    uint256 constant LAMBDA_LO = 0xddb3a93be6f89688de17d813620a00022e01fffffffefffe;

    function _phi(Pt memory p) internal view returns (Pt memory) {
        Fq memory b4 = Fq(Msm.BETA4_A, Msm.BETA4_B, Msm.BETA4_C);
        return Pt(Fq767.mulSmall(Fq767.mul(b4, p.x), 4), p.y);
    }

    function _g1(uint256 s) internal view returns (Pt memory) {
        return Curve.mul(G1.generator(), 0, uint256(keccak256(abi.encode(s))) >> 100);
    }

    function _randomFr(uint256 s) internal pure returns (Fr memory) {
        return Fr(uint256(keccak256(abi.encode(s, 1))) % Fr381.R_HI, uint256(keccak256(abi.encode(s))));
    }

    function _fr(int256 k) internal pure returns (Fr memory) {
        return k < 0 ? Fr381.sub(Fr381.zero(), Fr(0, uint256(-k))) : Fr(0, uint256(k));
    }

    /// The endomorphism: phi = [LAMBDA], and LAMBDA^2 + LAMBDA + 1 = 0.
    function test_phi() public view {
        Fr memory l = _lambda();
        Pt memory g = G1.generator();
        assertTrue(Curve.eq(_phi(g), Curve.mulFr(g, l)));
        assertTrue(Curve.eq(_phi(_g1(1)), Curve.mulFr(_g1(1), l)));
        Fr memory z = Fr381.add(Fr381.add(Fr381.mul(l, l), l), Fr381.one());
        assertTrue(Fr381.isZero(z));
        // on G2 it is [LAMBDA^2]
        assertTrue(Curve.eq(_phi(G2.generator()), Curve.mulFr(G2.generator(), Fr381.mul(l, l))));
    }

    /// LAMBDA = 0x5f19..fffe, 191 + 192 bits split at 2^192.
    function _lambda() internal pure returns (Fr memory) {
        return Fr(LAMBDA_HI >> 64, (LAMBDA_HI << 192) | LAMBDA_LO);
    }

    /// A^2 + A B + B^2 = r, and (A, -B), (-(A + B), -A) are in the lattice: the facts the split and isTorsion rest on.
    function test_latticeBasis() public view {
        (uint256 hi, uint256 m) = Math.mulWide(Msm.A, Msm.A + Msm.B);
        (uint256 h2, uint256 m2) = Math.mulWide(Msm.B, Msm.B);
        uint256 c;
        (c, m) = Math.adc(m, m2, 0);
        assertEq(hi + h2 + c, Fr381.R_HI);
        assertEq(m, Fr381.R_LO);
        Fr memory l = _lambda();
        assertTrue(Fr381.eq(_fr(int256(Msm.A)), Fr381.mul(_fr(int256(Msm.B)), l)));
        assertTrue(Fr381.isZero(Fr381.add(_fr(int256(Msm.A + Msm.B)), Fr381.mul(_fr(int256(Msm.A)), l))));
    }

    function _checkSplit(Fr memory k) internal view {
        (int256 k1, int256 k2) = Msm.split(k);
        assertTrue(Fr381.eq(Fr381.add(_fr(k1), Fr381.mul(_fr(k2), _lambda())), k));
        assertLt(k1 < 0 ? -k1 : k1, int256(1 << 191));
        assertLt(k2 < 0 ? -k2 : k2, int256(1 << 190));
    }

    function test_splitEdges() public view {
        for (uint256 i = 0; i < 64; i++) {
            _checkSplit(Fr(0, i));
            _checkSplit(Fr(Fr381.R_HI, Fr381.R_LO - 1 - i));
            _checkSplit(Fr(Fr381.R_HI >> 1, (Fr381.R_LO >> 1) | (1 << 255) + i));
            _checkSplit(Fr(i, type(uint256).max - i));
            _checkSplit(Fr(uint256(1) << (i + 60), 0));
            _checkSplit(Fr(0, uint256(1) << (i + 192)));
        }
        // a challenge of 128 bits has one half only
        (int256 k1, int256 k2) = Msm.split(Fr(0, type(uint128).max));
        assertEq(k1, int256(uint256(type(uint128).max)));
        assertEq(k2, 0);
    }

    /// Scalars below r for which k GA or k GB carries between its words, or does when rounded. Random ones do that once
    /// in 2^63 times or less. Their high words are convergents' denominators of GA / 2^256 and GB / 2^256.
    function test_splitCarries() public view {
        uint256 a = 0xf07b0e31bebbc449b7e69ba894ab48c;
        uint256 b = 0x3be2ed2fc1f28b53f08518f05546a9f;
        _checkSplit(Fr(a, 0x5877e5e3b81f368a713737a7c2ce5238c9a47c40ea7d19890));
        _checkSplit(Fr(a, 0x2a06abbea2378f31f23a7943d38f168c63624220713e94c48));
        _checkSplit(Fr(b, 0xcae05d83ed51aa7972aab10b761f6c1ab83e9b720166f98bb));
        _checkSplit(Fr(b, 0x633ae78ebcd0c92972f435f5ad37a37d50d745b8fcb378c5e));
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_split(uint256 s, uint256 bits) public view {
        Fr memory k = _randomFr(s);
        bits = bound(bits, 0, 255);
        _checkSplit(k);
        _checkSplit(Fr(k.hi >> (bits >> 1), k.lo));
        _checkSplit(Fr(0, k.lo >> bits));
    }

    /// Every digit, sign and carry of the recoding, in both halves and all windows: k = 2^n +- d, shifted.
    function test_msmDigits() public view {
        Pt memory g = _g1(7);
        uint256[4] memory lens = [uint256(20), 23, 100, 187];
        for (uint256 i = 0; i < 4; i++) {
            for (uint256 d = 0; d < 34; d += 1) {
                uint256 k = (uint256(1) << lens[i]) + d - 17;
                assertTrue(Curve.eq(_msm1(g, k), Curve.mul(g, 0, k)));
            }
        }
        uint256[5] memory ks = [
            uint256(0x5555555555555555555555555555555555555555555555),
            0x888888888888888888888888888888888888888888888,
            (1 << 187) - 1,
            0x842108421084210842108421084210842108421084210,
            0xf0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
        ];
        for (uint256 i = 0; i < 5; i++) {
            assertTrue(Curve.eq(_msm1(g, ks[i]), Curve.mul(g, 0, ks[i])));
            // the same in both halves
            Fr memory k = Fr381.add(Fr(0, ks[i]), Fr381.mul(Fr381.sub(Fr381.zero(), Fr(0, ks[4 - i])), _lambda()));
            Pt[] memory ps = new Pt[](1);
            Fr[] memory fs = new Fr[](1);
            (ps[0], fs[0]) = (g, k);
            assertTrue(Curve.eq(_msm(ps, fs), Curve.mulFr(g, k)));
        }
    }

    /// Additions of a point to itself, its negative and its image under phi, all along the ladder.
    function test_msmCollisions() public view {
        Pt memory g = _g1(3);
        Pt[] memory ps = new Pt[](4);
        Fr[] memory ks = new Fr[](4);
        Fr memory k = _randomFr(5);
        for (uint256 m = 0; m < 4; m++) {
            (ps[0], ps[1], ps[2], ps[3]) = (g, m & 1 == 0 ? g : Curve.neg(g), m & 2 == 0 ? g : _phi(g), Curve.infinity());
            for (uint256 i = 0; i < 4; i++) {
                ks[i] = Fr(k.hi, k.lo);
            }
            assertTrue(Curve.eq(_msm(ps, ks), _reference(ps, ks)));
            // k P - k P cancels at the end, and the negated scalars at every step
            ks[1] = Fr381.sub(Fr381.zero(), k);
            ks[2] = Fr381.zero();
            assertTrue(Curve.eq(_msm(ps, ks), _reference(ps, ks)));
        }
    }

    function _reference(Pt[] memory ps, Fr[] memory ks) internal view returns (Pt memory) {
        return Curve.msm(ps, ks);
    }

    /// Points of small order, for which a table would hold the identity: rejected, and not in G1.
    function test_smallOrder() public {
        Fq memory one = Fq767.one();
        Pt memory two = Pt(Fq767.neg(one), Fq767.zero());
        Pt memory three = Pt(Fq767.zero(), one);
        Pt memory six = Pt(Fq767.fromUint(2), Fq767.fromUint(3));
        assertTrue(Curve.isInfinity(Curve.mul(six, 0, 6)));
        assertFalse(Subgroup.isInG1(two) || Subgroup.isInG1(three) || Subgroup.isInG1(six));
        // a table of 4, and one of 8
        uint256[2] memory lens = [uint256(100), 380];
        for (uint256 i = 0; i < 2; i++) {
            Pt[] memory ps = new Pt[](3);
            Fr[] memory ks = new Fr[](3);
            (ps[0], ps[2]) = (_g1(1), _g1(2));
            for (uint256 j = 0; j < 3; j++) {
                ks[j] = lens[i] == 100 ? Fr(0, (1 << 100) + j) : _randomFr(j);
            }
            ps[1] = two;
            vm.expectRevert("Msm: low order");
            this.callMsm(ps, ks);
            ps[1] = three;
            vm.expectRevert("Msm: low order");
            this.callMsm(ps, ks);
            // with order 6 no odd multiple and no step of the table is the identity
            ps[1] = six;
            this.callMsm(ps, ks);
        }
        // a point of G1 plus a point of small order is not in G1
        assertTrue(Subgroup.isInG1(_g1(4)));
        assertFalse(Subgroup.isInG1(Curve.add(_g1(4), two)));
        assertFalse(Subgroup.isInG1(Curve.add(_g1(4), three)));
        assertFalse(Subgroup.isInG1(Curve.add(_g1(4), six)));
    }

    /// Points outside G1: the sum may differ from the integer one, but only by what the pairing kills.
    function test_msmOutsideG1() public {
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        Pt[] memory ps = new Pt[](3);
        Fr[] memory ks = new Fr[](3);
        for (uint256 i = 7; i < vs.length; i += 2) {
            (ps[0], ps[1], ps[2]) = (vs[i].p, vs[i].q, _g1(i));
            (ks[0], ks[1], ks[2]) = (_randomFr(i), _randomFr(i + 100), _randomFr(i + 200));
            Pt memory d = Curve.add(_msm(ps, ks), Curve.neg(Curve.msm(ps, ks)));
            assertFalse(Curve.isInfinity(d));
            Pt[] memory l = new Pt[](1);
            Pt[] memory r = new Pt[](1);
            (l[0], r[0]) = (d, G2.generator());
            assertTrue(Pairing.pairingCheck(l, TestLines.forPoints(g2Lines, r)));
        }
    }

    function test_msmEdgeCases() public view {
        Pt memory g = G1.generator();
        Pt[] memory ps = new Pt[](4);
        Fr[] memory ks = new Fr[](4);
        (ps[0], ks[0]) = (Curve.infinity(), Fr(0, 7));
        (ps[1], ks[1]) = (g, Fr381.zero());
        (ps[2], ks[2]) = (g, Fr(0, 5));
        (ps[3], ks[3]) = (g, Fr(0, 5));
        assertTrue(Curve.eq(_msm(ps, ks), Curve.mulFr(g, Fr(0, 10))));
        ps[3] = Curve.neg(g);
        assertTrue(Curve.isInfinity(_msm(ps, ks)));
        // the sum cancels midway and goes on: 5 g - 5 g + g
        (ps[1], ks[1]) = (g, Fr(0, 1));
        assertTrue(Curve.eq(_msm(ps, ks), g));
        assertTrue(Curve.isInfinity(_msm(new Pt[](0), new Fr[](0))));
        // the group order, and one less
        ps = new Pt[](1);
        ks = new Fr[](1);
        (ps[0], ks[0]) = (g, Fr(Fr381.R_HI, Fr381.R_LO));
        assertTrue(Curve.isInfinity(_msm(ps, ks)));
        ks[0].lo -= 1;
        assertTrue(Curve.eq(_msm(ps, ks), Curve.neg(g)));
    }

    function callMsm(Pt[] memory ps, Fr[] memory ks) external view {
        _msm(ps, ks);
    }

    function callMsm2(Pt[] memory ps, Fr[] memory a, Fr[] memory b) external view {
        Msm.msm2(ps, a, b);
    }

    function test_msmRevertsOnLengthMismatch() public {
        vm.expectRevert("Msm: length");
        this.callMsm2(new Pt[](2), new Fr[](1), new Fr[](2));
        vm.expectRevert("Msm: length");
        this.callMsm2(new Pt[](2), new Fr[](2), new Fr[](1));
    }

    /// The two sums of one call, with each of them the identity or not.
    function test_msm2() public view {
        Pt[] memory ps = new Pt[](3);
        Fr[] memory a = new Fr[](3);
        Fr[] memory b = new Fr[](3);
        for (uint256 m = 0; m < 16; m++) {
            // the identity as the sum of nothing (m & 12 == 12), and by cancellation, in either sum
            (ps[0], ps[1], ps[2]) = (_g1(m), Curve.neg(_g1(m)), m & 12 == 12 ? Curve.infinity() : _g1(m + 1));
            for (uint256 j = 0; j < 3; j++) {
                a[j] = m & 12 == 12 ? Fr381.zero() : _randomFr(100 * m + (m & 1 == 0 ? j : 0));
                b[j] = m & 8 == 8 ? Fr(0, 10 * m + (m & 2 == 0 ? j : 0)) : _randomFr(300 * m + (m & 2 == 0 ? j : 0));
            }
            if (m & 1 == 1) a[2] = Fr381.zero();
            if (m & 2 == 2) b[2] = Fr381.zero();
            (Pt memory p, Pt memory q) = Msm.msm2(ps, a, b);
            assertTrue(Curve.eq(p, Curve.msm(ps, a)) && Curve.eq(q, Curve.msm(ps, b)));
            assertEq(Curve.isInfinity(p), m & 1 == 1 || m & 12 == 12);
            assertEq(Curve.isInfinity(q), m & 2 == 2);
        }
    }

    /// forge-config: default.fuzz.runs = 32
    function testFuzz_msm(uint256 seed, uint256 n) public view {
        n = bound(n, 1, 8);
        Pt[] memory ps = new Pt[](n);
        Fr[] memory ks = new Fr[](n);
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        for (uint256 i = 0; i < n; i++) {
            uint256 s = uint256(keccak256(abi.encode(seed, i)));
            // the even vectors from 6 on are in G1; a few points only, so that they repeat
            CurveVector memory v = vs[6 + 2 * ((s >> 8) % 4)];
            ps[i] = s & 2 == 0 ? v.p : v.neg;
            if (s & 0xf0 == 0) ps[i] = Curve.infinity();
            ks[i] = s & 4 == 0 ? Fr(0, s >> 250) : Fr((s >> 16) % Fr381.R_HI, uint256(keccak256(abi.encode(s))));
        }
        assertTrue(Curve.eq(_msm(ps, ks), Curve.msm(ps, ks)));
    }

    /// forge-config: default.fuzz.runs = 16
    function testFuzz_pairing(uint128 a, uint128 b, bool good) public {
        // G2Lines rejects the point at infinity
        if (b == 0) b = 1;
        Pt[] memory ps = new Pt[](2);
        Pt[] memory qs = new Pt[](2);
        (ps[0], qs[0]) = (Curve.mul(G1.generator(), 0, a), Curve.mul(G2.generator(), 0, b));
        (uint256 hi, uint256 lo) = (0, uint256(a) * uint256(b));
        if (!good) lo += 1;
        (ps[1], qs[1]) = (Curve.neg(Curve.mul(G1.generator(), hi, lo)), G2.generator());
        assertEq(Pairing.pairingCheck(ps, TestLines.forPoints(g2Lines, qs)), good);
    }

    /// A component outside G1 does not change the pairing: the cofactor is coprime to r.
    function test_cofactorComponentIsKilled() public {
        CurveVector[] memory vs = CurveFixtures.g1Vectors();
        Pt[] memory ps = new Pt[](1);
        Pt[] memory qs = new Pt[](1);
        qs[0] = G2.generator();
        for (uint256 i = 7; i < vs.length; i += 2) {
            assertFalse(Subgroup.isInG1(vs[i].p));
            ps[0] = Curve.mul(vs[i].p, Fr381.R_HI, Fr381.R_LO);
            assertFalse(Curve.isInfinity(ps[0]));
            assertTrue(Pairing.pairingCheck(ps, TestLines.forPoints(g2Lines, qs)));
        }
        ps[0] = G1.generator();
        assertFalse(Pairing.pairingCheck(ps, TestLines.forPoints(g2Lines, qs)));
    }
}
