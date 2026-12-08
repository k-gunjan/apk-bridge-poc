// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bw6767/Pairing.sol";
import "../../TestLines.sol";

contract G2LinesTest is Test {
    G2Lines g = new G2Lines();

    event LinesBuilt(bytes32 indexed pointHash, uint256 stage, address addr);

    function _bytes(Pt memory p) internal pure returns (bytes memory) {
        return Curve.toBe192(p);
    }

    function _pairing(Pt[] memory ps, address[] memory ls) external view returns (bool) {
        return Pairing.pairingCheck(ps, ls);
    }

    /// @dev Word-aligned reading of a point from a data contract.
    function _at(bytes memory code, uint256 off) internal pure returns (Pt memory p) {
        p = Curve.infinity();
        Fq memory x = p.x;
        Fq memory y = p.y;
        assembly ("memory-safe") {
            mcopy(x, add(add(code, 0x20), off), 0x60)
            mcopy(y, add(add(code, 0x80), off), 0x60)
        }
    }

    /// @dev 1 + w x + u y = 0
    function _on(Pt memory l, Pt memory p) internal view returns (bool) {
        Fq memory s = Fq767.add(Fq767.mul(l.x, p.x), Fq767.mul(l.y, p.y));
        // the 1, as a table would hold it
        Fq memory one = Fq767.zero();
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := one
        }
        Kernel767.toTable(ptr, Fq767.one());
        return Fq767.eq(Fq767.add(s, one), Fq767.zero());
    }

    /// Every line of a point against the affine group law: it goes through the two points (or twice through one, when its
    /// third point is right) and minus their sum. And the bases that stages hand over.
    function test_linesAgainstGroupLaw() public {
        Pt memory q = Curve.mul(G2.generator(), 0, 0x1234567);
        TestLines.build(g, _bytes(q));
        address[3] memory t = g.linesOf(keccak256(_bytes(q)));
        Pt memory base = q;
        uint256 total;
        for (uint256 s = 0; s < 3; s++) {
            bytes memory code = t[s].code;
            assertEq(code.length, MillerPlan.codeSize(s));
            assertEq(uint8(code[0]), 0);
            uint256 off = 1;
            Pt memory r = base;
            uint256 e = MillerPlan.digits(s);
            for (uint256 i = 63; i > 0; i--) {
                off = _step(code, off, r, r);
                r = Curve.double(r);
                if ((e >> (i - 1)) & 1 == 1) {
                    off = _step(code, off, r, base);
                    r = Curve.add(r, base);
                }
            }
            Pt memory next = r;
            if (s != 2) off = _step(code, off, r, Curve.neg(q));
            if (s == 1) next = Curve.add(r, Curve.neg(q));
            assertEq(off, 1 + MillerPlan.linesSize(s));
            assertTrue(Curve.eq(_at(code, off), next));
            total += (off - 1) / MillerPlan.LINE;
            base = next;
        }
        assertEq(total, 207);
        // the sizes themselves, 1 + 192 (lines + 1): all under the 24,576 B code limit
        assertEq(t[0].code.length, 13441);
        assertEq(t[1].code.length, 13633);
        assertEq(t[2].code.length, 13249);
        // the last point is [X (x^2 - x - 1)]Q with x = -X
        uint256 x = MillerPlan.X;
        uint256 m = x * x + x - 1;
        assertTrue(Curve.eq(base, Curve.mul(Curve.mul(q, 0, m), 0, x)));
    }

    function _step(bytes memory code, uint256 off, Pt memory a, Pt memory b) internal view returns (uint256) {
        Pt memory l = _at(code, off);
        assertTrue(_on(l, a) && _on(l, b));
        Pt memory c = Curve.eq(a, b) ? Curve.double(a) : Curve.add(a, b);
        assertTrue(_on(l, Curve.neg(c)));
        return off + MillerPlan.LINE;
    }

    function test_buildStages() public {
        bytes memory q = _bytes(G2.generator());
        bytes32 h = keccak256(q);
        for (uint256 i = 0; i < 3; i++) {
            assertFalse(g.isBuilt(h));
            vm.expectRevert("G2Lines: not built");
            g.linesOf(h);
            vm.expectEmit(true, false, false, false, address(g));
            emit LinesBuilt(h, 0, address(0));
            g.build(q);
        }
        assertTrue(g.isBuilt(h));
        address[3] memory t = g.linesOf(h);
        assertTrue(t[0] != t[1] && t[1] != t[2] && t[0] != t[2]);
        // further calls do nothing
        vm.recordLogs();
        g.build(q);
        assertEq(vm.getRecordedLogs().length, 0);
        address[3] memory t2 = g.linesOf(h);
        assertTrue(t[0] == t2[0] && t[1] == t2[1] && t[2] == t2[2]);
        // anyone gets the same contents, from any contract
        G2Lines other = new G2Lines();
        vm.prank(makeAddr("anyone"));
        other.build(q);
        TestLines.build(other, q);
        t2 = other.linesOf(h);
        for (uint256 i = 0; i < 3; i++) {
            assertEq(t2[i].codehash, t[i].codehash);
        }
    }

    /// Points built in turns do not mix.
    function test_buildInterleaved() public {
        bytes memory a = _bytes(G2.generator());
        bytes memory b = _bytes(Curve.double(G2.generator()));
        for (uint256 i = 0; i < 3; i++) {
            g.build(a);
            g.build(b);
        }
        G2Lines one = new G2Lines();
        TestLines.build(one, b);
        for (uint256 i = 0; i < 3; i++) {
            assertEq(g.linesOf(keccak256(b))[i].codehash, one.linesOf(keccak256(b))[i].codehash);
            assertTrue(g.linesOf(keccak256(a))[i].codehash != g.linesOf(keccak256(b))[i].codehash);
        }
    }

    function test_buildRejects() public {
        vm.expectRevert("Curve: len192");
        g.build(new bytes(191));
        vm.expectRevert("G2Lines: infinity");
        g.build(new bytes(192));
        bytes memory q = _bytes(G2.generator());
        q[191] ^= 0x01;
        vm.expectRevert("Curve: not on curve");
        g.build(q);
        // a G1 point is on another curve
        vm.expectRevert("Curve: not on curve");
        g.build(_bytes(G1.generator()));
        // a coordinate that is not reduced: x + p does not fit, so p itself with y = 0 has to do
        vm.expectRevert();
        g.build(_bytes(Pt(Fq767.p(), Fq767.zero())));
    }

    /// A data contract does nothing when called.
    function test_tablesAreInert() public {
        bytes memory q = _bytes(G2.generator());
        TestLines.build(g, q);
        (bool ok, bytes memory out) = g.linesOf(keccak256(q))[0].call(hex"01020304");
        assertTrue(ok);
        assertEq(out.length, 0);
    }

    function _two() internal returns (Pt[] memory ps, address[] memory ls) {
        ps = new Pt[](2);
        Pt[] memory qs = new Pt[](2);
        (ps[0], qs[0]) = (Curve.mul(G1.generator(), 0, 5), G2.generator());
        (ps[1], qs[1]) = (Curve.neg(G1.generator()), Curve.mul(G2.generator(), 0, 5));
        ls = TestLines.forPoints(g, qs);
    }

    /// Addresses without the right code would read as zeros, and zero lines are 1: they must be refused.
    function test_pairingRefusesWrongTables() public {
        (Pt[] memory ps, address[] memory ls) = _two();
        assertTrue(this._pairing(ps, ls));
        for (uint256 i = 0; i < 6; i++) {
            address good = ls[i];
            address[3] memory bad = [makeAddr("eoa"), address(0), address(g)];
            for (uint256 j = 0; j < 3; j++) {
                ls[i] = bad[j];
                vm.expectRevert("Pairing: lines");
                this._pairing(ps, ls);
            }
            // a table with one byte more, or less
            bytes memory c = good.code;
            vm.etch(bad[0], abi.encodePacked(c, hex"00"));
            ls[i] = bad[0];
            vm.expectRevert("Pairing: lines");
            this._pairing(ps, ls);
            vm.etch(bad[0], new bytes(c.length - 1));
            vm.expectRevert("Pairing: lines");
            this._pairing(ps, ls);
            vm.etch(bad[0], hex"");
            ls[i] = good;
        }
        // the stages of a table in another order
        (ls[0], ls[1]) = (ls[1], ls[0]);
        vm.expectRevert("Pairing: lines");
        this._pairing(ps, ls);
        (ls[0], ls[1]) = (ls[1], ls[0]);
        // the two tables swapped
        (ls[0], ls[1], ls[2], ls[3], ls[4], ls[5]) = (ls[3], ls[4], ls[5], ls[0], ls[1], ls[2]);
        assertFalse(this._pairing(ps, ls));
        // one stage from the other point
        (ls[0], ls[1], ls[2], ls[3], ls[4], ls[5]) = (ls[3], ls[4], ls[5], ls[0], ls[1], ls[2]);
        for (uint256 s = 0; s < 3; s++) {
            address good = ls[s];
            ls[s] = ls[3 + s];
            assertFalse(this._pairing(ps, ls));
            ls[s] = good;
        }
        assertTrue(this._pairing(ps, ls));
    }

    function test_pairingLengths() public {
        (Pt[] memory ps, address[] memory ls) = _two();
        vm.expectRevert("Pairing: length");
        this._pairing(ps, new address[](5));
        vm.expectRevert("Pairing: length");
        this._pairing(new Pt[](1), ls);
        vm.expectRevert("Pairing: length");
        this._pairing(new Pt[](3), ls);
        assertTrue(this._pairing(new Pt[](0), new address[](0)));
    }

    /// Every line is used: changing one coordinate of any of them, in either table, makes a true equation false.
    function test_everyLineMatters() public {
        (Pt[] memory ps, address[] memory ls) = _two();
        for (uint256 s = 0; s < 6; s++) {
            address addr = ls[s];
            bytes memory code = addr.code;
            uint256 n = MillerPlan.linesSize(s % 3) / MillerPlan.LINE;
            for (uint256 i = 0; i < n; i++) {
                // the low byte of w, or of u
                uint256 k = i * MillerPlan.LINE + (i & 1 == 0 ? 96 : 192);
                code[k] ^= 0x01;
                vm.etch(addr, code);
                assertFalse(this._pairing(ps, ls));
                code[k] ^= 0x01;
            }
            vm.etch(addr, code);
        }
        assertTrue(this._pairing(ps, ls));
    }

    /// The equation the verifier checks, with each member, or both, infinity.
    function test_pairingInfinity() public {
        (Pt[] memory ps, address[] memory ls) = _two();
        Pt memory p0 = ps[0];
        ps[0] = Curve.infinity();
        assertFalse(this._pairing(ps, ls));
        (ps[0], ps[1]) = (p0, Curve.infinity());
        assertFalse(this._pairing(ps, ls));
        ps[0] = Curve.infinity();
        assertTrue(this._pairing(ps, ls));
    }

    /// More pairs than the verifier uses: e(P, Q) e(P, 2 Q) e(-3 P, Q) = 1.
    function test_threePairs() public {
        Pt[] memory ps = new Pt[](3);
        Pt[] memory qs = new Pt[](3);
        (ps[0], qs[0]) = (G1.generator(), G2.generator());
        (ps[1], qs[1]) = (G1.generator(), Curve.double(G2.generator()));
        (ps[2], qs[2]) = (Curve.neg(Curve.mul(G1.generator(), 0, 3)), G2.generator());
        address[] memory ls = TestLines.forPoints(g, qs);
        assertTrue(this._pairing(ps, ls));
        ps[2] = Curve.neg(Curve.mul(G1.generator(), 0, 4));
        assertFalse(this._pairing(ps, ls));
    }
}
