// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";
import "./Kernel767.sol";
import "../math/Math.sol";

/// @title Msm
/// @dev Scalar multiplication on BW6-767 G1 with the field kernel: GLV and interleaved wNAF. Deployed as its own
/// library: a call gets a fresh memory frame, which the kernel's fixed workspace needs.
///
/// phi(x, y) = (BETA x, y) is [LAMBDA] on G1, LAMBDA^2 + LAMBDA + 1 = 0 mod r, so k P = k1 P + k2 phi(P) with k1, k2 of
/// half the length. (On G2 phi is [LAMBDA^2]: these functions are for G1 only.)
///
/// The points that can be in (k1, k2) with k1 + k2 LAMBDA = 0 mod r are the lattice of (A, -B) and (-(A + B), -A), where
/// A^2 + A B + B^2 = r.
///
/// The odd multiples of every point share one Z ("effective affine"): the additions are mixed ones, on an isomorphic
/// curve y^2 = x^3 + b', and only the final Z has to be multiplied by the common one. No inversion is needed. The
/// common Z is zero exactly if some point of a table was the identity, i.e. if the point has a small order.
library Msm {
    uint256 internal constant A = 0x2f1b4444d201019b32c2e1567cac36ab9b5600005555aaaa;
    uint256 internal constant B = 0x2f1b4444d201019b32c2e1567cac36aac95500005554aaab;
    // round(2^384 A / r), round(2^384 B / r)
    uint256 internal constant GA = 0x1cfbe4f7bd0027db07d9ed1b439cb3e48fdf60b1f3fa6a4d0;
    uint256 internal constant GB = 0x1cfbe4f7bd0027db07d9ed1b439cb3e40ea900bdd6ecf2ac2;
    // BETA / 4
    uint256 internal constant BETA4_A = 0x01dc6d05822c8f1de52c455c8e21a8b7e022fb47e719b736e439f31cf89f92d8;
    uint256 internal constant BETA4_B = 0x8f8635d3ce38db4b2be73b00ff6895c3279faacd4656dd398354f85f8cd4a2d6;
    uint256 internal constant BETA4_C = 0x43c7ce3934022c9f04c3eff829065892f7f7d8471005bd112124e0f87502e433;

    uint256 private constant ST = Kernel767.STRIDE;
    // Slots the tables are built with. SCALE is the one `scaleQ` reads.
    uint256 private constant SCALE = Kernel767.G0;
    uint256 private constant SUFFIX = Kernel767.G0 + Kernel767.STRIDE;
    uint256 private constant BETA4 = Kernel767.G0 + 2 * Kernel767.STRIDE;

    /// @dev Per point: where its table is, and what the two halves of its scalar need.
    struct Term {
        uint256 ptr; // two slots (prefix and Z), then per odd multiple: x, y and either BETA x or the Z ratio
        uint256 size; // odd multiples in the table, a power of two; 0 for a term that is zero
        uint256 w; // window
        int256[4] k; // the halves of the first sum's scalar, then of the second's
    }

    /// @dev The two sums of [a_i] p_i and of [b_i] p_i, up to a component outside G1 if a p_i has one. Every p_i is on the
    /// curve, and the scalars are below r. Reverts if a p_i has a small order (it is not in G1 then).
    /// One call for both, so that they share the tables and the inversion.
    function msm2(Pt[] memory ps, Fr[] memory a, Fr[] memory b) public view returns (Pt memory, Pt memory) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(ps.length == a.length && ps.length == b.length, "Msm: length");
        Kernel767.enter();
        Term[] memory ts = new Term[](ps.length);
        for (uint256 j = 0; j < ps.length; j++) {
            if (Curve.isInfinity(ps[j])) continue;
            (ts[j].k[0], ts[j].k[1]) = split(a[j]);
            (ts[j].k[2], ts[j].k[3]) = split(b[j]);
        }
        // A point of small order is not in G1: invalid input, abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(_tables(ps, ts), "Msm: low order");
        _ladder(ts, 0);
        Jac memory s = _sum();
        _ladder(ts, 2);
        return _toAffine(s, _sum());
    }

    /// @dev The sum on the curve itself: the common Z is 8 SCALE.
    function _sum() private view returns (Jac memory) {
        Kernel767.mul4(Kernel767.Z, Kernel767.Z, SCALE);
        Fq memory z = Fq767.double(Kernel767.load(Kernel767.Z));
        return Jac(Kernel767.load(Kernel767.X), Kernel767.load(Kernel767.Y), z);
    }

    /// @dev Both at the cost of one inversion, unless one is the identity.
    function _toAffine(Jac memory p, Jac memory q) private view returns (Pt memory, Pt memory) {
        if (Fq767.isZero(p.z) || Fq767.isZero(q.z)) return (Curve.toAffine(p), Curve.toAffine(q));
        Fq memory i = Fq767.inverse(Fq767.mul(p.z, q.z));
        return (_scale(p, Fq767.mul(i, q.z)), _scale(q, Fq767.mul(i, p.z)));
    }

    function _scale(Jac memory p, Fq memory zi) private view returns (Pt memory) {
        Fq memory zi2 = Fq767.square(zi);
        return Pt(Fq767.mul(p.x, zi2), Fq767.mul(Fq767.mul(p.y, zi2), zi));
    }

    /// @dev True if p, a point of G1's curve y^2 = x^3 + 1, is in G1. The identity is.
    /// Checks A P - B phi(P) = 0. Applying A - B phi^2 to it gives (A^2 + A B + B^2) P = r P = 0, as 1 + phi + phi^2 = 0.
    function isTorsion(Pt memory p) public view returns (bool) {
        if (Curve.isInfinity(p)) return true;
        Kernel767.enter();
        Pt[] memory ps = new Pt[](1);
        Term[] memory ts = new Term[](1);
        ps[0] = p;
        // A and B are below 2^192, so they and -B fit in int256.
        // forge-lint: disable-next-line(unsafe-typecast)
        (ts[0].k[0], ts[0].k[1]) = (int256(A), -int256(B));
        if (!_tables(ps, ts)) return false;
        _ladder(ts, 0);
        return Kernel767.isZero(Kernel767.Z);
    }

    /// @dev k = k1 + k2 LAMBDA mod r, with |k1| < 2^191 and |k2| < 2^190. Holds mod r for any k of 384 bits.
    function split(Fr memory k) internal pure returns (int256 k1, int256 k2) {
        unchecked {
            uint256 c1 = _mulShift(k, GA);
            uint256 c2 = _mulShift(k, GB);
            // The results are small, so arithmetic mod 2^256 is enough.
            // GLV: |k1| is below about 2^192, so the wrapped value is the signed result.
            // forge-lint: disable-next-line(unsafe-typecast)
            k1 = int256(k.lo - c1 * A - c2 * (A + B));
            // GLV: |k2| is below about 2^192, so the wrapped value is the signed result.
            // forge-lint: disable-next-line(unsafe-typecast)
            k2 = int256(c1 * B - c2 * A);
        }
    }

    /// @dev round(k g / 2^384).
    function _mulShift(Fr memory k, uint256 g) private pure returns (uint256) {
        unchecked {
            (uint256 h, uint256 m) = Math.mulWide(k.lo, g);
            (uint256 h2, uint256 m2) = Math.mulWide(k.hi, g);
            uint256 c;
            (c, m) = Math.adc(m2, h, 0);
            h2 += c;
            (c, m) = Math.adc(m, 1 << 127, 0);
            return ((h2 + c) << 128) | (m >> 128);
        }
    }

    /// @dev (X, Y, Z) = the sum of k[c] P + k[c + 1] phi(P), on the curve scaled by 8 SCALE.
    function _ladder(Term[] memory ts, uint256 c) private view {
        // Per bit position, a list of the additions there.
        uint256[] memory heads = new uint256[](258);
        uint256 n = 0;
        for (uint256 j = 0; j < ts.length; j++) {
            n = _recode(heads, ts[j], ts[j].k[c], 0, n);
            n = _recode(heads, ts[j], ts[j].k[c + 1], 1, n);
        }
        Kernel767.storeUint(Kernel767.Z, 0);
        while (n > 0) {
            n--;
            if (!Kernel767.isZero(Kernel767.Z)) Kernel767.jacDouble();
            uint256 node;
            assembly ("memory-safe") {
                node := mload(add(add(heads, 0x20), shl(5, n)))
            }
            while (node != 0) {
                uint256 v;
                assembly ("memory-safe") {
                    v := mload(node)
                }
                node = v >> 64;
                _add((v >> 2) & 0xffffffff, v & 1, v & 2);
            }
        }
    }

    /// @dev Adds the digits of k to the lists: k = sum of d_i 2^i, d_i odd, |d_i| < 2^(w-1), at most one in w consecutive
    /// digits not zero. Returns the number of positions used so far. A node is next << 64 | entry << 2 | sign << 1 | phi.
    function _recode(uint256[] memory heads, Term memory t, int256 k, uint256 phi, uint256 n)
        private
        pure
        returns (uint256)
    {
        uint256 u = _abs(k);
        uint256 w = t.w;
        // a node without its link and digit: the entry for d is number (d - 1) / 2, of three slots, after the table's
        // first two
        uint256 v = ((t.ptr + 2 * ST) << 2) | (k < 0 ? 2 | phi : phi);
        assembly ("memory-safe") {
            let node := mload(0x40)
            let top := sub(w, 1)
            let mask := sub(shl(w, 1), 1)
            for { let head := add(heads, 0x20) } u {} {
                if iszero(and(u, 1)) {
                    u := shr(1, u)
                    head := add(head, 0x20)
                    continue
                }
                let d := and(u, mask)
                u := shr(w, u)
                // a digit above 2^(w-1) stands for d - 2^w
                let neg := shr(top, d)
                u := add(u, neg)
                d := xor(d, mul(neg, mask)) // 2^w - 1 - d, one less than the digit: d / 2 is the same
                mstore(node, or(shl(64, mload(head)), xor(add(v, mul(shr(1, d), 0x600)), shl(1, neg))))
                mstore(head, node)
                node := add(node, 0x20)
                let i := shr(5, sub(head, heads))
                if gt(i, n) { n := i }
                head := add(head, shl(5, w))
            }
            mstore(0x40, node)
        }
        return n;
    }

    /// @dev (X, Y, Z) += the table entry at `ptr`, or its image under phi, or its negative, with the cases the formulas do
    /// not cover: the sum so far is the identity, or the same point, or its negative.
    function _add(uint256 ptr, uint256 phi, uint256 neg) private view {
        if (phi != 0) {
            Kernel767.copy(Kernel767.QX, ptr + 2 * ST, 1);
            Kernel767.copy(Kernel767.QY, ptr + ST, 1);
        } else {
            Kernel767.copy(Kernel767.QX, ptr, 2);
        }
        if (neg != 0) Kernel767.negQY();
        if (Kernel767.isZero(Kernel767.Z)) {
            // (x, y) = (QX 4, QY 16) in Jacobian coordinates with Z = 1/2 is (x/4, y/8, 1/2).
            Kernel767.copy(Kernel767.X, Kernel767.QX, 1);
            Kernel767.setYTwiceQY();
            Kernel767.storeUint(Kernel767.Z, 1);
            Kernel767.halve(Kernel767.Z, 1);
            return;
        }
        Kernel767.jacAddBegin();
        if (Kernel767.isZero(Kernel767.H)) {
            if (Kernel767.isZero(Kernel767.S)) Kernel767.jacDouble();
            else Kernel767.storeUint(Kernel767.Z, 0);
            return;
        }
        Kernel767.jacAddEnd();
    }

    /// @dev Builds the tables, in the form `jacAddBegin` takes, all scaled to the common Z = 8 SCALE.
    /// False if a table has a point that is the identity; the tables are then meaningless.
    function _tables(Pt[] memory ps, Term[] memory ts) private view returns (bool) {
        // Every table by itself, with the ratio of consecutive Z's next to each entry (in quarters). Entry i's Z is the
        // product of the ratios up to i. prefix_j = 4^j Z_0 .. Z_(j-1).
        Kernel767.storeUint(SCALE, 1);
        for (uint256 j = 0; j < ps.length; j++) {
            Term memory t = ts[j];
            _window(t);
            if (t.size == 0) continue;
            t.ptr = Kernel767.alloc(2 + 3 * t.size);
            _multiples(t, ps[j]);
            Kernel767.copy(t.ptr, SCALE, 1);
            Kernel767.mul4(SCALE, SCALE, t.ptr + ST);
        }
        // Backwards: multiply entry i of table j by what is missing, the Z's of the other tables and the later ratios.
        Kernel767.storeUint(SUFFIX, 1);
        Kernel767.store(BETA4, Fq(BETA4_A, BETA4_B, BETA4_C));
        for (uint256 j = ps.length; j > 0; j--) {
            Term memory t = ts[j - 1];
            if (t.size == 0) continue;
            Kernel767.mul4(SCALE, t.ptr, SUFFIX);
            Kernel767.mul4(SUFFIX, SUFFIX, t.ptr + ST);
            for (uint256 i = t.size; i > 0; i--) {
                uint256 e = t.ptr + (3 * i - 1) * ST;
                Kernel767.copy(Kernel767.QX, e, 2);
                Kernel767.scaleQ();
                Kernel767.copy(e, Kernel767.QX, 2);
                // after the first entry of a table SCALE is the common Z, whatever the table
                if (t.size > 1) Kernel767.mul4(SCALE, SCALE, e + 2 * ST);
                if (t.k[1] | t.k[3] != 0) Kernel767.mul4(e + 2 * ST, Kernel767.QX, BETA4);
            }
        }
        return !Kernel767.isZero(SCALE);
    }

    /// @dev The odd multiples of p with their Z ratios, and their last Z in slot 1 of the table.
    function _multiples(Term memory t, Pt memory p) private view {
        uint256 z = t.ptr + ST;
        uint256 e = t.ptr + 2 * ST;
        Kernel767.storeUint(z, 1);
        if (t.size == 1) {
            Kernel767.store(e, p.x);
            Kernel767.store(e + ST, p.y);
            return;
        }
        Kernel767.store(Kernel767.BX, p.x);
        Kernel767.store(Kernel767.BX + ST, p.y);
        Kernel767.coZDouble();
        for (uint256 i = 0; i < t.size; i++) {
            if (i != 0) Kernel767.coZAdd();
            Kernel767.copy(e, Kernel767.RX, 3);
            Kernel767.mul4(z, z, Kernel767.RZ);
            e += 3 * ST;
        }
    }

    /// @dev The window, from the total length of the halves.
    function _window(Term memory t) private pure {
        uint256 n = _bitLength(t.k[0]) + _bitLength(t.k[1]) + _bitLength(t.k[2]) + _bitLength(t.k[3]);
        if (n == 0) return;
        t.w = n < 24 ? 2 : n < 250 ? 4 : 5;
        t.size = 1 << (t.w - 2);
    }

    function _bitLength(int256 k) private pure returns (uint256 n) {
        uint256 u = _abs(k);
        assembly ("memory-safe") {
            n := shl(7, gt(u, 0xffffffffffffffffffffffffffffffff))
            n := or(n, shl(6, gt(shr(n, u), 0xffffffffffffffff)))
            n := or(n, shl(5, gt(shr(n, u), 0xffffffff)))
            n := or(n, shl(4, gt(shr(n, u), 0xffff)))
            n := or(n, shl(3, gt(shr(n, u), 0xff)))
            n := or(n, shl(2, gt(shr(n, u), 0xf)))
            n := or(n, shl(1, gt(shr(n, u), 3)))
            n := or(n, gt(shr(n, u), 1))
            n := add(n, gt(u, 0))
        }
    }

    function _abs(int256 k) private pure returns (uint256) {
        unchecked {
            // k comes from the GLV split, |k| < 2^192, so k is never type(int256).min.
            // forge-lint: disable-next-line(unsafe-typecast)
            return k < 0 ? uint256(-k) : uint256(k);
        }
    }
}
