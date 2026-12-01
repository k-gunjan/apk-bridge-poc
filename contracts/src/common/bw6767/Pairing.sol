// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";
import "./Fq6.sol";

/// @dev Homogeneous projective point (X/Z, Y/Z) on G2, used inside the Miller loop.
struct Proj {
    Fq x;
    Fq y;
    Fq z;
}

/// @dev Line coefficients (c0, c1, c2) of the M-twist: the line is c0 + c1 * P.x * u + c2 * P.y * u v.
struct Line {
    Fq c0;
    Fq c1;
    Fq c2;
}

/// @dev Per-pair Miller loop state. Pairs with an infinity member are dropped before this is built.
struct Pairs {
    Pt[] p;
    Pt[] q;
    Pt[] qu;
    Pt[] nqu;
    Proj[] r;
}

/// @title Pairing
/// @dev BW6-767 optimal ate pairing, following ark-ec `bw6`.
library Pairing {
    /// @dev |x|, the BLS12-381 seed. The curve seed is -|x|.
    uint256 internal constant X = 0xd201000000010000;
    /// @dev (|x| + 1) / 3.
    uint256 internal constant X_PLUS_1_DIV_3 = 0x460055555555aaab;
    /// @dev Signed binary digits of x^2 - x - 1 (x = -|x|), bit i is digit i. The top digit is +1.
    uint256 internal constant LOOP2_LEN = 129;
    uint256 internal constant LOOP2_POS = 0x100482401000224041201000100010000;
    uint256 internal constant LOOP2_NEG = 0x54028000000080014000000000000001;

    /// @dev True iff prod e(p_i, q_i) == 1.
    function pairingCheck(Pt[] memory ps, Pt[] memory qs) public view returns (bool) {
        return Fq6Lib.eq(finalExponentiation(millerLoop(ps, qs)), Fq6Lib.one());
    }

    function pairing(Pt memory p, Pt memory q) internal view returns (Fq6 memory) {
        Pt[] memory ps = new Pt[](1);
        Pt[] memory qs = new Pt[](1);
        ps[0] = p;
        qs[0] = q;
        return finalExponentiation(millerLoop(ps, qs));
    }

    function millerLoop(Pt[] memory ps, Pt[] memory qs) internal view returns (Fq6 memory) {
        require(ps.length == qs.length, "Pairing: length");
        Pairs memory s = _filter(ps, qs);
        if (s.p.length == 0) return Fq6Lib.one();
        Fq6 memory fRaw = _loop1(s);
        Fq6 memory fu = Fq6Lib.conjugate(fRaw);
        Fq6 memory f1 = _closeLoop1(s, fu);
        Fq6 memory f2 = _loop2(s, fu, fRaw);
        return Fq6Lib.mul(Fq6Lib.frobenius(f1, 1), f2);
    }

    function finalExponentiation(Fq6 memory f) internal view returns (Fq6 memory) {
        Fq6 memory g = Fq6Lib.mul(Fq6Lib.conjugate(f), Fq6Lib.inverse(f));
        return _hardPart(Fq6Lib.mul(Fq6Lib.frobenius(g, 1), g));
    }

    /// @dev f_{|x|, Q}(P) over all pairs. The loop runs over the bits of |x| below the top one.
    function _loop1(Pairs memory s) private view returns (Fq6 memory f) {
        f = Fq6Lib.one();
        Proj[] memory rs = _pin(s);
        uint256 m0 = _mark();
        for (uint256 i = 63; i > 0; i--) {
            Fq6 memory g = Fq6Lib.square(f);
            g = _dblAll(s, g);
            if ((X >> (i - 1)) & 1 == 1) g = _addAll(s, g, s.q);
            _settle(s, rs, f, g, m0);
        }
    }

    /// @dev Fresh copies of the r points, which each loop step overwrites in place.
    function _pin(Pairs memory s) private pure returns (Proj[] memory rs) {
        rs = new Proj[](s.r.length);
        for (uint256 j = 0; j < s.r.length; j++) {
            Proj memory r = s.r[j];
            rs[j] = Proj(Fq(r.x.a, r.x.b, r.x.c), Fq(r.y.a, r.y.b, r.y.c), Fq(r.z.a, r.z.b, r.z.c));
            s.r[j] = rs[j];
        }
    }

    function _mark() private pure returns (uint256 m) {
        assembly ("memory-safe") { m := mload(0x40) }
    }

    /// @dev Copies the step's results into the pinned f and r, then releases everything the step allocated.
    function _settle(Pairs memory s, Proj[] memory rs, Fq6 memory f, Fq6 memory g, uint256 m0) private pure {
        _copyFq6(f, g);
        for (uint256 j = 0; j < rs.length; j++) {
            _copyFq(rs[j].x, s.r[j].x);
            _copyFq(rs[j].y, s.r[j].y);
            _copyFq(rs[j].z, s.r[j].z);
            s.r[j] = rs[j];
        }
        assembly ("memory-safe") { mstore(0x40, m0) }
    }

    function _copyFq(Fq memory d, Fq memory x) private pure {
        (d.a, d.b, d.c) = (x.a, x.b, x.c);
    }

    function _cloneFq6(Fq6 memory x) private pure returns (Fq6 memory d) {
        d = Fq6Lib.zero();
        _copyFq6(d, x);
    }

    function _copyFq6(Fq6 memory d, Fq6 memory x) private pure {
        _copyFq(d.c0.c0, x.c0.c0);
        _copyFq(d.c0.c1, x.c0.c1);
        _copyFq(d.c0.c2, x.c0.c2);
        _copyFq(d.c1.c0, x.c1.c0);
        _copyFq(d.c1.c1, x.c1.c1);
        _copyFq(d.c1.c2, x.c1.c2);
    }

    /// @dev Derives [x]Q (as qu = -[|x|]Q and nqu = [|x|]Q), resets r to qu, and returns
    /// f_u * l([x]Q, Q)(P).
    function _closeLoop1(Pairs memory s, Fq6 memory fu) private view returns (Fq6 memory f) {
        f = fu;
        for (uint256 j = 0; j < s.p.length; j++) {
            Pt memory aff = _toAffine(s.r[j]);
            s.nqu[j] = aff;
            s.qu[j] = Curve.neg(aff);
            s.r[j] = Proj(s.qu[j].x, s.qu[j].y, Fq767.one());
            (, Line memory l) = _add(s.r[j], s.q[j]);
            f = _ell(f, l, s.p[j]);
        }
    }

    /// @dev f_{x^2-x-1, [x]Q}(P), seeded with f_u.
    function _loop2(Pairs memory s, Fq6 memory fu, Fq6 memory fuInv) private view returns (Fq6 memory f) {
        f = _cloneFq6(fu);
        Proj[] memory rs = _pin(s);
        uint256 m0 = _mark();
        for (uint256 i = LOOP2_LEN - 1; i > 0; i--) {
            Fq6 memory g = Fq6Lib.square(f);
            g = _dblAll(s, g);
            if ((LOOP2_POS >> (i - 1)) & 1 == 1) {
                g = Fq6Lib.mul(g, fu);
                g = _addAll(s, g, s.qu);
            } else if ((LOOP2_NEG >> (i - 1)) & 1 == 1) {
                g = Fq6Lib.mul(g, fuInv);
                g = _addAll(s, g, s.nqu);
            }
            _settle(s, rs, f, g, m0);
        }
    }

    /// @dev Doubling line step for every pair.
    function _dblAll(Pairs memory s, Fq6 memory f) private view returns (Fq6 memory) {
        for (uint256 j = 0; j < s.p.length; j++) {
            Line memory l;
            (s.r[j], l) = _dbl(s.r[j]);
            f = _ell(f, l, s.p[j]);
        }
        return f;
    }

    /// @dev Addition line step for every pair, adding bases[j].
    function _addAll(Pairs memory s, Fq6 memory f, Pt[] memory bases) private view returns (Fq6 memory) {
        for (uint256 j = 0; j < s.p.length; j++) {
            Line memory l;
            (s.r[j], l) = _add(s.r[j], bases[j]);
            f = _ell(f, l, s.p[j]);
        }
        return f;
    }

    /// @dev f * line, with the line scaled by the G1 point.
    function _ell(Fq6 memory f, Line memory l, Pt memory p) private view returns (Fq6 memory) {
        return Fq6Lib.mulBy014(f, l.c0, Fq767.mul(l.c1, p.x), Fq767.mul(l.c2, p.y));
    }

    /// @dev Doubling step with b = 3 (G2), M-twist line (e - y^2, 3 x^2, -h).
    function _dbl(Proj memory r) private view returns (Proj memory, Line memory) {
        Fq memory b = Fq767.square(r.y);
        Fq memory e;
        Fq memory h;
        {
            Fq memory c = Fq767.square(r.z);
            e = Fq767.mulSmall(c, 9);
            h = Fq767.sub(Fq767.sub(Fq767.square(Fq767.add(r.y, r.z)), b), c);
        }
        Fq memory f = Fq767.mulSmall(e, 3);
        Fq memory xn = Fq767.mul(Fq767.double(Fq767.mul(r.x, r.y)), Fq767.sub(b, f));
        Fq memory yn;
        {
            Fq memory e2 = Fq767.square(Fq767.double(e));
            yn = Fq767.sub(Fq767.square(Fq767.add(b, f)), Fq767.mulSmall(e2, 3));
        }
        Fq memory zn = Fq767.mul(Fq767.mulSmall(b, 4), h);
        Line memory l = Line(Fq767.sub(e, b), Fq767.mulSmall(Fq767.square(r.x), 3), Fq767.neg(h));
        return (Proj(xn, yn, zn), l);
    }

    /// @dev Mixed addition step with an affine q, M-twist line (j, -theta, lambda).
    function _add(Proj memory r, Pt memory q) private view returns (Proj memory, Line memory) {
        Fq memory theta = Fq767.sub(r.y, Fq767.mul(q.y, r.z));
        Fq memory lambda = Fq767.sub(r.x, Fq767.mul(q.x, r.z));
        Line memory l = Line(Fq767.sub(Fq767.mul(theta, q.x), Fq767.mul(lambda, q.y)), Fq767.neg(theta), lambda);
        return (_addPoint(r, theta, lambda), l);
    }

    function _addPoint(Proj memory r, Fq memory theta, Fq memory lambda) private view returns (Proj memory) {
        Fq memory d = Fq767.square(lambda);
        Fq memory e = Fq767.mul(lambda, d);
        Fq memory g = Fq767.mul(r.x, d);
        Fq memory h = Fq767.sub(Fq767.add(e, Fq767.mul(r.z, Fq767.square(theta))), Fq767.double(g));
        return
            Proj(
                Fq767.mul(lambda, h), Fq767.sub(Fq767.mul(theta, Fq767.sub(g, h)), Fq767.mul(e, r.y)), Fq767.mul(r.z, e)
            );
    }

    function _toAffine(Proj memory r) private view returns (Pt memory) {
        Fq memory zi = Fq767.inverse(r.z);
        return Pt(Fq767.mul(r.x, zi), Fq767.mul(r.y, zi));
    }

    function _filter(Pt[] memory ps, Pt[] memory qs) private pure returns (Pairs memory s) {
        uint256 n = 0;
        for (uint256 i = 0; i < ps.length; i++) {
            if (!Curve.isInfinity(ps[i]) && !Curve.isInfinity(qs[i])) n++;
        }
        s = Pairs(new Pt[](n), new Pt[](n), new Pt[](n), new Pt[](n), new Proj[](n));
        uint256 k = 0;
        for (uint256 i = 0; i < ps.length; i++) {
            if (Curve.isInfinity(ps[i]) || Curve.isInfinity(qs[i])) continue;
            s.p[k] = ps[i];
            s.q[k] = qs[i];
            s.qu[k] = Curve.infinity();
            s.nqu[k] = Curve.infinity();
            s.r[k] = Proj(qs[i].x, qs[i].y, Fq767.one());
            k++;
        }
    }

    function _hardPart(Fq6 memory m) private view returns (Fq6 memory) {
        Fq6 memory a = _expXm1(_expXm1(m));
        a = Fq6Lib.mul(Fq6Lib.conjugate(Fq6Lib.mul(m, a)), Fq6Lib.frobenius(m, 1));
        Fq6 memory b = Fq6Lib.mul(_expXp1(a), m);
        a = Fq6Lib.conjugate(Fq6Lib.mul(Fq6Lib.square(a), a));
        Fq6 memory c = _expXm1Div3(b);
        Fq6 memory d = _expXm1(c);
        Fq6 memory e = Fq6Lib.mul(_expXm1(_expXm1(d)), d);
        Fq6 memory f = Fq6Lib.mul(Fq6Lib.conjugate(Fq6Lib.mul(_expXp1(e), c)), d);
        Fq6 memory g = Fq6Lib.mul(Fq6Lib.mul(Fq6Lib.conjugate(_expXp1(Fq6Lib.mul(f, d))), c), b);
        Fq6 memory h = Fq6Lib.mul(f, e);
        h = Fq6Lib.mul(Fq6Lib.mul(Fq6Lib.mul(Fq6Lib.square(h), h), b), _pow(g, 31));
        return Fq6Lib.mul(a, h);
    }

    /// @dev f^x with x = -|x|, for f in the cyclotomic subgroup.
    function _expX(Fq6 memory f) private view returns (Fq6 memory) {
        return Fq6Lib.conjugate(_pow(f, X));
    }

    function _expXm1(Fq6 memory f) private view returns (Fq6 memory) {
        return Fq6Lib.mul(_expX(f), Fq6Lib.conjugate(f));
    }

    function _expXp1(Fq6 memory f) private view returns (Fq6 memory) {
        return Fq6Lib.mul(_expX(f), f);
    }

    /// @dev f^((x - 1) / 3).
    function _expXm1Div3(Fq6 memory f) private view returns (Fq6 memory) {
        return Fq6Lib.conjugate(_pow(f, X_PLUS_1_DIV_3));
    }

    /// @dev Square-and-multiply, e > 0, for f in the cyclotomic subgroup.
    function _pow(Fq6 memory f, uint256 e) private view returns (Fq6 memory r) {
        uint256 n = 0;
        for (uint256 t = e; t != 0; t >>= 1) {
            n++;
        }
        r = _cloneFq6(f);
        uint256 m0 = _mark();
        for (uint256 i = n - 1; i > 0; i--) {
            Fq6 memory g = Fq6Lib.cyclotomicSquare(r);
            if ((e >> (i - 1)) & 1 == 1) g = Fq6Lib.mul(g, f);
            _copyFq6(r, g);
            assembly ("memory-safe") { mstore(0x40, m0) }
        }
    }
}