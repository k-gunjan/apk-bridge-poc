// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Fq767.sol";
import "./Fr381.sol";

/// @dev Affine point on y^2 = x^3 + b over Fq. The point at infinity is (0, 0).
struct Pt {
    Fq x;
    Fq y;
}

/// @dev Jacobian point (X/Z^2, Y/Z^3). Z = 0 is infinity.
struct Jac {
    Fq x;
    Fq y;
    Fq z;
}

/// @title Curve
/// @dev Group law shared by G1 and G2 (both have a = 0). Only the on-curve check depends on b.
/// Functions return new values and never mutate their arguments.
library Curve {
    function infinity() internal pure returns (Pt memory) {
        return Pt(Fq767.zero(), Fq767.zero());
    }

    function isInfinity(Pt memory p) internal pure returns (bool) {
        return Fq767.isZero(p.x) && Fq767.isZero(p.y);
    }

    function eq(Pt memory p, Pt memory q) internal pure returns (bool) {
        return Fq767.eq(p.x, q.x) && Fq767.eq(p.y, q.y);
    }

    function neg(Pt memory p) internal pure returns (Pt memory) {
        if (isInfinity(p)) return p;
        return Pt(p.x, Fq767.neg(p.y));
    }

    /// @dev Infinity counts as on the curve. Coordinates must already be reduced.
    function isOnCurve(Pt memory p, Fq memory b) internal view returns (bool) {
        if (isInfinity(p)) return true;
        Fq memory rhs = Fq767.add(Fq767.mul(Fq767.square(p.x), p.x), b);
        return Fq767.eq(Fq767.square(p.y), rhs);
    }

    function add(Pt memory p, Pt memory q) internal view returns (Pt memory) {
        return toAffine(addMixed(fromAffine(p), q));
    }

    function double(Pt memory p) internal view returns (Pt memory) {
        return toAffine(doubleJ(fromAffine(p)));
    }

    /// @dev [k] p for the raw integer k = hi * 2^256 + lo (any size up to 512 bits, not reduced mod anything).
    function mul(Pt memory p, uint256 hi, uint256 lo) internal view returns (Pt memory) {
        uint256 n = _bitLength(hi, lo);
        if (n == 0 || isInfinity(p)) return infinity();
        Jac memory acc = fromAffine(p);
        // acc's coordinates are copied in place each step; everything a step allocates is released after it.
        acc = Jac(Fq(acc.x.a, acc.x.b, acc.x.c), Fq(acc.y.a, acc.y.b, acc.y.c), Fq(acc.z.a, acc.z.b, acc.z.c));
        uint256 m0;
        assembly ("memory-safe") { m0 := mload(0x40) }
        for (uint256 i = n - 1; i > 0; i--) {
            Jac memory nxt = doubleJ(acc);
            if (_bit(hi, lo, i - 1)) nxt = addMixed(nxt, p);
            _copyJ(acc, nxt);
            assembly ("memory-safe") { mstore(0x40, m0) }
        }
        return toAffine(acc);
    }

    function mulFr(Pt memory p, Fr memory k) internal view returns (Pt memory) {
        return mul(p, k.hi, k.lo);
    }

    /// @dev Sum of [k_i] p_i, double-and-add with the doublings shared by all terms.
    function msm(Pt[] memory ps, Fr[] memory ks) internal view returns (Pt memory) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(ps.length == ks.length, "Curve: msm length");
        uint256 n = 0;
        for (uint256 j = 0; j < ks.length; j++) {
            uint256 nj = _bitLength(ks[j].hi, ks[j].lo);
            if (nj > n) n = nj;
        }
        Jac memory acc = Jac(Fq767.one(), Fq767.one(), Fq767.zero());
        uint256 m0;
        assembly ("memory-safe") { m0 := mload(0x40) }
        for (uint256 i = n; i > 0; i--) {
            Jac memory nxt = doubleJ(acc);
            for (uint256 j = 0; j < ps.length; j++) {
                if (_bit(ks[j].hi, ks[j].lo, i - 1)) nxt = addMixed(nxt, ps[j]);
            }
            _copyJ(acc, nxt);
            assembly ("memory-safe") { mstore(0x40, m0) }
        }
        return toAffine(acc);
    }

    function fromAffine(Pt memory p) internal pure returns (Jac memory) {
        if (isInfinity(p)) return Jac(Fq767.one(), Fq767.one(), Fq767.zero());
        return Jac(p.x, p.y, Fq767.one());
    }

    function toAffine(Jac memory p) internal view returns (Pt memory) {
        if (Fq767.isZero(p.z)) return infinity();
        Fq memory zi = Fq767.inverse(p.z);
        Fq memory zi2 = Fq767.square(zi);
        return Pt(Fq767.mul(p.x, zi2), Fq767.mul(Fq767.mul(p.y, zi2), zi));
    }

    /// @dev Jacobian point doubling for a = 0 curves.
    function doubleJ(Jac memory p) internal view returns (Jac memory) {
        if (Fq767.isZero(p.z)) return p;
        Fq memory a = Fq767.square(p.x);
        Fq memory b = Fq767.square(p.y);
        Fq memory c = Fq767.square(b);
        Fq memory d = Fq767.double(Fq767.sub(Fq767.sub(Fq767.square(Fq767.add(p.x, b)), a), c));
        Fq memory e = Fq767.mulSmall(a, 3);
        Fq memory x3 = Fq767.sub(Fq767.square(e), Fq767.double(d));
        Fq memory y3 = Fq767.sub(Fq767.mul(e, Fq767.sub(d, x3)), Fq767.mulSmall(c, 8));
        return Jac(x3, y3, Fq767.double(Fq767.mul(p.y, p.z)));
    }

    function addMixed(Jac memory p, Pt memory q) internal view returns (Jac memory) {
        if (isInfinity(q)) return p;
        if (Fq767.isZero(p.z)) return fromAffine(q);
        Fq memory z1z1 = Fq767.square(p.z);
        Fq memory h;
        Fq memory r;
        {
            Fq memory u2 = Fq767.mul(q.x, z1z1);
            Fq memory s2 = Fq767.mul(Fq767.mul(q.y, p.z), z1z1);
            h = Fq767.sub(u2, p.x);
            r = Fq767.double(Fq767.sub(s2, p.y));
        }
        if (Fq767.isZero(h)) {
            if (Fq767.isZero(r)) return doubleJ(p);
            return fromAffine(infinity());
        }
        Fq memory hh = Fq767.square(h);
        Fq memory j;
        Fq memory v;
        {
            Fq memory i = Fq767.mulSmall(hh, 4);
            j = Fq767.mul(h, i);
            v = Fq767.mul(p.x, i);
        }
        Fq memory x3 = Fq767.sub(Fq767.sub(Fq767.square(r), j), Fq767.double(v));
        Fq memory y3 = Fq767.sub(Fq767.mul(r, Fq767.sub(v, x3)), Fq767.double(Fq767.mul(p.y, j)));
        Fq memory z3 = Fq767.sub(Fq767.sub(Fq767.square(Fq767.add(p.z, h)), z1z1), hh);
        return Jac(x3, y3, z3);
    }

    /// @dev 192 big-endian bytes (x then y). All zeros is infinity. Rejects unreduced coordinates and
    /// points off the curve.
    function fromBe192(bytes memory data, Fq memory b) internal view returns (Pt memory p) {
        require(data.length == 192, "Curve: len192");
        return fromBe192At(data, 0, b);
    }

    /// @dev `fromBe192` of the 192 bytes at `off`.
    function fromBe192At(bytes memory data, uint256 off, Fq memory b) internal view returns (Pt memory p) {
        p = Pt(Fq767.fromBe96At(data, off), Fq767.fromBe96At(data, off + 96));
        require(isOnCurve(p, b), "Curve: not on curve");
    }

    /// @dev `fromBe192` that reports a wrong length, an unreduced coordinate or a point off the curve instead
    /// of reverting.
    function tryFromBe192(bytes memory data, Fq memory b) internal view returns (bool ok, Pt memory p) {
        if (data.length != 192) return (false, p);
        return tryFromBe192At(data, 0, b);
    }

    /// @dev `tryFromBe192` of the 192 bytes at `off`, which must be in range.
    function tryFromBe192At(bytes memory data, uint256 off, Fq memory b) internal view returns (bool ok, Pt memory p) {
        p = Pt(Fq767.wordsAt(data, off), Fq767.wordsAt(data, off + 96));
        ok = Fq767.isReduced(p.x) && Fq767.isReduced(p.y) && isOnCurve(p, b);
    }

    function toBe192(Pt memory p) internal pure returns (bytes memory) {
        return abi.encodePacked(p.x.a, p.x.b, p.x.c, p.y.a, p.y.b, p.y.c);
    }

    function _copyJ(Jac memory dst, Jac memory src) private pure {
        Fq memory dx = dst.x;
        Fq memory dy = dst.y;
        Fq memory dz = dst.z;
        (dx.a, dx.b, dx.c) = (src.x.a, src.x.b, src.x.c);
        (dy.a, dy.b, dy.c) = (src.y.a, src.y.b, src.y.c);
        (dz.a, dz.b, dz.c) = (src.z.a, src.z.b, src.z.c);
    }

    function _bitLength(uint256 hi, uint256 lo) private pure returns (uint256 n) {
        uint256 w = hi != 0 ? hi : lo;
        n = hi != 0 ? 256 : 0;
        while (w != 0) {
            n++;
            w >>= 1;
        }
    }

    function _bit(uint256 hi, uint256 lo, uint256 i) private pure returns (bool) {
        return i >= 256 ? (hi >> (i - 256)) & 1 == 1 : (lo >> i) & 1 == 1;
    }
}

/// @title G1
/// @dev BW6-767 G1: y^2 = x^3 + 1 over Fq.
library G1 {
    function b() internal pure returns (Fq memory) {
        return Fq767.one();
    }

    function generator() internal pure returns (Pt memory) {
        return Pt(
            Fq(
                0x150e067c2afccbac6f5a0dee58bc4a180a5de79876b516a091e03693e3ed8ffb,
                0x6212c31cfd30b17d335a0a48ce788b3e61c53c6ea4fa67afcd6b4ef2e6613c3c,
                0x32d2dfe4485da5e444f87b2886dbfdb651abfbaecbf011da75a2b2a99e774012
            ),
            Fq(
                0x44865bfc43a69006e1f51b80b95b10da2f2964ed6c5e9d602ce88663261f5ab0,
                0xb612bfdcd6f9e857c3e1613d51cd0ab532d0e963d40e4287457bec4bd8f0354e,
                0xbc5c3e3fc57f6f3721403fe88f0aa57036913c481ac278e9d220c004d71f2e74
            )
        );
    }

    function isOnCurve(Pt memory p) internal view returns (bool) {
        return Curve.isOnCurve(p, b());
    }

    function fromBe192(bytes memory data) internal view returns (Pt memory) {
        return Curve.fromBe192(data, b());
    }

    function fromBe192At(bytes memory data, uint256 off) internal view returns (Pt memory) {
        return Curve.fromBe192At(data, off, b());
    }

    function tryFromBe192(bytes memory data) internal view returns (bool, Pt memory) {
        return Curve.tryFromBe192(data, b());
    }

    function tryFromBe192At(bytes memory data, uint256 off) internal view returns (bool, Pt memory) {
        return Curve.tryFromBe192At(data, off, b());
    }
}

/// @title G2
/// @dev BW6-767 G2 (M-twist): y^2 = x^3 + 3 over Fq.
library G2 {
    function b() internal pure returns (Fq memory) {
        return Fq767.fromUint(3);
    }

    function generator() internal pure returns (Pt memory) {
        return Pt(
            Fq(
                0x3d1c80bb58974fcf1ae9a7915113f900e6c917dd254fb1f98ab179813b2646f8,
                0xd9a65e6d17539fa939f6534595a6c8c68ddbb43c37b7bd131d02cb318337d1f5,
                0x765b5d05a12cdf086b2cc86971ad33c2437bd02b1ef04ffdcfff404bb69daace
            ),
            Fq(
                0x4b0ce0388f6863da2a67a8a56403ff1b16e32cf8f5a3020e1132991c7d1dd6bc,
                0x097213159da7f0bd69d56dd25bef2d3dbdd421b7b3a63b5c0173884dea977ee5,
                0x228710a92ff3f52d3fc995525852bd902fede463cc95b2c167e9258bec46d5fb
            )
        );
    }

    function isOnCurve(Pt memory p) internal view returns (bool) {
        return Curve.isOnCurve(p, b());
    }

    function fromBe192(bytes memory data) internal view returns (Pt memory) {
        return Curve.fromBe192(data, b());
    }

    function fromBe192At(bytes memory data, uint256 off) internal view returns (Pt memory) {
        return Curve.fromBe192At(data, off, b());
    }
}
