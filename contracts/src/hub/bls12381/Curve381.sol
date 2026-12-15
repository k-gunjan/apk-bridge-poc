// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Fp, Fp2} from "./Field381.sol";

/// @title G1
/// @dev BLS12-381 G1, y^2 = x^3 + 4 over Fp. Jacobian points are X, Y, Z at offsets 0, 0x40, 0x80 (6 words), Z = 0
/// for infinity; affine points are x, y (4 words), (0, 0) for infinity, as in EIP-2537. Coordinates are in Montgomery
/// form. Pointer conventions as in `Fp`.
library G1 {
    /// |x| for the BLS12-381 parameter x = -0xd201000000010000.
    uint256 internal constant X = 0xd201000000010000;

    /// @dev a = 0 doubling (dbl-2009-l).
    function dbl(uint256 z, uint256 p) internal pure {
        if (Fp.isZero(p + 0x80)) {
            copyJ(z, p);
            return;
        }
        uint256 t = Fp.alloc(14);
        uint256 a = t;
        uint256 b = t + 0x40;
        uint256 c = t + 0x80;
        uint256 d = t + 0xc0;
        uint256 e = t + 0x100;
        uint256 f = t + 0x140;
        uint256 r = t + 0x180;
        Fp.sqr(a, p);
        Fp.sqr(b, p + 0x40);
        Fp.sqr(c, b);
        // d = 2 ((X + b)^2 - a - c), e = 3 a, f = e^2
        Fp.add(d, p, b);
        Fp.sqr(d, d);
        Fp.sub(d, d, a);
        Fp.sub(d, d, c);
        Fp.dbl(d, d);
        Fp.dbl(e, a);
        Fp.add(e, e, a);
        Fp.sqr(f, e);
        // Z3 = 2 Y Z, X3 = f - 2 d, Y3 = e (d - X3) - 8 c; p's coordinates are read before z's are written.
        Fp.mul(z + 0x80, p + 0x40, p + 0x80);
        Fp.dbl(z + 0x80, z + 0x80);
        Fp.dbl(r, d);
        Fp.sub(z, f, r);
        Fp.sub(r, d, z);
        Fp.mul(r, e, r);
        Fp.dbl(c, c);
        Fp.dbl(c, c);
        Fp.dbl(c, c);
        Fp.sub(z + 0x40, r, c);
    }

    /// @dev Jacobian plus affine (madd-2007-bl).
    function addMixed(uint256 z, uint256 p, uint256 q) internal pure {
        if (isInfinity(q)) {
            copyJ(z, p);
            return;
        }
        if (Fp.isZero(p + 0x80)) {
            fromAffine(z, q);
            return;
        }
        uint256 t = Fp.alloc(22);
        uint256 h = t + 0xc0;
        uint256 rr = t + 0x100;
        Fp.sqr(t, p + 0x80);
        Fp.mul((t + 0x40), q, t);
        Fp.mul((t + 0x80), q + 0x40, p + 0x80);
        Fp.mul((t + 0x80), (t + 0x80), t);
        Fp.sub(h, (t + 0x40), p);
        Fp.sub(rr, (t + 0x80), p + 0x40);
        Fp.dbl(rr, rr);
        if (Fp.isZero(h)) {
            if (Fp.isZero(rr)) dbl(z, p);
            else Fp.setZero(z + 0x80);
            return;
        }
        Fp.sqr((t + 0x140), h);
        Fp.dbl((t + 0x180), (t + 0x140));
        Fp.dbl((t + 0x180), (t + 0x180));
        Fp.mul((t + 0x1c0), h, (t + 0x180));
        Fp.mul((t + 0x200), p, (t + 0x180));
        // X3 = r^2 - j - 2 v, with z1z1 at t, hh at t + 0x140, j at t + 0x1c0, v at t + 0x200
        Fp.sqr((t + 0x240), rr);
        Fp.sub((t + 0x240), (t + 0x240), (t + 0x1c0));
        Fp.sub((t + 0x240), (t + 0x240), (t + 0x200));
        Fp.sub((t + 0x240), (t + 0x240), (t + 0x200));
        // Y3 = r (v - X3) - 2 Y1 j
        Fp.sub((t + 0x280), (t + 0x200), (t + 0x240));
        Fp.mul((t + 0x280), rr, (t + 0x280));
        Fp.mul((t + 0x1c0), p + 0x40, (t + 0x1c0));
        Fp.dbl((t + 0x1c0), (t + 0x1c0));
        Fp.sub((t + 0x280), (t + 0x280), (t + 0x1c0));
        // Z3 = (Z1 + h)^2 - z1z1 - hh
        Fp.add(z + 0x80, p + 0x80, h);
        Fp.sqr(z + 0x80, z + 0x80);
        Fp.sub(z + 0x80, z + 0x80, t);
        Fp.sub(z + 0x80, z + 0x80, (t + 0x140));
        Fp.copy(z, (t + 0x240));
        Fp.copy(z + 0x40, (t + 0x280));
    }

    /// @dev [k] q for an affine q, double-and-add from the top bit; the memory of each step is released.
    function mul(uint256 z, uint256 q, uint256 k) internal pure {
        setInfinityJ(z);
        if (k == 0 || isInfinity(q)) return;
        uint256 i = 255;
        while ((k >> i) & 1 == 0) i--;
        fromAffine(z, q);
        uint256 m = Fp.mark();
        while (i > 0) {
            i--;
            dbl(z, z);
            if ((k >> i) & 1 == 1) addMixed(z, z, q);
            Fp.release(m);
        }
    }

    /// @dev [k] q for an affine q in G1, by GLV: with L = x^2 and sigma(q) = -[L] q (see `inG1`), k mod r =
    /// k1 + k2 L gives [k] q = [k1] q + [k2] s for s = -sigma(q) = (beta x, -y), and k1, k2 < 2^128 share one
    /// double-and-add over the table q, s, q + s.
    function mulG1(uint256 z, uint256 q, uint256 k) internal view {
        uint256 r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
        uint256 l = 0xac45a4010001a4020000000100000000;
        k %= r;
        uint256 k1 = k % l;
        uint256 k2 = k / l;
        setInfinityJ(z);
        if (k == 0 || isInfinity(q)) return;
        // Table: q at tb, s at tb + 0x80, q + s at tb + 0x100.
        uint256 tb = Fp.alloc(12);
        Fp.copy(tb, q);
        Fp.copy(tb + 0x40, q + 0x40);
        Fp.set(
            tb + 0x80,
            0x65cd0d51a8d5fc63edcd4e8f7180afb,
            0x1988db15921b1f2b0a063c81f378a83eea65611498a9259ae71b4e7133aa4d17
        );
        Fp.mul(tb + 0x80, tb + 0x80, q);
        Fp.neg(tb + 0xc0, q + 0x40);
        uint256 j = Fp.alloc(6);
        fromAffine(j, tb);
        addMixed(j, j, tb + 0x80);
        toAffine(tb + 0x100, j);
        uint256 i = 128;
        while (i > 0 && (k1 >> (i - 1)) | (k2 >> (i - 1)) == 0) i--;
        uint256 m = Fp.mark();
        while (i > 0) {
            i--;
            dbl(z, z);
            uint256 sel = ((k1 >> i) & 1) | (((k2 >> i) & 1) << 1);
            if (sel != 0) addMixed(z, z, tb + (sel - 1) * 0x80);
            Fp.release(m);
        }
    }

    /// @dev The affine form of a Jacobian point, by one inversion.
    function toAffine(uint256 z, uint256 p) internal view {
        if (Fp.isZero(p + 0x80)) {
            setInfinity(z);
            return;
        }
        uint256 t = Fp.alloc(4);
        Fp.inv(t, p + 0x80);
        Fp.sqr(t + 0x40, t);
        Fp.mul(z, p, t + 0x40);
        Fp.mul(t + 0x40, t + 0x40, t);
        Fp.mul(z + 0x40, p + 0x40, t + 0x40);
    }

    /// @dev Whether a Jacobian p equals an affine q: X = x Z^2 and Y = y Z^3.
    function eqJA(uint256 p, uint256 q) internal pure returns (bool) {
        bool pInf = Fp.isZero(p + 0x80);
        if (pInf || isInfinity(q)) return pInf && isInfinity(q);
        uint256 t = Fp.alloc(4);
        Fp.sqr(t, p + 0x80);
        Fp.mul(t + 0x40, q, t);
        if (!Fp.eq(t + 0x40, p)) return false;
        Fp.mul(t, t, p + 0x80);
        Fp.mul(t, q + 0x40, t);
        return Fp.eq(t, p + 0x40);
    }

    function onCurve(uint256 q) internal pure returns (bool) {
        if (isInfinity(q)) return true;
        uint256 t = Fp.alloc(4);
        Fp.sqr(t, q);
        Fp.mul(t, t, q);
        Fp.set(
            t + 0x40,
            0xb2d74ea21395b13eadf341fb9385af0,
            0x57bfaed74e5b5f3e08e0c21c0cc4211914c8e0fea3abfd3a59f4e62298adb274
        );
        Fp.add(t, t, t + 0x40);
        Fp.sqr(t + 0x40, q + 0x40);
        return Fp.eq(t, t + 0x40);
    }

    /// @dev Subgroup check for an affine point on the curve: sigma(q) = -[x^2] q, with sigma(x, y) = (beta x, y)
    /// (Scott, eprint 2021/1130, section 6, as arkworks), and the early out [x] q = q for q != O.
    function inG1(uint256 q) internal view returns (bool) {
        if (isInfinity(q)) return true;
        uint256 t = Fp.alloc(16);
        uint256 xq = t;
        uint256 xqa = t + 0xc0;
        uint256 s = t + 0x140;
        mul(xq, q, X);
        if (eqJA(xq, q)) return false;
        toAffine(xqa, xq);
        mul(xq, xqa, X);
        // sigma(q) negated: (beta x, -y).
        Fp.set(s, 0x65cd0d51a8d5fc63edcd4e8f7180afb, 0x1988db15921b1f2b0a063c81f378a83eea65611498a9259ae71b4e7133aa4d17);
        Fp.mul(s, s, q);
        Fp.neg(s + 0x40, q + 0x40);
        return eqJA(xq, s);
    }

    function fromAffine(uint256 z, uint256 q) internal pure {
        if (isInfinity(q)) {
            setInfinityJ(z);
            return;
        }
        Fp.copy(z, q);
        Fp.copy(z + 0x40, q + 0x40);
        Fp.setOne(z + 0x80);
    }

    function isInfinity(uint256 q) internal pure returns (bool) {
        return Fp.isZero(q) && Fp.isZero(q + 0x40);
    }

    function setInfinity(uint256 z) internal pure {
        Fp.setZero(z);
        Fp.setZero(z + 0x40);
    }

    function setInfinityJ(uint256 z) internal pure {
        Fp.setOne(z);
        Fp.setOne(z + 0x40);
        Fp.setZero(z + 0x80);
    }

    function copyJ(uint256 z, uint256 p) internal pure {
        if (z == p) return;
        Fp.copy(z, p);
        Fp.copy(z + 0x40, p + 0x40);
        Fp.copy(z + 0x80, p + 0x80);
    }
}

/// @title G2
/// @dev BLS12-381 G2, y^2 = x^3 + 4 (1 + u) over Fp2 (the M-twist). Layouts as in `G1` with Fp2 coordinates:
/// Jacobian X, Y, Z at 0, 0x80, 0x100 (12 words), affine x, y at 0, 0x80 (8 words).
library G2 {
    uint256 internal constant X = 0xd201000000010000;

    function dbl(uint256 z, uint256 p) internal pure {
        if (Fp2.isZero(p + 0x100)) {
            copyJ(z, p);
            return;
        }
        uint256 t = Fp.alloc(28);
        uint256 a = t;
        uint256 b = t + 0x80;
        uint256 c = t + 0x100;
        uint256 d = t + 0x180;
        uint256 e = t + 0x200;
        uint256 f = t + 0x280;
        uint256 r = t + 0x300;
        Fp2.sqr(a, p);
        Fp2.sqr(b, p + 0x80);
        Fp2.sqr(c, b);
        Fp2.add(d, p, b);
        Fp2.sqr(d, d);
        Fp2.sub(d, d, a);
        Fp2.sub(d, d, c);
        Fp2.dbl(d, d);
        Fp2.triple(e, a);
        Fp2.sqr(f, e);
        Fp2.mul(z + 0x100, p + 0x80, p + 0x100);
        Fp2.dbl(z + 0x100, z + 0x100);
        Fp2.dbl(r, d);
        Fp2.sub(z, f, r);
        Fp2.sub(r, d, z);
        Fp2.mul(r, e, r);
        Fp2.dbl(c, c);
        Fp2.dbl(c, c);
        Fp2.dbl(c, c);
        Fp2.sub(z + 0x80, r, c);
    }

    function addMixed(uint256 z, uint256 p, uint256 q) internal pure {
        if (isInfinity(q)) {
            copyJ(z, p);
            return;
        }
        if (Fp2.isZero(p + 0x100)) {
            fromAffine(z, q);
            return;
        }
        uint256 t = Fp.alloc(44);
        uint256 h = t + 0x180;
        uint256 rr = t + 0x200;
        Fp2.sqr(t, p + 0x100);
        Fp2.mul((t + 0x80), q, t);
        Fp2.mul((t + 0x100), q + 0x80, p + 0x100);
        Fp2.mul((t + 0x100), (t + 0x100), t);
        Fp2.sub(h, (t + 0x80), p);
        Fp2.sub(rr, (t + 0x100), p + 0x80);
        Fp2.dbl(rr, rr);
        if (Fp2.isZero(h)) {
            if (Fp2.isZero(rr)) dbl(z, p);
            else Fp2.setZero(z + 0x100);
            return;
        }
        Fp2.sqr((t + 0x280), h);
        Fp2.dbl((t + 0x300), (t + 0x280));
        Fp2.dbl((t + 0x300), (t + 0x300));
        Fp2.mul((t + 0x380), h, (t + 0x300));
        Fp2.mul((t + 0x400), p, (t + 0x300));
        Fp2.sqr((t + 0x480), rr);
        Fp2.sub((t + 0x480), (t + 0x480), (t + 0x380));
        Fp2.sub((t + 0x480), (t + 0x480), (t + 0x400));
        Fp2.sub((t + 0x480), (t + 0x480), (t + 0x400));
        Fp2.sub((t + 0x500), (t + 0x400), (t + 0x480));
        Fp2.mul((t + 0x500), rr, (t + 0x500));
        Fp2.mul((t + 0x380), p + 0x80, (t + 0x380));
        Fp2.dbl((t + 0x380), (t + 0x380));
        Fp2.sub((t + 0x500), (t + 0x500), (t + 0x380));
        Fp2.add(z + 0x100, p + 0x100, h);
        Fp2.sqr(z + 0x100, z + 0x100);
        Fp2.sub(z + 0x100, z + 0x100, t);
        Fp2.sub(z + 0x100, z + 0x100, (t + 0x280));
        Fp2.copy(z, (t + 0x480));
        Fp2.copy(z + 0x80, (t + 0x500));
    }

    function mul(uint256 z, uint256 q, uint256 k) internal pure {
        setInfinityJ(z);
        if (k == 0 || isInfinity(q)) return;
        uint256 i = 255;
        while ((k >> i) & 1 == 0) i--;
        fromAffine(z, q);
        uint256 m = Fp.mark();
        while (i > 0) {
            i--;
            dbl(z, z);
            if ((k >> i) & 1 == 1) addMixed(z, z, q);
            Fp.release(m);
        }
    }

    function eqJA(uint256 p, uint256 q) internal pure returns (bool) {
        bool pInf = Fp2.isZero(p + 0x100);
        if (pInf || isInfinity(q)) return pInf && isInfinity(q);
        uint256 t = Fp.alloc(8);
        Fp2.sqr(t, p + 0x100);
        Fp2.mul(t + 0x80, q, t);
        if (!Fp2.eq(t + 0x80, p)) return false;
        Fp2.mul(t, t, p + 0x100);
        Fp2.mul(t, q + 0x80, t);
        return Fp2.eq(t, p + 0x80);
    }

    function onCurve(uint256 q) internal pure returns (bool) {
        if (isInfinity(q)) return true;
        uint256 t = Fp.alloc(8);
        Fp2.sqr(t, q);
        Fp2.mul(t, t, q);
        // + 4 (1 + u)
        Fp.set(
            t + 0x80,
            0xb2d74ea21395b13eadf341fb9385af0,
            0x57bfaed74e5b5f3e08e0c21c0cc4211914c8e0fea3abfd3a59f4e62298adb274
        );
        Fp.add(t, t, t + 0x80);
        Fp.add(t + 0x40, t + 0x40, t + 0x80);
        Fp2.sqr(t + 0x80, q + 0x80);
        return Fp2.eq(t, t + 0x80);
    }

    /// @dev Subgroup check for an affine point on the curve: psi(q) = [x] q = -[|x|] q (Scott, eprint 2021/1130,
    /// section 4, as arkworks).
    function inG2(uint256 q) internal pure returns (bool) {
        if (isInfinity(q)) return true;
        uint256 t = Fp.alloc(24);
        uint256 xq = t;
        uint256 s = t + 0x180;
        mul(xq, q, X);
        // psi(q) negated: (conj(x) PSI_X, -conj(y) PSI_Y).
        Fp2.conj(s, q);
        Fp2.conj(s + 0x80, q + 0x80);
        uint256 k = Fp.alloc(4);
        Fp.setZero(k);
        Fp.set(
            k + 0x40,
            0x13a441151ef286d40c3ed2cd4c33a1dc,
            0x4aee706f6169f3945d2a961f03384de534469eea18aada64d2e3b18ecc555d94
        );
        Fp2.mul(s, s, k);
        Fp.set(k, 0xd40699335fb9c46d332f893a6fc26d4, 0xe7cc8f5f5f735e38a43089efed00e2747c9454cdb302c8e16d113c91fd496595);
        Fp.set(
            k + 0x40,
            0xcc0a85703844a5377e8af229c4f8602,
            0x7caabc259411b486c30048b109b013afa217ab30fe51371e4cedc36e02b64516
        );
        Fp2.mul(s + 0x80, s + 0x80, k);
        Fp2.neg(s + 0x80, s + 0x80);
        return eqJA(xq, s);
    }

    function fromAffine(uint256 z, uint256 q) internal pure {
        if (isInfinity(q)) {
            setInfinityJ(z);
            return;
        }
        Fp2.copy(z, q);
        Fp2.copy(z + 0x80, q + 0x80);
        Fp2.setOne(z + 0x100);
    }

    function isInfinity(uint256 q) internal pure returns (bool) {
        return Fp2.isZero(q) && Fp2.isZero(q + 0x80);
    }

    function setInfinityJ(uint256 z) internal pure {
        Fp2.setOne(z);
        Fp2.setOne(z + 0x80);
        Fp2.setZero(z + 0x100);
    }

    function copyJ(uint256 z, uint256 p) internal pure {
        if (z == p) return;
        Fp2.copy(z, p);
        Fp2.copy(z + 0x80, p + 0x80);
        Fp2.copy(z + 0x100, p + 0x100);
    }
}
