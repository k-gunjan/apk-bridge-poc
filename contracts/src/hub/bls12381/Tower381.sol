// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Fp, Fp2} from "./Field381.sol";

/// @title Fp6
/// @dev Fp6 = Fp2[v] / (v^3 - (1 + u)). An element is three Fp2 values c0, c1, c2 at offsets 0, 0x80, 0x100 (12
/// words). Pointer conventions as in `Fp`: the output may equal an input, so results are built in temporaries.
library Fp6 {
    uint256 internal constant SIZE = 0x180;

    /// @dev Karatsuba: 6 Fp2 products.
    function mul(uint256 z, uint256 x, uint256 y) internal pure {
        uint256 t = Fp.alloc(36);
        uint256 t0 = t;
        uint256 t1 = t + 0x80;
        uint256 t2 = t + 0x100;
        uint256 s = t + 0x180;
        uint256 u = t + 0x200;
        uint256 r = t + 0x280;
        Fp2.mul(t0, x, y);
        Fp2.mul(t1, x + 0x80, y + 0x80);
        Fp2.mul(t2, x + 0x100, y + 0x100);
        // c0 = nr((a1 + a2)(b1 + b2) - t1 - t2) + t0
        Fp2.addU(s, x + 0x80, x + 0x100);
        Fp2.addU(u, y + 0x80, y + 0x100);
        Fp2.mul(r, s, u);
        Fp2.sub(r, r, t1);
        Fp2.sub(r, r, t2);
        Fp2.mulNR(r, r);
        Fp2.add(r, r, t0);
        // c1 = (a0 + a1)(b0 + b1) - t0 - t1 + nr(t2)
        Fp2.addU(s, x, x + 0x80);
        Fp2.addU(u, y, y + 0x80);
        Fp2.mul(r + 0x80, s, u);
        Fp2.sub(r + 0x80, r + 0x80, t0);
        Fp2.sub(r + 0x80, r + 0x80, t1);
        Fp2.mulNR(s, t2);
        Fp2.add(r + 0x80, r + 0x80, s);
        // c2 = (a0 + a2)(b0 + b2) - t0 - t2 + t1
        Fp2.addU(s, x, x + 0x100);
        Fp2.addU(u, y, y + 0x100);
        Fp2.mul(r + 0x100, s, u);
        Fp2.sub(r + 0x100, r + 0x100, t0);
        Fp2.sub(r + 0x100, r + 0x100, t2);
        Fp2.add(r + 0x100, r + 0x100, t1);
        copy(z, r);
    }

    /// @dev x (b0 + b1 v): 5 Fp2 products.
    function mulBy01(uint256 z, uint256 x, uint256 b0, uint256 b1) internal pure {
        uint256 t = Fp.alloc(28);
        uint256 t0 = t;
        uint256 t1 = t + 0x80;
        uint256 s = t + 0x100;
        uint256 u = t + 0x180;
        uint256 r = t + 0x200;
        Fp2.mul(t0, x, b0);
        Fp2.mul(t1, x + 0x80, b1);
        // c0 = nr((a1 + a2) b1 - t1) + t0
        Fp2.addU(s, x + 0x80, x + 0x100);
        Fp2.mul(r, s, b1);
        Fp2.sub(r, r, t1);
        Fp2.mulNR(r, r);
        Fp2.add(r, r, t0);
        // c1 = (a0 + a1)(b0 + b1) - t0 - t1
        Fp2.addU(s, x, x + 0x80);
        Fp2.addU(u, b0, b1);
        Fp2.mul(r + 0x80, s, u);
        Fp2.sub(r + 0x80, r + 0x80, t0);
        Fp2.sub(r + 0x80, r + 0x80, t1);
        // c2 = (a0 + a2) b0 - t0 + t1
        Fp2.addU(s, x, x + 0x100);
        Fp2.mul(r + 0x100, s, b0);
        Fp2.sub(r + 0x100, r + 0x100, t0);
        Fp2.add(r + 0x100, r + 0x100, t1);
        copy(z, r);
    }

    /// @dev x (b1 v) = (nr(a2 b1), a0 b1, a1 b1).
    function mulBy1(uint256 z, uint256 x, uint256 b1) internal pure {
        uint256 r = Fp.alloc(12);
        Fp2.mul(r, x + 0x100, b1);
        Fp2.mulNR(r, r);
        Fp2.mul(r + 0x80, x, b1);
        Fp2.mul(r + 0x100, x + 0x80, b1);
        copy(z, r);
    }

    /// @dev x v = (nr(c2), c0, c1).
    function mulByV(uint256 z, uint256 x) internal pure {
        uint256 r = Fp.alloc(4);
        Fp2.mulNR(r, x + 0x100);
        Fp2.copy(z + 0x100, x + 0x80);
        Fp2.copy(z + 0x80, x);
        Fp2.copy(z, r);
    }

    function add(uint256 z, uint256 x, uint256 y) internal pure {
        Fp.addN(z, x, y, 6);
    }

    function sub(uint256 z, uint256 x, uint256 y) internal pure {
        Fp.subN(z, x, y, 6);
    }

    function neg(uint256 z, uint256 x) internal pure {
        Fp2.neg(z, x);
        Fp2.neg(z + 0x80, x + 0x80);
        Fp2.neg(z + 0x100, x + 0x100);
    }

    function copy(uint256 z, uint256 x) internal pure {
        Fp2.copy(z, x);
        Fp2.copy(z + 0x80, x + 0x80);
        Fp2.copy(z + 0x100, x + 0x100);
    }

    function isZero(uint256 x) internal pure returns (bool) {
        return Fp2.isZero(x) && Fp2.isZero(x + 0x80) && Fp2.isZero(x + 0x100);
    }

    /// @dev x^-1, or zero for zero: callers pass non-zero values.
    function inv(uint256 z, uint256 x) internal view {
        uint256 t = Fp.alloc(20);
        uint256 t0 = t;
        uint256 t1 = t + 0x80;
        uint256 t2 = t + 0x100;
        uint256 s = t + 0x180;
        uint256 d = t + 0x200;
        // t0 = a0^2 - nr(a1 a2), t1 = nr(a2^2) - a0 a1, t2 = a1^2 - a0 a2
        Fp2.mul(s, x + 0x80, x + 0x100);
        Fp2.mulNR(s, s);
        Fp2.sqr(t0, x);
        Fp2.sub(t0, t0, s);
        Fp2.sqr(t1, x + 0x100);
        Fp2.mulNR(t1, t1);
        Fp2.mul(s, x, x + 0x80);
        Fp2.sub(t1, t1, s);
        Fp2.sqr(t2, x + 0x80);
        Fp2.mul(s, x, x + 0x100);
        Fp2.sub(t2, t2, s);
        // d = (a0 t0 + nr(a2 t1) + nr(a1 t2))^-1
        Fp2.mul(d, x + 0x100, t1);
        Fp2.mul(s, x + 0x80, t2);
        Fp2.add(d, d, s);
        Fp2.mulNR(d, d);
        Fp2.mul(s, x, t0);
        Fp2.add(d, d, s);
        Fp2.inv(d, d);
        Fp2.mul(z, t0, d);
        Fp2.mul(z + 0x80, t1, d);
        Fp2.mul(z + 0x100, t2, d);
    }
}

/// @title Fp12
/// @dev Fp12 = Fp6[w] / (w^2 - v). An element is two Fp6 values c0, c1 at offsets 0 and 0x180 (24 words).
library Fp12 {
    uint256 internal constant SIZE = 0x300;
    /// |x| for the BLS12-381 parameter x = -0xd201000000010000.
    uint256 internal constant X = 0xd201000000010000;

    function mul(uint256 z, uint256 x, uint256 y) internal pure {
        uint256 t = Fp.alloc(48);
        uint256 aa = t;
        uint256 bb = t + 0x180;
        uint256 s = t + 0x300;
        uint256 u = t + 0x480;
        Fp6.mul(aa, x, y);
        Fp6.mul(bb, x + 0x180, y + 0x180);
        Fp6.add(s, x, x + 0x180);
        Fp6.add(u, y, y + 0x180);
        Fp6.mul(s, s, u);
        Fp6.sub(s, s, aa);
        Fp6.sub(z + 0x180, s, bb);
        Fp6.mulByV(bb, bb);
        Fp6.add(z, aa, bb);
    }

    /// @dev (c0 + c1 w)^2 = ((c0 + c1)(c0 + v c1) - ab - v ab) + 2 ab w, with ab = c0 c1.
    function sqr(uint256 z, uint256 x) internal pure {
        uint256 t = Fp.alloc(48);
        uint256 ab = t;
        uint256 s = t + 0x180;
        uint256 u = t + 0x300;
        Fp6.mul(ab, x, x + 0x180);
        Fp6.add(s, x, x + 0x180);
        Fp6.mulByV(u, x + 0x180);
        Fp6.add(u, u, x);
        Fp6.mul(s, s, u);
        Fp6.sub(s, s, ab);
        Fp6.mulByV(u, ab);
        Fp6.sub(z, s, u);
        Fp6.add(z + 0x180, ab, ab);
    }

    /// @dev Squaring in the cyclotomic subgroup (Granger-Scott), as arkworks `cyclotomic_square`.
    function cycSqr(uint256 z, uint256 x) internal pure {
        // r0..r5 in arkworks' naming: c0 = (r0, r4, r3), c1 = (r2, r1, r5). t0..t5 at 0x80 steps, then nr(t5), then
        // 8 words of scratch.
        uint256 t = Fp.alloc(40);
        uint256 tmp = t + 0x380;
        _cycPart(t, t + 0x80, x, x + 0x200, tmp);
        _cycPart(t + 0x100, t + 0x180, x + 0x180, x + 0x100, tmp);
        _cycPart(t + 0x200, t + 0x280, x + 0x80, x + 0x280, tmp);
        Fp2.mulNR(t + 0x300, t + 0x280);
        // z0 = 2 (t0 - r0) + t0, z1 = 2 (t1 + r1) + t1, z2 = 2 (r2 + nr(t5)) + nr(t5), z3 = 2 (t4 - r3) + t4,
        // z4 = 2 (t2 - r4) + t2, z5 = 2 (r5 + t3) + t3. Each z_i is written where r_i is read.
        _lin(z, t, x, false, tmp);
        _lin(z + 0x200, t + 0x80, x + 0x200, true, tmp);
        _lin(z + 0x180, t + 0x300, x + 0x180, true, tmp);
        _lin(z + 0x100, t + 0x200, x + 0x100, false, tmp);
        _lin(z + 0x80, t + 0x100, x + 0x80, false, tmp);
        _lin(z + 0x280, t + 0x180, x + 0x280, true, tmp);
    }

    /// @dev (t0, t1) = ((a + b)(nr(b) + a) - ab - nr(ab), 2 ab), using `tmp` (8 words).
    function _cycPart(uint256 t0, uint256 t1, uint256 a, uint256 b, uint256 tmp) private pure {
        uint256 ab = tmp;
        uint256 s = tmp + 0x80;
        Fp2.mul(ab, a, b);
        Fp2.mulNR(s, b);
        Fp2.addU(s, s, a);
        Fp2.addU(t0, a, b);
        Fp2.mul(t0, t0, s);
        Fp2.sub(t0, t0, ab);
        Fp2.mulNR(s, ab);
        Fp2.sub(t0, t0, s);
        Fp2.dbl(t1, ab);
    }

    /// @dev z = 2 (t - r) + t or z = 2 (t + r) + t, using `tmp` (4 words).
    function _lin(uint256 z, uint256 t, uint256 r, bool plus, uint256 tmp) private pure {
        if (plus) Fp2.add(tmp, t, r);
        else Fp2.sub(tmp, t, r);
        Fp2.dbl(tmp, tmp);
        Fp2.add(z, tmp, t);
    }

    /// @dev x (c0 + c1 v + c4 v w), the sparse line of the M-twist, as arkworks `mul_by_014`.
    function mulBy014(uint256 z, uint256 x, uint256 c0, uint256 c1, uint256 c4) internal pure {
        uint256 t = Fp.alloc(40);
        uint256 aa = t;
        uint256 bb = t + 0x180;
        uint256 o = t + 0x300;
        Fp6.mulBy01(aa, x, c0, c1);
        Fp6.mulBy1(bb, x + 0x180, c4);
        Fp2.add(o, c1, c4);
        Fp6.add(z + 0x180, x + 0x180, x);
        Fp6.mulBy01(z + 0x180, z + 0x180, c0, o);
        Fp6.sub(z + 0x180, z + 0x180, aa);
        Fp6.sub(z + 0x180, z + 0x180, bb);
        Fp6.mulByV(bb, bb);
        Fp6.add(z, bb, aa);
    }

    function conj(uint256 z, uint256 x) internal pure {
        Fp6.copy(z, x);
        Fp6.neg(z + 0x180, x + 0x180);
    }

    function copy(uint256 z, uint256 x) internal pure {
        Fp6.copy(z, x);
        Fp6.copy(z + 0x180, x + 0x180);
    }

    function setOne(uint256 z) internal pure {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 0x300) { i := add(i, 0x20) } { mstore(add(z, i), 0) }
        }
        Fp.setOne(z);
    }

    function isOne(uint256 x) internal pure returns (bool r) {
        uint256 one = Fp.alloc(2);
        Fp.setOne(one);
        if (!Fp.eq(x, one)) return false;
        assembly ("memory-safe") {
            r := 1
            for { let i := 0x40 } lt(i, 0x300) { i := add(i, 0x20) } {
                if mload(add(x, i)) { r := 0 }
            }
        }
    }

    /// @dev x^-1 = (c0 t, -c1 t) with t = (c0^2 - v c1^2)^-1.
    function inv(uint256 z, uint256 x) internal view {
        uint256 t = Fp.alloc(24);
        uint256 a = t;
        uint256 b = t + 0x180;
        Fp6.mul(a, x, x);
        Fp6.mul(b, x + 0x180, x + 0x180);
        Fp6.mulByV(b, b);
        Fp6.sub(a, a, b);
        Fp6.inv(a, a);
        Fp6.mul(z, x, a);
        Fp6.mul(z + 0x180, x + 0x180, a);
        Fp6.neg(z + 0x180, z + 0x180);
    }

    /// @dev x^(p^k) for k = 1 or 2.
    function frob(uint256 z, uint256 x, uint256 k) internal pure {
        uint256 t = Fp.alloc(16);
        uint256 c61 = t;
        uint256 c62 = t + 0x80;
        uint256 c121 = t + 0x100;
        if (k == 1) {
            _set2(
                c61,
                0,
                0,
                0x10d8e3da96a4300f118705c55de58b20,
                0x34fe84b98dd31bc4daf265980007459eef1466aa6fbfdb163c6678062629f0f7
            );
            _set2(
                c62,
                0x13a441151ef286d40c3ed2cd4c33a1dc,
                0x4aee706f6169f3945d2a961f03384de534469eea18aada64d2e3b18ecc555d94,
                0,
                0
            );
            _set2(
                c121,
                0x67cd26047dfb9bb5ec0bd10fe48e816,
                0xb1531256ea9a0fd29fac0d3effb4aeb92ccd6fd52b7ab0b44bd9023c03c58604,
                0x13843f89f1a02cdeec5aeaa54502c4c0,
                0xb324392e08eb02ecc784c561f6fc476af1de902985d94f4b6e25fdc3fc3a24a7
            );
            for (uint256 i = 0; i < 0x300; i += 0x80) {
                Fp2.conj(z + i, x + i);
            }
        } else {
            require(k == 2, "Fp12: frob");
            _set2(
                c61,
                0x65cd0d51a8d5fc63edcd4e8f7180afb,
                0x1988db15921b1f2b0a063c81f378a83eea65611498a9259ae71b4e7133aa4d17,
                0,
                0
            );
            _set2(
                c62,
                0x10d8e3da96a4300f118705c55de58b20,
                0x34fe84b98dd31bc4daf265980007459eef1466aa6fbfdb163c6678062629f0f7,
                0,
                0
            );
            _set2(
                c121,
                0x9282e0fa2dbb68b3994a1f0e56621b7,
                0x2f78c6cb65b1f6fa8c3e6d08f6a9b0852f979954419424e97d9887f9d9d5b9b4,
                0,
                0
            );
            copy(z, x);
        }
        // Fp6 parts: (c0, c1 C1, c2 C2); then the w part times C12.
        Fp2.mul(z + 0x80, z + 0x80, c61);
        Fp2.mul(z + 0x100, z + 0x100, c62);
        Fp2.mul(z + 0x200, z + 0x200, c61);
        Fp2.mul(z + 0x280, z + 0x280, c62);
        Fp2.mul(z + 0x180, z + 0x180, c121);
        Fp2.mul(z + 0x200, z + 0x200, c121);
        Fp2.mul(z + 0x280, z + 0x280, c121);
    }

    /// @dev x^x for x in the cyclotomic subgroup, then the conjugate (x < 0). |x| has bits 63, 62, 60, 57, 48 and 16
    /// set: x^(2^k) for those k come from Karabina's compressed squarings, are decompressed with one shared
    /// inversion, and are multiplied together.
    function expByX(uint256 z, uint256 x) internal view {
        uint256 c = Fp.alloc(24);
        copy(c, x);
        // The six powers, then each one's decompression numerator and denominator (Fp2), then prefix products.
        uint256 s = Fp.alloc(144);
        uint256 nd = Fp.alloc(48);
        uint256 pre = Fp.alloc(24);
        uint256 m = Fp.mark();
        uint256 k = 0;
        for (uint256 i = 1; i <= 63; i++) {
            csqr(c, c);
            Fp.release(m);
            if (i == 16 || i == 48 || i == 57 || i == 60 || i == 62 || i == 63) {
                copy(s + k * 0x300, c);
                k++;
            }
        }
        for (uint256 i = 0; i < 6; i++) {
            _dcNumDen(nd + i * 0x100, nd + i * 0x100 + 0x80, s + i * 0x300);
        }
        // Batch inversion: pre[i] = den_0 ... den_i; one inversion of pre[5], then back substitution.
        Fp2.copy(pre, nd + 0x80);
        for (uint256 i = 1; i < 6; i++) {
            Fp2.mul(pre + i * 0x80, pre + (i - 1) * 0x80, nd + i * 0x100 + 0x80);
        }
        uint256 acc = Fp.alloc(8);
        uint256 di = acc + 0x80;
        Fp2.inv(acc, pre + 5 * 0x80);
        for (uint256 i = 5; i > 0; i--) {
            Fp2.mul(di, acc, pre + (i - 1) * 0x80);
            Fp2.mul(acc, acc, nd + i * 0x100 + 0x80);
            // g4 = num / den, in the num slot.
            Fp2.mul(nd + i * 0x100, nd + i * 0x100, di);
        }
        Fp2.mul(nd, nd, acc);
        for (uint256 i = 0; i < 6; i++) {
            _dcFinish(s + i * 0x300, nd + i * 0x100);
        }
        for (uint256 i = 1; i < 6; i++) {
            mul(s, s, s + i * 0x300);
        }
        conj(z, s);
    }

    /// @dev Karabina's compressed squaring in the cyclotomic subgroup: updates g1, g2, g3, g5 (c0.c1, c0.c2, c1.c0,
    /// c1.c2) and leaves g0 and g4 stale, for `_dcNumDen` and `_dcFinish` to recover. z may equal x: each output
    /// slot reads only its own input slot, after all the squares.
    function csqr(uint256 z, uint256 x) internal pure {
        uint256 t = Fp.alloc(36);
        uint256 a = t + 0x200;
        uint256 b = t + 0x280;
        uint256 tmp = t + 0x300;
        // t0 = g1^2, t1 = g5^2, a = 2 g1 g5, b = 2 g3 g2, t2 = g3^2, t3 = g2^2
        Fp2.sqr(t, x + 0x80);
        Fp2.sqr(t + 0x80, x + 0x280);
        Fp2.addU(a, x + 0x80, x + 0x280);
        Fp2.sqr(a, a);
        Fp2.sub(a, a, t);
        Fp2.sub(a, a, t + 0x80);
        Fp2.addU(b, x + 0x180, x + 0x100);
        Fp2.sqr(b, b);
        Fp2.sqr(t + 0x100, x + 0x180);
        Fp2.sqr(t + 0x180, x + 0x100);
        Fp2.sub(b, b, t + 0x100);
        Fp2.sub(b, b, t + 0x180);
        // z3 = 2 (nr(a) + g3) + nr(a)
        Fp2.mulNR(a, a);
        _lin(z + 0x180, a, x + 0x180, true, tmp);
        // z2 = 2 (s - g2) + s, s = t0 + nr(t1)
        Fp2.mulNR(t + 0x80, t + 0x80);
        Fp2.add(t + 0x80, t + 0x80, t);
        _lin(z + 0x100, t + 0x80, x + 0x100, false, tmp);
        // z1 = 2 (s - g1) + s, s = t2 + nr(t3)
        Fp2.mulNR(t + 0x180, t + 0x180);
        Fp2.add(t + 0x180, t + 0x180, t + 0x100);
        _lin(z + 0x80, t + 0x180, x + 0x80, false, tmp);
        // z5 = 2 (b + g5) + b
        _lin(z + 0x280, b, x + 0x280, true, tmp);
    }

    /// @dev For a compressed x: g4 = num / den with num = nr(g5^2) + 3 g1^2 - 2 g2 and den = 4 g3, or, when g3 = 0,
    /// num = 2 g1 g5 and den = g2.
    function _dcNumDen(uint256 num, uint256 den, uint256 x) private pure {
        if (Fp2.isZero(x + 0x180)) {
            Fp2.mul(num, x + 0x80, x + 0x280);
            Fp2.dbl(num, num);
            Fp2.copy(den, x + 0x100);
            return;
        }
        uint256 t = Fp.alloc(8);
        Fp2.sqr(t, x + 0x80);
        _lin(t + 0x80, t, x + 0x100, false, den);
        Fp2.sqr(num, x + 0x280);
        Fp2.mulNR(num, num);
        Fp2.add(num, num, t + 0x80);
        Fp2.dbl(den, x + 0x180);
        Fp2.dbl(den, den);
    }

    /// @dev Completes the decompression of x in place, given g4: g0 = nr(2 g4^2 + g3 g5 - 3 g1 g2) + 1.
    function _dcFinish(uint256 x, uint256 g4) private pure {
        Fp2.copy(x + 0x200, g4);
        uint256 t = Fp.alloc(12);
        Fp2.mul(t, x + 0x100, x + 0x80);
        Fp2.sqr(t + 0x80, g4);
        Fp2.sub(t + 0x80, t + 0x80, t);
        Fp2.dbl(t + 0x80, t + 0x80);
        Fp2.sub(t + 0x80, t + 0x80, t);
        Fp2.mul(t, x + 0x180, x + 0x280);
        Fp2.add(t + 0x80, t + 0x80, t);
        Fp2.mulNR(x, t + 0x80);
        Fp2.setOne(t + 0x100);
        Fp2.add(x, x, t + 0x100);
    }

    /// @dev f^((p^12 - 1) / r), as arkworks' BLS12 `final_exponentiation`.
    function finalExp(uint256 z, uint256 f) internal view {
        uint256 b = Fp.alloc(96);
        uint256 r = b;
        uint256 y0 = b + 0x300;
        uint256 y1 = b + 0x600;
        uint256 y2 = b + 0x900;
        // Easy part: f^((p^6 - 1)(p^2 + 1)).
        inv(y2, f);
        conj(r, f);
        mul(r, r, y2);
        frob(y0, r, 2);
        mul(r, y0, r);
        // Hard part.
        cycSqr(y0, r);
        expByX(y1, r);
        conj(y2, r);
        mul(y1, y1, y2);
        expByX(y2, y1);
        conj(y1, y1);
        mul(y1, y1, y2);
        expByX(y2, y1);
        frob(y1, y1, 1);
        mul(y1, y1, y2);
        mul(r, r, y0);
        expByX(y0, y1);
        expByX(y2, y0);
        frob(y0, y1, 2);
        conj(y1, y1);
        mul(y1, y1, y2);
        mul(y1, y1, y0);
        mul(z, r, y1);
    }

    function _set2(uint256 z, uint256 a1, uint256 a0, uint256 b1, uint256 b0) private pure {
        assembly ("memory-safe") {
            mstore(z, a1)
            mstore(add(z, 0x20), a0)
            mstore(add(z, 0x40), b1)
            mstore(add(z, 0x60), b0)
        }
    }
}
