// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Fq6Slots.sol";

/// @title FinalExp
/// @dev The final exponentiation of the BW6-767 pairing, following ark-ec `bw6`. Its own library for code size.
library FinalExp {
    /// @dev |x|, the BLS12-381 seed. The curve seed is -|x|.
    uint256 internal constant X = 0xd201000000010000;
    /// @dev (|x| + 1) / 3.
    uint256 internal constant X_PLUS_1_DIV_3 = 0x460055555555aaab;

    /// @dev f^((q^6 - 1) / r), up to the fixed power of ark-ec `bw6`. Reverts on zero.
    function finalExponentiation(Fq6 memory f) public view returns (Fq6 memory) {
        Kernel767.enter();
        uint256 p = Fq6Slots.create();
        Fq6Slots.write(p, f);
        _finalExp(p);
        return Fq6Slots.read(p);
    }

    /// @dev True if f^((q^6 - 1) / r) is 1.
    function isOne(Fq6 memory f) public view returns (bool) {
        Kernel767.enter();
        uint256 p = Fq6Slots.create();
        Fq6Slots.write(p, f);
        _finalExp(p);
        return Fq6Lib.eq(Fq6Slots.read(p), Fq6Lib.one());
    }

    /// @dev p = p^((q^6 - 1) / r) (up to the fixed power of ark-ec `bw6`).
    function _finalExp(uint256 p) private view {
        Fq6 memory x = Fq6Slots.read(p);
        uint256 g = Fq6Slots.create();
        uint256 t = Fq6Slots.create();
        Fq6Slots.conj(g, p);
        Fq6Slots.write(t, Fq6Lib.inverse(x));
        Fq6Slots.mul(g, g, t);
        Fq6Slots.frobenius(t, g);
        Fq6Slots.mul(t, t, g);
        _hardPart(p, t);
    }

    function _hardPart(uint256 out, uint256 m) private view {
        uint256[8] memory v;
        for (uint256 i = 0; i < 8; i++) {
            v[i] = Fq6Slots.create();
        }
        uint256 t = Fq6Slots.create();
        // a = conj(m m^((x-1)^2)) m^q
        _expXm1(v[0], m);
        _expXm1(v[0], v[0]);
        Fq6Slots.mul(v[0], m, v[0]);
        Fq6Slots.conj(v[0], v[0]);
        Fq6Slots.frobenius(t, m);
        Fq6Slots.mul(v[0], v[0], t);
        // b = a^(x+1) m
        _expXp1(v[1], v[0]);
        Fq6Slots.mul(v[1], v[1], m);
        // a = conj(a^3)
        _cube(v[0]);
        Fq6Slots.conj(v[0], v[0]);
        // c = b^((x-1)/3), d = c^(x-1), e = d^((x-1)^2 + 1)
        _pow(v[2], v[1], X_PLUS_1_DIV_3);
        Fq6Slots.conj(v[2], v[2]);
        _expXm1(v[3], v[2]);
        _expXm1(v[4], v[3]);
        _expXm1(v[4], v[4]);
        Fq6Slots.mul(v[4], v[4], v[3]);
        // f = conj(e^(x+1) c) d
        _expXp1(v[5], v[4]);
        Fq6Slots.mul(v[5], v[5], v[2]);
        Fq6Slots.conj(v[5], v[5]);
        Fq6Slots.mul(v[5], v[5], v[3]);
        // g = conj((f d)^(x+1)) c b
        Fq6Slots.mul(t, v[5], v[3]);
        _expXp1(v[6], t);
        Fq6Slots.conj(v[6], v[6]);
        Fq6Slots.mul(v[6], v[6], v[2]);
        Fq6Slots.mul(v[6], v[6], v[1]);
        // h = (f e)^3 b g^31
        Fq6Slots.mul(v[7], v[5], v[4]);
        _cube(v[7]);
        Fq6Slots.mul(v[7], v[7], v[1]);
        _pow(t, v[6], 31);
        Fq6Slots.mul(v[7], v[7], t);
        Fq6Slots.mul(out, v[0], v[7]);
    }

    /// @dev x = x^3, for x in the cyclotomic subgroup.
    function _cube(uint256 x) private view {
        Kernel767.copy(Kernel767.F0, x, 6);
        Kernel767.fq6CyclotomicSquare();
        Fq6Slots.times(x);
        Fq6Slots.copy6(x, Kernel767.F0);
    }

    /// @dev d = f^x with x = -|x|, for f in the cyclotomic subgroup.
    function _expX(uint256 d, uint256 f) private view {
        _pow(d, f, X);
        Fq6Slots.conj(d, d);
    }

    /// @dev d = f^(x - 1). d may be f.
    function _expXm1(uint256 d, uint256 f) private view {
        uint256 m0 = Fq6Slots.mark();
        uint256 t = Fq6Slots.create();
        Fq6Slots.conj(t, f);
        _expX(d, f);
        Fq6Slots.mul(d, d, t);
        Fq6Slots.release(m0);
    }

    /// @dev d = f^(x + 1). d must not be f.
    function _expXp1(uint256 d, uint256 f) private view {
        _expX(d, f);
        Fq6Slots.mul(d, d, f);
    }

    /// @dev d = f^e by square-and-multiply, e > 0, for f in the cyclotomic subgroup. d may be f.
    function _pow(uint256 d, uint256 f, uint256 e) private view {
        uint256 n = 0;
        for (uint256 t = e; t != 0; t >>= 1) {
            n++;
        }
        Kernel767.copy(Kernel767.F0, f, 6);
        Kernel767.copy(Kernel767.G0, f, 6);
        Kernel767.halve(Kernel767.G0, 6);
        for (uint256 i = n - 1; i > 0; i--) {
            Kernel767.fq6CyclotomicSquare();
            if ((e >> (i - 1)) & 1 == 1) Kernel767.fq6Mul();
        }
        Fq6Slots.copy6(d, Kernel767.F0);
    }
}
