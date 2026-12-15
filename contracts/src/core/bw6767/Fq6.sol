// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Fq3.sol";

/// @dev Fq6 = Fq3[v] / (v^2 - u). Value = c0 + c1 v.
struct Fq6 {
    Fq3 c0;
    Fq3 c1;
}

/// @title Fq6Lib
/// @dev Functions return new values and never mutate their arguments.
library Fq6Lib {
    function zero() internal pure returns (Fq6 memory) {
        return Fq6(Fq3Lib.zero(), Fq3Lib.zero());
    }

    function one() internal pure returns (Fq6 memory) {
        return Fq6(Fq3Lib.one(), Fq3Lib.zero());
    }

    function isZero(Fq6 memory x) internal pure returns (bool) {
        return Fq3Lib.isZero(x.c0) && Fq3Lib.isZero(x.c1);
    }

    function eq(Fq6 memory x, Fq6 memory y) internal pure returns (bool) {
        return Fq3Lib.eq(x.c0, y.c0) && Fq3Lib.eq(x.c1, y.c1);
    }

    function add(Fq6 memory x, Fq6 memory y) internal pure returns (Fq6 memory) {
        return Fq6(Fq3Lib.add(x.c0, y.c0), Fq3Lib.add(x.c1, y.c1));
    }

    function sub(Fq6 memory x, Fq6 memory y) internal pure returns (Fq6 memory) {
        return Fq6(Fq3Lib.sub(x.c0, y.c0), Fq3Lib.sub(x.c1, y.c1));
    }

    function neg(Fq6 memory x) internal pure returns (Fq6 memory) {
        return Fq6(Fq3Lib.neg(x.c0), Fq3Lib.neg(x.c1));
    }

    /// @dev Also the inverse for elements of the cyclotomic subgroup.
    function conjugate(Fq6 memory x) internal pure returns (Fq6 memory) {
        return Fq6(x.c0, Fq3Lib.neg(x.c1));
    }

    /// @dev Karatsuba, 3 Fq3 multiplications.
    function mul(Fq6 memory x, Fq6 memory y) internal view returns (Fq6 memory) {
        Fq3 memory v0 = Fq3Lib.mul(x.c0, y.c0);
        Fq3 memory v1 = Fq3Lib.mul(x.c1, y.c1);
        Fq3 memory c1 = Fq3Lib.mul(Fq3Lib.add(x.c0, x.c1), Fq3Lib.add(y.c0, y.c1));
        return Fq6(Fq3Lib.add(v0, Fq3Lib.mulByU(v1)), Fq3Lib.sub(Fq3Lib.sub(c1, v0), v1));
    }

    /// @dev 2 Fq3 multiplications.
    function square(Fq6 memory x) internal view returns (Fq6 memory) {
        Fq3 memory ab = Fq3Lib.mul(x.c0, x.c1);
        Fq3 memory c0 = Fq3Lib.mul(Fq3Lib.add(x.c0, x.c1), Fq3Lib.add(x.c0, Fq3Lib.mulByU(x.c1)));
        c0 = Fq3Lib.sub(Fq3Lib.sub(c0, ab), Fq3Lib.mulByU(ab));
        return Fq6(c0, Fq3Lib.double(ab));
    }

    /// @dev x^2 for x in the cyclotomic subgroup (order dividing q^2 - q + 1), by Granger-Scott: 9 Fq products.
    /// Over Fq2 = Fq[w] / (w^2 - 3) with w = v^3, x = g0 + g1 v + g2 v^2 with g0 = (c0.c0, c1.c1),
    /// g1 = (c1.c0, c0.c2), g2 = (c0.c1, c1.c2), and x^2 = (3 g0^2 - 2 conj g0) + (3 w g2^2 + 2 conj g1) v
    /// + (3 g1^2 - 2 conj g2) v^2, where conj(re, im) = (re, -im).
    function cyclotomicSquare(Fq6 memory x) internal view returns (Fq6 memory) {
        (Fq memory s0, Fq memory t0) = _sqFq2(x.c0.c0, x.c1.c1);
        (Fq memory s1, Fq memory t1) = _sqFq2(x.c1.c0, x.c0.c2);
        (Fq memory s2, Fq memory t2) = _sqFq2(x.c0.c1, x.c1.c2);
        return Fq6(
            Fq3(_lin(s0, 3, x.c0.c0, false), _lin(s1, 3, x.c0.c1, false), _lin(s2, 3, x.c0.c2, false)),
            Fq3(_lin(t2, 9, x.c1.c0, true), _lin(t0, 3, x.c1.c1, true), _lin(t1, 3, x.c1.c2, true))
        );
    }

    /// @dev (re + im w)^2 = (re^2 + 3 im^2) + 2 re im w, returned as (re^2 + 3 im^2, 2 re im).
    function _sqFq2(Fq memory re, Fq memory im) private view returns (Fq memory, Fq memory) {
        return (Fq767.dot2(re, re, im, Fq767.mulSmall(im, 3)), Fq767.double(Fq767.mul(re, im)));
    }

    /// @dev k s + 2 g, or k s - 2 g.
    function _lin(Fq memory s, uint256 k, Fq memory g, bool plus) private pure returns (Fq memory) {
        Fq memory ks = Fq767.mulSmall(s, k);
        return plus ? Fq767.add(ks, Fq767.double(g)) : Fq767.sub(ks, Fq767.double(g));
    }

    /// @dev Reverts on zero.
    function inverse(Fq6 memory x) internal view returns (Fq6 memory) {
        Fq3 memory t = Fq3Lib.sub(Fq3Lib.square(x.c0), Fq3Lib.mulByU(Fq3Lib.square(x.c1)));
        t = Fq3Lib.inverse(t);
        return Fq6(Fq3Lib.mul(x.c0, t), Fq3Lib.neg(Fq3Lib.mul(x.c1, t)));
    }

    /// @dev x^(q^power). Order 6.
    function frobenius(Fq6 memory x, uint256 power) internal view returns (Fq6 memory) {
        Fq3 memory c1 = Fq3Lib.frobenius(x.c1, power);
        uint256 k = power % 6;
        if (k != 0) c1 = Fq3Lib.mulByFq(c1, _frobCoeff(k));
        return Fq6(Fq3Lib.frobenius(x.c0, power), c1);
    }

    /// @dev x * (c0 + c1 u + c4 u v), the sparse line shape of the M-twist: 18 Fq products in 6 reductions (`dot3`).
    /// Slot order is (z0, z1, z2) = x.c0 and (z3, z4, z5) = x.c1.
    function mulBy014(Fq6 memory x, Fq memory c0, Fq memory c1, Fq memory c4) internal view returns (Fq6 memory) {
        Fq[6] memory z = [x.c0.c0, x.c0.c1, x.c0.c2, x.c1.c0, x.c1.c1, x.c1.c2];
        Fq memory t1 = Fq767.mulSmall(c1, 3);
        Fq memory t4 = Fq767.mulSmall(c4, 3);
        return Fq6(
            Fq3(
                Fq767.dot3(c0, z[0], t1, z[2], t4, z[4]),
                Fq767.dot3(c0, z[1], c1, z[0], t4, z[5]),
                Fq767.dot3(c0, z[2], c1, z[1], c4, z[3])
            ),
            Fq3(
                Fq767.dot3(c0, z[3], t1, z[5], t4, z[2]),
                Fq767.dot3(c0, z[4], c1, z[3], c4, z[0]),
                Fq767.dot3(c0, z[5], c1, z[4], c4, z[1])
            )
        );
    }

    /// @dev Multiplier of the v component under Frobenius power k, k in 1..5.
    function _frobCoeff(uint256 k) private pure returns (Fq memory) {
        if (k == 1) {
            return Fq(
                0x4a7108dc56f65caaa3748933617f8fb542e1d6e9ef88f166a011051b5f65b0b7,
                0x28456c117f8e93508e38b5b4682991ce3dae358b1b36f832f0bb174392eb6c80,
                0x6d9cd8a33550dbe01e63601ff328f27c5a594f723162ca74e40326ccf309a81b
            );
        }
        if (k == 2) return Fq3Lib.frobK1();
        if (k == 3) return Fq767.neg(Fq767.one());
        if (k == 4) return Fq3Lib.frobK2();
        return Fq(
            0x0771b41608b23c7794b115723886a2df808bed1f9c66dcdb90e7cc73e27e4b62,
            0x3e18d74f38e36d2caf9cec03fda2570c9e7eab35195b74e60d53e17e33528b59,
            0x0f1f38e4d008b27c130fbfe0a419624bdfdf611c4016f444849383e1d40b90cd
        );
    }
}
