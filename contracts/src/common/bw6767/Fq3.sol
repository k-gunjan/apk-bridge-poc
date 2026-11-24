// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Fq767.sol";

/// @dev Fq3 = Fq[u] / (u^3 - 3). Value = c0 + c1 u + c2 u^2.
struct Fq3 {
    Fq c0;
    Fq c1;
    Fq c2;
}

/// @title Fq3Lib
/// @dev Functions return new values and never mutate their arguments.
library Fq3Lib {
    function zero() internal pure returns (Fq3 memory) {
        return Fq3(Fq767.zero(), Fq767.zero(), Fq767.zero());
    }

    function one() internal pure returns (Fq3 memory) {
        return Fq3(Fq767.one(), Fq767.zero(), Fq767.zero());
    }

    function isZero(Fq3 memory x) internal pure returns (bool) {
        return Fq767.isZero(x.c0) && Fq767.isZero(x.c1) && Fq767.isZero(x.c2);
    }

    function eq(Fq3 memory x, Fq3 memory y) internal pure returns (bool) {
        return Fq767.eq(x.c0, y.c0) && Fq767.eq(x.c1, y.c1) && Fq767.eq(x.c2, y.c2);
    }

    function add(Fq3 memory x, Fq3 memory y) internal pure returns (Fq3 memory) {
        return Fq3(Fq767.add(x.c0, y.c0), Fq767.add(x.c1, y.c1), Fq767.add(x.c2, y.c2));
    }

    function sub(Fq3 memory x, Fq3 memory y) internal pure returns (Fq3 memory) {
        return Fq3(Fq767.sub(x.c0, y.c0), Fq767.sub(x.c1, y.c1), Fq767.sub(x.c2, y.c2));
    }

    function neg(Fq3 memory x) internal pure returns (Fq3 memory) {
        return Fq3(Fq767.neg(x.c0), Fq767.neg(x.c1), Fq767.neg(x.c2));
    }

    function double(Fq3 memory x) internal pure returns (Fq3 memory) {
        return add(x, x);
    }

    /// @dev x * u: (c0, c1, c2) -> (3 c2, c0, c1).
    function mulByU(Fq3 memory x) internal pure returns (Fq3 memory) {
        return Fq3(_nr(x.c2), x.c0, x.c1);
    }

    function mulByFq(Fq3 memory x, Fq memory k) internal view returns (Fq3 memory) {
        return Fq3(Fq767.mul(x.c0, k), Fq767.mul(x.c1, k), Fq767.mul(x.c2, k));
    }

    /// @dev Karatsuba, 6 Fq multiplications.
    function mul(Fq3 memory x, Fq3 memory y) internal view returns (Fq3 memory) {
        Fq memory v0 = Fq767.mul(x.c0, y.c0);
        Fq memory v1 = Fq767.mul(x.c1, y.c1);
        Fq memory v2 = Fq767.mul(x.c2, y.c2);
        Fq memory c0 = Fq767.mul(Fq767.add(x.c1, x.c2), Fq767.add(y.c1, y.c2));
        c0 = Fq767.add(v0, _nr(Fq767.sub(Fq767.sub(c0, v1), v2)));
        Fq memory c1 = Fq767.mul(Fq767.add(x.c0, x.c1), Fq767.add(y.c0, y.c1));
        c1 = Fq767.add(Fq767.sub(Fq767.sub(c1, v0), v1), _nr(v2));
        Fq memory c2 = Fq767.mul(Fq767.add(x.c0, x.c2), Fq767.add(y.c0, y.c2));
        c2 = Fq767.add(Fq767.sub(Fq767.sub(c2, v0), v2), v1);
        return Fq3(c0, c1, c2);
    }

    function square(Fq3 memory x) internal view returns (Fq3 memory) {
        Fq memory s0 = Fq767.square(x.c0);
        Fq memory s1 = Fq767.double(Fq767.mul(x.c0, x.c1));
        Fq memory s2 = Fq767.square(Fq767.add(Fq767.sub(x.c0, x.c1), x.c2));
        Fq memory s3 = Fq767.double(Fq767.mul(x.c1, x.c2));
        Fq memory s4 = Fq767.square(x.c2);
        Fq memory c2 = Fq767.sub(Fq767.sub(Fq767.add(Fq767.add(s1, s2), s3), s0), s4);
        return Fq3(Fq767.add(s0, _nr(s3)), Fq767.add(s1, _nr(s4)), c2);
    }

    /// @dev Reverts on zero.
    function inverse(Fq3 memory x) internal view returns (Fq3 memory) {
        Fq memory c0 = Fq767.sub(Fq767.square(x.c0), _nr(Fq767.mul(x.c1, x.c2)));
        Fq memory c1 = Fq767.sub(_nr(Fq767.square(x.c2)), Fq767.mul(x.c0, x.c1));
        Fq memory c2 = Fq767.sub(Fq767.square(x.c1), Fq767.mul(x.c0, x.c2));
        Fq memory t = Fq767.add(Fq767.mul(x.c0, c0), _nr(Fq767.add(Fq767.mul(x.c2, c1), Fq767.mul(x.c1, c2))));
        t = Fq767.inverse(t);
        return Fq3(Fq767.mul(c0, t), Fq767.mul(c1, t), Fq767.mul(c2, t));
    }

    /// @dev x^(q^power). Order 3.
    function frobenius(Fq3 memory x, uint256 power) internal view returns (Fq3 memory) {
        uint256 k = power % 3;
        if (k == 0) return x;
        if (k == 1) return Fq3(x.c0, Fq767.mul(x.c1, frobK1()), Fq767.mul(x.c2, frobK2()));
        return Fq3(x.c0, Fq767.mul(x.c1, frobK2()), Fq767.mul(x.c2, frobK1()));
    }

    /// @dev u^((q-1)/3). Also u^(2(q^2-1)/3).
    function frobK1() internal pure returns (Fq memory) {
        return Fq(
            0x4a7108dc56f65caaa3748933617f8fb542e1d6e9ef88f166a011051b5f65b0b7,
            0x28456c117f8e93508e38b5b4682991ce3dae358b1b36f832f0bb174392eb6c80,
            0x6d9cd8a33550dbe01e63601ff328f27c5a594f723162ca74e40326ccf309a81a
        );
    }

    /// @dev u^((q^2-1)/3). Also u^(2(q-1)/3).
    function frobK2() internal pure returns (Fq memory) {
        return Fq(
            0x0771b41608b23c7794b115723886a2df808bed1f9c66dcdb90e7cc73e27e4b62,
            0x3e18d74f38e36d2caf9cec03fda2570c9e7eab35195b74e60d53e17e33528b59,
            0x0f1f38e4d008b27c130fbfe0a419624bdfdf611c4016f444849383e1d40b90cc
        );
    }

    /// @dev Multiplication by the Fq3 non-residue 3.
    function _nr(Fq memory x) private pure returns (Fq memory) {
        return Fq767.mulSmall(x, 3);
    }
}