// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../math/Math.sol";
import "../math/ModExp.sol";

/// @dev BW6-767 base field (767 bits). Value = a * 2^512 + b * 2^256 + c, always reduced.
struct Fq {
    uint256 a;
    uint256 b;
    uint256 c;
}

/// @title Fq767
/// @dev Functions return new values and never mutate their arguments. Inputs must be reduced (< p).
library Fq767 {
    uint256 internal constant P_A = 0x51e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19;
    uint256 internal constant P_B = 0x665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d9;
    uint256 internal constant P_C = 0x7cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e7;

    function p() internal pure returns (Fq memory) {
        return Fq(P_A, P_B, P_C);
    }

    function zero() internal pure returns (Fq memory) {
        return Fq(0, 0, 0);
    }

    function one() internal pure returns (Fq memory) {
        return Fq(0, 0, 1);
    }

    function fromUint(uint256 x) internal pure returns (Fq memory) {
        return Fq(0, 0, x);
    }

    function isZero(Fq memory x) internal pure returns (bool) {
        return x.a == 0 && x.b == 0 && x.c == 0;
    }

    function eq(Fq memory x, Fq memory y) internal pure returns (bool) {
        return x.a == y.a && x.b == y.b && x.c == y.c;
    }

    function lt(Fq memory x, Fq memory y) internal pure returns (bool) {
        if (x.a != y.a) return x.a < y.a;
        if (x.b != y.b) return x.b < y.b;
        return x.c < y.c;
    }

    function isReduced(Fq memory x) internal pure returns (bool) {
        return lt(x, p());
    }

    function add(Fq memory x, Fq memory y) internal pure returns (Fq memory z) {
        z = _rawAdd(x, y);
        if (!isReduced(z)) z = _rawSub(z, p());
    }

    function sub(Fq memory x, Fq memory y) internal pure returns (Fq memory) {
        if (!lt(x, y)) return _rawSub(x, y);
        return _rawSub(_rawAdd(x, p()), y);
    }

    function neg(Fq memory x) internal pure returns (Fq memory) {
        if (isZero(x)) return x;
        return _rawSub(p(), x);
    }

    function double(Fq memory x) internal pure returns (Fq memory) {
        return add(x, x);
    }

    /// @dev x * k for a small constant k, by double-and-add.
    function mulSmall(Fq memory x, uint256 k) internal pure returns (Fq memory z) {
        z = zero();
        Fq memory t = x;
        while (k != 0) {
            if (k & 1 == 1) z = add(z, t);
            k >>= 1;
            if (k != 0) t = add(t, t);
        }
    }

    /// @dev 3x3-word product (6 words), reduced by one modexp call. The product words and the modexp input
    /// live in memory past the result and are released before returning.
    function mul(Fq memory x, Fq memory y) internal view returns (Fq memory z) {
        z = Fq(0, 0, 0);
        uint256 m0;
        assembly ("memory-safe") { m0 := mload(0x40) }
        uint256[6] memory w;
        _mac(w, 0, x.c, y.c);
        _mac(w, 1, x.c, y.b);
        _mac(w, 1, x.b, y.c);
        _mac(w, 2, x.c, y.a);
        _mac(w, 2, x.b, y.b);
        _mac(w, 2, x.a, y.c);
        _mac(w, 3, x.b, y.a);
        _mac(w, 3, x.a, y.b);
        _mac(w, 4, x.a, y.a);
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 192)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 96)
            mstore(add(q, 0x60), mload(add(w, 0xa0)))
            mstore(add(q, 0x80), mload(add(w, 0x80)))
            mstore(add(q, 0xa0), mload(add(w, 0x60)))
            mstore(add(q, 0xc0), mload(add(w, 0x40)))
            mstore(add(q, 0xe0), mload(add(w, 0x20)))
            mstore(add(q, 0x100), mload(w))
            mstore8(add(q, 0x120), 1)
            mstore(add(q, 0x121), P_A)
            mstore(add(q, 0x141), P_B)
            mstore(add(q, 0x161), P_C)
            if iszero(staticcall(gas(), 0x05, q, 0x181, z, 0x60)) { revert(0, 0) }
            mstore(0x40, m0)
        }
    }

    function square(Fq memory x) internal view returns (Fq memory) {
        return mul(x, x);
    }

    function pow(Fq memory base, uint256 e) internal view returns (Fq memory) {
        return _fromWords(ModExp.modexp(abi.encodePacked(base.a, base.b, base.c), abi.encodePacked(e), _pBytes()));
    }

    /// @dev a^(p-2). Reverts on zero.
    function inverse(Fq memory x) internal view returns (Fq memory) {
        require(!isZero(x), "Fq767: inverse of zero");
        return
            _fromWords(ModExp.modexp(abi.encodePacked(x.a, x.b, x.c), abi.encodePacked(P_A, P_B, P_C - 2), _pBytes()));
    }

    /// @dev 96 big-endian bytes; rejects values >= p.
    function fromBe96(bytes memory b) internal pure returns (Fq memory z) {
        require(b.length == 96, "Fq767: len96");
        z = _fromWords(b);
        require(isReduced(z), "Fq767: not reduced");
    }

    /// @dev `fromBe96` that reports a wrong length or an unreduced value instead of reverting.
    function tryFromBe96(bytes memory b) internal pure returns (bool ok, Fq memory z) {
        if (b.length != 96) return (false, z);
        z = _fromWords(b);
        ok = isReduced(z);
    }

    function toBe96(Fq memory x) internal pure returns (bytes memory) {
        return abi.encodePacked(x.a, x.b, x.c);
    }

    /// @dev Both operands < 2^768, so the sum cannot carry out of the top word.
    function _rawAdd(Fq memory x, Fq memory y) private pure returns (Fq memory) {
        (uint256 cr, uint256 c) = Math.adc(x.c, y.c, 0);
        uint256 b;
        (cr, b) = Math.adc(x.b, y.b, cr);
        return Fq(x.a + y.a + cr, b, c);
    }

    /// @dev Requires x >= y.
    function _rawSub(Fq memory x, Fq memory y) private pure returns (Fq memory) {
        (uint256 br, uint256 c) = Math.sbb(x.c, y.c, 0);
        uint256 b;
        (br, b) = Math.sbb(x.b, y.b, br);
        return Fq(x.a - y.a - br, b, c);
    }

    /// @dev w += x * y * 2^(256 i). The total never exceeds 6 words for reduced operands.
    function _mac(uint256[6] memory w, uint256 i, uint256 x, uint256 y) private pure {
        (uint256 hi, uint256 lo) = Math.mulWide(x, y);
        _addAt(w, i, lo);
        _addAt(w, i + 1, hi);
    }

    function _addAt(uint256[6] memory w, uint256 i, uint256 v) private pure {
        while (v != 0) {
            uint256 s;
            unchecked {
                s = w[i] + v;
            }
            w[i] = s;
            v = s < v ? 1 : 0;
            i++;
        }
    }

    function _pBytes() private pure returns (bytes memory) {
        return abi.encodePacked(P_A, P_B, P_C);
    }

    function _fromWords(bytes memory b) private pure returns (Fq memory) {
        (uint256 a, uint256 bb, uint256 c) = abi.decode(b, (uint256, uint256, uint256));
        return Fq(a, bb, c);
    }
}