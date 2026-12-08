// SPDX-License-Identifier: Apache-2.0

pragma solidity ^0.8.30;

import "../math/Math.sol";
import "../math/ModExp.sol";
import "../bytes/Codec.sol";

/// BW6-767 scalar field = BLS12-381 base field (381 bits). Value = hi * 2^256 + lo, always reduced.
struct Fr {
    uint256 hi;
    uint256 lo;
}

library Fr381 {
    using Math for uint256;

    uint256 internal constant R_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant R_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    function r() internal pure returns (Fr memory) {
        return Fr(R_HI, R_LO);
    } 

    function zero() internal pure returns (Fr memory) {
        return Fr(0, 0);
    }

    function one() internal pure returns (Fr memory) {
        return Fr(0, 1);
    }

    function fromUint(uint256 x) internal pure returns (Fr memory) {
        return Fr(0, x);
    }

    function isZero(Fr memory x) internal pure returns (bool) {
        return x.hi == 0 && x.lo == 0;
    }

    function lt(Fr memory x, Fr memory y) internal pure returns (bool) {
        return x.hi < y.hi || (x.hi == y.hi && x.lo < y.lo);
    }

    function eq(Fr memory x, Fr memory y) internal pure returns (bool) {
        return x.hi == y.hi && x.lo == y.lo;
    }

    function isReduced(Fr memory x) internal pure returns (bool) {
        return x.hi < R_HI || (x.hi == R_HI && x.lo < R_LO);
    }

    /// @dev Requires x >= y.
    function _rawSub(Fr memory x, Fr memory y) private pure returns (Fr memory) {
        (uint256 b, uint256 lo) = Math.sbb(x.lo, y.lo, 0);
        return Fr(x.hi - y.hi - b, lo);
    }

    function add(Fr memory x, Fr memory y) internal pure returns (Fr memory z) {
        (uint256 c, uint256 lo) = Math.adc(x.lo, y.lo, 0);
        uint256 hi = x.hi + y.hi + c;
        z = Fr(hi, lo);

        if (!isReduced(z)) z = _rawSub(z, r());
    }

    function sub(Fr memory x, Fr memory y) internal pure returns (Fr memory) {
        if (!lt(x, y)) return _rawSub(x, y);
        (uint256 c, uint256 lo) = Math.adc(x.lo, R_LO, 0);
        return _rawSub(Fr(x.hi + R_HI + c, lo), y);
    }

    function neg(Fr memory x) internal pure returns (Fr memory) {
        if (isZero(x)) return x;
        return _rawSub(r(), x);
    }

    function _fromWords(bytes memory b) private pure returns (Fr memory) {
        (uint256 hi, uint256 lo) = abi.decode(b, (uint256, uint256));
        return Fr(hi, lo);
    }

    /// @dev 2x2-word product (3 words, since the operands are < 2^381), reduced by one modexp call.
    /// The modexp input is written past the free memory pointer and the output straight into `z`, so a call
    /// allocates only `z`.
    function mul(Fr memory x, Fr memory y) internal view returns (Fr memory z) {
        z = Fr(0, 0);
        uint256 w0;
        uint256 w1;
        uint256 w2;
        {
            uint256 h;
            uint256 l;
            uint256 c;
            (w1, w0) = Math.mulWide(x.lo, y.lo);
            (h, l) = Math.mulWide(x.lo, y.hi);
            (c, w1) = Math.adc(w1, l, 0);
            w2 = h + c;
            (h, l) = Math.mulWide(x.hi, y.lo);
            (c, w1) = Math.adc(w1, l, 0);
            w2 += h + c + x.hi * y.hi;
        }
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 96)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 64)
            mstore(add(q, 0x60), w2)
            mstore(add(q, 0x80), w1)
            mstore(add(q, 0xa0), w0)
            mstore8(add(q, 0xc0), 1)
            mstore(add(q, 0xc1), R_HI)
            mstore(add(q, 0xe1), R_LO)
            // A failed modexp precompile call aborts the whole verification; there is no partial result to keep.
            // forge-lint: disable-next-line(require-revert-in-loop)
            if iszero(staticcall(gas(), 0x05, q, 0x101, z, 0x40)) { revert(0, 0) }
        }
    }

    function square(Fr memory x) internal view returns (Fr memory) {
        return mul(x, x);
    }

    function pow(Fr memory base, uint256 e) internal view returns (Fr memory) {
        return _fromWords(
            ModExp.modexp(abi.encodePacked(base.hi, base.lo), abi.encodePacked(e), abi.encodePacked(R_HI, R_LO))
        );
    }

    /// @dev a^(r-2). Reverts on zero.
    function inverse(Fr memory x) internal view returns (Fr memory) {
        // Inverting zero is a bug in the caller's input; abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(!isZero(x), "Fr381: inverse of zero");
        return _fromWords(
            ModExp.modexp(abi.encodePacked(x.hi, x.lo), abi.encodePacked(R_HI, R_LO - 2), abi.encodePacked(R_HI, R_LO))
        );
    }

    /// @dev Montgomery's method: one inversion and 3(n-1) multiplications. Reverts if any input is zero.
    function batchInverse(Fr[] memory xs) internal view returns (Fr[] memory ys) {
        uint256 n = xs.length;
        ys = new Fr[](n);
        if (n == 0) return ys;
        Fr memory acc = one();
        for (uint256 i = 0; i < n; i++) {
            ys[i] = acc;
            acc = mul(acc, xs[i]);
        }
        acc = inverse(acc);
        for (uint256 i = n; i > 0; i--) {
            ys[i - 1] = mul(ys[i - 1], acc);
            acc = mul(acc, xs[i - 1]);
        }
    }

    function sum(Fr[] memory xs) internal pure returns (Fr memory s) {
        s = zero();
        for (uint256 i = 0; i < xs.length; i++) {
            s = add(s, xs[i]);
        }
    }

    function mulSum(Fr[] memory xs, Fr[] memory ys) internal view returns (Fr memory z) {
        require(xs.length == ys.length, "Fr381: len");
        z = zero();
        for (uint256 i = 0; i < xs.length; i++) {
            z = add(z, mul(xs[i], ys[i]));
        }
    }

    /// @dev sum_i coeffs[i] * nu^i.
    function horner(Fr[] memory coeffs, Fr memory nu) internal view returns (Fr memory acc) {
        acc = zero();
        for (uint256 i = coeffs.length; i > 0; i--) {
            acc = add(mul(acc, nu), coeffs[i - 1]);
        }
    }

    /// @dev 48 big-endian bytes; rejects values >= r.
    function fromBe48(bytes memory b) internal pure returns (Fr memory z) {
        require(b.length == 48, "Codec: len48");
        return fromBe48At(b, 0);
    }

    /// @dev `fromBe48` of the 48 bytes at `off`.
    function fromBe48At(bytes memory b, uint256 off) internal pure returns (Fr memory z) {
        (uint256 hi, uint256 lo) = Codec.be48At(b, off);
        z = Fr(hi, lo);
        // A non-canonical scalar is invalid input; abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(isReduced(z), "Fr381: not reduced");
    }

    function toBe48(Fr memory x) internal pure returns (bytes memory) {
        return Codec.toBe48(x.hi, x.lo);
    }

    /// @dev A 128-bit transcript challenge, read big-endian. Always < r.
    function fromChallenge(bytes16 c) internal pure returns (Fr memory) {
        return Fr(0, uint128(c));
    }

    /// @dev One EIP-2537 Fp coordinate: 16 zero bytes then 48 big-endian bytes; rejects values >= r.
    function fromEip2537(bytes memory b) internal pure returns (Fr memory z) {
        require(b.length == 64, "Fr381: len64");
        return fromEip2537At(b, 0);
    }

    /// @dev `fromEip2537` of the 64 bytes at `off`.
    function fromEip2537At(bytes memory b, uint256 off) internal pure returns (Fr memory z) {
        uint256 hi = Codec.wordAt(b, off);
        uint256 lo = Codec.wordAt(b, off + 32);
        require(hi >> 128 == 0, "Fr381: padding");
        z = Fr(hi, lo);
        require(isReduced(z), "Fr381: not reduced");
    }
    
}