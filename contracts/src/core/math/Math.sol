// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title Math
/// @dev Word-level helpers for multi-word arithmetic.
library Math {
    /// @dev (carryOut, d) = a + b + carry, carry in {0, 1}.
    function adc(uint256 a, uint256 b, uint256 carry) internal pure returns (uint256 carryOut, uint256 d) {
        unchecked {
            uint256 c = a + b;
            d = c + carry;
            carryOut = c < a ? 1 : (d < c ? 1 : 0);
        }
    }

    /// @dev (borrowOut, d) = a - b - borrow, borrow in {0, 1}.
    function sbb(uint256 a, uint256 b, uint256 borrow) internal pure returns (uint256 borrowOut, uint256 d) {
        unchecked {
            uint256 c = a - b;
            d = c - borrow;
            borrowOut = a < b ? 1 : (c < borrow ? 1 : 0);
        }
    }

    /// @dev Full 512-bit product: a * b = hi * 2^256 + lo.
    function mulWide(uint256 a, uint256 b) internal pure returns (uint256 hi, uint256 lo) {
        unchecked {
            lo = a * b;
            uint256 mm = mulmod(a, b, type(uint256).max);
            hi = mm - lo - (mm < lo ? 1 : 0);
        }
    }
}
