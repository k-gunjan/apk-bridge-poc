// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title Bitmask
/// @dev Bit i is validator i, LSB-first within a byte.
library Bitmask {
    /// @dev True if the mask has exactly ceil(n / 8) bytes and its padding bits are zero.
    function isValid(bytes calldata m, uint256 n) internal pure returns (bool) {
        if (m.length != (n + 7) / 8) return false;
        if (n % 8 == 0) return true;
        return uint8(m[m.length - 1]) >> (n % 8) == 0;
    }

    /// @dev Bit i.
    function at(bytes calldata m, uint256 i) internal pure returns (bool) {
        return (uint8(m[i >> 3]) >> (i & 7)) & 1 == 1;
    }

    /// @dev Number of set bits.
    function countOnes(bytes calldata m) internal pure returns (uint256 c) {
        for (uint256 i = 0; i < m.length; i++) {
            uint256 v = uint8(m[i]);
            while (v != 0) {
                v &= v - 1;
                c++;
            }
        }
    }
}