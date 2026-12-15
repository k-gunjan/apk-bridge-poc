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

    function bit(bytes calldata m, uint256 i) internal pure returns (bool) {
        return (uint8(m[i >> 3]) >> (i & 7)) & 1 == 1;
    }

    /// @dev A word at a time (SWAR); bytes past the end masked off.
    function countOnes(bytes calldata m) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let len := m.length
            for { let o := 0 } lt(o, len) { o := add(o, 32) } {
                let v := calldataload(add(m.offset, o))
                let rest := sub(len, o)
                if lt(rest, 32) { v := and(v, not(sub(shl(shl(3, sub(32, rest)), 1), 1))) }
                v := sub(v, and(shr(1, v), 0x5555555555555555555555555555555555555555555555555555555555555555))
                v := add(
                    and(v, 0x3333333333333333333333333333333333333333333333333333333333333333),
                    and(shr(2, v), 0x3333333333333333333333333333333333333333333333333333333333333333)
                )
                v := and(add(v, shr(4, v)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                v := add(
                    and(v, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff),
                    and(shr(8, v), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                )
                c := add(c, shr(240, mul(v, 0x0001000100010001000100010001000100010001000100010001000100010001)))
            }
        }
    }
}
