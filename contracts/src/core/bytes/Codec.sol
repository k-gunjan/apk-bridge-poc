// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title Codec
/// @dev Big-endian fixed-width reads and writes.
library Codec {
    /// @dev 48 big-endian bytes as (hi, lo): hi is the top 16 bytes, lo the low 32.
    function be48(bytes memory b) internal pure returns (uint256 hi, uint256 lo) {
        require(b.length == 48, "Codec: len48");
        return be48At(b, 0);
    }

    /// @dev `be48` of the 48 bytes at `off`, read in place.
    function be48At(bytes memory b, uint256 off) internal pure returns (uint256 hi, uint256 lo) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(off + 48 <= b.length, "Codec: out of range");
        assembly ("memory-safe") {
            let p := add(add(b, 32), off)
            hi := shr(128, mload(p))
            lo := mload(add(p, 16))
        }
    }

    /// @dev The big-endian word at `off`, read in place.
    function wordAt(bytes memory b, uint256 off) internal pure returns (uint256 w) {
        require(off + 32 <= b.length, "Codec: out of range");
        assembly ("memory-safe") {
            w := mload(add(add(b, 32), off))
        }
    }

    /// @dev Inverse of `be48`; `hi` must fit in 128 bits.
    function toBe48(uint256 hi, uint256 lo) internal pure returns (bytes memory) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(hi >> 128 == 0, "Codec: hi");
        // `hi` is checked above to fit in 128 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(uint128(hi), lo);
    }
}
