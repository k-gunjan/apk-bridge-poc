// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title Codec
/// @dev Big-endian fixed-width reads and writes.
library Codec {
    /// @dev 48 big-endian bytes as (hi, lo): hi is the top 16 bytes, lo the low 32.
    function be48(bytes memory b) internal pure returns (uint256 hi, uint256 lo) {
        require(b.length == 48, "Codec: len48");
        (hi, lo) = abi.decode(abi.encodePacked(bytes16(0), b), (uint256, uint256));
    }

    /// @dev Inverse of `be48`; `hi` must fit in 128 bits.
    function toBe48(uint256 hi, uint256 lo) internal pure returns (bytes memory) {
        require(hi >> 128 == 0, "Codec: hi");
        return abi.encodePacked(uint128(hi), lo);
    }
}