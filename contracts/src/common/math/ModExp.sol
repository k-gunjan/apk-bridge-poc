// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title ModExp
/// @dev Wrapper over the modexp precompile (0x05), big-endian byte strings of any length.
library ModExp {
    address private constant MODEXP = address(0x05);

    /// @dev base^exp mod m. The result has exactly `m.length` bytes.
    function modexp(bytes memory base, bytes memory exp, bytes memory m) internal view returns (bytes memory out) {
        require(m.length > 0, "ModExp: empty modulus");
        bool ok;
        (ok, out) = MODEXP.staticcall(abi.encodePacked(base.length, exp.length, m.length, base, exp, m));
        require(ok && out.length == m.length, "ModExp: failed");
    }
}