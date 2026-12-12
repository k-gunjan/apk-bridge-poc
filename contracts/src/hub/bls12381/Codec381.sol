// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Fp} from "./Field381.sol";
import {G1, G2} from "./Curve381.sol";

/// @title Codec381
/// @dev EIP-2537 encodings (see `Bls12381`) to and from the affine memory points of `G1` and `G2`.
library Codec381 {
    error InvalidPoint();

    /// @dev An EIP-2537 G1 encoding as an affine point; reverts unless both coordinates are padded, below p and on
    /// the curve.
    function loadG1(bytes memory b) internal pure returns (uint256 q) {
        q = Fp.alloc(4);
        _loadFp(q, b, 0);
        _loadFp(q + 0x40, b, 64);
        if (!G1.onCurve(q)) revert InvalidPoint();
    }

    /// @dev An EIP-2537 G2 encoding (x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1) as an affine point, checked as in `loadG1`.
    function loadG2(bytes memory b) internal pure returns (uint256 q) {
        q = Fp.alloc(8);
        for (uint256 i = 0; i < 4; i++) {
            _loadFp(q + i * 0x40, b, i * 64);
        }
        if (!G2.onCurve(q)) revert InvalidPoint();
    }

    /// @dev The EIP-2537 encoding of an affine G1 point.
    function encodeG1(uint256 q) internal pure returns (bytes memory) {
        (uint256 x1, uint256 x0) = Fp.toInt(q);
        (uint256 y1, uint256 y0) = Fp.toInt(q + 0x40);
        return abi.encodePacked(x1, x0, y1, y0);
    }

    /// @dev The 64-byte field element at `off` (16 zero bytes, then 48 big-endian bytes) into z, Montgomery form.
    /// The all-zero encoding (infinity) stays zero.
    function _loadFp(uint256 z, bytes memory b, uint256 off) private pure {
        uint256 hi;
        uint256 lo;
        assembly ("memory-safe") {
            hi := mload(add(add(b, 0x20), off))
            lo := mload(add(add(b, 0x40), off))
        }
        // A coordinate not below p is invalid input; abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (hi > Fp.P1 || (hi == Fp.P1 && lo >= Fp.P0)) revert InvalidPoint();
        Fp.fromInt(z, hi, lo);
    }
}
