// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";
import "./Fr381.sol";

/// @title Ser
/// @dev arkworks `serialize_uncompressed`, the bytes the Rust transcript absorbs: little-endian field
/// elements, and BW6-767 points as x then y with the sign / infinity flag in a trailing byte.
library ArkSerialize {
    /// @dev u64 / usize: 8 bytes little-endian.
    function u64le(uint64 x) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes8(bytes32(_rev(uint256(x)))));
    }

    /// @dev BLS12-381 Fq = BW6-767 Fr: 48 bytes little-endian.
    function fr(Fr memory x) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(_rev(x.lo)), bytes16(bytes32(_rev(x.hi))));
    }

    /// @dev BW6-767 Fq: 96 bytes little-endian.
    function fq(Fq memory x) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(_rev(x.c)), bytes32(_rev(x.b)), bytes32(_rev(x.a)));
    }

    /// @dev BW6-767 affine point(G1 or G2): 193 bytes. The last byte is 0x80 when y > (p - 1) / 2, 0x40 for infinity.
    function bw6Affine(Pt memory p) internal pure returns (bytes memory) {
        if (Curve.isInfinity(p)) return abi.encodePacked(new bytes(192), bytes1(0x40));
        bytes1 flag = Fq767.lt(_halfP(), p.y) ? bytes1(0x80) : bytes1(0x00);
        return abi.encodePacked(fq(p.x), fq(p.y), flag);
    }

    /// @dev BLS12-381 G1 affine point (not infinity): 96 bytes. ark-bls12-381 uses the zcash layout, big-endian
    /// x then y, with no flag bits set for a finite uncompressed point.
    function bls12381G1Affine(Fr memory x, Fr memory y) internal pure returns (bytes memory) {
        return abi.encodePacked(Fr381.toBe48(x), Fr381.toBe48(y));
    }

    /// @dev `Bitmask`: limb count u64, the mask bytes zero-padded to whole u64 limbs, padding size u64.
    /// `mask` is bit i = key i, LSB first within a byte, which is already the limbs' little-endian layout.
    function bitmask(bytes memory mask, uint256 k) internal pure returns (bytes memory) {
        uint256 limbs = (k + 63) / 64;
        return abi.encodePacked(
            // Intended rounding up to whole limbs; limbs and the padding are far below 2^64.
            // forge-lint: disable-next-line(divide-before-multiply,unsafe-typecast)
            u64le(uint64(limbs)),
            mask,
            new bytes(limbs * 8 - mask.length),
            u64le(uint64(limbs * 64 - k))
        );
    }

    /// @dev (p - 1) / 2 = p >> 1 for the BW6-767 base field.
    function _halfP() private pure returns (Fq memory) {
        return
            Fq(Fq767.P_A >> 1, (Fq767.P_B >> 1) | ((Fq767.P_A & 1) << 255), (Fq767.P_C >> 1) | ((Fq767.P_B & 1) << 255));
    }

    /// @dev Byte reversal of a 32-byte word.
    function _rev(uint256 x) private pure returns (uint256) {
        x = ((x & 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00) >> 8)
            | ((x & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8);
        x = ((x & 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000) >> 16)
            | ((x & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16);
        x = ((x & 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000) >> 32)
            | ((x & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32);
        x = ((x & 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF0000000000000000) >> 64)
            | ((x & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64);
        return (x >> 128) | (x << 128);
    }
}
