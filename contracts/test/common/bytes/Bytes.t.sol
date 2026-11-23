// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/bytes/Codec.sol";

contract BytesHarness {

    function be48(bytes memory b) external pure returns (uint256, uint256) {
        return Codec.be48(b);
    }

    function toBe48(uint256 hi, uint256 lo) external pure returns (bytes memory) {
        return Codec.toBe48(hi, lo);
    }
}

contract BytesTest is Test {
    BytesHarness h = new BytesHarness();

    function test_be48_roundTrip() public pure {
        bytes memory b = abi.encodePacked(uint128(0x0102030405060708090a0b0c0d0e0f10), uint256(0xaa) << 248 | 7);
        (uint256 hi, uint256 lo) = Codec.be48(b);
        assertEq(hi, 0x0102030405060708090a0b0c0d0e0f10);
        assertEq(lo, uint256(0xaa) << 248 | 7);
        assertEq(Codec.toBe48(hi, lo), b);
    }

    function test_be48_badLength() public {
        vm.expectRevert("Codec: len48");
        h.be48(new bytes(47));
        vm.expectRevert("Codec: len48");
        h.be48(new bytes(49));
    }

    function test_toBe48_hiTooWide() public {
        vm.expectRevert("Codec: hi");
        h.toBe48(1 << 128, 0);
    }
}