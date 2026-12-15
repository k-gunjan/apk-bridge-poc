// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Bitmask} from "../../src/core/bytes/BitMask.sol";

contract CountHarness {
    function count(bytes calldata m) external pure returns (uint256) {
        return Bitmask.countOnes(m);
    }

    /// The bit-by-bit count it replaced.
    function ref(bytes calldata m) external pure returns (uint256 c) {
        for (uint256 i = 0; i < m.length; i++) {
            uint256 v = uint8(m[i]);
            while (v != 0) {
                v &= v - 1;
                c++;
            }
        }
    }
}

contract BitmaskCountTest is Test {
    CountHarness h = new CountHarness();

    function testFuzz_countOnes(bytes calldata m) public view {
        assertEq(h.count(m), h.ref(m));
    }

    function test_countOnesEdges() public view {
        for (uint256 len = 0; len < 70; len++) {
            bytes memory m = new bytes(len);
            for (uint256 i = 0; i < len; i++) {
                m[i] = 0xff;
            }
            assertEq(h.count(m), 8 * len);
            if (len > 0) m[len - 1] = 0x81;
            assertEq(h.count(m), h.ref(m));
        }
    }
}
