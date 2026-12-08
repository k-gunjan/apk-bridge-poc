// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

// Audit proofs of concept. Not part of the delivered suite: delete after review.

import "forge-std/Test.sol";
import "../../src/common/bw6767/Kernel767.sol";

contract KernelUnderflowHarness {
    /// Fills the last word of an ordinary memory object, then lets `mul4` write the first slot of the allocation that
    /// follows it. Returns the object's last word after the call.
    function mul4IntoFirstSlot() external view returns (uint256 before, uint256 afterMul) {
        Kernel767.enter();
        uint256[] memory victim = new uint256[](1);
        victim[0] = type(uint256).max;
        uint256 slot = Kernel767.alloc(1); // directly after `victim`
        Kernel767.storeUint(Kernel767.X, 3);
        Kernel767.storeUint(Kernel767.Y, 5);
        before = victim[0];
        Kernel767.mul4(slot, Kernel767.X, Kernel767.Y);
        afterMul = victim[0];
    }

    /// Kernel arithmetic without `enter`: the fixed workspace at 0x2000 is ordinary memory here.
    function noEnter() external view returns (uint256 before, uint256 afterMul) {
        bytes memory big = new bytes(0x4000); // spans 0x2000..0x4f40
        uint256 probe;
        assembly {
            probe := add(big, 0x20)
        }
        // A word of `big` that mul4's result store (d = 0x22c0, last limb at d + 0x40) overwrites.
        uint256 ptr = 0x2300;
        require(probe < ptr && ptr < probe + 0x4000, "layout");
        assembly {
            mstore(ptr, 0x1234)
            before := mload(ptr)
        }
        Kernel767.mul4(0x22c0, 0x22c0, 0x2340);
        assembly {
            afterMul := mload(ptr)
        }
    }
}

contract AuditPocTest is Test {
    function test_mul4WritesBelowItsSlot() public {
        KernelUnderflowHarness h = new KernelUnderflowHarness();
        (uint256 before, uint256 afterMul) = h.mul4IntoFirstSlot();
        assertEq(before, type(uint256).max);
        // The low 8 bytes of the preceding object's last word were zeroed by `_red`'s `mstore(sub(d, 8), ...)`.
        assertEq(afterMul, type(uint256).max << 64);
    }

    function test_kernelWithoutEnterClobbersLiveMemory() public {
        KernelUnderflowHarness h = new KernelUnderflowHarness();
        (uint256 before, uint256 afterMul) = h.noEnter();
        assertEq(before, 0x1234);
        assertTrue(afterMul != before);
    }

}
