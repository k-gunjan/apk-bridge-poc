// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Fq6.sol";
import "./Kernel767.sol";

/// @title Fq6Slots
/// @dev Fq6 values kept as six consecutive kernel slots, named by the address of the first. Every function that computes
/// goes through the kernel's F (and G), so F and G do not survive it.
library Fq6Slots {
    function mul(uint256 d, uint256 x, uint256 y) internal view {
        Kernel767.copy(Kernel767.F0, x, 6);
        times(y);
        copy6(d, Kernel767.F0);
    }

    /// @dev F = F y. The kernel's product is doubled, so one factor is halved.
    function times(uint256 y) internal view {
        Kernel767.copy(Kernel767.G0, y, 6);
        Kernel767.halve(Kernel767.G0, 6);
        Kernel767.fq6Mul();
    }

    function conj(uint256 d, uint256 x) internal pure {
        Kernel767.copy(Kernel767.F0, x, 6);
        Kernel767.fq6Conjugate();
        copy6(d, Kernel767.F0);
    }

    function frobenius(uint256 d, uint256 x) internal view {
        uint256 m0 = mark();
        write(d, Fq6Lib.frobenius(read(x), 1));
        release(m0);
    }

    /// @dev The coefficient of v^k is c0.c(k/2) for an even k and c1.c(k/2) for an odd one, since u = v^2.
    function read(uint256 x) internal pure returns (Fq6 memory) {
        uint256 s = Kernel767.STRIDE;
        return Fq6(
            Fq3(Kernel767.load(x), Kernel767.load(x + 2 * s), Kernel767.load(x + 4 * s)),
            Fq3(Kernel767.load(x + s), Kernel767.load(x + 3 * s), Kernel767.load(x + 5 * s))
        );
    }

    function write(uint256 d, Fq6 memory x) internal pure {
        uint256 s = Kernel767.STRIDE;
        Kernel767.store(d, x.c0.c0);
        Kernel767.store(d + s, x.c1.c0);
        Kernel767.store(d + 2 * s, x.c0.c1);
        Kernel767.store(d + 3 * s, x.c1.c1);
        Kernel767.store(d + 4 * s, x.c0.c2);
        Kernel767.store(d + 5 * s, x.c1.c2);
    }

    function copy6(uint256 d, uint256 x) internal pure {
        Kernel767.copy(d, x, 6);
    }

    function create() internal pure returns (uint256) {
        return alloc(6);
    }

    function alloc(uint256 slots) internal pure returns (uint256 to) {
        return Kernel767.alloc(slots);
    }

    function mark() internal pure returns (uint256 m) {
        assembly ("memory-safe") {
            m := mload(0x40)
        }
    }

    function release(uint256 m) internal pure {
        assembly ("memory-safe") {
            mstore(0x40, m)
        }
    }
}
