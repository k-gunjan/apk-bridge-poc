// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/core/poly/Domain.sol";
import "../../fixtures/ApkFixtures.sol";
import "../../../src/core/poly/BitmaskSum.sol";

contract DomainHarness {
    function make(uint256 n) external view returns (Domain memory) {
        return DomainLib.make(n);
    }
}

contract DomainTest is Test {
    DomainHarness h = new DomainHarness();
    BitmaskTables tables = new BitmaskTables();
    /// no table built for any size: the walking path
    BitmaskTables empty = new BitmaskTables();

    function _eq(Fr memory a, Fr memory b) internal pure {
        assertTrue(Fr381.eq(a, b));
    }

    function test_makeMatchesRust() public view {
        ApkExpect memory e = ApkFixtures.expect();
        Domain memory d = DomainLib.make(e.n);
        _eq(d.omega, e.omega);
        _eq(d.omegaInv, e.omegaInv);
        _eq(d.nInv, e.nInv);
    }

    function test_makeIsPrimitive() public view {
        uint256[3] memory ns = [uint256(3), 1551, 3243];
        for (uint256 i = 0; i < ns.length; i++) {
            Domain memory d = DomainLib.make(ns[i]);
            _eq(Fr381.pow(d.omega, ns[i]), Fr381.one());
            _eq(Fr381.mul(d.omega, d.omegaInv), Fr381.one());
            _eq(Fr381.mul(Fr381.fromUint(ns[i]), d.nInv), Fr381.one());
        }
        // 1551 = 3 * 11 * 47: omega^(n / q) != 1 for each prime factor
        Domain memory d1551 = DomainLib.make(1551);
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 517), Fr381.one()));
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 141), Fr381.one()));
        assertFalse(Fr381.eq(Fr381.pow(d1551.omega, 33), Fr381.one()));
    }

    function test_makeRejectsNonDivisor() public {
        vm.expectRevert("Domain: n does not divide r-1");
        h.make(13);
        vm.expectRevert("Domain: size");
        h.make(0);
    }

    function test_sizes() public pure {
        assertTrue(DomainLib.isSupportedSize(11));
        assertTrue(DomainLib.isSupportedSize(1551));
        assertFalse(DomainLib.isSupportedSize(10177));
        assertFalse(DomainLib.isSupportedSize(30531));
        assertFalse(DomainLib.isSupportedSize(12));
    }

    function test_evaluateMatchesRust() public view {
        ApkExpect memory e = ApkFixtures.expect();
        Domain memory d = Domain(e.n, e.omega, e.omegaInv, e.nInv);
        (Lagrange memory l, Fr memory b) = DomainLib.evaluate(d, e.zeta, ApkFixtures.bitmask(), e.k, empty);
        _eq(l.vanishing, e.vanishing);
        _eq(l.lFirst, e.lFirst);
        _eq(l.lLast, e.lLast);
        _eq(l.zetaMinusOmegaInv, e.zetaMinusOmegaInv);
        _eq(l.zetaOmega, e.zetaOmega);
        _eq(b, e.bZeta);
    }

    /// b(zeta) against a term-by-term sum, for a 40-bit mask on a domain of 47.
    /// forge-config: default.fuzz.runs = 32
    function testFuzz_evaluateBitmaskMatchesTermSum(uint64 bits, uint128 z) public {
        uint256 k = 40;
        bytes memory mask = abi.encodePacked(bytes5(bytes8(bits)));
        Domain memory d = DomainLib.make(47);
        Fr memory zeta = Fr(0, uint256(z) + 2);
        (Lagrange memory l, Fr memory b) = DomainLib.evaluate(d, zeta, mask, k, empty);
        _eq(b, _reference(d, zeta, mask, k, l));
        tables.build(47);
        (, Fr memory bt) = DomainLib.evaluate(d, zeta, mask, k, tables);
        _eq(bt, b);
    }

    /// The old term-by-term sum: Z/n * sum over set bits of 1 / (zeta omega^-i - 1).
    function _reference(Domain memory d, Fr memory zeta, bytes memory mask, uint256 k, Lagrange memory l)
        internal
        view
        returns (Fr memory)
    {
        Fr memory sum = Fr381.zero();
        Fr memory acc = zeta;
        for (uint256 i = 0; i < k; i++) {
            if ((uint8(mask[i >> 3]) >> (i & 7)) & 1 == 1) {
                sum = Fr381.add(sum, Fr381.inverse(Fr381.sub(acc, Fr381.one())));
            }
            acc = Fr381.mul(acc, d.omegaInv);
        }
        return Fr381.mul(Fr381.mul(l.vanishing, d.nInv), sum);
    }

    /// Masks on both sides of n/2 (direct and complement), on a 3-chunk table (n = 1081, k = 1000).
    function test_evaluateLargeTableMatchesReference() public {
        uint256 n = 1081;
        uint256 k = 1000;
        while (!tables.build(n)) {}
        assertEq(tables.chunksOf(n).length, 3);
        Domain memory d = DomainLib.make(n);
        Fr memory zeta = Fr(0x0123456789abcdef, 0xfedcba9876543210fedcba9876543210);
        uint256[3] memory density = [uint256(5), 50, 95];
        for (uint256 j = 0; j < 3; j++) {
            bytes memory mask = new bytes(125);
            for (uint256 i = 0; i < k; i++) {
                if (uint256(keccak256(abi.encode(i, j))) % 100 < density[j]) {
                    mask[i >> 3] |= bytes1(uint8(1 << (i & 7)));
                }
            }
            (Lagrange memory l, Fr memory b) = DomainLib.evaluate(d, zeta, mask, k, empty);
            (, Fr memory bt) = DomainLib.evaluate(d, zeta, mask, k, tables);
            _eq(bt, b);
            _eq(b, _reference(d, zeta, mask, k, l));
        }
    }

    function test_tableEntriesArePowers() public {
        uint256 n = 517;
        while (!tables.build(n)) {}
        address[] memory t = tables.chunksOf(n);
        Domain memory d = DomainLib.make(n);
        // entry 511 is the first of chunk 1: omega^511 R
        bytes memory e = new bytes(48);
        address c1 = t[1];
        assembly {
            extcodecopy(c1, add(e, 0x20), 1, 48)
        }
        uint256 hi;
        uint256 lo;
        assembly {
            hi := shr(128, mload(add(e, 0x20)))
            lo := mload(add(e, 0x30))
        }
        Fr memory r =
            Fr(0x02cb5d3a884e56c4fab7cd07ee4e16bc, 0x15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9d);
        _eq(Fr(hi, lo), Fr381.mul(Fr381.pow(d.omega, 511), r));
        assertTrue(tables.build(n));
        assertEq(tables.chunksOf(n).length, 2);
    }

    function evaluate(Domain memory d, Fr memory zeta, bytes memory mask, uint256 k) external view {
        DomainLib.evaluate(d, zeta, mask, k, empty);
    }

    /// zeta = omega^3 makes the term of bit 3 divide by zero.
    function test_evaluateRevertsOnRootOfSetBit() public {
        Domain memory d = DomainLib.make(47);
        Fr memory zeta = Fr381.pow(d.omega, 3);
        vm.expectRevert("Fr381: inverse of zero");
        this.evaluate(d, zeta, hex"08", 5);
        // the same zeta is fine when bit 3 is clear
        this.evaluate(d, zeta, hex"07", 5);
    }
}
