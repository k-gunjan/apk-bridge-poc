// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/math/Math.sol";
import "../../../src/common/math/ModExp.sol";

contract MathHarness {
    function modexp(bytes memory b, bytes memory e, bytes memory m) external view returns (bytes memory) {
        return ModExp.modexp(b, e, m);
    }
}

contract MathTest is Test {
    uint256 constant MAX = type(uint256).max;

    function test_adc() public pure {
        (uint256 c, uint256 d) = Math.adc(MAX, 0, 1);
        assertEq(c, 1);
        assertEq(d, 0);
        (c, d) = Math.adc(MAX, MAX, 1);
        assertEq(c, 1);
        assertEq(d, MAX);
        (c, d) = Math.adc(1, 2, 1);
        assertEq(c, 0);
        assertEq(d, 4);
    }

    function test_sbb() public pure {
        (uint256 b, uint256 d) = Math.sbb(0, 0, 1);
        assertEq(b, 1);
        assertEq(d, MAX);
        (b, d) = Math.sbb(0, 1, 0);
        assertEq(b, 1);
        assertEq(d, MAX);
        (b, d) = Math.sbb(5, 2, 1);
        assertEq(b, 0);
        assertEq(d, 2);
    }

    function testFuzz_adcSbbRoundTrip(uint256 a, uint256 b, uint8 cin) public pure {
        uint256 carry = cin & 1;
        (uint256 c, uint256 s) = Math.adc(a, b, carry);
        (uint256 br, uint256 d) = Math.sbb(s, b, carry);
        assertEq(d, a);
        assertEq(br, c);
    }

    function testFuzz_mulWide(uint256 a, uint256 b) public pure {
        (uint256 hi, uint256 lo) = Math.mulWide(a, b);
        unchecked {
            assertEq(lo, a * b);
        }
        uint256 p = 1000003;
        uint256 t = (MAX % p + 1) % p; // 2^256 mod p
        assertEq(addmod(mulmod(hi, t, p), lo % p, p), mulmod(a, b, p));
    }

    function test_mulWide_max() public pure {
        (uint256 hi, uint256 lo) = Math.mulWide(MAX, MAX);
        assertEq(hi, MAX - 1);
        assertEq(lo, 1);
    }

    function test_modexp() public {
        MathHarness h = new MathHarness();
        // 3^5 mod 7 = 5
        assertEq(h.modexp(hex"03", hex"05", hex"07"), hex"05");
        // fixed output width = modulus width
        assertEq(h.modexp(hex"03", hex"05", hex"0007"), hex"0005");
        // exponent 1 reduces a wide base
        assertEq(h.modexp(hex"0100000000", hex"01", hex"07"), hex"04");
        vm.expectRevert("ModExp: empty modulus");
        h.modexp(hex"03", hex"05", hex"");
    }
}