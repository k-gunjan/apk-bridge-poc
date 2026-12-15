// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../bw6767/Fr381.sol";
import {Domain, DomainLib} from "./Domain.sol";

/// @title BitmaskSum
/// @dev The sum over the rows i of a set I of 1 / (zeta - omega^i), as a fraction num / den, with Montgomery
/// multiplication in the EVM (R = 2^512, no precompile: on Passeo Asset Hub a precompile call is far dearer than a mul).
/// I is the set bits of the mask, or, with `complement`, the rows i < n whose bit is clear (rows k..n-1 included).
///
/// The powers omega^i come from a table (`omegas`, a memory pointer to n entries of 48 bytes: hi 16 || lo 32, in
/// Montgomery form, as `chunk` writes them), or, without one (`omegas` = 0), from a running product over rows < k.
/// num and den carry the same factor R, so num / den is the sum itself. den is zero if a term's denominator is.
library BitmaskSum {
    /// @dev Table entries per data contract: 511 * 48 + the leading STOP byte fits EIP-170's 24,576 bytes.
    uint256 internal constant ENTRIES = 511;
    uint256 internal constant ENTRY = 48;

    uint256 private constant R2_1 = 0x10a8c1a49a064ff0a85a3f35446d0b;
    uint256 private constant R2_0 = 0xcc0868ce6a76590c76e5bc3ff951c543861c23693de6a351fb73eaead26ebe58;
    /// @dev R mod p, the Montgomery one.
    uint256 private constant ONE_1 = 0x02cb5d3a884e56c4fab7cd07ee4e16bc;
    uint256 private constant ONE_0 = 0x15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9d;

    /// @dev The number of set bits of a mask whose padding bits are zero: a word at a time (SWAR), bytes past the end
    /// masked off.
    function popcount(bytes memory mask) internal pure returns (uint256 c) {
        assembly ("memory-safe") {
            let len := mload(mask)
            let p := add(mask, 0x20)
            for { let o := 0 } lt(o, len) { o := add(o, 32) } {
                let v := mload(add(p, o))
                let rest := sub(len, o)
                if lt(rest, 32) { v := and(v, not(sub(shl(shl(3, sub(32, rest)), 1), 1))) }
                v := sub(v, and(shr(1, v), 0x5555555555555555555555555555555555555555555555555555555555555555))
                v := add(
                    and(v, 0x3333333333333333333333333333333333333333333333333333333333333333),
                    and(shr(2, v), 0x3333333333333333333333333333333333333333333333333333333333333333)
                )
                v := and(add(v, shr(4, v)), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                // bytes summed in pairs into 16-bit lanes (each <= 16), then all lanes by one multiplication
                v := add(
                    and(v, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff),
                    and(shr(8, v), 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff)
                )
                c := add(c, shr(240, mul(v, 0x0001000100010001000100010001000100010001000100010001000100010001)))
            }
        }
    }

    function sum(Fr memory zeta, bytes memory mask, uint256 k, Domain memory d, bool complement, uint256 omegas)
        internal
        pure
        returns (Fr memory num, Fr memory den)
    {
        uint256[6] memory out;
        // a copy: without a table, _sum overwrites it with its Montgomery form
        _sum(zeta, mask, k, d.n, complement ? 0 : 1, omegas, Fr(d.omega.hi, d.omega.lo), out);
        (num, den) = (Fr(out[0], out[1]), Fr(out[2], out[3]));
    }

    /// @dev Writes num.hi, num.lo, den.hi, den.lo at `out`.
    function _sum(
        Fr memory zeta,
        bytes memory mask,
        uint256 k,
        uint256 n,
        uint256 want,
        uint256 omegas,
        Fr memory omega,
        uint256[6] memory out
    ) private pure {
        assembly ("memory-safe") {
            // Montgomery product (a1, a0)(b1, b0) R^-1 mod p of inputs below p: Field381's fp_mul on the stack.
            function mont(a1, a0, b1, b0) -> r1, r0 {
                let mm, h, l, c, m
                let t2, t1, t0
                t0 := a0
                h := b0
                mm := mulmod(t0, h, not(0))
                t0 := mul(t0, h)
                h := sub(sub(mm, t0), lt(mm, t0))
                l := a0
                m := b1
                mm := mulmod(l, m, not(0))
                l := mul(l, m)
                m := sub(sub(mm, l), lt(mm, l))
                t1 := add(h, l)
                t2 := add(m, lt(t1, h))
                l := a1
                m := b0
                mm := mulmod(l, m, not(0))
                l := mul(l, m)
                m := sub(sub(mm, l), lt(mm, l))
                t1 := add(t1, l)
                t2 := add(add(t2, m), add(lt(t1, l), mul(a1, b1)))
                m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
                l := m
                h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
                mm := mulmod(l, h, not(0))
                l := mul(l, h)
                h := sub(sub(mm, l), lt(mm, l))
                c := iszero(iszero(t0))
                t1 := add(t1, c)
                c := lt(t1, c)
                t1 := add(t1, h)
                c := add(c, lt(t1, h))
                l := m
                h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
                mm := mulmod(l, h, not(0))
                l := mul(l, h)
                h := sub(sub(mm, l), lt(mm, l))
                t1 := add(t1, l)
                c := add(c, lt(t1, l))
                t2 := add(add(t2, h), c)
                m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
                c := iszero(iszero(t1))
                l := m
                h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
                mm := mulmod(l, h, not(0))
                l := mul(l, h)
                h := sub(sub(mm, l), lt(mm, l))
                t1 := add(t2, c)
                c := lt(t1, c)
                t1 := add(t1, h)
                c := add(c, lt(t1, h))
                l := m
                h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
                mm := mulmod(l, h, not(0))
                l := mul(l, h)
                h := sub(sub(mm, l), lt(mm, l))
                t1 := add(t1, l)
                c := add(c, lt(t1, l))
                t2 := add(h, c)
                if or(
                    gt(t2, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                    and(
                        eq(t2, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                        iszero(lt(t1, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab))
                    )
                ) {
                    t2 := sub(
                        sub(t2, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                        lt(t1, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    )
                    t1 := sub(t1, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                }
                r1 := t2
                r0 := t1
            }

            // x - y mod p
            function subp(x1, x0, y1, y0) -> r1, r0 {
                r0 := sub(x0, y0)
                r1 := sub(sub(x1, y1), lt(x0, y0))
                if or(lt(x1, y1), and(eq(x1, y1), lt(x0, y0))) {
                    let s := add(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    r1 := add(add(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7), lt(s, r0))
                    r0 := s
                }
            }
            // x + y mod p
            function addp(x1, x0, y1, y0) -> r1, r0 {
                r0 := add(x0, y0)
                r1 := add(add(x1, y1), lt(r0, y0))
                if or(
                    gt(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                    and(
                        eq(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                        iszero(lt(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab))
                    )
                ) {
                    r1 := sub(
                        sub(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7),
                        lt(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    )
                    r0 := sub(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                }
            }

            // State at out: num (0x00, 0x20), den (0x40, 0x60), zeta (0x80, 0xa0), all Montgomery.
            // One row: num = num t + den, den = den t, t = zeta - w.
            function step(o, w1, w0) {
                let t1, t0 := subp(mload(add(o, 0x80)), mload(add(o, 0xa0)), w1, w0)
                let n1, n0 := mont(mload(o), mload(add(o, 0x20)), t1, t0)
                let d1 := mload(add(o, 0x40))
                let d0 := mload(add(o, 0x60))
                n1, n0 := addp(n1, n0, d1, d0)
                mstore(o, n1)
                mstore(add(o, 0x20), n0)
                d1, d0 := mont(d1, d0, t1, t0)
                mstore(add(o, 0x40), d1)
                mstore(add(o, 0x60), d0)
            }

            {
                let zh, zl := mont(mload(zeta), mload(add(zeta, 0x20)), R2_1, R2_0)
                mstore(add(out, 0x80), zh)
                mstore(add(out, 0xa0), zl)
            }
            mstore(out, 0)
            mstore(add(out, 0x20), 0)
            mstore(add(out, 0x40), ONE_1)
            mstore(add(out, 0x60), ONE_0)
            // without a table: w = omega^i by a running product, over rows < k only (no complement then)
            let w1 := ONE_1
            let w0 := ONE_0
            if iszero(omegas) {
                n := k
                let oh, ol := mont(mload(omega), mload(add(omega, 0x20)), R2_1, R2_0)
                mstore(omega, oh)
                mstore(add(omega, 0x20), ol)
            }
            // A byte at a time: v holds the wanted rows of byte j (bits flipped for the complement, rows >= k cleared);
            // each lowest set bit is a row, its index looked up by 2^b mod 11 (distinct for b < 8).
            function scan(o, p, k_, n_, want_, t) {
                let flip := mul(iszero(want_), 0xff)
                let last := shr(3, add(k_, 7))
                for { let j := 0 } lt(j, last) { j := add(j, 1) } {
                    let v := xor(byte(0, mload(add(p, j))), flip)
                    if eq(add(j, 1), last) { v := and(v, sub(shl(sub(k_, shl(3, j)), 1), 1)) }
                    for {} v {} {
                        let b := and(v, sub(0, v))
                        v := xor(v, b)
                        b := add(
                            t,
                            mul(
                                add(
                                    shl(3, j),
                                    byte(mod(b, 11), 0x0000010002040007030605000000000000000000000000000000000000000000)
                                ),
                                48
                            )
                        )
                        step(o, shr(128, mload(b)), mload(add(b, 16)))
                    }
                }
                // the complement also holds the rows past the mask
                if iszero(want_) {
                    for { let i := k_ } lt(i, n_) { i := add(i, 1) } {
                        let b := add(t, mul(i, 48))
                        step(o, shr(128, mload(b)), mload(add(b, 16)))
                    }
                }
            }

            switch omegas
            case 0 {
                for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                    if and(shr(and(i, 7), byte(0, mload(add(add(mask, 0x20), shr(3, i))))), 1) { step(out, w1, w0) }
                    w1, w0 := mont(w1, w0, mload(omega), mload(add(omega, 0x20)))
                }
            }
            default { scan(out, add(mask, 0x20), k, n, want, omegas) }
        }
    }

    /// @dev The code of table data contract `c` for the domain of size n and generator omega: a STOP byte, then
    /// omega^i in Montgomery form for i in [c ENTRIES, min((c + 1) ENTRIES, n)), 48 bytes each (hi 16 || lo 32).
    function chunk(uint256 n, Fr memory omega, uint256 c) internal view returns (bytes memory code) {
        uint256 from = c * ENTRIES;
        require(from < n, "BitmaskSum: no such chunk");
        uint256 count = n - from < ENTRIES ? n - from : ENTRIES;
        // omega^from R, then times the plain omega per entry: the factor R carries through.
        Fr memory w = Fr381.mul(Fr381.pow(omega, from), Fr(ONE_1, ONE_0));
        code = new bytes(1 + count * ENTRY);
        for (uint256 j = 0; j < count; j++) {
            (uint256 wh, uint256 wl) = (w.hi, w.lo);
            assembly ("memory-safe") {
                let e := add(add(code, 0x21), mul(j, 48))
                // hi is below 2^125: its 16 bytes, then lo.
                mstore(e, shl(128, wh))
                mstore(add(e, 16), wl)
            }
            w = Fr381.mul(w, omega);
        }
    }
}

/// @title BitmaskTables
/// @dev The tables of omega^i per domain size, and the bitmask sum with them, outside the verifiers (their code size).
/// `build` is open to anyone, computes from n alone and never overwrites, so a table always holds what it should.
contract BitmaskTables {
    /// Domain size => the data contracts of its table, built one per `build`.
    mapping(uint256 => address[]) private tables;

    event ChunkBuilt(uint256 indexed n, uint256 chunk, address at);

    /// Builds the next missing data contract of the table of domain size n. Returns true when the table is complete.
    function build(uint256 n) external returns (bool) {
        require(DomainLib.isSupportedSize(n), "BitmaskTables: domain size");
        address[] storage t = tables[n];
        uint256 chunks = (n + BitmaskSum.ENTRIES - 1) / BitmaskSum.ENTRIES;
        if (t.length == chunks) return true;
        bytes memory code = BitmaskSum.chunk(n, DomainLib.make(n).omega, t.length);
        bytes memory init = abi.encodePacked(hex"600B5981380380925939F3", code);
        address at;
        assembly ("memory-safe") {
            at := create(0, add(init, 0x20), mload(init))
        }
        require(at != address(0) && at.code.length == code.length, "BitmaskTables: create failed");
        t.push(at);
        emit ChunkBuilt(n, t.length - 1, at);
        return t.length == chunks;
    }

    function chunksOf(uint256 n) external view returns (address[] memory) {
        return tables[n];
    }

    /// @dev zeta S = num / den and m, S the sum over the set bits of 1 / (zeta - omega^i), m the set bits; with a
    /// complete table and more than n/2 bits set (`complement`), S is over the other rows i < n instead. den is zero
    /// if a summed row's denominator is.
    function zetaSum(Fr memory zeta, bytes memory mask, uint256 k, Domain memory d)
        external
        view
        returns (Fr memory num, Fr memory den, uint256 m, bool complement)
    {
        m = BitmaskSum.popcount(mask);
        uint256 omegas = _load(d.n);
        complement = omegas != 0 && 2 * m > d.n;
        (num, den) = BitmaskSum.sum(zeta, mask, k, d, complement, omegas);
        num = Fr381.mul(zeta, num);
    }

    /// @dev The table of n copied into memory, or 0 if it is not complete.
    function _load(uint256 n) private view returns (uint256 ptr) {
        address[] storage t = tables[n];
        uint256 chunks = t.length;
        if (chunks == 0 || chunks != (n + BitmaskSum.ENTRIES - 1) / BitmaskSum.ENTRIES) return 0;
        uint256 per = BitmaskSum.ENTRIES * BitmaskSum.ENTRY;
        assembly ("memory-safe") {
            ptr := mload(0x40)
            // a spare word: the last entry's hi is read with a 32-byte mload
            mstore(0x40, add(ptr, add(mul(n, 48), 0x20)))
        }
        for (uint256 c = 0; c < chunks; c++) {
            address a = t[c];
            assembly ("memory-safe") {
                extcodecopy(a, add(ptr, mul(c, per)), 1, sub(extcodesize(a), 1))
            }
        }
    }
}
