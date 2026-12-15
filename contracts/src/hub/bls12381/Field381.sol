// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @title Fp
/// @dev The BLS12-381 base field, without the EIP-2537 precompiles. An element is two memory words (hi, lo), the
/// value hi * 2^256 + lo < p in Montgomery form (x R mod p, R = 2^512). Functions take memory pointers: the output
/// pointer comes first and may equal an input. `alloc` hands out memory; callers in loops reset the free pointer.
library Fp {
    uint256 internal constant P1 = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant P0 = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    /// -p^-1 mod 2^256.
    uint256 internal constant NP = 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd;
    /// R^2 mod p, for conversion into Montgomery form.
    uint256 internal constant R2_1 = 0x10a8c1a49a064ff0a85a3f35446d0b;
    uint256 internal constant R2_0 = 0xcc0868ce6a76590c76e5bc3ff951c543861c23693de6a351fb73eaead26ebe58;
    /// 2^256 R^2 mod p: mont(x, K) = x 2^256 R, for reducing 512-bit values.
    uint256 internal constant K_1 = 0x0e87d42b7a0f55e4a8d95e4bd3ea54e5;
    uint256 internal constant K_0 = 0x72710831051805ff3b945d05b1d88b9691022e27c00d0e7df779ca4b96b0f5ba;
    /// R mod p, the one.
    uint256 internal constant ONE_1 = 0x02cb5d3a884e56c4fab7cd07ee4e16bc;
    uint256 internal constant ONE_0 = 0x15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9d;

    /// @dev n uninitialized words.
    function alloc(uint256 n) internal pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, shl(5, n)))
        }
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

    /// @dev Montgomery product z = x y R^-1.
    function mul(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            // @gen fp_mul
            let mm, h, l, c, m
            let t2, t1, t0
            t0 := mload(add(x, 0x20))
            h := mload(add(y, 0x20))
            mm := mulmod(t0, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            t0 := mul(t0, h)
            h := sub(sub(mm, t0), lt(mm, t0))
            l := mload(add(x, 0x20))
            m := mload(y)
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(h, l)
            t2 := add(m, lt(t1, h))
            l := mload(x)
            m := mload(add(y, 0x20))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, m), add(lt(t1, l), mul(mload(x), mload(y))))
            m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            c := iszero(iszero(t0))
            t1 := add(t1, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            c := add(c, lt(t1, l))
            t2 := add(add(t2, h), c)
            m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            c := iszero(iszero(t1))
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t2, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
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
            mstore(z, t2)
            mstore(add(z, 0x20), t1)
            // @end
        }
    }

    function sqr(uint256 z, uint256 x) internal pure {
        mul(z, x, x);
    }

    function add(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            let x0 := mload(add(x, 0x20))
            let r0 := add(x0, mload(add(y, 0x20)))
            let r1 := add(add(mload(x), mload(y)), lt(r0, x0))
            if or(gt(r1, P1), and(eq(r1, P1), iszero(lt(r0, P0)))) {
                r1 := sub(sub(r1, P1), lt(r0, P0))
                r0 := sub(r0, P0)
            }
            mstore(z, r1)
            mstore(add(z, 0x20), r0)
        }
    }

    function sub(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            let x1 := mload(x)
            let x0 := mload(add(x, 0x20))
            let y1 := mload(y)
            let y0 := mload(add(y, 0x20))
            let r0 := sub(x0, y0)
            let r1 := sub(sub(x1, y1), lt(x0, y0))
            // x < y: add p back (the high word wraps).
            if or(lt(x1, y1), and(eq(x1, y1), lt(x0, y0))) {
                let s := add(r0, P0)
                r1 := add(add(r1, P1), lt(s, r0))
                r0 := s
            }
            mstore(z, r1)
            mstore(add(z, 0x20), r0)
        }
    }

    function neg(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            let x1 := mload(x)
            let x0 := mload(add(x, 0x20))
            switch or(x1, x0)
            case 0 {
                mstore(z, 0)
                mstore(add(z, 0x20), 0)
            }
            default {
                mstore(z, sub(sub(P1, x1), lt(P0, x0)))
                mstore(add(z, 0x20), sub(P0, x0))
            }
        }
    }

    function dbl(uint256 z, uint256 x) internal pure {
        add(z, x, x);
    }

    /// @dev z[i] = x[i] + y[i] for n consecutive elements (Fp6, Fp12 sums).
    function addN(uint256 z, uint256 x, uint256 y, uint256 n) internal pure {
        assembly ("memory-safe") {
            // @gen fp_addn
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let o := shl(6, i)
                let x1 := mload(add(x, o))
                let x0 := mload(add(add(x, o), 0x20))
                let y1 := mload(add(y, o))
                let y0 := mload(add(add(y, o), 0x20))
                let r1, r0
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
                mstore(add(z, o), r1)
                mstore(add(add(z, o), 0x20), r0)
            }
            // @end
        }
    }

    /// @dev z[i] = x[i] - y[i] for n consecutive elements.
    function subN(uint256 z, uint256 x, uint256 y, uint256 n) internal pure {
        assembly ("memory-safe") {
            // @gen fp_subn
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let o := shl(6, i)
                let x1 := mload(add(x, o))
                let x0 := mload(add(add(x, o), 0x20))
                let y1 := mload(add(y, o))
                let y0 := mload(add(add(y, o), 0x20))
                let r1, r0
                r0 := sub(x0, y0)
                r1 := sub(sub(x1, y1), lt(x0, y0))
                if or(lt(x1, y1), and(eq(x1, y1), lt(x0, y0))) {
                    let s := add(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    r1 := add(add(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7), lt(s, r0))
                    r0 := s
                }
                mstore(add(z, o), r1)
                mstore(add(add(z, o), 0x20), r0)
            }
            // @end
        }
    }

    function copy(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            mstore(z, mload(x))
            mstore(add(z, 0x20), mload(add(x, 0x20)))
        }
    }

    function setZero(uint256 z) internal pure {
        assembly ("memory-safe") {
            mstore(z, 0)
            mstore(add(z, 0x20), 0)
        }
    }

    /// @dev z = (hi, lo), raw words already in Montgomery form.
    function set(uint256 z, uint256 hi, uint256 lo) internal pure {
        assembly ("memory-safe") {
            mstore(z, hi)
            mstore(add(z, 0x20), lo)
        }
    }

    function setOne(uint256 z) internal pure {
        assembly ("memory-safe") {
            mstore(z, ONE_1)
            mstore(add(z, 0x20), ONE_0)
        }
    }

    function isZero(uint256 x) internal pure returns (bool r) {
        assembly ("memory-safe") {
            r := iszero(or(mload(x), mload(add(x, 0x20))))
        }
    }

    function eq(uint256 x, uint256 y) internal pure returns (bool r) {
        assembly ("memory-safe") {
            r := and(eq(mload(x), mload(y)), eq(mload(add(x, 0x20)), mload(add(y, 0x20))))
        }
    }

    /// @dev z = the Montgomery form of hi 2^256 + lo, which must be below p.
    function fromInt(uint256 z, uint256 hi, uint256 lo) internal pure {
        uint256 t = alloc(4);
        assembly ("memory-safe") {
            mstore(t, hi)
            mstore(add(t, 0x20), lo)
            mstore(add(t, 0x40), R2_1)
            mstore(add(t, 0x60), R2_0)
        }
        mul(z, t, t + 0x40);
    }

    /// @dev The integer value of x (out of Montgomery form).
    function toInt(uint256 x) internal pure returns (uint256 hi, uint256 lo) {
        uint256 t = alloc(4);
        assembly ("memory-safe") {
            mstore(t, 0)
            mstore(add(t, 0x20), 1)
        }
        mul(t + 0x40, x, t);
        assembly ("memory-safe") {
            hi := mload(add(t, 0x40))
            lo := mload(add(t, 0x60))
        }
    }

    /// @dev z = the Montgomery form of (hi 2^256 + lo) mod p, for any 512-bit value: x R = mont(hi, K) + mont(lo, R^2).
    function fromWide(uint256 z, uint256 hi, uint256 lo) internal pure {
        uint256 t = alloc(8);
        assembly ("memory-safe") {
            mstore(t, 0)
            mstore(add(t, 0x20), hi)
            mstore(add(t, 0x40), K_1)
            mstore(add(t, 0x60), K_0)
            mstore(add(t, 0x80), 0)
            mstore(add(t, 0xa0), lo)
            mstore(add(t, 0xc0), R2_1)
            mstore(add(t, 0xe0), R2_0)
        }
        mul(t, t, t + 0x40);
        mul(t + 0x80, t + 0x80, t + 0xc0);
        add(z, t, t + 0x80);
    }

    /// @dev z = x^e for an exponent of up to 512 bits, by the modexp precompile on the integer value.
    function pow(uint256 z, uint256 x, uint256 e1, uint256 e0) internal view {
        (uint256 hi, uint256 lo) = toInt(x);
        uint256 q = alloc(13);
        bool ok;
        assembly ("memory-safe") {
            mstore(q, 0x40)
            mstore(add(q, 0x20), 0x40)
            mstore(add(q, 0x40), 0x40)
            mstore(add(q, 0x60), hi)
            mstore(add(q, 0x80), lo)
            mstore(add(q, 0xa0), e1)
            mstore(add(q, 0xc0), e0)
            mstore(add(q, 0xe0), P1)
            mstore(add(q, 0x100), P0)
            ok := staticcall(gas(), 0x05, q, 0x120, q, 0x40)
            hi := mload(q)
            lo := mload(add(q, 0x20))
        }
        // A failed modexp precompile call aborts the whole verification; there is no partial result to keep.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(ok, "Fp: modexp");
        fromInt(z, hi, lo);
    }

    /// @dev z = x^-1 (zero for zero), x^(p - 2).
    function inv(uint256 z, uint256 x) internal view {
        pow(z, x, P1, P0 - 2);
    }

    /// @dev The sign of x (RFC 9380 sgn0): the parity of its integer value.
    function sgn0(uint256 x) internal pure returns (uint256) {
        (, uint256 lo) = toInt(x);
        return lo & 1;
    }
}

/// @title Fp2
/// @dev Fp2 = Fp[u] / (u^2 + 1). An element is four words: c0 (hi, lo) then c1 (hi, lo), each in Montgomery form.
/// Pointer conventions as in `Fp`.
library Fp2 {
    /// @dev Lazy schoolbook product: c0 = a c - b d + 4 p^2 and c1 = a d + b c are summed unreduced (below 8 p^2)
    /// and reduced once each. Inputs may be unreduced, below 2p (`addU`); the output is reduced.
    function mul(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_mul
            let mm, h, l, c, m
            let t2, t1, t0
            t0 := mload(add(x, 0x60))
            h := mload(add(y, 0x60))
            mm := mulmod(t0, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            t0 := mul(t0, h)
            h := sub(sub(mm, t0), lt(mm, t0))
            l := mload(add(x, 0x60))
            m := mload(add(y, 0x40))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(h, l)
            t2 := add(m, lt(t1, h))
            l := mload(add(x, 0x40))
            m := mload(add(y, 0x60))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, m), add(lt(t1, l), mul(mload(add(x, 0x40)), mload(add(y, 0x40)))))
            c := lt(0x9afe47b4f9c6dd0c58b0ce0d8844f3f5f3b5ac75d8e0baac9aa8000071c638e4, t0)
            t0 := sub(0x9afe47b4f9c6dd0c58b0ce0d8844f3f5f3b5ac75d8e0baac9aa8000071c638e4, t0)
            mm := or(
                lt(0x4298b3f45b7729bbd4c524cc25e3bc0475a18672186171eca4ba16a1c2468125, t1),
                and(eq(0x4298b3f45b7729bbd4c524cc25e3bc0475a18672186171eca4ba16a1c2468125, t1), c)
            )
            t1 := sub(sub(0x4298b3f45b7729bbd4c524cc25e3bc0475a18672186171eca4ba16a1c2468125, t1), c)
            t2 := sub(sub(0xa90de92e30d7f1d2f49e3aa88bc97a78b72439439c11ad19b967924d27a2f41, t2), mm)
            l := mload(add(x, 0x20))
            h := mload(add(y, 0x20))
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t0 := add(t0, l)
            h := add(h, lt(t0, l))
            t1 := add(t1, h)
            t2 := add(t2, lt(t1, h))
            l := mload(add(x, 0x20))
            h := mload(y)
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, h), lt(t1, l))
            l := mload(x)
            h := mload(add(y, 0x20))
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, h), lt(t1, l))
            t2 := add(t2, mul(mload(x), mload(y)))
            m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            c := iszero(iszero(t0))
            t1 := add(t1, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            c := add(c, lt(t1, l))
            t2 := add(add(t2, h), c)
            m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            c := iszero(iszero(t1))
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t2, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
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
            mstore(0x00, t2)
            mstore(0x20, t1)
            t0 := mload(add(x, 0x20))
            h := mload(add(y, 0x60))
            mm := mulmod(t0, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            t0 := mul(t0, h)
            h := sub(sub(mm, t0), lt(mm, t0))
            l := mload(add(x, 0x20))
            m := mload(add(y, 0x40))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(h, l)
            t2 := add(m, lt(t1, h))
            l := mload(x)
            m := mload(add(y, 0x60))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, m), add(lt(t1, l), mul(mload(x), mload(add(y, 0x40)))))
            l := mload(add(x, 0x60))
            h := mload(add(y, 0x20))
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t0 := add(t0, l)
            h := add(h, lt(t0, l))
            t1 := add(t1, h)
            t2 := add(t2, lt(t1, h))
            l := mload(add(x, 0x60))
            h := mload(y)
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, h), lt(t1, l))
            l := mload(add(x, 0x40))
            h := mload(add(y, 0x20))
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, h), lt(t1, l))
            t2 := add(t2, mul(mload(add(x, 0x40)), mload(y)))
            m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            c := iszero(iszero(t0))
            t1 := add(t1, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            c := add(c, lt(t1, l))
            t2 := add(add(t2, h), c)
            m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            c := iszero(iszero(t1))
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t2, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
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
            mstore(add(z, 0x40), t2)
            mstore(add(z, 0x60), t1)
            mstore(z, mload(0x00))
            mstore(add(z, 0x20), mload(0x20))
            // @end
        }
    }

    /// @dev (a + b u)^2 = (a + b)(a - b) + 2 a b u, with a + b and a - b + 2p left unreduced (below 4p). The input
    /// may be unreduced, below 2p (`addU`); the output is reduced.
    function sqr(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_sqr
            let mm, h, l, c, m
            let t2, t1, t0
            {
                let q := mload(0x40)
                let a0 := mload(add(x, 0x20))
                let b0 := mload(add(x, 0x60))
                let s0 := add(a0, b0)
                mstore(add(q, 0x20), s0)
                mstore(q, add(add(mload(x), mload(add(x, 0x40))), lt(s0, a0)))
                s0 := add(a0, 0xc8ee9709e70a257ece61a541ed61ec483d57fffd62a7ffff73fdffffffff5556)
                let d1 := add(add(mload(x), 0x340223d472ffcd3496374f6c869759ae), lt(s0, a0))
                mstore(add(q, 0x40), sub(sub(d1, mload(add(x, 0x40))), lt(s0, b0)))
                mstore(add(q, 0x60), sub(s0, b0))
                mstore(add(q, 0xa0), shl(1, a0))
                mstore(add(q, 0x80), or(shl(1, mload(x)), shr(255, a0)))
            }
            t0 := mload(add(mload(0x40), 0x20))
            h := mload(add(mload(0x40), 0x60))
            mm := mulmod(t0, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            t0 := mul(t0, h)
            h := sub(sub(mm, t0), lt(mm, t0))
            l := mload(add(mload(0x40), 0x20))
            m := mload(add(mload(0x40), 0x40))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(h, l)
            t2 := add(m, lt(t1, h))
            l := mload(mload(0x40))
            m := mload(add(mload(0x40), 0x60))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, m), add(lt(t1, l), mul(mload(mload(0x40)), mload(add(mload(0x40), 0x40)))))
            m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            c := iszero(iszero(t0))
            t1 := add(t1, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            c := add(c, lt(t1, l))
            t2 := add(add(t2, h), c)
            m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            c := iszero(iszero(t1))
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t2, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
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
            mstore(0x00, t2)
            mstore(0x20, t1)
            t0 := mload(add(mload(0x40), 0xa0))
            h := mload(add(x, 0x60))
            mm := mulmod(t0, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            t0 := mul(t0, h)
            h := sub(sub(mm, t0), lt(mm, t0))
            l := mload(add(mload(0x40), 0xa0))
            m := mload(add(x, 0x40))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(h, l)
            t2 := add(m, lt(t1, h))
            l := mload(add(mload(0x40), 0x80))
            m := mload(add(x, 0x60))
            mm := mulmod(l, m, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, m)
            m := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            t2 := add(add(t2, m), add(lt(t1, l), mul(mload(add(mload(0x40), 0x80)), mload(add(x, 0x40)))))
            m := mul(t0, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            c := iszero(iszero(t0))
            t1 := add(t1, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t1, l)
            c := add(c, lt(t1, l))
            t2 := add(add(t2, h), c)
            m := mul(t1, 0x19ecca0e8eb2db4c16ef2ef0c8e30b48286adb92d9d113e889f3fffcfffcfffd)
            c := iszero(iszero(t1))
            l := m
            h := 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            l := mul(l, h)
            h := sub(sub(mm, l), lt(mm, l))
            t1 := add(t2, c)
            c := lt(t1, c)
            t1 := add(t1, h)
            c := add(c, lt(t1, h))
            l := m
            h := 0x1a0111ea397fe69a4b1ba7b6434bacd7
            mm := mulmod(l, h, 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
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
            mstore(add(z, 0x40), t2)
            mstore(add(z, 0x60), t1)
            mstore(z, mload(0x00))
            mstore(add(z, 0x20), mload(0x20))
            // @end
        }
    }

    function add(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_add
            {
                let x1 := mload(x)
                let x0 := mload(add(x, 0x20))
                let y1 := mload(y)
                let y0 := mload(add(y, 0x20))
                let r1, r0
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
                mstore(z, r1)
                mstore(add(z, 0x20), r0)
            }
            {
                let x1 := mload(add(x, 0x40))
                let x0 := mload(add(x, 0x60))
                let y1 := mload(add(y, 0x40))
                let y0 := mload(add(y, 0x60))
                let r1, r0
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
                mstore(add(z, 0x40), r1)
                mstore(add(z, 0x60), r0)
            }
            // @end
        }
    }

    /// @dev z = x + y left unreduced (below 2p per coefficient, for x, y < p). Only `mul` and `sqr` take it.
    function addU(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_addu
            {
                let s0 := add(mload(add(x, 0x20)), mload(add(y, 0x20)))
                mstore(add(z, 0x20), s0)
                mstore(z, add(add(mload(x), mload(y)), lt(s0, mload(add(y, 0x20)))))
            }
            {
                let s0 := add(mload(add(x, 0x60)), mload(add(y, 0x60)))
                mstore(add(z, 0x60), s0)
                mstore(add(z, 0x40), add(add(mload(add(x, 0x40)), mload(add(y, 0x40))), lt(s0, mload(add(y, 0x60)))))
            }
            // @end
        }
    }

    function sub(uint256 z, uint256 x, uint256 y) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_sub
            {
                let x1 := mload(x)
                let x0 := mload(add(x, 0x20))
                let y1 := mload(y)
                let y0 := mload(add(y, 0x20))
                let r1, r0
                r0 := sub(x0, y0)
                r1 := sub(sub(x1, y1), lt(x0, y0))
                if or(lt(x1, y1), and(eq(x1, y1), lt(x0, y0))) {
                    let s := add(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    r1 := add(add(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7), lt(s, r0))
                    r0 := s
                }
                mstore(z, r1)
                mstore(add(z, 0x20), r0)
            }
            {
                let x1 := mload(add(x, 0x40))
                let x0 := mload(add(x, 0x60))
                let y1 := mload(add(y, 0x40))
                let y0 := mload(add(y, 0x60))
                let r1, r0
                r0 := sub(x0, y0)
                r1 := sub(sub(x1, y1), lt(x0, y0))
                if or(lt(x1, y1), and(eq(x1, y1), lt(x0, y0))) {
                    let s := add(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                    r1 := add(add(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7), lt(s, r0))
                    r0 := s
                }
                mstore(add(z, 0x40), r1)
                mstore(add(z, 0x60), r0)
            }
            // @end
        }
    }

    function neg(uint256 z, uint256 x) internal pure {
        Fp.neg(z, x);
        Fp.neg(z + 0x40, x + 0x40);
    }

    function dbl(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_dbl
            {
                let x1 := mload(x)
                let x0 := mload(add(x, 0x20))
                let r1, r0
                r0 := add(x0, x0)
                r1 := add(add(x1, x1), lt(r0, x0))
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
                mstore(z, r1)
                mstore(add(z, 0x20), r0)
            }
            {
                let x1 := mload(add(x, 0x40))
                let x0 := mload(add(x, 0x60))
                let r1, r0
                r0 := add(x0, x0)
                r1 := add(add(x1, x1), lt(r0, x0))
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
                mstore(add(z, 0x40), r1)
                mstore(add(z, 0x60), r0)
            }
            // @end
        }
    }

    /// @dev z = 3 x.
    function triple(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_triple
            {
                let x1 := mload(x)
                let x0 := mload(add(x, 0x20))
                let r1, r0
                r0 := add(x0, x0)
                r1 := add(add(x1, x1), lt(r0, x0))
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
                r0 := add(r0, x0)
                r1 := add(add(r1, x1), lt(r0, x0))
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
                mstore(z, r1)
                mstore(add(z, 0x20), r0)
            }
            {
                let x1 := mload(add(x, 0x40))
                let x0 := mload(add(x, 0x60))
                let r1, r0
                r0 := add(x0, x0)
                r1 := add(add(x1, x1), lt(r0, x0))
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
                r0 := add(r0, x0)
                r1 := add(add(r1, x1), lt(r0, x0))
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
                mstore(add(z, 0x40), r1)
                mstore(add(z, 0x60), r0)
            }
            // @end
        }
    }

    function conj(uint256 z, uint256 x) internal pure {
        Fp.copy(z, x);
        Fp.neg(z + 0x40, x + 0x40);
    }

    /// @dev z = x (1 + u) = (a - b) + (a + b) u, the Fp6 non-residue.
    function mulNR(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            // @gen fp2_mulnr
            let a1 := mload(x)
            let a0 := mload(add(x, 0x20))
            let b1 := mload(add(x, 0x40))
            let b0 := mload(add(x, 0x60))
            let r1, r0
            r0 := sub(a0, b0)
            r1 := sub(sub(a1, b1), lt(a0, b0))
            if or(lt(a1, b1), and(eq(a1, b1), lt(a0, b0))) {
                let s := add(r0, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab)
                r1 := add(add(r1, 0x1a0111ea397fe69a4b1ba7b6434bacd7), lt(s, r0))
                r0 := s
            }
            mstore(z, r1)
            mstore(add(z, 0x20), r0)
            r0 := add(a0, b0)
            r1 := add(add(a1, b1), lt(r0, b0))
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
            mstore(add(z, 0x40), r1)
            mstore(add(z, 0x60), r0)
            // @end
        }
    }

    /// @dev z = x f for f in Fp.
    function mulFp(uint256 z, uint256 x, uint256 f) internal pure {
        Fp.mul(z, x, f);
        Fp.mul(z + 0x40, x + 0x40, f);
    }

    function copy(uint256 z, uint256 x) internal pure {
        assembly ("memory-safe") {
            mstore(z, mload(x))
            mstore(add(z, 0x20), mload(add(x, 0x20)))
            mstore(add(z, 0x40), mload(add(x, 0x40)))
            mstore(add(z, 0x60), mload(add(x, 0x60)))
        }
    }

    function setZero(uint256 z) internal pure {
        assembly ("memory-safe") {
            mstore(z, 0)
            mstore(add(z, 0x20), 0)
            mstore(add(z, 0x40), 0)
            mstore(add(z, 0x60), 0)
        }
    }

    function setOne(uint256 z) internal pure {
        Fp.setOne(z);
        Fp.setZero(z + 0x40);
    }

    function isZero(uint256 x) internal pure returns (bool) {
        return Fp.isZero(x) && Fp.isZero(x + 0x40);
    }

    function eq(uint256 x, uint256 y) internal pure returns (bool) {
        return Fp.eq(x, y) && Fp.eq(x + 0x40, y + 0x40);
    }

    /// @dev z = x^-1 = conj(x) / (a^2 + b^2).
    function inv(uint256 z, uint256 x) internal view {
        uint256 t = Fp.alloc(4);
        Fp.sqr(t, x);
        Fp.sqr(t + 0x40, x + 0x40);
        Fp.add(t, t, t + 0x40);
        Fp.inv(t, t);
        Fp.mul(z, x, t);
        Fp.mul(z + 0x40, x + 0x40, t);
        Fp.neg(z + 0x40, z + 0x40);
    }
}
