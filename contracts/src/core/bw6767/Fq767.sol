// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../bytes/Codec.sol";

import "../math/Math.sol";
import "../math/ModExp.sol";

/// @dev BW6-767 base field (767 bits). Value = a * 2^512 + b * 2^256 + c, always reduced.
struct Fq {
    uint256 a;
    uint256 b;
    uint256 c;
}

/// @title Fq767
/// @dev Functions return new values and never mutate their arguments. Inputs must be reduced (< p).
library Fq767 {
    uint256 internal constant P_A = 0x51e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19;
    uint256 internal constant P_B = 0x665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d9;
    uint256 internal constant P_C = 0x7cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e7;

    function p() internal pure returns (Fq memory) {
        return Fq(P_A, P_B, P_C);
    }

    function zero() internal pure returns (Fq memory) {
        return Fq(0, 0, 0);
    }

    function one() internal pure returns (Fq memory) {
        return Fq(0, 0, 1);
    }

    function fromUint(uint256 x) internal pure returns (Fq memory) {
        return Fq(0, 0, x);
    }

    function isZero(Fq memory x) internal pure returns (bool) {
        return x.a == 0 && x.b == 0 && x.c == 0;
    }

    function eq(Fq memory x, Fq memory y) internal pure returns (bool) {
        return x.a == y.a && x.b == y.b && x.c == y.c;
    }

    function lt(Fq memory x, Fq memory y) internal pure returns (bool) {
        if (x.a != y.a) return x.a < y.a;
        if (x.b != y.b) return x.b < y.b;
        return x.c < y.c;
    }

    function isReduced(Fq memory x) internal pure returns (bool) {
        return lt(x, p());
    }

    /// @dev Both operands < p < 2^767, so the raw sum fits in three words; p is subtracted once if it is reached.
    function add(Fq memory x, Fq memory y) internal pure returns (Fq memory z) {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            let xb := mload(add(x, 0x20))
            let c := add(mload(add(x, 0x40)), mload(add(y, 0x40)))
            let k := lt(c, mload(add(x, 0x40)))
            let b := add(xb, mload(add(y, 0x20)))
            let k2 := lt(b, xb)
            b := add(b, k)
            k2 := or(k2, lt(b, k))
            let a := add(add(mload(x), mload(y)), k2)
            if or(gt(a, P_A), and(eq(a, P_A), or(gt(b, P_B), and(eq(b, P_B), iszero(lt(c, P_C)))))) {
                let br := lt(c, P_C)
                c := sub(c, P_C)
                let br2 := or(lt(b, P_B), and(eq(b, P_B), br))
                b := sub(sub(b, P_B), br)
                a := sub(sub(a, P_A), br2)
            }
            mstore(z, a)
            mstore(add(z, 0x20), b)
            mstore(add(z, 0x40), c)
        }
    }

    /// @dev x - y over three words; on a borrow, p is added back (the top word wraps, the result is < p).
    function sub(Fq memory x, Fq memory y) internal pure returns (Fq memory z) {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            let xc := mload(add(x, 0x40))
            let yc := mload(add(y, 0x40))
            let xb := mload(add(x, 0x20))
            let yb := mload(add(y, 0x20))
            let xa := mload(x)
            let ya := mload(y)
            let c := sub(xc, yc)
            let br := lt(xc, yc)
            let b := sub(sub(xb, yb), br)
            let br2 := or(lt(xb, yb), and(eq(xb, yb), br))
            let a := sub(sub(xa, ya), br2)
            if or(lt(xa, ya), and(eq(xa, ya), br2)) {
                let c2 := add(c, P_C)
                let k := lt(c2, c)
                let b2 := add(b, P_B)
                let k2 := lt(b2, b)
                b2 := add(b2, k)
                k2 := or(k2, lt(b2, k))
                a := add(add(a, P_A), k2)
                b := b2
                c := c2
            }
            mstore(z, a)
            mstore(add(z, 0x20), b)
            mstore(add(z, 0x40), c)
        }
    }

    function neg(Fq memory x) internal pure returns (Fq memory) {
        if (isZero(x)) return x;
        return _rawSub(p(), x);
    }

    function double(Fq memory x) internal pure returns (Fq memory) {
        return add(x, x);
    }

    /// @dev x * k for a constant k < 2^256, by double-and-add from the top bit. Each step leaves a value below 2p, so
    /// one conditional subtraction of p reduces it.
    function mulSmall(Fq memory x, uint256 k) internal pure returns (Fq memory z) {
        z = Fq(0, 0, 0);
        if (k == 0) return z;
        assembly ("memory-safe") {
            let a := mload(x)
            let b := mload(add(x, 0x20))
            let c := mload(add(x, 0x40))
            // i: the index of k's top bit.
            let i := 0
            for {} shr(add(i, 1), k) {} { i := add(i, 1) }
            for {} i {} {
                i := sub(i, 1)
                // Doubling by shifts: a < 2^255, since p < 2^767.
                a := or(shl(1, a), shr(255, b))
                b := or(shl(1, b), shr(255, c))
                c := shl(1, c)
                if or(gt(a, P_A), and(eq(a, P_A), or(gt(b, P_B), and(eq(b, P_B), iszero(lt(c, P_C)))))) {
                    let br := lt(c, P_C)
                    c := sub(c, P_C)
                    let br2 := or(lt(b, P_B), and(eq(b, P_B), br))
                    b := sub(sub(b, P_B), br)
                    a := sub(sub(a, P_A), br2)
                }
                if and(shr(i, k), 1) {
                    let s := add(c, mload(add(x, 0x40)))
                    let cy := lt(s, c)
                    c := s
                    s := add(b, mload(add(x, 0x20)))
                    let cy2 := lt(s, b)
                    b := add(s, cy)
                    cy2 := or(cy2, lt(b, cy))
                    a := add(add(a, mload(x)), cy2)
                    if or(gt(a, P_A), and(eq(a, P_A), or(gt(b, P_B), and(eq(b, P_B), iszero(lt(c, P_C)))))) {
                        let br := lt(c, P_C)
                        c := sub(c, P_C)
                        let br2 := or(lt(b, P_B), and(eq(b, P_B), br))
                        b := sub(sub(b, P_B), br)
                        a := sub(sub(a, P_A), br2)
                    }
                }
            }
            mstore(z, a)
            mstore(add(z, 0x20), b)
            mstore(add(z, 0x40), c)
        }
    }

    /// @dev 3x3-word product (6 words), reduced by one modexp call. The product is built as the modexp base in scratch
    /// memory past the free pointer, which is never moved.
    function mul(Fq memory x, Fq memory y) internal view returns (Fq memory z) {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            // Product scanning: each column of the product is summed in (r0, r1, r2), r0 is stored as a word of the modexp
            // base, and the sum shifts down a word. Per product u v = mm' 2^256 + lo, with mm' from mulmod(u, v, 2^256 - 1).
            let x0 := mload(add(x, 0x40))
            let x1 := mload(add(x, 0x20))
            let x2 := mload(x)
            let y0 := mload(add(y, 0x40))
            let y1 := mload(add(y, 0x20))
            y := mload(y)
            let q := mload(0x40)
            let lo := mul(x0, y0)
            let mm := mulmod(x0, y0, not(0))
            mstore(add(q, 0x100), lo)
            let r0 := sub(sub(mm, lo), lt(mm, lo))
            let r1
            let r2
            lo := mul(x0, y1)
            mm := mulmod(x0, y1, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            // Yul `let` without a value is zero: the column sums start at zero by design.
            // forge-lint: disable-next-line(uninitialized-local)
            r1 := add(r1, mm)
            // Yul `let` without a value is zero: the column sums start at zero by design.
            // forge-lint: disable-next-line(uninitialized-local)
            r2 := add(r2, lt(r1, mm))
            lo := mul(x1, y0)
            mm := mulmod(x1, y0, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(q, 0xe0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            lo := mul(x0, y)
            mm := mulmod(x0, y, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            lo := mul(x1, y1)
            mm := mulmod(x1, y1, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            lo := mul(x2, y0)
            mm := mulmod(x2, y0, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(q, 0xc0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            lo := mul(x1, y)
            mm := mulmod(x1, y, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            lo := mul(x2, y1)
            mm := mulmod(x2, y1, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(q, 0xa0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            lo := mul(x2, y)
            mm := mulmod(x2, y, not(0))
            r0 := add(r0, lo)
            mm := add(sub(sub(mm, lo), lt(mm, lo)), lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(q, 0x80), r0)
            mstore(add(q, 0x60), r1)
            mstore(q, 192)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 96)
            mstore8(add(q, 0x120), 1)
            mstore(add(q, 0x121), P_A)
            mstore(add(q, 0x141), P_B)
            mstore(add(q, 0x161), P_C)
            // A failed modexp precompile call aborts the whole verification; there is no partial result to keep.
            // forge-lint: disable-next-line(require-revert-in-loop)
            if iszero(staticcall(gas(), 0x05, q, 0x181, z, 0x60)) { revert(0, 0) }
        }
    }

    /// @dev a b + c d with one reduction, as in `dot3`.
    function dot2(Fq memory a, Fq memory b, Fq memory c, Fq memory d) internal view returns (Fq memory z) {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            // Product scanning: column k of the sum is added into (r0, r1, r2), r0 is stored as word k of the modexp base
            // (at q + 0x100 - 32 k, big-endian), and the accumulator shifts down a word. Per product u v = hi * 2^256 + lo,
            // with hi from mulmod(u, v, 2^256 - 1); hi <= 2^256 - 2, so hi + carry does not overflow.
            let r0 := 0
            let r1 := 0
            let r2 := 0
            let u
            let v
            let mm
            let lo
            u := mload(add(a, 0x40))
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0x100), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x40))
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(a, 0x20))
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xe0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x40))
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(a, 0x20))
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(a)
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xc0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x20))
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(a)
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xa0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(a)
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0x80), r0)
            mstore(add(mload(0x40), 0x60), r1)
            let q := mload(0x40)
            mstore(q, 192)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 96)
            mstore8(add(q, 0x120), 1)
            mstore(add(q, 0x121), P_A)
            mstore(add(q, 0x141), P_B)
            mstore(add(q, 0x161), P_C)
            if iszero(staticcall(gas(), 0x05, q, 0x181, z, 0x60)) { revert(0, 0) }
        }
    }

    /// @dev a b + c d + e f with one reduction: the products are summed unreduced (3 p^2 < 2^1536, so six words
    /// still hold the sum) and reduced by one modexp call, laid out as in `mul`.
    function dot3(Fq memory a, Fq memory b, Fq memory c, Fq memory d, Fq memory e, Fq memory f)
        internal
        view
        returns (Fq memory z)
    {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            // Product scanning, as in `dot2`.
            let r0 := 0
            let r1 := 0
            let r2 := 0
            let u
            let v
            let mm
            let lo
            u := mload(add(a, 0x40))
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x40))
            v := mload(add(f, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0x100), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x40))
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(a, 0x20))
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x40))
            v := mload(add(f, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x20))
            v := mload(add(f, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xe0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x40))
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(a, 0x20))
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(a)
            v := mload(add(b, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x40))
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(add(d, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x40))
            v := mload(f)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x20))
            v := mload(add(f, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(e)
            v := mload(add(f, 0x40))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xc0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(add(a, 0x20))
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(a)
            v := mload(add(b, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(c, 0x20))
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(add(d, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(add(e, 0x20))
            v := mload(f)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(e)
            v := mload(add(f, 0x20))
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0xa0), r0)
            r0 := r1
            r1 := r2
            r2 := 0
            u := mload(a)
            v := mload(b)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(c)
            v := mload(d)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            u := mload(e)
            v := mload(f)
            mm := mulmod(u, v, not(0))
            lo := mul(u, v)
            mm := sub(sub(mm, lo), lt(mm, lo))
            r0 := add(r0, lo)
            mm := add(mm, lt(r0, lo))
            r1 := add(r1, mm)
            r2 := add(r2, lt(r1, mm))
            mstore(add(mload(0x40), 0x80), r0)
            mstore(add(mload(0x40), 0x60), r1)
            let q := mload(0x40)
            mstore(q, 192)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 96)
            mstore8(add(q, 0x120), 1)
            mstore(add(q, 0x121), P_A)
            mstore(add(q, 0x141), P_B)
            mstore(add(q, 0x161), P_C)
            // A failed modexp precompile call aborts the whole verification; there is no partial result to keep.
            // forge-lint: disable-next-line(require-revert-in-loop)
            if iszero(staticcall(gas(), 0x05, q, 0x181, z, 0x60)) { revert(0, 0) }
        }
    }

    /// @dev x^2 by one modexp call with exponent 2.
    function square(Fq memory x) internal view returns (Fq memory z) {
        z = Fq(0, 0, 0);
        assembly ("memory-safe") {
            let q := mload(0x40)
            mstore(q, 96)
            mstore(add(q, 0x20), 1)
            mstore(add(q, 0x40), 96)
            mcopy(add(q, 0x60), x, 0x60)
            mstore8(add(q, 0xc0), 2)
            mstore(add(q, 0xc1), P_A)
            mstore(add(q, 0xe1), P_B)
            mstore(add(q, 0x101), P_C)
            // A failed modexp precompile call aborts the whole verification; there is no partial result to keep.
            // forge-lint: disable-next-line(require-revert-in-loop)
            if iszero(staticcall(gas(), 0x05, q, 0x121, z, 0x60)) { revert(0, 0) }
        }
    }

    function pow(Fq memory base, uint256 e) internal view returns (Fq memory) {
        return _fromWords(ModExp.modexp(abi.encodePacked(base.a, base.b, base.c), abi.encodePacked(e), _pBytes()));
    }

    /// @dev a^(p-2). Reverts on zero.
    function inverse(Fq memory x) internal view returns (Fq memory) {
        // Inverting zero is a bug in the caller's input; abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(!isZero(x), "Fq767: inverse of zero");
        return
            _fromWords(ModExp.modexp(abi.encodePacked(x.a, x.b, x.c), abi.encodePacked(P_A, P_B, P_C - 2), _pBytes()));
    }

    /// @dev 96 big-endian bytes; rejects values >= p.
    function fromBe96(bytes memory b) internal pure returns (Fq memory z) {
        require(b.length == 96, "Fq767: len96");
        return fromBe96At(b, 0);
    }

    /// @dev `fromBe96` of the 96 bytes at `off`.
    function fromBe96At(bytes memory b, uint256 off) internal pure returns (Fq memory z) {
        z = wordsAt(b, off);
        require(isReduced(z), "Fq767: not reduced");
    }

    /// @dev `fromBe96` that reports a wrong length or an unreduced value instead of reverting.
    function tryFromBe96(bytes memory b) internal pure returns (bool ok, Fq memory z) {
        if (b.length != 96) return (false, z);
        z = wordsAt(b, 0);
        ok = isReduced(z);
    }

    function toBe96(Fq memory x) internal pure returns (bytes memory) {
        return abi.encodePacked(x.a, x.b, x.c);
    }

    /// @dev Requires x >= y.
    function _rawSub(Fq memory x, Fq memory y) private pure returns (Fq memory) {
        (uint256 br, uint256 c) = Math.sbb(x.c, y.c, 0);
        uint256 b;
        (br, b) = Math.sbb(x.b, y.b, br);
        return Fq(x.a - y.a - br, b, c);
    }

    function _pBytes() private pure returns (bytes memory) {
        return abi.encodePacked(P_A, P_B, P_C);
    }

    function _fromWords(bytes memory b) private pure returns (Fq memory) {
        (uint256 a, uint256 bb, uint256 c) = abi.decode(b, (uint256, uint256, uint256));
        return Fq(a, bb, c);
    }

    /// @dev The 96 big-endian bytes at `off`, read in place and not checked to be below p.
    function wordsAt(bytes memory b, uint256 off) internal pure returns (Fq memory) {
        return Fq(Codec.wordAt(b, off), Codec.wordAt(b, off + 32), Codec.wordAt(b, off + 64));
    }
}
