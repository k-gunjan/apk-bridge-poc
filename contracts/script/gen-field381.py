#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes the straight-line assembly of the hot BLS12-381 field functions into src/passethub/bls12381/Field381.sol.

Solidity's legacy code generator does not inline Yul functions, and each call costs tens of gas, so the products
and Montgomery reductions are expanded here as macros. Each generated body sits between a pair of marker comments,
`// @gen <name>` and `// @end`, and is replaced in place.

Usage, from contracts/: python3 -I script/gen-field381.py
"""
import re
import sys

P = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
M = (1 << 256) - 1
P1, P0 = hex(P >> 256), hex(P & M)
NP = hex((-pow(P, -1, 1 << 256)) % (1 << 256))
# 4 p^2: the offset for c0 = a c - b d, so that Fp2.mul takes inputs below 2p (unreduced sums).
PP = 4 * P * P
PP2, PP1, PP0 = hex(PP >> 512), hex((PP >> 256) & M), hex(PP & M)
P2 = 2 * P
P2_1, P2_0 = hex(P2 >> 256), hex(P2 & M)
I = " " * 12

# Temporaries: mm (mulmod), h, l, c, m. Every macro returns a list of lines.
ONES = "0x" + "f" * 64

def wmul(hi, lo, u, v):
    """u v = hi 2^256 + lo. Each operand is loaded once, into lo and hi, which must not be u or v."""
    return [f"{lo} := {u}", f"{hi} := {v}", f"mm := mulmod({lo}, {hi}, {ONES})", f"{lo} := mul({lo}, {hi})",
            f"{hi} := sub(sub(mm, {lo}), lt(mm, {lo}))"]

def mul22(t2, t1, t0, a1, a0, b1, b0):
    """(a1, a0)(b1, b0) for a, b < 2^382: three words. Uses h, m, l."""
    return (wmul("h", t0, a0, b0) + wmul("m", "l", a0, b1)
            + [f"{t1} := add(h, l)", f"{t2} := add(m, lt({t1}, h))"]
            + wmul("m", "l", a1, b0)
            + [f"{t1} := add({t1}, l)", f"{t2} := add(add({t2}, m), add(lt({t1}, l), mul({a1}, {b1})))"])

def redc(r1, r0, t2, t1, t0):
    """Montgomery reduction of (t2, t1, t0) < 2^766 into (r1, r0) < p; t1 and t2 are clobbered."""
    out = [f"m := mul({t0}, {NP})"] + wmul("h", "l", "m", P0)
    out += [f"c := iszero(iszero({t0}))", f"{t1} := add({t1}, c)", f"c := lt({t1}, c)",
            f"{t1} := add({t1}, h)", f"c := add(c, lt({t1}, h))"]
    out += wmul("h", "l", "m", P1)
    out += [f"{t1} := add({t1}, l)", f"c := add(c, lt({t1}, l))", f"{t2} := add(add({t2}, h), c)"]
    out += [f"m := mul({t1}, {NP})", f"c := iszero(iszero({t1}))"] + wmul("h", "l", "m", P0)
    out += [f"{r0} := add({t2}, c)", f"c := lt({r0}, c)", f"{r0} := add({r0}, h)", f"c := add(c, lt({r0}, h))"]
    out += wmul("h", "l", "m", P1)
    out += [f"{r0} := add({r0}, l)", f"c := add(c, lt({r0}, l))", f"{r1} := add(h, c)"]
    out += [f"if or(gt({r1}, {P1}), and(eq({r1}, {P1}), iszero(lt({r0}, {P0})))) {{",
            f"    {r1} := sub(sub({r1}, {P1}), lt({r0}, {P0}))", f"    {r0} := sub({r0}, {P0})", "}"]
    return out

def add33(s2, s1, s0, t2, t1, t0):
    """(s2, s1, s0) += (t2, t1, t0), sums below 2^766. Uses c."""
    return [f"{s0} := add({s0}, {t0})", f"c := lt({s0}, {t0})", f"{s1} := add({s1}, c)", f"c := lt({s1}, c)",
            f"{s1} := add({s1}, {t1})", f"c := add(c, lt({s1}, {t1}))", f"{s2} := add(add({s2}, {t2}), c)"]

def negpp(t2, t1, t0):
    """(t2, t1, t0) := 4 p^2 - t, for t < 4 p^2. Uses c, mm."""
    return [f"c := lt({PP0}, {t0})", f"{t0} := sub({PP0}, {t0})",
            f"mm := or(lt({PP1}, {t1}), and(eq({PP1}, {t1}), c))", f"{t1} := sub(sub({PP1}, {t1}), c)",
            f"{t2} := sub(sub({PP2}, {t2}), mm)"]

def mac22(t2, t1, t0, a1, a0, b1, b0):
    """(t2, t1, t0) += (a1, a0)(b1, b0), for a, b < 2^382 and a sum below 2^766. Uses mm, h, l, c."""
    out = wmul("h", "l", a0, b0)
    out += [f"{t0} := add({t0}, l)", "h := add(h, lt({t0}, l))".replace("{t0}", t0),
            f"{t1} := add({t1}, h)", f"{t2} := add({t2}, lt({t1}, h))"]
    for u, v in ((a0, b1), (a1, b0)):
        out += wmul("h", "l", u, v)
        out += [f"{t1} := add({t1}, l)", f"{t2} := add(add({t2}, h), lt({t1}, l))"]
    out += [f"{t2} := add({t2}, mul({a1}, {b1}))"]
    return out

def ld(ptr, off):
    return f"mload({ptr})" if off == 0 else f"mload(add({ptr}, 0x{off:x}))"

TEMPS = "let mm, h, l, c, m"

def fp_mul():
    out = [TEMPS, "let t2, t1, t0"]
    out += mul22("t2", "t1", "t0", ld("x", 0), ld("x", 0x20), ld("y", 0), ld("y", 0x20))
    out += redc("t2", "t1", "t2", "t1", "t0")
    out += ["mstore(z, t2)", "mstore(add(z, 0x20), t1)"]
    return out

def fp2_mul():
    """c0 = a c + (4 p^2 - b d), c1 = a d + b c, each below 8 p^2 and reduced once; the inputs may be unreduced, below
    2p. c0 waits in the scratch words: z may be x or y."""
    out = [TEMPS, "let t2, t1, t0"]
    out += mul22("t2", "t1", "t0", ld("x", 0x40), ld("x", 0x60), ld("y", 0x40), ld("y", 0x60))
    out += negpp("t2", "t1", "t0")
    out += mac22("t2", "t1", "t0", ld("x", 0), ld("x", 0x20), ld("y", 0), ld("y", 0x20))
    out += redc("t2", "t1", "t2", "t1", "t0")
    out += ["mstore(0x00, t2)", "mstore(0x20, t1)"]
    out += mul22("t2", "t1", "t0", ld("x", 0), ld("x", 0x20), ld("y", 0x40), ld("y", 0x60))
    out += mac22("t2", "t1", "t0", ld("x", 0x40), ld("x", 0x60), ld("y", 0), ld("y", 0x20))
    out += redc("t2", "t1", "t2", "t1", "t0")
    out += ["mstore(add(z, 0x40), t2)", "mstore(add(z, 0x60), t1)", "mstore(z, mload(0x00))",
            "mstore(add(z, 0x20), mload(0x20))"]
    return out

def fp2_sqr():
    """(a + b u)^2 = (a + b)(a + 2p - b) + 2 a b u, the factors left unreduced (below 4p, products below 16 p^2); the
    input may be unreduced, below 2p. The factors are staged in scratch memory past the free pointer, q, to keep the
    stack shallow."""
    q = "mload(0x40)"
    out = [TEMPS, "let t2, t1, t0"]
    out += ["{", "    let q := mload(0x40)", "    let a0 := mload(add(x, 0x20))", "    let b0 := mload(add(x, 0x60))",
            "    let s0 := add(a0, b0)", "    mstore(add(q, 0x20), s0)",
            "    mstore(q, add(add(mload(x), mload(add(x, 0x40))), lt(s0, a0)))",
            f"    s0 := add(a0, {P2_0})", f"    let d1 := add(add(mload(x), {P2_1}), lt(s0, a0))",
            "    mstore(add(q, 0x40), sub(sub(d1, mload(add(x, 0x40))), lt(s0, b0)))",
            "    mstore(add(q, 0x60), sub(s0, b0))",
            "    mstore(add(q, 0xa0), shl(1, a0))", "    mstore(add(q, 0x80), or(shl(1, mload(x)), shr(255, a0)))", "}"]
    out += mul22("t2", "t1", "t0", ld(q, 0), ld(q, 0x20), ld(q, 0x40), ld(q, 0x60))
    out += redc("t2", "t1", "t2", "t1", "t0")
    out += ["mstore(0x00, t2)", "mstore(0x20, t1)"]
    out += mul22("t2", "t1", "t0", ld(q, 0x80), ld(q, 0xa0), ld("x", 0x40), ld("x", 0x60))
    out += redc("t2", "t1", "t2", "t1", "t0")
    out += ["mstore(add(z, 0x40), t2)", "mstore(add(z, 0x60), t1)", "mstore(z, mload(0x00))",
            "mstore(add(z, 0x20), mload(0x20))"]
    return out

def addp(r1, r0, x1, x0, y1, y0):
    """(r1, r0) = x + y mod p for x, y < p (the sum fits two words)."""
    # The carry compares with y0, so r may alias x.
    return [f"{r0} := add({x0}, {y0})", f"{r1} := add(add({x1}, {y1}), lt({r0}, {y0}))",
            f"if or(gt({r1}, {P1}), and(eq({r1}, {P1}), iszero(lt({r0}, {P0})))) {{",
            f"    {r1} := sub(sub({r1}, {P1}), lt({r0}, {P0}))", f"    {r0} := sub({r0}, {P0})", "}"]

def subp(r1, r0, x1, x0, y1, y0):
    """(r1, r0) = x - y mod p for x, y < p; p is added back on a borrow (the high word wraps)."""
    return [f"{r0} := sub({x0}, {y0})", f"{r1} := sub(sub({x1}, {y1}), lt({x0}, {y0}))",
            f"if or(lt({x1}, {y1}), and(eq({x1}, {y1}), lt({x0}, {y0}))) {{",
            f"    let s := add({r0}, {P0})", f"    {r1} := add(add({r1}, {P1}), lt(s, {r0}))", f"    {r0} := s", "}"]

def lin2(op):
    """Fp2 z = x op y, coefficient by coefficient."""
    out = []
    for k in (0, 0x40):
        out += ["{", f"    let x1 := {ld('x', k)}", f"    let x0 := {ld('x', k + 0x20)}",
                f"    let y1 := {ld('y', k)}", f"    let y0 := {ld('y', k + 0x20)}", "    let r1, r0"]
        out += ["    " + l for l in op("r1", "r0", "x1", "x0", "y1", "y0")]
        out += [f"    mstore({'z' if k == 0 else f'add(z, 0x{k:x})'}, r1)", f"    mstore(add(z, 0x{k + 0x20:x}), r0)", "}"]
    return out

def fp2_add(): return lin2(addp)
def fp2_sub(): return lin2(subp)

def fp2_addu():
    """Fp2 z = x + y without reduction: for x, y < p the sum is below 2p, an input of mul or sqr only."""
    out = []
    for k in (0, 0x40):
        out += ["{", f"    let s0 := add({ld('x', k + 0x20)}, {ld('y', k + 0x20)})",
                f"    mstore(add(z, 0x{k + 0x20:x}), s0)",
                f"    mstore({'z' if k == 0 else f'add(z, 0x{k:x})'}, add(add({ld('x', k)}, {ld('y', k)}), lt(s0, {ld('y', k + 0x20)})))", "}"]
    return out

def fp2_dbl():
    out = []
    for k in (0, 0x40):
        out += ["{", f"    let x1 := {ld('x', k)}", f"    let x0 := {ld('x', k + 0x20)}", "    let r1, r0"]
        out += ["    " + l for l in addp("r1", "r0", "x1", "x0", "x1", "x0")]
        out += [f"    mstore({'z' if k == 0 else f'add(z, 0x{k:x})'}, r1)", f"    mstore(add(z, 0x{k + 0x20:x}), r0)", "}"]
    return out

def fp2_triple():
    out = []
    for k in (0, 0x40):
        out += ["{", f"    let x1 := {ld('x', k)}", f"    let x0 := {ld('x', k + 0x20)}", "    let r1, r0"]
        out += ["    " + l for l in addp("r1", "r0", "x1", "x0", "x1", "x0")]
        out += ["    " + l for l in addp("r1", "r0", "r1", "r0", "x1", "x0")]
        out += [f"    mstore({'z' if k == 0 else f'add(z, 0x{k:x})'}, r1)", f"    mstore(add(z, 0x{k + 0x20:x}), r0)", "}"]
    return out

def fp2_mulnr():
    """x (1 + u) = (a - b) + (a + b) u."""
    out = ["let a1 := mload(x)", "let a0 := mload(add(x, 0x20))", "let b1 := mload(add(x, 0x40))",
           "let b0 := mload(add(x, 0x60))", "let r1, r0"]
    out += subp("r1", "r0", "a1", "a0", "b1", "b0") + ["mstore(z, r1)", "mstore(add(z, 0x20), r0)"]
    out += addp("r1", "r0", "a1", "a0", "b1", "b0") + ["mstore(add(z, 0x40), r1)", "mstore(add(z, 0x60), r0)"]
    return out

def fp_addn():
    """n Fp sums z[i] = x[i] + y[i], in a loop."""
    out = ["for { let i := 0 } lt(i, n) { i := add(i, 1) } {", "    let o := shl(6, i)",
           "    let x1 := mload(add(x, o))", "    let x0 := mload(add(add(x, o), 0x20))",
           "    let y1 := mload(add(y, o))", "    let y0 := mload(add(add(y, o), 0x20))", "    let r1, r0"]
    out += ["    " + l for l in addp("r1", "r0", "x1", "x0", "y1", "y0")]
    out += ["    mstore(add(z, o), r1)", "    mstore(add(add(z, o), 0x20), r0)", "}"]
    return out

def fp_subn():
    out = ["for { let i := 0 } lt(i, n) { i := add(i, 1) } {", "    let o := shl(6, i)",
           "    let x1 := mload(add(x, o))", "    let x0 := mload(add(add(x, o), 0x20))",
           "    let y1 := mload(add(y, o))", "    let y0 := mload(add(add(y, o), 0x20))", "    let r1, r0"]
    out += ["    " + l for l in subp("r1", "r0", "x1", "x0", "y1", "y0")]
    out += ["    mstore(add(z, o), r1)", "    mstore(add(add(z, o), 0x20), r0)", "}"]
    return out

BODIES = {"fp_mul": fp_mul, "fp2_mul": fp2_mul, "fp2_sqr": fp2_sqr, "fp2_add": fp2_add, "fp2_addu": fp2_addu, "fp2_sub": fp2_sub,
          "fp2_dbl": fp2_dbl, "fp2_triple": fp2_triple, "fp2_mulnr": fp2_mulnr, "fp_addn": fp_addn, "fp_subn": fp_subn}

def main():
    f = "src/passethub/bls12381/Field381.sol"
    s = open(f).read()
    for name, gen in BODIES.items():
        pat = re.compile(r"(// @gen " + name + r"\n)(.*?)( *// @end)", re.S)
        body = "".join(I + line + "\n" for line in gen())
        s, n = pat.subn(lambda mt: mt.group(1) + body + mt.group(3), s)
        if n != 1:
            sys.exit(f"marker for {name} found {n} times")
    open(f, "w").write(s)

if __name__ == "__main__":
    main()
