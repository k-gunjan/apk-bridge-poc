#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes src/core/bw6767/Kernel767.sol, the straight-line assembly behind the BW6-767 msm and pairing.

Each kernel function is a short program over named memory slots, built from four instructions:

  sq(d, x)      d = x^2          one modexp call with exponent 2
  sa(d, x, y)   d = (x + y)^2    the sum is left unreduced
  ss(d, x, y)   d = (x - y)^2    as x - y + 2p, unreduced
  lin(d, {..})  d = a small-integer combination of slots, reduced once

Squaring through modexp costs about a quarter of a multiplication, so products are written with squares:
4xy = (x + y)^2 - (x - y)^2 and 2xy = (x + y)^2 - x^2 - y^2. The factors 2 and 4 are absorbed by projective scaling, or
folded into the coefficients of the next `lin`.

Slot values are "weakly reduced": below p + 2^586, so zero may appear as 0 or as p. modexp outputs are below p.

`lin` works on four 192-bit limbs, read with unaligned loads. The 64 spare bits of a word hold the sums without carries,
and signed limbs hold the subtractions. A load of limb i also has the low 64 bits of limb i + 1 in its spare bits. They are
not masked off: the same combination of them is in the low bits of the sum for limb i + 1, and is subtracted from the sum
(mod 2^256). Above limb 3 are the 8 bytes before the slot, which must be zero: `enter` and `alloc` clear them, and nothing
writes there but zeros. `red` then subtracts a multiple of p chosen from the top limb.

Usage, from contracts/: python3 -I script/gen-kernel767.py
"""
import re
import sys

P = 0x51e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d97cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e7
OUT = "src/core/bw6767/Kernel767.sol"

BASE = 0x2000          # start of the workspace
TB = BASE + 0x60       # modexp base, 96 bytes; the exponent byte and p follow it
# Constants kept in memory: an mload costs 3 gas more than a PUSH32 but is 29 bytes shorter, and at low optimizer runs
# the compiler replaces the PUSH32 by a codecopy.
P2_AT = BASE + 0x160     # 2p, three words, low first
L_AT = P2_AT + 0x60      # p as four 192-bit limbs, low first
TOP_AT = L_AT + 0x80    # the offset and the divisor of `red`
SLOT0 = TOP_AT + 0x80
STRIDE = 0x80          # a slot is 96 bytes; `red` also writes zeros to the 8 bytes before it
IN_LEN = 0x121

M256 = (1 << 256) - 1
M192 = (1 << 192) - 1
W = [(P >> (256 * i)) & M256 for i in range(3)]
W2 = [((2 * P) >> (256 * i)) & M256 for i in range(3)]
L = [(P >> (192 * i)) & M192 for i in range(4)]
K = 128                # multiples of p added before the division in `red`
TOP_K = ((K * P) >> 576) - 1
assert 2 * P < 1 << 768 and 3 * P + (1 << 590) < 1 << 768

P2 = [f"mload({hex(P2_AT + 32 * i)})" for i in range(3)]
PL = [f"mload({hex(L_AT + 32 * i)})" for i in range(4)]
slots = {}


def slot(name):
    if name not in slots:
        slots[name] = SLOT0 + STRIDE * len(slots)
    return slots[name]


# The persistent slots come first and in this order: the Solidity code copies runs of them.
for n in ("X Y Z QX QY F0 F1 F2 F3 F4 F5 G0 G1 G2 G3 G4 G5 RX RY RZ BX BY PX PY PXX PYY L0 L2 L3").split():
    slot(n)

TMP = 60
COLD_TABLES = True     # the programs that build the msm tables


def t(i):
    assert i < TMP
    return f"t{i}"


for i in range(TMP):
    slot(t(i))
END = SLOT0 + STRIDE * len(slots)


class Prog:
    def __init__(self, name, doc, cold=False):
        """`cold`: written as Solidity calls of the instructions instead of straight-line assembly, which is smaller but
        costs more gas. For programs that run rarely. (A Yul function would not do: the optimizer inlines it.)"""
        self.name, self.doc, self.lines, self.uses_red, self.cold = name, doc, [], False, cold
        self.args = ""

    def call(self, d):
        self.lines.append(f"ok := and(ok, staticcall(gas(), 5, {hex(BASE)}, {hex(IN_LEN)}, {hex(slot(d))}, 0x60))")

    def sq(self, d, x):
        if self.cold:
            return self.lines.append(f"_sq({hex(slot(d))}, {hex(slot(x))});")
        self.lines.append(f"mcopy({hex(TB)}, {hex(slot(x))}, 0x60)")
        self.call(d)

    def sa(self, d, x, y):
        a, b = slot(x), slot(y)
        if self.cold:
            return self.lines.append(f"_sa({hex(slot(d))}, {hex(a)}, {hex(b)});")
        self.lines += [
            f"c := mload({hex(a + 64)})",
            f"s := add(c, mload({hex(b + 64)}))",
            f"mstore({hex(TB + 64)}, s)",
            "k := lt(s, c)",
            f"c := mload({hex(a + 32)})",
            f"s := add(c, mload({hex(b + 32)}))",
            "c := lt(s, c)",
            "s := add(s, k)",
            f"mstore({hex(TB + 32)}, s)",
            f"mstore({hex(TB)}, add(add(mload({hex(a)}), mload({hex(b)})), or(c, lt(s, k))))",
        ]
        self.call(d)

    def sah(self, d, y):
        """`sa` with the operand on the stack, put there by `hold`."""
        if self.cold:
            return self.sa(d, self.held, y)
        b = slot(y)
        self.lines += [
            f"s := add(x0, mload({hex(b + 64)}))",
            f"mstore({hex(TB + 64)}, s)",
            "k := lt(s, x0)",
            f"s := add(x1, mload({hex(b + 32)}))",
            "c := lt(s, x1)",
            "s := add(s, k)",
            f"mstore({hex(TB + 32)}, s)",
            f"mstore({hex(TB)}, add(add(x2, mload({hex(b)})), or(c, lt(s, k))))",
        ]
        self.call(d)

    def hold(self, x):
        self.held = x
        if self.cold:
            return
        a = slot(x)
        self.lines += [f"x{i} := mload({hex(a + 64 - 32 * i)})" for i in range(3)]

    def ss(self, d, x, y):
        a, b = slot(x), slot(y)
        if self.cold:
            return self.lines.append(f"_ss({hex(slot(d))}, {hex(a)}, {hex(b)});")
        self.lines += [
            # x + 2p - y: per word, a carry from the addition and a borrow from the subtraction.
            f"s := mload({hex(a + 64)})",
            f"c := mload({hex(b + 64)})",
            "k := lt(s, c)",
            "s := sub(s, c)",
            f"c := add(s, {P2[0]})",
            f"mstore({hex(TB + 64)}, c)",
            # k = carry - borrow, in {-1, 0, 1}
            f"k := sub(lt(c, s), k)",
            f"s := mload({hex(a + 32)})",
            f"c := mload({hex(b + 32)})",
            "h := lt(s, c)",
            "s := sub(s, c)",
            f"c := add(s, {P2[1]})",
            "h := sub(lt(c, s), h)",
            "s := add(c, k)",
            # k = -1 borrows when c = 0, k = 1 carries when c = 2^256 - 1
            "h := add(h, sub(and(sgt(k, 0), iszero(s)), and(slt(k, 0), iszero(c))))",
            f"mstore({hex(TB + 32)}, s)",
            f"mstore({hex(TB)}, add(sub(add(mload({hex(a)}), {P2[2]}), mload({hex(b)})), h))",
        ]
        self.call(d)

    def lin(self, d, terms):
        terms = {x: c for x, c in terms.items() if c}
        pos = sum(c for c in terms.values() if c > 0)
        neg = -sum(c for c in terms.values() if c < 0)
        assert neg < K and pos < 256, (self.name, d, pos, neg)
        groups = {}
        for x, c in terms.items():
            groups.setdefault(abs(c), []).append((x, c > 0))
        # Within a coefficient's group: positive slots first; then the group is added to the rest.
        code = []
        for i, off in ((0, 64), (1, 40), (2, 16), (3, -8)):
            def ld(x):
                return f"mload({hex(slot(x) + off)})"
            expr = None
            for c, g in sorted(groups.items()):
                g = sorted(g, key=lambda v: not v[1])
                sign = g[0][1]
                e = ld(g[0][0])
                for x, s in g[1:]:
                    e = f"add({e}, {ld(x)})" if s == sign else f"sub({e}, {ld(x)})"
                if c != 1:
                    e = f"mul({e}, {hex(c)})"
                if expr is None:
                    expr = e if sign else f"sub(0, {e})"
                else:
                    expr = f"add({expr}, {e})" if sign else f"sub({expr}, {e})"
            code.append(f"l{i} := {expr}")
        if self.cold:
            self.lines += ['assembly ("memory-safe") {']
            self.lines += ["    " + x for x in code] + ["}", f"_red({hex(slot(d))}, l0, l1, l2, l3);"]
        else:
            self.lines += code + [f"red({hex(slot(d))}, l0, l1, l2, l3)"]
        self.uses_red = True

    def mul4(self, i, x, y):
        """Leaves the pieces of 4xy in t(i), t(i+1): 4xy = t(i) - t(i+1). Returns the coefficients."""
        self.sa(t(i), x, y)
        self.ss(t(i + 1), x, y)
        return {t(i): 1, t(i + 1): -1}

    def emit(self):
        text = "\n".join(self.lines)
        if self.cold:
            mut = "view" if re.search(r"_s[qas]\(", text) else "pure"
            body = (["uint256 l0;", "uint256 l1;", "uint256 l2;", "uint256 l3;"] if self.uses_red else []) + self.lines
            return (f"    /// @dev {self.doc}\n    function {self.name}() internal {mut} {{\n"
                    + "".join(f"        {x}\n" for x in body) + "    }\n")
        body = []
        if self.uses_red:
            body += RED + ["let l0, l1, l2, l3"]
        pure = "staticcall" not in text
        if not pure:
            body += ["let ok := 1"]
        if "c := " in text:
            body += ["let c, s, k"]
        if "h := " in text:
            body += ["let h"]
        if "x0 := " in text:
            body += ["let x0, x1, x2"]
        body += self.lines + ([] if pure else ["if iszero(ok) { revert(0, 0) }"])
        return (f"    /// @dev {self.doc}\n    function {self.name}({self.args}) internal {'pure' if pure else 'view'} {{\n"
                "        assembly (\"memory-safe\") {\n" + "".join(f"            {x}\n" for x in body)
                + "        }\n    }\n")


RED = [
    "// As `_red`.",
    "function red(d, l0, l1, l2, l3) {",
    "    l0 := sub(l0, shl(192, l1))",
    "    l1 := sub(l1, shl(192, l2))",
    "    l2 := sub(l2, shl(192, l3))",
    f"    let q := sub(div(add(add(l3, sar(192, l2)), mload({hex(TOP_AT)})), mload({hex(TOP_AT + 32)})), {K})",
    f"    l0 := sub(l0, mul(q, {PL[0]}))",
    f"    l1 := add(sub(l1, mul(q, {PL[1]})), sar(192, l0))",
    f"    l2 := add(sub(l2, mul(q, {PL[2]})), sar(192, l1))",
    "    mstore(add(d, 64), l0)",
    "    mstore(add(d, 40), l1)",
    "    mstore(add(d, 16), l2)",
    f"    mstore(sub(d, 8), add(sub(l3, mul(q, {PL[3]})), sar(192, l2)))",
    "}",
]


def instr_fn(name, instr, doc):
    """A Solidity function for one instruction, on slots given by address."""
    p = Prog("", "")
    instr(p, "Z", "X") if name == "_sq" else instr(p, "Z", "X", "QX")
    code = p.lines
    for off in (64, 32, 0):
        for v, n in (("x", "X"), ("y", "QX")):
            code = [c.replace(f"mload({hex(slot(n) + off)})", f"mload(add({v}, {off}))" if off else f"mload({v})")
                    for c in code]
    text = "\n".join(code)
    code = [c.replace(f"{hex(slot('Z'))}, 0x60)", "d, 0x60)").replace(f", {hex(slot('X'))}, 0x60)", ", x, 0x60)")
            for c in code]
    pre = ["let ok := 1"] + (["let c, s, k"] if "c := " in text else []) + (["let h"] if "h := " in text else [])
    args = "uint256 d, uint256 x" + ("" if name == "_sq" else ", uint256 y")
    return (f"    /// @dev {doc}\n    function {name}({args}) private view {{\n        assembly (\"memory-safe\") {{\n"
            + "".join(f"            {c}\n" for c in pre + code + ["if iszero(ok) { revert(0, 0) }"])
            + "        }\n    }\n")


def red_fn():
    body = RED[2:-1]
    return ("    /// @dev Stores l0 + l1 2^192 + l2 2^384 + l3 2^576 (signed limbs, above -128 p; the first three with the low\n"
            "    /// 64 bits of the next one, not yet subtracted, in their high bits) minus a multiple of p, weakly reduced.\n"
            "    /// q is rounded down, so the result is not negative. Each store's high bytes are overwritten by the next one.\n"
            "    function _red(uint256 d, uint256 l0, uint256 l1, uint256 l2, uint256 l3) private pure {\n"
            "        assembly (\"memory-safe\") {\n" + "".join(f"        {x}\n" for x in body) + "        }\n    }\n")


def comb(*parts):
    """Sum of (factor, coefficients) pairs."""
    out = {}
    for f, d in parts:
        for x, c in d.items():
            out[x] = out.get(x, 0) + f * c
    return out


def jac_dbl():
    p = Prog("jacDouble", "(X, Y, Z) doubled, for a = 0: the usual formulas scaled by (4, 8, 2).")
    A, B, C, T, S, M, N, Z2 = (t(i) for i in range(8))
    p.sq(A, "X")
    p.sq(B, "Y")
    p.sq(C, B)
    p.sa(T, "X", B)
    p.lin(S, {T: 2, A: -2, C: -2})          # 4 X Y^2
    p.lin(M, {A: 3})
    p.sq(N, M)
    p.sq(Z2, "Z")
    p.sa(T, "Y", "Z")
    p.lin("Z", {T: 2, B: -2, Z2: -2})       # 2 (2 Y Z)
    p.lin("X", {N: 4, S: -8})
    p.lin(S, {S: 3, N: -1})                 # S - X3
    v = p.mul4(8, M, S)
    p.lin("Y", comb((2, v), (1, {C: -64})))  # 8 (M (S - X3) - 8 C)
    return p


def jac_add():
    """(X, Y, Z) += (x2, y2), with QX = x2 / 4 and QY = y2 / 16. In two halves: the caller looks at H and s between."""
    a = Prog("jacAddBegin", "H = x2 Z^2 - X and s = y2 Z^3 - Y, with QX = x2 / 4 and QY = y2 / 16.")
    ZZ, C, H, S = (t(i) for i in range(4))
    a.sq(ZZ, "Z")
    a.lin(H, comb((1, a.mul4(8, "QX", ZZ)), (1, {"X": -1})))
    a.lin(C, a.mul4(8, "Z", ZZ))
    a.lin(S, comb((1, a.mul4(8, "QY", C)), (1, {"Y": -1})))
    b = Prog("jacAddEnd", "The rest of the mixed addition, for H not zero: madd-2007-bl scaled by (4, 8, 2).")
    HH, J, V, S2, WW = (t(i) for i in range(4, 9))
    b.sq(HH, H)
    b.lin(J, b.mul4(10, H, HH))
    b.lin(V, b.mul4(10, "X", HH))
    b.sq(S2, S)
    b.lin(WW, {J: 1, V: 3, S2: -4})          # V - X3
    b.lin("X", {S2: 16, J: -4, V: -8})
    u = b.mul4(10, S, WW)
    v = b.mul4(12, "Y", J)
    b.lin("Y", comb((4, u), (-4, v)))
    b.sa(t(10), "Z", H)
    b.lin("Z", {t(10): 2, ZZ: -2, HH: -2})
    return [a, b]


def F(i):
    return f"F{i}"


def G(i):
    return f"G{i}"


def wrap(i):
    return (i % 6, 3 if i >= 6 else 1)       # v^6 = 3


def fq6_sqr():
    p = Prog("fq6Square", "F = F^2.")
    n = 6
    pairs = {}
    for i in range(6):
        p.sq(t(i), F(i))
    for i in range(6):
        if i < 3:
            p.hold(F(i))
        for j in range(i + 1, 6):
            pairs[i, j] = t(n)
            if i < 3:
                p.sah(t(n), F(j))
            else:
                p.sa(t(n), F(i), F(j))
            n += 1
    out = [{} for _ in range(6)]
    for i in range(6):
        k, w = wrap(2 * i)
        out[k] = comb((1, out[k]), (w, {t(i): 1}))
    for (i, j), s in pairs.items():
        k, w = wrap(i + j)
        out[k] = comb((1, out[k]), (w, {s: 1, t(i): -1, t(j): -1}))
    for k in range(6):
        p.lin(F(k), out[k])
    return p


def fq6_mul():
    p = Prog("fq6Mul", "F = 2 F G.")
    for i in range(6):
        p.sq(t(i), F(i))
        p.sq(t(6 + i), G(i))
    n = 12
    out = [{} for _ in range(6)]
    for i in range(6):
        p.hold(F(i))
        for j in range(6):
            p.sah(t(n), G(j))
            k, w = wrap(i + j)
            out[k][t(n)] = w
            n += 1
    # N_k = sum of w (F_i^2 + G_j^2) over the products of column k; N_k = N_(k+1) + 2 (F_(k+1)^2 + G_(k+1)^2)
    N = t(48)
    p.lin(N, {t(i): 1 for i in range(12)})
    for k in range(5, -1, -1):
        p.lin(F(k), comb((1, out[k]), (1, {N: -1})))
        if k:
            p.lin(N, {N: 1, t(k): 2, t(6 + k): 2})
    return p


def fq6_line():
    p = Prog("fq6Line", "F = 4 F (1 + w x v^2 + u y v^3), for w || u, 96 bytes each, at `line`, and the slots x, y, x^2, y^2 at `pt`.")
    p.args = "uint256 line, uint256 pt"
    p.lines += [f"mcopy({hex(slot('L2'))}, line, 0x60)", f"mcopy({hex(slot('L3'))}, add(line, 0x60), 0x60)",
                f"mcopy({hex(slot('PX'))}, pt, {hex(4 * STRIDE)})"]
    C2, C3, T = t(0), t(1), t(2)
    for c, l, x, xx in ((C2, "L2", "PX", "PXX"), (C3, "L3", "PY", "PYY")):
        p.sq(T, l)
        p.sa(t(3), l, x)
        p.lin(c, {t(3): 1, T: -1, xx: -1})   # 2 l x
    sq = {}
    n = 4
    for x in (C2, C3) + tuple(F(i) for i in range(6)):
        sq[x] = t(n)
        p.sq(t(n), x)
        n += 1
    out = [{F(k): 4} for k in range(6)]
    for j, c in ((2, C2), (3, C3)):
        p.hold(c)
        for i in range(6):
            p.sah(t(n), F(i))
            k, w = wrap(i + j)
            out[k] = comb((1, out[k]), (w, {t(n): 1, sq[F(i)]: -1, sq[c]: -1}))
            n += 1
    for k in range(6):
        p.lin(F(k), out[k])
    return p


def fq6_cyc():
    """As Fq6Lib.cyclotomicSquare: over Fq2 = Fq[w]/(w^2 - 3), g0 = (F0, F3), g1 = (F1, F4), g2 = (F2, F5)."""
    p = Prog("fq6CyclotomicSquare", "F = F^2, for F in the cyclotomic subgroup.")
    for i in range(6):
        p.sq(t(i), F(i))
    for i in range(3):
        p.sa(t(6 + i), F(i), F(i + 3))
    re = [{t(i): 1, t(i + 3): 3} for i in range(3)]
    im = [{t(6 + i): 1, t(i): -1, t(i + 3): -1} for i in range(3)]
    p.lin("F0", comb((3, re[0]), (-2, {"F0": 1})))
    p.lin("F2", comb((3, re[1]), (-2, {"F2": 1})))
    p.lin("F4", comb((3, re[2]), (-2, {"F4": 1})))
    p.lin("F1", comb((9, im[2]), (2, {"F1": 1})))
    p.lin("F3", comb((3, im[0]), (2, {"F3": 1})))
    p.lin("F5", comb((3, im[1]), (2, {"F5": 1})))
    return p


def fq6_conj():
    p = Prog("fq6Conjugate", "F = F^(q^3).", True)
    for i in (1, 3, 5):
        p.lin(F(i), {F(i): -1})
    return p


def g2_dbl():
    """The projective doubling for b = 3, scaled by 4, and the line."""
    p = Prog("g2Double", "R = 2 R and the tangent line L0 + L2 x v^2 + L3 y v^3, up to a factor in Fq.")
    A, B, C, H, M, N, E, E2, GG, G2 = (t(i) for i in range(10))
    p.sq(A, "RX")
    p.sq(B, "RY")
    p.sq(C, "RZ")
    p.sa(t(10), "RY", "RZ")
    p.lin(H, {t(10): 1, B: -1, C: -1})       # 2 y z
    p.sa(t(10), "RX", "RY")
    p.lin(M, {t(10): 1, A: -1, B: -1})       # 2 x y
    p.lin(N, {B: 1, C: -27})
    p.lin(E, {C: 9})
    p.sq(E2, E)
    p.lin(GG, {B: 1, C: 27})
    p.sq(G2, GG)
    p.lin("RX", p.mul4(10, M, N))
    p.lin("RY", {G2: 4, E2: -48})
    p.lin("RZ", comb((4, p.mul4(10, B, H))))
    p.lin("L0", {C: 9, B: -1})
    p.lin("L2", {A: 3})
    p.lin("L3", {H: -1})
    return p


def g2_add():
    """The mixed addition step with q = 4 (BX, BY); the new R is scaled by 16 and the line by 4."""
    p = Prog("g2Add", "R = R + q for BX = q.x / 4 and BY = q.y / 4, and the line through them as in `g2Double`.", True)
    TH, LA, D, E, GG, KK, H, I = (t(i) for i in range(8))
    p.lin(TH, comb((1, {"RY": 1}), (-1, p.mul4(10, "BY", "RZ"))))
    p.lin(LA, comb((1, {"RX": 1}), (-1, p.mul4(10, "BX", "RZ"))))
    u = p.mul4(10, TH, "BX")
    v = p.mul4(12, LA, "BY")
    p.lin("L0", comb((4, u), (-4, v)))
    p.lin("L2", {TH: -4})
    p.lin("L3", {LA: 4})
    p.sq(D, LA)
    p.sq(KK, TH)
    p.lin(E, p.mul4(10, LA, D))
    p.lin(GG, p.mul4(10, "RX", D))
    p.lin(H, comb((1, {E: 1, GG: -2}), (1, p.mul4(10, "RZ", KK))))
    p.lin(I, {GG: 1, H: -1})
    u = p.mul4(10, TH, I)
    v = p.mul4(12, E, "RY")
    p.lin("RY", comb((1, u), (-1, v)))
    p.lin("RX", p.mul4(10, LA, H))
    p.lin("RZ", p.mul4(10, "RZ", E))
    return p


def set_y():
    p = Prog("setYTwiceQY", "Y = 2 QY.", True)
    p.lin("Y", {"QY": 2})
    return p


def jac_dblu():
    """Co-Z doubling. S = 16 X Y^2 and 64 Y^4 are also the rescaled point, so they are kept."""
    p = Prog("coZDouble", "B = 2 B, and R.x, R.y = the old B over the same Z, for Z(old B) = 1: that Z is 4 RZ.", COLD_TABLES)
    A, B, C, M, N, D, DD, T, X3 = (t(i) for i in range(9))
    p.sq(A, "BX")
    p.sq(B, "BY")
    p.sq(C, B)
    p.lin("RX", comb((4, p.mul4(10, "BX", B))))
    p.lin(M, {A: 3})
    p.sq(N, M)
    p.lin(X3, {N: 4, "RX": -2})
    p.lin(D, {"RX": 1, X3: -1})
    p.sa(T, M, D)
    p.sq(DD, D)
    p.lin("RZ", {"BY": 1})
    p.lin("BY", {T: 1, N: -1, DD: -1, C: -64})   # 2 M D - 64 C
    p.lin("BX", {X3: 1})
    p.lin("RY", {C: 64})
    return p


def jac_zaddu():
    """Co-Z addition, scaled by (16, 64, 4)."""
    p = Prog("coZAdd", "R = R + B and B rescaled, for R and B over the same Z: the new Z is 4 RZ times the old one.", COLD_TABLES)
    H, C, W1, W2, S, S2, T, X3 = (t(i) for i in range(8))
    p.lin(H, {"BX": 1, "RX": -1})
    p.sq(C, H)
    p.lin(W1, comb((4, p.mul4(10, "BX", C))))
    p.lin(W2, comb((4, p.mul4(10, "RX", C))))
    p.lin(S, {"BY": 1, "RY": -1})
    p.sq(S2, S)
    p.lin(X3, {S2: 16, W1: -1, W2: -1})
    p.lin(T, {W1: 1, W2: -1})
    p.lin("BY", p.mul4(10, "BY", T))         # 64 Y1 H^3
    p.lin(T, {W1: 1, X3: -1})
    p.lin("RY", comb((1, p.mul4(12, S, T)), (-1, {"BY": 1})))
    p.lin("RX", {X3: 1})
    p.lin("BX", {W1: 1})
    p.lin("RZ", {H: 1})
    return p


def table_scale():
    p = Prog("scaleQ", "QX = 16 QX s^2 and QY = 32 QY s^3 for s = G0: QX and QY of `jacAddBegin` over Z = 8 s.", COLD_TABLES)
    SS, SSS = t(0), t(1)
    p.sq(SS, "G0")
    p.lin(SSS, p.mul4(10, "G0", SS))
    p.lin("QX", comb((4, p.mul4(10, "QX", SS))))
    p.lin("QY", comb((2, p.mul4(10, "QY", SSS))))
    return p


def neg_y():
    p = Prog("negQY", "QY = -QY.")
    p.lin("QY", {"QY": -1})
    return p


def mul4_fn():
    """d = 4 x y on slots given by address."""
    p = Prog("", "", True)
    a, b = slot(t(10)), slot(t(11))
    p.lin("Z", {t(10): 1, t(11): -1})
    body = [f"_sa({hex(a)}, x, y);", f"_ss({hex(b)}, x, y);", "uint256 l0;", "uint256 l1;", "uint256 l2;", "uint256 l3;"]
    body += [x.replace(f"_red({hex(slot('Z'))},", "_red(d,") for x in p.lines]
    return ("    /// @dev d = 4 x y.\n    function mul4(uint256 d, uint256 x, uint256 y) internal view {\n"
            + "".join(f"        {x}\n" for x in body) + "    }\n")


HEAD = f'''// SPDX-License-Identifier: Apache-2.0
// Generated by script/gen-kernel767.py. Do not edit.
pragma solidity ^0.8.30;

import "./Fq767.sol";

/// @title Kernel767
/// @dev The hot BW6-767 operations, on operands at fixed memory addresses. A slot is the 96 big-endian bytes of a field
/// element, weakly reduced: below p + 2^586, so zero may appear as 0 or as p. Slots are 0x80 bytes apart.
/// The bytes between slots must be zero: slots outside the workspace come from `alloc`.
///
/// `enter` reserves the workspace. Call it once per call frame, before allocating much: it reverts if the free memory
/// pointer is already past the start of the workspace, which also stops a second `enter` in the same frame.
///
/// Fq6 is Fq[v] / (v^6 - 3): F0..F5 are the coefficients of v^0..v^5.
library Kernel767 {{
    uint256 internal constant BASE = {hex(BASE)};
    uint256 internal constant END = {hex(END)};
    uint256 internal constant STRIDE = {hex(STRIDE)};
'''

CONSTS = "\n".join([f"            mstore({hex(P2_AT + 32 * i)}, {hex(W2[i])})" for i in range(3)]
                   + [f"            mstore({hex(L_AT + 32 * i)}, {hex(L[i])})" for i in range(4)]
                   + [f"            mstore({hex(TOP_AT)}, {hex(TOP_K)})",
                      f"            mstore({hex(TOP_AT + 32)}, {hex(L[3] + 1)})"])
MISC = f'''
    /// @dev Reserves, clears and prepares the workspace: the modexp input (x^2 mod p, with only x to fill in) and the
    /// constants. Also checks that the modexp precompile is there: a call to an empty account succeeds with no output.
    function enter() internal view {{
        uint256 free;
        assembly ("memory-safe") {{
            free := mload(0x40)
        }}
        // Guards the fixed workspace against memory already in use; a violation is a bug, abort.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(free <= BASE, "Kernel767: workspace in use");
        bool ok;
        assembly ("memory-safe") {{
            mstore(0x40, {hex(END)})
            calldatacopy({hex(BASE)}, calldatasize(), {hex(END - BASE)})
            mstore({hex(BASE)}, 0x60)
            mstore({hex(BASE + 0x20)}, 1)
            mstore({hex(BASE + 0x40)}, 0x60)
            mstore({hex(TB)}, 0)
            mstore({hex(TB + 0x20)}, 0)
            mstore({hex(TB + 0x40)}, 3)
            mstore8({hex(TB + 0x60)}, 2)
            mstore({hex(TB + 0x61)}, {hex(W[2])})
            mstore({hex(TB + 0x81)}, {hex(W[1])})
            mstore({hex(TB + 0xa1)}, {hex(W[0])})
{CONSTS}
            ok := staticcall(gas(), 5, {hex(BASE)}, {hex(IN_LEN)}, {hex(SLOT0)}, 0x60)
            ok := and(ok, eq(returndatasize(), 0x60))
            ok := and(ok, eq(mload({hex(SLOT0 + 0x40)}), 9))
        }}
        require(ok, "Kernel767: no modexp");
    }}

    /// @dev Memory for `slots` slots, cleared: the programs need zeros between the slots, and copies carry them along.
    function alloc(uint256 slots) internal pure returns (uint256 to) {{
        assembly ("memory-safe") {{
            to := mload(0x40)
            let n := shl(7, slots)
            calldatacopy(to, calldatasize(), n)
            mstore(0x40, add(to, n))
        }}
    }}

    /// @dev Copies an element into a slot.
    function store(uint256 slot, Fq memory x) internal pure {{
        assembly ("memory-safe") {{
            mcopy(slot, x, 0x60)
        }}
    }}

    /// @dev Writes an element as `fq6Line` reads it from a line.
    function toTable(uint256 to, Fq memory x) internal pure {{
        store(to, x);
    }}

    function storeUint(uint256 slot, uint256 x) internal pure {{
        assembly ("memory-safe") {{
            mstore(slot, 0)
            mstore(add(slot, 0x20), 0)
            mstore(add(slot, 0x40), x)
        }}
    }}

    /// @dev A slot's value, fully reduced, in fresh memory.
    function load(uint256 slot) internal pure returns (Fq memory x) {{
        x = Fq(0, 0, 0);
        assembly ("memory-safe") {{
            let a := mload(slot)
            let b := mload(add(slot, 0x20))
            let c := mload(add(slot, 0x40))
            if or(gt(a, {hex(W[2])}), and(eq(a, {hex(W[2])}), or(gt(b, {hex(W[1])}), and(eq(b, {hex(W[1])}), iszero(lt(c, {hex(W[0])})))))) {{
                let k := lt(c, {hex(W[0])})
                c := sub(c, {hex(W[0])})
                let k2 := or(lt(b, {hex(W[1])}), and(eq(b, {hex(W[1])}), k))
                b := sub(sub(b, {hex(W[1])}), k)
                a := sub(sub(a, {hex(W[2])}), k2)
            }}
            mstore(x, a)
            mstore(add(x, 0x20), b)
            mstore(add(x, 0x40), c)
        }}
    }}

    /// @dev Copies `n` consecutive slots.
    function copy(uint256 to, uint256 from, uint256 n) internal pure {{
        assembly ("memory-safe") {{
            mcopy(to, from, shl(7, n))
        }}
    }}

    /// @dev True if the slot holds zero, as 0 or as p.
    function isZero(uint256 slot) internal pure returns (bool z) {{
        assembly ("memory-safe") {{
            let c := mload(add(slot, 0x40))
            // almost always false
            if or(iszero(c), eq(c, {hex(W[0])})) {{
                switch c
                case 0 {{ z := iszero(or(mload(slot), mload(add(slot, 0x20)))) }}
                default {{ z := and(eq(mload(slot), {hex(W[2])}), eq(mload(add(slot, 0x20)), {hex(W[1])})) }}
            }}
        }}
    }}

    /// @dev Halves `n` consecutive slots: x / 2, or (x + p) / 2 for an odd x.
    function halve(uint256 slot, uint256 n) internal pure {{
        assembly ("memory-safe") {{
            for {{ let e := add(slot, shl(7, n)) }} lt(slot, e) {{ slot := add(slot, {hex(STRIDE)}) }} {{
                let a := mload(slot)
                let b := mload(add(slot, 0x20))
                let c := mload(add(slot, 0x40))
                if and(c, 1) {{
                    c := add(c, {hex(W[0])})
                    let k := lt(c, {hex(W[0])})
                    b := add(b, {hex(W[1])})
                    let k2 := lt(b, {hex(W[1])})
                    b := add(b, k)
                    k2 := or(k2, lt(b, k))
                    a := add(add(a, {hex(W[2])}), k2)
                }}
                mstore(slot, shr(1, a))
                mstore(add(slot, 0x20), or(shr(1, b), shl(255, a)))
                mstore(add(slot, 0x40), or(shr(1, c), shl(255, b)))
            }}
        }}
    }}
'''

EXPORTED = ("X Y Z QX QY F0 G0 RX RZ BX BY PX L0").split()


def main():
    progs = [jac_dbl()] + jac_add() + [set_y(), neg_y(), jac_dblu(), jac_zaddu(), table_scale(), fq6_sqr(), fq6_mul(), fq6_line(), fq6_cyc(), fq6_conj(), g2_dbl(), g2_add()]
    consts = "".join(f"    uint256 internal constant {n} = {hex(slot(n))};\n" for n in EXPORTED)
    consts += f"    /// @dev H and s of `jacAddBegin`.\n    uint256 internal constant H = {hex(slot(t(2)))};\n"
    consts += f"    uint256 internal constant S = {hex(slot(t(3)))};\n"
    assert END == SLOT0 + STRIDE * len(slots), "a program used an undeclared slot"
    with open(OUT, "w") as f:
        f.write(HEAD + consts + MISC + "\n" + "\n".join(p.emit() for p in progs) + "\n"
                + instr_fn("_sq", Prog.sq, "d = x^2.") + "\n" + instr_fn("_sa", Prog.sa, "d = (x + y)^2.") + "\n"
                + instr_fn("_ss", Prog.ss, "d = (x - y)^2.") + "\n" + red_fn() + "\n" + mul4_fn() + "}\n")


if __name__ == "__main__":
    sys.exit(main())
