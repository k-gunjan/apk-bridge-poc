#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Writes src/hub/bw6767/, the BW6-767 libraries for chains where a precompile call is expensive, such as Passeo Asset Hub.

HubKernel767 has the interface of Kernel767 but computes with Montgomery multiplication (R = 2^768) instead of modexp: slots
hold x R mod p. The programs come from gen-kernel767.py, with products as products (its `mul4` and `sa` become one Montgomery
multiplication), except the Fq6 ones, which are written here with Karatsuba.

The other libraries are copies of src/core/bw6767/ with the names changed; so is most of test/hub/bw6767/. `--check` only
verifies that the files are up to date.

Usage, from contracts/: python3 -I script/gen-hub767.py [--check]
"""
import importlib.util
import os
import re
import sys

spec = importlib.util.spec_from_file_location("k", os.path.join("script", "gen-kernel767.py"))
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)
P, M256, W, slot, t, comb, F, G = k.P, k.M256, [hex(w) for w in k.W], k.slot, k.t, k.comb, k.F, k.G
NP = hex((-pow(P, -1, 1 << 256)) % (1 << 256))
R2 = pow(2, 1536, P)
R2W = [hex((R2 >> (256 * i)) & M256) for i in range(3)]
ONES = "0x" + "f" * 64


class Prog(k.Prog):
    """Every program is a list of Solidity calls and `lin` blocks."""

    def __init__(self, name, doc, cold=False):
        super().__init__(name, doc, True)

    def mul(self, d, x, y):
        self.lines.append(f"_mul({hex(slot(d))}, {hex(slot(x))}, {hex(slot(y))});")

    def sq(self, d, x):
        self.mul(d, x, x)

    def add(self, d, x, y):
        self.lines.append(f"_add({hex(slot(d))}, {hex(slot(x))}, {hex(slot(y))});")

    def sa(self, d, x, y):
        self.add(t(59), x, y)
        self.mul(d, t(59), t(59))

    def ss(self, d, x, y):
        raise AssertionError("ss")

    def mul4(self, i, x, y):
        self.mul(t(i), x, y)
        return {t(i): 4}

    def dot2(self, d, x, y, u, v):
        self.lines.append("_dot2(" + ", ".join(hex(slot(s)) for s in (d, x, y, u, v)) + ");")

    def emit(self):
        body = (["uint256 l0;", "uint256 l1;", "uint256 l2;", "uint256 l3;"] if self.uses_red else []) + self.lines
        return (f"    /// @dev {self.doc}\n    function {self.name}({self.args}) internal pure {{\n"
                + "".join(f"        {x}\n" for x in body) + "    }\n")


def fq3_mul(p, a, b, n):
    """The six products of a b, for slots a, b (reduced). Returns the coefficients of 1, w, w^2 (w^3 = 3) and the next free t."""
    v = [t(n + i) for i in range(6)]
    for i in range(3):
        p.mul(v[i], a[i], b[i])
    for x, (i, j) in zip(v[3:], ((0, 1), (0, 2), (1, 2))):
        p.add(t(57), a[i], a[j])
        p.add(t(58), b[i], b[j])
        p.mul(x, t(57), t(58))
    return [{v[0]: 1, v[5]: 3, v[1]: -3, v[2]: -3}, {v[3]: 1, v[0]: -1, v[1]: -1, v[2]: 3},
            {v[4]: 1, v[0]: -1, v[2]: -1, v[1]: 1}], n + 6


def by_w(c):
    return [comb((3, c[2])), c[0], c[1]]


def fq6_sqr():
    p = Prog("fq6Square", "F = F^2.")
    A, B = [F(0), F(2), F(4)], [F(1), F(3), F(5)]
    s, u = [t(i) for i in range(3)], [t(i) for i in range(3, 6)]
    for i in range(3):
        p.lin(s[i], {A[i]: 1, B[i]: 1})
        p.lin(u[i], {A[i]: 1, B[(i + 2) % 3]: 3 if i == 0 else 1})
    ab, n = fq3_mul(p, A, B, 6)
    q, n = fq3_mul(p, s, u, n)
    wab = by_w(ab)
    for i in range(3):
        p.lin(A[i], comb((1, q[i]), (-1, ab[i]), (-1, wab[i])))
        p.lin(B[i], comb((2, ab[i])))
    return p


def fq6_mul():
    p = Prog("fq6Mul", "F = 2 F G.")
    A, B = [F(0), F(2), F(4)], [F(1), F(3), F(5)]
    C, D = [G(0), G(2), G(4)], [G(1), G(3), G(5)]
    s, u = [t(i) for i in range(3)], [t(i) for i in range(3, 6)]
    for i in range(3):
        p.lin(s[i], {A[i]: 1, B[i]: 1})
        p.lin(u[i], {C[i]: 1, D[i]: 1})
    ac, n = fq3_mul(p, A, C, 6)
    bd, n = fq3_mul(p, B, D, n)
    q, n = fq3_mul(p, s, u, n)
    wbd = by_w(bd)
    for i in range(3):
        p.lin(A[i], comb((2, ac[i]), (2, wbd[i])))
        p.lin(B[i], comb((2, q[i]), (-2, ac[i]), (-2, bd[i])))
    return p


def fq6_line():
    p = Prog("fq6Line", "F = 4 F (1 + w x v^2 + u y v^3), for w || u, in Montgomery form, 96 bytes each, at `line`, and the slots x, y at `pt`.")
    p.args = "uint256 line, uint256 pt"
    for i, n in enumerate(("L2", "L3")):
        p.lines.append(f"_mul({hex(slot(t(i)))}, line{f' + {96 * i}' if i else ''}, pt{f' + {128 * i}' if i else ''});")
        p.lin(t(2 + i), {t(i): 3})
    for i in range(6):
        j2, j3 = (i - 2) % 6, (i - 3) % 6
        p.dot2(t(4 + i), t(0 if i >= 2 else 2), F(j2), t(1 if i >= 3 else 3), F(j3))
    for i in range(6):
        p.lin(F(i), {t(4 + i): 4, F(i): 4})
    return p


def fq6_cyc():
    p = Prog("fq6CyclotomicSquare", "F = F^2, for F in the cyclotomic subgroup.")
    re, im = [], []
    for i in range(3):
        a, b = F(i), F(i + 3)
        p.mul(t(i), a, b)
        p.add(t(57), a, b)
        p.lin(t(58), {a: 1, b: 3})
        p.mul(t(3 + i), t(57), t(58))
        re.append({t(3 + i): 1, t(i): -4})
        im.append({t(i): 2})
    for d, c in (("F0", re[0]), ("F2", re[1]), ("F4", re[2])):
        p.lin(d, comb((3, c), (-2, {d: 1})))
    p.lin("F1", comb((9, im[2]), (2, {"F1": 1})))
    p.lin("F3", comb((3, im[0]), (2, {"F3": 1})))
    p.lin("F5", comb((3, im[1]), (2, {"F5": 1})))
    return p


def product(n):
    """The body of a Montgomery product (n = 1) or of the sum of two (n = 2), operand scanning. Operands: (x, y), (u, v).

    With x, u < 2p (n = 1) or < p + 2^586 (n = 2), the partial sums stay below 2^768 after each reduction (p = 0.32 * 2^768):
    (x + p) 2^256 or (x + u + p) 2^256, divided by 2^256. Result below 2.3 p: at most two subtractions."""
    def ld(v, i):
        return f"mload(add({v}, {hex(64 - 32 * i)}))" if i < 2 else f"mload({v})"

    L = ["let mm, h, l, c, b, t0, t1, t2, t3"]

    def wide(a):
        return [f"l := {a}", f"mm := mulmod(l, b, {ONES})", "l := mul(l, b)", "h := sub(sub(mm, l), lt(mm, l))"]

    for i in range(3):
        for k_, (x, y) in enumerate((("x", "y"), ("u", "v"))[:n]):
            L.append(f"b := {ld(y, i)}")
            first = i == 0 and k_ == 0
            L += wide(ld(x, 0))
            L += ["t0 := l", "c := h"] if first else ["t0 := add(t0, l)", "c := add(h, lt(t0, l))"]
            for j, r in ((1, "t1"), (2, "t2")):
                L += wide(ld(x, j))
                if first:
                    L += [f"{r} := add(l, c)", f"c := add(h, lt({r}, l))"]
                else:
                    L += ["l := add(l, c)", "h := add(h, lt(l, c))", f"{r} := add({r}, l)", f"c := add(h, lt({r}, l))"]
            L.append("t3 := c" if k_ == 0 else "t3 := add(t3, c)")
        # b p's low word is -t0, so the sum's low word is zero and carries if t0 is not zero
        L += [f"b := mul(t0, {NP})", f"mm := mulmod({W[0]}, b, {ONES})", "l := sub(0, t0)",
              "c := add(sub(sub(mm, l), lt(mm, l)), iszero(iszero(t0)))"]
        for j, (r, s) in ((1, ("t0", "t1")), (2, ("t1", "t2"))):
            L += wide(W[j]) + ["l := add(l, c)", "h := add(h, lt(l, c))", f"{r} := add({s}, l)", f"c := add(h, lt({r}, l))"]
        L.append("t2 := add(t3, c)")
    sub = [f"    if or(gt(t2, {W[2]}), or(gt(t1, {W[1]}), and(eq(t1, {W[1]}), iszero(lt(t0, {W[0]}))))) {{",
           f"        l := lt(t0, {W[0]})", f"        t0 := sub(t0, {W[0]})",
           f"        h := or(lt(t1, {W[1]}), and(eq(t1, {W[1]}), l))", f"        t1 := sub(sub(t1, {W[1]}), l)",
           f"        t2 := sub(sub(t2, {W[2]}), h)", "    }"]
    for _ in range(2):
        L += [f"if iszero(lt(t2, {W[2]})) {{"] + sub + ["}"]
    return L + ["mstore(z, t2)", "mstore(add(z, 0x20), t1)", "mstore(add(z, 0x40), t0)"]


def fn(name, args, doc, body):
    return (f"    /// @dev {doc}\n    function {name}({args}) internal pure {{\n        assembly (\"memory-safe\") {{\n"
            + "".join(f"            {x}\n" for x in body) + "        }\n    }\n")


ADD = ["let a := mload(add(x, 0x40))", "let s := add(a, mload(add(y, 0x40)))", "mstore(add(z, 0x40), s)", "let c := lt(s, a)",
       "a := mload(add(x, 0x20))", "s := add(a, mload(add(y, 0x20)))", "a := lt(s, a)", "s := add(s, c)",
       "mstore(add(z, 0x20), s)", "mstore(z, add(add(mload(x), mload(y)), or(a, lt(s, c))))"]


def kernel():
    k.Prog = Prog
    progs = ([k.jac_dbl()] + k.jac_add() + [k.set_y(), k.neg_y(), k.jac_dblu(), k.jac_zaddu(), k.table_scale(), fq6_sqr(),
             fq6_mul(), fq6_line(), fq6_cyc(), k.fq6_conj(), k.g2_dbl(), k.g2_add()])
    consts = "".join(f"    uint256 internal constant {n} = {hex(slot(n))};\n" for n in k.EXPORTED)
    consts += f"    /// @dev H and s of `jacAddBegin`.\n    uint256 internal constant H = {hex(slot(t(2)))};\n"
    consts += f"    uint256 internal constant S = {hex(slot(t(3)))};\n"
    assert k.END == k.SLOT0 + k.STRIDE * len(k.slots), "a program used an undeclared slot"
    misc = k.MISC
    a, b = misc.index(f"            mstore({hex(k.BASE)}, 0x60)"), misc.index(f"            mstore({hex(k.P2_AT)}")
    misc = misc[:a] + misc[b:]
    a, b = misc.index("            ok := staticcall"), misc.index("    /// @dev Memory for")
    misc = misc[:a].rstrip() + "\n        }\n    }\n\n" + misc[b:]
    misc = misc.replace("        bool ok;\n", "").replace('"Kernel767: ', '"HubKernel767: ')
    misc = re.sub(r"    /// @dev Reserves.*?    function enter\(\) internal view", "    /// @dev Reserves and clears the workspace and writes the constants.\n    function enter() internal pure", misc, flags=re.S)
    a, b = misc.index("    /// @dev Copies an element into a slot."), misc.index("    /// @dev A slot's value")
    misc = misc[:a] + f'''    /// @dev Converts an element into Montgomery form.
    function store(uint256 slot, Fq memory x) internal pure {{
        toTable(slot, x);
    }}

    function storeUint(uint256 slot, uint256 x) internal pure {{
        toTable(slot, Fq(0, 0, x));
    }}

    /// @dev x R mod p, 96 bytes.
    function toTable(uint256 to, Fq memory x) internal pure {{
        Fq memory r2 = Fq({R2W[2]}, {R2W[1]}, {R2W[0]});
        uint256 a;
        uint256 b;
        assembly ("memory-safe") {{
            a := x
            b := r2
        }}
        _mul(to, a, b);
    }}

''' + misc[b:]
    a, b = misc.index("    /// @dev A slot's value"), misc.index("    /// @dev Copies `n` consecutive")
    misc = misc[:a] + '''    /// @dev A slot's value, out of Montgomery form and fully reduced, in fresh memory.
    function load(uint256 slot) internal pure returns (Fq memory x) {
        x = Fq(0, 0, 0);
        Fq memory one = Fq(0, 0, 1);
        uint256 a;
        uint256 b;
        assembly ("memory-safe") {
            a := x
            b := one
        }
        _mul(a, slot, b);
    }

''' + misc[b:]
    head = k.HEAD.replace("Generated by script/gen-kernel767.py", "Generated by script/gen-hub767.py").replace("library Kernel767", "library HubKernel767").replace(
        "@title Kernel767", "@title HubKernel767").replace('"./Fq767.sol"', '"../../core/bw6767/Fq767.sol"').replace(
        "A slot is the 96 big-endian bytes of a field\n/// element, weakly", "A slot is the 96 big-endian bytes of a field\n/// element in Montgomery form, x 2^768 mod p, weakly")
    mul4 = Prog("mul4", "d = 4 x y.")
    mul4.lin("Z", {t(59): 4})
    body = [f"_mul({hex(slot(t(59)))}, x, y);", "uint256 l0;", "uint256 l1;", "uint256 l2;", "uint256 l3;"]
    body += [x.replace(f"_red({hex(slot('Z'))},", "_red(d,") for x in mul4.lines]
    m4 = "    /// @dev d = 4 x y.\n    function mul4(uint256 d, uint256 x, uint256 y) internal pure {\n" + "".join(f"        {x}\n" for x in body) + "    }\n"
    return (head + consts + misc + "\n" + "\n".join(p.emit() for p in progs) + "\n"
            + fn("_mul", "uint256 z, uint256 x, uint256 y", "z = x y / 2^768 mod p, below p, for x and y below 2p + 2^587.", product(1)) + "\n"
            + fn("_dot2", "uint256 z, uint256 x, uint256 y, uint256 u, uint256 v", "z = (x y + u v) / 2^768 mod p, below p, for weakly reduced operands.", product(2)) + "\n"
            + fn("_add", "uint256 z, uint256 x, uint256 y", "z = x + y, unreduced.", ADD) + "\n" + k.red_fn() + "\n" + m4 + "}\n")


# Functions that are view only because Kernel767 calls modexp; with HubKernel767 they are pure.
PURE = {
    "FinalExp": ["_cube", "_expX", "_expXm1", "_expXp1", "_pow"],
    "Fq6Slots": ["mul", "times"],
    "Msm": ["_sum", "isTorsion", "_ladder", "_add", "_tables", "_multiples"],
    "Pairing": ["_lines"],
    "Kernel767.t": ["enterTwice", "enterLate", "enter", "zero", "load", "halve", "fq6", "g2", "jac"],
}


def pure(s, key):
    for f in PURE.get(key, []):
        s, c = re.subn(rf"(function {f}\([^{{;]*?)\bview\b", r"\1pure", s)
        assert c == 1, (key, f)
    return s


NAMES = r"\b(Kernel767|Fq6Slots|FinalExp|Pairing|Msm|G2Lines|MillerPlan)\b"


def copy_of(path, note=True):
    s = open(path).read()
    s = re.sub(NAMES, r"Hub\1", s)
    s = re.sub(r'import "\./(?!Hub)(\w+)\.sol"', r'import "../../core/bw6767/\1.sol"', s)
    s = s.replace('import "../math/', 'import "../../core/math/')
    return s.replace("pragma solidity", f"// Generated by script/gen-hub767.py from {path}. Do not edit.\npragma solidity", 1)


def outputs():
    out = {"src/hub/bw6767/HubKernel767.sol": kernel()}
    for n in ("Fq6Slots", "FinalExp", "Pairing", "Msm", "G2Lines"):
        out[f"src/hub/bw6767/Hub{n}.sol"] = pure(copy_of(f"src/core/bw6767/{n}.sol"), n)
    for n in ("Kernel767", "Pairing", "G2Lines"):
        s = copy_of(f"test/core/bw6767/{n}.t.sol")
        s = re.sub(r'"(?:\.\./)+src/core/bw6767/Hub', '"../../../src/hub/bw6767/Hub', s)
        s = s.replace('"../TestLines.sol"', '"./HubTestLines.sol"')
        s = re.sub(r"\b(TestLines)\b", "HubTestLines", s)
        s = re.sub(r"\bcontract (\w+)", r"contract Hub\1", s).replace("KernelHarness h = new KernelHarness", "HubKernelHarness h = new HubKernelHarness").replace("PairingHarness h = new PairingHarness", "HubPairingHarness h = new HubPairingHarness")
        if n == "Kernel767":  # its kernel does not use modexp
            s, c = re.subn(r"\n[^\n]*a chain without[^\n]*\n[^\n]*\n        vm\.expectRevert\(\"Kernel767: no modexp\"\);\n[^\n]*", "", s.replace("HubKernel767: no modexp", "Kernel767: no modexp"))
            assert c == 1
        out[f"test/hub/bw6767/Hub{n}.t.sol"] = pure(s, f"{n}.t")
    s = copy_of("test/core/TestLines.sol")
    s = re.sub(r'"\.\./\.\./src/core/bw6767/Hub', '"../../../src/hub/bw6767/Hub', s).replace('"../../src/', '"../../../src/')
    # The rename would also reach the source path in the header.
    s = re.sub(r"\bTestLines\b", "HubTestLines", s).replace("from test/core/HubTestLines.sol.", "from test/core/TestLines.sol.")
    out["test/hub/bw6767/HubTestLines.sol"] = s
    return out


def main():
    bad = 0
    for path, text in outputs().items():
        if "--check" in sys.argv:
            if not os.path.exists(path) or open(path).read() != text:
                print("out of date:", path)
                bad = 1
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").write(text)
    return bad


if __name__ == "__main__":
    sys.exit(main())
