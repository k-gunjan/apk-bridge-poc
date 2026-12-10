// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";
import "./FinalExp.sol";
import "./Fq6Slots.sol";
import "./G2Lines.sol";

/// @title Pairing
/// @dev BW6-767 optimal ate pairing, following ark-ec `bw6`, on the field kernel, with the lines of the G2 points read
/// from the data contracts of `G2Lines`. Deployed as its own library: a call gets a fresh memory frame, which the
/// kernel's fixed workspace needs. Fq6 values are pointers to 6 kernel slots.
library Pairing {
    /// @dev The slots of one P: x, y, x^2, y^2.
    uint256 private constant P_SLOTS = 4;

    /// @dev `n` pairs: the P's from `p`, and for each pair a buffer of `size` bytes from `buf` with its current stage's
    /// lines. `off` is the offset of the next line in the buffers.
    struct Loop {
        uint256 n;
        uint256 p;
        uint256 buf;
        uint256 size;
        uint256 off;
        uint256 seed;
        uint256 f;
        address[] lines;
    }

    /// @dev True iff prod e(p_i, q_i) == 1, where lines[3 i .. 3 i + 2] are the data contracts of q_i, from `G2Lines`.
    /// The caller answers for those addresses: only their code's size is checked here.
    function pairingCheck(Pt[] memory ps, address[] memory lines) public view returns (bool) {
        // `FinalExp` is a linked library of ours, not an untrusted contract.
        // forge-lint: disable-next-line(calls-loop)
        return FinalExp.isOne(millerLoop(ps, lines));
    }

    /// @dev `millerLoop` in a call frame of its own.
    function miller(Pt[] memory ps, address[] memory lines) public view returns (Fq6 memory) {
        return millerLoop(ps, lines);
    }

    /// @dev True if the final exponentiation of f is 1: `pairingCheck` of the pairs `miller` took.
    function isOne(Fq6 memory f) public view returns (bool) {
        // `FinalExp` is a linked library of ours, not an untrusted contract.
        // forge-lint: disable-next-line(calls-loop)
        return FinalExp.isOne(f);
    }

    /// @dev The Miller loop's value up to a factor in Fq3, which the final exponentiation removes. Needs a call frame of
    /// its own. A P at infinity, (0, 0), makes every line 1.
    function millerLoop(Pt[] memory ps, address[] memory lines) internal view returns (Fq6 memory) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(lines.length == MillerPlan.STAGES * ps.length, "Pairing: length");
        Kernel767.enter();
        Loop memory s = _start(ps, lines);
        // f_X, then the line through [X]Q and -Q: f_(X-1), which is conj f_(x+1)
        _stage(s, 0);
        Fq6Slots.copy6(s.seed, Kernel767.F0);
        _lines(s);
        Fq6Slots.frobenius(s.f, Kernel767.F0);
        // f_(X (X + 1)), then the line through [X (X + 1)]Q and -Q: f_(x^2 - x - 1)
        Fq6Slots.copy6(Kernel767.F0, s.seed);
        _stage(s, 1);
        _lines(s);
        Fq6Slots.copy6(s.seed, Kernel767.F0);
        // f_(X (x^2 - x - 1)), which is conj f_(x (x^2 - x - 1))
        _stage(s, 2);
        Fq6Slots.copy6(Kernel767.G0, s.f);
        Kernel767.fq6Mul();
        Kernel767.fq6Conjugate();
        return Fq6Slots.read(Kernel767.F0);
    }

    /// @dev From F = seed = f_n to F = f_(n e), for the stage's base [n]Q and multiplier e. In stage 0, n = 1 and F = 1.
    function _stage(Loop memory s, uint256 stage) private view {
        _load(s, stage);
        uint256 e = MillerPlan.digits(stage);
        uint256 skip = stage == 0 ? MillerPlan.X_BITS - 1 : 0; // F is 1 there
        for (uint256 i = MillerPlan.X_BITS - 1; i > 0; i--) {
            if (i != skip) Kernel767.fq6Square();
            _lines(s);
            if ((e >> (i - 1)) & 1 == 1) {
                if (stage != 0) {
                    Fq6Slots.copy6(Kernel767.G0, s.seed);
                    Kernel767.fq6Mul();
                }
                _lines(s);
            }
        }
    }

    /// @dev F times the next line of every pair.
    function _lines(Loop memory s) private view {
        uint256 l = s.buf + s.off;
        uint256 p = s.p;
        for (uint256 j = s.n; j > 0; j--) {
            Kernel767.fq6Line(l, p);
            l += s.size;
            p += P_SLOTS * Kernel767.STRIDE;
        }
        s.off += MillerPlan.LINE;
    }

    /// @dev Reads a stage's lines of every pair into the buffers.
    function _load(Loop memory s, uint256 stage) private view {
        uint256 size = MillerPlan.codeSize(stage);
        for (uint256 j = 0; j < s.n; j++) {
            address a = s.lines[MillerPlan.STAGES * j + stage];
            // A line table of the wrong size is invalid input; abort.
            // forge-lint: disable-next-line(require-revert-in-loop)
            require(a.code.length == size, "Pairing: lines");
            uint256 to = s.buf + j * s.size;
            assembly ("memory-safe") {
                extcodecopy(a, to, 1, sub(size, 193))
            }
        }
        s.off = 0;
    }

    /// @dev Memory for the loop, the P's with their squares, and F = 1.
    function _start(Pt[] memory ps, address[] memory lines) private view returns (Loop memory s) {
        (s.n, s.lines) = (ps.length, lines);
        s.size = MillerPlan.linesSize(1);
        s.seed = Fq6Slots.create();
        s.f = Fq6Slots.create();
        s.p = Fq6Slots.alloc(s.n * P_SLOTS);
        for (uint256 j = 0; j < s.n; j++) {
            uint256 ptr = s.p + j * P_SLOTS * Kernel767.STRIDE;
            (Fq memory x, Fq memory y) = (ps[j].x, ps[j].y);
            Kernel767.store(ptr, x);
            Kernel767.store(ptr + Kernel767.STRIDE, y);
            Kernel767.store(ptr + 2 * Kernel767.STRIDE, Fq767.square(x));
            Kernel767.store(ptr + 3 * Kernel767.STRIDE, Fq767.square(y));
        }
        for (uint256 i = 0; i < 6; i++) {
            Kernel767.storeUint(Kernel767.F0 + i * Kernel767.STRIDE, i == 0 ? 1 : 0);
        }
        uint256 buf;
        uint256 size = s.n * s.size;
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(0x40, add(buf, size))
        }
        s.buf = buf;
    }
}
