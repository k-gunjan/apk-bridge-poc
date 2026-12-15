// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";
import "./Kernel767.sol";

/// @title MillerPlan
/// @dev The Miller loop's addition chain, shared by `G2Lines`, which computes the lines, and `Pairing`, which reads them.
/// With X = |x|, x = -X the BLS12-381 seed, the loop runs over X and X (x^2 - x - 1), and x^2 - x - 1 = X (X + 1) - 1:
///   stage 0, base Q:          doublings and additions to [X]Q, then the line through [X]Q and -Q;
///   stage 1, base [X]Q:       to [X (X + 1)]Q, then the line through it and -Q, giving [x^2 - x - 1]Q;
///   stage 2, base that point: to [X (x^2 - x - 1)]Q.
library MillerPlan {
    uint256 internal constant X = 0xd201000000010000;
    uint256 internal constant X_BITS = 64;
    uint256 internal constant STAGES = 3;
    /// @dev Lines per stage: 63 doublings, an addition for each lower set bit, and the line with -Q.
    uint256 internal constant LINES0 = 69;
    uint256 internal constant LINES1 = 70;
    uint256 internal constant LINES2 = 68;
    /// @dev A line is w || u, 96 bytes each: 1 + w x_P v^2 + u y_P v^3, up to a factor in Fq.
    uint256 internal constant LINE = 192;

    /// @dev The multiplier of a stage. Its top bit is bit X_BITS - 1.
    function digits(uint256 stage) internal pure returns (uint256) {
        return stage == 1 ? X + 1 : X;
    }

    /// @dev The size of a stage's lines, in bytes.
    function linesSize(uint256 stage) internal pure returns (uint256) {
        return (stage == 0 ? LINES0 : stage == 1 ? LINES1 : LINES2) * LINE;
    }

    /// @dev The size of a stage's data contract: a STOP byte, the lines, and the base of the next stage (192 bytes).
    function codeSize(uint256 stage) internal pure returns (uint256) {
        return 1 + linesSize(stage) + LINE;
    }
}

/// @title G2Lines
/// @dev Computes the Miller loop's lines of G2 points and keeps them as the code of data contracts, one per stage. The
/// tables depend on the points only, so anyone may build them, and a table can be used by any verifier. Three calls of
/// `build` per point.
contract G2Lines {
    event LinesBuilt(bytes32 indexed pointHash, uint256 stage, address addr);

    /// keccak256 of the point's 192 bytes => the data contracts built so far.
    mapping(bytes32 => address[3]) private tables;

    function isBuilt(bytes32 pointHash) external view returns (bool) {
        return tables[pointHash][MillerPlan.STAGES - 1] != address(0);
    }

    /// The data contracts of a point. Reverts if they are not all built.
    function linesOf(bytes32 pointHash) external view returns (address[3] memory t) {
        t = tables[pointHash];
        require(t[MillerPlan.STAGES - 1] != address(0), "G2Lines: not built");
    }

    /// Builds the next stage of `point`, 192 bytes: x then y. Does nothing if all are built. The point must be on the
    /// curve and not infinity; that it is in G2 is not checked.
    function build(bytes calldata point) external {
        bytes32 hash = keccak256(point);
        address[3] storage t = tables[hash];
        uint256 stage = 0;
        while (stage < MillerPlan.STAGES && t[stage] != address(0)) {
            stage++;
        }
        if (stage == MillerPlan.STAGES) return;
        Pt memory q = G2.fromBe192(point);
        require(!Curve.isInfinity(q), "G2Lines: infinity");
        address addr = _store(_lines(q, stage == 0 ? q : _nextBase(t[stage - 1], stage - 1), stage));
        t[stage] = addr;
        // Only our own libraries and a contract creation by this contract come before this, so no reentrancy can reorder this event.
        // forge-lint: disable-next-line(reentrancy-events)
        emit LinesBuilt(hash, stage, addr);
    }

    /// @dev The contents of a stage's data contract.
    function _lines(Pt memory q, Pt memory base, uint256 stage) private view returns (bytes memory code) {
        Kernel767.enter();
        uint256 n = MillerPlan.linesSize(stage) / MillerPlan.LINE;
        // Exact: linesSize(stage) is a multiple of LINE.
        // forge-lint: disable-next-line(divide-before-multiply)
        uint256 raw = Kernel767.alloc(3 * n);
        Pt memory next = _rawLines(q, base, stage, raw, n);
        code = new bytes(MillerPlan.codeSize(stage));
        uint256 to;
        assembly ("memory-safe") {
            to := add(code, 33)
        }
        _normalize(raw, n, to);
        // Exact: n * LINE is linesSize(stage), the end of the lines.
        // forge-lint: disable-next-line(divide-before-multiply)
        _copyPt(to + n * MillerPlan.LINE, next);
    }

    /// @dev Walks the stage and stores its `n` lines as L0, L2, L3 in slots from `raw`. Returns the next stage's base.
    function _rawLines(Pt memory q, Pt memory base, uint256 stage, uint256 raw, uint256 n)
        private
        view
        returns (Pt memory next)
    {
        uint256 e = MillerPlan.digits(stage);
        uint256 end = raw + n * 3 * Kernel767.STRIDE;
        _setR(base);
        _setB(base);
        for (uint256 i = MillerPlan.X_BITS - 1; i > 0; i--) {
            Kernel767.g2Double();
            raw = _keep(raw);
            if ((e >> (i - 1)) & 1 == 1) {
                Kernel767.g2Add();
                raw = _keep(raw);
            }
        }
        if (stage == 0) next = _affineR();
        if (stage != 2) {
            _setB(Curve.neg(q));
            Kernel767.g2Add();
            raw = _keep(raw);
        }
        if (stage != 0) next = _affineR();
        assert(raw == end);
    }

    /// @dev Divides each line by its L0 and writes L2 / L0 || L3 / L0, with one inversion. Reverts if an L0 is
    /// zero, which no point of order r gives.
    function _normalize(uint256 raw, uint256 n, uint256 to) private view {
        uint256 step = 3 * Kernel767.STRIDE;
        Fq[] memory pre = new Fq[](n);
        pre[0] = Kernel767.load(raw);
        for (uint256 i = 1; i < n; i++) {
            pre[i] = Fq767.mul(pre[i - 1], Kernel767.load(raw + i * step));
        }
        Fq memory inv = Fq767.inverse(pre[n - 1]);
        for (uint256 i = n; i > 0; i--) {
            uint256 ptr = raw + (i - 1) * step;
            Fq memory z = i == 1 ? inv : Fq767.mul(inv, pre[i - 2]);
            inv = Fq767.mul(inv, Kernel767.load(ptr));
            Pt memory l = Pt(
                Fq767.mul(Kernel767.load(ptr + Kernel767.STRIDE), z),
                Fq767.mul(Kernel767.load(ptr + 2 * Kernel767.STRIDE), z)
            );
            Kernel767.toTable(to + (i - 1) * MillerPlan.LINE, l.x);
            Kernel767.toTable(to + (i - 1) * MillerPlan.LINE + 0x60, l.y);
        }
    }

    function _keep(uint256 raw) private pure returns (uint256) {
        Kernel767.copy(raw, Kernel767.L0, 3);
        return raw + 3 * Kernel767.STRIDE;
    }

    function _setR(Pt memory p) private pure {
        Kernel767.store(Kernel767.RX, p.x);
        Kernel767.store(Kernel767.RX + Kernel767.STRIDE, p.y);
        Kernel767.storeUint(Kernel767.RZ, 1);
    }

    /// @dev B = (x / 4, y / 4), as `g2Add` wants it.
    function _setB(Pt memory p) private pure {
        Kernel767.store(Kernel767.BX, p.x);
        Kernel767.store(Kernel767.BX + Kernel767.STRIDE, p.y);
        Kernel767.halve(Kernel767.BX, 2);
        Kernel767.halve(Kernel767.BX, 2);
    }

    function _affineR() private view returns (Pt memory) {
        Fq memory zi = Fq767.inverse(Kernel767.load(Kernel767.RZ));
        return
            Pt(
                Fq767.mul(Kernel767.load(Kernel767.RX), zi),
                Fq767.mul(Kernel767.load(Kernel767.RX + Kernel767.STRIDE), zi)
            );
    }

    function _copyPt(uint256 to, Pt memory p) private pure {
        assembly ("memory-safe") {
            mcopy(to, mload(p), 0x60)
            mcopy(add(to, 0x60), mload(add(p, 0x20)), 0x60)
        }
    }

    function _nextBase(address addr, uint256 stage) private view returns (Pt memory p) {
        uint256 from = 1 + MillerPlan.linesSize(stage);
        p = Curve.infinity();
        assembly ("memory-safe") {
            extcodecopy(addr, mload(p), from, 0x60)
            extcodecopy(addr, mload(add(p, 0x20)), add(from, 0x60), 0x60)
        }
    }

    /// @dev Creates a contract whose code is `code`. Its first byte is 0 (STOP), so a call to it does nothing.
    function _store(bytes memory code) private returns (address addr) {
        bytes memory init = abi.encodePacked(hex"600B5981380380925939F3", code);
        assembly ("memory-safe") {
            addr := create(0, add(init, 0x20), mload(init))
        }
        require(addr != address(0) && addr.code.length == code.length, "G2Lines: create failed");
    }
}
