// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Fp, Fp2} from "./Field381.sol";
import {Fp6, Fp12} from "./Tower381.sol";
import {G1, G2} from "./Curve381.sol";
import {Codec381} from "./Codec381.sol";

/// @title Pairing381
/// @dev The BLS12-381 optimal ate pairing check without precompiles, following arkworks' `Bls12` model: a Miller
/// loop over |x| with homogeneous projective G2 points and M-twist lines, then the final exponentiation. Points are
/// affine memory pointers as in `G1` and `G2`; they must be on the curve and in the subgroups.
library Pairing381 {
    uint256 internal constant X = 0xd201000000010000;

    /// @dev `check2` on EIP-2537 encodings. Public, so the pairing deploys as its own library: the verifier stays
    /// under the 24 KB code-size limit, and the pairing runs in a fresh memory frame. Reverts on an encoding that is
    /// not a point on its curve; the caller checks the subgroups.
    function pairingCheck(bytes memory p0, bytes memory q0, bytes memory p1, bytes memory q1)
        public
        view
        returns (bool)
    {
        return check2(Codec381.loadG1(p0), Codec381.loadG2(q0), Codec381.loadG1(p1), Codec381.loadG2(q1));
    }

    /// @dev Whether e(p0, q0) e(p1, q1) = 1. A pair with an infinity is skipped.
    function check2(uint256 p0, uint256 q0, uint256 p1, uint256 q1) internal view returns (bool) {
        uint256 f = Fp.alloc(24);
        millerLoop2(f, p0, q0, p1, q1);
        Fp12.finalExp(f, f);
        return Fp12.isOne(f);
    }

    /// @dev f = the product of the Miller loops of (p0, q0) and (p1, q1), conjugated since x < 0.
    function millerLoop2(uint256 f, uint256 p0, uint256 q0, uint256 p1, uint256 q1) internal pure {
        bool on0 = !G1.isInfinity(p0) && !G2.isInfinity(q0);
        bool on1 = !G1.isInfinity(p1) && !G2.isInfinity(q1);
        Fp12.setOne(f);
        // R0, R1: homogeneous projective (x, y, z), 12 words each. Line coefficients: 12 words.
        uint256 r0 = Fp.alloc(12);
        uint256 r1 = Fp.alloc(12);
        uint256 l = Fp.alloc(12);
        _initR(r0, q0);
        _initR(r1, q1);
        uint256 m = Fp.mark();
        for (uint256 i = 62;; i--) {
            Fp12.sqr(f, f);
            if (on0) {
                _dblStep(r0, l);
                _ell(f, l, p0);
            }
            if (on1) {
                _dblStep(r1, l);
                _ell(f, l, p1);
            }
            if ((X >> i) & 1 == 1) {
                if (on0) {
                    _addStep(r0, q0, l);
                    _ell(f, l, p0);
                }
                if (on1) {
                    _addStep(r1, q1, l);
                    _ell(f, l, p1);
                }
            }
            Fp.release(m);
            if (i == 0) break;
        }
        Fp12.conj(f, f);
    }

    function _initR(uint256 r, uint256 q) private pure {
        Fp2.copy(r, q);
        Fp2.copy(r + 0x80, q + 0x80);
        Fp2.setOne(r + 0x100);
    }

    /// @dev Doubles R in place and writes the line coefficients (i, 3 j, -h) to l, as arkworks `double_in_place`.
    function _dblStep(uint256 r, uint256 l) private pure {
        uint256 t = Fp.alloc(40);
        uint256 b = t + 0x80;
        uint256 e = t + 0x180;
        Fp.set(
            (t + 0x400),
            0xe66379260e71eafa2e9ba5f18cce1c9,
            0xbd339b9d638df54774b48193fcf0ff3531ef1c1f2d1f7fa7283e1cc453158ba4
        );
        Fp.set(
            (t + 0x440),
            0xb2d74ea21395b13eadf341fb9385af0,
            0x57bfaed74e5b5f3e08e0c21c0cc4211914c8e0fea3abfd3a59f4e62298adb274
        );
        // a = x y / 2 (at t), b = y^2, c = z^2 (t + 0x100), e = b' 3 c with b' = 4 (1 + u), f = 3 e (t + 0x200),
        // g = (b + f) / 2 (t + 0x280)
        Fp2.mul(t, r, r + 0x80);
        Fp2.mulFp(t, t, (t + 0x400));
        Fp2.sqr(b, r + 0x80);
        Fp2.sqr((t + 0x100), r + 0x100);
        Fp2.triple(e, (t + 0x100));
        Fp2.mulFp(e, e, (t + 0x440));
        Fp2.mulNR(e, e);
        Fp2.triple((t + 0x200), e);
        Fp2.add((t + 0x280), b, (t + 0x200));
        Fp2.mulFp((t + 0x280), (t + 0x280), (t + 0x400));
        // h = (y + z)^2 - (b + c) (t + 0x300), i = e - b (in l), j = x^2 (t + 0x380)
        Fp2.addU((t + 0x300), r + 0x80, r + 0x100);
        Fp2.sqr((t + 0x300), (t + 0x300));
        Fp2.sub((t + 0x300), (t + 0x300), b);
        Fp2.sub((t + 0x300), (t + 0x300), (t + 0x100));
        Fp2.sub(l, e, b);
        Fp2.sqr((t + 0x380), r);
        // x = a (b - f), y = g^2 - 3 e^2, z = b h
        Fp2.sub((t + 0x100), b, (t + 0x200));
        Fp2.mul(r, t, (t + 0x100));
        Fp2.sqr(e, e);
        Fp2.triple(e, e);
        Fp2.sqr((t + 0x280), (t + 0x280));
        Fp2.sub(r + 0x80, (t + 0x280), e);
        Fp2.mul(r + 0x100, b, (t + 0x300));
        Fp2.triple(l + 0x80, (t + 0x380));
        Fp2.neg(l + 0x100, (t + 0x300));
    }

    /// @dev Adds the affine q to R in place and writes the line coefficients (j, -theta, lambda) to l, as arkworks
    /// `add_in_place`.
    function _addStep(uint256 r, uint256 q, uint256 l) private pure {
        uint256 t = Fp.alloc(36);
        uint256 theta = t;
        uint256 lambda = t + 0x80;
        Fp2.mul(theta, q + 0x80, r + 0x100);
        Fp2.sub(theta, r + 0x80, theta);
        Fp2.mul(lambda, q, r + 0x100);
        Fp2.sub(lambda, r, lambda);
        Fp2.sqr((t + 0x100), theta);
        Fp2.sqr((t + 0x180), lambda);
        Fp2.mul((t + 0x200), lambda, (t + 0x180));
        Fp2.mul((t + 0x280), r + 0x100, (t + 0x100));
        Fp2.mul((t + 0x300), r, (t + 0x180));
        // h = e + f - 2 g, with c at t + 0x100, d at t + 0x180, e at t + 0x200, f at t + 0x280, g at t + 0x300,
        // h at t + 0x380
        Fp2.add((t + 0x380), (t + 0x200), (t + 0x280));
        Fp2.sub((t + 0x380), (t + 0x380), (t + 0x300));
        Fp2.sub((t + 0x380), (t + 0x380), (t + 0x300));
        // x = lambda h, y = theta (g - h) - e y, z = z e
        Fp2.mul(r, lambda, (t + 0x380));
        Fp2.sub((t + 0x300), (t + 0x300), (t + 0x380));
        Fp2.mul((t + 0x300), theta, (t + 0x300));
        Fp2.mul((t + 0x400), (t + 0x200), r + 0x80);
        Fp2.sub(r + 0x80, (t + 0x300), (t + 0x400));
        Fp2.mul(r + 0x100, r + 0x100, (t + 0x200));
        // j = theta qx - lambda qy
        Fp2.mul(l, theta, q);
        Fp2.mul((t + 0x400), lambda, q + 0x80);
        Fp2.sub(l, l, (t + 0x400));
        Fp2.neg(l + 0x80, theta);
        Fp2.copy(l + 0x100, lambda);
    }

    /// @dev f *= the line (c0, c1 px, c2 py) at p, by `mulBy014`.
    function _ell(uint256 f, uint256 l, uint256 p) private pure {
        uint256 t = Fp.alloc(8);
        Fp2.mulFp(t, l + 0x80, p);
        Fp2.mulFp(t + 0x80, l + 0x100, p + 0x40);
        Fp12.mulBy014(f, f, l, t, t + 0x80);
    }
}
