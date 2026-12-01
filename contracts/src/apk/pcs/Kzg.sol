// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../../common/bw6767/Curve.sol";
import "../../common/bw6767/Fr381.sol";
import "../../common/bw6767/Pairing.sol";
import "../../common/bw6767/Ser.sol";
import "../../common/transcript/Transcript.sol";

/// @dev KZG verifier key `(g1, g2, tau * g2)`, w3f-pcs `RawKzgVerifierKey`.
struct VerifierKey {
    Pt g1;
    Pt g2;
    Pt tauG2;
}

/// @dev A claim "the polynomial committed in `comm` evaluates to `y` at `x`", with its KZG opening proof.
struct Opening {
    Pt comm;
    Fr x;
    Fr y;
    Pt proof;
}

/// @dev Two openings whose commitments are combinations of shared bases: C_0 = sum a_i bases_i opened at x_0 to
/// y_0 with proof pi_0, and C_1 = sum b_i bases_i opened at x_1 to y_1 with proof pi_1.
struct LinearPair {
    Pt[] bases;
    Fr[] a;
    Fr[] b;
    Fr x0;
    Fr y0;
    Pt pi0;
    Fr x1;
    Fr y1;
    Pt pi1;
}

/// @title Kzg
/// @dev w3f-pcs: `aggregate_claims_multiexp` and `KZG::verify_batch` (the batch coefficients are 1 and `c`).
library Kzg {
    uint256 internal constant PROOF_LEN = 1248;

    /// @dev 576 bytes: g1 || g2 || tau * g2, each 192 bytes.
    function decodeVk(bytes memory b) internal view returns (VerifierKey memory vk) {
        require(b.length == 576, "Kzg: vk length");
        vk.g1 = G1.fromBe192(_slice(b, 0));
        vk.g2 = G2.fromBe192(_slice(b, 192));
        vk.tauG2 = G2.fromBe192(_slice(b, 384));
    }

    /// @dev (sum nu_i C_i, sum nu_i y_i): the claims at the same point, folded.
    function aggregateClaims(Pt[5] memory cs, Fr[5] memory ys, Fr[5] memory nus)
        internal
        view
        returns (Pt memory c, Fr memory y)
    {
        c = Curve.infinity();
        y = Fr381.zero();
        for (uint256 i = 0; i < 5; i++) {
            c = Curve.add(c, Curve.mulFr(cs[i], nus[i]));
            y = Fr381.add(y, Fr381.mul(ys[i], nus[i]));
        }
    }

    /// @dev `KZG::accumulate` with coefficients [1, c]:
    /// acc = g1 (y_0 + c y_1) - [(C_0 + x_0 pi_0) + c (C_1 + x_1 pi_1)], proof = pi_0 + c pi_1.
    function accumulate(VerifierKey memory vk, Opening memory o0, Opening memory o1, Fr memory c)
        internal
        view
        returns (Pt memory acc, Pt memory proof)
    {
        Pt memory lhs = Curve.mulFr(vk.g1, Fr381.add(o0.y, Fr381.mul(c, o1.y)));
        Pt memory t0 = Curve.add(o0.comm, Curve.mulFr(o0.proof, o0.x));
        Pt memory t1 = Curve.add(o1.comm, Curve.mulFr(o1.proof, o1.x));
        acc = Curve.add(lhs, Curve.neg(Curve.add(t0, Curve.mulFr(t1, c))));
        proof = Curve.add(o0.proof, Curve.mulFr(o1.proof, c));
    }

    /// @dev `accumulate` for a `LinearPair`, with acc as one msm:
    /// acc = g1 (y_0 + c y_1) - sum (a_i + c b_i) bases_i - x_0 pi_0 - c x_1 pi_1.
    function accumulateLinear(VerifierKey memory vk, LinearPair memory q, Fr memory c)
        internal
        view
        returns (Pt memory acc, Pt memory proof)
    {
        uint256 n = q.bases.length;
        require(q.a.length == n && q.b.length == n, "Kzg: combination length");
        Pt[] memory ps = new Pt[](n + 3);
        Fr[] memory ks = new Fr[](n + 3);
        for (uint256 i = 0; i < n; i++) {
            ps[i] = Curve.neg(q.bases[i]);
            ks[i] = Fr381.add(q.a[i], Fr381.mul(c, q.b[i]));
        }
        (ps[n], ks[n]) = (vk.g1, Fr381.add(q.y0, Fr381.mul(c, q.y1)));
        (ps[n + 1], ks[n + 1]) = (Curve.neg(q.pi0), q.x0);
        (ps[n + 2], ks[n + 2]) = (Curve.neg(q.pi1), Fr381.mul(c, q.x1));
        acc = Curve.msm(ps, ks);
        proof = Curve.add(q.pi0, Curve.mulFr(q.pi1, c));
    }

    /// @dev e(acc, g2) e(proof, tau g2) == 1.
    function verifyAccumulated(VerifierKey memory vk, Pt memory acc, Pt memory proof) internal view returns (bool) {
        Pt[] memory ps = new Pt[](2);
        Pt[] memory qs = new Pt[](2);
        ps[0] = acc;
        ps[1] = proof;
        qs[0] = vk.g2;
        qs[1] = vk.tauG2;
        return Pairing.pairingCheck(ps, qs);
    }

    /// @dev Checks the opening proofs of an apk proof against raw vk and proof bytes.
    /// `keyset` is the two keyset commitments and `rComm` the linearisation commitment. `t` must have absorbed
    /// everything up to `shifted_linearization_evaluation`; it advances through the opening challenges.
    /// Proof layout: ps0, ps1, q (3 x 192), then 6 evaluations (6 x 48), then pi_w, pi_r (2 x 192).
    function verify(
        bytes memory vkBytes,
        bytes memory proof,
        Pt[2] memory keyset,
        Pt memory rComm,
        Fr memory zeta,
        Fr memory zetaOmega,
        Transcript memory t
    ) internal view returns (bool) {
        require(proof.length == PROOF_LEN, "Kzg: proof length");
        Fr[5] memory nus = _nus(t);
        Opening memory o0 = _openingAtZeta(proof, keyset, nus, zeta);
        Opening memory o1 = Opening(rComm, zetaOmega, _fr(proof, 816), _g1(proof, 1056));
        TranscriptLib.appendLabeled(t, "opening_proof_at_zeta", ArkSerialize.bw6Affine(o0.proof));
        TranscriptLib.appendLabeled(t, "opening_proof_at_zeta_omega", ArkSerialize.bw6Affine(o1.proof));
        Fr memory c = Fr381.fromUint(TranscriptLib.readRngU128(TranscriptLib.challenge(t, "fiat_shamir_rng")));
        return verifyBatch(decodeVk(vkBytes), o0, o1, c);
    }

    function _nus(Transcript memory t) private pure returns (Fr[5] memory nus) {
        for (uint256 i = 0; i < 5; i++) {
            nus[i] = Fr381.fromUint(TranscriptLib.readU128(TranscriptLib.challenge(t, "opening_aggregation")));
        }
    }

    /// @dev The five claims at zeta (keyset x/y, partial sums x/y, quotient) folded with `nus`.
    function _openingAtZeta(bytes memory proof, Pt[2] memory keyset, Fr[5] memory nus, Fr memory zeta)
        private
        view
        returns (Opening memory)
    {
        Pt[5] memory cs = [keyset[0], keyset[1], _g1(proof, 0), _g1(proof, 192), _g1(proof, 384)];
        Fr[5] memory ys;
        for (uint256 i = 0; i < 5; i++) {
            ys[i] = _fr(proof, 576 + 48 * i);
        }
        (Pt memory comm, Fr memory y) = aggregateClaims(cs, ys, nus);
        return Opening(comm, zeta, y, _g1(proof, 864));
    }

    function verifyBatch(VerifierKey memory vk, Opening memory o0, Opening memory o1, Fr memory c)
        internal
        view
        returns (bool)
    {
        (Pt memory acc, Pt memory proof) = accumulate(vk, o0, o1, c);
        return verifyAccumulated(vk, acc, proof);
    }

    function _g1(bytes memory b, uint256 from) private view returns (Pt memory) {
        return G1.fromBe192(_slice(b, from, 192));
    }

    function _fr(bytes memory b, uint256 from) private pure returns (Fr memory) {
        return Fr381.fromBe48(_slice(b, from, 48));
    }

    function _slice(bytes memory b, uint256 from) private pure returns (bytes memory) {
        return _slice(b, from, 192);
    }

    function _slice(bytes memory b, uint256 from, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[from + i];
        }
    }
}