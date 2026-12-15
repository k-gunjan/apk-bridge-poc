// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../transcript/Transcript.sol";
import "../bw6767/Ser.sol";
import "../bw6767/Subgroup.sol";
import "../poly/Domain.sol";
import "./piop/AffineAddition.sol";
import "./pcs/Kzg.sol";
import "./ApkProof.sol";

/// @dev The verifier key and a keyset commitment with what is derived from them: domain constants, the transcript
/// prefix, and the line tables of g2 and tau g2.
struct Installed {
    VerifierKey vk;
    address[] lines;
    KeysetCommitment keysetCommitment;
    Domain domain;
    Transcript prefix;
    /// @dev The tables of omega^i and the bitmask sum.
    BitmaskTables tables;
}

/// @dev A keyset commitment that passed `checkKeysetCommitment`, decoded, with its domain constants.
struct Keyset {
    KeysetCommitment commitment;
    Domain domain;
}

struct Challenges {
    Fr r;
    Fr phi;
    Fr zeta;
    Fr[5] nus;
    uint128 c;
}

/// @title Apk
/// @dev apk-proofs `Verifier::try_new` and `verify_simple`, for APK-381 (BLS12-381 keys, BW6-767).
library Apk {
    /// @dev `Bls12_381Config::NAME`, the transcript's root label.
    bytes internal constant NAME = "apk-bls12-381-bw6-767";

    /// @dev True if `keysetCommitmentBytes` is a well-formed keyset commitment: both points on the curve,
    /// 0 < keysetSize < domainSize, and a supported domain size. The commitment is trusted: its points are not checked
    /// to be in G1.
    function checkKeysetCommitment(bytes memory keysetCommitmentBytes) internal view returns (bool ok) {
        (ok,) = tryDecodeKeyset(keysetCommitmentBytes);
    }

    /// @dev `checkKeysetCommitment` that also returns the decoded commitment and its domain constants.
    function tryDecodeKeyset(bytes memory keysetCommitmentBytes) internal view returns (bool, Keyset memory k) {
        (bool ok, KeysetCommitment memory c) = ApkProofLib.tryDecodeKeysetCommitment(keysetCommitmentBytes);
        if (!ok) return (false, k);
        if (c.keysetSize == 0 || c.keysetSize >= c.domainSize) return (false, k);
        if (!DomainLib.isSupportedSize(c.domainSize)) return (false, k);
        return (true, Keyset(c, DomainLib.make(c.domainSize)));
    }

    /// @dev `prepare` from bytes: decodes the verifier key and a keyset commitment that passed
    /// `checkKeysetCommitment`. Reverts on a malformed input.
    function prepare(bytes memory vkBytes, address[] memory lines, bytes memory keysetCommitmentBytes)
        internal
        view
        returns (Installed memory)
    {
        KeysetCommitment memory c = ApkProofLib.decodeKeysetCommitment(keysetCommitmentBytes);
        return prepare(Kzg.decodeVk(vkBytes), lines, Keyset(c, DomainLib.make(c.domainSize)));
    }

    /// @dev Binds a decoded verifier key and keyset into the transcript prefix. Nothing is decoded or checked.
    function prepare(VerifierKey memory vk, address[] memory lines, Keyset memory k)
        internal
        pure
        returns (Installed memory s)
    {
        (s.vk, s.lines, s.keysetCommitment, s.domain) = (vk, lines, k.commitment, k.domain);

        Transcript memory t = TranscriptLib.newLabeled(NAME);
        TranscriptLib.appendLabeled(t, "domain_size", ArkSerialize.u64le(s.keysetCommitment.domainSize));
        TranscriptLib.appendLabeled(t, "domain_generator", ArkSerialize.fr(s.domain.omega));
        TranscriptLib.appendLabeled(
            t,
            "vk",
            abi.encodePacked(
                ArkSerialize.bw6Affine(s.vk.g1), ArkSerialize.bw6Affine(s.vk.g2), ArkSerialize.bw6Affine(s.vk.tauG2)
            )
        );
        TranscriptLib.appendLabeled(
            t,
            "keyset_commitment",
            abi.encodePacked(
                ArkSerialize.bw6Affine(s.keysetCommitment.pks0),
                ArkSerialize.bw6Affine(s.keysetCommitment.pks1),
                ArkSerialize.u64le(s.keysetCommitment.domainSize),
                ArkSerialize.u64le(s.keysetCommitment.keysetSize)
            )
        );
        s.prefix = t;
    }

    /// @dev apk-proofs `verify_simple`, with `proof_points_in_g1`.
    function verifySimple(Installed memory s, bytes memory apk, bytes memory mask, bytes memory proofBytes)
        internal
        view
        returns (bool)
    {
        (Fr memory ax, Fr memory ay) = inputs(s, apk, mask);
        SimpleProof memory p = ApkProofLib.decodeProof(proofBytes);
        if (!proofInG1(p, 0, 5)) return false;
        (bool ok, LinearPair memory q, Fr memory c) = constraints(s, ax, ay, mask, p);
        if (!ok) return false;
        (Pt memory acc, Pt memory proof) = Kzg.accumulateLinear(s.vk, q, c);
        return Kzg.verifyAccumulated(s.lines, acc, proof);
    }

    /// @dev The apk, decoded, after a check of the bitmask's length and padding. Reverts on a malformed input.
    function inputs(Installed memory s, bytes memory apk, bytes memory mask)
        internal
        pure
        returns (Fr memory, Fr memory)
    {
        require(_validMask(mask, s.keysetCommitment.keysetSize), "Apk: bitmask");
        return _decodeApk(apk);
    }

    /// @dev `proof_points_in_g1` for the points from..to - 1 of ps0, ps1, q, wProof, rProof.
    function proofInG1(SimpleProof memory p, uint256 from, uint256 to) internal view returns (bool) {
        Pt[5] memory ps = [p.ps0, p.ps1, p.q, p.wProof, p.rProof];
        for (uint256 i = from; i < to; i++) {
            if (!Subgroup.isInG1(ps[i])) return false;
        }
        return true;
    }

    /// @dev All of `verify_simple` but the G1 checks and the pairing: false if the constraints do not hold, else the
    /// KZG claims and the batching challenge c for `Kzg.accumulateLinear`.
    function constraints(Installed memory s, Fr memory ax, Fr memory ay, bytes memory mask, SimpleProof memory p)
        internal
        view
        returns (bool, LinearPair memory q, Fr memory c)
    {
        Challenges memory ch = challenges(s, ax, ay, mask, p);
        (Lagrange memory l, Fr memory b) =
            DomainLib.evaluate(s.domain, ch.zeta, mask, s.keysetCommitment.keysetSize, s.tables);
        AffineEvals memory e = AffineEvals(p.keyX, p.keyY, p.psX, p.psY);
        (Fr memory hx, Fr memory hy) = AffineAddition.apkPlusSeed(ax, ay);
        Fr memory w = AffineAddition.aggregate(AffineAddition.constraints(e, b, l, hx, hy), ch.phi);
        if (!Fr381.eq(Fr381.add(p.rZetaOmega, w), Fr381.mul(p.qZeta, l.vanishing))) return (false, q, c);
        q = _claims(s, p, ch);
        q.x1 = l.zetaOmega;
        (q.b[2], q.b[3]) = AffineAddition.linearization(e, b, ch.phi, l.zetaMinusOmegaInv);
        return (true, q, Fr381.fromUint(ch.c));
    }

    /// @dev The points of `constraints`' claims, for `Kzg.linearPoints`; the scalars are left zero.
    function claimPoints(Installed memory s, SimpleProof memory p) internal pure returns (LinearPair memory q) {
        q.bases = new Pt[](5);
        (q.bases[0], q.bases[1], q.bases[2], q.bases[3], q.bases[4]) =
        (s.keysetCommitment.pks0, s.keysetCommitment.pks1, p.ps0, p.ps1, p.q);
        (q.pi0, q.pi1) = (p.wProof, p.rProof);
    }

    /// @dev The transcript flow of `Verifier::restore_challenges`.
    function challenges(Installed memory s, Fr memory ax, Fr memory ay, bytes memory mask, SimpleProof memory p)
        internal
        pure
        returns (Challenges memory ch)
    {
        Transcript memory t = TranscriptLib.copy(s.prefix);
        TranscriptLib.appendLabeled(
            t,
            "public_input",
            abi.encodePacked(
                ArkSerialize.bls12381G1Affine(ax, ay), ArkSerialize.bitmask(mask, s.keysetCommitment.keysetSize)
            )
        );
        TranscriptLib.appendLabeled(
            t, "register_commitments", abi.encodePacked(ArkSerialize.bw6Affine(p.ps0), ArkSerialize.bw6Affine(p.ps1))
        );
        ch.r = _draw(t, "bitmask_aggregation");
        TranscriptLib.appendLabeled(t, "2nd_round_register_commitments", "");
        ch.phi = _draw(t, "constraints_aggregation");
        TranscriptLib.appendLabeled(t, "quotient", ArkSerialize.bw6Affine(p.q));
        ch.zeta = _draw(t, "evaluation_point");
        TranscriptLib.appendLabeled(
            t,
            "register_evaluations",
            abi.encodePacked(
                ArkSerialize.fr(p.keyX), ArkSerialize.fr(p.keyY), ArkSerialize.fr(p.psX), ArkSerialize.fr(p.psY)
            )
        );
        TranscriptLib.appendLabeled(t, "quotient_evaluation", ArkSerialize.fr(p.qZeta));
        TranscriptLib.appendLabeled(t, "shifted_linearization_evaluation", ArkSerialize.fr(p.rZetaOmega));
        for (uint256 i = 0; i < 5; i++) {
            ch.nus[i] = _draw(t, "opening_aggregation");
        }
        TranscriptLib.appendLabeled(t, "opening_proof_at_zeta", ArkSerialize.bw6Affine(p.wProof));
        TranscriptLib.appendLabeled(t, "opening_proof_at_zeta_omega", ArkSerialize.bw6Affine(p.rProof));
        ch.c = TranscriptLib.readRngU128(TranscriptLib.challenge(t, "fiat_shamir_rng"));
    }

    /// @dev The five commitments opened at zeta (keyset x, y, partial sums x, y, quotient), folded with the nus, and
    /// the linearisation polynomial at zeta * omega. `x1` and the linearisation scalars `b[2]`, `b[3]` are left
    /// for the caller.
    function _claims(Installed memory s, SimpleProof memory p, Challenges memory ch)
        private
        view
        returns (LinearPair memory q)
    {
        q = claimPoints(s, p);
        Fr[5] memory ys = [p.keyX, p.keyY, p.psX, p.psY, p.qZeta];
        q.a = new Fr[](5);
        q.b = new Fr[](5);
        q.y0 = Fr381.zero();
        for (uint256 i = 0; i < 5; i++) {
            q.a[i] = ch.nus[i];
            q.b[i] = Fr381.zero();
            q.y0 = Fr381.add(q.y0, Fr381.mul(ys[i], ch.nus[i]));
        }
        q.x0 = ch.zeta;
        q.y1 = p.rZetaOmega;
    }

    function _draw(Transcript memory t, bytes memory label) private pure returns (Fr memory) {
        return Fr381.fromUint(TranscriptLib.readU128(TranscriptLib.challenge(t, label)));
    }

    /// @dev Exactly ceil(k / 8) bytes with zero padding bits.
    function _validMask(bytes memory m, uint256 k) private pure returns (bool) {
        if (m.length != (k + 7) / 8) return false;
        if (k % 8 == 0) return true;
        return uint8(m[m.length - 1]) >> (k % 8) == 0;
    }

    /// @dev Rejects only the identity. Curve and subgroup membership are not checked here: the signature check in
    /// `verifyAggSig` (EIP-2537 precompiles, or `Bls381` without them) checks both for the same bytes, and a verifying
    /// proof makes apk the sum of keyset points.
    function _decodeApk(bytes memory apk) private pure returns (Fr memory x, Fr memory y) {
        require(apk.length == 128, "Apk: apk length");
        x = Fr381.fromEip2537At(apk, 0);
        y = Fr381.fromEip2537At(apk, 64);
        require(!(Fr381.isZero(x) && Fr381.isZero(y)), "Apk: apk is the identity");
    }
}
