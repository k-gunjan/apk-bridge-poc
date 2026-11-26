// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../../common/bw6767/Fr381.sol";
import "../../common/poly/Domain.sol";

/// @dev Register evaluations at zeta in the basic scheme: the bitmask is public, so only the key
/// coordinates (x2, y2) and the running sum (x1, y1) are in the proof.
struct AffineEvals {
    Fr keyX;
    Fr keyY;
    Fr psX;
    Fr psY;
}

/// @title AffineAddition
/// @dev apk-proofs `AffineAdditionEvaluations`: the constraints of the accumulator that adds the selected
/// public keys one by one, starting at the seed h = (0, 2) and ending at apk + h.
library AffineAddition {
    uint256 internal constant SEED_Y = 2;

    /// @dev The five constraint polynomials at zeta, with b = b(zeta) and the apk + h coordinates.
    function constraints(AffineEvals memory e, Fr memory b, Lagrange memory l, Fr memory apkPlusHx, Fr memory apkPlusHy)
        internal
        view
        returns (Fr[5] memory a)
    {
        (a[0], a[1]) = _additionConstraints(e, b, l.zetaMinusOmegaInv);
        a[2] = Fr381.mul(b, Fr381.sub(Fr381.one(), b));
        // (x1 - h.x) L_0 + (x1 - (apk + h).x) L_{n-1}, and likewise for y
        a[3] = Fr381.add(Fr381.mul(e.psX, l.lFirst), Fr381.mul(Fr381.sub(e.psX, apkPlusHx), l.lLast));
        a[4] = Fr381.add(
            Fr381.mul(Fr381.sub(e.psY, Fr381.fromUint(SEED_Y)), l.lFirst),
            Fr381.mul(Fr381.sub(e.psY, apkPlusHy), l.lLast)
        );
    }

    /// @dev (zeta - omega^-1) times
    /// c1 = b ((x1 - x2)^2 (x1 + x2) - (y2 - y1)^2) - (1 - b) y1,
    /// c2 = b ((x1 - x2) y1 + (y2 - y1) x1) - (1 - b) x1.
    function _additionConstraints(AffineEvals memory e, Fr memory b, Fr memory zetaMinusOmegaInv)
        private
        view
        returns (Fr memory a1, Fr memory a2)
    {
        Fr memory notB = Fr381.sub(Fr381.one(), b);
        Fr memory dx = Fr381.sub(e.psX, e.keyX);
        Fr memory dy = Fr381.sub(e.keyY, e.psY);
        Fr memory t = Fr381.sub(Fr381.mul(Fr381.square(dx), Fr381.add(e.psX, e.keyX)), Fr381.square(dy));
        a1 = Fr381.mul(zetaMinusOmegaInv, Fr381.sub(Fr381.mul(b, t), Fr381.mul(notB, e.psY)));
        t = Fr381.add(Fr381.mul(dx, e.psY), Fr381.mul(dy, e.psX));
        a2 = Fr381.mul(zetaMinusOmegaInv, Fr381.sub(Fr381.mul(b, t), Fr381.mul(notB, e.psX)));
    }

    /// @dev w = a1 + phi a2 + phi^2 a3 + phi^3 a4 + phi^4 a5.
    function aggregate(Fr[5] memory a, Fr memory phi) internal view returns (Fr memory) {
        Fr[] memory coeffs = new Fr[](5);
        for (uint256 i = 0; i < 5; i++) {
            coeffs[i] = a[i];
        }
        return Fr381.horner(coeffs, phi);
    }

    /// @dev Scalars of the linearisation commitment r_comm = ps0 * s0 + ps1 * s1
    /// (`restore_commitment_to_linearization_polynomial`).
    function linearization(AffineEvals memory e, Fr memory b, Fr memory phi, Fr memory zetaMinusOmegaInv)
        internal
        view
        returns (Fr memory s0, Fr memory s1)
    {
        Fr memory notB = Fr381.sub(Fr381.one(), b);
        Fr memory dx = Fr381.sub(e.psX, e.keyX);
        Fr memory dy = Fr381.sub(e.psY, e.keyY);
        // (x1 - x2)^2 b + (y1 - y2) b phi + (1 - b) phi
        Fr memory t0 = Fr381.add(
            Fr381.add(Fr381.mul(b, Fr381.square(dx)), Fr381.mul(Fr381.mul(b, dy), phi)), Fr381.mul(notB, phi)
        );
        // (1 - b) + b (x1 - x2) phi
        Fr memory t1 = Fr381.add(notB, Fr381.mul(Fr381.mul(b, dx), phi));
        s0 = Fr381.mul(zetaMinusOmegaInv, t0);
        s1 = Fr381.mul(zetaMinusOmegaInv, t1);
    }

    /// @dev (0, 2) + (ax, ay) on y^2 = x^3 + 4. The seed has order 3 and is outside G1, so for an apk in G1
    /// the sum is never the identity or a doubling, with one exception handled here: apk = h gives 2h = -h.
    /// Reverts for apk = -h, whose sum is the identity (apk-proofs: "apk is the negated accumulator seed").
    function apkPlusSeed(Fr memory ax, Fr memory ay) internal view returns (Fr memory x, Fr memory y) {
        Fr memory two = Fr381.fromUint(SEED_Y);
        if (Fr381.isZero(ax)) {
            require(Fr381.eq(ay, two), "AffineAddition: apk is the negated seed");
            return (Fr381.zero(), Fr381.neg(two));
        }
        Fr memory lambda = Fr381.mul(Fr381.sub(ay, two), Fr381.inverse(ax));
        x = Fr381.sub(Fr381.square(lambda), ax);
        y = Fr381.sub(Fr381.mul(lambda, Fr381.neg(x)), two);
    }
}