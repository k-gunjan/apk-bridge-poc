// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../math/ModExp.sol";
import "../bw6767/Fr381.sol";

/// @dev A multiplicative subgroup of Fr381* of order n. BLS12-381's base field has two-adicity 1, so n is
/// not a power of two: it is one of APK381_DOMAIN_SIZES.
struct Domain {
    uint256 n;
    Fr omega;
    Fr omegaInv;
    Fr nInv;
}

/// @dev Lagrange data at a point zeta (apk-proofs `LagrangeEvaluations`).
struct Lagrange {
    Fr vanishing;
    Fr lFirst;
    Fr lLast;
    Fr zetaMinusOmegaInv;
    Fr zetaOmega;
}

/// @title DomainLib
library DomainLib {
    /// @dev ark-ff's multiplicative generator of Fr381 is 2.
    uint256 internal constant GENERATOR = 2;

    /// @dev apk-proofs `APK381_DOMAIN_SIZES`: divisors of 3 * 11 * 23 * 47 * 10177 without 10177 and 30531.
    function sizes() internal pure returns (uint256[30] memory) {
        return [
            uint256(1),
            3,
            11,
            23,
            33,
            47,
            69,
            141,
            253,
            517,
            759,
            1081,
            1551,
            3243,
            11891,
            35673,
            111947,
            234071,
            335841,
            478319,
            702213,
            1434957,
            2574781,
            5261509,
            7724343,
            11001337,
            15784527,
            33004011,
            121014707,
            363044121
        ];
    }

    function isSupportedSize(uint256 n) internal pure returns (bool) {
        uint256[30] memory s = sizes();
        for (uint256 i = 0; i < 30; i++) {
            if (s[i] == n) return true;
        }
        return false;
    }

    /// @dev omega = 2^((r - 1) / n), n a divisor of r - 1.
    function make(uint256 n) internal view returns (Domain memory d) {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(n != 0 && n < (1 << 64), "Domain: size");
        (uint256 qhi, uint256 qlo) = _rMinus1DivBy(n);
        bytes memory out = ModExp.modexp(
            abi.encodePacked(uint256(0), GENERATOR),
            abi.encodePacked(qhi, qlo),
            abi.encodePacked(Fr381.R_HI, Fr381.R_LO)
        );
        (uint256 hi, uint256 lo) = abi.decode(out, (uint256, uint256));
        Fr memory omega = Fr(hi, lo);
        d = Domain(n, omega, Fr381.inverse(omega), Fr381.inverse(Fr381.fromUint(n)));
    }

    /// @dev Z = zeta^n - 1, L_0(zeta), L_{n-1}(zeta), zeta - omega^-1, zeta * omega, and the bitmask polynomial
    /// at zeta: b(zeta) = Z/n * sum over set bits i of 1 / (zeta * omega^-i - 1).
    /// Reverts if zeta is a root of unity of the checked rows.
    function evaluate(Domain memory d, Fr memory zeta, bytes memory mask, uint256 k)
        internal
        view
        returns (Lagrange memory l, Fr memory bZeta)
    {
        (Fr memory num, Fr memory den) = _bitmaskSum(d, zeta, mask, k);
        Fr memory one = Fr381.one();
        Fr[] memory dens = new Fr[](3);
        dens[0] = Fr381.sub(zeta, one);
        dens[1] = Fr381.sub(Fr381.mul(d.omega, zeta), one);
        dens[2] = den;
        Fr[] memory invs = Fr381.batchInverse(dens);
        l.vanishing = Fr381.sub(Fr381.pow(zeta, d.n), one);
        Fr memory zOverN = Fr381.mul(l.vanishing, d.nInv);
        l.lFirst = Fr381.mul(zOverN, invs[0]);
        l.lLast = Fr381.mul(zOverN, invs[1]);
        l.zetaMinusOmegaInv = Fr381.sub(zeta, d.omegaInv);
        l.zetaOmega = Fr381.mul(zeta, d.omega);
        bZeta = Fr381.mul(zOverN, Fr381.mul(num, invs[2]));
    }

    /// @dev The sum over set bits i of 1 / (zeta * omega^-i - 1) as a fraction num / den, so that the loop needs no
    /// inversion. Each step's temporaries are freed: memory does not grow with k. den is zero if a term's
    /// denominator is, which makes `evaluate`'s inversion revert.
    function _bitmaskSum(Domain memory d, Fr memory zeta, bytes memory mask, uint256 k)
        private
        view
        returns (Fr memory num, Fr memory den)
    {
        Fr memory one = Fr381.one();
        num = Fr381.zero();
        den = Fr381.one();
        Fr memory acc = Fr(zeta.hi, zeta.lo);
        uint256 m0;
        assembly ("memory-safe") {
            m0 := mload(0x40)
        }
        for (uint256 i = 0; i < k; i++) {
            if ((uint8(mask[i >> 3]) >> (i & 7)) & 1 == 1) {
                // num / den + 1 / t = (num t + den) / (den t)
                Fr memory t = Fr381.sub(acc, one);
                _set(num, Fr381.add(Fr381.mul(num, t), den));
                _set(den, Fr381.mul(den, t));
            }
            _set(acc, Fr381.mul(acc, d.omegaInv));
            assembly ("memory-safe") {
                mstore(0x40, m0)
            }
        }
    }

    function _set(Fr memory dst, Fr memory src) private pure {
        (dst.hi, dst.lo) = (src.hi, src.lo);
    }

    /// @dev (r - 1) / n as a two-word integer; reverts unless n divides r - 1.
    function _rMinus1DivBy(uint256 n) private pure returns (uint256 qhi, uint256 qlo) {
        uint256 hi = Fr381.R_HI;
        uint256 lo = Fr381.R_LO - 1;
        qhi = hi / n;
        uint256 t = ((hi % n) << 128) | (lo >> 128);
        uint256 q1 = t / n;
        t = ((t % n) << 128) | (lo & type(uint128).max);
        uint256 q0 = t / n;
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(t % n == 0, "Domain: n does not divide r-1");
        qlo = (q1 << 128) | q0;
    }
}