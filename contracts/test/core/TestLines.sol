// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {BitmaskTables} from "../../src/core/poly/BitmaskSum.sol";

import "../../src/core/apk/pcs/Kzg.sol";
import "../../src/core/bw6767/G2Lines.sol";

/// Builds line tables for the tests.
library TestLines {
    /// The whole table of one point.
    function build(G2Lines g, bytes memory point) internal {
        for (uint256 i = 0; i < MillerPlan.STAGES; i++) {
            g.build(point);
        }
    }

    /// A contract with the tables of a verifier key's two G2 points.
    function forVk(bytes memory vk) internal returns (G2Lines g) {
        g = new G2Lines();
        VerifierKey memory k = Kzg.decodeVk(vk);
        build(g, Curve.toBe192(k.g2));
        build(g, Curve.toBe192(k.tauG2));
    }

    /// The addresses of the tables of `qs`, as `Pairing.pairingCheck` takes them.
    function addresses(G2Lines g, Pt[] memory qs) internal view returns (address[] memory l) {
        l = new address[](3 * qs.length);
        for (uint256 i = 0; i < qs.length; i++) {
            address[3] memory t = g.linesOf(keccak256(Curve.toBe192(qs[i])));
            (l[3 * i], l[3 * i + 1], l[3 * i + 2]) = (t[0], t[1], t[2]);
        }
    }

    function vkAddresses(G2Lines g, bytes memory vk) internal view returns (address[] memory) {
        VerifierKey memory k = Kzg.decodeVk(vk);
        Pt[] memory qs = new Pt[](2);
        (qs[0], qs[1]) = (k.g2, k.tauG2);
        return addresses(g, qs);
    }

    /// Builds what is missing and returns the addresses.
    function forPoints(G2Lines g, Pt[] memory qs) internal returns (address[] memory) {
        for (uint256 i = 0; i < qs.length; i++) {
            build(g, Curve.toBe192(qs[i]));
        }
        return addresses(g, qs);
    }
}
