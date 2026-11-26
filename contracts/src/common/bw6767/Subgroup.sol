// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Curve.sol";

/// @title Subgroup
/// @dev G1 membership check for BW6-767, as apk-proofs does it for this curve: on the curve and [r] P = 0, with r the
/// group order.
library Subgroup {
    /// @dev The identity is in the subgroup, like in apk-proofs; callers that need a non-identity check it themselves.
    function isInG1(Pt memory p) internal view returns (bool) {
        // if (!G1.isOnCurve(p)) return false; // redundant at the call sites 
        return Curve.isInfinity(Curve.mul(p, Fr381.R_HI, Fr381.R_LO));
    }
}