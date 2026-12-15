// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "./Msm.sol";

/// @title Subgroup
/// @dev G1 membership check for BW6-767: `Msm.isTorsion`, equivalent to [r] P = 0 for the group order r.
library Subgroup {
    /// @dev p must be on the curve. The identity is in the subgroup, as in apk-proofs; callers that need a non-identity
    /// check it themselves.
    function isInG1(Pt memory p) internal view returns (bool) {
        // `Msm` is a linked library of ours, not an untrusted contract.
        // forge-lint: disable-next-line(calls-loop)
        return Msm.isTorsion(p);
    }
}
