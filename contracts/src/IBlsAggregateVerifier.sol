// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// Verifies an aggregate BLS12-381 signature.
///
/// Signatures and H(m) in G1, public keys in G2; apk_G1 is the G1 twin
/// that the APK proof proves. Checked equation:
///     e(asig + t·apk_G1, g2) == e(H(m) + t·g1, apk_G2)
/// with H(m) computed by the implementation from `message`, never taken from the caller.
interface IBlsAggregateVerifier {
    /// message = the 48-byte SCALE Commitment; points in EIP-2537 encoding
    /// (G1: 128 bytes, G2: 256 bytes).
    ///
    /// Returns false if the equation does not hold. Reverts on malformed input: a wrong length,
    /// a point not on the curve or not in the subgroup, or apk_G1 / apk_G2 at infinity.
    function verifyAggregate(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool);
}
