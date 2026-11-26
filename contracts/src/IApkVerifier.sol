// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// Checks for the two halves of a BEEFY justification signed with BLS12-381: the aggregate signature, and the
/// APK proof that the aggregate key is the sum of the keys a bitmask selects from a keyset commitment.
///
/// Signatures and H(m) are in G1, public keys in G2; apkG1 is the G1 twin of apkG2. Points are in EIP-2537
/// encoding (G1: 128 bytes, G2: 256 bytes).
interface IApkVerifier {
    /// True if `keysetCommitment` is well formed: 400 bytes, both points on the curve and in G1,
    /// 0 < keysetSize < domainSize, and a supported domain size. Never reverts.
    function checkKeysetCommitment(bytes calldata keysetCommitment) external view returns (bool);

    /// Checks e(asig + t·apkG1, g2) == e(H(m) + t·g1, apkG2), with H(m) computed from `message`, the 48-byte SCALE
    /// commitment, and never taken from the caller.
    ///
    /// Returns false if the equation does not hold. Reverts on a wrong length, a point not on the curve or not in
    /// the subgroup, or apkG1 / apkG2 at infinity.
    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool);

    /// Checks the APK proof that apkG1 is the sum of the keys `bitmask` selects from `keysetCommitment`, which must
    /// have passed `checkKeysetCommitment`. The bitmask has bit i set for validator i, LSB first, padding bits zero.
    ///
    /// Returns false if the proof does not verify. Reverts on malformed input.
    function verifyAggKey(
        bytes calldata keysetCommitment,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external view returns (bool);
}
