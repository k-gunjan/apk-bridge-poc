// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {ApkVerifierBase} from "./ApkVerifierBase.sol";
import {IBlsAggSigVerifier} from "./IBlsAggSigVerifier.sol";
import {G2Lines} from "./common/bw6767/G2Lines.sol";
import {BitmaskTables} from "./common/poly/BitmaskSum.sol";

/// APK-381 verifier for chains without the EIP-2537 precompiles, such as Passeo Asset Hub, with the signature check of
/// `PassetHubBlsAggSigVerifier`. There, deploy it linked to the libraries of src/passethub/bw6767, which have the same functions as
/// the ones it is compiled against, and with a `HubG2Lines` (tables of the other kind make every proof fail).
///
/// Where the signature check and the APK proof do not fit in one transaction, anyone can run each in its own:
/// `checkAggSig` and `checkAggKey` record a check that passed, and `verifyAggSig` and `verifyAggKey` then only look it up.
/// Without a record they run the check themselves.
///
/// A record covers exactly the inputs that were checked, and stays true: the result depends only on them, on the fixed
/// verifier key and on the keyset commitment, which is stored under its hash and never changes.
contract PassetHubApkVerifier is ApkVerifierBase {
    event Checked(bytes32 indexed id);

    IBlsAggSigVerifier public immutable sigVerifier;
    /// `sigId` or `keyId` of the checks that passed.
    mapping(bytes32 => bool) public checked;

    constructor(bytes memory vkBytes, IBlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_)
        ApkVerifierBase(vkBytes, g2Lines_, bitmaskTables_)
    {
        require(address(sigVerifier_).code.length != 0, "ApkVerifier: no sig verifier");
        sigVerifier = sigVerifier_;
    }

    /// Checks the signature and records it if it is valid. Returns and reverts as `IApkVerifier.verifyAggSig`.
    function checkAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        returns (bool)
    {
        if (!sigVerifier.verifyAggSig(message, apkG1, apkG2, asigG1)) return false;
        _record(sigId(message, apkG1, apkG2, asigG1));
        return true;
    }

    /// Checks the APK proof and records it if it is valid. Returns and reverts as `IApkVerifier.verifyAggKey`.
    function checkAggKey(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external returns (bool) {
        if (!super.verifyAggKey(keysetCommitmentHash, apkG1, bitmask, proof)) return false;
        _record(keyId(keysetCommitmentHash, apkG1, bitmask, proof));
        return true;
    }

    function verifyAggSig(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        external
        view
        returns (bool)
    {
        if (checked[sigId(message, apkG1, apkG2, asigG1)]) return true;
        return sigVerifier.verifyAggSig(message, apkG1, apkG2, asigG1);
    }

    function verifyAggKey(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) public view override returns (bool) {
        if (checked[keyId(keysetCommitmentHash, apkG1, bitmask, proof)]) return true;
        return super.verifyAggKey(keysetCommitmentHash, apkG1, bitmask, proof);
    }

    /// The record of a signature check. abi.encode, so that no two lists of inputs give the same bytes.
    function sigId(bytes calldata message, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode("sig", message, apkG1, apkG2, asigG1));
    }

    /// The record of an APK proof check.
    function keyId(bytes32 keysetCommitmentHash, bytes calldata apkG1, bytes calldata bitmask, bytes calldata proof)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode("key", keysetCommitmentHash, apkG1, bitmask, proof));
    }

    function _record(bytes32 id) private {
        checked[id] = true;
        // Callers call only `sigVerifier` (immutable, ours, view) and our libraries first: nothing can reenter.
        // forge-lint: disable-next-line(reentrancy-events)
        emit Checked(id);
    }
}
