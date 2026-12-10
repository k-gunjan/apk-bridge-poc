// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {IApkVerifier} from "./IApkVerifier.sol";
import {IBlsAggSigVerifier} from "./IBlsAggSigVerifier.sol";
import {Apk, Installed, Keyset} from "./apk/Apk.sol";
import {BitmaskTables} from "./common/poly/BitmaskSum.sol";
import {Kzg, VerifierKey} from "./apk/pcs/Kzg.sol";
import {G2Lines} from "./common/bw6767/G2Lines.sol";

/// The APK-381 proof check, shared by the verifiers: BLS12-381 keys, proofs over BW6-767. It holds the KZG verifier key
/// and the line tables of its two G2 points, fixed at construction; a verifier for another key is a new deployment. The
/// tables must have been built by the `G2Lines` contract given to the constructor.
///
/// The constructor looks the tables up by keccak256 of each G2 point's 192 bytes, taken from the same `vkBytes` that
/// give the key. So it takes only the tables of its own key's points, whoever built them: `build` is open to anyone,
/// computes a point's tables on-chain from the point alone and never overwrites them, and tables built for other points
/// are never read. The 6 table addresses are immutables, and a table's data is its contract's code, which cannot
/// change.
///
/// Trust: `vkBytes` and `g2Lines_` are both constructor arguments, so they come from the same source and are trusted
/// together: in production, the deployment that a referendum approves. Nothing here checks either one: not that the
/// key comes from the real setup, and not that `g2Lines_` runs the real `G2Lines` code. A contract whose `linesOf`
/// returns another point's tables would make the pairing use the wrong G2 point, and could accept a forged proof. So
/// whoever approves the deployment must check both: the key against the setup, and the code at `g2Lines_` against
/// the `G2Lines` source.
///
/// The verifier key and the registered keyset commitments are stored decoded.
///
/// The signature check is in its own contract, `sigVerifier`, so that this one stays under the code-size limit. Where
/// the signature check and the APK proof do not fit in one transaction, anyone can run each in its own: `checkAggSig`
/// and `checkAggKey` record a check that passed, and `verifyAggSig` and `verifyAggKey` then only look it up. Without a
/// record they run the check themselves. A record covers exactly the inputs that were checked, and stays true: the
/// result depends only on them, on the fixed verifier key and on the keyset commitment, which is stored under its hash
/// and never changes.
abstract contract ApkVerifierBase is IApkVerifier {
    event Checked(bytes32 indexed id);

    IBlsAggSigVerifier public immutable sigVerifier;
    G2Lines public immutable g2Lines;
    BitmaskTables public immutable bitmaskTables;

    /// The line tables of g2 and of tau g2. Immutables cannot be arrays.
    address private immutable g20;
    address private immutable g21;
    address private immutable g22;
    address private immutable tau0;
    address private immutable tau1;
    address private immutable tau2;

    VerifierKey private vk;
    /// keccak256 of the keyset commitment's bytes => the commitment decoded, with its domain constants.
    mapping(bytes32 => Keyset) private keysets;
    /// `sigId` or `keyId` of the checks that passed.
    mapping(bytes32 => bool) public checked;

    constructor(bytes memory vkBytes, IBlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_) {
        require(address(sigVerifier_).code.length != 0, "ApkVerifier: no sig verifier");
        sigVerifier = sigVerifier_;
        require(address(bitmaskTables_).code.length != 0, "ApkVerifier: no bitmask tables");
        bitmaskTables = bitmaskTables_;
        vk = Kzg.decodeVk(vkBytes);
        g2Lines = g2Lines_;
        address[3] memory t = g2Lines_.linesOf(Kzg.vkPointHash(vkBytes, 1));
        (g20, g21, g22) = (t[0], t[1], t[2]);
        t = g2Lines_.linesOf(Kzg.vkPointHash(vkBytes, 2));
        (tau0, tau1, tau2) = (t[0], t[1], t[2]);
    }

    /// Registers a keyset commitment under the keccak256 of its bytes. Returns false if it is malformed.
    ///
    /// Open to anyone on purpose. The hash is computed here from the bytes, and decoding depends on the
    /// bytes alone, so a hash always maps to the keyset it names, whoever registers it. A registered entry
    /// is never overwritten: registering it again returns true and writes nothing. Registering grants no
    /// authority. A client uses only the hash its own owner installs, so other entries go unused, and their
    /// storage is paid by whoever registered them. Off-chain readers should take the active keyset from
    /// the client, not from `KeysetCommitmentRegistered`.
    ///
    /// Because registration is permissionless and entries are shared, one verifier can serve several
    /// clients (such as `BeefyClient`s for different chains) that share a verifier key.
    function registerKeysetCommitment(bytes calldata keysetCommitment) external returns (bool) {
        bytes32 hash = keccak256(keysetCommitment);
        if (keysets[hash].domain.n != 0) return true;
        (bool ok, Keyset memory k) = Apk.tryDecodeKeyset(keysetCommitment);
        if (!ok) return false;
        keysets[hash] = k;
        // Only our own libraries are called above (no external contract), so no reentrancy can reorder this event.
        // forge-lint: disable-next-line(reentrancy-events)
        emit KeysetCommitmentRegistered(hash);
        return true;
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
        if (!_verifyAggKey(keysetCommitmentHash, apkG1, bitmask, proof)) return false;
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
    ) external view returns (bool) {
        if (checked[keyId(keysetCommitmentHash, apkG1, bitmask, proof)]) return true;
        return _verifyAggKey(keysetCommitmentHash, apkG1, bitmask, proof);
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

    function _record(bytes32 id) internal {
        checked[id] = true;
        // Callers call only `sigVerifier` (immutable, ours, view) and our libraries first: nothing can reenter.
        // forge-lint: disable-next-line(reentrancy-events)
        emit Checked(id);
    }

    function _verifyAggKey(
        bytes32 keysetCommitmentHash,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) private view returns (bool) {
        return Apk.verifySimple(_installed(keysetCommitmentHash), apkG1, bitmask, proof);
    }

    /// The verifier key and the registered keyset of the hash, prepared for `Apk`.
    function _installed(bytes32 keysetCommitmentHash) internal view returns (Installed memory s) {
        Keyset storage k = keysets[keysetCommitmentHash];
        require(k.domain.n != 0, "ApkVerifier: keyset not registered");
        s = Apk.prepare(vk, _lines(), k);
        s.tables = bitmaskTables;
    }

    function _lines() private view returns (address[] memory l) {
        l = new address[](6);
        (l[0], l[1], l[2], l[3], l[4], l[5]) = (g20, g21, g22, tau0, tau1, tau2);
    }
}
