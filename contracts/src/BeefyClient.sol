// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {IApkVerifier} from "./IApkVerifier.sol";
import {IBeefyClient} from "./IBeefyClient.sol";
import {ApkProofLib} from "./apk/ApkProof.sol";
import {Bitmask} from "./common/bytes/BitMask.sol";

/// Light client of a BEEFY chain whose validators sign with BLS12-381. It keeps the latest verified MMR root.
///
/// `submit` is open to anyone: a commitment is accepted only with an aggregate signature over it and an APK proof
/// that the signers are validators of the current set, at least BEEFY's threshold of them.
///
/// Trust: `owner` installs the keyset commitment of the current validator set, and whoever controls it decides
/// who the validators are. `submit` is only as safe as that commitment. The owner and the verifier cannot be
/// changed once set, so a change of either is a new deployment.
contract BeefyClient is IBeefyClient {
    /// `Commitment` as SCALE: compact(1) ‖ "mh" ‖ compact(32) ‖ root ‖ block number u32 LE ‖ set id u64 LE.
    uint256 internal constant COMMITMENT_LENGTH = 48;

    address public immutable owner;
    IApkVerifier public apkVerifier;

    uint64 private setId;
    bytes private keysetCommitment;
    uint32 private headBlockNumber;
    bytes32 private headMmrRoot;

    event NewMMRRoot(bytes32 mmrRoot, uint32 blockNumber);
    event ApkVerifierSet(address apkVerifier);
    event KeysetCommitmentSet(uint64 setId);

    error NotOwner();
    error ApkVerifierAlreadySet();
    error InvalidApkVerifier();
    error ApkVerifierNotSet();
    error KeysetCommitmentNotSet();
    error InvalidKeysetCommitment();
    error StaleSetId();
    error SetIdConflict();
    error InvalidCommitment();
    error StaleCommitment();
    error WrongSetId();
    error InvalidBitmask();
    error BelowThreshold(uint256 signers, uint256 threshold);
    error InvalidSignature();
    error InvalidProof();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_) {
        require(owner_ != address(0), "BeefyClient: zero owner");
        owner = owner_;
    }

    /// Sets the verifier, once.
    function setApkVerifier(IApkVerifier verifier) external onlyOwner {
        if (address(apkVerifier) != address(0)) revert ApkVerifierAlreadySet();
        if (address(verifier).code.length == 0) revert InvalidApkVerifier();
        apkVerifier = verifier;
        emit ApkVerifierSet(address(verifier));
    }

    /// Installs the keyset commitment of validator set `newSetId`. Set ids never decrease, and an id that is
    /// already installed accepts only the same commitment.
    function setKeysetCommitment(uint64 newSetId, bytes calldata newKeysetCommitment) external onlyOwner {
        if (address(apkVerifier) == address(0)) revert ApkVerifierNotSet();
        if (keysetCommitment.length != 0) {
            if (newSetId < setId) revert StaleSetId();
            if (newSetId == setId) {
                if (keccak256(newKeysetCommitment) != keccak256(keysetCommitment)) revert SetIdConflict();
                return;
            }
        }
        if (!apkVerifier.checkKeysetCommitment(newKeysetCommitment)) revert InvalidKeysetCommitment();
        setId = newSetId;
        keysetCommitment = newKeysetCommitment;
        emit KeysetCommitmentSet(newSetId);
    }

    /// Verifies a signed commitment and stores its MMR root as the head. `commitment` is the 48 bytes the
    /// validators signed; `apkG1`, `apkG2` and `asigG1` the aggregate key in both groups and the aggregate signature.
    function submit(
        bytes calldata commitment,
        bytes calldata apkG1,
        bytes calldata apkG2,
        bytes calldata asigG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) external {
        _checkFresh(commitment);
        bytes memory keysetCommitmentBytes = _checkSigners(bitmask);
        _verifySig(commitment, apkG1, apkG2, asigG1);
        _verifyKey(keysetCommitmentBytes, apkG1, bitmask, proof);
        _storeHead(commitment);
    }

    function beefyHead() external view returns (uint32 blockNumber, bytes32 mmrRoot) {
        return (headBlockNumber, headMmrRoot);
    }

    function currentKeysetCommitment() external view returns (uint64, bytes memory) {
        return (setId, keysetCommitment);
    }

    /// The verifier and a keyset commitment are set, the block is newer than the head and the set id is the current one.
    function _checkFresh(bytes calldata commitment) private view {
        if (address(apkVerifier) == address(0)) revert ApkVerifierNotSet();
        if (keysetCommitment.length == 0) revert KeysetCommitmentNotSet();
        (, uint32 blockNumber, uint64 commitmentSetId) = _decodeCommitment(commitment);
        if (blockNumber <= headBlockNumber) revert StaleCommitment();
        if (commitmentSetId != setId) revert WrongSetId();
    }

    /// The bitmask has one bit per validator and at least BEEFY's threshold, `n - (n-1)/3`, are set. Returns the
    /// keyset commitment.
    function _checkSigners(bytes calldata bitmask) private view returns (bytes memory keysetCommitmentBytes) {
        keysetCommitmentBytes = keysetCommitment;
        uint256 size = ApkProofLib.keysetSize(keysetCommitmentBytes);
        if (!Bitmask.isValid(bitmask, size)) revert InvalidBitmask();
        uint256 signers = Bitmask.countOnes(bitmask);
        uint256 required = size - (size - 1) / 3;
        if (signers < required) revert BelowThreshold(signers, required);
    }

    function _verifySig(bytes calldata commitment, bytes calldata apkG1, bytes calldata apkG2, bytes calldata asigG1)
        private
        view
    {
        if (!apkVerifier.verifyAggSig(commitment, apkG1, apkG2, asigG1)) revert InvalidSignature();
    }

    function _verifyKey(
        bytes memory keysetCommitmentBytes,
        bytes calldata apkG1,
        bytes calldata bitmask,
        bytes calldata proof
    ) private view {
        if (!apkVerifier.verifyAggKey(keysetCommitmentBytes, apkG1, bitmask, proof)) {
            revert InvalidProof();
        }
    }

    function _storeHead(bytes calldata commitment) private {
        (bytes32 mmrRoot, uint32 blockNumber,) = _decodeCommitment(commitment);
        headBlockNumber = blockNumber;
        headMmrRoot = mmrRoot;
        emit NewMMRRoot(mmrRoot, blockNumber);
    }

    /// The only canonical encoding of a commitment with one 32-byte "mh" payload entry.
    function _decodeCommitment(bytes calldata c)
        private
        pure
        returns (bytes32 mmrRoot, uint32 blockNumber, uint64 commitmentSetId)
    {
        if (c.length != COMMITMENT_LENGTH || c[0] != 0x04 || c[1] != "m" || c[2] != "h" || c[3] != 0x80) {
            revert InvalidCommitment();
        }
        mmrRoot = bytes32(c[4:36]);
        blockNumber = uint32(_le(c[36:40]));
        commitmentSetId = uint64(_le(c[40:48]));
    }

    function _le(bytes calldata b) private pure returns (uint256 x) {
        for (uint256 i = b.length; i > 0; i--) {
            x = (x << 8) | uint8(b[i - 1]);
        }
    }
}
