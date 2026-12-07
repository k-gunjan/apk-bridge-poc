// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {BeefyClient} from "../src/BeefyClient.sol";
import {ApkVerifier} from "../src/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../src/BlsAggSigVerifier.sol";
import {IApkVerifier} from "../src/IApkVerifier.sol";
import {Bls12381} from "../src/Bls12381.sol";
import {TestLines} from "./TestLines.sol";
import {ApkFixtures} from "./fixtures/ApkFixtures.sol";

/// A verifier whose answers the test sets, so the client's own checks can be tested without proofs.
/// `verifyAggKey` also fails for any hash but the last registered one, so the client must pass the current one.
contract MockApkVerifier is IApkVerifier {
    bool public checkOk = true;
    bool public sigOk = true;
    bool public keyOk = true;
    bytes32 public lastRegistered;

    function set(bool check, bool sig, bool key) external {
        (checkOk, sigOk, keyOk) = (check, sig, key);
    }

    function registerKeysetCommitment(bytes calldata keysetCommitment) external returns (bool) {
        if (checkOk) lastRegistered = keccak256(keysetCommitment);
        return checkOk;
    }

    function verifyAggSig(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external view returns (bool) {
        return sigOk;
    }

    function verifyAggKey(bytes32 keysetCommitmentHash, bytes calldata, bytes calldata, bytes calldata)
        external
        view
        returns (bool)
    {
        return keyOk && keysetCommitmentHash == lastRegistered;
    }
}

abstract contract BeefyClientBase is Test {
    event NewMMRRoot(bytes32 mmrRoot, uint32 blockNumber);
    event ApkVerifierSet(address apkVerifier);
    event KeysetCommitmentSet(uint64 setId);

    address owner = makeAddr("owner");
    address relayer = makeAddr("relayer");

    /// SCALE `Commitment`: compact(1) ‖ "mh" ‖ compact(32) ‖ root ‖ block number u32 LE ‖ set id u64 LE.
    function _commitment(bytes32 root, uint32 number, uint64 id) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"046d6880", root, _le(number, 4), _le(id, 8));
    }

    function _le(uint256 x, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            out[i] = bytes1(uint8(x >> (8 * i)));
        }
    }
}

/// The client's checks, with a mock verifier.
contract BeefyClientTest is BeefyClientBase {
    BeefyClient client;
    MockApkVerifier mock;

    uint64 constant SET_ID = 5;
    bytes32 constant ROOT = keccak256("root");
    bytes constant APK = hex"01";
    bytes constant PROOF = hex"02";

    function setUp() public {
        client = new BeefyClient(owner);
        mock = new MockApkVerifier();
    }

    /// A 400-byte keyset commitment whose keysetSize field is `size`.
    function _kc(uint64 size) internal pure returns (bytes memory) {
        return abi.encodePacked(new bytes(384), uint64(11), size);
    }

    function _ready() internal {
        vm.startPrank(owner);
        client.setApkVerifier(mock);
        client.setKeysetCommitment(SET_ID, _kc(5));
        vm.stopPrank();
    }

    function _submit(bytes memory commitment, bytes memory bitmask) internal {
        vm.prank(relayer);
        client.submit(commitment, APK, APK, APK, bitmask, PROOF);
    }

    // ---------------------------------------------------------------- owner and verifier

    function test_owner() public {
        assertEq(client.owner(), owner);
        vm.expectRevert("BeefyClient: zero owner");
        new BeefyClient(address(0));
    }

    function test_setApkVerifier() public {
        vm.expectEmit(address(client));
        emit ApkVerifierSet(address(mock));
        vm.prank(owner);
        client.setApkVerifier(mock);
        assertEq(address(client.apkVerifier()), address(mock));
    }

    function test_setApkVerifierOnce() public {
        IApkVerifier other = new MockApkVerifier();
        vm.startPrank(owner);
        client.setApkVerifier(mock);
        vm.expectRevert(BeefyClient.ApkVerifierAlreadySet.selector);
        client.setApkVerifier(other);
        vm.stopPrank();
        assertEq(address(client.apkVerifier()), address(mock));
    }

    function test_setApkVerifierOnlyOwner() public {
        vm.prank(relayer);
        vm.expectRevert(BeefyClient.NotOwner.selector);
        client.setApkVerifier(mock);
    }

    function test_setApkVerifierNeedsCode() public {
        vm.startPrank(owner);
        vm.expectRevert(BeefyClient.InvalidApkVerifier.selector);
        client.setApkVerifier(IApkVerifier(makeAddr("eoa")));
        vm.stopPrank();
        // a failed call does not use up the one-time set
        vm.prank(owner);
        client.setApkVerifier(mock);
    }

    // ---------------------------------------------------------------- keyset commitment

    function test_setKeysetCommitment() public {
        vm.startPrank(owner);
        client.setApkVerifier(mock);
        vm.expectEmit(address(client));
        emit KeysetCommitmentSet(SET_ID);
        client.setKeysetCommitment(SET_ID, _kc(5));
        vm.stopPrank();
        (uint64 id, bytes32 kc) = client.currentKeysetCommitment();
        assertEq(id, SET_ID);
        assertEq(kc, keccak256(_kc(5)));
    }

    function test_noKeysetCommitmentYet() public view {
        (uint64 id, bytes32 kc) = client.currentKeysetCommitment();
        assertEq(id, 0);
        assertEq(kc, bytes32(0));
    }

    function test_setKeysetCommitmentOnlyOwner() public {
        vm.prank(owner);
        client.setApkVerifier(mock);
        vm.prank(relayer);
        vm.expectRevert(BeefyClient.NotOwner.selector);
        client.setKeysetCommitment(SET_ID, _kc(5));
    }

    function test_setKeysetCommitmentNeedsVerifier() public {
        vm.prank(owner);
        vm.expectRevert(BeefyClient.ApkVerifierNotSet.selector);
        client.setKeysetCommitment(SET_ID, _kc(5));
    }

    function test_setKeysetCommitmentMustBeValid() public {
        vm.prank(owner);
        client.setApkVerifier(mock);
        mock.set(false, true, true);
        vm.prank(owner);
        vm.expectRevert(BeefyClient.InvalidKeysetCommitment.selector);
        client.setKeysetCommitment(SET_ID, _kc(5));
    }

    function test_setIdsNeverDecrease() public {
        _ready();
        vm.startPrank(owner);
        vm.expectRevert(BeefyClient.StaleSetId.selector);
        client.setKeysetCommitment(SET_ID - 1, _kc(7));
        vm.stopPrank();
        (uint64 id, bytes32 kc) = client.currentKeysetCommitment();
        assertEq(id, SET_ID);
        assertEq(kc, keccak256(_kc(5)));
    }

    function test_sameSetIdSameCommitmentIsAccepted() public {
        _ready();
        // not re-checked: the stored one already passed
        mock.set(false, true, true);
        vm.prank(owner);
        client.setKeysetCommitment(SET_ID, _kc(5));
        (uint64 id,) = client.currentKeysetCommitment();
        assertEq(id, SET_ID);
    }

    function test_sameSetIdOtherCommitmentIsRejected() public {
        _ready();
        vm.prank(owner);
        vm.expectRevert(BeefyClient.SetIdConflict.selector);
        client.setKeysetCommitment(SET_ID, _kc(7));
    }

    function test_newerSetReplaces() public {
        _ready();
        vm.prank(owner);
        client.setKeysetCommitment(SET_ID + 1, _kc(7));
        (uint64 id, bytes32 kc) = client.currentKeysetCommitment();
        assertEq(id, SET_ID + 1);
        assertEq(kc, keccak256(_kc(7)));
    }

    function test_submitUsesNewerSet() public {
        _ready();
        vm.prank(owner);
        client.setKeysetCommitment(SET_ID + 1, _kc(7));
        _submit(_commitment(ROOT, 100, SET_ID + 1), hex"1f");
        (uint32 number,) = client.beefyHead();
        assertEq(number, 100);
    }

    // ---------------------------------------------------------------- submit

    function test_submitUpdatesHead() public {
        _ready();
        vm.expectEmit(address(client));
        emit NewMMRRoot(ROOT, 100);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
        (uint32 number, bytes32 root) = client.beefyHead();
        assertEq(number, 100);
        assertEq(root, ROOT);
    }

    function test_headIsEmptyAtStart() public view {
        (uint32 number, bytes32 root) = client.beefyHead();
        assertEq(number, 0);
        assertEq(root, bytes32(0));
    }

    function test_submitIsOpenToAnyone() public {
        _ready();
        vm.prank(makeAddr("stranger"));
        client.submit(_commitment(ROOT, 100, SET_ID), APK, APK, APK, hex"1f", PROOF);
        (uint32 number,) = client.beefyHead();
        assertEq(number, 100);
    }

    function test_newerBlockReplacesHead() public {
        _ready();
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
        _submit(_commitment(bytes32(uint256(2)), 101, SET_ID), hex"1b");
        (uint32 number, bytes32 root) = client.beefyHead();
        assertEq(number, 101);
        assertEq(root, bytes32(uint256(2)));
    }

    function test_submitNeedsVerifier() public {
        vm.expectRevert(BeefyClient.ApkVerifierNotSet.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
    }

    function test_submitNeedsKeysetCommitment() public {
        vm.prank(owner);
        client.setApkVerifier(mock);
        vm.expectRevert(BeefyClient.KeysetCommitmentNotSet.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
    }

    function test_rejectsStaleBlock() public {
        _ready();
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
        vm.expectRevert(BeefyClient.StaleCommitment.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
        vm.expectRevert(BeefyClient.StaleCommitment.selector);
        _submit(_commitment(ROOT, 99, SET_ID), hex"1b");
    }

    function test_rejectsBlockZero() public {
        _ready();
        vm.expectRevert(BeefyClient.StaleCommitment.selector);
        _submit(_commitment(ROOT, 0, SET_ID), hex"1b");
    }

    function test_rejectsWrongSetId() public {
        _ready();
        vm.expectRevert(BeefyClient.WrongSetId.selector);
        _submit(_commitment(ROOT, 100, SET_ID + 1), hex"1b");
        vm.expectRevert(BeefyClient.WrongSetId.selector);
        _submit(_commitment(ROOT, 100, SET_ID - 1), hex"1b");
    }

    function test_rejectsMalformedCommitment() public {
        _ready();
        bytes memory good = _commitment(ROOT, 100, SET_ID);
        // wrong length
        vm.expectRevert(BeefyClient.InvalidCommitment.selector);
        _submit(abi.encodePacked(good, hex"00"), hex"1b");
        vm.expectRevert(BeefyClient.InvalidCommitment.selector);
        _submit(new bytes(47), hex"1b");
        // each fixed byte: compact(1), "m", "h", compact(32)
        for (uint256 i = 0; i < 4; i++) {
            bytes memory bad = _commitment(ROOT, 100, SET_ID);
            bad[i] = bytes1(uint8(bad[i]) ^ 0x01);
            vm.expectRevert(BeefyClient.InvalidCommitment.selector);
            _submit(bad, hex"1b");
        }
    }

    function test_rejectsBadBitmask() public {
        _ready();
        bytes memory c = _commitment(ROOT, 100, SET_ID);
        // too long, too short, a padding bit set
        vm.expectRevert(BeefyClient.InvalidBitmask.selector);
        _submit(c, hex"001f");
        vm.expectRevert(BeefyClient.InvalidBitmask.selector);
        _submit(c, "");
        vm.expectRevert(BeefyClient.InvalidBitmask.selector);
        _submit(c, hex"3f");
    }

    /// Five validators need four signers: 5 - (5 - 1) / 3.
    function test_threshold() public {
        _ready();
        bytes memory c = _commitment(ROOT, 100, SET_ID);
        vm.expectRevert(abi.encodeWithSelector(BeefyClient.BelowThreshold.selector, 3, 4));
        _submit(c, hex"07");
        _submit(c, hex"1b");
    }

    function test_thresholdForOtherSizes() public {
        vm.startPrank(owner);
        client.setApkVerifier(mock);
        client.setKeysetCommitment(SET_ID, _kc(7));
        vm.stopPrank();
        bytes memory c = _commitment(ROOT, 100, SET_ID);
        // 7 - 6 / 3 = 5
        vm.expectRevert(abi.encodeWithSelector(BeefyClient.BelowThreshold.selector, 4, 5));
        _submit(c, hex"0f");
        _submit(c, hex"1f");
    }

    function test_rejectsBadSignature() public {
        _ready();
        mock.set(true, false, true);
        vm.expectRevert(BeefyClient.InvalidSignature.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
    }

    function test_rejectsBadProof() public {
        _ready();
        mock.set(true, true, false);
        vm.expectRevert(BeefyClient.InvalidProof.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
    }

    /// The signature is checked before the proof.
    function test_signatureIsCheckedFirst() public {
        _ready();
        mock.set(true, false, false);
        vm.expectRevert(BeefyClient.InvalidSignature.selector);
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
    }

    function test_rejectedSubmitLeavesHead() public {
        _ready();
        _submit(_commitment(ROOT, 100, SET_ID), hex"1b");
        mock.set(true, true, false);
        vm.expectRevert(BeefyClient.InvalidProof.selector);
        _submit(_commitment(bytes32(uint256(2)), 101, SET_ID), hex"1b");
        (uint32 number, bytes32 root) = client.beefyHead();
        assertEq(number, 100);
        assertEq(root, ROOT);
    }
}

/// The client with the real verifier, on a signed commitment and APK proof from the Rust fixture.
contract BeefyClientApkTest is BeefyClientBase {
    BeefyClient client;
    ApkVerifier verifier;

    function setUp() public {
        verifier = new ApkVerifier(ApkFixtures.vk(), new BlsAggSigVerifier(), TestLines.forVk(ApkFixtures.vk()));
        client = new BeefyClient(owner);
        vm.startPrank(owner);
        client.setApkVerifier(verifier);
        client.setKeysetCommitment(ApkFixtures.setId(), ApkFixtures.keysetCommitment());
        vm.stopPrank();
    }

    function _submit(bytes memory asig, bytes memory proof) internal {
        vm.prank(relayer);
        client.submit(
            ApkFixtures.commitment(), ApkFixtures.apk(), ApkFixtures.apkG2(), asig, ApkFixtures.bitmask(), proof
        );
    }

    function test_keysetCommitmentIsInstalled() public view {
        (uint64 id, bytes32 kc) = client.currentKeysetCommitment();
        assertEq(id, ApkFixtures.setId());
        assertEq(kc, keccak256(ApkFixtures.keysetCommitment()));
    }

    function test_submitRealCommitment() public {
        vm.expectEmit(address(client));
        emit NewMMRRoot(ApkFixtures.mmrRoot(), ApkFixtures.blockNumber());
        _submit(ApkFixtures.asigG1(), ApkFixtures.proof());
        (uint32 number, bytes32 root) = client.beefyHead();
        assertEq(number, ApkFixtures.blockNumber());
        assertEq(root, ApkFixtures.mmrRoot());
    }

    /// A valid point that is not this commitment's signature fails before the proof is looked at.
    function test_rejectsWrongSignature() public {
        vm.expectRevert(BeefyClient.InvalidSignature.selector);
        _submit(Bls12381.G1_GEN, ApkFixtures.proof());
    }

    function test_rejectsTamperedProof() public {
        bytes memory proof = ApkFixtures.proof();
        // flip the low bit of q_zeta (bytes 768..815 hold it big-endian)
        proof[815] = bytes1(uint8(proof[815]) ^ 0x01);
        vm.expectRevert(BeefyClient.InvalidProof.selector);
        _submit(ApkFixtures.asigG1(), proof);
        (uint32 number,) = client.beefyHead();
        assertEq(number, 0);
    }

    /// Another commitment (the next block) under the same signature does not verify.
    function test_rejectsOtherCommitment() public {
        vm.prank(relayer);
        vm.expectRevert(BeefyClient.InvalidSignature.selector);
        client.submit(
            _commitment(ApkFixtures.mmrRoot(), ApkFixtures.blockNumber() + 1, ApkFixtures.setId()),
            ApkFixtures.apk(),
            ApkFixtures.apkG2(),
            ApkFixtures.asigG1(),
            ApkFixtures.bitmask(),
            ApkFixtures.proof()
        );
    }

    /// A signer subset below the threshold cannot pass even with a valid proof for another subset.
    function test_rejectsBelowThreshold() public {
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(BeefyClient.BelowThreshold.selector, 3, 4));
        client.submit(
            ApkFixtures.commitment(),
            ApkFixtures.apk(),
            ApkFixtures.apkG2(),
            ApkFixtures.asigG1(),
            hex"0b",
            ApkFixtures.proof()
        );
    }
}
