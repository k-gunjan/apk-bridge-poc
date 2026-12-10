// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {PassetHubApkVerifier} from "../../src/hub/PassetHubApkVerifier.sol";
import {IApkVerifier} from "../../src/core/IApkVerifier.sol";
import {IBlsAggSigVerifier} from "../../src/core/IBlsAggSigVerifier.sol";
import {BeefyClient} from "../../src/core/BeefyClient.sol";
import {ApkFixtures as F} from "../fixtures/ApkFixtures.sol";
import {G2Lines, TestLines, BitmaskTables} from "../core/TestLines.sol";

/// Uses the precompile-free signature verifier, deployed by its artifact: importing it would compile the APK verifier
/// with its optimizer settings, which makes it too large.
contract PassetHubApkVerifierTest is Test {
    BitmaskTables tables = new BitmaskTables();
    IBlsAggSigVerifier sig;
    PassetHubApkVerifier v;
    bytes32 hash = keccak256(F.keysetCommitment());

    event Checked(bytes32 indexed id);

    function setUp() public {
        sig = IBlsAggSigVerifier(_deploySig());
        v = new PassetHubApkVerifier(F.vk(), sig, TestLines.forVk(F.vk()), tables);
        assertTrue(v.registerKeysetCommitment(F.keysetCommitment()));
    }

    /// @dev Links the verifier to its pairing library by hand: `deployCode` cannot link.
    function _deploySig() internal returns (address) {
        address lib = vm.deployCode("Pairing381.sol:Pairing381");
        string memory json = vm.readFile("out/PassetHubBlsAggSigVerifier.sol/PassetHubBlsAggSigVerifier.json");
        string memory code = vm.parseJsonString(json, ".bytecode.object");
        string memory fqn = "src/hub/bls12381/Pairing381.sol:Pairing381";
        bytes32 h = keccak256(bytes(fqn));
        string memory mark = string.concat("__$", _head(vm.toString(h), 2, 34), "$__");
        code = vm.replace(code, mark, _head(vm.toLowercase(vm.toString(lib)), 2, 40));
        bytes memory init = vm.parseBytes(code);
        address addr;
        assembly ("memory-safe") {
            addr := create(0, add(init, 0x20), mload(init))
        }
        require(addr != address(0), "deploy");
        return addr;
    }

    function _head(string memory s, uint256 from, uint256 n) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        bytes memory o = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            o[i] = b[from + i];
        }
        return string(o);
    }

    function _flip(bytes memory b, uint256 i) internal pure returns (bytes memory) {
        b[i] ^= 0x01;
        return b;
    }

    function _sigId() internal view returns (bytes32) {
        return v.sigId(F.commitment(), F.apk(), F.apkG2(), F.asigG1());
    }

    function _keyId() internal view returns (bytes32) {
        return v.keyId(hash, F.apk(), F.bitmask(), F.proof());
    }

    function test_constructorRejectsSigVerifierWithoutCode() public {
        G2Lines g = v.g2Lines();
        bytes memory vk = F.vk();
        vm.expectRevert("ApkVerifier: no sig verifier");
        new PassetHubApkVerifier(vk, IBlsAggSigVerifier(makeAddr("eoa")), g, tables);
    }

    /// Without records it is a plain verifier.
    function test_withoutRecords() public view {
        assertTrue(v.verifyAggSig(F.commitment(), F.apk(), F.apkG2(), F.asigG1()));
        assertFalse(v.verifyAggSig(_flip(F.commitment(), 20), F.apk(), F.apkG2(), F.asigG1()));
        assertTrue(v.verifyAggKey(hash, F.apk(), F.bitmask(), F.proof()));
        assertFalse(v.verifyAggKey(hash, F.apk(), F.bitmask(), _flip(F.proof(), 600)));
        assertFalse(v.checked(_sigId()) || v.checked(_keyId()));
    }

    function test_checkAggSig() public {
        vm.expectEmit(address(v));
        emit Checked(_sigId());
        assertTrue(v.checkAggSig(F.commitment(), F.apk(), F.apkG2(), F.asigG1()));
        assertTrue(v.checked(_sigId()));
        assertFalse(v.checked(_keyId()));
        uint256 g = gasleft();
        assertTrue(v.verifyAggSig(F.commitment(), F.apk(), F.apkG2(), F.asigG1()));
        assertLt(g - gasleft(), 30_000);
        // the record is used: the signature verifier is not asked
        vm.mockCallRevert(address(sig), abi.encodeWithSelector(sig.verifyAggSig.selector), "asked");
        assertTrue(v.verifyAggSig(F.commitment(), F.apk(), F.apkG2(), F.asigG1()));
        // and it is for these inputs only
        bytes[4] memory a = [F.commitment(), F.apk(), F.apkG2(), F.asigG1()];
        for (uint256 i = 0; i < 4; i++) {
            bytes memory good = a[i];
            a[i] = _flip(bytes.concat(good), good.length - 1);
            vm.expectRevert("asked");
            v.verifyAggSig(a[0], a[1], a[2], a[3]);
            a[i] = good;
        }
        // the same bytes cut elsewhere are other inputs
        bytes memory longer = bytes.concat(a[0], bytes1(a[1][0]));
        bytes memory rest = new bytes(a[1].length - 1);
        for (uint256 i = 0; i < rest.length; i++) {
            rest[i] = a[1][i + 1];
        }
        vm.expectRevert("asked");
        v.verifyAggSig(longer, rest, a[2], a[3]);
    }

    function test_checkAggKey() public {
        vm.expectEmit(address(v));
        emit Checked(_keyId());
        assertTrue(v.checkAggKey(hash, F.apk(), F.bitmask(), F.proof()));
        assertTrue(v.checked(_keyId()));
        assertFalse(v.checked(_sigId()));
        uint256 g = gasleft();
        assertTrue(v.verifyAggKey(hash, F.apk(), F.bitmask(), F.proof()));
        assertLt(g - gasleft(), 30_000);
        // for these inputs only: each changed one is checked, and fails
        assertFalse(v.verifyAggKey(hash, F.apk(), F.bitmask(), _flip(F.proof(), 600)));
        bytes memory mask = F.bitmask();
        mask[0] = mask[0] ^ 0x03;
        assertFalse(v.verifyAggKey(hash, F.apk(), mask, F.proof()));
        vm.expectRevert("ApkVerifier: keyset not registered");
        v.verifyAggKey(keccak256("other"), F.apk(), F.bitmask(), F.proof());
    }

    /// A check that fails, or reverts, leaves no record.
    function test_failuresAreNotRecorded() public {
        bytes memory badMsg = _flip(F.commitment(), 20);
        assertFalse(v.checkAggSig(badMsg, F.apk(), F.apkG2(), F.asigG1()));
        assertFalse(v.checked(v.sigId(badMsg, F.apk(), F.apkG2(), F.asigG1())));
        assertFalse(v.verifyAggSig(badMsg, F.apk(), F.apkG2(), F.asigG1()));
        bytes memory badProof = _flip(F.proof(), 600);
        assertFalse(v.checkAggKey(hash, F.apk(), F.bitmask(), badProof));
        assertFalse(v.checked(v.keyId(hash, F.apk(), F.bitmask(), badProof)));
        assertFalse(v.verifyAggKey(hash, F.apk(), F.bitmask(), badProof));
        vm.expectRevert("ApkVerifier: keyset not registered");
        v.checkAggKey(keccak256("other"), F.apk(), F.bitmask(), F.proof());
        vm.expectRevert("ApkProof: length");
        v.checkAggKey(hash, F.apk(), F.bitmask(), new bytes(1247));
        vm.expectRevert();
        v.checkAggSig(F.commitment(), F.apk(), F.apkG2(), new bytes(127));
    }

    /// The two kinds of record do not mix, whatever the inputs.
    function test_idsAreSeparate() public view {
        assertTrue(v.sigId("", "", "", "") != v.keyId(0, "", "", ""));
        assertEq(_sigId(), keccak256(abi.encode("sig", F.commitment(), F.apk(), F.apkG2(), F.asigG1())));
        assertEq(_keyId(), keccak256(abi.encode("key", hash, F.apk(), F.bitmask(), F.proof())));
    }

    /// A light client, with all combinations of records.
    function test_submit() public {
        uint256[4] memory gas;
        for (uint256 m = 0; m < 4; m++) {
            uint256 snap = vm.snapshotState();
            BeefyClient c = new BeefyClient(address(this), IApkVerifier(address(v)));
            c.setKeysetCommitment(F.setId(), F.keysetCommitment());
            if (m & 1 != 0) assertTrue(v.checkAggSig(F.commitment(), F.apk(), F.apkG2(), F.asigG1()));
            if (m & 2 != 0) assertTrue(v.checkAggKey(hash, F.apk(), F.bitmask(), F.proof()));
            uint256 g = gasleft();
            c.submit(F.commitment(), F.apk(), F.apkG2(), F.asigG1(), F.bitmask(), F.proof());
            gas[m] = g - gasleft();
            (uint32 number,) = c.beefyHead();
            assertEq(number, 100);
            vm.revertToState(snap);
        }
        console.log("submit, nothing / signature / key / both checked before", gas[0], gas[1], gas[2]);
        console.log(gas[3]);
        assertLt(gas[3], 300_000);
    }
}
