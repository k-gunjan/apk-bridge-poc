// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {ApkVerifier} from "../../src/evm/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../../src/evm/BlsAggSigVerifier.sol";
import {ApkFixtures} from "../fixtures/ApkFixtures.sol";
import {TestLines, BitmaskTables} from "../core/TestLines.sol";

contract ApkVerifierStepsTest is Test {
    ApkVerifier verifier;
    bytes32 hash;

    function setUp() public {
        verifier = new ApkVerifier(
            ApkFixtures.vk(), new BlsAggSigVerifier(), TestLines.forVk(ApkFixtures.vk()), new BitmaskTables()
        );
        assertTrue(verifier.registerKeysetCommitment(ApkFixtures.keysetCommitment()));
        hash = keccak256(ApkFixtures.keysetCommitment());
    }

    function _step(bytes memory mask, bytes memory proof) internal returns (bool ok) {
        uint256 g = gasleft();
        ok = verifier.checkAggKeyStep(hash, ApkFixtures.apk(), mask, proof);
        console.log("GAS step", verifier.keyStep(_id(mask, proof)), g - gasleft());
    }

    function _id(bytes memory mask, bytes memory proof) internal view returns (bytes32) {
        return verifier.keyId(hash, ApkFixtures.apk(), mask, proof);
    }

    /// Each step passes and moves on; the last records the check, as `checkAggKey` does.
    function test_steps() public {
        bytes memory mask = ApkFixtures.bitmask();
        bytes memory proof = ApkFixtures.proof();
        bytes32 id = _id(mask, proof);
        for (uint256 i = 0; i < verifier.KEY_STEPS(); i++) {
            assertEq(verifier.keyStep(id), i);
            assertFalse(verifier.checked(id));
            assertTrue(_step(mask, proof));
        }
        assertTrue(verifier.checked(id));
        assertEq(verifier.keyStep(id), 0);
        assertTrue(verifier.verifyAggKey(hash, ApkFixtures.apk(), mask, proof));
        assertTrue(verifier.checkAggKeyStep(hash, ApkFixtures.apk(), mask, proof));
    }

    /// A proof for another bitmask fails at the constraints (step 2), and stays there.
    function test_stepsRejectOtherBitmask() public {
        bytes memory mask = ApkFixtures.bitmask();
        mask[0] = bytes1(uint8(mask[0]) ^ 0x02);
        bytes memory proof = ApkFixtures.proof();
        assertTrue(_step(mask, proof));
        assertTrue(_step(mask, proof));
        assertFalse(_step(mask, proof));
        assertEq(verifier.keyStep(_id(mask, proof)), 2);
        assertFalse(verifier.checked(_id(mask, proof)));
    }

    /// A point of the proof outside G1 fails its step: (0, 1) has order 3. ps0 is in step 0, wProof in step 1.
    function test_stepsRejectSmallOrderPoints() public {
        uint256[2] memory offs = [uint256(0), 864];
        for (uint256 i = 0; i < 2; i++) {
            bytes memory proof = ApkFixtures.proof();
            for (uint256 k = 0; k < 192; k++) {
                proof[offs[i] + k] = k == 191 ? bytes1(0x01) : bytes1(0);
            }
            if (i == 1) assertTrue(_step(ApkFixtures.bitmask(), proof));
            assertFalse(_step(ApkFixtures.bitmask(), proof));
            assertEq(verifier.keyStep(_id(ApkFixtures.bitmask(), proof)), i);
        }
    }

    /// A step that reads the carry of another check cannot run: the carry is under the inputs' own `keyId`.
    function test_stepsAreKeyedByInputs() public {
        bytes memory proof = ApkFixtures.proof();
        for (uint256 i = 0; i < 3; i++) {
            assertTrue(_step(ApkFixtures.bitmask(), proof));
        }
        bytes memory other = ApkFixtures.bitmask();
        other[0] = bytes1(uint8(other[0]) ^ 0x02);
        assertEq(verifier.keyStep(_id(other, proof)), 0);
    }

    function test_stepsRevertOnMalformedInput() public {
        vm.expectRevert("Apk: bitmask");
        verifier.checkAggKeyStep(hash, ApkFixtures.apk(), hex"3f", ApkFixtures.proof());
        vm.expectRevert("ApkVerifier: keyset not registered");
        verifier.checkAggKeyStep(bytes32(0), ApkFixtures.apk(), ApkFixtures.bitmask(), ApkFixtures.proof());
    }
}
