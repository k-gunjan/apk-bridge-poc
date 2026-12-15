// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {ApkVerifier} from "../../src/evm/ApkVerifier.sol";
import {BlsAggSigVerifier} from "../../src/evm/BlsAggSigVerifier.sol";
import {ApkFixtures} from "../fixtures/ApkFixtures.sol";
import {TestLines, BitmaskTables} from "./TestLines.sol";

contract BitmaskBenchTest is Test {
    function _run(string memory file, bool table) internal {
        string memory j = vm.readFile(file);
        BitmaskTables t = new BitmaskTables();
        ApkVerifier v = new ApkVerifier(ApkFixtures.vk(), new BlsAggSigVerifier(), TestLines.forVk(ApkFixtures.vk()), t);
        bytes memory kc = vm.parseJsonBytes(j, ".keysetCommitment");
        assertTrue(v.registerKeysetCommitment(kc));
        uint256 n;
        assembly {
            n := and(shr(64, mload(add(kc, add(0x20, 368)))), 0xffffffffffffffff)
        }
        uint256 b;
        if (table) {
            b = gasleft();
            while (!t.build(n)) {}
            b -= gasleft();
        }
        bytes memory a = vm.parseJsonBytes(j, ".apkG1");
        bytes memory m = vm.parseJsonBytes(j, ".bitmask");
        bytes memory p = vm.parseJsonBytes(j, ".proof");
        uint256 g = gasleft();
        bool ok = v.verifyAggKey(keccak256(kc), a, m, p);
        g -= gasleft();
        assertTrue(ok);
        console.log(string.concat("GAS ", file, table ? " table" : " walk"), g, "build", b);
    }

    function test_bench4walk() public {
        _run("test/fixtures/apk.json", false);
    }

    function test_bench4table() public {
        _run("test/fixtures/apk.json", true);
    }

    function test_bench500walk() public {
        _run("test/fixtures/apk-500.json", false);
    }

    function test_bench500table() public {
        _run("test/fixtures/apk-500.json", true);
    }

    function test_bench1080table() public {
        _run("test/fixtures/apk-1080.json", true);
    }

    function test_bench1080walk() public {
        _run("test/fixtures/apk-1080.json", false);
    }
}
