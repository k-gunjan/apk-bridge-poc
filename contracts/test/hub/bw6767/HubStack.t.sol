// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {IApkVerifier} from "../../../src/core/IApkVerifier.sol";
import {BitmaskTables} from "../../../src/core/poly/BitmaskSum.sol";
import {ApkFixtures as F} from "../../fixtures/ApkFixtures.sol";

interface ILines {
    function build(bytes calldata point) external;
    function linesOf(bytes32 h) external view returns (address[3] memory);
}

/// The verifier linked to the modexp-free libraries, as `script/apk.sh` deploys it. Everything is deployed by its artifact,
/// so that each contract keeps its own optimizer settings.
contract HubStackTest is Test {
    string constant BW = "src/core/bw6767/";
    bytes32 hash = keccak256(F.keysetCommitment());
    address msm;
    address pairing;

    function setUp() public {
        msm = _create(vm.parseBytes(_code("HubMsm")));
        address fe = _create(vm.parseBytes(_code("HubFinalExp")));
        pairing = _create(vm.parseBytes(_link(_code("HubPairing"), "src/hub/bw6767/HubFinalExp.sol:HubFinalExp", fe)));
    }

    function _code(string memory n) internal view returns (string memory) {
        return vm.parseJsonString(vm.readFile(string.concat("out/", n, ".sol/", n, ".json")), ".bytecode.object");
    }

    function _link(string memory code, string memory lib, address addr) internal pure returns (string memory) {
        string memory mark = string.concat("__$", _cut(vm.toString(keccak256(bytes(lib))), 34), "$__");
        return vm.replace(code, mark, _cut(vm.toLowercase(vm.toString(addr)), 40));
    }

    /// @dev n characters after "0x"
    function _cut(string memory s, uint256 n) internal pure returns (string memory) {
        bytes memory o = new bytes(n);
        for (uint256 i = 0; i < n; i++) {
            o[i] = bytes(s)[2 + i];
        }
        return string(o);
    }

    function _create(bytes memory init) internal returns (address addr) {
        assembly ("memory-safe") {
            addr := create(0, add(init, 0x20), mload(init))
        }
        require(addr != address(0), "create");
    }

    function _lines(string memory name) internal returns (ILines l) {
        l = ILines(_create(vm.parseBytes(_code(name))));
        bytes memory vk = F.vk();
        for (uint256 k = 1; k < 3; k++) {
            bytes memory q = new bytes(192);
            for (uint256 i = 0; i < 192; i++) {
                q[i] = vk[192 * k + i];
            }
            l.build(q);
            l.build(q);
            l.build(q);
        }
    }

    function _verifier(ILines l) internal returns (IApkVerifier v) {
        string memory c = _link(_code("PassetHubApkVerifier"), string.concat(BW, "Pairing.sol:Pairing"), pairing);
        c = _link(c, string.concat(BW, "Msm.sol:Msm"), msm);
        // the signature verifier is not used here: any contract
        v = IApkVerifier(
            _create(bytes.concat(vm.parseBytes(c), abi.encode(F.vk(), address(this), l, new BitmaskTables())))
        );
        assertTrue(v.registerKeysetCommitment(F.keysetCommitment()));
    }

    function test_verifyAggKey() public {
        IApkVerifier v = _verifier(_lines("HubG2Lines"));
        uint256 g = gasleft();
        assertTrue(v.verifyAggKey(hash, F.apk(), F.bitmask(), F.proof()));
        console.log("GAS hub verifyAggKey", g - gasleft());
        for (uint256 i = 100; i < 1248; i += 287) {
            bytes memory p = F.proof();
            if (i < 576 || i >= 864) continue;
            p[i] ^= 0x01;
            assertFalse(v.verifyAggKey(hash, F.apk(), F.bitmask(), p));
        }
        bytes memory mask = F.bitmask();
        mask[0] ^= 0x03;
        assertFalse(v.verifyAggKey(hash, F.apk(), mask, F.proof()));
    }

    /// Tables that are not in Montgomery form fail closed.
    function test_otherTablesFail() public {
        IApkVerifier v = _verifier(_lines("G2Lines"));
        assertFalse(v.verifyAggKey(hash, F.apk(), F.bitmask(), F.proof()));
    }

    /// The linked libraries answer to the selectors that the verifier is compiled with.
    function test_sameSelectors() public view {
        string[2] memory a = ["Pairing", "Msm"];
        string[2] memory f =
            [".methodIdentifiers['pairingCheck(Pt[],address[])']", ".methodIdentifiers['msm2(Pt[],Fr[],Fr[])']"];
        for (uint256 i = 0; i < 2; i++) {
            string memory x = vm.readFile(string.concat("out/", a[i], ".sol/", a[i], ".json"));
            string memory y = vm.readFile(string.concat("out/Hub", a[i], ".sol/Hub", a[i], ".json"));
            assertEq(vm.parseJsonString(x, f[i]), vm.parseJsonString(y, f[i]));
        }
    }
}
