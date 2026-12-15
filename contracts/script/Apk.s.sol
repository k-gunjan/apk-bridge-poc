// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Script} from "forge-std/Script.sol";

interface IG2Lines {
    function isBuilt(bytes32 pointHash) external view returns (bool);
    function build(bytes calldata point) external;
}

interface IBitmaskTables {
    function build(uint256 n) external returns (bool);
}

interface IBeefyClient {
    function apkVerifier() external view returns (address);
    function setKeysetCommitment(uint64 setId, bytes calldata keysetCommitment) external;
    function submit(bytes calldata, bytes calldata, bytes calldata, bytes calldata, bytes calldata, bytes calldata)
        external;
}

interface IVerifier {
    function checkAggSig(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external returns (bool);
    function checkAggKey(bytes32, bytes calldata, bytes calldata, bytes calldata) external returns (bool);
    function checkAggKeyStep(bytes32, bytes calldata, bytes calldata, bytes calldata) external returns (bool);
    function keyId(bytes32, bytes calldata, bytes calldata, bytes calldata) external view returns (bytes32);
    function checked(bytes32) external view returns (bool);
    function bitmaskTables() external view returns (address);
}

/// The config (deploy/<net>.json, named by CONFIG) and the signer, for both scripts.
abstract contract Base is Script {
    string internal config = vm.readFile(vm.envString("CONFIG"));

    /// PRIVATE_KEY, else MNEMONIC, else the wallet forge was given (a Foundry keystore through ETH_KEYSTORE_ACCOUNT, or
    /// --unlocked --sender on anvil).
    function _broadcast() internal {
        if (bytes(vm.envOr("PRIVATE_KEY", string(""))).length != 0) {
            vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        } else if (bytes(vm.envOr("MNEMONIC", string(""))).length != 0) {
            vm.startBroadcast(vm.deriveKey(vm.envString("MNEMONIC"), uint32(vm.envOr("MNEMONIC_INDEX", uint256(0)))));
        } else {
            vm.startBroadcast();
        }
    }

    function _address(string memory path) internal view returns (address) {
        return vm.parseJsonAddress(config, string.concat(path, ".address"));
    }
}

/// Deploys one contract of the config tree per run: script/apk.sh calls the function named like the contract with the
/// node's JSON path. A child's address is read from the tree: `p` + "." + child name. Libraries are linked here, into
/// the artifact's creation code, rather than with forge's --libraries: that flag recompiles the project, and a script
/// that imports a contract makes forge deploy fresh copies of its libraries.
contract Deploy is Base {
    string constant PAIRING381 = "src/hub/bls12381/Pairing381.sol:Pairing381";
    string constant HUB_FINAL_EXP = "src/hub/bw6767/HubFinalExp.sol:HubFinalExp";
    string constant FINAL_EXP = "src/core/bw6767/FinalExp.sol:FinalExp";
    // The verifier is compiled against Pairing and Msm; HubPairing and HubMsm have the same functions.
    string constant PAIRING = "src/core/bw6767/Pairing.sol:Pairing";
    string constant MSM = "src/core/bw6767/Msm.sol:Msm";

    function Pairing381(string calldata) external {
        _create(_code("Pairing381.sol/Pairing381"), "");
    }

    function PassetHubBlsAggSigVerifier(string calldata p) external {
        string memory code = _code("PassetHubBlsAggSigVerifier.sol/PassetHubBlsAggSigVerifier");
        _create(_link(code, PAIRING381, _child(p, "Pairing381")), "");
    }

    function HubFinalExp(string calldata) external {
        _create(_code("HubFinalExp.sol/HubFinalExp"), "");
    }

    function HubPairing(string calldata p) external {
        _create(_link(_code("HubPairing.sol/HubPairing"), HUB_FINAL_EXP, _child(p, "HubFinalExp")), "");
    }

    function HubMsm(string calldata) external {
        _create(_code("HubMsm.sol/HubMsm"), "");
    }

    function BitmaskTables(string calldata) external {
        _create(_code("BitmaskSum.sol/BitmaskTables"), "");
    }

    function HubG2Lines(string calldata) external {
        _create(_code("HubG2Lines.sol/HubG2Lines"), "");
    }

    function BlsAggSigVerifier(string calldata) external {
        _create(_code("BlsAggSigVerifier.sol/BlsAggSigVerifier"), "");
    }

    function FinalExp(string calldata) external {
        _create(_code("FinalExp.sol/FinalExp"), "");
    }

    function Pairing(string calldata p) external {
        _create(_link(_code("Pairing.sol/Pairing"), FINAL_EXP, _child(p, "FinalExp")), "");
    }

    function Msm(string calldata) external {
        _create(_code("Msm.sol/Msm"), "");
    }

    function G2Lines(string calldata) external {
        _create(_code("G2Lines.sol/G2Lines"), "");
    }

    /// chain evm: EIP-2537 signature check, modexp BW6-767 kernel.
    function ApkVerifier(string calldata p) external {
        _apkVerifier(p, "ApkVerifier", "Pairing", "Msm", "BlsAggSigVerifier", "G2Lines");
    }

    /// chain passethub: precompile-free signature check, Montgomery BW6-767 kernel.
    function PassetHubApkVerifier(string calldata p) external {
        _apkVerifier(p, "PassetHubApkVerifier", "HubPairing", "HubMsm", "PassetHubBlsAggSigVerifier", "HubG2Lines");
    }

    /// The vk's line tables are built in the lines child first (up to 3 transactions per G2 point; none if they
    /// exist), since the constructor reads them. Both verifiers are compiled against Pairing and Msm.
    function _apkVerifier(
        string calldata p,
        string memory name,
        string memory pairing,
        string memory msm,
        string memory sig,
        string memory linesNode
    ) internal {
        address lines = _child(p, linesNode);
        bytes memory vk = _buildLines(IG2Lines(lines));
        string memory code = _code(string.concat(name, ".sol/", name));
        code = _link(_link(code, PAIRING, _child(p, pairing)), MSM, _child(p, msm));
        _create(code, abi.encode(vk, _child(p, sig), lines, _child(p, "BitmaskTables")));
    }

    /// Builds the setup vk's tables in `lines`; returns the vk.
    function _buildLines(IG2Lines lines) internal returns (bytes memory) {
        string memory setup = vm.readFile(vm.parseJsonString(config, ".setup"));
        bytes memory g2 = vm.parseJsonBytes(setup, ".verifier_key.g2");
        bytes memory tauG2 = vm.parseJsonBytes(setup, ".verifier_key.tau_g2");
        _broadcast();
        while (!lines.isBuilt(keccak256(g2))) lines.build(g2);
        while (!lines.isBuilt(keccak256(tauG2))) lines.build(tauG2);
        vm.stopBroadcast();
        return bytes.concat(vm.parseJsonBytes(setup, ".verifier_key.g1"), g2, tauG2);
    }

    /// The broadcasting account becomes the owner: the relayer must sign with the same key.
    function BeefyClient(string calldata p) external {
        _broadcast();
        (, address owner,) = vm.readCallers();
        vm.stopBroadcast();
        string memory v = _eq(vm.parseJsonString(config, ".chain"), "evm") ? "ApkVerifier" : "PassetHubApkVerifier";
        _create(_code("BeefyClient.sol/BeefyClient"), abi.encode(owner, _child(p, v)));
    }

    function _eq(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }

    function _child(string memory p, string memory name) internal view returns (address) {
        return _address(string.concat(p, ".", name));
    }

    /// The creation code (hex) of out/<artifact>.json.
    function _code(string memory artifact) internal view returns (string memory) {
        return vm.parseJsonString(vm.readFile(string.concat("out/", artifact, ".json")), ".bytecode.object");
    }

    /// `code` with library `lib` (its fully qualified name) at `at`: solc's placeholder is
    /// __$ + the first 34 hex digits of keccak256(lib) + $__.
    function _link(string memory code, string memory lib, address at) internal pure returns (string memory) {
        string memory hash = vm.toString(abi.encodePacked(bytes17(keccak256(bytes(lib)))));
        string memory placeholder = string.concat("__$", vm.replace(hash, "0x", ""), "$__");
        require(vm.indexOf(code, placeholder) != type(uint256).max, string.concat("no link to ", lib));
        return vm.replace(code, placeholder, vm.replace(vm.toString(at), "0x", ""));
    }

    function _create(string memory code, bytes memory args) internal {
        require(vm.indexOf(code, "__$") == type(uint256).max, "a library is not linked");
        bytes memory init = bytes.concat(vm.parseBytes(code), args);
        _broadcast();
        address a;
        assembly {
            a := create(0, add(init, 0x20), mload(init))
        }
        require(a != address(0), "create failed");
    }
}

/// One transaction of the relay, from a tx data file (the config's txData: a generated fixture or a copy of a relayer
/// tx_data file, in test/fixtures), to the BeefyClient of the config and its verifier.
contract Tx is Base {
    /// Also builds the bitmask table of the keyset's domain size first (one transaction per missing chunk, none if
    /// it exists): proofs verify without it, at a higher cost. A verifier deployed before `BitmaskTables` has none.
    function keyset(string calldata file) external {
        string memory j = vm.readFile(file);
        bytes memory kc = vm.parseJsonBytes(j, ".keysetCommitment");
        IBitmaskTables t;
        try IVerifier(_client().apkVerifier()).bitmaskTables() returns (address a) {
            t = IBitmaskTables(a);
        } catch {}
        _broadcast();
        if (address(t) != address(0)) {
            uint256 n = _domainSize(kc);
            while (!t.build(n)) {}
        }
        _client().setKeysetCommitment(uint64(vm.parseJsonUint(j, ".setId")), kc);
    }

    function sig(string calldata file) external {
        string memory j = vm.readFile(file);
        IVerifier v = IVerifier(_client().apkVerifier());
        _broadcast();
        require(
            v.checkAggSig(_b(j, "beefyCommitment"), _b(j, "apkG1"), _b(j, "apkG2"), _b(j, "asigG1")), "signature: false"
        );
    }

    /// Checks the proof against the keyset `keyset --send` installed; like submit, it fails if that was not run.
    function apk(string calldata file) external {
        string memory j = vm.readFile(file);
        IVerifier v = IVerifier(_client().apkVerifier());
        bytes32 kch = keccak256(_b(j, "keysetCommitment"));
        _broadcast();
        require(v.checkAggKey(kch, _b(j, "apkG1"), _b(j, "bitmask"), _b(j, "proof")), "APK proof: false");
    }

    /// `apk` in steps (chain evm): one transaction per step left, the last one records the check.
    function apkSteps(string calldata file) external {
        string memory j = vm.readFile(file);
        IVerifier v = IVerifier(_client().apkVerifier());
        bytes32 kch = keccak256(_b(j, "keysetCommitment"));
        (bytes memory a, bytes memory m, bytes memory p) = (_b(j, "apkG1"), _b(j, "bitmask"), _b(j, "proof"));
        bytes32 id = v.keyId(kch, a, m, p);
        _broadcast();
        while (!v.checked(id)) {
            // A fixed gas limit, the 2^24 cap: an estimate from a node behind on the previous step is too low.
            require(v.checkAggKeyStep{gas: 1 << 24}(kch, a, m, p), "APK proof: false");
        }
    }

    function submit(string calldata file) external {
        string memory j = vm.readFile(file);
        _broadcast();
        _client()
            .submit(
                _b(j, "beefyCommitment"),
                _b(j, "apkG1"),
                _b(j, "apkG2"),
                _b(j, "asigG1"),
                _b(j, "bitmask"),
                _b(j, "proof")
            );
    }

    /// The domain_size u64 of a keyset commitment: bytes 384..391, the high half of the last 16 bytes of its word at 368.
    function _domainSize(bytes memory kc) internal pure returns (uint256 n) {
        assembly {
            n := and(shr(64, mload(add(kc, add(0x20, 368)))), 0xffffffffffffffff)
        }
    }

    function _client() internal view returns (IBeefyClient) {
        return IBeefyClient(_address(".BeefyClient"));
    }

    function _b(string memory j, string memory key) internal pure returns (bytes memory) {
        return vm.parseJsonBytes(j, string.concat(".", key));
    }
}
