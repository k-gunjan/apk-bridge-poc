// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {ApkVerifierBase} from "../core/ApkVerifierBase.sol";
import {IBlsAggSigVerifier} from "../core/IBlsAggSigVerifier.sol";
import {G2Lines} from "../core/bw6767/G2Lines.sol";
import {BitmaskTables} from "../core/poly/BitmaskSum.sol";

/// APK-381 verifier for chains without the EIP-2537 precompiles, such as Passeo Asset Hub, with the signature check of
/// `PassetHubBlsAggSigVerifier`. There, deploy it linked to the libraries of src/hub/bw6767, which have the same functions as
/// the ones it is compiled against, and with a `HubG2Lines` (tables of the other kind make every proof fail).
contract PassetHubApkVerifier is ApkVerifierBase {
    constructor(bytes memory vkBytes, IBlsAggSigVerifier sigVerifier_, G2Lines g2Lines_, BitmaskTables bitmaskTables_)
        ApkVerifierBase(vkBytes, sigVerifier_, g2Lines_, bitmaskTables_)
    {}
}
