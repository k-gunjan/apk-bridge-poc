// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../common/bw6767/Curve.sol";
import "../common/bw6767/Fr381.sol";

/// @dev apk-proofs `KeysetCommitment`: commitments to the key polynomials and the sizes.
struct KeysetCommitment {
    Pt pks0;
    Pt pks1;
    uint64 domainSize;
    uint64 keysetSize;
}

/// @dev apk-proofs `SimpleProof` of the basic scheme, fields in its serialisation order.
struct SimpleProof {
    Pt ps0;
    Pt ps1;
    Pt q;
    Fr keyX;
    Fr keyY;
    Fr psX;
    Fr psY;
    Fr qZeta;
    Fr rZetaOmega;
    Pt wProof;
    Pt rProof;
}

/// @title ApkProofLib
/// @dev Big-endian, uncompressed decoders.
library ApkProofLib {
    uint256 internal constant PROOF_LENGTH = 1248;
    uint256 internal constant KEYSET_COMM_LENGTH = 400;

    function decodeProof(bytes memory b) internal view returns (SimpleProof memory p) {
        require(b.length == PROOF_LENGTH, "ApkProof: length");
        p.ps0 = G1.fromBe192(_slice(b, 0, 192));
        p.ps1 = G1.fromBe192(_slice(b, 192, 192));
        p.q = G1.fromBe192(_slice(b, 384, 192));
        p.keyX = Fr381.fromBe48(_slice(b, 576, 48));
        p.keyY = Fr381.fromBe48(_slice(b, 624, 48));
        p.psX = Fr381.fromBe48(_slice(b, 672, 48));
        p.psY = Fr381.fromBe48(_slice(b, 720, 48));
        p.qZeta = Fr381.fromBe48(_slice(b, 768, 48));
        p.rZetaOmega = Fr381.fromBe48(_slice(b, 816, 48));
        p.wProof = G1.fromBe192(_slice(b, 864, 192));
        p.rProof = G1.fromBe192(_slice(b, 1056, 192));
    }

    /// @dev pks0 || pks1 || domain_size u64 || keyset_size u64.
    function decodeKeysetCommitment(bytes memory b) internal view returns (KeysetCommitment memory k) {
        require(b.length == KEYSET_COMM_LENGTH, "ApkProof: keyset length");
        k.pks0 = G1.fromBe192(_slice(b, 0, 192));
        k.pks1 = G1.fromBe192(_slice(b, 192, 192));
        k.domainSize = uint64(bytes8(_slice(b, 384, 8)));
        k.keysetSize = uint64(bytes8(_slice(b, 392, 8)));
    }

    /// @dev `decodeKeysetCommitment` that reports a malformed commitment instead of reverting.
    function tryDecodeKeysetCommitment(bytes memory b) internal view returns (bool ok, KeysetCommitment memory k) {
        if (b.length != KEYSET_COMM_LENGTH) return (false, k);
        bool ok0;
        bool ok1;
        (ok0, k.pks0) = G1.tryFromBe192(_slice(b, 0, 192));
        (ok1, k.pks1) = G1.tryFromBe192(_slice(b, 192, 192));
        k.domainSize = uint64(bytes8(_slice(b, 384, 8)));
        k.keysetSize = uint64(bytes8(_slice(b, 392, 8)));
        ok = ok0 && ok1;
    }

    /// @dev The `keysetSize` field of a keyset commitment of the right length.
    function keysetSize(bytes memory b) internal pure returns (uint64) {
        require(b.length == KEYSET_COMM_LENGTH, "ApkProof: keyset length");
        return uint64(bytes8(_slice(b, 392, 8)));
    }

    function _slice(bytes memory b, uint256 from, uint256 len) private pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[from + i];
        }
    }
}