// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "../common/bw6767/Curve.sol";
import "../common/bw6767/Fr381.sol";
import "../common/bytes/Codec.sol";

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
        p.ps0 = G1.fromBe192At(b, 0);
        p.ps1 = G1.fromBe192At(b, 192);
        p.q = G1.fromBe192At(b, 384);
        p.keyX = Fr381.fromBe48At(b, 576);
        p.keyY = Fr381.fromBe48At(b, 624);
        p.psX = Fr381.fromBe48At(b, 672);
        p.psY = Fr381.fromBe48At(b, 720);
        p.qZeta = Fr381.fromBe48At(b, 768);
        p.rZetaOmega = Fr381.fromBe48At(b, 816);
        p.wProof = G1.fromBe192At(b, 864);
        p.rProof = G1.fromBe192At(b, 1056);
    }

    /// @dev pks0 || pks1 || domain_size u64 || keyset_size u64.
    function decodeKeysetCommitment(bytes memory b) internal view returns (KeysetCommitment memory k) {
        require(b.length == KEYSET_COMM_LENGTH, "ApkProof: keyset length");
        k.pks0 = G1.fromBe192At(b, 0);
        k.pks1 = G1.fromBe192At(b, 192);
        (k.domainSize, k.keysetSize) = _sizes(b);
    }

    /// @dev `decodeKeysetCommitment` that reports a malformed commitment instead of reverting.
    function tryDecodeKeysetCommitment(bytes memory b) internal view returns (bool ok, KeysetCommitment memory k) {
        if (b.length != KEYSET_COMM_LENGTH) return (false, k);
        bool ok0;
        bool ok1;
        (ok0, k.pks0) = G1.tryFromBe192At(b, 0);
        (ok1, k.pks1) = G1.tryFromBe192At(b, 192);
        (k.domainSize, k.keysetSize) = _sizes(b);
        ok = ok0 && ok1;
    }

    /// @dev The `keysetSize` field of a keyset commitment of the right length.
    function keysetSize(bytes memory b) internal pure returns (uint64 size) {
        require(b.length == KEYSET_COMM_LENGTH, "ApkProof: keyset length");
        (, size) = _sizes(b);
    }

    /// @dev The two u64 at bytes 384..399: the last 16 bytes of the word at 368.
    function _sizes(bytes memory b) private pure returns (uint64 domainSize, uint64 size) {
        uint256 w = Codec.wordAt(b, 368);
        // Intended truncation: the u64 field is bits 64..127 of the word.
        // forge-lint: disable-next-line(unsafe-typecast)
        domainSize = uint64(w >> 64);
        // Intended truncation: the u64 field is the low 64 bits of the word.
        // forge-lint: disable-next-line(unsafe-typecast)
        size = uint64(w);
    }
}
