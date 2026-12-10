// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// BLS12-381 hash-to-G1 and signature checks (signatures in G1, keys in G2) on top of the EIP-2537
/// precompiles.
///
/// Encoding (EIP-2537): an Fp element is 64 bytes, 16 zero bytes then 48 big-endian bytes.
/// G1 = x ‖ y (128 bytes). G2 = x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1 (256 bytes). The identity is all zeros.
library Bls12381 {
    // ---------------------------------------------------------------- precompiles

    address internal constant MODEXP = address(0x05);
    address internal constant G1ADD = address(0x0b);
    address internal constant G1MSM = address(0x0c);
    address internal constant PAIRING_CHECK = address(0x0f);
    address internal constant MAP_FP_TO_G1 = address(0x10);

    uint256 internal constant FP_LEN = 64;
    uint256 internal constant G1_LEN = 128;
    uint256 internal constant G2_LEN = 256;

    // ---------------------------------------------------------------- constants

    /// modexp input before the base: len(base) = 64 ‖ len(exp) = 1 ‖ len(mod) = 64.
    bytes internal constant MODEXP_HEADER = hex"0000000000000000000000000000000000000000000000000000000000000040"
        hex"0000000000000000000000000000000000000000000000000000000000000001"
        hex"0000000000000000000000000000000000000000000000000000000000000040";

    /// modexp input after the base: exp = 1 ‖ the base field modulus p, 64-byte EIP-2537 layout, so
    /// the output is already a 64-byte Fp element.
    bytes internal constant MODEXP_TAIL =
        hex"01000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";

    /// The G1 generator.
    bytes internal constant G1_GEN = hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        hex"0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";

    /// The G2 generator.
    bytes internal constant G2_GEN = hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        hex"000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        hex"000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";

    /// −g2: same x, y = p − y.
    bytes internal constant NEG_G2_GEN = hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        hex"000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa"
        hex"0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed";

    error PrecompileFailed(address precompile);
    error BadLength(uint256 expected, uint256 got);
    error IdentityPublicKey();

    /// RFC 9380 expand_message_xmd(SHA-256, DST, 128 bytes). `dstPrime` is the caller's precomputed
    /// DST ‖ I2OSP(len(DST), 1), with len(DST) ≤ 255; it is not validated here.
    function expandMessageXmd(bytes memory dstPrime, bytes memory msg_) internal pure returns (bytes32[4] memory b) {
        // b0 = H(Z_pad ‖ msg ‖ I2OSP(128, 2) ‖ 0x00 ‖ DST'), Z_pad = 64 zero bytes.
        // forge-lint: disable-next-line(encode-packed-collision)
        bytes32 b0 = sha256(abi.encodePacked(bytes32(0), bytes32(0), msg_, uint16(128), uint8(0), dstPrime));
        // b1 = H(b0 ‖ 0x01 ‖ DST'), b_i = H((b0 xor b_{i-1}) ‖ i ‖ DST'). One buffer serves all four:
        // only its first 33 bytes change.
        bytes memory input = abi.encodePacked(b0, uint8(1), dstPrime);
        b[0] = sha256(input);
        for (uint256 i = 1; i < 4; i++) {
            bytes32 mixed = b0 ^ b[i - 1];
            assembly ("memory-safe") {
                mstore(add(input, 0x20), mixed)
                mstore8(add(input, 0x40), add(i, 1))
            }
            b[i] = sha256(input);
        }
    }

    /// hash_to_field(msg, 2): two 64-byte chunks of the expanded bytes, each reduced mod p by
    /// modexp(x, 1, p).
    function hashToField(bytes memory dstPrime, bytes memory msg_)
        internal
        view
        returns (bytes memory u0, bytes memory u1)
    {
        bytes32[4] memory b = expandMessageXmd(dstPrime, msg_);
        u0 = call(MODEXP, abi.encodePacked(MODEXP_HEADER, b[0], b[1], MODEXP_TAIL), FP_LEN);
        u1 = call(MODEXP, abi.encodePacked(MODEXP_HEADER, b[2], b[3], MODEXP_TAIL), FP_LEN);
    }

    /// H(m) = map(u0) + map(u1), with u = hash_to_field(DST, messagePrefix ‖ message).
    function hashToG1(bytes memory dstPrime, bytes memory messagePrefix, bytes memory message)
        internal
        view
        returns (bytes memory)
    {
        (bytes memory u0, bytes memory u1) = hashToField(dstPrime, abi.encodePacked(messagePrefix, message));
        return g1Add(mapFpToG1(u0), mapFpToG1(u1));
    }

    /// One signature: e(sig, g2) == e(H(m), pk), checked as e(sig, −g2)·e(H(m), pk) == 1.
    ///
    /// Returns false if the equation fails. Reverts on a wrong length, an invalid point or an identity key.
    function verifySingle(
        bytes memory dstPrime,
        bytes memory messagePrefix,
        bytes memory message,
        bytes memory pkG2,
        bytes memory sigG1
    ) internal view returns (bool) {
        if (pkG2.length != G2_LEN) revert BadLength(G2_LEN, pkG2.length);
        if (sigG1.length != G1_LEN) revert BadLength(G1_LEN, sigG1.length);
        if (isZero(pkG2)) revert IdentityPublicKey();
        return pairingCheck(abi.encodePacked(sigG1, NEG_G2_GEN, hashToG1(dstPrime, messagePrefix, message), pkG2));
    }

    /// An aggregate signature with the aggregate key in both groups:
    /// e(asig + t·apkG1, −g2)·e(H(m) + t·g1, apkG2) == 1.
    ///
    /// Returns false if the equation fails. Reverts on a wrong length, an invalid point or an identity key.
    function verifyAggSig(
        bytes memory hDstPrime,
        bytes memory messagePrefix,
        bytes memory message,
        bytes memory apkG1,
        bytes memory apkG2,
        bytes memory asigG1
    ) internal view returns (bool) {
        if (apkG1.length != G1_LEN) revert BadLength(G1_LEN, apkG1.length);
        if (apkG2.length != G2_LEN) revert BadLength(G2_LEN, apkG2.length);
        if (asigG1.length != G1_LEN) revert BadLength(G1_LEN, asigG1.length);
        if (isZero(apkG1) || isZero(apkG2)) revert IdentityPublicKey();
        bytes memory h = hashToG1(hDstPrime, messagePrefix, message);
        uint256 t = aggregateChallenge(h, apkG2, apkG1, asigG1);
        return
            pairingCheck(
                abi.encodePacked(g1Add(asigG1, g1Mul(apkG1, t)), NEG_G2_GEN, g1Add(h, g1Mul(G1_GEN, t)), apkG2)
            );
    }

    function aggregateChallenge(bytes memory h, bytes memory apkG2, bytes memory apkG1, bytes memory asigG1)
        internal
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encodePacked(h, apkG2, apkG1, asigG1)));
    }

    function mapFpToG1(bytes memory fp) internal view returns (bytes memory) {
        return call(MAP_FP_TO_G1, fp, G1_LEN);
    }

    /// a + b.
    function g1Add(bytes memory a, bytes memory b) internal view returns (bytes memory) {
        return call(G1ADD, abi.encodePacked(a, b), G1_LEN);
    }

    /// s·p. G1MSM reverts if p is not in G1.
    function g1Mul(bytes memory p, uint256 s) internal view returns (bytes memory) {
        return call(G1MSM, abi.encodePacked(p, s), G1_LEN);
    }

    /// Π e(g1_i, g2_i) == 1 for input = (g1_0 ‖ g2_0) ‖ (g1_1 ‖ g2_1) ‖ ...
    function pairingCheck(bytes memory input) internal view returns (bool) {
        bytes memory out = call(PAIRING_CHECK, input, 32);
        return uint8(out[31]) == 1;
    }

    /// Calls a precompile and requires exactly `outLen` bytes back.
    function call(address precompile, bytes memory input, uint256 outLen) private view returns (bytes memory out) {
        bool ok;
        (ok, out) = precompile.staticcall(input);
        if (!ok || out.length != outLen) revert PrecompileFailed(precompile);
    }

    function isZero(bytes memory b) internal pure returns (bool) {
        for (uint256 i = 0; i < b.length; i++) {
            if (b[i] != 0) return false;
        }
        return true;
    }
}
