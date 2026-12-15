// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import {Fp} from "./Field381.sol";
import {G1} from "./Curve381.sol";

/// @title HashToG1381
/// @dev RFC 9380 hash to BLS12-381 G1 (BLS12381G1_XMD:SHA-256_SSWU_RO_ shape) without the EIP-2537 MAP_FP_TO_G1
/// precompile: simplified SWU onto the 11-isogenous curve E', the 11-isogeny to E, and cofactor clearing by
/// [1 - x]. Points are affine memory pointers as in `G1`.
library HashToG1381 {
    uint256 internal constant X = 0xd201000000010000;

    /// The 11-isogeny's polynomial coefficients in Montgomery form, 64 bytes each from the constant term up: the x
    /// numerator (12), x denominator (11), y numerator (16) and y denominator (16), from RFC 9380 appendix E.2.
    bytes internal constant ISO = hex"00000000000000000000000000000000134e21c47396e38ccb3a98f996d085cad6daaaa113a222fee17958c6ba30af48f672d776e1fe51a04d79b854f709e591"
        hex"000000000000000000000000000000000166bc8bb82d3f86efee5efb252fa4e76594ff50426969fb486a65718d951abbd0f0f7be12d9cc65f47060ea7dfd1c57"
        hex"00000000000000000000000000000000025fdc0bd2605163a9d11e724ff842dc971128eb32b0d76f0cff25c726ac6b349db6def3c3a486707c3f21be84f74c95"
        hex"00000000000000000000000000000000028bba274ba23a727c781805c7f3f6e061f8307f91f8d8f5275cda78217a388cffa4c3791bd0a6066a2ec6cc2fc076e2"
        hex"0000000000000000000000000000000009358a008d9e17fefd544516ba7b38196ba85b02e51582decc546f4b7565a526ed5b92b28876412811b09969e3422e95"
        hex"00000000000000000000000000000000036ad356589a691ecf192239e93a7b58befbdda62616343ef9eb9482a06989f7b000b137a53d6e1d0505129e67ee7d9f"
        hex"000000000000000000000000000000000d59a1187e67c86e3e4f35cc41ca47dcab6fc030039c4750b1792a0e404e616ec262b027261e8b50ada19451e29126ee"
        hex"000000000000000000000000000000000f6220eac6c7151f95d6526c0b51a9321a852059d001cb26e79f6dcc590aeca956844e2de429425dabb2cf02a0e86416"
        hex"000000000000000000000000000000000f4ccced930c87f96dcccdd8db7a5f06fd5cae18871227e5c8065e1b911686f6b97f8cff0c437126f35d5528ce78a5fc"
        hex"00000000000000000000000000000000195063fb2950df49290b0b784e4ca190637c3ab5051df8db68416c644de8c7d9c5fe0bac51787dec0094871a42427353"
        hex"000000000000000000000000000000000364eb8664c5431c4089a2db693ebe314ccc0e581d2034853a7a539551c1ba709b4e2b93a2a71a56939873fd3398f6d4"
        hex"0000000000000000000000000000000003e43853fcfc66b95fc1ee36aee3b4589ac3551dbe4e2aa7b573a0cac7a22291971e3bb42a95d7cbb75bdc822feb26fb"
        hex"000000000000000000000000000000000af80e894c6c0dc68b84dc5b429f9609faccff13354833d21d3f995d63e9b869563a5d477b7781b682646d9d0f88c6f2"
        hex"000000000000000000000000000000000057108b9b7923064eb8d37e3f2c7f38ab97c1cc709d60f4b21d43caae165b1605c49629a674324253294e958827c294"
        hex"000000000000000000000000000000000364cbc4f63778270c6b9b4d2088dc0338bb6a2a3bd58bd41308e28ac10077b3abf88caea9a284bfb7d7ea05aa57be44"
        hex"0000000000000000000000000000000015b8b980a6729795fa8652cc64fa7331aeba7949a1cdabea35d81e44212350bf4c6d8788fa4b334e23d7c2dcabf66bdb"
        hex"000000000000000000000000000000000f7b0d196bc2c326042fa201596c1d5d842f2b092432984ab1c52ba1aa43bda65234d4e2c935045078a4ca2aa5e7134f"
        hex"000000000000000000000000000000000e70a77fae58a689a1d69e46e39797a40636585f8715dc9d485e5da1672dcb1449e4e70d0aa1ef3480479887f80a30ae"
        hex"0000000000000000000000000000000016054884d647f812d3f17a808725c4cda82d77ebfff402d9d1ad107ecca33d707f7256fe9d18f09019fa21d714527e92"
        hex"00000000000000000000000000000000164190c7cb867f1b891048a65f69fa17ab9ef3fcfa242f7f1c7d269bc21404618b83b29f2a9d355172da1823fc1bbc0c"
        hex"0000000000000000000000000000000009c68c208a7d55c89617a907c6f0db7e5f627135fc906281c7661c9ab3ccb4de0e053e4d0246f7ce817ae3022980bde4"
        hex"0000000000000000000000000000000014a345cc42be35501a6f2606cd38c4ae69755adb7f6cb9c197f52a253032b31b9bde98db7d0f72efdd1dd2ad6351aa2f"
        hex"0000000000000000000000000000000002cb5d3a884e56c4fab7cd07ee4e16bc15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9d"
        hex"0000000000000000000000000000000008df7ea565a28bff699adecb4b088da57feb9ee1dc69f64540a50216e33eca8683a523a65470b165c955538b31816138"
        hex"000000000000000000000000000000000fbca4c8b1a80456413ffb77de4cfe92b6752974e30fe2160e1f2e72d1fe0e537f2a2d9ae2179d7aa929d4aa383574f2"
        hex"000000000000000000000000000000000e3fb567c1d9058566d3aeb062858070ad8b683a048540285e8831649e673f516656fe7951bea9dc9fc67ac5e6081563"
        hex"000000000000000000000000000000001411befb2e7462262811eae35e1286c0a0fa1d0921999935b05fe29defcb3b9845fb6989bd90945dd0c5b59185a22873"
        hex"00000000000000000000000000000000113211abc77bcf7260b7dd9d77e393510c9b7dc82502e018bb0358a3a500e6675bc02b3420ec4232b1c2655f93918e66"
        hex"000000000000000000000000000000000878dd9e96b69ac96aec90dffba15a3097b81dbb377ceaeec1fde84c7815ce96825ba76e7312e7587a1403532d549adc"
        hex"000000000000000000000000000000000ffb92e3ab06fcfd5efbcc00bbfed236e73ddf533fed350a5d599cc1be9197c8b35ebc4ffb07fb0cfa4159c8c09bfaed"
        hex"0000000000000000000000000000000001e0b65d509113a563716ff8261556616b826489ad376dba03a62fad98fa55fc9a350fc13984f4e9fb789aa4af3f8159"
        hex"00000000000000000000000000000000093e2e8667d25561a703273fa876d4e0ece6f475edd83b8a33a494146313a4e68a6fbede6fd8f08fd131dabae0cafe09"
        hex"000000000000000000000000000000000370fa1717a5e15bc748dee8f5cfc39278abc3ea0b653d7a7f1deb5a7d4f98be8dbb44f9a8cfe8a7c5b6ce3b7776a1cb"
        hex"000000000000000000000000000000001624496ce3eb025f0e0ee039463dcf5976432cfe0926874dc78a65d0744d949460bfe702fb8dbadb9c56a51971ff0fab"
        hex"0000000000000000000000000000000017864d4d37dbea4f7c2453172c8fa535c154f9d1927f2e68b6fd518006d1ec7f406977330746fddc3544a6786965fbb7"
        hex"000000000000000000000000000000000309fb2ed633ca21965dbe13f45b8d91615db11792a0438f96a04873f4e4da65c6c78547dac9d8177e66a2253e73733b"
        hex"000000000000000000000000000000000c498104d69aaefae518056c87982745465eb9d239507b27071b7435484922ae36357b96c5fc474f48e6d82d906b8b78"
        hex"0000000000000000000000000000000009eb3de77fbdc5bbf5913048eca412f7f4d2d79973cc0dfaad7f86891366674b090f05f0bf63e0ae9d946ce8587d76fe"
        hex"000000000000000000000000000000000514f11af2e861cfd08b059a7939bb7509102cbdc93692ec3a87c08ccaa3472b13509110241ce512784dfcc6045b2293"
        hex"000000000000000000000000000000000db48f32c8011fa6cab03f2f7066b77c8a4352d1e45681980353b508ce0f708813779c1a6941180fcc1322508584d09d"
        hex"000000000000000000000000000000000d93733c4ca8d72557f794c55d3179e191498b8c9ce1e90391a737902521d7e76cd6546d5c9e7306328dbfd669136dd5"
        hex"000000000000000000000000000000001824c8f522b0f7155cf04b58a376cc8096650e6cca236694216841f66b8874142e5e491f2a649f170fa8fd9dd5dbcbe0"
        hex"000000000000000000000000000000000f3fa34e0913eaf01a83228e15412479ac2adba608df5b8b9bf14c5a98589402170e7789074753ac89b9dcc62db3c1b6"
        hex"000000000000000000000000000000000c037d252c985d2b1175ac3ba53c644065aae36942823ffe4d806fc6ee8ea54f2991f1469afed43552872b87f34e1161"
        hex"000000000000000000000000000000000e600710f33ba8b55ea48819662663e8891083f43cfdb938c9f0c96c4fa76370a6b87b4be19c887d4372184ea4960fdc"
        hex"00000000000000000000000000000000138ff92246d4cad4a64f5565bec392d7b0ea1a17ec8c1794a09639f52b04f018a63685ad53e6cc73efb9fd6fe6e9b61b"
        hex"00000000000000000000000000000000144f7b75aa6f280a8848c7e0b71a07a9f6df77036b0269f24f435b51f12ecb46bd6d23db5ae45c1983d741965657687a"
        hex"00000000000000000000000000000000041cd22140404f500895df8e6384997041dce7d78975f14430a49a49ea262668ab4862e2c80db077c76927c7e97b8010"
        hex"00000000000000000000000000000000057390414de27fbfb6b5390724711b9e51db1a6e4d6a1b6a1627e064060b41a6fd556f754106bb183b99ea9d5a1952a4"
        hex"000000000000000000000000000000000681eff5be70f477788a6b55871a8a26b5a9f9be128b368499e546d3a23f15223ccccd64e59398741ef04d0409c63119"
        hex"00000000000000000000000000000000085e24d915e9f4b224e47bd18b405afd0ec6e506c31304ba78a692441e6729c0cac0e86d688ca05ad754caffbea2083f"
        hex"00000000000000000000000000000000134f6d265355d9c39fc4e89bcb2e8e16e737de3ae99b96e55d834e59d5eb71a5303fcd376bfa25a3e68be99b8e97020f"
        hex"0000000000000000000000000000000008444d323441f8a20d6e3cfa1cd60342c1335cebca41e759befd86c613cbcb92fde7dadc1f8b4ec1cbd8ed4d08068ef1"
        hex"0000000000000000000000000000000011f45fbd475d5cab0218e52f122f5099ebf46286c5608d42b05755e74cf391975a77e549e2ed2c67eead3c0414faa9f1"
        hex"0000000000000000000000000000000002cb5d3a884e56c4fab7cd07ee4e16bc15efebb5d396d7cf82383087033108464532383fa8eaff4e967d3988a62b6c9d";

    /// @dev z = clear_cofactor(iso(sswu(u0)) + iso(sswu(u1))), for field elements u0, u1 (Montgomery form).
    function mapToG1(uint256 z, uint256 u0, uint256 u1) internal view {
        bytes memory iso = ISO;
        uint256 c;
        assembly ("memory-safe") {
            c := add(iso, 0x20)
        }
        uint256 q0 = Fp.alloc(4);
        uint256 q1 = Fp.alloc(4);
        _sswu(q0, u0);
        _iso(q0, q0, c);
        _sswu(q1, u1);
        _iso(q1, q1, c);
        uint256 j = Fp.alloc(6);
        G1.fromAffine(j, q0);
        G1.addMixed(j, j, q1);
        G1.toAffine(q0, j);
        // [1 - x] q = [|x|] q + q.
        G1.mul(j, q0, X);
        G1.addMixed(j, j, q0);
        G1.toAffine(z, j);
    }

    /// @dev Simplified SWU for E': y^2 = x^3 + A' x + B', Z = 11 (RFC 9380 F.2), with sqrt_ratio for p = 3 mod 4
    /// (F.2.1.2). z is an affine point.
    function _sswu(uint256 z, uint256 u) private view {
        uint256 t = Fp.alloc(26);
        uint256 tv1 = t + 0xc0;
        uint256 tv2 = t + 0x100;
        uint256 tv3 = t + 0x140;
        uint256 tv4 = t + 0x180;
        Fp.set(t, 0x1a777dc17673f30d83a3f3dd9e036df, 0xe2205de4c6e1351ae0aba2f0f45c60804ee361bae2c2c0555be7da03c84a7f9a);
        Fp.set(
            (t + 0x40),
            0xf0e448d707372028ef64064673ba9e7,
            0x40c4800a6ea4c201142491dc4a14a517250b5f624926386e10ec1b1de5e1836e
        );
        Fp.set(
            (t + 0x80),
            0x4bbef99a1ddd3dc7aca27a0fa0f4d3d,
            0x8cd7d54b23f6332b3139432c2c6a64e0da7c6abd90c4f860bd6278df23de0014
        );
        Fp.setOne((t + 0x2c0));
        // tv1 = Z u^2, tv2 = tv1^2 + tv1, tv3 = B (tv2 + 1), tv4 = A (tv2 != 0 ? -tv2 : Z)
        Fp.sqr(tv1, u);
        Fp.mul(tv1, (t + 0x80), tv1);
        Fp.sqr(tv2, tv1);
        Fp.add(tv2, tv2, tv1);
        Fp.add(tv3, tv2, (t + 0x2c0));
        Fp.mul(tv3, (t + 0x40), tv3);
        if (Fp.isZero(tv2)) Fp.copy(tv4, (t + 0x80));
        else Fp.neg(tv4, tv2);
        Fp.mul(tv4, t, tv4);
        // tv2 = (tv3^2 + A tv4^2) tv3 + B tv4^3 (the numerator of g(x)), tv6 = tv4^3 at t + 0x200
        Fp.sqr(tv2, tv3);
        Fp.sqr((t + 0x200), tv4);
        Fp.mul((t + 0x1c0), t, (t + 0x200));
        Fp.add(tv2, tv2, (t + 0x1c0));
        Fp.mul(tv2, tv2, tv3);
        Fp.mul((t + 0x200), (t + 0x200), tv4);
        Fp.mul((t + 0x1c0), (t + 0x40), (t + 0x200));
        Fp.add(tv2, tv2, (t + 0x1c0));
        // sqrt_ratio(tv2, tv6): y1 = (tv2 tv6) (tv2 tv6^3)^c1 at t + 0x240, y2 = y1 sqrt(-Z); square iff
        // y1^2 tv6 = tv2.
        Fp.sqr((t + 0x280), (t + 0x200));
        Fp.mul((t + 0x1c0), tv2, (t + 0x200));
        Fp.mul((t + 0x280), (t + 0x280), (t + 0x1c0));
        Fp.pow(
            (t + 0x240),
            (t + 0x280),
            0x680447a8e5ff9a692c6e9ed90d2eb35,
            0xd91dd2e13ce144afd9cc34a83dac3d8907aaffffac54ffffee7fbfffffffeaaa
        );
        Fp.mul((t + 0x240), (t + 0x240), (t + 0x1c0));
        Fp.sqr((t + 0x280), (t + 0x240));
        Fp.mul((t + 0x280), (t + 0x280), (t + 0x200));
        bool isQR = Fp.eq((t + 0x280), tv2);
        if (isQR) {
            // x = tv3 / tv4, y = y1 (y at t + 0x300)
            Fp.copy(z, tv3);
            Fp.copy((t + 0x300), (t + 0x240));
        } else {
            // x = tv1 tv3 / tv4, y = tv1 u y1 sqrt(-Z)
            Fp.set(
                (t + 0x280),
                0x199cf744ffc3c67c834e7d5417e279cb,
                0x7bb321c30f0487f08169e95af968b6dc2498121670d38a1d0c6a47784646e8fb
            );
            Fp.mul((t + 0x240), (t + 0x240), (t + 0x280));
            Fp.mul(z, tv1, tv3);
            Fp.mul((t + 0x300), tv1, u);
            Fp.mul((t + 0x300), (t + 0x300), (t + 0x240));
        }
        if (Fp.sgn0(u) != Fp.sgn0((t + 0x300))) Fp.neg((t + 0x300), (t + 0x300));
        Fp.inv((t + 0x280), tv4);
        Fp.mul(z, z, (t + 0x280));
        Fp.copy(z + 0x40, (t + 0x300));
    }

    /// @dev The 11-isogeny E' -> E on an affine point: x = xn(x') / xd(x'), y = y' yn(x') / yd(x'), with one
    /// inversion of xd yd. `c` points to the coefficients.
    function _iso(uint256 z, uint256 q, uint256 c) private view {
        uint256 t = Fp.alloc(10);
        uint256 xn = t;
        uint256 xd = t + 0x40;
        uint256 yn = t + 0x80;
        uint256 yd = t + 0xc0;
        uint256 k = t + 0x100;
        _horner(xn, q, c, 12);
        _horner(xd, q, c + 12 * 0x40, 11);
        _horner(yn, q, c + 23 * 0x40, 16);
        _horner(yd, q, c + 39 * 0x40, 16);
        // k = 1 / (xd yd); x = xn yd k, y = y' yn xd k
        Fp.mul(k, xd, yd);
        Fp.inv(k, k);
        Fp.mul(yd, yd, k);
        Fp.mul(xd, xd, k);
        Fp.mul(yn, yn, xd);
        Fp.mul(z + 0x40, q + 0x40, yn);
        Fp.mul(z, xn, yd);
    }

    /// @dev z = the polynomial with the n coefficients at c (constant term first) at x.
    function _horner(uint256 z, uint256 x, uint256 c, uint256 n) private pure {
        Fp.copy(z, c + (n - 1) * 0x40);
        for (uint256 i = n - 1; i > 0; i--) {
            Fp.mul(z, z, x);
            Fp.add(z, z, c + (i - 1) * 0x40);
        }
    }
}
