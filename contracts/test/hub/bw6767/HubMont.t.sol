// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/hub/bw6767/HubKernel767.sol";

/// The Montgomery products on raw words, against modexp: z 2^768 = x y (+ u v) mod p.
contract HubMontTest is Test {
    function _p(Fq memory x) internal pure returns (uint256 a) {
        assembly ("memory-safe") {
            a := x
        }
    }

    function _copy(Fq memory x) internal pure returns (Fq memory) {
        return Fq(x.a, x.b, x.c);
    }

    /// @dev x mod p, for x below 3p
    function _red(Fq memory x) internal pure returns (Fq memory z) {
        z = _copy(x);
        while (!Fq767.isReduced(z)) {
            uint256 k = z.c < Fq767.P_C ? 1 : 0;
            uint256 k2 = z.b < Fq767.P_B || (z.b == Fq767.P_B && k == 1) ? 1 : 0;
            unchecked {
                z.c -= Fq767.P_C;
                z.b = z.b - Fq767.P_B - k;
                z.a = z.a - Fq767.P_A - k2;
            }
        }
    }

    function _r() internal view returns (Fq memory) {
        return Fq767.pow(Fq767.fromUint(2), 768);
    }

    function _checkMul(Fq memory x, Fq memory y, Fq memory r) internal view {
        Fq memory z = Fq767.zero();
        HubKernel767._mul(_p(z), _p(x), _p(y));
        assertTrue(Fq767.isReduced(z));
        assertTrue(Fq767.eq(Fq767.mul(z, r), Fq767.mul(_red(x), _red(y))));
    }

    function _checkDot(Fq memory x, Fq memory y, Fq memory u, Fq memory v, Fq memory r) internal view {
        Fq memory z = Fq767.zero();
        HubKernel767._dot2(_p(z), _p(x), _p(y), _p(u), _p(v));
        assertTrue(Fq767.isReduced(z));
        Fq memory want = Fq767.add(Fq767.mul(_red(x), _red(y)), Fq767.mul(_red(u), _red(v)));
        assertTrue(Fq767.eq(Fq767.mul(z, r), want));
    }

    /// @dev Words of zeros and ones, next to p, and unreduced: up to 2p + 2^587 (`big`), or p + 2^586 - 1.
    function _edges(bool big) internal pure returns (Fq[] memory e) {
        uint256 m = type(uint256).max;
        (uint256 a, uint256 b, uint256 c) = (Fq767.P_A, Fq767.P_B, Fq767.P_C);
        e = new Fq[](big ? 18 : 15);
        e[0] = Fq(0, 0, 0);
        e[1] = Fq(0, 0, 1);
        e[2] = Fq(0, 0, m);
        e[3] = Fq(0, m, 0);
        e[4] = Fq(0, m, m);
        e[5] = Fq(0, 1, 0);
        e[6] = Fq(1, 0, 0);
        e[7] = Fq(a, b, c - 1);
        e[8] = Fq(a, b, c);
        e[9] = Fq(a, b, 0);
        e[10] = Fq(a, 0, m);
        e[11] = Fq(a - 1, m, m);
        e[12] = Fq(a, b, c + 5);
        e[13] = Fq(a + (1 << 74) - 1, b, c);
        e[14] = Fq(1 << 253, 0, 0);
        if (big) {
            e[15] = Fq(2 * a, (b << 1) | (c >> 255), c << 1);
            e[16] = Fq(2 * a + (1 << 74), m, m);
            e[17] = Fq(2 * a - 1, m, m);
        }
    }

    function test_mulEdges() public view {
        Fq[] memory e = _edges(true);
        Fq memory r = _r();
        for (uint256 i = 0; i < e.length; i++) {
            for (uint256 j = 0; j < e.length; j++) {
                _checkMul(e[i], e[j], r);
            }
        }
    }

    function test_dotEdges() public view {
        Fq[] memory e = _edges(false);
        Fq memory r = _r();
        for (uint256 i = 0; i < e.length; i++) {
            for (uint256 j = 0; j < e.length; j++) {
                _checkDot(e[i], e[j], e[j], e[i], r);
                _checkDot(e[i], e[j], e[12], e[(i + j) % 15], r);
                _checkDot(e[13], e[13], e[i], e[j], r);
            }
        }
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_mul(uint256[6] memory w) public view {
        _checkMul(_fuzz(w[0], w[1], w[2]), _fuzz(w[3], w[4], w[5]), _r());
    }

    /// forge-config: default.fuzz.runs = 2000
    function testFuzz_dot(uint256[12] memory w) public view {
        Fq memory x = _red(_fuzz(w[0], w[1], w[2]));
        Fq memory u = _red(_fuzz(w[6], w[7], w[8]));
        _checkDot(x, _red(_fuzz(w[3], w[4], w[5])), u, _red(_fuzz(w[9], w[10], w[11])), _r());
    }

    function _fuzz(uint256 a, uint256 b, uint256 c) internal pure returns (Fq memory) {
        return Fq(a % (2 * Fq767.P_A), b, c);
    }

    /// Operands the product overwrites.
    function test_aliases() public pure {
        Fq memory x = Fq(1, 2, 3);
        Fq memory y = Fq(4, 5, 6);
        Fq memory z = Fq767.zero();
        HubKernel767._mul(_p(z), _p(x), _p(y));
        Fq memory a = _copy(x);
        HubKernel767._mul(_p(a), _p(a), _p(y));
        assertTrue(Fq767.eq(a, z));
        a = _copy(y);
        HubKernel767._mul(_p(a), _p(x), _p(a));
        assertTrue(Fq767.eq(a, z));
    }

    /// Products whose value before the final subtractions is next to p or 2p, or has its words next to p's.
    function test_finalSubtraction() public pure {
        bytes memory d =
            hex"51e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d97cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e7499e51840f2139642ba4e3e83bee811e2142a8dc7b51f9664beb5af2d6233272cf6155cd1177c5992358d4de4102e3409cb82fa13e7f6b8ac4bf7682b896dda1a173da013bf2a5dfdeb4a4d12c4466fc93288da26777ac262920ad9b5b50790e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003408aa50e29ed9f336e84b674455a9ad73dd33fd4c7848b312e221ccbbb731b384343c50350862b1688acce20db0c259d40ecf1325bbf910af97edc01fe494049e5d5815ace5d18987e28f20aa53dc097ea786ea530445dd3e566cccc0b8b2fc18a807c7a5d7c053b509eb33b028ee16305886ede9b8c45291d4a70af61e0c9046e7aedc82a811621aaa30c7d5df835eb15b53ca4a5b1ffbf25e472da9db6ec746c5d70733673aa1559f98bb702ce2bf7f98c951fa96163c8f7c6193705dd5f851e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d97cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e626d2d96bf629758b7abc6ec34ebc95600f71b750f8ed2cc2769cbcdc28595998d16ed7ed6183047a4528f4c673a0c0834712e253a7212410dcc9330699b3606451bfe0957706e2f9c537cf1b47ee5d54254d1026a9cd4e8e2d180f350e3456f381f9c1f66c0f3459f79b17aeefba91fc803468b6b610a9f7f9270f4eb8b333a8e5446dd4552b82f6be3edc0a1ef2a4f04be03db0dc2574bdb94067edfe175330a11d459a2f978d8719999e3fa46d6753ec148cb48e73ca47ea90a8f0d66b829e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001132aaac9ec9f2e18e1bd5d4b4df6496bb1bdbc319b8515809bf4c58ce170216cb4228b6c9290af79f931347246d50740a61d8c1a8754b4033723ba4ad3b2e8bd0159c8dc2d1d0acee06e6303608af0a3ad2b4abebe53d51459b555a0f63c68b978255d6807923986bb968a437d5c8dfc5eda92d864ac5db9d707107e855c384429e821a4c74803e31ba1621582283d15a9ec0806705fca161622bd795fec898fbcfbb050acab1a6bc69d4bd8b3fa7aa7e1fab9d78c7e134f5dfbd3d12c4a3698000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac71913a4dac7546b8791893955935ab14964cc2802733b7d9aa5d27ecde82ca990927f2bdaa05ce9f7cfc87c68a427d72f98785e44f375a0ff3aedb866b84fc2b1b09163dc277c8725058d98abbaad27256a9bb01765b776655fd51950d0d3307e2e15a79db0dbc74be5543a4a534235c0d0281d04c4fe349029021aafa2835d05239cc7eeed42f75f7dfc42ef0f1ac6cbf94efc1e2ff7099435a79d0e169e84fb0a17474485928155316bf11c25646fdbf39ef19a1442971a82e6651e27440cc2c551e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff120ce69a5d9f9a314e8656e89693f1fd2446d92effd54ee31cbfd44d9d8abc5e56bd46103a578da02edd9297d9c05e3fd7b89aae28bf230b9bc106662aa9dc366d7fb412edc6cba5961077b1118a4914dd73ab4a544d4f875a0838cdd001a4f983333218bd91a1b7f03edca7e2dcaa37f463b337d20b5d59db610487c89da11b62397bc701762741bab9f87ff50592859be3cecb8c497c68a8c24d4244ef7febe8e5b4617589a82b5a702cfa93ea5c4ed8f33418f3d4e7115804f92283868a290000000000000000000000000000000000000000000000000000000000000004ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac71c001e0a1b4dae2ee45f7687cdc56e32e0e413e5099874fbbfe9830d5d329e3cad29f73aa646284c6c1bd8459cb64b464321e0348c984ec06f6b82c03d28523541699b2b20f2872970136729ca120814c7d81b1a8f46a17490547475b046fdd7720067dba8589890086a17b9af5b569643d037cdff7c240d4969d495dd81355c53f0e642f43328ad088ded3c9691eb79fa5d5f576cdeb8fc4c7b297d0b0e5e18baf320cd576d14475b349aae908fb5262cc703806984c8199921167d8fcf23cae800000000000000000000000000000000000000000000000000000000000000050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004c74e73c12365e5be551f103c9c4d37a0708557249020ddba5bfc2f399268cfd080bf14ce7082ad0836c632019ffc6138d49bbaee31757cb65d9a1774c4527140dc5944ce960ceca80183800daf4da3261436257f6e1a8dcd6d65f4c80e02f82adf559a11cbc2884a5012dc582c18c92f429ce59ff3078fcc1b0c3e1c07724e44c5b4763fe31d0347fc816ac16e2284c10faa4003ba33db73f7ba8e0445d656de3a5db5154ed51212093d26ac512b01f18dd1eed77c96c0084f3dd6415af3410000000000000000000000000000000000000000000000000000000000000004ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac71817f3b97d2c08392bc4ef4cdb77b3cef18ae0a30a77b116608410e8abaa982aec63c74e607b1b912b36cb0e02c12bf20d37f3c47a88eaab79a378b619adf958f76957e5131422b39b5b99f929a5a020b252ad146d664eb556dd48909c24177f824227de213023580ccbd3f5e06bc1538557e54acc62f5680c4fdf8e1a060cea631d3b993f79490eab7f1a355e526eb523b3df44a47467537a4b63e0efb62ac1fea5f09e6345ddb87da81aa40a2b0b8c12f3b37f32870266c44155d7ef28dd37eb000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000008343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac719296b23ad22faa936500a11e0fbefeca6c13d3b894e300270dfba418e5173884df1b4473d3f38498f83c9a8963fe0791ba30005a9f3af03b5ab3144b533b85e0f2230ca72ff8ba6b94e7be478bb13a3cf7e8f7d16bb4d35def0c6e14be819e94b819d7ca7b46108cc721754ef2904acecf5bb9188b80599e9090b20bb257e845465b675cd0492c4f539b21c95055455e8f9bddea5d12982e46e80fa489b0bca16f72f2bb83586fca7fa0b85188296f5eabaeb41a5e65a814940e2a20a1bd7ce73000000000000000000000000000000000000000000000000000000000000000099a1bc9f478dff82c22a5e479a34172523d31f3fcb6d92e701f1073e39c208268343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac719213b614f0c3f2fcaa6bf2f4d20fd252824b6e17c53d7fa7000bd0499055204f1fbc7673d1551914fd6e832eb7bcb03d870f9e6e6412ef9b1b106ac33f71cc4aef8a710591ac683d92f4480c2c3b024418d62a1828c2bd1c78abb01d79bf2aa9b6d21f4cda185cc8ea8ea37f7523d2a54cdaaac43936aa40cacc66a576518093d07dbf924a6048457861e02ec39235bc0736a947a843fdda7b1eedaffcc3d5506a17a4340f9c08feffa1b1bf13879399bd50e00978b7199cd6d39eb43ad9cedde000000000000000000000000000000000000000000000000000000000000000099a1bc9f478dff82c22a5e479a34172523d31f3fcb6d92e701f1073e39c208258343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac7191071b2f8289b197a6b8bc403817c65845bc0e8c1d6be2b565738b01287471643c06cf83f596bcae08820552a3df5c4c863c2e04c4643a47f2ae45a9ebc70732e72f9a64e2f28b0cef5d4bf98e928e7d233b2b364449d5e3d43ffd293599ade3b3da86e90a28329fde93bb17ca69457e3cd32308dde9a75acf78776017c8873cfe5e3966038033481acf66f55e9a814b9376518f9a7352c97140c2f3e883162ba8f68f87bdac974e104db233f60862e2be5f41799daf7b1dc5432f03947f751a251e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc18ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9ff464dc8144e4b4804fb94353fc540cc09056e1ebb42f70fbecf6f7ca4943b1bb62449a0b3b066be094596542eec1d9f30d30d89fe5e269602ad7ce0903102e62e78f985a268df2ff548f6911e216d4ce3b3989a5d21aa2ce7ceb18c9284e5f9e62ffc90cf5273accfb64f789639964da1537ce734710de4ebf0fd65d01b7000671e4025297328eb9c94ac8bb5e1e6a633729accdfda8e57a8a24c6e9ea7ba33d7771b5a93481f079d3348eaeed5c2275d60aa9561760bd6c1eac59cee4795951e2bcf25fa8992238259ea59a063294c36dc4098befce4230f8d18f41e3fc19665e4360b872007d3dd5a1b865cbe8dadc2ce0c034926d18fe0ef8c1c63df7d97cbc118805598e5c31732000974254c83a38b08e7179beb96896aaaec71538e689d4ab60ae64c0f3b28d278e5340b6df2580ff60b3027c401607b06b5676a393afe6cce89a42da7500a7bca920d4e77a493482aa99132a88b206ace41b7b8f90f0dd48a57beea268256eb031a9f811d00a8d8216ac76472aca3b5313cd0883f59eaa81d9e846e06f886870ffdb48d0df8e175d7b663d67ae99bff3c4bee5e32d1f61a9346e7412a65401880610bdaf824147991dd5ff3e6e424f9e198bf63446a16868f6e82aa92b68a4a0a89bc5041c44c217fa3d06578f8093a1f422ff40630000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018e323ef00cfc0517fa408b7e5fd91f301c9f3da35c28c130310a2a157e0f7dc3da4b6f9cadd5431df8f98416de3a0960c93ce34120501d829753f9ea28802f423324022e02028f2dac7ca80d9ecc49218fdc5b262d6026a7d81722462937b9c69671380dec00801dc6824cdd1bef3e630552b17588db315dac0764bc9260db2fef163bdb80468ca9fcdaff7feaf7f48485847e586cb0e9b187f81f98338bac93776b4b4a59fbe1dfcd33afdbfbd7680a147fadeee8026f229db72f209b254acc0000000000000000000000000000000000000000000000000000000000000004ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff8343ee77faa671a3ce8cdfff68bdab37c5c74f718e8641469769555138eac71c";
        assertEq(d.length, 4320);
        for (uint256 i = 0; i < d.length; i += 288) {
            Fq memory z = Fq767.zero();
            uint256 x;
            assembly ("memory-safe") {
                x := add(add(d, 0x20), i)
            }
            HubKernel767._mul(_p(z), x, x + 96);
            Fq memory want = Fq767.zero();
            uint256 w = _p(want);
            assembly ("memory-safe") {
                mcopy(w, add(x, 192), 96)
            }
            assertTrue(z.a == want.a && z.b == want.b && z.c == want.c);
        }
    }
}
