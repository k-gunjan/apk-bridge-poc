// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Fp, Fp2} from "../../src/passethub/bls12381/Field381.sol";
import {Fp12} from "../../src/passethub/bls12381/Tower381.sol";
import {Pairing381} from "../../src/passethub/bls12381/Pairing381.sol";
import {Codec381} from "../../src/passethub/bls12381/Codec381.sol";
import {Bls12381} from "../../src/Bls12381.sol";
import {Tower381Vectors as V} from "./Tower381Vectors.sol";

/// Fp12 arithmetic and the Miller loop against the Python reference model.
contract Tower381Test is Test {
    function _load(uint256[24] memory v) internal pure returns (uint256 z) {
        z = Fp.alloc(24);
        for (uint256 i = 0; i < 12; i++) {
            Fp.fromInt(z + i * 0x40, v[2 * i], v[2 * i + 1]);
        }
    }

    function _eq(uint256 x, uint256[24] memory v, string memory what) internal pure {
        for (uint256 i = 0; i < 12; i++) {
            (uint256 hi, uint256 lo) = Fp.toInt(x + i * 0x40);
            assertEq(hi, v[2 * i], what);
            assertEq(lo, v[2 * i + 1], what);
        }
    }

    function test_mulSqr() public pure {
        uint256 f = _load(V.f());
        uint256 g = _load(V.g());
        uint256 z = Fp.alloc(24);
        Fp12.mul(z, f, g);
        _eq(z, V.fg(), "mul");
        Fp12.sqr(z, f);
        _eq(z, V.ff(), "sqr");
    }

    function test_mulBy014() public pure {
        uint256 f = _load(V.f());
        uint256[12] memory c = V.c014();
        uint256 cs = Fp.alloc(12);
        for (uint256 i = 0; i < 6; i++) {
            Fp.fromInt(cs + i * 0x40, c[2 * i], c[2 * i + 1]);
        }
        uint256 z = Fp.alloc(24);
        Fp12.mulBy014(z, f, cs, cs + 0x80, cs + 0x100);
        _eq(z, V.f014(), "mulBy014");
    }

    function test_frobInv() public view {
        uint256 f = _load(V.f());
        uint256 z = Fp.alloc(24);
        Fp12.frob(z, f, 1);
        _eq(z, V.frob1(), "frob1");
        Fp12.frob(z, f, 2);
        _eq(z, V.frob2(), "frob2");
        Fp12.inv(z, f);
        _eq(z, V.finv(), "inv");
    }

    function test_cyclotomic() public view {
        uint256 m = _load(V.m());
        uint256 z = Fp.alloc(24);
        Fp12.cycSqr(z, m);
        _eq(z, V.mcyc(), "cycSqr");
        Fp12.expByX(z, m);
        _eq(z, V.mx(), "expByX");
    }

    function test_finalExp() public view {
        uint256 f = _load(V.f());
        uint256 z = Fp.alloc(24);
        Fp12.finalExp(z, f);
        _eq(z, V.fexp(), "finalExp");
    }

    function test_miller() public pure {
        uint256 p = Codec381.loadG1(Bls12381.G1_GEN);
        uint256 q = Codec381.loadG2(Bls12381.G2_GEN);
        uint256 inf1 = Fp.alloc(4);
        uint256 inf2 = Fp.alloc(8);
        Fp.setZero(inf1);
        Fp.setZero(inf1 + 0x40);
        Fp2.setZero(inf2);
        Fp2.setZero(inf2 + 0x80);
        uint256 f = Fp.alloc(24);
        Pairing381.millerLoop2(f, p, q, inf1, inf2);
        _eq(f, V.miller(), "miller");
    }
}
