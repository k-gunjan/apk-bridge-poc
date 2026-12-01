// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import {Fp, Fp2} from "../../src/passethub/bls12381/Field381.sol";
import {Field381Vectors} from "./Field381Vectors.sol";

contract Field381Test is Test {
    function _fp(uint256 hi, uint256 lo) internal pure returns (uint256 z) {
        z = Fp.alloc(2);
        Fp.fromInt(z, hi, lo);
    }

    function _eqInt(uint256 x, uint256 hi, uint256 lo) internal pure {
        (uint256 h, uint256 l) = Fp.toInt(x);
        assertEq(h, hi);
        assertEq(l, lo);
    }

    function test_vectors() public pure {
        uint256[22][32] memory v = Field381Vectors.fields();
        for (uint256 i = 0; i < v.length; i++) {
            uint256[22] memory r = v[i];
            uint256 x = Fp.alloc(4);
            uint256 y = Fp.alloc(4);
            Fp.fromInt(x, r[0], r[1]);
            Fp.fromInt(x + 0x40, r[2], r[3]);
            Fp.fromInt(y, r[4], r[5]);
            Fp.fromInt(y + 0x40, r[6], r[7]);
            uint256 t = Fp.alloc(4);
            Fp.mul(t, x, y);
            _eqInt(t, r[8], r[9]);
            Fp.add(t, x, y);
            _eqInt(t, r[10], r[11]);
            Fp.sub(t, x, y);
            _eqInt(t, r[12], r[13]);
            Fp2.mul(t, x, y);
            _eqInt(t, r[14], r[15]);
            _eqInt(t + 0x40, r[16], r[17]);
            Fp2.sqr(t, x);
            _eqInt(t, r[18], r[19]);
            _eqInt(t + 0x40, r[20], r[21]);
            // In place.
            Fp2.mul(x, x, y);
            _eqInt(x, r[14], r[15]);
            _eqInt(x + 0x40, r[16], r[17]);
        }
    }

    function test_wide() public pure {
        uint256[4][8] memory w = Field381Vectors.wide();
        for (uint256 i = 0; i < w.length; i++) {
            uint256 z = Fp.alloc(2);
            Fp.fromWide(z, w[i][0], w[i][1]);
            _eqInt(z, w[i][2], w[i][3]);
        }
    }

    function test_inv() public view {
        uint256[22][32] memory v = Field381Vectors.fields();
        for (uint256 i = 1; i < 10; i++) {
            uint256 x = _fp(v[i][0], v[i][1]);
            uint256 y = Fp.alloc(2);
            Fp.inv(y, x);
            Fp.mul(y, y, x);
            _eqInt(y, 0, 1);
            uint256 x2 = Fp.alloc(4);
            Fp.fromInt(x2, v[i][0], v[i][1]);
            Fp.fromInt(x2 + 0x40, v[i][2], v[i][3]);
            uint256 y2 = Fp.alloc(4);
            Fp2.inv(y2, x2);
            Fp2.mul(y2, y2, x2);
            _eqInt(y2, 0, 1);
            _eqInt(y2 + 0x40, 0, 0);
        }
    }

    function test_gas() public view {
        uint256 x = _fp(0x1234, 0x5678);
        uint256 x2 = Fp.alloc(4);
        Fp.copy(x2, x);
        Fp.copy(x2 + 0x40, x);
        uint256 g = gasleft();
        Fp.mul(x, x, x);
        console.log("Fp.mul", g - gasleft());
        g = gasleft();
        Fp.add(x, x, x);
        console.log("Fp.add", g - gasleft());
        g = gasleft();
        Fp2.mul(x2, x2, x2);
        console.log("Fp2.mul", g - gasleft());
        g = gasleft();
        Fp2.sqr(x2, x2);
        console.log("Fp2.sqr", g - gasleft());
        g = gasleft();
        Fp.inv(x, x);
        console.log("Fp.inv", g - gasleft());
    }
}
