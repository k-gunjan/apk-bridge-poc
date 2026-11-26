// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../src/common/transcript/Transcript.sol";
import "../../../src/common/bw6767/Ser.sol";
import "../../fixtures/TranscriptFixtures.sol";
import "../../fixtures/SerFixtures.sol";

contract TranscriptTest is Test {
    function test_replay() public pure {
        TranscriptCase memory c = TranscriptFixtures.transcriptCase();
        Transcript memory t = TranscriptLib.newLabeled(c.root);
        for (uint256 i = 0; i < c.ops.length; i++) {
            if (c.ops[i] == 0) {
                TranscriptLib.appendLabeled(t, c.labels[i], c.msgs[i]);
            } else {
                bytes32 seed = TranscriptLib.challenge(t, c.labels[i]);
                assertEq(TranscriptLib.readU128(seed), c.u128s[i], "u128");
                assertEq(TranscriptLib.stream(seed, 80), c.streams[i], "stream");
            }
        }
    }

    function test_separators() public pure {
        Transcript memory t = TranscriptLib.newLabeled("ab");
        assertEq(t.buf, abi.encodePacked("ab", uint32(2)));
        TranscriptLib.appendLabeled(t, "x", hex"010203");
        assertEq(t.buf, abi.encodePacked("ab", uint32(2), "x", uint32(1), hex"010203", uint32(3)));
        TranscriptLib.appendLabeled(t, "y", "");
        assertEq(t.buf, abi.encodePacked("ab", uint32(2), "x", uint32(1), hex"010203", uint32(3), "y", uint32(1)));
    }

    function test_challengeAdvancesTranscript() public pure {
        Transcript memory t = TranscriptLib.newLabeled("root");
        Transcript memory u = TranscriptLib.copy(t);
        bytes32 s1 = TranscriptLib.challenge(t, "c");
        bytes32 s2 = TranscriptLib.challenge(t, "c");
        assertTrue(s1 != s2);
        assertEq(TranscriptLib.challenge(u, "c"), s1);
        // seed = keccak256(root || 4 || "c" || 1 || "challenge")
        assertEq(s1, keccak256(abi.encodePacked("root", uint32(4), "c", uint32(1), "challenge")));
    }

    function test_serFr() public pure {
        FrSer[] memory vs = SerFixtures.frs();
        for (uint256 i = 0; i < vs.length; i++) {
            assertEq(ArkSerialize.fr(vs[i].x), vs[i].le);
        }
    }

    function test_serPoints() public pure {
        PtSer[] memory vs = SerFixtures.pts();
        for (uint256 i = 0; i < vs.length; i++) {
            assertEq(ArkSerialize.bw6Affine(vs[i].p), vs[i].ser);
        }
    }

    function test_serBls() public pure {
        BlsSer[] memory vs = SerFixtures.bls();
        for (uint256 i = 0; i < vs.length; i++) {
            assertEq(ArkSerialize.bls12381G1Affine(vs[i].x, vs[i].y), vs[i].ser);
        }
    }

    function test_serBitmask() public pure {
        BitmaskSer[] memory vs = SerFixtures.bitmasks();
        for (uint256 i = 0; i < vs.length; i++) {
            assertEq(ArkSerialize.bitmask(vs[i].mask, vs[i].k), vs[i].ser);
        }
    }

    function test_serU64() public pure {
        assertEq(ArkSerialize.u64le(7), hex"0700000000000000");
        assertEq(ArkSerialize.u64le(0x0102030405060708), hex"0807060504030201");
    }
}