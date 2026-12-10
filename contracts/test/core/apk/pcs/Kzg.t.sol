// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

import "forge-std/Test.sol";
import "../../../../src/core/apk/pcs/Kzg.sol";
import "../../../fixtures/ApkFixtures.sol";
import "../../TestLines.sol";
import "../../../../src/core/transcript/Transcript.sol";

contract KzgTest is Test {
    address[] lines;

    function setUp() public {
        lines = TestLines.vkAddresses(TestLines.forVk(ApkFixtures.vk()), ApkFixtures.vk());
    }

    function _eq(Fr memory a, Fr memory b) internal pure {
        assertTrue(Fr381.eq(a, b));
    }

    function _slice(bytes memory b, uint256 from, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = b[from + i];
        }
    }

    function _pt(bytes memory proof, uint256 off) internal view returns (Pt memory) {
        return G1.fromBe192(_slice(proof, off, 192));
    }

    function _fr(bytes memory proof, uint256 off) internal pure returns (Fr memory) {
        return Fr381.fromBe48(_slice(proof, off, 48));
    }

    /// @dev Proof layout: ps0, ps1, q (3 x 192), keyset x, y, partial x, y, q_zeta, r_zeta_omega (6 x 48),
    /// pi_w, pi_r (2 x 192).
    function _claims() internal view returns (Pt[5] memory cs, Fr[5] memory ys, Opening memory o0, Opening memory o1) {
        bytes memory p = ApkFixtures.proof();
        bytes memory ks = ApkFixtures.keysetCommitment();
        ApkExpect memory e = ApkFixtures.expect();
        cs = [_pt(ks, 0), _pt(ks, 192), _pt(p, 0), _pt(p, 192), _pt(p, 384)];
        ys = [_fr(p, 576), _fr(p, 624), _fr(p, 672), _fr(p, 720), _fr(p, 768)];
        o0 = Opening(e.wComm, e.zeta, e.wAtZeta, _pt(p, 864));
        o1 = Opening(e.rComm, e.zetaOmega, _fr(p, 816), _pt(p, 1056));
    }

    function test_decodeVk() public view {
        VerifierKey memory vk = Kzg.decodeVk(ApkFixtures.vk());
        assertTrue(G1.isOnCurve(vk.g1));
        assertTrue(G2.isOnCurve(vk.g2));
        assertTrue(G2.isOnCurve(vk.tauG2));
        assertFalse(Curve.isInfinity(vk.g1) || Curve.isInfinity(vk.g2) || Curve.isInfinity(vk.tauG2));
    }

    function test_aggregateClaims() public view {
        (Pt[5] memory cs, Fr[5] memory ys,,) = _claims();
        ApkExpect memory e = ApkFixtures.expect();
        Fr[5] memory nus = [e.nu0, e.nu1, e.nu2, e.nu3, e.nu4];
        (Pt memory c, Fr memory y) = Kzg.aggregateClaims(cs, ys, nus);
        assertTrue(Curve.eq(c, e.wComm));
        _eq(y, e.wAtZeta);
    }

    function test_accumulate() public view {
        (,, Opening memory o0, Opening memory o1) = _claims();
        ApkExpect memory e = ApkFixtures.expect();
        Fr memory c = Fr381.fromUint(e.c);
        VerifierKey memory vk = Kzg.decodeVk(ApkFixtures.vk());
        (Pt memory acc, Pt memory proof) = Kzg.accumulate(vk, o0, o1, c);
        assertTrue(Curve.eq(acc, e.acc));
        assertTrue(Curve.eq(proof, e.kproof));
        assertTrue(Kzg.verifyAccumulated(lines, acc, proof));
    }

    /// @dev The fixture's two openings as a `LinearPair`: C_0 folds the five claims with the nus, C_1 = s0 ps0 + s1 ps1.
    function _linearPair() internal view returns (LinearPair memory q) {
        (Pt[5] memory cs,, Opening memory o0, Opening memory o1) = _claims();
        ApkExpect memory e = ApkFixtures.expect();
        q.bases = new Pt[](5);
        q.a = new Fr[](5);
        q.b = new Fr[](5);
        Fr[5] memory nus = [e.nu0, e.nu1, e.nu2, e.nu3, e.nu4];
        for (uint256 i = 0; i < 5; i++) {
            (q.bases[i], q.a[i], q.b[i]) = (cs[i], nus[i], Fr381.zero());
        }
        (q.b[2], q.b[3]) = (e.s0, e.s1);
        (q.x0, q.y0, q.pi0) = (o0.x, o0.y, o0.proof);
        (q.x1, q.y1, q.pi1) = (o1.x, o1.y, o1.proof);
    }

    function test_accumulateLinear() public view {
        LinearPair memory q = _linearPair();
        ApkExpect memory e = ApkFixtures.expect();
        VerifierKey memory vk = Kzg.decodeVk(ApkFixtures.vk());
        (Pt memory acc, Pt memory proof) = Kzg.accumulateLinear(vk, q, Fr381.fromUint(e.c));
        assertTrue(Curve.eq(acc, e.acc));
        assertTrue(Curve.eq(proof, e.kproof));
        assertTrue(Kzg.verifyAccumulated(lines, acc, proof));
        // a wrong claimed evaluation breaks it
        q.y1 = Fr381.add(q.y1, Fr381.one());
        (acc, proof) = Kzg.accumulateLinear(vk, q, Fr381.fromUint(e.c));
        assertFalse(Kzg.verifyAccumulated(lines, acc, proof));
    }

    function accumulateLinear(LinearPair memory q) external view {
        Kzg.accumulateLinear(Kzg.decodeVk(ApkFixtures.vk()), q, Fr381.one());
    }

    function test_accumulateLinearRevertsOnLengthMismatch() public {
        LinearPair memory q = _linearPair();
        q.b = new Fr[](4);
        vm.expectRevert("Kzg: combination length");
        this.accumulateLinear(q);
    }

    function test_verifyBatch() public view {
        (,, Opening memory o0, Opening memory o1) = _claims();
        Fr memory c = Fr381.fromUint(ApkFixtures.expect().c);
        VerifierKey memory vk = Kzg.decodeVk(ApkFixtures.vk());
        assertTrue(Kzg.verifyBatch(vk, lines, o0, o1, c));
        // a wrong claimed evaluation breaks it
        o1.y = Fr381.add(o1.y, Fr381.one());
        assertFalse(Kzg.verifyBatch(vk, lines, o0, o1, c));
    }

    function _prefix() internal pure returns (Transcript memory t) {
        ApkPrefix memory p = ApkFixtures.prefix();
        t = TranscriptLib.newLabeled(p.root);
        for (uint256 i = 0; i < p.ops.length; i++) {
            if (p.ops[i] == 0) TranscriptLib.appendLabeled(t, p.labels[i], p.msgs[i]);
            else TranscriptLib.challenge(t, p.labels[i]);
        }
    }

    function test_verify() public view {
        ApkExpect memory e = ApkFixtures.expect();
        bytes memory ks = ApkFixtures.keysetCommitment();
        Pt[2] memory keyset = [_pt(ks, 0), _pt(ks, 192)];
        bytes memory proof = ApkFixtures.proof();
        assertTrue(Kzg.verify(ApkFixtures.vk(), lines, proof, keyset, e.rComm, e.zeta, e.zetaOmega, _prefix()));

        // a tampered evaluation fails
        proof[600] = bytes1(uint8(proof[600]) ^ 1);
        assertFalse(Kzg.verify(ApkFixtures.vk(), lines, proof, keyset, e.rComm, e.zeta, e.zetaOmega, _prefix()));
    }
}
