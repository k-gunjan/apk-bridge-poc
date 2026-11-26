// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.30;

/// @dev Keccak transcript of the `ark-transcript` feat/keccak fork, in hashing mode.
struct Transcript {
    /// `buf` holds absorbed bytes.
    bytes buf;
    /// `pending` counts the bytes written since the last separator, 
    uint256 pending;
    /// `open` says whether any write happened.
    bool open;
}

/// @title TranscriptLib
/// @dev Mutates the transcript in place. Use `copy` to branch from a shared prefix.
library TranscriptLib {

    function newLabeled(bytes memory label_) internal pure returns (Transcript memory t) {
        label(t, label_);
    }

    function copy(Transcript memory t) internal pure returns (Transcript memory) {
        return Transcript(t.buf, t.pending, t.open);
    }

    /// @dev `seperate`: appends the big-endian u32 length of what was written since the last one.
    function separate(Transcript memory t) internal pure {
        if (t.open) {
            t.buf = bytes.concat(t.buf, bytes4(uint32(t.pending)));
            t.open = false;
            t.pending = 0;
        }
    }

    /// @dev `write_bytes`.
    function write(Transcript memory t, bytes memory b) internal pure {
        require(t.pending + b.length < 0x80000000, "Transcript: too long");
        t.buf = bytes.concat(t.buf, b);
        t.pending += b.length;
        t.open = true;
    }

    /// @dev `label`.
    function label(Transcript memory t, bytes memory l) internal pure {
        separate(t);
        write(t, l);
        separate(t);
    }

    /// @dev `append` of an already-serialised item. An empty item writes nothing, like `()` in Rust.
    function append(Transcript memory t, bytes memory data) internal pure {
        separate(t);
        if (data.length != 0) write(t, data);
        separate(t);
    }

    /// @dev `label` then `append`: the shape of apk-proofs' `_append_serializable`.
    function appendLabeled(Transcript memory t, bytes memory l, bytes memory data) internal pure {
        label(t, l);
        append(t, data);
    }

    /// @dev `challenge`: returns the reader seed, keccak256 of everything absorbed so far including the
    /// literal "challenge" but not its length, which is then appended to the transcript.
    function challenge(Transcript memory t, bytes memory l) internal pure returns (bytes32 seed) {
        label(t, l);
        write(t, "challenge");
        seed = keccak256(t.buf);
        separate(t);
    }

    /// @dev Counter `i` of the XOF: keccak256(seed || uint256(i)).
    function counter_(bytes32 seed, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, i));
    }

    /// @dev `read_u128`: the first 16 bytes, big-endian.
    function readU128(bytes32 seed) internal pure returns (uint128) {
        return uint128(bytes16(counter_(seed, 0)));
    }

    /// @dev `rng.gen::<u128>()` on a reader: two little-endian u64 draws, the second one the high half.
    function readRngU128(bytes32 seed) internal pure returns (uint128) {
        bytes32 b = counter_(seed, 0);
        uint256 x = _le64(uint64(bytes8(b)));
        uint256 y = _le64(uint64(bytes8(b << 64)));
        return uint128((y << 64) | x);
    }

    /// @dev The first `n` bytes of the XOF stream.
    function stream(bytes32 seed, uint256 n) internal pure returns (bytes memory out) {
        out = new bytes(n);
        uint256 blocks = (n + 31) / 32;
        bytes memory all = new bytes(0);
        for (uint256 i = 0; i < blocks; i++) {
            all = bytes.concat(all, counter_(seed, i));
        }
        for (uint256 i = 0; i < n; i++) {
            out[i] = all[i];
        }
    }

    function _le64(uint64 x) private pure returns (uint64 y) {
        for (uint256 i = 0; i < 8; i++) {
            y = (y << 8) | (x & 0xff);
            x >>= 8;
        }
    }
}