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
    /// `cap` is how many bytes `buf` can hold before it is reallocated. Writes go in place below it.
    uint256 cap;
}

/// @title TranscriptLib
/// @dev Mutates the transcript in place. Use `copy` to branch from a shared prefix.
/// `buf` grows like a vector: it keeps spare room after its length and doubles when that runs out, so a write
/// copies only the new bytes.
library TranscriptLib {

    function newLabeled(bytes memory label_) internal pure returns (Transcript memory t) {
        label(t, label_);
    }

    /// @dev A transcript with its own buffer, so writes to either one leave the other unchanged.
    function copy(Transcript memory t) internal pure returns (Transcript memory c) {
        (c.pending, c.open) = (t.pending, t.open);
        bytes memory src = t.buf;
        uint256 dst = _reserve(c, src.length);
        _copyWords(dst, src);
    }

    /// @dev `seperate`: appends the big-endian u32 length of what was written since the last one.
    function separate(Transcript memory t) internal pure {
        if (t.open) {
            uint256 dst = _reserve(t, 4);
            uint256 len = t.pending;
            assembly ("memory-safe") {
                mstore(dst, shl(224, len))
            }
            t.open = false;
            t.pending = 0;
        }
    }

    /// @dev `write_bytes`.
    function write(Transcript memory t, bytes memory b) internal pure {
        // Rejecting bad input must abort the whole verification, inside a loop or not.
        // forge-lint: disable-next-line(require-revert-in-loop)
        require(t.pending + b.length < 0x80000000, "Transcript: too long");
        _copyWords(_reserve(t, b.length), b);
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
        // Same width (16 bytes to 128 bits): nothing is lost.
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint128(bytes16(counter_(seed, 0)));
    }

    /// @dev `rng.gen::<u128>()` on a reader: two little-endian u64 draws, the second one the high half.
    function readRngU128(bytes32 seed) internal pure returns (uint128) {
        bytes32 b = counter_(seed, 0);
        // Same width (8 bytes to 64 bits): nothing is lost.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 x = _le64(uint64(bytes8(b)));
        // Same width (8 bytes to 64 bits): nothing is lost.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 y = _le64(uint64(bytes8(b << 64)));
        // x and y are below 2^64, so the value fits in 128 bits.
        // forge-lint: disable-next-line(unsafe-typecast)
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

    /// @dev Extends `t.buf` by `n` bytes and returns where they start. When `cap` is too small, moves `buf` to a
    /// new allocation of at least twice the size. Each allocation has 32 spare bytes past `cap`, because writes
    /// store whole words and can run up to 31 bytes past the end.
    function _reserve(Transcript memory t, uint256 n) private pure returns (uint256 dst) {
        bytes memory buf = t.buf;
        uint256 len = buf.length;
        if (len + n > t.cap) {
            uint256 cap = 2 * t.cap;
            if (cap < len + n) cap = len + n;
            bytes memory grown = new bytes(cap + 32);
            uint256 to;
            assembly ("memory-safe") {
                to := add(grown, 32)
            }
            _copyWords(to, buf);
            (buf, t.buf, t.cap) = (grown, grown, cap);
        }
        assembly ("memory-safe") {
            mstore(buf, add(len, n))
            dst := add(add(buf, 32), len)
        }
    }

    /// @dev Copies `src`'s bytes to `dst` a word at a time, so up to 31 bytes past `dst + src.length` are
    /// overwritten.
    function _copyWords(uint256 dst, bytes memory src) private pure {
        assembly ("memory-safe") {
            let n := mload(src)
            let from := add(src, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                mstore(add(dst, i), mload(add(from, i)))
            }
        }
    }

    function _le64(uint64 x) private pure returns (uint64 y) {
        for (uint256 i = 0; i < 8; i++) {
            y = (y << 8) | (x & 0xff);
            x >>= 8;
        }
    }
}