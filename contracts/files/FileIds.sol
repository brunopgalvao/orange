// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title The id of a file and the proofs of its chunks (spec 24 §2)
library FileIds {
    /// @notice Bytes in every chunk of a file but its last.
    uint256 internal constant CHUNK = 65_536;
    /// @notice Most bytes in a file: 256 chunks.
    uint256 internal constant MAX_LENGTH = 16_777_216;
    /// @notice keccak256("orange-file-v1")
    bytes32 internal constant TAG = 0x212e6fd377c78fb8d8250194eb75101c3527424d2c57c0174df2b54565cedf8a;

    /// @notice The number of chunks of a file of `length` bytes, `length` being 1 to `MAX_LENGTH`.
    function chunks(uint256 length) internal pure returns (uint256) {
        return (length + CHUNK - 1) / CHUNK;
    }

    /// @notice The id of the file of `length` bytes whose root is `root`.
    function id(uint256 length, bytes32 root) internal pure returns (bytes32) {
        return keccak256(abi.encode(TAG, length, root));
    }

    /// @notice Whether `data` is chunk `index` of the file of `length` bytes whose root is `root`, `length`
    /// being 1 to `MAX_LENGTH`.
    function verify(uint256 length, bytes32 root, uint256 index, bytes calldata data, bytes32[] calldata proof)
        internal
        pure
        returns (bool)
    {
        uint256 width = chunks(length);
        if (index >= width) return false;
        if (data.length != (index + 1 == width ? length - index * CHUNK : CHUNK)) return false;
        bytes32 hash = keccak256(abi.encodePacked(bytes1(0), data));
        uint256 used;
        while (width > 1) {
            // An odd last node has no sibling and moves up unchanged.
            if (index ^ 1 < width) {
                if (used == proof.length) return false;
                bytes32 sibling = proof[used++];
                hash = index & 1 == 1 ? _node(sibling, hash) : _node(hash, sibling);
            }
            index >>= 1;
            width = (width + 1) >> 1;
        }
        return used == proof.length && hash == root;
    }

    function _node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(uint8(1)), left, right));
    }
}
