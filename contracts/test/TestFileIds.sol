// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {FileIds} from "../files/FileIds.sol";

/// @notice Opens `FileIds` to the tests that check it against the vectors of spec 24 §6.
contract TestFileIds {
    function chunks(uint256 length) external pure returns (uint256) {
        return FileIds.chunks(length);
    }

    function id(uint256 length, bytes32 root) external pure returns (bytes32) {
        return FileIds.id(length, root);
    }

    function verify(uint256 length, bytes32 root, uint256 index, bytes calldata data, bytes32[] calldata proof)
        external
        pure
        returns (bool)
    {
        return FileIds.verify(length, root, index, data, proof);
    }
}
