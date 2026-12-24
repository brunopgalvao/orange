// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IStateVerifier} from "./IStateVerifier.sol";

/// @title Proofs of presence and absence in an orange chain's state (spec 10 §5)
library OrangeProof {
    /// @notice Most siblings a proof has: one per bit of a path.
    uint256 internal constant MAX_SIBLINGS = 256;

    /// @notice Reverts unless `proof` (spec 10 §5.1) shows, against the state root `root`, that storage
    /// slot `slot` of `account` holds `value`, or, for a zero `value`, that the state has no such slot.
    function check(bytes32 root, address account, bytes32 slot, bytes32 value, bytes calldata proof) internal pure {
        if (proof.length < 3) revert IStateVerifier.BadProof();
        uint256 count = uint256(uint8(proof[0])) | (uint256(uint8(proof[1])) << 8);
        if (count > MAX_SIBLINGS) revert IStateVerifier.BadProof();
        uint256 end = 2 + 32 * count;
        uint256 path = uint256(keccak256(abi.encodePacked("slot/", account, slot)));
        bytes32 node;
        if (proof.length == end + 1 && proof[end] == 0x00) {
            // The path ends in an empty subtree.
            if (value != 0) revert IStateVerifier.BadProof();
        } else if (proof.length == end + 65 && proof[end] == 0x01) {
            uint256 leafPath = uint256(bytes32(proof[end + 1:end + 33]));
            bytes32 valueHash = bytes32(proof[end + 33:end + 65]);
            if (leafPath == path) {
                // The slot is there, so it holds `value` and `value` is not zero.
                if (value == 0 || valueHash != keccak256(abi.encodePacked(value))) revert IStateVerifier.BadProof();
            } else {
                // Another leaf shows absence only where the slot's own leaf would stand: it shares the
                // first `count` bits. Any leaf of the state would do without this check.
                if (value != 0 || (count != 0 && (leafPath ^ path) >> (256 - count) != 0)) {
                    revert IStateVerifier.BadProof();
                }
            }
            node = keccak256(abi.encodePacked(uint8(0), leafPath, valueHash));
        } else {
            revert IStateVerifier.BadProof();
        }
        if (climb(path, node, proof[2:end]) != root) revert IStateVerifier.BadProof();
    }

    /// @dev The root above `node`, which stands on `path` below `siblings`, the sibling nearest the
    /// root first (spec 10 §5.3, step 4).
    function climb(uint256 path, bytes32 node, bytes calldata siblings) private pure returns (bytes32) {
        assembly ("memory-safe") {
            // 0x01 ‖ left ‖ right, in the free memory, which is left free.
            let preimage := mload(0x40)
            let left := add(preimage, 1)
            let right := add(preimage, 33)
            mstore8(preimage, 1)
            for { let depth := shr(5, siblings.length) } depth {} {
                depth := sub(depth, 1)
                let sibling := calldataload(add(siblings.offset, shl(5, depth)))
                switch and(shr(sub(255, depth), path), 1)
                case 0 {
                    mstore(left, node)
                    mstore(right, sibling)
                }
                default {
                    mstore(left, sibling)
                    mstore(right, node)
                }
                node := keccak256(preimage, 65)
            }
        }
        return node;
    }
}
