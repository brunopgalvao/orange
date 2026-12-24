// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IStateVerifier} from "../messages/IStateVerifier.sol";

/// @notice Test state verifier with a proof format of its own: anyone says what a slot holds, and a proof
/// is `"mock" ‖ value`. What was never said is a bad proof, never zero.
contract TestStateVerifier is IStateVerifier {
    uint64 public immutable remoteChainId;
    /// @notice Whether `revoked` reverts.
    bool public silent;
    mapping(uint64 height => bool) private revokedHeights;
    mapping(bytes32 key => bool) private known;
    mapping(bytes32 key => bytes32) private values;

    constructor(uint64 remoteChainId_) {
        remoteChainId = remoteChainId_;
    }

    function set(uint64 height, address account, bytes32 slot, bytes32 value) external {
        bytes32 key = keccak256(abi.encode(height, account, slot));
        known[key] = true;
        values[key] = value;
    }

    function setRevoked(uint64 height, bool value) external {
        revokedHeights[height] = value;
    }

    function setSilent(bool value) external {
        silent = value;
    }

    function revoked(uint64 height) external view returns (bool) {
        require(!silent, "silent");
        return revokedHeights[height];
    }

    function slotValue(uint64 height, address account, bytes32 slot, bytes calldata proof)
        external
        view
        returns (bytes32)
    {
        if (revokedHeights[height]) revert Revoked(height);
        bytes32 key = keccak256(abi.encode(height, account, slot));
        if (!known[key] || keccak256(proof) != keccak256(abi.encodePacked("mock", values[key]))) revert BadProof();
        return values[key];
    }
}
