// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOrangeLightClient} from "../IOrangeBridge.sol";

/// @notice Test light client: anyone stores a root, checked against nothing.
contract TestLightClient is IOrangeLightClient {
    uint64 public immutable chainId;
    mapping(uint64 height => bytes32) public stateRoots;

    constructor(uint64 chainId_) {
        chainId = chainId_;
    }

    function setRoot(uint64 height, bytes32 root) external {
        stateRoots[height] = root;
    }
}
