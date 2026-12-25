// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title The kernel module that keeps the chunks of files (spec 24 §3)
/// @notice It answers one caller, its gateway, and reverts for everyone else.
interface IFileStore {
    function put(uint64 slot, uint16 index, bytes calldata data) external;
    function get(uint64 slot, uint16 index) external view returns (bytes memory);
    function drop(uint64 slot, uint16 count) external;

    error NotGateway();
    error Absent();
    error BadArgument();
}
