// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IMessenger} from "./IMessenger.sol";

/// @title What the messenger asks of the vault that holds its assets (spec 26 §6)
/// @notice The messenger alone may call every function that changes anything. An asset is named by its
/// *home*, the chain and address it is native to, or by its address on this chain, 0 for the native currency.
interface IAssetVault {
    /// @notice The home of `asset` if `amount` of it can be sent to `chainId` now; reverts with the reason
    /// if it cannot.
    function quote(uint64 chainId, address asset, uint256 amount)
        external
        view
        returns (uint64 homeChainId, address home);

    /// @notice Takes `amount` of `asset` from `from` for a message to `chainId`.
    function take(uint64 chainId, address from, address asset, uint256 amount) external payable;

    /// @notice Gives `amount` of an asset that a message from `chainId` brought: a token to `to`, the native
    /// currency to the messenger. Returns the asset on this chain.
    function give(uint64 chainId, uint64 homeChainId, address home, address to, uint256 amount)
        external
        returns (address asset);

    /// @notice Refunds to `to` what message `id` to `chainId` carried: at once if it fits the limit, or as
    /// a queued refund that remembers the `height` and `version` that proved it.
    function refund(
        bytes32 id,
        uint64 chainId,
        uint64 homeChainId,
        address home,
        address to,
        uint256 amount,
        uint64 height,
        uint32 version
    ) external returns (address asset, bool paid);

    /// @notice Notes the `height` and `version` that proved the queued refund `id` again.
    function reprove(bytes32 id, uint64 height, uint32 version) external;

    /// @notice Pays what is due now of the queued refund `id`.
    function payRefund(bytes32 id) external returns (address to, uint256 amount, uint256 left);

    /// @notice Pays to `to` what `account` is owed of `asset`.
    function claim(address account, address asset, address to) external;

    /// @notice The queued refund `id`, all zero if there is none, and the chain its message went to.
    function queued(bytes32 id) external view returns (IMessenger.Refund memory refund_, uint64 chainId);
}
