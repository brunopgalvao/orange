// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title What `FileStorage` calls on a ledger of allowances (spec 24 §5.8)
/// @notice In such a ledger one account, the giver, lets another, the receiver, use a service up to an amount
/// and until an end time, and pays for it. The contracts the giver named may charge the allowance.
interface IAllowanceLedger {
    /// @notice Charges allowance `id` of `user` for `units` of `service`. `cost` wei of the giver's then
    /// belong to the caller, which takes them with `collect`. Reverts if the allowance does not cover it.
    /// `ref` is only logged: the same call again charges again.
    function draw(bytes32 id, address user, bytes32 service, uint128 units, uint128 cost, bytes32 ref)
        external
        returns (uint128 remaining);

    /// @notice Sends `amount` wei of what the caller has earned to `to`.
    function collect(uint256 amount, address to) external;
}
