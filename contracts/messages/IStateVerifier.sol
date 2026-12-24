// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title What one remote chain's finalized state holds (spec 26 §5)
/// @notice One implementation per kind of remote chain. The caller names a block height, an account and
/// a storage slot and hands over a proof it does not look into.
///
/// An implementation MUST never return zero because something is missing from the proof. Here a wrong
/// zero pays out a refund, so whatever is not proven reverts.
interface IStateVerifier {
    /// @notice The verifier holds no finalized state of `height`.
    error UnknownHeight(uint64 height);
    /// @notice The state of `height` is not usable before `usableAt`; 0 if nobody has called for its
    /// waiting time to start.
    error TooEarly(uint64 usableAt);
    /// @notice The state of `height` was revoked.
    error Revoked(uint64 height);
    /// @notice The proof does not show what it is said to show.
    error BadProof();

    /// @notice The chain whose state this verifier knows.
    function remoteChainId() external view returns (uint64);

    /// @notice The value of `slot` of `account` after remote block `height`: 0 if it is proven absent.
    /// Reverts if the proof shows neither.
    function slotValue(uint64 height, address account, bytes32 slot, bytes calldata proof)
        external
        view
        returns (bytes32);

    /// @notice Whether the state of `height` was revoked after it may have been relied on.
    function revoked(uint64 height) external view returns (bool);
}
