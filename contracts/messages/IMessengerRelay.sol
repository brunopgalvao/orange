// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IMessenger} from "./IMessenger.sol";

/// @title What relayers use to carry messages between messengers (spec 26 §4)
/// @notice Anyone may call every function. `height` is a height of the remote chain, and `proof` is for the
/// route's verifier. A relayer can delay a message, never alter one.
interface IMessengerRelay {
    /// @notice The remote state that proves a queued refund changed; it had lost its trust.
    event RefundProvenAgain(bytes32 indexed id, uint64 height);

    error AlreadyDelivered(bytes32 id);
    error NotProven(bytes32 id);
    error Expired(uint64 deadline);
    error NotExpired(uint64 remoteClock, uint64 deadline);
    error WrongDestination();
    /// @notice The message is not from the route's messenger.
    error WrongSource();
    /// @notice The message is not one this messenger sent and still waits for.
    error WrongStatus(bytes32 id, IMessenger.Status status);
    error InsufficientGas(uint32 needed);
    /// @notice The recipient has no code, and the message is not a plain transfer.
    error NoReceiver();
    /// @notice The recipient reverted with `reason`, or returned it in place of the selector.
    error DeliveryFailed(bytes reason);
    error NoCallback(bytes32 id);
    error CallbackReverted(bytes32 id);

    /// @notice Delivers `m`, which the source's state at `height` shows as sent.
    function deliver(IMessenger.Message calldata m, uint64 height, bytes calldata proof) external;

    /// @notice Ends `m`, sent from here, and refunds it: the destination's state at `height` shows a clock
    /// at or past the deadline and no delivery. `proof` is `abi.encode(bytes clockProof, bytes receivedProof)`.
    function timeOut(IMessenger.Message calldata m, uint64 height, bytes calldata proof) external;

    /// @notice Records that `m`, sent from here, was delivered, as the destination's state at `height` shows.
    function confirm(IMessenger.Message calldata m, uint64 height, bytes calldata proof) external;

    /// @notice Runs a callback that failed again.
    function retryCallback(bytes32 id) external;

    /// @notice Brings the clock that timeouts are proven with to the block's time.
    function poke() external;
}
