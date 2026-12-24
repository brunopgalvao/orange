// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title What apps use to send messages to another chain (spec 26 §3)
/// @notice Says nothing of how one chain proves anything to the other. A message is delivered at most
/// once, and before its deadline; one that is not can be timed out, which gives back what it carried.
interface IMessenger {
    enum Status {
        None,
        Sent,
        Confirmed,
        TimedOut
    }

    struct Send {
        uint64 dstChainId;
        address recipient;
        /// Unix seconds, on the destination's clock.
        uint64 deadline;
        /// Gas for `onMessage`, in the destination's units.
        uint32 dstGas;
        /// Gas for `onTimeout` or `onConfirmed` here; 0 for no callback.
        uint32 callbackGas;
        /// A token on this chain; 0 for the native currency.
        address asset;
        /// 0 if the message carries nothing.
        uint256 amount;
        /// At most 4096 bytes.
        bytes payload;
        /// 0 for none; any other is used once per sender.
        bytes32 requestId;
    }

    struct Message {
        uint64 srcChainId;
        address srcMessenger;
        uint64 nonce;
        address sender;
        uint64 dstChainId;
        address dstMessenger;
        address recipient;
        uint64 deadline;
        uint32 dstGas;
        uint32 callbackGas;
        /// The asset on its home chain; both 0 if the message carries nothing.
        uint64 assetChainId;
        address asset;
        uint256 amount;
        bytes payload;
    }

    struct Route {
        address remoteMessenger;
        /// An `IStateVerifier`.
        address verifier;
        /// 0 for no route; counts the settings the route has had.
        uint32 version;
        uint32 minTtl;
        uint32 maxTtl;
        uint32 maxDstGas;
        /// 0 or past: open.
        uint64 pausedUntil;
        /// 0 or past: the verifier is trusted.
        uint64 suspendedUntil;
        /// No send and no delivery; timeouts, confirmations and refunds go on.
        bool closed;
    }

    /// @notice A proven refund that did not fit its limit when it was proven.
    struct Refund {
        address to;
        /// The asset on this chain.
        address asset;
        uint256 amount;
        uint256 paid;
        uint64 provenAt;
        /// The remote height whose state proved it, and the route version that was in force.
        uint64 height;
        uint32 routeVersion;
    }

    event MessageSent(bytes32 indexed id, uint64 indexed dstChainId, address indexed sender, Message message);
    event MessageDelivered(bytes32 indexed id, uint64 indexed srcChainId, address indexed recipient);
    event MessageConfirmed(bytes32 indexed id, uint64 deliveredAt);
    event MessageTimedOut(bytes32 indexed id, address indexed refundedTo, address asset, uint256 amount);
    event CallbackFailed(bytes32 indexed id);
    event RefundQueued(bytes32 indexed id, uint256 amount, uint64 fullBy);
    event RefundPaid(bytes32 indexed id, address indexed to, uint256 amount, uint256 left);

    error NoRoute(uint64 chainId);
    error RoutePaused(uint64 chainId, uint64 until);
    error RouteClosed(uint64 chainId);
    error BadDeadline(uint64 earliest, uint64 latest);
    error GasTooHigh(uint32 max);
    error PayloadTooLong(uint256 max);
    error WrongValue(uint256 expected);
    /// @notice This request id was used before; `id` is the message it made.
    error AlreadySent(bytes32 id);
    /// @notice The limit has room for `available` now, and for the amount asked at `retryAt`; 0 if
    /// waiting alone does not help.
    error OverLimit(address asset, uint256 available, uint64 retryAt);
    /// @notice More than `max` could not be refunded at once; 0 for an asset the route does not carry.
    error NotRefundable(address asset, uint256 max);
    error VerifierSuspended(uint64 chainId, uint64 until);
    /// @notice There is no such refund.
    error NoRefund(bytes32 id);
    /// @notice Nothing of the refund is due yet.
    error NothingDue(bytes32 id);
    /// @notice What proved the refund is no longer trusted; prove the timeout again.
    error RefundUnproven(bytes32 id);

    /// @notice Sends `s` and returns the message's id. The native currency goes with the call; a token
    /// is taken by the messenger's vault, which needs the sender's approval, or burned if it is wrapped.
    function send(Send calldata s) external payable returns (bytes32 id);

    /// @notice What `send` would make of `s` from `sender`, or its error. The id holds only if no other
    /// message is sent first. The sender's balance, approval and `msg.value` are not looked at.
    function previewSend(address sender, Send calldata s) external view returns (bytes32 id, Message memory message);

    /// @notice Where message `id`, sent from here, stands, and since when: `at` is the delivery's time on
    /// the destination for `Confirmed`, the time here for `TimedOut`, and 0 before.
    function statusOf(bytes32 id) external view returns (Status status, uint64 at);

    function routeOf(uint64 chainId) external view returns (Route memory);

    /// @notice Pays to `to` what refunds owe the caller because it could not receive them.
    function claimTo(address asset, address to) external;

    /// @notice Pays what is due now of a queued refund. Anyone.
    function payRefund(bytes32 id) external;

    /// @notice The queued refund of message `id`; all zero if it was paid at once or there is none.
    function refundOf(bytes32 id) external view returns (Refund memory);

    /// @notice Messages sent from here.
    function uses() external view returns (uint256);
}

/// @notice What a contract implements to receive messages. It MUST check that the messenger calls it, and
/// that it expects messages from `sender` on `srcChainId`.
interface IMessageReceiver {
    /// @notice Native currency arrives as `msg.value`; a token has already been credited. Reverting, or
    /// returning anything but this function's selector, undoes the delivery.
    function onMessage(
        bytes32 id,
        uint64 srcChainId,
        address sender,
        address token,
        uint256 amount,
        bytes calldata payload
    ) external payable returns (bytes4);
}

/// @notice What a sending contract implements to hear how a message ended, if it asked with `callbackGas`.
interface IMessageSender {
    /// @notice Message `id` was not delivered; its refund has been paid or queued.
    function onTimeout(bytes32 id) external;
    /// @notice Message `id` was delivered.
    function onConfirmed(bytes32 id) external;
}
