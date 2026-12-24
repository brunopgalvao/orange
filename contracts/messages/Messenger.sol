// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAssetVault} from "./IAssetVault.sol";
import {IMessageReceiver, IMessageSender, IMessenger} from "./IMessenger.sol";
import {IMessengerRelay} from "./IMessengerRelay.sol";
import {IStateVerifier} from "./IStateVerifier.sol";

/// @title Messages between chains, with proven timeouts (spec 26)
/// @notice One runs on each chain. It records what it sent and what it received in slots that the other
/// chain proves through an `IStateVerifier`: a delivery proves `sent` on the source; a timeout proves, in one
/// state of the destination, a clock at or past the deadline and no delivery; a confirmation proves the
/// delivery. The assets a message carries are held by an `AssetVault`; without one, messages carry none.
///
/// The owner adds and changes routes, two days after announcing it, and closes them at once. The guardian
/// can pause a route and suspend its verifier, both for a bounded time. Neither can send, deliver or time
/// out a message without its proof.
contract Messenger is IMessenger, IMessengerRelay {
    // Slots 0 to 2 are part of the protocol: the other chain proves them (spec 26 §2.2).

    /// @notice 0 for a message never sent from here, or its `Status`.
    mapping(bytes32 id => uint256) public sent;
    /// @notice When a message was delivered here, in seconds; never cleared.
    mapping(bytes32 id => uint256) public received;
    /// @notice The time of the last block that delivered a message or called `poke`.
    uint256 public clock;

    /// @notice The settings of a route.
    struct RouteConfig {
        address remoteMessenger;
        address verifier;
        uint32 minTtl;
        uint32 maxTtl;
        uint32 maxDstGas;
    }

    /// @dev What stays known of a route version after the next one.
    struct Version {
        address verifier;
        /// The guardian has used its one suspension of this version.
        bool suspended;
    }

    struct Announcement {
        bytes32 hash;
        uint64 readyAt;
    }

    /// @dev A callback that failed: who, with how much gas, and which.
    struct Callback {
        address target;
        uint32 gasLimit;
        bytes4 selector;
    }

    uint256 public constant MAX_PAYLOAD = 4096;
    /// @notice The longest `maxTtl` of a route.
    uint32 public constant MAX_TTL = 30 days;
    /// @notice Between the announcement of a change and the change.
    uint64 public constant CHANGE_DELAY = 2 days;
    uint64 public constant PAUSE_LENGTH = 3 days;
    /// @notice From the end of a pause to the next.
    uint64 public constant PAUSE_GAP = 7 days;
    uint64 public constant SUSPENSION_LENGTH = 14 days;
    /// @notice From the proof of a refund to when all of it is due, whatever the limits.
    uint64 public constant REFUND_VESTING = 30 days;

    uint256 private constant SENT = uint256(Status.Sent);
    uint256 private constant CONFIRMED = uint256(Status.Confirmed);
    uint256 private constant TIMED_OUT = uint256(Status.TimedOut);
    bytes32 private constant CLOCK_SLOT = bytes32(uint256(2));
    /// @dev Gas kept back beyond the 1/64 the EVM withholds, for the work between the check and the call,
    /// the value transfer included.
    uint256 private constant CALL_RESERVE = 15_000;

    /// @notice Holds what messages carry; zero for a messenger of messages without assets.
    IAssetVault public immutable vault;
    address public owner;
    address public guardian;

    uint64 private nonce;
    bool private locked;
    mapping(uint64 chainId => Route) private routes;
    mapping(uint64 chainId => mapping(uint32 version => Version)) public versions;
    /// @notice The route version in which a verifier was replaced while it was suspended: what it proved in
    /// that version or an earlier one needs a new proof. 0 if it never was.
    mapping(uint64 chainId => mapping(address verifier => uint32 version)) public distrustedUpTo;
    /// @notice The announced settings of each route, by hash, and when they can be applied.
    mapping(uint64 chainId => Announcement) public announcements;
    /// @notice The message each request id of each sender made.
    mapping(address sender => mapping(bytes32 requestId => bytes32 id)) public requests;
    /// @dev `at` of `statusOf`.
    mapping(bytes32 id => uint64) private settledAt;
    /// @notice Callbacks that failed and wait for `retryCallback`.
    mapping(bytes32 id => Callback) public callbacks;

    event RouteAnnounced(uint64 indexed chainId, RouteConfig config, uint64 readyAt);
    event RouteApplied(uint64 indexed chainId, uint32 version, RouteConfig config);
    event RouteShut(uint64 indexed chainId);
    event Paused(uint64 indexed chainId, uint64 until);
    event Unpaused(uint64 indexed chainId);
    event Suspended(uint64 indexed chainId, uint32 version, uint64 until);
    event OwnerChanged(address indexed owner);
    event GuardianChanged(address indexed guardian);

    error NotOwner();
    error NotGuardian();
    error NotVault();
    error ZeroAddress();
    error Reentered();
    error BadRoute();
    error NotAnnounced();
    error NotReady(uint64 readyAt);
    error NotPaused();
    error PauseTooSoon(uint64 allowedAt);
    error AlreadySuspended();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyGuardian() {
        if (msg.sender != guardian) revert NotGuardian();
        _;
    }

    /// @dev One lock over everything that moves a message or value, so no recipient, sender or token
    /// finds a message half done.
    modifier nonReentrant() {
        if (locked) revert Reentered();
        locked = true;
        _;
        locked = false;
    }

    /// @param vault_ The vault, whose address the deployer computes ahead of its deployment; or zero.
    constructor(IAssetVault vault_, address owner_, address guardian_) {
        if (owner_ == address(0) || guardian_ == address(0)) revert ZeroAddress();
        vault = vault_;
        owner = owner_;
        guardian = guardian_;
        clock = block.timestamp;
    }

    /// @dev The vault hands over the native currency that a delivery passes on.
    receive() external payable {
        if (msg.sender != address(vault)) revert NotVault();
    }

    // ------------------------------------------------------------------ apps

    /// @inheritdoc IMessenger
    function send(Send calldata s) external payable nonReentrant returns (bytes32 id) {
        Message memory m;
        (id, m) = _prepare(msg.sender, s);
        uint256 expected = s.asset == address(0) ? s.amount : 0;
        if (msg.value != expected) revert WrongValue(expected);
        nonce = m.nonce;
        sent[id] = SENT;
        if (s.requestId != 0) requests[msg.sender][s.requestId] = id;
        if (s.amount != 0) vault.take{value: msg.value}(s.dstChainId, msg.sender, s.asset, s.amount);
        emit MessageSent(id, s.dstChainId, msg.sender, m);
    }

    /// @inheritdoc IMessenger
    function previewSend(address sender, Send calldata s) external view returns (bytes32 id, Message memory message) {
        return _prepare(sender, s);
    }

    /// @inheritdoc IMessenger
    function statusOf(bytes32 id) external view returns (Status status, uint64 at) {
        return (Status(sent[id]), settledAt[id]);
    }

    /// @inheritdoc IMessenger
    function routeOf(uint64 chainId) external view returns (Route memory) {
        return routes[chainId];
    }

    /// @inheritdoc IMessenger
    function uses() external view returns (uint256) {
        return nonce;
    }

    /// @inheritdoc IMessenger
    function claimTo(address asset, address to) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        vault.claim(msg.sender, asset, to);
    }

    /// @inheritdoc IMessenger
    function refundOf(bytes32 id) public view returns (Refund memory refund) {
        if (address(vault) != address(0)) (refund,) = vault.queued(id);
    }

    /// @inheritdoc IMessenger
    /// @dev Not stopped by a pause or a closed route. A suspension stops the refunds that the suspended
    /// verifier proved.
    function payRefund(bytes32 id) external nonReentrant {
        if (address(vault) == address(0)) revert NoRefund(id);
        (Refund memory refund, uint64 chainId) = vault.queued(id);
        if (refund.amount == 0) revert NoRefund(id);
        Route storage route = routes[chainId];
        if (versions[chainId][refund.routeVersion].verifier == route.verifier) _checkSuspension(chainId, route);
        if (_unproven(chainId, refund)) revert RefundUnproven(id);
        (address to, uint256 amount, uint256 left) = vault.payRefund(id);
        emit RefundPaid(id, to, amount, left);
    }

    // -------------------------------------------------------------- relayers

    /// @inheritdoc IMessengerRelay
    function deliver(Message calldata m, uint64 height, bytes calldata proof) external nonReentrant {
        if (m.dstChainId != block.chainid || m.dstMessenger != address(this)) revert WrongDestination();
        Route storage route = _route(m.srcChainId);
        if (route.closed) revert RouteClosed(m.srcChainId);
        if (m.srcMessenger != route.remoteMessenger) revert WrongSource();
        if (block.timestamp >= m.deadline) revert Expired(m.deadline);
        bytes32 id = _id(m);
        if (received[id] != 0) revert AlreadyDelivered(id);
        if (_remote(route, height, m.srcMessenger, _slot(id, 0), proof) != SENT) revert NotProven(id);
        received[id] = block.timestamp;
        clock = block.timestamp;
        _hand(id, m);
        emit MessageDelivered(id, m.srcChainId, m.recipient);
    }

    /// @inheritdoc IMessengerRelay
    /// @dev Sound because `deliver` refuses from the deadline on, and a chain's time never goes back: if the
    /// clock held the deadline or more at `height`, every delivery that can ever succeed is in that state.
    function timeOut(Message calldata m, uint64 height, bytes calldata proof) external nonReentrant {
        bytes32 id = _id(m);
        uint256 status = sent[id];
        // A queued refund whose proof lost its trust takes a new one, and nothing else changes.
        bool again = status == TIMED_OUT && _reprovable(m.dstChainId, id);
        if (status != SENT && !again) revert WrongStatus(id, Status(status));
        Route storage route = _route(m.dstChainId);
        {
            (bytes memory clockProof, bytes memory receivedProof) = abi.decode(proof, (bytes, bytes));
            uint256 remoteClock = _remote(route, height, m.dstMessenger, CLOCK_SLOT, clockProof);
            if (remoteClock < m.deadline) revert NotExpired(uint64(remoteClock), m.deadline);
            if (_remote(route, height, m.dstMessenger, _slot(id, 1), receivedProof) != 0) {
                revert AlreadyDelivered(id);
            }
        }
        if (again) {
            vault.reprove(id, height, route.version);
            emit RefundProvenAgain(id, height);
            return;
        }
        sent[id] = TIMED_OUT;
        settledAt[id] = uint64(block.timestamp);
        if (m.amount == 0) {
            emit MessageTimedOut(id, m.sender, address(0), 0);
        } else {
            _refund(id, m, height, route.version);
        }
        _callBack(id, Callback(m.sender, m.callbackGas, IMessageSender.onTimeout.selector));
    }

    /// @inheritdoc IMessengerRelay
    function confirm(Message calldata m, uint64 height, bytes calldata proof) external nonReentrant {
        bytes32 id = _id(m);
        uint256 status = sent[id];
        if (status != SENT) revert WrongStatus(id, Status(status));
        uint256 deliveredAt = _remote(_route(m.dstChainId), height, m.dstMessenger, _slot(id, 1), proof);
        if (deliveredAt == 0) revert NotProven(id);
        sent[id] = CONFIRMED;
        settledAt[id] = uint64(deliveredAt);
        emit MessageConfirmed(id, uint64(deliveredAt));
        _callBack(id, Callback(m.sender, m.callbackGas, IMessageSender.onConfirmed.selector));
    }

    /// @inheritdoc IMessengerRelay
    function retryCallback(bytes32 id) external nonReentrant {
        Callback memory c = callbacks[id];
        if (c.target == address(0)) revert NoCallback(id);
        delete callbacks[id];
        if (!_enoughGas(c.gasLimit)) revert InsufficientGas(c.gasLimit);
        if (!_notify(id, c)) revert CallbackReverted(id);
    }

    /// @inheritdoc IMessengerRelay
    function poke() external nonReentrant {
        clock = block.timestamp;
    }

    // ---------------------------------------------------- owner and guardian

    /// @notice Announces settings for the route to `chainId`, new or not. Replaces an announcement that
    /// was not applied. The owner.
    function announceRoute(uint64 chainId, RouteConfig calldata config) external onlyOwner {
        if (
            chainId == block.chainid || config.remoteMessenger == address(0) || config.minTtl > config.maxTtl
                || config.maxTtl > MAX_TTL || IStateVerifier(config.verifier).remoteChainId() != chainId
        ) revert BadRoute();
        uint64 readyAt = uint64(block.timestamp) + CHANGE_DELAY;
        announcements[chainId] = Announcement(keccak256(abi.encode(config)), readyAt);
        emit RouteAnnounced(chainId, config, readyAt);
    }

    /// @notice Puts announced settings into force as the route's next version, and opens the route if it
    /// was closed. A pause goes on. A suspension ends if the verifier is another one, and refunds that the
    /// suspended one proved then need a new proof. The owner.
    function applyRoute(uint64 chainId, RouteConfig calldata config) external onlyOwner {
        Announcement memory a = announcements[chainId];
        if (a.hash != keccak256(abi.encode(config))) revert NotAnnounced();
        if (block.timestamp < a.readyAt) revert NotReady(a.readyAt);
        delete announcements[chainId];
        Route storage route = routes[chainId];
        uint32 version = route.version;
        if (block.timestamp < route.suspendedUntil && config.verifier != route.verifier) {
            distrustedUpTo[chainId][route.verifier] = version;
            route.suspendedUntil = 0;
        }
        version += 1;
        versions[chainId][version].verifier = config.verifier;
        route.remoteMessenger = config.remoteMessenger;
        route.verifier = config.verifier;
        route.version = version;
        route.minTtl = config.minTtl;
        route.maxTtl = config.maxTtl;
        route.maxDstGas = config.maxDstGas;
        route.closed = false;
        emit RouteApplied(chainId, version, config);
    }

    /// @notice Stops sending to and deliveries from `chainId`, until another version is applied. What is
    /// in flight can still time out or be confirmed. The owner.
    function closeRoute(uint64 chainId) external onlyOwner {
        _existing(chainId).closed = true;
        emit RouteShut(chainId);
    }

    /// @notice Stops the route to `chainId` for `PAUSE_LENGTH`, and not again until `PAUSE_GAP` after that.
    /// Deadlines go on, and so do refunds proven before. The guardian.
    function pause(uint64 chainId) external onlyGuardian {
        Route storage route = _existing(chainId);
        uint64 last = route.pausedUntil;
        if (last != 0 && block.timestamp < last + PAUSE_GAP) revert PauseTooSoon(last + PAUSE_GAP);
        uint64 until = uint64(block.timestamp) + PAUSE_LENGTH;
        route.pausedUntil = until;
        emit Paused(chainId, until);
    }

    /// @notice Ends a pause now. The owner.
    function unpause(uint64 chainId) external onlyOwner {
        Route storage route = routes[chainId];
        if (block.timestamp >= route.pausedUntil) revert NotPaused();
        route.pausedUntil = uint64(block.timestamp);
        emit Unpaused(chainId);
    }

    /// @notice Stops everything that rests on the route's verifier for `SUSPENSION_LENGTH`, once per route
    /// version, for the owner to replace it. The guardian.
    function suspendVerifier(uint64 chainId) external onlyGuardian {
        Route storage route = _existing(chainId);
        Version storage version = versions[chainId][route.version];
        if (version.suspended) revert AlreadySuspended();
        version.suspended = true;
        uint64 until = uint64(block.timestamp) + SUSPENSION_LENGTH;
        route.suspendedUntil = until;
        emit Suspended(chainId, route.version, until);
    }

    function setGuardian(address guardian_) external onlyOwner {
        if (guardian_ == address(0)) revert ZeroAddress();
        guardian = guardian_;
        emit GuardianChanged(guardian_);
    }

    function transferOwnership(address owner_) external onlyOwner {
        if (owner_ == address(0)) revert ZeroAddress();
        owner = owner_;
        emit OwnerChanged(owner_);
    }

    // --------------------------------------------------------------- private

    /// @dev Every check of `send` but the value's, and the message it would send.
    function _prepare(address sender, Send calldata s) private view returns (bytes32 id, Message memory m) {
        Route storage route = _route(s.dstChainId);
        if (route.closed) revert RouteClosed(s.dstChainId);
        {
            uint64 earliest = uint64(block.timestamp) + route.minTtl;
            uint64 latest = uint64(block.timestamp) + route.maxTtl;
            if (s.deadline < earliest || s.deadline > latest) revert BadDeadline(earliest, latest);
        }
        if (s.dstGas > route.maxDstGas) revert GasTooHigh(route.maxDstGas);
        if (s.payload.length > MAX_PAYLOAD) revert PayloadTooLong(MAX_PAYLOAD);
        if (s.requestId != 0) {
            bytes32 before = requests[sender][s.requestId];
            if (before != 0) revert AlreadySent(before);
        }
        m.srcChainId = uint64(block.chainid);
        m.srcMessenger = address(this);
        m.nonce = nonce + 1;
        m.sender = sender;
        m.dstChainId = s.dstChainId;
        m.dstMessenger = route.remoteMessenger;
        m.recipient = s.recipient;
        m.deadline = s.deadline;
        m.dstGas = s.dstGas;
        m.callbackGas = s.callbackGas;
        if (s.amount != 0) {
            if (address(vault) == address(0)) revert NotRefundable(s.asset, 0);
            (m.assetChainId, m.asset) = vault.quote(s.dstChainId, s.asset, s.amount);
            m.amount = s.amount;
        }
        m.payload = s.payload;
        id = keccak256(abi.encode(uint8(1), m));
    }

    function _id(Message calldata m) private pure returns (bytes32) {
        return keccak256(abi.encode(uint8(1), m));
    }

    /// @dev The slot of `id` in the mapping at `base` of the messenger's storage.
    function _slot(bytes32 id, uint256 base) private pure returns (bytes32) {
        return keccak256(abi.encode(id, base));
    }

    function _existing(uint64 chainId) private view returns (Route storage route) {
        route = routes[chainId];
        if (route.version == 0) revert NoRoute(chainId);
    }

    /// @dev The route to `chainId`, neither paused nor suspended. It may be closed.
    function _route(uint64 chainId) private view returns (Route storage route) {
        route = _existing(chainId);
        if (block.timestamp < route.pausedUntil) revert RoutePaused(chainId, route.pausedUntil);
        _checkSuspension(chainId, route);
    }

    function _checkSuspension(uint64 chainId, Route storage route) private view {
        if (block.timestamp < route.suspendedUntil) revert VerifierSuspended(chainId, route.suspendedUntil);
    }

    /// @dev What the route's verifier says `slot` of the remote messenger held after `height`.
    function _remote(Route storage route, uint64 height, address messenger, bytes32 slot, bytes memory proof)
        private
        view
        returns (uint256)
    {
        return uint256(IStateVerifier(route.verifier).slotValue(height, messenger, slot, proof));
    }

    /// @dev Whether what proved `refund` is no longer trusted: its state was revoked, or its verifier was
    /// replaced under suspicion. A verifier that does not answer is not trusted either.
    function _unproven(uint64 chainId, Refund memory refund) private view returns (bool) {
        address verifier = versions[chainId][refund.routeVersion].verifier;
        if (refund.routeVersion <= distrustedUpTo[chainId][verifier]) return true;
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodeCall(IStateVerifier.revoked, (refund.height)));
        return !ok || ret.length < 32 || uint256(bytes32(ret)) != 0;
    }

    /// @dev Whether message `id` has a refund that is not paid in full and lost its proof.
    function _reprovable(uint64 chainId, bytes32 id) private view returns (bool) {
        Refund memory refund = refundOf(id);
        return refund.paid < refund.amount && _unproven(chainId, refund);
    }

    /// @dev Gives the recipient what the message brings, and the message.
    function _hand(bytes32 id, Message calldata m) private {
        address token;
        uint256 value;
        if (m.amount != 0) {
            token = vault.give(m.srcChainId, m.assetChainId, m.asset, m.recipient, m.amount);
            if (token == address(0)) value = m.amount;
        }
        bool ok;
        bytes memory ret;
        if (m.recipient.code.length == 0) {
            if (m.amount == 0 || m.payload.length != 0) revert NoReceiver();
            if (value != 0) {
                (ok, ret) = m.recipient.call{value: value}("");
                if (!ok) revert DeliveryFailed(ret);
            }
            return;
        }
        bytes memory data =
            abi.encodeCall(IMessageReceiver.onMessage, (id, m.srcChainId, m.sender, token, m.amount, m.payload));
        // The sender chose `dstGas`, so a relayer cannot starve the recipient's own calls.
        if (!_enoughGas(m.dstGas)) revert InsufficientGas(m.dstGas);
        (ok, ret) = m.recipient.call{gas: m.dstGas, value: value}(data);
        if (!ok || ret.length < 32 || bytes32(ret) != bytes32(IMessageReceiver.onMessage.selector)) {
            revert DeliveryFailed(ret);
        }
    }

    function _refund(bytes32 id, Message calldata m, uint64 height, uint32 version) private {
        (address asset, bool paid) =
            vault.refund(id, m.dstChainId, m.assetChainId, m.asset, m.sender, m.amount, height, version);
        emit MessageTimedOut(id, m.sender, asset, m.amount);
        if (paid) emit RefundPaid(id, m.sender, m.amount, 0);
        else emit RefundQueued(id, m.amount, uint64(block.timestamp) + REFUND_VESTING);
    }

    /// @dev Tells the sender how its message ended, if it asked. A failure, or too little gas from the
    /// relayer, is kept for `retryCallback` and stops nothing.
    function _callBack(bytes32 id, Callback memory c) private {
        if (c.gasLimit == 0) return;
        if (_enoughGas(c.gasLimit) && _notify(id, c)) return;
        callbacks[id] = c;
        emit CallbackFailed(id);
    }

    /// @dev Calls back with exactly the gas asked for, and copies nothing of what comes back.
    function _notify(bytes32 id, Callback memory c) private returns (bool ok) {
        bytes memory data = abi.encodeWithSelector(c.selector, id);
        address target = c.target;
        uint256 gasLimit = c.gasLimit;
        assembly ("memory-safe") {
            ok := call(gasLimit, target, 0, add(data, 32), mload(data), 0, 0)
        }
    }

    /// @dev Whether a call can be given all of `gasLimit` (EIP-150).
    function _enoughGas(uint256 gasLimit) private view returns (bool) {
        return gasleft() >= (gasLimit + CALL_RESERVE) * 64 / 63;
    }
}
