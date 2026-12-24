// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {BridgedToken} from "../tokens/BridgedToken.sol";
import {IAssetVault} from "./IAssetVault.sol";
import {IMessenger} from "./IMessenger.sol";
import {IMessengerRelay} from "./IMessengerRelay.sol";

/// @notice What the vault reads of its messenger.
interface IVaultMessenger {
    function owner() external view returns (address);
    function vault() external view returns (IAssetVault);
}

/// @notice What the vault calls on a token.
interface IVaultToken {
    function balanceOf(address account) external view returns (uint256);
}

/// @title The assets that messages carry (spec 26 §6)
/// @notice Locks assets native to this chain when they leave and releases them when they return; mints a
/// `BridgedToken` for assets of another chain and burns it when they go back. An asset moves only between
/// its home and one remote chain at a time: what is locked or minted is counted for each route, so one
/// broken route cannot draw on another. Each route and asset has limits; without them nothing moves.
///
/// A refund is never refused: what does not fit its limit waits in a queue, and falls due over
/// `REFUND_VESTING` whatever the limits are. The messenger alone moves assets; its owner alone sets limits,
/// raising them two days after announcing it and lowering them at once.
contract AssetVault is IAssetVault {
    /// @notice A limit that refills evenly: at most `cap` at once, and `cap` more in each window.
    struct Limit {
        uint128 cap;
        uint64 at;
        /// What is used up at `at`, times the window: exact, however often the limit is used.
        uint256 level;
    }

    /// @notice An asset on one route.
    struct Asset {
        bool listed;
        uint64 homeChainId;
        /// Its address there; 0 for the native currency.
        address home;
        /// Seconds in which a limit refills.
        uint32 window;
        uint128 maxExposure;
        /// Locked here, if this chain is its home; minted here, if not.
        uint256 exposure;
        Limit outgoing;
        Limit incoming;
    }

    /// @notice What the owner announces to list an asset on a route, or to change its limits. The name,
    /// symbol and decimals are those of the wrapped token, fixed when it is first listed.
    struct Listing {
        uint64 homeChainId;
        address home;
        uint128 outPerWindow;
        uint128 inPerWindow;
        uint128 maxExposure;
        uint32 window;
        string name;
        string symbol;
        uint8 decimals;
    }

    struct Announcement {
        bytes32 hash;
        uint64 readyAt;
    }

    struct Queued {
        IMessenger.Refund refund;
        uint64 chainId;
    }

    /// @notice Between the announcement of a change and the change.
    uint64 public constant CHANGE_DELAY = 2 days;
    /// @notice From the proof of a refund to when all of it is due, whatever the limits.
    uint64 public constant REFUND_VESTING = 30 days;
    uint32 public constant MIN_WINDOW = 1 hours;
    uint32 public constant MAX_WINDOW = 30 days;
    /// @notice Gas a refund's recipient, or its token, gets. If that is not enough the refund is owed.
    uint256 public constant TRANSFER_GAS = 100_000;
    /// @dev What must be left before such a transfer, so that a relayer cannot make it fail.
    uint32 private constant TRANSFER_GAS_CHECK = 150_000;

    address public immutable messenger;

    mapping(uint64 chainId => mapping(address asset => Asset)) private assets;
    /// @notice The wrapped token of each asset of another chain; 0 if none was listed.
    mapping(uint64 homeChainId => mapping(address home => address)) public wrappedOf;
    /// @notice Whether an address is a wrapped token of this vault.
    mapping(address token => bool) public isWrapped;
    /// @notice The announced listing of each route, home chain and home, and when it can be applied.
    mapping(uint64 chainId => mapping(uint64 homeChainId => mapping(address home => Announcement))) public announcements;
    mapping(bytes32 id => Queued) private refunds;
    /// @notice Refunds that an account could not receive, for it to claim.
    mapping(address asset => mapping(address account => uint256)) public owed;

    event AssetAnnounced(
        uint64 indexed chainId, uint64 indexed homeChainId, address indexed home, Listing listing, uint64 readyAt
    );
    event AssetApplied(uint64 indexed chainId, address indexed asset, Listing listing);
    event LimitsLowered(
        uint64 indexed chainId, address indexed asset, uint128 outPerWindow, uint128 inPerWindow, uint128 maxExposure
    );
    event RefundOwed(address indexed account, address indexed asset, uint256 amount);
    event Claimed(address indexed account, address indexed asset, address indexed to, uint256 amount);

    error NotMessenger();
    error NotOwner();
    error NotVault();
    error BadListing();
    error NotAnnounced();
    error NotReady(uint64 readyAt);
    error NotListed();
    error NotLower();
    error TransferFailed(address asset);
    error NothingOwed();

    modifier onlyMessenger() {
        if (msg.sender != messenger) revert NotMessenger();
        _;
    }

    modifier onlyOwner() {
        if (msg.sender != IVaultMessenger(messenger).owner()) revert NotOwner();
        _;
    }

    /// @param messenger_ The messenger, which was deployed to use this address as its vault.
    constructor(address messenger_) {
        if (address(IVaultMessenger(messenger_).vault()) != address(this)) revert NotVault();
        messenger = messenger_;
    }

    // ----------------------------------------------------------------- views

    /// @notice The asset at `asset` here, on the route to `chainId`.
    function assetOf(uint64 chainId, address asset) external view returns (Asset memory) {
        return assets[chainId][asset];
    }

    /// @notice What the limits of `asset` on the route to `chainId` have room for now, each way.
    function available(uint64 chainId, address asset) external view returns (uint256 outgoing, uint256 incoming) {
        Asset storage a = assets[chainId][asset];
        (, outgoing) = _free(a.outgoing, a.window);
        (, incoming) = _free(a.incoming, a.window);
    }

    /// @inheritdoc IAssetVault
    function queued(bytes32 id) external view returns (IMessenger.Refund memory refund_, uint64 chainId) {
        Queued storage q = refunds[id];
        return (q.refund, q.chainId);
    }

    /// @inheritdoc IAssetVault
    function quote(uint64 chainId, address asset, uint256 amount)
        public
        view
        returns (uint64 homeChainId, address home)
    {
        Asset storage a = assets[chainId][asset];
        // More than comes back in one window could not be refunded at once. An asset not listed has 0.
        if (amount > a.incoming.cap) revert IMessenger.NotRefundable(asset, a.incoming.cap);
        _checkLimit(a.outgoing, a.window, asset, amount);
        homeChainId = a.homeChainId;
        home = a.home;
        if (homeChainId == block.chainid) _checkExposure(a, asset, amount);
    }

    // ------------------------------------------------------------- messenger

    /// @inheritdoc IAssetVault
    function take(uint64 chainId, address from, address asset, uint256 amount) external payable onlyMessenger {
        (uint64 homeChainId,) = quote(chainId, asset, amount);
        Asset storage a = assets[chainId][asset];
        _use(a.outgoing, a.window, amount);
        if (homeChainId != block.chainid) {
            a.exposure -= amount;
            BridgedToken(asset).burn(from, amount);
            return;
        }
        a.exposure += amount;
        // The messenger has checked that the native currency came with the call.
        if (asset == address(0)) return;
        uint256 before = IVaultToken(asset).balanceOf(address(this));
        bytes memory data = abi.encodeWithSelector(0x23b872dd, from, address(this), amount);
        if (!_tokenCall(asset, gasleft(), data)) revert TransferFailed(asset);
        // What the other chain will mint is what came in, neither less nor more.
        if (IVaultToken(asset).balanceOf(address(this)) - before != amount) revert TransferFailed(asset);
    }

    /// @inheritdoc IAssetVault
    function give(uint64 chainId, uint64 homeChainId, address home, address to, uint256 amount)
        external
        onlyMessenger
        returns (address asset)
    {
        Asset storage a;
        (asset, a) = _find(chainId, homeChainId, home);
        _checkLimit(a.incoming, a.window, asset, amount);
        _use(a.incoming, a.window, amount);
        if (homeChainId != block.chainid) {
            _checkExposure(a, asset, amount);
            a.exposure += amount;
            BridgedToken(asset).mint(to, amount);
            return asset;
        }
        if (amount > a.exposure) revert IMessenger.OverLimit(asset, a.exposure, 0);
        a.exposure -= amount;
        // The native currency goes on from the messenger, with the message.
        if (!_transfer(asset, asset == address(0) ? messenger : to, amount, gasleft())) revert TransferFailed(asset);
    }

    /// @inheritdoc IAssetVault
    function refund(
        bytes32 id,
        uint64 chainId,
        uint64 homeChainId,
        address home,
        address to,
        uint256 amount,
        uint64 height,
        uint32 version
    ) external onlyMessenger returns (address asset, bool paid) {
        Asset storage a;
        (asset, a) = _find(chainId, homeChainId, home);
        (, uint256 free) = _free(a.incoming, a.window);
        if (amount <= free && amount <= _held(a)) {
            _pay(a, asset, to, amount, amount);
            return (asset, true);
        }
        refunds[id] = Queued(IMessenger.Refund(to, asset, amount, 0, uint64(block.timestamp), height, version), chainId);
    }

    /// @inheritdoc IAssetVault
    /// @dev `provenAt` and `paid` stay. If the time began again, revoking one state after another would hold
    /// a refund for ever.
    function reprove(bytes32 id, uint64 height, uint32 version) external onlyMessenger {
        IMessenger.Refund storage r = refunds[id].refund;
        r.height = height;
        r.routeVersion = version;
    }

    /// @inheritdoc IAssetVault
    function payRefund(bytes32 id) external onlyMessenger returns (address to, uint256 amount, uint256 left) {
        IMessenger.Refund storage r = refunds[id].refund;
        address asset = r.asset;
        Asset storage a = assets[refunds[id].chainId][asset];
        (, uint256 free) = _free(a.incoming, a.window);
        amount = _due(r, free);
        // Only a forged delivery can have left less than the refund here; what there is, is paid.
        if (amount > _held(a)) amount = _held(a);
        if (amount == 0) revert IMessenger.NothingDue(id);
        r.paid += amount;
        to = r.to;
        left = r.amount - r.paid;
        _pay(a, asset, to, amount, amount < free ? amount : free);
    }

    /// @inheritdoc IAssetVault
    function claim(address account, address asset, address to) external onlyMessenger {
        uint256 amount = owed[asset][account];
        if (amount == 0) revert NothingOwed();
        owed[asset][account] = 0;
        if (!_transfer(asset, to, amount, gasleft())) revert TransferFailed(asset);
        emit Claimed(account, asset, to, amount);
    }

    // ----------------------------------------------------------------- owner

    /// @notice Announces `listing` on the route to `chainId`: an asset of this chain or of that one, new or
    /// with other limits. Replaces an announcement for the same asset that was not applied. The owner.
    function announceAsset(uint64 chainId, Listing calldata listing) external onlyOwner {
        address home = listing.home;
        if (listing.window < MIN_WINDOW || listing.window > MAX_WINDOW || chainId == block.chainid) {
            revert BadListing();
        }
        if (listing.homeChainId == block.chainid) {
            // A wrapped token is not at home here: its home is the chain it stands for.
            if (home != address(0) && (home.code.length == 0 || isWrapped[home])) revert BadListing();
        } else if (listing.homeChainId != chainId) {
            revert BadListing();
        }
        uint64 readyAt = uint64(block.timestamp) + CHANGE_DELAY;
        announcements[chainId][listing.homeChainId][home] = Announcement(keccak256(abi.encode(listing)), readyAt);
        emit AssetAnnounced(chainId, listing.homeChainId, home, listing, readyAt);
    }

    /// @notice Puts an announced listing into force and returns the asset's address here, creating the
    /// wrapped token of an asset of the other chain if this is its first listing. The owner.
    function applyAsset(uint64 chainId, Listing calldata listing) external onlyOwner returns (address asset) {
        uint64 homeChainId = listing.homeChainId;
        address home = listing.home;
        Announcement memory n = announcements[chainId][homeChainId][home];
        if (n.hash != keccak256(abi.encode(listing))) revert NotAnnounced();
        if (block.timestamp < n.readyAt) revert NotReady(n.readyAt);
        delete announcements[chainId][homeChainId][home];
        asset = home;
        if (homeChainId != block.chainid) {
            asset = wrappedOf[homeChainId][home];
            if (asset == address(0)) {
                BridgedToken token = new BridgedToken{salt: keccak256(abi.encode(homeChainId, home))}();
                token.initialize(home, listing.name, listing.symbol, listing.decimals);
                asset = address(token);
                wrappedOf[homeChainId][home] = asset;
                isWrapped[asset] = true;
            }
        }
        Asset storage a = assets[chainId][asset];
        a.listed = true;
        a.homeChainId = homeChainId;
        a.home = home;
        a.maxExposure = listing.maxExposure;
        _set(a.outgoing, a.window, listing.outPerWindow, listing.window);
        _set(a.incoming, a.window, listing.inPerWindow, listing.window);
        a.window = listing.window;
        emit AssetApplied(chainId, asset, listing);
    }

    /// @notice Lowers limits of `asset`, by its address here, at once. The owner.
    function lowerLimits(uint64 chainId, address asset, uint128 outPerWindow, uint128 inPerWindow, uint128 maxExposure)
        external
        onlyOwner
    {
        Asset storage a = assets[chainId][asset];
        if (!a.listed) revert NotListed();
        if (outPerWindow > a.outgoing.cap || inPerWindow > a.incoming.cap || maxExposure > a.maxExposure) {
            revert NotLower();
        }
        a.maxExposure = maxExposure;
        _set(a.outgoing, a.window, outPerWindow, a.window);
        _set(a.incoming, a.window, inPerWindow, a.window);
        emit LimitsLowered(chainId, asset, outPerWindow, inPerWindow, maxExposure);
    }

    // --------------------------------------------------------------- private

    /// @dev The asset of `home` on the route to `chainId`, and its address here.
    function _find(uint64 chainId, uint64 homeChainId, address home)
        private
        view
        returns (address asset, Asset storage a)
    {
        asset = homeChainId == block.chainid ? home : wrappedOf[homeChainId][home];
        a = assets[chainId][asset];
        // An asset without a wrapped token looks like the native currency, address 0. It is not.
        if (!a.listed || a.homeChainId != homeChainId || a.home != home) revert IMessenger.OverLimit(home, 0, 0);
    }

    /// @dev Most that can be paid out of the asset: what is locked, or anything if it is minted.
    function _held(Asset storage a) private view returns (uint256) {
        return a.homeChainId == block.chainid ? a.exposure : type(uint256).max;
    }

    /// @dev What is due now of `r`: the larger of what the limit has room for, `free`, and what has vested.
    function _due(IMessenger.Refund storage r, uint256 free) private view returns (uint256 due) {
        uint256 amount = r.amount;
        uint256 paid = r.paid;
        uint256 elapsed = block.timestamp - r.provenAt;
        uint256 vested = elapsed >= REFUND_VESTING ? amount : amount * elapsed / REFUND_VESTING;
        due = free;
        if (vested > paid && vested - paid > due) due = vested - paid;
        if (due > amount - paid) due = amount - paid;
    }

    function _checkExposure(Asset storage a, address asset, uint256 amount) private view {
        uint256 max = a.maxExposure;
        uint256 exposure = a.exposure;
        uint256 room = max > exposure ? max - exposure : 0;
        if (amount > room) revert IMessenger.OverLimit(asset, room, 0);
    }

    /// @dev What is used of `limit` now, times the window, and what it has room for.
    function _free(Limit storage limit, uint256 window) private view returns (uint256 level, uint256 free) {
        uint256 cap = limit.cap;
        uint256 refilled = cap * (block.timestamp - limit.at);
        level = limit.level;
        level = level > refilled ? level - refilled : 0;
        uint256 full = cap * window;
        if (level < full) free = (full - level) / window;
    }

    /// @dev Reverts unless `limit` has room for `amount`, saying when it will.
    function _checkLimit(Limit storage limit, uint256 window, address asset, uint256 amount) private view {
        (uint256 level, uint256 free) = _free(limit, window);
        if (amount <= free) return;
        uint256 cap = limit.cap;
        uint64 retryAt;
        if (amount <= cap) {
            uint256 over = level + amount * window - cap * window;
            retryAt = uint64(block.timestamp + (over + cap - 1) / cap);
        }
        revert IMessenger.OverLimit(asset, free, retryAt);
    }

    function _use(Limit storage limit, uint256 window, uint256 amount) private {
        (uint256 level,) = _free(limit, window);
        limit.level = level + amount * window;
        limit.at = uint64(block.timestamp);
    }

    /// @dev Sets the cap and the window, keeping what is used up now.
    function _set(Limit storage limit, uint256 window, uint128 cap, uint256 newWindow) private {
        (uint256 level,) = _free(limit, window);
        if (newWindow != window && level != 0) level = (level * newWindow + window - 1) / window;
        limit.level = level;
        limit.at = uint64(block.timestamp);
        limit.cap = cap;
    }

    /// @dev Pays `amount` of a refund, `counted` of it against the limit. The limit on what may be minted
    /// does not hold a refund back. What the recipient cannot take is owed to it.
    function _pay(Asset storage a, address asset, address to, uint256 amount, uint256 counted) private {
        _use(a.incoming, a.window, counted);
        if (a.homeChainId != block.chainid) {
            a.exposure += amount;
            BridgedToken(asset).mint(to, amount);
            return;
        }
        a.exposure -= amount;
        if (gasleft() < TRANSFER_GAS_CHECK) revert IMessengerRelay.InsufficientGas(TRANSFER_GAS_CHECK);
        if (!_transfer(asset, to, amount, TRANSFER_GAS)) {
            owed[asset][to] += amount;
            emit RefundOwed(to, asset, amount);
        }
    }

    /// @dev Sends `amount` of `asset` to `to` with at most `gasLimit`; whether it went.
    function _transfer(address asset, address to, uint256 amount, uint256 gasLimit) private returns (bool ok) {
        if (asset != address(0)) {
            return _tokenCall(asset, gasLimit, abi.encodeWithSelector(0xa9059cbb, to, amount));
        }
        assembly ("memory-safe") {
            ok := call(gasLimit, to, amount, 0, 0, 0, 0)
        }
    }

    /// @dev Calls a token, whose code was checked when it was listed, and copies one word of what comes
    /// back: nothing or `true` for success.
    function _tokenCall(address token, uint256 gasLimit, bytes memory data) private returns (bool ok) {
        assembly ("memory-safe") {
            ok := call(gasLimit, token, 0, add(data, 32), mload(data), 0, 32)
            if returndatasize() { ok := and(ok, and(gt(returndatasize(), 31), eq(mload(0), 1))) }
        }
    }
}
