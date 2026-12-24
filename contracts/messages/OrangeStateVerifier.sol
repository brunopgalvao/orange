// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOrangeLightClient} from "../IOrangeBridge.sol";
import {IStateVerifier} from "./IStateVerifier.sol";
import {OrangeProof} from "./OrangeProof.sol";

/// @title The state of an orange chain, as its light client knows it (spec 26 §5.2)
/// @notice Proves storage slots, present or absent, against the state roots of an `IOrangeLightClient`.
/// With a delay, a root is usable only that long after somebody observed it here. In that time, or
/// later, the guardian can revoke a root for good, at most `MAX_REVOCATIONS` in `REVOCATION_PERIOD`:
/// revoking without a bound would be a pause that never ends. A proof is
/// `abi.encode(bytes32 value, bytes proof)`, `proof` as spec 10 §5.1 encodes it.
contract OrangeStateVerifier is IStateVerifier {
    /// @notice The longest delay a verifier can be deployed with.
    uint64 public constant MAX_DELAY = 7 days;
    /// @notice Most roots revoked in any `REVOCATION_PERIOD`.
    uint256 public constant MAX_REVOCATIONS = 8;
    uint64 public constant REVOCATION_PERIOD = 30 days;

    IOrangeLightClient public immutable lightClient;
    /// @inheritdoc IStateVerifier
    uint64 public immutable remoteChainId;
    /// @notice Seconds between the observation of a root and its use.
    uint64 public immutable delay;

    /// @notice Chooses the guardian and hands over ownership; nothing else.
    address public owner;
    /// @notice Revokes roots.
    address public guardian;
    /// @notice When each root was observed; 0 if it was not.
    mapping(uint64 height => uint64) public observedAt;
    /// @inheritdoc IStateVerifier
    mapping(uint64 height => bool) public revoked;
    /// @dev When the last `MAX_REVOCATIONS` revocations happened, the oldest at `revocations % MAX_REVOCATIONS`.
    uint64[MAX_REVOCATIONS] private revocationTimes;
    /// @notice Roots revoked so far.
    uint256 public revocations;

    event RootObserved(uint64 indexed height, bytes32 stateRoot, uint64 usableAt);
    event RootRevoked(uint64 indexed height, bytes32 stateRoot);
    event OwnerChanged(address indexed owner);
    event GuardianChanged(address indexed guardian);

    error NotOwner();
    error NotGuardian();
    error ZeroAddress();
    error DelayTooLong();
    /// @notice The root's waiting time runs already.
    error AlreadyObserved(uint64 height);
    /// @notice The guardian has used up its revocations until `until`.
    error TooManyRevocations(uint64 until);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(IOrangeLightClient lightClient_, uint64 delay_, address owner_, address guardian_) {
        if (owner_ == address(0) || guardian_ == address(0)) revert ZeroAddress();
        if (delay_ > MAX_DELAY) revert DelayTooLong();
        lightClient = lightClient_;
        remoteChainId = lightClient_.chainId();
        delay = delay_;
        owner = owner_;
        guardian = guardian_;
    }

    /// @notice Starts the waiting time of the root of `height`. Anyone; needed only with a delay.
    function observe(uint64 height) external {
        bytes32 root = _root(height);
        if (observedAt[height] != 0) revert AlreadyObserved(height);
        observedAt[height] = uint64(block.timestamp);
        emit RootObserved(height, root, uint64(block.timestamp) + delay);
    }

    /// @inheritdoc IStateVerifier
    function slotValue(uint64 height, address account, bytes32 slot, bytes calldata proof)
        external
        view
        returns (bytes32 value)
    {
        bytes32 root = _root(height);
        if (delay != 0) {
            uint64 observed = observedAt[height];
            if (observed == 0) revert TooEarly(0);
            if (block.timestamp < observed + delay) revert TooEarly(observed + delay);
        }
        // abi.encode(bytes32, bytes): the value, the offset 64, the length, the bytes.
        if (proof.length < 96 || uint256(bytes32(proof[32:64])) != 64) revert BadProof();
        value = bytes32(proof[:32]);
        uint256 length = uint256(bytes32(proof[64:96]));
        if (length > proof.length - 96) revert BadProof();
        OrangeProof.check(root, account, slot, value, proof[96:96 + length]);
    }

    /// @notice Refuses the root of `height` from now on, for good. The guardian.
    function revokeRoot(uint64 height) external {
        if (msg.sender != guardian) revert NotGuardian();
        bytes32 root = _root(height);
        uint256 slot = revocations % MAX_REVOCATIONS;
        uint64 oldest = revocationTimes[slot];
        if (oldest != 0 && block.timestamp < oldest + REVOCATION_PERIOD) {
            revert TooManyRevocations(oldest + REVOCATION_PERIOD);
        }
        revocationTimes[slot] = uint64(block.timestamp);
        revocations += 1;
        revoked[height] = true;
        emit RootRevoked(height, root);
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

    /// @dev The light client's root of `height`, if there is one and it was not revoked.
    function _root(uint64 height) private view returns (bytes32 root) {
        if (revoked[height]) revert Revoked(height);
        root = lightClient.stateRoots(height);
        if (root == bytes32(0)) revert UnknownHeight(height);
    }
}
