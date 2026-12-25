// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title The address of file storage (spec 24 §5.10)
/// @notice The module `file-store` obeys one address for good, so this one stays while the code behind it can change,
/// 30 days after the change was announced. Every other call goes to that code.
contract FileStorageProxy {
    /// @dev The slots of ERC-1967.
    bytes32 private constant CODE_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;
    /// @dev keccak256("orange.files.announcement") - 1, and the slot after it.
    bytes32 private constant ANNOUNCED_SLOT = 0x1650d9293654b87eba07e0c15b380ad7cab9375d335b3134d658d04ab4fce237;

    struct Announcement {
        bytes32 hash;
        uint256 readyAt;
    }

    /// @notice Between the announcement of new code and its use.
    uint256 public constant CODE_DELAY = 30 days;

    event Upgraded(address indexed implementation);
    event AdminChanged(address previousAdmin, address newAdmin);
    event CodeAnnounced(address indexed code, bytes data, uint256 readyAt);
    event CodeCancelled();

    error NotProxyAdmin();
    error NoCode(address code);
    error NotAnnounced();
    error NotReady(uint256 readyAt);
    error ZeroAdmin();

    modifier onlyAdmin() {
        if (msg.sender != admin()) revert NotProxyAdmin();
        _;
    }

    /// @param data The call of `initialize`.
    constructor(address code, address admin_, bytes memory data) {
        _setAdmin(admin_);
        _use(code, data);
    }

    receive() external payable {
        _forward();
    }

    fallback() external payable {
        _forward();
    }

    function implementation() public view returns (address code) {
        assembly ("memory-safe") {
            code := sload(CODE_SLOT)
        }
    }

    function admin() public view returns (address admin_) {
        assembly ("memory-safe") {
            admin_ := sload(ADMIN_SLOT)
        }
    }

    /// @notice The announced change, as `keccak256(abi.encode(code, code.codehash, data))`, and when it can be used.
    function announcedCode() external view returns (bytes32 hash, uint256 readyAt) {
        Announcement storage a = _announcement();
        return (a.hash, a.readyAt);
    }

    /// @notice Announces `code`, to be called once with `data`, if any, when it takes over. Replaces what was
    /// announced before.
    function announceCode(address code, bytes calldata data) external onlyAdmin {
        Announcement storage a = _announcement();
        a.hash = _hash(code, data);
        a.readyAt = block.timestamp + CODE_DELAY;
        emit CodeAnnounced(code, data, a.readyAt);
    }

    function cancelCode() external onlyAdmin {
        _clear();
        emit CodeCancelled();
    }

    /// @notice Puts the announced code to use, exactly as announced: also the code at the address must be the same.
    function applyCode(address code, bytes calldata data) external onlyAdmin {
        Announcement storage a = _announcement();
        if (a.hash != _hash(code, data)) revert NotAnnounced();
        if (block.timestamp < a.readyAt) revert NotReady(a.readyAt);
        _clear();
        _use(code, data);
    }

    function changeAdmin(address admin_) external onlyAdmin {
        _setAdmin(admin_);
    }

    function _hash(address code, bytes calldata data) private view returns (bytes32) {
        if (code.code.length == 0) revert NoCode(code);
        return keccak256(abi.encode(code, code.codehash, data));
    }

    function _announcement() private pure returns (Announcement storage a) {
        assembly ("memory-safe") {
            a.slot := ANNOUNCED_SLOT
        }
    }

    function _clear() private {
        Announcement storage a = _announcement();
        a.hash = 0;
        a.readyAt = 0;
    }

    function _setAdmin(address admin_) private {
        if (admin_ == address(0)) revert ZeroAdmin();
        emit AdminChanged(admin(), admin_);
        assembly ("memory-safe") {
            sstore(ADMIN_SLOT, admin_)
        }
    }

    function _use(address code, bytes memory data) private {
        if (code.code.length == 0) revert NoCode(code);
        assembly ("memory-safe") {
            sstore(CODE_SLOT, code)
        }
        emit Upgraded(code);
        if (data.length == 0) return;
        assembly ("memory-safe") {
            if iszero(delegatecall(gas(), code, add(data, 32), mload(data), 0, 0)) {
                let free := mload(64)
                returndatacopy(free, 0, returndatasize())
                revert(free, returndatasize())
            }
        }
    }

    /// @dev Ends the call, so the memory below is nobody's.
    function _forward() private {
        address code = implementation();
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), code, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if ok { return(0, returndatasize()) }
            revert(0, returndatasize())
        }
    }
}
