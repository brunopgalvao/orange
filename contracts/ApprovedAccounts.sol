// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// The accounts that may send transactions on a chain whose genesis names
/// this contract as its admission contract (spec 20 §2.6). Placed at genesis
/// without running a constructor: slot 0 holds the first accounts and slot 1
/// the owner. The kernel reads slot 0 itself, so `approved` stays first.
contract ApprovedAccounts {
    /// Whether an account may send transactions. Slot 0.
    mapping(address => bool) public approved;
    /// Who changes the list: an operator, a multisig or a timelock. Slot 1.
    address public owner;
    /// Who may take over as owner; zero when nobody is asked to.
    address public pendingOwner;

    event Approved(address indexed account);
    event Revoked(address indexed account);
    event OwnershipOffered(address indexed owner, address indexed to);
    event OwnershipTaken(address indexed owner);

    error NotOwner();
    error NotPendingOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function approve(address[] calldata accounts) external onlyOwner {
        for (uint256 i = 0; i < accounts.length; ++i) {
            approved[accounts[i]] = true;
            emit Approved(accounts[i]);
        }
    }

    function revoke(address[] calldata accounts) external onlyOwner {
        for (uint256 i = 0; i < accounts.length; ++i) {
            approved[accounts[i]] = false;
            emit Revoked(accounts[i]);
        }
    }

    /// Two steps, so that the list cannot be handed to an address nobody holds.
    function offerOwnership(address to) external onlyOwner {
        pendingOwner = to;
        emit OwnershipOffered(owner, to);
    }

    function takeOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTaken(msg.sender);
    }
}
