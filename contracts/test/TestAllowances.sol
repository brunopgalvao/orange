// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAllowanceLedger} from "../files/IAllowanceLedger.sol";

/// @notice Test ledger of allowances for `FileStorage`: the giver pays when it gives. Like a real one it charges a
/// repeated `draw` again. It can be told to pay out less than it owes.
contract TestAllowances is IAllowanceLedger {
    struct Allowance {
        address giver;
        address receiver;
        address meter;
        bytes32 service;
        uint128 units;
        uint128 budget;
    }

    mapping(bytes32 id => Allowance) public allowances;
    mapping(address meter => uint256) public earned;
    uint256 public draws;
    uint256 public short;

    event Used(bytes32 indexed id, address indexed meter, bytes32 indexed ref, uint128 units, uint128 cost);

    error Refused(bytes32 id);

    function allow(bytes32 id, address receiver, address meter, bytes32 service, uint128 units) external payable {
        allowances[id] = Allowance(msg.sender, receiver, meter, service, units, uint128(msg.value));
    }

    function withdraw(bytes32 id) external {
        require(allowances[id].giver == msg.sender);
        delete allowances[id];
    }

    function setShort(uint256 amount) external {
        short = amount;
    }

    function draw(bytes32 id, address user, bytes32 service, uint128 units, uint128 cost, bytes32 ref)
        external
        returns (uint128)
    {
        Allowance storage a = allowances[id];
        if (
            a.receiver != user || a.meter != msg.sender || a.service != service || a.units < units || a.budget < cost
        ) revert Refused(id);
        a.units -= units;
        a.budget -= cost;
        earned[msg.sender] += cost;
        draws += 1;
        emit Used(id, msg.sender, ref, units, cost);
        return a.units;
    }

    function collect(uint256 amount, address to) external {
        earned[msg.sender] -= amount;
        (bool ok,) = to.call{value: amount - short}("");
        require(ok);
    }
}
