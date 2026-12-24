// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IMessageReceiver, IMessageSender, IMessenger} from "../messages/IMessenger.sol";

/// @notice Test app on both ends of a message: it sends, receives and hears how its messages ended. It
/// knows the messenger's interface and nothing of proofs. It can be told to revert, to answer wrongly, to
/// burn its gas, and to call somebody from inside a call (a reentrancy attempt), keeping what came of it.
contract TestApp is IMessageReceiver, IMessageSender {
    enum Mode {
        Accept,
        Revert,
        WrongAnswer,
        ShortAnswer,
        BurnGas
    }

    IMessenger public immutable messenger;
    Mode public mode;
    address public hook;
    bytes public hookData;
    uint256 public hookCalls;
    bool public hookSucceeded;
    bytes public hookResult;

    uint256 public messages;
    bytes32 public lastId;
    uint64 public lastChainId;
    address public lastSender;
    address public lastToken;
    uint256 public lastAmount;
    uint256 public lastValue;
    uint256 public lastGas;
    bytes public lastPayload;
    mapping(bytes32 id => uint256) public timeouts;
    mapping(bytes32 id => uint256) public confirmations;

    error Refused();

    constructor(IMessenger messenger_) {
        messenger = messenger_;
    }

    function setMode(Mode mode_) external {
        mode = mode_;
    }

    function setHook(address target, bytes calldata data) external {
        hook = target;
        hookData = data;
    }

    /// @notice Calls `target` as this contract.
    function execute(address target, uint256 value, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }

    function onMessage(
        bytes32 id,
        uint64 srcChainId,
        address sender,
        address token,
        uint256 amount,
        bytes calldata payload
    ) external payable returns (bytes4) {
        require(msg.sender == address(messenger), "not the messenger");
        lastGas = gasleft();
        _behave();
        messages += 1;
        lastId = id;
        lastChainId = srcChainId;
        lastSender = sender;
        lastToken = token;
        lastAmount = amount;
        lastValue = msg.value;
        lastPayload = payload;
        if (mode == Mode.WrongAnswer) return IMessageSender.onTimeout.selector;
        if (mode == Mode.ShortAnswer) {
            assembly {
                return(0, 4)
            }
        }
        return IMessageReceiver.onMessage.selector;
    }

    function onTimeout(bytes32 id) external {
        require(msg.sender == address(messenger), "not the messenger");
        _behave();
        timeouts[id] += 1;
    }

    function onConfirmed(bytes32 id) external {
        require(msg.sender == address(messenger), "not the messenger");
        _behave();
        confirmations[id] += 1;
    }

    receive() external payable {
        _behave();
    }

    function _behave() private {
        if (mode == Mode.Revert) revert Refused();
        if (mode == Mode.BurnGas) {
            while (true) {}
        }
        if (hook != address(0)) {
            hookCalls += 1;
            (hookSucceeded, hookResult) = hook.call(hookData);
        }
    }
}
