// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice An account that is a contract, for the tests of `FileStorage`: it makes any call, and accepts the
/// signatures (ERC-1271) of the key it was made for, unless told to misbehave.
contract TestOwner {
    enum Mode {
        Honest,
        /// Uses all the gas it gets.
        Burn,
        /// Answers with less than a word.
        Short,
        /// Takes no value.
        Refuse
    }

    address public immutable key;
    Mode public mode;

    constructor(address key_) {
        key = key_;
    }

    receive() external payable {
        require(mode != Mode.Refuse);
    }

    function setMode(Mode mode_) external {
        mode = mode_;
    }

    function run(address to, bytes calldata data) external payable returns (bytes memory result) {
        bool ok;
        (ok, result) = to.call{value: msg.value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (mode == Mode.Burn) {
            while (true) {}
        }
        if (mode == Mode.Short) {
            assembly ("memory-safe") {
                mstore(0, shl(224, 0x1626ba7e))
                return(0, 4)
            }
        }
        address signer = ecrecover(hash, uint8(signature[64]), bytes32(signature[:32]), bytes32(signature[32:64]));
        return signer == key ? this.isValidSignature.selector : bytes4(0);
    }
}
