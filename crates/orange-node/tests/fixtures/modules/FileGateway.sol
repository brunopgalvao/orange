// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// The kernel module guest/modules/file-store (spec 24).
interface IFileStore {
    function put(uint64 slot, uint16 index, bytes calldata data) external;
    function get(uint64 slot, uint16 index) external view returns (bytes memory);
    function drop(uint64 slot, uint16 count) external;
    error NotGateway();
    error Absent();
    error BadArgument();
}

/// A gateway without a policy: it calls the file store the ways the module
/// tests need, and lets everyone use it. Built by build.sh in this
/// directory. The tests predeploy it at genesis with the store's address
/// in slot 0.
contract FileGateway {
    /// Slot 0: the module.
    IFileStore public store;

    function put(uint64 slot, uint16 index, bytes calldata data) external {
        store.put(slot, index, data);
    }

    function get(uint64 slot, uint16 index) external view returns (bytes memory) {
        return store.get(slot, index);
    }

    function drop(uint64 slot, uint16 count) external {
        store.drop(slot, count);
    }

    function putThenRevert(uint64 slot, uint16 index, bytes calldata data) external {
        store.put(slot, index, data);
        revert("undone");
    }

    /// Puts in a frame that reverts, and catches it.
    function putInRevertedFrame(uint64 slot, uint16 index, bytes calldata data) external {
        try this.putThenRevert(slot, index, data) {} catch {}
    }

    /// Two chunks in one transaction, read back in it, the first dropped.
    function putTwoDropOne(uint64 slot, bytes calldata data) external returns (bool held, bool gone) {
        store.put(slot, 0, data);
        store.put(slot, 1, data);
        held = keccak256(store.get(slot, 0)) == keccak256(data);
        store.drop(slot, 1);
        try store.get(slot, 0) {}
        catch (bytes memory reason) {
            gone = bytes4(reason) == IFileStore.Absent.selector;
        }
    }

    function delegateGet(uint64 slot, uint16 index) external returns (bool ok) {
        (ok,) = address(store).delegatecall(abi.encodeCall(IFileStore.get, (slot, index)));
    }

    function staticPut(uint64 slot, uint16 index, bytes calldata data) external view returns (bool ok) {
        (ok,) = address(store).staticcall(abi.encodeCall(IFileStore.put, (slot, index, data)));
    }
}
