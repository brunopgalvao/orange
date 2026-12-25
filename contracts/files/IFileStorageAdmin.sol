// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title How file storage is run (spec 24 §5.9)
interface IFileStorageAdmin {
    struct Limits {
        /// When they hold from; 0 for a pending set that does not exist.
        uint64 from;
        uint64 maxBytes;
        /// The release deposit of a file, and more for each of its chunks, in wei.
        uint64 depositBase;
        uint64 depositPerChunk;
    }

    event PriceScheduled(uint256 weiPerByteSecond, uint64 from);
    event PriceCancelled();
    event LimitsScheduled(uint64 maxBytes, uint64 depositBase, uint64 depositPerChunk, uint64 from);
    event BeneficiaryChanged(address beneficiary);
    event GuardianChanged(address guardian);
    event PauseSet(uint64 until);
    event Collected(address beneficiary, uint256 amount);

    error NotAdmin();
    error AlreadyInitialized();
    error BadSetting();
    /// A price waits already.
    error PricePending(uint64 from);
    error NoPricePending();
    error PauseTooSoon(uint64 allowedAt);

    /// @notice Announces a price, which is never 0. A higher one holds 30 days later, a lower one at once, but never
    /// less than 30 days after the price before it.
    function setPrice(uint256 weiPerByteSecond) external;
    /// @notice Withdraws the announced price.
    function cancelPrice() external;
    /// @notice Sets the capacity and the deposits of new requests: at once if none rises, else 30 days later.
    /// Replaces limits that were announced.
    function setLimits(uint64 maxBytes, uint64 depositBase, uint64 depositPerChunk) external;
    function setBeneficiary(address beneficiary) external;
    function setGuardian(address guardian) external;
    /// @notice Stops requests and uploads for `duration` seconds, at most 7 days, and not again until 7 days after
    /// the pause ended. The admin or the guardian.
    function pause(uint64 duration) external;
    /// @notice Ends a pause. The admin or the guardian.
    function unpause() external;
    /// @notice Sends the rent earned to the beneficiary, by anyone.
    function collect() external returns (uint256 amount);
    /// @notice The limits in force and the announced ones, the rent earned, and who runs it.
    function settings()
        external
        view
        returns (Limits memory current, Limits memory next, uint256 earned, address beneficiary, address guardian);
}
