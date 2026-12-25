// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title Files kept by the chain (spec 24 §5)
/// @notice A file is named by the hash of its content. An owner requests it and pays, anyone uploads its chunks,
/// anyone confirms it, and from then on it reads back until its time ends. The time is what was paid for the file
/// and, if the owner chose automatic renewal, as long as the owner's budget lasts.
///
/// A `requestId` belongs to the account that sends or signs the request, and works once. The same request again has
/// no effect and gives back the value sent with it; another request with the same id reverts.
interface IFileStorage {
    enum State {
        None,
        Requested,
        Stored,
        Ended
    }

    struct Status {
        State state;
        /// Of the file, whoever holds it; 0 if nobody does. So are `chunks` and `received`.
        uint64 length;
        uint16 chunks;
        /// Bit i: chunk i is held.
        uint256 received;
        /// When it was confirmed, in seconds; 0 before.
        uint64 storedAt;
        /// Stored and Ended: the end, at the present budget and the announced prices. Requested: when the upload
        /// must be confirmed, which moves while uploads are paused.
        uint64 endsAt;
        bool autoRenew;
        /// The allowance the owner chose for renewals; 0 for none.
        bytes32 allowance;
    }

    struct Quote {
        bytes32 id;
        uint256 rent;
        uint256 deposit;
        uint64 paidSeconds;
        /// What an allowance is charged: 4 KiB kept for a day.
        uint128 units;
        /// All chunks are there: `confirm` works without an upload.
        bool alreadyHeld;
        bool capacityOk;
    }

    struct Budget {
        uint256 balance;
        /// Billed bytes the budget pays for.
        uint64 bytesRenewing;
        /// When it runs out, at the announced prices; the largest value if never.
        uint64 emptyAt;
    }

    /// @notice What an owner signs (EIP-712) for others to send.
    struct Request {
        address owner;
        bytes32 requestId;
        uint64 length;
        bytes32 root;
        uint32 periods;
        bool autoRenew;
        /// The allowance that pays and that later renewals use; 0 if the sender pays.
        bytes32 allowanceId;
        uint64 deadline;
    }

    enum Act {
        SetAutoRenew,
        SetAllowance,
        Remove,
        Withdraw
    }

    /// @notice A later order an owner signs. `value` is the flag, the allowance or the amount.
    struct Action {
        address owner;
        bytes32 requestId;
        Act act;
        bytes32 id;
        uint256 value;
        uint64 deadline;
    }

    event Requested(address indexed owner, bytes32 indexed id, uint64 length, uint64 deadline, bool autoRenew);
    event Stored(address indexed owner, bytes32 indexed id, uint64 endsAt);
    /// `paidSeconds` is what this payment bought.
    event Renewed(address indexed owner, bytes32 indexed id, address payer, uint64 paidSeconds);
    event AutoRenewSet(address indexed owner, bytes32 indexed id, bool on);
    event AllowanceSet(address indexed owner, bytes32 indexed id, bytes32 allowanceId);
    event BudgetChanged(address indexed owner, uint256 balance, uint64 emptyAt);
    event EndingSoon(address indexed owner, bytes32 indexed id, uint64 endsAt);
    event Removed(address indexed owner, bytes32 indexed id);
    event Released(address indexed owner, bytes32 indexed id, bool bytesDeleted);

    error BadLength(uint64 length, uint64 max);
    error BadPeriods(uint32 periods, uint32 max);
    error WrongPayment(uint256 sent, uint256 needed);
    error CapacityFull(uint64 needed, uint64 free);
    error RequestIdReused(bytes32 requestId);
    /// The owner has requested or stored this file already: renew it, or release it first.
    error HoldExists(address owner, bytes32 id);
    /// From `put`, with owner 0: nobody has requested the file.
    error NotRequested(address owner, bytes32 id);
    /// It is not confirmed.
    error NotStored(address owner, bytes32 id);
    error UploadExpired(uint64 deadline);
    error BadSignature();
    error SignatureExpired(uint64 deadline);
    error NoAllowance(address owner, bytes32 id);
    /// A bad index, size or proof.
    error WrongChunk(bytes32 id, uint16 index);
    /// `put` must be sent as a transaction of its own, by an account without code.
    error DirectOnly();
    /// Bit i: chunk i is missing.
    error ChunksMissing(uint256 missing);
    /// `warn`: not in the last 7 days. `renewWith`: more than 7 days from the end, before or after it.
    error NotEnding(uint64 endsAt);
    /// The payment would leave the file ended.
    error StillEnded(uint64 endsAt);
    error NotReleasable(uint64 from);
    error NotHeld(bytes32 id, uint16 index);
    error NotEnough(uint256 available, uint256 asked);
    error SendFailed(address to);
    error Paused(uint64 until);

    // ------------------------------------------------------------- storing

    /// @notice What `request` would cost `owner` now. Reverts as `request` would, but for the payment, the
    /// capacity and a pause.
    function quote(address owner, uint64 length, bytes32 root, uint32 periods) external view returns (Quote memory);

    /// @notice Step 1: pays for 1 to 12 periods of 30 days and reserves the space for 24 hours. The value is
    /// exactly `rent + deposit` of the quote.
    function request(bytes32 requestId, uint64 length, bytes32 root, uint32 periods, bool autoRenew)
        external
        payable
        returns (bytes32 id);

    /// @notice As `request`, for one period, paid by an allowance of the caller, which later renewals use too.
    function requestWith(bytes32 allowanceId, bytes32 requestId, uint64 length, bytes32 root, bool autoRenew)
        external
        returns (bytes32 id);

    /// @notice As `request`, signed by the owner. The sender pays, or the allowance the owner named.
    function requestFor(Request calldata r, bytes calldata signature) external payable returns (bytes32 id);

    /// @notice Stores a chunk of a requested file. Anyone may, but only as a plain transaction to this contract. A
    /// chunk that is there already changes nothing.
    function put(bytes32 id, uint16 index, bytes calldata data, bytes32[] calldata proof) external;

    /// @notice Step 2, by anyone: every chunk is there and the paid time begins. Again: no effect.
    function confirm(address owner, bytes32 id) external;

    // -------------------------------------------------------------- paying

    /// @notice Adds the value to the budget of `owner`, who may withdraw it.
    function fund(bytes32 requestId, address owner) external payable;
    function withdraw(bytes32 requestId, uint256 amount) external;
    /// @notice Buys time for one file, by anyone. At most a year can be outstanding.
    function renew(bytes32 requestId, address owner, bytes32 id, uint32 periods) external payable;
    function setAutoRenew(bytes32 id, bool on) external;
    /// @notice Chooses the allowance `renewWith` charges; 0 for none.
    function setAllowance(bytes32 id, bytes32 allowanceId) external;
    /// @notice One more period from the allowance the owner chose, by anyone, from 7 days before the end until 7
    /// days after it.
    function renewWith(address owner, bytes32 id) external;
    /// @notice Carries out the owner's signed order, sent by anyone.
    function act(Action calldata a, bytes calldata signature) external;

    // -------------------------------------------------------------- ending

    /// @notice Ends the caller's hold now. What was paid for a stored file is not returned.
    function remove(bytes32 id) external;
    /// @notice Logs `EndingSoon`, by anyone, in the last 7 days, once for each end time.
    function warn(address owner, bytes32 id) external;
    /// @notice Clears a hold 7 days after its end, or a request not confirmed in time, and pays the deposit to the
    /// caller. The bytes go with the last hold.
    function release(address owner, bytes32 id) external;

    // ------------------------------------------------------------- reading

    function status(address owner, bytes32 id) external view returns (Status memory);
    function read(bytes32 id, uint16 index) external view returns (bytes memory);
    function budgetOf(address owner) external view returns (Budget memory);
    /// @notice The price of a billed byte for a second, and the announced one with its time, 0 if there is none.
    function price() external view returns (uint256 weiPerByteSecond, uint256 next, uint64 nextFrom);
    /// @notice Billed bytes of all files, reserved ones included, and the most there may be.
    function capacity() external view returns (uint64 usedBytes, uint64 maxBytes);
    /// @notice Files confirmed so far.
    function uses() external view returns (uint256);
}
