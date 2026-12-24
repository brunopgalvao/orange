// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {FileIds} from "./FileIds.sol";
import {IAllowanceLedger} from "./IAllowanceLedger.sol";
import {IFileStorage} from "./IFileStorage.sol";
import {IFileStorageAdmin} from "./IFileStorageAdmin.sol";
import {IFileStore} from "./IFileStore.sol";

/// @title The gateway of the file store (spec 24 §5)
/// @notice Decides who may store what, for how long and at what price; the module `file-store` keeps the bytes and
/// obeys this contract alone. It runs behind a `FileStorageProxy`, whose address the module knows.
/// @dev What the contract holds is always, to the wei, the sum of all budgets as last settled, the rent of requests
/// not yet confirmed, the deposits, and `earned`. Only what is forced in without a call can add to it.
///
/// Every function that sends value or calls the ledger does so last.
contract FileStorage is IFileStorage, IFileStorageAdmin {
    /// @dev Content that several owners may hold; it goes with the last of them.
    struct File {
        /// The file's number in the module, never used again.
        uint64 slot;
        uint32 length;
        uint32 holders;
        /// The latest deadline of all its requests, with the pause clock at the time.
        uint64 deadline;
        uint64 mark;
        uint256 received;
        bytes32 root;
    }

    struct Hold {
        /// None, Requested or Stored. Ended is Stored after its end.
        State state;
        bool autoRenew;
        uint64 storedAt;
        /// Of a request, with the pause clock at the time.
        uint64 deadline;
        uint64 mark;
        /// Requested: the seconds paid. Stored: what the hold's clock shows when its time is up. The clock is the
        /// owner's `dry` with automatic renewal, else the time of the block.
        int64 due;
        /// The end time that was warned of last.
        uint64 warned;
        /// Requested: the rent, part of which goes back if the file never comes.
        uint128 rent;
        /// Who gets it back; 0 if an allowance paid, for then nobody does.
        address payer;
        uint96 deposit;
        bytes32 allowance;
    }

    struct Account {
        uint128 balance;
        /// When it was last settled.
        uint64 at;
        /// All the seconds in which there were files to renew and the budget was empty.
        uint64 dry;
        /// Billed bytes of the stored files with automatic renewal.
        uint64 renewing;
    }

    struct Price {
        uint64 from;
        uint64 weiPerByteSecond;
    }

    struct Pause {
        uint64 from;
        uint64 until;
        /// Seconds of all the pauses before this one.
        uint64 before;
    }

    uint256 private constant BLOCK = 4096;
    uint256 private constant PERIOD = 30 days;
    uint32 private constant MAX_PERIODS = 12;
    /// @dev Most paid seconds outstanding.
    uint256 private constant MAX_PAID = 365 days;
    uint256 private constant UPLOAD_TIME = 24 hours;
    uint256 private constant WARNING = 7 days;
    uint256 private constant GRACE = 7 days;
    uint256 private constant NOTICE = 30 days;
    uint256 private constant MAX_PAUSE = 7 days;
    uint256 private constant PAUSE_GAP = 7 days;
    /// @dev What an owner's contract gets to check a signature.
    uint256 private constant SIGNATURE_GAS = 100_000;
    uint256 private constant NEVER = type(uint64).max;

    /// @dev Where the proxy keeps its admin (ERC-1967).
    bytes32 private constant ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;
    bytes32 private constant DOMAIN_TYPE =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant REQUEST_TYPE = keccak256(
        "Request(address owner,bytes32 requestId,uint64 length,bytes32 root,uint32 periods,bool autoRenew,bytes32 allowanceId,uint64 deadline)"
    );
    bytes32 private constant ACTION_TYPE =
        keccak256("Action(address owner,bytes32 requestId,uint8 act,bytes32 id,uint256 value,uint64 deadline)");

    /// @notice The kernel module.
    IFileStore public immutable store;
    /// @notice The ledger of allowances; 0 if none are taken.
    IAllowanceLedger public immutable ledger;

    mapping(bytes32 id => File) private files;
    mapping(bytes32 id => mapping(address owner => Hold)) private holds;
    mapping(address owner => Account) private accounts;
    /// @dev What each request id was used for, as a hash.
    mapping(address account => mapping(bytes32 requestId => bytes32)) private done;
    /// @dev By time, at least 30 days apart. The last may lie ahead.
    Price[] private prices;
    Limits private limits;
    Limits private nextLimits;
    Pause private lastPause;
    uint64 private usedBytes;
    uint64 private lastSlot;
    uint64 private confirmed;
    uint256 private earned;
    address private beneficiary;
    address private guardian;
    /// @dev While the ledger is paying what it was charged.
    bool private transient drawing;

    modifier onlyAdmin() {
        if (msg.sender != _admin()) revert NotAdmin();
        _;
    }

    /// @dev The code alone is never a gateway: this shuts its own `initialize`.
    constructor(IFileStore store_, IAllowanceLedger ledger_) {
        store = store_;
        ledger = ledger_;
        prices.push(Price(0, 0));
    }

    /// @notice Called once, by the proxy's constructor.
    function initialize(address beneficiary_, address guardian_, uint256 weiPerByteSecond, Limits calldata limits_)
        external
    {
        if (prices.length != 0) revert AlreadyInitialized();
        _checkPrice(weiPerByteSecond);
        prices.push(Price(_now(), uint64(weiPerByteSecond)));
        limits = limits_;
        _setBeneficiary(beneficiary_);
        guardian = guardian_;
    }

    /// @dev The ledger pays what it was charged. Others who have money there could send it here too, where it would be
    /// nobody's.
    receive() external payable {
        if (!drawing || msg.sender != address(ledger)) revert SendFailed(address(this));
    }

    // ------------------------------------------------------------- storing

    /// @inheritdoc IFileStorage
    function quote(address owner, uint64 length, bytes32 root, uint32 periods) public view returns (Quote memory q) {
        if (length == 0 || length > FileIds.MAX_LENGTH) revert BadLength(length, uint64(FileIds.MAX_LENGTH));
        if (periods == 0 || periods > MAX_PERIODS) revert BadPeriods(periods, MAX_PERIODS);
        q.id = FileIds.id(length, root);
        if (holds[q.id][owner].state != State.None) revert HoldExists(owner, q.id);
        uint256 chunks = FileIds.chunks(length);
        Limits memory l = _limits();
        q.paidSeconds = uint64(periods * PERIOD);
        q.rent = _rent(length, q.paidSeconds);
        q.deposit = l.depositBase + chunks * l.depositPerChunk;
        q.units = _units(length, periods);
        File storage f = files[q.id];
        q.alreadyHeld = f.holders != 0 && f.received == _all(chunks);
        q.capacityOk = f.holders != 0 || usedBytes + _billed(length) <= l.maxBytes;
    }

    /// @inheritdoc IFileStorage
    function request(bytes32 requestId, uint64 length, bytes32 root, uint32 periods, bool autoRenew)
        external
        payable
        returns (bytes32 id)
    {
        if (!_first(msg.sender, requestId, keccak256(msg.data))) return FileIds.id(length, root);
        return _request(Request(msg.sender, requestId, length, root, periods, autoRenew, 0, 0));
    }

    /// @inheritdoc IFileStorage
    function requestWith(bytes32 allowanceId, bytes32 requestId, uint64 length, bytes32 root, bool autoRenew)
        external
        returns (bytes32 id)
    {
        id = FileIds.id(length, root);
        if (allowanceId == 0) revert NoAllowance(msg.sender, id);
        if (!_first(msg.sender, requestId, keccak256(msg.data))) return id;
        return _request(Request(msg.sender, requestId, length, root, 1, autoRenew, allowanceId, 0));
    }

    /// @inheritdoc IFileStorage
    function requestFor(Request calldata r, bytes calldata signature) external payable returns (bytes32 id) {
        bytes32 digest = _digest(keccak256(abi.encode(REQUEST_TYPE, r)));
        if (!_first(r.owner, r.requestId, digest)) return FileIds.id(r.length, r.root);
        _checkSigned(r.owner, digest, r.deadline, signature);
        return _request(r);
    }

    /// @dev Opens the hold and takes the payment, from the caller or from the allowance.
    function _request(Request memory r) private returns (bytes32 id) {
        if (_now() < lastPause.until) revert Paused(lastPause.until);
        bool allowed = r.allowanceId != 0;
        if (allowed && r.periods != 1) revert BadPeriods(r.periods, 1);
        Quote memory q = quote(r.owner, r.length, r.root, r.periods);
        id = q.id;
        uint64 billed = uint64(_billed(r.length));
        if (!q.capacityOk) {
            uint64 max = _limits().maxBytes;
            revert CapacityFull(billed, max > usedBytes ? max - usedBytes : 0);
        }
        uint256 total = q.rent + q.deposit;
        if (msg.value != (allowed ? 0 : total)) revert WrongPayment(msg.value, allowed ? 0 : total);

        uint64 deadline = uint64(_now() + UPLOAD_TIME);
        uint64 mark = _pauseClock();
        File storage f = files[id];
        if (f.holders == 0) {
            f.slot = ++lastSlot;
            f.length = uint32(r.length);
            f.root = r.root;
            usedBytes += billed;
        }
        f.holders += 1;
        f.deadline = deadline;
        f.mark = mark;

        Hold storage h = holds[id][r.owner];
        h.state = State.Requested;
        h.autoRenew = r.autoRenew;
        h.deadline = deadline;
        h.mark = mark;
        h.due = int64(q.paidSeconds);
        h.rent = uint128(q.rent);
        h.deposit = uint96(q.deposit);
        emit Requested(r.owner, id, r.length, deadline, r.autoRenew);
        if (allowed) {
            h.allowance = r.allowanceId;
            emit AllowanceSet(r.owner, id, r.allowanceId);
            _draw(r.allowanceId, r.owner, id, q.units, total);
        } else {
            h.payer = msg.sender;
        }
    }

    /// @inheritdoc IFileStorage
    /// @dev Called from outside by an account without code, this is the outer call of a transaction to the proxy:
    /// what a chain's share of each block for uploads can recognize. An account with a delegation (EIP-7702) could
    /// otherwise send to itself and call from there.
    function put(bytes32 id, uint16 index, bytes calldata data, bytes32[] calldata proof) external {
        if (msg.sender != tx.origin || msg.sender.code.length != 0) revert DirectOnly();
        File storage f = files[id];
        uint256 length = f.length;
        if (length == 0) revert NotRequested(address(0), id);
        if (index >= FileIds.chunks(length)) revert WrongChunk(id, index);
        uint256 received = f.received;
        if (received >> index & 1 == 1) return;
        if (_now() < lastPause.until) revert Paused(lastPause.until);
        uint64 deadline = _deadline(f.deadline, f.mark);
        if (_now() >= deadline) revert UploadExpired(deadline);
        if (!FileIds.verify(length, f.root, index, data, proof)) revert WrongChunk(id, index);
        f.received = received | 1 << index;
        store.put(f.slot, index, data);
    }

    /// @inheritdoc IFileStorage
    function confirm(address owner, bytes32 id) external {
        Hold storage h = _hold(owner, id);
        if (h.state == State.Stored) return;
        uint64 deadline = _deadline(h.deadline, h.mark);
        if (_now() >= deadline) revert UploadExpired(deadline);
        File storage f = files[id];
        uint256 missing = _all(FileIds.chunks(f.length)) & ~f.received;
        if (missing != 0) revert ChunksMissing(missing);
        h.state = State.Stored;
        h.storedAt = _now();
        earned += h.rent;
        h.rent = 0;
        confirmed += 1;
        if (h.autoRenew) {
            Account storage a = _settle(owner);
            h.due += int64(a.dry);
            a.renewing += uint64(_billed(f.length));
            _budgetChanged(owner);
        } else {
            h.due += int64(_now());
        }
        (uint64 endsAt,) = _end(owner, h);
        emit Stored(owner, id, endsAt);
    }

    // -------------------------------------------------------------- paying

    /// @inheritdoc IFileStorage
    function fund(bytes32 requestId, address owner) external payable {
        if (!_first(msg.sender, requestId, keccak256(msg.data))) return;
        _settle(owner).balance += uint128(msg.value);
        _budgetChanged(owner);
    }

    /// @inheritdoc IFileStorage
    function withdraw(bytes32 requestId, uint256 amount) external {
        if (_first(msg.sender, requestId, keccak256(msg.data))) _withdraw(msg.sender, amount);
    }

    /// @inheritdoc IFileStorage
    function renew(bytes32 requestId, address owner, bytes32 id, uint32 periods) external payable {
        if (!_first(msg.sender, requestId, keccak256(msg.data))) return;
        uint256 rent = _extend(owner, id, periods, msg.sender);
        if (msg.value != rent) revert WrongPayment(msg.value, rent);
    }

    /// @inheritdoc IFileStorage
    function setAutoRenew(bytes32 id, bool on) external {
        _setAutoRenew(msg.sender, id, on);
    }

    /// @inheritdoc IFileStorage
    function setAllowance(bytes32 id, bytes32 allowanceId) external {
        _setAllowance(msg.sender, id, allowanceId);
    }

    /// @inheritdoc IFileStorage
    /// @dev The ledger charges a repeated `draw` again. Here a repeat finds at least 23 days left, and is refused.
    function renewWith(address owner, bytes32 id) external {
        Hold storage h = _stored(owner, id);
        (uint64 endsAt,) = _end(owner, h);
        if (_now() + WARNING < endsAt || _now() >= endsAt + GRACE) revert NotEnding(endsAt);
        uint256 rent = _extend(owner, id, 1, address(ledger));
        _draw(h.allowance, owner, id, _units(files[id].length, 1), rent);
    }

    /// @inheritdoc IFileStorage
    function act(Action calldata a, bytes calldata signature) external {
        bytes32 digest = _digest(keccak256(abi.encode(ACTION_TYPE, a)));
        if (!_first(a.owner, a.requestId, digest)) return;
        _checkSigned(a.owner, digest, a.deadline, signature);
        if (a.act == Act.SetAutoRenew) _setAutoRenew(a.owner, a.id, a.value != 0);
        else if (a.act == Act.SetAllowance) _setAllowance(a.owner, a.id, bytes32(a.value));
        else if (a.act == Act.Remove) _remove(a.owner, a.id);
        else _withdraw(a.owner, a.value);
    }

    // -------------------------------------------------------------- ending

    /// @inheritdoc IFileStorage
    function remove(bytes32 id) external {
        _remove(msg.sender, id);
    }

    /// @inheritdoc IFileStorage
    function warn(address owner, bytes32 id) external {
        Hold storage h = _stored(owner, id);
        (uint64 endsAt,) = _end(owner, h);
        if (_now() >= endsAt || _now() + WARNING < endsAt) revert NotEnding(endsAt);
        if (h.warned == endsAt) return;
        h.warned = endsAt;
        emit EndingSoon(owner, id, endsAt);
    }

    /// @inheritdoc IFileStorage
    function release(address owner, bytes32 id) external {
        Hold storage h = _hold(owner, id);
        uint256 from;
        if (h.state == State.Requested) {
            from = _deadline(h.deadline, h.mark);
        } else {
            (uint64 endsAt,) = _end(owner, h);
            from = endsAt + GRACE;
        }
        if (_now() < from) revert NotReleasable(from > NEVER ? uint64(NEVER) : uint64(from));
        _release(owner, id);
    }

    // ------------------------------------------------------------- reading

    /// @inheritdoc IFileStorage
    function status(address owner, bytes32 id) external view returns (Status memory s) {
        File storage f = files[id];
        s.length = f.length;
        s.chunks = uint16(FileIds.chunks(f.length));
        s.received = f.received;
        Hold storage h = holds[id][owner];
        s.state = h.state;
        s.autoRenew = h.autoRenew;
        s.allowance = h.allowance;
        s.storedAt = h.storedAt;
        if (s.state == State.Requested) {
            s.endsAt = _deadline(h.deadline, h.mark);
        } else if (s.state == State.Stored) {
            (s.endsAt,) = _end(owner, h);
            if (_now() >= s.endsAt) s.state = State.Ended;
        }
    }

    /// @inheritdoc IFileStorage
    function read(bytes32 id, uint16 index) external view returns (bytes memory) {
        File storage f = files[id];
        if (index > 255 || f.received >> index & 1 == 0) revert NotHeld(id, index);
        return store.get(f.slot, index);
    }

    /// @inheritdoc IFileStorage
    function budgetOf(address owner) external view returns (Budget memory) {
        (Account memory a,) = _settled(owner);
        return Budget(a.balance, a.renewing, uint64(_emptyAt(a)));
    }

    /// @inheritdoc IFileStorage
    function price() external view returns (uint256 weiPerByteSecond, uint256 next, uint64 nextFrom) {
        Price memory last = prices[prices.length - 1];
        if (last.from > _now()) (next, nextFrom) = (last.weiPerByteSecond, last.from);
        weiPerByteSecond = prices[_priceAt(_now())].weiPerByteSecond;
    }

    /// @inheritdoc IFileStorage
    function capacity() external view returns (uint64, uint64) {
        return (usedBytes, _limits().maxBytes);
    }

    /// @inheritdoc IFileStorage
    function uses() external view returns (uint256) {
        return confirmed;
    }

    // --------------------------------------------------------------- admin

    /// @inheritdoc IFileStorageAdmin
    /// @dev The distance between prices bounds the work of settling an account nobody touched for years.
    function setPrice(uint256 weiPerByteSecond) external onlyAdmin {
        Price memory last = prices[prices.length - 1];
        if (last.from > _now()) revert PricePending(last.from);
        _checkPrice(weiPerByteSecond);
        uint256 from = last.from + NOTICE;
        uint256 earliest = weiPerByteSecond > last.weiPerByteSecond ? _now() + NOTICE : _now();
        if (from < earliest) from = earliest;
        prices.push(Price(uint64(from), uint64(weiPerByteSecond)));
        emit PriceScheduled(weiPerByteSecond, uint64(from));
    }

    /// @inheritdoc IFileStorageAdmin
    function cancelPrice() external onlyAdmin {
        if (prices[prices.length - 1].from <= _now()) revert NoPricePending();
        prices.pop();
        emit PriceCancelled();
    }

    /// @inheritdoc IFileStorageAdmin
    function setLimits(uint64 maxBytes, uint64 depositBase, uint64 depositPerChunk) external onlyAdmin {
        Limits memory current = _limits();
        Limits memory l = Limits(_now(), maxBytes, depositBase, depositPerChunk);
        if (
            maxBytes > current.maxBytes || depositBase > current.depositBase
                || depositPerChunk > current.depositPerChunk
        ) {
            l.from += uint64(NOTICE);
            limits = current;
            nextLimits = l;
        } else {
            limits = l;
            delete nextLimits;
        }
        emit LimitsScheduled(maxBytes, depositBase, depositPerChunk, l.from);
    }

    /// @inheritdoc IFileStorageAdmin
    function setBeneficiary(address beneficiary_) external onlyAdmin {
        _setBeneficiary(beneficiary_);
    }

    /// @inheritdoc IFileStorageAdmin
    function setGuardian(address guardian_) external onlyAdmin {
        guardian = guardian_;
        emit GuardianChanged(guardian_);
    }

    /// @inheritdoc IFileStorageAdmin
    function pause(uint64 duration) external {
        _onlyGuards();
        if (duration == 0 || duration > MAX_PAUSE) revert BadSetting();
        Pause memory p = lastPause;
        uint256 allowedAt = p.until + PAUSE_GAP;
        if (_now() < allowedAt) revert PauseTooSoon(uint64(allowedAt));
        lastPause = Pause(_now(), _now() + duration, p.before + p.until - p.from);
        emit PauseSet(_now() + duration);
    }

    /// @inheritdoc IFileStorageAdmin
    function unpause() external {
        _onlyGuards();
        if (_now() < lastPause.until) {
            lastPause.until = _now();
            emit PauseSet(_now());
        }
    }

    /// @inheritdoc IFileStorageAdmin
    function collect() external returns (uint256 amount) {
        amount = earned;
        earned = 0;
        emit Collected(beneficiary, amount);
        _send(beneficiary, amount);
    }

    /// @inheritdoc IFileStorageAdmin
    function settings() external view returns (Limits memory, Limits memory next, uint256, address, address) {
        if (nextLimits.from > _now()) next = nextLimits;
        return (_limits(), next, earned, beneficiary, guardian);
    }

    // ---------------------------------------------------------- time, money

    function _now() private view returns (uint64) {
        return uint64(block.timestamp);
    }

    /// @dev Seconds in which uploads were paused, so far.
    function _pauseClock() private view returns (uint64) {
        Pause memory p = lastPause;
        uint64 end = p.until < _now() ? p.until : _now();
        return p.before + end - p.from;
    }

    /// @dev A deadline moved by the pauses since it was set.
    function _deadline(uint64 deadline, uint64 mark) private view returns (uint64) {
        return deadline + _pauseClock() - mark;
    }

    function _billed(uint256 length) private pure returns (uint256) {
        return (length + BLOCK - 1) / BLOCK * BLOCK;
    }

    function _units(uint256 length, uint256 periods) private pure returns (uint128) {
        return uint128(_billed(length) / BLOCK * (PERIOD / 1 days) * periods);
    }

    function _rent(uint256 length, uint256 time) private view returns (uint256) {
        return _billed(length) * prices[_priceAt(_now())].weiPerByteSecond * time;
    }

    /// @dev The price in force at `time`, searched from the latest.
    function _priceAt(uint256 time) private view returns (uint256 i) {
        i = prices.length - 1;
        while (prices[i].from > time) i--;
    }

    /// @dev The account of `owner` as of now, and what its budget has paid since it was last settled. When the
    /// budget cannot pay for another second it is empty, and what is left of it is spent.
    function _settled(address owner) private view returns (Account memory a, uint256 spent) {
        a = accounts[owner];
        uint256 at = a.at;
        a.at = _now();
        if (a.renewing == 0) return (a, 0);
        uint256 balance = a.balance;
        for (uint256 i = _priceAt(at); at < _now(); i++) {
            uint256 end = _now();
            if (i + 1 < prices.length && prices[i + 1].from < end) end = prices[i + 1].from;
            uint256 rate = uint256(a.renewing) * prices[i].weiPerByteSecond;
            if (rate * (end - at) > balance) {
                a.dry += uint64(_now() - at - balance / rate);
                balance = 0;
                break;
            }
            balance -= rate * (end - at);
            at = end;
        }
        spent = a.balance - balance;
        a.balance = uint128(balance);
    }

    function _settle(address owner) private returns (Account storage a) {
        (Account memory settled, uint256 spent) = _settled(owner);
        a = accounts[owner];
        a.balance = settled.balance;
        a.at = settled.at;
        a.dry = settled.dry;
        earned += spent;
    }

    /// @dev When the budget of `a`, settled now, runs out at the prices known.
    function _emptyAt(Account memory a) private view returns (uint256 at) {
        if (a.renewing == 0) return NEVER;
        at = _now();
        uint256 balance = a.balance;
        for (uint256 i = _priceAt(at); i < prices.length; i++) {
            uint256 end = i + 1 < prices.length ? prices[i + 1].from : NEVER;
            uint256 rate = uint256(a.renewing) * prices[i].weiPerByteSecond;
            if (rate * (end - at) > balance) return at + balance / rate;
            balance -= rate * (end - at);
            at = end;
        }
    }

    /// @dev The end of a stored hold, and the paid seconds left: negative once they are used up, by as much as the
    /// hold has gone unpaid since. Whatever is paid later moves the end by just the seconds it buys, so nobody gets
    /// the days of grace twice.
    function _end(address owner, Hold storage h) private view returns (uint64, int256 left) {
        uint256 clock = _now();
        uint256 from = clock;
        if (h.autoRenew) {
            (Account memory a,) = _settled(owner);
            clock = a.dry;
            from = _emptyAt(a);
        }
        left = int256(h.due) - int256(clock);
        int256 end = int256(from) + left;
        if (from == NEVER || end > int256(NEVER)) return (uint64(NEVER), left);
        return (uint64(uint256(end)), left);
    }

    function _budgetChanged(address owner) private {
        Account memory a = accounts[owner];
        emit BudgetChanged(owner, a.balance, uint64(_emptyAt(a)));
    }

    // --------------------------------------------------------------- holds

    function _hold(address owner, bytes32 id) private view returns (Hold storage h) {
        h = holds[id][owner];
        if (h.state == State.None) revert NotRequested(owner, id);
    }

    function _stored(address owner, bytes32 id) private view returns (Hold storage h) {
        h = holds[id][owner];
        if (h.state != State.Stored) revert NotStored(owner, id);
    }

    /// @dev Adds `periods` to a stored hold and returns the rent for them, which the caller takes.
    function _extend(address owner, bytes32 id, uint32 periods, address payer) private returns (uint256 rent) {
        Hold storage h = _stored(owner, id);
        (uint64 endsAt, int256 left) = _end(owner, h);
        uint256 most = (MAX_PAID - (left > 0 ? uint256(left) : 0)) / PERIOD;
        if (periods == 0 || periods > most) revert BadPeriods(periods, uint32(most));
        uint256 time = periods * PERIOD;
        if (endsAt + time <= _now()) revert StillEnded(uint64(endsAt + time));
        h.due += int64(uint64(time));
        rent = _rent(files[id].length, time);
        earned += rent;
        emit Renewed(owner, id, payer, uint64(time));
    }

    function _setAutoRenew(address owner, bytes32 id, bool on) private {
        Hold storage h = _hold(owner, id);
        if (h.autoRenew == on) return;
        if (h.state == State.Stored) {
            Account storage a = _settle(owner);
            uint64 billed = uint64(_billed(files[id].length));
            // The time left stays, on the other clock.
            int64 ahead = int64(_now()) - int64(a.dry);
            if (on) {
                h.due -= ahead;
                a.renewing += billed;
            } else {
                h.due += ahead;
                a.renewing -= billed;
            }
            _budgetChanged(owner);
        }
        h.autoRenew = on;
        emit AutoRenewSet(owner, id, on);
    }

    function _setAllowance(address owner, bytes32 id, bytes32 allowanceId) private {
        _hold(owner, id).allowance = allowanceId;
        emit AllowanceSet(owner, id, allowanceId);
    }

    function _remove(address owner, bytes32 id) private {
        _hold(owner, id);
        emit Removed(owner, id);
        _release(owner, id);
    }

    /// @dev Clears a hold, with the bytes if it is the last, and pays the deposit to the caller.
    function _release(address owner, bytes32 id) private {
        Hold memory h = holds[id][owner];
        delete holds[id][owner];
        File memory f = files[id];
        uint64 billed = uint64(_billed(f.length));
        if (h.state == State.Requested) {
            // A tenth pays for the space it kept from others.
            uint256 back = h.payer == address(0) ? 0 : uint256(h.rent) * 9 / 10;
            earned += h.rent - back;
            if (back != 0) {
                _settle(h.payer).balance += uint128(back);
                _budgetChanged(h.payer);
            }
        } else if (h.autoRenew) {
            _settle(owner).renewing -= billed;
            _budgetChanged(owner);
        }
        bool last = f.holders == 1;
        emit Released(owner, id, last);
        if (last) {
            delete files[id];
            usedBytes -= billed;
            if (f.received != 0) store.drop(f.slot, uint16(FileIds.chunks(f.length)));
        } else {
            files[id].holders = f.holders - 1;
        }
        _send(msg.sender, h.deposit);
    }

    /// @dev Bits 0 to `chunks` - 1.
    function _all(uint256 chunks) private pure returns (uint256) {
        return type(uint256).max >> (256 - chunks);
    }

    // ------------------------------------------------------------- payment

    function _withdraw(address owner, uint256 amount) private {
        Account storage a = _settle(owner);
        if (amount > a.balance) revert NotEnough(a.balance, amount);
        a.balance -= uint128(amount);
        _budgetChanged(owner);
        _send(owner, amount);
    }

    /// @dev Takes `cost` from an allowance of `owner`: charged in the ledger and collected from it at once.
    function _draw(bytes32 allowanceId, address owner, bytes32 id, uint128 units, uint256 cost) private {
        if (allowanceId == 0 || address(ledger) == address(0)) revert NoAllowance(owner, id);
        uint256 before = address(this).balance;
        ledger.draw(allowanceId, owner, "storage", units, uint128(cost), id);
        drawing = true;
        ledger.collect(cost, address(this));
        drawing = false;
        uint256 got = address(this).balance - before;
        if (got != cost) revert WrongPayment(got, cost);
    }

    function _send(address to, uint256 amount) private {
        if (amount == 0) return;
        bool ok;
        assembly ("memory-safe") {
            ok := call(gas(), to, amount, 0, 0, 0, 0)
        }
        if (!ok) revert SendFailed(to);
    }

    // ------------------------------------------------- requests, signatures

    /// @dev Whether `account` uses `requestId` for the first time. The same request again gives back the value.
    function _first(address account, bytes32 requestId, bytes32 what) private returns (bool) {
        bytes32 used = done[account][requestId];
        if (used == 0) {
            done[account][requestId] = what;
            return true;
        }
        if (used != what) revert RequestIdReused(requestId);
        _send(msg.sender, msg.value);
        return false;
    }

    function _digest(bytes32 structHash) private view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPE, keccak256("FileStorage"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    /// @dev Accepts the key of `owner`, or else what the owner's code accepts (ERC-1271). The key goes first: an
    /// account with a delegation (EIP-7702) has both.
    function _checkSigned(address owner, bytes32 digest, uint64 deadline, bytes calldata signature) private view {
        if (_now() > deadline) revert SignatureExpired(deadline);
        if (signature.length == 65) {
            bytes32 r = bytes32(signature[:32]);
            bytes32 s = bytes32(signature[32:64]);
            if (uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
                address signer = ecrecover(digest, uint8(signature[64]), r, s);
                if (signer != address(0) && signer == owner) return;
            }
        }
        // isValidSignature(bytes32,bytes), which returns its own selector.
        bytes memory data = abi.encodeWithSelector(0x1626ba7e, digest, signature);
        bool valid;
        assembly ("memory-safe") {
            valid := staticcall(SIGNATURE_GAS, owner, add(data, 32), mload(data), 0, 32)
            valid := and(valid, and(gt(returndatasize(), 31), eq(mload(0), shl(224, 0x1626ba7e))))
        }
        if (!valid) revert BadSignature();
    }

    // ------------------------------------------------------------ settings

    function _admin() private view returns (address admin) {
        assembly ("memory-safe") {
            admin := sload(ADMIN_SLOT)
        }
    }

    function _onlyGuards() private view {
        if (msg.sender != guardian && msg.sender != _admin()) revert NotAdmin();
    }

    function _limits() private view returns (Limits memory) {
        return nextLimits.from != 0 && nextLimits.from <= _now() ? nextLimits : limits;
    }

    /// @dev Never 0: a budget that costs nothing would not be empty, and an end foretold could then move by itself.
    function _checkPrice(uint256 weiPerByteSecond) private pure {
        if (weiPerByteSecond == 0 || weiPerByteSecond > type(uint64).max) revert BadSetting();
    }

    function _setBeneficiary(address beneficiary_) private {
        if (beneficiary_ == address(0)) revert BadSetting();
        beneficiary = beneficiary_;
        emit BeneficiaryChanged(beneficiary_);
    }
}
