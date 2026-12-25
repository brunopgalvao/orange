//! State transition: validation, block building, execution, queries.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use orange_abi::chain::consensus::{MAX_EVIDENCE, signing_preimage};
use orange_abi::chain::{
    Account, BLOCK_GAS_LIMIT, BlockHeader, CallRequest, CallResult, Evidence, Participation,
    Receipt, SNAPSHOT_INTERVAL, SnapshotRecord, StorageQuery, call_status, keys, query, reason,
};
use orange_abi::codec::Seq;
use orange_abi::trace::{self, TraceBlockRequest, TraceCallRequest, TraceConfig, TxTrace};
use orange_abi::types::{
    Address, Ahead, Block, BuildArgs, ExecuteArgs, ExecuteResult, ExecuteSummary, FinalizeArgs,
    Hash, QueryArgs, QueryResult, ValidateArgs, ValidateResult,
};
use orange_abi::{Decode, Encode};
use orange_eth::{MAX_TX_GAS, header, mpt};

use crate::bulk::{self, Share};
use crate::evm::{self, BlockFields, Message};
use crate::trace::Tracing;
use crate::tx::{self, Signed, decode_signed};
use crate::{fees, state};

/// The checks that do not depend on the sender's account, under the base
/// fee of the block the transaction would run in (spec 23 §3).
fn well_formed(s: &Signed, base_fee: u64) -> Result<(), u32> {
    let tx = &s.tx;
    if tx.gas_limit > MAX_TX_GAS || tx.gas_limit > BLOCK_GAS_LIMIT {
        return Err(reason::GAS_LIMIT_TOO_HIGH);
    }
    if !tx.initcode_ok() {
        return Err(reason::INITCODE_TOO_LARGE);
    }
    if tx.gas_limit < tx.min_gas_limit() {
        return Err(reason::GAS_TOO_LOW);
    }
    if tx.priority_fee.is_some_and(|tip| tip > tx.gas_price) {
        return Err(reason::TIP_ABOVE_FEE_CAP);
    }
    if tx.effective_gas_price(u128::from(base_fee)).is_none() {
        return Err(reason::FEE_TOO_LOW);
    }
    Ok(())
}

/// The checks against the sender's account: it may send (it has no code, or
/// only a delegation designator: EIP-3607, EIP-7702), the nonce is its next
/// one and still usable (EIP-2681), and it can pay the worst case. With
/// `well_formed` these are the checks revm makes before it runs a transaction,
/// so one that validates against a state also runs on it.
fn admissible(s: &Signed, account: &Account) -> Result<(), u32> {
    if account.code_hash != [0; 32] && !evm::is_delegation(&evm::code_of(account)) {
        return Err(reason::SENDER_NOT_EOA);
    }
    if s.tx.nonce != account.nonce || account.nonce == u64::MAX {
        return Err(reason::BAD_NONCE);
    }
    match s.tx.max_cost() {
        Some(cost) if cost <= account.balance => Ok(()),
        _ => Err(reason::INSUFFICIENT_FUNDS),
    }
}

/// Whether the chain lets the sender of `s` send it (spec 20 §2.6): the
/// admission contract, if genesis named one, holds a non-zero word for the
/// sender in the mapping at its slot 0. Transactions to the governance
/// address are left to governance, which has its own rules for who may act
/// and is how a chain repairs a list that locked everyone out.
fn approved(s: &Signed) -> Result<(), u32> {
    let contract = state::params().admission;
    if contract == [0; 20] || s.tx.to == Some(orange_upgrade::UPGRADE_ADDRESS) {
        return Ok(());
    }
    let mut entry = [0u8; 64];
    entry[12..32].copy_from_slice(&s.from);
    if evm::storage(&contract, &state::keccak256(&entry)) == [0; 32] {
        return Err(reason::SENDER_NOT_APPROVED);
    }
    Ok(())
}

fn check(raw: &[u8], base_fee: u64) -> Result<Signed, u32> {
    let s = decode_signed(raw, state::chain_id())?;
    well_formed(&s, base_fee)?;
    approved(&s)?;
    crate::governance::admit(&s)?;
    crate::staking::admit(&s)?;
    crate::outbox::admit(&s)?;
    crate::bridge::admit(&s)?;
    Ok(s)
}

/// The sender's account as it will be once the transactions a mempool holds
/// ahead of this one have run (spec 06 §5.1): `ahead.nonces` more and
/// `ahead.reserved` less. A nonce past the end of the range has no next
/// transaction; a balance below the reserve pays for nothing.
fn ahead_of(account: Account, ahead: &Ahead) -> Result<Account, u32> {
    let nonce = account
        .nonce
        .checked_add(ahead.nonces)
        .ok_or(reason::BAD_NONCE)?;
    let balance = account
        .balance
        .checked_sub(ahead.reserved)
        .ok_or(reason::INSUFFICIENT_FUNDS)?;
    Ok(Account {
        nonce,
        balance,
        ..account
    })
}

/// `kernel_stf_validate_tx`: the transaction validates against the sender's
/// account with what the mempool holds ahead of it already run. Only
/// admission depends on `ahead`; block building and execution check every
/// transaction against the state as it is, so a mempool that reports it
/// wrongly can delay its own transactions but never make a block invalid.
pub fn validate(args: &ValidateArgs) -> ValidateResult {
    let base_fee = fees::next_base_fee();
    match check(&args.tx, base_fee)
        .and_then(|s| admissible(&s, &ahead_of(state::account(&s.from), &args.ahead)?).map(|()| s))
    {
        Ok(s) => {
            // The priority is the tip the transaction pays over the base fee.
            let price = s.tx.effective_gas_price(u128::from(base_fee)).unwrap_or(0);
            ValidateResult::Valid {
                priority: u64::try_from(price - u128::from(base_fee)).unwrap_or(u64::MAX),
                reserved_fee: u64::try_from(s.tx.max_cost().unwrap_or(u128::MAX))
                    .unwrap_or(u64::MAX),
            }
        }
        Err(reason) => ValidateResult::Invalid { reason },
    }
}

/// Selects candidates that validate in sequence and fit the block gas limit
/// and, those of the bulk lane, its share.
pub fn build(args: &BuildArgs) -> Block {
    let max = usize::try_from(args.limits.max_txs).unwrap_or(usize::MAX);
    let mut accounts: BTreeMap<Address, Account> = BTreeMap::new();
    let mut selected = Vec::new();
    let mut gas = 0u64;
    let mut share = Share::whole();
    let base_fee = fees::next_base_fee();
    for raw in &args.candidates.0 {
        if selected.len() >= max {
            break;
        }
        let Ok(s) = check(raw, base_fee) else {
            continue;
        };
        if gas + s.tx.gas_limit > BLOCK_GAS_LIMIT {
            continue;
        }
        let Some(used) = share.asks(&s, raw.len()) else {
            continue;
        };
        let account = accounts
            .entry(s.from)
            .or_insert_with(|| state::account(&s.from));
        if admissible(&s, account).is_err() {
            continue;
        }
        account.nonce += 1;
        account.balance -= s.tx.max_cost().unwrap_or(0);
        gas += s.tx.gas_limit;
        share.ran(used);
        selected.push(raw.clone());
    }
    let header = BlockHeader {
        height: args.context.height,
        parent_hash: args.context.parent_hash,
        timestamp_ms: args.context.timestamp_ms,
        ..BlockHeader::default()
    };
    Block {
        header: header.to_bytes(),
        txs: Seq(selected),
        participation: Vec::new(),
    }
}

/// Whether both messages of `evidence` are signed by the validator it names
/// in `validators`, the set of the epoch of its view.
fn verified(evidence: &Evidence, validators: &[Hash], chain_id: u64) -> bool {
    let Some(id) = validators.get(evidence.validator as usize) else {
        return false;
    };
    evidence.well_formed()
        && [&evidence.first, &evidence.second].iter().all(|m| {
            let msg = state::keccak256(&signing_preimage(
                evidence.kind,
                chain_id,
                evidence.view,
                &m.hash,
            ));
            tx::recover_pubkey(&msg, &m.signature.0)
                .is_some_and(|pubkey| state::keccak256(&pubkey) == *id)
        })
}

/// Records the equivocation evidence a block carries (spec 08 §9): at most
/// `MAX_EVIDENCE` records, each kept only if both signatures verify and the
/// offence is new, and the DKG envelopes it carries (spec 15 §6.2). Nothing
/// here can make a block invalid.
fn record_participation(participation: &[u8], height: u64) {
    let Ok(participation) = Participation::from_bytes(participation) else {
        return;
    };
    let chain_id = state::chain_id();
    for evidence in participation.evidence.0.iter().take(MAX_EVIDENCE) {
        // The slashing hook: the offender's stake is cut in the same state
        // transition that records the offence, once per offence.
        if verified(
            evidence,
            &crate::staking::evidence_set(evidence.view),
            chain_id,
        ) && state::put_evidence(evidence)
        {
            crate::staking::slash(evidence);
        }
    }
    crate::staking::record_dkg(&participation.dkg.0, height);
}

fn failed(height: u64, index: u32, cumulative: u64) -> Receipt {
    Receipt {
        status: 0,
        height,
        index,
        cumulative_gas_used: cumulative,
        ..Receipt::default()
    }
}

/// Whether the transaction with this hash has run. Every transaction that runs
/// uses at least the 21 000 base gas; the failed receipt of one that could not
/// run records none.
pub fn has_run(tx_hash: &Hash) -> bool {
    state::receipt(tx_hash).is_some_and(|r| r.gas_used > 0)
}

/// Runs one transaction of `block` at `index`, after `cumulative` gas and
/// what is left of the bulk lane's `share`; `None` if it cannot run, in which
/// case nothing changed. With `trace`, the
/// transaction runs traced and its trace comes with the receipt.
fn run_tx(
    raw: &[u8],
    chain_id: u64,
    block: BlockFields,
    index: u32,
    cumulative: u64,
    share: &mut Share,
    trace: Option<Tracing>,
) -> Option<(Receipt, Option<TxTrace>)> {
    share.next();
    let s = decode_signed(raw, chain_id).ok()?;
    let used = share.asks(&s, raw.len())?;
    if well_formed(&s, block.base_fee).is_err()
        || approved(&s).is_err()
        || cumulative + s.tx.gas_limit > BLOCK_GAS_LIMIT
    {
        return None;
    }
    let message = Message {
        tx_type: s.tx.tx_type,
        caller: s.from,
        to: s.tx.to,
        value: s.tx.value,
        data: s.tx.input.clone(),
        gas_limit: s.tx.gas_limit,
        gas_price: s.tx.gas_price,
        priority_fee: s.tx.priority_fee,
        nonce: Some(s.tx.nonce),
        access_list: s.tx.access_list.clone(),
        authorization_list: s
            .tx
            .authorization_list
            .iter()
            .cloned()
            .zip(s.authorities.iter().copied())
            .collect(),
        trace,
    };
    let mut outcome = if crate::staking::is_staking(&s) {
        crate::staking::run(&s, block.number, message, block)
    } else {
        // Governance serves the governance and module addresses, and every
        // other message as a plain EVM transaction.
        crate::governance::run(&s, block.number, message, block)
    };
    if outcome.status == call_status::INVALID {
        return None;
    }
    share.ran(used);
    // The EVM credited the beneficiary the priority fee and nobody the base
    // fee; a treasury, if the parameters name one, gets the base fee now.
    fees::route_base_fee(block, outcome.gas_used);
    let mut trace = outcome.trace.take();
    if let Some(trace) = &mut trace {
        crate::trace::settle(trace, s.tx.gas_limit, outcome.gas_used);
    }
    let receipt = Receipt {
        status: u8::from(outcome.status == call_status::SUCCESS),
        gas_used: outcome.gas_used,
        from: s.from,
        to: s.tx.to.unwrap_or([0; 20]),
        value: s.tx.value,
        height: block.number,
        index,
        cumulative_gas_used: cumulative + outcome.gas_used,
        contract: outcome.contract,
        logs: Seq(outcome.logs),
        tx_type: s.tx.tx_type,
        effective_gas_price: s
            .tx
            .effective_gas_price(u128::from(block.base_fee))
            .unwrap_or(0),
    };
    Some((receipt, trace))
}

/// Blocks between snapshot records (spec 22 §6): the staking epoch, else the
/// feature-gate epoch, else [`SNAPSHOT_INTERVAL`].
fn snapshot_interval() -> u64 {
    let p = state::params();
    [
        p.staking.epoch_blocks,
        p.upgrades.epoch_blocks,
        SNAPSHOT_INTERVAL,
    ]
    .into_iter()
    .find(|n| *n != 0)
    .unwrap_or(SNAPSHOT_INTERVAL)
}

/// Writes the snapshot record of the epoch that ended with the block before
/// `height`, when `height` opens an epoch (spec 22 §6): the state commitment
/// of the state as it stands now, which is the whole state after that block,
/// its bookkeeping included, under `snap/` + epoch.
fn record_snapshot(height: u64) {
    let interval = snapshot_interval();
    if height < 2 || (height - 1) % interval != 0 {
        return;
    }
    let epoch = (height - 1) / interval - 1;
    let record = SnapshotRecord {
        height: height - 1,
        state_root: state::commit(),
    };
    state::set(
        &[keys::SNAPSHOT, &epoch.to_be_bytes()[..]].concat(),
        &record,
    );
    state::set(keys::SNAPSHOT_LATEST, &epoch);
}

/// The snapshot record of `epoch`, or of the latest completed one.
fn snapshot(params: &[u8]) -> QueryResult {
    let epoch = if params.is_empty() {
        match state::get::<u64>(keys::SNAPSHOT_LATEST) {
            Some(epoch) => epoch,
            None => return found::<SnapshotRecord>(None),
        }
    } else {
        match u64::from_bytes(params) {
            Ok(epoch) => epoch,
            Err(_) => return bad_params(),
        }
    };
    found(state::get::<SnapshotRecord>(
        &[keys::SNAPSHOT, &epoch.to_be_bytes()[..]].concat(),
    ))
}

/// `kernel_stf_execute_block`: runs every transaction in order through the
/// EVM, writing a receipt for each, then the header with the state commitment.
///
/// A transaction that cannot run (it should not have been included) changes
/// nothing. It gets a failed receipt, unless a receipt is already stored under
/// its hash: then an earlier inclusion ran, or could not run either, and this
/// block leaves it out, neither listing it nor touching that receipt. So a
/// transaction that ran keeps its receipt, in the one block that lists it.
pub fn execute(args: &ExecuteArgs) -> ExecuteResult {
    execute_with(args, None).unwrap_or_else(|| orange_guest::trap())
}

/// What a traced execution of a block asks for and gathers (spec 20 §9).
struct Traced {
    /// The tracer.
    config: TraceConfig,
    /// The one transaction to trace, after which execution stops; every
    /// transaction the block records when none.
    only: Option<Hash>,
    /// The traces, in block order.
    traces: Vec<TxTrace>,
}

/// [`execute`], or with `traced` the block executed again to trace its
/// transactions: the same steps in the same order, each transaction to trace
/// run with a tracer, stopping after the last one to trace, so before the
/// end of the block; `None` then.
fn execute_with(args: &ExecuteArgs, mut traced: Option<&mut Traced>) -> Option<ExecuteResult> {
    let chain_id = state::chain_id();
    let template =
        BlockHeader::from_bytes(&args.block.header).unwrap_or_else(|_| orange_guest::trap());
    let height = template.height;
    // The base fee follows from the parent's header and the treasury from the
    // parameters in force (spec 23 §3), both read before anything in this
    // block is written.
    let block = BlockFields {
        number: height,
        base: state::ancestor().base(),
        timestamp: template.timestamp_ms / 1000,
        base_fee: fees::next_base_fee(),
        beneficiary: fees::beneficiary(),
        treasury: fees::params().treasury,
    };
    record_snapshot(height);
    crate::precompiles::begin(crate::governance::gate_active(
        orange_upgrade::gate::PRECOMPILES,
        height,
    ));
    record_participation(&args.block.participation, height);
    crate::modules::begin_block(height, template.timestamp_ms);
    // The lane as the block before left it (spec 06 §5.2).
    let mut share = Share::whole();
    let mut receipts = Vec::new();
    let mut tx_hashes = Vec::new();
    let mut cumulative = 0u64;
    let mut listed = Vec::new();
    let mut envelopes = Vec::new();
    let mut logs_bloom = [0u8; 256];
    let mut log_offset = 0u32;
    for raw in &args.block.txs.0 {
        let index = receipts.len() as u32;
        let hash = state::keccak256(raw);
        let tracing = traced
            .as_ref()
            .filter(|t| t.only.is_none_or(|only| only == hash))
            .map(|t| Tracing {
                config: t.config.clone(),
                query: false,
                extra: [block.treasury]
                    .into_iter()
                    .filter(|a| *a != [0; 20])
                    .collect(),
                log_offset,
            });
        let traces = tracing.is_some();
        let ran = run_tx(raw, chain_id, block, index, cumulative, &mut share, tracing);
        let (receipt, trace) = match ran {
            Some(ran) => ran,
            None if state::has_receipt(&hash) => continue,
            None => (failed(height, index, cumulative), None),
        };
        if let Some(t) = traced.as_mut()
            && traces
        {
            t.traces.push(TxTrace {
                tx_hash: hash,
                ..trace.unwrap_or_default()
            });
            if t.only.is_some() {
                return None;
            }
        }
        cumulative = receipt.cumulative_gas_used;
        log_offset += receipt.logs.0.len() as u32;
        state::put_receipt(&hash, &receipt);
        state::put_transaction(&hash, raw);
        share.list(&hash);
        let bloom = header::receipt_bloom(&receipt, state::keccak256);
        header::accrue(&mut logs_bloom, &bloom);
        envelopes.push(header::receipt_envelope(&receipt, &bloom));
        listed.push(raw.clone());
        receipts.push(receipt.to_bytes());
        tx_hashes.push(hash);
    }
    if traced.is_some() {
        return None;
    }
    // Ethereum's tries over what the block records (spec 20 §3.2).
    let receipts_root = mpt::ordered_root(&envelopes, state::keccak256);
    let transactions_root = mpt::ordered_root(&listed, state::keccak256);
    crate::modules::end_block(height, template.timestamp_ms);
    let system_logs = crate::governance::end_block(height, block);
    // What the end of the block logged, in a receipt of no transaction after
    // the block's own, whose logs the header's bloom covers too (spec 20
    // §3.5, codex ADR 0058).
    let system = (!system_logs.is_empty()).then(|| Receipt {
        status: 1,
        to: orange_abi::governance::GOVERNANCE_ADDRESS,
        height,
        index: receipts.len() as u32,
        cumulative_gas_used: cumulative,
        logs: Seq(system_logs),
        ..Receipt::default()
    });
    if let Some(receipt) = &system {
        header::accrue(
            &mut logs_bloom,
            &header::receipt_bloom(receipt, state::keccak256),
        );
    }
    // What the vault collected joins the reward pool before an epoch end
    // distributes it (spec 15 §10.2).
    fees::sweep();
    crate::staking::end_block(height);
    share.end_block(height);
    let state_root = state::commit();
    let header = BlockHeader {
        height,
        parent_hash: state::last_hash(),
        timestamp_ms: template.timestamp_ms,
        state_root,
        receipts_root,
        tx_hashes: Seq(tx_hashes),
        gas_used: cumulative,
        transactions_root,
        logs_bloom: logs_bloom.to_vec(),
        gas_limit: BLOCK_GAS_LIMIT,
        base_fee: block.base_fee,
        beneficiary: block.beneficiary,
    };
    let block_hash = header::block_hash(&header, block.base, state::keccak256);
    state::put_block(&header, &block_hash);
    if let Some(receipt) = system {
        let hash = state::keccak256(&orange_abi::chain::system_receipt_preimage(&block_hash));
        state::put_receipt(&hash, &receipt);
    }
    Some(ExecuteResult {
        state_root,
        summary: ExecuteSummary {
            gas_used: cumulative,
            tx_count: receipts.len() as u32,
            receipts_root,
            logs_bloom: logs_bloom.to_vec(),
        },
        receipts: Seq(receipts),
    })
}

/// `query::TRACE_BLOCK`, over the state after the block before the one it
/// names: that block executed again from the body this node finalized, as
/// [`execute`] ran it (spec 20 §9). Nothing it writes outlives the query.
fn trace_block(request: TraceBlockRequest) -> QueryResult {
    if state::height().unwrap_or(0) + 1 != request.height {
        return bad_params();
    }
    let Some(block) = crate::driver::finalized_block(request.height) else {
        return found::<Seq<TxTrace>>(None);
    };
    let args = ExecuteArgs {
        block,
        context: orange_abi::types::ExecContext::default(),
    };
    let mut traced = Traced {
        config: request.config,
        only: request.tx,
        traces: Vec::new(),
    };
    let _ = execute_with(&args, Some(&mut traced));
    found(Some(Seq(traced.traces)))
}

/// The end of `kernel_init`: the genesis block (spec 20 §3.1). Its header
/// commits to the state everything before it in `kernel_init` wrote, the
/// chain id, the parameters, the validators and the allocations, through
/// the state root; it records no transactions, uses no gas, starts the base
/// fee at the floor the genesis parameters set (spec 23 §3) and names the
/// zero address as beneficiary, as no fee is paid at genesis. Its hash is
/// block 1's parent and, with the chain id, the chain's identity; its own
/// parent is the ancestor's block, or the zero hash without one.
pub fn genesis() {
    let ancestor = state::ancestor();
    let state_root = state::commit();
    let header = BlockHeader {
        height: 0,
        // The last block of the chain this one continues (spec 20 §3.7).
        parent_hash: ancestor.hash,
        // The genesis time the parameters set, zero without one (spec 20 §3.4).
        timestamp_ms: state::params().genesis_time_ms(),
        state_root,
        receipts_root: mpt::EMPTY_ROOT,
        tx_hashes: Seq(Vec::new()),
        gas_used: 0,
        transactions_root: mpt::EMPTY_ROOT,
        logs_bloom: alloc::vec![0; 256],
        gas_limit: BLOCK_GAS_LIMIT,
        base_fee: fees::params().min_base_fee,
        beneficiary: [0; 20],
    };
    let hash = header::block_hash(&header, ancestor.base(), state::keccak256);
    state::put_header(&header, &hash);
}

/// `kernel_stf_finalize_block`.
pub fn finalize(args: &FinalizeArgs) {
    state::set(orange_abi::chain::keys::FINALIZED, &args.height);
}

fn found<T: Encode>(v: Option<T>) -> QueryResult {
    found_bytes(v.map(|v| v.to_bytes()))
}

/// [`found`] of a value already encoded.
fn found_bytes(body: Option<Vec<u8>>) -> QueryResult {
    match body {
        Some(body) => QueryResult { status: 0, body },
        None => QueryResult {
            status: 1,
            body: Vec::new(),
        },
    }
}

fn bad_params() -> QueryResult {
    QueryResult {
        status: 2,
        body: Vec::new(),
    }
}

/// Runs a call against the head state without keeping its effects. The EVM
/// sees the head block (its Ethereum number, timestamp and base fee), as `eth_call`
/// at `latest` does, and the message pays nothing (spec 23 §3). A message
/// with an access list runs as an EIP-2930 transaction, the only way the EVM
/// charges and warms one, and one with an authorization list as an EIP-7702
/// transaction, each authority recovered as for a transaction.
fn call(request: CallRequest) -> CallResult {
    call_with(request, None).0
}

/// [`call`], traced with `config` when given (spec 20 §9). A traced call
/// keeps its changes until the query ends, so that the prestate can read
/// the state after it.
fn call_with(request: CallRequest, config: Option<TraceConfig>) -> (CallResult, Option<TxTrace>) {
    let height = state::height().unwrap_or(0);
    let timestamp = state::block_by_number(height).map_or(0, |h| h.timestamp_ms / 1000);
    let block = BlockFields {
        number: height,
        base: state::ancestor().base(),
        timestamp,
        base_fee: fees::head_base_fee(),
        beneficiary: fees::beneficiary(),
        treasury: [0; 20],
    };
    let gas = if request.gas == 0 {
        MAX_TX_GAS
    } else {
        request.gas.min(MAX_TX_GAS)
    };
    let access_list: Vec<orange_eth::AccessItem> = request
        .access_list
        .0
        .into_iter()
        .map(|item| orange_eth::AccessItem {
            address: item.address,
            keys: item.keys.0,
        })
        .collect();
    let authorization_list: Vec<_> = request
        .authorization_list
        .0
        .into_iter()
        .map(|a| orange_eth::Authorization {
            chain_id: a.chain_id,
            address: a.address,
            nonce: a.nonce,
            y_parity: a.y_parity,
            r: a.r,
            s: a.s,
        })
        .map(|a| {
            let authority = tx::authority(&a);
            (a, authority)
        })
        .collect();
    let tx_type = if authorization_list.is_empty() {
        u8::from(!access_list.is_empty())
    } else {
        orange_eth::SET_CODE_TX_TYPE
    };
    // A governance call's gas includes its surcharge (spec 13 §9.9), so that
    // an estimate is a gas limit admission takes.
    let surcharge = crate::governance::surcharge(request.to.as_ref(), &request.data);
    let message = Message {
        tx_type,
        caller: request.from,
        to: request.to,
        value: request.value,
        data: request.data,
        gas_limit: gas,
        gas_price: 0,
        priority_fee: None,
        nonce: None,
        access_list,
        authorization_list,
        trace: config.map(|config| Tracing {
            config,
            query: true,
            extra: Vec::new(),
            log_offset: 0,
        }),
    };
    let traced = message.trace.is_some();
    // The host serves the gates active for the next block (spec 13 §7.1).
    crate::precompiles::begin(crate::governance::gate_active(
        orange_upgrade::gate::PRECOMPILES,
        height + 1,
    ));
    let mut outcome = crate::native::run(message, block, traced);
    let gas_used = outcome.gas_used + surcharge;
    let mut trace = outcome.trace.take();
    if let Some(trace) = &mut trace {
        crate::trace::settle(trace, gas, gas_used);
    }
    (
        CallResult {
            status: outcome.status,
            gas_used,
            output: outcome.output,
        },
        trace,
    )
}

/// `kernel_query`.
pub fn query(args: &QueryArgs) -> QueryResult {
    let method = core::str::from_utf8(&args.method).unwrap_or("");
    match method {
        query::CHAIN_ID => found(Some(state::chain_id())),
        query::BLOCK_NUMBER => found(Some(state::height().unwrap_or(0))),
        query::FINALIZED => found(Some(
            state::get::<u64>(orange_abi::chain::keys::FINALIZED).unwrap_or(0),
        )),
        query::ACCOUNT => match Address::from_bytes(&args.params) {
            Ok(address) => found(Some(state::account(&address))),
            Err(_) => bad_params(),
        },
        query::BLOCK_BY_NUMBER => match u64::from_bytes(&args.params) {
            Ok(height) => found(state::block_by_number(height)),
            Err(_) => bad_params(),
        },
        query::BLOCK_BY_HASH => match Hash::from_bytes(&args.params) {
            Ok(hash) => found(state::block_by_hash(&hash)),
            Err(_) => bad_params(),
        },
        query::RECEIPT => match Hash::from_bytes(&args.params) {
            Ok(hash) => found_bytes(state::receipt_bytes(&hash)),
            Err(_) => bad_params(),
        },
        query::TRANSACTION => match Hash::from_bytes(&args.params) {
            Ok(hash) => found(state::transaction(&hash)),
            Err(_) => bad_params(),
        },
        query::CODE => match Address::from_bytes(&args.params) {
            Ok(address) => found(Some(evm::code(&address))),
            Err(_) => bad_params(),
        },
        query::STORAGE => match StorageQuery::from_bytes(&args.params) {
            Ok(q) => found(Some(evm::storage(&q.address, &q.slot))),
            Err(_) => bad_params(),
        },
        query::CALL => match CallRequest::from_bytes(&args.params) {
            Ok(request) => found(Some(call(request))),
            Err(_) => bad_params(),
        },
        trace::query::TRACE_BLOCK => match TraceBlockRequest::from_bytes(&args.params) {
            Ok(request) => trace_block(request),
            Err(_) => bad_params(),
        },
        trace::query::TRACE_CALL => match TraceCallRequest::from_bytes(&args.params) {
            Ok(request) => {
                let (result, trace) = call_with(request.call, Some(request.config));
                found(Some(TxTrace {
                    status: u8::from(result.status == call_status::SUCCESS),
                    ..trace.unwrap_or_default()
                }))
            }
            Err(_) => bad_params(),
        },
        query::EVIDENCE => match u64::from_bytes(&args.params) {
            Ok(first) => found(Some(Seq(state::evidence_from(first)))),
            Err(_) => bad_params(),
        },
        query::SNAPSHOT => snapshot(&args.params),
        orange_abi::bridge::query::FINALITY_PROOF => match u64::from_bytes(&args.params) {
            Ok(height) => found(crate::driver::finality_proof(height)),
            Err(_) => bad_params(),
        },
        orange_abi::bulk::query::BULK_LANE => found(bulk::lane()),
        orange_abi::fees::query::FEES => found(Some(fees::status())),
        _ => crate::staking::query(method, &args.params)
            .or_else(|| crate::rotation::query(method, &args.params))
            .or_else(|| crate::modules::query(method, &args.params))
            .unwrap_or_else(|| crate::governance::query(method, &args.params)),
    }
}
