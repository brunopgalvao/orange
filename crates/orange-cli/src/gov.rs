//! Governance in the `orange` command (spec 13 §9): the governance fields of a
//! genesis file, and `orange gov`, which prints the calldata of a governance
//! call so that any wallet or `cast send` can carry it to the governance
//! address.
//!
//! ```json
//! "governance": "0x<key>", "upgradeDelay": 20, "epochBlocks": 100,
//! "governanceMode": "key", "votingBlocks": 1000, "timelockBlocks": 500, "quorumBps": 5000,
//! "proposalDeposit": "1000000000000000000"
//! ```
//!
//! `governanceMode` is `key` (the default, for development chains: the
//! `governance` key acts alone) or `stake` (validators vote; the key is the
//! guardian). The other fields default to zero. The stake track needs
//! `votingBlocks` and `quorumBps` above zero (spec 13 §9.1): a genesis that
//! starts under it without them is refused here, and a chain that means to
//! switch to it later sets them, at genesis or with `set-params`, first.
//!
//! Every call prints the address to send it to, its calldata and the gas
//! limit it needs, the calldata's intrinsic gas plus the 50 000 gas
//! surcharge of every governance call, which `eth_estimateGas` also gives.
//!
//! ```sh
//! orange gov submit <target> <0x calldata>           # a proposal, or under the key an action executed at once
//! orange gov submit-call <target> <value wei> <gas> <0x calldata>  # a governed call to any account
//! orange gov vote <id> yes|no                         # a validator's or a delegator's vote
//! orange gov execute <id>                             # a passed proposal, after its timelock
//! orange gov veto <id>                                # the guardian
//! orange gov pause <target>                           # the guardian
//! orange gov reject <id>                             # withdraw a proposal, on the fast track
//! orange gov set-guardian <address>                   # the actions governance applies to itself,
//! orange gov set-mode stake                           # each wrapped in `submit` to the governance address
//! orange gov set-params <voting> <timelock> <quorumBps> <deposit wei>
//! orange gov set-fee-params <denominator> <elasticity> <minBaseFee wei> <treasury address|burn>
//! orange gov set-bulk-lane <to> <0x selector> <maxBytes> <maxGas> <maxTxs> <bodyBlocks>
//! orange gov set-bulk-lane none                       # removes the lane
//! orange gov install …                                # a kernel module, see [`crate::install`]
//! ```
//!
//! With `--key-file` and `--chain-id`, `install`, `set-bulk-lane`, `vote`
//! and `execute` are sent as well; see [`crate::govern`].

use orange_abi::bulk::{
    BulkLane, LANE_TXS_DIVISOR, MAX_LANE_BYTES, MAX_LANE_GAS, MIN_BODY_BLOCKS, MIN_LANE_BYTES,
    MIN_LANE_GAS,
};
use orange_abi::chain::CallRequest;
use orange_abi::fees::FeeParams;
use orange_abi::governance::{
    Call, GOVERNANCE_ADDRESS, GovernanceParams, MAX_CALL_GAS, is_system, mode,
};
use orange_abi::modules::{Install, MODULE_ADDRESS};
use serde_json::Value;

fn address(text: &str, what: &str) -> Result<[u8; 20], String> {
    orange_rpc::methods::parse_hex(text)
        .ok()
        .and_then(|b| <[u8; 20]>::try_from(b).ok())
        .ok_or_else(|| format!("gov: {what} must be a 0x address"))
}

fn number(text: &str, what: &str) -> Result<u64, String> {
    text.parse()
        .ok()
        .ok_or_else(|| format!("gov: {what} must be a number"))
}

fn wei(text: &str, what: &str) -> Result<u128, String> {
    let (digits, radix) = match text.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None => (text, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(format!(
            "gov: {what} must be a decimal or 0x hex amount in wei"
        ));
    }
    u128::from_str_radix(digits, radix)
        .ok()
        .ok_or_else(|| format!("gov: {what} must be a decimal or 0x hex amount in wei"))
}

/// The bulk lane (spec 06 §5.2) that `words`, the arguments of
/// `set-bulk-lane`, name; `none` is the removal of the lane. The kernel
/// refuses a lane outside its bounds (spec 13 §9.5), so the command does
/// too, but for a `maxTxs` above a quarter of the chain's own, which it
/// does not know.
pub(crate) fn parse_lane(words: &[String]) -> Result<BulkLane, String> {
    if words == ["none"] {
        return Ok(BulkLane::default());
    }
    let [to, selector, max_bytes, max_gas, max_txs, body_blocks] = words else {
        return Err(
            "gov: set-bulk-lane takes <to> <0x selector> <maxBytes> <maxGas> <maxTxs> <bodyBlocks>, or none"
                .to_owned(),
        );
    };
    let to = address(to, "to")?;
    if to == [0; 20] {
        return Err("gov: to must not be zero; set-bulk-lane none removes the lane".to_owned());
    }
    if is_system(&to) {
        return Err("gov: the bulk lane cannot be of a system address".to_owned());
    }
    let selector = orange_rpc::methods::parse_hex(selector)
        .ok()
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .ok_or("gov: selector must be 4 bytes of 0x hex")?;
    let within = |text: &str, what: &str, least: u64, most: u64| {
        let n = number(text, what)?;
        if (least..=most).contains(&n) {
            Ok(n)
        } else {
            Err(format!("gov: {what} must be {least} to {most}"))
        }
    };
    let small = |text: &str, what: &str, least: u32, most: u32| {
        within(text, what, least.into(), most.into()).map(|n| u32::try_from(n).unwrap_or(u32::MAX))
    };
    Ok(BulkLane {
        to,
        selector,
        max_bytes: small(max_bytes, "maxBytes", MIN_LANE_BYTES, MAX_LANE_BYTES)?,
        max_gas: within(max_gas, "maxGas", MIN_LANE_GAS, MAX_LANE_GAS)?,
        max_txs: small(
            max_txs,
            "maxTxs",
            1,
            crate::MAX_BLOCK_TXS / LANE_TXS_DIVISOR,
        )?,
        body_blocks: small(body_blocks, "bodyBlocks", MIN_BODY_BLOCKS, u32::MAX)?,
    })
}

/// The bulk lane `call` submits, if it submits one; a zero one removes it.
#[must_use]
pub fn lane_of(call: &Call) -> Option<BulkLane> {
    let Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data,
    } = call
    else {
        return None;
    };
    match Call::decode(data) {
        Some(Call::SetBulkLane { lane }) => Some(lane),
        _ => None,
    }
}

/// The lines of [`describe`] on the bulk lane `lane`.
fn describe_lane(lane: &BulkLane) -> String {
    if !lane.is_set() {
        return "lane     none: removes the bulk lane".to_owned();
    }
    let hex = orange_rpc::methods::data;
    format!(
        "lane     calls of {} on {}\n         a block runs at most {} of them, of {} bytes and {} gas in all\n         their calldata leaves the state after {} blocks\n         maxTxs must be at most a quarter of the chain's (orange_status)",
        hex(&lane.selector),
        hex(&lane.to),
        lane.max_txs,
        lane.max_bytes,
        lane.max_gas,
        lane.body_blocks,
    )
}

/// What the submission `call` does, for a reader: an install and a lane by
/// their values, anything else by its target and calldata.
#[must_use]
pub fn meaning(call: &Call) -> String {
    let hex = orange_rpc::methods::data;
    if let Some(lane) = lane_of(call) {
        return describe_lane(&lane);
    }
    let (Call::Submit { target, data } | Call::SubmitCall { target, data, .. }) = call else {
        return hex(&call.encode());
    };
    if let Some(i) = Install::decode(data).filter(|_| *target == MODULE_ADDRESS) {
        return format!(
            "install  the module {}\n         at {}\n         capabilities {}, init {}",
            hex(&i.code_hash),
            hex(&i.target),
            i.capabilities,
            hex(&i.init)
        );
    }
    let with = match call {
        Call::SubmitCall { value, gas, .. } => format!(" with {value} wei and {gas} gas"),
        _ => String::new(),
    };
    format!("call     of {}{with}\n         {}", hex(target), hex(data))
}

/// The governance call `args` (the words after `orange gov`) name.
///
/// # Errors
/// A usage message naming the first problem.
pub fn parse(args: &[String]) -> Result<Call, String> {
    let word = |i: usize, what: &str| -> Result<&str, String> {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| format!("gov: {what} missing"))
    };
    let action = |call: Call| Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: call.encode(),
    };
    Ok(match word(0, "subcommand")? {
        "submit" => Call::Submit {
            target: address(word(1, "target")?, "target")?,
            data: orange_rpc::methods::parse_hex(word(2, "calldata")?)
                .ok()
                .ok_or("gov: calldata must be 0x hex")?,
        },
        "submit-call" => {
            let gas = number(word(3, "gas")?, "gas")?;
            if gas > MAX_CALL_GAS {
                return Err(format!("gov: gas must be at most {MAX_CALL_GAS}"));
            }
            let target = address(word(1, "target")?, "target")?;
            if is_system(&target) {
                return Err("gov: a governed call cannot go to a system address".to_owned());
            }
            Call::SubmitCall {
                target,
                value: wei(word(2, "value")?, "value")?,
                gas,
                data: orange_rpc::methods::parse_hex(word(4, "calldata")?)
                    .ok()
                    .ok_or("gov: calldata must be 0x hex")?,
            }
        }
        "reject" => action(Call::Reject {
            id: number(word(1, "proposal id")?, "proposal id")?,
        }),
        "vote" => Call::Vote {
            id: number(word(1, "proposal id")?, "proposal id")?,
            support: match word(2, "yes or no")? {
                "yes" => true,
                "no" => false,
                _ => return Err("gov: vote yes or no".to_owned()),
            },
        },
        "execute" => Call::Execute {
            id: number(word(1, "proposal id")?, "proposal id")?,
        },
        "veto" => Call::Veto {
            id: number(word(1, "proposal id")?, "proposal id")?,
        },
        "pause" => Call::Pause {
            target: address(word(1, "target")?, "target")?,
        },
        "set-guardian" => action(Call::SetGuardian {
            guardian: address(word(1, "guardian")?, "guardian")?,
        }),
        "set-mode" => match word(1, "mode")? {
            "stake" => action(Call::SetMode { mode: mode::STAKE }),
            _ => return Err("gov: the only mode to set is stake".to_owned()),
        },
        "set-params" => action(Call::SetParams {
            voting_blocks: number(word(1, "voting blocks")?, "voting blocks")?,
            timelock_blocks: number(word(2, "timelock blocks")?, "timelock blocks")?,
            quorum_bps: number(word(3, "quorum")?, "quorum")?,
            deposit: wei(word(4, "deposit")?, "deposit")?,
        }),
        // The fee market's parameters (spec 23 §5); the kernel refuses ones
        // that cannot work, so the command does too.
        "set-fee-params" => {
            let params = FeeParams {
                denominator: number(word(1, "denominator")?, "denominator")?,
                elasticity: number(word(2, "elasticity")?, "elasticity")?,
                min_base_fee: u64::try_from(wei(word(3, "min base fee")?, "min base fee")?)
                    .ok()
                    .ok_or("gov: min base fee must be below 2^64 wei")?,
                treasury: match word(4, "treasury")? {
                    "burn" => [0; 20],
                    text => address(text, "treasury")?,
                },
            };
            if let Some(why) = crate::fees::unworkable(&params, "") {
                return Err(format!("gov: {why}"));
            }
            action(Call::SetFeeParams { params })
        }
        "set-bulk-lane" => action(Call::SetBulkLane {
            lane: parse_lane(&args[1..])?,
        }),
        other => return Err(format!("gov: unknown subcommand {other}")),
    })
}

/// What `orange gov` prints: where to send the call, its calldata, the least
/// gas limit admission takes for it (the calldata's intrinsic gas at the
/// EIP-7623 floor plus the governance surcharge, spec 13 §9.9, which
/// `eth_estimateGas` also reports), for a submission the value to send, and
/// for one of `setBulkLane` the lane's values.
#[must_use]
pub fn describe(call: &Call) -> String {
    let data = call.encode();
    let gas = orange_rpc::call::min_gas(&CallRequest {
        to: Some(GOVERNANCE_ADDRESS),
        data: data.clone(),
        ..CallRequest::default()
    });
    let mut text = format!(
        "to       {}\ncalldata {}\ngas      {gas}",
        orange_rpc::methods::data(&GOVERNANCE_ADDRESS),
        orange_rpc::methods::data(&data)
    );
    if matches!(call, Call::Submit { .. } | Call::SubmitCall { .. }) {
        text.push_str(
            "\nvalue    0 from the key or a validator; else the proposal deposit (orange_getGovernance)",
        );
    }
    if let Some(lane) = lane_of(call) {
        text = format!("{text}\n{}", describe_lane(&lane));
    }
    if matches!(call, Call::Execute { .. }) {
        text.push_str("\n         plus the call's gas, for a proposal that carries a call");
    }
    text
}

/// The governance parameters of a genesis document: `governanceMode`,
/// `votingBlocks`, `timelockBlocks`, `quorumBps` and `proposalDeposit`,
/// each optional.
///
/// # Errors
/// A message naming the first problem.
pub fn parse_governance(v: &Value) -> Result<GovernanceParams, String> {
    let mode = match v.get("governanceMode").and_then(Value::as_str) {
        None | Some("key") => mode::KEY,
        Some("stake") => mode::STAKE,
        Some(_) => return Err("genesis: governanceMode must be key or stake".to_owned()),
    };
    if v.get("governanceMode").is_some_and(|m| !m.is_string()) {
        return Err("genesis: governanceMode must be key or stake".to_owned());
    }
    let number = |name: &str| match v.get(name) {
        None => Ok(0),
        Some(n) => n
            .as_u64()
            .ok_or(format!("genesis: {name} must be a non-negative integer")),
    };
    let deposit = match v.get("proposalDeposit") {
        None => 0,
        Some(Value::String(s)) => wei(s, "proposalDeposit")
            .map_err(|_| "genesis: proposalDeposit must be a decimal or 0x hex string")?,
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or("genesis: proposalDeposit must be a non-negative integer")?
            .into(),
        Some(_) => return Err("genesis: proposalDeposit must be a string or number".to_owned()),
    };
    let params = GovernanceParams {
        mode,
        voting_blocks: number("votingBlocks")?,
        timelock_blocks: number("timelockBlocks")?,
        quorum_bps: number("quorumBps")?,
        deposit,
    };
    // The kernel refuses to start under rules that cannot work (spec 13
    // §9.1); say so here, before a node traps in `kernel_init`.
    if mode == mode::STAKE && (params.voting_blocks == 0 || params.quorum_bps == 0) {
        return Err(
            "genesis: governanceMode stake needs votingBlocks and quorumBps above zero".to_owned(),
        );
    }
    if params.quorum_bps > 10_000 {
        return Err("genesis: quorumBps must be at most 10000".to_owned());
    }
    Ok(params)
}
