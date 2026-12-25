//! The governance fields of a genesis file and `orange gov`, the encoder of
//! governance calls (spec 13 §9).

use orange_abi::Decode;
use orange_abi::bulk::BulkLane;
use orange_abi::chain::GenesisParams;
use orange_abi::fees::FeeParams;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS, GovernanceParams, mode};
use orange_cli::gov::{describe, parse};
use orange_cli::{parse_genesis, run};

fn governance(text: &str) -> GovernanceParams {
    let genesis = parse_genesis(text).unwrap();
    GenesisParams::from_bytes(&genesis.params)
        .unwrap()
        .governance
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn governance_parameters() {
    assert_eq!(governance(r#"{"chainId": 1}"#), GovernanceParams::default());
    assert_eq!(
        governance(r#"{"chainId": 1, "governanceMode": "key"}"#),
        GovernanceParams::default()
    );
    assert_eq!(
        governance(
            r#"{"chainId": 1, "governanceMode": "stake", "votingBlocks": 100, "timelockBlocks": 50,
                "quorumBps": 4000, "proposalDeposit": "1000000000000000000"}"#
        ),
        GovernanceParams {
            mode: mode::STAKE,
            voting_blocks: 100,
            timelock_blocks: 50,
            quorum_bps: 4_000,
            deposit: 1_000_000_000_000_000_000,
        }
    );
    assert_eq!(
        governance(r#"{"chainId": 1, "proposalDeposit": "0x10"}"#).deposit,
        16
    );
    assert_eq!(
        governance(r#"{"chainId": 1, "proposalDeposit": 7}"#).deposit,
        7
    );
    let cases = [
        (
            r#"{"chainId": 1, "governanceMode": "multisig"}"#,
            "governanceMode must be key or stake",
        ),
        (
            r#"{"chainId": 1, "governanceMode": 1}"#,
            "governanceMode must be key or stake",
        ),
        (
            r#"{"chainId": 1, "votingBlocks": -1}"#,
            "votingBlocks must be a non-negative integer",
        ),
        (
            r#"{"chainId": 1, "timelockBlocks": "x"}"#,
            "timelockBlocks must be a non-negative integer",
        ),
        (
            r#"{"chainId": 1, "quorumBps": 1.5}"#,
            "quorumBps must be a non-negative integer",
        ),
        (
            r#"{"chainId": 1, "proposalDeposit": "lots"}"#,
            "proposalDeposit must be a decimal or 0x hex string",
        ),
        (
            r#"{"chainId": 1, "proposalDeposit": -5}"#,
            "proposalDeposit must be a non-negative integer",
        ),
        (
            r#"{"chainId": 1, "proposalDeposit": []}"#,
            "proposalDeposit must be a string or number",
        ),
        // The stake track cannot start without a voting period and a quorum (spec 13 §9.1).
        (
            r#"{"chainId": 1, "governanceMode": "stake", "votingBlocks": 10}"#,
            "governanceMode stake needs votingBlocks and quorumBps above zero",
        ),
        (
            r#"{"chainId": 1, "governanceMode": "stake", "quorumBps": 5000}"#,
            "governanceMode stake needs votingBlocks and quorumBps above zero",
        ),
        (
            r#"{"chainId": 1, "quorumBps": 10001}"#,
            "quorumBps must be at most 10000",
        ),
    ];
    for (text, expected) in cases {
        let message = parse_genesis(text).unwrap_err();
        assert!(message.contains(expected), "{text}: {message}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn gov_encodes_every_call() {
    let target = format!("0x{}", "45".repeat(20));
    let target_far = format!("0x{}", "77".repeat(20));
    let guardian = format!("0x{}", "ab".repeat(20));
    let wrapped = |call: Call| Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: call.encode(),
    };
    let cases: Vec<(Vec<&str>, Call)> = vec![
        (
            vec!["submit", &target, "0x8456cb59"],
            Call::Submit {
                target: [0x45; 20],
                data: vec![0x84, 0x56, 0xcb, 0x59],
            },
        ),
        (
            vec!["vote", "3", "yes"],
            Call::Vote {
                id: 3,
                support: true,
            },
        ),
        (
            vec!["vote", "4", "no"],
            Call::Vote {
                id: 4,
                support: false,
            },
        ),
        (vec!["execute", "5"], Call::Execute { id: 5 }),
        (
            vec!["submit-call", &target_far, "1000", "50000", "0x8456cb59"],
            Call::SubmitCall {
                target: [0x77; 20],
                value: 1_000,
                gas: 50_000,
                data: vec![0x84, 0x56, 0xcb, 0x59],
            },
        ),
        (vec!["reject", "7"], wrapped(Call::Reject { id: 7 })),
        (vec!["veto", "6"], Call::Veto { id: 6 }),
        (vec!["pause", &target], Call::Pause { target: [0x45; 20] }),
        (
            vec!["set-guardian", &guardian],
            wrapped(Call::SetGuardian {
                guardian: [0xAB; 20],
            }),
        ),
        (
            vec!["set-mode", "stake"],
            wrapped(Call::SetMode { mode: mode::STAKE }),
        ),
        (
            vec!["set-params", "100", "50", "4000", "0x10"],
            wrapped(Call::SetParams {
                voting_blocks: 100,
                timelock_blocks: 50,
                quorum_bps: 4_000,
                deposit: 16,
            }),
        ),
        (
            vec!["set-fee-params", "125", "2", "1000000000", "burn"],
            wrapped(Call::SetFeeParams {
                params: FeeParams::production(),
            }),
        ),
        (
            vec!["set-fee-params", "100", "4", "0x10", &guardian],
            wrapped(Call::SetFeeParams {
                params: FeeParams {
                    denominator: 100,
                    elasticity: 4,
                    min_base_fee: 16,
                    treasury: [0xAB; 20],
                },
            }),
        ),
        (
            vec!["set-fee-params", "0", "0", "0", "burn"],
            wrapped(Call::SetFeeParams {
                params: FeeParams::default(),
            }),
        ),
        (
            vec![
                "set-bulk-lane",
                &guardian,
                "0x01020304",
                "278528",
                "11000000",
                "8",
                "1024",
            ],
            wrapped(Call::SetBulkLane {
                lane: BulkLane {
                    to: [0xAB; 20],
                    selector: [1, 2, 3, 4],
                    max_bytes: 278_528,
                    max_gas: 11_000_000,
                    max_txs: 8,
                    body_blocks: 1_024,
                },
            }),
        ),
        (
            vec!["set-bulk-lane", "none"],
            wrapped(Call::SetBulkLane {
                lane: BulkLane::default(),
            }),
        ),
    ];
    for (args, expected) in cases {
        let call = parse(&words(&args)).unwrap();
        assert_eq!(call, expected, "{args:?}");
        let text = describe(&call);
        assert!(
            text.starts_with("to       0x0000000000000000000000000000000000005010\ncalldata 0x")
        );
        let calldata = format!(
            "\ncalldata {}\ngas      ",
            orange_rpc::methods::data(&call.encode())
        );
        assert!(text.contains(&calldata), "{text}");
        assert_eq!(
            text.contains("\nvalue    0 from the key or a validator"),
            matches!(call, Call::Submit { .. } | Call::SubmitCall { .. }),
            "{text}"
        );
        assert_eq!(
            text.contains("plus the call's gas"),
            matches!(call, Call::Execute { .. }),
            "{text}"
        );
        let mut full = vec!["orange".to_owned(), "gov".to_owned()];
        full.extend(words(&args));
        run(&full).unwrap();
    }
    // The gas line is the calldata's EIP-7623 floor plus the 50 000 gas
    // surcharge: what a vote uses (spec 13 §9.9), and what `execute` needs.
    let gas_of = |args: &[&str]| -> String {
        let text = describe(&parse(&words(args)).unwrap());
        text.lines()
            .find_map(|l| l.strip_prefix("gas      "))
            .unwrap()
            .to_owned()
    };
    assert_eq!(gas_of(&["vote", "3", "yes"]), "71860");
    assert_eq!(gas_of(&["execute", "5"]), "71510");
    // A governed call's gas limit carries the call's own gas.
    let far = format!("0x{}", "77".repeat(20));
    // (Both gas words hold one non-zero byte, so their calldata costs the same.)
    let call = gas_of(&["submit-call", &far, "0", "65536", "0x"]);
    let plain = gas_of(&["submit-call", &far, "0", "256", "0x"]);
    assert_eq!(
        call.parse::<u64>().unwrap() - plain.parse::<u64>().unwrap(),
        65_536 - 256
    );
}

#[test]
fn a_bulk_lane_is_shown_and_checked() {
    let to = format!("0x{}", "ab".repeat(20));
    let good = ["0x01020304", "278528", "11000000", "8", "1024"];
    let with = |to: &str, at: usize, value: &str| {
        let mut args = vec!["set-bulk-lane", to];
        args.extend(good);
        args[at] = value;
        parse(&words(&args))
    };
    let text = describe(&with(&to, 1, &to).unwrap());
    let shown = format!(
        "\nlane     calls of 0x01020304 on {to}\n         a block runs at most 8 of them, of 278528 bytes and 11000000 gas in all\n         their calldata leaves the state after 1024 blocks\n"
    );
    assert!(text.contains(&shown), "{text}");
    let removal = describe(&parse(&words(&["set-bulk-lane", "none"])).unwrap());
    assert!(removal.ends_with("\nlane     none: removes the bulk lane"));
    let fees = describe(&parse(&words(&["set-fee-params", "0", "0", "0", "burn"])).unwrap());
    assert!(!fees.contains("lane"), "{fees}");

    let system = "0x0000000000000000000000000000000000005354";
    let zero = format!("0x{}", "00".repeat(20));
    for (at, value, message) in [
        (1, "0x01", "to must be a 0x address"),
        (1, zero.as_str(), "set-bulk-lane none removes the lane"),
        (1, system, "cannot be of a system address"),
        (2, "0x010203", "selector must be 4 bytes of 0x hex"),
        (2, "zz", "selector must be 4 bytes of 0x hex"),
        (3, "131071", "maxBytes must be 131072 to 524288"),
        (3, "524289", "maxBytes must be 131072 to 524288"),
        (3, "x", "maxBytes must be a number"),
        (4, "20999", "maxGas must be 21000 to 15000000"),
        (4, "15000001", "maxGas must be 21000 to 15000000"),
        (5, "0", "maxTxs must be 1 to 16250"),
        (5, "16251", "maxTxs must be 1 to 16250"),
        (6, "1023", "bodyBlocks must be 1024 to 4294967295"),
        (6, "4294967296", "bodyBlocks must be 1024 to 4294967295"),
    ] {
        let why = with(&to, at, value).unwrap_err();
        assert!(why.starts_with("gov: ") && why.contains(message), "{why}");
    }
    for args in [vec!["set-bulk-lane"], vec!["set-bulk-lane", &to, "8"]] {
        let why = parse(&words(&args)).unwrap_err();
        assert!(why.contains("set-bulk-lane takes <to>"), "{why}");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn gov_names_every_mistake() {
    let target = format!("0x{}", "45".repeat(20));
    // 160 bits of hex: every digit valid, the amount past a `u128`.
    let too_big = format!("0x{}", "f".repeat(40));
    let errors = [
        (vec![], "subcommand missing"),
        (vec!["submit"], "target missing"),
        (vec!["submit", "0x01", "0x"], "target must be a 0x address"),
        (vec!["submit", &target], "calldata missing"),
        (vec!["submit", &target, "zz"], "calldata must be 0x hex"),
        (vec!["vote", "x", "yes"], "proposal id must be a number"),
        (vec!["vote", "1", "maybe"], "vote yes or no"),
        (vec!["execute"], "proposal id missing"),
        (vec!["veto", "-1"], "proposal id must be a number"),
        (vec!["pause", "0x"], "target must be a 0x address"),
        (vec!["set-guardian", "1"], "guardian must be a 0x address"),
        (vec!["set-mode", "key"], "the only mode to set is stake"),
        (vec!["set-params", "1", "2", "3"], "deposit missing"),
        (
            vec!["set-params", "1", "2", "3", "0x"],
            "deposit must be a decimal or 0x hex amount in wei",
        ),
        (
            vec!["set-params", "1", "2", "3", "1e9"],
            "deposit must be a decimal or 0x hex amount in wei",
        ),
        (
            vec!["set-params", "1", "2", "3", &too_big],
            "deposit must be a decimal or 0x hex amount in wei",
        ),
        (
            vec!["set-params", "a", "2", "3", "4"],
            "voting blocks must be a number",
        ),
        (vec!["set-fee-params", "125", "2"], "min base fee missing"),
        (
            vec!["set-fee-params", "125", "2", "1", "0x01"],
            "treasury must be a 0x address",
        ),
        (
            vec!["set-fee-params", "125", "2", &too_big, "burn"],
            "min base fee must be a decimal or 0x hex amount in wei",
        ),
        (
            vec!["set-fee-params", "125", "2", "0x10000000000000000", "burn"],
            "min base fee must be below 2^64 wei",
        ),
        (
            vec!["set-fee-params", "99", "2", "1", "burn"],
            "denominator must be 0 (the market off, with elasticity 0) or 100 to 125",
        ),
        (
            vec!["set-fee-params", "125", "2", "1000000000001", "burn"],
            "minBaseFee must be at most 1000000000000 wei",
        ),
        (
            vec![
                "set-fee-params",
                "125",
                "2",
                "1",
                "0x0000000000000000000000000000000000005354",
            ],
            "treasury must not be the staking address",
        ),
        (
            vec!["set-fee-params", "x", "2", "1", "burn"],
            "denominator must be a number",
        ),
        (vec!["submit-call", &target], "gas missing"),
        (
            vec!["submit-call", &target, "zz", "5", "0x"],
            "value must be a decimal or 0x hex amount in wei",
        ),
        (
            vec!["submit-call", &target, "1", "x"],
            "gas must be a number",
        ),
        (
            vec!["submit-call", &target, "1", "10000001", "0x"],
            "gas must be at most 10000000",
        ),
        (
            vec![
                "submit-call",
                "0x0000000000000000000000000000000000005354",
                "1",
                "2",
                "0x",
            ],
            "a governed call cannot go to a system address",
        ),
        (vec!["submit-call", &target, "1", "2"], "calldata missing"),
        (
            vec!["submit-call", &target, "1", "2", "q"],
            "calldata must be 0x hex",
        ),
        (vec!["reject", "z"], "proposal id must be a number"),
        (vec!["dance"], "unknown subcommand dance"),
    ];
    for (args, expected) in errors {
        let message = parse(&words(&args)).unwrap_err();
        assert!(message.contains(expected), "{args:?}: {message}");
    }
    assert!(
        run(&words(&["orange", "gov", "dance"]))
            .unwrap_err()
            .contains("unknown subcommand")
    );
}
