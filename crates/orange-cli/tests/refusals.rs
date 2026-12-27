//! A genesis the kernel would trap on is refused by name before it runs,
//! and the kernel agrees: each case at its limit starts, and each past it
//! traps when it reaches the kernel.

use orange_abi::bridge_in::{BridgeInParams, INBOX_ADDRESS};
use orange_abi::chain::{Allocation, GenesisParams, StorageSlot, Validator, ValidatorSet};
use orange_abi::codec::Seq;
use orange_abi::modules::designator;
use orange_abi::staking::{StakingParams, ValidatorKey};
use orange_abi::types::{Genesis, ModuleInstall};
use orange_abi::{Decode, Encode};
use orange_cli::{ceremony, load_kernel, parse_genesis, refusals};
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig};
use orange_rpc::methods::data;
use serde_json::{Value, json};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../orange-node/tests/fixtures");
const AT: [u8; 20] = [0x42; 20];

fn module(name: &str) -> Vec<u8> {
    load_kernel(&format!("{FIXTURES}/{name}.elf")).unwrap()
}

fn kernel() -> &'static [u8] {
    static MODULE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    MODULE.get_or_init(|| module("kernel"))
}

/// The parts of a genesis the checks read.
#[derive(Default)]
struct Parts {
    validators: Vec<Validator>,
    modules: Vec<ModuleInstall>,
    params: GenesisParams,
}

impl Parts {
    fn checked(&self) -> Result<(), String> {
        refusals::check(&self.validators, &self.modules, &self.params)
    }

    /// Whether the kernel starts, without the checks in front of it.
    fn starts(&self) -> bool {
        let genesis = Genesis {
            chain_id: 1,
            fee_schedule: vec![],
            modules: Seq(self.modules.clone()),
            params: self.params.to_bytes(),
            validators: ValidatorSet {
                validators: Seq(self.validators.clone()),
            }
            .to_bytes(),
        };
        Node::open(kernel(), &genesis, NodeConfig::default()).is_ok()
    }

    fn accepted(&self) {
        assert_eq!(self.checked(), Ok(()));
        assert!(self.starts());
    }

    fn refused(&self, message: &str) {
        assert_eq!(self.checked(), Err(format!("genesis: {message}")));
        assert!(!self.starts(), "the kernel starts: {message}");
    }
}

fn account(code: Vec<u8>) -> Allocation {
    Allocation {
        address: AT,
        code,
        ..Allocation::default()
    }
}

fn with_account(account: Allocation) -> Parts {
    let mut parts = Parts::default();
    parts.params.allocations = Seq(vec![account]);
    parts
}

/// A module at `address` with `capabilities`.
fn with_module(address: [u8; 20], code: Vec<u8>, capabilities: u64) -> Parts {
    let install = ModuleInstall {
        address,
        code_hash: keccak256(&code),
        capabilities,
        init: vec![],
    };
    let mut parts = with_account(Allocation {
        address,
        ..account(code)
    });
    parts.modules.push(install);
    parts
}

#[test]
fn a_set_has_at_most_256_validators() {
    let of = |count: u16| Parts {
        validators: (0..count)
            .map(|i| Validator {
                id: keccak256(&i.to_le_bytes()),
                weight: 1,
            })
            .collect(),
        ..Parts::default()
    };
    of(256).accepted();
    of(257).refused("validators lists 257 validators; a chain has at most 256");
}

#[test]
fn code_is_one_storage_value() {
    with_account(account(vec![0; 65_536])).accepted();
    with_account(account(vec![0; 65_537])).refused(&format!(
        "the code of the contract at {} has 65537 bytes; code has at most 65536",
        data(&AT)
    ));
    with_module(AT, vec![0; 65_537], 0).refused(&format!(
        "the code of the module at {} has 65537 bytes; code has at most 65536",
        data(&AT)
    ));
}

#[test]
fn a_native_contract_starts_without_storage() {
    let slot = |value| {
        Seq(vec![StorageSlot {
            key: [1; 32],
            value,
        }])
    };
    let message = format!(
        "the account at {} runs a module, so it cannot have storage in alloc",
        data(&AT)
    );
    let mut parts = with_module(AT, module("counter"), 0);
    parts.params.allocations.0[0].storage = slot([0; 32]);
    parts.accepted();
    parts.params.allocations.0[0].storage = slot([1; 32]);
    parts.refused(&message);
    let mut designated = account(designator(&[7; 32]));
    designated.storage = slot([1; 32]);
    with_account(designated).refused(&message);
    // Any other contract may have some.
    let mut plain = account(vec![0]);
    plain.storage = slot([1; 32]);
    with_account(plain).accepted();
}

#[test]
fn a_module_has_known_capabilities_and_an_address_of_its_own() {
    let code = module("counter");
    let mut system = [0; 20];
    system[17] = 1;
    with_module(system, code.clone(), 1).accepted();
    system[17..].copy_from_slice(&[0, 0xFF, 0xFF]);
    with_module(system, code.clone(), 0).refused(
        "no module can be at 0x000000000000000000000000000000000000ffff: addresses up to 0x000000000000000000000000000000000000ffff are the system's",
    );
    with_module(AT, code, 4).refused(&format!(
        "the module at {} has capabilities 4; the known ones are 1 (block hooks), 2 (privileged) and their sum",
        data(&AT)
    ));
}

#[test]
fn the_bridge_has_its_addresses_and_modules() {
    let with = |light_client: usize, verifier: usize| {
        let mut parts = Parts::default();
        parts.params.bridge_in = BridgeInParams {
            light_client: vec![1; light_client],
            verifier: vec![1; verifier],
            ..BridgeInParams::default()
        };
        parts
    };
    with(65_537, 1).refused("bridgeIn.lightClient has 65537 bytes; a module has 1 to 65536");
    with(1, 0).refused("bridgeIn.verifier has 0 bytes; a module has 1 to 65536");
    // Sizes that fit are left to the kernel, which checks the checkpoint.
    assert_eq!(with(65_536, 65_536).checked(), Ok(()));
    let mut taken = with(1, 1);
    taken.params.allocations = Seq(vec![Allocation {
        address: INBOX_ADDRESS,
        balance: 1,
        ..Allocation::default()
    }]);
    taken.refused(
        "alloc has an account at 0x0000000000000000000000000000000000004549, which bridgeIn needs for itself",
    );
    // Without a light client there is no bridge.
    taken.params.bridge_in.light_client.clear();
    taken.accepted();
}

#[test]
fn an_encryption_key_is_a_point() {
    let with = |epoch_blocks, dkg_key: Vec<u8>| {
        let mut parts = Parts::default();
        parts.params.staking = StakingParams {
            epoch_blocks,
            keys: Seq(vec![ValidatorKey {
                id: [0x11; 32],
                dkg_key,
            }]),
            ..StakingParams::default()
        };
        parts
    };
    let real = orange_node::keystore::encryption_key(&orange_cli::dev_key()).to_vec();
    let mut identity = vec![0; 48];
    identity[0] = 0xC0;
    let message = format!(
        "the encryption key staking.keys lists for validator {} is not a valid key; `orange key` prints a validator's own",
        data(&[0x11; 32])
    );
    with(8, real).accepted();
    with(8, vec![0x22; 48]).refused(&message);
    with(8, identity).refused(&message);
    // Without staking the kernel reads no key.
    with(0, vec![0x22; 48]).accepted();
}

/// The commands say it: `parse_genesis`, which every one of them reads a
/// genesis with, runs the checks before the kernel.
#[test]
fn a_genesis_file_is_refused_by_name() {
    let hash = |genesis: &Value| ceremony::genesis_hash(kernel(), &genesis.to_string());
    let ids = |count: u16| -> Vec<String> {
        (0..count)
            .map(|i| data(&keccak256(&i.to_le_bytes())))
            .collect()
    };
    assert!(hash(&json!({"chainId": 1, "validators": ids(256)})).is_ok());
    assert_eq!(
        hash(&json!({"chainId": 1, "validators": ids(257)})),
        Err("genesis: validators lists 257 validators; a chain has at most 256".to_owned())
    );
    let code =
        |len: usize| json!({"chainId": 1, "alloc": {data(&AT): {"code": data(&vec![0; len])}}});
    let genesis = parse_genesis(&code(65_536).to_string()).unwrap();
    let params = GenesisParams::from_bytes(&genesis.params).unwrap();
    assert_eq!(params.allocations.0[0].code.len(), 65_536);
    assert_eq!(
        hash(&code(65_537)),
        Err(format!(
            "genesis: the code of the contract at {} has 65537 bytes; code has at most 65536",
            data(&AT)
        ))
    );
}
