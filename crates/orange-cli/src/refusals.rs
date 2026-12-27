//! What the reference kernel's `kernel_init` traps on, said by name.
//!
//! A trap carries no reason, so an operator whose genesis passes the parser
//! but not the kernel would learn only that the kernel trapped. The checks
//! here are the kernel's own on the size of the validator set (spec 15 §2),
//! contract code, modules (spec 16 §4.1), the bridge's addresses and modules
//! (spec 18 §4.1) and encryption keys (spec 15 §2). What only running the
//! kernel can tell is still its to refuse: a module whose `init` fails, or a
//! bridge checkpoint that does not verify.

use orange_abi::bridge_in::{INBOX_ADDRESS, LIGHT_CLIENT_ADDRESS, VERIFIER_ADDRESS};
use orange_abi::chain::{Allocation, GenesisParams, Validator};
use orange_abi::modules::{MAX_MODULE_SIZE, MAX_VALUE_LEN, capability, designated};
use orange_abi::staking::MAX_REGISTERED;
use orange_abi::types::ModuleInstall;
use orange_bls::dkg::EncryptionKey;
use orange_rpc::methods::data;

/// Refuses a genesis the reference kernel would trap on.
///
/// # Errors
/// A message naming the first problem.
pub fn check(
    validators: &[Validator],
    modules: &[ModuleInstall],
    params: &GenesisParams,
) -> Result<(), String> {
    if validators.len() > MAX_REGISTERED {
        return Err(format!(
            "genesis: validators lists {} validators; a chain has at most {MAX_REGISTERED}",
            validators.len()
        ));
    }
    for account in &params.allocations.0 {
        check_account(account, modules)?;
    }
    for module in modules {
        check_module(module)?;
    }
    check_bridge(params)?;
    check_keys(params)
}

/// Code is one storage value, and slot 0 of a native contract tracks its
/// writes within a transaction (spec 16 §5.4), so its storage starts empty.
fn check_account(account: &Allocation, modules: &[ModuleInstall]) -> Result<(), String> {
    let address = data(&account.address);
    let module = modules.iter().any(|m| m.address == account.address);
    if account.code.len() > MAX_VALUE_LEN {
        let what = if module { "module" } else { "contract" };
        return Err(format!(
            "genesis: the code of the {what} at {address} has {} bytes; code has at most {MAX_VALUE_LEN}",
            account.code.len()
        ));
    }
    let native = module || designated(&account.code).is_some();
    if native && account.storage.0.iter().any(|s| s.value != [0; 32]) {
        return Err(format!(
            "genesis: the account at {address} runs a module, so it cannot have storage in alloc"
        ));
    }
    Ok(())
}

fn check_module(module: &ModuleInstall) -> Result<(), String> {
    let address = data(&module.address);
    if module.address[..18] == [0; 18] {
        return Err(format!(
            "genesis: no module can be at {address}: addresses up to 0x{:0>40} are the system's",
            "ffff"
        ));
    }
    if module.capabilities & !capability::KNOWN != 0 {
        return Err(format!(
            "genesis: the module at {address} has capabilities {}; the known ones are {} (block hooks), {} (privileged) and their sum",
            module.capabilities,
            capability::HOOKS,
            capability::PRIVILEGED
        ));
    }
    Ok(())
}

fn check_bridge(params: &GenesisParams) -> Result<(), String> {
    let bridge = &params.bridge_in;
    // The kernel takes a bridge without a light client for none at all.
    if bridge.light_client.is_empty() {
        return Ok(());
    }
    let ours = [LIGHT_CLIENT_ADDRESS, VERIFIER_ADDRESS, INBOX_ADDRESS];
    if let Some(a) = params
        .allocations
        .0
        .iter()
        .find(|a| ours.contains(&a.address))
    {
        return Err(format!(
            "genesis: alloc has an account at {}, which bridgeIn needs for itself",
            data(&a.address)
        ));
    }
    for (name, module) in [
        ("lightClient", &bridge.light_client),
        ("verifier", &bridge.verifier),
    ] {
        if module.is_empty() || module.len() > MAX_MODULE_SIZE {
            return Err(format!(
                "genesis: bridgeIn.{name} has {} bytes; a module has 1 to {MAX_MODULE_SIZE}",
                module.len()
            ));
        }
    }
    Ok(())
}

/// The kernel reads the keys only with staking on.
fn check_keys(params: &GenesisParams) -> Result<(), String> {
    if params.staking.epoch_blocks == 0 {
        return Ok(());
    }
    for key in &params.staking.keys.0 {
        let valid = <[u8; 48]>::try_from(key.dkg_key.as_slice())
            .is_ok_and(|k| EncryptionKey::from_bytes(&k).is_ok());
        if !valid {
            return Err(format!(
                "genesis: the encryption key staking.keys lists for validator {} is not a valid key; `orange key` prints a validator's own",
                data(&key.id)
            ));
        }
    }
    Ok(())
}
