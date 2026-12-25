//! Two chains that can message each other from their genesis: a route takes
//! two days to open, which a test between live nodes does not have, so the
//! contracts are set up on revm and their state goes into the genesis. Only
//! the light client and what stands beside it wait for the chains, as they
//! begin with the other chain's first key set: the owner deploys them, in
//! three transactions, where the route expects them.

#![allow(dead_code)]

use orange_abi::chain::{Allocation, StorageSlot};
use orange_abi::codec::Seq;
use orange_bridge::abi::{self, Value};
use orange_bridge::{light_client_v2_args, verifier_v2_args};

use super::eth::{Eth, init_code};
use super::messages::*;
use super::orange::create_address;

/// Deploys everything but the light clients.
const DEPLOYER: [u8; 20] = [0xDE; 20];
/// What each asset's limits let through in a window.
pub const LIMIT: u128 = 1_000_000_000_000_000_000;

/// One chain's contracts.
#[derive(Debug, Clone)]
pub struct Deployed {
    pub chain: u64,
    pub remote: u64,
    pub messenger: [u8; 20],
    pub vault: [u8; 20],
    /// Where the owner's first three transactions put the light client's
    /// verifier, the light client and the state verifier.
    pub finality: [u8; 20],
    pub client: [u8; 20],
    pub verifier: [u8; 20],
    pub app: [u8; 20],
    /// The test token whose home is here.
    pub token: [u8; 20],
    /// What the other chain's native currency and its test token are here.
    pub far_native: [u8; 20],
    pub far_token: [u8; 20],
    pub accounts: Vec<Allocation>,
}

/// The contracts of chains `CHAIN_A` and `CHAIN_B`, owned by `owner` on both
/// sides, over state verifiers with this delay.
pub fn deployed(owner: [u8; 20]) -> [Deployed; 2] {
    let mut eths = [CHAIN_A, CHAIN_B].map(Eth::with_chain_id);
    let at = |nonce| create_address(&DEPLOYER, nonce);
    let (messenger, vault, app, token) = (at(0), at(1), at(2), at(3));
    for (eth, remote) in eths.iter_mut().zip([CHAIN_B, CHAIN_A]) {
        let finality = eth.deploy(
            owner,
            &init_code("TestLightClient"),
            &abi::encode(&[num(remote)]),
        );
        // Any light client of the right chain will do for the route's check.
        let client = eth.deploy(
            owner,
            &init_code("TestLightClient"),
            &abi::encode(&[num(remote)]),
        );
        assert_ne!(finality, client);
        eth.deploy(
            owner,
            &init_code("OrangeStateVerifier"),
            &state_verifier_args(&client, 0, &owner),
        );
        let args = [&vault, &owner, &owner].map(Value::address);
        eth.deploy(DEPLOYER, &init_code("Messenger"), &abi::encode(&args));
        let args = abi::encode(&[Value::address(&messenger)]);
        eth.deploy(DEPLOYER, &init_code("AssetVault"), &args);
        eth.deploy(DEPLOYER, &init_code("TestApp"), &args);
        let name = Value::Bytes(b"Near Token".to_vec());
        let args = [name, Value::Bytes(b"NEAR".to_vec()), num(6)];
        eth.deploy(DEPLOYER, &init_code("TestToken"), &abi::encode(&args));
    }
    // As the other tests' routes, but for messages that live a few seconds,
    // so that live tests see them time out.
    let route = Value::Tuple(vec![
        Value::address(&messenger),
        Value::address(&create_address(&owner, 2)),
        num(5),
        num(u64::from(MAX_TTL)),
        num(u64::from(MAX_DST_GAS)),
    ]);
    // Each asset by the chain it is at home on.
    let homes = [CHAIN_A, CHAIN_B]
        .map(|home| [NATIVE, token].map(|asset| Listing::new(home, asset, LIMIT)));
    let listings: Vec<&Listing> = homes.iter().flatten().collect();
    let mut found = Vec::new();
    for (eth, remote) in eths.iter_mut().zip([CHAIN_B, CHAIN_A]) {
        let args = [num(remote), route.clone()];
        ok(&eth.call(owner, messenger, &abi::call(ANNOUNCE_ROUTE, &args)));
        for listing in &listings {
            ok(&eth.call(owner, vault, &listing.announce(remote)));
        }
        eth.advance(2 * DAY);
        ok(&eth.call(owner, messenger, &abi::call(APPLY_ROUTE, &args)));
        let assets: Vec<[u8; 20]> = listings
            .iter()
            .map(|listing| {
                let o = eth.call(owner, vault, &listing.apply(remote));
                ok(&o);
                o.output[12..].try_into().unwrap()
            })
            .collect();
        let far = if remote == CHAIN_A { 0 } else { 2 };
        let own = [0, 1, 2].map(|nonce| create_address(&owner, nonce));
        let accounts = eth
            .contracts()
            .into_iter()
            .filter(|(address, ..)| !own.contains(address))
            .map(|(address, nonce, balance, code)| Allocation {
                address,
                balance,
                nonce,
                code,
                storage: Seq(eth
                    .storage(address)
                    .into_iter()
                    .map(|(key, value)| StorageSlot { key, value })
                    .collect()),
            })
            .collect();
        found.push(Deployed {
            chain: CHAIN_A + CHAIN_B - remote,
            remote,
            messenger,
            vault,
            finality: own[0],
            client: own[1],
            verifier: own[2],
            app,
            token,
            far_native: assets[far],
            far_token: assets[far + 1],
            accounts,
        });
    }
    found.try_into().unwrap()
}

fn state_verifier_args(client: &[u8; 20], delay: u64, owner: &[u8; 20]) -> Vec<u8> {
    let [client, owner] = [client, owner].map(Value::address);
    abi::encode(&[client, num(delay), owner.clone(), owner])
}

impl Deployed {
    /// The creations the owner sends as its first three transactions, once
    /// the other chain has the group key `key` as key set `key_id`.
    pub fn light_client(
        &self,
        owner: &[u8; 20],
        (key_id, key): (u64, &[u8; 256]),
        (epoch_blocks, max_key_age): (u64, u64),
        delay: u64,
    ) -> [Vec<u8>; 3] {
        let args = [
            verifier_v2_args(self.remote),
            light_client_v2_args(
                &self.finality,
                key_id,
                key,
                epoch_blocks,
                max_key_age,
                owner,
            ),
            state_verifier_args(&self.client, delay, owner),
        ];
        let names = [
            "OrangeFinalityVerifierV2",
            "OrangeLightClientV2",
            "OrangeStateVerifier",
        ];
        let mut args = args.into_iter();
        names.map(|name| [init_code(name), args.next().unwrap()].concat())
    }
}
