//! The key that pays, the day's budget, and the transactions on their way:
//! each is sent again until it is in a block or its nonce was used by
//! another, at a higher fee when the present one asks for it, and never past
//! the fee limit or the budget.

use std::path::Path;

use k256::ecdsa::SigningKey;
use orange_abi::types::{Address, Hash};
use orange_rlp::{encode_bytes, encode_list, encode_uint};
use orange_trie::keccak256;
use serde_json::json;

use crate::rpc::{Endpoint, hex, quantity, quantity64};

/// Milliseconds of a day.
pub const DAY_MS: u64 = 86_400_000;

/// A key that signs transactions. It has no `Debug`, so that it cannot be
/// logged.
pub struct Signer {
    key: SigningKey,
    /// Its account.
    pub address: Address,
}

impl Signer {
    /// The signer of a 32-byte secret.
    ///
    /// # Errors
    /// If the secret is not a key.
    pub fn new(secret: &[u8]) -> Result<Signer, String> {
        let key = SigningKey::from_slice(secret).map_err(|_| "not a secp256k1 key")?;
        let point = key.verifying_key().to_encoded_point(false);
        let hash = keccak256(&point.as_bytes()[1..]);
        let mut address = [0; 20];
        address.copy_from_slice(&hash[12..]);
        Ok(Signer { key, address })
    }

    /// Reads a key file: 64 hex digits, with or without `0x`.
    ///
    /// # Errors
    /// If it cannot be read or holds no key; never what it holds.
    pub fn read(path: &Path) -> Result<Signer, String> {
        let at = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("{at}: {e}"))?;
        let digits = text.trim();
        let digits = digits.strip_prefix("0x").unwrap_or(digits);
        let secret = crate::rpc::unhex(&format!("0x{digits}")).unwrap_or_default();
        Signer::new(&secret).map_err(|e| format!("{at}: {e}"))
    }

    fn sign(&self, chain_id: u64, tx: &Tx) -> Vec<u8> {
        let fields = |out: &mut Vec<u8>| {
            encode_uint(u128::from(chain_id), out);
            encode_uint(u128::from(tx.nonce), out);
            encode_uint(tx.tip, out);
            encode_uint(tx.fee, out);
            encode_uint(u128::from(tx.gas), out);
            encode_bytes(&tx.to, out);
            encode_uint(0, out);
            encode_bytes(&tx.data, out);
            encode_list(&[], out);
        };
        let envelope = |fields: &[u8]| {
            let mut out = vec![2];
            encode_list(fields, &mut out);
            out
        };
        let mut body = Vec::new();
        fields(&mut body);
        let digest = keccak256(&envelope(&body));
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&digest)
            .expect("a 32-byte digest signs");
        encode_uint(u128::from(recovery.to_byte()), &mut body);
        for half in signature.to_bytes().chunks(32) {
            let zeros = half.iter().take_while(|b| **b == 0).count();
            encode_bytes(&half[zeros..], &mut body);
        }
        envelope(&body)
    }
}

/// What may be spent in a day, by the worst case of what was sent: a node
/// that lies about costs or outcomes cannot stretch it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Wei per UTC day.
    pub limit: u128,
    /// The day, counted from 1970.
    pub day: u64,
    /// What the day's transactions may cost.
    pub spent: u128,
}

/// What a transaction is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Keeping a light client on the chain's keys: may use all of the budget.
    Keys,
    /// Anything else, which leaves a fifth of the budget for the keys.
    Work,
}

impl Budget {
    /// Takes `cost` from what is left at `now_ms`; false if it is not there.
    pub fn take(&mut self, now_ms: u64, cost: u128, class: Class) -> bool {
        // A clock set back must not open the day before again.
        let day = now_ms / DAY_MS;
        if day > self.day {
            (self.day, self.spent) = (day, 0);
        }
        let limit = match class {
            Class::Keys => self.limit,
            Class::Work => self.limit - self.limit / 5,
        };
        let spent = self.spent.saturating_add(cost);
        let fits = spent <= limit;
        if fits {
            self.spent = spent;
        }
        fits
    }
}

#[derive(Debug, Clone)]
struct Tx {
    nonce: u64,
    to: Address,
    data: Vec<u8>,
    gas: u64,
    fee: u128,
    tip: u128,
}

struct Pending<T> {
    tx: Tx,
    class: Class,
    hashes: Vec<Hash>,
    sent_ms: u64,
    sends: u32,
    purpose: T,
}

/// How a transaction ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It ran.
    Done,
    /// It reverted.
    Reverted,
    /// Its nonce was used, and the node knows no receipt of it.
    Replaced,
}

/// Why nothing was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Something that passes by itself: the base fee is above the limit, or
    /// earlier transactions of this key are not settled yet.
    Later(&'static str),
    /// The day's budget is used up.
    Budget,
    /// The account holds too little for the transaction.
    Funds,
    /// The node did not take it.
    Node(String),
}

/// Transactions this key sent before the start, which nobody here knows.
struct Foreign {
    /// The nonce after them.
    until: u64,
    since_ms: u64,
    tries: u32,
}

/// The transactions of one key on one chain. `T` says what each is for.
pub struct Wallet<T> {
    signer: Signer,
    chain_id: u64,
    max_fee: u128,
    resubmit_ms: u64,
    /// The day's budget.
    pub budget: Budget,
    pending: Vec<Pending<T>>,
    base_fee: u128,
    balance: u128,
    latest: u64,
    behind: u32,
    foreign: Option<Foreign>,
    started: bool,
}

/// The tip offered at first, if the fee limit allows it.
const TIP: u128 = 1_000_000_000;
/// Most hashes kept of one nonce: raises stop there.
const MAX_SENDS: usize = 24;
/// Rounds in which an account's nonce may lie below what was seen before it
/// is believed.
const MAX_BEHIND: u32 = 30;

impl<T: Clone> Wallet<T> {
    /// A wallet that offers at most `max_fee` per gas.
    #[must_use]
    pub fn new(
        signer: Signer,
        chain_id: u64,
        max_fee: u128,
        resubmit_ms: u64,
        budget: Budget,
    ) -> Wallet<T> {
        Wallet {
            signer,
            chain_id,
            max_fee,
            resubmit_ms,
            budget,
            pending: Vec::new(),
            base_fee: 0,
            balance: 0,
            latest: 0,
            behind: 0,
            foreign: None,
            started: false,
        }
    }

    /// The account that pays.
    #[must_use]
    pub fn address(&self) -> Address {
        self.signer.address
    }

    /// What the transactions on their way are for.
    pub fn in_flight(&self) -> impl Iterator<Item = &T> {
        self.pending.iter().map(|p| &p.purpose)
    }

    /// Whether transactions from before the start still wait.
    #[must_use]
    pub fn settling(&self) -> bool {
        !self.started || self.foreign.is_some()
    }

    /// Takes the base fee of the head.
    pub fn set_base_fee(&mut self, base_fee: u128) {
        self.base_fee = base_fee;
    }

    /// Reads the account and returns what ended. Transactions that wait too
    /// long are sent again.
    ///
    /// # Errors
    /// If the node does not answer, or knows less than one before it.
    pub fn sync(&mut self, node: &mut Endpoint, now_ms: u64) -> Result<Vec<(T, End)>, String> {
        let me = hex(&self.signer.address);
        let answers = node.batch(&[
            ("eth_getTransactionCount", json!([me, "latest"])),
            ("eth_getTransactionCount", json!([me, "pending"])),
            ("eth_getBalance", json!([me, "latest"])),
        ])?;
        let numbers: Vec<Option<u128>> = answers
            .iter()
            .map(|a| a.as_ref().ok().and_then(quantity))
            .collect();
        let (Some(latest), Some(waiting), Some(balance)) = (
            numbers[0].and_then(|n| u64::try_from(n).ok()),
            numbers[1].and_then(|n| u64::try_from(n).ok()),
            numbers[2],
        ) else {
            return Err(format!("{}: no account answer", node.url()));
        };
        if latest < self.latest && self.behind < MAX_BEHIND {
            self.behind += 1;
            let e = format!("{}: is behind on the account's nonce", node.url());
            node.rotate();
            return Err(e);
        }
        let mut ended = Vec::new();
        if latest < self.latest {
            // It stays so: what an earlier node said was wrong.
            ended.extend(self.pending.drain(..).map(|p| (p.purpose, End::Replaced)));
        }
        let moved = latest != self.latest;
        (self.behind, self.latest, self.balance) = (0, latest, balance);
        if !self.started {
            self.started = true;
            self.foreign = (waiting > latest).then_some(Foreign {
                until: waiting,
                since_ms: now_ms,
                tries: 0,
            });
        }
        if let Some(f) = &mut self.foreign {
            if moved {
                f.since_ms = now_ms;
            }
            if latest >= f.until {
                self.foreign = None;
            } else if now_ms.saturating_sub(f.since_ms) >= 2 * self.resubmit_ms {
                f.since_ms = now_ms;
                f.tries += 1;
                let tries = f.tries;
                self.displace(node, now_ms, tries)?;
            }
        }
        ended.extend(self.settle(node)?);
        self.resend(node, now_ms)?;
        Ok(ended)
    }

    /// Replaces the first transaction from before the start by an empty one,
    /// for twice as much each time.
    fn displace(&mut self, node: &mut Endpoint, now_ms: u64, tries: u32) -> Result<(), String> {
        let fee = self.base_fee.saturating_mul(2).saturating_add(TIP);
        let fee = fee
            .saturating_mul(1 << (tries - 1).min(64))
            .min(self.max_fee);
        let tx = Tx {
            nonce: self.latest,
            to: self.signer.address,
            data: Vec::new(),
            gas: 21_000,
            fee,
            tip: fee.min(TIP << (tries - 1).min(32)),
        };
        let before = self.budget;
        if self.budget.take(now_ms, cost(&tx), Class::Keys) {
            let raw = hex(&self.signer.sign(self.chain_id, &tx));
            // Refused if the one that waits offers as much.
            if node.call("eth_sendRawTransaction", json!([raw]))?.is_err() {
                self.budget = before;
            }
        }
        Ok(())
    }

    fn settle(&mut self, node: &mut Endpoint) -> Result<Vec<(T, End)>, String> {
        let mut ended = Vec::new();
        while let Some(p) = self.pending.first().filter(|p| p.tx.nonce < self.latest) {
            let asks: Vec<_> = p
                .hashes
                .iter()
                .map(|h| ("eth_getTransactionReceipt", json!([hex(h)])))
                .collect();
            let end = node
                .batch(&asks)?
                .into_iter()
                .filter_map(Result::ok)
                // One that used no gas did not run: the block holds it all
                // the same (spec 20 §3.2), and another took its nonce.
                .filter(|r| quantity64(&r["gasUsed"]).is_some_and(|gas| gas != 0))
                .find_map(|r| quantity64(&r["status"]))
                .map_or(End::Replaced, |s| {
                    if s == 1 { End::Done } else { End::Reverted }
                });
            ended.push((self.pending.remove(0).purpose, end));
        }
        Ok(ended)
    }

    fn resend(&mut self, node: &mut Endpoint, now_ms: u64) -> Result<(), String> {
        for p in &mut self.pending {
            if now_ms.saturating_sub(p.sent_ms) < self.resubmit_ms {
                continue;
            }
            p.sent_ms = now_ms;
            p.sends += 1;
            // Once as it is, in case the node lost it, unless it cannot run.
            if p.tx.fee < self.base_fee || p.sends > 2 {
                let fee = raise(p.tx.fee).max(self.base_fee.saturating_mul(2));
                let raised = Tx {
                    fee: fee.min(self.max_fee),
                    tip: raise(p.tx.tip).min(self.max_fee),
                    ..p.tx.clone()
                };
                // A node takes no replacement that offers less than a tenth more.
                let enough = raised.fee - p.tx.fee >= p.tx.fee.div_ceil(10)
                    && raised.tip - p.tx.tip >= p.tx.tip.div_ceil(10)
                    && p.hashes.len() < MAX_SENDS;
                let more = cost(&raised).saturating_sub(cost(&p.tx));
                if enough && self.budget.take(now_ms, more, p.class) {
                    p.tx = raised;
                }
            }
            let raw = self.signer.sign(self.chain_id, &p.tx);
            let hash = keccak256(&raw);
            if !p.hashes.contains(&hash) {
                p.hashes.push(hash);
            }
            // Whatever the node says, the nonce tells how it ends.
            let _ = node.call("eth_sendRawTransaction", json!([hex(&raw)]))?;
        }
        Ok(())
    }

    /// Sends a call of `to` with `data`.
    ///
    /// # Errors
    /// Why it was not sent.
    pub fn send(
        &mut self,
        node: &mut Endpoint,
        now_ms: u64,
        call: (Address, Vec<u8>, u64),
        class: Class,
        purpose: T,
    ) -> Result<(), Refused> {
        if self.settling() {
            return Err(Refused::Later("earlier transactions of the key still wait"));
        }
        if self.base_fee > self.max_fee {
            return Err(Refused::Later("the base fee is above maxFeePerGas"));
        }
        let (to, data, gas) = call;
        let tx = Tx {
            nonce: self.pending.last().map_or(self.latest, |p| p.tx.nonce + 1),
            to,
            data,
            gas,
            fee: self
                .base_fee
                .saturating_mul(2)
                .saturating_add(TIP)
                .min(self.max_fee),
            tip: TIP.min(self.max_fee),
        };
        let owed: u128 = self.pending.iter().map(|p| cost(&p.tx)).sum();
        if owed.saturating_add(cost(&tx)) > self.balance {
            return Err(Refused::Funds);
        }
        let before = self.budget;
        if !self.budget.take(now_ms, cost(&tx), class) {
            return Err(Refused::Budget);
        }
        let raw = self.signer.sign(self.chain_id, &tx);
        let answer = node.call("eth_sendRawTransaction", json!([hex(&raw)]));
        if let Ok(Err(e)) = answer {
            // The node took nothing, so nothing is spent.
            self.budget = before;
            return Err(Refused::Node(e.message));
        }
        // Without an answer it may have arrived: it is on its way either way,
        // as it is sent again.
        self.pending.push(Pending {
            tx,
            class,
            hashes: vec![keccak256(&raw)],
            sent_ms: now_ms,
            sends: 1,
            purpose,
        });
        Ok(())
    }
}

fn cost(tx: &Tx) -> u128 {
    u128::from(tx.gas).saturating_mul(tx.fee)
}

/// An eighth more: nodes ask a tenth of a replacement (spec 14 §4).
fn raise(fee: u128) -> u128 {
    fee.saturating_add(fee / 8 + 1)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use serde_json::Value;

    use super::*;
    use crate::rpc::{Transport, unhex};

    /// An account as a node tells of it.
    #[derive(Default)]
    struct Account {
        latest: u64,
        pending: u64,
        balance: u128,
        /// The status and gas in the receipt of every transaction, if there
        /// is one.
        status: Option<(u64, u64)>,
        /// What the node says to a transaction, if it refuses.
        refuses: Option<&'static str>,
        down: bool,
        sent: Vec<orange_eth::Tx>,
    }

    struct Fake(Rc<RefCell<Account>>);

    impl Transport for Fake {
        fn post(&mut self, _: &str, body: &str) -> Result<String, String> {
            let mut a = self.0.borrow_mut();
            let calls: Vec<Value> = serde_json::from_str(body).unwrap();
            let mut answers = Vec::new();
            for call in calls {
                let result = match call["method"].as_str().unwrap() {
                    "eth_getBalance" => json!(format!("{:#x}", a.balance)),
                    "eth_getTransactionCount" if call["params"][1] == "pending" => {
                        json!(format!("{:#x}", a.pending))
                    }
                    "eth_getTransactionCount" => json!(format!("{:#x}", a.latest)),
                    "eth_getTransactionReceipt" => a
                        .status
                        .map_or(Value::Null, |(s, gas)| {
                            json!({"status": format!("{s:#x}"), "gasUsed": format!("{gas:#x}")})
                        }),
                    _ => {
                        let raw = unhex(call["params"][0].as_str().unwrap()).unwrap();
                        a.sent.push(orange_eth::decode(&raw).unwrap());
                        if let Some(why) = a.refuses {
                            answers.push(json!({"id": call["id"], "error": {"message": why}}));
                            continue;
                        }
                        json!("0x")
                    }
                };
                answers.push(json!({"id": call["id"], "result": result}));
            }
            if a.down {
                return Err("down".to_owned());
            }
            Ok(Value::Array(answers).to_string())
        }
    }

    const GWEI: u128 = 1_000_000_000;

    fn setup(account: Account) -> (Rc<RefCell<Account>>, Endpoint, Wallet<u8>) {
        let account = Rc::new(RefCell::new(account));
        let node = Endpoint::new(Box::new(Fake(Rc::clone(&account))), vec!["n".into()]);
        let budget = Budget {
            limit: 1_000_000_000 * GWEI,
            day: 0,
            spent: 0,
        };
        let signer = Signer::new(&[7; 32]).unwrap();
        let mut wallet = Wallet::new(signer, 5, 10 * GWEI, 1_000, budget);
        wallet.set_base_fee(GWEI);
        (account, node, wallet)
    }

    fn rich() -> Account {
        Account {
            balance: u128::MAX,
            ..Account::default()
        }
    }

    fn send(w: &mut Wallet<u8>, node: &mut Endpoint, purpose: u8) -> Result<(), Refused> {
        let call = ([9; 20], vec![1, 2], 100_000);
        w.send(node, 0, call, Class::Work, purpose)
    }

    #[test]
    fn a_transaction_is_repeated_then_raised_up_to_the_limit() {
        let (account, mut node, mut w) = setup(rich());
        assert!(w.settling());
        let early = send(&mut w, &mut node, 1);
        assert!(matches!(early, Err(Refused::Later(_))));
        assert_eq!(w.sync(&mut node, 0), Ok(vec![]));
        send(&mut w, &mut node, 1).unwrap();
        send(&mut w, &mut node, 2).unwrap();
        assert_eq!(w.in_flight().copied().collect::<Vec<_>>(), [1, 2]);
        let cost = w.budget.spent;
        assert_eq!(cost, 2 * 100_000 * 3 * GWEI);
        for round in 1..40 {
            w.sync(&mut node, round * 1_000).unwrap();
        }
        let sent = std::mem::take(&mut account.borrow_mut().sent);
        let first: Vec<_> = sent.iter().filter(|t| t.nonce == 0).collect();
        assert!(
            first
                .iter()
                .all(|t| t.chain_id == Some(5) && t.input == [1, 2])
        );
        // Once more as it was, then more each time, never past the limit.
        assert_eq!(
            (first[0].gas_price, first[1].gas_price),
            (3 * GWEI, 3 * GWEI)
        );
        assert!(first[2].gas_price > 3 * GWEI + 3 * GWEI / 10);
        assert!(first.iter().all(|t| t.gas_price <= 10 * GWEI));
        assert!(first.last().unwrap().gas_price > 9 * GWEI);
        assert!(w.budget.spent > cost && w.budget.spent <= 2 * 100_000 * 10 * GWEI);
        // One ran, one reverted.
        (account.borrow_mut().latest, account.borrow_mut().status) = (1, Some((1, 9)));
        assert_eq!(w.sync(&mut node, 0), Ok(vec![(1, End::Done)]));
        (account.borrow_mut().latest, account.borrow_mut().status) = (2, Some((0, 9)));
        assert_eq!(w.sync(&mut node, 0), Ok(vec![(2, End::Reverted)]));
        // Another program with the same key took the nonce.
        send(&mut w, &mut node, 3).unwrap();
        (account.borrow_mut().latest, account.borrow_mut().status) = (3, None);
        assert_eq!(w.sync(&mut node, 0), Ok(vec![(3, End::Replaced)]));
        // So it did if a block holds this one without having run it.
        send(&mut w, &mut node, 4).unwrap();
        (account.borrow_mut().latest, account.borrow_mut().status) = (4, Some((0, 0)));
        assert_eq!(w.sync(&mut node, 0), Ok(vec![(4, End::Replaced)]));
    }

    #[test]
    fn a_base_fee_that_rises_is_followed_at_once() {
        let (account, mut node, mut w) = setup(rich());
        w.sync(&mut node, 0).unwrap();
        send(&mut w, &mut node, 1).unwrap();
        w.set_base_fee(4 * GWEI);
        w.sync(&mut node, 1_000).unwrap();
        assert_eq!(account.borrow().sent[1].gas_price, 8 * GWEI);
        // Beyond the limit nothing new is sent, and nothing overflows.
        w.set_base_fee(u128::MAX);
        w.sync(&mut node, 2_000).unwrap();
        w.sync(&mut node, 3_000).unwrap();
        assert!(matches!(send(&mut w, &mut node, 2), Err(Refused::Later(_))));
        assert!(
            account
                .borrow()
                .sent
                .iter()
                .all(|t| t.gas_price <= 10 * GWEI)
        );
    }

    #[test]
    fn what_an_earlier_run_left_is_waited_for_and_then_displaced() {
        let (account, mut node, mut w) = setup(Account {
            latest: 4,
            pending: 6,
            ..rich()
        });
        w.sync(&mut node, 0).unwrap();
        assert!(w.settling());
        assert_eq!(account.borrow().sent.len(), 0);
        // One goes by itself: the wait begins anew.
        account.borrow_mut().latest = 5;
        w.sync(&mut node, 1_500).unwrap();
        w.sync(&mut node, 3_000).unwrap();
        assert_eq!(account.borrow().sent.len(), 0);
        account.borrow_mut().refuses = Some("replacement transaction underpriced");
        w.sync(&mut node, 3_500).unwrap();
        assert_eq!(w.budget.spent, 0);
        account.borrow_mut().refuses = None;
        w.sync(&mut node, 5_500).unwrap();
        w.budget.spent = w.budget.limit;
        w.sync(&mut node, 7_500).unwrap();
        w.budget.spent = 0;
        let sent = std::mem::take(&mut account.borrow_mut().sent);
        let offers: Vec<_> = sent.iter().map(|t| (t.nonce, t.gas_price)).collect();
        assert_eq!(offers, [(5, 3 * GWEI), (5, 6 * GWEI)]);
        assert!(
            sent.iter()
                .all(|t| t.to == Some(w.address()) && t.input.is_empty())
        );
        account.borrow_mut().latest = 6;
        w.sync(&mut node, 7_600).unwrap();
        send(&mut w, &mut node, 1).unwrap();
        assert_eq!(account.borrow().sent[0].nonce, 6);
    }

    #[test]
    fn a_node_that_knows_less_is_believed_only_in_the_end() {
        let (account, mut node, mut w) = setup(Account {
            latest: 9,
            pending: 9,
            ..rich()
        });
        w.sync(&mut node, 0).unwrap();
        send(&mut w, &mut node, 1).unwrap();
        account.borrow_mut().latest = 8;
        for _ in 0..MAX_BEHIND {
            assert!(w.sync(&mut node, 0).unwrap_err().contains("behind"));
        }
        assert_eq!(w.sync(&mut node, 0), Ok(vec![(1, End::Replaced)]));
        send(&mut w, &mut node, 2).unwrap();
        assert_eq!(account.borrow().sent[1].nonce, 8);
    }

    #[test]
    fn refusals_cost_nothing_and_silence_is_followed_up() {
        let (account, mut node, mut w) = setup(rich());
        w.sync(&mut node, 0).unwrap();
        account.borrow_mut().refuses = Some("no");
        assert_eq!(send(&mut w, &mut node, 1), Err(Refused::Node("no".into())));
        assert_eq!((w.budget.spent, w.in_flight().count()), (0, 0));
        // It may have arrived: it is repeated, not sent as another.
        account.borrow_mut().refuses = None;
        account.borrow_mut().down = true;
        send(&mut w, &mut node, 1).unwrap();
        account.borrow_mut().down = false;
        w.sync(&mut node, 1_000).unwrap();
        let sent = std::mem::take(&mut account.borrow_mut().sent);
        assert_eq!(sent[1], sent[2]);

        w.budget.spent = w.budget.limit - w.budget.limit / 5;
        assert_eq!(send(&mut w, &mut node, 2), Err(Refused::Budget));
        // The rest is for the keys.
        let call = ([9; 20], vec![], 100_000);
        assert_eq!(w.send(&mut node, 0, call, Class::Keys, 3), Ok(()));
        account.borrow_mut().balance = 0;
        w.sync(&mut node, 0).unwrap();
        assert_eq!(send(&mut w, &mut node, 2), Err(Refused::Funds));
    }

    #[test]
    fn a_node_that_answers_nonsense_is_named() {
        struct Nonsense;
        impl Transport for Nonsense {
            fn post(&mut self, _: &str, _: &str) -> Result<String, String> {
                let answers = [0, 1, 2].map(|id| json!({"id": id, "result": "?"}));
                Ok(json!(answers).to_string())
            }
        }
        let (_, _, mut w) = setup(rich());
        let mut node = Endpoint::new(Box::new(Nonsense), vec!["n".into()]);
        assert_eq!(w.sync(&mut node, 0), Err("n: no account answer".into()));
    }

    #[test]
    fn the_budget_is_of_a_day_that_never_comes_back() {
        let mut b = Budget {
            limit: 100,
            day: 0,
            spent: 0,
        };
        assert!(b.take(DAY_MS, 80, Class::Work) && !b.take(DAY_MS, 1, Class::Work));
        assert!(b.take(DAY_MS, 20, Class::Keys) && !b.take(DAY_MS, 1, Class::Keys));
        assert!(!b.take(0, 1, Class::Keys) && !b.take(DAY_MS, u128::MAX, Class::Keys));
        assert!(b.take(2 * DAY_MS, 80, Class::Work));
    }

    #[test]
    fn keys_are_read_from_files_and_never_shown() {
        let dir = orange_scratch::Scratch::new("relay", "keys");
        std::fs::create_dir_all(&*dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, format!("0x{}\n", "07".repeat(32))).unwrap();
        let known = Signer::new(&[7; 32]).unwrap().address;
        assert_eq!(Signer::read(&path).ok().unwrap().address, known);
        std::fs::write(&path, "secret").unwrap();
        let e = Signer::read(&path).err().unwrap();
        assert!(e.ends_with("key: not a secp256k1 key"), "{e}");
        assert!(
            Signer::read(&dir.join("none"))
                .err()
                .unwrap()
                .contains("none")
        );
    }
}
