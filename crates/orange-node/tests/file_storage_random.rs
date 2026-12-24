//! Random runs of file storage (spec 24 §5) on the reference kernel with the
//! real module, against a model that counts second by second: requests by
//! owners, by others and by allowances, uploads, confirmations, budgets,
//! renewals, removals, releases, prices, pauses, and time that jumps to the
//! edges of all of them. After every step
//!
//! - each call succeeded exactly when the model says so;
//! - every state, end time and budget is the model's;
//! - the contract holds, to the wei, the budgets, the rent of open requests,
//!   the deposits and what it earned, so it can pay all it owes;
//! - the capacity in use is that of the files somebody holds, and the module
//!   keeps their chunks and no others.
//!
//! In the end everything is released and paid out, and nothing is left. See
//! `orange-fuzz` for longer runs.

#[path = "support/files.rs"]
mod files;
mod support;

use std::collections::BTreeMap;

use files::*;
use orange_abi::files::CHUNK_LEN;
use orange_fuzz::Rng;
use support::{CHAIN_ID, Wallet};

const WEEK: u64 = 7 * DAY;
const ZERO: Word = [0; 32];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Phase {
    /// Seconds left to upload.
    Requested(i64),
    /// Paid seconds left, below zero once they are used up.
    Stored(i64),
}

#[derive(Clone, Debug)]
struct Hold {
    phase: Phase,
    auto_renew: bool,
    paid: i64,
    rent: u128,
    deposit: u128,
    /// The owner who gets rent back; `None` if an allowance paid.
    payer: Option<usize>,
    allowance: bool,
}

#[derive(Clone, Default)]
struct Account {
    balance: u128,
    renewing: u128,
}

/// The model: owners and files by their index.
struct Model {
    now: u64,
    /// The price from each time on.
    prices: Vec<(u64, u128)>,
    paused_until: u64,
    accounts: Vec<Account>,
    holds: BTreeMap<(usize, usize), Hold>,
    /// The chunks that are there.
    received: Vec<Vec<bool>>,
    /// Seconds left to upload each file.
    open: Vec<i64>,
    earned: u128,
}

impl Model {
    fn price_at(&self, time: u64) -> u128 {
        let in_force = self.prices.iter().rev().find(|(from, _)| *from <= time);
        in_force.unwrap().1
    }

    /// Lets time pass, a second after the other.
    fn advance(&mut self, to: u64, blobs: &[Blob]) {
        while self.now < to {
            // The price and the pause are the same until `end`.
            let mut end = to;
            for edge in self.prices.iter().map(|p| p.0).chain([self.paused_until]) {
                if edge > self.now {
                    end = end.min(edge);
                }
            }
            let price = self.price_at(self.now);
            let uploads = i64::from(self.now >= self.paused_until);
            self.seconds(end - self.now, price, uploads);
            self.now = end;
        }
        for (owner, account) in self.accounts.iter().enumerate() {
            let renewing = self.holds.iter().filter(|((o, _), h)| {
                *o == owner && h.auto_renew && matches!(h.phase, Phase::Stored(_))
            });
            let billed = renewing.map(|((_, f), _)| u128::from(blobs[*f].billed()));
            assert_eq!(account.renewing, billed.sum::<u128>());
        }
    }

    /// `seconds` of them at the same price, counted one by one.
    fn seconds(&mut self, seconds: u64, price: u128, uploads: i64) {
        for (owner, account) in self.accounts.iter_mut().enumerate() {
            let cost = account.renewing * price;
            let mut unfunded = 0;
            for _ in 0..seconds {
                if cost <= account.balance {
                    account.balance -= cost;
                    self.earned += cost;
                } else {
                    self.earned += account.balance;
                    account.balance = 0;
                    unfunded += 1;
                }
            }
            for ((_, _), hold) in self.holds.iter_mut().filter(|((o, _), _)| *o == owner) {
                if let Phase::Stored(left) = &mut hold.phase {
                    *left -= if hold.auto_renew {
                        unfunded
                    } else {
                        seconds.cast_signed()
                    };
                }
            }
        }
        let uploads = uploads * seconds.cast_signed();
        for open in &mut self.open {
            *open -= uploads;
        }
        for hold in self.holds.values_mut() {
            if let Phase::Requested(left) = &mut hold.phase {
                *left -= uploads;
            }
        }
    }

    /// When the budget of `owner` is empty: `NEVER` with nothing to renew.
    fn empty_at(&self, owner: usize) -> u64 {
        let account = &self.accounts[owner];
        let (mut now, mut balance) = (self.now, account.balance);
        loop {
            let cost = account.renewing * self.price_at(now);
            let next = self.prices.iter().map(|p| p.0).find(|from| *from > now);
            let seconds = balance.checked_div(cost).unwrap_or(u128::MAX);
            match next {
                Some(next) if seconds >= u128::from(next - now) => {
                    balance -= cost * u128::from(next - now);
                    now = next;
                }
                _ if cost == 0 => return NEVER,
                _ => return now + u64::try_from(seconds).unwrap(),
            }
        }
    }

    /// The state and the end of a hold.
    fn end(&self, owner: usize, file: usize) -> (State, u64) {
        let Some(hold) = self.holds.get(&(owner, file)) else {
            return (State::None, 0);
        };
        let after = |from: u64, left: i64| from.checked_add_signed(left).unwrap();
        match hold.phase {
            Phase::Requested(left) => (State::Requested, after(self.now, left)),
            Phase::Stored(left) => {
                let from = if hold.auto_renew {
                    self.empty_at(owner)
                } else {
                    self.now
                };
                let end = if from == NEVER {
                    NEVER
                } else {
                    after(from, left)
                };
                let ended = end <= self.now;
                (if ended { State::Ended } else { State::Stored }, end)
            }
        }
    }

    /// Clears a hold; the deposit it had.
    fn release(&mut self, owner: usize, file: usize, billed: u128) -> u128 {
        let hold = self.holds.remove(&(owner, file)).unwrap();
        match hold.phase {
            Phase::Requested(_) => {
                let back = hold.payer.map_or(0, |_| hold.rent * 9 / 10);
                self.earned += hold.rent - back;
                if let Some(payer) = hold.payer {
                    self.accounts[payer].balance += back;
                }
            }
            Phase::Stored(_) if hold.auto_renew => self.accounts[owner].renewing -= billed,
            Phase::Stored(_) => {}
        }
        if !self.holds.keys().any(|(_, f)| *f == file) {
            self.received[file].fill(false);
        }
        hold.deposit
    }
}

struct Run {
    c: Chain,
    m: Model,
    blobs: Vec<Blob>,
    /// What each kind of step did, for the run to have done all of them.
    did: BTreeMap<&'static str, u32>,
}

fn owners() -> [Wallet; 3] {
    [alice(), bob(), carol()]
}

impl Run {
    fn new() -> Run {
        let mut c = Chain::new();
        // Results and gas are the interpreter's (spec 07 §4.1), only sooner.
        c.node.set_backend(orange_host::Backend::Native);
        let blobs = vec![
            Blob::of(1, 1),
            Blob::of(2, 4_097),
            Blob::of(3, 20_000),
            Blob::of(4, CHUNK_LEN + 100),
        ];
        let out = c.view(&abi("price()", &[]));
        assert_eq!(at(&out, 0), PRICE);
        // One allowance for each owner, larger than any run needs.
        let mut service = ZERO;
        service[..7].copy_from_slice(b"storage");
        for (i, owner) in (1u8..).zip(owners()) {
            let proxy = c.proxy;
            let data = abi(
                "allow(bytes32,address,address,bytes32,uint128)",
                &[
                    num(i),
                    addr(owner.address),
                    addr(proxy),
                    service,
                    num(u128::from(u64::MAX)),
                ],
            );
            let r = c.send_to(&admin(), Some(LEDGER), 1 << 60, &data);
            assert_eq!(r.status, 1);
        }
        let now = c.now();
        let m = Model {
            now,
            // The proxy was made in the third block.
            prices: vec![(T0 + 3, PRICE)],
            paused_until: 0,
            accounts: vec![Account::default(); 3],
            holds: BTreeMap::new(),
            received: blobs
                .iter()
                .map(|b| vec![false; usize::from(b.chunks())])
                .collect(),
            open: vec![0; blobs.len()],
            earned: 0,
        };
        Run {
            c,
            m,
            blobs,
            did: BTreeMap::new(),
        }
    }

    /// Sends `data` in a block at `time`; the model says whether it works.
    fn send(&mut self, from: &Wallet, value: u128, data: &[u8], what: &'static str, works: bool) {
        let proxy = self.c.proxy;
        let hash = self.c.queue(from, Some(proxy), value, data);
        self.c.block_at(self.m.now);
        let status = self.c.receipt(&hash).status;
        assert_eq!(status == 1, works, "{what} at {}", self.m.now);
        if works {
            *self.did.entry(what).or_default() += 1;
        }
    }

    /// A time to go to: often the edge of something.
    fn pass(&mut self, rng: &mut Rng) {
        let mut edges = vec![self.m.paused_until, self.m.prices.last().unwrap().0];
        for (owner, file) in self.m.holds.keys() {
            let end = self.m.end(*owner, *file).1;
            edges.extend([end, end.saturating_add(WEEK), end.saturating_sub(WEEK)]);
        }
        edges.extend((0..3).map(|owner| self.m.empty_at(owner)));
        let near = rng.below(3);
        let far = self.m.now + 40 * DAY;
        edges.retain(|t| *t > self.m.now + 1 && *t < far);
        let time = match rng.below(4) {
            0 | 1 if !edges.is_empty() => rng.pick(&edges) + near - 1,
            2 => self.m.now + 1 + rng.below(10 * DAY),
            _ => self.m.now + 1 + rng.below(4_000),
        };
        self.m.advance(time, &self.blobs);
    }

    fn step(&mut self, rng: &mut Rng) {
        self.pass(rng);
        let (owner, file) = (rng.index(3), rng.index(self.blobs.len()));
        // More often than chance has it, one that is held.
        let held: Vec<(usize, usize)> = self.m.holds.keys().copied().collect();
        let (owner, file) = if held.is_empty() || rng.chance(1, 4) {
            (owner, file)
        } else {
            *rng.pick(&held)
        };
        match rng.below(16) {
            0..=2 => {
                self.request(rng, owner, file);
                if rng.chance(3, 4) {
                    self.m.advance(self.m.now + 1, &self.blobs);
                    self.upload(rng, owner, file);
                }
            }
            3..=5 => self.upload(rng, owner, file),
            6 => self.fund(rng, owner),
            7 => self.withdraw(rng, owner),
            8 | 9 => self.renew(rng, owner, file),
            10 => self.switch(rng, owner, file),
            11 => self.remove(owner, file),
            12 | 13 => self.release(rng),
            14 => self.set_price(rng),
            _ => {
                if rng.chance(1, 2) {
                    self.pause(rng);
                }
            }
        }
    }

    fn request(&mut self, rng: &mut Rng, owner: usize, file: usize) {
        let blob = self.blobs[file].clone();
        let wallet = &owners()[owner];
        let auto_renew = rng.chance(2, 3);
        let id = self.c.fresh();
        let paused = self.m.now < self.m.paused_until;
        let works = !paused && !self.m.holds.contains_key(&(owner, file));
        let how = rng.below(3);
        let periods = if how == 2 { 1 } else { 1 + rng.below(3) };
        let rent = blob.rent_at(periods * PERIOD, self.m.price_at(self.m.now));
        let total = rent + blob.deposit();
        let mut payer = Some(owner);
        let periods32 = u32::try_from(periods).unwrap();
        match how {
            0 => {
                let data = request_call(id, &blob, periods32, auto_renew);
                self.send(wallet, total, &data, "request", works);
            }
            1 => {
                let r = Request {
                    owner: wallet.address,
                    nonce: id,
                    length: blob.len(),
                    root: blob.root,
                    periods: periods32,
                    auto_renew,
                    allowance: ZERO,
                    deadline: self.m.now,
                };
                let signature = sign(&wallet.key, &r.digest(self.c.proxy, CHAIN_ID));
                let by = rng.index(3);
                payer = Some(by);
                let data = r.call(&signature);
                self.send(&owners()[by], total, &data, "requestFor", works);
            }
            _ => {
                payer = None;
                let data = abi(
                    "requestWith(bytes32,bytes32,uint64,bytes32,bool)",
                    &[
                        num(owner as u128 + 1),
                        id,
                        num(blob.len()),
                        blob.root,
                        flag(auto_renew),
                    ],
                );
                self.send(wallet, 0, &data, "requestWith", works);
            }
        }
        if works {
            self.m.open[file] = i64::try_from(DAY).unwrap();
            let hold = Hold {
                phase: Phase::Requested(i64::try_from(DAY).unwrap()),
                auto_renew,
                paid: i64::try_from(periods * PERIOD).unwrap(),
                rent,
                deposit: blob.deposit(),
                payer,
                allowance: how == 2,
            };
            self.m.holds.insert((owner, file), hold);
        }
    }

    /// Some of the chunks, and then the confirmation, seconds apart.
    fn upload(&mut self, rng: &mut Rng, owner: usize, file: usize) {
        let blob = self.blobs[file].clone();
        for index in 0..blob.chunks() {
            if rng.chance(1, 10) {
                continue;
            }
            let place = usize::from(index);
            let known = self.m.holds.keys().any(|(_, f)| *f == file);
            let there = self.m.received[file][place];
            let open = self.m.now >= self.m.paused_until && self.m.open[file] > 0;
            let works = known && (there || open);
            self.send(&owners()[rng.index(3)], 0, &blob.put(index), "put", works);
            self.m.received[file][place] |= works;
            self.m.advance(self.m.now + 1, &self.blobs);
        }
        let whole = self.m.received[file].iter().all(|r| *r);
        let phase = self.m.holds.get(&(owner, file)).map(|h| h.phase);
        let works = match phase {
            None => false,
            Some(Phase::Requested(left)) => left > 0 && whole,
            Some(Phase::Stored(_)) => true,
        };
        let data = confirm_call(owners()[owner].address, blob.id);
        self.send(&owners()[rng.index(3)], 0, &data, "confirm", works);
        if works && matches!(phase, Some(Phase::Requested(_))) {
            let hold = self.m.holds.get_mut(&(owner, file)).unwrap();
            hold.phase = Phase::Stored(hold.paid);
            self.m.earned += hold.rent;
            hold.rent = 0;
            if hold.auto_renew {
                self.m.accounts[owner].renewing += u128::from(blob.billed());
            }
        }
    }

    fn fund(&mut self, rng: &mut Rng, owner: usize) {
        // Up to 20 days of what is renewed at the first price.
        let bytes = self.m.accounts[owner].renewing.max(4_096);
        let value = u128::from(rng.below(20 * DAY)) * bytes * PRICE / 7 * u128::from(rng.below(8));
        let to = owners()[owner].address;
        let data = abi("fund(bytes32,address)", &[self.c.fresh(), addr(to)]);
        self.send(&owners()[rng.index(3)], value, &data, "fund", true);
        self.m.accounts[owner].balance += value;
    }

    fn withdraw(&mut self, rng: &mut Rng, owner: usize) {
        let balance = self.m.accounts[owner].balance;
        let amount = match rng.below(4) {
            0 => balance,
            1 => balance + 1,
            _ => balance / u128::from(1 + rng.below(5)),
        };
        let data = abi("withdraw(bytes32,uint256)", &[self.c.fresh(), num(amount)]);
        let works = amount <= balance;
        self.send(&owners()[owner], 0, &data, "withdraw", works);
        if works {
            self.m.accounts[owner].balance -= amount;
        }
    }

    fn renew(&mut self, rng: &mut Rng, owner: usize, file: usize) {
        let blob = self.blobs[file].clone();
        let hold = self.m.holds.get(&(owner, file)).cloned();
        let (state, end) = self.m.end(owner, file);
        let stored = matches!(state, State::Stored | State::Ended);
        let price = self.m.price_at(self.m.now);
        let of = [addr(owners()[owner].address), blob.id];
        let allowed = hold.as_ref().is_some_and(|h| h.allowance);
        let bought = if rng.chance(if allowed { 4 } else { 1 }, 5) {
            let now = self.m.now;
            let near = end <= now.saturating_add(WEEK) && now < end.saturating_add(WEEK);
            let works = stored && near && allowed;
            let data = abi("renewWith(address,bytes32)", &of);
            self.send(&owners()[rng.index(3)], 0, &data, "renewWith", works);
            works.then_some(1)
        } else {
            let periods = 1 + rng.below(5);
            let left = match hold.map(|h| h.phase) {
                Some(Phase::Stored(left)) => u64::try_from(left).unwrap_or(0),
                _ => 0,
            };
            let time = periods * PERIOD;
            let works = stored && left + time <= 365 * DAY && end.saturating_add(time) > self.m.now;
            let data = abi(
                "renew(bytes32,address,bytes32,uint32)",
                &[self.c.fresh(), of[0], of[1], num(periods)],
            );
            let rent = blob.rent_at(time, price);
            self.send(&owners()[rng.index(3)], rent, &data, "renew", works);
            works.then_some(periods)
        };
        if let Some(periods) = bought {
            self.m.earned += blob.rent_at(periods * PERIOD, price);
            let hold = self.m.holds.get_mut(&(owner, file)).unwrap();
            if let Phase::Stored(left) = &mut hold.phase {
                *left += i64::try_from(periods * PERIOD).unwrap();
            }
        }
    }

    fn switch(&mut self, rng: &mut Rng, owner: usize, file: usize) {
        let on = rng.chance(1, 2);
        let blob = &self.blobs[file];
        let billed = u128::from(blob.billed());
        let data = abi("setAutoRenew(bytes32,bool)", &[blob.id, flag(on)]);
        let works = self.m.holds.contains_key(&(owner, file));
        self.send(&owners()[owner], 0, &data, "setAutoRenew", works);
        if let Some(hold) = self.m.holds.get_mut(&(owner, file)) {
            if hold.auto_renew != on && matches!(hold.phase, Phase::Stored(_)) {
                let renewing = &mut self.m.accounts[owner].renewing;
                *renewing = if on {
                    *renewing + billed
                } else {
                    *renewing - billed
                };
            }
            hold.auto_renew = on;
        }
    }

    fn remove(&mut self, owner: usize, file: usize) {
        let data = abi("remove(bytes32)", &[self.blobs[file].id]);
        let works = self.m.holds.contains_key(&(owner, file));
        self.send(&owners()[owner], 0, &data, "remove", works);
        if works {
            let billed = self.blobs[file].billed();
            self.m.release(owner, file, u128::from(billed));
        }
    }

    /// Tries every hold, some of them too early.
    fn release(&mut self, rng: &mut Rng) {
        let held: Vec<(usize, usize)> = self.m.holds.keys().copied().collect();
        for (owner, file) in held {
            let (state, end) = self.m.end(owner, file);
            let grace = if state == State::Requested { 0 } else { WEEK };
            let works = self.m.now >= end.saturating_add(grace);
            if !works && rng.chance(2, 3) {
                continue;
            }
            let blob = &self.blobs[file];
            let billed = u128::from(blob.billed());
            let data = release_call(owners()[owner].address, blob.id);
            let what = if state == State::Requested {
                "release of a request"
            } else {
                "release"
            };
            let by = rng.index(3);
            let who = owners()[by].address;
            let before = self.c.balance(who);
            self.send(&owners()[by], 0, &data, what, works);
            if works {
                let deposit = self.m.release(owner, file, billed);
                assert_eq!(self.c.balance(who), before + deposit);
            }
            self.m.advance(self.m.now + 1, &self.blobs);
        }
    }

    fn set_price(&mut self, rng: &mut Rng) {
        let (from, last) = *self.m.prices.last().unwrap();
        if from > self.m.now && rng.chance(1, 2) {
            self.send(&admin(), 0, &abi("cancelPrice()", &[]), "cancelPrice", true);
            self.m.prices.pop();
            return;
        }
        let price = u128::from(1 + rng.below(6));
        let data = abi("setPrice(uint256)", &[num(price)]);
        let works = from <= self.m.now;
        self.send(&admin(), 0, &data, "setPrice", works);
        if works {
            let notice = if price > last { PERIOD } else { 0 };
            let at = (self.m.now + notice).max(from + PERIOD);
            self.m.prices.push((at, price));
        }
    }

    fn pause(&mut self, rng: &mut Rng) {
        if self.m.now < self.m.paused_until {
            self.send(&guardian(), 0, &abi("unpause()", &[]), "unpause", true);
            self.m.paused_until = self.m.now;
            return;
        }
        let seconds = 1 + rng.below(WEEK);
        let works = self.m.now >= self.m.paused_until + WEEK;
        let data = abi("pause(uint64)", &[num(seconds)]);
        self.send(&guardian(), 0, &data, "pause", works);
        if works {
            self.m.paused_until = self.m.now + seconds;
        }
    }

    fn check(&mut self) {
        self.c.block_at(self.m.now + 1);
        self.m.advance(self.m.now + 1, &self.blobs);
        let mut owed = self.m.earned;
        for (owner, wallet) in owners().iter().enumerate() {
            for (file, blob) in self.blobs.iter().enumerate() {
                let s = self.c.status(wallet.address, blob.id);
                let what = (self.m.now, owner, file);
                assert_eq!((s.state, s.ends_at), self.m.end(owner, file), "{what:?}");
            }
            let account = &self.m.accounts[owner];
            let renewing = u64::try_from(account.renewing).unwrap();
            assert_eq!(
                self.c.budget(wallet.address),
                (account.balance, renewing, self.m.empty_at(owner))
            );
            owed += account.balance;
        }
        owed += self
            .m
            .holds
            .values()
            .map(|h| h.rent + h.deposit)
            .sum::<u128>();
        let proxy = self.c.proxy;
        assert_eq!(self.c.balance(proxy) + self.collected(), owed);
        assert!(self.c.earned() + self.collected() <= self.m.earned);

        let held = |file: usize| self.m.holds.keys().any(|(_, f)| *f == file);
        let used = (0..self.blobs.len()).filter(|f| held(*f));
        let used: u64 = used.map(|f| self.blobs[f].billed()).sum();
        let chunks = self.m.received.iter().flatten().filter(|r| **r).count();
        assert_eq!(self.c.used(), used);
        assert_eq!(self.c.held(), chunks);
    }

    fn collected(&mut self) -> u128 {
        self.c.balance(BENEFICIARY)
    }

    /// Everything ends, is released and paid out.
    fn wind_up(&mut self) {
        let next = self.m.now + 1;
        self.m.advance(next, &self.blobs);
        for (owner, wallet) in owners().iter().enumerate() {
            for (file, blob) in self.blobs.clone().iter().enumerate() {
                if self.m.holds.contains_key(&(owner, file)) {
                    let data = abi("remove(bytes32)", &[blob.id]);
                    self.send(wallet, 0, &data, "remove", true);
                    self.m.release(owner, file, u128::from(blob.billed()));
                    self.m.advance(self.m.now + 1, &self.blobs);
                }
            }
        }
        for (owner, wallet) in owners().iter().enumerate() {
            let all = self.m.accounts[owner].balance;
            let data = abi("withdraw(bytes32,uint256)", &[self.c.fresh(), num(all)]);
            self.send(wallet, 0, &data, "withdraw", true);
            self.m.accounts[owner].balance = 0;
            self.m.advance(self.m.now + 1, &self.blobs);
        }
        self.check();
        self.m.advance(self.m.now + 1, &self.blobs);
        self.send(&bob(), 0, &abi("collect()", &[]), "collect", true);
        assert_eq!(self.collected(), self.m.earned);
        let proxy = self.c.proxy;
        assert_eq!(self.c.balance(proxy), 0);
        assert_eq!((self.c.used(), self.c.held()), (0, 0));
    }
}

#[test]
fn random_runs_agree_with_a_count_of_every_second() {
    let mut did: BTreeMap<&str, u32> = BTreeMap::new();
    let ran = orange_fuzz::run("file_storage", 8, |rng| {
        let mut run = Run::new();
        for step in 0..60 {
            if step % 20 == 19 {
                let next = run.m.now + 1;
                run.m.advance(next, &run.blobs);
                run.send(&bob(), 0, &abi("collect()", &[]), "collect", true);
            }
            run.step(rng);
            run.check();
        }
        run.wind_up();
        for (what, times) in run.did {
            *did.entry(what).or_default() += times;
        }
    });
    // A case replayed alone need not have done everything.
    if ran > 1 {
        for what in [
            "request",
            "requestFor",
            "requestWith",
            "put",
            "confirm",
            "fund",
            "withdraw",
            "renew",
            "renewWith",
            "setAutoRenew",
            "remove",
            "release",
            "release of a request",
            "setPrice",
            "cancelPrice",
            "pause",
            "unpause",
        ] {
            assert!(did.contains_key(what), "no {what}: {did:?}");
        }
    }
}
