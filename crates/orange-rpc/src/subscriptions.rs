//! What the node's thread keeps for the WebSocket (spec 20 §8.7): the open
//! sockets, their subscriptions, and the notifications sent after each
//! turn's requests. `eth_subscribe` and `eth_unsubscribe` are served here,
//! every other method by [`Rpc`] as over HTTP.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, Instant};

use orange_host::hash::keccak256;
use serde_json::{Value, json};

use crate::Rpc;
use crate::filter::Filter;
use crate::hex::data;
use crate::http::wait_while;
use crate::methods::{BlockLog, RpcError, param_str};
use crate::ws::{self, Socket, opcode};

/// How often the pool is looked at for `newPendingTransactions` (spec 20
/// §8.7.3).
pub const PENDING_MS: u64 = 200;

/// Most blocks announced in one turn (spec 20 §8.7.3).
pub const BLOCKS_PER_TURN: u64 = 16;

/// How long a block that cannot be read is tried again before the sockets
/// whose subscriptions wait for it are closed (spec 20 §8.7.3).
pub const READ_RETRY_MS: u64 = 1_000;

/// Most log matches made for `logs` subscriptions in one turn, a block's
/// logs counted once for each subscription that reads them (spec 20
/// §8.7.3).
pub const LOG_MATCHES_PER_TURN: usize = 100_000;

/// Most bytes of `logs` notifications sent in one turn, one socket's queue
/// ([`ws::WS_QUEUE_BYTES`]) (spec 20 §8.7.3).
pub const LOG_BYTES_PER_TURN: usize = ws::WS_QUEUE_BYTES;

/// What a subscription announces.
enum Kind {
    Heads,
    Logs(Filter),
    Pending,
}

struct Subscription {
    kind: Kind,
    /// The first height not yet announced.
    next: u64,
}

/// One open socket and its subscriptions, by id.
struct Open {
    socket: Arc<Socket>,
    subscriptions: BTreeMap<String, Subscription>,
}

/// The sockets the node's thread serves.
pub(crate) struct Subscriptions {
    sockets: BTreeMap<u64, Open>,
    next_socket: u64,
    /// Most subscriptions one socket holds.
    max: usize,
    /// Most log matches made in one turn ([`LOG_MATCHES_PER_TURN`]).
    matches: usize,
    /// Most bytes of `logs` notifications sent in one turn
    /// ([`LOG_BYTES_PER_TURN`]).
    bytes: usize,
    /// The logs of the block being announced, kept while a turn's matches
    /// run out before every subscription has read them.
    read: Option<Read>,
    /// The blocks `newHeads` or `logs` could not read at the last turn, by
    /// height, and since when.
    unread: BTreeMap<u64, Instant>,
    /// Random per server, so that ids cannot be guessed.
    seed: u64,
    count: u64,
    /// What `newPendingTransactions` last looked at, while any socket
    /// socket subscribes to `newPendingTransactions`.
    pool: Option<Look>,
}

/// The last look at the pool for `newPendingTransactions`: the hashes it
/// held then, with those seen or announced before while blocks remain to
/// be looked at, when it was, and the first block not yet looked at.
struct Look {
    seen: BTreeSet<[u8; 32]>,
    at: Instant,
    next: u64,
    /// Since when the block at `next` cannot be read, while it cannot be.
    unread: Option<Instant>,
}

/// Whether a block that cannot be read since `since` has been tried for
/// [`READ_RETRY_MS`].
fn given_up(since: Instant) -> bool {
    since.elapsed() >= Duration::from_millis(READ_RETRY_MS)
}

/// The logs of the block at `height`, each with its view, as JSON text,
/// once a notification has carried it.
struct Read {
    height: u64,
    logs: Vec<(BlockLog, Option<String>)>,
}

impl Open {
    /// Ends the subscriptions and closes the socket once what is queued on
    /// it is written: its client missed a block, and learns it so.
    fn fail(&mut self) {
        self.subscriptions.clear();
        self.socket.send(ws::close_frame(ws::status::INTERNAL));
    }
}

/// The pool's transaction hashes.
fn pool_hashes(rpc: &Rpc) -> BTreeSet<[u8; 32]> {
    rpc.node().mempool().iter().map(|tx| tx.hash).collect()
}

/// A notification of `result`, JSON text, under `id`, a `0x` hex id, as a
/// text frame.
fn notification(id: &str, result: &str) -> Vec<u8> {
    let message = format!(
        r#"{{"jsonrpc":"2.0","method":"eth_subscription","params":{{"subscription":"{id}","result":{result}}}}}"#
    );
    ws::encode(opcode::TEXT, message.as_bytes())
}

impl Subscriptions {
    pub(crate) fn new(max: usize, matches: usize, bytes: usize) -> Subscriptions {
        Subscriptions {
            sockets: BTreeMap::new(),
            next_socket: 0,
            max,
            matches,
            bytes,
            read: None,
            unread: BTreeMap::new(),
            seed: RandomState::new().hash_one(1u8),
            count: 0,
            pool: None,
        }
    }

    /// Sockets open.
    pub(crate) fn len(&self) -> usize {
        self.sockets.len()
    }

    /// Opens `socket`; its id.
    pub(crate) fn open(&mut self, socket: Arc<Socket>) -> u64 {
        self.next_socket += 1;
        let open = Open {
            socket,
            subscriptions: BTreeMap::new(),
        };
        self.sockets.insert(self.next_socket, open);
        self.next_socket
    }

    /// Answers one message of socket `id`, a JSON-RPC body, on the socket.
    pub(crate) fn message(&mut self, rpc: &mut Rpc, id: u64, body: &str) {
        let answer = rpc.handle_body_with(body, &mut |rpc, method, params| match method {
            "eth_subscribe" => Some(self.subscribe(rpc, id, params)),
            "eth_unsubscribe" => Some(self.unsubscribe(id, params)),
            _ => None,
        });
        if let Some(open) = self.sockets.get(&id) {
            open.socket
                .send(ws::encode(opcode::TEXT, answer.to_string().as_bytes()));
        }
    }

    fn subscribe(&mut self, rpc: &mut Rpc, id: u64, params: &[Value]) -> Result<Value, RpcError> {
        let kind = match param_str(params, 0)? {
            "newHeads" => Kind::Heads,
            "logs" => {
                let filter = match params.get(1) {
                    None | Some(Value::Null) => Filter::parse(Some(&json!({})))?,
                    given => Filter::parse(given)?,
                };
                rpc.check_new_blocks(&filter.blocks)?;
                Kind::Logs(filter)
            }
            "newPendingTransactions" if params.get(1).and_then(Value::as_bool) == Some(true) => {
                return Err(RpcError::invalid_params(
                    "full pending transactions are not served",
                ));
            }
            "newPendingTransactions" => Kind::Pending,
            other => {
                return Err(RpcError::invalid_params(format!(
                    "unsupported subscription kind: {other}"
                )));
            }
        };
        let max = self.max;
        let held = self.sockets.get(&id).map_or(0, |o| o.subscriptions.len());
        if held >= max {
            return Err(RpcError::server(format!(
                "too many subscriptions on this connection, the limit is {max}"
            )));
        }
        let next = rpc.block_number()? + 1;
        if matches!(kind, Kind::Pending) && self.pool.is_none() {
            self.pool = Some(Look {
                seen: pool_hashes(rpc),
                at: Instant::now(),
                next,
                unread: None,
            });
        }
        self.count += 1;
        let mut preimage = self.seed.to_be_bytes().to_vec();
        preimage.extend_from_slice(&self.count.to_be_bytes());
        let sub = data(&keccak256(&preimage)[..16]);
        if let Some(open) = self.sockets.get_mut(&id) {
            open.subscriptions
                .insert(sub.clone(), Subscription { kind, next });
        }
        Ok(json!(sub))
    }

    fn unsubscribe(&mut self, id: u64, params: &[Value]) -> Result<Value, RpcError> {
        let sub = param_str(params, 0)?;
        let removed = self
            .sockets
            .get_mut(&id)
            .and_then(|o| o.subscriptions.remove(sub));
        Ok(json!(removed.is_some()))
    }

    /// Forgets the sockets that closed, and with them their subscriptions.
    pub(crate) fn sweep(&mut self) {
        self.sockets.retain(|_, o| o.socket.is_alive());
    }

    /// Waits, at most `wait`, for what is queued on the sockets to be
    /// written, then closes them all.
    pub(crate) fn close_all(&mut self, wait: Duration) {
        let sockets = &self.sockets;
        wait_while(wait, || {
            sockets
                .values()
                .any(|o| o.socket.is_alive() && o.socket.queued() > 0)
        });
        for open in self.sockets.values() {
            open.socket.close();
        }
        self.sockets.clear();
    }

    /// Sends what the subscriptions announce since the last turn: the
    /// blocks executed since, at most [`BLOCKS_PER_TURN`] of them, and the
    /// pool's new transactions once [`PENDING_MS`] has passed since it was
    /// last looked at.
    pub(crate) fn notify(&mut self, rpc: &mut Rpc) {
        self.sweep();
        let subs = || self.sockets.values().flat_map(|o| o.subscriptions.values());
        let pending = subs().any(|s| matches!(s.kind, Kind::Pending));
        if !pending {
            self.pool = None;
        }
        if self.waits_from(0).is_some() {
            self.blocks(rpc);
        }
        self.pending(rpc);
    }

    /// The first block from `from` on that a `newHeads` or `logs`
    /// subscription announces next.
    fn waits_from(&self, from: u64) -> Option<u64> {
        self.sockets
            .values()
            .flat_map(|o| o.subscriptions.values())
            .filter(|s| !matches!(s.kind, Kind::Pending) && s.next >= from)
            .map(|s| s.next)
            .min()
    }

    /// Announces the blocks subscriptions wait for up to the head, at most
    /// [`BLOCKS_PER_TURN`] of them, running the node's background work
    /// before each. Each `logs` subscription matches every log of the block
    /// once, and a log's view is written once for all of them; once a turn
    /// has made [`Subscriptions::matches`] matches or sent
    /// [`Subscriptions::bytes`] bytes of their notifications, the
    /// subscriptions that have not read the block yet read it next turn.
    /// A socket closed, as one whose queue overflowed is, is skipped.
    /// Subscriptions whose block cannot be read stay at it while the others
    /// go on: the next turn tries it again, until after [`READ_RETRY_MS`]
    /// their sockets are closed.
    #[allow(clippy::too_many_lines)]
    fn blocks(&mut self, rpc: &mut Rpc) {
        let Ok(head) = rpc.block_number() else { return };
        let unread = std::mem::take(&mut self.unread);
        let mut spent = 0;
        let mut written = 0;
        let mut from = 0;
        for _ in 0..BLOCKS_PER_TURN {
            let Some(height) = self.waits_from(from).filter(|h| *h <= head) else {
                return;
            };
            from = height + 1;
            rpc.run_background();
            let subs = || {
                self.sockets
                    .values()
                    .flat_map(|o| o.subscriptions.values())
                    .filter(|s| s.next == height)
            };
            let heads = subs().any(|s| matches!(s.kind, Kind::Heads));
            let logs = subs().any(|s| matches!(s.kind, Kind::Logs(_)));
            let head = heads.then(|| rpc.head_json(height)).transpose();
            let no_head = head.is_err();
            let head = head.ok().flatten().flatten().map(|head| head.to_string());
            if logs && self.read.as_ref().is_none_or(|r| r.height != height) {
                self.read = rpc.block_logs(height, &|_| true).ok().map(|logs| Read {
                    height,
                    logs: logs.into_iter().map(|log| (log, None)).collect(),
                });
            }
            let no_logs = logs && self.read.is_none();
            let mut give_up = false;
            if no_head || no_logs {
                let since = unread.get(&height).copied().unwrap_or_else(Instant::now);
                self.unread.insert(height, since);
                give_up = given_up(since);
            }
            let mut cut = false;
            for open in self.sockets.values_mut() {
                let mut missed = false;
                let socket = &open.socket;
                for (id, sub) in open
                    .subscriptions
                    .iter_mut()
                    .filter(|(_, s)| s.next == height && socket.is_alive())
                {
                    match &sub.kind {
                        Kind::Heads if no_head => {
                            missed = true;
                            continue;
                        }
                        Kind::Logs(_) if no_logs => {
                            missed = true;
                            continue;
                        }
                        Kind::Heads => {
                            if let Some(head) = &head {
                                socket.send(notification(id, head));
                            }
                        }
                        Kind::Logs(_)
                            if spent > 0 && (spent >= self.matches || written >= self.bytes) =>
                        {
                            cut = true;
                            continue;
                        }
                        Kind::Logs(filter) => {
                            let read = self.read.as_mut().map_or(&mut [][..], |r| &mut r.logs);
                            spent += read.len();
                            for (log, view) in
                                read.iter_mut().filter(|(l, _)| filter.matches(&l.log))
                            {
                                let view = view.get_or_insert_with(|| log.view().to_string());
                                let frame = notification(id, view);
                                written += frame.len();
                                socket.send(frame);
                            }
                        }
                        Kind::Pending => {}
                    }
                    sub.next = height + 1;
                }
                if missed && give_up {
                    open.fail();
                }
            }
            if cut {
                return;
            }
            self.read = None;
        }
    }

    /// Announces, once [`PENDING_MS`] has passed since the last look, the
    /// transactions the pool holds, or the blocks executed since hold (at
    /// most [`BLOCKS_PER_TURN`] of them a look), that the pool did not hold
    /// at the last look: a transaction pooled and mined between two looks
    /// is announced all the same. One seen at a look stays seen until the
    /// blocks executed by then are read, so that it is not announced again
    /// from a block a later look reads. A block that cannot be read is
    /// where the next look starts, until after [`READ_RETRY_MS`] the
    /// sockets that subscribe are closed.
    fn pending(&mut self, rpc: &mut Rpc) {
        let Some(look) = &self.pool else { return };
        if look.at.elapsed() < Duration::from_millis(PENDING_MS) {
            return;
        }
        let Ok(head) = rpc.block_number() else { return };
        let last = head.min(look.next.saturating_add(BLOCKS_PER_TURN - 1));
        let mut candidates = Vec::new();
        let mut next = look.next;
        let mut unread = None;
        while next <= last && unread.is_none() {
            if let Ok(found) = rpc.header_at(next) {
                candidates.extend(found.unwrap_or_default().0.tx_hashes.0);
                next += 1;
            } else {
                unread = Some(
                    look.unread
                        .filter(|_| next == look.next)
                        .unwrap_or_else(Instant::now),
                );
            }
        }
        let now = pool_hashes(rpc);
        candidates.extend(now.iter().copied());
        let mut new = Vec::new();
        let mut told = BTreeSet::new();
        for hash in candidates {
            if !look.seen.contains(&hash) && told.insert(hash) {
                new.push(json!(data(&hash)));
            }
        }
        let give_up = unread.is_some_and(given_up);
        for open in self.sockets.values_mut() {
            let pending = open
                .subscriptions
                .iter()
                .filter(|(_, s)| matches!(s.kind, Kind::Pending));
            let mut missed = false;
            for (id, _) in pending {
                missed = give_up;
                for hash in &new {
                    open.socket.send(notification(id, &hash.to_string()));
                }
            }
            if missed {
                open.fail();
            }
        }
        // While blocks remain to be read, what was seen or announced may
        // still lie in them, and stays seen until they are read.
        let mut seen = now;
        if next <= head {
            seen.extend(look.seen.iter().copied());
            seen.extend(told);
        }
        self.pool = Some(Look {
            seen,
            at: Instant::now(),
            next,
            unread,
        });
    }
}
