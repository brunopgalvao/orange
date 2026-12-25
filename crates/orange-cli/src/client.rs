//! What the `orange` tooling needs from a running node: JSON-RPC calls over
//! HTTP, the status document, legacy transactions signed for the chain, and
//! one account whose transactions are seen through ([`Account`]).

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_host::hash::keccak256;
use orange_metrics::Status;
use orange_rlp::{encode_bytes, encode_list, encode_uint};
use orange_rpc::methods::data;
use serde_json::{Value, json};

/// How long a connection attempt may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one request may take once connected: a node answers between
/// its consensus steps, and a slow block execution comes first.
pub const READ_TIMEOUT: Duration = Duration::from_mins(2);

/// `addr` without an `http://` prefix or a trailing slash.
#[must_use]
pub fn host_port(addr: &str) -> &str {
    addr.trim_start_matches("http://").trim_end_matches('/')
}

/// Sends one HTTP request to `addr` and returns the body of a `200` response.
///
/// # Errors
/// A message naming `what` and what went wrong: no such address, no
/// connection, an I/O failure, a malformed response or another status.
pub fn exchange(addr: &str, what: &str, request: &str) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("{what}: {e}");
    let target = host_port(addr)
        .to_socket_addrs()
        .ok()
        .and_then(|mut all| all.next())
        .ok_or_else(|| format!("{what}: {addr} is not a host:port address"))?;
    let mut stream = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT).map_err(fail)?;
    stream.set_read_timeout(Some(READ_TIMEOUT)).map_err(fail)?;
    stream.write_all(request.as_bytes()).map_err(fail)?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(fail)?;
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return Err(format!("{what}: malformed HTTP response"));
    };
    let status_line = head.lines().next().unwrap_or_default();
    if status_line.split_whitespace().nth(1) != Some("200") {
        return Err(format!("{what}: {status_line}: {body}"));
    }
    Ok(body.to_owned())
}

/// Why a call has no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What to tell the user.
    pub message: String,
    /// Whether the node answered, with an error of the method. If not, it
    /// may be away, and may have done what it was asked.
    pub answered: bool,
}

/// Calls JSON-RPC `method` with `params` on the node at `addr` and returns
/// its result.
///
/// # Errors
/// The transport error, or the node's error for the method.
pub fn request(addr: &str, method: &str, params: &Value) -> Result<Value, Failure> {
    let away = |message: String| Failure {
        message,
        answered: false,
    };
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        host_port(addr),
        body.len()
    );
    let reply = exchange(addr, &format!("{addr} {method}"), &request).map_err(away)?;
    let mut v: Value = serde_json::from_str(&reply)
        .ok()
        .ok_or_else(|| away(format!("{addr} {method}: not a JSON-RPC response")))?;
    if let Some(error) = v.get("error") {
        let message = error.get("message").and_then(Value::as_str);
        return Err(Failure {
            message: format!("{addr} {method}: {}", message.unwrap_or("error")),
            answered: true,
        });
    }
    Ok(v.get_mut("result").map_or(Value::Null, Value::take))
}

/// [`request`], with the message alone if it fails.
///
/// # Errors
/// The transport error, or the node's error message for the method.
pub fn call(addr: &str, method: &str, params: &Value) -> Result<Value, String> {
    request(addr, method, params).map_err(|f| f.message)
}

/// A quantity (`0x` hex) result as a number.
///
/// # Errors
/// If `v` is not a quantity.
pub fn quantity(v: &Value) -> Result<u64, String> {
    v.as_str()
        .and_then(|s| orange_rpc::methods::parse_quantity(s).ok())
        .ok_or_else(|| format!("expected a quantity, got {v}"))
}

/// The node's `GET /status` document (spec 11 §6).
///
/// # Errors
/// If the node cannot be reached or the document does not parse.
pub fn status(addr: &str) -> Result<Status, String> {
    crate::doctor::parse_status(&crate::doctor::get(host_port(addr), "/status")?)
}

/// The Ethereum address of a consensus key: the last 20 bytes of its
/// validator id (spec 13 §2.2).
///
/// # Panics
/// Never: a validator id is 32 bytes.
#[must_use]
pub fn address(key: &SigningKey) -> [u8; 20] {
    orange_node::validator_id(key)[12..]
        .try_into()
        .expect("20 bytes")
}

/// A legacy EIP-155 transaction signed by `key` for `chain_id`; without a
/// `to` it creates a contract.
///
/// # Panics
/// Never: signing a 32-byte digest with a valid key cannot fail.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn legacy_tx(
    key: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas: u64,
    to: impl Into<Option<[u8; 20]>>,
    value: u128,
    input: &[u8],
) -> Vec<u8> {
    let to = to.into();
    let fields = |out: &mut Vec<u8>| {
        out.extend(orange_eth::legacy_unsigned(
            nonce, gas_price, gas, to, value, input,
        ));
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    encode_uint(u128::from(chain_id), &mut unsigned);
    encode_uint(0, &mut unsigned);
    encode_uint(0, &mut unsigned);
    let mut list = Vec::new();
    encode_list(&unsigned, &mut list);
    let sig = orange_node::sign_recoverable(key, &keccak256(&list)).expect("a digest signs");
    let strip = |b: &[u8]| b[b.iter().take_while(|x| **x == 0).count()..].to_vec();
    let mut signed = Vec::new();
    fields(&mut signed);
    encode_uint(
        u128::from(chain_id) * 2 + 35 + u128::from(sig[64]),
        &mut signed,
    );
    encode_bytes(&strip(&sig[..32]), &mut signed);
    encode_bytes(&strip(&sig[32..64]), &mut signed);
    let mut out = Vec::new();
    encode_list(&signed, &mut out);
    out
}

/// Polls `check` every 250 ms until it holds or `timeout` passes.
///
/// # Errors
/// `what` with the time waited, when it does not hold in time.
pub fn poll_until(
    timeout: Duration,
    what: &str,
    check: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        if check() {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(format!(
                "{what} within {:.1}s",
                started.elapsed().as_secs_f64()
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Waits for the receipt of transaction `hash` and returns it. A deadline
/// already passed means no waiting at all: the error comes before the
/// first request.
///
/// # Errors
/// A transport or node error, or `what` when no receipt arrives in time.
pub fn wait_receipt(
    addr: &str,
    hash: &str,
    what: &str,
    deadline: Instant,
) -> Result<Value, String> {
    loop {
        if Instant::now() >= deadline {
            return Err(format!("{what}: no receipt for {hash} before the timeout"));
        }
        let receipt = call(addr, "eth_getTransactionReceipt", &json!([hash]))?;
        if !receipt.is_null() {
            return Ok(receipt);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// How often a node that is away is tried again.
const AWAY: Duration = Duration::from_millis(500);

/// A node a command works with for a while. Once it has answered, the
/// command waits for it when it is away, such as while it restarts, until
/// the deadline; one that never answered is more likely a wrong address.
pub struct Node<'a> {
    rpc: &'a str,
    deadline: Instant,
    answered: Cell<bool>,
    /// How often a call found it away.
    away: Cell<u64>,
}

impl<'a> Node<'a> {
    /// The node at `rpc`, for as long as until `deadline`.
    #[must_use]
    pub fn new(rpc: &'a str, deadline: Instant) -> Node<'a> {
        Node {
            rpc,
            deadline,
            answered: Cell::new(false),
            away: Cell::new(0),
        }
    }

    /// Its JSON-RPC address.
    #[must_use]
    pub fn rpc(&self) -> &str {
        self.rpc
    }

    /// [`request`] to the node, again while it is away.
    ///
    /// # Errors
    /// The node's error, or that it is away.
    pub fn ask(&self, method: &str, params: &Value) -> Result<Value, Failure> {
        let mut told = false;
        loop {
            let result = request(self.rpc, method, params);
            let gone = result.as_ref().is_err_and(|f| !f.answered);
            if !gone {
                self.answered.set(true);
            }
            if !gone || !self.answered.get() || Instant::now() >= self.deadline {
                return result;
            }
            self.away.set(self.away.get() + 1);
            if let (Err(why), false) = (&result, told) {
                eprintln!("{}: waiting for the node", why.message);
                told = true;
            }
            std::thread::sleep(AWAY);
        }
    }

    /// [`Node::ask`], with the message alone if it fails.
    ///
    /// # Errors
    /// The node's error message, or that it is away.
    pub fn call(&self, method: &str, params: &Value) -> Result<Value, String> {
        self.ask(method, params).map_err(|f| f.message)
    }

    /// Waits a moment for `what`.
    ///
    /// # Errors
    /// At the deadline.
    pub fn pause(&self, what: &str) -> Result<(), String> {
        if Instant::now() >= self.deadline {
            return Err(format!(
                "still waiting for {what} at the timeout; the same command goes on from here"
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
        Ok(())
    }

    /// The time of the last block, in Unix seconds.
    ///
    /// # Errors
    /// See [`Node::call`].
    pub fn time(&self) -> Result<u64, String> {
        let block = self.call("eth_getBlockByNumber", &json!(["latest", false]))?;
        quantity(&block["timestamp"])
    }

    /// The id of the node's chain, which has to be `meant` if that is given.
    ///
    /// # Errors
    /// If the node does not answer or is on another chain.
    pub fn chain(&self, meant: Option<u64>) -> Result<u64, String> {
        let found = quantity(&self.call("eth_chainId", &json!([]))?)?;
        match meant.filter(|c| *c != found) {
            None => Ok(found),
            Some(meant) => Err(format!(
                "{} is on chain {found}, not {meant}: nothing was sent",
                self.rpc()
            )),
        }
    }
}

/// How long nothing may happen before a transaction that waits is sent
/// again, at a higher price: the pool may have dropped it for others that
/// pay more, or the base fee may have passed what it offers.
pub const STALL: Duration = Duration::from_secs(20);

/// How many times the suggested price a transaction that waits may offer.
pub const MAX_RAISE: u128 = 10;

/// The pool's answer to a transaction in another's place for too little.
pub const UNDERPRICED: &str = "underpriced";

/// The kernel's answer to a transaction whose nonce is used.
pub const USED: &str = "nonce too low";

/// One transaction to send.
pub struct Tx<'a> {
    /// The recipient; without one it creates a contract.
    pub to: Option<[u8; 20]>,
    /// Wei.
    pub value: u128,
    /// Gas limit.
    pub gas: u64,
    /// Calldata, or the creation code.
    pub input: &'a [u8],
}

/// The account of a key on the node's chain, for a command that sends one
/// transaction after the other and can be run again at any time.
pub struct Account<'a> {
    /// The node it sends through.
    pub node: &'a Node<'a>,
    /// Its key, which appears in no message.
    pub key: &'a SigningKey,
    /// The chain it signs for: the node's.
    pub chain: u64,
    stall: Duration,
}

impl<'a> Account<'a> {
    /// The account of `key` on the chain of `node`, which has to be `meant`
    /// if that is given; see [`STALL`] for `stall`.
    ///
    /// # Errors
    /// See [`Node::chain`].
    pub fn open(
        node: &'a Node<'a>,
        key: &'a SigningKey,
        meant: Option<u64>,
        stall: Duration,
    ) -> Result<Account<'a>, String> {
        // Asked once: what is signed for is the answer that was checked.
        let chain = node.chain(meant)?;
        Ok(Account {
            node,
            key,
            chain,
            stall,
        })
    }

    /// Its address.
    #[must_use]
    pub fn address(&self) -> [u8; 20] {
        address(self.key)
    }

    /// Its nonce at block `at`.
    ///
    /// # Errors
    /// See [`Node::call`].
    pub fn nonce(&self, at: &str) -> Result<u64, String> {
        let params = json!([data(&self.address()), at]);
        quantity(&self.node.call("eth_getTransactionCount", &params)?)
    }

    /// What the node suggests to pay for gas.
    ///
    /// # Errors
    /// See [`Node::call`].
    pub fn price(&self) -> Result<u128, String> {
        quantity(&self.node.call("eth_gasPrice", &json!([]))?).map(u128::from)
    }

    /// What to offer after `price` had no effect: a tenth more at least, or
    /// the pool takes no transaction in another's place (spec 14 §2). At
    /// most [`MAX_RAISE`] times what the node suggests: while the chain
    /// stands still no price helps, and the last one is paid when it goes on.
    ///
    /// # Errors
    /// See [`Node::call`].
    pub fn raised(&self, price: u128) -> Result<u128, String> {
        let suggested = self.price()?;
        let most = suggested.saturating_add(1).saturating_mul(MAX_RAISE);
        let more = price.saturating_mul(11) / 10 + 1;
        Ok(more.min(most).max(price).max(suggested))
    }

    /// Hands a signed transaction to the node; its hash.
    ///
    /// # Errors
    /// See [`Node::call`].
    pub fn submit(&self, raw: &[u8]) -> Result<String, String> {
        self.node
            .call("eth_sendRawTransaction", &json!([data(raw)]))
            .map(|_| data(&keccak256(raw)))
    }

    /// `tx` signed with `nonce` at `price`.
    #[must_use]
    pub fn sign(&self, nonce: u64, price: u128, tx: &Tx<'_>) -> Vec<u8> {
        legacy_tx(
            self.key, self.chain, nonce, price, tx.gas, tx.to, tx.value, tx.input,
        )
    }

    /// Waits for what the account has in the node's pool that can run, such
    /// as what an earlier run of the command sent, as long as it runs: what
    /// stays is replaced.
    ///
    /// # Errors
    /// See [`Node::call`] and [`Node::pause`].
    pub fn settle(&self) -> Result<(), String> {
        let (mut nonce, mut moved) = (self.nonce("latest")?, Instant::now());
        while moved.elapsed() < self.stall && self.nonce("pending")? > nonce {
            self.node.pause("the account's earlier transactions")?;
            let now = self.nonce("latest")?;
            if now > nonce {
                (nonce, moved) = (now, Instant::now());
            }
        }
        Ok(())
    }

    /// Sends `tx` and waits until it ran, offering more while it does not;
    /// its receipt. `None` if the account's nonce turns out to be used by
    /// something else, such as what an earlier run sent through a node that
    /// was ahead of this one, or the signal of the validator whose account
    /// it is (spec 13 §8.2): the caller looks at the chain again. So too if
    /// the nonce is no longer `seen`, which the caller read before it looked:
    /// something ran since, such as the same command run by somebody else.
    ///
    /// # Errors
    /// If the node refuses it, it reverts, or it does not run in time.
    pub fn send(&self, what: &str, tx: &Tx<'_>, seen: u64) -> Result<Option<Value>, String> {
        self.settle()?;
        let nonce = self.nonce("latest")?;
        if nonce != seen {
            self.node.pause(what)?;
            return Ok(None);
        }
        let mut price = self.price()?;
        let (mut hashes, mut used) = (Vec::new(), false);
        loop {
            let raw = self.sign(nonce, price, tx);
            let away = self.node.away.get();
            match self.submit(&raw) {
                Ok(hash) => hashes.push(hash),
                Err(e) if e.contains(UNDERPRICED) => {}
                Err(e) if e.contains(USED) => {
                    // The answer to the first try may be what got lost.
                    if self.node.away.get() > away {
                        hashes.push(data(&keccak256(&raw)));
                    }
                    used = true;
                }
                Err(e) => return Err(format!("{what}: {e}")),
            }
            let sent = Instant::now();
            // Once the nonce is used, the receipts are looked for once more.
            let mut over = used && hashes.is_empty();
            while !over && sent.elapsed() < self.stall {
                // The nonce first: what it has passed has a receipt by then.
                used |= self.nonce("latest")? > nonce;
                over = used;
                for hash in &hashes {
                    let receipt = self
                        .node
                        .call("eth_getTransactionReceipt", &json!([hash]))?;
                    match receipt["status"].as_str() {
                        Some("0x1") => return Ok(Some(receipt)),
                        Some(_) => return Err(format!("{what} {hash} failed")),
                        None => {}
                    }
                }
                self.node.pause(what)?;
            }
            if used {
                self.node.pause(what)?;
                return Ok(None);
            }
            price = self.raised(price)?;
        }
    }
}
