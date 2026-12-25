//! The state file: how far the logs were read, the messages not finished,
//! the proofs that wait out a verifier's delay, and what the day has cost.
//! All but the last can be read from the chains again, so a file that is
//! missing, damaged or of another configuration is not an error; without the
//! file the day's budget starts anew.

use std::collections::BTreeMap;
use std::path::Path;

use orange_abi::types::Hash;
use orange_bridge::messages::SlotValue;
use serde_json::{Value, json};

use crate::config::Config;
use crate::link::Held;
use crate::rpc::{hex, unhex, unhex_array};
use crate::stream::{Entry, Stream};
use crate::wallet::Shares;

/// What is kept of one chain.
#[derive(Debug)]
pub struct Side {
    /// The messages it sent.
    pub stream: Stream,
    /// The roots of the other chain it was given.
    pub held: Vec<Held>,
    /// The day, and what it has cost there, by class.
    pub spent: (u64, [u128; 3]),
    /// The same by sender.
    pub shares: Shares,
}

/// What is written of one chain, as [`Side`] has it.
pub type SideRef<'a> = (&'a Stream, &'a [Held], (u64, [u128; 3]), &'a Shares);

/// What a file belongs to.
fn identity(config: &Config) -> Value {
    let of = |c: &crate::config::ChainConfig| json!([c.chain_id, hex(&c.messenger), c.from_block]);
    json!([
        "orange relay 2",
        of(&config.chains[0]),
        of(&config.chains[1])
    ])
}

/// Replaces the file at `path`, whole or not at all.
///
/// # Errors
/// If it cannot be written.
pub fn write(path: &Path, config: &Config, sides: [SideRef<'_>; 2]) -> Result<(), String> {
    let sides = sides.map(|(stream, roots, (day, spent), shares)| {
        let entry = |(id, e): (&Hash, &Entry)| {
            json!([
                hex(id),
                e.block,
                e.deadline,
                e.callback_gas,
                e.old,
                e.failures,
                e.paid,
                e.nonce,
                hex(&e.sender),
                hex(&e.recipient),
                e.dst_gas
            ])
        };
        let held = |h: &Held| {
            let slot = |(s, v): (&Hash, &SlotValue)| json!([hex(s), hex(&v.value), hex(&v.proof)]);
            json!({
                "height": h.height,
                "root": hex(&h.root),
                "slots": h.slots.iter().map(slot).collect::<Vec<_>>(),
                "ids": h.ids.iter().map(|id| hex(id)).collect::<Vec<_>>(),
                "at": h.at_ms,
            })
        };
        json!({
            "read": stream.read,
            "low": stream.low,
            "high": stream.high,
            "again": stream.again_ms,
            "entries": stream.entries.iter().map(entry).collect::<Vec<_>>(),
            "held": roots.iter().map(held).collect::<Vec<_>>(),
            "day": day,
            "spent": spent.map(|s| s.to_string()),
            "shares": shares.of.iter().map(|(who, s)| json!([hex(who), s.to_string()])).collect::<Vec<_>>(),
            "sharesOf": shares.day,
        })
    });
    let text = json!({ "of": identity(config), "sides": sides }).to_string();
    let new = path.with_extension("new");
    std::fs::write(&new, text).map_err(|e| e.to_string())?;
    std::fs::rename(&new, path).map_err(|e| e.to_string())
}

/// Reads the file at `path`; `None` if there is none.
///
/// # Errors
/// Why it is not used.
pub fn read(path: &Path, config: &Config) -> Result<Option<[Side; 2]>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if value["of"] != identity(config) {
        return Err("it belongs to another configuration".to_owned());
    }
    let sides = &value["sides"];
    match (side(&sides[0]), side(&sides[1])) {
        (Some(a), Some(b)) => Ok(Some([a, b])),
        _ => Err("it is damaged".to_owned()),
    }
}

fn side(v: &Value) -> Option<Side> {
    let mut stream = Stream::default();
    let pair = |v: &Value| Some((v[0].as_u64()?, v[1].as_u64()?));
    if !v["read"].is_null() {
        stream.read = Some(pair(&v["read"])?);
    }
    (stream.low, stream.high) = (pair(&v["low"])?, pair(&v["high"])?);
    stream.again_ms = v["again"].as_u64();
    for e in v["entries"].as_array()? {
        let small = |i: usize| u32::try_from(e[i].as_u64()?).ok();
        let entry = Entry {
            block: e[1].as_u64()?,
            deadline: e[2].as_u64()?,
            callback_gas: small(3)?,
            old: e[4].as_bool()?,
            failures: small(5)?,
            paid: small(6)?,
            nonce: e[7].as_u64()?,
            sender: unhex_array(&e[8])?,
            recipient: unhex_array(&e[9])?,
            dst_gas: small(10)?,
            phase: None,
            since_ms: 0,
            next_ms: 0,
            raced: false,
        };
        stream.entries.insert(unhex_array(&e[0])?, entry);
    }
    let held: Option<Vec<Held>> = v["held"].as_array()?.iter().map(held).collect();
    let wei = |v: &Value| v.as_str()?.parse::<u128>().ok();
    let share = |v: &Value| Some((unhex_array(&v[0])?, wei(&v[1])?));
    let of: Option<_> = v["shares"].as_array()?.iter().map(share).collect();
    let [keys, ends, work] = [0, 1, 2].map(|i| wei(&v["spent"][i]));
    Some(Side {
        stream,
        held: held?,
        spent: (v["day"].as_u64()?, [keys?, ends?, work?]),
        shares: Shares {
            day: v["sharesOf"].as_u64()?,
            of: of?,
        },
    })
}

fn held(v: &Value) -> Option<Held> {
    let slot = |s: &Value| {
        let value = SlotValue {
            value: unhex_array(&s[1])?,
            proof: unhex(s[2].as_str()?)?,
        };
        Some((unhex_array(&s[0])?, value))
    };
    let slots: Option<BTreeMap<Hash, SlotValue>> =
        v["slots"].as_array()?.iter().map(slot).collect();
    Some(Held {
        height: v["height"].as_u64()?,
        root: unhex_array(&v["root"])?,
        slots: slots?,
        ids: v["ids"]
            .as_array()?
            .iter()
            .map(unhex_array)
            .collect::<Option<_>>()?,
        at_ms: v["at"].as_u64()?,
        usable_ms: None,
    })
}
