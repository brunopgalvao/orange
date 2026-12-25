//! Messages between two orange chains (spec 26): the message a `Messenger`
//! logs and its id, the slots the other chain proves, the proofs its
//! `OrangeStateVerifier` takes, and the calls a relayer makes.

use orange_abi::types::{Address, Hash};
use orange_trie::{Proof, keccak256};

use crate::abi::{self, Value};

/// The struct `Message` of `IMessenger` in a signature.
pub const MESSAGE: &str = "(uint64,address,uint64,address,uint64,address,address,uint64,uint32,uint32,uint64,address,uint256,bytes)";

/// Most bytes of a payload (`Messenger.MAX_PAYLOAD`).
pub const MAX_PAYLOAD: usize = 4_096;

/// The most a route's `maxDstGas` should be between two orange chains (spec
/// 26 §8): with this much for the recipient, a delivery of the longest
/// payload with the deepest proof that also creates the balance it brings
/// still fits the 16 777 216 gas of one transaction (spec 20 §2).
/// `tests/messages_gas.rs` measures it.
pub const MAX_DST_GAS: u32 = 15_000_000;

/// The slot of `Messenger`'s `clock` (spec 26 §2.2).
pub const CLOCK_SLOT: Hash = {
    let mut w = [0; 32];
    w[31] = 2;
    w
};

/// The topic of `MessageSent`.
#[must_use]
pub fn sent_topic() -> Hash {
    keccak256(format!("MessageSent(bytes32,uint64,address,{MESSAGE})").as_bytes())
}

/// The slot of `sent[id]`.
#[must_use]
pub fn sent_slot(id: &Hash) -> Hash {
    keccak256(&[&id[..], &[0; 32]].concat())
}

/// The slot of `received[id]`.
#[must_use]
pub fn received_slot(id: &Hash) -> Hash {
    let mut one = [0; 32];
    one[31] = 1;
    keccak256(&[&id[..], &one].concat())
}

/// Gas with which a `timeOut` or `confirm` whose call has `length` bytes of
/// data goes through, its callback apart: the refund included, whatever its
/// proofs and payload are (spec 26 §8.2).
#[must_use]
pub fn end_gas(length: usize) -> u64 {
    400_000 + 45 * length as u64
}

/// A message between two messengers (spec 26 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Message {
    pub src_chain: u64,
    pub src_messenger: Address,
    pub nonce: u64,
    pub sender: Address,
    pub dst_chain: u64,
    pub dst_messenger: Address,
    pub recipient: Address,
    pub deadline: u64,
    pub dst_gas: u32,
    pub callback_gas: u32,
    pub asset_chain: u64,
    pub asset: Address,
    pub amount: Hash,
    pub payload: Vec<u8>,
}

/// The integer in an ABI word, if it fits.
fn uint(word: &[u8]) -> Option<u64> {
    let (high, low) = word.split_at(24);
    high.iter().all(|b| *b == 0).then_some(())?;
    Some(u64::from_be_bytes(low.try_into().ok()?))
}

impl Message {
    /// The struct as an ABI value.
    #[must_use]
    pub fn value(&self) -> Value {
        let num = |v: u64| Value::uint(u128::from(v));
        Value::Tuple(vec![
            num(self.src_chain),
            Value::address(&self.src_messenger),
            num(self.nonce),
            Value::address(&self.sender),
            num(self.dst_chain),
            Value::address(&self.dst_messenger),
            Value::address(&self.recipient),
            num(self.deadline),
            num(u64::from(self.dst_gas)),
            num(u64::from(self.callback_gas)),
            num(self.asset_chain),
            Value::address(&self.asset),
            Value::Word(self.amount),
            Value::Bytes(self.payload.clone()),
        ])
    }

    /// `keccak256(abi.encode(uint8 1, message))`.
    #[must_use]
    pub fn id(&self) -> Hash {
        keccak256(&abi::encode(&[Value::uint(1), self.value()]))
    }

    /// The message in the data of a `MessageSent` log, `None` if it is not
    /// the encoding of one.
    #[must_use]
    pub fn from_log(data: &[u8]) -> Option<Message> {
        let body = data.get(32..)?;
        let word = |i: usize| body.get(32 * i..32 * i + 32);
        let number = |i: usize| uint(word(i)?);
        let address = |i: usize| -> Option<Address> { word(i)?[12..].try_into().ok() };
        let length = usize::try_from(uint(word(14)?)?).ok()?;
        let end = length.checked_add(480)?;
        let message = Message {
            src_chain: number(0)?,
            src_messenger: address(1)?,
            nonce: number(2)?,
            sender: address(3)?,
            dst_chain: number(4)?,
            dst_messenger: address(5)?,
            recipient: address(6)?,
            deadline: number(7)?,
            dst_gas: u32::try_from(number(8)?).ok()?,
            callback_gas: u32::try_from(number(9)?).ok()?,
            asset_chain: number(10)?,
            asset: address(11)?,
            amount: word(12)?.try_into().ok()?,
            payload: body.get(480..end)?.to_vec(),
        };
        // One encoding only: whatever else the words held was not a message.
        (abi::encode(&[message.value()]) == data).then_some(message)
    }

    fn relay(&self, function: &str, height: u64, proof: Vec<u8>) -> Vec<u8> {
        abi::call(
            &format!("{function}({MESSAGE},uint64,bytes)"),
            &[
                self.value(),
                Value::uint(u128::from(height)),
                Value::Bytes(proof),
            ],
        )
    }

    /// `deliver`, given `sent[id]` at `height` of the source.
    #[must_use]
    pub fn deliver(&self, height: u64, sent: &SlotValue) -> Vec<u8> {
        self.relay("deliver", height, sent.argument())
    }

    /// `timeOut`, given `clock` and `received[id]` at `height` of the
    /// destination.
    #[must_use]
    pub fn time_out(&self, height: u64, clock: &SlotValue, received: &SlotValue) -> Vec<u8> {
        let proof = abi::encode(&[
            Value::Bytes(clock.argument()),
            Value::Bytes(received.argument()),
        ]);
        self.relay("timeOut", height, proof)
    }

    /// `confirm`, given `received[id]` at `height` of the destination.
    #[must_use]
    pub fn confirm(&self, height: u64, received: &SlotValue) -> Vec<u8> {
        self.relay("confirm", height, received.argument())
    }
}

/// What a storage slot held, proven present or absent (spec 26 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotValue {
    /// The value, zero if the slot is absent.
    pub value: Hash,
    /// The proof, in the encoding of spec 10 §5.1.
    pub proof: Vec<u8>,
}

impl SlotValue {
    /// The slot value that `elements` prove, the `proof` array of
    /// `eth_getProof` (spec 20 §4), for `slot` of `account` in the state of
    /// `root`; `None` if they do not prove `value` there, as the verifier
    /// checks it.
    #[must_use]
    pub fn new(
        root: &Hash,
        account: &Address,
        slot: &Hash,
        value: Hash,
        elements: &[Vec<u8>],
    ) -> Option<SlotValue> {
        // The array leaves out the sibling count the encoding begins with.
        let siblings = u16::try_from(elements.len().checked_sub(1)?).ok()?;
        let mut proof = siblings.to_le_bytes().to_vec();
        for element in elements {
            proof.extend_from_slice(element);
        }
        let key = [b"slot/", &account[..], &slot[..]].concat();
        let decoded = Proof::decode(&proof).ok()?;
        let found = decoded.verify(keccak256, root, &key).ok()?;
        let expected = (value != [0; 32]).then(|| keccak256(&value));
        (found == expected).then_some(SlotValue { value, proof })
    }

    /// `abi.encode(bytes32 value, bytes proof)`.
    fn argument(&self) -> Vec<u8> {
        abi::encode(&[Value::Word(self.value), Value::Bytes(self.proof.clone())])
    }

    /// The value as an integer, `u64::MAX` if it is larger.
    #[must_use]
    pub fn number(&self) -> u64 {
        uint(&self.value).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> Message {
        Message {
            src_chain: 1,
            src_messenger: [2; 20],
            nonce: 3,
            sender: [4; 20],
            dst_chain: 5,
            dst_messenger: [6; 20],
            recipient: [7; 20],
            deadline: 8,
            dst_gas: 9,
            callback_gas: 10,
            asset_chain: 11,
            asset: [12; 20],
            amount: [13; 32],
            payload: vec![14; 33],
        }
    }

    #[test]
    fn slots_are_the_protocols() {
        assert_eq!(sent_slot(&[0x11; 32])[..4], [0x5c, 0x75, 0xbb, 0x37]);
        assert_eq!(received_slot(&[0x11; 32])[..4], [0x7d, 0xeb, 0x3b, 0x60]);
    }

    #[test]
    fn only_the_encoding_of_a_message_decodes() {
        let m = message();
        let data = abi::encode(&[m.value()]);
        assert_eq!(Message::from_log(&data), Some(m.clone()));
        assert_ne!(m.id(), Message { nonce: 4, ..m }.id());
        for end in [0, 31, 100, 32 * 15, data.len() - 32, data.len() - 1] {
            assert_eq!(Message::from_log(&data[..end]), None, "{end}");
        }
        // A number too large, a dirty address, another offset, a length past the end.
        for at in [32, 32 * 2, 32 * 14, 32 * 15] {
            let mut bad = data.clone();
            bad[at] = 1;
            assert_eq!(Message::from_log(&bad), None, "{at}");
        }
    }

    #[test]
    fn slot_values_are_checked_as_the_verifier_checks_them() {
        let (account, slot, value) = ([1; 20], [2; 32], [3; 32]);
        let mut trie = orange_trie::Trie::new();
        trie.insert(b"other", b"x");
        trie.insert(&[b"slot/", &account[..], &slot[..]].concat(), &value);
        let elements = |slot: &Hash| -> Vec<Vec<u8>> {
            let proof = trie.prove(&[b"slot/", &account[..], &slot[..]].concat());
            let mut out: Vec<Vec<u8>> = proof.siblings.iter().map(|s| s.to_vec()).collect();
            out.push(proof.encode()[2 + 32 * out.len()..].to_vec());
            out
        };
        let root = trie.root();
        let of = |slot, value, elements: &[Vec<u8>]| {
            SlotValue::new(&root, &account, slot, value, elements)
        };
        let present = of(&slot, value, &elements(&slot)).unwrap();
        assert_eq!(present.number(), u64::MAX);
        let absent = of(&[9; 32], [0; 32], &elements(&[9; 32])).unwrap();
        assert_eq!(absent.number(), 0);
        assert_eq!(of(&slot, [4; 32], &elements(&slot)), None);
        assert_eq!(of(&slot, [0; 32], &elements(&slot)), None);
        assert_eq!(of(&slot, value, &[]), None);
        assert_eq!(of(&slot, value, &[vec![7]]), None);
        assert_eq!(
            SlotValue::new(&[0; 32], &account, &slot, value, &elements(&slot)),
            None
        );
    }
}
