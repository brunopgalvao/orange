//! JSON-RPC over HTTP to a chain's nodes: one connection per request, bounded
//! in time and size, and the next node when one does not answer.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Carries one request body to a node and brings back the answer's body.
pub trait Transport {
    /// Posts `body` to `url`.
    ///
    /// # Errors
    /// What went wrong, if no answer came back.
    fn post(&mut self, url: &str, body: &str) -> Result<String, String>;
}

/// [`Transport`] over plain HTTP. TLS is a proxy's work: a relayer belongs
/// beside nodes its operator trusts.
#[derive(Debug, Clone)]
pub struct Http {
    /// How long one exchange may take, connecting included.
    pub timeout: Duration,
    /// Most bytes of an answer that are read.
    pub max_bytes: usize,
}

impl Default for Http {
    fn default() -> Http {
        Http {
            timeout: Duration::from_secs(30),
            max_bytes: 32 << 20,
        }
    }
}

impl Transport for Http {
    fn post(&mut self, url: &str, body: &str) -> Result<String, String> {
        let late = format!("no whole answer in {:?}", self.timeout);
        let fail = |e: std::io::Error| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => late.clone(),
            _ => e.to_string(),
        };
        let end = Instant::now() + self.timeout;
        let left = || {
            end.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        };
        let host = url.trim_start_matches("http://").trim_end_matches('/');
        // A name may have several addresses, of which only some answer.
        let addresses: Vec<_> = host.to_socket_addrs().map_err(fail)?.collect();
        let each = left() / u32::try_from(addresses.len().max(1)).unwrap_or(u32::MAX);
        let mut stream = Err("the name has no address".to_owned());
        for address in &addresses {
            stream = TcpStream::connect_timeout(address, each).map_err(fail);
            if stream.is_ok() {
                break;
            }
        }
        let mut stream = stream?;
        stream.set_write_timeout(Some(left())).map_err(fail)?;
        stream.set_read_timeout(Some(left())).map_err(fail)?;
        let request = format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).map_err(fail)?;
        let mut raw = Vec::new();
        let mut chunk = [0; 16 << 10];
        loop {
            // Refused by some systems once the other end has closed, when
            // nothing is left to wait for.
            let _ = stream.set_read_timeout(Some(left()));
            let n = stream.read(&mut chunk).map_err(fail)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > self.max_bytes {
                return Err(format!(
                    "the answer is longer than {} bytes",
                    self.max_bytes
                ));
            }
            if Instant::now() >= end {
                return Err(late);
            }
        }
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
        let (head, body) = raw.split_at(split.ok_or("not an HTTP answer")?);
        let (head, body) = (String::from_utf8_lossy(head), &body[4..]);
        let status = head.lines().next().unwrap_or_default();
        if status.split_whitespace().nth(1) != Some("200") {
            return Err(format!("answered {}", clip(status)));
        }
        let chunked = head.lines().any(|line| {
            let line = line.to_ascii_lowercase();
            line.starts_with("transfer-encoding:") && line.contains("chunked")
        });
        let body = if chunked {
            joined(body).ok_or("a chunk of the answer is missing")?
        } else {
            body.to_vec()
        };
        String::from_utf8(body).map_err(|e| e.to_string())
    }
}

/// The chunks of a body sent in chunks, up to the empty one that ends it.
fn joined(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&body[..end]).ok()?;
        let size = size.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        body = &body[end + 2..];
        out.extend_from_slice(body.get(..size)?);
        body = body.get(size.checked_add(2)?..)?;
    }
}

/// An error a node answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// Its text.
    pub message: String,
    /// What a call reverted with, empty if nothing.
    pub data: Vec<u8>,
}

/// How a node says that a call ran past its query budget.
const PAST_BUDGET: &str = "execution aborted";

impl RpcError {
    /// Whether the node gave up before the call ended: it says nothing of
    /// whether a transaction would go through.
    #[must_use]
    pub fn gave_up(&self) -> bool {
        self.data.is_empty() && self.message.starts_with(PAST_BUDGET)
    }
}

/// One call: the method and its parameters.
pub type Call = (&'static str, Value);

/// What one call was answered with.
pub type Answer = Result<Value, RpcError>;

/// Most calls one request carries.
pub const BATCH: usize = 100;

/// A chain's nodes, asked one at a time.
pub struct Endpoint {
    transport: Box<dyn Transport>,
    urls: Vec<String>,
    at: usize,
    /// Calls made so far.
    pub calls: u64,
}

impl Endpoint {
    /// The nodes at `urls`, at least one, the first asked first.
    #[must_use]
    pub fn new(transport: Box<dyn Transport>, urls: Vec<String>) -> Endpoint {
        Endpoint {
            transport,
            urls,
            at: 0,
            calls: 0,
        }
    }

    /// The node asked next.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.urls[self.at]
    }

    /// Its place in the list, and how many there are.
    #[must_use]
    pub fn place(&self) -> (usize, usize) {
        (self.at, self.urls.len())
    }

    /// Asks the next node from now on.
    pub fn rotate(&mut self) {
        self.at = (self.at + 1) % self.urls.len();
    }

    /// Makes `calls` in order, [`BATCH`] to a request.
    ///
    /// # Errors
    /// If the node does not answer all of them; the next node is asked from
    /// then on.
    pub fn batch(&mut self, calls: &[Call]) -> Result<Vec<Answer>, String> {
        let mut out = Vec::with_capacity(calls.len());
        for part in calls.chunks(BATCH) {
            self.calls += part.len() as u64;
            match self.request(part) {
                Ok(answers) => out.extend(answers),
                Err(e) => {
                    let e = format!("{}: {e}", self.url());
                    self.rotate();
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    fn request(&mut self, calls: &[Call]) -> Result<Vec<Answer>, String> {
        let requests: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(id, (method, params))| {
                json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
            })
            .collect();
        let url = self.urls[self.at].clone();
        let body = self
            .transport
            .post(&url, &Value::Array(requests).to_string())?;
        let answers: Value = serde_json::from_str(&body).map_err(|_| "not a JSON answer")?;
        let mut answers = match answers {
            Value::Array(answers) => answers,
            other => return Err(format!("not a batch answer: {}", clip(&other.to_string()))),
        };
        (0..calls.len())
            .map(|id| {
                let mine = answers
                    .iter_mut()
                    .find(|a| a["id"].as_u64() == Some(id as u64));
                mine.map(answer)
                    .ok_or_else(|| format!("{} was not answered", calls[id].0))
            })
            .collect()
    }

    /// Makes one call.
    ///
    /// # Errors
    /// As [`Endpoint::batch`]; the node's own error is inside.
    pub fn call(&mut self, method: &'static str, params: Value) -> Result<Answer, String> {
        Ok(self.batch(&[(method, params)])?.remove(0))
    }
}

fn answer(a: &mut Value) -> Answer {
    match a.get("error") {
        Some(e) => Err(RpcError {
            message: clip(e["message"].as_str().unwrap_or("error")),
            data: e["data"].as_str().and_then(unhex).unwrap_or_default(),
        }),
        None => Ok(a["result"].take()),
    }
}

/// `text`, cut to what a log line can hold: nodes choose their words.
#[must_use]
pub fn clip(text: &str) -> String {
    let clean = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(200).map(clean).collect()
}

/// `0x` and the bytes in hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("0x");
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The bytes of `0x` hex, `None` if it is not.
#[must_use]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x")?.as_bytes();
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    digits.len().is_multiple_of(2).then_some(())?;
    digits
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? << 4 | digit(pair[1])?))
        .collect()
}

/// The bytes of a fixed-size `0x` hex string.
#[must_use]
pub fn unhex_array<const N: usize>(value: &Value) -> Option<[u8; N]> {
    unhex(value.as_str()?)?.try_into().ok()
}

/// A `0x` quantity.
#[must_use]
pub fn quantity(value: &Value) -> Option<u128> {
    u128::from_str_radix(value.as_str()?.strip_prefix("0x")?, 16).ok()
}

/// A `0x` quantity of 64 bits.
#[must_use]
pub fn quantity64(value: &Value) -> Option<u64> {
    quantity(value).and_then(|n| u64::try_from(n).ok())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::TcpListener;
    use std::rc::Rc;

    use super::*;

    /// A server that gives each connection the next of `answers`.
    fn server(answers: Vec<Vec<u8>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 1 << 10];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(&answer);
                if answer.is_empty() {
                    std::thread::sleep(Duration::from_millis(600));
                }
            }
        });
        url
    }

    #[test]
    fn http_answers_are_read_within_bounds() {
        let endless = [b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), vec![b'x'; 5_000]].concat();
        let url = server(vec![
            b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec(),
            b"HTTP/1.1 503 Busy\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n3\r\nhel\r\nA;x=1\r\nlo, chunks\r\n0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n9\r\nhel".to_vec(),
            b"what?".to_vec(),
            vec![0xFF, 0xFE],
            b"HTTP/1.1 200 OK\r\n\r\n\xFF\xFE".to_vec(),
            endless,
            Vec::new(),
        ]);
        let mut http = Http {
            timeout: Duration::from_millis(300),
            max_bytes: 4_000,
        };
        assert_eq!(http.post(&url, "x"), Ok("hello".to_owned()));
        assert_eq!(
            http.post(&url, "x"),
            Err("answered HTTP/1.1 503 Busy".to_owned())
        );
        assert_eq!(http.post(&url, "x"), Ok("hello, chunks".to_owned()));
        assert_eq!(
            http.post(&url, "x"),
            Err("a chunk of the answer is missing".to_owned())
        );
        assert_eq!(http.post(&url, "x"), Err("not an HTTP answer".to_owned()));
        assert_eq!(http.post(&url, "x"), Err("not an HTTP answer".to_owned()));
        let e = http.post(&url, "x").unwrap_err();
        assert!(e.contains("invalid utf-8"), "{e}");
        assert_eq!(
            http.post(&url, "x"),
            Err("the answer is longer than 4000 bytes".to_owned())
        );
        assert!(http.post(&url, "x").is_err());
        assert!(http.post("http://127.0.0.1:1", "x").is_err());
        assert!(http.post("nowhere", "x").is_err());
        // One that trickles for ever is given up on.
        let slow = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = slow.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = slow.accept().unwrap();
            while stream.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        assert_eq!(
            http.post(&url, "x"),
            Err("no whole answer in 300ms".to_owned())
        );
        // So is one that never pauses, however much is allowed.
        let fast = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = fast.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut stream, _) = fast.accept().unwrap();
            while stream.write_all(&[b'x'; 64]).is_ok() {}
        });
        http.max_bytes = usize::MAX;
        assert_eq!(
            http.post(&url, "x"),
            Err("no whole answer in 300ms".to_owned())
        );
        assert_eq!(Http::default().max_bytes, 32 << 20);
    }

    #[test]
    fn a_name_with_an_address_that_does_not_answer_is_no_dead_end() {
        // `localhost` is both ::1 and 127.0.0.1, and only one listens.
        // A machine without IPv6 has only the one.
        let listeners = ["127.0.0.1:0", "[::1]:0"].map(TcpListener::bind);
        for listener in listeners.into_iter().flatten() {
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 1 << 10]);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nhere");
            });
            let url = format!("http://localhost:{port}");
            assert_eq!(Http::default().post(&url, "x"), Ok("here".to_owned()));
        }
    }

    struct Told(Rc<RefCell<Vec<String>>>, Vec<Result<&'static str, String>>);

    impl Transport for Told {
        fn post(&mut self, url: &str, _: &str) -> Result<String, String> {
            self.0.borrow_mut().push(url.to_owned());
            self.1.remove(0).map(str::to_owned)
        }
    }

    #[test]
    fn answers_are_matched_and_a_silent_node_is_left() {
        let asked = Rc::new(RefCell::new(Vec::new()));
        let told = Told(
            Rc::clone(&asked),
            vec![
                Ok(
                    r#"[{"id":1,"error":{"message":"no\nway","data":"0x0102"}},{"id":0,"result":"0x5"}]"#,
                ),
                Ok(r#"[{"id":0,"result":1}]"#),
                Ok("{}"),
                Ok("<html>"),
                Err("down".to_owned()),
            ],
        );
        let mut e = Endpoint::new(Box::new(told), vec!["a".into(), "b".into()]);
        let calls = [("eth_x", json!([])), ("eth_y", json!([]))];
        let answers = e.batch(&calls).unwrap();
        assert_eq!(answers[0], Ok(json!("0x5")));
        let refused = RpcError {
            message: "no way".to_owned(),
            data: vec![1, 2],
        };
        assert_eq!(answers[1], Err(refused));
        assert_eq!(e.batch(&calls), Err("a: eth_y was not answered".to_owned()));
        assert_eq!(
            e.call("eth_x", json!([])),
            Err("b: not a batch answer: {}".to_owned())
        );
        assert_eq!(
            e.call("eth_x", json!([])),
            Err("a: not a JSON answer".to_owned())
        );
        assert_eq!(e.call("eth_x", json!([])), Err("b: down".to_owned()));
        assert_eq!(*asked.borrow(), ["a", "a", "b", "a", "b"]);
        assert_eq!((e.url(), e.calls), ("a", 7));
    }

    #[test]
    fn hex_and_quantities() {
        assert_eq!(unhex(&hex(&[0, 0xAB])), Some(vec![0, 0xAB]));
        for bad in ["ab", "0xabc", "0xzz", "0x1z"] {
            assert_eq!(unhex(bad), None);
        }
        assert_eq!(unhex_array::<2>(&json!("0x0102")), Some([1, 2]));
        assert_eq!(unhex_array::<3>(&json!("0x0102")), None);
        assert_eq!(quantity64(&json!("0x10")), Some(16));
        assert_eq!(quantity64(&json!("0x10000000000000000")), None);
        assert_eq!(quantity(&json!(16)), None);
    }
}
