//! `orange relay`: the relayer of messages between two orange chains (spec
//! 26 §10) as a process. What it does is in the `orange-relay` crate; here
//! are its files, its clock, its log and how it ends.
//!
//! `orange relay --config <relay.json>` runs until it is stopped, which may
//! be at any point. With `--once` it ends when nothing is left that it can
//! do now, or after `--timeout` seconds (300 by default), and its exit code
//! says how: 0 with nothing left, [`LEFT`] with messages that still wait,
//! [`OPERATOR`] if something needs an operator, and 2, like every command,
//! if it could not start.

use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use orange_relay::rpc::{Http, Transport, hex};
use orange_relay::wallet::Signer;
use orange_relay::{Config, Relayer, Step};

use crate::{arg, parse_number, unix_ms};

/// The exit code of `--once` when messages are left.
pub const LEFT: u8 = 3;
/// The exit code of `--once` when an operator has to do something.
pub const OPERATOR: u8 = 4;

fn log(line: &str) {
    // A closed pipe is no reason to stop relaying.
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// How `--once` ends after `step`, `None` if it goes on; `late` once its
/// time is up.
fn verdict(step: &Step, late: bool) -> Option<u8> {
    if step.busy && !late {
        return None;
    }
    let operator = step.problems.iter().any(|p| p.operator);
    Some(
        match (operator, step.busy || step.unread || step.open != 0) {
            (true, _) => OPERATOR,
            (false, true) => LEFT,
            (false, false) => 0,
        },
    )
}

/// What `--once` says at its end.
fn farewell(step: &Step) -> String {
    let unread = if step.unread {
        ", and some not read"
    } else {
        ""
    };
    format!("done: {} messages left{unread}", step.open)
}

/// Runs `orange relay`; the exit code.
///
/// # Errors
/// A message about the configuration or a key file.
pub fn run(args: &[String]) -> Result<u8, String> {
    let path = arg(args, "--config").ok_or("--config is required")?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let dir = Path::new(&path).parent().unwrap_or(Path::new(""));
    let config = Config::parse(&text, dir).map_err(|e| format!("{path}: {e}"))?;
    let once = args.iter().any(|a| a == "--once");
    let timeout = Duration::from_secs(parse_number(args, "--timeout")?.unwrap_or(300));
    let [a, b] = &config.chains;
    let signers = [Signer::read(&a.key_file)?, Signer::read(&b.key_file)?];
    let transports = [0, 1].map(|_| Box::new(Http::default()) as Box<dyn Transport>);
    let names = [a.name.clone(), b.name.clone()];
    let poll = Duration::from_millis(config.poll_ms);
    let mut relayer = Relayer::new(config, transports, signers);
    for (name, account) in names.iter().zip(relayer.accounts()) {
        log(&format!("{name}: paying from {}", hex(&account)));
    }
    let start = Instant::now();
    loop {
        let step = relayer.step(unix_ms());
        step.lines.iter().for_each(|line| log(line));
        if once && let Some(code) = verdict(&step, start.elapsed() >= timeout) {
            log(&farewell(&step));
            return Ok(code);
        }
        std::thread::sleep(poll);
    }
}

#[cfg(test)]
mod tests {
    use orange_relay::chain::Problem;

    use super::*;

    #[test]
    fn once_ends_when_nothing_can_be_done_now() {
        let step = |busy, open, operator: Option<bool>| Step {
            busy,
            open,
            unread: false,
            problems: operator
                .map(|operator| Problem {
                    operator,
                    text: String::new(),
                })
                .into_iter()
                .collect(),
            lines: vec![],
        };
        assert_eq!(verdict(&step(true, 1, None), false), None);
        assert_eq!(verdict(&step(true, 0, None), true), Some(LEFT));
        assert_eq!(verdict(&step(false, 2, Some(false)), false), Some(LEFT));
        assert_eq!(verdict(&step(false, 0, None), false), Some(0));
        let unread = Step {
            unread: true,
            ..step(false, 0, None)
        };
        assert_eq!(verdict(&unread, false), Some(LEFT));
        assert_eq!(
            farewell(&unread),
            "done: 0 messages left, and some not read"
        );
        assert_eq!(farewell(&step(false, 2, None)), "done: 2 messages left");
        assert_eq!(verdict(&step(false, 0, Some(true)), false), Some(OPERATOR));
        assert_eq!(verdict(&step(true, 1, Some(true)), true), Some(OPERATOR));
    }
}
