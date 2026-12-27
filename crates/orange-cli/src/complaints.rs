//! What the node goes on failing at, in its log: the first time at once,
//! then at growing intervals with a count. A node that cannot write fails
//! with every poll, a dozen times a second (spec 11 §7).

use std::io::Write;
use std::time::{Duration, Instant};

/// How long after its first line a complaint that goes on is repeated; each
/// further line waits twice as long as the one before it.
pub const FIRST_REPEAT: Duration = Duration::from_secs(10);

/// The longest wait between two lines of one complaint.
pub const LAST_REPEAT: Duration = Duration::from_mins(10);

/// A complaint not heard for so long is over: the next one is a new one.
pub const OVER: Duration = Duration::from_mins(1);

/// The most complaints remembered; past it the one longest unheard goes.
pub const KEPT: usize = 16;

struct Complaint {
    text: String,
    since: Instant,
    heard: Instant,
    said: Instant,
    wait: Duration,
    times: u64,
}

/// The complaints under way.
#[derive(Default)]
pub struct Complaints(Vec<Complaint>);

impl Complaints {
    /// Takes note of `text`, which came up at `now`, and writes it to `log`
    /// if its turn has come.
    pub fn hear(&mut self, text: String, now: Instant, log: &mut dyn Write) {
        self.0.retain(|c| now.duration_since(c.heard) < OVER);
        if let Some(c) = self.0.iter_mut().find(|c| c.text == text) {
            c.times += 1;
            c.heard = now;
            if now.duration_since(c.said) >= c.wait {
                c.said = now;
                c.wait = LAST_REPEAT.min(2 * c.wait);
                let seconds = now.duration_since(c.since).as_secs();
                let _ = writeln!(log, "{text} ({} times in {seconds} s)", c.times);
            }
            return;
        }
        if self.0.len() == KEPT {
            self.0.sort_by_key(|c| c.heard);
            self.0.remove(0);
        }
        let _ = writeln!(log, "{text}");
        self.0.push(Complaint {
            text,
            since: now,
            heard: now,
            said: now,
            wait: FIRST_REPEAT,
            times: 1,
        });
    }
}

/// Says in `log` that the node writes again, when `now`, its write alert
/// (spec 11 §6), is gone; `since` is when the alert was first seen.
pub fn report_writes(
    now: Option<&str>,
    since: &mut Option<Instant>,
    at: Instant,
    log: &mut dyn Write,
) {
    match (now, *since) {
        (Some(_), None) => *since = Some(at),
        (None, Some(began)) => {
            let seconds = at.duration_since(began).as_secs();
            let _ = writeln!(log, "the node writes to its disk again, after {seconds} s");
            *since = None;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_complaint_is_repeated_ever_more_rarely() {
        let (mut all, mut log) = (Complaints::default(), Vec::new());
        let start = Instant::now();
        // An hour of a node that fails twelve times a second, at two things.
        for tick in 0..12 * 3_600u32 {
            let now = start + Duration::from_secs(1) * tick / 12;
            all.hear("disk full".to_owned(), now, &mut log);
            if tick < 12 {
                all.hear("other".to_owned(), now, &mut log);
            }
        }
        let text = String::from_utf8(log).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[..4],
            [
                "disk full",
                "other",
                "disk full (121 times in 10 s)",
                "disk full (361 times in 30 s)"
            ]
        );
        // 10, 30, 70, 150, 310, 630 s, and every ten minutes after.
        assert_eq!(lines.len(), 2 + 6 + 4, "{text}");
        // Over for a while, it is news again.
        let mut log = Vec::new();
        let later = start + Duration::from_hours(2);
        all.hear("disk full".to_owned(), later, &mut log);
        assert_eq!(log, b"disk full\n");
    }

    #[test]
    fn it_remembers_a_few_at_a_time() {
        let (mut all, mut log) = (Complaints::default(), Vec::new());
        let start = Instant::now();
        for n in 0..=u32::try_from(KEPT).unwrap() {
            let now = start + Duration::from_millis(1) * n;
            all.hear(format!("{n}"), now, &mut log);
        }
        assert_eq!(all.0.len(), KEPT);
        log.clear();
        let now = start + Duration::from_secs(1);
        all.hear("1".to_owned(), now, &mut log);
        assert!(log.is_empty());
        all.hear("0".to_owned(), now, &mut log);
        assert_eq!(log, b"0\n");
    }

    #[test]
    fn the_end_of_a_refusal_is_said_once() {
        let (mut since, mut log) = (None, Vec::new());
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        for (now, s) in [
            (None, 0),
            (Some("full"), 1),
            (Some("full"), 2),
            (None, 41),
            (None, 42),
        ] {
            report_writes(now, &mut since, at(s), &mut log);
        }
        assert_eq!(log, b"the node writes to its disk again, after 40 s\n");
    }
}
