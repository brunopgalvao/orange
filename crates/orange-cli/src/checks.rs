//! What a command found on the chain against what was meant, line by line.

use std::fmt::Write;

/// The lines, and how many of them stand in the way.
#[derive(Default)]
pub struct Checks {
    text: String,
    bad: usize,
}

impl Checks {
    fn line(&mut self, mark: &str, name: &str, text: &str) {
        let _ = writeln!(self.text, "{mark:<8} {name:<12} {text}");
    }

    /// It is on the chain as meant.
    pub fn ok(&mut self, name: &str, text: &str) {
        self.line("ok", name, text);
    }

    /// An open proposal does it, as meant: no fault, and the reason to look.
    pub fn waiting(&mut self, name: &str, text: &str) {
        self.line("waiting", name, text);
    }

    /// Nobody has done it, or the node cannot tell.
    pub fn missing(&mut self, name: &str, text: &str) {
        self.bad += 1;
        self.line("missing", name, text);
    }

    /// The chain has something else.
    pub fn wrong(&mut self, name: &str, text: &str) {
        self.bad += 1;
        self.line("WRONG", name, text);
    }

    /// `found` has to be `meant`.
    pub fn same(&mut self, name: &str, found: &str, meant: &str) {
        if found == meant {
            self.ok(name, found);
        } else {
            self.wrong(name, &format!("{found}, not {meant}"));
        }
    }

    /// The lines, as an error if one of them is missing or wrong.
    ///
    /// # Errors
    /// The lines and how many stand in the way.
    pub fn finish(self) -> Result<String, String> {
        if self.bad == 0 {
            return Ok(self.text.trim_end().to_owned());
        }
        Err(format!(
            "{}{} of these are missing or wrong",
            self.text, self.bad
        ))
    }
}
