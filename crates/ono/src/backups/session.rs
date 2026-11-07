//! Interactive SSH sessions for devices that cannot run one command and
//! exit: those that page long output or need `enable` first.
//!
//! OpenSSH runs with a terminal (`-tt`) and no remote command, so the device
//! starts its normal CLI. [`drive`] reads what the device prints, waits for
//! its prompt, and types: `enable` (and its password) when asked, the setup
//! commands that turn paging off, then the command that shows the
//! configuration. A pager prompt that still appears gets a space. The
//! command's output, between the echoed command and the next prompt, is the
//! configuration; terminal effects (backspaces, carriage-return redraws,
//! escape codes) are applied first so pager remnants vanish.
//!
//! The driver only sees a channel of output chunks and a writer, so it is
//! tested against in-process stand-in devices.

use std::{
    io::Write,
    sync::mpsc::{Receiver, RecvTimeoutError},
    time::{Duration, Instant},
};

/// What to type.
pub struct Script<'a> {
    /// `Some(password)` to run `enable` at a `>` prompt; `""` = no password.
    pub enable: Option<&'a str>,
    pub setup: Vec<&'a str>,
    pub command: &'a str,
    /// The prompt as a `*` glob; None = learnt from the first prompt.
    pub prompt: Option<&'a str>,
    /// Replaced in error messages.
    pub secrets: Vec<&'a str>,
}

/// How long the device must stay quiet after something that looks like a
/// prompt before it counts (a chunk boundary can end in `#`).
const QUIET: Duration = Duration::from_millis(250);

/// Pager prompts, lower case.
const PAGERS: &[&str] = &[
    "--more--",
    "-- more --",
    "<--- more --->",
    "--- more ---",
    "-more-",
    "press any key to continue",
    "press <space>",
    "-- more, next page",
];

const PROMPT_ENDS: &[char] = &['>', '#', '$', '%', ']'];

/// How devices start an error reply to a command, lower case.
const REJECTIONS: &[&str] = &[
    "% invalid",
    "% unknown",
    "% incomplete",
    "% ambiguous",
    "% error",
    "% permission",
    "% authorization",
    "% access denied",
    "% bad command",
    "invalid input",
    "unknown command",
    "syntax error",
    "error: unknown command",
    "command not found",
    "permission denied",
    "command fail",
    "bad command name",
];

/// A short reply that is a device's error message, not output: the first
/// lines (skipping `^` markers) start like one.
pub fn rejection(lines: &[String]) -> Option<String> {
    let shown: Vec<&str> = lines
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.chars().all(|c| c == '^' || c == ' '))
        .collect();
    if shown.len() > 10 {
        return None;
    }
    shown
        .iter()
        .take(3)
        .find(|l| {
            let low = l.to_lowercase();
            REJECTIONS.iter().any(|r| low.starts_with(r))
        })
        .map(|l| (*l).to_string())
}

#[derive(Debug, PartialEq)]
enum Seen {
    Prompt,
    Password,
}

/// Lines as a terminal would show them: carriage return goes back to the
/// start of the line, backspace moves left, later text overwrites, `ESC[K`
/// clears to the end of the line; other escape sequences and control
/// characters are dropped.
pub fn terminal_lines(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = Vec::new();
    let mut line: Vec<char> = Vec::new();
    let mut cur = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => {
                lines.push(line.iter().collect::<String>().trim_end().to_string());
                line.clear();
                cur = 0;
            }
            '\r' => cur = 0,
            '\x08' => cur = cur.saturating_sub(1),
            '\x1b' => match chars.peek() {
                Some('[') => {
                    chars.next();
                    let mut last = ' ';
                    for d in chars.by_ref() {
                        if ('@'..='~').contains(&d) {
                            last = d;
                            break;
                        }
                    }
                    if last == 'K' {
                        line.truncate(cur);
                    }
                }
                Some(']') => {
                    // OSC: up to BEL or ESC \.
                    chars.next();
                    while let Some(d) = chars.next() {
                        if d == '\x07' {
                            break;
                        }
                        if d == '\x1b' {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('(' | ')') => {
                    chars.next();
                    chars.next();
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            },
            c if c == '\t' || !c.is_control() => {
                if cur < line.len() {
                    line[cur] = c;
                } else {
                    while line.len() < cur {
                        line.push(' ');
                    }
                    line.push(c);
                }
                cur += 1;
            }
            _ => {}
        }
    }
    lines.push(line.iter().collect::<String>().trim_end().to_string());
    lines
}

fn is_pager(line: &str) -> bool {
    let l = line.trim().to_lowercase();
    PAGERS.iter().any(|p| l.contains(p))
}

fn strip_pager(line: &str) -> Option<String> {
    let low = line.to_lowercase();
    for p in PAGERS {
        if let Some(i) = low.find(p) {
            // Pager text is ASCII, so byte offsets agree.
            let rest = format!("{}{}", &line[..i], &line[i + p.len()..]);
            return (!rest.trim().is_empty()).then(|| rest.trim_start().to_string());
        }
    }
    Some(line.to_string())
}

/// A prompt the device has not been seen to use yet.
fn looks_like_prompt(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && t.len() <= 128 && t.ends_with(PROMPT_ENDS) && !is_pager(t)
}

/// The part of a prompt that stays the same: `sw1>` and `sw1#` both give
/// `sw1`, `admin@fw1> ` gives `admin@fw1`.
fn prompt_base(line: &str) -> String {
    line.trim()
        .trim_end_matches(PROMPT_ENDS)
        .trim_end()
        .to_string()
}

struct Driver<'a, 'b> {
    rx: &'a Receiver<Vec<u8>>,
    tx: &'a mut dyn Write,
    buf: Vec<u8>,
    /// Pager prompts before this offset have been answered.
    paged_to: usize,
    base: Option<String>,
    script: &'a Script<'b>,
    deadline: Instant,
    max: usize,
    closed: bool,
}

impl Driver<'_, '_> {
    fn scrub(&self, s: &str) -> String {
        let mut s = s.to_string();
        for secret in self.script.secrets.iter().filter(|x| !x.is_empty()) {
            s = s.replace(secret, "********");
        }
        s
    }

    /// The text after the last newline.
    fn tail_start(&self) -> usize {
        self.buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1)
    }

    fn tail(&self) -> String {
        terminal_lines(&self.buf[self.tail_start()..])
            .pop()
            .unwrap_or_default()
    }

    fn last_output(&self) -> String {
        let lines = terminal_lines(&self.buf[self.buf.len().saturating_sub(2048)..]);
        let last = lines
            .iter()
            .rev()
            .find(|l| !l.trim().is_empty())
            .map_or("", |l| l.trim());
        let mut last = self.scrub(last);
        if last.len() > 200 {
            let mut cut = 200;
            while !last.is_char_boundary(cut) {
                cut -= 1;
            }
            last.truncate(cut);
        }
        last
    }

    fn matches_prompt(&self, line: &str) -> bool {
        let t = line.trim();
        if let Some(glob) = self.script.prompt {
            return super::glob(glob, t);
        }
        match &self.base {
            Some(b) => looks_like_prompt(t) && t.starts_with(b.as_str()) && t.len() <= b.len() + 48,
            None => looks_like_prompt(t),
        }
    }

    fn classify(&self) -> Option<Seen> {
        let tail = self.tail();
        let low = tail.trim().to_lowercase();
        if low.ends_with("password:") || low.ends_with("password: ") {
            return Some(Seen::Password);
        }
        self.matches_prompt(&tail).then_some(Seen::Prompt)
    }

    fn send(&mut self, text: &str) -> Result<(), String> {
        self.tx
            .write_all(text.as_bytes())
            .and_then(|()| self.tx.write_all(b"\r"))
            .and_then(|()| self.tx.flush())
            .map_err(|e| format!("writing to the session: {e}"))
    }

    fn answer_pager(&mut self) -> Result<bool, String> {
        let start = self.tail_start().max(self.paged_to);
        if start >= self.buf.len() {
            return Ok(false);
        }
        let tail = terminal_lines(&self.buf[start..]).pop().unwrap_or_default();
        if !is_pager(&tail) {
            return Ok(false);
        }
        self.paged_to = self.buf.len();
        self.tx
            .write_all(b" ")
            .and_then(|()| self.tx.flush())
            .map_err(|e| format!("writing to the session: {e}"))?;
        Ok(true)
    }

    /// Read until the device shows a prompt or asks for a password and then
    /// stays quiet.
    fn wait(&mut self, doing: &str) -> Result<Seen, String> {
        let mut candidate = false;
        loop {
            let now = Instant::now();
            if now >= self.deadline {
                return Err(format!(
                    "timed out {doing}; last output: {}",
                    self.last_output()
                ));
            }
            let wait = if candidate {
                QUIET
            } else {
                Duration::from_millis(500)
            }
            .min(self.deadline - now);
            match self.rx.recv_timeout(wait) {
                Ok(chunk) => {
                    if self.buf.len() + chunk.len() > self.max {
                        return Err("configuration larger than 8 MiB".into());
                    }
                    self.buf.extend_from_slice(&chunk);
                    if self.answer_pager()? {
                        candidate = false;
                        continue;
                    }
                    candidate = self.classify().is_some();
                }
                Err(RecvTimeoutError::Timeout) => {
                    if candidate && let Some(seen) = self.classify() {
                        return Ok(seen);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.closed = true;
                    let last = self.last_output();
                    return Err(if last.is_empty() {
                        format!("the session closed {doing}")
                    } else {
                        format!("the session closed {doing}; last output: {last}")
                    });
                }
            }
        }
    }

    fn expect_prompt(&mut self, doing: &str) -> Result<(), String> {
        match self.wait(doing)? {
            Seen::Prompt => Ok(()),
            Seen::Password => Err(format!("asked for a password {doing}")),
        }
    }

    /// Output of one command: the lines between its echo and the prompt.
    fn run(&mut self, command: &str) -> Result<Vec<String>, String> {
        self.send(command)?;
        let start = self.buf.len();
        self.paged_to = start;
        self.expect_prompt(&format!("waiting for `{command}`"))?;
        let end = self.tail_start().max(start);
        let mut lines = terminal_lines(&self.buf[start..end]);
        // terminal_lines ends with the (empty) text after the last newline.
        if lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        if lines.first().is_some_and(|l| {
            let t = l.trim();
            t.is_empty() || t.ends_with(command)
        }) {
            lines.remove(0);
        }
        Ok(lines.iter().filter_map(|l| strip_pager(l)).collect())
    }
}

/// Run the script; returns the configuration command's output.
pub fn drive(
    rx: &Receiver<Vec<u8>>,
    tx: &mut dyn Write,
    script: &Script,
    deadline: Instant,
    max: usize,
) -> Result<Vec<u8>, String> {
    let mut d = Driver {
        rx,
        tx,
        buf: Vec::new(),
        paged_to: 0,
        base: None,
        script,
        deadline,
        max,
        closed: false,
    };
    let result = (|| {
        match d.wait("waiting for the first prompt")? {
            Seen::Prompt => {}
            Seen::Password => {
                return Err("the device asked for a password in the session (use the device's SSH login, not a second login prompt)".into());
            }
        }
        let first = d.tail();
        d.base = Some(prompt_base(&first));
        if let Some(secret) = script.enable
            && first.trim().ends_with('>')
        {
            d.send("enable")?;
            let doing = "after enable";
            if d.wait(doing)? == Seen::Password {
                d.send(secret)?;
                if d.wait(doing)? == Seen::Password {
                    return Err("the enable password was refused".into());
                }
            }
            let now = d.tail();
            if now.trim().ends_with('>') {
                return Err(format!("enable was refused: {}", d.last_output()));
            }
        }
        for c in &script.setup {
            // A setup command the device does not know is not fatal:
            // pager prompts still get answered.
            d.run(c)?;
        }
        let lines = d.run(script.command)?;
        if let Some(why) = rejection(&lines) {
            let hint = if script.enable.is_none() && d.tail().trim().ends_with('>') {
                " (at a > prompt: does the profile need enable = true?)"
            } else {
                ""
            };
            return Err(format!(
                "the device refused `{}`: {}{hint}",
                script.command,
                d.scrub(&why)
            ));
        }
        let mut out = lines.join("\n");
        out.push('\n');
        Ok(out.into_bytes())
    })();
    if !d.closed {
        let _ = d.send("exit");
    }
    result
}

#[cfg(test)]
mod tests;
