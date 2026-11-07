//! Configuration compliance: check a configuration's text against rules
//! such as "must have an NTP server" or "no Telnet on VTY lines".
//!
//! A rule either requires or forbids lines matching any of its patterns.
//! Patterns are whole-line globs on the trimmed line: `*` matches any run
//! of characters and `?` any one character, optionally ignoring case.
//!
//! With a `block` pattern the rule applies inside each block instead of to
//! the whole text: a block is a line matching `block` plus the lines after
//! it that are indented further (Cisco, Arista, Aruba, VyOS and Junos curly
//! style). Blocks containing a line that matches `unless` are skipped, so
//! "every `interface *` that is not `shutdown` needs a `description *`" is
//! one rule. Deterministic, no I/O.

/// What a rule asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// At least one line must match (in every block, with `block`).
    Require,
    /// No line may match (in any block, with `block`).
    Forbid,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Require => "require",
            Self::Forbid => "forbid",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "require" => Some(Self::Require),
            "forbid" => Some(Self::Forbid),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: Kind,
    /// Any of these matches.
    pub patterns: Vec<String>,
    /// Apply inside blocks whose first line matches this.
    pub block: Option<String>,
    /// Skip blocks with a line matching any of these.
    pub unless: Vec<String>,
    pub ignore_case: bool,
}

/// At most this many offending lines are reported.
pub const MAX_FINDINGS: usize = 20;
/// Pattern limits, checked by [`Rule::validate`].
pub const MAX_PATTERNS: usize = 20;
pub const MAX_PATTERN_LEN: usize = 300;

/// One offending line: 1-based line number and the line as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub ok: bool,
    /// Forbid: the matching lines. Require with blocks: the first line of
    /// each block that lacks a match. Require without blocks: empty.
    pub findings: Vec<Finding>,
    /// Findings beyond [`MAX_FINDINGS`] are counted, not kept.
    pub total: usize,
    /// With `block`: blocks checked (after `unless`); else 0.
    pub blocks: usize,
}

/// Whole-string glob: `*` any run, `?` any one character.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative matcher with single backtrack point: linear in practice,
    // O(p*t) worst case, no recursion.
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        // `*` first: a `*` in the text is not a literal match for it.
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Rule {
    pub fn validate(&self) -> Result<(), String> {
        let all = self
            .patterns
            .iter()
            .chain(self.block.iter())
            .chain(self.unless.iter());
        if self.patterns.is_empty() {
            return Err("at least one pattern is required".into());
        }
        if self.patterns.len() > MAX_PATTERNS || self.unless.len() > MAX_PATTERNS {
            return Err(format!("at most {MAX_PATTERNS} patterns"));
        }
        for p in all {
            if p.trim().is_empty() {
                return Err("patterns must not be empty".into());
            }
            if p.len() > MAX_PATTERN_LEN || p.contains(['\n', '\r']) {
                return Err(format!(
                    "patterns: one line each, at most {MAX_PATTERN_LEN} characters"
                ));
            }
        }
        if !self.unless.is_empty() && self.block.is_none() {
            return Err("unless needs a block".into());
        }
        Ok(())
    }

    fn fold(&self, s: &str) -> String {
        if self.ignore_case {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    }

    fn matcher<'a>(&self, patterns: impl IntoIterator<Item = &'a String>) -> Vec<String> {
        patterns.into_iter().map(|p| self.fold(p.trim())).collect()
    }

    pub fn evaluate(&self, text: &str) -> Outcome {
        let lines: Vec<&str> = text.lines().collect();
        let folded: Vec<String> = lines.iter().map(|l| self.fold(l.trim())).collect();
        let pats = self.matcher(&self.patterns);
        let hit = |i: usize, set: &[String]| set.iter().any(|p| glob(p, &folded[i]));
        let mut findings = Vec::new();
        let mut total = 0usize;
        let mut push = |i: usize| {
            total += 1;
            if findings.len() < MAX_FINDINGS {
                findings.push(Finding {
                    line: i + 1,
                    text: lines[i].trim_end().to_string(),
                });
            }
        };
        let Some(block) = &self.block else {
            return match self.kind {
                Kind::Forbid => {
                    for i in (0..lines.len()).filter(|&i| hit(i, &pats)) {
                        push(i);
                    }
                    Outcome {
                        ok: total == 0,
                        findings,
                        total,
                        blocks: 0,
                    }
                }
                Kind::Require => Outcome {
                    ok: (0..lines.len()).any(|i| hit(i, &pats)),
                    findings,
                    total,
                    blocks: 0,
                },
            };
        };
        let head = self.fold(block.trim());
        let unless = self.matcher(&self.unless);
        let mut blocks = 0usize;
        let mut i = 0usize;
        while i < lines.len() {
            if !glob(&head, &folded[i]) {
                i += 1;
                continue;
            }
            let depth = indent(lines[i]);
            let mut end = i + 1;
            while end < lines.len() {
                let l = lines[end];
                if !l.trim().is_empty() && indent(l) <= depth {
                    // A closing brace at the header's depth still belongs to
                    // the block (Junos curly style); stop after it.
                    if l.trim() == "}" {
                        end += 1;
                    }
                    break;
                }
                end += 1;
            }
            let body = i + 1..end;
            if body.clone().any(|j| hit(j, &unless)) {
                i = end;
                continue;
            }
            blocks += 1;
            match self.kind {
                Kind::Forbid => {
                    for j in body.filter(|&j| hit(j, &pats)) {
                        push(j);
                    }
                }
                Kind::Require => {
                    if !body.clone().any(|j| hit(j, &pats)) {
                        push(i);
                    }
                }
            }
            i = end;
        }
        Outcome {
            ok: total == 0,
            findings,
            total,
            blocks,
        }
    }
}

/// Leading whitespace width, a tab counting as 8.
fn indent(line: &str) -> usize {
    line.chars()
        .take_while(|c| c.is_whitespace())
        .map(|c| if c == '\t' { 8 } else { 1 })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    const IOS: &str = "hostname sw1
!
service password-encryption
!
interface GigabitEthernet0/1
 description uplink
 switchport mode trunk
!
interface GigabitEthernet0/2
 switchport access vlan 10
!
interface GigabitEthernet0/3
 shutdown
!
snmp-server community public RO
snmp-server community n0tPubl1c RO
ntp server 10.0.0.1
line vty 0 4
 transport input telnet ssh
line vty 5 15
 transport input ssh
end
";

    fn rule(kind: Kind, patterns: &[&str]) -> Rule {
        Rule {
            kind,
            patterns: patterns.iter().map(|s| s.to_string()).collect(),
            block: None,
            unless: vec![],
            ignore_case: false,
        }
    }

    #[test]
    fn globs() {
        assert!(glob("ntp server *", "ntp server 10.0.0.1"));
        assert!(glob("*telnet*", "transport input telnet ssh"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "ac"));
        assert!(glob("*", ""));
        assert!(!glob("ntp server *", "no ntp server"));
        assert!(glob("a*b*c", "a-b-b-c"));
        assert!(!glob("a*b*c", "a-b-b-d"));
        assert!(glob("ä*", "äöü"));
        // Stars in the text (masked secrets) are ordinary characters.
        assert!(glob(
            "snmp-server community *",
            "snmp-server community ******** RO"
        ));
        assert!(glob("a*", "a*b"));
        assert!(glob("*b", "**b"));
        // Many stars against a long line stays fast.
        let long = "a".repeat(5000);
        assert!(!glob("*a*a*a*a*a*a*a*b", &long));
    }

    /// Plain recursive matcher to compare against.
    fn reference(p: &[char], t: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('*') => (0..=t.len()).any(|i| reference(&p[1..], &t[i..])),
            Some('?') => !t.is_empty() && reference(&p[1..], &t[1..]),
            Some(c) => t.first() == Some(c) && reference(&p[1..], &t[1..]),
        }
    }

    #[test]
    fn glob_agrees_with_a_reference_matcher() {
        // xorshift: deterministic pseudo-random patterns and texts over a
        // small alphabet that includes the wildcard characters.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let alphabet = ['a', 'b', '*', '?'];
        for _ in 0..20_000 {
            let mut word = |max: u64| -> String {
                let n = next() % max;
                (0..n).map(|_| alphabet[(next() % 4) as usize]).collect()
            };
            let p = word(7);
            let t = word(9).replace('?', "c");
            let (pc, tc): (Vec<char>, Vec<char>) = (p.chars().collect(), t.chars().collect());
            assert_eq!(glob(&p, &t), reference(&pc, &tc), "{p:?} {t:?}");
        }
    }

    #[test]
    fn require_and_forbid_lines() {
        assert!(rule(Kind::Require, &["ntp server *"]).evaluate(IOS).ok);
        assert!(!rule(Kind::Require, &["logging host *"]).evaluate(IOS).ok);
        // Any of several patterns.
        assert!(
            rule(
                Kind::Require,
                &["logging host *", "service password-encryption"]
            )
            .evaluate(IOS)
            .ok
        );
        let o = rule(
            Kind::Forbid,
            &[
                "snmp-server community public *",
                "snmp-server community private *",
            ],
        )
        .evaluate(IOS);
        assert!(!o.ok);
        assert_eq!(
            o.findings,
            [Finding {
                line: 15,
                text: "snmp-server community public RO".into()
            }]
        );
        assert!(
            !rule(Kind::Require, &["NTP SERVER *"]).evaluate(IOS).ok,
            "case matters by default"
        );
        let mut r = rule(Kind::Require, &["NTP SERVER *"]);
        r.ignore_case = true;
        assert!(r.evaluate(IOS).ok);
    }

    #[test]
    fn blocks_with_unless() {
        let r = Rule {
            block: Some("interface GigabitEthernet*".into()),
            unless: vec!["shutdown".into()],
            ..rule(Kind::Require, &["description *"])
        };
        let o = r.evaluate(IOS);
        assert!(!o.ok);
        assert_eq!(o.blocks, 2, "Gi0/3 is shut down");
        assert_eq!(
            o.findings,
            [Finding {
                line: 9,
                text: "interface GigabitEthernet0/2".into()
            }]
        );
        let telnet = Rule {
            block: Some("line vty *".into()),
            ..rule(
                Kind::Forbid,
                &["transport input *telnet*", "transport input all"],
            )
        };
        let o = telnet.evaluate(IOS);
        assert_eq!((o.ok, o.blocks, o.total), (false, 2, 1));
        assert_eq!(o.findings[0].line, 19);
        // No matching blocks: nothing to break.
        let none = Rule {
            block: Some("router bgp *".into()),
            ..rule(Kind::Require, &["neighbor *"])
        };
        let o = none.evaluate(IOS);
        assert!(o.ok && o.blocks == 0);
    }

    #[test]
    fn junos_curly_blocks_and_tabs() {
        let junos = "system {\n    services {\n        ssh;\n        telnet;\n    }\n}\ninterfaces {\n\tge-0/0/0 {\n\t\tdescription wan;\n\t}\n}\n";
        let r = Rule {
            block: Some("services {".into()),
            ..rule(Kind::Forbid, &["telnet;"])
        };
        let o = r.evaluate(junos);
        assert_eq!((o.ok, o.blocks), (false, 1));
        assert_eq!(o.findings[0].text, "        telnet;");
        let d = Rule {
            block: Some("ge-* {".into()),
            ..rule(Kind::Require, &["description *"])
        };
        assert_eq!(d.evaluate(junos).blocks, 1);
        assert!(d.evaluate(junos).ok);
    }

    #[test]
    fn findings_are_capped_but_counted() {
        let text: String = (0..50).map(|i| format!("telnet {i}\n")).collect();
        let o = rule(Kind::Forbid, &["telnet *"]).evaluate(&text);
        assert_eq!((o.findings.len(), o.total), (MAX_FINDINGS, 50));
    }

    #[test]
    fn validation() {
        assert!(rule(Kind::Require, &["x"]).validate().is_ok());
        assert!(rule(Kind::Require, &[]).validate().is_err());
        assert!(rule(Kind::Require, &[" "]).validate().is_err());
        assert!(rule(Kind::Require, &["a\nb"]).validate().is_err());
        let long = "x".repeat(MAX_PATTERN_LEN + 1);
        assert!(rule(Kind::Require, &[&long]).validate().is_err());
        let r = Rule {
            unless: vec!["shutdown".into()],
            ..rule(Kind::Require, &["x"])
        };
        assert!(r.validate().unwrap_err().contains("block"));
        assert_eq!(Kind::parse("forbid"), Some(Kind::Forbid));
        assert_eq!(Kind::parse("deny"), None);
    }
}
