//! Line diffs for configuration backups: Myers' O(ND) algorithm on the part
//! between the common prefix and suffix, with a bound on the edit distance so
//! two unrelated large files cannot use unbounded time or memory. Past the
//! bound the middle is reported as removed and re-added (correct, not
//! minimal) and [`Diff::approximate`] is set.

/// One line of a diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff<'a> {
    pub lines: Vec<Line<'a>>,
    pub added: usize,
    pub removed: usize,
    /// The edit distance passed the bound; the result is not minimal.
    pub approximate: bool,
}

/// A unified-diff hunk. Starts are 1-based; a length of 0 has the start of
/// the line before, as in `diff -u`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk<'a> {
    pub old_start: usize,
    pub old_len: usize,
    pub new_start: usize,
    pub new_len: usize,
    pub lines: Vec<Line<'a>>,
}

/// Default bound on the edit distance (lines added plus removed).
pub const DEFAULT_MAX_EDITS: usize = 2000;

/// Split into lines without their `\n` / `\r\n`. A final newline does not
/// start an empty last line.
pub fn split_lines(s: &str) -> Vec<&str> {
    let mut v: Vec<&str> = s
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if v.last() == Some(&"") {
        v.pop();
    }
    v
}

/// Diff `old` against `new`, line by line.
pub fn diff_lines<'a>(old: &'a str, new: &'a str, max_edits: usize) -> Diff<'a> {
    let a = split_lines(old);
    let b = split_lines(new);
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut lines: Vec<Line> = a[..prefix].iter().map(|l| Line::Same(l)).collect();
    let mut approximate = false;
    match myers(am, bm, max_edits) {
        Some(mid) => lines.extend(mid),
        None => {
            approximate = true;
            lines.extend(am.iter().map(|l| Line::Removed(l)));
            lines.extend(bm.iter().map(|l| Line::Added(l)));
        }
    }
    lines.extend(a[a.len() - suffix..].iter().map(|l| Line::Same(l)));
    let added = lines.iter().filter(|l| matches!(l, Line::Added(_))).count();
    let removed = lines
        .iter()
        .filter(|l| matches!(l, Line::Removed(_)))
        .count();
    Diff {
        lines,
        added,
        removed,
        approximate,
    }
}

/// Shortest edit script, or None when it needs more than `max` edits.
fn myers<'a>(a: &[&'a str], b: &[&'a str], max: usize) -> Option<Vec<Line<'a>>> {
    let (n, m) = (a.len() as i64, b.len() as i64);
    let limit = (n + m).min(max as i64);
    if n + m > 0 && limit == 0 {
        return None;
    }
    let off = limit + 1;
    let mut v = vec![0i64; (2 * limit + 3) as usize];
    // trace[d] holds v for k in -(d+1)..=(d+1) as it was before step d.
    let mut trace: Vec<Vec<i64>> = Vec::new();
    let mut found = None;
    'outer: for d in 0..=limit {
        trace.push(v[(off - d - 1) as usize..=(off + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let i = (off + k) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) {
                v[i + 1]
            } else {
                v[i - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                found = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }
    let total = found?;
    let mut out = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (0..=total).rev() {
        let snap = &trace[d as usize];
        let get = |k: i64| snap[(k + d + 1) as usize];
        let k = x - y;
        let prev_k = if k == -d || (k != d && get(k - 1) < get(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = get(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            out.push(Line::Same(a[(x - 1) as usize]));
            x -= 1;
            y -= 1;
        }
        if d > 0 {
            if x == prev_x {
                out.push(Line::Added(b[(y - 1) as usize]));
            } else {
                out.push(Line::Removed(a[(x - 1) as usize]));
            }
        }
        x = prev_x;
        y = prev_y;
    }
    out.reverse();
    Some(out)
}

/// Group a diff into hunks with `context` unchanged lines around changes.
pub fn hunks<'a>(diff: &Diff<'a>, context: usize) -> Vec<Hunk<'a>> {
    // Old/new line numbers (0-based) before each diff line.
    let mut pos = Vec::with_capacity(diff.lines.len());
    let (mut o, mut n) = (0usize, 0usize);
    for l in &diff.lines {
        pos.push((o, n));
        match l {
            Line::Same(_) => {
                o += 1;
                n += 1;
            }
            Line::Removed(_) => o += 1,
            Line::Added(_) => n += 1,
        }
    }
    let changed: Vec<usize> = diff
        .lines
        .iter()
        .enumerate()
        .filter(|(_, l)| !matches!(l, Line::Same(_)))
        .map(|(i, _)| i)
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < changed.len() {
        let start = changed[i].saturating_sub(context);
        let mut end = changed[i];
        while i + 1 < changed.len() && changed[i + 1] <= end + 2 * context + 1 {
            i += 1;
            end = changed[i];
        }
        let end = (end + context).min(diff.lines.len() - 1);
        let lines = diff.lines[start..=end].to_vec();
        let old_len = lines
            .iter()
            .filter(|l| !matches!(l, Line::Added(_)))
            .count();
        let new_len = lines
            .iter()
            .filter(|l| !matches!(l, Line::Removed(_)))
            .count();
        let (o, n) = pos[start];
        out.push(Hunk {
            old_start: if old_len == 0 { o } else { o + 1 },
            old_len,
            new_start: if new_len == 0 { n } else { n + 1 },
            new_len,
            lines,
        });
        i += 1;
    }
    out
}

/// `diff -u` style text (without file headers).
pub fn unified(diff: &Diff, context: usize) -> String {
    let mut s = String::new();
    for h in hunks(diff, context) {
        s.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            h.old_start, h.old_len, h.new_start, h.new_len
        ));
        for l in h.lines {
            let (c, t) = match l {
                Line::Same(t) => (' ', t),
                Line::Removed(t) => ('-', t),
                Line::Added(t) => ('+', t),
            };
            s.push(c);
            s.push_str(t);
            s.push('\n');
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applying the diff to `old` gives `new`, and the Same+Removed lines
    /// are `old`.
    fn check(old: &str, new: &str, max: usize) -> Diff<'static> {
        let (old, new): (&'static str, &'static str) = (
            Box::leak(old.to_string().into_boxed_str()),
            Box::leak(new.to_string().into_boxed_str()),
        );
        let d = diff_lines(old, new, max);
        let rebuilt_old: Vec<&str> = d
            .lines
            .iter()
            .filter_map(|l| match l {
                Line::Same(t) | Line::Removed(t) => Some(*t),
                Line::Added(_) => None,
            })
            .collect();
        let rebuilt_new: Vec<&str> = d
            .lines
            .iter()
            .filter_map(|l| match l {
                Line::Same(t) | Line::Added(t) => Some(*t),
                Line::Removed(_) => None,
            })
            .collect();
        assert_eq!(rebuilt_old, split_lines(old));
        assert_eq!(rebuilt_new, split_lines(new));
        d
    }

    #[test]
    fn identical_and_empty() {
        let d = check("a\nb\n", "a\nb\n", 10);
        assert_eq!((d.added, d.removed), (0, 0));
        assert!(hunks(&d, 3).is_empty());
        let d = check("", "", 10);
        assert!(d.lines.is_empty());
        let d = check("", "x\ny\n", 10);
        assert_eq!((d.added, d.removed), (2, 0));
        assert_eq!(unified(&d, 3), "@@ -0,0 +1,2 @@\n+x\n+y\n");
        let d = check("x\r\ny\r\n", "x\ny", 10);
        assert_eq!((d.added, d.removed), (0, 0));
    }

    #[test]
    fn minimal_edits() {
        // Classic example: ABCABBA -> CBABAC has distance 5.
        let a = "A\nB\nC\nA\nB\nB\nA\n";
        let b = "C\nB\nA\nB\nA\nC\n";
        let d = check(a, b, 100);
        assert_eq!(d.added + d.removed, 5);
        assert!(!d.approximate);
    }

    #[test]
    fn config_change_hunk() {
        let old = "hostname sw1\n!\ninterface Gi0/1\n description uplink\n shutdown\n!\nntp server 10.0.0.1\nend\n";
        let new = "hostname sw1\n!\ninterface Gi0/1\n description uplink to core\n!\nntp server 10.0.0.1\nend\n";
        let d = check(old, new, 100);
        assert_eq!((d.added, d.removed), (1, 2));
        assert_eq!(
            unified(&d, 1),
            "@@ -3,4 +3,3 @@\n interface Gi0/1\n- description uplink\n- shutdown\n+ description uplink to core\n !\n"
        );
    }

    #[test]
    fn hunks_merge_and_split() {
        let old: String = (0..30).map(|i| format!("l{i}\n")).collect();
        let new = old
            .replace("l2\n", "x2\n")
            .replace("l6\n", "x6\n")
            .replace("l25\n", "x25\n");
        let d = check(&old, &new, 100);
        let h = hunks(&d, 2);
        // 2 and 6 are 4 apart (<= 2*2+1): one hunk; 25 is separate.
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].old_start, h[0].old_len), (1, 9));
        assert_eq!((h[1].old_start, h[1].old_len, h[1].new_len), (24, 5, 5));
    }

    #[test]
    fn bound_falls_back_to_replacement() {
        let old: String = (0..50).map(|i| format!("a{i}\n")).collect();
        let new: String = (0..50).map(|i| format!("b{i}\n")).collect();
        let d = check(&old, &new, 10);
        assert!(d.approximate);
        assert_eq!((d.added, d.removed), (50, 50));
        let d = check("a\n", "b\n", 0);
        assert!(d.approximate);
    }

    #[test]
    fn pseudo_random_round_trips() {
        // Deterministic xorshift; edits on a small alphabet so there are
        // many equal lines to align.
        let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..300 {
            let len_a = (next() % 40) as usize;
            let len_b = (next() % 40) as usize;
            let a: String = (0..len_a).map(|_| format!("{}\n", next() % 5)).collect();
            let b: String = (0..len_b).map(|_| format!("{}\n", next() % 5)).collect();
            let d = check(&a, &b, 1000);
            assert!(!d.approximate);
            // Minimal: equals the distance from a plain LCS table.
            let (la, lb) = (split_lines(&a), split_lines(&b));
            let mut t = vec![vec![0usize; lb.len() + 1]; la.len() + 1];
            for i in (0..la.len()).rev() {
                for j in (0..lb.len()).rev() {
                    t[i][j] = if la[i] == lb[j] {
                        t[i + 1][j + 1] + 1
                    } else {
                        t[i + 1][j].max(t[i][j + 1])
                    };
                }
            }
            assert_eq!(d.added + d.removed, len_a + len_b - 2 * t[0][0]);
            let tight = check(&a, &b, 3);
            assert!(tight.approximate || tight.added + tight.removed <= 3);
        }
    }
}
