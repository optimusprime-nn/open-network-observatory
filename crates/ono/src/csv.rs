//! Minimal RFC 4180 CSV writing and reading for exports and inventory import.

/// Quote a cell when needed. Cells a spreadsheet would treat as a formula
/// (leading `=`, `+`, `-`, `@`, tab or CR) get a leading `'`, so exported
/// device names or log text cannot run formulas when the file is opened.
pub fn cell(v: &str) -> String {
    let guarded;
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) && v.parse::<f64>().is_err() {
        guarded = format!("'{v}");
        guarded.as_str()
    } else {
        v
    };
    if v.contains([',', '"', '\n', '\r']) || v.starts_with(' ') || v.ends_with(' ') {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_string()
    }
}

/// Build a CSV document (CRLF line ends, as spreadsheets expect).
pub fn write<I, R, S>(header: &[&str], rows: I) -> String
where
    I: IntoIterator<Item = R>,
    R: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut out = header.join(",");
    out.push_str("\r\n");
    for r in rows {
        let line: Vec<String> = r.into_iter().map(|c| cell(c.as_ref())).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Parse CSV text into rows of cells. Accepts quoted cells with embedded
/// commas, quotes and newlines, CRLF or LF line ends and a UTF-8 BOM. Blank
/// lines are skipped.
pub fn parse(text: &str) -> Result<Vec<Vec<String>>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut line = 1;
    let end_row = |row: &mut Vec<String>, cell: &mut String, rows: &mut Vec<Vec<String>>| {
        row.push(std::mem::take(cell));
        let r = std::mem::take(row);
        if !(r.len() == 1 && r[0].trim().is_empty()) {
            rows.push(r);
        }
    };
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => quoted = false,
                c => {
                    if c == '\n' {
                        line += 1;
                    }
                    cell.push(c);
                }
            }
            continue;
        }
        match c {
            '"' if cell.trim().is_empty() => {
                cell.clear();
                quoted = true;
            }
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                line += 1;
                end_row(&mut row, &mut cell, &mut rows);
            }
            c => cell.push(c),
        }
        if rows.len() > 100_000 {
            return Err("more than 100000 rows".into());
        }
    }
    if quoted {
        return Err(format!("unterminated quoted cell (line {line})"));
    }
    if !cell.is_empty() || !row.is_empty() {
        end_row(&mut row, &mut cell, &mut rows);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_guard() {
        let doc = write(
            &["a", "b"],
            [
                vec!["plain", "with,comma"],
                vec!["say \"hi\"", "multi\nline"],
                vec!["=HYPERLINK(\"x\")", "-5"],
            ],
        );
        assert!(doc.contains("'=HYPERLINK"), "{doc}");
        assert!(doc.contains(",-5\r\n"), "numbers are not guarded");
        let rows = parse(&doc).unwrap();
        assert_eq!(rows[0], ["a", "b"]);
        assert_eq!(rows[1], ["plain", "with,comma"]);
        assert_eq!(rows[2], ["say \"hi\"", "multi\nline"]);
        assert_eq!(rows[3][0], "'=HYPERLINK(\"x\")");
    }

    #[test]
    fn parse_edge_cases() {
        assert_eq!(
            parse("\u{feff}ip,label\n\n10.0.0.1,gw\r\n10.0.0.2,\n").unwrap(),
            vec![
                vec!["ip", "label"],
                vec!["10.0.0.1", "gw"],
                vec!["10.0.0.2", ""]
            ]
        );
        assert!(parse("a,\"open").is_err());
        assert_eq!(parse("").unwrap(), Vec::<Vec<String>>::new());
    }
}
