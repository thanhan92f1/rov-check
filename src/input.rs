//! Parsing of route lists in a few simple text formats.
//!
//! Every line is detected independently, so files may mix formats:
//!
//! | Format | Example |
//! |---|---|
//! | plain | `192.0.2.0/24 AS64496`, `192.0.2.0/24,64496` or `AS64496 192.0.2.0/24` |
//! | `bgpdump -m` | `TABLE_DUMP2\|1700000000\|B\|192.0.2.1\|64511\|192.0.2.0/24\|64511 64496\|IGP\|...` |
//! | BIRD `show route` | `192.0.2.0/24  unicast [peer1 12:00:00] * (100) [AS64496i]` |
//!
//! Empty lines and lines starting with `#` are ignored, as are BIRD headers
//! (`BIRD 2.x ready.`, `Table master4:`) and bgpdump withdrawals/state lines.
//! For BIRD, indented continuation lines (alternative paths) reuse the prefix
//! of the previous route line.

use std::fmt;

use crate::{AsPath, Asn, Prefix, Route};

/// Line prefixes of BIRD output that carry no route of their own: headers,
/// next-hop lines and the attribute lines of `show route all`.
const BIRD_NOISE: &[&str] = &[
    "BIRD ",
    "Table ",
    "via ",
    "dev ",
    "Type:",
    "BGP.",
    "Preference:",
    "Source:",
    "Internal route handling values:",
];

/// One parsed input line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A prefix with an origin (or an unknown origin for AS_SET paths).
    Route(Route),
    /// A bare prefix without origin, e.g. `192.0.2.0/24`.
    Prefix(Prefix),
}

/// A parse error with its 1-based line number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputError {
    /// Line number, starting at 1.
    pub line: usize,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for InputError {}

/// Stateful line parser (state is needed for BIRD continuation lines).
#[derive(Clone, Debug, Default)]
pub struct RouteReader {
    line: usize,
    last_prefix: Option<Prefix>,
}

impl RouteReader {
    /// Creates a reader positioned before line 1.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses the next line. Returns `Ok(None)` for lines that carry no
    /// route (blank, comment, header, withdrawal).
    pub fn parse_line(&mut self, raw: &str) -> Result<Option<Entry>, InputError> {
        self.line += 1;
        let line = self.line;
        self.parse(raw)
            .map_err(|message| InputError { line, message })
    }

    fn parse(&mut self, raw: &str) -> Result<Option<Entry>, String> {
        let indented = raw.starts_with([' ', '\t']);
        let text = raw.trim();
        if text.is_empty() || text.starts_with('#') {
            return Ok(None);
        }
        if text.contains('|') {
            return parse_bgpdump(text);
        }
        if let Some(origin) = bird_origin(text)? {
            let first = text.split_whitespace().next().unwrap_or_default();
            let prefix = match first.parse::<Prefix>() {
                Ok(p) => p,
                Err(_) if indented => self
                    .last_prefix
                    .ok_or("BIRD continuation line without a preceding route")?,
                Err(e) => return Err(e.to_string()),
            };
            self.last_prefix = Some(prefix);
            return Ok(Some(Entry::Route(Route::new(prefix, origin))));
        }
        if BIRD_NOISE.iter().any(|p| text.starts_with(p)) {
            return Ok(None);
        }
        parse_plain(text)
    }
}

/// Parses a whole text, failing on the first malformed line.
pub fn parse_entries(text: &str) -> Result<Vec<Entry>, InputError> {
    let mut reader = RouteReader::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(entry) = reader.parse_line(line)? {
            out.push(entry);
        }
    }
    Ok(out)
}

fn parse_plain(text: &str) -> Result<Option<Entry>, String> {
    let tokens: Vec<&str> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    match tokens.as_slice() {
        [one] => one
            .parse::<Prefix>()
            .map(|p| Some(Entry::Prefix(p)))
            .map_err(|e| e.to_string()),
        [a, b] => {
            let (prefix, asn) = match (a.contains('/'), b.contains('/')) {
                (true, false) => (a, b),
                (false, true) => (b, a),
                _ => return Err(format!("expected \"PREFIX ASN\", got {text:?}")),
            };
            let prefix = prefix.parse::<Prefix>().map_err(|e| e.to_string())?;
            let asn = asn.parse::<Asn>().map_err(|e| e.to_string())?;
            Ok(Some(Entry::Route(Route::new(prefix, asn))))
        }
        _ => Err(format!("expected \"PREFIX ASN\", got {text:?}")),
    }
}

fn parse_bgpdump(text: &str) -> Result<Option<Entry>, String> {
    let fields: Vec<&str> = text.split('|').collect();
    let kind = fields[0];
    if !(kind.starts_with("TABLE_DUMP") || kind.starts_with("BGP4MP")) {
        return Err(format!(
            "unrecognised pipe-separated line (not bgpdump -m): {text:?}"
        ));
    }
    match fields.get(2) {
        Some(&"B") | Some(&"A") => {}
        // Withdrawals, STATE changes and anything else carry no route.
        _ => return Ok(None),
    }
    if fields.len() < 7 {
        return Err("bgpdump line has fewer than 7 fields".to_string());
    }
    let prefix: Prefix = fields[5]
        .parse()
        .map_err(|e: crate::PrefixError| e.to_string())?;
    let path: AsPath = fields[6].parse()?;
    if path.is_empty() {
        return Err(format!(
            "empty AS path for {prefix}: the origin is the local AS, which is not known"
        ));
    }
    Ok(Some(Entry::Route(Route {
        prefix,
        origin: path.origin(),
    })))
}

/// Finds `[AS64496i]` (origin code `i`, `e` or `?`) in a BIRD route line.
fn bird_origin(text: &str) -> Result<Option<Asn>, String> {
    for (start, _) in text.match_indices("[AS") {
        let rest = &text[start + 3..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (digits, tail) = rest.split_at(end);
        if !digits.is_empty()
            && (tail.starts_with("i]") || tail.starts_with("e]") || tail.starts_with("?]"))
        {
            return digits.parse::<Asn>().map(Some).map_err(|e| e.to_string());
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, asn: u32) -> Entry {
        Entry::Route(Route::new(prefix.parse().unwrap(), Asn(asn)))
    }

    #[test]
    fn plain_format() {
        let text = "# comment\n\n192.0.2.0/24 AS64496\n198.51.100.0/24,64497\nAS64498 2001:db8::/32\n  203.0.113.0/24\t64499  \n198.51.100.0/25\n";
        let got = parse_entries(text).unwrap();
        assert_eq!(
            got,
            vec![
                route("192.0.2.0/24", 64496),
                route("198.51.100.0/24", 64497),
                route("2001:db8::/32", 64498),
                route("203.0.113.0/24", 64499),
                Entry::Prefix("198.51.100.0/25".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn plain_errors_carry_line_numbers() {
        let err = parse_entries("192.0.2.0/24 AS64496\n192.0.2.1/24 AS64496\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("bits after the prefix length"));
        assert!(parse_entries("192.0.2.0/24 AS64496 extra").is_err());
        assert!(parse_entries("hello world").is_err());
        assert!(parse_entries("192.0.2.0/24 ASX").is_err());
    }

    #[test]
    fn bgpdump_format() {
        let text = "\
TABLE_DUMP2|1700000000|B|192.0.2.1|64511|192.0.2.0/24|64511 64497 64496|IGP|192.0.2.1|0|0||NAG||
BGP4MP|1700000000|A|2001:db8::1|64511|2001:db8::/32|64511 64496 64496|IGP|2001:db8::1|0|0||NAG||
BGP4MP|1700000000|W|192.0.2.1|64511|198.51.100.0/24
BGP4MP|1700000000|STATE|192.0.2.1|64511|1|2
TABLE_DUMP2|1700000000|B|192.0.2.1|64511|203.0.113.0/24|64511 {64509,64510}|IGP|192.0.2.1|0|0||NAG||
";
        let got = parse_entries(text).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], route("192.0.2.0/24", 64496));
        assert_eq!(got[1], route("2001:db8::/32", 64496));
        assert_eq!(
            got[2],
            Entry::Route(Route {
                prefix: "203.0.113.0/24".parse().unwrap(),
                origin: None
            })
        );
        assert!(parse_entries("TABLE_DUMP2|1|B|192.0.2.1|64511|192.0.2.0/24||IGP").is_err());
        assert!(parse_entries("TABLE_DUMP2|1|B|192.0.2.1").is_err());
        assert!(parse_entries("a|b|c").is_err());
    }

    #[test]
    fn bird_format() {
        let text = "\
BIRD 2.15 ready.
Table master4:
192.0.2.0/24         unicast [AS64500_peer 2024-01-01] * (100) [AS64496i]
\tvia 198.51.100.1 on eth0
\tType: BGP univ
\tBGP.as_path: 64511 64496
                     unicast [peer2 2024-01-01] (100) [AS64497?]
\tvia 198.51.100.2 on eth0
2001:db8::/32        unicast [peer6 2024-01-01] * (100) [AS64498e]
";
        let got = parse_entries(text).unwrap();
        assert_eq!(
            got,
            vec![
                route("192.0.2.0/24", 64496),
                route("192.0.2.0/24", 64497),
                route("2001:db8::/32", 64498),
            ]
        );
        let orphan = parse_entries("   unicast [peer2 2024-01-01] (100) [AS64497i]");
        assert!(orphan.is_err());
    }
}
