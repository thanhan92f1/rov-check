//! AS_PATH representation and parsing.

use std::fmt;
use std::str::FromStr;

use crate::Asn;

/// One element of an AS_PATH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathSegment {
    /// A single AS of an AS_SEQUENCE.
    Asn(Asn),
    /// An AS_SET (written `{64510,64511}`).
    Set(Vec<Asn>),
}

/// An AS_PATH in the order BGP implementations print it: the most recently
/// added (neighbor) AS first, the origin AS last.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsPath(pub Vec<PathSegment>);

impl AsPath {
    /// The origin AS: the last AS of the path. `None` if the path is empty
    /// or ends in an AS_SET (RFC 6811, section 2).
    pub fn origin(&self) -> Option<Asn> {
        match self.0.last() {
            Some(PathSegment::Asn(asn)) => Some(*asn),
            _ => None,
        }
    }

    /// `true` if any segment is an AS_SET.
    pub fn has_set(&self) -> bool {
        self.0.iter().any(|s| matches!(s, PathSegment::Set(_)))
    }

    /// `true` if the path has no segments.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for AsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, seg) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            match seg {
                PathSegment::Asn(a) => write!(f, "{}", a.0)?,
                PathSegment::Set(set) => {
                    let items: Vec<String> = set.iter().map(|a| a.0.to_string()).collect();
                    write!(f, "{{{}}}", items.join(","))?;
                }
            }
        }
        Ok(())
    }
}

impl FromStr for AsPath {
    type Err = String;

    /// Parses `64511 64496`, `AS64511 AS64496`, `64511,64496` and AS_SETs
    /// written as `{64510,64511}` or `{64510 64511}`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut segments = Vec::new();
        let mut rest = s.trim();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix('{') {
                let end = after
                    .find('}')
                    .ok_or_else(|| format!("unterminated AS_SET in {s:?}"))?;
                let members = after[..end]
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .filter(|t| !t.is_empty())
                    .map(|t| t.parse::<Asn>().map_err(|e| e.to_string()))
                    .collect::<Result<Vec<_>, _>>()?;
                if members.is_empty() {
                    return Err(format!("empty AS_SET in {s:?}"));
                }
                segments.push(PathSegment::Set(members));
                rest = &after[end + 1..];
            } else {
                let end = rest
                    .find(|c: char| c == ',' || c == '{' || c.is_whitespace())
                    .unwrap_or(rest.len());
                let token = &rest[..end];
                if !token.is_empty() {
                    let asn = token.parse::<Asn>().map_err(|e| e.to_string())?;
                    segments.push(PathSegment::Asn(asn));
                }
                rest = &rest[end..];
                // Skip one separator (the '{' of a following set is kept).
                if let Some(c) = rest.chars().next() {
                    if c != '{' {
                        rest = &rest[c.len_utf8()..];
                    }
                }
            }
            rest = rest.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        }
        Ok(AsPath(segments))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sequences_and_sets() {
        let p: AsPath = "64511 64497 64496".parse().unwrap();
        assert_eq!(p.0.len(), 3);
        assert_eq!(p.origin(), Some(Asn(64496)));
        assert!(!p.has_set());

        let p: AsPath = "AS64511,AS64496".parse().unwrap();
        assert_eq!(p.origin(), Some(Asn(64496)));

        let p: AsPath = "64511 {64510,64509}".parse().unwrap();
        assert_eq!(p.origin(), None);
        assert!(p.has_set());
        assert_eq!(p.to_string(), "64511 {64510,64509}");

        let p: AsPath = "64511{ 64510 64509 }64496".parse().unwrap();
        assert_eq!(p.0.len(), 3);
        assert_eq!(p.origin(), Some(Asn(64496)));

        let p: AsPath = "  ".parse().unwrap();
        assert!(p.is_empty());
        assert_eq!(p.origin(), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!("64511 {64510".parse::<AsPath>().is_err());
        assert!("64511 {}".parse::<AsPath>().is_err());
        assert!("64511 foo".parse::<AsPath>().is_err());
        assert!("64511 (64510)".parse::<AsPath>().is_err());
    }
}
