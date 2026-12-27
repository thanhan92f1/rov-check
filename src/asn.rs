//! Autonomous System numbers.

use std::fmt;
use std::str::FromStr;

/// A 32-bit Autonomous System number.
///
/// Parses `64496`, `AS64496`, `as64496` and the asdot notation of RFC 5396
/// (`1.10` is `65546`). Displays as `AS64496`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Asn(pub u32);

impl Asn {
    /// AS 0, which RFC 6483 and RFC 7607 reserve to mean "must not be routed".
    pub const ZERO: Asn = Asn(0);

    /// `true` for AS 0.
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// Error returned when an AS number cannot be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsnError(pub String);

impl fmt::Display for AsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid AS number {:?}", self.0)
    }
}

impl std::error::Error for AsnError {}

fn digits(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl FromStr for Asn {
    type Err = AsnError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || AsnError(s.to_string());
        let t = s.trim();
        let t = if t.len() > 2 && t.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("as")) {
            &t[2..]
        } else {
            t
        };
        let value = match t.split_once('.') {
            Some((high, low)) => {
                let high = digits(high).filter(|v| *v <= 0xffff).ok_or_else(err)?;
                let low = digits(low).filter(|v| *v <= 0xffff).ok_or_else(err)?;
                (high << 16) | low
            }
            None => digits(t).ok_or_else(err)?,
        };
        u32::try_from(value).map(Asn).map_err(|_| err())
    }
}

impl fmt::Display for Asn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AS{}", self.0)
    }
}

impl serde::Serialize for Asn {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_notations() {
        assert_eq!("64496".parse::<Asn>().unwrap(), Asn(64496));
        assert_eq!("AS64496".parse::<Asn>().unwrap(), Asn(64496));
        assert_eq!("as64511".parse::<Asn>().unwrap(), Asn(64511));
        assert_eq!("AS0".parse::<Asn>().unwrap(), Asn::ZERO);
        assert_eq!("4294967295".parse::<Asn>().unwrap(), Asn(u32::MAX));
        assert_eq!("1.10".parse::<Asn>().unwrap(), Asn(65546));
        assert_eq!("AS65535.65535".parse::<Asn>().unwrap(), Asn(u32::MAX));
        assert_eq!(Asn(64496).to_string(), "AS64496");
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "AS",
            "ASX",
            "4294967296",
            "-1",
            "+5",
            "1.65536",
            "1.",
            ".1",
            "AS 1",
            "64496a",
            "€1",
        ] {
            assert!(bad.parse::<Asn>().is_err(), "{bad:?} should not parse");
        }
    }
}
