//! IPv4 and IPv6 prefixes.

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Address family of a [`Prefix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Afi {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Afi {
    /// Maximum prefix length for this address family (32 or 128).
    pub const fn max_len(self) -> u8 {
        match self {
            Afi::V4 => 32,
            Afi::V6 => 128,
        }
    }
}

/// An IP prefix such as `192.0.2.0/24` or `2001:db8::/32`.
///
/// Host bits are always zero. Internally both families are stored as a
/// left-aligned 128-bit value, which makes covering checks family-agnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    afi: Afi,
    bits: u128,
    len: u8,
}

/// Error returned when a prefix cannot be parsed or constructed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixError {
    /// The text is not of the form `address/length`.
    Syntax(String),
    /// The prefix length is larger than the address family allows.
    LengthTooLong {
        /// The offending length.
        len: u8,
        /// The maximum for the address family.
        max: u8,
    },
    /// Bits beyond the prefix length are set, e.g. `192.0.2.1/24`.
    HostBitsSet(String),
}

impl fmt::Display for PrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PrefixError::Syntax(s) => write!(f, "invalid prefix {s:?}: expected address/length"),
            PrefixError::LengthTooLong { len, max } => {
                write!(f, "prefix length /{len} exceeds the maximum of /{max}")
            }
            PrefixError::HostBitsSet(s) => {
                write!(
                    f,
                    "invalid prefix {s:?}: bits after the prefix length are set"
                )
            }
        }
    }
}

impl std::error::Error for PrefixError {}

#[inline]
const fn mask(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len as u32)
    }
}

impl Prefix {
    /// Creates a prefix, rejecting lengths that are too long and set host bits.
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, PrefixError> {
        let (afi, bits) = match addr {
            IpAddr::V4(a) => (Afi::V4, u128::from(u32::from(a)) << 96),
            IpAddr::V6(a) => (Afi::V6, u128::from(a)),
        };
        if len > afi.max_len() {
            return Err(PrefixError::LengthTooLong {
                len,
                max: afi.max_len(),
            });
        }
        if bits & !mask(len) != 0 {
            return Err(PrefixError::HostBitsSet(format!("{addr}/{len}")));
        }
        Ok(Prefix { afi, bits, len })
    }

    /// The address family.
    pub fn afi(&self) -> Afi {
        self.afi
    }

    /// The prefix length.
    pub fn len(&self) -> u8 {
        self.len
    }

    /// `true` for the default route (`0.0.0.0/0` or `::/0`).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The network address.
    pub fn addr(&self) -> IpAddr {
        match self.afi {
            Afi::V4 => IpAddr::V4(Ipv4Addr::from((self.bits >> 96) as u32)),
            Afi::V6 => IpAddr::V6(Ipv6Addr::from(self.bits)),
        }
    }

    /// Left-aligned network bits (IPv4 addresses occupy the top 32 bits).
    pub(crate) fn bits(&self) -> u128 {
        self.bits
    }

    /// `true` if `self` covers `other`: same family, `self` is equal to or
    /// less specific than `other`, and the first `self.len()` bits match.
    pub fn covers(&self, other: &Prefix) -> bool {
        self.afi == other.afi && self.len <= other.len && other.bits & mask(self.len) == self.bits
    }

    /// `true` if one of the prefixes covers the other.
    pub fn overlaps(&self, other: &Prefix) -> bool {
        self.covers(other) || other.covers(self)
    }

    /// The covering prefix of length `len` (which must not exceed
    /// `self.len()`; longer values are clamped).
    pub fn truncate(&self, len: u8) -> Prefix {
        let len = len.min(self.len);
        Prefix {
            afi: self.afi,
            bits: self.bits & mask(len),
            len,
        }
    }
}

impl Ord for Prefix {
    /// Orders by family, then network address, then length (less specific first).
    fn cmp(&self, other: &Self) -> Ordering {
        (self.afi, self.bits, self.len).cmp(&(other.afi, other.bits, other.len))
    }
}

impl PartialOrd for Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr(), self.len)
    }
}

impl FromStr for Prefix {
    type Err = PrefixError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let syntax = || PrefixError::Syntax(s.to_string());
        let (addr, len) = s.trim().split_once('/').ok_or_else(syntax)?;
        if len.is_empty() || len.len() > 3 || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(syntax());
        }
        let len: u16 = len.parse().map_err(|_| syntax())?;
        let addr: IpAddr = addr.parse().map_err(|_| syntax())?;
        let len = u8::try_from(len).map_err(|_| PrefixError::LengthTooLong {
            len: u8::MAX,
            max: match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        })?;
        Prefix::new(addr, len)
    }
}

impl serde::Serialize for Prefix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_displays() {
        assert_eq!(p("192.0.2.0/24").to_string(), "192.0.2.0/24");
        assert_eq!(p("2001:db8::/32").to_string(), "2001:db8::/32");
        assert_eq!(p("0.0.0.0/0").len(), 0);
        assert!(p("::/0").is_empty());
        assert_eq!(p("192.0.2.1/32").len(), 32);
        assert_eq!(p("2001:db8::1/128").afi(), Afi::V6);
        assert_eq!(p(" 192.0.2.0/24 ").len(), 24);
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "192.0.2.0",
            "192.0.2.0/",
            "192.0.2.0/+24",
            "192.0.2.0/-1",
            "192.0.2.0/24/1",
            "192.0.2/24",
            "example/24",
            "2001:db8::/1000",
        ] {
            assert!(bad.parse::<Prefix>().is_err(), "{bad} should not parse");
        }
        assert!(matches!(
            "192.0.2.0/33".parse::<Prefix>(),
            Err(PrefixError::LengthTooLong { len: 33, max: 32 })
        ));
        assert!(matches!(
            "2001:db8::/129".parse::<Prefix>(),
            Err(PrefixError::LengthTooLong { len: 129, max: 128 })
        ));
        assert!(matches!(
            "192.0.2.1/24".parse::<Prefix>(),
            Err(PrefixError::HostBitsSet(_))
        ));
        assert!(matches!(
            "2001:db8::1/64".parse::<Prefix>(),
            Err(PrefixError::HostBitsSet(_))
        ));
    }

    #[test]
    fn covering() {
        assert!(p("192.0.2.0/24").covers(&p("192.0.2.0/24")));
        assert!(p("192.0.2.0/24").covers(&p("192.0.2.128/25")));
        assert!(!p("192.0.2.128/25").covers(&p("192.0.2.0/24")));
        assert!(!p("192.0.2.0/25").covers(&p("192.0.2.128/25")));
        assert!(p("0.0.0.0/0").covers(&p("198.51.100.0/24")));
        assert!(p("::/0").covers(&p("2001:db8::/32")));
        assert!(p("2001:db8::/32").covers(&p("2001:db8:ffff::/48")));
        assert!(!p("2001:db8::/32").covers(&p("2001:db9::/32")));
        // Families never cover each other, even for /0.
        assert!(!p("0.0.0.0/0").covers(&p("2001:db8::/32")));
        assert!(!p("::/0").covers(&p("192.0.2.0/24")));
        // An IPv4-mapped IPv6 prefix is IPv6.
        assert!(!p("0.0.0.0/0").covers(&p("::ffff:192.0.2.0/120")));
        assert!(p("192.0.2.0/24").overlaps(&p("192.0.0.0/16")));
        assert!(!p("192.0.2.0/24").overlaps(&p("198.51.100.0/24")));
    }

    #[test]
    fn truncation_and_order() {
        assert_eq!(p("192.0.2.128/25").truncate(24), p("192.0.2.0/24"));
        assert_eq!(p("192.0.2.128/25").truncate(0), p("0.0.0.0/0"));
        assert_eq!(p("192.0.2.0/24").truncate(30), p("192.0.2.0/24"));
        assert_eq!(p("2001:db8:1234::/48").truncate(32), p("2001:db8::/32"));
        let mut v = vec![p("2001:db8::/32"), p("192.0.2.0/25"), p("192.0.2.0/24")];
        v.sort();
        assert_eq!(
            v,
            vec![p("192.0.2.0/24"), p("192.0.2.0/25"), p("2001:db8::/32")]
        );
    }
}
