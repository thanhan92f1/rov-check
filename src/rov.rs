//! Route Origin Validation as specified in RFC 6811, section 2.

use std::fmt;

use serde::Serialize;

use crate::{Asn, Prefix, PrefixIndex, Vrp};

/// A route to validate: a prefix and its origin AS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Route {
    /// The announced prefix.
    pub prefix: Prefix,
    /// The origin AS. `None` when the origin cannot be determined, which
    /// RFC 6811 prescribes when the AS_PATH ends in an AS_SET; such a route
    /// can never be Valid.
    pub origin: Option<Asn>,
}

impl Route {
    /// A route with a known origin AS.
    pub fn new(prefix: Prefix, origin: Asn) -> Self {
        Route {
            prefix,
            origin: Some(origin),
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.origin {
            Some(asn) => write!(f, "{} {}", self.prefix, asn),
            None => write!(f, "{} (origin unknown)", self.prefix),
        }
    }
}

/// The RFC 6811 validation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum RovState {
    /// At least one VRP matches the route.
    #[serde(rename = "valid")]
    Valid,
    /// At least one VRP covers the route, but none matches.
    #[serde(rename = "invalid")]
    Invalid,
    /// No VRP covers the route.
    #[serde(rename = "not-found")]
    NotFound,
}

impl RovState {
    /// Lower-case name as used in all output formats.
    pub fn as_str(self) -> &'static str {
        match self {
            RovState::Valid => "valid",
            RovState::Invalid => "invalid",
            RovState::NotFound => "not-found",
        }
    }
}

impl fmt::Display for RovState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a route is Invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum InvalidReason {
    /// No covering VRP authorises the origin AS (this includes AS 0 VRPs
    /// and routes whose origin is unknown).
    #[serde(rename = "as")]
    Asn,
    /// A covering VRP authorises the origin AS, but the route is more
    /// specific than its maxLength.
    #[serde(rename = "length")]
    Length,
}

impl InvalidReason {
    /// Short name used in output (`as` or `length`).
    pub fn as_str(self) -> &'static str {
        match self {
            InvalidReason::Asn => "as",
            InvalidReason::Length => "length",
        }
    }
}

/// The result of validating one route.
#[derive(Clone, Debug, Serialize)]
pub struct Validation<'a> {
    /// The route that was validated.
    pub route: Route,
    /// The validation state.
    pub state: RovState,
    /// For Invalid routes, why no VRP matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<InvalidReason>,
    /// VRPs that match the route (non-empty exactly when Valid).
    pub matched: Vec<&'a Vrp>,
    /// All VRPs that cover the route prefix, least specific first.
    pub covering: Vec<&'a Vrp>,
}

/// An immutable set of VRPs indexed for fast validation.
#[derive(Clone, Debug, Default)]
pub struct Validator {
    index: PrefixIndex<Vrp>,
}

impl Validator {
    /// Builds a validator from VRPs.
    pub fn new<I: IntoIterator<Item = Vrp>>(vrps: I) -> Self {
        Validator {
            index: vrps.into_iter().map(|v| (v.prefix, v)).collect(),
        }
    }

    /// Number of VRPs.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// All VRPs, in no particular order.
    pub fn vrps(&self) -> impl Iterator<Item = &Vrp> + '_ {
        self.index.values()
    }

    /// `true` if there are no VRPs, in which case every route is NotFound.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Validates a route following RFC 6811, section 2:
    ///
    /// * a VRP *covers* the route if the VRP prefix is equal to or less
    ///   specific than the route prefix;
    /// * a VRP *matches* if it covers the route, the route length is at most
    ///   the VRP maxLength and the origin AS equals the VRP AS;
    /// * Valid if any VRP matches, Invalid if some VRP covers but none
    ///   matches, NotFound if no VRP covers.
    ///
    /// A VRP for AS 0 never matches (RFC 6483 section 4, RFC 7607), and a
    /// route without a known origin never matches.
    pub fn validate(&self, route: &Route) -> Validation<'_> {
        let covering: Vec<&Vrp> = self.index.covering(&route.prefix).collect();
        let origin = route.origin.filter(|o| !o.is_zero());
        let matched: Vec<&Vrp> = covering
            .iter()
            .copied()
            .filter(|v| Some(v.asn) == origin && route.prefix.len() <= v.max_length)
            .collect();
        let (state, reason) = if covering.is_empty() {
            (RovState::NotFound, None)
        } else if !matched.is_empty() {
            (RovState::Valid, None)
        } else if covering.iter().any(|v| Some(v.asn) == origin) {
            (RovState::Invalid, Some(InvalidReason::Length))
        } else {
            (RovState::Invalid, Some(InvalidReason::Asn))
        };
        Validation {
            route: *route,
            state,
            reason,
            matched,
            covering,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn vrp(prefix: &str, max: u8, asn: u32) -> Vrp {
        Vrp::new(p(prefix), max, Asn(asn)).unwrap()
    }

    fn state(v: &Validator, prefix: &str, asn: u32) -> (RovState, Option<InvalidReason>) {
        let r = v.validate(&Route::new(p(prefix), Asn(asn)));
        (r.state, r.reason)
    }

    use InvalidReason::{Asn as BadAs, Length};
    use RovState::{Invalid, NotFound, Valid};

    #[test]
    fn exact_match_and_not_found() {
        let v = Validator::new([vrp("192.0.2.0/24", 24, 64496)]);
        assert_eq!(state(&v, "192.0.2.0/24", 64496), (Valid, None));
        assert_eq!(state(&v, "198.51.100.0/24", 64496), (NotFound, None));
        // A less specific route is not covered by a more specific VRP.
        assert_eq!(state(&v, "192.0.0.0/16", 64496), (NotFound, None));
        assert_eq!(state(&v, "192.0.2.0/23", 64496), (NotFound, None));
    }

    #[test]
    fn covering_but_not_matching() {
        let v = Validator::new([vrp("192.0.2.0/24", 24, 64496)]);
        assert_eq!(state(&v, "192.0.2.0/24", 64511), (Invalid, Some(BadAs)));
        assert_eq!(state(&v, "192.0.2.0/25", 64496), (Invalid, Some(Length)));
        assert_eq!(state(&v, "192.0.2.128/25", 64511), (Invalid, Some(BadAs)));
    }

    #[test]
    fn max_length_boundaries() {
        let v = Validator::new([vrp("198.51.100.0/24", 26, 64496)]);
        assert_eq!(state(&v, "198.51.100.0/24", 64496), (Valid, None));
        assert_eq!(state(&v, "198.51.100.64/26", 64496), (Valid, None));
        assert_eq!(state(&v, "198.51.100.192/26", 64496), (Valid, None));
        assert_eq!(state(&v, "198.51.100.0/27", 64496), (Invalid, Some(Length)));
        assert_eq!(
            state(&v, "198.51.100.255/32", 64496),
            (Invalid, Some(Length))
        );

        let host = Validator::new([vrp("192.0.2.0/24", 32, 64496)]);
        assert_eq!(state(&host, "192.0.2.255/32", 64496), (Valid, None));
    }

    #[test]
    fn ipv6() {
        let v = Validator::new([
            vrp("2001:db8::/32", 48, 64496),
            vrp("2001:db8:1000::/36", 36, 64498),
        ]);
        assert_eq!(state(&v, "2001:db8::/32", 64496), (Valid, None));
        assert_eq!(state(&v, "2001:db8:ffff::/48", 64496), (Valid, None));
        assert_eq!(state(&v, "2001:db8::/49", 64496), (Invalid, Some(Length)));
        assert_eq!(state(&v, "2001:db8:1000::/36", 64498), (Valid, None));
        assert_eq!(
            state(&v, "2001:db8:1000::/40", 64498),
            (Invalid, Some(Length))
        );
        assert_eq!(
            state(&v, "2001:db8:1000::/40", 64511),
            (Invalid, Some(BadAs))
        );
        assert_eq!(state(&v, "2001:db8:1000::/40", 64496), (Valid, None));
        assert_eq!(state(&v, "2001:db8::1/128", 64496), (Invalid, Some(Length)));
        assert_eq!(state(&v, "2001:db8::/31", 64496), (NotFound, None));
        // The IPv4 VRP set does not influence IPv6 and vice versa.
        assert_eq!(state(&v, "192.0.2.0/24", 64496), (NotFound, None));
    }

    #[test]
    fn multiple_vrps_any_match_wins() {
        let v = Validator::new([
            vrp("192.0.2.0/24", 24, 64496),
            vrp("192.0.2.0/24", 25, 64497),
            vrp("192.0.2.128/25", 25, 64498),
        ]);
        assert_eq!(state(&v, "192.0.2.0/24", 64497), (Valid, None));
        assert_eq!(state(&v, "192.0.2.128/25", 64497), (Valid, None));
        assert_eq!(state(&v, "192.0.2.128/25", 64498), (Valid, None));
        // Covered by the /24 VRP of AS64496 whose maxLength is too short:
        // the reason is "length" even though another VRP covers it too.
        assert_eq!(state(&v, "192.0.2.0/25", 64496), (Invalid, Some(Length)));
        assert_eq!(state(&v, "192.0.2.0/25", 64498), (Invalid, Some(BadAs)));

        let r = v.validate(&Route::new(p("192.0.2.128/25"), Asn(64497)));
        assert_eq!(r.covering.len(), 3);
        assert_eq!(r.matched.len(), 1);
        assert_eq!(r.matched[0].asn, Asn(64497));
    }

    #[test]
    fn as0_never_matches() {
        let v = Validator::new([
            vrp("203.0.113.0/25", 32, 0),
            vrp("203.0.113.0/26", 26, 64496),
        ]);
        assert_eq!(state(&v, "203.0.113.0/25", 64496), (Invalid, Some(BadAs)));
        assert_eq!(state(&v, "203.0.113.0/25", 0), (Invalid, Some(BadAs)));
        // A matching VRP for a real AS still wins over the AS0 VRP.
        assert_eq!(state(&v, "203.0.113.0/26", 64496), (Valid, None));
        // AS0 /25 does not cover the /24.
        assert_eq!(state(&v, "203.0.113.0/24", 64496), (NotFound, None));
    }

    #[test]
    fn unknown_origin() {
        let v = Validator::new([vrp("192.0.2.0/24", 24, 64496)]);
        let covered = Route {
            prefix: p("192.0.2.0/24"),
            origin: None,
        };
        let r = v.validate(&covered);
        assert_eq!((r.state, r.reason), (Invalid, Some(BadAs)));
        let uncovered = Route {
            prefix: p("198.51.100.0/24"),
            origin: None,
        };
        assert_eq!(v.validate(&uncovered).state, NotFound);
    }

    #[test]
    fn default_route_vrp_covers_everything_in_family() {
        let v = Validator::new([vrp("0.0.0.0/0", 0, 64496)]);
        assert_eq!(state(&v, "0.0.0.0/0", 64496), (Valid, None));
        assert_eq!(state(&v, "192.0.2.0/24", 64496), (Invalid, Some(Length)));
        assert_eq!(state(&v, "2001:db8::/32", 64496), (NotFound, None));
        assert!(Validator::default().is_empty());
        assert_eq!(v.len(), 1);
    }
}
