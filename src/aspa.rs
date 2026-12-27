//! AS_PATH verification with ASPA objects.
//!
//! Implements the procedures of draft-ietf-sidrops-aspa-verification-34
//! (December 2026), sections 6 and 7: the provider authorization function
//! and the upstream and downstream verification algorithms. The draft is
//! not yet an RFC; the algorithm may still change.
//!
//! Index convention (as in the draft): after removing consecutive duplicates
//! (prepends), the path is `AS(N), ..., AS(2), AS(1)` where `AS(1)` is the
//! origin and `AS(N)` is the neighbor that sent the route.

use std::collections::HashMap;
use std::fmt;

use serde::Serialize;

use crate::{AsPath, Asn, Aspa, PathSegment};

/// Result of the provider authorization function `authorized(x, y)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum HopCheck {
    /// The customer AS has no ASPA object.
    #[serde(rename = "no-attestation")]
    NoAttestation,
    /// `y` is in the provider set of `x`.
    #[serde(rename = "provider+")]
    ProviderPlus,
    /// `x` has an ASPA object that does not list `y`.
    #[serde(rename = "not-provider+")]
    NotProviderPlus,
}

/// Where the route was received from, relative to the verifying AS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Direction {
    /// From a customer, a lateral peer, or (as an RS-client) a route server.
    #[serde(rename = "upstream")]
    Upstream,
    /// From a provider.
    #[serde(rename = "downstream")]
    Downstream,
}

/// The ASPA verification outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum AspaState {
    /// The path is consistent with the ASPA data.
    #[serde(rename = "valid")]
    Valid,
    /// The path contains a route leak or is malformed.
    #[serde(rename = "invalid")]
    Invalid,
    /// Not enough ASPA objects to decide.
    #[serde(rename = "unknown")]
    Unknown,
}

impl HopCheck {
    /// Name used in output (`no-attestation`, `provider+`, `not-provider+`).
    pub fn as_str(self) -> &'static str {
        match self {
            HopCheck::NoAttestation => "no-attestation",
            HopCheck::ProviderPlus => "provider+",
            HopCheck::NotProviderPlus => "not-provider+",
        }
    }
}

impl AspaState {
    /// Lower-case name used in output.
    pub fn as_str(self) -> &'static str {
        match self {
            AspaState::Valid => "valid",
            AspaState::Invalid => "invalid",
            AspaState::Unknown => "unknown",
        }
    }
}

impl fmt::Display for AspaState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One evaluated hop of the compressed path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hop {
    /// The AS whose ASPA is consulted.
    pub customer: Asn,
    /// The AS checked against the customer's provider set.
    pub provider: Asn,
    /// The result.
    pub result: HopCheck,
}

/// Detailed verification result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AspaVerdict {
    /// The outcome.
    pub state: AspaState,
    /// A short explanation.
    pub reason: String,
    /// The path after removing prepends, origin first (`AS(1)` .. `AS(N)`).
    pub path: Vec<Asn>,
    /// `max_up_ramp`, `min_up_ramp`, `max_down_ramp`, `min_down_ramp`
    /// (zero for the down-ramps in upstream verification). `None` when the
    /// path was rejected before the ramps were computed.
    pub ramps: Option<[usize; 4]>,
    /// The hop checks `authorized(AS(i), AS(i+1))` for i = 1..N-1.
    pub up_hops: Vec<Hop>,
}

/// Verifies AS paths against a set of ASPA objects.
#[derive(Clone, Debug, Default)]
pub struct AspaVerifier {
    providers: HashMap<Asn, Vec<Asn>>,
}

impl AspaVerifier {
    /// Builds a verifier. Objects for the same customer are merged.
    pub fn new<'a, I: IntoIterator<Item = &'a Aspa>>(aspas: I) -> Self {
        let mut providers: HashMap<Asn, Vec<Asn>> = HashMap::new();
        for aspa in aspas {
            providers
                .entry(aspa.customer)
                .or_default()
                .extend(&aspa.providers);
        }
        for set in providers.values_mut() {
            set.sort_unstable();
            set.dedup();
        }
        AspaVerifier { providers }
    }

    /// Number of customer ASes with an ASPA object.
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    /// `true` if there are no ASPA objects.
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// The provider authorization function `authorized(customer, provider)`.
    pub fn authorized(&self, customer: Asn, provider: Asn) -> HopCheck {
        match self.providers.get(&customer) {
            None => HopCheck::NoAttestation,
            Some(set) if set.binary_search(&provider).is_ok() => HopCheck::ProviderPlus,
            Some(_) => HopCheck::NotProviderPlus,
        }
    }

    /// Verifies `path` (printed order: neighbor first, origin last).
    ///
    /// `neighbor` is the AS of the BGP neighbor the route came from; when
    /// given, the most recently added AS must equal it. Pass `None` for an
    /// RS-client session with a transparent route server, where the draft
    /// waives this check in upstream verification.
    pub fn verify(
        &self,
        path: &AsPath,
        direction: Direction,
        neighbor: Option<Asn>,
    ) -> AspaVerdict {
        let reject = |reason: &str, path: Vec<Asn>| AspaVerdict {
            state: AspaState::Invalid,
            reason: reason.to_string(),
            path,
            ramps: None,
            up_hops: Vec::new(),
        };

        // Origin first, prepends removed.
        let mut seq: Vec<Asn> = Vec::new();
        for seg in path.0.iter().rev() {
            if let PathSegment::Asn(asn) = seg {
                if seq.last() != Some(asn) {
                    seq.push(*asn);
                }
            }
        }
        if path.is_empty() {
            return reject("empty AS_PATH", seq);
        }
        if let Some(nb) = neighbor {
            let most_recent = match path.0.first() {
                Some(PathSegment::Asn(a)) => Some(*a),
                _ => None,
            };
            if most_recent != Some(nb) {
                return reject("most recently added AS is not the neighbor AS", seq);
            }
        }
        if path.has_set() {
            return reject("AS_PATH contains an AS_SET", seq);
        }

        let n = seq.len();
        // auth(i, j) with the draft's 1-based indices.
        let auth = |i: usize, j: usize| self.authorized(seq[i - 1], seq[j - 1]);

        let up: Vec<HopCheck> = (1..n).map(|i| auth(i, i + 1)).collect();
        let max_up = (1..n)
            .find(|&i| up[i - 1] == HopCheck::NotProviderPlus)
            .unwrap_or(n);
        let min_up = (1..n)
            .find(|&i| up[i - 1] != HopCheck::ProviderPlus)
            .unwrap_or(n);

        let (max_down, min_down) = match direction {
            Direction::Upstream => (0, 0),
            Direction::Downstream => {
                let down = |j: usize| auth(j, j - 1);
                let max_down = (2..=n)
                    .rev()
                    .find(|&j| down(j) == HopCheck::NotProviderPlus)
                    .map_or(n, |j| n - j + 1);
                let min_down = (2..=n)
                    .rev()
                    .find(|&j| down(j) != HopCheck::ProviderPlus)
                    .map_or(n, |j| n - j + 1);
                (max_down, min_down)
            }
        };

        let (state, reason) = if max_up + max_down < n {
            let reason = match direction {
                Direction::Upstream => "non-provider hop in the up-ramp (route leak)",
                Direction::Downstream => "path is not valley-free (route leak)",
            };
            (AspaState::Invalid, reason)
        } else if min_up + min_down < n {
            (
                AspaState::Unknown,
                "some ASes on the path have no ASPA object",
            )
        } else {
            (AspaState::Valid, "all hops are consistent with ASPA")
        };

        let up_hops = up
            .iter()
            .enumerate()
            .map(|(k, &result)| Hop {
                customer: seq[k],
                provider: seq[k + 1],
                result,
            })
            .collect();
        AspaVerdict {
            state,
            reason: reason.to_string(),
            path: seq,
            ramps: Some([max_up, min_up, max_down, min_down]),
            up_hops,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 64496 -> providers {64497, 64498}; 64498 -> {64499}; 64499 -> {AS0}
    /// (no providers); 64497 and others have no ASPA.
    fn verifier() -> AspaVerifier {
        let aspas = [
            Aspa {
                customer: Asn(64496),
                providers: vec![Asn(64497), Asn(64498)],
            },
            Aspa {
                customer: Asn(64498),
                providers: vec![Asn(64499)],
            },
            Aspa {
                customer: Asn(64499),
                providers: vec![Asn(0)],
            },
        ];
        AspaVerifier::new(&aspas)
    }

    fn check(path: &str, direction: Direction) -> AspaState {
        verifier()
            .verify(&path.parse().unwrap(), direction, None)
            .state
    }

    use AspaState::{Invalid, Unknown, Valid};
    use Direction::{Downstream, Upstream};

    #[test]
    fn hop_check() {
        let v = verifier();
        assert_eq!(v.len(), 3);
        assert_eq!(v.authorized(Asn(64496), Asn(64497)), HopCheck::ProviderPlus);
        assert_eq!(
            v.authorized(Asn(64496), Asn(64499)),
            HopCheck::NotProviderPlus
        );
        assert_eq!(
            v.authorized(Asn(64497), Asn(64496)),
            HopCheck::NoAttestation
        );
        assert_eq!(
            v.authorized(Asn(64499), Asn(64498)),
            HopCheck::NotProviderPlus
        );
    }

    #[test]
    fn upstream() {
        assert_eq!(check("64496", Upstream), Valid);
        assert_eq!(check("64498 64496", Upstream), Valid);
        assert_eq!(check("64499 64498 64496", Upstream), Valid);
        assert_eq!(check("64497 64496", Upstream), Valid);
        // 64497 has no ASPA, so the hop 64497 -> 64500 is unknown.
        assert_eq!(check("64500 64497 64496", Upstream), Unknown);
        // 64496 is not a provider of 64499 (which has none).
        assert_eq!(check("64496 64499", Upstream), Invalid);
        // A leak further up the path dominates unknown hops below it.
        assert_eq!(check("64511 64499 64498 64496", Upstream), Invalid);
    }

    #[test]
    fn downstream() {
        assert_eq!(check("64499 64498 64496", Downstream), Valid);
        // 64498 -> 64496 cannot be an up-ramp hop (64496 is not a provider of
        // 64498); the down hop 64496 -> 64497 lacks an attestation.
        assert_eq!(check("64497 64496 64498", Downstream), Unknown);
        // Valley: 64498 -> 64496 goes down, then 64496 -> 64499 goes up again.
        assert_eq!(check("64499 64496 64498", Downstream), Invalid);
        // Single AS and peak-shaped paths.
        assert_eq!(check("64499", Downstream), Valid);
        assert_eq!(check("64498 64499 64498", Downstream), Valid);
    }

    #[test]
    fn prepends_are_ignored() {
        let v = verifier();
        let verdict = v.verify(
            &"64499 64499 64498 64496 64496 64496".parse().unwrap(),
            Upstream,
            Some(Asn(64499)),
        );
        assert_eq!(verdict.state, Valid);
        assert_eq!(verdict.path, vec![Asn(64496), Asn(64498), Asn(64499)]);
        assert_eq!(verdict.ramps, Some([3, 3, 0, 0]));
        assert_eq!(verdict.up_hops.len(), 2);
    }

    #[test]
    fn malformed_paths_are_invalid() {
        let v = verifier();
        let empty = v.verify(&AsPath::default(), Downstream, None);
        assert_eq!(empty.state, Invalid);
        assert_eq!(empty.ramps, None);
        let set = v.verify(&"64498 {64496,64497}".parse().unwrap(), Upstream, None);
        assert_eq!(set.state, Invalid);
        assert!(set.reason.contains("AS_SET"));
        let wrong_neighbor = v.verify(&"64498 64496".parse().unwrap(), Upstream, Some(Asn(64511)));
        assert_eq!(wrong_neighbor.state, Invalid);
        assert!(wrong_neighbor.reason.contains("neighbor"));
    }

    #[test]
    fn ramp_values_downstream() {
        let v = verifier();
        let verdict = v.verify(&"64497 64496 64498".parse().unwrap(), Downstream, None);
        // up: authorized(64498, 64496) = not-provider+ at i = 1
        // down: authorized(64496, 64498) = provider+ (j = 2),
        //       authorized(64497, 64496) = no-attestation (j = 3)
        assert_eq!(verdict.ramps, Some([1, 1, 3, 1]));
    }
}
