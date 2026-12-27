//! Offline RPKI checks for BGP announcements.
//!
//! * [`Validator`] implements Route Origin Validation (RFC 6811) over a set of
//!   Validated ROA Payloads ([`Vrp`]).
//! * [`VrpSet`] reads the JSON exported by Routinator and rpki-client.
//! * [`RouteReader`] parses route lists (plain, `bgpdump -m`, BIRD).
//! * [`lint_roas`] checks the ROAs of an AS against RFC 9319.
//! * [`AspaVerifier`] verifies AS paths with ASPA objects.
//!
//! ```
//! use rov_check::{Asn, Route, RovState, Validator, VrpSet};
//!
//! let json = br#"{"roas": [{"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24}]}"#;
//! let set = VrpSet::from_json_slice(json)?;
//! let validator = Validator::new(set.vrps);
//!
//! let route = Route::new("192.0.2.0/24".parse()?, Asn(64496));
//! assert_eq!(validator.validate(&route).state, RovState::Valid);
//!
//! let too_specific = Route::new("192.0.2.0/25".parse()?, Asn(64496));
//! assert_eq!(validator.validate(&too_specific).state, RovState::Invalid);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod asn;
mod aspa;
mod index;
mod input;
mod lint;
mod path;
mod prefix;
mod rov;
mod vrp;

pub use asn::{Asn, AsnError};
pub use aspa::{AspaState, AspaVerdict, AspaVerifier, Direction, Hop, HopCheck};
pub use index::PrefixIndex;
pub use input::{parse_entries, Entry, InputError, RouteReader};
pub use lint::{authorised_prefixes, lint_roas, Finding, LintReport, Severity};
pub use path::{AsPath, PathSegment};
pub use prefix::{Afi, Prefix, PrefixError};
pub use rov::{InvalidReason, Route, RovState, Validation, Validator};
pub use vrp::{Aspa, LoadError, Vrp, VrpSet};
