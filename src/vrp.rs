//! Validated ROA Payloads (VRPs), ASPA objects and the JSON formats that
//! carry them.
//!
//! Two producers are supported, detected per field rather than per file:
//!
//! * Routinator `json` / `jsonext` output (also served at `/json`):
//!   `{"roas": [{"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "ripe"}],
//!   "aspas": [{"customer": "AS64496", "providers": ["AS64497"]}]}`
//! * rpki-client `json` output:
//!   `{"roas": [{"asn": 64496, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "ripe", "expires": 0}],
//!   "aspas": [{"customer_asid": 64496, "providers": [64497]}]}`
//!
//! Unknown members (`metadata`, `bgpsec_keys`, ...) are ignored. Entries that
//! are individually malformed are skipped and reported in
//! [`VrpSet::skipped`] instead of failing the whole file.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Asn, Prefix};

/// One Validated ROA Payload: `(prefix, maxLength, origin AS)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Vrp {
    /// The ROA prefix.
    pub prefix: Prefix,
    /// The maximum length; always `>= prefix.len()` and within the family.
    pub max_length: u8,
    /// The authorised origin AS.
    pub asn: Asn,
    /// Trust anchor name, if the source file carries one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ta: Option<String>,
}

impl Vrp {
    /// Creates a VRP, checking that `max_length` is between the prefix length
    /// and the family maximum.
    pub fn new(prefix: Prefix, max_length: u8, asn: Asn) -> Result<Self, String> {
        if max_length < prefix.len() || max_length > prefix.afi().max_len() {
            return Err(format!(
                "maxLength {max_length} is invalid for {prefix} (must be {}..={})",
                prefix.len(),
                prefix.afi().max_len()
            ));
        }
        Ok(Vrp {
            prefix,
            max_length,
            asn,
            ta: None,
        })
    }

    /// `true` if `max_length` is longer than the prefix length.
    pub fn uses_max_length(&self) -> bool {
        self.max_length > self.prefix.len()
    }
}

impl fmt::Display for Vrp {
    /// Formats as `192.0.2.0/24-24 AS64496`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{} {}", self.prefix, self.max_length, self.asn)
    }
}

/// An ASPA object: the set of provider ASes attested by a customer AS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Aspa {
    /// The customer AS that signed the object.
    pub customer: Asn,
    /// Attested providers, sorted and without duplicates. A set containing
    /// only AS 0 means "this AS has no providers".
    pub providers: Vec<Asn>,
}

/// The contents of a VRP JSON document.
#[derive(Clone, Debug, Default)]
pub struct VrpSet {
    /// All well-formed VRPs, in file order.
    pub vrps: Vec<Vrp>,
    /// ASPA objects, one per customer AS (duplicates are merged).
    pub aspas: Vec<Aspa>,
    /// Human-readable descriptions of skipped, malformed entries.
    pub skipped: Vec<String>,
}

/// Error returned when a VRP document cannot be read at all.
#[derive(Debug)]
pub struct LoadError(String);

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LoadError {}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawAsn {
    Num(u64),
    Str(String),
    /// Older ASPA layouts list providers as objects, e.g.
    /// `{"asid": 64497, "afi_limit": "ipv4"}`; the AFI limit is ignored
    /// because current ASPA profiles have no per-AFI provider sets.
    Obj {
        #[serde(alias = "provider", alias = "asn")]
        asid: Box<RawAsn>,
    },
}

impl RawAsn {
    fn to_asn(&self) -> Result<Asn, String> {
        match self {
            RawAsn::Num(n) => u32::try_from(*n)
                .map(Asn)
                .map_err(|_| format!("AS number {n} is out of range")),
            RawAsn::Str(s) => s.parse().map_err(|e: crate::AsnError| e.to_string()),
            RawAsn::Obj { asid } => asid.to_asn(),
        }
    }
}

#[derive(Deserialize)]
struct RawSource {
    #[serde(default)]
    tal: Option<String>,
}

#[derive(Deserialize)]
struct RawRoa {
    asn: RawAsn,
    prefix: String,
    #[serde(rename = "maxLength", alias = "maxPrefixLength", default)]
    max_length: Option<u64>,
    #[serde(default)]
    ta: Option<String>,
    #[serde(default)]
    source: Vec<RawSource>,
}

#[derive(Deserialize)]
struct RawAspa {
    #[serde(alias = "customer_asid")]
    customer: RawAsn,
    #[serde(default)]
    providers: Vec<RawAsn>,
}

#[derive(Deserialize)]
struct RawDoc {
    #[serde(default)]
    roas: Vec<RawRoa>,
    #[serde(default)]
    aspas: Vec<RawAspa>,
}

fn convert_roa(raw: RawRoa) -> Result<Vrp, String> {
    let prefix: Prefix = raw
        .prefix
        .parse()
        .map_err(|e: crate::PrefixError| e.to_string())?;
    let asn = raw.asn.to_asn()?;
    let max_length = match raw.max_length {
        // RFC 9582: without maxLength only the exact prefix is authorised.
        None => prefix.len(),
        Some(m) => u8::try_from(m).map_err(|_| format!("maxLength {m} is out of range"))?,
    };
    let mut vrp = Vrp::new(prefix, max_length, asn)?;
    vrp.ta = raw
        .ta
        .or_else(|| raw.source.into_iter().find_map(|s| s.tal));
    Ok(vrp)
}

impl VrpSet {
    /// Parses a Routinator or rpki-client JSON document.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, LoadError> {
        let doc: RawDoc = serde_json::from_slice(bytes)
            .map_err(|e| LoadError(format!("cannot parse VRP JSON: {e}")))?;
        Ok(Self::from_raw(doc))
    }

    /// Parses a document from any reader.
    pub fn from_json_reader<R: std::io::Read>(reader: R) -> Result<Self, LoadError> {
        let doc: RawDoc = serde_json::from_reader(std::io::BufReader::new(reader))
            .map_err(|e| LoadError(format!("cannot parse VRP JSON: {e}")))?;
        Ok(Self::from_raw(doc))
    }

    fn from_raw(doc: RawDoc) -> Self {
        let mut set = VrpSet::default();
        for (i, raw) in doc.roas.into_iter().enumerate() {
            match convert_roa(raw) {
                Ok(vrp) => set.vrps.push(vrp),
                Err(e) => set.skipped.push(format!("roas[{i}]: {e}")),
            }
        }
        let mut aspas: BTreeMap<Asn, Vec<Asn>> = BTreeMap::new();
        for (i, raw) in doc.aspas.into_iter().enumerate() {
            let customer = match raw.customer.to_asn() {
                Ok(c) => c,
                Err(e) => {
                    set.skipped.push(format!("aspas[{i}]: {e}"));
                    continue;
                }
            };
            let providers: Result<Vec<Asn>, String> =
                raw.providers.iter().map(RawAsn::to_asn).collect();
            match providers {
                Ok(p) => aspas.entry(customer).or_default().extend(p),
                Err(e) => set.skipped.push(format!("aspas[{i}]: {e}")),
            }
        }
        set.aspas = aspas
            .into_iter()
            .map(|(customer, mut providers)| {
                providers.sort_unstable();
                providers.dedup();
                Aspa {
                    customer,
                    providers,
                }
            })
            .collect();
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routinator_format() {
        let json = br#"{
            "metadata": {"generated": 1700000000, "generatedTime": "2023-11-14T22:13:20Z"},
            "roas": [
                {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "ripe"},
                {"asn": "AS64497", "prefix": "2001:db8::/32", "maxLength": 48, "ta": "arin"}
            ],
            "aspas": [
                {"customer": "AS64496", "providers": ["AS64498", "AS64497"], "ta": "ripe"}
            ]
        }"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert!(set.skipped.is_empty());
        assert_eq!(set.vrps.len(), 2);
        assert_eq!(set.vrps[0].to_string(), "192.0.2.0/24-24 AS64496");
        assert_eq!(set.vrps[0].ta.as_deref(), Some("ripe"));
        assert_eq!(set.vrps[1].max_length, 48);
        assert!(set.vrps[1].uses_max_length());
        assert_eq!(set.aspas.len(), 1);
        assert_eq!(set.aspas[0].customer, Asn(64496));
        assert_eq!(set.aspas[0].providers, vec![Asn(64497), Asn(64498)]);
    }

    #[test]
    fn rpki_client_format() {
        // rpki-client uses a number for "aspas" inside metadata and an array
        // at the top level; numeric ASNs; customer_asid.
        let json = br#"{
            "metadata": {"buildmachine": "rp.example.net", "roas": 2, "aspas": 1},
            "roas": [
                {"asn": 64496, "prefix": "198.51.100.0/24", "maxLength": 26, "ta": "apnic", "expires": 1700000000}
            ],
            "bgpsec_keys": [],
            "aspas": [
                {"customer_asid": 64499, "expires": 1700000000, "ta": "arin", "providers": [0]}
            ]
        }"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert!(set.skipped.is_empty());
        assert_eq!(set.vrps[0].to_string(), "198.51.100.0/24-26 AS64496");
        assert_eq!(set.aspas[0].customer, Asn(64499));
        assert_eq!(set.aspas[0].providers, vec![Asn::ZERO]);
    }

    #[test]
    fn jsonext_and_slurm_style_fields() {
        let json = br#"{"roas": [
            {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24,
             "source": [{"type": "roa", "tal": "lacnic", "uri": "rsync://rp.example.net/x.roa"}]},
            {"asn": 64497, "prefix": "203.0.113.0/24", "maxPrefixLength": 25},
            {"asn": 64498, "prefix": "203.0.113.0/25"}
        ]}"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert!(set.skipped.is_empty(), "{:?}", set.skipped);
        assert_eq!(set.vrps[0].ta.as_deref(), Some("lacnic"));
        assert_eq!(set.vrps[1].max_length, 25);
        // Missing maxLength means exactly the prefix length.
        assert_eq!(set.vrps[2].max_length, 25);
        assert!(set.aspas.is_empty());
    }

    #[test]
    fn malformed_entries_are_skipped() {
        let json = br#"{"roas": [
            {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 23},
            {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 33},
            {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 300},
            {"asn": "AS64496", "prefix": "192.0.2.1/24", "maxLength": 24},
            {"asn": "ASX", "prefix": "192.0.2.0/24", "maxLength": 24},
            {"asn": 4294967296, "prefix": "192.0.2.0/24", "maxLength": 24},
            {"asn": "AS64496", "prefix": "192.0.2.0/24", "maxLength": 24}
        ], "aspas": [
            {"customer": "bogus", "providers": []},
            {"customer": "AS64496", "providers": ["AS64497", "nope"]}
        ]}"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert_eq!(set.vrps.len(), 1);
        assert_eq!(set.skipped.len(), 8, "{:?}", set.skipped);
        assert!(set.skipped[0].starts_with("roas[0]"));
        assert!(set.aspas.is_empty());
    }

    #[test]
    fn provider_objects_from_older_layouts() {
        let json = br#"{"aspas": [
            {"customer_asid": 64496, "providers": [
                {"asid": 64497, "afi_limit": "ipv4"},
                {"asid": 64498, "afi_limit": "ipv6"},
                {"provider": "AS64499"}
            ]}
        ]}"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert!(set.skipped.is_empty(), "{:?}", set.skipped);
        let providers = &set.aspas[0].providers;
        assert_eq!(providers, &vec![Asn(64497), Asn(64498), Asn(64499)]);
    }

    #[test]
    fn duplicate_aspas_are_merged() {
        let json = br#"{"aspas": [
            {"customer": "AS64496", "providers": ["AS64498"]},
            {"customer": "AS64496", "providers": ["AS64497", "AS64498"]}
        ]}"#;
        let set = VrpSet::from_json_slice(json).unwrap();
        assert_eq!(set.aspas.len(), 1);
        assert_eq!(set.aspas[0].providers, vec![Asn(64497), Asn(64498)]);
    }

    #[test]
    fn rejects_non_json_and_wrong_shapes() {
        assert!(VrpSet::from_json_slice(b"not json").is_err());
        assert!(VrpSet::from_json_slice(br#"{"roas": {}}"#).is_err());
        // An empty object is a valid, empty VRP set.
        let empty = VrpSet::from_json_slice(b"{}").unwrap();
        assert!(empty.vrps.is_empty() && empty.aspas.is_empty());
        let from_reader = VrpSet::from_json_reader(&b"{\"roas\": []}"[..]).unwrap();
        assert!(from_reader.vrps.is_empty());
    }
}
