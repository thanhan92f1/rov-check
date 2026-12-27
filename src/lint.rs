//! ROA hygiene checks for one AS.
//!
//! The checks follow RFC 9319 (BCP 185, "The Use of maxLength in the RPKI"):
//! a ROA should authorise exactly the prefixes the AS originates in BGP,
//! because every authorised but unannounced prefix can be hijacked with a
//! forged origin that still validates. AS 0 ROAs (RFC 6483, RFC 7607) are
//! reported where they overlap the AS's address space.
//!
//! Finding codes are stable and may be used by scripts:
//!
//! | code | severity | meaning |
//! |---|---|---|
//! | `announcement-invalid` | error | an announcement would be RPKI Invalid |
//! | `announcement-not-found` | warning | an announcement has no covering VRP |
//! | `maxlength` | warning | maxLength authorises more prefixes than are announced |
//! | `unannounced` | warning | a ROA authorises only space that is not announced |
//! | `no-roas` | warning | the AS has no VRP at all |
//! | `redundant` | info | a ROA is contained in another ROA of the same AS |
//! | `as0` | info | an AS 0 ROA overlaps the AS's ROAs or announcements |

use std::fmt;

use serde::Serialize;

use crate::{Asn, Prefix, Route, RovState, Validator, Vrp};

/// Severity of a [`Finding`], ordered from least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing, no action required.
    Info,
    /// Deviates from best practice or widens the attack surface.
    Warning,
    /// Will break routing for an announcement.
    Error,
}

impl Severity {
    /// Lower-case name used in output.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One lint result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How serious the finding is.
    pub severity: Severity,
    /// Stable machine-readable code (see the module documentation).
    pub code: &'static str,
    /// The ROA the finding is about, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrp: Option<Vrp>,
    /// The announcement the finding is about, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<Prefix>,
    /// Human-readable explanation.
    pub message: String,
}

/// The result of [`lint_roas`].
#[derive(Clone, Debug, Serialize)]
pub struct LintReport {
    /// The AS that was checked.
    pub asn: Asn,
    /// Number of distinct VRPs for the AS.
    pub vrps: usize,
    /// Number of distinct announcements given, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announcements: Option<usize>,
    /// Findings, most severe first.
    pub findings: Vec<Finding>,
}

impl LintReport {
    /// The highest severity among the findings.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

/// Number of prefixes a VRP authorises: all lengths from the prefix length
/// up to maxLength, i.e. `2^(maxLength - len + 1) - 1` (saturating).
pub fn authorised_prefixes(vrp: &Vrp) -> u128 {
    let levels = u32::from(vrp.max_length - vrp.prefix.len()) + 1;
    1u128.checked_shl(levels).map_or(u128::MAX, |n| n - 1)
}

fn count_str(n: u128) -> String {
    if n < 1_000_000_000 {
        n.to_string()
    } else {
        format!("about 2^{}", 128 - n.leading_zeros())
    }
}

/// `true` if `vrp` authorises `prefix` for its AS (covers it within maxLength).
fn authorises(vrp: &Vrp, prefix: &Prefix) -> bool {
    vrp.prefix.covers(prefix) && prefix.len() <= vrp.max_length
}

/// Checks the ROAs of `asn` against best practice.
///
/// `announcements` are the prefixes the AS originates (or plans to). Without
/// them only checks that need no routing data are run: any use of maxLength
/// is then reported, since RFC 9319 recommends avoiding it unless every
/// authorised more-specific is announced.
pub fn lint_roas(validator: &Validator, asn: Asn, announcements: Option<&[Prefix]>) -> LintReport {
    let mut own: Vec<&Vrp> = validator.vrps().filter(|v| v.asn == asn).collect();
    own.sort_by_key(|v| (v.prefix, v.max_length));
    own.dedup_by_key(|v| (v.prefix, v.max_length));

    let announced: Option<Vec<Prefix>> = announcements.map(|a| {
        let mut a = a.to_vec();
        a.sort();
        a.dedup();
        a
    });

    let mut findings = Vec::new();
    let finding = |severity, code, vrp: Option<&Vrp>, prefix, message| Finding {
        severity,
        code,
        vrp: vrp.cloned(),
        prefix,
        message,
    };

    if own.is_empty() && !asn.is_zero() {
        findings.push(finding(
            Severity::Warning,
            "no-roas",
            None,
            None,
            format!("no VRP authorises {asn}"),
        ));
    }

    for &v in &own {
        if let Some(outer) = own.iter().find(|w| {
            (w.prefix, w.max_length) != (v.prefix, v.max_length)
                && w.prefix.covers(&v.prefix)
                && v.max_length <= w.max_length
        }) {
            findings.push(finding(
                Severity::Info,
                "redundant",
                Some(v),
                None,
                format!("{v} is already authorised by {outer}"),
            ));
        }

        let total = authorised_prefixes(v);
        match &announced {
            None if v.uses_max_length() => findings.push(finding(
                Severity::Warning,
                "maxlength",
                Some(v),
                None,
                format!(
                    "{v} authorises {} prefixes (/{} to /{}); RFC 9319 recommends \
                     minimal ROAs unless every more-specific is announced",
                    count_str(total),
                    v.prefix.len(),
                    v.max_length
                ),
            )),
            None => {}
            Some(ann) => {
                let used = ann.iter().filter(|p| authorises(v, p)).count() as u128;
                if used == 0 {
                    findings.push(finding(
                        Severity::Warning,
                        "unannounced",
                        Some(v),
                        None,
                        format!(
                            "{v} authorises space that {asn} does not announce; \
                             it can be hijacked with a forged origin"
                        ),
                    ));
                } else if used < total {
                    findings.push(finding(
                        Severity::Warning,
                        "maxlength",
                        Some(v),
                        None,
                        format!(
                            "{v} authorises {} prefixes but only {used} are announced; \
                             the others can be hijacked with a forged origin (RFC 9319)",
                            count_str(total)
                        ),
                    ));
                }
            }
        }
    }

    // AS 0 ROAs overlapping this AS's ROAs or announcements.
    let mut as0: Vec<&Vrp> = validator
        .vrps()
        .filter(|z| z.asn.is_zero())
        .filter(|z| {
            own.iter().any(|v| v.prefix.overlaps(&z.prefix))
                || announced.iter().flatten().any(|p| p.overlaps(&z.prefix))
        })
        .collect();
    as0.sort();
    as0.dedup_by_key(|z| (z.prefix, z.max_length));
    for z in as0 {
        findings.push(finding(
            Severity::Info,
            "as0",
            Some(z),
            None,
            format!(
                "AS0 ROA {z} overlaps the space of {asn}: routes it covers are \
                 Invalid unless another VRP matches"
            ),
        ));
    }

    if let Some(ann) = &announced {
        for p in ann {
            let result = validator.validate(&Route::new(*p, asn));
            match result.state {
                RovState::Valid => {}
                RovState::NotFound => findings.push(finding(
                    Severity::Warning,
                    "announcement-not-found",
                    None,
                    Some(*p),
                    format!("{p} from {asn} is NotFound: no ROA covers it"),
                )),
                RovState::Invalid => {
                    let why = match result.reason {
                        Some(crate::InvalidReason::Length) => "more specific than maxLength",
                        _ => "origin AS not authorised",
                    };
                    findings.push(finding(
                        Severity::Error,
                        "announcement-invalid",
                        None,
                        Some(*p),
                        format!("{p} from {asn} would be Invalid ({why})"),
                    ));
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.code.cmp(b.code))
            .then_with(|| a.vrp.cmp(&b.vrp))
            .then_with(|| a.prefix.cmp(&b.prefix))
    });
    LintReport {
        asn,
        vrps: own.len(),
        announcements: announced.as_ref().map(Vec::len),
        findings,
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

    fn validator() -> Validator {
        Validator::new([
            vrp("192.0.2.0/24", 24, 64496),
            vrp("198.51.100.0/24", 26, 64496),
            vrp("198.51.100.0/24", 24, 64497),
            vrp("203.0.113.0/25", 32, 0),
            vrp("2001:db8::/32", 48, 64496),
            vrp("2001:db8:ffff::/48", 48, 64496),
            vrp("2001:db8:1000::/36", 36, 64498),
        ])
    }

    fn codes(report: &LintReport) -> Vec<(&'static str, String)> {
        report
            .findings
            .iter()
            .map(|f| {
                let subject = f
                    .vrp
                    .as_ref()
                    .map(ToString::to_string)
                    .or_else(|| f.prefix.map(|p| p.to_string()))
                    .unwrap_or_default();
                (f.code, subject)
            })
            .collect()
    }

    #[test]
    fn authorised_prefix_counts() {
        assert_eq!(authorised_prefixes(&vrp("192.0.2.0/24", 24, 1)), 1);
        assert_eq!(authorised_prefixes(&vrp("198.51.100.0/24", 26, 1)), 7);
        assert_eq!(authorised_prefixes(&vrp("2001:db8::/32", 48, 1)), 131_071);
        assert_eq!(authorised_prefixes(&vrp("::/0", 127, 1)), u128::MAX);
        assert_eq!(authorised_prefixes(&vrp("::/0", 128, 1)), u128::MAX);
        assert_eq!(count_str(131_071), "131071");
        assert_eq!(count_str(u128::MAX), "about 2^128");
    }

    #[test]
    fn without_announcements_reports_max_length() {
        let report = lint_roas(&validator(), Asn(64496), None);
        assert_eq!(report.vrps, 4);
        assert_eq!(report.announcements, None);
        assert_eq!(
            codes(&report),
            vec![
                ("maxlength", "198.51.100.0/24-26 AS64496".to_string()),
                ("maxlength", "2001:db8::/32-48 AS64496".to_string()),
                ("redundant", "2001:db8:ffff::/48-48 AS64496".to_string()),
            ]
        );
        assert_eq!(report.max_severity(), Some(Severity::Warning));
    }

    #[test]
    fn with_announcements() {
        let ann = [
            p("192.0.2.0/24"),
            p("198.51.100.0/24"),
            p("198.51.100.0/25"),
            p("2001:db8::/32"),
            p("203.0.113.0/24"),
            p("203.0.113.0/26"),
            p("192.0.2.0/24"),
        ];
        let report = lint_roas(&validator(), Asn(64496), Some(&ann));
        assert_eq!(report.announcements, Some(6));
        assert_eq!(
            codes(&report),
            vec![
                ("announcement-invalid", "203.0.113.0/26".to_string()),
                ("announcement-not-found", "203.0.113.0/24".to_string()),
                ("maxlength", "198.51.100.0/24-26 AS64496".to_string()),
                ("maxlength", "2001:db8::/32-48 AS64496".to_string()),
                ("unannounced", "2001:db8:ffff::/48-48 AS64496".to_string()),
                ("as0", "203.0.113.0/25-32 AS0".to_string()),
                ("redundant", "2001:db8:ffff::/48-48 AS64496".to_string()),
            ]
        );
        assert_eq!(report.max_severity(), Some(Severity::Error));
        assert!(report.findings[2].message.contains("7 prefixes but only 2"));
    }

    #[test]
    fn fully_announced_max_length_is_fine() {
        let v = Validator::new([vrp("192.0.2.0/24", 25, 64496)]);
        let ann = [p("192.0.2.0/24"), p("192.0.2.0/25"), p("192.0.2.128/25")];
        let report = lint_roas(&v, Asn(64496), Some(&ann));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.max_severity(), None);
    }

    #[test]
    fn as_without_roas() {
        let report = lint_roas(&validator(), Asn(64511), None);
        assert_eq!(codes(&report), vec![("no-roas", String::new())]);
        let report = lint_roas(&validator(), Asn(64511), Some(&[p("192.0.2.0/24")]));
        assert_eq!(
            codes(&report),
            vec![
                ("announcement-invalid", "192.0.2.0/24".to_string()),
                ("no-roas", String::new()),
            ]
        );
    }

    #[test]
    fn duplicate_vrps_from_several_trust_anchors_count_once() {
        let mut a = vrp("192.0.2.0/24", 24, 64496);
        a.ta = Some("ripe".into());
        let mut b = a.clone();
        b.ta = Some("arin".into());
        let report = lint_roas(&Validator::new([a, b]), Asn(64496), None);
        assert_eq!(report.vrps, 1);
        assert!(report.findings.is_empty());
    }
}
