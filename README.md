# rov-check

[![CI](https://github.com/thanhan92f1/rov-check/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/rov-check/actions/workflows/ci.yml)

Check BGP announcements against RPKI data **before** you announce them.

`rov-check` reads the Validated ROA Payload (VRP) JSON exported by RPKI
relying-party software (Routinator, rpki-client) and answers three questions
offline, in a single static binary:

1. Would `(prefix, origin AS)` be **Valid**, **Invalid** or **NotFound** under
   Route Origin Validation (RFC 6811)?
2. Do the ROAs of an AS follow current best practice: minimal ROAs, no loose
   `maxLength` (RFC 9319), no surprises from AS 0 ROAs (RFC 6483)?
3. If the data contains ASPA objects: would an AS path pass ASPA verification
   (draft-ietf-sidrops-aspa-verification-34)?

## Why

Operators usually find out that a ROA is wrong when a route is already being
dropped by networks that enforce ROV. Typical questions before a change window
are "will my new /24 out of this /22 be Invalid?", "did we set maxLength too
loose?" and "which of our announcements are not covered by any ROA?".

* Routinator has a `validate` command
  ([validity checker docs](https://routinator.docs.nlnetlabs.nl/en/latest/validity-checker.html)),
  but it needs a full, synchronised local repository cache. Many people only
  have the published JSON of a validator (for example
  [rpki-client's console](https://console.rpki-client.org/) or a colleague's
  Routinator `/json`) and want a check that runs in CI.
* RFC 9319 (BCP 185) shows that loose `maxLength` ROAs allow forged-origin
  sub-prefix hijacks and asks tools to warn about them; an earlier draft found
  that 84% of prefixes in ROAs using maxLength were vulnerable.
* The VRP JSON formats of Routinator and rpki-client differ in small ways
  (`"AS64496"` vs `64496`, `customer` vs `customer_asid`), which trips up
  ad-hoc `jq` scripts.

## Install

Download a binary for Linux (x86_64/aarch64, static musl), macOS (x86_64/arm64)
or Windows (x86_64) from the
[releases page](https://github.com/thanhan92f1/rov-check/releases) and verify it
against `SHA256SUMS`. Or build from source with Rust 1.85 or newer:

```sh
cargo install --git https://github.com/thanhan92f1/rov-check
```

## Getting VRP data

Any of these work as `--vrps FILE` (or directly with `--url`):

| Source | How |
|---|---|
| Routinator | `routinator vrps --format json -o vrps.json`, or `http://<host>:8323/json` |
| rpki-client | the `json` file in its output directory (`-j`, enabled by default) |
| Public | the JSON published by public validator instances |

Both `json` and `jsonext` Routinator formats are accepted. Unknown members are
ignored; malformed entries are skipped with a warning.

## Usage

### Validate routes (RFC 6811)

```console
$ rov-check validate --vrps vrps.json 192.0.2.0/24 AS64496
valid     192.0.2.0/24 AS64496: matched by 192.0.2.0/24-24 AS64496

$ rov-check validate --vrps vrps.json 192.0.2.0/25 AS64496
invalid   192.0.2.0/25 AS64496: too specific: 192.0.2.0/24-24 AS64496 allows at most /24

$ rov-check validate --url https://rp.example.net/json 203.0.113.0/24 AS64496
not-found 203.0.113.0/24 AS64496: no covering VRP
```

Batch input comes from `--input FILE`, `--input -` or a pipe. Each line may be
in one of these formats (detected per line):

```text
# plain: prefix and origin, separated by spaces or a comma (either order)
192.0.2.0/24 AS64496
198.51.100.0/24,64497

# bgpdump -m (TABLE_DUMP2 and BGP4MP announcements; withdrawals are ignored)
TABLE_DUMP2|1798375860|B|192.0.2.254|64511|192.0.2.0/24|64511 64497 64496|IGP|192.0.2.254|0|0||NAG||

# BIRD "show route" (origin taken from [AS64496i]); via/attribute lines are ignored
192.0.2.0/24         unicast [peer1 2026-12-27] * (100) [AS64496i]
```

```console
$ bgpdump -m rib.mrt | rov-check validate --vrps vrps.json --format csv > rov.csv
$ birdc show route | rov-check validate --vrps vrps.json --fail-on never
```

A route whose AS_PATH ends in an AS_SET has no defined origin (RFC 6811) and
is reported as Invalid if any VRP covers it.

Output formats: `--format text` (default), `json`, `csv`. `--verbose` lists all
covering VRPs. CSV columns: `prefix,origin,state,reason,matched,covering`,
where `reason` is `as` or `length` for Invalid routes.

### Lint the ROAs of an AS (RFC 9319)

```console
$ rov-check lint-roas --vrps vrps.json --asn AS64496 --announcements announced.txt
error[announcement-invalid] 203.0.113.0/26: 203.0.113.0/26 from AS64496 would be Invalid (origin AS not authorised)
warning[maxlength] 198.51.100.0/24-26 AS64496: 198.51.100.0/24-26 AS64496 authorises 7 prefixes but only 2 are announced; ...
warning[unannounced] 2001:db8:ffff::/48-48 AS64496: ... authorises space that AS64496 does not announce; ...
info[as0] 203.0.113.0/25-32 AS0: AS0 ROA ... overlaps the space of AS64496: ...
```

`--announcements` accepts the same formats as `validate --input`, plus bare
prefixes. Routes with another origin AS are ignored, so a full table dump
works. Without announcements, every use of maxLength is reported.

| code | severity | meaning |
|---|---|---|
| `announcement-invalid` | error | an announcement would be RPKI Invalid |
| `announcement-not-found` | warning | an announcement has no covering VRP |
| `maxlength` | warning | maxLength authorises more prefixes than are announced |
| `unannounced` | warning | a ROA authorises only space that is not announced |
| `no-roas` | warning | the AS has no VRP at all |
| `redundant` | info | a ROA is contained in another ROA of the same AS |
| `as0` | info | an AS 0 ROA overlaps the AS's ROAs or announcements |

### Verify an AS path with ASPA

```console
$ rov-check aspa --vrps vrps.json --direction upstream --neighbor AS64498 --path "64498 64496"
valid     64498 64496: all hops are consistent with ASPA
```

The path is written as routers print it (neighbor first, origin last);
prepends are removed and `{...}` denotes an AS_SET. `--direction` is
`upstream` for routes from customers, lateral peers or route servers (as an
RS-client) and `downstream` for routes from providers. `--neighbor` enables the
draft's check that the most recently added AS is the neighbor's; omit it for
transparent route servers. `--verbose` prints every hop check and the up/down
ramp values. Results are `valid`, `invalid` or `unknown`.

### Exit status

| status | meaning |
|---|---|
| 0 | check ran, nothing to report under the chosen policy |
| 1 | `validate`: an Invalid (or, with `--fail-on not-found`, NotFound) route; `lint-roas`: a warning or error; `aspa`: an invalid path |
| 2 | usage error, unreadable input, network or JSON error |

## Library

The crate also works as a library (`default-features = false` drops the CLI and
HTTP dependencies):

```rust
use rov_check::{Asn, Route, RovState, Validator, VrpSet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let json = std::fs::read("vrps.json")?;
    let validator = Validator::new(VrpSet::from_json_slice(&json)?.vrps);
    let route = Route::new("192.0.2.0/24".parse()?, Asn(64496));
    let result = validator.validate(&route);
    println!("{} ({} covering VRPs)", result.state, result.covering.len());
    assert_ne!(result.state, RovState::Invalid);
    Ok(())
}
```

## Limitations

* rov-check does not validate RPKI objects itself: it trusts the VRP JSON you
  give it. Use a relying-party implementation to produce it, and keep it fresh.
* Only the JSON formats are read (not CSV, RTR or SLURM files). SLURM-style
  `maxPrefixLength` keys are accepted inside `roas` entries.
* ASPA verification follows draft-ietf-sidrops-aspa-verification-34
  (December 2026). The draft is not yet an RFC and its algorithm has changed
  between versions; ASPA objects with per-AFI provider sets from older
  layouts (providers given as `{"asid": ..., "afi_limit": ...}` objects) are
  accepted and merged into one provider set per customer.
* A route with an empty AS_PATH in bgpdump input is rejected, because its
  origin (the local AS) is not known.
* Lint checks look at one AS at a time and cannot know about announcements
  you do not list (for example DDoS-mitigation more-specifics announced only
  on demand; RFC 9319 section 5 discusses this case).

## References

* [RFC 6811](https://www.rfc-editor.org/rfc/rfc6811) BGP Prefix Origin Validation
* [RFC 9319](https://www.rfc-editor.org/rfc/rfc9319) The Use of maxLength in the RPKI (BCP 185)
* [RFC 6483](https://www.rfc-editor.org/rfc/rfc6483) and [RFC 7607](https://www.rfc-editor.org/rfc/rfc7607) AS 0
* [RFC 9582](https://www.rfc-editor.org/rfc/rfc9582) ROA profile
* [draft-ietf-sidrops-aspa-verification](https://datatracker.ietf.org/doc/draft-ietf-sidrops-aspa-verification/)
* [Routinator output formats](https://routinator.docs.nlnetlabs.nl/en/latest/output-formats.html),
  [rpki-client(8)](https://man.openbsd.org/rpki-client)

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
