# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Library: `Prefix` and `Asn` types with strict parsing (host bits, asdot).
- Library: `VrpSet` reader for Routinator (`json`, `jsonext`) and rpki-client
  JSON, including ASPA objects; malformed entries are skipped and reported.
- Library: `PrefixIndex`, a per-length hash index for covering-prefix lookups.
- Library: `Validator` implementing RFC 6811 route origin validation with
  Invalid reasons (`as`, `length`); AS 0 VRPs never match (RFC 6483).
- CI: rustfmt, clippy, tests on Linux/macOS/Windows, MSRV 1.82, gitleaks.
- CLI: `rov-check validate` for single routes or batches from a file or
  stdin, with text, JSON and CSV output, `--fail-on invalid|not-found|never`
  and `--verbose`. VRPs come from `--vrps FILE` or `--url URL` (rustls).
- Input parsing for plain `PREFIX ASN` lines, `bgpdump -m` and BIRD
  `show route` output; AS_SET origins are treated as unknown (RFC 6811).
- MSRV raised to 1.85 (required by the CLI dependencies).
