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
