# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Library: `Prefix` and `Asn` types with strict parsing (host bits, asdot).
- Library: `VrpSet` reader for Routinator (`json`, `jsonext`) and rpki-client
  JSON, including ASPA objects; malformed entries are skipped and reported.
- Library: `PrefixIndex`, a per-length hash index for covering-prefix lookups.
- Library: `Validator` implementing RFC 6811 route origin validation with
  Invalid reasons (`as`, `length`); AS 0 VRPs never match (RFC 6483).
- CLI: `rov-check validate` for single routes or batches from a file or
  stdin, with text, JSON and CSV output, `--fail-on invalid|not-found|never`
  and `--verbose`. VRPs come from `--vrps FILE` or `--url URL` (rustls).
- Input parsing for plain `PREFIX ASN` lines, `bgpdump -m` and BIRD
  `show route` output; AS_SET origins are treated as unknown (RFC 6811).
- CLI: `rov-check lint-roas --asn ASN [--announcements FILE]` reports loose
  maxLength and ROAs for unannounced space (RFC 9319), redundant ROAs,
  overlapping AS0 ROAs (RFC 6483) and announcements that would be Invalid or
  NotFound. Findings have stable codes; text, JSON and CSV output.
- CLI: `rov-check aspa --path ... --direction upstream|downstream
  [--neighbor ASN]` verifies AS paths with the ASPA objects of the VRP JSON,
  following draft-ietf-sidrops-aspa-verification-34 (hop check, up/down ramps,
  AS_SET and neighbor checks).
- VRP reader: ASPA provider lists written as objects by older relying-party
  versions are accepted.
- Release workflow building static Linux (x86_64, aarch64 musl), macOS
  (x86_64, arm64) and Windows (x86_64) binaries with `SHA256SUMS`.
- CI: rustfmt, clippy, rustdoc, tests on Linux/macOS/Windows, MSRV 1.85 and
  gitleaks.

[Unreleased]: https://github.com/thanhan92f1/rov-check/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/rov-check/releases/tag/v0.1.0
